using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using McpGuardrails.Core.Approval;
using McpGuardrails.Core.Policy;
using McpGuardrails.Core.Scanners;

namespace McpGuardrails.Core.LocalUi;

/// <summary>
/// Asks in the approval inbox of the local UI, for <c>mode: local_ui</c> rules.
/// </summary>
/// <remarks>
/// <para>The wire protocol is the webhook's: one signed POST of the same payload,
/// held open until a human decides, answered with the same
/// <c>{"request_id", "call_hash", "decision"}</c> shape, pointed at the UI's loopback port with
/// the UI's own per-run secret instead of one from the policy. Unlike a webhook,
/// whose address the operator wrote down and TLS vouches for, this address comes
/// from a file that can outlive its dashboard, so here the other side must sign
/// as well (see <see cref="UiSignature"/>). Reusing it means
/// the redaction, the correlation check, the bounded read and every fail-closed
/// rule are the ones the webhook channel already has and already tests, not a
/// second copy of them that could drift.</para>
///
/// <para>The UI is located afresh for every question (see <see cref="UiRendezvous"/>):
/// it is a separate process the user may start, stop or restart while the proxy
/// keeps running. When it cannot be found, the answer is
/// <see cref="ApprovalOutcome.Unavailable"/>, which the gate turns into a refusal
/// telling the model to have the user start it. It is never a fallback to asking
/// the client: an operator who routed a rule to the local UI did so because the
/// client cannot ask - stateless HTTP, or a client with no elicitation.</para>
/// </remarks>
public sealed class LocalUiApprovalChannel : IApprovalChannel
{
    // A loopback dashboard answers at once; this only bounds a port that accepts
    // connections and then says nothing.
    private static readonly TimeSpan _helloTimeout = TimeSpan.FromSeconds(5);

    private readonly Func<UiEndpoint?> _locate;
    private readonly SecretScannerSettings _redaction;
    private readonly Func<HttpMessageHandler> _handler;
    private readonly TimeSpan _patience;

    /// <param name="locate">Reads the rendezvous file; returns null when no UI is running.</param>
    /// <param name="redaction">The secret scanner's settings, as for the webhook channel.</param>
    /// <param name="handler">The transport; <see cref="CreateHandler"/> in production.</param>
    public LocalUiApprovalChannel(
        Func<UiEndpoint?> locate,
        SecretScannerSettings redaction,
        Func<HttpMessageHandler> handler)
        : this(locate, redaction, handler, _helloTimeout)
    {
    }

    internal LocalUiApprovalChannel(
        Func<UiEndpoint?> locate,
        SecretScannerSettings redaction,
        Func<HttpMessageHandler> handler,
        TimeSpan helloTimeout)
    {
        ArgumentNullException.ThrowIfNull(locate);
        ArgumentNullException.ThrowIfNull(redaction);
        ArgumentNullException.ThrowIfNull(handler);

        _locate = locate;
        _redaction = redaction;
        _handler = handler;
        _patience = helloTimeout;
    }

    /// <summary>A transport for one question, which connects at most once.</summary>
    /// <remarks>
    /// The challenge proves who is on a connection, not who is on the port. If
    /// the dashboard goes away in between, a handler that reconnects would hand
    /// the question and its arguments to whatever listens there next.
    /// </remarks>
    public static SocketsHttpHandler CreateHandler()
    {
        var connections = 0;
        var handler = OutboundHttp.CreateHandler();

        // A system proxy would be a connection to somebody else.
        handler.UseProxy = false;
        handler.ConnectCallback = async (context, cancellationToken) =>
        {
            if (Interlocked.Increment(ref connections) > 1)
            {
                throw new HttpRequestException("The connection to the dashboard was lost.");
            }

            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(context.DnsEndPoint, cancellationToken);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        };

        return handler;
    }

    /// <inheritdoc />
    public async ValueTask<ApprovalOutcome> RequestAsync(
        ApprovalRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (_locate() is not { } endpoint)
        {
            return ApprovalOutcome.Unavailable;
        }

        // One transport for the challenge and the question, so the question
        // travels on the connection that has just proved itself, or not at all
        // (see CreateHandler).
        using var transport = _handler();

        // Nothing is sent, and no deadline starts to run out, until whatever is
        // on that port has shown it is the dashboard. A stranger there gets no
        // arguments, and cannot sit silent until on_timeout: allow lets the call
        // through.
        if (!await IsTheDashboardAsync(transport, endpoint, cancellationToken))
        {
            return ApprovalOutcome.Unavailable;
        }

        // A channel per question, not a pooled one: approvals are rare, the UI's
        // address and secret change every time it restarts, and disposing after
        // one request leaves no connection pinned to a port some other program
        // may have taken since.
        using var channel = new WebhookApprovalChannel(
            endpoint.ApprovalsUrl,
            endpoint.Secret,
            new SignedAnswersOnly(endpoint.Secret, transport),
            _redaction);

        return await channel.RequestAsync(request, cancellationToken);
    }

    private async Task<bool> IsTheDashboardAsync(
        HttpMessageHandler transport,
        UiEndpoint endpoint,
        CancellationToken cancellationToken)
    {
        var nonce = RandomNumberGenerator.GetHexString(UiSignature.NonceLength, lowercase: true);

        using var invoker = new HttpMessageInvoker(transport, disposeHandler: false);
        using var message = new HttpRequestMessage(HttpMethod.Get, endpoint.HelloUrl);
        message.Headers.Add(UiSignature.NonceHeader, nonce);
        using var patience = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        patience.CancelAfter(_patience);

        try
        {
            using var response = await invoker.SendAsync(message, patience.Token);

            // Read to the end, so the connection is free again for the question.
            await response.Content.LoadIntoBufferAsync(WebhookApprovalChannel.MaxAnswerBytes, patience.Token);

            return response.StatusCode is HttpStatusCode.OK
                && UiSignature.Matches(SignatureOf(response), UiSignature.Hello(endpoint.Secret, nonce));
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
        {
            // Also when the gate's deadline is what cancelled: letting that
            // escape would read as "nobody answered", which a rule may allow,
            // though no dashboard was ever found.
            return false;
        }
    }

    private static string? SignatureOf(HttpResponseMessage response) =>
        response.Headers.TryGetValues(WebhookApprovalChannel.SignatureHeader, out var values)
            ? string.Join(',', values)
            : null;

    /// <summary>Turns an answer the dashboard did not sign into a failed request.</summary>
    private sealed class SignedAnswersOnly(byte[] secret, HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            var question = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
            var response = await base.SendAsync(request, cancellationToken);

            // Bounded here too: this reads the body before HttpClient's own limit does.
            await response.Content.LoadIntoBufferAsync(WebhookApprovalChannel.MaxAnswerBytes, cancellationToken);
            var answer = await response.Content.ReadAsByteArrayAsync(cancellationToken);

            if (!UiSignature.Matches(SignatureOf(response), UiSignature.Answer(secret, question, answer)))
            {
                response.Dispose();
                throw new HttpRequestException("The answer was not signed by the dashboard.");
            }

            return response;
        }
    }
}
