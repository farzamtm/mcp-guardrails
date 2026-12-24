using System.Net;
using System.Text;
using System.Text.Json;
using McpGuardrails.Core.Approval;
using McpGuardrails.Core.LocalUi;
using McpGuardrails.Core.Scanners;

namespace McpGuardrails.Core.Tests.LocalUi;

/// <summary>
/// The local UI channel against a fake transport. These tests cover locating the
/// UI, delegating to <see cref="WebhookApprovalChannel"/> and refusing anything
/// that cannot prove it is the dashboard; the rest of the wire protocol is
/// <c>WebhookApprovalChannelTests</c>.
/// </summary>
public sealed class LocalUiApprovalChannelTests
{
    private static readonly UiEndpoint _endpoint = new(
        new Uri("http://127.0.0.1:53817/"),
        Encoding.UTF8.GetBytes("0123456789abcdef"));

    private sealed class FakeHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> respond)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) => respond(request, cancellationToken);
    }

    /// <summary>Signs the challenge and the answer as the real dashboard does.</summary>
    private static FakeHandler Dashboard(
        string decision,
        List<HttpRequestMessage>? sent = null,
        Func<byte[], byte[], string?>? sign = null) => new((request, _) =>
    {
        sent?.Add(request);

        if (request.Method == HttpMethod.Get)
        {
            return Task.FromResult(Hello(request));
        }

        var question = request.Content!.ReadAsByteArrayAsync(CancellationToken.None).GetAwaiter().GetResult();
        using var parsed = JsonDocument.Parse(question);
        var id = parsed.RootElement.GetProperty("request_id").GetString();
        var response = Json($$"""{"request_id": "{{id}}", "call_hash": "sha256:abc", "decision": "{{decision}}"}""");
        var answer = response.Content.ReadAsByteArrayAsync(CancellationToken.None).GetAwaiter().GetResult();
        var signature = sign is null
            ? UiSignature.Answer(_endpoint.Secret, question, answer)
            : sign(question, answer);
        if (signature is not null)
        {
            response.Headers.Add(WebhookApprovalChannel.SignatureHeader, signature);
        }

        return Task.FromResult(response);
    });

    private static HttpResponseMessage Hello(HttpRequestMessage request)
    {
        var nonce = request.Headers.GetValues(UiSignature.NonceHeader).Single();
        var response = new HttpResponseMessage(HttpStatusCode.OK);
        response.Headers.Add(WebhookApprovalChannel.SignatureHeader, UiSignature.Hello(_endpoint.Secret, nonce));
        return response;
    }

    private static LocalUiApprovalChannel Channel(Func<HttpMessageHandler> handler) =>
        new(() => _endpoint, SecretScannerSettings.Default, handler);

    private static ApprovalRequest Request() =>
        new("fs__delete_file", "approve-deletes", "Delete a file?") { Mode = ApprovalMode.LocalUi, CallHash = "sha256:abc" };

    [Fact]
    public async Task NoRendezvousFile_IsUnavailable_WithoutTouchingTheNetwork()
    {
        var asked = false;
        var handler = new FakeHandler((_, _) =>
        {
            asked = true;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        });

        var channel = new LocalUiApprovalChannel(() => null, SecretScannerSettings.Default, () => handler);

        var outcome = await channel.RequestAsync(Request(), CancellationToken.None);

        Assert.Equal(ApprovalOutcome.Unavailable, outcome);
        Assert.False(asked, "a missing UI must never reach the network");
    }

    [Fact]
    public async Task ARunningUi_IsAskedAtItsApprovalsUrl()
    {
        var outcome = await Channel(() => Dashboard("approve")).RequestAsync(Request(), CancellationToken.None);

        Assert.Equal(ApprovalOutcome.Approved, outcome);
    }

    [Fact]
    public async Task TheDashboardIsChallengedFirst_ThenAskedAtItsOwnApprovalsPath()
    {
        List<HttpRequestMessage> sent = [];

        await Channel(() => Dashboard("deny", sent)).RequestAsync(Request(), CancellationToken.None);

        Assert.Equal([_endpoint.HelloUrl, _endpoint.ApprovalsUrl], sent.Select(request => request.RequestUri!));
    }

    [Fact]
    public async Task ADeniedAnswer_IsDeclined()
    {
        var outcome = await Channel(() => Dashboard("deny")).RequestAsync(Request(), CancellationToken.None);

        Assert.Equal(ApprovalOutcome.Declined, outcome);
    }

    // A dashboard that was killed leaves its file behind, and anything can then
    // listen on that port.
    [Theory]
    [InlineData(HttpStatusCode.OK, null)]
    [InlineData(HttpStatusCode.OK, "sha256=00")]
    [InlineData(HttpStatusCode.NotFound, null)]
    public async Task AStrangerOnTheDashboardsPort_IsNeverSentTheQuestion(HttpStatusCode status, string? signature)
    {
        List<HttpMethod> sent = [];
        var channel = Channel(() => new FakeHandler((request, _) =>
        {
            sent.Add(request.Method);
            var response = new HttpResponseMessage(status);
            if (signature is not null)
            {
                response.Headers.Add(WebhookApprovalChannel.SignatureHeader, signature);
            }

            return Task.FromResult(response);
        }));

        var outcome = await channel.RequestAsync(Request(), CancellationToken.None);

        Assert.Equal(ApprovalOutcome.Unavailable, outcome);
        Assert.Equal([HttpMethod.Get], sent);
    }

    [Fact]
    public async Task ARightlySignedChallenge_WithTheWrongStatus_IsNotEnough()
    {
        var channel = Channel(() => new FakeHandler((request, _) =>
        {
            var response = Hello(request);
            response.StatusCode = HttpStatusCode.Accepted;
            return Task.FromResult(response);
        }));

        Assert.Equal(ApprovalOutcome.Unavailable, await channel.RequestAsync(Request(), CancellationToken.None));
    }

    [Fact]
    public async Task AnUnsignedApproval_FromWhoeverAnswersTheQuestion_IsNotAnApproval()
    {
        var outcome = await Channel(() => Dashboard("approve", sign: (_, _) => null))
            .RequestAsync(Request(), CancellationToken.None);

        Assert.Equal(ApprovalOutcome.Failed, outcome);
    }

    [Fact]
    public async Task AnApprovalSignedForAnotherQuestion_IsNotAnApproval()
    {
        var outcome = await Channel(() => Dashboard(
                "approve",
                sign: (_, answer) => UiSignature.Answer(_endpoint.Secret, "another question"u8.ToArray(), answer)))
            .RequestAsync(Request(), CancellationToken.None);

        Assert.Equal(ApprovalOutcome.Failed, outcome);
    }

    [Fact]
    public async Task APortThatRefusesConnections_IsUnavailable()
    {
        var channel = Channel(() => new FakeHandler((_, _) => throw new HttpRequestException("refused")));

        Assert.Equal(ApprovalOutcome.Unavailable, await channel.RequestAsync(Request(), CancellationToken.None));
    }

    // Silence before the dashboard has proved itself must not become "nobody
    // answered", which a rule with on_timeout: allow would let through.
    [Fact]
    public async Task APortThatAcceptsAndSaysNothing_IsUnavailable()
    {
        var silent = new FakeHandler(async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        var channel = new LocalUiApprovalChannel(
            () => _endpoint, SecretScannerSettings.Default, () => silent, TimeSpan.FromMilliseconds(50));

        Assert.Equal(ApprovalOutcome.Unavailable, await channel.RequestAsync(Request(), CancellationToken.None));
    }

    [Fact]
    public void Arguments_AreRequired()
    {
        Assert.Throws<ArgumentNullException>(
            () => new LocalUiApprovalChannel(null!, SecretScannerSettings.Default, () => new FakeHandler((_, _) => throw new UnreachableException())));
        Assert.Throws<ArgumentNullException>(
            () => new LocalUiApprovalChannel(() => _endpoint, null!, () => new FakeHandler((_, _) => throw new UnreachableException())));
        Assert.Throws<ArgumentNullException>(
            () => new LocalUiApprovalChannel(() => _endpoint, SecretScannerSettings.Default, null!));
    }

    private sealed class UnreachableException : Exception;

    private static HttpResponseMessage Json(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
}
