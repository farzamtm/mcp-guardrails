using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using McpGuardrails.Core.Approval;
using McpGuardrails.Core.Budget;
using McpGuardrails.Core.Serialization;
using McpGuardrails.Core.Text;

namespace McpGuardrails.Core.LocalUi;

/// <summary>Where the dashboard reads from and what it trusts.</summary>
/// <param name="AuditPath">The audit log the proxies append to.</param>
/// <param name="BudgetDatabasePath">The daily budget database the proxies charge.</param>
/// <param name="DailyLimits">The policy's daily caps, shown beside the usage; null for none.</param>
/// <param name="ApprovalSecret">The HMAC key proxies sign approval questions with: the one in the rendezvous file.</param>
/// <param name="Token">The per-run token the page presents with every API call.</param>
/// <param name="BudgetStorage">What the budget database is on; has to match the proxies' setting.</param>
public sealed record DashboardOptions(
    string AuditPath,
    string BudgetDatabasePath,
    BudgetLimits? DailyLimits,
    byte[] ApprovalSecret,
    string Token,
    BudgetStorageKind BudgetStorage = BudgetStorageKind.Local);

/// <summary>One HTTP request, with only the parts the dashboard looks at.</summary>
/// <param name="Method">The HTTP method.</param>
/// <param name="Path">The path, without the query.</param>
/// <param name="Host">The <c>Host</c> header, or null.</param>
/// <param name="LocalPort">The port the connection arrived on.</param>
/// <param name="Token">The <c>X-Guardrails-Token</c> header, or null.</param>
/// <param name="Signature">The <c>X-Guardrails-Signature</c> header, or null.</param>
/// <param name="Body">The request body.</param>
/// <param name="Nonce">The <c>X-Guardrails-Nonce</c> header, or null.</param>
public sealed record DashboardRequest(
    string Method,
    string Path,
    string? Host,
    int LocalPort,
    string? Token,
    string? Signature,
    byte[] Body,
    string? Nonce = null);

/// <summary>What to send back.</summary>
public sealed record DashboardResponse(
    int Status,
    string ContentType,
    byte[] Body,
    IReadOnlyDictionary<string, string> Headers);

/// <summary>
/// The local dashboard, as a function from a request to a response.
/// </summary>
/// <remarks>
/// <para>Kept free of any web server so every rule about who may do what is a
/// plain test, and the host that carries it - Kestrel on a loopback port - is a
/// few lines that only move bytes.</para>
///
/// <para>Three different callers reach it, and each is held to something it
/// alone can have. The <b>page</b> has the run's token, which the terminal
/// prints in the URL's fragment, so it is never sent to a server, a log or a
/// <c>Referer</c>: another local user, or a web page poking at the port, cannot
/// read the audit view or answer an approval. A <b>proxy</b> has the HMAC secret
/// from the rendezvous file, signs each question with it, and is given signed
/// answers back. <b>Anyone</b> may fetch the page's own static files, which hold
/// nothing, and have a random challenge signed, which proves this dashboard holds
/// the secret without revealing it.</para>
///
/// <para>The <c>Host</c> check is the third layer: a DNS-rebinding page reaches
/// the port under its own name, and is refused before anything is looked at.</para>
/// </remarks>
public sealed class DashboardApp
{
    /// <summary>The header the page sends its token in.</summary>
    public const string TokenHeader = "X-Guardrails-Token";

    /// <summary>Most arguments of one question put on the page.</summary>
    /// <remarks>
    /// The page builds elements for each, and a call can carry thousands: enough
    /// of them would stall the buttons a person needs.
    /// </remarks>
    internal const int MaxShownArguments = 100;

    // default-src 'none' and then only what the page uses, all from itself: no
    // inline script, so an injected string could not run even if it reached the
    // markup, which it does not (the page writes text with textContent).
    private const string _contentSecurityPolicy =
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; " +
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

    private static readonly IReadOnlyDictionary<string, string> _securityHeaders = new Dictionary<string, string>
    {
        ["Content-Security-Policy"] = _contentSecurityPolicy,
        ["X-Content-Type-Options"] = "nosniff",
        ["X-Frame-Options"] = "DENY",
        ["Referrer-Policy"] = "no-referrer",
        ["Cache-Control"] = "no-store",
    };

    private readonly DashboardOptions _options;
    private readonly TimeProvider _clock;
    private readonly ApprovalInbox _inbox = new();

    public DashboardApp(DashboardOptions options, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrEmpty(options.Token);

        if (options.ApprovalSecret.Length == 0)
        {
            throw new ArgumentException("An empty signing secret authenticates nothing.", nameof(options));
        }

        _options = options;
        _clock = clock ?? TimeProvider.System;
    }

    /// <summary>Answers one request.</summary>
    public async Task<DashboardResponse> HandleAsync(DashboardRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (!HostIsOurs(request))
        {
            return Text(421, "text/plain; charset=utf-8", "Misdirected request.");
        }

        return (request.Method, request.Path) switch
        {
            ("GET", "/") => Text(200, "text/html; charset=utf-8", DashboardAssets.Index),
            ("GET", "/app.js") => Text(200, "text/javascript; charset=utf-8", DashboardAssets.Script),
            ("GET", "/app.css") => Text(200, "text/css; charset=utf-8", DashboardAssets.Style),
            ("GET", "/api/state") => TokenIsRight(request) ? State() : Unauthorized(),
            ("POST", "/api/decisions") => TokenIsRight(request) ? Decide(request) : Unauthorized(),
            ("GET", UiEndpoint.HelloPath) => Hello(request),
            ("POST", UiEndpoint.ApprovalsPath) => await AskAsync(request, cancellationToken),
            _ => Text(404, "text/plain; charset=utf-8", "Not found."),
        };
    }

    private DashboardResponse State()
    {
        var audit = AuditTail.Read(_options.AuditPath);
        var state = new DashboardState
        {
            GeneratedAt = _clock.GetUtcNow(),
            Audit = audit,
            Findings = AuditTail.Count(audit.Rows),
            Budget = BudgetView.Read(_options.BudgetDatabasePath, _options.DailyLimits, _clock, _options.BudgetStorage),
            Approvals = [.. _inbox.Snapshot().Select(ForDisplay)],
        };

        return Respond(200, "application/json", JsonSerializer.SerializeToUtf8Bytes(state, GuardrailsJsonContext.Default.DashboardState));
    }

    // The page's copy only: the inbox keeps what was asked, and the request id is
    // untouched so an answer still finds its question.
    private static WebhookApprovalPayload ForDisplay(WebhookApprovalPayload question) => question with
    {
        Tool = VisibleText.Escape(question.Tool),
        Server = VisibleText.Escape(question.Server),
        Rule = VisibleText.Escape(question.Rule),
        Question = VisibleText.Escape(question.Question),
        Arguments = ForDisplay(question.Arguments),
    };

    // Quoted and escaped as the client's approval dialog shows them, so a value
    // cannot pass itself off as part of the page.
    private static Dictionary<string, string>? ForDisplay(IReadOnlyDictionary<string, string>? arguments)
    {
        if (arguments is null)
        {
            return null;
        }

        var shown = arguments.Take(MaxShownArguments).ToDictionary(
            argument => ApprovalArguments.Quote(argument.Key),
            argument => ApprovalArguments.Quote(argument.Value ?? ""),
            StringComparer.Ordinal);

        if (arguments.Count > MaxShownArguments)
        {
            // Unquoted, so it cannot be mistaken for, or collide with, a real name.
            shown["(more)"] = string.Create(
                CultureInfo.InvariantCulture,
                $"{arguments.Count - MaxShownArguments} more arguments not shown");
        }

        return shown;
    }

    private DashboardResponse Hello(DashboardRequest request)
    {
        // Only the shape a proxy sends, so this signs as little as it can.
        if (request.Nonce is not { Length: UiSignature.NonceLength } nonce || !nonce.All(char.IsAsciiHexDigit))
        {
            return Text(400, "text/plain; charset=utf-8", "Expected a challenge.");
        }

        return Signed(200, "text/plain; charset=utf-8", [], UiSignature.Hello(_options.ApprovalSecret, nonce));
    }

    private DashboardResponse Decide(DashboardRequest request)
    {
        UiDecision? decision;
        try
        {
            decision = JsonSerializer.Deserialize(request.Body, GuardrailsJsonContext.Default.UiDecision);
        }
        catch (JsonException)
        {
            decision = null;
        }

        if (decision is not { RequestId: { } id, Decision: "approve" or "deny" })
        {
            return Text(400, "text/plain; charset=utf-8", "Expected {\"request_id\": ..., \"decision\": \"approve\" | \"deny\"}.");
        }

        return _inbox.Decide(id, decision.Decision == "approve")
            ? Respond(204, "text/plain", [])
            : Text(404, "text/plain; charset=utf-8", "No such question is waiting.");
    }

    /// <summary>The proxy's question: signed, held open, answered when a person decides.</summary>
    private async Task<DashboardResponse> AskAsync(DashboardRequest request, CancellationToken cancellationToken)
    {
        // Verified over the raw bytes before they are parsed, as a receiver of
        // the webhook protocol is told to.
        var expected = "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(_options.ApprovalSecret, request.Body));
        if (!UiSignature.Matches(request.Signature, expected))
        {
            return Unauthorized();
        }

        WebhookApprovalPayload? question;
        try
        {
            question = JsonSerializer.Deserialize(request.Body, GuardrailsJsonContext.Default.WebhookApprovalPayload);
        }
        catch (JsonException)
        {
            question = null;
        }

        if (question is null)
        {
            return Text(400, "text/plain; charset=utf-8", "Not an approval question.");
        }

        bool? approved;
        try
        {
            approved = await _inbox.AskAsync(question, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            // The proxy stopped waiting (or the dashboard is shutting down);
            // nobody is left to read the answer.
            return Text(408, "text/plain; charset=utf-8", "The question was withdrawn.");
        }

        if (approved is not { } answer)
        {
            return Text(409, "text/plain; charset=utf-8", "Too many questions are waiting, or this one already is.");
        }

        var body = JsonSerializer.SerializeToUtf8Bytes(
            new WebhookApprovalAnswer
            {
                RequestId = question.RequestId,
                CallHash = question.CallHash,
                Decision = answer ? "approve" : "deny",
            },
            GuardrailsJsonContext.Default.WebhookApprovalAnswer);

        return Signed(200, "application/json", body, UiSignature.Answer(_options.ApprovalSecret, request.Body, body));
    }

    private static DashboardResponse Signed(int status, string contentType, byte[] body, string signature) =>
        new(status, contentType, body, new Dictionary<string, string>(_securityHeaders)
        {
            [WebhookApprovalChannel.SignatureHeader] = signature,
        });

    /// <summary>
    /// Whether the request names this machine's loopback address and the port it
    /// arrived on, which a DNS-rebinding page cannot: it can only send its own
    /// host name.
    /// </summary>
    private static bool HostIsOurs(DashboardRequest request) =>
        request.Host is { } host
        && Uri.TryCreate("http://" + host, UriKind.Absolute, out var uri)
        && uri.PathAndQuery == "/"
        && string.IsNullOrEmpty(uri.UserInfo)
        && uri.Port == request.LocalPort
        && IPAddress.TryParse(uri.IdnHost, out var address)
        && IPAddress.IsLoopback(address);

    private bool TokenIsRight(DashboardRequest request) => UiSignature.Matches(request.Token, _options.Token);

    private static DashboardResponse Unauthorized() => Text(401, "text/plain; charset=utf-8", "Unauthorized.");

    private static DashboardResponse Text(int status, string contentType, string body) =>
        Respond(status, contentType, Encoding.UTF8.GetBytes(body));

    private static DashboardResponse Respond(int status, string contentType, byte[] body) =>
        new(status, contentType, body, _securityHeaders);
}
