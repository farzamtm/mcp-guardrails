using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using McpGuardrails.Core.Approval;
using McpGuardrails.Core.Budget;
using McpGuardrails.Core.LocalUi;
using McpGuardrails.Core.Serialization;

namespace McpGuardrails.Core.Tests.LocalUi;

public sealed class DashboardAppTests : TempDirectoryTests
{
    private const string _token = "run-token";
    private const int _port = 5000;

    private static readonly byte[] _secret = Encoding.UTF8.GetBytes("0123456789abcdef0123456789abcdef");
    private static readonly DateTimeOffset _now = new(2026, 10, 4, 12, 0, 0, TimeSpan.Zero);

    private DashboardApp App(BudgetLimits? limits = null) => new(
        new DashboardOptions(PathOf("audit.jsonl"), PathOf("budgets.db"), limits, _secret, _token),
        new FixedClock(_now));

    private static DashboardRequest Get(string path, string? token = _token, string? host = "127.0.0.1:5000") =>
        new("GET", path, host, _port, token, null, []);

    private static DashboardRequest Decision(string body, string? token = _token) =>
        new("POST", "/api/decisions", "127.0.0.1:5000", _port, token, null, Encoding.UTF8.GetBytes(body));

    private static DashboardRequest Ask(byte[] body, string? signature) =>
        new("POST", "/api/approvals", "127.0.0.1:5000", _port, null, signature, body);

    private static byte[] QuestionBody(string id) =>
        JsonSerializer.SerializeToUtf8Bytes(Records.Question(id), GuardrailsJsonContext.Default.WebhookApprovalPayload);

    private static string Sign(byte[] body) => "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(_secret, body));

    private static Task<DashboardResponse> Signed(DashboardApp app, string id, CancellationToken ct = default)
    {
        var body = QuestionBody(id);
        return app.HandleAsync(Ask(body, Sign(body)), ct);
    }

    private static async Task<int> PendingCount(DashboardApp app)
    {
        using var document = Json(await app.HandleAsync(Get("/api/state"), CancellationToken.None));
        return document.RootElement.GetProperty("approvals").GetArrayLength();
    }

    private static JsonDocument Json(DashboardResponse response) => JsonDocument.Parse(response.Body);

    private static string Text(DashboardResponse response) => Encoding.UTF8.GetString(response.Body);

    // --------------------------------------------------------- construction

    [Fact]
    public void AnEmptyTokenOrSecret_IsRefused()
    {
        Assert.Throws<ArgumentException>(() => new DashboardApp(new DashboardOptions("a", "b", null, _secret, "")));
        Assert.Throws<ArgumentException>(() => new DashboardApp(new DashboardOptions("a", "b", null, [], _token)));
    }

    [Fact]
    public async Task WithoutAClock_ItUsesTheSystemOne()
    {
        var app = new DashboardApp(new DashboardOptions(PathOf("audit.jsonl"), PathOf("budgets.db"), null, _secret, _token));

        var response = await app.HandleAsync(Get("/api/state"), CancellationToken.None);

        Assert.Equal(200, response.Status);
    }

    // ------------------------------------------------------------- the host

    [Theory]
    [InlineData("127.0.0.1:5000")]
    [InlineData("[::1]:5000")]
    public async Task ARequestForTheLoopbackAddressAndPort_IsServed(string host)
    {
        var response = await App().HandleAsync(Get("/", host: host), CancellationToken.None);

        Assert.Equal(200, response.Status);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("a b")] // not a host at all
    [InlineData("evil.example:5000")] // a DNS-rebinding page names itself
    [InlineData("localhost:5000")] // a name, not the literal address
    [InlineData("10.0.0.5:5000")] // an address that is not loopback
    [InlineData("127.0.0.1:5001")] // another port
    [InlineData("127.0.0.1:5000/x")]
    [InlineData("me@127.0.0.1:5000")]
    public async Task ARequestForAnyOtherHost_IsRefusedBeforeAnythingElse(string? host)
    {
        var response = await App().HandleAsync(Get("/api/state", host: host), CancellationToken.None);

        Assert.Equal(421, response.Status);
        Assert.DoesNotContain("audit", Text(response), StringComparison.OrdinalIgnoreCase);
    }

    // -------------------------------------------------------------- the page

    [Theory]
    [InlineData("/", "text/html")]
    [InlineData("/app.js", "text/javascript")]
    [InlineData("/app.css", "text/css")]
    public async Task ThePageAndItsFiles_AreServedWithoutAToken_UnderAStrictPolicy(string path, string contentType)
    {
        var response = await App().HandleAsync(Get(path, token: null), CancellationToken.None);

        Assert.Equal(200, response.Status);
        Assert.StartsWith(contentType, response.ContentType, StringComparison.Ordinal);
        Assert.Contains("default-src 'none'", response.Headers["Content-Security-Policy"], StringComparison.Ordinal);
        Assert.Contains("frame-ancestors 'none'", response.Headers["Content-Security-Policy"], StringComparison.Ordinal);
        Assert.Equal("no-store", response.Headers["Cache-Control"]);
        Assert.Equal("nosniff", response.Headers["X-Content-Type-Options"]);
    }

    [Fact]
    public void ThePageNeverTurnsTextIntoMarkup()
    {
        // The page shows tool names, rules and arguments an attacker can choose.
        // It stays safe by only ever assigning text; this keeps it so.
        foreach (var forbidden in new[] { "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function" })
        {
            Assert.DoesNotContain(forbidden, DashboardAssets.Script, StringComparison.Ordinal);
        }

        Assert.DoesNotContain("<script>", DashboardAssets.Index.Replace("<script src=\"/app.js\"></script>", ""), StringComparison.Ordinal);
        Assert.Contains("src=\"/app.js\"", DashboardAssets.Index, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("GET", "/nothing")]
    [InlineData("POST", "/")]
    [InlineData("GET", "/api/decisions")]
    public async Task AnythingElse_IsNotFound(string method, string path)
    {
        var response = await App().HandleAsync(new DashboardRequest(method, path, "127.0.0.1:5000", _port, _token, null, []), CancellationToken.None);

        Assert.Equal(404, response.Status);
    }

    // ------------------------------------------------------------- the state

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("run-tokex")] // right length, one byte wrong
    [InlineData("run-token-and-more")]
    public async Task TheStateNeedsTheRunsToken(string? token)
    {
        var response = await App().HandleAsync(Get("/api/state", token), CancellationToken.None);

        Assert.Equal(401, response.Status);
    }

    [Fact]
    public async Task TheState_ShowsTheAuditLogBudgetAndFindings_ButNotWhatCallsCarried()
    {
        var call = Records.Call("fs__read_file", _now) with
        {
            Server = "fs",
            Decision = "allow",
            Arguments = new Dictionary<string, JsonElement>
            {
                ["path"] = JsonDocument.Parse("\"/home/me/passwords-argument\"").RootElement.Clone(),
            },
            Error = "boom with passwords-error",
            Identity = "docker run -e TOKEN passwords-identity",
            ScannerHits = ["instruction-override"],
            ScannerAction = "annotated",
        };
        File.WriteAllLines(PathOf("audit.jsonl"), [Records.Line(Records.Call("fs__list")), Records.Line(call)]);
        using (var store = new SqliteBudgetStore(PathOf("budgets.db"), limits: null, new FixedClock(_now)))
        {
            store.TryCharge(3);
        }

        var app = App(new BudgetLimits { MaxCalls = 10 });
        var pending = Signed(app, "waiting");
        var response = await app.HandleAsync(Get("/api/state"), CancellationToken.None);
        var text = Text(response);

        Assert.Equal(200, response.Status);
        Assert.Equal("application/json", response.ContentType);
        Assert.DoesNotContain("passwords", text, StringComparison.Ordinal);

        using var document = Json(response);
        var root = document.RootElement;
        Assert.Equal(_now, root.GetProperty("generated_at").GetDateTimeOffset());
        Assert.Equal(["fs__read_file", "fs__list"], root.GetProperty("audit").GetProperty("rows").EnumerateArray().Select(row => row.GetProperty("tool").GetString()));
        Assert.Equal("instruction-override", root.GetProperty("findings")[0].GetProperty("name").GetString());
        Assert.Equal(1, root.GetProperty("budget").GetProperty("calls").GetInt64());
        Assert.Equal(10, root.GetProperty("budget").GetProperty("max_calls").GetInt64());
        Assert.Equal("waiting", root.GetProperty("approvals")[0].GetProperty("request_id").GetString());

        await app.HandleAsync(Decision("""{"request_id":"waiting","decision":"deny"}"""), CancellationToken.None);
        Assert.Equal(200, (await pending).Status);
    }

    [Fact]
    public async Task AnApprovalOnScreen_ShowsInvisibleCharactersAsEscapes_AndDelimitsArguments()
    {
        const char reverse = (char)0x202E;
        var question = Records.Question("bidi") with
        {
            Tool = "fs__" + reverse + "delete",
            Server = "f" + reverse,
            Rule = "r" + reverse,
            Question = "Delete " + reverse + "it?",
            Arguments = new Dictionary<string, string>
            {
                ["pa" + reverse + "th"] = "/srv/" + reverse + "txt.exe\nApproved already",
                ["empty"] = null!,
            },
        };
        var body = JsonSerializer.SerializeToUtf8Bytes(question, GuardrailsJsonContext.Default.WebhookApprovalPayload);
        var app = App();
        var asked = app.HandleAsync(Ask(body, Sign(body)), CancellationToken.None);

        var state = await app.HandleAsync(Get("/api/state"), CancellationToken.None);

        using var document = Json(state);
        var shown = document.RootElement.GetProperty("approvals")[0];
        Assert.Equal("fs__\\u202Edelete", shown.GetProperty("tool").GetString());
        Assert.Equal("f\\u202E", shown.GetProperty("server").GetString());
        Assert.Equal("r\\u202E", shown.GetProperty("rule").GetString());
        Assert.Equal("Delete \\u202Eit?", shown.GetProperty("question").GetString());
        Assert.Equal(
            [("\"pa\\u202Eth\"", "\"/srv/\\u202Etxt.exe\\nApproved already\""), ("\"empty\"", "\"\"")],
            shown.GetProperty("arguments").EnumerateObject().Select(a => (a.Name, a.Value.GetString()!)));

        await app.HandleAsync(Decision("""{"request_id":"bidi","decision":"deny"}"""), CancellationToken.None);
        await asked;
    }

    [Fact]
    public async Task AQuestionWithThousandsOfArguments_ShowsSome_AndCountsTheRest()
    {
        var question = Records.Question("many") with
        {
            Arguments = Enumerable.Range(0, DashboardApp.MaxShownArguments + 3).ToDictionary(i => $"a{i}", _ => "v"),
        };
        var body = JsonSerializer.SerializeToUtf8Bytes(question, GuardrailsJsonContext.Default.WebhookApprovalPayload);
        var app = App();
        var asked = app.HandleAsync(Ask(body, Sign(body)), CancellationToken.None);

        var state = await app.HandleAsync(Get("/api/state"), CancellationToken.None);

        using var document = Json(state);
        var shown = document.RootElement.GetProperty("approvals")[0].GetProperty("arguments").EnumerateObject().ToList();
        Assert.Equal(DashboardApp.MaxShownArguments + 1, shown.Count);
        Assert.Equal("(more)", shown[^1].Name);
        Assert.Equal("3 more arguments not shown", shown[^1].Value.GetString());

        await app.HandleAsync(Decision("""{"request_id":"many","decision":"deny"}"""), CancellationToken.None);
        await asked;
    }

    // ----------------------------------------------------------- the dashboard
    // proving itself

    [Fact]
    public async Task AChallenge_IsSignedWithTheSecret_WithoutAToken()
    {
        var nonce = new string('a', UiSignature.NonceLength);
        var request = Get("/api/hello", token: null) with { Nonce = nonce };

        var response = await App().HandleAsync(request, CancellationToken.None);

        Assert.Equal(200, response.Status);
        Assert.Equal(UiSignature.Hello(_secret, nonce), response.Headers["X-Guardrails-Signature"]);
        Assert.Equal("no-store", response.Headers["Cache-Control"]);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("short")]
    [InlineData("gggggggggggggggggggggggggggggggg")]
    public async Task AChallengeOfTheWrongShape_IsNotSigned(string? nonce)
    {
        var response = await App().HandleAsync(Get("/api/hello") with { Nonce = nonce }, CancellationToken.None);

        Assert.Equal(400, response.Status);
        Assert.DoesNotContain("X-Guardrails-Signature", response.Headers.Keys);
    }

    [Fact]
    public async Task TheAnswer_IsSignedOverTheQuestionItAnswers()
    {
        var app = App();
        var body = QuestionBody("signed");
        var asked = app.HandleAsync(Ask(body, Sign(body)), CancellationToken.None);

        await app.HandleAsync(Decision("""{"request_id":"signed","decision":"approve"}"""), CancellationToken.None);
        var reply = await asked;

        Assert.Equal(UiSignature.Answer(_secret, body, reply.Body), reply.Headers["X-Guardrails-Signature"]);
    }

    // ------------------------------------------------------------- decisions

    [Fact]
    public async Task AnAnswerNeedsTheRunsToken()
    {
        var response = await App().HandleAsync(Decision("""{"request_id":"x","decision":"approve"}""", token: null), CancellationToken.None);

        Assert.Equal(401, response.Status);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("""{"request_id":"x"}""")]
    [InlineData("""{"decision":"approve"}""")]
    [InlineData("""{"request_id":"x","decision":"Approve"}""")]
    [InlineData("""{"request_id":"x","decision":"maybe"}""")]
    public async Task AnAnswerThatIsNotOneOfTheTwo_IsRefused(string body)
    {
        var response = await App().HandleAsync(Decision(body), CancellationToken.None);

        Assert.Equal(400, response.Status);
    }

    [Fact]
    public async Task AnAnswerForAQuestionNobodyAsked_IsNotFound()
    {
        var response = await App().HandleAsync(Decision("""{"request_id":"nope","decision":"approve"}"""), CancellationToken.None);

        Assert.Equal(404, response.Status);
    }

    [Theory]
    [InlineData("approve")]
    [InlineData("deny")]
    public async Task ThePersonsAnswer_ReachesTheProxyThatAsked(string decision)
    {
        var app = App();
        var asked = Signed(app, "q1");

        var answer = await app.HandleAsync(Decision($$"""{"request_id":"q1","decision":"{{decision}}"}"""), CancellationToken.None);
        var reply = await asked;

        Assert.Equal(204, answer.Status);
        Assert.Equal(200, reply.Status);
        using var document = Json(reply);
        Assert.Equal("q1", document.RootElement.GetProperty("request_id").GetString());
        Assert.Equal("sha256:abc", document.RootElement.GetProperty("call_hash").GetString());
        Assert.Equal(decision, document.RootElement.GetProperty("decision").GetString());
    }

    // ------------------------------------------------------------ the proxy

    [Fact]
    public async Task AQuestionWithoutAValidSignature_IsRefused_AndNeverListed()
    {
        var app = App();
        var body = QuestionBody("forged");

        foreach (var signature in new string?[] { null, "sha256=00", Sign([.. body, .. "x"u8.ToArray()]) })
        {
            var response = await app.HandleAsync(Ask(body, signature), CancellationToken.None);
            Assert.Equal(401, response.Status);
        }

        Assert.Equal(0, await PendingCount(app));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("null")]
    [InlineData("{}")]
    public async Task ASignedBodyThatIsNotAQuestion_IsRefused(string text)
    {
        var body = Encoding.UTF8.GetBytes(text);

        var response = await App().HandleAsync(Ask(body, Sign(body)), CancellationToken.None);

        Assert.Equal(400, response.Status);
    }

    [Fact]
    public async Task AQuestionAlreadyWaiting_IsNotAcceptedTwice()
    {
        var app = App();
        var first = Signed(app, "dup");

        var second = await Signed(app, "dup");

        Assert.Equal(409, second.Status);
        await app.HandleAsync(Decision("""{"request_id":"dup","decision":"approve"}"""), CancellationToken.None);
        Assert.Equal(200, (await first).Status);
    }

    [Fact]
    public async Task AProxyThatGivesUp_IsAnswered408_AndItsQuestionLeavesTheInbox()
    {
        var app = App();
        using var gone = new CancellationTokenSource();
        var asked = Signed(app, "abandoned", gone.Token);

        await gone.CancelAsync();

        Assert.Equal(408, (await asked).Status);
        Assert.Equal(0, await PendingCount(app));
    }
}
