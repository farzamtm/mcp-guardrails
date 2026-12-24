using System.Text.Json;
using System.Threading.Channels;
using McpGuardrails.Core.Approval;
using McpGuardrails.Core.Audit;
using McpGuardrails.Core.Budget;
using McpGuardrails.Core.Packs;
using McpGuardrails.Core.Pins;
using McpGuardrails.Core.Pipeline;
using McpGuardrails.Core.Policy;
using McpGuardrails.Core.Scanners;
using McpGuardrails.Core.Tests.Scanners;
using McpGuardrails.Core.Tests.Upstream;
using McpGuardrails.Core.Upstream;
using McpGuardrails.Core.UpstreamAuth;
using Microsoft.Extensions.Logging.Abstractions;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace McpGuardrails.Core.Tests.Pipeline;

/// <summary>
/// What the forward says when a remote server needs someone to run
/// <c>auth login</c>: before the session (its tools were never listed) and
/// during it (a refresh failed).
/// </summary>
public sealed class UpstreamLoginForwardTests
{
    /// <summary>A transport that works until a tool is called, then throws.</summary>
    private sealed class FailingOnCallTransport(IClientTransport inner, Exception failure) : IClientTransport
    {
        public string Name => inner.Name;

        public async Task<ITransport> ConnectAsync(CancellationToken cancellationToken = default) =>
            new Session(await inner.ConnectAsync(cancellationToken), failure);

        private sealed class Session(ITransport inner, Exception failure) : ITransport
        {
            public string? SessionId => inner.SessionId;

            public ChannelReader<JsonRpcMessage> MessageReader => inner.MessageReader;

            public Task SendMessageAsync(JsonRpcMessage message, CancellationToken cancellationToken = default) =>
                message is JsonRpcRequest { Method: RequestMethods.ToolsCall }
                    ? throw failure
                    : inner.SendMessageAsync(message, cancellationToken);

            public ValueTask DisposeAsync() => inner.DisposeAsync();
        }
    }

    private static McpServerTool Echo() =>
        McpServerTool.Create((string message) => message, new McpServerToolCreateOptions { Name = "echo" });

    private static GuardrailsCallPipeline Pipeline(
        UpstreamRegistry registry, PolicyDocument? policy = null, IAuditSink? sink = null)
    {
        var document = policy ?? PolicyDocument.Empty;
        var metadata = ToolMetadataGate.Build(document.EffectiveScanners.EffectiveInjection, []);

        return new GuardrailsCallPipeline(
            registry,
            sink ?? new NullAuditSink(),
            new ToolCallTelemetry(),
            new PolicyEvaluator(document),
            metadata,
            ToolPinGate.Build(PinSettings.Disabled, [], metadata.Tools),
            new SecretGate(document.EffectiveScanners.EffectiveSecrets),
            new ArgumentGate(document.EffectiveScanners.EffectiveArguments),
            new BudgetGate(new InMemoryBudgetStore()),
            new InjectionGate(document.EffectiveScanners.EffectiveInjection));
    }

    private sealed class NullAuditSink : IAuditSink
    {
        public bool IsFaulted => false;

        public ValueTask WriteAsync(AuditRecord record, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class RecordingSink : IAuditSink
    {
        public List<AuditRecord> Records { get; } = [];

        public bool IsFaulted => false;

        public ValueTask WriteAsync(AuditRecord record, CancellationToken cancellationToken = default)
        {
            Records.Add(record);
            return ValueTask.CompletedTask;
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class DecliningApprover : IApprovalChannel
    {
        public ValueTask<ApprovalOutcome> RequestAsync(ApprovalRequest request, CancellationToken cancellationToken) =>
            ValueTask.FromResult(ApprovalOutcome.Declined);
    }

    private static string Text(CallToolResult result) =>
        string.Concat(result.Content.OfType<TextContentBlock>().Select(block => block.Text));

    private static CallToolRequestParams Call(string name) => new()
    {
        Name = name,
        Arguments = new Dictionary<string, JsonElement> { ["message"] = JsonDocument.Parse("\"hi\"").RootElement.Clone() },
    };

    [Fact]
    public async Task ACallToAServerThatNeedsALogin_SaysWhatToRun()
    {
        await using var server = InMemoryMcpServer.Start("fixture", Echo());
        UpstreamTransportFactory factory = (config, logging) => config.Name == "linear"
            ? throw new UpstreamLoginRequiredException("linear", "has never been logged in")
            : server.TransportFactory(config, logging);

        await using var registry = await UpstreamRegistry.ConnectAsync(
            [new UpstreamServerConfig { Name = "fs", Command = "unused" }, new UpstreamServerConfig { Name = "linear", Command = "unused" }],
            NullLoggerFactory.Instance,
            factory);

        var result = await Pipeline(registry).ForwardAsync(Call("linear__create_issue"));

        Assert.True(result.IsError);
        Assert.Contains("belongs to server 'linear', which is not available", Text(result), StringComparison.Ordinal);
        Assert.Contains("run 'mcp-guardrails auth login linear'", Text(result), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ADeniedCallToAServerThatNeedsALogin_StillSaysWhatToRun()
    {
        // The server is covered by a pack, but with no tools listed its rules
        // cannot match, so the generated catch-all is what refuses the call.
        var policy = PolicyLoader.Parse(PolicyComposer.Compose(
            [new PackAssignment(PackCatalog.BuiltIn.Find("filesystem")!, "linear", "test")], []));
        UpstreamTransportFactory factory = (config, logging) =>
            throw new UpstreamLoginRequiredException("linear", "has never been logged in");
        await using var registry = await UpstreamRegistry.ConnectAsync(
            [new UpstreamServerConfig { Name = "linear", Command = "unused" }],
            NullLoggerFactory.Instance,
            factory);
        var sink = new RecordingSink();

        var result = await Pipeline(registry, policy, sink).InvokeAsync(
            Call("linear__create_issue"),
            new DecliningApprover(),
            _ => throw new InvalidOperationException("A denied call was forwarded."));

        Assert.True(result.IsError);
        Assert.Contains("run 'mcp-guardrails auth login linear'", Text(result), StringComparison.Ordinal);
        Assert.DoesNotContain("add a rule", Text(result), StringComparison.Ordinal);
        var record = Assert.Single(sink.Records);
        Assert.Equal(("deny", PolicyComposer.CatchAllRule), (record.Decision, record.Rule));
    }

    [Theory]
    [InlineData(
        """
        rules:
          - name: never
            match: { tool: linear__create_issue }
            decision: deny
        """,
        false,
        "policy rule 'never'")]
    [InlineData(
        """
        scanners:
          secrets: { arguments: block }
        rules:
          - name: allow-linear
            match: { tool: "linear__*" }
            decision: allow
        """,
        true,
        "scanner 'secrets")]
    [InlineData(
        """
        rules:
          - name: ask
            decision: require_approval
        """,
        false,
        "approval for rule 'ask'")]
    public async Task ARefusalThatIsNotTheCatchAllDeny_KeepsItsOwnWords(string yaml, bool withSecret, string expected)
    {
        UpstreamTransportFactory factory = (config, logging) =>
            throw new UpstreamLoginRequiredException("linear", "has never been logged in");
        await using var registry = await UpstreamRegistry.ConnectAsync(
            [new UpstreamServerConfig { Name = "linear", Command = "unused" }],
            NullLoggerFactory.Instance,
            factory);
        var call = Call("linear__create_issue");
        call.Arguments!["message"] = JsonDocument.Parse(
            $"\"{(withSecret ? SecretSamples.AwsAccessKey : "hi")}\"").RootElement.Clone();

        var result = await Pipeline(registry, PolicyLoader.Parse(yaml)).InvokeAsync(
            call,
            new DecliningApprover(),
            _ => throw new InvalidOperationException("A refused call was forwarded."));

        Assert.True(result.IsError);
        Assert.Contains(expected, Text(result), StringComparison.Ordinal);
        Assert.DoesNotContain("auth login", Text(result), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ALoginLostMidSession_IsAToolError_NotAProtocolError()
    {
        await using var server = InMemoryMcpServer.Start("fixture", Echo());
        // How a refresh that failed reaches the forward: the SDK's OAuth handler
        // asked for a person, and the serving callback refused.
        var lost = new HttpRequestException("send failed", new UpstreamLoginRequiredException("linear", "needs a new login"));
        UpstreamTransportFactory factory = (config, logging) => new FailingOnCallTransport(server.TransportFactory(config, logging), lost);

        await using var registry = await UpstreamRegistry.ConnectAsync(
            [new UpstreamServerConfig { Name = "linear", Command = "unused" }],
            NullLoggerFactory.Instance,
            factory);

        var result = await Pipeline(registry).ForwardAsync(Call("linear__echo"));

        Assert.True(result.IsError);
        Assert.Contains("Refused 'linear__echo'", Text(result), StringComparison.Ordinal);
        Assert.Contains("auth login linear", Text(result), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnyOtherFailureMidCall_StillPropagates()
    {
        await using var server = InMemoryMcpServer.Start("fixture", Echo());
        UpstreamTransportFactory factory = (config, logging) =>
            new FailingOnCallTransport(server.TransportFactory(config, logging), new HttpRequestException("connection reset"));

        await using var registry = await UpstreamRegistry.ConnectAsync(
            [new UpstreamServerConfig { Name = "linear", Command = "unused" }],
            NullLoggerFactory.Instance,
            factory);

        var thrown = await Assert.ThrowsAnyAsync<Exception>(() => Pipeline(registry).ForwardAsync(Call("linear__echo")).AsTask());

        Assert.Null(UpstreamNeedsOperatorException.Find(thrown));
    }
}
