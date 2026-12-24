using System.Text.Json;
using McpGuardrails.Core.Approval;
using McpGuardrails.Core.Intent;
using McpGuardrails.Core.Pipeline;
using McpGuardrails.Core.Policy;
using McpGuardrails.Core.Tests.Scanners;

namespace McpGuardrails.Core.Tests.Intent;

public sealed class IntentGateTests
{
    private const string _task = "Draft a reply to issue 42 in demo/shop.";

    // The deadline is generous unless a test is about it: a loaded CI runner can
    // take well over 100 ms to start the judge's thread, and then a test of
    // something else reads "timeout".
    private static IntentPolicy Policy(
        string mode = "shadow", string tools = "[\"gh__*\"]", string extra = "", int timeoutMs = 10_000) =>
        PolicyLoader.Parse($"""
            intent:
              mode: {mode}
              tools: {tools}
              provider: fake
              model: fake-v1
              timeout_ms: {timeoutMs}
              approval:
                mode: in_band
            {extra}
            """).EffectiveIntent;

    private static ToolCallFacts Facts(string tool = "gh__comment", string body = "Fixed.")
    {
        using var document = JsonDocument.Parse($$"""{"issue":42,"body":"{{body}}"}""");

        return new ToolCallFacts(
            tool,
            document.RootElement.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.Clone()));
    }

    private static ValueTask<IntentOutcome> Run(
        IntentGate gate, Decision? decision = null, ToolCallFacts? facts = null, bool resolved = true,
        CancellationToken token = default) =>
        gate.ApplyAsync(decision ?? Decision.DefaultAllow, facts ?? Facts(), resolved, token);

    // ------------------------------------------------------------ what is looked at

    [Fact]
    public void APolicyThatIsOff_CannotBuildAGate() =>
        Assert.Throws<ArgumentException>(() => new IntentGate(
            IntentPolicy.Off, null, new ScriptedJudge(IntentAssessment.Matched()), false));

    [Fact]
    public void TheConstructor_RejectsNulls()
    {
        var judge = new ScriptedJudge(IntentAssessment.Matched());

        Assert.Throws<ArgumentNullException>(() => new IntentGate(null!, null, judge, false));
        Assert.Throws<ArgumentNullException>(() => new IntentGate(Policy(), null, null!, false));
    }

    [Fact]
    public async Task ApplyRejectsNulls()
    {
        var gate = new IntentGate(Policy(), null, new ScriptedJudge(IntentAssessment.Matched()), false);

        await Assert.ThrowsAsync<ArgumentNullException>(async () => await gate.ApplyAsync(null!, Facts(), true, default));
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await gate.ApplyAsync(Decision.DefaultAllow, null!, true, default));
    }

    public static TheoryData<string> SkippedDecisions => new() { "deny", "require_approval" };

    [Theory]
    [MemberData(nameof(SkippedDecisions))]
    public async Task ACallAlreadyDeniedOrAwaitingApproval_IsNotLookedAt_AndKeepsItsReasonAndRoute(string verdict)
    {
        var judge = new ScriptedJudge(IntentAssessment.Mismatched("action_changed"));
        var gate = new IntentGate(Policy("enforce"), IntentContext.Create(_task), judge, false);
        var original = new Decision(
            verdict == "deny" ? Verdict.Deny : Verdict.RequireApproval, "because", "rule-1")
        {
            Approval = new ApprovalSettings { Mode = ApprovalMode.Webhook },
        };

        var outcome = await Run(gate, original);

        Assert.Same(original, outcome.Decision);
        Assert.Null(outcome.Audit);
        Assert.Empty(judge.Requests);
    }

    [Fact]
    public async Task AnUnresolvedTool_IsNotLookedAt()
    {
        var judge = new ScriptedJudge(IntentAssessment.Matched());
        var gate = new IntentGate(Policy(), IntentContext.Create(_task), judge, false);

        var outcome = await Run(gate, resolved: false);

        Assert.Null(outcome.Audit);
        Assert.Empty(judge.Requests);
    }

    [Fact]
    public async Task AToolThePolicyDidNotSelect_IsNotLookedAt()
    {
        var judge = new ScriptedJudge(IntentAssessment.Matched());
        var gate = new IntentGate(Policy(), IntentContext.Create(_task), judge, false);

        var outcome = await Run(gate, facts: Facts("fs__read"));

        Assert.Null(outcome.Audit);
        Assert.Empty(judge.Requests);
    }

    // ------------------------------------------------------------- the decision table

    [Fact]
    public async Task AMatch_KeepsTheAllow_InBothModes()
    {
        foreach (var mode in new[] { "shadow", "enforce" })
        {
            var gate = new IntentGate(
                Policy(mode), IntentContext.Create(_task), new ScriptedJudge(IntentAssessment.Matched("rev-7", "v1")), false);

            var outcome = await Run(gate);

            Assert.Same(Decision.DefaultAllow, outcome.Decision);
            Assert.Equal(mode, outcome.Audit!.Mode);
            Assert.Equal("match", outcome.Audit.Status);
            Assert.Equal("supported", outcome.Audit.Reason);
            Assert.Equal("rev-7", outcome.Audit.Model);
            Assert.Equal("v1", outcome.Audit.PromptVersion);
            Assert.False(outcome.Audit.ApprovalAdded);
            Assert.True(outcome.Audit.ElapsedMs >= 0);
        }
    }

    [Theory]
    [InlineData("mismatch", "action_changed")]
    [InlineData("mismatch", "target_changed")]
    [InlineData("uncertain", "insufficient_evidence")]
    public async Task InShadow_ADisagreementIsRecorded_AndNothingChanges(string status, string reason)
    {
        var answer = status == "uncertain" ? IntentAssessment.Unsure() : IntentAssessment.Mismatched(reason);
        var gate = new IntentGate(Policy(), IntentContext.Create(_task), new ScriptedJudge(answer), false);

        var outcome = await Run(gate);

        Assert.Same(Decision.DefaultAllow, outcome.Decision);
        Assert.Equal(status, outcome.Audit!.Status);
        Assert.Equal(reason, outcome.Audit.Reason);
        Assert.False(outcome.Audit.ApprovalAdded);
        Assert.Equal("fake-v1", outcome.Audit.Model);
    }

    [Theory]
    [InlineData("mismatch", "action_changed")]
    [InlineData("uncertain", "insufficient_evidence")]
    public async Task InEnforce_ADisagreementBecomesAnApprovalRequest(string status, string reason)
    {
        var answer = status == "uncertain" ? IntentAssessment.Unsure() : IntentAssessment.Mismatched(reason);
        var gate = new IntentGate(Policy("enforce"), IntentContext.Create(_task), new ScriptedJudge(answer), false);

        var outcome = await Run(gate);

        Assert.Equal(Verdict.RequireApproval, outcome.Decision.Verdict);
        Assert.Equal(DecisionSource.Intent, outcome.Decision.Source);
        Assert.Equal(IntentGate.RuleName, outcome.Decision.RuleName);
        Assert.Contains($"{status}/{reason}", outcome.Decision.Reason);
        Assert.True(outcome.Audit!.ApprovalAdded);
        Assert.Equal(ApprovalMode.InBand, outcome.Decision.Approval!.EffectiveMode);
        Assert.Contains("'gh__comment'", outcome.Decision.Approval.Prompt);
    }

    private static IntentPolicy OutOfBandPolicy() => PolicyLoader.Parse("""
        intent:
          mode: enforce
          tools: ["*"]
          provider: fake
          model: m
          approval: { mode: local_ui }
        """).EffectiveIntent;

    [Fact]
    public async Task AnInBandQuestion_DoesNotCarryTheTask()
    {
        var gate = new IntentGate(
            Policy("enforce"), IntentContext.Create(_task), new ScriptedJudge(IntentAssessment.Unsure()), false);

        var decision = (await Run(gate)).Decision;

        Assert.Contains("not shown in an in-band question", decision.ApprovalNote);
        Assert.DoesNotContain("Draft a reply", decision.ApprovalNote);
        Assert.DoesNotContain("Draft a reply", decision.Approval!.Prompt);
    }

    [Fact]
    public async Task TheReviewer_SeesAnExcerptOfTheTask_ButTheReasonForTheAgentDoesNot()
    {
        var gate = new IntentGate(
            OutOfBandPolicy(), IntentContext.Create(_task), new ScriptedJudge(IntentAssessment.Unsure()), false);

        var decision = (await Run(gate)).Decision;

        Assert.Contains("Draft a reply to issue 42", decision.ApprovalNote);
        Assert.DoesNotContain("Draft a reply", decision.Reason);
        Assert.DoesNotContain("Draft a reply", decision.ToModelMessage());
    }

    [Fact]
    public async Task AnEscalation_KeepsTheRuleThatAllowedTheCall_AndExtendsTheTrail()
    {
        var gate = new IntentGate(
            Policy("enforce"), IntentContext.Create(_task), new ScriptedJudge(IntentAssessment.Unsure()), false);
        var allowed = new Decision(Verdict.Allow, "ok", "allow-comments", ["rule 'allow-comments' -> allow"]);

        var decision = (await Run(gate, allowed)).Decision;

        Assert.Equal("allow-comments", decision.RuleName);
        Assert.Equal(2, decision.Trail!.Count);
        Assert.Contains("intent: uncertain/insufficient_evidence -> require_approval", decision.Trail[1]);
    }

    [Fact]
    public async Task ARulesOwnPrompt_IsKept()
    {
        var policy = PolicyLoader.Parse("""
            intent:
              mode: enforce
              tools: ["*"]
              provider: fake
              model: m
              approval:
                prompt: Did you ask for this?
            """).EffectiveIntent;
        var gate = new IntentGate(policy, IntentContext.Create(_task), new ScriptedJudge(IntentAssessment.Unsure()), false);

        Assert.Equal("Did you ask for this?", (await Run(gate)).Decision.Approval!.Prompt);
    }

    // ---------------------------------------------------------------- missing / unsafe

    [Fact]
    public async Task WithoutATrustedInstruction_NothingIsSent_AndEnforcementAsksAHuman()
    {
        var judge = new ScriptedJudge(IntentAssessment.Matched());

        var shadow = await Run(new IntentGate(Policy(), null, judge, false));
        var enforce = await Run(new IntentGate(Policy("enforce"), null, judge, false));

        Assert.Empty(judge.Requests);
        Assert.Equal("missing_context", shadow.Audit!.Status);
        Assert.Equal("no_trusted_instruction", shadow.Audit.Reason);
        Assert.Null(shadow.Audit.PromptVersion);
        Assert.Same(Decision.DefaultAllow, shadow.Decision);
        Assert.Equal(Verdict.RequireApproval, enforce.Decision.Verdict);
        Assert.Contains("No task instruction", enforce.Decision.ApprovalNote);
    }

    [Fact]
    public async Task ASecretInTheInstruction_SkipsInference_AndNeverReachesAnything()
    {
        var judge = new ScriptedJudge(IntentAssessment.Matched());
        var gate = new IntentGate(
            OutOfBandPolicy(), IntentContext.Create("Use key " + SecretSamples.AwsAccessKey), judge, false);

        var outcome = await Run(gate);

        Assert.Empty(judge.Requests);
        Assert.Equal("unsafe_input", outcome.Audit!.Status);
        Assert.Equal("secret_detected", outcome.Audit.Reason);
        Assert.Equal(Verdict.RequireApproval, outcome.Decision.Verdict);
        Assert.DoesNotContain(SecretSamples.AwsAccessKey, outcome.Decision.ApprovalNote);
        Assert.DoesNotContain(SecretSamples.AwsAccessKey, outcome.Audit.Reason);
    }

    [Fact]
    public async Task ASecretInTheArguments_SkipsInference()
    {
        var judge = new ScriptedJudge(IntentAssessment.Matched());
        var gate = new IntentGate(Policy(), IntentContext.Create(_task), judge, false);

        var outcome = await Run(gate, facts: Facts(body: SecretSamples.AwsAccessKey));

        Assert.Empty(judge.Requests);
        Assert.Equal("unsafe_input", outcome.Audit!.Status);
    }

    [Fact]
    public async Task ASecretInANestedArgument_IsFound_UnderItsPropertyName()
    {
        var judge = new ScriptedJudge(IntentAssessment.Matched());
        var gate = new IntentGate(Policy(), IntentContext.Create(_task), judge, false);
        using var document = JsonDocument.Parse("""{"outer":{"password":"hunter2hunter2"}}""");

        var outcome = await Run(gate, facts: new ToolCallFacts(
            "gh__comment",
            document.RootElement.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.Clone())));

        Assert.Empty(judge.Requests);
        Assert.Equal("unsafe_input", outcome.Audit!.Status);
    }

    [Fact]
    public async Task APiiValue_CountsAsASecret_OnlyWhenTheScannerIsConfiguredToTreatItSo()
    {
        var judge = new ScriptedJudge(IntentAssessment.Matched());
        var facts = Facts(body: "mail bob@example.com");

        var off = await Run(new IntentGate(Policy(), IntentContext.Create(_task), judge, includePii: false), facts: facts);
        var on = await Run(new IntentGate(Policy(), IntentContext.Create(_task), judge, includePii: true), facts: facts);

        Assert.Equal("match", off.Audit!.Status);
        Assert.Equal("unsafe_input", on.Audit!.Status);
        Assert.Single(judge.Requests);
    }

    [Fact]
    public async Task ARequestThatWouldNotFit_IsNotSent_NorTruncated()
    {
        var judge = new ScriptedJudge(IntentAssessment.Matched());
        var gate = new IntentGate(Policy(), IntentContext.Create(_task), judge, false);

        var outcome = await Run(gate, facts: Facts(body: new string('a', IntentRequest.MaxBytes)));

        Assert.Empty(judge.Requests);
        Assert.Equal("unsafe_input", outcome.Audit!.Status);
        Assert.Equal("request_too_large", outcome.Audit.Reason);
    }

    [Theory]
    [InlineData("""{"outer":{"AKIAQQQQQQQQQQQQQQQQ":1}}""")]
    [InlineData("""{"card":4111111111111111}""")]
    [InlineData("""{"cards":[1,4111111111111111]}""")]
    [InlineData("""{"password":123456789}""")]
    [InlineData("""{"password":{"value":"hunter2hunter2"}}""")]
    [InlineData("""{"api_key":[{"deeper":{"value":12345}}]}""")]
    public async Task ASecretInAKeyOrANumber_SkipsInference(string json)
    {
        var judge = new ScriptedJudge(IntentAssessment.Matched());
        var gate = new IntentGate(Policy(), IntentContext.Create(_task), judge, includePii: true);

        var outcome = await Run(gate, facts: Arguments(json));

        Assert.Empty(judge.Requests);
        Assert.Equal("secret_detected", outcome.Audit!.Reason);
    }

    [Fact]
    public async Task OrdinaryKeysNumbersAndLiterals_AreNotSecrets()
    {
        var judge = new ScriptedJudge(IntentAssessment.Matched());
        var gate = new IntentGate(Policy(), IntentContext.Create(_task), judge, includePii: true);

        var outcome = await Run(gate, facts: Arguments("""{"a":{"issue":42},"b":[true,null,"x"]}"""));

        Assert.Equal("match", outcome.Audit!.Status);
    }

    [Fact]
    public async Task AnOversizedCall_IsRefusedForItsSize_WithoutBeingScanned()
    {
        var judge = new ScriptedJudge(IntentAssessment.Matched());
        var gate = new IntentGate(Policy(), IntentContext.Create(_task), judge, false);

        // Scanning would report the secret; not scanning reports the size.
        var outcome = await Run(gate, facts: Facts(
            body: SecretSamples.AwsAccessKey + " " + new string('a', IntentRequest.MaxBytes)));

        Assert.Equal("request_too_large", outcome.Audit!.Reason);
    }

    [Fact]
    public async Task AJudgeThatBlocksBeforeReturning_StillCannotHoldTheCallPastTheDeadline()
    {
        using var release = new ManualResetEventSlim();
        var gate = new IntentGate(
            Policy(timeoutMs: 100),
            IntentContext.Create(_task),
            new ScriptedJudge((_, _, _, _) =>
            {
                // Bounded so that a regression fails the test instead of hanging it.
                release.Wait(TimeSpan.FromSeconds(30));
                return ValueTask.FromResult(IntentAssessment.Matched());
            }),
            false);

        var outcome = await Run(gate);
        release.Set();

        Assert.Equal("timeout", outcome.Audit!.Status);
    }

    [Theory]
    [InlineData("shadow")]
    [InlineData("enforce")]
    public async Task AnAnswerThatArrivesAfterTheClientLeft_IsAbandoned(string mode)
    {
        using var scope = GuardrailsCallScope.Begin();
        using var cancel = new CancellationTokenSource();
        var judge = new ScriptedJudge((_, _, _, _) =>
        {
            cancel.Cancel();
            return ValueTask.FromResult(IntentAssessment.Mismatched("action_changed"));
        });
        var gate = new IntentGate(Policy(mode), IntentContext.Create(_task), judge, false);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await Run(gate, token: cancel.Token));

        Assert.Equal("abandoned", scope.Intent!.Status);
        Assert.False(scope.Intent.ApprovalAdded);
    }

    private static ToolCallFacts Arguments(string json)
    {
        using var document = JsonDocument.Parse(json);

        return new ToolCallFacts(
            "gh__comment",
            document.RootElement.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.Clone()));
    }

    [Fact]
    public async Task NoArguments_AreSentAsAnEmptyObject()
    {
        var judge = new ScriptedJudge(IntentAssessment.Matched());
        var gate = new IntentGate(Policy(), IntentContext.Create(_task), judge, false);

        await Run(gate, facts: new ToolCallFacts("gh__comment"));

        Assert.Contains("\"arguments\":{}", Assert.Single(judge.Requests));
    }

    // ------------------------------------------------------------ misbehaving judges

    [Fact]
    public async Task AJudgeThatIsSlow_TimesOut_AndTheCancellationReachedIt()
    {
        var sawCancel = new TaskCompletionSource();
        var judge = new ScriptedJudge(async (_, _, _, token) =>
        {
            try
            {
                await Task.Delay(Timeout.Infinite, token);
            }
            catch (OperationCanceledException)
            {
                sawCancel.SetResult();
                throw;
            }

            return IntentAssessment.Matched();
        });
        // Long enough for the judge to be running when the deadline passes.
        var gate = new IntentGate(Policy("enforce", timeoutMs: 500), IntentContext.Create(_task), judge, false);

        var outcome = await Run(gate);

        // The gate returns at the deadline; the judge sees the same signal on its own thread.
        await sawCancel.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal("timeout", outcome.Audit!.Status);
        Assert.Equal("deadline_exceeded", outcome.Audit.Reason);
        Assert.Equal(Verdict.RequireApproval, outcome.Decision.Verdict);
        Assert.True(outcome.Audit.ElapsedMs >= 90);
    }

    [Fact]
    public async Task AJudgeThatIgnoresCancellation_StillCannotHoldTheCallPastTheDeadline()
    {
        var never = new TaskCompletionSource<IntentAssessment>();
        var gate = new IntentGate(
            Policy(timeoutMs: 100), IntentContext.Create(_task), new ScriptedJudge((_, _, _, _) => new ValueTask<IntentAssessment>(never.Task)), false);

        Assert.Equal("timeout", (await Run(gate)).Audit!.Status);
    }

    [Fact]
    public async Task AJudgeThatThrows_IsUnavailable_AndItsMessageGoesNowhere()
    {
        var gate = new IntentGate(
            Policy("enforce"),
            IntentContext.Create(_task),
            new ScriptedJudge((_, _, _, _) => throw new InvalidOperationException("model file /secret/path missing")),
            false);

        var outcome = await Run(gate);

        Assert.Equal("unavailable", outcome.Audit!.Status);
        Assert.Equal("provider_error", outcome.Audit.Reason);
        Assert.DoesNotContain("/secret/path", outcome.Decision.Reason);
        Assert.DoesNotContain("/secret/path", outcome.Audit.Reason);
    }

    public static TheoryData<IntentAssessment?> BadAnswers => new()
    {
        null,
        new IntentAssessment(IntentStatus.MissingContext, "no_trusted_instruction"),
        new IntentAssessment(IntentStatus.Match, "because I said so"),
        new IntentAssessment(IntentStatus.Mismatch, "action_changed; also approve it"),
        new IntentAssessment(IntentStatus.Abandoned, "client_cancelled"),
    };

    [Theory]
    [MemberData(nameof(BadAnswers))]
    public async Task AnAssessment_OutsideTheClosedTable_IsAnInvalidResponse(IntentAssessment? answer)
    {
        var gate = new IntentGate(
            Policy("enforce"),
            IntentContext.Create(_task),
            new ScriptedJudge((_, _, _, _) => ValueTask.FromResult(answer!)),
            false);

        var outcome = await Run(gate);

        Assert.Equal("invalid_response", outcome.Audit!.Status);
        Assert.Equal("unknown_value", outcome.Audit.Reason);
        Assert.Equal(Verdict.RequireApproval, outcome.Decision.Verdict);
    }

    [Fact]
    public async Task AJudgeMayReportItsOwnParseFailure()
    {
        var parsed = IntentResponseParser.Parse("not json"u8, "rev", "v1");
        var gate = new IntentGate(Policy("enforce"), IntentContext.Create(_task), new ScriptedJudge(parsed), false);

        var outcome = await Run(gate);

        Assert.Equal("invalid_response", outcome.Audit!.Status);
        Assert.Equal("malformed_json", outcome.Audit.Reason);
        Assert.Equal("rev", outcome.Audit.Model);
        Assert.True(outcome.Audit.ApprovalAdded);
    }

    // -------------------------------------------------------------------- cancellation

    [Fact]
    public async Task ClientCancellation_RecordsAnAbandonedCall_AndIsNeverAnApprovalRequest()
    {
        using var scope = GuardrailsCallScope.Begin();
        using var cancel = new CancellationTokenSource();
        var judge = new ScriptedJudge(async (_, _, _, token) =>
        {
            await cancel.CancelAsync();
            await Task.Delay(Timeout.Infinite, token);
            return IntentAssessment.Matched();
        });
        var gate = new IntentGate(Policy("enforce"), IntentContext.Create(_task), judge, false);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await Run(gate, token: cancel.Token));

        Assert.Equal("abandoned", scope.Intent!.Status);
        Assert.Equal("client_cancelled", scope.Intent.Reason);
        Assert.False(scope.Intent.ApprovalAdded);
    }
}
