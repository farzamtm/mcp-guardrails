using McpGuardrails.Core.Approval;
using McpGuardrails.Core.Intent;
using McpGuardrails.Core.Policy;

namespace McpGuardrails.Core.Tests.Intent;

public sealed class IntentPolicyTests
{
    // A Windows checkout gives the raw literal CRLF, which the "\n" searches below would miss.
    private static readonly string _valid = ("""
        intent:
          mode: shadow
          tools:
            - github__add_issue_comment
          provider: fake
          model: fake-v1
          timeout_ms: 1500
        """ + "\n").ReplaceLineEndings("\n");

    private static PolicyException Rejected(string yaml) =>
        Assert.Throws<PolicyException>(() => PolicyLoader.Parse(yaml));

    [Fact]
    public void AnOmittedSection_MeansOff()
    {
        var document = PolicyLoader.Parse("rules: []");

        Assert.Null(document.Intent);
        Assert.Same(IntentPolicy.Off, document.EffectiveIntent);
        Assert.False(document.EffectiveIntent.IsEnabled);
        Assert.Equal(IntentMode.Off, document.EffectiveIntent.EffectiveMode);
        Assert.False(document.EffectiveIntent.Selects("anything"));
    }

    [Fact]
    public void AValidShadowSection_Loads()
    {
        var intent = PolicyLoader.Parse(_valid).EffectiveIntent;

        Assert.Equal(IntentMode.Shadow, intent.EffectiveMode);
        Assert.True(intent.IsEnabled);
        Assert.Equal("fake-v1", intent.Model);
        Assert.Equal(TimeSpan.FromMilliseconds(1500), intent.EffectiveTimeout);
        Assert.True(intent.Selects("github__add_issue_comment"));
        Assert.False(intent.Selects("github__delete_repo"));
    }

    [Fact]
    public void ToolsAreGlobs() =>
        Assert.True(PolicyLoader.Parse(_valid.Replace("github__add_issue_comment", "\"github__*\"")).EffectiveIntent
            .Selects("github__create_issue"));

    [Fact]
    public void TheTimeoutDefaultsWhenOmitted() =>
        Assert.Equal(
            TimeSpan.FromMilliseconds(IntentPolicy.DefaultTimeoutMs),
            PolicyLoader.Parse(_valid.Replace("  timeout_ms: 1500\n", "")).EffectiveIntent.EffectiveTimeout);

    [Fact]
    public void ExplicitOff_NeedsNothingElse() =>
        Assert.False(PolicyLoader.Parse("intent:\n  mode: off\n").EffectiveIntent.IsEnabled);

    [Fact]
    public void AnInvalidMode_IsRejected() =>
        Assert.Contains("Policy file is not valid", Rejected(_valid.Replace("shadow", "sometimes")).Message);

    [Fact]
    public void ANumericMode_IsRejected() =>
        Assert.Contains("'intent.mode' is unknown", Rejected(_valid.Replace("mode: shadow", "mode: 7")).Message);

    [Fact]
    public void AnUnknownKey_IsRejected_NotSkipped() =>
        Assert.Contains("Policy file is not valid", Rejected(_valid + "  timeout_msec: 5\n").Message);

    [Theory]
    [InlineData("  tools:\n    - github__add_issue_comment\n", "")]
    [InlineData("  tools:\n    - github__add_issue_comment\n", "  tools: []\n")]
    [InlineData("  tools:\n    - github__add_issue_comment\n", "  tools:\n    - \"\"\n")]
    public void EnabledWithoutASelector_IsRejected(string find, string replace) =>
        Assert.Contains("'intent.tools'", Rejected(_valid.Replace(find, replace)).Message);

    [Fact]
    public void AMissingModel_IsRejected() =>
        Assert.Contains("'intent.model'", Rejected(_valid.Replace("  model: fake-v1\n", "")).Message);

    [Fact]
    public void TheEmbeddedProvider_IsNotAvailableInThisBuild()
    {
        var message = Rejected(_valid.Replace("provider: fake", "provider: embedded")).Message;

        Assert.Contains("embedded", message);
        Assert.Contains("not available in this build", message);
    }

    [Fact]
    public void AMissingProvider_IsRejected() =>
        Assert.Contains("is missing", Rejected(_valid.Replace("  provider: fake\n", "")).Message);

    [Fact]
    public void AnUnknownProvider_IsRejected() =>
        Assert.Contains("'openai'", Rejected(_valid.Replace("provider: fake", "provider: openai")).Message);

    [Fact]
    public void AModelPath_DoesNotApplyToTheFakeProvider() =>
        Assert.Contains("model_path", Rejected(_valid + "  model_path: /tmp/m\n").Message);

    [Theory]
    [InlineData("99")]
    [InlineData("10001")]
    [InlineData("0")]
    [InlineData("-5")]
    public void ATimeoutOutsideTheRange_IsRejected(string value) =>
        Assert.Contains("timeout_ms", Rejected(_valid.Replace("1500", value)).Message);

    [Theory]
    [InlineData("100")]
    [InlineData("10000")]
    public void TheTimeoutBounds_AreInclusive(string value) =>
        Assert.True(PolicyLoader.Parse(_valid.Replace("1500", value)).EffectiveIntent.IsEnabled);

    [Fact]
    public void Enforcement_RequiresAnApprovalRoute() =>
        Assert.Contains(
            "'intent.approval' is required",
            Rejected(_valid.Replace("shadow", "enforce")).Message);

    [Fact]
    public void Enforcement_WithARoute_Loads()
    {
        var intent = PolicyLoader.Parse(
            _valid.Replace("shadow", "enforce") + "  approval:\n    mode: local_ui\n").EffectiveIntent;

        Assert.Equal(ApprovalMode.LocalUi, intent.Approval!.EffectiveMode);
    }

    [Fact]
    public void ARouteOnAShadowGate_IsValidatedToo() =>
        Assert.Contains("timeout_s", Rejected(_valid + "  approval:\n    timeout_s: 0\n").Message);

    [Fact]
    public void SilenceMayNotApprove() =>
        Assert.Contains(
            "on_timeout: allow",
            Rejected(_valid + "  approval:\n    on_timeout: allow\n").Message);

    [Fact]
    public void AWebhookRoute_NeedsAWebhook() =>
        Assert.Contains(
            "approvers.webhook",
            Rejected(_valid + "  approval:\n    mode: webhook\n").Message);

    [Fact]
    public void AWebhookRoute_WithAWebhook_Loads()
    {
        var yaml = _valid + """
              approval:
                mode: webhook
            approvers:
              webhook:
                url: https://approve.example.com/hook
                secret_env: APPROVAL_SECRET
            """;

        Assert.Equal(ApprovalMode.Webhook, PolicyLoader.Parse(yaml).EffectiveIntent.Approval!.EffectiveMode);
    }

    [Fact]
    public void ValidateRequiresApprovers() =>
        Assert.Throws<ArgumentNullException>(() => IntentPolicy.Off.Validate(null!));

    [Fact]
    public void EveryMode_HasAWireName()
    {
        foreach (var mode in Enum.GetValues<IntentMode>())
        {
            Assert.NotEmpty(mode.ToWireName());
        }

        Assert.Throws<ArgumentOutOfRangeException>(() => ((IntentMode)99).ToWireName());
    }

    [Fact]
    public void EveryStatus_HasAWireName()
    {
        foreach (var status in Enum.GetValues<IntentStatus>())
        {
            Assert.NotEmpty(status.ToWireName());
        }

        Assert.Throws<ArgumentOutOfRangeException>(() => ((IntentStatus)99).ToWireName());
    }

    [Theory]
    [InlineData(IntentStatus.Match, "supported", true)]
    [InlineData(IntentStatus.Match, "action_changed", false)]
    [InlineData(IntentStatus.Mismatch, "scope_changed", true)]
    [InlineData(IntentStatus.Mismatch, null, false)]
    [InlineData(IntentStatus.Uncertain, "insufficient_evidence", true)]
    [InlineData(IntentStatus.InvalidResponse, "malformed_json", true)]
    [InlineData(IntentStatus.InvalidResponse, null, false)]
    [InlineData(IntentStatus.Timeout, "deadline_exceeded", true)]
    [InlineData(IntentStatus.Unavailable, "provider_error", true)]
    [InlineData(IntentStatus.MissingContext, "no_trusted_instruction", false)]
    [InlineData(IntentStatus.UnsafeInput, "secret_detected", false)]
    [InlineData(IntentStatus.Abandoned, "client_cancelled", false)]
    public void TheClosedTable_AcceptsOnlyWhatAJudgeMayReport(IntentStatus status, string? reason, bool valid) =>
        Assert.Equal(valid, IntentWireNames.IsValidPair(status, reason));
    [Fact]
    public void AMisspeltKeyInTheApprovalBlock_IsRefused()
    {
        var error = Assert.Throws<PolicyException>(() => PolicyLoader.Parse("""
            intent:
              mode: enforce
              tools: ["*"]
              provider: fake
              model: fake-v1
              approval: { mod: local_ui }
            """));

        Assert.Contains("'mod'", error.Message);
    }

}
