using System.Text.Json.Serialization;
using McpGuardrails.Core.Approval;
using McpGuardrails.Core.Policy;

namespace McpGuardrails.Core.Intent;

/// <summary>
/// The <c>intent:</c> section of a policy file: which calls get checked against
/// what the human asked for, by whom, and what happens on a mismatch.
/// </summary>
/// <remarks>
/// Omitted means off, with no change to behaviour or to the audit schema.
/// Unknown keys are refused rather than skipped: a misspelt <c>timeout_ms</c>
/// that quietly became the default is a gate that behaves differently from the
/// file that configured it.
/// </remarks>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record IntentPolicy
{
    /// <summary>Default time allowed for the judge, queue included.</summary>
    public const int DefaultTimeoutMs = 1500;

    /// <summary>Shortest accepted timeout.</summary>
    public const int MinTimeoutMs = 100;

    /// <summary>Longest accepted timeout: a call must not hang on a model.</summary>
    public const int MaxTimeoutMs = 10_000;

    /// <summary>The provider that runs the judge in tests: deterministic, not a real model.</summary>
    public const string FakeProvider = "fake";

    /// <summary>The in-process model provider. Not available in this build.</summary>
    public const string EmbeddedProvider = "embedded";

    /// <summary>No intent gate.</summary>
    public static IntentPolicy Off { get; } = new();

    /// <summary>off, shadow or enforce; absent means off.</summary>
    [JsonPropertyName("mode")]
    public IntentMode? Mode { get; init; }

    /// <summary>The mode, defaulting to off.</summary>
    [JsonIgnore]
    public IntentMode EffectiveMode => Mode ?? IntentMode.Off;

    /// <summary>True when the gate runs at all.</summary>
    [JsonIgnore]
    public bool IsEnabled => EffectiveMode is not IntentMode.Off;

    /// <summary>Client-visible tool name globs the gate applies to.</summary>
    [JsonPropertyName("tools")]
    public IReadOnlyList<string>? Tools { get; init; }

    /// <summary>Which judge to use.</summary>
    [JsonPropertyName("provider")]
    public string? Provider { get; init; }

    /// <summary>The model identifier, recorded in the audit log.</summary>
    [JsonPropertyName("model")]
    public string? Model { get; init; }

    /// <summary>Where the operator keeps the model files; for providers that load one.</summary>
    [JsonPropertyName("model_path")]
    public string? ModelPath { get; init; }

    /// <summary>Time allowed for one assessment, in milliseconds.</summary>
    [JsonPropertyName("timeout_ms")]
    public int? TimeoutMs { get; init; }

    /// <summary>How long the judge gets.</summary>
    [JsonIgnore]
    public TimeSpan EffectiveTimeout => TimeSpan.FromMilliseconds(TimeoutMs ?? DefaultTimeoutMs);

    /// <summary>Where a call that needs review is sent. Required to enforce.</summary>
    [JsonPropertyName("approval")]
    public ApprovalSettings? Approval { get; init; }

    /// <summary>True when the call's tool is one the gate applies to.</summary>
    public bool Selects(string toolName) =>
        Tools?.Any(pattern => GlobMatcher.IsMatch(pattern, toolName)) is true;

    /// <summary>Validates the section, failing closed on anything ambiguous.</summary>
    /// <param name="approvers">The policy's approvers, to check a webhook route exists.</param>
    /// <exception cref="PolicyException">The section is invalid.</exception>
    public void Validate(ApproversPolicy approvers)
    {
        ArgumentNullException.ThrowIfNull(approvers);

        if (!Enum.IsDefined(EffectiveMode))
        {
            throw new PolicyException("'intent.mode' is unknown. Use off, shadow or enforce.");
        }

        if (!IsEnabled)
        {
            return;
        }

        if (Tools is null || Tools.Count == 0 || Tools.Any(string.IsNullOrWhiteSpace))
        {
            throw new PolicyException(
                "'intent.tools' must list at least one tool name or glob, with no blank entries: an " +
                "enabled intent gate that selects nothing checks nothing.");
        }

        if (string.IsNullOrWhiteSpace(Model))
        {
            throw new PolicyException("'intent.model' is required when the intent gate is on.");
        }

        ValidateProvider();

        if (TimeoutMs is < MinTimeoutMs or > MaxTimeoutMs)
        {
            throw new PolicyException(
                $"'intent.timeout_ms' is {TimeoutMs}; use a value from {MinTimeoutMs} to {MaxTimeoutMs}.");
        }

        ValidateApproval(approvers);
    }

    private void ValidateProvider()
    {
        switch (Provider)
        {
            case FakeProvider:
                if (ModelPath is not null)
                {
                    throw new PolicyException(
                        "'intent.model_path' does not apply to provider 'fake', which loads no model.");
                }

                break;
            case EmbeddedProvider:
                throw new PolicyException(
                    "'intent.provider: embedded' is not available in this build: local inference has not " +
                    "shipped yet. Remove the 'intent' section, or use 'provider: fake' for functional tests only.");
            default:
                throw new PolicyException(
                    $"'intent.provider' is {(Provider is null ? "missing" : $"'{Provider}'")}. " +
                    $"This build supports only '{FakeProvider}' (a deterministic test judge).");
        }
    }

    private void ValidateApproval(ApproversPolicy approvers)
    {
        if (EffectiveMode is IntentMode.Enforce && Approval is null)
        {
            throw new PolicyException(
                "'intent.approval' is required with 'mode: enforce': a call that fails the check is " +
                "sent to a human, so say which one (for example 'approval: { mode: in_band }').");
        }

        if (Approval is null)
        {
            return;
        }

        // A misspelt 'mode' would otherwise send the question somewhere else.
        if (Approval.UnknownKeys is { Count: > 0 } unknown)
        {
            throw new PolicyException(
                $"'intent.approval' has an unknown key '{unknown.Keys.First()}'. " +
                "Use mode, timeout_s, on_timeout or prompt.");
        }

        Approval.Validate("intent");

        // Silence is not consent, and here least of all: the gate only asks when
        // it could not confirm the call matches the request.
        if (Approval.EffectiveOnTimeout is Verdict.Allow)
        {
            throw new PolicyException(
                "'intent.approval.on_timeout: allow' would let an unanswered question approve a call " +
                "that did not match the request. Use deny, or omit it.");
        }

        if (Approval.EffectiveMode is ApprovalMode.Webhook && approvers.Webhook is null)
        {
            throw new PolicyException(
                "'intent.approval' asks for 'webhook' approval, but the policy has no " +
                "'approvers.webhook' section saying where to send the question.");
        }
    }
}
