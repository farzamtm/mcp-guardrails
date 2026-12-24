using System.Text.Json.Serialization;

namespace McpGuardrails.Core.Intent;

/// <summary>
/// The <c>intent</c> object of an audit record: what the check concluded, never
/// what it was shown.
/// </summary>
/// <remarks>
/// Present only when the gate looked at the call. Every field is a closed-set
/// code, a number or an operator-chosen label: no instruction, no arguments, no
/// model output and no free-form explanation, because the audit log is read by
/// people and piped into tools that must not be handed attacker-influenced text.
/// </remarks>
public sealed record IntentAudit
{
    /// <summary>shadow or enforce.</summary>
    [JsonPropertyName("mode")]
    public required string Mode { get; init; }

    /// <summary>match, mismatch, uncertain, missing_context, unsafe_input, ...</summary>
    [JsonPropertyName("status")]
    public required string Status { get; init; }

    /// <summary>A fixed reason code, e.g. <c>action_changed</c>.</summary>
    [JsonPropertyName("reason")]
    public required string Reason { get; init; }

    /// <summary>The configured model id, when a judge was involved.</summary>
    [JsonPropertyName("model")]
    public string? Model { get; init; }

    /// <summary>The prompt version the judge ran, when it ran.</summary>
    [JsonPropertyName("prompt_version")]
    public string? PromptVersion { get; init; }

    /// <summary>Time spent in the check, in milliseconds.</summary>
    [JsonPropertyName("elapsed_ms")]
    public required double ElapsedMs { get; init; }

    /// <summary>True when the gate turned an allow into a request for approval.</summary>
    [JsonPropertyName("approval_added")]
    public required bool ApprovalAdded { get; init; }
}
