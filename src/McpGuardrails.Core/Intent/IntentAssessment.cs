namespace McpGuardrails.Core.Intent;

/// <summary>
/// A judge's answer about one call: a status, a fixed reason code and the
/// versions that produced it.
/// </summary>
/// <remarks>
/// Deliberately carries no free text. A model's explanation is untrusted, and
/// every field here ends up in an audit line or a log, so each one is either a
/// code from a closed set or a version label the operator chose.
/// </remarks>
/// <param name="Status">The outcome.</param>
/// <param name="Reason">A code from the closed set in <see cref="IntentWireNames"/> and the parser.</param>
/// <param name="ModelRevision">The model that answered, when one did.</param>
/// <param name="PromptVersion">The fixed prompt it was given, when one was.</param>
public sealed record IntentAssessment(
    IntentStatus Status,
    string Reason,
    string? ModelRevision = null,
    string? PromptVersion = null)
{
    /// <summary>True when the proxy should keep the original allow without asking.</summary>
    public bool IsMatch => Status is IntentStatus.Match;

    /// <summary>The call is supported by the request.</summary>
    public static IntentAssessment Matched(string? model = null, string? prompt = null) =>
        new(IntentStatus.Match, IntentWireNames.Supported, model, prompt);

    /// <summary>A clear conflict; <paramref name="reason"/> must be one of <see cref="IntentWireNames.MismatchReasons"/>.</summary>
    public static IntentAssessment Mismatched(string reason, string? model = null, string? prompt = null) =>
        new(IntentStatus.Mismatch, reason, model, prompt);

    /// <summary>The request does not settle it.</summary>
    public static IntentAssessment Unsure(string? model = null, string? prompt = null) =>
        new(IntentStatus.Uncertain, IntentWireNames.InsufficientEvidence, model, prompt);

    /// <summary>The reply broke the output contract.</summary>
    public static IntentAssessment Invalid(string reason, string? model = null, string? prompt = null) =>
        new(IntentStatus.InvalidResponse, reason, model, prompt);

    /// <summary>The judge could not answer in time.</summary>
    public static IntentAssessment TimedOut(string? model = null, string? prompt = null) =>
        new(IntentStatus.Timeout, IntentWireNames.DeadlineExceeded, model, prompt);

    /// <summary>The judge failed or is not available.</summary>
    public static IntentAssessment Failed(string? model = null, string? prompt = null) =>
        new(IntentStatus.Unavailable, IntentWireNames.ProviderError, model, prompt);
}
