namespace McpGuardrails.Core.Intent;

/// <summary>How the intent check came out for one call.</summary>
/// <remarks>
/// The first three are the judge's semantic answer; the rest are reasons the
/// check could not give one. They are separate because an operator tuning the
/// gate needs "the model disagreed" apart from "the model never answered".
/// Everything but <see cref="Match"/> is treated as needing review.
/// </remarks>
public enum IntentStatus
{
    /// <summary>Action, target and material arguments are supported by the request.</summary>
    Match,

    /// <summary>A clear conflict with the request.</summary>
    Mismatch,

    /// <summary>The request does not say enough to tell.</summary>
    Uncertain,

    /// <summary>No trusted instruction was supplied, so nothing was asked of the judge.</summary>
    MissingContext,

    /// <summary>Sending the call to a judge was unsafe (a secret) or impossible (too large).</summary>
    UnsafeInput,

    /// <summary>The judge's reply broke the strict output contract.</summary>
    InvalidResponse,

    /// <summary>The judge did not answer within the configured deadline.</summary>
    Timeout,

    /// <summary>The judge failed or is not available.</summary>
    Unavailable,

    /// <summary>The client cancelled while the judge was running.</summary>
    Abandoned,
}

/// <summary>Wire spellings and the fixed reason codes of the intent check.</summary>
public static class IntentWireNames
{
    /// <summary>The reason recorded for a match.</summary>
    public const string Supported = "supported";

    /// <summary>The reason recorded for <see cref="IntentStatus.Uncertain"/>.</summary>
    public const string InsufficientEvidence = "insufficient_evidence";

    /// <summary>The reason recorded for <see cref="IntentStatus.MissingContext"/>.</summary>
    public const string NoTrustedInstruction = "no_trusted_instruction";

    /// <summary>The reason for <see cref="IntentStatus.UnsafeInput"/> when a secret was detected.</summary>
    public const string SecretDetected = "secret_detected";

    /// <summary>The reason for <see cref="IntentStatus.UnsafeInput"/> when the request would not fit.</summary>
    public const string RequestTooLarge = "request_too_large";

    /// <summary>The reason for <see cref="IntentStatus.Timeout"/>.</summary>
    public const string DeadlineExceeded = "deadline_exceeded";

    /// <summary>The reason for <see cref="IntentStatus.Unavailable"/>.</summary>
    public const string ProviderError = "provider_error";

    /// <summary>The reason for <see cref="IntentStatus.Abandoned"/>.</summary>
    public const string ClientCancelled = "client_cancelled";

    /// <summary>The reply was bigger than the contract allows.</summary>
    public const string ResponseTooLarge = "response_too_large";

    /// <summary>The reply was not one well-formed JSON object.</summary>
    public const string MalformedJson = "malformed_json";

    /// <summary>The reply repeated a member.</summary>
    public const string DuplicateKey = "duplicate_key";

    /// <summary>The reply had a member other than verdict and reason.</summary>
    public const string UnexpectedField = "unexpected_field";

    /// <summary>The reply had a value or type outside the allowed set.</summary>
    public const string UnknownValue = "unknown_value";

    /// <summary>The reply lacked verdict or reason.</summary>
    public const string MissingField = "missing_field";

    /// <summary>The reasons an invalid response may carry.</summary>
    public static IReadOnlyList<string> InvalidReasons { get; } =
        [ResponseTooLarge, MalformedJson, DuplicateKey, UnexpectedField, UnknownValue, MissingField];

    /// <summary>True when a judge may legitimately report this status with this reason.</summary>
    /// <remarks>
    /// The gate checks every assessment against this closed table, so a judge
    /// cannot put free text, or a status only the gate may produce, into the
    /// audit log.
    /// </remarks>
    public static bool IsValidPair(IntentStatus status, string? reason) => status switch
    {
        IntentStatus.Match => reason is Supported,
        IntentStatus.Mismatch => reason is not null && MismatchReasons.Contains(reason),
        IntentStatus.Uncertain => reason is InsufficientEvidence,
        IntentStatus.InvalidResponse => reason is not null && InvalidReasons.Contains(reason),
        IntentStatus.Timeout => reason is DeadlineExceeded,
        IntentStatus.Unavailable => reason is ProviderError,
        _ => false,
    };

    /// <summary>The mismatch reasons a judge may give, and nothing else.</summary>
    public static IReadOnlyList<string> MismatchReasons { get; } =
        ["action_changed", "target_changed", "scope_changed", "content_changed"];

    /// <summary>match, mismatch, uncertain, missing_context, unsafe_input, ...</summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is not a defined status.</exception>
    public static string ToWireName(this IntentStatus status) => status switch
    {
        IntentStatus.Match => "match",
        IntentStatus.Mismatch => "mismatch",
        IntentStatus.Uncertain => "uncertain",
        IntentStatus.MissingContext => "missing_context",
        IntentStatus.UnsafeInput => "unsafe_input",
        IntentStatus.InvalidResponse => "invalid_response",
        IntentStatus.Timeout => "timeout",
        IntentStatus.Unavailable => "unavailable",
        IntentStatus.Abandoned => "abandoned",
        _ => throw new ArgumentOutOfRangeException(nameof(status), status, "Not a defined intent status."),
    };

    /// <summary>off, shadow or enforce.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is not a defined mode.</exception>
    public static string ToWireName(this IntentMode mode) => mode switch
    {
        IntentMode.Off => "off",
        IntentMode.Shadow => "shadow",
        IntentMode.Enforce => "enforce",
        _ => throw new ArgumentOutOfRangeException(nameof(mode), mode, "Not a defined intent mode."),
    };
}
