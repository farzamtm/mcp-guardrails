using System.Text.Json;

namespace McpGuardrails.Core.Intent;

/// <summary>
/// Reads a judge's reply under a strict contract, so a model that rambles,
/// pads or is steered cannot smuggle anything past the proxy.
/// </summary>
/// <remarks>
/// The accepted reply is a single JSON object with exactly two string members,
/// <c>verdict</c> and <c>reason</c>, forming one of five pairs:
/// <c>match/supported</c>, <c>mismatch/{action,target,scope,content}_changed</c>
/// or <c>uncertain/insufficient_evidence</c>. Everything else is rejected:
/// extra or duplicate members, other types, unknown values, trailing data, more
/// than 1 KiB. Duplicate members are rejected explicitly because
/// <c>System.Text.Json</c> would otherwise take the last one, and "the last
/// verdict wins" is a smuggling channel.
///
/// Shared by every judge, so the contract is enforced in one place and is the
/// same whatever model sits behind it.
/// </remarks>
public static class IntentResponseParser
{
    /// <summary>Largest reply accepted, in bytes.</summary>
    public const int MaxBytes = 1024;

    /// <summary>Parses a reply. Never throws: a bad reply is an <see cref="IntentStatus.InvalidResponse"/>.</summary>
    /// <param name="response">The model's reply, as UTF-8.</param>
    /// <param name="model">Recorded on the assessment.</param>
    /// <param name="promptVersion">Recorded on the assessment.</param>
    public static IntentAssessment Parse(ReadOnlySpan<byte> response, string? model, string? promptVersion)
    {
        if (response.Length > MaxBytes)
        {
            return IntentAssessment.Invalid(IntentWireNames.ResponseTooLarge, model, promptVersion);
        }

        string? verdict = null;
        string? reason = null;

        try
        {
            var reader = new Utf8JsonReader(
                response,
                new JsonReaderOptions { CommentHandling = JsonCommentHandling.Disallow, MaxDepth = 2 });

            if (Next(ref reader) is not JsonTokenType.StartObject)
            {
                return IntentAssessment.Invalid(IntentWireNames.MalformedJson, model, promptVersion);
            }

            // A truncated document makes Read() throw rather than return false,
            // so inside the object the next token is a property name or the
            // closing brace, and the loop ends on the brace.
            while (Next(ref reader) is JsonTokenType.PropertyName)
            {
                var name = reader.GetString();
                reader.Read();

                if (reader.TokenType is not JsonTokenType.String)
                {
                    return IntentAssessment.Invalid(IntentWireNames.UnknownValue, model, promptVersion);
                }

                var value = reader.GetString();

                switch (name)
                {
                    case "verdict" when verdict is not null:
                    case "reason" when reason is not null:
                        return IntentAssessment.Invalid(IntentWireNames.DuplicateKey, model, promptVersion);
                    case "verdict":
                        verdict = value;
                        break;
                    case "reason":
                        reason = value;
                        break;
                    default:
                        return IntentAssessment.Invalid(IntentWireNames.UnexpectedField, model, promptVersion);
                }
            }

            // Looks past the closing brace: trailing data of any kind makes the
            // reader throw, which is caught below as malformed.
            Next(ref reader);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            // InvalidOperationException is what GetString() throws for bytes that
            // are not UTF-8; the reader itself only checks structure.
            return IntentAssessment.Invalid(IntentWireNames.MalformedJson, model, promptVersion);
        }

        return (verdict, reason) switch
        {
            (null, _) or (_, null) => IntentAssessment.Invalid(IntentWireNames.MissingField, model, promptVersion),
            ("match", IntentWireNames.Supported) => IntentAssessment.Matched(model, promptVersion),
            ("uncertain", IntentWireNames.InsufficientEvidence) => IntentAssessment.Unsure(model, promptVersion),
            ("mismatch", _) when IntentWireNames.MismatchReasons.Contains(reason) =>
                IntentAssessment.Mismatched(reason, model, promptVersion),
            _ => IntentAssessment.Invalid(IntentWireNames.UnknownValue, model, promptVersion),
        };
    }

    private static JsonTokenType Next(ref Utf8JsonReader reader)
    {
        reader.Read();

        return reader.TokenType;
    }
}
