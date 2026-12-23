using System.Text.Json;

namespace McpGuardrails.Core.Intent;

/// <summary>
/// A deterministic stand-in for a model, for functional tests of the gate.
/// </summary>
/// <remarks>
/// Not a quality measurement and not a safeguard of its own: it says "match"
/// when every string and number in the call's arguments appears verbatim
/// (ignoring case) in the instruction, and "mismatch" otherwise. That is crude
/// on purpose - it makes the pipeline, the audit log and the approval route
/// testable end to end with no model, no network and no flakiness. It can only
/// ever add a question for a human, never remove a refusal, so running it is
/// safe; the server says so at startup so nobody mistakes it for the real thing.
/// </remarks>
public sealed class FakeIntentJudge(string model) : IIntentJudge
{
    /// <inheritdoc />
    public ValueTask<IntentAssessment> AssessAsync(
        IntentContext context,
        string toolName,
        JsonElement arguments,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        var supported = Leaves(arguments).All(
            leaf => context.Instruction.Contains(leaf, StringComparison.OrdinalIgnoreCase));

        return ValueTask.FromResult(supported
            ? IntentAssessment.Matched(model, IntentRequest.PromptVersion)
            : IntentAssessment.Mismatched("content_changed", model, IntentRequest.PromptVersion));
    }

    private static IEnumerable<string> Leaves(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                // An empty string is "nothing", which any instruction supports.
                if (element.GetString() is { Length: > 0 } text)
                {
                    yield return text;
                }

                break;
            case JsonValueKind.Number:
                yield return element.GetRawText();
                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray().SelectMany(Leaves))
                {
                    yield return item;
                }

                break;
            case JsonValueKind.Object:
                foreach (var item in element.EnumerateObject().SelectMany(property => Leaves(property.Value)))
                {
                    yield return item;
                }

                break;
        }
    }
}
