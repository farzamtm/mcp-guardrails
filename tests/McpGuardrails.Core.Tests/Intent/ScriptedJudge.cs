using System.Text.Json;
using McpGuardrails.Core.Intent;

namespace McpGuardrails.Core.Tests.Intent;

/// <summary>
/// A judge the test scripts, which records every request it was ever shown - so
/// "zero judge requests" and "the secret never reached the model input" are
/// assertions about what actually arrived, not about what was meant to.
/// </summary>
internal sealed class ScriptedJudge(
    Func<IntentContext, string, JsonElement, CancellationToken, ValueTask<IntentAssessment>> answer) : IIntentJudge
{
    public ScriptedJudge(IntentAssessment fixedAnswer)
        : this((_, _, _, _) => ValueTask.FromResult(fixedAnswer))
    {
    }

    /// <summary>One entry per call: the exact request bytes a model would have been sent.</summary>
    public List<string> Requests { get; } = [];

    public List<IntentContext> Contexts { get; } = [];

    public ValueTask<IntentAssessment> AssessAsync(
        IntentContext context,
        string toolName,
        JsonElement arguments,
        CancellationToken cancellationToken)
    {
        lock (Requests)
        {
            Requests.Add(System.Text.Encoding.UTF8.GetString(IntentRequest.Build("m", context, toolName, arguments)!));
            Contexts.Add(context);
        }

        return answer(context, toolName, arguments, cancellationToken);
    }
}
