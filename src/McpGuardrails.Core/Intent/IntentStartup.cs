using McpGuardrails.Core.Policy;

namespace McpGuardrails.Core.Intent;

/// <summary>
/// Turns the policy's <c>intent:</c> section and the launcher's
/// <c>--intent-file</c> into a gate, or into nothing.
/// </summary>
/// <remarks>
/// In Core rather than in the CLI's composition root so that what decides
/// whether context is loaded at all - "off means no context loading" - is
/// unit-tested rather than only smoke-tested.
/// </remarks>
/// <param name="Gate">The gate, or null when intent checking is off.</param>
/// <param name="Warnings">Things the operator should hear at startup.</param>
public sealed record IntentStartup(IntentGate? Gate, IReadOnlyList<string> Warnings)
{
    /// <summary>Builds the gate for a process.</summary>
    /// <param name="policy">The validated section.</param>
    /// <param name="intentFile">The <c>--intent-file</c> path, if the launcher gave one.</param>
    /// <param name="includePii">Whether PII counts as a secret when deciding what may be sent to a judge.</param>
    /// <exception cref="IntentContextException">
    /// The file is unusable, or was given although the policy does not use it.
    /// </exception>
    public static IntentStartup Create(IntentPolicy policy, string? intentFile, bool includePii)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (!policy.IsEnabled)
        {
            // Not read, and not ignored: a launcher that passes a file believes
            // calls are being checked against it.
            return intentFile is null
                ? new IntentStartup(null, [])
                : throw new IntentContextException(
                    "--intent-file was given, but the policy has no enabled 'intent:' section, so nothing " +
                    "would check calls against it. Enable the section, or drop the option.");
        }

        List<string> warnings = [];
        var context = intentFile is null ? null : IntentContextFile.Read(intentFile);

        if (context is null)
        {
            warnings.Add(
                "The intent gate is on but no --intent-file was given, so every selected call has no " +
                "trusted instruction to be checked against" +
                (policy.EffectiveMode is IntentMode.Enforce ? " and will need approval." : "."));
        }

        warnings.Add(
            "The intent judge is the deterministic 'fake' provider: it exists to test the gate and is not " +
            "a model. It can only add questions for a human, never remove a refusal.");

        return new IntentStartup(
            new IntentGate(policy, context, new FakeIntentJudge(policy.Model!), includePii),
            warnings);
    }
}
