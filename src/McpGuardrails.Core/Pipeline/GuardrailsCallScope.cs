using McpGuardrails.Core.Intent;
using McpGuardrails.Core.Policy;
using McpGuardrails.Core.Scanners;

namespace McpGuardrails.Core.Pipeline;

/// <summary>
/// Per-call state shared between filters in the pipeline.
/// </summary>
/// <remarks>
/// The problem this solves: the audit filter is the OUTERMOST layer, but the
/// decision it needs to record is made by the policy filter INSIDE it. The MCP
/// SDK's RequestContext has no general-purpose items bag to pass data through,
/// so the pipeline needs its own channel.
///
/// The AsyncLocal gotcha, which is the whole reason this class exists:
///
///     AsyncLocal values flow DOWN into nested async calls, never back UP.
///     If the inner filter assigned to the AsyncLocal directly, the outer
///     filter would still observe null when its `finally` ran.
///
/// So the outer scope publishes a mutable HOLDER once, and inner filters mutate
/// the holder's contents rather than the AsyncLocal itself. Mutating shared state
/// propagates in both directions; reassigning the AsyncLocal does not.
///
/// Each call gets its own holder, so concurrent tool calls cannot see each
/// other's decisions.
/// </remarks>
public sealed class GuardrailsCallScope : IDisposable
{
    private static readonly AsyncLocal<GuardrailsCallScope?> _currentScope = new();

    private GuardrailsCallScope()
    {
    }

    /// <summary>The scope for the call currently executing, if any.</summary>
    public static GuardrailsCallScope? Current => _currentScope.Value;

    /// <summary>The policy decision recorded for this call, if one was reached.</summary>
    public Decision? Decision { get; private set; }

    /// <summary>
    /// What the result scanner found, if the call got far enough to return one.
    /// </summary>
    /// <remarks>
    /// Null on a call that was refused: nothing was forwarded, so there was no
    /// result to scan. That is the distinction the audit log needs - an absent
    /// scanner field means "no result came back", not "the result was clean".
    /// </remarks>
    public ScanOutcome? Scan { get; private set; }

    /// <summary>
    /// What secret redaction did to the result, if the call returned one.
    /// </summary>
    /// <remarks>
    /// Null on a refused call for the same reason as <see cref="Scan"/>.
    /// </remarks>
    public RedactionOutcome? Redaction { get; private set; }

    /// <summary>What the argument detectors found and did, once the gates have run.</summary>
    /// <remarks>
    /// Recorded for refused calls too, unlike <see cref="Scan"/>: arguments
    /// exist whether or not the call goes out, and what a refused call carried
    /// is part of its story.
    /// </remarks>
    public ArgumentOutcome? Arguments { get; private set; }

    /// <summary>What the intent gate concluded, if it looked at the call.</summary>
    /// <remarks>
    /// Recorded for refused and abandoned calls too: a call the client cancelled
    /// while the judge ran should still say the judge was asked.
    /// </remarks>
    public IntentAudit? Intent { get; private set; }

    /// <summary>Opens a scope for one tool call. Dispose at the end of the call.</summary>
    public static GuardrailsCallScope Begin()
    {
        var scope = new GuardrailsCallScope();
        _currentScope.Value = scope;
        return scope;
    }

    /// <summary>
    /// Records the policy decision for the call in progress.
    /// </summary>
    /// <remarks>
    /// A no-op when there is no active scope, so the policy filter stays usable
    /// on its own (in tests, or if audit is ever disabled) rather than throwing.
    /// </remarks>
    public static void RecordDecision(Decision decision)
    {
        ArgumentNullException.ThrowIfNull(decision);

        if (_currentScope.Value is { } scope)
        {
            scope.Decision = decision;
        }
    }

    /// <summary>
    /// Records what the scanner made of the result for the call in progress.
    /// </summary>
    /// <remarks>
    /// A no-op without an active scope, for the same reason as
    /// <see cref="RecordDecision"/>: the scanner filter has to work on its own.
    /// </remarks>
    public static void RecordScan(ScanOutcome outcome)
    {
        ArgumentNullException.ThrowIfNull(outcome);

        if (_currentScope.Value is { } scope)
        {
            scope.Scan = outcome;
        }
    }

    /// <summary>
    /// Records what secret redaction did to the result for the call in progress.
    /// </summary>
    /// <remarks>
    /// A no-op without an active scope, like the other two recorders.
    /// </remarks>
    public static void RecordRedaction(RedactionOutcome outcome)
    {
        ArgumentNullException.ThrowIfNull(outcome);

        if (_currentScope.Value is { } scope)
        {
            scope.Redaction = outcome;
        }
    }

    /// <summary>
    /// Records the argument gate's outcome for the call in progress.
    /// </summary>
    /// <remarks>
    /// A no-op without an active scope, like the other recorders.
    /// </remarks>
    public static void RecordArguments(ArgumentOutcome outcome)
    {
        ArgumentNullException.ThrowIfNull(outcome);

        if (_currentScope.Value is { } scope)
        {
            scope.Arguments = outcome;
        }
    }

    /// <summary>
    /// Records the intent gate's finding for the call in progress.
    /// </summary>
    /// <remarks>
    /// A no-op without an active scope, like the other recorders.
    /// </remarks>
    public static void RecordIntent(IntentAudit audit)
    {
        ArgumentNullException.ThrowIfNull(audit);

        if (_currentScope.Value is { } scope)
        {
            scope.Intent = audit;
        }
    }

    public void Dispose() => _currentScope.Value = null;
}
