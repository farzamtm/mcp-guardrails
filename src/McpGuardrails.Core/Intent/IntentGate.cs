using System.Diagnostics;
using System.Text.Json;
using McpGuardrails.Core.Approval;
using McpGuardrails.Core.Pipeline;
using McpGuardrails.Core.Policy;
using McpGuardrails.Core.Scanners;

namespace McpGuardrails.Core.Intent;

/// <summary>What the intent gate did to one call.</summary>
/// <param name="Decision">The decision after the gate: unchanged, or escalated to approval.</param>
/// <param name="Audit">What to record, or null when the gate did not look at the call.</param>
public sealed record IntentOutcome(Decision Decision, IntentAudit? Audit);

/// <summary>
/// Compares a call the deterministic gates allowed with what the human asked
/// for, and in enforcement sends the ones it cannot confirm to a person.
/// </summary>
/// <remarks>
/// Policy composition only: the judge does the inference, and this class owns
/// everything around it - which calls are looked at, what is safe to send, the
/// deadline, and what each outcome does to the decision. Keeping them apart is
/// what lets a fake judge drive the whole decision table in tests and a real
/// model arrive behind the same seam.
///
/// The gate can only add a question. It never turns a deny into an allow, never
/// answers the question itself, and never spends budget: it hands a
/// <see cref="Verdict.RequireApproval"/> decision to the existing approval gate,
/// which asks once, and the budget gate still runs after the answer.
///
/// Skipped, with no judge request and no audit field: calls already denied or
/// already awaiting approval (their reasons and routes are preserved), calls to
/// a tool nobody advertises, and tools the policy did not select.
/// </remarks>
public sealed class IntentGate
{
    /// <summary>The rule name an escalation is recorded under when no rule matched.</summary>
    public const string RuleName = "intent";

    private readonly IntentPolicy _policy;
    private readonly string _model;
    private readonly IntentContext? _context;
    private readonly IIntentJudge _judge;
    private readonly bool _includePii;

    /// <param name="policy">The validated, enabled <c>intent:</c> section.</param>
    /// <param name="context">The launcher's instruction, or null when none was supplied.</param>
    /// <param name="judge">Answers whether a call matches the instruction.</param>
    /// <param name="includePii">Whether PII counts as a secret when deciding what is safe to send.</param>
    /// <exception cref="ArgumentException">The policy is off: build no gate at all instead.</exception>
    public IntentGate(IntentPolicy policy, IntentContext? context, IIntentJudge judge, bool includePii)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(judge);

        if (!policy.IsEnabled)
        {
            throw new ArgumentException("An off intent policy needs no gate.", nameof(policy));
        }

        _policy = policy;
        _model = policy.Model!;
        _context = context;
        _judge = judge;
        _includePii = includePii;
    }

    /// <summary>Checks one call, when it is one the gate looks at.</summary>
    /// <param name="decision">The decision after every deterministic gate.</param>
    /// <param name="facts">The call.</param>
    /// <param name="resolved">Whether the tool belongs to a connected server.</param>
    /// <param name="cancellationToken">The client's cancellation. Never becomes an approval request.</param>
    public async ValueTask<IntentOutcome> ApplyAsync(
        Decision decision,
        ToolCallFacts facts,
        bool resolved,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentNullException.ThrowIfNull(facts);

        if (decision.Verdict is not Verdict.Allow || !resolved || !_policy.Selects(facts.ToolName))
        {
            return new IntentOutcome(decision, null);
        }

        var startedAt = Stopwatch.GetTimestamp();
        IntentAssessment assessment;

        try
        {
            assessment = await AssessAsync(facts, cancellationToken);

            // An answer that was already complete is returned without anyone
            // looking at the token, and the client may have hung up meanwhile.
            cancellationToken.ThrowIfCancellationRequested();
        }
        catch (OperationCanceledException)
        {
            // The client hung up while the judge ran. Say so in the audit line
            // and let the cancellation through: a call nobody is waiting for
            // must not become a question to a human.
            GuardrailsCallScope.RecordIntent(
                Audit(
                    new IntentAssessment(IntentStatus.Abandoned, IntentWireNames.ClientCancelled, _model),
                    startedAt,
                    approvalAdded: false));
            throw;
        }

        var escalate = _policy.EffectiveMode is IntentMode.Enforce && !assessment.IsMatch;

        return new IntentOutcome(
            escalate ? Escalate(decision, facts, assessment) : decision,
            Audit(assessment, startedAt, escalate));
    }

    private string TaskNote(ApprovalMode mode)
    {
        if (_context is null)
        {
            return "No task instruction was supplied by the launcher.";
        }

        return mode is ApprovalMode.InBand
            ? "The task given to the launcher is not shown in an in-band question."
            : $"The task given to the launcher was: \"{_context.Excerpt(_includePii)}\".";
    }

    private IntentAudit Audit(IntentAssessment assessment, long startedAt, bool approvalAdded) => new()
    {
        Mode = _policy.EffectiveMode.ToWireName(),
        Status = assessment.Status.ToWireName(),
        Reason = assessment.Reason,
        Model = assessment.ModelRevision,
        PromptVersion = assessment.PromptVersion,
        ElapsedMs = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds,
        ApprovalAdded = approvalAdded,
    };

    private async ValueTask<IntentAssessment> AssessAsync(ToolCallFacts facts, CancellationToken cancellationToken)
    {
        var model = _model;

        if (_context is null)
        {
            // Nothing trusted to compare against, so nothing is sent anywhere. The
            // arguments are never a substitute: a forged "the user said so" in a
            // tool argument is exactly the input this gate distrusts.
            return new IntentAssessment(IntentStatus.MissingContext, IntentWireNames.NoTrustedInstruction, model);
        }

        // Size before anything else: copying and scanning a payload that can
        // never be sent is work the caller chooses the cost of, and none of it is
        // under the deadline.
        if (!IntentRequest.CouldFit(facts.Arguments))
        {
            return new IntentAssessment(IntentStatus.UnsafeInput, IntentWireNames.RequestTooLarge, model);
        }

        var context = _context;
        var arguments = IntentRequest.Snapshot(facts.Arguments);

        if (IntentRequest.Build(model, context, facts.ToolName, arguments) is null)
        {
            return new IntentAssessment(IntentStatus.UnsafeInput, IntentWireNames.RequestTooLarge, model);
        }

        if (IsSecret(context.Instruction, null) || ContainsSecret(arguments, null))
        {
            return new IntentAssessment(IntentStatus.UnsafeInput, IntentWireNames.SecretDetected, model);
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(_policy.EffectiveTimeout);

        try
        {
            // Started on its own thread: a judge that blocks before returning its
            // task (native inference does) would otherwise hold this one, and the
            // wait below would never be reached. LongRunning, so a stuck judge
            // does not eat the thread pool. WaitAsync as well as the token: a
            // judge that ignores cancellation must still not hold the call.
            var answer = await Task.Factory
                .StartNew(
                    () => _judge.AssessAsync(context, facts.ToolName, arguments, deadline.Token).AsTask(),
                    deadline.Token,
                    TaskCreationOptions.LongRunning,
                    TaskScheduler.Default)
                .Unwrap()
                .WaitAsync(deadline.Token);

            return Checked(answer, model);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return IntentAssessment.TimedOut(model);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // A broken judge is a reason to ask a human, not to proceed or to
            // surface its exception text anywhere.
            return IntentAssessment.Failed(model);
        }
    }

    private static IntentAssessment Checked(IntentAssessment? answer, string model) =>
        answer is not null && IntentWireNames.IsValidPair(answer.Status, answer.Reason)
            ? answer with { ModelRevision = answer.ModelRevision ?? model }
            : IntentAssessment.Invalid(IntentWireNames.UnknownValue, model);

    /// <remarks>
    /// Its own walk rather than <see cref="SecretScanner.RedactJson"/>, which
    /// leaves keys and numbers alone so as not to rewrite them. Nothing is
    /// rewritten here, and a credential used as a key or a card number sent as a
    /// number would reach the judge all the same.
    /// </remarks>
    private bool ContainsSecret(JsonElement element, string? propertyName) => element.ValueKind switch
    {
        // Under a sensitive key the whole subtree is sensitive: in
        // {"password":{"value":...}} the inner name says nothing about the value.
        JsonValueKind.Object => element.EnumerateObject().Any(
            property => IsSecret(property.Name, null) || ContainsSecret(
                property.Value,
                SecretScanner.IsSensitiveField(propertyName) ? propertyName : property.Name)),

        // Items inherit the array's key, as they do in the redactor.
        JsonValueKind.Array => element.EnumerateArray().Any(item => ContainsSecret(item, propertyName)),
        JsonValueKind.String => IsSecret(element.GetString()!, propertyName),
        JsonValueKind.Number => IsSecret(element.GetRawText(), propertyName),
        _ => false,
    };

    private bool IsSecret(string value, string? propertyName) =>
        !SecretScanner.Scan(value, propertyName, _includePii).IsClean;

    /// <remarks>
    /// The rule an approver and the audit log see is the original one when there
    /// was one, because "which rule allowed this" is still the true answer; the
    /// reason and the prompt say what the intent check added. The task excerpt
    /// goes only into the approval note, and only for a channel that does not
    /// pass through the agent's own client: an in-band question is a message to
    /// that client, which may show it to the model.
    /// </remarks>
    private Decision Escalate(Decision decision, ToolCallFacts facts, IntentAssessment assessment)
    {
        var finding = $"{assessment.Status.ToWireName()}/{assessment.Reason}";
        var settings = _policy.Approval!;

        return decision with
        {
            Verdict = Verdict.RequireApproval,
            Reason = $"the intent check could not confirm that this call matches the task the user gave ({finding}), so a human has to approve it.",
            RuleName = decision.RuleName ?? RuleName,
            Source = DecisionSource.Intent,
            Approval = settings with
            {
                Prompt = settings.Prompt ??
                         $"Allow the agent to call '{facts.ToolName}'? The intent check could not confirm it matches the task ({finding}).",
            },
            ApprovalNote = TaskNote(settings.EffectiveMode),
            Trail = decision.Trail is null ? null : [.. decision.Trail, $"intent: {finding} -> require_approval"],
        };
    }
}
