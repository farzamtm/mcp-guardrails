using System.Text.Json.Serialization;
using McpGuardrails.Core.Approval;

namespace McpGuardrails.Core.LocalUi;

/// <summary>Everything the dashboard shows, in one response the page polls for.</summary>
/// <remarks>
/// One document rather than an endpoint per panel: the page redraws all of it
/// every couple of seconds, and a single read means the audit rows, the findings
/// counted from them and the pending approvals all describe the same moment.
/// </remarks>
internal sealed record DashboardState
{
    [JsonPropertyName("generated_at")]
    public required DateTimeOffset GeneratedAt { get; init; }

    [JsonPropertyName("audit")]
    public required AuditView Audit { get; init; }

    [JsonPropertyName("findings")]
    public required IReadOnlyList<FindingCount> Findings { get; init; }

    [JsonPropertyName("budget")]
    public required BudgetUsage Budget { get; init; }

    [JsonPropertyName("approvals")]
    public required IReadOnlyList<WebhookApprovalPayload> Approvals { get; init; }
}

/// <summary>The newest audit records, reduced to what is safe and useful to display.</summary>
internal sealed record AuditView
{
    /// <summary>Newest first.</summary>
    [JsonPropertyName("rows")]
    public required IReadOnlyList<AuditRow> Rows { get; init; }

    /// <summary>Lines that were not records this version understands.</summary>
    [JsonPropertyName("skipped")]
    public int Skipped { get; init; }

    /// <summary>True when older records exist than the ones shown.</summary>
    [JsonPropertyName("truncated")]
    public bool Truncated { get; init; }

    /// <summary>Set when the log exists but could not be read.</summary>
    [JsonPropertyName("error")]
    public string? Error { get; init; }

    public static AuditView Empty { get; } = new() { Rows = [] };
}

/// <summary>One audit record as the dashboard shows it.</summary>
/// <remarks>
/// A projection, not the record: the arguments, the free-text error and the
/// upstream identity are left out on purpose. The log redacts secrets before it
/// writes them, but a page that is open on a screen, and polled by script, is a
/// wider audience than a file only its owner reads, so it gets the shape of each
/// call and the names of what was found - never what the call carried.
/// </remarks>
internal sealed record AuditRow
{
    [JsonPropertyName("ts")]
    public required DateTimeOffset Timestamp { get; init; }

    [JsonPropertyName("event")]
    public required string Event { get; init; }

    [JsonPropertyName("tool")]
    public string? Tool { get; init; }

    [JsonPropertyName("server")]
    public string? Server { get; init; }

    [JsonPropertyName("principal")]
    public string? Principal { get; init; }

    [JsonPropertyName("decision")]
    public string? Decision { get; init; }

    [JsonPropertyName("rule")]
    public string? Rule { get; init; }

    [JsonPropertyName("reason")]
    public string? Reason { get; init; }

    [JsonPropertyName("approval")]
    public string? Approval { get; init; }

    [JsonPropertyName("approval_channel")]
    public string? ApprovalChannel { get; init; }

    [JsonPropertyName("findings")]
    public required IReadOnlyList<FindingRef> Findings { get; init; }

    /// <summary>What the proxy did about the findings: annotated, redacted, blocked, audited...</summary>
    [JsonPropertyName("action")]
    public string? Action { get; init; }

    [JsonPropertyName("duration_ms")]
    public double DurationMs { get; init; }

    [JsonPropertyName("is_error")]
    public bool IsError { get; init; }
}

/// <summary>One detector or check that fired on a record.</summary>
/// <param name="Kind">Where it fired: result, tool-definition, argument, argument-secret, result-secret or pin.</param>
/// <param name="Name">The detector's name, e.g. <c>instruction-override</c> or <c>aws-access-key</c>.</param>
internal sealed record FindingRef(
    [property: JsonPropertyName("kind")] string Kind,
    [property: JsonPropertyName("name")] string Name);

/// <summary>How often a finding occurred among the records shown.</summary>
internal sealed record FindingCount
{
    [JsonPropertyName("kind")]
    public required string Kind { get; init; }

    [JsonPropertyName("name")]
    public required string Name { get; init; }

    [JsonPropertyName("count")]
    public required int Count { get; init; }
}

/// <summary>Today's daily budget, as the budget database holds it.</summary>
/// <remarks>
/// Only the daily counters: they are the ones that live in a file another
/// process can read. Session and per-principal budgets are counted in the
/// serving proxy's memory, where the dashboard cannot see them.
/// </remarks>
internal sealed record BudgetUsage
{
    [JsonPropertyName("available")]
    public required bool Available { get; init; }

    /// <summary>The UTC day the numbers are for, e.g. <c>daily:2026-10-04</c>.</summary>
    [JsonPropertyName("period")]
    public required string Period { get; init; }

    [JsonPropertyName("calls")]
    public long Calls { get; init; }

    [JsonPropertyName("cost")]
    public long Cost { get; init; }

    [JsonPropertyName("max_calls")]
    public long? MaxCalls { get; init; }

    [JsonPropertyName("max_cost")]
    public long? MaxCost { get; init; }

    [JsonPropertyName("note")]
    public string? Note { get; init; }
}

/// <summary>What the page posts when the user answers a pending approval.</summary>
internal sealed record UiDecision
{
    [JsonPropertyName("request_id")]
    public string? RequestId { get; init; }

    [JsonPropertyName("decision")]
    public string? Decision { get; init; }
}
