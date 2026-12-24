using System.Text.Json;
using McpGuardrails.Core.Approval;
using McpGuardrails.Core.Audit;
using McpGuardrails.Core.Serialization;

namespace McpGuardrails.Core.Tests.LocalUi;

internal sealed class FixedClock(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}

/// <summary>A throwaway directory, deleted with the test class.</summary>
public abstract class TempDirectoryTests : IDisposable
{
    protected string Directory { get; } = Path.Combine(
        Path.GetTempPath(),
        "guardrails-ui-tests",
        Guid.NewGuid().ToString("N"));

    protected TempDirectoryTests() => System.IO.Directory.CreateDirectory(Directory);

    protected string PathOf(string name) => Path.Combine(Directory, name);

    public void Dispose()
    {
        if (System.IO.Directory.Exists(Directory))
        {
            System.IO.Directory.Delete(Directory, recursive: true);
        }
    }
}

internal static class Records
{
    public static AuditRecord Call(string tool = "fs__read", DateTimeOffset? at = null) => new()
    {
        Timestamp = at ?? new DateTimeOffset(2026, 10, 4, 10, 0, 0, TimeSpan.Zero),
        Event = "tool_call",
        Tool = tool,
        DurationMs = 1.5,
        IsError = false,
    };

    public static string Line(AuditRecord record) =>
        JsonSerializer.Serialize(record, GuardrailsJsonContext.Default.AuditRecord);

    public static WebhookApprovalPayload Question(string id, DateTimeOffset? sentAt = null) => new()
    {
        RequestId = id,
        CallHash = "sha256:abc",
        Tool = "fs__delete_file",
        Rule = "approve-deletes",
        Question = "Delete it?",
        SentAt = sentAt ?? new DateTimeOffset(2026, 10, 4, 10, 0, 0, TimeSpan.Zero),
    };
}
