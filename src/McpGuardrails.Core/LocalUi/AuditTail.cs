using System.Text;
using System.Text.Json;
using McpGuardrails.Core.Audit;
using McpGuardrails.Core.Serialization;

namespace McpGuardrails.Core.LocalUi;

/// <summary>Reads the end of the audit log and projects it for display.</summary>
internal static class AuditTail
{
    /// <summary>Records shown at most.</summary>
    public const int MaxRows = 300;

    /// <summary>Bytes read from the end of the file at most.</summary>
    /// <remarks>
    /// The dashboard re-reads the log every couple of seconds, and the log only
    /// grows. Reading a bounded tail keeps the cost of watching a year-old log
    /// the same as watching a new one.
    /// </remarks>
    public const long MaxBytes = 2 * 1024 * 1024;

    /// <summary>The longest text taken from any one field of a record.</summary>
    internal const int MaxFieldLength = 300;

    /// <summary>The newest <paramref name="maxRows"/> records of the log at <paramref name="path"/>.</summary>
    public static AuditView Read(string path, int maxRows = MaxRows, long maxBytes = MaxBytes)
    {
        string text;
        bool partial;

        try
        {
            // ReadWrite and Delete sharing: the proxy holds the file open for
            // appending, and rotating it must not be blocked by a dashboard.
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var start = Math.Max(0, stream.Length - maxBytes);
            partial = start > 0;
            stream.Seek(start, SeekOrigin.Begin);
            using var reader = new StreamReader(stream, Encoding.UTF8);
            text = reader.ReadToEnd();
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            // No log yet is normal: nothing has been called.
            return AuditView.Empty;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new AuditView { Rows = [], Error = "The audit log could not be read." };
        }

        var lines = text.Split('\n');
        var first = 0;
        if (partial)
        {
            // The cut landed mid-line; that line is not a record.
            first = 1;
        }

        var rows = new List<AuditRow>();
        var skipped = 0;
        var truncated = partial;

        for (var i = lines.Length - 1; i >= first; i--)
        {
            if (string.IsNullOrWhiteSpace(lines[i]))
            {
                continue;
            }

            if (rows.Count == maxRows)
            {
                truncated = true;
                break;
            }

            AuditRecord? record;
            try
            {
                record = JsonSerializer.Deserialize(lines[i], GuardrailsJsonContext.Default.AuditRecord);
            }
            catch (JsonException)
            {
                record = null;
            }

            if (record is null)
            {
                skipped++;
                continue;
            }

            rows.Add(Project(record));
        }

        return new AuditView { Rows = rows, Skipped = skipped, Truncated = truncated };
    }

    /// <summary>How many times each finding occurs among <paramref name="rows"/>, most frequent first.</summary>
    public static IReadOnlyList<FindingCount> Count(IEnumerable<AuditRow> rows) =>
        [.. rows
            .SelectMany(row => row.Findings)
            .GroupBy(finding => finding)
            .Select(group => new FindingCount { Kind = group.Key.Kind, Name = group.Key.Name, Count = group.Count() })
            .OrderByDescending(count => count.Count)
            .ThenBy(count => count.Kind, StringComparer.Ordinal)
            .ThenBy(count => count.Name, StringComparer.Ordinal)];

    internal static AuditRow Project(AuditRecord record)
    {
        var findings = new List<FindingRef>();

        // A tool_metadata event is the scanner reading a tool's definition; on a
        // call it is reading the result. Same detectors, different place, and
        // the place is what tells a reader whether the server or one answer is
        // suspect.
        Add(findings, record.Event == "tool_metadata" ? "tool-definition" : "result", record.ScannerHits);
        Add(findings, "argument", record.ArgumentHits);
        Add(findings, "argument-secret", record.ArgumentSecrets);
        Add(findings, "result-secret", record.ResultSecrets);

        if (record.PinChange is { } change)
        {
            findings.Add(new FindingRef("pin", Cap(change)!));
        }

        return new AuditRow
        {
            Timestamp = record.Timestamp,
            Event = Cap(record.Event)!,
            Tool = Cap(record.Tool),
            Server = Cap(record.Server),
            Principal = Cap(record.Principal),
            Decision = Cap(record.Decision),
            Rule = Cap(record.Rule),
            Reason = Cap(record.DecisionReason),
            Approval = Cap(record.Approval),
            ApprovalChannel = Cap(record.ApprovalChannel),
            Findings = findings,
            Action = Cap(record.ScannerAction ?? record.ArgumentHitsAction ?? record.ArgumentSecretsAction ?? record.ResultSecretsAction),
            DurationMs = record.DurationMs,
            IsError = record.IsError,
        };
    }

    private static void Add(List<FindingRef> findings, string kind, IReadOnlyList<string>? names)
    {
        if (names is null)
        {
            return;
        }

        findings.AddRange(names.Select(name => new FindingRef(kind, Cap(name)!)));
    }

    private static string? Cap(string? value) =>
        value is { Length: > MaxFieldLength } ? string.Concat(value.AsSpan(0, MaxFieldLength), "…") : value;
}
