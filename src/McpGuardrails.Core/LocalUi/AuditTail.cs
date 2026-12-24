using System.Text;
using System.Text.Json;
using McpGuardrails.Core.Audit;
using McpGuardrails.Core.Scanners;
using McpGuardrails.Core.Serialization;
using McpGuardrails.Core.Text;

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
            text = ReadTail(stream, maxBytes, out partial);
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
        // A tail begins one byte early (see ReadTail), so its first piece is
        // never a record: either the rest of a line the cut landed in, or the
        // nothing before the newline that ended the line above.
        var first = partial ? 1 : 0;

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

    /// <summary>
    /// The last <paramref name="maxBytes"/> bytes of the stream as it is now,
    /// preceded by one more byte when that leaves older ones out.
    /// </summary>
    /// <remarks>
    /// The length is taken once: proxies keep appending while this reads, and
    /// reading "to the end" would follow them past any bound.
    /// </remarks>
    internal static string ReadTail(Stream stream, long maxBytes, out bool partial)
    {
        var length = stream.Length;
        partial = length > maxBytes;

        // The extra byte says whether the cut fell between two lines, in which
        // case the line after it is whole and must be kept.
        var start = partial ? length - maxBytes - 1 : 0;
        stream.Seek(start, SeekOrigin.Begin);

        var buffer = new byte[length - start];
        var read = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);

        // A byte order mark is not part of the first record.
        var bytes = buffer.AsSpan(0, read);
        return Encoding.UTF8.GetString(bytes.StartsWith(Encoding.UTF8.Preamble) ? bytes[Encoding.UTF8.Preamble.Length..] : bytes);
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
        var scanned = record.Event == "tool_metadata" ? "tool-definition" : "result";
        Add(findings, scanned, record.ScannerHits);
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
            // Free text, and a log written by an earlier version can hold a
            // secret used as an argument name there. Redacted before the cut.
            Reason = Cap(record.DecisionReason is { } reason ? SecretScanner.Redact(reason, includePii: true).Text : null),
            Approval = Cap(record.Approval),
            ApprovalChannel = Cap(record.ApprovalChannel),
            Findings = findings,
            Action = Cap(Actions(
                (scanned, record.ScannerAction),
                ("argument", record.ArgumentHitsAction),
                ("argument-secret", record.ArgumentSecretsAction),
                ("result-secret", record.ResultSecretsAction))),
            DurationMs = record.DurationMs,
            IsError = record.IsError,
        };
    }

    // More than one gate can act on a call - a secret forwarded in the arguments
    // and another redacted in the result - and showing only the first would hide
    // the rest. With several, each says which finding it belongs to.
    private static string? Actions(params ReadOnlySpan<(string Kind, string? Action)> gates)
    {
        var acted = new List<(string Kind, string Action)>();
        foreach (var (kind, action) in gates)
        {
            if (action is not null)
            {
                acted.Add((kind, action));
            }
        }

        return acted.Count switch
        {
            0 => null,
            1 => acted[0].Action,
            _ => string.Join(", ", acted.Select(gate => $"{gate.Kind}: {gate.Action}")),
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

    // Cut first, then escaped, so the work stays bounded however long the field.
    private static string? Cap(string? value) =>
        VisibleText.Escape(value is { Length: > MaxFieldLength }
            ? string.Concat(value.AsSpan(0, SurrogateSafe.HeadLength(value, MaxFieldLength)), "…")
            : value);
}
