namespace McpGuardrails.Core.Budget;

/// <summary>How SQLite journals the budget file.</summary>
public enum BudgetJournalMode
{
    /// <summary>Write-ahead log. The default; needs a local disk.</summary>
    Wal,

    /// <summary>Rollback journal, for a file on a network share.</summary>
    Delete,
}

/// <summary>Reads the journal mode setting.</summary>
/// <remarks>
/// A deployment setting like the file's path, not a policy key: it depends on
/// where the file is stored. WAL keeps its index in memory shared between
/// processes, which SQLite does not support over a network filesystem.
/// </remarks>
public static class BudgetJournal
{
    /// <summary>Parses the setting; unset or blank means <see cref="BudgetJournalMode.Wal"/>.</summary>
    /// <exception cref="FormatException">The value names no supported mode.</exception>
    public static BudgetJournalMode Parse(string? value) =>
        value?.Trim().ToUpperInvariant() switch
        {
            null or "" or "WAL" => BudgetJournalMode.Wal,
            "DELETE" => BudgetJournalMode.Delete,
            _ => throw new FormatException($"'{value}' is not a journal mode; use 'wal' or 'delete'."),
        };
}
