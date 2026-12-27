namespace McpGuardrails.Core.Budget;

/// <summary>What kind of storage the budget file is on.</summary>
public enum BudgetStorageKind
{
    /// <summary>A local disk. The default.</summary>
    Local,

    /// <summary>A network share, such as Azure Files.</summary>
    Network,
}

/// <summary>Reads the storage setting and says how SQLite has to treat the file.</summary>
/// <remarks>
/// A deployment setting like the file's path, not a policy key: it depends on
/// where the file is stored. Two things fail on a share. WAL keeps its index in
/// memory shared between processes, which cannot span machines. And SQLite's
/// byte-range locks are unreliable there, so two proxies could overwrite each
/// other's charges.
/// </remarks>
public static class BudgetStorage
{
    /// <summary>Parses the setting; unset or blank means <see cref="BudgetStorageKind.Local"/>.</summary>
    /// <exception cref="FormatException">The value names no known kind.</exception>
    public static BudgetStorageKind Parse(string? value) =>
        value?.Trim().ToUpperInvariant() switch
        {
            null or "" or "LOCAL" => BudgetStorageKind.Local,
            "NETWORK" => BudgetStorageKind.Network,
            _ => throw new FormatException($"'{value}' is not a kind of storage; use 'local' or 'network'."),
        };

    /// <summary>The SQLite file layer to use, or null for the platform's own.</summary>
    /// <remarks>
    /// <c>unix-dotfile</c> takes the lock by creating a directory beside the
    /// file, which a file server does atomically. SQLite only has it on Unix;
    /// Windows locks files on a share natively.
    /// </remarks>
    internal static string? FileLayer(BudgetStorageKind kind, bool windows) =>
        kind == BudgetStorageKind.Network && !windows ? "unix-dotfile" : null;
}
