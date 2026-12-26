using McpGuardrails.Core.Budget;
using Microsoft.Data.Sqlite;

namespace McpGuardrails.Core.LocalUi;

/// <summary>Reads today's daily budget counters without being able to change them.</summary>
internal static class BudgetView
{
    /// <param name="path">The budget database the serving proxies charge.</param>
    /// <param name="limits">The policy's daily caps, or null when it has none.</param>
    /// <param name="clock">Where "today" comes from.</param>
    /// <param name="storage">What the file is on: a reader has to use the proxies' kind of lock.</param>
    public static BudgetUsage Read(
        string path,
        BudgetLimits? limits,
        TimeProvider clock,
        BudgetStorageKind storage = BudgetStorageKind.Local)
    {
        var period = SqliteBudgetStore.PeriodKey(clock.GetUtcNow());

        BudgetUsage Usage(bool available, long calls, long cost, string? note) => new()
        {
            Available = available,
            Period = period,
            Calls = calls,
            Cost = cost,
            MaxCalls = limits?.MaxCalls,
            MaxCost = limits?.MaxCost,
            Note = note,
        };

        const string unreadable = "The budget database could not be read.";

        try
        {
            // Not File.Exists, which also answers false for a directory or a
            // file it may not look at, and would report those as nothing spent.
            if (File.GetAttributes(path).HasFlag(FileAttributes.Directory))
            {
                return Usage(false, 0, 0, unreadable);
            }

            // Read-only, so the dashboard can never create the file, add a table
            // to it or alter a counter: it is a window onto the budget, not a
            // second writer to it.
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path,
                Mode = SqliteOpenMode.ReadOnly,
                Vfs = BudgetStorage.FileLayer(storage, OperatingSystem.IsWindows()),
                DefaultTimeout = SqliteBudgetStore.BusyTimeoutMilliseconds / 1000,
                Pooling = false,
            }.ToString());
            connection.Open();

            using var command = connection.CreateCommand();
            command.CommandText = "SELECT calls, cost FROM budget_spend WHERE period = $period;";
            command.Parameters.AddWithValue("$period", period);

            using var reader = command.ExecuteReader();
            return reader.Read()
                ? Usage(true, reader.GetInt64(0), reader.GetInt64(1), null)
                : Usage(true, 0, 0, "Nothing has been charged today.");
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return Usage(true, 0, 0, "Nothing has been charged yet.");
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or ArgumentException)
        {
            return Usage(false, 0, 0, unreadable);
        }
    }
}
