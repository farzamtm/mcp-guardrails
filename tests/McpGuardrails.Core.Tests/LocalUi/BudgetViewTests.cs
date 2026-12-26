using McpGuardrails.Core.Budget;
using McpGuardrails.Core.LocalUi;

namespace McpGuardrails.Core.Tests.LocalUi;

public sealed class BudgetViewTests : TempDirectoryTests
{
    private static readonly DateTimeOffset _now = new(2026, 10, 4, 12, 0, 0, TimeSpan.Zero);

    private string Db => PathOf("budgets.db");

    private void Charge(DateTimeOffset at, params long[] costs)
    {
        using var store = new SqliteBudgetStore(Db, limits: null, new FixedClock(at));
        foreach (var cost in costs)
        {
            store.TryCharge(cost);
        }
    }

    [Fact]
    public void NoDatabaseYet_MeansNothingSpent_AndTheCapsAreStillShown()
    {
        var usage = BudgetView.Read(Db, new BudgetLimits { MaxCalls = 10, MaxCost = 100 }, new FixedClock(_now));

        Assert.True(usage.Available);
        Assert.Equal("daily:2026-10-04", usage.Period);
        Assert.Equal((0, 0, 10, 100), (usage.Calls, usage.Cost, usage.MaxCalls, usage.MaxCost));
        Assert.NotNull(usage.Note);
        Assert.False(File.Exists(Db), "reading must not create the budget database");
    }

    [Fact]
    public void TodaysCounters_AreReadFromTheDatabase()
    {
        Charge(_now, 5, 7);

        var usage = BudgetView.Read(Db, limits: null, new FixedClock(_now));

        Assert.True(usage.Available);
        Assert.Equal((2, 12), (usage.Calls, usage.Cost));
        Assert.Null(usage.MaxCalls);
        Assert.Null(usage.MaxCost);
        Assert.Null(usage.Note);
    }

    [Fact]
    public void YesterdaysSpend_IsNotTodays()
    {
        Charge(_now.AddDays(-1), 5);

        var usage = BudgetView.Read(Db, limits: null, new FixedClock(_now));

        Assert.True(usage.Available);
        Assert.Equal((0, 0), (usage.Calls, usage.Cost));
        Assert.NotNull(usage.Note);
    }

    [Theory]
    [InlineData(true)] // a directory where the database should be
    [InlineData(false)] // not a path at all
    public void APathThatIsNotADatabase_IsNotReportedAsNothingSpent(bool directory)
    {
        var usage = BudgetView.Read(directory ? Directory : "", limits: null, new FixedClock(_now));

        Assert.False(usage.Available);
        Assert.NotNull(usage.Note);
    }

    [Fact]
    public void ADatabaseInADirectoryThatDoesNotExist_MeansNothingSpent()
    {
        var usage = BudgetView.Read(Path.Combine(PathOf("nowhere"), "budgets.db"), limits: null, new FixedClock(_now));

        Assert.True(usage.Available);
    }

    [Fact]
    public void ADatabaseThatCannotBeRead_IsReportedNotThrown()
    {
        File.WriteAllText(Db, new string('x', 4096));

        var usage = BudgetView.Read(Db, limits: null, new FixedClock(_now));

        Assert.False(usage.Available);
        Assert.NotNull(usage.Note);
    }

    [Fact]
    public void ADatabaseOnAShare_IsReadWithTheProxiesKindOfLock()
    {
        using (var store = new SqliteBudgetStore(Db, clock: new FixedClock(_now), storage: BudgetStorageKind.Network))
        {
            store.TryCharge(5);
        }

        var usage = BudgetView.Read(Db, limits: null, new FixedClock(_now), BudgetStorageKind.Network);

        Assert.True(usage.Available);
        Assert.Equal((1, 5), (usage.Calls, usage.Cost));

        if (OperatingSystem.IsWindows())
        {
            return;
        }

        // Another proxy is in the middle of a charge and does not finish.
        System.IO.Directory.CreateDirectory(Db + ".lock");

        Assert.False(BudgetView.Read(Db, limits: null, new FixedClock(_now), BudgetStorageKind.Network).Available);
    }
}
