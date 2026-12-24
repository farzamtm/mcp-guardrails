using McpGuardrails.Core.LocalUi;

namespace McpGuardrails.Core.Tests.LocalUi;

public sealed class ApprovalInboxTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ADecision_ReleasesTheWaitingRequest_AndEmptiesTheInbox(bool approve)
    {
        var inbox = new ApprovalInbox();
        var waiting = inbox.AskAsync(Records.Question("one"), CancellationToken.None);

        Assert.Equal(["one"], inbox.Snapshot().Select(question => question.RequestId));
        Assert.True(inbox.Decide("one", approve));

        Assert.Equal(approve, await waiting);
        Assert.Empty(inbox.Snapshot());
    }

    [Fact]
    public void AnswersToQuestionsNobodyAsked_AreRefused()
    {
        Assert.False(new ApprovalInbox().Decide("nothing", approve: true));
    }

    [Fact]
    public async Task ASecondQuestionWithTheSameId_IsRefused_AndDoesNotDisturbTheFirst()
    {
        var inbox = new ApprovalInbox();
        var first = inbox.AskAsync(Records.Question("same"), CancellationToken.None);

        Assert.Null(await inbox.AskAsync(Records.Question("same"), CancellationToken.None));

        Assert.Single(inbox.Snapshot());
        Assert.True(inbox.Decide("same", approve: true));
        Assert.True(await first);
    }

    [Fact]
    public async Task AFullInbox_RefusesFurtherQuestions()
    {
        var inbox = new ApprovalInbox();
        using var stop = new CancellationTokenSource();
        var held = Enumerable.Range(0, ApprovalInbox.MaxPending)
            .Select(i => inbox.AskAsync(Records.Question($"q{i}"), stop.Token))
            .ToList();

        Assert.Null(await inbox.AskAsync(Records.Question("one-too-many"), CancellationToken.None));

        await stop.CancelAsync();
        foreach (var task in held)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task);
        }

        Assert.Empty(inbox.Snapshot());
    }

    [Fact]
    public async Task AProxyThatStopsWaiting_TakesItsQuestionOffTheList()
    {
        var inbox = new ApprovalInbox();
        using var gone = new CancellationTokenSource();
        var waiting = inbox.AskAsync(Records.Question("withdrawn"), gone.Token);

        await gone.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
        Assert.Empty(inbox.Snapshot());
        Assert.False(inbox.Decide("withdrawn", approve: true), "there is nothing left to approve");
    }

    [Fact]
    public async Task QuestionsAreListedOldestFirst()
    {
        var inbox = new ApprovalInbox();
        var t0 = new DateTimeOffset(2026, 10, 4, 10, 0, 0, TimeSpan.Zero);
        using var stop = new CancellationTokenSource();
        var held = new[]
        {
            inbox.AskAsync(Records.Question("late", t0.AddMinutes(5)), stop.Token),
            inbox.AskAsync(Records.Question("early", t0), stop.Token),
        };

        Assert.Equal(["early", "late"], inbox.Snapshot().Select(question => question.RequestId));

        await stop.CancelAsync();
        foreach (var task in held)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task);
        }
    }
}
