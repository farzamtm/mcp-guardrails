using McpGuardrails.Core.Audit;
using Microsoft.Extensions.Logging;

namespace McpGuardrails.Core.Tests.Audit;

/// <summary>
/// What the sink does when the disk stops cooperating.
/// </summary>
/// <remarks>
/// Every await here carries a timeout. The bug these tests guard against is a
/// HANG, and a test that hangs on regression is far worse than one that fails.
/// </remarks>
public sealed class JsonlAuditSinkFailureTests
{
    private static readonly TimeSpan _timeout = TimeSpan.FromSeconds(10);

    // Long enough for a test to set up, short enough not to slow the suite.
    private static readonly TimeSpan _stall = TimeSpan.FromMilliseconds(300);

    private static AuditRecord Record(int i) => new()
    {
        Timestamp = DateTimeOffset.UnixEpoch,
        Event = "tool_call",
        Tool = $"fs__tool_{i}",
        DurationMs = 1,
        IsError = false,
    };

    /// <summary>
    /// Regression: the drain loop used to die silently on the first I/O error,
    /// after which the bounded channel filled and every producer - every tool
    /// call - blocked forever.
    /// </summary>
    [Fact]
    public async Task WriteFailure_FailsProducersPromptlyInsteadOfHanging()
    {
        await using var sink = new JsonlAuditSink(new FailingStream(), capacity: 1, logger: null, "test");

        var ex = await Assert.ThrowsAsync<AuditLogException>(async () =>
        {
            // Far more than the capacity: without the fix, the third write parks
            // forever and the timeout turns that into a failure.
            for (var i = 0; i < 100; i++)
            {
                await sink.WriteAsync(Record(i)).AsTask().WaitAsync(_timeout);
            }
        });

        Assert.IsType<IOException>(ex.InnerException);
        Assert.True(sink.IsFaulted);
    }

    /// <summary>
    /// A record is only reported as written once it is. Otherwise the call it
    /// belongs to could be answered normally and then be missing from the log.
    /// </summary>
    [Fact]
    public async Task WriteFailure_ReachesEveryCallerStillWaiting_AndIsLogged()
    {
        var stream = new GatedFailingStream();
        var logger = new RecordingLogger();
        var sink = new JsonlAuditSink(stream, capacity: 10, logger, "audit.jsonl");

        // The first record parks the drain loop inside the write...
        List<Task> writes = [sink.WriteAsync(Record(0)).AsTask()];
        await stream.Entered.WaitAsync(_timeout);

        // ...so these three are queued behind it when the write fails.
        writes.AddRange(Enumerable.Range(1, 3).Select(i => sink.WriteAsync(Record(i)).AsTask()));

        Assert.False(sink.IsFaulted);
        Assert.All(writes, write => Assert.False(write.IsCompleted));

        stream.Release.SetResult();

        foreach (var write in writes)
        {
            var ex = await Assert.ThrowsAsync<AuditLogException>(() => write.WaitAsync(_timeout));
            Assert.IsType<IOException>(ex.InnerException);
        }

        // Must not throw even though closing the writer fails the same way the
        // write did.
        await sink.DisposeAsync().AsTask().WaitAsync(_timeout);

        Assert.True(sink.IsFaulted);

        var critical = Assert.Single(logger.Entries, e => e.Level == LogLevel.Critical);
        Assert.IsType<IOException>(critical.Exception);
        Assert.Contains("'audit.jsonl'", critical.Message);
        Assert.Contains("4 record(s)", critical.Message);

        var closing = Assert.Single(logger.Entries, e => e.Level == LogLevel.Error);
        Assert.IsType<IOException>(closing.Exception);
    }

    /// <summary>
    /// Every caller waits for its flush, so a writer that kept collecting while
    /// new records arrive would never answer the first ones.
    /// </summary>
    [Fact]
    public async Task UnderLoad_EarlyRecordsAreConfirmedBeforeTheQueueIsEmpty()
    {
        const int queued = JsonlAuditSink.MaxBatch + 10;
        var stream = new SteppedStream();
        await using var sink = new JsonlAuditSink(stream, capacity: 10_000, logger: null, "test");

        List<Task> writes = [];

        try
        {
            // The first record parks the drain loop in its flush, so the rest queue up.
            var first = sink.WriteAsync(Record(0)).AsTask();
            await stream.Flushing.WaitAsync(_timeout);
            writes.AddRange(Enumerable.Range(1, queued).Select(i => sink.WriteAsync(Record(i)).AsTask()));

            stream.AllowFlushes(2);
            await first.WaitAsync(_timeout);
            await Task.WhenAll(writes.Take(JsonlAuditSink.MaxBatch)).WaitAsync(_timeout);

            Assert.All(writes.Skip(JsonlAuditSink.MaxBatch), write => Assert.False(write.IsCompleted));
        }
        finally
        {
            // Also when the test fails, or disposing the sink would wait forever.
            stream.AllowFlushes(100);
        }

        await Task.WhenAll(writes).WaitAsync(_timeout);
    }

    /// <summary>
    /// A network share can stop answering without ever reporting an error, and a
    /// caller's own cancellation does not reach the audit write.
    /// </summary>
    [Fact]
    public async Task StalledDisk_FailsCallersAndRefusesNewRecords_ButKeepsTheAcceptedOnes()
    {
        var stream = new SteppedStream();
        var logger = new RecordingLogger();
        var sink = new JsonlAuditSink(stream, capacity: 10, logger, "audit.jsonl", _stall);

        try
        {
            List<Task> writes = [sink.WriteAsync(Record(0)).AsTask()];
            await stream.Flushing.WaitAsync(_timeout);
            writes.Add(sink.WriteAsync(Record(1)).AsTask());

            foreach (var write in writes)
            {
                var ex = await Assert.ThrowsAsync<AuditLogException>(() => write.WaitAsync(_timeout));
                Assert.IsType<TimeoutException>(ex.InnerException);
            }

            Assert.True(sink.IsFaulted);

            var refused = await Assert.ThrowsAsync<AuditLogException>(
                () => sink.WriteAsync(Record(2)).AsTask().WaitAsync(_timeout));
            Assert.IsType<TimeoutException>(refused.InnerException);
        }
        finally
        {
            stream.AllowFlushes(100);
        }

        await sink.DisposeAsync().AsTask().WaitAsync(_timeout);

        // Reported once, however many callers were waiting.
        Assert.Single(logger.Entries, e => e.Level == LogLevel.Critical);

        var log = System.Text.Encoding.UTF8.GetString(stream.ToArray());
        Assert.Contains("fs__tool_0", log);
        Assert.Contains("fs__tool_1", log);
        Assert.DoesNotContain("fs__tool_2", log);
    }

    /// <summary>
    /// Otherwise a proxy with a stalled share could never shut down. Closing the
    /// file flushes once more, so it can stall even when every record is written.
    /// </summary>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public async Task StalledDisk_DoesNotBlockShutdown_AndTheFileIsClosedOnceItAnswers(int flushesBeforeTheStall)
    {
        var stream = new SteppedStream();
        var logger = new RecordingLogger();
        var sink = new JsonlAuditSink(stream, capacity: 10, logger, "audit.jsonl", _stall);
        Task write;

        try
        {
            write = sink.WriteAsync(Record(0)).AsTask();
            await stream.Flushing.WaitAsync(_timeout);
            stream.AllowFlushes(flushesBeforeTheStall);

            await sink.DisposeAsync().AsTask().WaitAsync(_timeout);

            var closing = Assert.Single(logger.Entries, e => e.Level == LogLevel.Error);
            Assert.IsType<TimeoutException>(closing.Exception);
            Assert.False(stream.Closed.IsCompleted);

            // Before the disk answers again: the write has its own time limit, and
            // would succeed if the disk came back just ahead of it.
            if (flushesBeforeTheStall > 0)
            {
                await write.WaitAsync(_timeout);
            }
            else
            {
                await Assert.ThrowsAsync<AuditLogException>(() => write.WaitAsync(_timeout));
            }
        }
        finally
        {
            stream.AllowFlushes(100);
        }

        await stream.Closed.WaitAsync(_timeout);
    }

    /// <summary>
    /// Closing a file handle has no asynchronous form, so on a stalled share it
    /// holds its thread. That must not be the thread that is shutting down.
    /// </summary>
    [Fact]
    public async Task CloseThatHoldsItsThread_DoesNotBlockShutdown()
    {
        using var stream = new BlockingCloseStream();
        var logger = new RecordingLogger();
        var sink = new JsonlAuditSink(stream, capacity: 10, logger, "audit.jsonl", _stall);

        try
        {
            // The failure ends the drain loop, so nothing is left to wait for
            // before the file is closed.
            await Assert.ThrowsAsync<AuditLogException>(
                () => sink.WriteAsync(Record(0)).AsTask().WaitAsync(_timeout));

            await Task.Run(() => sink.DisposeAsync().AsTask()).WaitAsync(_timeout);

            var closing = Assert.Single(logger.Entries, e => e.Level == LogLevel.Error);
            Assert.IsType<TimeoutException>(closing.Exception);
        }
        finally
        {
            stream.AllowClose();
        }
    }

    /// <summary>
    /// Shutdown stops waiting for a stalled close, so nobody is left to see how
    /// it ends. A failure must still reach the log.
    /// </summary>
    [Fact]
    public async Task CloseThatFailsAfterShutdownStoppedWaiting_IsStillReported()
    {
        using var stream = new BlockingCloseStream();
        var logger = new RecordingLogger();
        var sink = new JsonlAuditSink(stream, capacity: 10, logger, "audit.jsonl", _stall);

        try
        {
            await Assert.ThrowsAsync<AuditLogException>(
                () => sink.WriteAsync(Record(0)).AsTask().WaitAsync(_timeout));
            await Task.Run(() => sink.DisposeAsync().AsTask()).WaitAsync(_timeout);
        }
        finally
        {
            stream.AllowClose();
        }

        Assert.True(
            SpinWait.SpinUntil(() => logger.HasError<IOException>(), _timeout),
            "The failed close was not reported.");
    }

    /// <summary>
    /// The first close is still using the file after shutdown stopped waiting.
    /// A second one beside it would close the file in the middle of a flush.
    /// </summary>
    [Fact]
    public async Task DisposingAgainDuringAStall_WaitsForTheSameClose()
    {
        var stream = new SteppedStream();
        var logger = new RecordingLogger();
        var sink = new JsonlAuditSink(stream, capacity: 10, logger, "audit.jsonl", _stall);

        try
        {
            await sink.DisposeAsync().AsTask().WaitAsync(_timeout);
            await sink.DisposeAsync().AsTask().WaitAsync(_timeout);

            Assert.False(stream.Closed.IsCompleted);
        }
        finally
        {
            stream.AllowFlushes(100);
        }

        await stream.Closed.WaitAsync(_timeout);
        Assert.False(logger.HasError<InvalidOperationException>());
    }
}

/// <summary>Captures log entries so a test can assert the failure was reported.</summary>
internal sealed class RecordingLogger : ILogger
{
    public List<(LogLevel Level, string Message, Exception? Exception)> Entries { get; } = [];

    /// <summary>Safe to call while the sink may still be logging.</summary>
    public bool HasError<TException>()
        where TException : Exception
    {
        lock (Entries)
        {
            return Entries.Exists(e => e.Level == LogLevel.Error && e.Exception is TException);
        }
    }

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        lock (Entries)
        {
            Entries.Add((logLevel, formatter(state, exception), exception));
        }
    }
}

/// <summary>
/// Fails its first write only once released, so a test can queue records behind
/// a write that is known to be in progress.
/// </summary>
internal sealed class GatedFailingStream : FailingStreamBase
{
    private readonly TaskCompletionSource _entered = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public Task Entered => _entered.Task;

    public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        _entered.TrySetResult();
        await Release.Task;
        throw Fail();
    }
}

/// <summary>Accepts writes, but finishes a flush only when the test allows one.</summary>
internal sealed class SteppedStream : MemoryStream
{
    private readonly SemaphoreSlim _allowed = new(0);
    private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _flushing = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public Task Flushing => _flushing.Task;

    public Task Closed => _closed.Task;

    public void AllowFlushes(int count)
    {
        if (count > 0)
        {
            _allowed.Release(count);
        }
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        _closed.TrySetResult();
    }

    public override async Task FlushAsync(CancellationToken cancellationToken)
    {
        _flushing.TrySetResult();
        await _allowed.WaitAsync(cancellationToken);
    }
}

/// <summary>Fails every write, and then holds the thread that closes it.</summary>
internal sealed class BlockingCloseStream : FailingStreamBase
{
    private readonly ManualResetEventSlim _allowed = new();

    public void AllowClose() => _allowed.Set();

    protected override void Dispose(bool disposing)
    {
        _allowed.Wait();
        base.Dispose(disposing);
    }
}

/// <summary>A stream that fails every write, the way a full disk does.</summary>
internal sealed class FailingStream : FailingStreamBase;

internal abstract class FailingStreamBase : Stream
{
    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush() => throw Fail();

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.FromException(Fail());

    public override void Write(byte[] buffer, int offset, int count) => throw Fail();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        ValueTask.FromException(Fail());

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        Task.FromException(Fail());

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected static IOException Fail() => new("No space left on device");
}
