using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using McpGuardrails.Core.Serialization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace McpGuardrails.Core.Audit;

/// <summary>
/// Appends audit records to a newline-delimited JSON file through one background writer.
/// </summary>
/// <remarks>
/// An audit log that silently drops lines is worthless for a security tool - "no
/// record exists" and "nothing happened" would become indistinguishable. So:
///
///   - producers (tool calls) hand records to a BOUNDED channel
///   - a single background consumer owns the file and does all the I/O
///   - a producer WAITS until its own record is written, or learns that it was not
///
/// Without that last wait, a call could be answered normally and its record then
/// lost with the rest of the buffer when the disk fills. The wait is cheap:
/// records queued at that moment share a flush.
///
/// "Written" means handed to the operating system, not forced onto the disk: a
/// killed proxy loses nothing, a machine that loses power may.
///
/// A single consumer also removes all locking: only one thread ever touches the
/// StreamWriter, so there is no synchronisation to get wrong.
///
/// The same reasoning decides what happens when the disk itself fails. Carrying
/// on without a log would leave calls with no evidence, so the sink fails closed
/// instead: the error is logged, IsFaulted turns true, and every WriteAsync from
/// then on throws. See DrainAsync. A disk that stops answering counts as failed
/// too, after DefaultStallTimeout: see GiveUp.
/// </remarks>
public sealed class JsonlAuditSink : IAuditSink
{
    /// <summary>
    /// Records written before a flush. Callers wait for the flush, and under
    /// steady load the queue may never be empty, so it cannot be the only end.
    /// </summary>
    internal const int MaxBatch = 256;

    /// <summary>
    /// How long a caller waits before the disk counts as failed. Far above a slow
    /// write, since the sink does not recover from it.
    /// </summary>
    internal static readonly TimeSpan DefaultStallTimeout = TimeSpan.FromSeconds(30);

    private readonly Channel<PendingRecord> _channel;
    private readonly StreamWriter _writer;
    private readonly Task _drainLoop;

    // Started by the first DisposeAsync and shared by later ones: the writer
    // must not be closed twice at the same time.
    private readonly Lazy<Task> _close;
    private readonly ILogger _logger;
    private readonly string _name;
    private readonly TimeSpan _stallTimeout;

    // Written once by the drain loop, read by any producer thread.
    private volatile Exception? _fault;

    /// <summary>
    /// Opens (or creates) the log file and starts the background writer.
    /// </summary>
    /// <param name="path">File to append to. Parent directories are created.</param>
    /// <param name="capacity">Records buffered before producers start waiting.</param>
    /// <param name="logger">Where a write failure is reported. Must reach stderr, not stdout.</param>
    public JsonlAuditSink(string path, int capacity = 10_000, ILogger? logger = null)
        : this(OpenForAppend(path, capacity), capacity, logger, path)
    {
    }

    /// <summary>
    /// Test seam: writes to an arbitrary stream, so a test can inject one that
    /// fails the way a full or vanished disk does.
    /// </summary>
    internal JsonlAuditSink(
        Stream stream, int capacity, ILogger? logger, string name, TimeSpan? stallTimeout = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(capacity);

        _logger = logger ?? NullLogger.Instance;
        _name = name;
        _stallTimeout = stallTimeout ?? DefaultStallTimeout;

        _channel = Channel.CreateBounded<PendingRecord>(
            new BoundedChannelOptions(capacity)
            {
                FullMode = BoundedChannelFullMode.Wait,
                // Telling the channel there is exactly one consumer lets it use a
                // cheaper internal implementation.
                SingleReader = true,
                SingleWriter = false,
            });

        _writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
        {
            // We flush deliberately at the end of each drained batch instead.
            AutoFlush = false,
        };

        _drainLoop = Task.Run(DrainAsync);

        // On a thread of its own, because closing a file handle blocks: called
        // directly, it could hold the thread that is shutting down.
        _close = new Lazy<Task>(() => Task.Run(DrainAndCloseAsync));
    }

    // Validates before touching the file system, so a bad capacity fails as an
    // argument error rather than as a sharing violation against an open log.
    private static FileStream OpenForAppend(string path, int capacity)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(capacity);

        var directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        // FileMode.Append - never truncate an existing audit log.
        return new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read);
    }

    /// <inheritdoc />
    /// <remarks>
    /// From then on WriteAsync throws, and callers that must not act unaudited
    /// should refuse before acting.
    /// </remarks>
    public bool IsFaulted => _fault is not null;

    /// <inheritdoc />
    /// <remarks>
    /// <paramref name="cancellationToken"/> only covers the wait for room in the
    /// queue. A queued record is written whatever happens to its caller.
    /// </remarks>
    /// <exception cref="AuditLogException">
    /// The record was not written; the inner exception says why.
    /// </exception>
    public async ValueTask WriteAsync(AuditRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);

        try
        {
            await WriteAndConfirmAsync(record, cancellationToken)
                .WaitAsync(_stallTimeout, CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            GiveUp(ex);
            throw NotWritten(ex);
        }
    }

    private async Task WriteAndConfirmAsync(AuditRecord record, CancellationToken cancellationToken)
    {
        // Asynchronous continuations, or the callers would run on the drain loop.
        var written = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        try
        {
            await _channel.Writer
                .WriteAsync(new PendingRecord(record, written), cancellationToken)
                .ConfigureAwait(false);
        }
        catch (ChannelClosedException)
        {
            // Null when the sink was closed rather than broken.
            throw NotWritten(_fault);
        }

        await written.Task.ConfigureAwait(false);
    }

    /// <summary>
    /// Fails closed when the disk stops answering without reporting an error, as
    /// a network share can.
    /// </summary>
    /// <remarks>
    /// The channel is completed WITHOUT the error, so that the drain loop still
    /// writes what was accepted if the disk ever answers again.
    /// </remarks>
    private void GiveUp(TimeoutException stalled)
    {
        _fault = stalled;

        // False when another caller got here first and has already reported it.
        if (_channel.Writer.TryComplete())
        {
            _logger.LogCritical(
                stalled,
                "Audit log '{AuditLog}' has not answered for {Seconds} s. Records may be missing from it. " +
                "Further audited calls will be refused.",
                _name,
                _stallTimeout.TotalSeconds);
        }
    }

    private AuditLogException NotWritten(Exception? cause) =>
        new($"Audit log '{_name}' cannot be written.", cause);

    /// <summary>
    /// The single consumer: drains the channel in batches and flushes once per batch.
    /// </summary>
    /// <remarks>
    /// The nested loop is the point. WaitToReadAsync parks until something arrives;
    /// the inner TryRead loop then takes what is queued, up to MaxBatch. So a
    /// burst of 200 calls costs one flush, not 200, while a single quiet call
    /// still reaches disk immediately.
    /// </remarks>
    private async Task DrainAsync()
    {
        var reader = _channel.Reader;

        // Taken from the queue, not yet known to be written.
        var batch = new List<TaskCompletionSource>();

        try
        {
            while (await reader.WaitToReadAsync().ConfigureAwait(false))
            {
                while (batch.Count < MaxBatch && reader.TryRead(out var pending))
                {
                    batch.Add(pending.Written);

                    // Serializing against the source-generated handle rather than by
                    // Type is what keeps this Native AOT safe.
                    var json = JsonSerializer.Serialize(
                        pending.Record, GuardrailsJsonContext.Default.AuditRecord);

                    await _writer.WriteLineAsync(json).ConfigureAwait(false);
                }

                await _writer.FlushAsync().ConfigureAwait(false);

                batch.ForEach(written => written.SetResult());
                batch.Clear();
            }
        }
        catch (Exception ex)
        {
            // Fail closed. This loop is the only consumer, so if it simply ended
            // every producer - every tool call - would wait forever on a record
            // nobody will ever read. Completing the channel WITH the error makes
            // every later WriteAsync throw at once, and the callers already waiting
            // are told below, so the failure reaches the call path where it can be
            // refused rather than hung.
            //
            // No retry: what breaks a local append - a full disk, a deleted or
            // revoked file - does not heal in milliseconds, and retrying in a loop
            // would only reintroduce the stall this is escaping. Nor
            // is a single unserialisable record skipped: skipping would be exactly
            // the silent gap in the evidence this class exists to rule out.
            //
            // _fault is published before the channel is completed so that anyone
            // who sees a closed channel also sees IsFaulted.
            _fault = ex;
            _channel.Writer.TryComplete(ex);

            while (reader.TryRead(out var pending))
            {
                batch.Add(pending.Written);
            }

            _logger.LogCritical(
                ex,
                "Audit log '{AuditLog}' can no longer be written. {Unwritten} record(s) may be missing " +
                "from it. Further audited calls will be refused.",
                _name,
                batch.Count);

            // After logging, so the reason is reported before any call fails over it.
            batch.ForEach(written => written.SetException(NotWritten(ex)));
        }
    }

    /// <summary>Stops accepting records, drains what is queued, then closes the file.</summary>
    public async ValueTask DisposeAsync()
    {
        // Complete() makes WaitToReadAsync return false once the queue empties,
        // which ends the drain loop cleanly rather than abandoning buffered records.
        _channel.Writer.TryComplete();

        try
        {
            // Only the wait is limited. On a stalled disk the task itself goes on,
            // and closes the file if the disk ever answers again.
            await _close.Value.WaitAsync(_stallTimeout).ConfigureAwait(false);
        }
        catch (TimeoutException ex)
        {
            _logger.LogError(
                ex,
                "Audit log '{AuditLog}' was not closed within {Seconds} s. Records may be missing from it. " +
                "Shutting down without waiting for it.",
                _name,
                _stallTimeout.TotalSeconds);
        }
    }

    // In this order: the drain loop uses the writer until it ends. It handles its
    // own failures, so awaiting it cannot throw.
    private async Task DrainAndCloseAsync()
    {
        await _drainLoop.ConfigureAwait(false);

        try
        {
            await _writer.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // Closing flushes, and after a write failure the flush fails the same
            // way. Shutdown must not throw over that - but it must not hide it
            // either. Logged here because DisposeAsync may have stopped waiting.
            _logger.LogError(ex, "Audit log '{AuditLog}' could not be closed cleanly.", _name);
        }
    }

    /// <summary>A record, and the caller waiting to hear that it was written.</summary>
    private readonly record struct PendingRecord(AuditRecord Record, TaskCompletionSource Written);
}
