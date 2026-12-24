using McpGuardrails.Core.Approval;

namespace McpGuardrails.Core.LocalUi;

/// <summary>The questions waiting for a person, and the proxy requests blocked on them.</summary>
/// <remarks>
/// Each question is one open HTTP request from a proxy. It stays open until the
/// person answers or the proxy gives up - the proxy's own deadline, a client
/// that went away - and giving up removes it from the list, so the page never
/// offers an approval for a call that has already been refused.
/// </remarks>
internal sealed class ApprovalInbox
{
    /// <summary>Questions held at once.</summary>
    /// <remarks>
    /// Only a proxy holding the secret can ask, and a person can answer a few at
    /// a time. A runaway agent asking in a loop should fill a list and be refused,
    /// not grow without bound.
    /// </remarks>
    internal const int MaxPending = 64;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, Entry> _pending = new(StringComparer.Ordinal);

    private sealed record Entry(WebhookApprovalPayload Request, TaskCompletionSource<bool> Answer);

    /// <summary>Holds the question until it is answered.</summary>
    /// <returns>
    /// True to approve, false to deny, or null when the question could not be
    /// accepted: the inbox is full, or the id is already waiting. A duplicate is
    /// refused rather than replacing the first, so a second request cannot take
    /// over, or cancel, one a person is looking at.
    /// </returns>
    /// <exception cref="OperationCanceledException">The proxy stopped waiting.</exception>
    public async Task<bool?> AskAsync(WebhookApprovalPayload request, CancellationToken cancellationToken)
    {
        var entry = new Entry(request, new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously));

        lock (_gate)
        {
            if (_pending.Count >= MaxPending || !_pending.TryAdd(request.RequestId, entry))
            {
                return null;
            }
        }

        try
        {
            using var registration = cancellationToken.Register(() => entry.Answer.TrySetCanceled(cancellationToken));
            return await entry.Answer.Task;
        }
        finally
        {
            lock (_gate)
            {
                _pending.Remove(request.RequestId);
            }
        }
    }

    /// <summary>Answers a waiting question; false when no such question is waiting.</summary>
    public bool Decide(string requestId, bool approve)
    {
        Entry? entry;
        lock (_gate)
        {
            _pending.TryGetValue(requestId, out entry);
        }

        return entry?.Answer.TrySetResult(approve) ?? false;
    }

    /// <summary>The questions waiting now, oldest first.</summary>
    public IReadOnlyList<WebhookApprovalPayload> Snapshot()
    {
        lock (_gate)
        {
            return [.. _pending.Values.Select(entry => entry.Request).OrderBy(request => request.SentAt)];
        }
    }
}
