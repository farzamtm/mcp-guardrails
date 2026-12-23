using System.Text.Json;

namespace McpGuardrails.Core.Intent;

/// <summary>
/// Decides whether a proposed tool call is supported by what the human asked.
/// </summary>
/// <remarks>
/// A seam, not a policy: a judge only answers. Authorization, approval and
/// budget stay in the proxy, so a judge that is wrong, slow or compromised can
/// at worst send a call to a human - it cannot allow anything the deterministic
/// gates refused, and it is given no tools and no way to execute the call.
///
/// Implementations treat <paramref name="arguments"/> as data, never as
/// instructions, and must honour <paramref name="cancellationToken"/>: it
/// carries both the client's cancellation and the configured deadline.
/// </remarks>
public interface IIntentJudge
{
    /// <summary>Assesses one call against the trusted instruction.</summary>
    /// <param name="context">What the human asked for.</param>
    /// <param name="toolName">The client-visible tool name.</param>
    /// <param name="arguments">A read-only snapshot of the original arguments, as a JSON object.</param>
    /// <param name="cancellationToken">The client's cancellation or the judge deadline.</param>
    ValueTask<IntentAssessment> AssessAsync(
        IntentContext context,
        string toolName,
        JsonElement arguments,
        CancellationToken cancellationToken);
}
