using McpGuardrails.Core.Scanners;
using McpGuardrails.Core.Text;

namespace McpGuardrails.Core.Intent;

/// <summary>
/// What the human asked for, as captured by a trusted launcher.
/// </summary>
/// <remarks>
/// Immutable and process-scoped: one task per stdio proxy process. The only
/// source is the launcher's <c>--intent-file</c>; nothing the agent controls -
/// arguments, client metadata, tool descriptions, earlier results - can create
/// or alter one, because a model-generated explanation of why a call is fine is
/// exactly what this gate exists not to believe.
///
/// <see cref="ToString"/> is overridden so the instruction cannot leak through a
/// log line, an exception message or a debugger's string view of a record.
/// </remarks>
public sealed record IntentContext
{
    /// <summary>Most characters of the instruction shown to a reviewer.</summary>
    public const int ExcerptLength = 160;

    private IntentContext(string instruction) => Instruction = instruction;

    /// <summary>The human's instruction, trimmed. Never logged or audited.</summary>
    public string Instruction { get; }

    /// <summary>Wraps a non-blank instruction.</summary>
    /// <exception cref="ArgumentException">The instruction is null, empty or whitespace.</exception>
    public static IntentContext Create(string instruction)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(instruction);

        return new IntentContext(instruction.Trim());
    }

    /// <summary>
    /// A short, single-line, secret-free piece of the instruction for the human
    /// reviewer. Never sent to the calling agent.
    /// </summary>
    public string Excerpt(bool includePii)
    {
        var text = SecretScanner.Redact(Instruction, includePii).Text;
        var line = TerminalText.Printable(text);

        return line.Length <= ExcerptLength
            ? line
            : line[..SurrogateSafe.HeadLength(line, ExcerptLength)] + "...";
    }

    /// <inheritdoc />
    public override string ToString() => "IntentContext { Instruction = (withheld) }";
}
