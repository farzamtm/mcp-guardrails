namespace McpGuardrails.Core.Hosting;

/// <summary>
/// The part of command-line reading that decides which command runs.
/// </summary>
/// <remarks>
/// In Core rather than beside the command table so that it is unit-tested: a
/// wrong answer here starts a different program from the one the launcher wrote.
/// </remarks>
public static class CommandLine
{
    // Every flag, of any command, that takes the next argument as its value.
    private static readonly HashSet<string> _valueFlags = new(StringComparer.Ordinal)
    {
        "--transport", "--port", "--bind", "--intent-file", "--servers",
        "--policy", "--path", "--client", "--from", "--pack", "--command", "--header",
        "--timeout", "--url", "-o",
    };

    /// <summary>
    /// Where <paramref name="name"/> first appears as a word of its own, or -1.
    /// A flag's value is not one, even when it is spelled like a command:
    /// <c>--intent-file scan</c> names a file.
    /// </summary>
    /// <param name="args">The process arguments.</param>
    /// <param name="name">The command looked for.</param>
    public static int IndexOfCommand(IReadOnlyList<string> args, string name)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(name);

        for (var i = 0; i < args.Count; i++)
        {
            if (_valueFlags.Contains(args[i]))
            {
                // A following flag is not a value; leave it to be read as itself.
                if (i + 1 < args.Count && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                {
                    i++;
                }
            }
            else if (string.Equals(args[i], name, StringComparison.Ordinal))
            {
                return i;
            }
        }

        return -1;
    }
}
