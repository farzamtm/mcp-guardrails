using System.Text;
using Microsoft.Win32.SafeHandles;

namespace McpGuardrails.Core.Intent;

/// <summary>A launcher-supplied intent file the proxy refuses to use.</summary>
public sealed class IntentContextException(string message) : Exception(message);

/// <summary>
/// Reads the trusted instruction from the launcher's <c>--intent-file</c>.
/// </summary>
/// <remarks>
/// A file rather than an argument or an environment variable, because command
/// lines are visible to every user through <c>ps</c> and the instruction is the
/// one thing in the system that must not be agent-influenced. The launcher
/// writes it before the agent reads anything, the proxy reads it once before
/// accepting a call, and the launcher may delete it afterwards.
///
/// Every defect is an error rather than a fallback to "no context": an operator
/// who passed a file believes the gate has an instruction, and quietly running
/// without one would turn every selected call into a review nobody expected.
/// </remarks>
public static class IntentContextFile
{
    /// <summary>Largest instruction accepted, in bytes.</summary>
    public const int MaxBytes = 8 * 1024;

    /// <summary>Reads and validates the file.</summary>
    /// <param name="path">Where the launcher wrote the instruction.</param>
    /// <exception cref="IntentContextException">
    /// The file is unreadable, not owner-only, not valid UTF-8, blank or too large.
    /// </exception>
    public static IntentContext Read(string path) => Read(path, checkMode: !OperatingSystem.IsWindows());

    /// <remarks>
    /// <paramref name="checkMode"/> is a parameter so the owner-only check is
    /// tested on every platform and the platform decision is one expression,
    /// not a branch only one CI runner can take. Windows has no mode bits; its
    /// profile-private default location is the launcher's responsibility, as
    /// documented.
    /// </remarks>
    /// <param name="path">Where the launcher wrote the instruction.</param>
    /// <param name="checkMode">Whether to require owner-only permissions.</param>
    /// <param name="opened">
    /// Runs between the open and the permission check, so a test can swap the
    /// path there and prove the check follows the open file, not the name.
    /// </param>
    internal static IntentContext Read(string path, bool checkMode, Action? opened = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        byte[] bytes;

        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            opened?.Invoke();

            // Checked on the handle that is about to be read, not on the path: a
            // second lookup by name could land on a different file.
            if (checkMode)
            {
                RequireOwnerOnly(stream.SafeFileHandle, path);
            }

            // One byte past the limit is enough to know it is too big, without
            // reading a file somebody pointed at something enormous.
            bytes = new byte[MaxBytes + 1];
            var read = stream.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
            Array.Resize(ref bytes, read);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new IntentContextException($"Cannot read the intent file '{path}': {ex.Message}");
        }

        if (bytes.Length > MaxBytes)
        {
            throw new IntentContextException(
                $"The intent file '{path}' is larger than {MaxBytes} bytes. Give the proxy the task, not a transcript.");
        }

        string text;

        try
        {
            text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            throw new IntentContextException($"The intent file '{path}' is not valid UTF-8.");
        }

        // Decoding keeps a byte-order mark as U+FEFF, which is not whitespace to
        // .NET: without this a file holding only a BOM would count as a task.
        text = text.TrimStart('\uFEFF');

        if (string.IsNullOrWhiteSpace(text))
        {
            throw new IntentContextException($"The intent file '{path}' is blank, so there is no instruction to check calls against.");
        }

        return IntentContext.Create(text);
    }

    /// <summary>
    /// Refuses a file other users can read or write: a file the agent's account
    /// could have rewritten is not a trusted source.
    /// </summary>
    private static void RequireOwnerOnly(SafeFileHandle file, string path)
    {
        const UnixFileMode others =
            UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

        // CA1416: the platform decision is the caller's checkMode, made once in
        // Read(string) with OperatingSystem.IsWindows(); the analyzer cannot see
        // through the parameter.
#pragma warning disable CA1416
        var mode = File.GetUnixFileMode(file);
#pragma warning restore CA1416

        if ((mode & others) != 0)
        {
            throw new IntentContextException(
                $"The intent file '{path}' is accessible to other users. Make it owner-only (chmod 600).");
        }
    }
}
