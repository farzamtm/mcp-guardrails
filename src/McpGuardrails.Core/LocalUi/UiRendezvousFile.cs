using System.Diagnostics.CodeAnalysis;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace McpGuardrails.Core.LocalUi;

/// <summary>Puts the rendezvous file in place and takes it away again.</summary>
/// <remarks>
/// <para>The secret in it is what proves a dashboard's answers come from the
/// dashboard, so it must never be readable by another local user, not even
/// briefly: the file is created with owner-only permissions (mode 0600, or on
/// Windows an access list naming only the current user) rather than written and
/// then restricted. The <em>directory</em> is the operator's to protect: whoever
/// can replace files in it can put a dashboard of their own there.</para>
///
/// <para>Writing and removing happen under one lock file, so a dashboard that is
/// stopping cannot delete the file a newer one has just put there.</para>
/// </remarks>
public static class UiRendezvousFile
{
    private static readonly TimeSpan _lockTimeout = TimeSpan.FromSeconds(5);

    /// <summary>Writes <paramref name="text"/> to <paramref name="path"/>, replacing what is there.</summary>
    /// <remarks>
    /// Written beside the target and moved over it, so a proxy reading at that
    /// moment sees the old file or the new one and never half of either.
    /// </remarks>
    /// <exception cref="IOException">The file cannot be written, or the lock stayed held.</exception>
    /// <exception cref="UnauthorizedAccessException">The location does not allow it.</exception>
    public static void Write(string path, string text)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(text);

        System.IO.Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);

        using var held = Lock(path, _lockTimeout);

        // A name of its own: a leftover or a stranger's file is never reused.
        var temporary = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var writer = new StreamWriter(OpenOwnerOnly(temporary, FileMode.CreateNew)))
            {
                writer.Write(text);
            }

            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            // Nothing to delete after a successful move.
            File.Delete(temporary);
        }
    }

    /// <summary>Removes the file unless a newer dashboard has replaced it.</summary>
    public static void RemoveIfOurs(string path, string written) => RemoveIfOurs(path, written, _lockTimeout);

    internal static void RemoveIfOurs(string path, string written, TimeSpan lockTimeout)
    {
        try
        {
            using var held = Lock(path, lockTimeout);

            if (File.ReadAllText(path) == written)
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Already gone, or not ours to touch. A file left behind names a
            // dead dashboard, which cannot prove itself, so calls are refused.
        }
    }

    /// <summary>Holds the cross-process lock until the stream is disposed.</summary>
    /// <remarks>
    /// The lock file is left in place: deleting it would let one process lock the
    /// old file while another locks a new one of the same name.
    /// </remarks>
    internal static FileStream Lock(string path, TimeSpan timeout)
    {
        var deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;

        while (true)
        {
            try
            {
                return OpenOwnerOnly(path + ".lock", FileMode.OpenOrCreate);
            }
            catch (IOException) when (Environment.TickCount64 < deadline)
            {
                Thread.Sleep(20);
            }
        }
    }

    // Excluded from coverage because each operating system can only run its own
    // half; the tests assert the resulting permissions on every platform.
    [ExcludeFromCodeCoverage]
    private static FileStream OpenOwnerOnly(string path, FileMode mode)
    {
        if (OperatingSystem.IsWindows())
        {
            return OpenForCurrentUserOnly(path, mode);
        }

        return new FileStream(path, new FileStreamOptions
        {
            Mode = mode,
            Access = FileAccess.Write,
            Share = FileShare.None,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
        });
    }

    [ExcludeFromCodeCoverage]
    [SupportedOSPlatform("windows")]
    private static FileStream OpenForCurrentUserOnly(string path, FileMode mode)
    {
        using var identity = WindowsIdentity.GetCurrent();

        // Protected: nothing is inherited from the directory, however permissive.
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(identity.User!, FileSystemRights.FullControl, AccessControlType.Allow));

        return new FileInfo(path).Create(mode, FileSystemRights.FullControl, FileShare.None, 4096, FileOptions.None, security);
    }
}
