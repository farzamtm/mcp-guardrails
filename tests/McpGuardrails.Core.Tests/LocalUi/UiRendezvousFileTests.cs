using System.Security.AccessControl;
using System.Security.Principal;
using McpGuardrails.Core.LocalUi;

namespace McpGuardrails.Core.Tests.LocalUi;

public sealed class UiRendezvousFileTests : TempDirectoryTests
{
    private string Target => Path.Combine(PathOf("config"), "ui.json");

    private static void AssertOwnerOnly(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            using var identity = WindowsIdentity.GetCurrent();
            var security = new FileInfo(path).GetAccessControl();
            var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>()
                .ToList();

            Assert.True(security.AreAccessRulesProtected, "nothing is inherited from the directory");
            // A loop rather than Assert.All: a lambda loses the platform guard.
            foreach (var rule in rules)
            {
                Assert.Equal(identity.User, rule.IdentityReference);
            }
        }
        else
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
        }
    }

    [Fact]
    public void Write_CreatesTheDirectory_AndAFileOnlyItsOwnerCanRead()
    {
        UiRendezvousFile.Write(Target, "first");

        Assert.Equal("first", File.ReadAllText(Target));
        AssertOwnerOnly(Target);
    }

    [Fact]
    public void Write_ReplacesTheFile_AndLeavesNoTemporaryBehind()
    {
        UiRendezvousFile.Write(Target, "first");
        UiRendezvousFile.Write(Target, "second");

        Assert.Equal("second", File.ReadAllText(Target));
        Assert.Empty(System.IO.Directory.GetFiles(PathOf("config"), "*.tmp"));
        AssertOwnerOnly(Target);
    }

    [Fact]
    public async Task CompetingWriters_AllSucceed_AndOneWins()
    {
        var written = Enumerable.Range(0, 8).Select(i => $"dashboard-{i}").ToList();

        await Task.WhenAll(written.Select(text => Task.Run(() => UiRendezvousFile.Write(Target, text))));

        Assert.Contains(File.ReadAllText(Target), written);
        Assert.Empty(System.IO.Directory.GetFiles(PathOf("config"), "*.tmp"));
    }

    [Fact]
    public void RemoveIfOurs_RemovesOnlyWhatThisDashboardWrote()
    {
        UiRendezvousFile.Write(Target, "newer");

        UiRendezvousFile.RemoveIfOurs(Target, "older");
        Assert.True(File.Exists(Target));

        UiRendezvousFile.RemoveIfOurs(Target, "newer");
        Assert.False(File.Exists(Target));

        // Gone already, and in a directory that does not exist: both are quiet.
        UiRendezvousFile.RemoveIfOurs(Target, "newer");
        UiRendezvousFile.RemoveIfOurs(Path.Combine(PathOf("nowhere"), "ui.json"), "newer", TimeSpan.Zero);
    }

    [Fact]
    public async Task RemoveIfOurs_WaitsForTheWriterHoldingTheLock()
    {
        UiRendezvousFile.Write(Target, "older");
        Task removal;

        using (UiRendezvousFile.Lock(Target, TimeSpan.Zero))
        {
            removal = Task.Run(() => UiRendezvousFile.RemoveIfOurs(Target, "older"));
            await Task.Delay(100);
            Assert.False(removal.IsCompleted);

            // What a newer dashboard does while it holds the lock.
            File.WriteAllText(Target, "newer");
        }

        await removal;
        Assert.Equal("newer", File.ReadAllText(Target));
    }

    [Fact]
    public void ALockThatStaysHeld_FailsAWrite_AndLeavesTheFileOnRemoval()
    {
        UiRendezvousFile.Write(Target, "ours");
        using var held = UiRendezvousFile.Lock(Target, TimeSpan.Zero);

        Assert.Throws<IOException>(() => UiRendezvousFile.Lock(Target, TimeSpan.FromMilliseconds(30)));
        UiRendezvousFile.RemoveIfOurs(Target, "ours", TimeSpan.Zero);

        Assert.True(File.Exists(Target));
    }

    [Fact]
    public void Arguments_AreRequired()
    {
        Assert.Throws<ArgumentNullException>(() => UiRendezvousFile.Write(null!, "x"));
        Assert.Throws<ArgumentNullException>(() => UiRendezvousFile.Write(Target, null!));
    }
}
