using McpGuardrails.Core.Intent;
using McpGuardrails.Core.Tests.Scanners;

namespace McpGuardrails.Core.Tests.Intent;

public sealed class IntentContextTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("intent-context").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private string Write(byte[] content, UnixFileMode? mode = null)
    {
        var path = Path.Combine(_directory, Guid.NewGuid().ToString("N"));
        File.WriteAllBytes(path, content);

        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, mode ?? (UnixFileMode.UserRead | UnixFileMode.UserWrite));
        }

        return path;
    }

    [Fact]
    public void TheInstruction_IsTrimmed_AndNeverPrinted()
    {
        var context = IntentContext.Create("  publish it \n");

        Assert.Equal("publish it", context.Instruction);
        Assert.DoesNotContain("publish", context.ToString());
        Assert.DoesNotContain("publish", $"{context}");
    }

    [Theory]
    [InlineData("")]
    [InlineData("  \n")]
    public void ABlankInstruction_IsRefused(string text) =>
        Assert.Throws<ArgumentException>(() => IntentContext.Create(text));

    [Fact]
    public void TheExcerpt_IsOneLine_AndTruncated()
    {
        var context = IntentContext.Create("first line\nsecond \u001b[31mred" + new string('x', 300));

        var excerpt = context.Excerpt(includePii: false);

        Assert.DoesNotContain('\n', excerpt);
        Assert.DoesNotContain('\u001b', excerpt);
        Assert.EndsWith("...", excerpt);
        Assert.Equal(IntentContext.ExcerptLength + 3, excerpt.Length);
    }

    [Fact]
    public void AShortExcerpt_IsLeftAlone() =>
        Assert.Equal("publish it", IntentContext.Create("publish it").Excerpt(includePii: false));

    [Fact]
    public void TheExcerpt_NeverCarriesASecret()
    {
        var excerpt = IntentContext.Create("use " + SecretSamples.AwsAccessKey).Excerpt(includePii: false);

        Assert.DoesNotContain(SecretSamples.AwsAccessKey, excerpt);
    }

    // ------------------------------------------------------------------ file

    [Fact]
    public void AnOwnerOnlyFile_IsRead() =>
        Assert.Equal("Draft a reply.", IntentContextFile.Read(Write("Draft a reply.\n"u8.ToArray())).Instruction);

    [Fact]
    public void AMissingFile_IsRefused()
    {
        var error = Assert.Throws<IntentContextException>(
            () => IntentContextFile.Read(Path.Combine(_directory, "missing")));

        Assert.Contains("Cannot read the intent file", error.Message);
    }

    [Fact]
    public void ADirectory_IsRefused() =>
        Assert.Throws<IntentContextException>(() => IntentContextFile.Read(_directory, checkMode: false));

    [Theory]
    [InlineData("")]
    [InlineData("   \n\t")]
    public void ABlankFile_IsRefused(string text) =>
        Assert.Contains("blank", Assert.Throws<IntentContextException>(
            () => IntentContextFile.Read(Write(System.Text.Encoding.UTF8.GetBytes(text)))).Message);

    [Fact]
    public void AnOversizedFile_IsRefused_ButTheLimitItselfIsFine()
    {
        var atLimit = Write(System.Text.Encoding.UTF8.GetBytes(new string('a', IntentContextFile.MaxBytes)));
        var over = Write(System.Text.Encoding.UTF8.GetBytes(new string('a', IntentContextFile.MaxBytes + 1)));

        Assert.Equal(IntentContextFile.MaxBytes, IntentContextFile.Read(atLimit).Instruction.Length);
        Assert.Contains("larger than", Assert.Throws<IntentContextException>(() => IntentContextFile.Read(over)).Message);
    }

    [Fact]
    public void InvalidUtf8_IsRefused() =>
        Assert.Contains("UTF-8", Assert.Throws<IntentContextException>(
            () => IntentContextFile.Read(Write([0x61, 0xFF, 0x62]))).Message);

    [Fact]
    public void AFileOtherUsersCanReadOrWrite_IsRefused()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        foreach (var mode in new[]
        {
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupWrite,
        })
        {
            var path = Write("task"u8.ToArray(), mode);

            Assert.Contains("owner-only", Assert.Throws<IntentContextException>(() => IntentContextFile.Read(path)).Message);

            // The check is the mode and only the mode.
            Assert.Equal("task", IntentContextFile.Read(path, checkMode: false).Instruction);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("  \n")]
    public void AByteOrderMark_IsNotAnInstruction(string rest)
    {
        byte[] bytes = [0xEF, 0xBB, 0xBF, .. System.Text.Encoding.UTF8.GetBytes(rest)];

        Assert.Contains("blank", Assert.Throws<IntentContextException>(
            () => IntentContextFile.Read(Write(bytes))).Message);
    }

    [Fact]
    public void AByteOrderMark_IsNotPartOfTheInstruction() =>
        Assert.Equal("task", IntentContextFile.Read(Write([0xEF, 0xBB, 0xBF, .. "task"u8])).Instruction);

    [Fact]
    public void TheExcerpt_DoesNotSplitASurrogatePair()
    {
        var head = new string('x', IntentContext.ExcerptLength - 1);

        var excerpt = IntentContext.Create(head + "\U0001F600 and more").Excerpt(includePii: false);

        Assert.Equal(head + "...", excerpt);
    }

    [Fact]
    public void ThePermissionCheck_FollowsTheOpenedFile_NotThePath()
    {
        // Windows has no mode bits, and does not let an open file be replaced.
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        const UnixFileMode shared = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherWrite;
        var path = Write("loose"u8.ToArray(), shared);
        var tidy = Write("tidy"u8.ToArray());

        var error = Assert.Throws<IntentContextException>(
            () => IntentContextFile.Read(path, checkMode: true, () => File.Move(tidy, path, overwrite: true)));

        Assert.Contains("owner-only", error.Message);
    }

    [Fact]
    public void ABlankPath_IsAnArgumentError() =>
        Assert.Throws<ArgumentException>(() => IntentContextFile.Read(" "));
}
