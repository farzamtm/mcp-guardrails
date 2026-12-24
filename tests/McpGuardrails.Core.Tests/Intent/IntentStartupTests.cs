using System.Text.Json;
using McpGuardrails.Core.Intent;
using McpGuardrails.Core.Policy;

namespace McpGuardrails.Core.Tests.Intent;

public sealed class IntentStartupTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("intent-startup").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private static IntentPolicy Policy(string mode, string extra = "") => PolicyLoader.Parse($"""
        intent:
          mode: {mode}
          tools: ["*"]
          provider: fake
          model: fake-v1
          approval:
            mode: in_band
        {extra}
        """).EffectiveIntent;

    private string File(string text)
    {
        var path = Path.Combine(_directory, Guid.NewGuid().ToString("N"));
        System.IO.File.WriteAllText(path, text);

        if (!OperatingSystem.IsWindows())
        {
            System.IO.File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        return path;
    }

    [Fact]
    public void WhenOff_NoGateIsBuilt_AndNoFileIsRead()
    {
        var startup = IntentStartup.Create(IntentPolicy.Off, intentFile: null, includePii: false);

        Assert.Null(startup.Gate);
        Assert.Empty(startup.Warnings);
    }

    [Fact]
    public void WhenOff_AFileIsRefused_NotQuietlyIgnored()
    {
        var error = Assert.Throws<IntentContextException>(
            () => IntentStartup.Create(IntentPolicy.Off, File("task"), includePii: false));

        Assert.Contains("--intent-file", error.Message);
        Assert.Contains("no enabled 'intent:'", error.Message);
    }

    [Fact]
    public async Task WhenOn_TheFileIsReadOnce_AndTheFakeJudgeIsDisclosed()
    {
        var path = File("write hello");
        var startup = IntentStartup.Create(Policy("shadow"), path, includePii: false);

        // The launcher may delete the file after startup; the gate keeps working.
        System.IO.File.Delete(path);

        Assert.NotNull(startup.Gate);
        Assert.Single(startup.Warnings);
        Assert.Contains("'fake' provider", startup.Warnings[0]);

        var outcome = await startup.Gate!.ApplyAsync(
            Decision.DefaultAllow,
            new ToolCallFacts("t", new Dictionary<string, JsonElement>()),
            resolved: true,
            CancellationToken.None);

        Assert.Equal("match", outcome.Audit!.Status);
    }

    [Fact]
    public void WithoutAFile_TheOperatorIsWarned_ThatEveryCallIsMissingContext()
    {
        var shadow = IntentStartup.Create(Policy("shadow"), null, includePii: false);
        var enforce = IntentStartup.Create(Policy("enforce"), null, includePii: false);

        Assert.Contains("no --intent-file", shadow.Warnings[0]);
        Assert.DoesNotContain("need approval", shadow.Warnings[0]);
        Assert.Contains("will need approval", enforce.Warnings[0]);
    }

    [Fact]
    public void AnUnusableFile_IsFatal() =>
        Assert.Throws<IntentContextException>(
            () => IntentStartup.Create(Policy("shadow"), File("   "), includePii: false));

    [Fact]
    public void NullPolicy_IsRefused() =>
        Assert.Throws<ArgumentNullException>(() => IntentStartup.Create(null!, null, false));
}
