using McpGuardrails.Core.Hosting;

namespace McpGuardrails.Core.Tests.Hosting;

public sealed class CommandLineTests
{
    private static int IndexOf(string commandLine, string name) =>
        CommandLine.IndexOfCommand(commandLine.Split(' ', StringSplitOptions.RemoveEmptyEntries), name);

    [Theory]
    [InlineData("scan", "scan", 0)]
    [InlineData("--explain scan", "scan", 1)]
    [InlineData("--intent-file scan", "scan", -1)]
    [InlineData("--intent-file policy", "policy", -1)]
    [InlineData("--servers pins list-upstream", "pins", -1)]
    [InlineData("--servers pins pins list", "pins", 2)]
    [InlineData("--servers --explain scan", "scan", 2)]
    [InlineData("--intent-file", "scan", -1)]
    [InlineData("pins accept fs import", "pins", 0)]
    [InlineData("--servers ui", "ui", -1)]
    [InlineData("-o ui init", "ui", -1)]
    [InlineData("--url ui", "ui", -1)]
    public void AFlagsValue_IsNotACommand(string commandLine, string name, int expected) =>
        Assert.Equal(expected, IndexOf(commandLine, name));

    [Fact]
    public void NullsAreRefused()
    {
        Assert.Throws<ArgumentNullException>(() => CommandLine.IndexOfCommand(null!, "scan"));
        Assert.Throws<ArgumentNullException>(() => CommandLine.IndexOfCommand([], null!));
    }
}
