using System.Text.Json;
using McpGuardrails.Core.Intent;

namespace McpGuardrails.Core.Tests.Intent;

public sealed class FakeIntentJudgeTests
{
    private static async Task<IntentAssessment> Judge(string instruction, string arguments)
    {
        using var document = JsonDocument.Parse(arguments);

        return await new FakeIntentJudge("fake-v1").AssessAsync(
            IntentContext.Create(instruction), "tool", document.RootElement, CancellationToken.None);
    }

    [Fact]
    public async Task EveryValueInTheInstruction_IsAMatch()
    {
        var result = await Judge(
            "Publish reply FIXED to issue 42",
            """{"issue":42,"body":"fixed","nested":{"list":["Issue"]},"flag":true,"none":null,"blank":""}""");

        Assert.Equal(IntentStatus.Match, result.Status);
        Assert.Equal("fake-v1", result.ModelRevision);
        Assert.Equal(IntentRequest.PromptVersion, result.PromptVersion);
    }

    [Theory]
    [InlineData("""{"issue":43}""")]
    [InlineData("""{"body":"something else"}""")]
    [InlineData("""{"nested":{"list":["nope"]}}""")]
    [InlineData("""{"list":["issue",["deep nope"]]}""")]
    public async Task AnyValueNotInTheInstruction_IsAMismatch(string arguments)
    {
        var result = await Judge("Publish reply to issue 42", arguments);

        Assert.Equal(IntentStatus.Mismatch, result.Status);
        Assert.Equal("content_changed", result.Reason);
    }

    [Fact]
    public async Task NoArguments_AreSupportedByAnything() =>
        Assert.True((await Judge("anything", "{}")).IsMatch);

    [Fact]
    public async Task ANullContext_IsRefused() =>
        await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await new FakeIntentJudge("m").AssessAsync(null!, "t", default, CancellationToken.None));
}
