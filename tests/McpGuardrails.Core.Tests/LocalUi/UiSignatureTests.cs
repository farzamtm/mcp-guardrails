using McpGuardrails.Core.LocalUi;

namespace McpGuardrails.Core.Tests.LocalUi;

public sealed class UiSignatureTests
{
    private static readonly byte[] _secret = "0123456789abcdef"u8.ToArray();

    [Fact]
    public void AnAnswersSignature_CoversTheQuestionAndTheAnswer()
    {
        var signed = UiSignature.Answer(_secret, "q"u8.ToArray(), "a"u8.ToArray());

        Assert.NotEqual(signed, UiSignature.Answer(_secret, "other"u8.ToArray(), "a"u8.ToArray()));
        Assert.NotEqual(signed, UiSignature.Answer(_secret, "q"u8.ToArray(), "other"u8.ToArray()));
        Assert.NotEqual(signed, UiSignature.Answer("another-secret-!"u8.ToArray(), "q"u8.ToArray(), "a"u8.ToArray()));
        Assert.NotEqual(UiSignature.Hello(_secret, "a"), signed);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("expected", true)]
    [InlineData("expecteD", false)]
    [InlineData("expected-and-more", false)]
    public void OnlyTheExactSignature_Matches(string? supplied, bool matches)
    {
        Assert.Equal(matches, UiSignature.Matches(supplied, "expected"));
    }
}
