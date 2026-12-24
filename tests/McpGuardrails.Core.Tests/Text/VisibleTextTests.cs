using McpGuardrails.Core.Approval;
using McpGuardrails.Core.Text;

namespace McpGuardrails.Core.Tests.Text;

public sealed class VisibleTextTests
{
    // Written as numbers so no invisible character sits in this source file.
    [Theory]
    [InlineData(0x202E)] // right-to-left override
    [InlineData(0x200B)] // zero-width space
    [InlineData(0x000A)] // line break
    [InlineData(0x0085)] // next line
    [InlineData(0x2028)] // line separator
    [InlineData(0x2029)] // paragraph separator
    [InlineData(0xD800)] // half a surrogate pair
    public void ACharacterThatDoesNotShow_IsSpelledOut(int code)
    {
        var text = "a" + (char)code + "b";

        Assert.Equal($"a\\u{code:X4}b", VisibleText.Escape(text));
    }

    [Fact]
    public void AnInvisibleCharacterOutsideTheBmp_IsSpelledOutToo()
    {
        var tag = char.ConvertFromUtf32(0xE0041);

        Assert.Equal("a\\uDB40\\uDC41", VisibleText.Escape("a" + tag));

        // The quoted form used for arguments has to catch the same ones.
        Assert.DoesNotContain(tag, ApprovalArguments.Quote("a" + tag), StringComparison.Ordinal);
    }

    [Fact]
    public void OrdinaryText_IsUnchanged_AndNullStaysNull()
    {
        var text = "/srv/\u00DCbersicht \U0001F600 'x'";

        Assert.Equal(text, VisibleText.Escape(text));
        Assert.Null(VisibleText.Escape(null));
    }
}
