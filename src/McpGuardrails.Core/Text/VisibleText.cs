using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;

namespace McpGuardrails.Core.Text;

/// <summary>Makes text someone else chose show what it really is on a web page.</summary>
/// <remarks>
/// Writing text with <c>textContent</c> stops it becoming markup, not from lying:
/// a bidi override still reorders a path, a zero-width character still makes two
/// names look alike and a line break still starts what reads as a new message.
/// Unlike <see cref="TerminalText"/>, which replaces such characters with
/// <c>?</c>, this spells each one out as <c>\uXXXX</c>: an approver deciding on a
/// call has to see which character is there.
/// </remarks>
internal static class VisibleText
{
    /// <summary>
    /// <paramref name="value"/> with every control, format, line-separator and
    /// unpaired surrogate character written as an escape; null stays null.
    /// </summary>
    [return: NotNullIfNotNull(nameof(value))]
    public static string? Escape(string? value)
    {
        if (value is null)
        {
            return null;
        }

        var shown = new StringBuilder(value.Length);
        var index = 0;

        while (index < value.Length)
        {
            // By code point, not by char: the invisible "tag" characters live
            // outside the BMP, where each half of the pair looks harmless alone.
            var whole = Rune.TryGetRuneAt(value, index, out var rune);
            var length = whole ? rune.Utf16SequenceLength : 1;

            if (whole && !IsHidden(rune))
            {
                shown.Append(value, index, length);
            }
            else
            {
                foreach (var c in value.AsSpan(index, length))
                {
                    shown.Append(CultureInfo.InvariantCulture, $"\\u{(int)c:X4}");
                }
            }

            index += length;
        }

        return shown.ToString();
    }

    private static bool IsHidden(Rune rune) => Rune.GetUnicodeCategory(rune)
        is UnicodeCategory.Control
        or UnicodeCategory.Format
        or UnicodeCategory.LineSeparator
        or UnicodeCategory.ParagraphSeparator;
}
