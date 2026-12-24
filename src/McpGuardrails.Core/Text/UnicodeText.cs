using System.Text;
using System.Text.Json;

namespace McpGuardrails.Core.Text;

/// <summary>
/// Tells whether a call's text is valid Unicode.
/// </summary>
/// <remarks>
/// JSON can spell half of a surrogate pair (<c>"\ud800"</c>), and System.Text.Json
/// only notices when something reads the string: a scanner, a rule, or the audit
/// writer, which a single such record would stop for good. So the pipeline asks
/// once, before any of them.
/// </remarks>
internal static class UnicodeText
{
    /// <summary>True when every surrogate in the text is part of a pair.</summary>
    public static bool IsValid(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            if (!char.IsSurrogate(text[i]))
            {
                continue;
            }

            if (!char.IsSurrogatePair(text, i))
            {
                return false;
            }

            i++;
        }

        return true;
    }

    /// <summary>True when every name and string inside the value can be read.</summary>
    /// <remarks>Recursion is bounded by the depth limit of the parser that read the call.</remarks>
    public static bool IsValid(JsonElement value)
    {
        try
        {
            return value.ValueKind switch
            {
                JsonValueKind.Object => value.EnumerateObject()
                    .All(member => IsValid(member.Name) && IsValid(member.Value)),
                JsonValueKind.Array => value.EnumerateArray().All(IsValid),
                JsonValueKind.String => IsValid(value.GetString()!),
                // Not JSON at all, so nothing downstream could read it either.
                JsonValueKind.Undefined => false,
                _ => true,
            };
        }
        catch (InvalidOperationException)
        {
            // What System.Text.Json throws for a lone surrogate or broken UTF-8.
            return false;
        }
    }

    /// <summary>The text with each unpaired surrogate replaced by U+FFFD, safe to log.</summary>
    public static string Replace(string text) => Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(text));
}
