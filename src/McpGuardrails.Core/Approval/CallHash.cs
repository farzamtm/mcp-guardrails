using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using McpGuardrails.Core.Serialization;
using McpGuardrails.Core.Text;

namespace McpGuardrails.Core.Approval;

/// <summary>
/// The fingerprint that ties an approval to one exact call: a SHA-256 over the
/// server, the tool and the arguments as they will be forwarded downstream.
/// </summary>
/// <remarks>
/// The canonical text is one JSON object, <c>{"arguments":…,"server":…,"tool":…}</c>,
/// UTF-8 encoded, with <c>server</c> and <c>arguments</c> left out when the call
/// has none. Receivers may reproduce it (docs/approval.md), so changing anything
/// here is a breaking change to the webhook contract.
///
/// - No whitespace. Object keys sorted by ordinal UTF-16 code units.
/// - Strings escape only <c>"</c>, <c>\</c> and U+0000–U+001F, as RFC 8785 does.
/// - Numbers are copied exactly as written. <c>1</c>, <c>1.0</c> and <c>1e0</c>
///   hash differently because a server can tell them apart, and two large
///   integers must not meet in the same double.
/// - An object with two keys that are equal, or differ only in case, has no
///   hash. Parsers disagree about which of the two wins (some keep the first,
///   some the last, some match names case-insensitively), so sorting them would
///   give one hash to calls a server reads differently.
///
/// Deliberately not <see cref="CanonicalJson.Serialize"/>, which answers the
/// opposite question for pins: whether two definitions mean the same thing. It
/// merges number spellings and reorders duplicate keys, both unsafe here. The
/// hash format is shared with it.
/// </remarks>
public static class CallHash
{
    /// <summary>The call's hash, as <c>sha256:</c> and lowercase hex.</summary>
    /// <param name="server">The owning downstream server, when the tool resolved to one.</param>
    /// <param name="tool">The tool as the client names it.</param>
    /// <param name="arguments">The arguments as they will be forwarded.</param>
    /// <returns>
    /// Null when the call has no single reading (a repeated key, or a string that
    /// is not valid Unicode), so that no approval can be tied to it.
    /// </returns>
    public static string? Compute(string? server, string tool, IDictionary<string, JsonElement>? arguments) =>
        Canonical(server, tool, arguments) is { } canonical ? CanonicalJson.HashText(canonical) : null;

    internal static string? Canonical(string? server, string tool, IDictionary<string, JsonElement>? arguments)
    {
        ArgumentNullException.ThrowIfNull(tool);

        var text = new StringBuilder("{");

        try
        {
            if (arguments is not null)
            {
                text.Append("\"arguments\":");

                if (!TryWriteObject(text, arguments.Select(pair => (pair.Key, pair.Value))))
                {
                    return null;
                }

                text.Append(',');
            }

            if (server is not null)
            {
                text.Append("\"server\":");
                WriteString(text, server);
                text.Append(',');
            }

            text.Append("\"tool\":");
            WriteString(text, tool);
        }
        catch (InvalidOperationException)
        {
            // What System.Text.Json throws for a lone surrogate or broken UTF-8.
            return null;
        }

        return text.Append('}').ToString();
    }

    /// <summary>
    /// Whether <c>arguments</c>, as the client sent it, repeats a name.
    /// </summary>
    /// <param name="wireParams">The request's <c>params</c> before the SDK read them.</param>
    /// <remarks>
    /// The SDK reads the arguments into a dictionary that keeps the last of two
    /// equal names, so <see cref="Compute"/> never sees the repeat. Deeper levels
    /// reach it untouched, and a repeat beside <c>arguments</c> the SDK rejects.
    /// </remarks>
    internal static bool RepeatsAName(JsonNode? wireParams)
    {
        if ((wireParams as JsonObject)?["arguments"] is not JsonObject arguments)
        {
            return false;
        }

        // Read back as text: asking a JsonObject that repeats a name for its
        // members throws, while writing it out keeps both.
        using var document = JsonDocument.Parse(arguments.ToJsonString());
        var seen = new HashSet<string>(StringComparer.Ordinal);

        return !document.RootElement.EnumerateObject().All(member => seen.Add(Fold(member.Name)));
    }

    // Upper then lower, so that letters with more than one lower or upper case
    // form (the long s, the Kelvin sign) meet as well.
    private static string Fold(string name) => name.ToUpperInvariant().ToLowerInvariant();

    private static bool TryWriteObject(StringBuilder text, IEnumerable<(string Name, JsonElement Value)> members)
    {
        var sorted = members.ToList();
        sorted.Sort((x, y) => string.CompareOrdinal(x.Name, y.Name));

        var seen = new HashSet<string>(StringComparer.Ordinal);

        text.Append('{');

        for (var i = 0; i < sorted.Count; i++)
        {
            var (name, value) = sorted[i];

            if (!seen.Add(Fold(name)))
            {
                return false;
            }

            if (i > 0)
            {
                text.Append(',');
            }

            WriteString(text, name);
            text.Append(':');

            if (!TryWriteValue(text, value))
            {
                return false;
            }
        }

        text.Append('}');
        return true;
    }

    // Recursion is bounded by the depth limit of the parser that read the call.
    private static bool TryWriteValue(StringBuilder text, JsonElement value)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                return TryWriteObject(text, value.EnumerateObject().Select(member => (member.Name, member.Value)));

            case JsonValueKind.Array:
                text.Append('[');
                var first = true;

                foreach (var item in value.EnumerateArray())
                {
                    if (!first)
                    {
                        text.Append(',');
                    }

                    first = false;

                    if (!TryWriteValue(text, item))
                    {
                        return false;
                    }
                }

                text.Append(']');
                return true;

            case JsonValueKind.String:
                WriteString(text, value.GetString()!);
                return true;

            default:
                // Numbers, true, false and null: the token as it will be sent.
                text.Append(value.GetRawText());
                return true;
        }
    }

    private static void WriteString(StringBuilder text, string value)
    {
        // UTF-8 encoding would turn any lone surrogate into the same U+FFFD.
        if (!UnicodeText.IsValid(value))
        {
            throw new InvalidOperationException("The string is not valid Unicode.");
        }

        text.Append('"');

        foreach (var c in value)
        {
            var escape = c switch
            {
                '"' => "\\\"",
                '\\' => @"\\",
                '\b' => @"\b",
                '\t' => @"\t",
                '\n' => @"\n",
                '\f' => @"\f",
                '\r' => @"\r",
                _ => null,
            };

            if (escape is not null)
            {
                text.Append(escape);
            }
            else if (c < ' ')
            {
                text.Append(CultureInfo.InvariantCulture, $"\\u{(int)c:x4}");
            }
            else
            {
                text.Append(c);
            }
        }

        text.Append('"');
    }
}
