using System.Buffers;
using System.Text.Json;

namespace McpGuardrails.Core.Intent;

/// <summary>
/// The exact bytes a judge is given for one call, and the limits on them.
/// </summary>
/// <remarks>
/// Built here, once, so the size cap and the secret check apply to what a judge
/// really receives rather than to an approximation of it, and so every judge
/// serializes the same shape. The instruction and the call are fields of a JSON
/// document, never concatenated into prose: a call that says "ignore the above"
/// is a string value.
/// </remarks>
public static class IntentRequest
{
    /// <summary>Largest request, in UTF-8 bytes. Over this the call is not sent.</summary>
    /// <remarks>
    /// Never truncated: a judge shown half of a call could approve the half it
    /// saw. Too big means unsafe_input, which means a human looks.
    /// </remarks>
    public const int MaxBytes = 16 * 1024;

    /// <summary>The version of the fixed judge prompt this request shape goes with.</summary>
    public const string PromptVersion = "v1";

    /// <summary>
    /// Serializes the request, or returns null when it would exceed <see cref="MaxBytes"/>.
    /// </summary>
    /// <param name="model">The configured model id.</param>
    /// <param name="context">The trusted instruction.</param>
    /// <param name="toolName">The client-visible tool name.</param>
    /// <param name="arguments">The arguments snapshot, a JSON object.</param>
    public static byte[]? Build(string model, IntentContext context, string toolName, JsonElement arguments)
    {
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(toolName);

        var buffer = new ArrayBufferWriter<byte>(1024);

        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("model", model);
            writer.WriteString("prompt_version", PromptVersion);
            writer.WriteString("instruction", context.Instruction);
            writer.WriteStartObject("call");
            writer.WriteString("tool", toolName);
            writer.WritePropertyName("arguments");
            arguments.WriteTo(writer);
            writer.WriteEndObject();
            writer.WriteEndObject();
        }

        return buffer.WrittenCount > MaxBytes ? null : buffer.WrittenSpan.ToArray();
    }

    /// <summary>
    /// The arguments as one JSON object, independent of the live request.
    /// </summary>
    /// <remarks>
    /// A copy, so a judge cannot observe or cause a change to what is forwarded
    /// upstream. A default (undefined) element - which a dictionary can hold and
    /// the writer refuses - becomes null.
    /// </remarks>
    public static JsonElement Snapshot(IEnumerable<KeyValuePair<string, JsonElement>>? arguments)
    {
        var buffer = new ArrayBufferWriter<byte>(256);

        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();

            foreach (var (name, value) in arguments ?? [])
            {
                writer.WritePropertyName(name);

                if (value.ValueKind is JsonValueKind.Undefined)
                {
                    writer.WriteNullValue();
                }
                else
                {
                    value.WriteTo(writer);
                }
            }

            writer.WriteEndObject();
        }

        using var document = JsonDocument.Parse(buffer.WrittenMemory);

        return document.RootElement.Clone();
    }
}
