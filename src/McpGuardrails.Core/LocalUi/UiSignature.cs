using System.Security.Cryptography;
using System.Text;

namespace McpGuardrails.Core.LocalUi;

/// <summary>
/// How the dashboard proves to a proxy that it holds the per-run secret.
/// </summary>
/// <remarks>
/// <para>The proxy signs its questions, but that alone only protects the
/// dashboard. A dashboard that was killed leaves <c>ui.json</c> naming a port any
/// local user can then listen on, and an unsigned <c>approve</c> from there would
/// be taken as a person's. So the dashboard signs too.</para>
///
/// <para>Each signature starts with its own label, which keeps them apart from
/// each other and from the proxy's signature over a bare JSON body: nothing one
/// side signs can be replayed as something else.</para>
/// </remarks>
internal static class UiSignature
{
    /// <summary>The header the proxy sends its fresh challenge in.</summary>
    public const string NonceHeader = "X-Guardrails-Nonce";

    /// <summary>Hex characters in a challenge: 128 random bits.</summary>
    public const int NonceLength = 32;

    /// <summary>The signature over a proxy's challenge.</summary>
    public static string Hello(byte[] secret, string nonce) =>
        Sign(secret, [.. "mcp-guardrails/ui-hello/v1\n"u8, .. Encoding.UTF8.GetBytes(nonce)]);

    /// <summary>
    /// The signature over an answer, bound to the exact question it answers, so
    /// a "yes" cannot be moved to another call.
    /// </summary>
    public static string Answer(byte[] secret, byte[] question, byte[] answer) =>
        // The question goes in as its hash: a fixed length, so no bytes can move
        // between the question and the answer and leave the signature valid.
        Sign(secret, [.. "mcp-guardrails/ui-answer/v1\n"u8, .. SHA256.HashData(question), .. answer]);

    /// <summary>Constant-time comparison of a supplied signature or token with the expected one.</summary>
    /// <remarks>
    /// A comparison that returns at the first wrong byte tells a local attacker
    /// how many they have right.
    /// </remarks>
    public static bool Matches(string? supplied, string expected) =>
        supplied is not null
        && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(supplied), Encoding.UTF8.GetBytes(expected));

    private static string Sign(byte[] secret, byte[] data) =>
        "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(secret, data));
}
