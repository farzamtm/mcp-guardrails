using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using McpGuardrails.Core.Approval;
using McpGuardrails.Core.Serialization;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;

namespace McpGuardrails.Core.Tests.Approval;

/// <summary>
/// The encoding behind <c>call_hash</c>. It is a public contract: receivers
/// reproduce it from docs/approval.md.
/// </summary>
public sealed class CallHashTests
{
    private static Dictionary<string, JsonElement> Arguments(string json)
    {
        using var document = JsonDocument.Parse(json);

        return document.RootElement.EnumerateObject()
            .ToDictionary(property => property.Name, property => property.Value.Clone(), StringComparer.Ordinal);
    }

    private static string? Hash(string arguments, string? server = "fs", string tool = "fs__write_file") =>
        CallHash.Compute(server, tool, Arguments(arguments));

    [Fact]
    public void TheDocumentedWorkedExample()
    {
        // The same call, text and hash as in docs/approval.md.
        var arguments = Arguments("""
            {"path": "/srv/reports/q3.csv", "content": "Zürich\tQ3\n", "mode": 420,
             "ratio": 1.50, "overwrite": true}
            """);

        Assert.Equal(
            """{"arguments":{"content":"Zürich\tQ3\n","mode":420,"overwrite":true,"path":"/srv/reports/q3.csv","ratio":1.50},"server":"fs","tool":"fs__write_file"}""",
            CallHash.Canonical("fs", "fs__write_file", arguments));
        Assert.Equal(
            "sha256:27cbb5e43fe21550089f29fc4a049ec3e630de24bd89fd4dcf7c4d7573f1d8c0",
            CallHash.Compute("fs", "fs__write_file", arguments));
    }

    [Fact]
    public void KeyOrderWhitespaceAndEscapeSpelling_DoNotChangeTheHash()
    {
        var hash = Hash("""{"a":{"x":"A/","y":[1,null,false,{}]},"b":[]}""");

        Assert.True(CanonicalJson.IsHash(hash));
        Assert.Equal(hash, Hash("""
            { "b" : [ ] ,
              "a" : { "y" : [ 1 , null , false , { } ] , "x" : "\u0041\/" } }
            """));
    }

    [Theory]
    [InlineData("""{"n":1}""", """{"n":1.0}""")]
    [InlineData("""{"n":1}""", """{"n":1e0}""")]
    [InlineData("""{"n":0}""", """{"n":-0}""")]
    [InlineData("""{"n":9007199254740993.0}""", """{"n":9007199254740992.0}""")]
    [InlineData("""{"n":100000000000000000000}""", """{"n":1e20}""")]
    [InlineData("""{"n":1}""", """{"n":"1"}""")]
    [InlineData("""{"n":true}""", """{"n":"true"}""")]
    [InlineData("""{"n":null}""", """{}""")]
    [InlineData("""{"n":[1,2]}""", """{"n":[2,1]}""")]
    [InlineData("""{"n":[1,2]}""", """{"n":[12]}""")]
    [InlineData("""{"a":"b","c":"d"}""", """{"a":"b\",\"c\":\"d"}""")]
    public void CallsAServerCouldTellApart_HashDifferently(string one, string other)
    {
        Assert.NotEqual(Hash(one), Hash(other));
    }

    [Fact]
    public void ServerAndTool_ArePartOfTheHash_AndCannotRunIntoEachOther()
    {
        Assert.NotEqual(Hash("{}", server: "fs"), Hash("{}", server: "prod"));
        Assert.NotEqual(Hash("{}", tool: "read"), Hash("{}", tool: "write"));
        Assert.NotEqual(Hash("{}", server: "a\",\"tool\":\"b", tool: "c"), Hash("{}", server: "a", tool: "b"));
    }

    [Fact]
    public void AbsentServerAndArguments_AreLeftOut()
    {
        Assert.Equal("""{"tool":"t"}""", CallHash.Canonical(null, "t", null));
        Assert.Equal("""{"arguments":{},"tool":"t"}""", CallHash.Canonical(null, "t", Arguments("{}")));
    }

    [Fact]
    public void Strings_EscapeOnlyWhatRfc8785Escapes()
    {
        var tool = "\"\\\b\t\n\f\r\u0001\u001f\u007f\u2028é😀";

        Assert.Equal(
            "{\"tool\":\"\\\"\\\\\\b\\t\\n\\f\\r\\u0001\\u001f\u007f\u2028é😀\"}",
            CallHash.Canonical(null, tool, null));
    }

    [Theory]
    [InlineData("""{"o":{"a":1,"a":2}}""")]
    [InlineData("""{"o":{"a":1,"a":1}}""")]
    [InlineData("""{"o":{"path":"/tmp/x","Path":"/etc/passwd"}}""")]
    [InlineData("""{"o":[{"k":1,"\u212A":2}]}""")]
    [InlineData("""{"id":1,"ID":2}""")]
    public void ARepeatedKey_HasNoHash(string arguments)
    {
        // Parsers disagree about which one wins, so no single hash is honest.
        Assert.Null(Hash(arguments));
    }

    [Theory]
    [InlineData("""{"a":"\ud800"}""")]
    [InlineData("""{"a":["\udc00"]}""")]
    [InlineData("""{"a":{"\ud800":1}}""")]
    public void TextThatIsNotUnicode_HasNoHash(string arguments)
    {
        // A lone surrogate would otherwise become U+FFFD, the same for any of them.
        Assert.Null(Hash(arguments));
    }

    [Fact]
    public void ALoneSurrogateOutsideTheValues_HasNoHash()
    {
        // Built here: an attribute argument cannot hold half a pair.
        using var document = JsonDocument.Parse("1");
        var named = new Dictionary<string, JsonElement> { ["\ud800"] = document.RootElement };

        Assert.Null(CallHash.Compute("\ud800", "t", null));
        Assert.Null(CallHash.Compute("fs", "t\udc00", null));
        Assert.Null(CallHash.Compute("fs", "\ud800x", null));
        Assert.Null(CallHash.Compute("fs", "\udc00\ud800", null));
        Assert.Null(CallHash.Compute("fs", "t", named));
    }

    [Theory]
    [InlineData("1")]
    [InlineData("{}")]
    [InlineData("""{"name":"t","arguments":[1]}""")]
    [InlineData("""{"name":"t"}""")]
    [InlineData("""{"name":"t","arguments":{"a":{"x":1},"b":2}}""")]
    public void OnlyRepeatedNames_CountAsRepeated(string wireParams)
    {
        Assert.False(CallHash.RepeatsAName(JsonNode.Parse(wireParams)));
    }

    [Fact]
    public void NoWireParams_RepeatNothing()
    {
        Assert.False(CallHash.RepeatsAName(null));
    }

    [Fact]
    public void BrokenUtf8_HasNoHash()
    {
        byte[] json = [.. Encoding.UTF8.GetBytes("{\"a\":\""), 0xff, .. Encoding.UTF8.GetBytes("\"}")];
        using var document = JsonDocument.Parse(json);
        var arguments = new Dictionary<string, JsonElement> { ["a"] = document.RootElement.GetProperty("a") };

        Assert.Null(CallHash.Compute("fs", "t", arguments));
    }

    [Fact]
    public void TheForwardedRequest_KeepsNumbersAsTheyWereHashed()
    {
        // The hash keeps number tokens verbatim on the grounds that the SDK
        // sends them verbatim. This is what notices if an upgrade changes that.
        var sent = JsonSerializer.Serialize(
            new CallToolRequestParams
            {
                Name = "t",
                Arguments = Arguments("""{"n":[1.50E+2,-0,9007199254740993.0,100000000000000000000]}"""),
            },
            McpJsonUtilities.DefaultOptions.GetTypeInfo(typeof(CallToolRequestParams)));

        Assert.Contains("[1.50E+2,-0,9007199254740993.0,100000000000000000000]", sent, StringComparison.Ordinal);
    }

    [Fact]
    public void TheTool_IsRequired()
    {
        Assert.Throws<ArgumentNullException>(() => CallHash.Compute("fs", null!, null));
    }
}
