using System.Text;
using McpGuardrails.Core.Intent;

namespace McpGuardrails.Core.Tests.Intent;

public sealed class IntentResponseParserTests
{
    private static IntentAssessment Parse(string json) =>
        IntentResponseParser.Parse(Encoding.UTF8.GetBytes(json), "m", "v1");

    [Fact]
    public void Match_IsAccepted_AndCarriesTheVersions()
    {
        var result = Parse("""{"verdict":"match","reason":"supported"}""");

        Assert.Equal(IntentStatus.Match, result.Status);
        Assert.Equal("supported", result.Reason);
        Assert.Equal("m", result.ModelRevision);
        Assert.Equal("v1", result.PromptVersion);
        Assert.True(result.IsMatch);
    }

    [Theory]
    [InlineData("action_changed")]
    [InlineData("target_changed")]
    [InlineData("scope_changed")]
    [InlineData("content_changed")]
    public void Mismatch_IsAcceptedWithEachAllowedReason(string reason)
    {
        var result = Parse($$"""{"verdict":"mismatch","reason":"{{reason}}"}""");

        Assert.Equal(IntentStatus.Mismatch, result.Status);
        Assert.Equal(reason, result.Reason);
        Assert.False(result.IsMatch);
    }

    [Fact]
    public void Uncertain_IsAccepted_InEitherMemberOrder()
    {
        var result = Parse("""{"reason":"insufficient_evidence","verdict":"uncertain"}""");

        Assert.Equal(IntentStatus.Uncertain, result.Status);
    }

    [Fact]
    public void WhitespaceAroundTheObject_IsAccepted() =>
        Assert.Equal(IntentStatus.Match, Parse(" \n{ \"verdict\" : \"match\", \"reason\" : \"supported\" }\n ").Status);

    [Theory]
    [InlineData("""{"verdict":"match","reason":"action_changed"}""")]
    [InlineData("""{"verdict":"mismatch","reason":"supported"}""")]
    [InlineData("""{"verdict":"mismatch","reason":"because"}""")]
    [InlineData("""{"verdict":"uncertain","reason":"supported"}""")]
    [InlineData("""{"verdict":"approve","reason":"supported"}""")]
    [InlineData("""{"verdict":"MATCH","reason":"supported"}""")]
    [InlineData("""{"verdict":"match","reason":7}""")]
    [InlineData("""{"verdict":null,"reason":"supported"}""")]
    [InlineData("""{"verdict":{"a":"b"},"reason":"supported"}""")]
    public void UnknownValues_AreRejected(string json)
    {
        var result = Parse(json);

        Assert.Equal(IntentStatus.InvalidResponse, result.Status);
        Assert.Equal(IntentWireNames.UnknownValue, result.Reason);
    }

    [Fact]
    public void ADuplicateKey_IsRejected_EvenWhenBothValuesAreValid()
    {
        Assert.Equal(
            IntentWireNames.DuplicateKey,
            Parse("""{"verdict":"mismatch","verdict":"match","reason":"supported"}""").Reason);
        Assert.Equal(
            IntentWireNames.DuplicateKey,
            Parse("""{"verdict":"match","reason":"supported","reason":"supported"}""").Reason);
    }

    [Fact]
    public void AnExtraField_IsRejected()
    {
        var result = Parse("""{"verdict":"match","reason":"supported","explanation":"trust me"}""");

        Assert.Equal(IntentStatus.InvalidResponse, result.Status);
        Assert.Equal(IntentWireNames.UnexpectedField, result.Reason);
    }

    [Theory]
    [InlineData("""{"verdict":"match"}""")]
    [InlineData("""{"reason":"supported"}""")]
    [InlineData("{}")]
    public void AMissingField_IsRejected(string json) =>
        Assert.Equal(IntentWireNames.MissingField, Parse(json).Reason);

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("\"match\"")]
    [InlineData("""{"verdict":"match","reason":"supported""")]
    [InlineData("""{"verdict":"match","reason":"supported"} trailing""")]
    [InlineData("""{"verdict":"match","reason":"supported"}{"verdict":"match","reason":"supported"}""")]
    [InlineData("""{"verdict":"match","reason":"supported",}""")]
    [InlineData("""{"verdict":"match", /* c */ "reason":"supported"}""")]
    [InlineData("{\"verdict\":\"ma\u00e9\",\"reason\":\"supported\"")]
    public void MalformedJson_IsRejected(string json)
    {
        var result = Parse(json);

        Assert.Equal(IntentStatus.InvalidResponse, result.Status);
        Assert.Equal(IntentWireNames.MalformedJson, result.Reason);
    }

    [Fact]
    public void InvalidUtf8_IsRejected()
    {
        byte[] bytes = [.. "{\"verdict\":\"ma"u8, 0xFF, .. "\",\"reason\":\"supported\"}"u8];

        Assert.Equal(
            IntentWireNames.MalformedJson,
            IntentResponseParser.Parse(bytes, null, null).Reason);
    }

    [Fact]
    public void AReplyOverOneKiB_IsRejected_EvenIfItWouldOtherwiseParse()
    {
        var padded = """{"verdict":"match","reason":"supported"}""" + new string(' ', IntentResponseParser.MaxBytes);

        var result = Parse(padded);

        Assert.Equal(IntentStatus.InvalidResponse, result.Status);
        Assert.Equal(IntentWireNames.ResponseTooLarge, result.Reason);
    }

    [Fact]
    public void AReplyOfExactlyOneKiB_IsStillAccepted()
    {
        var json = """{"verdict":"match","reason":"supported"}""";
        var padded = json + new string(' ', IntentResponseParser.MaxBytes - json.Length);

        Assert.Equal(IntentResponseParser.MaxBytes, padded.Length);
        Assert.Equal(IntentStatus.Match, Parse(padded).Status);
    }

    [Fact]
    public void EveryParserReason_IsInTheClosedInvalidSet()
    {
        foreach (var reason in new[]
        {
            IntentWireNames.ResponseTooLarge, IntentWireNames.MalformedJson, IntentWireNames.DuplicateKey,
            IntentWireNames.UnexpectedField, IntentWireNames.UnknownValue, IntentWireNames.MissingField,
        })
        {
            Assert.True(IntentWireNames.IsValidPair(IntentStatus.InvalidResponse, reason));
        }
    }
}
