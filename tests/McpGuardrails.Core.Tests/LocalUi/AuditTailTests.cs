using McpGuardrails.Core.LocalUi;
using McpGuardrails.Core.Tests.Scanners;

namespace McpGuardrails.Core.Tests.LocalUi;

public sealed class AuditTailTests : TempDirectoryTests
{
    private string Write(params string[] lines)
    {
        var path = PathOf("audit.jsonl");
        File.WriteAllText(path, string.Join('\n', lines) + "\n");
        return path;
    }

    [Fact]
    public void ALogThatDoesNotExistYet_IsEmptyNotAnError()
    {
        Assert.Same(AuditView.Empty, AuditTail.Read(PathOf("missing.jsonl")));
        Assert.Same(AuditView.Empty, AuditTail.Read(Path.Combine(PathOf("no-such-dir"), "audit.jsonl")));
    }

    [Fact]
    public void ALogThatCannotBeOpened_ReportsItWithoutThrowing()
    {
        // A directory where the file should be: opening it fails on every platform.
        var view = AuditTail.Read(Directory);

        Assert.Empty(view.Rows);
        Assert.NotNull(view.Error);
    }

    [Fact]
    public void RecordsComeNewestFirst_AndLinesThatAreNotRecordsAreCounted()
    {
        var path = Write(
            Records.Line(Records.Call("first")),
            "not json",
            "null",
            "",
            Records.Line(Records.Call("second")));

        var view = AuditTail.Read(path);

        Assert.Equal(["second", "first"], view.Rows.Select(row => row.Tool));
        Assert.Equal(2, view.Skipped);
        Assert.False(view.Truncated);
        Assert.Null(view.Error);
    }

    [Fact]
    public void MoreRecordsThanFit_KeepTheNewestAndSayOlderOnesExist()
    {
        var path = Write(
            Records.Line(Records.Call("a")),
            Records.Line(Records.Call("b")),
            Records.Line(Records.Call("c")));

        var view = AuditTail.Read(path, maxRows: 2);

        Assert.Equal(["c", "b"], view.Rows.Select(row => row.Tool));
        Assert.True(view.Truncated);
    }

    [Fact]
    public void ExactlyAsManyRecordsAsFit_AreNotTruncated()
    {
        var path = Write(Records.Line(Records.Call("a")), Records.Line(Records.Call("b")));

        Assert.False(AuditTail.Read(path, maxRows: 2).Truncated);
    }

    [Fact]
    public void OnlyTheTailIsRead_AndTheLineTheCutLandedInIsDropped()
    {
        var old = Records.Line(Records.Call("old"));
        var recent = Records.Line(Records.Call("recent"));
        var path = Write(old, recent);

        // Room for the last line and part of the one before it.
        var view = AuditTail.Read(path, maxBytes: recent.Length + 10);

        Assert.Equal(["recent"], view.Rows.Select(row => row.Tool));
        Assert.Equal(0, view.Skipped);
        Assert.True(view.Truncated);
    }

    [Fact]
    public void ACutThatFallsBetweenTwoLines_KeepsTheWholeLineAfterIt()
    {
        var recent = Records.Line(Records.Call("recent"));
        var path = Write(Records.Line(Records.Call("old")), recent);

        var view = AuditTail.Read(path, maxBytes: recent.Length + 1);

        Assert.Equal(["recent"], view.Rows.Select(row => row.Tool));
        Assert.Equal(0, view.Skipped);
        Assert.True(view.Truncated);
    }

    [Fact]
    public void AByteOrderMark_IsNotPartOfTheFirstRecord()
    {
        var path = PathOf("audit.jsonl");
        File.WriteAllText(path, Records.Line(Records.Call("first")) + "\n", new System.Text.UTF8Encoding(true));

        Assert.Equal(["first"], AuditTail.Read(path).Rows.Select(row => row.Tool));
    }

    /// <summary>A log a proxy appends to just after its length has been taken.</summary>
    private sealed class GrowingStream(byte[] content, int reported) : MemoryStream(content)
    {
        public override long Length => reported;
    }

    [Theory]
    [InlineData(100, "abcdef", false)]
    [InlineData(3, "cdef", true)] // three bytes of the tail, after the one that precedes it
    public void BytesAppendedAfterTheLengthWasTaken_AreNotRead(long maxBytes, string expected, bool partial)
    {
        using var stream = new GrowingStream("abcdefAPPENDED"u8.ToArray(), reported: 6);

        Assert.Equal(expected, AuditTail.ReadTail(stream, maxBytes, out var cut));
        Assert.Equal(partial, cut);
    }

    [Fact]
    public void ASecretInAnOlderRecordsReason_IsRedacted()
    {
        var row = AuditTail.Project(Records.Call() with
        {
            DecisionReason = $"path traversal in '{SecretSamples.AwsAccessKey}'",
        });

        Assert.DoesNotContain(SecretSamples.AwsAccessKey, row.Reason, StringComparison.Ordinal);
        Assert.StartsWith("path traversal in '", row.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void EveryGateThatActed_IsShown()
    {
        var row = AuditTail.Project(Records.Call() with
        {
            ScannerAction = "annotated",
            ArgumentSecretsAction = "forwarded",
            ResultSecretsAction = "redacted",
        });

        Assert.Equal("result: annotated, argument-secret: forwarded, result-secret: redacted", row.Action);
    }

    [Fact]
    public void InvisibleCharactersInARecord_AreShownAsEscapes()
    {
        var row = AuditTail.Project(Records.Call("a" + (char)0x202E + "b"));

        Assert.Equal("a\\u202Eb", row.Tool);
    }

    [Fact]
    public void EveryKindOfFindingIsNamedWhereItFired()
    {
        var row = AuditTail.Project(Records.Call() with
        {
            ScannerHits = ["instruction-override"],
            ArgumentHits = ["ssrf"],
            ArgumentSecrets = ["aws-access-key"],
            ResultSecrets = ["github-token"],
            PinChange = "changed",
        });

        Assert.Equal(
            [
                new FindingRef("result", "instruction-override"),
                new FindingRef("argument", "ssrf"),
                new FindingRef("argument-secret", "aws-access-key"),
                new FindingRef("result-secret", "github-token"),
                new FindingRef("pin", "changed"),
            ],
            row.Findings);
    }

    [Fact]
    public void AScannerHitOnAToolDefinition_IsNotAHitOnAResult()
    {
        var row = AuditTail.Project(Records.Call() with { Event = "tool_metadata", ScannerHits = ["exfiltration"] });

        Assert.Equal([new FindingRef("tool-definition", "exfiltration")], row.Findings);
    }

    [Fact]
    public void ARecordWithNothingFound_HasNoFindings()
    {
        Assert.Empty(AuditTail.Project(Records.Call()).Findings);
    }

    [Theory]
    [InlineData("annotated", null, null, null, "annotated")]
    [InlineData(null, "blocked", null, null, "blocked")]
    [InlineData(null, null, "redacted", null, "redacted")]
    [InlineData(null, null, null, "blocked", "blocked")]
    [InlineData(null, null, null, null, null)]
    public void TheActionIsWhicheverGateActed(string? scanner, string? argument, string? secrets, string? result, string? expected)
    {
        var row = AuditTail.Project(Records.Call() with
        {
            ScannerAction = scanner,
            ArgumentHitsAction = argument,
            ArgumentSecretsAction = secrets,
            ResultSecretsAction = result,
        });

        Assert.Equal(expected, row.Action);
    }

    [Fact]
    public void AnAttackersLongToolName_IsCut()
    {
        var row = AuditTail.Project(Records.Call(new string('x', 10_000)));

        Assert.Equal(AuditTail.MaxFieldLength + 1, row.Tool!.Length);
        Assert.EndsWith("…", row.Tool, StringComparison.Ordinal);
    }

    [Fact]
    public void FindingsAreCountedAcrossRecords_MostFrequentFirst()
    {
        var rows = new[]
        {
            AuditTail.Project(Records.Call() with { ArgumentHits = ["ssrf"], ScannerHits = ["a-injection"] }),
            AuditTail.Project(Records.Call() with { ArgumentHits = ["ssrf"] }),
            AuditTail.Project(Records.Call() with { ScannerHits = ["a-injection"], ArgumentSecrets = ["zz"] }),
            AuditTail.Project(Records.Call() with { ArgumentSecrets = ["aa"] }),
            AuditTail.Project(Records.Call()),
        };

        var counts = AuditTail.Count(rows);

        Assert.Equal(
            [("argument", "ssrf", 2), ("result", "a-injection", 2), ("argument-secret", "aa", 1), ("argument-secret", "zz", 1)],
            counts.Select(count => (count.Kind, count.Name, count.Count)));
    }
}
