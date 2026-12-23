using McpGuardrails.Core.LocalUi;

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
