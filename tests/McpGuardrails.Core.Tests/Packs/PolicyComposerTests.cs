using McpGuardrails.Core.Packs;
using McpGuardrails.Core.Policy;

namespace McpGuardrails.Core.Tests.Packs;

public sealed class PolicyComposerTests
{
    private static readonly PolicyPack _alpha = PolicyPack.Parse(PolicyPackTests.PackText("alpha"));
    private static readonly PolicyPack _beta = PolicyPack.Parse(PolicyPackTests.PackText("beta"));

    [Fact]
    public void Compose_WritesALoadablePolicyWithEveryPacksRules_InOrder()
    {
        var text = PolicyComposer.Compose(
            [new PackAssignment(_alpha, "a", "r"), new PackAssignment(_beta, "b", "r")],
            []);

        var policy = PolicyLoader.Parse(text);
        Assert.Equal(["a-reads", "a-rest", "b-reads", "b-rest", PolicyComposer.CatchAllRule], policy.EffectiveRules.Select(rule => rule.Name));
        Assert.Contains("#   alpha (version 1) for server 'a'", text);
        Assert.Contains("  # Pack: demo - protects nothing, allows reads.", text);
        Assert.Contains("\n  - name: deny-everything-else\n    decision: deny\n", text);
        Assert.DoesNotContain("No pack covers", text);
        Assert.DoesNotContain(PolicyPack.Placeholder, text);
    }

    [Fact]
    public void Compose_NamesServersWithoutAPack()
    {
        var text = PolicyComposer.Compose([new PackAssignment(_alpha, "a", "r")], ["docs", "wiki"]);

        Assert.Contains("# No pack covers: docs, wiki. Calls to their tools are\n", text);
    }

    [Theory]
    [InlineData("a__read", "a", true, Verdict.Allow, "a-reads")]
    [InlineData("a__write", "a", false, Verdict.RequireApproval, "a-rest")]
    [InlineData("docs__read", "docs", true, Verdict.Deny, PolicyComposer.CatchAllRule)]
    [InlineData("nobody__tool", null, false, Verdict.Deny, PolicyComposer.CatchAllRule)]
    public void Compose_DeniesOnlyWhatNoPackRuleDecided(
        string tool, string? server, bool readOnly, Verdict expected, string rule)
    {
        var text = PolicyComposer.Compose([new PackAssignment(_alpha, "a", "r")], ["docs"]);

        var decision = Evaluate(text, tool, server, readOnly);

        Assert.Equal((expected, rule), (decision.Verdict, decision.RuleName));
    }

    [Theory]
    [MemberData(nameof(BuiltInPacks))]
    public void Compose_EveryBuiltInPack_KeepsItsServerUsable(string name)
    {
        // The catch-all makes a pack's own rules the only way through, so each
        // pack has to allow something and leave none of its server's tools to
        // fall past it.
        var pack = PackCatalog.BuiltIn.Find(name)!;
        var text = PolicyComposer.Compose([new PackAssignment(pack, "s", "r")], []);

        Assert.Contains(
            pack.RenderPolicy("s").EffectiveRules,
            rule => rule.EffectiveDecision == Verdict.Allow);
        Assert.NotEqual(
            PolicyComposer.CatchAllRule,
            Evaluate(text, "s__a_tool_added_later", "s", readOnly: false).RuleName);
    }

    public static TheoryData<string> BuiltInPacks() =>
        new(PackCatalog.BuiltIn.All.Select(pack => pack.Name));

    [Fact]
    public void DescribeUnmatched_EveryServerCovered_SaysHowToLoosen()
    {
        var message = Assert.Single(PolicyComposer.DescribeUnmatched([], 1));

        Assert.StartsWith("note: ", message);
        Assert.Contains("'deny-everything-else'", message);
        Assert.Contains("require_approval", message);
    }

    [Fact]
    public void DescribeUnmatched_NamesTheServersThatWillBeDenied()
    {
        var messages = PolicyComposer.DescribeUnmatched(["docs", "wiki"], 3);

        Assert.Equal(2, messages.Count);
        Assert.StartsWith("warning: no pack covers docs, wiki,", messages[0]);
    }

    [Theory]
    [InlineData(0, "configured server, so")]
    [InlineData(2, "configured server (s0, s1), so")]
    public void DescribeUnmatched_NoServerCovered_SaysEverythingIsDenied_AndNamesThem(int configured, string expected)
    {
        var unassigned = Enumerable.Range(0, configured).Select(i => $"s{i}").ToList();

        var messages = PolicyComposer.DescribeUnmatched(unassigned, configured);

        Assert.Equal(2, messages.Count);
        Assert.Contains("denies every tool call", messages[0]);
        Assert.Contains(expected, messages[0]);
    }

    [Fact]
    public void Compose_IsDeterministic()
    {
        PackAssignment[] assignments = [new PackAssignment(_alpha, "a", "r")];

        Assert.Equal(PolicyComposer.Compose(assignments, []), PolicyComposer.Compose(assignments, []));
    }

    [Fact]
    public void Compose_NothingToWrite_Throws()
    {
        var ex = Assert.Throws<PackException>(() => PolicyComposer.Compose([], []));

        Assert.Contains("no packs", ex.Message);
    }

    private static Decision Evaluate(string policy, string tool, string? server, bool readOnly) =>
        new PolicyEvaluator(PolicyLoader.Parse(policy)).Evaluate(new ToolCallFacts(
            tool,
            Annotations: new ToolAnnotationFacts(ReadOnlyHint: readOnly),
            Server: server));
}
