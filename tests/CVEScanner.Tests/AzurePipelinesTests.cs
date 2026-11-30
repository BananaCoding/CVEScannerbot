using CVEScanner.Cli;
using CVEScanner.Tests.TestSupport;

namespace CVEScanner.Tests;

public class AzurePipelinesTests
{
    [Fact]
    public void Emits_one_warning_per_cve_and_marks_step_with_issues()
    {
        var cve = Fixtures.Cve("CVE-2026-1") with { MatchedComponents = ["nginx"], KnownExploited = true };

        var lines = AzurePipelines.LoggingCommands([cve], []).ToList();

        Assert.Equal(2, lines.Count);
        Assert.StartsWith("##vso[task.logissue type=warning]CVE-2026-1 (High, CVSS 7.5) [KNOWN EXPLOITED] in nginx", lines[0]);
        Assert.Equal("##vso[task.complete result=SucceededWithIssues;]", lines[1]);
    }

    [Fact]
    public void No_findings_emits_nothing()
    {
        Assert.Empty(AzurePipelines.LoggingCommands([], []));
    }

    [Fact]
    public void Notifier_failure_is_an_error_and_does_not_mark_with_issues()
    {
        var lines = AzurePipelines.LoggingCommands([Fixtures.Cve()], ["MS Teams: 400"]).ToList();

        Assert.Contains(lines, l => l.StartsWith("##vso[task.logissue type=error]Notifier failed: MS Teams: 400"));
        Assert.DoesNotContain(lines, l => l.Contains("task.complete"));
    }

    [Fact]
    public void Escapes_newlines_so_cve_text_cannot_inject_commands()
    {
        var escaped = AzurePipelines.Escape("bad\n##vso[task.setvariable variable=x]1 100%");
        Assert.DoesNotContain("\n", escaped);
        Assert.Equal("bad%0A##vso[task.setvariable variable=x]1 100%AZP25", escaped);
    }
}
