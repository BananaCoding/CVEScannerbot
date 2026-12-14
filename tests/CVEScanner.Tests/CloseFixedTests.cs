using System.Text.Json;
using CVEScanner.Core.Configuration;
using CVEScanner.Core.Models;
using CVEScanner.Core.Notifications;
using CVEScanner.Core.Scanning;
using CVEScanner.Core.Sources;
using CVEScanner.Notifiers.AzureDevOps;
using CVEScanner.Tests.TestSupport;

namespace CVEScanner.Tests;

public class CloseFixedTests
{
    private sealed class Source(params CveRecord[] records) : ICveSource
    {
        public string Name => "stub";
        public Task<IReadOnlyList<CveRecord>> GetChangedSinceAsync(DateTimeOffset since, DateTimeOffset? until, bool includeUpdated, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<CveRecord>>([]);
        public Task<CveRecord?> GetByIdAsync(string id, CancellationToken ct) => Task.FromResult(records.FirstOrDefault(r => r.Id == id));
    }

    private sealed class Board(params OpenCveWorkItem[] open) : INotifier, ICveWorkItems
    {
        public string Name => "board";
        public List<(int Id, string Reason)> Closed { get; } = [];
        public Task NotifyAsync(IReadOnlyList<CveRecord> cves, CancellationToken ct) => Task.CompletedTask;
        public Task<IReadOnlyList<OpenCveWorkItem>> GetOpenAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<OpenCveWorkItem>>(open);
        public Task<bool> ExistsAsync(string cveId, CancellationToken ct) => Task.FromResult(open.Any(o => o.CveId == cveId));
        public Task CloseAsync(OpenCveWorkItem item, string reason, CancellationToken ct)
        {
            Closed.Add((item.Id, reason));
            return Task.CompletedTask;
        }
    }

    /// <summary>A PostgreSQL CVE fixed in 18.7, or one without version data.</summary>
    private static CveRecord Pg(string id, bool withVersions = true) => Fixtures.Cve(id, summary: "PostgreSQL flaw") with
    {
        AffectedProducts = ["PostgreSQL PostgreSQL"],
        Affected = [new AffectedProduct("PostgreSQL", "PostgreSQL", "unaffected",
            withVersions ? [new AffectedVersion("18.0", "affected", LessThan: "18.7")] : [])],
    };

    private static ScannerConfig Config(string pgVersion, bool closeFixed = true) => new()
    {
        Components = [new ComponentConfig("PostgreSQL", pgVersion)],
        CloseFixed = closeFixed,
    };

    private static readonly OpenCveWorkItem Fixed = new(1, "CVE-2026-1", "[High] CVE-2026-1: PostgreSQL 18.6");
    private static readonly OpenCveWorkItem NoVersions = new(2, "CVE-2026-2", "[High] CVE-2026-2: PostgreSQL 18.6");
    private static readonly OpenCveWorkItem OtherComponent = new(3, "CVE-2026-1", "[High] CVE-2026-1: MySQL 8.4.7");

    [Fact]
    public async Task Closes_only_cards_the_new_version_is_clearly_not_affected_by()
    {
        var board = new Board(Fixed, NoVersions, OtherComponent);
        var result = await new CveScanner(new Source(Pg("CVE-2026-1"), Pg("CVE-2026-2", withVersions: false)), [board])
            .RunAsync(Config("18.7"), DateTimeOffset.UtcNow, dryRun: false, CancellationToken.None);

        // Not verified (no version data) and a component no longer configured stay open.
        var (id, reason) = Assert.Single(board.Closed);
        Assert.Equal(1, id);
        Assert.Equal("PostgreSQL 18.7 not affected", reason);
        Assert.Equal(["CVE-2026-1"], result.Closed!);
    }

    [Fact]
    public async Task Closes_a_card_whose_cve_turns_out_to_be_another_product()
    {
        // e.g. CVE-2026-19496: sources-api-go, PostgreSQL only mentioned in the text.
        var other = Fixtures.Cve("CVE-2026-1", summary: "SQL injection allows arbitrary PostgreSQL function execution") with
        {
            Affected = [new AffectedProduct("", "sources-api-go", "affected", [])],
        };
        var board = new Board(Fixed);
        await new CveScanner(new Source(other), [board]).RunAsync(Config("18.6"), DateTimeOffset.UtcNow, dryRun: false, CancellationToken.None);
        Assert.Equal("it is about sources-api-go, not PostgreSQL", Assert.Single(board.Closed).Reason);

        var keep = Config("18.6");
        keep.Filters.IncludeOtherProducts = true;   // the user wants these cards
        var kept = new Board(Fixed);
        await new CveScanner(new Source(other), [kept]).RunAsync(keep, DateTimeOffset.UtcNow, dryRun: false, CancellationToken.None);
        Assert.Empty(kept.Closed);
    }

    [Theory]
    [InlineData("18.6", false, false)]   // still affected
    [InlineData("18.7", true, false)]    // dry run
    [InlineData("18.7", false, true)]    // closeFixed off
    public async Task Keeps_cards_when_still_affected_dry_run_or_off(string version, bool dryRun, bool off)
    {
        var board = new Board(Fixed);
        await new CveScanner(new Source(Pg("CVE-2026-1")), [board])
            .RunAsync(Config(version, closeFixed: !off), DateTimeOffset.UtcNow, dryRun, CancellationToken.None);
        Assert.Empty(board.Closed);
    }

    [Fact]
    public async Task Apt_card_closes_when_osv_no_longer_lists_it_for_the_installed_version()
    {
        var handler = new FakeHttpHandler(_ => FakeHttpHandler.Json("""
            {"vulns": [{"id": "UBUNTU-CVE-2026-2", "upstream": ["CVE-2026-2"], "severity": [{"type": "Ubuntu", "score": "high"}],
              "affected": [{"package": {"name": "nginx", "ecosystem": "Ubuntu:24.04:LTS"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}]}
            """));
        var board = new Board(
            new OpenCveWorkItem(1, "CVE-2026-1", "[High] CVE-2026-1: nginx 1.24.0-2ubuntu7.5"),
            new OpenCveWorkItem(2, "CVE-2026-2", "[High] CVE-2026-2: nginx 1.24.0-2ubuntu7.5"));
        var config = new ScannerConfig
        {
            Os = "Ubuntu:24.04:LTS",
            Components = [new ComponentConfig("nginx", Apt: "1.24.0-2ubuntu7.20")],
            CloseFixed = true,
        };

        await new CveScanner(new Source(), [board], aptSource: new OsvAptSource(handler.CreateClient()))
            .RunAsync(config, DateTimeOffset.UtcNow, dryRun: false, CancellationToken.None);

        var (id, reason) = Assert.Single(board.Closed);
        Assert.Equal(1, id);
        Assert.Contains("no longer open on OSV.dev for nginx 1.24.0-2ubuntu7.20", reason);
    }

    [Fact]
    public void Config_reads_close_fixed_and_version_detection_keeps_it()
    {
        var config = ConfigLoader.Parse("closeFixed: true\ncomponents: [nginx]");
        Assert.True(config.CloseFixed);
        Assert.True(VersionDetector.Apply(config, ".", _ => { }).CloseFixed);
    }

    [Fact]
    public async Task Azure_devops_lists_open_cve_items_and_closes_with_a_comment()
    {
        var handler = new FakeHttpHandler(req => req.Method.Method switch
        {
            "POST" => FakeHttpHandler.Json("""{"workItems":[{"id":7},{"id":8}]}"""),
            "GET" => FakeHttpHandler.Json("""
                {"value":[{"id":7,"fields":{"System.Title":"[High] CVE-2026-1: PostgreSQL 18.6"}},
                          {"id":8,"fields":{"System.Title":"Add CVE pipeline"}}]}
                """),
            _ => FakeHttpHandler.Json("""{"id":7}"""),
        });
        var notifier = new AzureDevOpsNotifier(handler.CreateClient(), new AzureDevOpsOptions
        {
            Organization = "org", Project = "proj", PersonalAccessToken = "test-pat-not-real", ClosedState = "Done",
        });

        var open = await notifier.GetOpenAsync(CancellationToken.None);
        var item = Assert.Single(open);   // no CVE ID in the title: not ours to close
        Assert.Equal((7, "CVE-2026-1"), (item.Id, item.CveId));
        var wiql = JsonDocument.Parse(handler.Requests[0].Body).RootElement.GetProperty("query").GetString()!;
        Assert.Contains("CONTAINS 'CVEScanner'", wiql);
        Assert.Contains("NOT IN ('Done', 'Closed', 'Removed', 'Resolved')", wiql);

        await notifier.CloseAsync(item, "PostgreSQL 18.7 not affected", CancellationToken.None);
        var (patch, body) = handler.Requests[^1];
        Assert.Equal("https://dev.azure.com/org/proj/_apis/wit/workitems/7?api-version=7.1", patch.RequestUri!.AbsoluteUri);
        using var doc = JsonDocument.Parse(body);
        var ops = doc.RootElement.EnumerateArray().ToDictionary(o => o.GetProperty("path").GetString()!, o => o.GetProperty("value").GetString()!);
        Assert.Equal("Done", ops["/fields/System.State"]);
        Assert.Equal("Closed by CVEScanner: PostgreSQL 18.7 not affected.", ops["/fields/System.History"]);
    }
}
