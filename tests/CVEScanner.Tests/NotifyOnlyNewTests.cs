using CVEScanner.Core.Configuration;
using CVEScanner.Core.Models;
using CVEScanner.Core.Notifications;
using CVEScanner.Core.Scanning;
using CVEScanner.Core.Sources;
using CVEScanner.Tests.TestSupport;

namespace CVEScanner.Tests;

/// <summary>With a work item notifier, a CVE that already has an item is not posted again (e.g. to Teams).</summary>
public class NotifyOnlyNewTests
{
    private sealed class Source(params CveRecord[] cves) : ICveSource
    {
        public string Name => "stub";
        public Task<IReadOnlyList<CveRecord>> GetChangedSinceAsync(DateTimeOffset since, DateTimeOffset? until, bool includeUpdated, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<CveRecord>>(cves);
        public Task<CveRecord?> GetByIdAsync(string id, CancellationToken ct) => Task.FromResult(cves.FirstOrDefault(c => c.Id == id));
    }

    private sealed class Teams : INotifier
    {
        public string Name => "teams";
        public List<string> Posted { get; } = [];
        public Task NotifyAsync(IReadOnlyList<CveRecord> cves, CancellationToken ct)
        {
            Posted.AddRange(cves.Select(c => c.Id));
            return Task.CompletedTask;
        }
    }

    private sealed class Board(bool broken, params string[] existing) : INotifier, ICveWorkItems
    {
        public string Name => "board";
        public List<string> Created { get; } = [];
        public Task NotifyAsync(IReadOnlyList<CveRecord> cves, CancellationToken ct)
        {
            Created.AddRange(cves.Select(c => c.Id));
            return Task.CompletedTask;
        }
        public Task<bool> ExistsAsync(string cveId, CancellationToken ct) =>
            broken ? throw new HttpRequestException("401") : Task.FromResult(existing.Contains(cveId));
        public Task<IReadOnlyList<OpenCveWorkItem>> GetOpenAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<OpenCveWorkItem>>([]);
        public Task CloseAsync(OpenCveWorkItem item, string reason, CancellationToken ct) => Task.CompletedTask;
    }

    private static readonly ScannerConfig Config = ConfigLoader.Parse("components: [nginx]");
    private static readonly Source TwoCves = new(Fixtures.Cve("CVE-2026-1"), Fixtures.Cve("CVE-2026-2"));

    [Fact]
    public async Task Cve_with_a_work_item_is_not_posted_again()
    {
        var teams = new Teams();
        var board = new Board(broken: false, "CVE-2026-1");   // e.g. its record was updated after the card was made

        var result = await new CveScanner(TwoCves, [teams, board]).RunAsync(Config, DateTimeOffset.UtcNow, dryRun: false, CancellationToken.None);

        Assert.Equal(["CVE-2026-2"], teams.Posted);
        Assert.Equal(["CVE-2026-2"], board.Created);
        Assert.Equal(2, result.Matches.Count);   // the report still lists both
    }

    [Fact]
    public async Task Without_a_work_item_notifier_everything_is_posted()
    {
        var teams = new Teams();
        await new CveScanner(TwoCves, [teams]).RunAsync(Config, DateTimeOffset.UtcNow, dryRun: false, CancellationToken.None);
        Assert.Equal(["CVE-2026-1", "CVE-2026-2"], teams.Posted);
    }

    [Fact]
    public async Task A_failing_check_posts_everything_rather_than_miss_an_alert()
    {
        var teams = new Teams();
        await new CveScanner(TwoCves, [teams, new Board(broken: true)]).RunAsync(Config, DateTimeOffset.UtcNow, dryRun: false, CancellationToken.None);
        Assert.Equal(["CVE-2026-1", "CVE-2026-2"], teams.Posted);
    }
}
