using CVEScanner.Core.Configuration;
using CVEScanner.Core.Models;
using CVEScanner.Core.Notifications;
using CVEScanner.Core.Scanning;
using CVEScanner.Core.Sources;
using CVEScanner.Tests.TestSupport;

namespace CVEScanner.Tests;

public class CveScannerTests
{
    private sealed class StubSource(params CveRecord[] cves) : ICveSource
    {
        public string Name => "stub";
        public Task<IReadOnlyList<CveRecord>> GetChangedSinceAsync(DateTimeOffset since, DateTimeOffset? until, bool includeUpdated, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<CveRecord>>(cves);
        public Task<CveRecord?> GetByIdAsync(string id, CancellationToken ct) =>
            Task.FromResult(cves.FirstOrDefault(c => c.Id == id));
    }

    private sealed class RecordingNotifier(bool fail = false) : INotifier
    {
        public string Name => fail ? "broken" : "recording";
        public List<IReadOnlyList<CveRecord>> Calls { get; } = [];
        public Task NotifyAsync(IReadOnlyList<CveRecord> cves, CancellationToken ct)
        {
            Calls.Add(cves);
            return fail ? throw new InvalidOperationException("boom") : Task.CompletedTask;
        }
    }

    private static readonly ScannerConfig Config = ConfigLoader.Parse("components: [nginx]");

    [Fact]
    public async Task Notifies_only_matching_cves()
    {
        var notifier = new RecordingNotifier();
        var source = new StubSource(Fixtures.Cve("CVE-2026-1"), Fixtures.Cve("CVE-2026-2", summary: "Apache bug"));

        var result = await new CveScanner(source, [notifier]).RunAsync(Config, DateTimeOffset.UtcNow, dryRun: false, CancellationToken.None);

        Assert.Equal(2, result.ScannedCount);
        Assert.Equal("CVE-2026-1", Assert.Single(Assert.Single(notifier.Calls)).Id);
    }

    [Fact]
    public async Task Dry_run_does_not_notify()
    {
        var notifier = new RecordingNotifier();
        var result = await new CveScanner(new StubSource(Fixtures.Cve()), [notifier])
            .RunAsync(Config, DateTimeOffset.UtcNow, dryRun: true, CancellationToken.None);

        Assert.Single(result.Matches);
        Assert.Empty(notifier.Calls);
    }

    [Fact]
    public async Task One_failing_notifier_does_not_stop_the_others()
    {
        var broken = new RecordingNotifier(fail: true);
        var ok = new RecordingNotifier();

        var result = await new CveScanner(new StubSource(Fixtures.Cve()), [broken, ok])
            .RunAsync(Config, DateTimeOffset.UtcNow, dryRun: false, CancellationToken.None);

        Assert.Single(ok.Calls);
        Assert.Contains("broken: boom", Assert.Single(result.NotifierFailures));
    }
}
