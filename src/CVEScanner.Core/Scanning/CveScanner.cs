using CVEScanner.Core.Configuration;
using CVEScanner.Core.Filtering;
using CVEScanner.Core.Models;
using CVEScanner.Core.Notifications;
using CVEScanner.Core.Sources;

namespace CVEScanner.Core.Scanning;

/// <summary>Orchestrates one scan: fetch, filter, notify.</summary>
public sealed class CveScanner(ICveSource source, IReadOnlyList<INotifier> notifiers, Action<string>? log = null)
{
    public async Task<ScanResult> RunAsync(ScannerConfig config, DateTimeOffset since, bool dryRun, CancellationToken ct,
        bool includeUpdated = false, DateTimeOffset? until = null)
    {
        var changed = await source.GetChangedSinceAsync(since, until, includeUpdated, ct);
        var matches = new CveFilter(config.Components, config.Filters).Apply(changed);

        var failures = new List<string>();
        if (!dryRun && matches.Count > 0)
        {
            foreach (var notifier in notifiers)
            {
                try
                {
                    await notifier.NotifyAsync(matches, ct);
                    log?.Invoke($"{notifier.Name}: notified {matches.Count} CVE(s).");
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // One broken notifier must not stop the others.
                    failures.Add($"{notifier.Name}: {ex.Message}");
                    log?.Invoke($"{notifier.Name}: FAILED - {ex.Message}");
                }
            }
        }

        return new ScanResult(changed.Count, matches, failures);
    }
}

public sealed record ScanResult(int ScannedCount, IReadOnlyList<CveRecord> Matches, IReadOnlyList<string> NotifierFailures);
