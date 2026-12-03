using CVEScanner.Core.Configuration;
using CVEScanner.Core.Filtering;
using CVEScanner.Core.Models;
using CVEScanner.Core.Notifications;
using CVEScanner.Core.Sources;

namespace CVEScanner.Core.Scanning;

/// <summary>Orchestrates one scan: fetch, filter, notify.</summary>
public sealed class CveScanner(ICveSource source, IReadOnlyList<INotifier> notifiers, Action<string>? log = null,
    OsvAptSource? aptSource = null)
{
    public async Task<ScanResult> RunAsync(ScannerConfig config, DateTimeOffset since, bool dryRun, CancellationToken ct,
        bool includeUpdated = false, DateTimeOffset? until = null)
    {
        // apt packages are checked on OSV.dev (distro versions); everything else on cve.org.
        var cveOrgComponents = config.Components.Where(c => c.Apt is null).ToList();
        var aptComponents = config.Components.Where(c => c.Apt is not null).ToList();
        var filter = new CveFilter(cveOrgComponents, config.Filters);

        var changed = cveOrgComponents.Count > 0 ? await source.GetChangedSinceAsync(since, until, includeUpdated, ct) : [];
        var matches = filter.Apply(changed).ToList();
        var scanned = changed.Count;

        var upgrades = new List<AptUpgrade>();
        foreach (var component in aptComponents)
        {
            if (aptSource is null || config.Os is null) throw new InvalidOperationException("apt components need os and an OsvAptSource.");
            var vulns = await aptSource.GetAsync(component.AptPackage, config.Os, component.Apt!, ct);
            scanned += vulns.Count;
            var records = vulns.Select(v => ToRecord(v, component)).ToList();
            var relevant = vulns.Zip(records).Where(x => filter.MeetsSeverity(x.Second)).ToList();
            log?.Invoke($"{component}: {relevant.Count} open CVE(s) at severity >= {config.Filters.MinimumSeverity} on OSV.dev.");

            // The PR target looks at every open CVE (a fix may land days after the CVE); alerts only at changed ones.
            var target = relevant.Select(x => x.First.Fixed).OfType<string>()
                .Where(f => DebianVersion.Compare(f, component.Apt!) > 0)
                .Aggregate((string?)null, (best, f) => best is null || DebianVersion.Compare(f, best) > 0 ? f : best);
            if (target is not null)
                upgrades.Add(new AptUpgrade(component, target,
                    relevant.Where(x => x.First.Fixed is { } f && DebianVersion.Compare(f, target) <= 0).Select(x => x.Second).ToList()));

            matches.AddRange(relevant
                .Where(x => (x.First.Modified ?? x.First.Published) is { } changedAt && changedAt >= since && (until is null || changedAt < until))
                .Select(x => x.Second));
        }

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

        return new ScanResult(scanned, matches, failures, upgrades);
    }

    private static CveRecord ToRecord(AptVulnerability v, ComponentConfig component)
    {
        var match = new ComponentMatch(component.Name, component.Apt, VersionStatus.Affected, v.Fixed is null ? null : $"{v.Fixed} or later");
        return new CveRecord
        {
            Id = v.CveId,
            Summary = v.Summary,
            Severity = v.Severity,
            Published = v.Published,
            Updated = v.Modified,
            References = v.References,
            ComponentMatches = [match],
            MatchedComponents = [match.Label],
        };
    }
}

public sealed record ScanResult(int ScannedCount, IReadOnlyList<CveRecord> Matches, IReadOnlyList<string> NotifierFailures,
    IReadOnlyList<AptUpgrade>? Upgrades = null);

/// <summary>An apt package to upgrade: the lowest version that fixes all its open CVEs that have a fix.</summary>
public sealed record AptUpgrade(ComponentConfig Component, string Target, IReadOnlyList<CveRecord> Cves);
