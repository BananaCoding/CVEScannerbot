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
        var aptOpen = new Dictionary<ComponentConfig, HashSet<string>>();
        foreach (var component in aptComponents)
        {
            if (aptSource is null || config.Os is null) throw new InvalidOperationException("apt components need os and an OsvAptSource.");
            var vulns = await aptSource.GetAsync(component.AptPackage, config.Os, component.Apt!, ct);
            scanned += vulns.Count;
            aptOpen[component] = vulns.Select(v => v.CveId).ToHashSet(StringComparer.OrdinalIgnoreCase);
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
        var toNotify = dryRun ? matches : await WithoutTrackedAsync(matches, ct);
        if (!dryRun && toNotify.Count > 0)
        {
            foreach (var notifier in notifiers)
            {
                try
                {
                    await notifier.NotifyAsync(toNotify, ct);
                    log?.Invoke($"{notifier.Name}: notified {toNotify.Count} CVE(s).");
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // One broken notifier must not stop the others.
                    failures.Add($"{notifier.Name}: {ex.Message}");
                    log?.Invoke($"{notifier.Name}: FAILED - {ex.Message}");
                }
            }
        }

        var closed = new List<string>();
        if (!dryRun && config.CloseFixed)
        {
            foreach (var notifier in notifiers)
            {
                if (notifier is not ICveWorkItems items) continue;
                try
                {
                    foreach (var item in await items.GetOpenAsync(ct))
                    {
                        if (await FixedReasonAsync(item, filter, cveOrgComponents, aptOpen, config.Filters.IncludeOtherProducts, ct) is not { } reason) continue;
                        await items.CloseAsync(item, reason, ct);
                        closed.Add(item.CveId);
                        log?.Invoke($"{notifier.Name}: closed #{item.Id} {item.CveId}: {reason}");
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    failures.Add($"{notifier.Name} (closeFixed): {ex.Message}");
                    log?.Invoke($"{notifier.Name} (closeFixed): FAILED - {ex.Message}");
                }
            }
        }

        return new ScanResult(scanned, matches, failures, upgrades, closed);
    }

    /// <summary>
    /// With a work item notifier (Azure DevOps), CVEs that already have an item are not sent to any notifier again,
    /// so Teams posts a CVE once even when its record is updated later (--include-updated). Checked before anything
    /// is created. If the check fails, everything is sent: a repeat is better than a missed alert.
    /// </summary>
    private async Task<IReadOnlyList<CveRecord>> WithoutTrackedAsync(IReadOnlyList<CveRecord> matches, CancellationToken ct)
    {
        var trackers = notifiers.OfType<ICveWorkItems>().ToList();
        if (trackers.Count == 0 || matches.Count == 0) return matches;
        try
        {
            var fresh = new List<CveRecord>();
            foreach (var cve in matches)
                if (!await AnyAsync(trackers, cve.Id, ct)) fresh.Add(cve);
            if (fresh.Count < matches.Count)
                log?.Invoke($"Skipped {matches.Count - fresh.Count} CVE(s) that already have a work item.");
            return fresh;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log?.Invoke($"Existing work item check FAILED - {ex.Message}; notifying all {matches.Count} CVE(s).");
            return matches;
        }

        static async Task<bool> AnyAsync(List<ICveWorkItems> trackers, string id, CancellationToken ct)
        {
            foreach (var t in trackers)
                if (await t.ExistsAsync(id, ct)) return true;
            return false;
        }
    }

    /// <summary>
    /// Why an open item can be closed, or null to keep it. Only components it was opened for count, and only a clear
    /// answer closes it: every one of them "not affected" or (unless includeOtherProducts) about another product on
    /// cve.org, or no longer open on OSV.dev for its apt version.
    /// Not verified, a component no longer configured, or an unreadable record: keep.
    /// </summary>
    private async Task<string?> FixedReasonAsync(OpenCveWorkItem item, CveFilter filter, IReadOnlyList<ComponentConfig> cveOrgComponents,
        IReadOnlyDictionary<ComponentConfig, HashSet<string>> aptOpen, bool keepOtherProducts, CancellationToken ct)
    {
        var apt = aptOpen.Where(a => item.IsFor(a.Key.Name)).ToList();
        if (apt.Count > 0)
            return apt.All(a => !a.Value.Contains(item.CveId))
                ? $"no longer open on OSV.dev for {string.Join(", ", apt.Select(a => a.Key))}"
                : null;

        if (!cveOrgComponents.Any(c => item.IsFor(c.Name)) || await source.GetByIdAsync(item.CveId, ct) is not { } record)
            return null;
        var checks = filter.Check(record).Where(m => item.IsFor(m.Name)).ToList();
        if (checks.Count == 0 || !checks.All(m => m.Status == VersionStatus.NotAffected ||
                                                  (m.Status == VersionStatus.OtherProduct && !keepOtherProducts)))
            return null;
        // A card for "not verified" that turns out to name another product (the component was only mentioned in the text).
        return checks.Any(m => m.Status == VersionStatus.OtherProduct)
            ? $"it is about {string.Join(", ", record.Affected.Select(a => a.Label).Distinct())}, not {string.Join(", ", checks.Select(m => m.Name))}"
            : $"{string.Join(", ", checks.Select(m => m.Label))} not affected";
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
    IReadOnlyList<AptUpgrade>? Upgrades = null, IReadOnlyList<string>? Closed = null);

/// <summary>An apt package to upgrade: the lowest version that fixes all its open CVEs that have a fix.</summary>
public sealed record AptUpgrade(ComponentConfig Component, string Target, IReadOnlyList<CveRecord> Cves);
