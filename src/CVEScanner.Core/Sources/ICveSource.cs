using CVEScanner.Core.Models;

namespace CVEScanner.Core.Sources;

/// <summary>Where CVEs come from. cve.org today; NVD or others can be added as another implementation.</summary>
public interface ICveSource
{
    string Name { get; }

    /// <summary>
    /// Returns CVEs published from <paramref name="since"/> up to (not including) <paramref name="until"/>
    /// (null = now); with <paramref name="includeUpdated"/>, also older CVEs whose record was updated in that window.
    /// </summary>
    Task<IReadOnlyList<CveRecord>> GetChangedSinceAsync(DateTimeOffset since, DateTimeOffset? until, bool includeUpdated,
        CancellationToken cancellationToken);

    /// <summary>One CVE by ID, or null when it can't be read.</summary>
    Task<CveRecord?> GetByIdAsync(string cveId, CancellationToken cancellationToken);
}
