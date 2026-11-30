using CVEScanner.Core.Models;

namespace CVEScanner.Core.Sources;

/// <summary>Where CVEs come from. cve.org today; NVD or others can be added as another implementation.</summary>
public interface ICveSource
{
    string Name { get; }

    /// <summary>
    /// Returns CVEs published since <paramref name="since"/>; with <paramref name="includeUpdated"/>,
    /// also older CVEs whose record was updated in that window (new score, references, ...).
    /// </summary>
    Task<IReadOnlyList<CveRecord>> GetChangedSinceAsync(DateTimeOffset since, bool includeUpdated, CancellationToken cancellationToken);
}
