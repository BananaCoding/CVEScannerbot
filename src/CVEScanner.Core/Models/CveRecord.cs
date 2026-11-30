namespace CVEScanner.Core.Models;

/// <summary>A CVE, normalised from the source format (CVE JSON 5.x from cve.org).</summary>
public sealed record CveRecord
{
    public required string Id { get; init; }
    public string Summary { get; init; } = "";
    public DateTimeOffset? Published { get; init; }
    public DateTimeOffset? Updated { get; init; }

    /// <summary>Highest CVSS base score found in the record (CNA or ADP), if any.</summary>
    public double? CvssScore { get; init; }
    public string? CvssVersion { get; init; }
    public Severity Severity { get; init; } = Severity.Unknown;

    /// <summary>"vendor product" strings from the affected[] section.</summary>
    public IReadOnlyList<string> AffectedProducts { get; init; } = [];

    /// <summary>Affected products with their version ranges (CNA and ADP containers), used for version checks.</summary>
    public IReadOnlyList<AffectedProduct> Affected { get; init; } = [];
    public IReadOnlyList<string> References { get; init; } = [];

    /// <summary>True when CISA lists it in the Known Exploited Vulnerabilities catalog.</summary>
    public bool KnownExploited { get; init; }

    /// <summary>Components from components.yml that this CVE matched (e.g. "nginx 1.24.0"). Set by the filter.</summary>
    public IReadOnlyList<string> MatchedComponents { get; init; } = [];

    /// <summary>Same matches with the version check result. Set by the filter.</summary>
    public IReadOnlyList<ComponentMatch> ComponentMatches { get; init; } = [];

    public string CveOrgUrl => $"https://www.cve.org/CVERecord?id={Id}";
}
