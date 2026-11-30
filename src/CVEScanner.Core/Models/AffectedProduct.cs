namespace CVEScanner.Core.Models;

/// <summary>One entry of a CVE record's affected[] list: which product, and which of its versions.</summary>
/// <param name="DefaultStatus">"affected", "unaffected" or "unknown": status of versions not listed.</param>
public sealed record AffectedProduct(string Vendor, string Product, string? DefaultStatus, IReadOnlyList<AffectedVersion> Versions)
{
    public string Label => $"{Vendor} {Product}".Trim();
}

/// <summary>
/// A version or version range from CVE JSON 5. Either an exact <see cref="Version"/>, or a range from
/// <see cref="Version"/> up to <see cref="LessThan"/> (exclusive) / <see cref="LessThanOrEqual"/> (inclusive).
/// </summary>
/// <param name="Status">"affected", "unaffected" or "unknown".</param>
/// <param name="VersionType">e.g. "semver", "custom", "git" (commit hashes can't be compared, so they are skipped).</param>
public sealed record AffectedVersion(string Version, string Status, string? LessThan = null, string? LessThanOrEqual = null,
    string? VersionType = null);

/// <summary>Result of comparing the version you run (components.yml) with a CVE's affected versions.</summary>
public enum VersionStatus
{
    /// <summary>No version configured for this component: every version counts.</summary>
    NotChecked,
    /// <summary>Your version is inside an affected range.</summary>
    Affected,
    /// <summary>Your version is outside every affected range (these CVEs are filtered out).</summary>
    NotAffected,
    /// <summary>The CVE record has no usable version data for this product, so we cannot tell.</summary>
    Unverified,
    /// <summary>The CVE's affected list names other products only (the component was just mentioned in the text).</summary>
    OtherProduct,
}

/// <summary>A component from components.yml that a CVE matched, with the version check result.</summary>
/// <param name="Fix">Upgrade advice when affected, e.g. "7.1.4 or later"; null when the CVE lists no fix.</param>
public sealed record ComponentMatch(string Name, string? Version, VersionStatus Status, string? Fix = null)
{
    public string Label => Version is null ? Name : $"{Name} {Version}";
}
