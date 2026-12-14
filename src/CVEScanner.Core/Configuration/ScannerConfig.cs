using CVEScanner.Core.Models;

namespace CVEScanner.Core.Configuration;

/// <summary>Shape of components.yml.</summary>
public sealed class ScannerConfig
{
    public List<ComponentConfig> Components { get; set; } = [];
    public FilterConfig Filters { get; set; } = new();
    public List<NotifierConfig> Notifiers { get; set; } = [];

    /// <summary>OSV ecosystem of the server's apt packages, e.g. "Ubuntu:24.04:LTS". Needed for components with apt.</summary>
    public string? Os { get; set; }

    /// <summary>In Azure Pipelines: open a PR that changes an apt version in this file to the version that fixes its CVEs.</summary>
    public bool PullRequests { get; set; }

    /// <summary>
    /// Close open CVE work items that the current versions no longer have: the CVE record says "not affected",
    /// or OSV.dev no longer lists it for the apt version. "Not verified" ones stay open.
    /// </summary>
    public bool CloseFixed { get; set; }
}

public sealed class FilterConfig
{
    /// <summary>Minimum severity. "High" reports High and Critical.</summary>
    public string Severity { get; set; } = "High";

    /// <summary>Also report CVEs that have no CVSS score yet (common for brand-new CVEs).</summary>
    public bool IncludeUnscored { get; set; }

    /// <summary>
    /// For components with a version: also report CVEs whose record has no usable version data
    /// (marked "version not verified"). Default true, so nothing is silently missed.
    /// </summary>
    public bool IncludeUnverifiedVersions { get; set; } = true;

    /// <summary>
    /// For components with a version: also report CVEs whose affected list names other products only
    /// (your component is just mentioned in the text, e.g. pgjdbc for PostgreSQL). Default false: hidden.
    /// </summary>
    public bool IncludeOtherProducts { get; set; }

    public Severity MinimumSeverity => SeverityExtensions.ParseSeverity(Severity);
}

/// <summary>
/// A component to watch. In components.yml either a plain name ("nginx" = any version) or
/// a mapping with the version you run: { name: nginx, version: 1.24.0 }.
/// <see cref="Products"/> are extra names the CVE records use for it, e.g. Ruby On Rails is listed as "rails".
/// <see cref="VersionFrom"/> reads the version from a project file instead (Gemfile.lock, Dockerfile, docker-compose.yml);
/// <see cref="Package"/> is the gem or image name to look for there (default: first of Products, else Name).
/// </summary>
/// <see cref="ExactProduct"/>: the CVE product must be exactly the name (e.g. "Ruby", not "Ruby Driver").
/// <see cref="Apt"/>: the installed apt (source) package version, e.g. 1.24.0-2ubuntu7.5; checked against OSV.dev
/// for <see cref="ScannerConfig.Os"/> instead of cve.org. The package is <see cref="Package"/>, else <see cref="Name"/>.
public sealed record ComponentConfig(string Name, string? Version = null, IReadOnlyList<string>? Products = null,
    string? VersionFrom = null, string? Package = null, bool ExactProduct = false, string? Apt = null)
{
    public IEnumerable<string> AllNames => Products is null ? [Name] : Products.Prepend(Name);

    public string AptPackage => Package ?? Name;

    public override string ToString() => (Apt ?? Version) is { } v ? $"{Name} {v}" : Name;

    public bool Equals(ComponentConfig? other) =>
        other is not null && Name == other.Name && Version == other.Version && Apt == other.Apt &&
        VersionFrom == other.VersionFrom && Package == other.Package && ExactProduct == other.ExactProduct &&
        (Products ?? []).SequenceEqual(other.Products ?? []);

    public override int GetHashCode() => HashCode.Combine(Name, Version);
}

/// <summary>
/// One notifier entry. <see cref="Type"/> selects the plugin; <see cref="Settings"/> is passed to it as-is.
/// Never put secrets in Settings: name an environment variable instead (e.g. webhookUrlEnv).
/// </summary>
public sealed class NotifierConfig
{
    public string Type { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public Dictionary<string, string> Settings { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}
