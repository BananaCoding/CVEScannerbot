using CVEScanner.Core.Models;

namespace CVEScanner.Core.Configuration;

/// <summary>Shape of components.yml.</summary>
public sealed class ScannerConfig
{
    public List<string> Components { get; set; } = [];
    public FilterConfig Filters { get; set; } = new();
    public List<NotifierConfig> Notifiers { get; set; } = [];
}

public sealed class FilterConfig
{
    /// <summary>Minimum severity. "High" reports High and Critical.</summary>
    public string Severity { get; set; } = "High";

    /// <summary>Also report CVEs that have no CVSS score yet (common for brand-new CVEs).</summary>
    public bool IncludeUnscored { get; set; }

    public Severity MinimumSeverity => SeverityExtensions.ParseSeverity(Severity);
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
