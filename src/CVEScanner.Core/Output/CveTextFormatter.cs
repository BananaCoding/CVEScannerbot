using System.Globalization;
using System.Text;
using CVEScanner.Core.Models;

namespace CVEScanner.Core.Output;

/// <summary>Plain-text rendering, modelled on CVE-Notifier's alert format.</summary>
public static class CveTextFormatter
{
    public static string Format(CveRecord cve)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"🚨 {cve.Id} 🚨");
        sb.AppendLine($"Summary: {cve.Summary}");
        var cvssLabel = cve.CvssVersion is null ? "CVSS" : $"CVSS v{cve.CvssVersion}";
        sb.AppendLine($"Severity: {cve.Severity} - {cvssLabel}: {Score(cve.CvssScore)}");
        sb.AppendLine($"Published Time: {cve.Published?.ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture) ?? "None"}");
        sb.AppendLine($"Matched Components: {string.Join(", ", cve.MatchedComponents)}");
        if (VersionCheck(cve) is { } versionCheck)
            sb.AppendLine($"Version Check: {versionCheck}");
        sb.AppendLine($"Known Exploited (CISA KEV): {(cve.KnownExploited ? "Yes" : "No")}");
        sb.AppendLine($"Link: {cve.CveOrgUrl}");
        sb.AppendLine("References:");
        foreach (var r in cve.References)
            sb.AppendLine(r);
        return sb.ToString();
    }

    public static string FormatAll(IReadOnlyList<CveRecord> cves) =>
        cves.Count == 0
            ? "✅ No new CVEs detected for your components."
            : string.Join(Environment.NewLine, cves.Select(Format));

    /// <summary>"nginx 1.24.0 is affected; PostgreSQL 16.2 not verified (no version data in the CVE)". Null if no versions configured.</summary>
    public static string? VersionCheck(CveRecord cve)
    {
        var checkedMatches = cve.ComponentMatches.Where(m => m.Status != VersionStatus.NotChecked).ToList();
        if (checkedMatches.Count == 0) return null;
        return string.Join("; ", checkedMatches.Select(m => m.Status switch
        {
            VersionStatus.Affected when m.Fix is not null => $"{m.Label} is affected, upgrade {m.Name} to {m.Fix}",
            VersionStatus.Affected => $"{m.Label} is affected (no fixed version listed yet, check the references)",
            VersionStatus.OtherProduct =>
                $"{m.Label} not verified: the CVE lists {string.Join(", ", cve.Affected.Select(a => a.Label).Distinct())}, " +
                $"not {m.Name} (likely not yours, please check)",
            _ => $"{m.Label} not verified (no usable version data in the CVE record, please check manually)",
        }));
    }

    private static string Score(double? score) =>
        score?.ToString("0.0", CultureInfo.InvariantCulture) ?? "None";
}
