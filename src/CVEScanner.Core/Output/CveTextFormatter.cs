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

    private static string Score(double? score) =>
        score?.ToString("0.0", CultureInfo.InvariantCulture) ?? "None";
}
