using System.Net.Http.Json;
using System.Text.Json;
using CVEScanner.Core.Models;

namespace CVEScanner.Core.Sources;

/// <summary>A CVE that affects an installed apt package, from the distro's own data on OSV.dev.</summary>
/// <param name="Fixed">The package version in this release that fixes it; null when there is no fix yet.</param>
public sealed record AptVulnerability(string CveId, string Summary, Severity Severity, string? Fixed,
    DateTimeOffset? Published, DateTimeOffset? Modified, IReadOnlyList<string> References);

/// <summary>
/// Asks OSV.dev (https://osv.dev, free, no key) which vulnerabilities affect one installed apt package version,
/// e.g. nginx 1.24.0-2ubuntu7.5 in Ubuntu:24.04:LTS. OSV compares the versions with dpkg rules, so this is right
/// for distro packages whose security fixes keep the upstream version number.
/// </summary>
public sealed class OsvAptSource(HttpClient http, string baseUrl = "https://api.osv.dev")
{
    public async Task<IReadOnlyList<AptVulnerability>> GetAsync(string package, string ecosystem, string version, CancellationToken ct)
    {
        var result = new List<AptVulnerability>();
        string? pageToken = null;
        do
        {
            var query = new Dictionary<string, object>
            {
                ["package"] = new { name = package, ecosystem },
                ["version"] = version,
            };
            if (pageToken is not null) query["page_token"] = pageToken;

            using var response = await http.PostAsJsonAsync($"{baseUrl}/v1/query", query, ct);
            response.EnsureSuccessStatusCode();
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            if (doc.RootElement.TryGetProperty("vulns", out var vulns))
                result.AddRange(vulns.EnumerateArray().Select(v => Parse(v, package, ecosystem)));
            pageToken = doc.RootElement.TryGetProperty("next_page_token", out var t) && t.GetString() is { Length: > 0 } next ? next : null;
        } while (pageToken is not null);
        return result;
    }

    internal static AptVulnerability Parse(JsonElement v, string package, string ecosystem)
    {
        var id = Str(v, "id") ?? "";
        // Ubuntu ids are "UBUNTU-CVE-2026-123007"; the CVE id is in "upstream" (or "aliases").
        var cve = Strings(v, "upstream").Concat(Strings(v, "aliases")).FirstOrDefault(a => a.StartsWith("CVE-", StringComparison.Ordinal))
                  ?? (id.StartsWith("UBUNTU-", StringComparison.Ordinal) ? id["UBUNTU-".Length..] : id);

        var fixedVersion = v.TryGetProperty("affected", out var affected)
            ? affected.EnumerateArray()
                .Where(a => a.TryGetProperty("package", out var p) && Str(p, "name") == package && Str(p, "ecosystem") == ecosystem)
                .SelectMany(a => a.TryGetProperty("ranges", out var r) ? r.EnumerateArray() : Enumerable.Empty<JsonElement>())
                .SelectMany(r => r.TryGetProperty("events", out var e) ? e.EnumerateArray() : Enumerable.Empty<JsonElement>())
                .Select(e => Str(e, "fixed")).OfType<string>().FirstOrDefault()
            : null;

        return new AptVulnerability(cve, Str(v, "summary") ?? Str(v, "details") ?? "", DistroSeverity(v), fixedVersion,
            Date(v, "published"), Date(v, "modified"),
            v.TryGetProperty("references", out var refs) ? refs.EnumerateArray().Select(r => Str(r, "url")).OfType<string>().ToList() : []);
    }

    /// <summary>The distro's own rating (Ubuntu priority: negligible, low, medium, high, critical).</summary>
    private static Severity DistroSeverity(JsonElement v)
    {
        if (!v.TryGetProperty("severity", out var list)) return Severity.Unknown;
        foreach (var s in list.EnumerateArray())
        {
            if (Str(s, "type") is "CVSS_V2" or "CVSS_V3" or "CVSS_V4") continue;
            return Str(s, "score")?.ToLowerInvariant() switch
            {
                "negligible" or "low" => Severity.Low,
                "medium" => Severity.Medium,
                "high" => Severity.High,
                "critical" => Severity.Critical,
                _ => Severity.Unknown,
            };
        }
        return Severity.Unknown;
    }

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;

    private static IEnumerable<string> Strings(JsonElement e, string name) =>
        e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.Array
            ? p.EnumerateArray().Select(x => x.GetString()).OfType<string>()
            : [];

    private static DateTimeOffset? Date(JsonElement e, string name) =>
        DateTimeOffset.TryParse(Str(e, name), System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal, out var d) ? d : null;
}
