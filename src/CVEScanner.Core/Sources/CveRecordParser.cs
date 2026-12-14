using System.Text.Json;
using CVEScanner.Core.Models;

namespace CVEScanner.Core.Sources;

/// <summary>Parses a CVE JSON 5.x record (the format cve.org serves) into a <see cref="CveRecord"/>.</summary>
public static class CveRecordParser
{
    private static readonly string[] CvssKeys = ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"];

    public static CveRecord Parse(JsonElement root)
    {
        if (!root.TryGetProperty("cveMetadata", out var meta) || Str(meta, "cveId") is not { } id)
            throw new InvalidDataException("Not a CVE JSON 5 record: cveMetadata.cveId missing.");

        var containers = root.GetProperty("containers");
        var cna = containers.TryGetProperty("cna", out var c) ? c : default;
        var adps = containers.TryGetProperty("adp", out var a) && a.ValueKind == JsonValueKind.Array
            ? a.EnumerateArray().ToList()
            : [];

        var allContainers = new List<JsonElement>();
        if (cna.ValueKind == JsonValueKind.Object) allContainers.Add(cna);
        allContainers.AddRange(adps);

        var (score, version, severity) = HighestCvss(allContainers);

        return new CveRecord
        {
            Id = id,
            Summary = EnglishDescription(cna),
            Published = Date(meta, "datePublished"),
            Updated = Date(meta, "dateUpdated"),
            CvssScore = score,
            CvssVersion = version,
            Severity = severity,
            AffectedProducts = AffectedProducts(cna),
            Affected = allContainers.SelectMany(AffectedWithVersions).ToList(),
            References = allContainers.SelectMany(References).Distinct().ToList(),
            KnownExploited = adps.Any(IsKev),
        };
    }

    private static (double? Score, string? Version, Severity Severity) HighestCvss(IEnumerable<JsonElement> containers)
    {
        (double? Score, string? Version, Severity Severity) best = (null, null, Severity.Unknown);

        foreach (var metric in containers.SelectMany(c => Array(c, "metrics")))
        foreach (var key in CvssKeys)
        {
            if (!metric.TryGetProperty(key, out var cvss)) continue;
            if (!cvss.TryGetProperty("baseScore", out var s) || !s.TryGetDouble(out var score)) continue;
            if (best.Score is not null && score <= best.Score) continue;

            var severity = SeverityExtensions.ParseSeverity(Str(cvss, "baseSeverity"));
            if (severity == Severity.Unknown) severity = SeverityExtensions.FromScore(score);
            var version = Str(cvss, "version") ?? key.Replace("cvssV", "").Replace('_', '.');
            best = (score, version, severity);
        }
        return best;
    }

    private static string EnglishDescription(JsonElement cna)
    {
        var descriptions = Array(cna, "descriptions").ToList();
        var english = descriptions.FirstOrDefault(d => Str(d, "lang")?.StartsWith("en", StringComparison.OrdinalIgnoreCase) == true);
        var chosen = english.ValueKind == JsonValueKind.Object ? english : descriptions.FirstOrDefault();
        return chosen.ValueKind == JsonValueKind.Object ? (Str(chosen, "value") ?? "").Trim() : "";
    }

    private static List<string> AffectedProducts(JsonElement cna) =>
        Array(cna, "affected")
            .Select(x => $"{Str(x, "vendor")} {Product(x)}".Trim())
            .Where(s => s.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    private static IEnumerable<AffectedProduct> AffectedWithVersions(JsonElement container) =>
        Array(container, "affected").Select(x => new AffectedProduct(
            Str(x, "vendor") ?? "",
            Product(x) ?? "",
            Str(x, "defaultStatus"),
            Array(x, "versions")
                .Where(v => Str(v, "version") is not null)
                .Select(v => new AffectedVersion(
                    Str(v, "version")!, Str(v, "status") ?? "unknown",
                    Str(v, "lessThan"), Str(v, "lessThanOrEqual"), Str(v, "versionType")))
                .ToList()))
        .Where(p => p.Label.Length > 0);

    // CVE 5 lets a record name a package (packageName + collectionURL, e.g. a GitHub repo) instead of vendor/product.
    private static string? Product(JsonElement affected) => Str(affected, "product") ?? Str(affected, "packageName");

    private static IEnumerable<string> References(JsonElement container) =>
        Array(container, "references").Select(r => Str(r, "url")).OfType<string>();

    /// <summary>CISA's ADP container marks KEV entries as metrics[].other.type == "kev".</summary>
    private static bool IsKev(JsonElement adp) =>
        Array(adp, "metrics").Any(m =>
            m.TryGetProperty("other", out var other) &&
            string.Equals(Str(other, "type"), "kev", StringComparison.OrdinalIgnoreCase));

    private static IEnumerable<JsonElement> Array(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var arr) && arr.ValueKind == JsonValueKind.Array
            ? arr.EnumerateArray()
            : [];

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString()
            : null;

    private static DateTimeOffset? Date(JsonElement e, string name)
    {
        var s = Str(e, name);
        if (s is null || !DateTimeOffset.TryParse(s, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal, out var d))
            return null;
        return d;
    }
}
