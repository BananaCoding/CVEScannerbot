using System.Text.Json;
using System.Text.Json.Serialization;
using CVEScanner.Core.Models;

namespace CVEScanner.Core.Sources;

/// <summary>
/// Reads CVEs published by cve.org.
/// 1. The CVE Program's official delta log (CVEProject/cvelistV5, ~30 days of changes) says which CVEs changed.
/// 2. Each changed record is fetched from the public CVE Services API (cveawg.mitre.org).
/// The CVE Services search endpoints need CNA credentials, so this is the public way to "list new CVEs".
/// </summary>
public sealed class CveOrgSource(HttpClient httpClient, Action<string>? log = null) : ICveSource
{
    public const string DefaultDeltaLogUrl = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json";
    public const string DefaultRecordUrl = "https://cveawg.mitre.org/api/cve/";

    public string DeltaLogUrl { get; init; } = DefaultDeltaLogUrl;
    public string RecordUrl { get; init; } = DefaultRecordUrl;
    public int MaxParallelRequests { get; init; } = 8;

    public string Name => "cve.org";

    public async Task<IReadOnlyList<CveRecord>> GetChangedSinceAsync(DateTimeOffset since, DateTimeOffset? until, bool includeUpdated,
        CancellationToken cancellationToken)
    {
        var ids = await GetChangedIdsAsync(since, until, includeUpdated, cancellationToken);
        log?.Invoke($"cve.org: {ids.Count} CVEs {(includeUpdated ? "published or updated" : "published")} since {since:u}" +
            (until is { } u ? $" until {u:u}." : "."));

        var results = new List<CveRecord>();
        var gate = new object();
        await Parallel.ForEachAsync(ids,
            new ParallelOptions { MaxDegreeOfParallelism = MaxParallelRequests, CancellationToken = cancellationToken },
            async (id, ct) =>
            {
                var record = await TryGetRecordAsync(id, ct);
                if (record is not null)
                    lock (gate) results.Add(record);
            });

        return results.OrderByDescending(r => r.Published).ToList();
    }

    internal async Task<IReadOnlyList<string>> GetChangedIdsAsync(DateTimeOffset since, DateTimeOffset? until, bool includeUpdated,
        CancellationToken ct)
    {
        await using var stream = await httpClient.GetStreamAsync(DeltaLogUrl, ct);
        var entries = await JsonSerializer.DeserializeAsync<List<DeltaLogEntry>>(stream, JsonOptions, ct) ?? [];

        return entries
            .Where(e => e.FetchTime >= since && (until is null || e.FetchTime < until))
            .SelectMany(e => includeUpdated ? e.New.Concat(e.Updated) : e.New)
            .Select(c => c.CveId)
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public Task<CveRecord?> GetByIdAsync(string cveId, CancellationToken cancellationToken) => TryGetRecordAsync(cveId, cancellationToken);

    private async Task<CveRecord?> TryGetRecordAsync(string id, CancellationToken ct)
    {
        try
        {
            await using var stream = await httpClient.GetStreamAsync(RecordUrl + Uri.EscapeDataString(id), ct);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
            return CveRecordParser.Parse(doc.RootElement);
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or InvalidDataException)
        {
            log?.Invoke($"cve.org: skipped {id}: {ex.Message}");
            return null;
        }
    }

    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    private sealed class DeltaLogEntry
    {
        public DateTimeOffset FetchTime { get; set; }
        public List<DeltaLogCve> New { get; set; } = [];
        public List<DeltaLogCve> Updated { get; set; } = [];
    }

    private sealed class DeltaLogCve
    {
        [JsonPropertyName("cveId")]
        public string CveId { get; set; } = "";
    }
}
