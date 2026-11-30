using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;
using CVEScanner.Core.Configuration;

namespace CVEScanner.Cli;

/// <summary>The time range one scan covers: CVEs that cve.org published from Since up to (not including) Until.</summary>
/// <param name="Until">null = up to now.</param>
/// <param name="AdvancesHistory">
/// True when this window starts at the end of the previous scan (--since auto). Only such scans are tagged
/// in Azure Pipelines, so the next automatic run continues exactly where this one stopped.
/// </param>
internal sealed record ScanWindow(DateTimeOffset Since, DateTimeOffset? Until, bool AdvancesHistory, string Description);

/// <summary>
/// Works out the scan window. With "--since auto" inside Azure Pipelines it needs no database or state file:
/// the pipeline's own run history is the memory. Each successful real scan tags its run; the next run scans
/// from that run's start time up to its own start time. Windows never overlap (no repeats) and never leave gaps
/// (missed or failed days are caught up), because every CVE appears in cve.org's delta log exactly once as "new".
/// </summary>
internal static class ScanWindowResolver
{
    public const string Auto = "auto";

    /// <summary>cve.org's delta log only keeps about 30 days.</summary>
    public static readonly TimeSpan MaxLookBack = TimeSpan.FromDays(30);
    public static readonly TimeSpan FirstRunLookBack = TimeSpan.FromHours(24);

    public static async Task<ScanWindow> ResolveAsync(string since, DateTimeOffset now, HttpClient http,
        Func<string, string?> getEnv, CancellationToken ct)
    {
        if (!string.Equals(since.Trim(), Auto, StringComparison.OrdinalIgnoreCase))
        {
            var from = SinceParser.Parse(since, now);
            return new ScanWindow(from, null, AdvancesHistory: false, $"since {from:u}");
        }

        if (!string.Equals(getEnv("TF_BUILD"), "True", StringComparison.OrdinalIgnoreCase))
        {
            // Outside a pipeline there is no run history to continue from.
            var from = now - FirstRunLookBack;
            return new ScanWindow(from, null, AdvancesHistory: false,
                $"since {from:u} (--since auto outside Azure Pipelines = last 24h)");
        }

        var history = PipelineHistory.FromEnvironment(http, getEnv);
        var until = await history.GetCurrentRunStartAsync(ct) ?? now;
        var last = await history.GetLastScannedRunStartAsync(ct);

        if (last is null)
            return new ScanWindow(until - FirstRunLookBack, until, AdvancesHistory: true,
                $"{until - FirstRunLookBack:u} to {until:u} (first run: no earlier scan found, last 24h)");

        if (until - last.Value > MaxLookBack)
            return new ScanWindow(until - MaxLookBack, until, AdvancesHistory: true,
                $"{until - MaxLookBack:u} to {until:u} (last scan was {last:u}; cve.org keeps only ~30 days, " +
                "older CVEs in the gap cannot be checked)");

        return new ScanWindow(last.Value, until, AdvancesHistory: true,
            $"{last:u} to {until:u} (continuing from the last successful scan)");
    }
}

/// <summary>Reads this pipeline's run history through the Azure DevOps Build REST API (api-version 7.1).</summary>
internal sealed partial class PipelineHistory(HttpClient http, string projectUrl, string definitionId, string buildId, string token)
{
    /// <summary>Build tag added to every run whose real (not dry-run) scan finished with all notifiers OK.</summary>
    public const string ScannedTag = "cvescanner-scanned";
    private const string ApiVersion = "7.1";

    public static PipelineHistory FromEnvironment(HttpClient http, Func<string, string?> getEnv)
    {
        var collectionUri = Required(getEnv, "SYSTEM_COLLECTIONURI");
        var project = Required(getEnv, "SYSTEM_TEAMPROJECTID");
        var definitionId = Required(getEnv, "SYSTEM_DEFINITIONID");
        var buildId = Required(getEnv, "BUILD_BUILDID");
        var token = getEnv("SYSTEM_ACCESSTOKEN");

        if (string.IsNullOrWhiteSpace(token))
            throw new ConfigException("--since auto needs the pipeline token to read run history. " +
                "Add 'SYSTEM_ACCESSTOKEN: $(System.AccessToken)' to the scan step's env.");
        if (!Uri.TryCreate(collectionUri, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
            throw new ConfigException($"SYSTEM_COLLECTIONURI is not an https URL: '{collectionUri}'.");
        if (!Digits().IsMatch(definitionId) || !Digits().IsMatch(buildId))
            throw new ConfigException("SYSTEM_DEFINITIONID and BUILD_BUILDID must be numbers.");

        var projectUrl = $"{collectionUri.TrimEnd('/')}/{Uri.EscapeDataString(project)}";
        return new PipelineHistory(http, projectUrl, definitionId, buildId, token);
    }

    /// <summary>Start time of the run we are in.</summary>
    public async Task<DateTimeOffset?> GetCurrentRunStartAsync(CancellationToken ct)
    {
        using var doc = await GetAsync($"{projectUrl}/_apis/build/builds/{buildId}?api-version={ApiVersion}", ct);
        return ReadStartTime(doc.RootElement);
    }

    /// <summary>Start time of the latest finished run of this pipeline that completed a real scan.</summary>
    public async Task<DateTimeOffset?> GetLastScannedRunStartAsync(CancellationToken ct)
    {
        var url = $"{projectUrl}/_apis/build/builds?definitions={definitionId}&tagFilters={ScannedTag}" +
                  $"&statusFilter=completed&queryOrder=startTimeDescending&$top=1&api-version={ApiVersion}";
        using var doc = await GetAsync(url, ct);
        return doc.RootElement.TryGetProperty("value", out var runs) && runs.GetArrayLength() > 0
            ? ReadStartTime(runs[0])
            : null;
    }

    private async Task<JsonDocument> GetAsync(string url, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException(
                $"Azure DevOps pipeline history returned {(int)response.StatusCode} {response.ReasonPhrase}. " +
                "Check that the build service can read builds in this project.", null, response.StatusCode);

        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        return await JsonDocument.ParseAsync(stream, cancellationToken: ct);
    }

    private static DateTimeOffset? ReadStartTime(JsonElement build) =>
        build.TryGetProperty("startTime", out var start) && start.ValueKind == JsonValueKind.String &&
        start.TryGetDateTimeOffset(out var value)
            ? value
            : null;

    private static string Required(Func<string, string?> getEnv, string name) =>
        getEnv(name) is { Length: > 0 } value
            ? value
            : throw new ConfigException($"--since auto: environment variable {name} is missing (is this an Azure Pipelines run?).");

    [GeneratedRegex(@"^\d+$")]
    private static partial Regex Digits();
}
