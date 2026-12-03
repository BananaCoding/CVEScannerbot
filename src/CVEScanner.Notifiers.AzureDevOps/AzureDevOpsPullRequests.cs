using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CVEScanner.Core.Configuration;
using CVEScanner.Core.Notifications;
using CVEScanner.Core.Scanning;

namespace CVEScanner.Notifiers.AzureDevOps;

/// <summary>
/// Opens a pull request that changes an apt version in components.yml to the version that fixes its CVEs.
/// DevOps upgrades the server, then merges the PR, so the file always says what the server should run.
/// One branch per package and target version (bug/cve-nginx-1.24.0-2ubuntu7.20): an existing PR for it
/// (open, merged or abandoned) is never opened again, and a newer target abandons the older open PR.
/// Auth: the pipeline's System.AccessToken; the Build Service needs Contribute, Create branch and
/// Contribute to pull requests on the repository.
/// </summary>
public sealed partial class AzureDevOpsPullRequests(HttpClient http, string repositoryUrl, string targetRef, string configPath,
    string token, Action<string> log)
{
    private const string ApiVersion = "7.1";
    private const string BranchPrefix = "refs/heads/bug/cve-";

    /// <param name="repositoryUrl">{collection}{project}/_apis/git/repositories/{repositoryId}</param>
    /// <param name="targetRef">Branch the scan ran on, e.g. refs/heads/develop.</param>
    /// <param name="configPath">components.yml inside the repository, e.g. /security/components.yml.</param>
    public static AzureDevOpsPullRequests FromEnvironment(HttpClient http, string configFile, Func<string, string?> getEnv, Action<string> log)
    {
        string Required(string name) => getEnv(name) is { Length: > 0 } v ? v
            : throw new NotifierConfigException($"pullRequests needs {name} (run it in Azure Pipelines).");
        var collection = Required("SYSTEM_COLLECTIONURI");
        if (!collection.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            throw new NotifierConfigException($"SYSTEM_COLLECTIONURI is not an https URL: '{collection}'.");
        var token = getEnv("SYSTEM_ACCESSTOKEN") is { Length: > 0 } t ? t
            : throw new NotifierConfigException("pullRequests needs 'SYSTEM_ACCESSTOKEN: $(System.AccessToken)' in the scan step's env.");

        // shortcut: assumes components.yml is in the repo checked out at BUILD_SOURCESDIRECTORY (single-repo pipeline).
        var relative = Path.GetRelativePath(Required("BUILD_SOURCESDIRECTORY"), configFile).Replace('\\', '/');
        if (relative.StartsWith("..", StringComparison.Ordinal) || Path.IsPathRooted(relative))
            throw new NotifierConfigException("pullRequests: components.yml must be inside the repository checked out by the pipeline.");

        return new AzureDevOpsPullRequests(http,
            $"{collection.TrimEnd('/')}/{Uri.EscapeDataString(Required("SYSTEM_TEAMPROJECTID"))}/_apis/git/repositories/{Uri.EscapeDataString(Required("BUILD_REPOSITORY_ID"))}",
            Required("BUILD_SOURCEBRANCH"), "/" + relative, token, log);
    }

    public async Task ProposeAsync(AptUpgrade upgrade, CancellationToken ct)
    {
        var package = upgrade.Component.Name;
        var branch = BranchPrefix + Slug($"{package}-{upgrade.Target}");

        if (await PullRequestsAsync($"searchCriteria.sourceRefName={Uri.EscapeDataString(branch)}&searchCriteria.status=all", ct) is { Count: > 0 } existing)
        {
            log($"{package}: PR for {upgrade.Target} already exists (#{existing[0].Id}, {existing[0].Status}); nothing to do.");
            return;
        }

        if (await BranchHeadAsync(branch, ct) is null)
        {
            var baseCommit = await BranchHeadAsync(targetRef, ct)
                ?? throw new InvalidOperationException($"Branch {targetRef} not found.");
            var yaml = await FileAsync(targetRef, ct);
            var edited = AptVersionEditor.SetAptVersion(yaml, package, upgrade.Target);
            await PushAsync(branch, baseCommit, edited, $"fix: upgrade {package} to {upgrade.Target} ({string.Join(", ", upgrade.Cves.Select(c => c.Id).Distinct())})", ct);
        }

        var created = await CreatePullRequestAsync(branch, upgrade, ct);
        log($"{package}: opened PR #{created} to upgrade {upgrade.Component.Apt} → {upgrade.Target}.");

        // An older open PR for the same package is superseded by this one.
        foreach (var old in await PullRequestsAsync($"searchCriteria.status=active&searchCriteria.targetRefName={Uri.EscapeDataString(targetRef)}", ct))
        {
            // Same package, older target: "bug/cve-nginx-1.24..." but not "bug/cve-nginx-common-...".
            if (old.Id == created || !old.SourceRef.StartsWith(BranchPrefix + Slug(package) + "-", StringComparison.Ordinal)
                || old.SourceRef.Length <= BranchPrefix.Length + Slug(package).Length + 1
                || !char.IsAsciiDigit(old.SourceRef[BranchPrefix.Length + Slug(package).Length + 1])) continue;
            await SendAsync(new HttpRequestMessage(HttpMethod.Patch, $"{repositoryUrl}/pullrequests/{old.Id}?api-version={ApiVersion}")
            {
                Content = JsonContent.Create(new { status = "abandoned" }),
            }, ct);
            log($"{package}: abandoned older PR #{old.Id} (superseded by #{created}).");
        }
    }

    internal static string Slug(string s) => UnsafeBranchChars().Replace(s.ToLowerInvariant(), "-");

    internal static string Description(AptUpgrade upgrade)
    {
        var sb = new StringBuilder();
        sb.Append(CultureInfo.InvariantCulture,
            $"CVEScanner: **{upgrade.Component.Name} {upgrade.Component.Apt}** on the server is affected by these CVEs. ");
        sb.Append(CultureInfo.InvariantCulture, $"Version **{upgrade.Target}** fixes them.\n\n");
        foreach (var cve in upgrade.Cves.DistinctBy(c => c.Id))
            sb.Append(CultureInfo.InvariantCulture, $"- [{cve.Id}]({cve.CveOrgUrl}) ({cve.Severity})\n");
        // AptPackage is the source package (e.g. mysql-8.0), not always an installable name, so suggest a plain upgrade.
        sb.Append(CultureInfo.InvariantCulture,
            $"\n**To do:** upgrade the server (`sudo apt update && sudo apt upgrade`), check that {upgrade.Component.AptPackage} is now {upgrade.Target}, ");
        sb.Append("then merge this PR. Don't merge before the server is upgraded.");
        return sb.ToString();
    }

    private async Task<int> CreatePullRequestAsync(string branch, AptUpgrade upgrade, CancellationToken ct)
    {
        using var response = await SendAsync(new HttpRequestMessage(HttpMethod.Post, $"{repositoryUrl}/pullrequests?api-version={ApiVersion}")
        {
            Content = JsonContent.Create(new
            {
                sourceRefName = branch,
                targetRefName = targetRef,
                title = $"Security: upgrade {upgrade.Component.Name} to {upgrade.Target}",
                description = Description(upgrade),
            }),
        }, ct);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        return doc.RootElement.GetProperty("pullRequestId").GetInt32();
    }

    private async Task<List<(int Id, string Status, string SourceRef)>> PullRequestsAsync(string query, CancellationToken ct)
    {
        using var response = await SendAsync(new HttpRequestMessage(HttpMethod.Get, $"{repositoryUrl}/pullrequests?{query}&api-version={ApiVersion}"), ct);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        return doc.RootElement.GetProperty("value").EnumerateArray()
            .Select(p => (p.GetProperty("pullRequestId").GetInt32(), p.GetProperty("status").GetString() ?? "", p.GetProperty("sourceRefName").GetString() ?? ""))
            .ToList();
    }

    private async Task<string?> BranchHeadAsync(string refName, CancellationToken ct)
    {
        var filter = Uri.EscapeDataString(refName["refs/".Length..]);
        using var response = await SendAsync(new HttpRequestMessage(HttpMethod.Get, $"{repositoryUrl}/refs?filter={filter}&api-version={ApiVersion}"), ct);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        // filter is a prefix match: pick the exact ref.
        return doc.RootElement.GetProperty("value").EnumerateArray()
            .Where(r => r.GetProperty("name").GetString() == refName)
            .Select(r => r.GetProperty("objectId").GetString())
            .FirstOrDefault();
    }

    private async Task<string> FileAsync(string refName, CancellationToken ct)
    {
        var url = $"{repositoryUrl}/items?path={Uri.EscapeDataString(configPath)}&versionDescriptor.versionType=branch" +
                  $"&versionDescriptor.version={Uri.EscapeDataString(refName["refs/heads/".Length..])}&includeContent=true&api-version={ApiVersion}";
        using var response = await SendAsync(new HttpRequestMessage(HttpMethod.Get, url), ct);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        return doc.RootElement.GetProperty("content").GetString() ?? "";
    }

    private async Task PushAsync(string branch, string baseCommit, string content, string message, CancellationToken ct)
    {
        var body = new
        {
            refUpdates = new[] { new { name = branch, oldObjectId = new string('0', 40) } },
            commits = new[]
            {
                new
                {
                    comment = message,
                    parents = new[] { baseCommit },
                    changes = new[] { new { changeType = "edit", item = new { path = configPath }, newContent = new { content, contentType = "rawtext" } } },
                },
            },
        };
        using var _ = await SendAsync(new HttpRequestMessage(HttpMethod.Post, $"{repositoryUrl}/pushes?api-version={ApiVersion}")
        {
            Content = JsonContent.Create(body),
        }, ct);
    }

    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        using (request)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            var response = await http.SendAsync(request, ct);
            if (response.IsSuccessStatusCode) return response;
            var body = await response.Content.ReadAsStringAsync(ct);
            response.Dispose();
            throw new HttpRequestException($"Azure DevOps returned {(int)response.StatusCode}: {(body.Length > 300 ? body[..300] + "…" : body)}"
                + (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized
                    ? " (give the Build Service Contribute, Create branch and Contribute to pull requests on the repository)" : ""));
        }
    }

    [GeneratedRegex(@"[^a-z0-9.\-]+")]
    private static partial Regex UnsafeBranchChars();
}
