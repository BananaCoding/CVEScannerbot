using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using CVEScanner.Core.Models;
using CVEScanner.Core.Notifications;

namespace CVEScanner.Notifiers.AzureDevOps;

/// <summary>
/// Creates one Azure DevOps work item (User Story, Bug, Task, ...) per CVE.
/// Skips CVEs that already have a work item whose title contains the CVE ID, so repeated scans
/// don't create duplicates. With <see cref="AzureDevOpsOptions.Parent"/>, each one is a child of that work item
/// and takes its area and iteration (unless set here), so it follows the parent from sprint to sprint.
/// Auth: Personal Access Token (Work Items: Read &amp; Write) from an env var.
/// </summary>
public sealed class AzureDevOpsNotifier(HttpClient httpClient, AzureDevOpsOptions options) : INotifier, ICveWorkItems
{
    private const string ApiVersion = "7.1";

    public string Name => $"Azure DevOps ({options.Organization}/{options.Project})";

    public async Task NotifyAsync(IReadOnlyList<CveRecord> cves, CancellationToken cancellationToken)
    {
        var effective = options;
        var parentRead = false;
        foreach (var cve in cves)
        {
            if (await WorkItemExistsAsync(cve.Id, cancellationToken))
                continue;
            if (options.Parent is { } parent && !parentRead)
            {
                effective = await WithParentPathsAsync(parent, cancellationToken);
                parentRead = true;
            }
            await CreateWorkItemAsync(cve, effective, cancellationToken);
        }
    }

    // Read once per run, and only when there is something to create. A missing parent fails the run.
    private async Task<AzureDevOpsOptions> WithParentPathsAsync(int parent, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get,
            $"{ProjectUrl}/_apis/wit/workitems/{parent}?fields=System.AreaPath,System.IterationPath&api-version={ApiVersion}");
        using var response = await SendAsync(request, ct);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        var fields = doc.RootElement.GetProperty("fields");
        return options with
        {
            AreaPath = options.AreaPath ?? fields.GetProperty("System.AreaPath").GetString(),
            IterationPath = options.IterationPath ?? fields.GetProperty("System.IterationPath").GetString(),
        };
    }

    private string ProjectUrl =>
        $"{options.BaseUrl.TrimEnd('/')}/{Uri.EscapeDataString(options.Organization)}/{Uri.EscapeDataString(options.Project)}";

    internal async Task<bool> WorkItemExistsAsync(string cveId, CancellationToken ct)
    {
        // cveId comes from cve.org data; allow only the CVE ID charset before putting it in WIQL.
        if (!System.Text.RegularExpressions.Regex.IsMatch(cveId, @"^CVE-\d{4}-\d+$"))
            throw new InvalidOperationException($"Unexpected CVE id format: {cveId}");

        var wiql = new
        {
            query = "SELECT [System.Id] FROM WorkItems " +
                    "WHERE [System.TeamProject] = @project " +
                    $"AND [System.Title] CONTAINS '{cveId}' " +
                    "AND [System.State] <> 'Removed'",
        };

        using var request = new HttpRequestMessage(HttpMethod.Post, $"{ProjectUrl}/_apis/wit/wiql?api-version={ApiVersion}")
        {
            Content = JsonContent.Create(wiql),
        };
        using var response = await SendAsync(request, ct);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        return doc.RootElement.TryGetProperty("workItems", out var items) && items.GetArrayLength() > 0;
    }

    /// <summary>Work items tagged CVEScanner, with a CVE ID in the title, not yet closed or removed.</summary>
    public async Task<IReadOnlyList<OpenCveWorkItem>> GetOpenAsync(CancellationToken ct)
    {
        var done = new[] { options.ClosedState, "Closed", "Done", "Removed", "Resolved" }
            .Distinct(StringComparer.OrdinalIgnoreCase).Select(s => $"'{s.Replace("'", "''", StringComparison.Ordinal)}'");
        var wiql = new
        {
            query = "SELECT [System.Id] FROM WorkItems " +
                    "WHERE [System.TeamProject] = @project " +
                    "AND [System.Tags] CONTAINS 'CVEScanner' " +
                    $"AND [System.State] NOT IN ({string.Join(", ", done)})",
        };
        using var request = new HttpRequestMessage(HttpMethod.Post, $"{ProjectUrl}/_apis/wit/wiql?api-version={ApiVersion}")
        {
            Content = JsonContent.Create(wiql),
        };
        List<int> ids;
        using (var response = await SendAsync(request, ct))
        using (var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct)))
            ids = doc.RootElement.GetProperty("workItems").EnumerateArray().Select(w => w.GetProperty("id").GetInt32()).ToList();

        var result = new List<OpenCveWorkItem>();
        foreach (var batch in ids.Chunk(200))  // the work items API takes at most 200 IDs per call
        {
            using var get = new HttpRequestMessage(HttpMethod.Get,
                $"{ProjectUrl}/_apis/wit/workitems?ids={string.Join(',', batch)}&fields=System.Title&api-version={ApiVersion}");
            using var response = await SendAsync(get, ct);
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            foreach (var item in doc.RootElement.GetProperty("value").EnumerateArray())
            {
                var title = item.GetProperty("fields").GetProperty("System.Title").GetString() ?? "";
                if (System.Text.RegularExpressions.Regex.Match(title, @"CVE-\d{4}-\d+") is { Success: true } m)
                    result.Add(new OpenCveWorkItem(item.GetProperty("id").GetInt32(), m.Value, title));
            }
        }
        return result;
    }

    /// <summary>Sets the closed state and leaves the reason as a comment.</summary>
    public async Task CloseAsync(OpenCveWorkItem item, string reason, CancellationToken ct)
    {
        var patch = new object[]
        {
            new { op = "add", path = "/fields/System.State", value = options.ClosedState },
            new { op = "add", path = "/fields/System.History", value = WebUtility.HtmlEncode($"Closed by CVEScanner: {reason}.") },
        };
        using var request = new HttpRequestMessage(HttpMethod.Patch, $"{ProjectUrl}/_apis/wit/workitems/{item.Id}?api-version={ApiVersion}")
        {
            Content = new StringContent(JsonSerializer.Serialize(patch), Encoding.UTF8, "application/json-patch+json"),
        };
        using var _ = await SendAsync(request, ct);
    }

    private async Task CreateWorkItemAsync(CveRecord cve, AzureDevOpsOptions effective, CancellationToken ct)
    {
        var type = Uri.EscapeDataString(options.WorkItemType);
        using var request = new HttpRequestMessage(HttpMethod.Post, $"{ProjectUrl}/_apis/wit/workitems/${type}?api-version={ApiVersion}")
        {
            Content = new StringContent(JsonSerializer.Serialize(BuildPatch(cve, effective)), Encoding.UTF8, "application/json-patch+json"),
        };
        using var _ = await SendAsync(request, ct);
    }

    internal static List<object> BuildPatch(CveRecord cve, AzureDevOpsOptions options)
    {
        var ops = new List<object>
        {
            Add("/fields/System.Title", $"[{cve.Severity}] {cve.Id}: {string.Join(", ", cve.MatchedComponents)}"),
            Add("/fields/System.Description", BuildDescription(cve)),
            Add("/fields/System.Tags", string.Join("; ", new[] { "CVEScanner", "Security", cve.Severity.ToString() }.Concat(options.Tags))),
        };
        if (options.AreaPath is { } area) ops.Add(Add("/fields/System.AreaPath", area));
        if (options.IterationPath is { } iteration) ops.Add(Add("/fields/System.IterationPath", iteration));
        if (options.AssignedTo is { } assignee) ops.Add(Add("/fields/System.AssignedTo", assignee));
        if (options.Parent is { } parent)
            ops.Add(new
            {
                op = "add",
                path = "/relations/-",
                value = new
                {
                    rel = "System.LinkTypes.Hierarchy-Reverse",  // "Parent" link: this item is a child of parent
                    url = $"{options.BaseUrl.TrimEnd('/')}/{Uri.EscapeDataString(options.Organization)}/_apis/wit/workItems/{parent}",
                },
            });
        return ops;

        static object Add(string path, string value) => new { op = "add", path, value };
    }

    private static string BuildDescription(CveRecord cve)
    {
        static string E(string s) => WebUtility.HtmlEncode(s);
        var sb = new StringBuilder();
        sb.Append(CultureInfo.InvariantCulture, $"<p><b><a href=\"{E(cve.CveOrgUrl)}\">{E(cve.Id)}</a></b></p>");
        sb.Append(CultureInfo.InvariantCulture, $"<p>{E(cve.Summary)}</p><ul>");
        sb.Append(CultureInfo.InvariantCulture, $"<li>Severity: {cve.Severity} (CVSS {cve.CvssScore?.ToString("0.0", CultureInfo.InvariantCulture) ?? "None"})</li>");
        sb.Append(CultureInfo.InvariantCulture, $"<li>Published: {cve.Published?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "None"}</li>");
        sb.Append(CultureInfo.InvariantCulture, $"<li>Matched components: {E(string.Join(", ", cve.MatchedComponents))}</li>");
        if (CVEScanner.Core.Output.CveTextFormatter.VersionCheck(cve) is { } versionCheck)
            sb.Append(CultureInfo.InvariantCulture, $"<li>Version check: {E(versionCheck)}</li>");
        sb.Append(CultureInfo.InvariantCulture, $"<li>Known exploited (CISA KEV): {(cve.KnownExploited ? "Yes" : "No")}</li></ul>");
        if (cve.References.Count > 0)
        {
            sb.Append("<p>References:</p><ul>");
            foreach (var r in cve.References)
                sb.Append(CultureInfo.InvariantCulture, $"<li><a href=\"{E(r)}\">{E(r)}</a></li>");
            sb.Append("</ul>");
        }
        return sb.ToString();
    }

    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        request.Headers.Authorization = options.UseBearerToken
            ? new AuthenticationHeaderValue("Bearer", options.PersonalAccessToken)
            : new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.ASCII.GetBytes(":" + options.PersonalAccessToken)));
        var response = await httpClient.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
        {
            var body = await response.Content.ReadAsStringAsync(ct);
            response.Dispose();
            throw new HttpRequestException($"Azure DevOps returned {(int)response.StatusCode}: {Truncate(body, 300)}");
        }
        return response;
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "…";
}

public sealed record AzureDevOpsOptions
{
    public string BaseUrl { get; init; } = "https://dev.azure.com";
    public required string Organization { get; init; }
    public required string Project { get; init; }
    public string WorkItemType { get; init; } = "User Story";
    public string? AreaPath { get; init; }
    public string? IterationPath { get; init; }
    public string? AssignedTo { get; init; }
    /// <summary>Work item ID to put new items under (e.g. a User Story for Tasks). Optional.</summary>
    public int? Parent { get; init; }
    public IReadOnlyList<string> Tags { get; init; } = [];
    /// <summary>State closeFixed sets, e.g. Closed (Agile, CMMI) or Done (Scrum, Basic).</summary>
    public string ClosedState { get; init; } = "Closed";
    /// <summary>The PAT, or the pipeline's System.AccessToken when <see cref="UseBearerToken"/> is true.</summary>
    public required string PersonalAccessToken { get; init; }

    /// <summary>
    /// false (default): Basic auth with a Personal Access Token.
    /// true: Bearer auth, for the Azure Pipelines job token $(System.AccessToken).
    /// </summary>
    public bool UseBearerToken { get; init; }

    /// <summary>Keep the PAT out of logs and exception messages.</summary>
    public override string ToString() => $"{Organization}/{Project} ({WorkItemType})";
}

/// <summary>
/// components.yml:
///   - type: azuredevops
///     settings:
///       organization: bananacoding
///       project: Security
///       workItemType: User Story        # or Bug, Task, Issue...
///       areaPath: Security\CVE          # optional
///       parent: 12345                   # optional: create each item under this work item, in its sprint
///       tags: nginx-fleet;prod          # optional, ';'-separated
///       closedState: Closed             # optional: state closeFixed sets (Done for Scrum/Basic)
///       patEnv: AZDO_PAT                # name of the env var holding the PAT
///       authScheme: Basic               # Basic (PAT, default) or Bearer (pipeline System.AccessToken)
/// </summary>
public sealed class AzureDevOpsNotifierFactory : INotifierFactory
{
    public const string DefaultPatEnvVar = "AZDO_PAT";

    public string Type => "azuredevops";

    public INotifier Create(NotifierContext context) =>
        new AzureDevOpsNotifier(context.HttpClient, new AzureDevOpsOptions
        {
            UseBearerToken = (context.Get("authScheme") ?? "Basic").ToLowerInvariant() switch
            {
                "basic" => false,
                "bearer" => true,
                var other => throw new NotifierConfigException($"authScheme '{other}' is not valid. Use Basic or Bearer."),
            },
            BaseUrl = context.Get("baseUrl") ?? "https://dev.azure.com",
            Organization = context.GetRequired("organization"),
            Project = context.GetRequired("project"),
            WorkItemType = context.Get("workItemType") ?? "User Story",
            AreaPath = context.Get("areaPath"),
            IterationPath = context.Get("iterationPath"),
            AssignedTo = context.Get("assignedTo"),
            Parent = context.Get("parent") switch
            {
                null => null,
                var p when int.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out var id) && id > 0 => id,
                var p => throw new NotifierConfigException($"parent '{p}' is not valid. Use the parent work item's ID, e.g. 12345."),
            },
            ClosedState = context.Get("closedState") ?? "Closed",
            Tags = (context.Get("tags") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
            PersonalAccessToken = context.GetSecretFromEnvironment("patEnv", DefaultPatEnvVar),
        });
}
