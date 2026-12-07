using System.Globalization;
using System.Net.Http.Json;
using CVEScanner.Core.Models;
using CVEScanner.Core.Notifications;
using CVEScanner.Core.Output;

namespace CVEScanner.Notifiers.Teams;

/// <summary>
/// Posts an Adaptive Card to a Microsoft Teams Workflows webhook
/// ("Post to a channel when a webhook request is received").
/// The webhook URL is a secret: it is read from an environment variable, never from components.yml.
/// <paramref name="title"/> (e.g. the project) goes in the header, so alerts from several projects in one chat
/// can be told apart; <paramref name="runUrl"/> adds an "Open the pipeline run" button.
/// </summary>
public sealed class TeamsNotifier(HttpClient httpClient, Uri webhookUrl, int maxCvesPerCard = 20, string? title = null, Uri? runUrl = null) : INotifier
{
    public string Name => "MS Teams";

    public async Task NotifyAsync(IReadOnlyList<CveRecord> cves, CancellationToken cancellationToken)
    {
        if (cves.Count == 0) return;

        // Teams caps message size (~28 KB), so send large result sets in chunks.
        foreach (var chunk in cves.Chunk(maxCvesPerCard))
        {
            using var response = await httpClient.PostAsJsonAsync(webhookUrl, BuildMessage(chunk, cves.Count, title, runUrl), cancellationToken);
            response.EnsureSuccessStatusCode();
        }
    }

    internal static object BuildMessage(IReadOnlyList<CveRecord> cves, int total, string? title = null, Uri? runUrl = null) => new
    {
        type = "message",
        attachments = new[]
        {
            new
            {
                contentType = "application/vnd.microsoft.card.adaptive",
                content = new Dictionary<string, object>
                {
                    ["$schema"] = "http://adaptivecards.io/schemas/adaptive-card.json",
                    ["type"] = "AdaptiveCard",
                    ["version"] = "1.4",
                    ["msteams"] = new { width = "Full" },
                    ["body"] = new object[]
                    {
                        new { type = "TextBlock", size = "Large", weight = "Bolder", wrap = true,
                              text = title is null ? $"🚨 CVEScanner: {total} new CVE(s) found" : $"🚨 CVEScanner — {title}: {total} new CVE(s) found" },
                    }.Concat(cves.SelectMany(CveBlocks)).ToArray(),
                    ["actions"] = runUrl is null
                        ? Array.Empty<object>()
                        : new object[] { new { type = "Action.OpenUrl", title = "Open the pipeline run", url = runUrl.AbsoluteUri } },
                },
            },
        },
    };

    private static IEnumerable<object> CveBlocks(CveRecord cve)
    {
        yield return new
        {
            type = "TextBlock", weight = "Bolder", wrap = true, separator = true, spacing = "Medium",
            text = $"[{cve.Id}]({cve.CveOrgUrl}) — {cve.Severity}" + (cve.KnownExploited ? " ⚠️ Known exploited" : ""),
        };
        yield return new { type = "TextBlock", wrap = true, text = cve.Summary, maxLines = 4 };
        yield return new
        {
            type = "FactSet",
            facts = new[]
            {
                new { title = "CVSS", value = cve.CvssScore?.ToString("0.0", CultureInfo.InvariantCulture) ?? "None" },
                new { title = "Published", value = cve.Published?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "None" },
                new { title = "Components", value = string.Join(", ", cve.MatchedComponents) },
                new { title = "Version check", value = CveTextFormatter.VersionCheck(cve) ?? "" },
            }.Where(f => f.value.Length > 0).ToArray(),
        };
    }
}

/// <summary>
/// components.yml:
///   - type: teams
///     settings:
///       webhookUrlEnv: CVESCANNER_TEAMS_WEBHOOK   # name of the env var holding the webhook URL
///       title: Duty Planner                       # optional; in Azure Pipelines the project name by default
/// </summary>
public sealed class TeamsNotifierFactory : INotifierFactory
{
    public const string DefaultWebhookEnvVar = "CVESCANNER_TEAMS_WEBHOOK";

    public string Type => "teams";

    public INotifier Create(NotifierContext context)
    {
        var url = context.GetSecretFromEnvironment("webhookUrlEnv", DefaultWebhookEnvVar);
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
            throw new NotifierConfigException("Teams webhook URL must be an absolute https URL.");
        var project = Environment.GetEnvironmentVariable("SYSTEM_TEAMPROJECT");
        return new TeamsNotifier(context.HttpClient, uri,
            title: context.Get("title") ?? (string.IsNullOrWhiteSpace(project) ? null : project),
            runUrl: RunUrl(Environment.GetEnvironmentVariable));
    }

    /// <summary>The Azure Pipelines run's results page, or null outside Azure Pipelines.</summary>
    internal static Uri? RunUrl(Func<string, string?> getEnv)
    {
        var collection = getEnv("SYSTEM_COLLECTIONURI");
        var project = getEnv("SYSTEM_TEAMPROJECT");
        var buildId = getEnv("BUILD_BUILDID");
        if (string.IsNullOrWhiteSpace(project) || !long.TryParse(buildId, NumberStyles.None, CultureInfo.InvariantCulture, out _)
            || !Uri.TryCreate(collection, UriKind.Absolute, out var root) || root.Scheme != Uri.UriSchemeHttps)
            return null;
        return new Uri($"{root.AbsoluteUri.TrimEnd('/')}/{Uri.EscapeDataString(project)}/_build/results?buildId={buildId}");
    }
}
