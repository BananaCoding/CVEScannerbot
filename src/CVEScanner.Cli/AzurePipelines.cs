using System.Globalization;
using CVEScanner.Core.Models;

namespace CVEScanner.Cli;

/// <summary>
/// Azure Pipelines logging commands (##vso[...]) so findings show up on the run summary page.
/// https://learn.microsoft.com/azure/devops/pipelines/scripts/logging-commands
/// </summary>
internal static class AzurePipelines
{
    /// <summary>Azure Pipelines sets TF_BUILD=True on every agent.</summary>
    public static bool IsRunning =>
        string.Equals(Environment.GetEnvironmentVariable("TF_BUILD"), "True", StringComparison.OrdinalIgnoreCase);

    public static IEnumerable<string> LoggingCommands(IReadOnlyList<CveRecord> matches, IReadOnlyList<string> notifierFailures)
    {
        foreach (var cve in matches)
        {
            var score = cve.CvssScore?.ToString("0.0", CultureInfo.InvariantCulture) ?? "n/a";
            var kev = cve.KnownExploited ? " [KNOWN EXPLOITED]" : "";
            yield return $"##vso[task.logissue type=warning]{Escape(
                $"{cve.Id} ({cve.Severity}, CVSS {score}){kev} in {string.Join(", ", cve.MatchedComponents)}: {cve.CveOrgUrl}")}";
        }

        foreach (var failure in notifierFailures)
            yield return $"##vso[task.logissue type=error]{Escape("Notifier failed: " + failure)}";

        // Mark the step "succeeded with issues" (orange) when something was found, without failing the run.
        if (matches.Count > 0 && notifierFailures.Count == 0)
            yield return "##vso[task.complete result=SucceededWithIssues;]";
    }

    public static string Warning(string message) => $"##vso[task.logissue type=warning]{Escape(message)}";

    public static string AddBuildTag(string tag) => $"##vso[build.addbuildtag]{Escape(tag)}";

    /// <summary>Escapes a message so it can't break out of / inject another logging command.</summary>
    internal static string Escape(string message) =>
        message.Replace("%", "%AZP25", StringComparison.Ordinal)
               .Replace("\r", "%0D", StringComparison.Ordinal)
               .Replace("\n", "%0A", StringComparison.Ordinal);
}
