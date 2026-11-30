using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace CVEScanner.Cli;

internal static class ExitCodes
{
    public const int Ok = 0;
    public const int FindingsFound = 1;
    public const int ConfigError = 2;
    public const int SourceError = 3;
    public const int NotifierFailed = 4;
}

internal static partial class SinceParser
{
    /// <summary>Parses "30m", "24h", "7d" (relative to <paramref name="now"/>) or an ISO-8601 date.</summary>
    public static DateTimeOffset Parse(string value, DateTimeOffset now)
    {
        var m = RelativePattern().Match(value.Trim());
        if (m.Success)
        {
            var n = int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture);
            return m.Groups[2].Value.ToLowerInvariant() switch
            {
                "m" => now.AddMinutes(-n),
                "h" => now.AddHours(-n),
                _ => now.AddDays(-n),
            };
        }

        if (DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date))
            return date;

        throw new FormatException($"--since: '{value}' is not valid. Use e.g. 30m, 24h, 7d or 2026-11-01.");
    }

    [GeneratedRegex(@"^(\d+)\s*([mhd])$", RegexOptions.IgnoreCase)]
    private static partial Regex RelativePattern();
}

internal static class HttpClientFactory
{
    public static HttpClient Create()
    {
        var http = new HttpClient(new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        })
        {
            Timeout = TimeSpan.FromSeconds(60),
        };
        var version = typeof(HttpClientFactory).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"CVEScanner/{version}");
        return http;
    }
}

internal static class SampleConfig
{
    public const string Yaml = """
        # CVEScanner configuration
        # A plain name matches every version. Add the version you run to get only CVEs that affect it.
        components:
          - name: nginx
            version: 1.24.0          # example: replace with the version you run
          - name: PostgreSQL
            version: "16.2"          # quote versions like 16.10 so YAML keeps them as text
          - name: Ruby On Rails
            products: [rails]        # other names CVE records use for it (Rails CVEs list product "rails")

        filters:
          severity: "High"        # minimum: None | Low | Medium | High | Critical
          includeUnscored: false  # also report CVEs with no CVSS score yet
          includeUnverifiedVersions: true  # keep CVEs whose record has no usable version data (marked "not verified")
          includeOtherProducts: false      # hide CVEs about other products that only mention yours (e.g. pgjdbc for PostgreSQL)

        # Notifier plugins. Secrets are NEVER written here: each one names an environment variable.
        notifiers:
          - type: teams
            enabled: false
            settings:
              webhookUrlEnv: CVESCANNER_TEAMS_WEBHOOK

          - type: azuredevops
            enabled: false
            settings:
              organization: your-org
              project: your-project
              workItemType: User Story
              patEnv: AZDO_PAT
        """;
}
