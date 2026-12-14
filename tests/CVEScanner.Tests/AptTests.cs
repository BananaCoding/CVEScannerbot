using CVEScanner.Core.Configuration;
using CVEScanner.Core.Filtering;
using CVEScanner.Core.Models;
using CVEScanner.Core.Scanning;
using CVEScanner.Core.Sources;
using CVEScanner.Notifiers.AzureDevOps;
using CVEScanner.Tests.TestSupport;

namespace CVEScanner.Tests;

public class AptTests
{
    [Theory]
    [InlineData("1.24.0-2ubuntu7.20", "1.24.0-2ubuntu7.5", 1)]   // numbers compare as numbers, not text
    [InlineData("1.24.0-2ubuntu7.5", "1.24.0-2ubuntu7.5", 0)]
    [InlineData("1.0~rc1-1", "1.0-1", -1)]                       // ~ sorts before everything
    [InlineData("1:1.0-1", "2.0-1", 1)]                          // epoch wins
    [InlineData("8.0.40-0ubuntu0.24.04.1", "8.0.39-0ubuntu0.24.04.2", 1)]
    [InlineData("1.2.3+esm1", "1.2.3", 1)]
    [InlineData("1.0a", "1.0+", -1)]                             // letters before symbols
    public void Debian_versions_compare_like_dpkg(string a, string b, int expected)
    {
        Assert.Equal(expected, Math.Sign(DebianVersion.Compare(a, b)));
        Assert.Equal(-expected, Math.Sign(DebianVersion.Compare(b, a)));
    }

    [Fact]
    public void Config_reads_os_apt_and_pull_requests()
    {
        var config = ConfigLoader.Parse("""
            os: Ubuntu:24.04:LTS
            pullRequests: true
            components:
              - { name: nginx, apt: 1.24.0-2ubuntu7.5 }
            """);
        Assert.Equal("Ubuntu:24.04:LTS", config.Os);
        Assert.True(config.PullRequests);
        Assert.Equal("1.24.0-2ubuntu7.5", config.Components.Single().Apt);
        Assert.Equal("nginx 1.24.0-2ubuntu7.5", config.Components.Single().ToString());
    }

    [Theory]
    [InlineData("components: [{ name: nginx, apt: 1.24.0-2ubuntu7.5 }]", "set 'os'")]
    [InlineData("os: Ubuntu:24.04:LTS\ncomponents: [{ name: nginx, apt: 1.24.0-2ubuntu7.5, version: 1.24.0 }]", "use one")]
    public void Config_rejects_bad_apt_entries(string yaml, string message) =>
        Assert.Contains(message, Assert.Throws<ConfigException>(() => ConfigLoader.Parse(yaml)).Message);

    [Fact]
    public void Version_detection_keeps_os_and_pull_requests()
    {
        var config = new ScannerConfig { Components = [new ComponentConfig("nginx", Apt: "1")], Os = "Ubuntu:24.04:LTS", PullRequests = true };
        var applied = VersionDetector.Apply(config, ".", _ => { });
        Assert.Equal("Ubuntu:24.04:LTS", applied.Os);
        Assert.True(applied.PullRequests);
    }

    [Fact]
    public void Editor_changes_only_that_components_apt_line()
    {
        const string yaml = """
            os: Ubuntu:24.04:LTS
            components:
              - { name: nginx-common, apt: 1.24.0-2ubuntu7.5 }   # same version, different package
              - { name: nginx, apt: 1.24.0-2ubuntu7.5 }   # web server
              - name: mysql-8.0
                apt: "8.0.39-0ubuntu0.24.04.2"
            """;
        var nginx = AptVersionEditor.SetAptVersion(yaml, "nginx", "1.24.0-2ubuntu7.20");
        Assert.Contains("{ name: nginx, apt: 1.24.0-2ubuntu7.20 }   # web server", nginx);
        Assert.Contains("{ name: nginx-common, apt: 1.24.0-2ubuntu7.5 }", nginx);

        var mysql = AptVersionEditor.SetAptVersion(yaml, "mysql-8.0", "8.0.40-0ubuntu0.24.04.1");
        Assert.Contains("apt: \"8.0.40-0ubuntu0.24.04.1\"", mysql);
        Assert.Equal(yaml.Split('\n').Length, mysql.Split('\n').Length);

        Assert.Throws<ConfigException>(() => AptVersionEditor.SetAptVersion(yaml, "openssl", "3"));
    }

    [Fact]
    public async Task Scanner_targets_highest_fix_and_alerts_only_on_changes_in_the_window()
    {
        var since = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
        var handler = new FakeHttpHandler(_ => FakeHttpHandler.Json($$"""
            {"vulns": [
              {{Vuln("CVE-2026-1", "high", "1.24.0-2ubuntu7.8", "2026-06-01T00:00:00Z")}},
              {{Vuln("CVE-2026-2", "critical", "1.24.0-2ubuntu7.20", "2026-12-02T00:00:00Z")}},
              {{Vuln("CVE-2026-3", "medium", "1.24.0-2ubuntu7.30", "2026-12-02T00:00:00Z")}},
              {{Vuln("CVE-2026-4", "high", null, "2026-12-02T00:00:00Z")}}
            ]}
            """));
        var config = new ScannerConfig
        {
            Os = "Ubuntu:24.04:LTS",
            Components = [new ComponentConfig("nginx", Apt: "1.24.0-2ubuntu7.5")],
            Filters = new FilterConfig { Severity = "High" },
        };
        var scanner = new CveScanner(new ThrowingSource(), [], aptSource: new OsvAptSource(handler.CreateClient()));

        var result = await scanner.RunAsync(config, since, dryRun: true, CancellationToken.None);

        // Medium CVE-2026-3 is below the filter, so its higher fix doesn't count.
        var upgrade = Assert.Single(result.Upgrades!);
        Assert.Equal("1.24.0-2ubuntu7.20", upgrade.Target);
        Assert.Equal(["CVE-2026-1", "CVE-2026-2"], upgrade.Cves.Select(c => c.Id));
        // Alerts: only High+ records that changed since the last scan (CVE-2026-1 was reported back in June).
        Assert.Equal(["CVE-2026-2", "CVE-2026-4"], result.Matches.Select(m => m.Id));
        Assert.Equal("1.24.0-2ubuntu7.20 or later", result.Matches[0].ComponentMatches.Single().Fix);
    }

    private static string Vuln(string cve, string priority, string? fix, string modified) => $$"""
        {"id": "UBUNTU-{{cve}}", "upstream": ["{{cve}}"], "modified": "{{modified}}",
         "severity": [{"type": "Ubuntu", "score": "{{priority}}"}],
         "affected": [{"package": {"name": "nginx", "ecosystem": "Ubuntu:24.04:LTS"},
           "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}{{(fix is null ? "" : $$""", {"fixed": "{{fix}}"}""")}}]}]}]}
        """;

    /// <summary>Only apt components are configured, so cve.org must not be called.</summary>
    private sealed class ThrowingSource : ICveSource
    {
        public string Name => "cve.org";
        public Task<IReadOnlyList<CveRecord>> GetChangedSinceAsync(DateTimeOffset since, DateTimeOffset? until, bool includeUpdated, CancellationToken ct) =>
            throw new InvalidOperationException("cve.org should not be called for apt-only configs.");
        public Task<CveRecord?> GetByIdAsync(string id, CancellationToken ct) =>
            throw new InvalidOperationException("cve.org should not be called for apt-only configs.");
    }

    private const string Repo = "https://dev.azure.com/org/proj/_apis/git/repositories/repo";

    private static AptUpgrade Upgrade() => new(new ComponentConfig("nginx", Apt: "1.24.0-2ubuntu7.5"), "1.24.0-2ubuntu7.20",
        [new CveRecord { Id = "CVE-2026-123007", Severity = Severity.High }]);

    [Fact]
    public async Task Pull_request_pushes_the_edit_opens_the_pr_and_abandons_the_older_one()
    {
        var handler = new FakeHttpHandler(r =>
        {
            var url = r.RequestUri!.ToString();
            return (r.Method.Method, url) switch
            {
                ("GET", _) when url.Contains("sourceRefName=") => FakeHttpHandler.Json("""{"value": []}"""),
                ("GET", _) when url.Contains("searchCriteria.status=active") => FakeHttpHandler.Json("""
                    {"value": [
                      {"pullRequestId": 7, "status": "active", "sourceRefName": "refs/heads/bug/cve-nginx-1.24.0-2ubuntu7.8"},
                      {"pullRequestId": 8, "status": "active", "sourceRefName": "refs/heads/bug/cve-nginx-common-1.24.0-2ubuntu7.8"},
                      {"pullRequestId": 42, "status": "active", "sourceRefName": "refs/heads/bug/cve-nginx-1.24.0-2ubuntu7.20"}]}
                    """),
                ("GET", _) when url.Contains("refs?filter=heads%2Fdevelop") => FakeHttpHandler.Json(
                    """{"value": [{"name": "refs/heads/develop", "objectId": "abc123"}, {"name": "refs/heads/develop-old", "objectId": "zzz"}]}"""),
                ("GET", _) when url.Contains("/refs?") => FakeHttpHandler.Json("""{"value": []}"""),
                ("GET", _) when url.Contains("/items?") => FakeHttpHandler.Json(
                    """{"content": "os: Ubuntu:24.04:LTS\ncomponents:\n  - { name: nginx, apt: 1.24.0-2ubuntu7.5 }\n"}"""),
                ("POST", _) when url.Contains("/pushes?") => FakeHttpHandler.Json("{}", System.Net.HttpStatusCode.Created),
                ("POST", _) when url.Contains("/pullrequests?") => FakeHttpHandler.Json("""{"pullRequestId": 42}""", System.Net.HttpStatusCode.Created),
                ("PATCH", _) => FakeHttpHandler.Json("{}"),
                _ => throw new InvalidOperationException($"Unexpected {r.Method} {url}"),
            };
        });
        var log = new List<string>();
        var prs = new AzureDevOpsPullRequests(handler.CreateClient(), Repo, "refs/heads/develop", "/security/components.yml", "token", log.Add);

        await prs.ProposeAsync(Upgrade(), CancellationToken.None);

        var push = handler.Requests.Single(r => r.Request.RequestUri!.ToString().Contains("/pushes?")).Body;
        Assert.Contains("refs/heads/bug/cve-nginx-1.24.0-2ubuntu7.20", push);
        Assert.Contains("abc123", push);
        Assert.Contains("apt: 1.24.0-2ubuntu7.20", push);
        Assert.Contains("/security/components.yml", push);

        var pr = handler.Requests.Single(r => r.Request.Method == HttpMethod.Post && r.Request.RequestUri!.ToString().Contains("/pullrequests?")).Body;
        Assert.Contains("\"targetRefName\":\"refs/heads/develop\"", pr);
        Assert.Contains("CVE-2026-123007", pr);

        // Only #7 (same package, older target) is abandoned: not nginx-common, not the new PR.
        var patch = Assert.Single(handler.Requests, r => r.Request.Method == HttpMethod.Patch);
        Assert.EndsWith("/pullrequests/7?api-version=7.1", patch.Request.RequestUri!.ToString());
        Assert.Contains("abandoned", patch.Body);
        Assert.All(handler.Requests, r => Assert.Equal("Bearer", r.Request.Headers.Authorization!.Scheme));
    }

    [Fact]
    public async Task Pull_request_is_not_opened_twice()
    {
        var handler = new FakeHttpHandler(_ => FakeHttpHandler.Json(
            """{"value": [{"pullRequestId": 9, "status": "abandoned", "sourceRefName": "refs/heads/bug/cve-nginx-1.24.0-2ubuntu7.20"}]}"""));
        var prs = new AzureDevOpsPullRequests(handler.CreateClient(), Repo, "refs/heads/develop", "/components.yml", "token", _ => { });

        await prs.ProposeAsync(Upgrade(), CancellationToken.None);

        Assert.Single(handler.Requests);   // found the earlier PR, nothing pushed or opened
    }

    [Fact]
    public void Pull_requests_need_the_pipeline_environment()
    {
        var env = new Dictionary<string, string>
        {
            ["SYSTEM_COLLECTIONURI"] = "https://dev.azure.com/org/",
            ["SYSTEM_TEAMPROJECTID"] = "proj",
            ["BUILD_REPOSITORY_ID"] = "repo",
            ["BUILD_SOURCEBRANCH"] = "refs/heads/develop",
            ["BUILD_SOURCESDIRECTORY"] = Path.GetTempPath(),
        };
        var ex = Assert.Throws<CVEScanner.Core.Notifications.NotifierConfigException>(() => AzureDevOpsPullRequests.FromEnvironment(
            new HttpClient(), Path.Combine(Path.GetTempPath(), "components.yml"), k => env.GetValueOrDefault(k), _ => { }));
        Assert.Contains("SYSTEM_ACCESSTOKEN", ex.Message);

        env["SYSTEM_ACCESSTOKEN"] = "t";
        Assert.Throws<CVEScanner.Core.Notifications.NotifierConfigException>(() => AzureDevOpsPullRequests.FromEnvironment(
            new HttpClient(), Path.Combine(Path.GetTempPath(), "..", "elsewhere.yml"), k => env.GetValueOrDefault(k), _ => { }));
    }
}
