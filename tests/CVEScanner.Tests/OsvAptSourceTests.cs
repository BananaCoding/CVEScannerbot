using CVEScanner.Core.Models;
using CVEScanner.Core.Sources;
using CVEScanner.Tests.TestSupport;

namespace CVEScanner.Tests;

public class OsvAptSourceTests
{
    // Trimmed from a real api.osv.dev /v1/query answer for nginx 1.24.0-2ubuntu7.5 on Ubuntu:24.04:LTS.
    private const string Response = """
        {"vulns": [{
          "id": "UBUNTU-CVE-2026-123007",
          "details": "HTTP/2 flow control heap buffer overflow.",
          "modified": "2026-11-24T14:55:50.134167542Z",
          "published": "2026-11-18T15:23:00Z",
          "upstream": ["CVE-2026-123007"],
          "references": [{"type": "REPORT", "url": "https://ubuntu.com/security/CVE-2026-123007"}],
          "affected": [
            {"package": {"name": "nginx", "ecosystem": "Ubuntu:22.04:LTS"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.18.0-6ubuntu14.23"}]}]},
            {"package": {"name": "nginx", "ecosystem": "Ubuntu:24.04:LTS"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.24.0-2ubuntu7.20"}]}]}
          ],
          "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                       {"type": "Ubuntu", "score": "high"}]
        }, {
          "id": "UBUNTU-CVE-2026-999999",
          "details": "Not fixed yet.",
          "modified": "2026-11-20T00:00:00Z",
          "upstream": ["CVE-2026-999999"],
          "affected": [{"package": {"name": "nginx", "ecosystem": "Ubuntu:24.04:LTS"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}],
          "severity": [{"type": "Ubuntu", "score": "medium"}]
        }]}
        """;

    [Fact]
    public async Task Reads_cve_id_fix_for_this_release_and_ubuntu_priority()
    {
        var handler = new FakeHttpHandler(_ => FakeHttpHandler.Json(Response));
        var vulns = await new OsvAptSource(handler.CreateClient())
            .GetAsync("nginx", "Ubuntu:24.04:LTS", "1.24.0-2ubuntu7.5", CancellationToken.None);

        Assert.Equal(2, vulns.Count);
        var fixedOne = vulns[0];
        Assert.Equal("CVE-2026-123007", fixedOne.CveId);
        Assert.Equal("1.24.0-2ubuntu7.20", fixedOne.Fixed);     // not the 22.04 fix
        Assert.Equal(Severity.High, fixedOne.Severity);         // Ubuntu priority, not the CVSS vector
        Assert.Equal(new DateTimeOffset(2026, 11, 18, 15, 23, 0, TimeSpan.Zero), fixedOne.Published);
        Assert.Contains("https://ubuntu.com/security/CVE-2026-123007", fixedOne.References);
        Assert.Null(vulns[1].Fixed);
        Assert.Equal(Severity.Medium, vulns[1].Severity);

        var body = handler.Requests.Single().Body;
        Assert.Contains("\"ecosystem\":\"Ubuntu:24.04:LTS\"", body);
        Assert.Contains("\"version\":\"1.24.0-2ubuntu7.5\"", body);
    }

    [Fact]
    public async Task Follows_next_page_token()
    {
        var calls = 0;
        var handler = new FakeHttpHandler(_ => FakeHttpHandler.Json(++calls == 1
            ? """{"vulns": [{"id": "UBUNTU-CVE-2026-1", "upstream": ["CVE-2026-1"]}], "next_page_token": "abc"}"""
            : """{"vulns": [{"id": "UBUNTU-CVE-2026-2", "upstream": ["CVE-2026-2"]}]}"""));
        var vulns = await new OsvAptSource(handler.CreateClient()).GetAsync("nginx", "Ubuntu:24.04:LTS", "1", CancellationToken.None);

        Assert.Equal(["CVE-2026-1", "CVE-2026-2"], vulns.Select(v => v.CveId));
        Assert.Contains("\"page_token\":\"abc\"", handler.Requests[1].Body);
    }
}
