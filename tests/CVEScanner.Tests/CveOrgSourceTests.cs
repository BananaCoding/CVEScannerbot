using System.Net;
using CVEScanner.Core.Sources;
using CVEScanner.Tests.TestSupport;

namespace CVEScanner.Tests;

public class CveOrgSourceTests
{
    private const string DeltaLog = """
        [
          { "fetchTime": "2026-11-27T10:00:00Z",
            "new": [ { "cveId": "CVE-2026-11111" } ],
            "updated": [ { "cveId": "CVE-2026-22222" }, { "cveId": "CVE-2026-33333" } ] },
          { "fetchTime": "2026-11-26T10:00:00Z",
            "new": [ { "cveId": "CVE-2026-11111" } ], "updated": [] },
          { "fetchTime": "2026-10-01T10:00:00Z",
            "new": [ { "cveId": "CVE-2026-00OLD" } ], "updated": [] }
        ]
        """;

    private static FakeHttpHandler Handler() => new(req =>
    {
        var url = req.RequestUri!.AbsoluteUri;
        if (url == CveOrgSource.DefaultDeltaLogUrl) return FakeHttpHandler.Json(DeltaLog);
        if (url.EndsWith("CVE-2026-11111")) return FakeHttpHandler.Json(Fixtures.NginxRecordJson);
        if (url.EndsWith("CVE-2026-22222")) return FakeHttpHandler.Json(Fixtures.UnscoredRecordJson);
        return new HttpResponseMessage(HttpStatusCode.NotFound);   // CVE-2026-33333 fails
    });

    private static readonly DateTimeOffset Since = DateTimeOffset.Parse("2026-11-25T00:00:00Z");

    [Fact]
    public async Task By_default_only_newly_published_cves_in_window()
    {
        var source = new CveOrgSource(Handler().CreateClient());
        var ids = await source.GetChangedIdsAsync(Since, null, includeUpdated: false, CancellationToken.None);
        Assert.Equal(["CVE-2026-11111"], ids);
    }

    [Fact]
    public async Task Include_updated_adds_changed_records_without_duplicates()
    {
        var source = new CveOrgSource(Handler().CreateClient());
        var ids = await source.GetChangedIdsAsync(Since, null, includeUpdated: true, CancellationToken.None);
        Assert.Equal(["CVE-2026-11111", "CVE-2026-22222", "CVE-2026-33333"], ids);
    }

    [Fact]
    public async Task Until_excludes_entries_at_or_after_the_end_of_the_window()
    {
        var source = new CveOrgSource(Handler().CreateClient());
        var ids = await source.GetChangedIdsAsync(Since, DateTimeOffset.Parse("2026-11-27T10:00:00Z"),
            includeUpdated: true, CancellationToken.None);
        Assert.Equal(["CVE-2026-11111"], ids);   // only the 11-26 entry; 11-27 belongs to the next run
    }

    [Fact]
    public async Task Fetches_records_and_skips_failures()
    {
        var handler = Handler();
        var logs = new List<string>();
        var source = new CveOrgSource(handler.CreateClient(), logs.Add);

        var records = await source.GetChangedSinceAsync(Since, null, includeUpdated: true, CancellationToken.None);

        Assert.Equal(["CVE-2026-22222", "CVE-2026-11111"], records.Select(r => r.Id)); // newest published first
        Assert.Contains(logs, l => l.Contains("skipped CVE-2026-33333"));
        Assert.Contains(handler.Requests, r => r.Request.RequestUri!.AbsoluteUri == "https://cveawg.mitre.org/api/cve/CVE-2026-11111");
    }
}
