using System.Text.Json;
using CVEScanner.Core.Models;
using CVEScanner.Core.Sources;
using CVEScanner.Tests.TestSupport;

namespace CVEScanner.Tests;

public class CveRecordParserTests
{
    private static CveRecord Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return CveRecordParser.Parse(doc.RootElement);
    }

    [Fact]
    public void Reads_core_fields()
    {
        var cve = Parse(Fixtures.NginxRecordJson);

        Assert.Equal("CVE-2026-11111", cve.Id);
        Assert.StartsWith("A flaw in the nginx", cve.Summary);           // English description, not Spanish
        Assert.Equal(new DateTimeOffset(2026, 11, 20, 14, 2, 11, TimeSpan.Zero), cve.Published);
        Assert.Equal(["F5 NGINX Open Source"], cve.AffectedProducts);
        Assert.Equal("https://www.cve.org/CVERecord?id=CVE-2026-11111", cve.CveOrgUrl);
    }

    [Fact]
    public void Takes_highest_cvss_across_cna_and_adp()
    {
        var cve = Parse(Fixtures.NginxRecordJson);

        Assert.Equal(7.5, cve.CvssScore);
        Assert.Equal("3.1", cve.CvssVersion);
        Assert.Equal(Severity.High, cve.Severity);
    }

    [Fact]
    public void Collects_references_from_all_containers_and_kev_flag()
    {
        var cve = Parse(Fixtures.NginxRecordJson);

        Assert.Equal(2, cve.References.Count);
        Assert.True(cve.KnownExploited);
    }

    [Fact]
    public void Record_without_metrics_is_unknown_severity()
    {
        var cve = Parse(Fixtures.UnscoredRecordJson);

        Assert.Null(cve.CvssScore);
        Assert.Equal(Severity.Unknown, cve.Severity);
        Assert.False(cve.KnownExploited);
    }

    [Fact]
    public void Derives_severity_from_score_when_label_missing()
    {
        var cve = Parse("""
            {"cveMetadata":{"cveId":"CVE-2026-3"},"containers":{"cna":{"metrics":[{"cvssV4_0":{"baseScore":9.3}}]}}}
            """);
        Assert.Equal(Severity.Critical, cve.Severity);
        Assert.Equal("4.0", cve.CvssVersion);
    }

    [Fact]
    public void Rejects_non_cve_json()
    {
        Assert.Throws<InvalidDataException>(() => Parse("""{"hello":"world"}"""));
    }
}
