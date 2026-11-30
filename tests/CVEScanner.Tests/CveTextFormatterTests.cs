using CVEScanner.Core.Output;
using CVEScanner.Tests.TestSupport;

namespace CVEScanner.Tests;

public class CveTextFormatterTests
{
    [Fact]
    public void Contains_the_fields_from_the_reference_output()
    {
        var cve = Fixtures.Cve(id: "CVE-2026-12345", summary: "nginx bug") with { MatchedComponents = ["nginx"] };

        var text = CveTextFormatter.Format(cve);

        Assert.Contains("🚨 CVE-2026-12345 🚨", text);
        Assert.Contains("Summary: nginx bug", text);
        Assert.Contains("Severity: High - CVSS v3.1: 7.5", text);
        Assert.Contains("Published Time: 2026-11-20T14:02:11", text);
        Assert.Contains("Matched Components: nginx", text);
        Assert.Contains("https://www.cve.org/CVERecord?id=CVE-2026-12345", text);
        Assert.Contains("References:", text);
        Assert.Contains("https://example.com/advisory", text);
    }

    [Fact]
    public void Unscored_cve_shows_none()
    {
        var text = CveTextFormatter.Format(Fixtures.Cve(severity: Core.Models.Severity.Unknown));
        Assert.Contains("Severity: Unknown - CVSS: None", text);
    }

    [Fact]
    public void Empty_result_has_friendly_message()
    {
        Assert.Contains("No new CVEs", CveTextFormatter.FormatAll([]));
    }
}
