using CVEScanner.Core.Configuration;
using CVEScanner.Core.Filtering;
using CVEScanner.Core.Models;
using CVEScanner.Tests.TestSupport;

namespace CVEScanner.Tests;

public class CveFilterTests
{
    private static readonly string[] Components = ["nginx", "Ruby On Rails", "PostgreSQL"];

    private static IReadOnlyList<CveRecord> Run(FilterConfig filters, params CveRecord[] cves) =>
        new CveFilter(Components, filters).Apply(cves);

    [Fact]
    public void Matches_component_in_summary_case_insensitively()
    {
        var result = Run(new FilterConfig(), Fixtures.Cve(summary: "Heap overflow in NGINX resolver"));
        Assert.Equal(["nginx"], Assert.Single(result).MatchedComponents);
    }

    [Fact]
    public void Matches_component_in_affected_products()
    {
        var result = Run(new FilterConfig(), Fixtures.Cve(summary: "Some SQL bug", products: ["PostgreSQL PostgreSQL"]));
        Assert.Equal(["PostgreSQL"], Assert.Single(result).MatchedComponents);
    }

    [Fact]
    public void Matches_multi_word_component()
    {
        var result = Run(new FilterConfig(), Fixtures.Cve(summary: "XSS in ruby on rails ActionView"));
        Assert.Single(result);
    }

    [Fact]
    public void Does_not_match_inside_other_words()
    {
        var result = Run(new FilterConfig(), Fixtures.Cve(summary: "Bug in nginx-ingress-controllerish and mynginx"));
        Assert.Empty(result);
    }

    [Fact]
    public void Drops_cves_for_other_components()
    {
        Assert.Empty(Run(new FilterConfig(), Fixtures.Cve(summary: "Apache httpd issue")));
    }

    [Theory]
    [InlineData(Severity.Critical, true)]
    [InlineData(Severity.High, true)]
    [InlineData(Severity.Medium, false)]
    [InlineData(Severity.Low, false)]
    public void High_threshold_keeps_high_and_critical(Severity severity, bool kept)
    {
        var result = Run(new FilterConfig { Severity = "High" }, Fixtures.Cve(severity: severity));
        Assert.Equal(kept, result.Count == 1);
    }

    [Fact]
    public void Unscored_cves_are_dropped_by_default_and_kept_when_enabled()
    {
        var cve = Fixtures.Cve(severity: Severity.Unknown);
        Assert.Empty(Run(new FilterConfig(), cve));
        Assert.Single(Run(new FilterConfig { IncludeUnscored = true }, cve));
    }
}
