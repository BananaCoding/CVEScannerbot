using System.Text.Json;
using System.Text.RegularExpressions;
using CVEScanner.Core.Configuration;
using CVEScanner.Core.Filtering;
using CVEScanner.Core.Models;
using CVEScanner.Core.Output;
using CVEScanner.Core.Sources;
using CVEScanner.Tests.TestSupport;

namespace CVEScanner.Tests;

public class VersionCheckTests
{
    private static readonly Regex Nginx = new(@"(?<![\w-])nginx(?![\w-])", RegexOptions.IgnoreCase);

    private static AffectedProduct Nginx_(string? defaultStatus, params AffectedVersion[] versions) =>
        new("F5", "NGINX Open Source", defaultStatus, versions);

    // ---- components.yml ---------------------------------------------------

    [Fact]
    public void Config_accepts_names_and_name_version_mappings()
    {
        var config = ConfigLoader.Parse("""
            components:
              - Ruby On Rails
              - name: nginx
                version: 1.24.0
              - { name: PostgreSQL, version: 16.2 }
            """);

        Assert.Equal(
            [new ComponentConfig("Ruby On Rails"), new ComponentConfig("nginx", "1.24.0"), new ComponentConfig("PostgreSQL", "16.2")],
            config.Components);
        Assert.True(config.Filters.IncludeUnverifiedVersions);
    }

    [Fact]
    public void Config_allows_the_same_product_at_two_versions()
    {
        var config = ConfigLoader.Parse("""
            components:
              - { name: PostgreSQL, version: "15.6" }
              - { name: PostgreSQL, version: "16.2" }
            """);
        Assert.Equal(2, config.Components.Count);
    }

    [Theory]
    [InlineData("components: [ { version: 1.0 } ]", "needs a 'name'")]
    [InlineData("components: [ { name: nginx, version: latest } ]", "not a dotted number")]
    public void Config_rejects_bad_component_entries(string yaml, string expected)
    {
        var ex = Assert.Throws<ConfigException>(() => ConfigLoader.Parse(yaml));
        Assert.Contains(expected, ex.Message);
    }

    // ---- version matching -------------------------------------------------

    [Theory]
    [InlineData("1.24.0", VersionStatus.Affected)]      // inside 1.20.0 .. <1.25.3
    [InlineData("1.24", VersionStatus.Affected)]        // 1.24 == 1.24.0
    [InlineData("1.25.3", VersionStatus.NotAffected)]   // the fixed version
    [InlineData("1.19.9", VersionStatus.NotAffected)]   // older than the range
    [InlineData("1.25.10", VersionStatus.NotAffected)]  // numeric, not text, comparison
    public void Range_with_less_than(string installed, VersionStatus expected)
    {
        var product = Nginx_("unaffected", new AffectedVersion("1.20.0", "affected", LessThan: "1.25.3"));
        Assert.Equal(expected, VersionMatcher.Check([product], Nginx, installed));
    }

    [Fact]
    public void Range_from_zero_with_less_than_or_equal()
    {
        var product = Nginx_(null, new AffectedVersion("0", "affected", LessThanOrEqual: "1.24.0"));
        Assert.Equal(VersionStatus.Affected, VersionMatcher.Check([product], Nginx, "1.24.0"));
        Assert.Equal(VersionStatus.NotAffected, VersionMatcher.Check([product], Nginx, "1.24.1"));
    }

    [Theory]
    [InlineData("1.24.0", VersionStatus.Affected)]
    [InlineData("1.24.7", VersionStatus.Affected)]
    [InlineData("1.26.0", VersionStatus.NotAffected)]
    public void Exact_versions_and_wildcards(string installed, VersionStatus expected)
    {
        var product = Nginx_(null,
            new AffectedVersion("1.24.x", "affected"),
            new AffectedVersion("1.25.0", "affected"));
        Assert.Equal(expected, VersionMatcher.Check([product], Nginx, installed));
    }

    [Theory]
    [InlineData("8.4.0", VersionStatus.Affected)]
    [InlineData("8.4.7", VersionStatus.Affected)]       // inside, not only the first number
    [InlineData("8.4.13", VersionStatus.Affected)]      // inclusive
    [InlineData("8.4.14", VersionStatus.NotAffected)]
    [InlineData("8.0.40", VersionStatus.NotAffected)]
    [InlineData("9.7.2", VersionStatus.Affected)]
    public void Oracle_dash_range_in_version(string installed, VersionStatus expected)
    {
        // As in CVE-2026-114952 (Oracle MySQL): the whole range is one "version" text.
        var product = Nginx_(null,
            new AffectedVersion("8.4.0-8.4.13", "affected"),
            new AffectedVersion("9.7.0-9.7.4", "affected"));
        Assert.Equal(expected, VersionMatcher.Check([product], Nginx, installed));
        if (expected == VersionStatus.Affected)
            Assert.StartsWith("a version later than ", VersionMatcher.FindFix([product], Nginx, installed));
    }

    [Fact]
    public void Prerelease_suffix_is_not_a_range()
    {
        var product = Nginx_(null, new AffectedVersion("1.24.0-rc1", "affected"));
        Assert.Equal(VersionStatus.Affected, VersionMatcher.Check([product], Nginx, "1.24.0"));
        Assert.Equal(VersionStatus.NotAffected, VersionMatcher.Check([product], Nginx, "1.24.5"));
    }

    [Fact]
    public void Explicit_unaffected_wins_over_affected_range()
    {
        // e.g. fix backported to 1.24.5 while 1.0 .. <1.26 is affected
        var product = Nginx_(null,
            new AffectedVersion("1.0", "affected", LessThan: "1.26.0"),
            new AffectedVersion("1.24.5", "unaffected"));
        Assert.Equal(VersionStatus.NotAffected, VersionMatcher.Check([product], Nginx, "1.24.5"));
        Assert.Equal(VersionStatus.Affected, VersionMatcher.Check([product], Nginx, "1.24.4"));
    }

    [Fact]
    public void Default_status_affected_with_unaffected_list()
    {
        var product = Nginx_("affected", new AffectedVersion("1.27.0", "unaffected", LessThan: "*"));
        Assert.Equal(VersionStatus.Affected, VersionMatcher.Check([product], Nginx, "1.24.0"));
        Assert.Equal(VersionStatus.NotAffected, VersionMatcher.Check([product], Nginx, "1.27.2"));
    }

    [Theory]
    [InlineData("n/a")]
    [InlineData("unspecified")]
    [InlineData("3a5b7c9d1e")]   // commit hash
    public void Unusable_version_data_is_unverified(string version)
    {
        var product = Nginx_(null, new AffectedVersion(version, "affected"));
        Assert.Equal(VersionStatus.Unverified, VersionMatcher.Check([product], Nginx, "1.24.0"));
    }

    [Fact]
    public void Git_version_type_is_skipped()
    {
        var product = Nginx_(null, new AffectedVersion("1234567", "affected", LessThan: "2345678", VersionType: "git"));
        Assert.Equal(VersionStatus.Unverified, VersionMatcher.Check([product], Nginx, "1.24.0"));
    }

    [Fact]
    public void Product_not_in_affected_list_is_other_product()
    {
        var other = new AffectedProduct("Acme", "Proxy", null, [new AffectedVersion("1.0", "affected")]);
        Assert.Equal(VersionStatus.OtherProduct, VersionMatcher.Check([other], Nginx, "1.24.0"));
        Assert.Equal(VersionStatus.Unverified, VersionMatcher.Check([], Nginx, "1.24.0"));
    }

    [Fact]
    public void Vendor_name_alone_does_not_count_as_the_product()
    {
        // Real case CVE-2026-136515: vendor "PostgreSQL", product "psqlODBC" (its own 18.x versions).
        var psqlOdbc = new AffectedProduct("PostgreSQL", "psqlODBC", "unaffected",
            [new AffectedVersion("0", "affected", LessThanOrEqual: "18.00.0006", VersionType: "custom")]);
        var postgres = new Regex(@"(?<![\w-])PostgreSQL(?![\w-])", RegexOptions.IgnoreCase);

        Assert.Equal(VersionStatus.OtherProduct, VersionMatcher.Check([psqlOdbc], postgres, "16.2"));
    }

    [Theory]
    [InlineData("Microsoft", ".NET 10.0 installed on Linux", true)]
    [InlineData("Microsoft", "Microsoft .NET 10.0", true)]            // vendor prefix in the product name
    [InlineData("Progress", "Telerik UI for .NET MAUI", false)]        // real case CVE-2026-124705
    [InlineData("Microsoft", "ASP.NET Core 10.0", false)]
    public void Product_must_start_with_the_component_name(string vendor, string product, bool expected)
    {
        var dotnet = new Regex(@"(?<![\w-])\.NET(?![\w-])", RegexOptions.IgnoreCase);
        Assert.Equal(expected, VersionMatcher.IsProduct(new AffectedProduct(vendor, product, null, []), dotnet));
    }

    [Fact]
    public void Products_aliases_match_how_cve_records_name_the_product()
    {
        var config = ConfigLoader.Parse("""
            components:
              - { name: Ruby On Rails, version: 7.1.3, products: [rails, actionpack] }
            """);
        var rails = Assert.Single(config.Components);
        Assert.Equal(["rails", "actionpack"], rails.Products!);

        var cve = Fixtures.Cve(summary: "XSS in Action Pack") with
        {
            Affected = [new AffectedProduct("rails", "rails", null, [new AffectedVersion("7.0.0", "affected", LessThan: "7.1.4")])],
            AffectedProducts = ["rails rails"],
        };
        var match = Assert.Single(Assert.Single(new CveFilter(config.Components, new FilterConfig()).Apply([cve])).ComponentMatches);
        Assert.Equal(VersionStatus.Affected, match.Status);
    }

    // ---- parser + filter + output -----------------------------------------

    private const string RecordWithRange = """
        {
          "cveMetadata": { "cveId": "CVE-2026-55555", "datePublished": "2026-11-29T00:00:00Z" },
          "containers": {
            "cna": {
              "affected": [ {
                "vendor": "F5", "product": "NGINX Open Source", "defaultStatus": "unaffected",
                "versions": [ { "version": "1.20.0", "lessThan": "1.25.3", "status": "affected", "versionType": "semver" } ]
              } ],
              "descriptions": [ { "lang": "en", "value": "Worker crash in nginx." } ],
              "metrics": [ { "cvssV3_1": { "version": "3.1", "baseScore": 7.5, "baseSeverity": "HIGH" } } ]
            }
          }
        }
        """;

    private static CveRecord Parse(string json) => CveRecordParser.Parse(JsonDocument.Parse(json).RootElement);

    [Fact]
    public void Parser_reads_version_ranges()
    {
        var affected = Assert.Single(Parse(RecordWithRange).Affected);
        Assert.Equal("unaffected", affected.DefaultStatus);
        Assert.Equal(new AffectedVersion("1.20.0", "affected", "1.25.3", null, "semver"), Assert.Single(affected.Versions));
    }

    [Fact]
    public void Filter_keeps_affected_version_and_drops_patched_version()
    {
        var cve = Parse(RecordWithRange);

        var vulnerable = new CveFilter([new ComponentConfig("nginx", "1.24.0")], new FilterConfig()).Apply([cve]);
        var patched = new CveFilter([new ComponentConfig("nginx", "1.26.0")], new FilterConfig()).Apply([cve]);

        var match = Assert.Single(Assert.Single(vulnerable).ComponentMatches);
        Assert.Equal(VersionStatus.Affected, match.Status);
        Assert.Equal(["nginx 1.24.0"], vulnerable[0].MatchedComponents);
        Assert.Empty(patched);
    }

    [Fact]
    public void Filter_without_version_matches_any_version()
    {
        var result = new CveFilter(["nginx"], new FilterConfig()).Apply([Parse(RecordWithRange)]);
        Assert.Equal(VersionStatus.NotChecked, Assert.Single(Assert.Single(result).ComponentMatches).Status);
    }

    [Fact]
    public void Unverified_is_kept_by_default_and_can_be_turned_off()
    {
        var noVersionData = Fixtures.Cve(summary: "Bug in nginx", products: "F5 NGINX");
        var components = new[] { new ComponentConfig("nginx", "1.24.0") };

        var kept = new CveFilter(components, new FilterConfig()).Apply([noVersionData]);
        var dropped = new CveFilter(components, new FilterConfig { IncludeUnverifiedVersions = false }).Apply([noVersionData]);

        Assert.Equal(VersionStatus.Unverified, Assert.Single(Assert.Single(kept).ComponentMatches).Status);
        Assert.Empty(dropped);
    }

    [Fact]
    public void Other_product_cves_are_hidden_by_default_and_can_be_shown()
    {
        // Real case CVE-2026-134848: the text says "pgjdbc, the PostgreSQL JDBC Driver"; the affected product is pgjdbc.
        var pgjdbc = Fixtures.Cve(summary: "pgjdbc, the PostgreSQL JDBC Driver, does not refuse a NUL character") with
        {
            Affected = [new AffectedProduct("pgjdbc", "pgjdbc", "unaffected", [new AffectedVersion("0", "affected", LessThan: "42.7.15")])],
            AffectedProducts = ["pgjdbc pgjdbc"],
        };
        var components = new[] { new ComponentConfig("PostgreSQL", "16.2") };

        Assert.Empty(new CveFilter(components, new FilterConfig()).Apply([pgjdbc]));

        var shown = new CveFilter(components, new FilterConfig { IncludeOtherProducts = true }).Apply([pgjdbc]);
        Assert.Equal(VersionStatus.OtherProduct, Assert.Single(Assert.Single(shown).ComponentMatches).Status);
        Assert.Contains("the CVE lists pgjdbc pgjdbc, not PostgreSQL", CveTextFormatter.Format(shown[0]));
    }

    // ---- GitHub (GHSA) range strings, exact product, pre-releases -----------

    private static readonly Regex RailsGem = new(@"(?<![\w-])rails(?![\w-])", RegexOptions.IgnoreCase);

    // Real case CVE-2026-126186 (Active Storage): "version": ">= 8.1, < 8.1.4.1" and "< 8.0.5.2".
    private static readonly AffectedProduct RailsGhsa = new("rails", "rails", null,
    [
        new AffectedVersion(">= 8.1, < 8.1.4.1", "affected"),
        new AffectedVersion("< 8.0.5.2", "affected"),
    ]);

    [Theory]
    [InlineData("8.1.4.1", VersionStatus.NotAffected)]   // the fixed version
    [InlineData("8.1.3", VersionStatus.Affected)]
    [InlineData("8.0.5.1", VersionStatus.Affected)]
    [InlineData("8.0.5.2", VersionStatus.NotAffected)]
    public void Github_range_strings(string installed, VersionStatus expected)
    {
        Assert.Equal(expected, VersionMatcher.Check([RailsGhsa], RailsGem, installed));
    }

    [Theory]
    [InlineData("8.1.3", "8.1.4.1 or later")]
    [InlineData("8.0.1", "8.0.5.2 or later")]
    public void Github_range_fix_is_the_upper_bound(string installed, string expected)
    {
        Assert.Equal(expected, VersionMatcher.FindFix([RailsGhsa], RailsGem, installed));
    }

    [Fact]
    public void Github_ranges_for_rack_real_case()
    {
        // CVE-2026-125111: fixed in 2.2.25, 3.1.23 and 3.2.8; DutyPlanner runs 3.2.9.
        var rack = new AffectedProduct("rack", "rack", null,
        [
            new AffectedVersion("< 2.2.25", "affected"),
            new AffectedVersion(">= 3.0, < 3.1.23", "affected"),
            new AffectedVersion(">= 3.2, < 3.2.8", "affected"),
        ]);
        var rackName = new Regex(@"(?<![\w-])rack(?![\w-])", RegexOptions.IgnoreCase);

        Assert.Equal(VersionStatus.NotAffected, VersionMatcher.Check([rack], rackName, "3.2.9"));
        Assert.Equal(VersionStatus.Affected, VersionMatcher.Check([rack], rackName, "3.1.5"));
        Assert.Equal("3.1.23 or later", VersionMatcher.FindFix([rack], rackName, "3.1.5"));
    }

    [Fact]
    public void Exact_product_ignores_products_that_only_start_with_the_name()
    {
        // CVE-2026-135141 is about MongoDB's "Ruby Driver" (Mongoid), not the Ruby language.
        var driver = new AffectedProduct("MongoDB", "Ruby Driver", null,
            [new AffectedVersion("4.0.0", "affected", LessThan: "9.1.3", VersionType: "semver")]);
        var ruby = new AffectedProduct("ruby-lang", "Ruby", null,
            [new AffectedVersion("4.0.0", "affected", LessThan: "4.0.11")]);
        var rubyName = new Regex(@"(?<![\w-])Ruby(?![\w-])", RegexOptions.IgnoreCase);

        Assert.Equal(VersionStatus.Affected, VersionMatcher.Check([driver], rubyName, "4.0.10"));                  // without the option
        Assert.Equal(VersionStatus.OtherProduct, VersionMatcher.Check([driver], rubyName, "4.0.10", exactProduct: true));
        Assert.Equal(VersionStatus.Affected, VersionMatcher.Check([ruby], rubyName, "4.0.10", exactProduct: true));
        Assert.True(VersionMatcher.IsProduct(new AffectedProduct("", "Ruby 4.0", null, []), rubyName, exact: true));
    }

    [Fact]
    public void Exact_product_option_is_read_from_config()
    {
        var config = ConfigLoader.Parse("components: [ { name: Ruby, version: 4.0.10, exactProduct: true } ]");
        Assert.True(Assert.Single(config.Components).ExactProduct);
    }

    [Theory]
    [InlineData("4.0.0.beta23", new[] { 4, 0, 0 })]   // ActiveAdmin pre-release
    [InlineData("8.1.0.rc1", new[] { 8, 1, 0 })]
    public void Ruby_style_pre_releases_parse(string text, int[] expected)
    {
        Assert.Equal(expected, VersionMatcher.ParseVersion(text));
    }

    // ---- upgrade advice ---------------------------------------------------

    private static readonly Regex Rails = new(@"(?<![\w-])rails(?![\w-])", RegexOptions.IgnoreCase);

    private static AffectedProduct RailsRanges(params AffectedVersion[] versions) => new("rails", "rails", "unaffected", versions);

    [Theory]
    [InlineData("7.1.3", "7.1.4 or later")]     // closest fix in the same release line, not 8.x
    [InlineData("7.0.2", "7.0.8.5 or later")]
    [InlineData("6.1.0", "6.1.7.9 or later")]
    public void Fix_is_the_end_of_the_range_your_version_is_in(string installed, string expected)
    {
        var rails = RailsRanges(
            new AffectedVersion("0", "affected", LessThan: "6.1.7.9"),
            new AffectedVersion("7.0.0", "affected", LessThan: "7.0.8.5"),
            new AffectedVersion("7.1.0", "affected", LessThan: "7.1.4"));
        Assert.Equal(expected, VersionMatcher.FindFix([rails], Rails, installed));
    }

    [Fact]
    public void Fix_after_less_than_or_equal()
    {
        var rails = RailsRanges(new AffectedVersion("7.1.0", "affected", LessThanOrEqual: "7.1.3"));
        Assert.Equal("a version later than 7.1.3", VersionMatcher.FindFix([rails], Rails, "7.1.2"));
    }

    [Fact]
    public void Fix_from_unaffected_versions_when_default_is_affected()
    {
        var nginx = Nginx_("affected",
            new AffectedVersion("1.25.3", "unaffected", LessThan: "1.25.*"),
            new AffectedVersion("1.26.1", "unaffected"));
        Assert.Equal("1.25.3 or later", VersionMatcher.FindFix([nginx], Nginx, "1.24.0"));
    }

    [Theory]
    [InlineData("*")]            // still affected in every later version
    [InlineData(null)]           // exact affected version, no fix listed
    public void No_fix_listed(string? lessThan)
    {
        var rails = RailsRanges(new AffectedVersion("7.1.3", "affected", LessThan: lessThan));
        Assert.Null(VersionMatcher.FindFix([rails], Rails, "7.1.3"));
    }

    [Fact]
    public void Output_tells_which_version_to_upgrade_to()
    {
        var cve = Parse(RecordWithRange);   // nginx 1.20.0 ..< 1.25.3 affected
        var match = new CveFilter([new ComponentConfig("nginx", "1.24.0")], new FilterConfig()).Apply([cve]).Single();

        Assert.Equal("1.25.3 or later", match.ComponentMatches.Single().Fix);
        Assert.Contains("Version Check: nginx 1.24.0 is affected, upgrade nginx to 1.25.3 or later", CveTextFormatter.Format(match));
    }

    [Fact]
    public void Output_says_when_no_fix_is_listed()
    {
        var cve = Fixtures.Cve(summary: "Bug in nginx") with
        {
            Affected = [Nginx_(null, new AffectedVersion("1.24.0", "affected"))],
            AffectedProducts = ["F5 NGINX Open Source"],
        };
        var match = new CveFilter([new ComponentConfig("nginx", "1.24.0")], new FilterConfig()).Apply([cve]).Single();

        Assert.Contains("nginx 1.24.0 is affected (no fixed version listed yet", CveTextFormatter.Format(match));
    }

    [Fact]
    public void Output_shows_version_check_only_when_versions_are_configured()
    {
        var cve = Parse(RecordWithRange);
        var withVersion = new CveFilter([new ComponentConfig("nginx", "1.24.0")], new FilterConfig()).Apply([cve]).Single();
        var withoutVersion = new CveFilter(["nginx"], new FilterConfig()).Apply([cve]).Single();

        Assert.Contains("Version Check: nginx 1.24.0 is affected", CveTextFormatter.Format(withVersion));
        Assert.DoesNotContain("Version Check", CveTextFormatter.Format(withoutVersion));
    }
}
