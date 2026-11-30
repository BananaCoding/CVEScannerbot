using CVEScanner.Core.Configuration;
using CVEScanner.Core.Models;

namespace CVEScanner.Tests;

public class ConfigLoaderTests
{
    [Fact]
    public void Parses_the_sample_from_the_task()
    {
        var config = ConfigLoader.Parse("""
            components:
             - "nginx"
             - "Ruby On Rails"
             - "PostgreSQL"

            filters:
              severity: "High"
            """);

        Assert.Equal(["nginx", "Ruby On Rails", "PostgreSQL"], config.Components.Select(c => c.Name));
        Assert.Equal(Severity.High, config.Filters.MinimumSeverity);
        Assert.False(config.Filters.IncludeUnscored);
        Assert.Empty(config.Notifiers);
    }

    [Fact]
    public void Removes_blank_and_duplicate_components()
    {
        var config = ConfigLoader.Parse("""
            components: ["nginx", " NGINX ", "", "PostgreSQL"]
            """);
        Assert.Equal(["nginx", "PostgreSQL"], config.Components.Select(c => c.Name));
    }

    [Fact]
    public void Defaults_severity_to_high_when_filters_missing()
    {
        var config = ConfigLoader.Parse("components: [nginx]");
        Assert.Equal(Severity.High, config.Filters.MinimumSeverity);
    }

    [Fact]
    public void Parses_notifiers_with_settings()
    {
        var config = ConfigLoader.Parse("""
            components: [nginx]
            notifiers:
              - type: teams
                settings:
                  webhookUrlEnv: MY_HOOK
              - type: azuredevops
                enabled: false
            """);

        Assert.Equal(2, config.Notifiers.Count);
        Assert.Equal("MY_HOOK", config.Notifiers[0].Settings["webhookUrlEnv"]);
        Assert.False(config.Notifiers[1].Enabled);
    }

    [Theory]
    [InlineData("components: []", "at least one component")]
    [InlineData("components: [nginx]\nfilters:\n  severity: Hgh", "not valid")]
    [InlineData("components: [nginx]\nnotifiers:\n  - settings: {}", "needs a 'type'")]
    [InlineData("components: [nginx\n", "Invalid YAML")]
    public void Rejects_invalid_config_with_a_clear_message(string yaml, string expected)
    {
        var ex = Assert.Throws<ConfigException>(() => ConfigLoader.Parse(yaml));
        Assert.Contains(expected, ex.Message);
    }

    [Fact]
    public void Missing_file_gives_config_error()
    {
        var ex = Assert.Throws<ConfigException>(() => ConfigLoader.LoadFile("does-not-exist.yml"));
        Assert.Contains("not found", ex.Message);
    }
}
