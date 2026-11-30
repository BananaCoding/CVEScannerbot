using CVEScanner.Core.Configuration;
using CVEScanner.Core.Notifications;
using CVEScanner.Notifiers.AzureDevOps;
using CVEScanner.Notifiers.Teams;

namespace CVEScanner.Tests;

// Touches process environment variables, so don't run in parallel with other env-dependent tests.
[Collection("Environment")]
public class NotifierRegistryTests
{
    private static readonly NotifierRegistry Registry = new NotifierRegistry()
        .Register(new TeamsNotifierFactory())
        .Register(new AzureDevOpsNotifierFactory());

    private static NotifierConfig Config(string type, bool enabled = true, params (string, string)[] settings) => new()
    {
        Type = type,
        Enabled = enabled,
        Settings = settings.ToDictionary(s => s.Item1, s => s.Item2, StringComparer.OrdinalIgnoreCase),
    };

    [Fact]
    public void Unknown_type_lists_available_plugins()
    {
        var ex = Assert.Throws<NotifierConfigException>(() => Registry.CreateAll([Config("slack")], new HttpClient()));
        Assert.Contains("teams", ex.Message);
        Assert.Contains("azuredevops", ex.Message);
    }

    [Fact]
    public void Disabled_notifiers_are_skipped()
    {
        Assert.Empty(Registry.CreateAll([Config("teams", enabled: false)], new HttpClient()));
    }

    [Fact]
    public void Missing_secret_env_var_gives_clear_error()
    {
        var env = "CVESCANNER_TEST_HOOK_" + Guid.NewGuid().ToString("N");
        var ex = Assert.Throws<NotifierConfigException>(() =>
            Registry.CreateAll([Config("teams", true, ("webhookUrlEnv", env))], new HttpClient()));
        Assert.Contains(env, ex.Message);
        Assert.Contains("teams", ex.Message);
    }

    [Fact]
    public void Creates_teams_notifier_from_env_var()
    {
        var env = "CVESCANNER_TEST_HOOK_" + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(env, "https://example.invalid/webhook");
        try
        {
            var notifier = Assert.Single(Registry.CreateAll([Config("teams", true, ("webhookUrlEnv", env))], new HttpClient()));
            Assert.Equal("MS Teams", notifier.Name);
        }
        finally
        {
            Environment.SetEnvironmentVariable(env, null);
        }
    }

    [Fact]
    public void Teams_rejects_non_https_webhook()
    {
        var env = "CVESCANNER_TEST_HOOK_" + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(env, "http://example.invalid/webhook");
        try
        {
            Assert.Throws<NotifierConfigException>(() =>
                Registry.CreateAll([Config("teams", true, ("webhookUrlEnv", env))], new HttpClient()));
        }
        finally
        {
            Environment.SetEnvironmentVariable(env, null);
        }
    }

    [Fact]
    public void Azure_devops_requires_organization_and_project()
    {
        var ex = Assert.Throws<NotifierConfigException>(() =>
            Registry.CreateAll([Config("azuredevops", true, ("project", "x"))], new HttpClient()));
        Assert.Contains("organization", ex.Message);
    }
}
