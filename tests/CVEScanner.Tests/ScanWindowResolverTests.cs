using System.Net;
using CVEScanner.Cli;
using CVEScanner.Core.Configuration;
using CVEScanner.Tests.TestSupport;

namespace CVEScanner.Tests;

public class ScanWindowResolverTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-30T01:05:00Z");
    private const string ThisRunStart = "2026-11-30T01:00:00Z";
    private const string BuildsApi = "https://dev.azure.com/banana/proj-id/_apis/build/builds";

    private static Dictionary<string, string?> PipelineEnv() => new()
    {
        ["TF_BUILD"] = "True",
        ["SYSTEM_COLLECTIONURI"] = "https://dev.azure.com/banana/",
        ["SYSTEM_TEAMPROJECTID"] = "proj-id",
        ["SYSTEM_DEFINITIONID"] = "7",
        ["BUILD_BUILDID"] = "1001",
        ["SYSTEM_ACCESSTOKEN"] = "test-token",
    };

    private static FakeHttpHandler Api(string lastScannedRunsJson) => new(req =>
    {
        var url = req.RequestUri!.AbsoluteUri;
        if (url.StartsWith($"{BuildsApi}/1001?")) return FakeHttpHandler.Json($$"""{ "id": 1001, "startTime": "{{ThisRunStart}}" }""");
        if (url.StartsWith($"{BuildsApi}?")) return FakeHttpHandler.Json(lastScannedRunsJson);
        return new HttpResponseMessage(HttpStatusCode.NotFound);
    });

    private static Task<ScanWindow> Resolve(string since, FakeHttpHandler handler, Dictionary<string, string?> env) =>
        ScanWindowResolver.ResolveAsync(since, Now, handler.CreateClient(), k => env.GetValueOrDefault(k), CancellationToken.None);

    [Fact]
    public async Task Fixed_since_does_not_touch_pipeline_history()
    {
        var handler = Api("""{ "value": [] }""");
        var window = await Resolve("24h", handler, PipelineEnv());

        Assert.Equal(Now.AddHours(-24), window.Since);
        Assert.Null(window.Until);
        Assert.False(window.AdvancesHistory);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Auto_continues_from_last_scanned_run_up_to_this_run()
    {
        var handler = Api("""{ "count": 1, "value": [ { "id": 990, "startTime": "2026-11-28T01:00:00Z" } ] }""");
        var window = await Resolve("auto", handler, PipelineEnv());

        Assert.Equal(DateTimeOffset.Parse("2026-11-28T01:00:00Z"), window.Since);   // missed day 29 is caught up
        Assert.Equal(DateTimeOffset.Parse(ThisRunStart), window.Until);
        Assert.True(window.AdvancesHistory);

        var query = handler.Requests.Single(r => r.Request.RequestUri!.AbsoluteUri.StartsWith($"{BuildsApi}?")).Request;
        Assert.Contains("definitions=7", query.RequestUri!.Query);
        Assert.Contains($"tagFilters={PipelineHistory.ScannedTag}", query.RequestUri.Query);
        Assert.Contains("statusFilter=completed", query.RequestUri.Query);
        Assert.Equal("Bearer", query.Headers.Authorization!.Scheme);
    }

    [Fact]
    public async Task Auto_first_run_looks_back_24h()
    {
        var window = await Resolve("auto", Api("""{ "count": 0, "value": [] }"""), PipelineEnv());

        Assert.Equal(DateTimeOffset.Parse(ThisRunStart).AddHours(-24), window.Since);
        Assert.True(window.AdvancesHistory);
    }

    [Fact]
    public async Task Auto_caps_look_back_at_30_days()
    {
        var window = await Resolve("auto", Api("""{ "value": [ { "startTime": "2026-09-01T00:00:00Z" } ] }"""), PipelineEnv());

        Assert.Equal(DateTimeOffset.Parse(ThisRunStart) - ScanWindowResolver.MaxLookBack, window.Since);
        Assert.Contains("~30 days", window.Description);
    }

    [Fact]
    public async Task Auto_outside_pipeline_is_last_24h_and_does_not_advance_history()
    {
        var handler = Api("""{ "value": [] }""");
        var window = await Resolve("auto", handler, new Dictionary<string, string?>());

        Assert.Equal(Now.AddHours(-24), window.Since);
        Assert.False(window.AdvancesHistory);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Auto_without_access_token_is_a_config_error()
    {
        var env = PipelineEnv();
        env.Remove("SYSTEM_ACCESSTOKEN");

        var ex = await Assert.ThrowsAsync<ConfigException>(() => Resolve("auto", Api("{}"), env));
        Assert.Contains("SYSTEM_ACCESSTOKEN", ex.Message);
    }

    [Fact]
    public async Task Api_error_is_reported_without_the_token()
    {
        var handler = new FakeHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.Unauthorized));

        var ex = await Assert.ThrowsAsync<HttpRequestException>(() => Resolve("auto", handler, PipelineEnv()));
        Assert.Contains("401", ex.Message);
        Assert.DoesNotContain("test-token", ex.Message);
    }

    [Fact]
    public void Build_tag_command_is_escaped()
    {
        Assert.Equal("##vso[build.addbuildtag]cvescanner-scanned", AzurePipelines.AddBuildTag(PipelineHistory.ScannedTag));
    }
}
