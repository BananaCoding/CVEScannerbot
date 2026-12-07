using System.Text.Json;
using CVEScanner.Notifiers.Teams;
using CVEScanner.Tests.TestSupport;

namespace CVEScanner.Tests;

public class TeamsNotifierTests
{
    private static readonly Uri Webhook = new("https://example.invalid/webhook");

    [Fact]
    public async Task Posts_adaptive_card_with_one_entry_per_cve()
    {
        var handler = new FakeHttpHandler(_ => FakeHttpHandler.Json("{}"));
        var notifier = new TeamsNotifier(handler.CreateClient(), Webhook);

        await notifier.NotifyAsync([Fixtures.Cve("CVE-2026-1"), Fixtures.Cve("CVE-2026-2")], CancellationToken.None);

        var (request, body) = Assert.Single(handler.Requests);
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal(Webhook, request.RequestUri);

        using var doc = JsonDocument.Parse(body);
        var attachment = doc.RootElement.GetProperty("attachments")[0];
        Assert.Equal("application/vnd.microsoft.card.adaptive", attachment.GetProperty("contentType").GetString());
        Assert.Equal("AdaptiveCard", attachment.GetProperty("content").GetProperty("type").GetString());
        Assert.Contains("CVE-2026-1", body);
        Assert.Contains("CVE-2026-2", body);
        Assert.Contains("2 new CVE(s)", body);
    }

    [Fact]
    public async Task Sends_nothing_when_no_cves()
    {
        var handler = new FakeHttpHandler(_ => FakeHttpHandler.Json("{}"));
        await new TeamsNotifier(handler.CreateClient(), Webhook).NotifyAsync([], CancellationToken.None);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Splits_large_results_into_multiple_cards()
    {
        var handler = new FakeHttpHandler(_ => FakeHttpHandler.Json("{}"));
        var cves = Enumerable.Range(1, 5).Select(i => Fixtures.Cve($"CVE-2026-{i}")).ToList();

        await new TeamsNotifier(handler.CreateClient(), Webhook, maxCvesPerCard: 2).NotifyAsync(cves, CancellationToken.None);

        Assert.Equal(3, handler.Requests.Count);
    }

    [Fact]
    public async Task Throws_on_http_error()
    {
        var handler = new FakeHttpHandler(_ => FakeHttpHandler.Json("{}", System.Net.HttpStatusCode.BadRequest));
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            new TeamsNotifier(handler.CreateClient(), Webhook).NotifyAsync([Fixtures.Cve()], CancellationToken.None));
    }

    [Fact]
    public async Task Header_names_the_project_and_card_links_the_run()
    {
        var handler = new FakeHttpHandler(_ => FakeHttpHandler.Json("{}"));
        var run = new Uri("https://dev.azure.com/bananacoding/SWAP%20Duty%20Planner/_build/results?buildId=7");
        await new TeamsNotifier(handler.CreateClient(), Webhook, title: "SWAP Duty Planner", runUrl: run)
            .NotifyAsync([Fixtures.Cve()], CancellationToken.None);

        using var doc = JsonDocument.Parse(handler.Requests.Single().Body);
        var content = doc.RootElement.GetProperty("attachments")[0].GetProperty("content");
        Assert.Equal("🚨 CVEScanner — SWAP Duty Planner: 1 new CVE(s) found", content.GetProperty("body")[0].GetProperty("text").GetString());
        var action = content.GetProperty("actions")[0];
        Assert.Equal("Action.OpenUrl", action.GetProperty("type").GetString());
        Assert.Equal(run.AbsoluteUri, action.GetProperty("url").GetString());
    }

    [Fact]
    public void Run_url_comes_from_azure_pipelines_variables()
    {
        var env = new Dictionary<string, string>
        {
            ["SYSTEM_COLLECTIONURI"] = "https://dev.azure.com/bananacoding/",
            ["SYSTEM_TEAMPROJECT"] = "SWAP Duty Planner",
            ["BUILD_BUILDID"] = "1234",
        };
        Assert.Equal("https://dev.azure.com/bananacoding/SWAP%20Duty%20Planner/_build/results?buildId=1234",
            TeamsNotifierFactory.RunUrl(k => env.GetValueOrDefault(k))!.AbsoluteUri);
        Assert.Null(TeamsNotifierFactory.RunUrl(_ => null));                        // not in Azure Pipelines
        env["BUILD_BUILDID"] = "1 OR 2";
        Assert.Null(TeamsNotifierFactory.RunUrl(k => env.GetValueOrDefault(k)));
    }
}
