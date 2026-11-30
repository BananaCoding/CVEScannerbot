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
}
