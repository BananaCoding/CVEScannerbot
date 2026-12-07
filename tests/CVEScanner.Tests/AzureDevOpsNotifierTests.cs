using System.Text;
using System.Text.Json;
using CVEScanner.Notifiers.AzureDevOps;
using CVEScanner.Tests.TestSupport;

namespace CVEScanner.Tests;

public class AzureDevOpsNotifierTests
{
    // Dummy value for tests only; not a real token.
    private const string FakePat = "test-pat-not-real";

    private static readonly AzureDevOpsOptions Options = new()
    {
        Organization = "bananacoding",
        Project = "Security",
        WorkItemType = "User Story",
        AreaPath = @"Security\CVE",
        PersonalAccessToken = FakePat,
    };

    private static FakeHttpHandler Handler(bool alreadyExists) => new(req =>
        req.RequestUri!.AbsolutePath.EndsWith("/wiql", StringComparison.Ordinal)
            ? FakeHttpHandler.Json(alreadyExists ? """{"workItems":[{"id":42}]}""" : """{"workItems":[]}""")
            : FakeHttpHandler.Json("""{"id":100}"""));

    [Fact]
    public async Task Creates_work_item_with_json_patch()
    {
        var handler = Handler(alreadyExists: false);
        var cve = Fixtures.Cve("CVE-2026-12345") with { MatchedComponents = ["nginx"] };

        await new AzureDevOpsNotifier(handler.CreateClient(), Options).NotifyAsync([cve], CancellationToken.None);

        Assert.Equal(2, handler.Requests.Count);
        var (create, body) = handler.Requests[1];

        Assert.Equal(
            "https://dev.azure.com/bananacoding/Security/_apis/wit/workitems/$User%20Story?api-version=7.1",
            create.RequestUri!.AbsoluteUri);
        Assert.Equal("application/json-patch+json", create.Content!.Headers.ContentType!.MediaType);

        using var doc = JsonDocument.Parse(body);
        var ops = doc.RootElement.EnumerateArray()
            .ToDictionary(o => o.GetProperty("path").GetString()!, o => o.GetProperty("value").GetString()!);
        Assert.Equal("[High] CVE-2026-12345: nginx", ops["/fields/System.Title"]);
        Assert.Contains("CVE-2026-12345", ops["/fields/System.Description"]);
        Assert.Contains("CVEScanner", ops["/fields/System.Tags"]);
        Assert.Equal(@"Security\CVE", ops["/fields/System.AreaPath"]);
    }

    [Fact]
    public async Task Uses_basic_auth_with_pat()
    {
        var handler = Handler(alreadyExists: false);
        await new AzureDevOpsNotifier(handler.CreateClient(), Options).NotifyAsync([Fixtures.Cve()], CancellationToken.None);

        var auth = handler.Requests[0].Request.Headers.Authorization!;
        Assert.Equal("Basic", auth.Scheme);
        Assert.Equal(":" + FakePat, Encoding.ASCII.GetString(Convert.FromBase64String(auth.Parameter!)));
    }

    [Fact]
    public async Task Uses_bearer_auth_for_pipeline_access_token()
    {
        var handler = Handler(alreadyExists: false);
        var options = Options with { UseBearerToken = true };
        await new AzureDevOpsNotifier(handler.CreateClient(), options).NotifyAsync([Fixtures.Cve()], CancellationToken.None);

        var auth = handler.Requests[0].Request.Headers.Authorization!;
        Assert.Equal("Bearer", auth.Scheme);
        Assert.Equal(FakePat, auth.Parameter);
    }

    [Fact]
    public async Task Skips_cve_that_already_has_a_work_item()
    {
        var handler = Handler(alreadyExists: true);
        await new AzureDevOpsNotifier(handler.CreateClient(), Options).NotifyAsync([Fixtures.Cve()], CancellationToken.None);

        var (request, body) = Assert.Single(handler.Requests);  // only the WIQL lookup, no create
        Assert.EndsWith("/wiql", request.RequestUri!.AbsolutePath);
        Assert.Contains("CVE-2026-00001", body);
    }

    [Fact]
    public async Task Rejects_unexpected_cve_id_before_building_wiql()
    {
        var handler = Handler(alreadyExists: false);
        var bad = Fixtures.Cve("CVE-2026-1' OR 1=1 --");
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new AzureDevOpsNotifier(handler.CreateClient(), Options).NotifyAsync([bad], CancellationToken.None));
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Error_message_does_not_leak_the_pat()
    {
        var handler = new FakeHttpHandler(_ => FakeHttpHandler.Json("""{"message":"unauthorized"}""", System.Net.HttpStatusCode.Unauthorized));
        var ex = await Assert.ThrowsAsync<HttpRequestException>(() =>
            new AzureDevOpsNotifier(handler.CreateClient(), Options).NotifyAsync([Fixtures.Cve()], CancellationToken.None));

        Assert.Contains("401", ex.Message);
        Assert.DoesNotContain(FakePat, ex.Message);
        Assert.DoesNotContain(FakePat, Options.ToString());
    }

    // WIQL: nothing yet; GET parent: its area and sprint; POST: the new item.
    private static FakeHttpHandler ParentHandler() => new(req =>
        req.RequestUri!.AbsolutePath.EndsWith("/wiql", StringComparison.Ordinal)
            ? FakeHttpHandler.Json("""{"workItems":[]}""")
            : req.Method == HttpMethod.Get
                ? FakeHttpHandler.Json("""{"id":555,"fields":{"System.AreaPath":"Security\\Team","System.IterationPath":"Security\\Sprint 7"}}""")
                : FakeHttpHandler.Json("""{"id":100}"""));

    private static Dictionary<string, JsonElement> Ops(string body) =>
        JsonDocument.Parse(body).RootElement.EnumerateArray()
            .ToDictionary(o => o.GetProperty("path").GetString()!, o => o.GetProperty("value").Clone());

    [Fact]
    public async Task Creates_child_of_parent_in_its_sprint_and_area()
    {
        var handler = ParentHandler();
        var options = Options with { WorkItemType = "Task", AreaPath = null, Parent = 555 };

        await new AzureDevOpsNotifier(handler.CreateClient(), options)
            .NotifyAsync([Fixtures.Cve("CVE-2026-1"), Fixtures.Cve("CVE-2026-2")], CancellationToken.None);

        Assert.Single(handler.Requests, r => r.Request.Method == HttpMethod.Get);  // parent read once per run
        Assert.Contains("/_apis/wit/workitems/555?", handler.Requests.Single(r => r.Request.Method == HttpMethod.Get).Request.RequestUri!.AbsoluteUri);
        var ops = Ops(handler.Requests.Last().Body);
        Assert.Equal(@"Security\Sprint 7", ops["/fields/System.IterationPath"].GetString());
        Assert.Equal(@"Security\Team", ops["/fields/System.AreaPath"].GetString());
        Assert.Equal("System.LinkTypes.Hierarchy-Reverse", ops["/relations/-"].GetProperty("rel").GetString());
        Assert.Equal("https://dev.azure.com/bananacoding/_apis/wit/workItems/555", ops["/relations/-"].GetProperty("url").GetString());
    }

    [Fact]
    public async Task Paths_in_the_config_win_over_the_parents()
    {
        var handler = ParentHandler();
        var options = Options with { IterationPath = @"Security\Backlog", Parent = 555 };

        await new AzureDevOpsNotifier(handler.CreateClient(), options).NotifyAsync([Fixtures.Cve()], CancellationToken.None);

        var ops = Ops(handler.Requests.Last().Body);
        Assert.Equal(@"Security\Backlog", ops["/fields/System.IterationPath"].GetString());
        Assert.Equal(@"Security\CVE", ops["/fields/System.AreaPath"].GetString());
    }

    [Fact]
    public async Task Does_not_read_the_parent_when_nothing_is_new()
    {
        var handler = Handler(alreadyExists: true);
        await new AzureDevOpsNotifier(handler.CreateClient(), Options with { Parent = 555 })
            .NotifyAsync([Fixtures.Cve()], CancellationToken.None);

        Assert.DoesNotContain(handler.Requests, r => r.Request.Method == HttpMethod.Get);
    }

    [Theory]
    [InlineData("abc")]
    [InlineData("0")]
    [InlineData("-5")]
    public void Rejects_a_parent_that_is_not_a_work_item_id(string parent)
    {
        var settings = new Dictionary<string, string> { ["organization"] = "o", ["project"] = "p", ["parent"] = parent };
        var ex = Assert.Throws<CVEScanner.Core.Notifications.NotifierConfigException>(() =>
            new AzureDevOpsNotifierFactory().Create(new CVEScanner.Core.Notifications.NotifierContext(settings, new HttpClient())));
        Assert.Contains("parent", ex.Message);
    }
}
