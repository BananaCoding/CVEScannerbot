using System.Net;
using System.Text;

namespace CVEScanner.Tests.TestSupport;

/// <summary>Records every request and answers with a canned response. No real network.</summary>
public sealed class FakeHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
{
    private readonly List<(HttpRequestMessage Request, string Body)> _requests = [];
    private readonly Lock _gate = new();

    /// <summary>Snapshot of the requests so far. Thread-safe: CveOrgSource sends requests in parallel.</summary>
    public IReadOnlyList<(HttpRequestMessage Request, string Body)> Requests
    {
        get { lock (_gate) return _requests.ToList(); }
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
        lock (_gate) _requests.Add((request, body));
        return respond(request);
    }

    public static HttpResponseMessage Json(string json, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    public HttpClient CreateClient() => new(this);
}
