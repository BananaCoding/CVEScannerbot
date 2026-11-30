using CVEScanner.Core.Models;

namespace CVEScanner.Tests.TestSupport;

public static class Fixtures
{
    /// <summary>Trimmed CVE JSON 5.1 record: CNA score 6.5, CISA ADP score 7.5 + KEV flag.</summary>
    public const string NginxRecordJson = """
        {
          "dataType": "CVE_RECORD",
          "dataVersion": "5.1",
          "cveMetadata": {
            "cveId": "CVE-2026-11111",
            "state": "PUBLISHED",
            "datePublished": "2026-11-20T14:02:11.000Z",
            "dateUpdated": "2026-11-21T08:00:00.000Z"
          },
          "containers": {
            "cna": {
              "affected": [ { "vendor": "F5", "product": "NGINX Open Source" } ],
              "descriptions": [
                { "lang": "es", "value": "Descripción en español" },
                { "lang": "en", "value": "A flaw in the nginx HTTP/3 module allows remote attackers to crash the worker." }
              ],
              "metrics": [ { "cvssV3_1": { "version": "3.1", "baseScore": 6.5, "baseSeverity": "MEDIUM" } } ],
              "references": [ { "url": "https://nginx.org/en/security_advisories.html" } ]
            },
            "adp": [
              {
                "metrics": [
                  { "cvssV3_1": { "version": "3.1", "baseScore": 7.5, "baseSeverity": "HIGH" } },
                  { "other": { "type": "kev", "content": { "dateAdded": "2026-11-22" } } }
                ],
                "references": [ { "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" } ]
              }
            ]
          }
        }
        """;

    public const string UnscoredRecordJson = """
        {
          "cveMetadata": { "cveId": "CVE-2026-22222", "datePublished": "2026-11-25T00:00:00Z" },
          "containers": {
            "cna": {
              "affected": [ { "vendor": "PostgreSQL", "product": "PostgreSQL" } ],
              "descriptions": [ { "lang": "en", "value": "PostgreSQL issue without a score yet." } ]
            }
          }
        }
        """;

    public static CveRecord Cve(string id = "CVE-2026-00001", Severity severity = Severity.High,
        string summary = "Something in nginx", double? score = 7.5, params string[] products) => new()
    {
        Id = id,
        Summary = summary,
        Severity = severity,
        CvssScore = severity == Severity.Unknown ? null : score,
        CvssVersion = severity == Severity.Unknown ? null : "3.1",
        Published = new DateTimeOffset(2026, 11, 20, 14, 2, 11, TimeSpan.Zero),
        AffectedProducts = products,
        References = ["https://example.com/advisory"],
    };
}
