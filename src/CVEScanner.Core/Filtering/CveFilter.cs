using System.Text.RegularExpressions;
using CVEScanner.Core.Configuration;
using CVEScanner.Core.Models;

namespace CVEScanner.Core.Filtering;

/// <summary>Keeps CVEs that mention a configured component and meet the severity threshold.</summary>
public sealed class CveFilter
{
    private readonly FilterConfig _filters;
    private readonly List<(string Name, Regex Pattern)> _components;

    public CveFilter(IEnumerable<string> components, FilterConfig filters)
    {
        _filters = filters;
        // Whole-word, case-insensitive match so "rails" does not hit "guardrails".
        _components = components
            .Select(c => (c, new Regex($@"(?<![\w-]){Regex.Escape(c)}(?![\w-])",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)))
            .ToList();
    }

    public IReadOnlyList<CveRecord> Apply(IEnumerable<CveRecord> cves) =>
        cves.Select(WithMatches)
            .Where(c => c.MatchedComponents.Count > 0 && MeetsSeverity(c))
            .ToList();

    private CveRecord WithMatches(CveRecord cve)
    {
        var haystack = string.Join('\n', cve.AffectedProducts.Append(cve.Summary));
        var matched = _components.Where(c => c.Pattern.IsMatch(haystack)).Select(c => c.Name).ToList();
        return cve with { MatchedComponents = matched };
    }

    private bool MeetsSeverity(CveRecord cve) =>
        cve.Severity == Severity.Unknown
            ? _filters.IncludeUnscored
            : cve.Severity >= _filters.MinimumSeverity;
}
