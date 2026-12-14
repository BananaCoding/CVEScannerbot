using System.Text.RegularExpressions;
using CVEScanner.Core.Configuration;
using CVEScanner.Core.Models;

namespace CVEScanner.Core.Filtering;

/// <summary>
/// Keeps CVEs that mention a configured component, affect the version you run (when you gave one),
/// and meet the severity threshold.
/// </summary>
public sealed class CveFilter
{
    private readonly FilterConfig _filters;
    private readonly List<(ComponentConfig Component, Regex Pattern)> _components;

    public CveFilter(IEnumerable<ComponentConfig> components, FilterConfig filters)
    {
        _filters = filters;
        // Whole-word, case-insensitive match so "rails" does not hit "guardrails".
        _components = components
            .Select(c => (c, new Regex($@"(?<![\w-])(?:{string.Join('|', c.AllNames.Select(Regex.Escape))})(?![\w-])",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)))
            .ToList();
    }

    public CveFilter(IEnumerable<string> components, FilterConfig filters)
        : this(components.Select(c => new ComponentConfig(c)), filters) { }

    public IReadOnlyList<CveRecord> Apply(IEnumerable<CveRecord> cves) =>
        cves.Select(WithMatches)
            .Where(c => c.MatchedComponents.Count > 0 && MeetsSeverity(c))
            .ToList();

    /// <summary>Every component the CVE mentions, with its version check, before the filters drop any.</summary>
    public IReadOnlyList<ComponentMatch> Check(CveRecord cve)
    {
        var haystack = string.Join('\n', cve.AffectedProducts.Append(cve.Summary));
        var matches = new List<ComponentMatch>();

        foreach (var (component, pattern) in _components)
        {
            if (!pattern.IsMatch(haystack)) continue;

            var status = component.Version is null
                ? VersionStatus.NotChecked
                : VersionMatcher.Check(cve.Affected, pattern, component.Version, component.ExactProduct);
            var fix = status == VersionStatus.Affected ? VersionMatcher.FindFix(cve.Affected, pattern, component.Version!, component.ExactProduct) : null;
            matches.Add(new ComponentMatch(component.Name, component.Version, status, fix));
        }
        return matches;
    }

    private CveRecord WithMatches(CveRecord cve)
    {
        var matches = Check(cve).Where(m => m.Status switch
        {
            VersionStatus.NotAffected => false,
            VersionStatus.Unverified => _filters.IncludeUnverifiedVersions,
            VersionStatus.OtherProduct => _filters.IncludeOtherProducts,
            _ => true,
        }).ToList();

        return cve with
        {
            ComponentMatches = matches,
            MatchedComponents = matches.Select(m => m.Label).ToList(),
        };
    }

    public bool MeetsSeverity(CveRecord cve) =>
        cve.Severity == Severity.Unknown
            ? _filters.IncludeUnscored
            : cve.Severity >= _filters.MinimumSeverity;
}
