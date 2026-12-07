using System.Globalization;
using System.Text.RegularExpressions;
using CVEScanner.Core.Models;

namespace CVEScanner.Core.Filtering;

/// <summary>
/// Decides whether the version you run is affected, using the affected[] data in the CVE record
/// (exact versions, "1.24.x" wildcards, and version..lessThan / lessThanOrEqual ranges).
/// Versions compare by their numeric parts: 1.24 == 1.24.0 &lt; 1.24.10; suffixes like "-rc1" are ignored.
/// </summary>
public static partial class VersionMatcher
{
    /// <param name="productName">Matched against the start of each entry's product field (not the vendor), so e.g.
    /// "PostgreSQL" does not pick up psqlODBC, a different product from the PostgreSQL vendor.</param>
    /// <param name="exactProduct">The product field must be exactly the name (plus an optional version), e.g. "Ruby"
    /// but not "Ruby Driver".</param>
    public static VersionStatus Check(IReadOnlyCollection<AffectedProduct> affected, Regex productName, string installedVersion,
        bool exactProduct = false)
    {
        if (ParseVersion(installedVersion) is not { } installed)
            return VersionStatus.Unverified;

        var verdicts = affected
            .Where(p => IsProduct(p, productName, exactProduct))
            .Select(p => CheckProduct(p, installed))
            .ToList();

        if (verdicts.Count == 0)   // matched only by the summary text or the vendor name
            return affected.Count == 0 ? VersionStatus.Unverified : VersionStatus.OtherProduct;
        if (verdicts.Contains(VersionStatus.Affected)) return VersionStatus.Affected;
        return verdicts.All(v => v == VersionStatus.NotAffected) ? VersionStatus.NotAffected : VersionStatus.Unverified;
    }

    /// <summary>
    /// The closest version above yours that fixes the CVE, e.g. "7.1.4 or later" for rails 7.1.3 when the record
    /// says 7.1.0 ..&lt; 7.1.4 is affected. Taken from the end of the affected range your version is in, or from
    /// an "unaffected" version above yours. Null when the record lists no fix.
    /// </summary>
    public static string? FindFix(IReadOnlyCollection<AffectedProduct> affected, Regex productName, string installedVersion,
        bool exactProduct = false)
    {
        if (ParseVersion(installedVersion) is not { } installed) return null;

        var candidates = new List<(int[] Version, string Text, bool After)>();
        foreach (var v in affected.Where(p => IsProduct(p, productName, exactProduct)).SelectMany(p => p.Versions))
        {
            if (string.Equals(v.VersionType, "git", StringComparison.OrdinalIgnoreCase)) continue;
            var status = v.Status.ToLowerInvariant();

            if (status == "affected" && Contains(v, installed) == true)
            {
                // GitHub style ">= 8.1, < 8.1.4.1": the upper bound is the fix.
                if (ParseConstraints(v.Version) is { } constraints &&
                    constraints.FirstOrDefault(c => c.Op is "<" or "<=") is { Version: not null } upper)
                    candidates.Add((upper.Version, upper.Text, upper.Op == "<="));
                // "lessThan 7.1.4": 7.1.4 is the fix. "lessThanOrEqual 7.1.3": the fix is something after 7.1.3.
                else if (v.LessThan?.Trim() is { } lt && lt != "*" && ParseVersion(lt) is { } fixedIn)
                    candidates.Add((fixedIn, lt, false));
                else if (v.LessThanOrEqual?.Trim() is { } le && le != "*" && ParseVersion(le) is { } lastBad)
                    candidates.Add((lastBad, le, true));
                // Oracle "8.4.0-8.4.13": 8.4.13 is the last affected version.
                else if (DashRangePattern().Match(v.Version.Trim()) is { Success: true } dash
                         && ParseVersion(dash.Groups[2].Value) is { } dashHigh)
                    candidates.Add((dashHigh, dash.Groups[2].Value, true));
            }
            else if (status == "unaffected" && ParseVersion(v.Version) is { } safe && Compare(safe, installed) > 0)
            {
                candidates.Add((safe, v.Version.Trim(), false));
            }
        }

        if (candidates.Count == 0) return null;
        var best = candidates.OrderBy(c => c.Version, Comparer<int[]>.Create(Compare)).First();
        return best.After ? $"a version later than {best.Text}" : $"{best.Text} or later";
    }

    /// <summary>
    /// The product field must START with one of the component's names (after an optional vendor prefix):
    /// ".NET 10.0 installed on Linux" and "Microsoft .NET 10.0" are .NET, but "Telerik UI for .NET MAUI" is not.
    /// </summary>
    internal static bool IsProduct(AffectedProduct product, Regex productName, bool exact = false)
    {
        var name = product.Product.Trim();
        if (product.Vendor.Length > 0 && name.StartsWith(product.Vendor + " ", StringComparison.OrdinalIgnoreCase))
            name = name[(product.Vendor.Length + 1)..];
        var match = productName.Match(name);
        if (!match.Success || match.Index != 0) return false;
        return !exact || ExactRemainder().IsMatch(name[match.Length..]);
    }

    /// <summary>After the name: nothing, or just a version ("Ruby 3.4", "Ruby v3.4.1").</summary>
    [GeneratedRegex(@"^\s*(?:v?\d[\w.\-]*)?\s*$", RegexOptions.IgnoreCase)]
    private static partial Regex ExactRemainder();

    private static VersionStatus CheckProduct(AffectedProduct product, int[] installed)
    {
        bool affectedHit = false, unaffectedHit = false, usableData = false;

        foreach (var v in product.Versions)
        {
            var status = v.Status.ToLowerInvariant();
            if (status is not ("affected" or "unaffected")) continue;
            if (string.Equals(v.VersionType, "git", StringComparison.OrdinalIgnoreCase)) continue;

            var inRange = Contains(v, installed);
            if (inRange is null) continue;   // unusable entry ("n/a", git commit, ...)
            usableData = true;

            if (inRange == true)
            {
                if (status == "affected") affectedHit = true;
                else unaffectedHit = true;
            }
        }

        // An explicit "unaffected" for your version wins (e.g. a fix backported into an affected range).
        if (unaffectedHit) return VersionStatus.NotAffected;
        if (affectedHit) return VersionStatus.Affected;
        if (string.Equals(product.DefaultStatus, "affected", StringComparison.OrdinalIgnoreCase)) return VersionStatus.Affected;
        return usableData ? VersionStatus.NotAffected : VersionStatus.Unverified;
    }

    /// <summary>True/false when the entry is usable; null when it can't be interpreted.</summary>
    private static bool? Contains(AffectedVersion v, int[] installed)
    {
        // GitHub (GHSA) records put the whole range in "version": ">= 8.1, < 8.1.4.1", "< 2.2.25", "= 1.0.3".
        if (ParseConstraints(v.Version) is { } constraints)
            return constraints.Any(c => c.Version is null) ? null : constraints.All(c => Satisfies(installed, c));

        var upper = v.LessThan ?? v.LessThanOrEqual;
        if (upper is not null)
        {
            var from = IsOpenStart(v.Version) ? null : ParseVersion(v.Version);
            if (from is null && !IsOpenStart(v.Version)) return null;
            if (from is not null && Compare(installed, from) < 0) return false;

            if (upper.Trim() == "*") return true;
            if (ParseVersion(upper) is not { } to) return null;
            var cmp = Compare(installed, to);
            return v.LessThan is not null ? cmp < 0 : cmp <= 0;
        }

        var exact = v.Version.Trim();
        // Oracle records put an inclusive range in "version": "8.4.0-8.4.13" (not "8.4.0" with a "-13" suffix).
        if (DashRangePattern().Match(exact) is { Success: true } dash
            && ParseVersion(dash.Groups[1].Value) is { } low && ParseVersion(dash.Groups[2].Value) is { } high)
            return Compare(installed, low) >= 0 && Compare(installed, high) <= 0;
        if (WildcardPattern().Match(exact) is { Success: true } wildcard)
            return ParseVersion(wildcard.Groups[1].Value) is { } prefix && StartsWith(installed, prefix);
        return ParseVersion(exact) is { } version ? Compare(installed, version) == 0 : null;
    }

    private static bool IsOpenStart(string version) => version.Trim() is "0" or "*" or "";

    internal sealed record Constraint(string Op, int[]? Version, string Text);

    /// <summary>">= 8.1, < 8.1.4.1" → [(>=, 8.1), (<, 8.1.4.1)]. Null when the text has no comparison operator.</summary>
    internal static IReadOnlyList<Constraint>? ParseConstraints(string text)
    {
        var trimmed = text.Trim();
        if (!(trimmed.Contains('<') || trimmed.Contains('>') || trimmed.StartsWith('='))) return null;

        var result = new List<Constraint>();
        foreach (var part in trimmed.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var m = ConstraintPattern().Match(part);
            if (!m.Success) return [new Constraint("?", null, part)];
            var op = m.Groups[1].Value is "==" or "" ? "=" : m.Groups[1].Value;
            var versionText = m.Groups[2].Value.Trim();
            result.Add(new Constraint(op, ParseVersion(versionText), versionText));
        }
        return result;
    }

    private static bool Satisfies(int[] installed, Constraint c)
    {
        var cmp = Compare(installed, c.Version!);
        return c.Op switch
        {
            "<" => cmp < 0,
            "<=" => cmp <= 0,
            ">" => cmp > 0,
            ">=" => cmp >= 0,
            _ => cmp == 0,
        };
    }

    [GeneratedRegex(@"^[vV]?(\d+(?:\.\d+)+)\s*-\s*[vV]?(\d+(?:\.\d+)+)$")]
    private static partial Regex DashRangePattern();

    [GeneratedRegex(@"^(>=|<=|==|>|<|=)?\s*(\S+)$")]
    private static partial Regex ConstraintPattern();

    /// <summary>
    /// "v1.24.0-rc1" → [1, 24, 0]. Null when it isn't a plain dotted number (e.g. "n/a", a commit hash "3a5b...",
    /// or "1.0.2k"), so unknown formats are reported as unverified instead of being compared wrongly.
    /// </summary>
    internal static int[]? ParseVersion(string? text)
    {
        if (text is null) return null;
        var m = NumericPrefix().Match(text.Trim());
        if (!m.Success) return null;
        try
        {
            return m.Groups[1].Value.Split('.').Select(s => int.Parse(s, CultureInfo.InvariantCulture)).ToArray();
        }
        catch (OverflowException)
        {
            return null;
        }
    }

    internal static int Compare(int[] a, int[] b)
    {
        for (var i = 0; i < Math.Max(a.Length, b.Length); i++)
        {
            var x = i < a.Length ? a[i] : 0;
            var y = i < b.Length ? b[i] : 0;
            if (x != y) return x.CompareTo(y);
        }
        return 0;
    }

    private static bool StartsWith(int[] version, int[] prefix) =>
        version.Length >= prefix.Length && prefix.Select((p, i) => version[i] == p).All(x => x);

    [GeneratedRegex(@"^[vV]?(\d+(?:\.\d+)*)(?=$|[-+_ ~(]|\.[A-Za-z])")]
    private static partial Regex NumericPrefix();

    /// <summary>"1.24.x", "1.24.*", "1.24.X".</summary>
    [GeneratedRegex(@"^[vV]?(\d+(?:\.\d+)*)\.[xX*]$")]
    private static partial Regex WildcardPattern();
}
