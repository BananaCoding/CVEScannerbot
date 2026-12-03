using System.Text.RegularExpressions;

namespace CVEScanner.Core.Configuration;

/// <summary>
/// Changes one component's apt version in the text of components.yml, keeping everything else (comments, layout).
/// Handles both "- { name: nginx, apt: 1.24.0-2ubuntu7.5 }" and a block entry with "apt:" on a later line.
/// </summary>
public static partial class AptVersionEditor
{
    public static string SetAptVersion(string yaml, string componentName, string newVersion)
    {
        var newline = yaml.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var lines = yaml.Split(newline);
        var name = new Regex($@"\bname:\s*[""']?{Regex.Escape(componentName)}[""']?\s*(?:[,}}#]|$)");

        for (var i = 0; i < lines.Length; i++)
        {
            if (!name.IsMatch(lines[i])) continue;
            // The apt key is on this line or a later line of the same list item (before the next "- ").
            for (var j = i; j < lines.Length && (j == i || !ListItem().IsMatch(lines[j])); j++)
            {
                if (AptValue().Match(lines[j]) is not { Success: true } m) continue;
                lines[j] = lines[j][..m.Groups[1].Index] + newVersion + lines[j][(m.Groups[1].Index + m.Groups[1].Length)..];
                return string.Join(newline, lines);
            }
        }
        throw new ConfigException($"components: could not find the apt version of {componentName} to change.");
    }

    [GeneratedRegex(@"\bapt:\s*[""']?([^""'\s,}#]+)")]
    private static partial Regex AptValue();

    [GeneratedRegex(@"^\s*-\s")]
    private static partial Regex ListItem();
}
