using System.Text.RegularExpressions;
using CVEScanner.Core.Filtering;

namespace CVEScanner.Core.Configuration;

/// <summary>
/// Fills in component versions from the project's own files (no database, nothing to type):
/// <list type="bullet">
/// <item>Gemfile.lock: the installed gem, e.g. "    rails (7.1.3)"</item>
/// <item>Dockerfile: the base image tag, e.g. "FROM nginx:1.24.0-alpine"</item>
/// <item>docker-compose.yml / compose.yaml: image tags, e.g. "image: postgres:16.2"</item>
/// </list>
/// When developers upgrade, these files change, so the next scan uses the new version automatically.
/// If a version can't be found, the component is scanned for every version and a warning is reported.
/// </summary>
public static partial class VersionDetector
{
    /// <param name="baseDirectory">Folder that versionFrom paths are relative to (the components.yml folder).</param>
    /// <param name="warn">Receives a message for each version that could not be detected.</param>
    /// <param name="log">Receives a message for each detected version.</param>
    public static ScannerConfig Apply(ScannerConfig config, string baseDirectory, Action<string> warn, Action<string>? log = null)
    {
        var resolved = new List<ComponentConfig>();
        foreach (var component in config.Components)
        {
            if (component.VersionFrom is null || component.Version is not null)   // a typed version always wins
            {
                resolved.Add(component);
                continue;
            }

            var package = component.Package ?? component.Products?.FirstOrDefault() ?? component.Name;
            var (versions, problem) = Detect(baseDirectory, component.VersionFrom, package);
            if (problem is not null)
            {
                warn($"{component.Name}: {problem} Scanning all versions of {component.Name}.");
                resolved.Add(component);
                continue;
            }

            foreach (var version in versions)
            {
                log?.Invoke($"{component.Name}: version {version} (from {component.VersionFrom}).");
                resolved.Add(component with { Version = version });
            }
        }

        return new ScannerConfig { Components = resolved, Filters = config.Filters, Notifiers = config.Notifiers };
    }

    /// <summary>Distinct versions of <paramref name="package"/> found in the file, or a reason why none were found.</summary>
    internal static (IReadOnlyList<string> Versions, string? Problem) Detect(string baseDirectory, string relativePath, string package)
    {
        var root = Path.GetFullPath(baseDirectory);
        var path = Path.GetFullPath(Path.Combine(root, relativePath));
        if (!path.StartsWith(root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new ConfigException($"components: versionFrom '{relativePath}' must be inside the project folder {root}.");

        if (!File.Exists(path))
            return ([], $"versionFrom file '{relativePath}' not found.");

        var name = Path.GetFileName(path);
        var lines = File.ReadAllLines(path);
        IEnumerable<string> found;
        if (name.EndsWith(".lock", StringComparison.OrdinalIgnoreCase))
            found = GemVersions(lines, package);
        else if (name.StartsWith("Dockerfile", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".dockerfile", StringComparison.OrdinalIgnoreCase))
            found = ImageTags(lines.Select(l => DockerFrom().Match(l)), package);
        else if (name.EndsWith(".yml", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase))
            found = ImageTags(lines.Select(l => ComposeImage().Match(l)), package);
        else
            throw new ConfigException(
                $"components: versionFrom '{relativePath}' is not supported. Use Gemfile.lock, a Dockerfile or a docker-compose .yml file.");

        var tags = found.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (tags.Count == 0)
            return ([], $"'{package}' not found in {relativePath}.");

        var bad = tags.FirstOrDefault(t => VersionMatcher.ParseVersion(t) is null);
        if (bad is not null)
            return ([], $"'{package}' in {relativePath} has no pinned version ('{bad}'). Pin one, e.g. {package}:1.2.3.");

        return (tags, null);
    }

    /// <summary>Gemfile.lock lists installed gems as exactly 4 spaces + "name (version)" under "specs:".</summary>
    private static IEnumerable<string> GemVersions(IEnumerable<string> lines, string gem) =>
        lines.Select(l => GemSpec().Match(l))
             .Where(m => m.Success && string.Equals(m.Groups[1].Value, gem, StringComparison.OrdinalIgnoreCase))
             .Select(m => m.Groups[2].Value.Trim());

    /// <summary>"docker.io/library/nginx:1.24.0-alpine@sha256:..." → "1.24.0-alpine" when the image name is "nginx".</summary>
    private static IEnumerable<string> ImageTags(IEnumerable<Match> matches, string image)
    {
        foreach (var m in matches.Where(m => m.Success))
        {
            var reference = m.Groups[1].Value.Split('@')[0];
            var lastSlash = reference.LastIndexOf('/');
            var nameAndTag = reference[(lastSlash + 1)..];
            var colon = nameAndTag.IndexOf(':');
            var name = colon < 0 ? nameAndTag : nameAndTag[..colon];
            if (!string.Equals(name, image, StringComparison.OrdinalIgnoreCase)) continue;
            yield return colon < 0 ? "latest" : nameAndTag[(colon + 1)..];
        }
    }

    [GeneratedRegex(@"^ {4}([A-Za-z0-9_.\-]+) \(([^)]+)\)\s*$")]
    private static partial Regex GemSpec();

    /// <summary>FROM [--platform=...] image[:tag] [AS name]</summary>
    [GeneratedRegex(@"^\s*FROM\s+(?:--\S+\s+)*(\S+)", RegexOptions.IgnoreCase)]
    private static partial Regex DockerFrom();

    [GeneratedRegex(@"^\s*image:\s*[""']?([^""'\s#]+)")]
    private static partial Regex ComposeImage();
}
