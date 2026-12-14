using System.Text.RegularExpressions;
using CVEScanner.Core.Filtering;

namespace CVEScanner.Core.Configuration;

/// <summary>
/// Fills in component versions from the project's own files (no database, nothing to type):
/// <list type="bullet">
/// <item>Gemfile.lock: the installed gem, e.g. "    rails (7.1.3)"</item>
/// <item>Dockerfile: the base image tag, e.g. "FROM nginx:1.24.0-alpine"</item>
/// <item>docker-compose.yml / compose.yaml: image tags, e.g. "image: postgres:16.2"</item>
/// <item>.csproj / .props (or a folder of them): NuGet versions, e.g. &lt;PackageReference Include="Azure.Identity" Version="1.21.0" /&gt;,
/// and with package "dotnet" the .NET version from &lt;TargetFramework&gt;</item>
/// </list>
/// When developers upgrade, these files change, so the next scan uses the new version automatically.
/// If a version can't be found, the component is scanned for every version and a warning is reported.
/// </summary>
public static partial class VersionDetector
{
    /// <param name="baseDirectory">Folder that versionFrom paths are relative to (the components.yml folder, or --project-dir).</param>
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

        return new ScannerConfig
        {
            Components = resolved, Filters = config.Filters, Notifiers = config.Notifiers,
            Os = config.Os, PullRequests = config.PullRequests, CloseFixed = config.CloseFixed,
        };
    }

    /// <summary>Distinct versions of <paramref name="package"/> found in the file, or a reason why none were found.</summary>
    internal static (IReadOnlyList<string> Versions, string? Problem) Detect(string baseDirectory, string relativePath, string package)
    {
        var root = Path.GetFullPath(baseDirectory).TrimEnd(Path.DirectorySeparatorChar);
        var path = Path.GetFullPath(Path.Combine(root, relativePath)).TrimEnd(Path.DirectorySeparatorChar);
        var insideRoot = string.Equals(path, root, StringComparison.OrdinalIgnoreCase) ||
                         path.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        if (!insideRoot)
            throw new ConfigException($"components: versionFrom '{relativePath}' must be inside the project folder {root}.");

        IEnumerable<string> found;
        if (Directory.Exists(path))
        {
            // A folder: every .NET project/props file under it (e.g. a whole solution folder).
            found = DotNetProjectFiles(path).SelectMany(f => DotNetVersions(f, package)).ToList();
        }
        else if (!File.Exists(path))
        {
            return ([], $"versionFrom '{relativePath}' not found.");
        }
        else
        {
            var name = Path.GetFileName(path);
            if (IsDotNetProjectFile(name))
                found = DotNetVersions(path, package);
            else if (name.EndsWith(".lock", StringComparison.OrdinalIgnoreCase))
                found = GemVersions(File.ReadAllLines(path), package);
            else if (name.StartsWith("Dockerfile", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".dockerfile", StringComparison.OrdinalIgnoreCase))
                found = ImageTags(SubstituteDockerArgs(File.ReadAllLines(path)).Select(l => DockerFrom().Match(l)), package);
            else if (name.EndsWith(".yml", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase))
                found = ImageTags(File.ReadAllLines(path).Select(l => ComposeImage().Match(l)), package);
            else
                throw new ConfigException(
                    $"components: versionFrom '{relativePath}' is not supported. Use a .csproj/.props file or folder, " +
                    "Gemfile.lock, a Dockerfile or a docker-compose .yml file.");
        }

        var tags = found.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (tags.Count == 0)
            return ([], $"'{package}' not found in {relativePath}.");

        var bad = tags.FirstOrDefault(t => VersionMatcher.ParseVersion(t) is null);
        if (bad is not null)
            return ([], $"'{package}' in {relativePath} has no fixed version number ('{bad}'), e.g. 'latest', " +
                        "a ${VARIABLE}, a $(MSBuildProperty) or a version range.");

        return (tags, null);
    }

    /// <summary>Package name that reads the .NET version from &lt;TargetFramework&gt; ("net10.0" → "10.0").</summary>
    public const string DotNetRuntimePackage = "dotnet";

    private static readonly string[] DotNetProjectExtensions = [".csproj", ".fsproj", ".vbproj", ".props", ".targets"];
    private static readonly string[] SkippedFolders = ["bin", "obj", ".git", "node_modules", ".vs"];

    private static bool IsDotNetProjectFile(string fileName) =>
        DotNetProjectExtensions.Any(ext => fileName.EndsWith(ext, StringComparison.OrdinalIgnoreCase));

    private static IEnumerable<string> DotNetProjectFiles(string folder)
    {
        foreach (var file in Directory.EnumerateFiles(folder).Where(f => IsDotNetProjectFile(Path.GetFileName(f))))
            yield return file;
        foreach (var sub in Directory.EnumerateDirectories(folder)
                     .Where(d => !SkippedFolders.Contains(Path.GetFileName(d), StringComparer.OrdinalIgnoreCase)))
        foreach (var file in DotNetProjectFiles(sub))
            yield return file;
    }

    /// <summary>
    /// NuGet versions from &lt;PackageReference Include="X" Version="1.2.3" /&gt; (or Update=, or a &lt;Version&gt; child),
    /// and central package management &lt;PackageVersion Include="X" Version="1.2.3" /&gt; in Directory.Packages.props.
    /// With package "dotnet": the .NET version from &lt;TargetFramework(s)&gt;, e.g. net10.0 → 10.0.
    /// </summary>
    private static IEnumerable<string> DotNetVersions(string file, string package)
    {
        System.Xml.Linq.XDocument doc;
        try
        {
            doc = System.Xml.Linq.XDocument.Load(file);
        }
        catch (System.Xml.XmlException ex)
        {
            throw new ConfigException($"components: versionFrom file '{file}' is not valid XML: {ex.Message}", ex);
        }

        var elements = doc.Descendants().ToList();

        if (string.Equals(package, DotNetRuntimePackage, StringComparison.OrdinalIgnoreCase))
        {
            return elements
                .Where(e => e.Name.LocalName is "TargetFramework" or "TargetFrameworks")
                .SelectMany(e => e.Value.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                .Select(tfm => TargetFrameworkVersion().Match(tfm))
                .Where(m => m.Success)
                .Select(m => m.Groups[1].Value)
                .ToList();
        }

        return elements
            .Where(e => e.Name.LocalName is "PackageReference" or "PackageVersion")
            .Where(e => string.Equals((string?)e.Attribute("Include") ?? (string?)e.Attribute("Update"), package,
                StringComparison.OrdinalIgnoreCase))
            .Select(e => ((string?)e.Attribute("Version") ?? e.Elements().FirstOrDefault(c => c.Name.LocalName == "Version")?.Value)?.Trim())
            .OfType<string>()
            .Where(v => v.Length > 0)
            .ToList();
    }

    /// <summary>"net10.0", "net8.0-windows" → 10.0 / 8.0. Not "netstandard2.0" or "net48" (.NET Framework).</summary>
    [GeneratedRegex(@"^net(\d{1,2}\.\d+)(?:-.*)?$", RegexOptions.IgnoreCase)]
    private static partial Regex TargetFrameworkVersion();

    /// <summary>Gemfile.lock lists installed gems as exactly 4 spaces + "name (version)" under "specs:".</summary>
    /// <remarks>
    /// Native gems are listed once per platform ("nokogiri (1.19.7-x86_64-linux-gnu)", "... -arm64-darwin");
    /// the platform suffix is dropped so they count as one version. RubyGems versions never contain "-".
    /// </remarks>
    private static IEnumerable<string> GemVersions(IEnumerable<string> lines, string gem) =>
        lines.Select(l => GemSpec().Match(l))
             .Where(m => m.Success && string.Equals(m.Groups[1].Value, gem, StringComparison.OrdinalIgnoreCase))
             .Select(m => m.Groups[2].Value.Trim().Split('-')[0]);

    /// <summary>
    /// Fills in $NAME / ${NAME} from the Dockerfile's own "ARG NAME=default" lines, so
    /// "ARG RUBY_VERSION=4.0.10" + "FROM ruby:$RUBY_VERSION-slim" reads as ruby:4.0.10-slim.
    /// An ARG without a default stays as it is (and is then reported as not pinned).
    /// </summary>
    private static IEnumerable<string> SubstituteDockerArgs(IEnumerable<string> lines)
    {
        var args = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in lines)
        {
            var arg = DockerArg().Match(line);
            if (arg.Success)
            {
                args[arg.Groups[1].Value] = arg.Groups[2].Value.Trim().Trim('"', '\'');
                yield return line;
                continue;
            }

            yield return DockerVariable().Replace(line, v =>
            {
                var name = v.Groups[1].Success ? v.Groups[1].Value : v.Groups[2].Value;
                return args.TryGetValue(name, out var value) ? value : v.Value;
            });
        }
    }

    [GeneratedRegex(@"^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(\S+)", RegexOptions.IgnoreCase)]
    private static partial Regex DockerArg();

    [GeneratedRegex(@"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")]
    private static partial Regex DockerVariable();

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
