using CVEScanner.Core.Models;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace CVEScanner.Core.Configuration;

public static class ConfigLoader
{
    private static readonly IDeserializer Deserializer = new DeserializerBuilder()
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .IgnoreUnmatchedProperties()
        .Build();

    public static ScannerConfig LoadFile(string path)
    {
        if (!File.Exists(path))
            throw new ConfigException($"Config file not found: {Path.GetFullPath(path)}");
        return Parse(File.ReadAllText(path));
    }

    public static ScannerConfig Parse(string yaml)
    {
        RawConfig raw;
        try
        {
            raw = Deserializer.Deserialize<RawConfig?>(yaml) ?? new RawConfig();
        }
        catch (YamlDotNet.Core.YamlException ex)
        {
            throw new ConfigException($"Invalid YAML: {ex.Message}", ex);
        }

        var config = new ScannerConfig
        {
            Components = raw.Components.Select(ToComponent).OfType<ComponentConfig>()
                .DistinctBy(c => (c.Name.ToUpperInvariant(), c.Version?.ToUpperInvariant(), c.VersionFrom, c.Apt))
                .ToList(),
            Filters = raw.Filters,
            Notifiers = raw.Notifiers,
            Os = string.IsNullOrWhiteSpace(raw.Os) ? null : raw.Os.Trim(),
            PullRequests = raw.PullRequests,
            CloseFixed = raw.CloseFixed,
        };
        Validate(config);
        return config;
    }

    /// <summary>"nginx" or { name: nginx, version: 1.24.0 }.</summary>
    private static ComponentConfig? ToComponent(object? item)
    {
        switch (item)
        {
            case string name:
                return string.IsNullOrWhiteSpace(name) ? null : new ComponentConfig(name.Trim());

            case IDictionary<object, object?> map:
                var fields = map.Where(kv => kv.Value is not IEnumerable<object>)
                    .ToDictionary(kv => kv.Key.ToString() ?? "", kv => kv.Value?.ToString()?.Trim(), StringComparer.OrdinalIgnoreCase);
                var products = map.FirstOrDefault(kv => string.Equals(kv.Key.ToString(), "products", StringComparison.OrdinalIgnoreCase)).Value switch
                {
                    null => null,
                    IEnumerable<object> list => list.Select(x => x?.ToString()?.Trim()).OfType<string>().Where(x => x.Length > 0).ToList(),
                    var single => [single.ToString()!.Trim()],
                };
                if (fields.GetValueOrDefault("name") is not { Length: > 0 } n)
                    throw new ConfigException("components: each mapping needs a 'name', e.g. { name: nginx, version: 1.24.0 }.");
                var version = fields.GetValueOrDefault("version");
                if (version is { Length: > 0 } && Filtering.VersionMatcher.ParseVersion(version) is null)
                    throw new ConfigException($"components: version '{version}' of {n} is not a dotted number like 1.24.0.");
                return new ComponentConfig(n, string.IsNullOrEmpty(version) ? null : version, products is { Count: > 0 } ? products : null,
                    VersionFrom: fields.GetValueOrDefault("versionFrom") is { Length: > 0 } from ? from : null,
                    Package: fields.GetValueOrDefault("package") is { Length: > 0 } package ? package : null,
                    ExactProduct: bool.TryParse(fields.GetValueOrDefault("exactProduct"), out var exact) && exact,
                    Apt: fields.GetValueOrDefault("apt") is { Length: > 0 } apt ? apt : null);

            case null:
                return null;

            default:
                throw new ConfigException("components: each entry must be a name or { name, version }.");
        }
    }

    private static void Validate(ScannerConfig config)
    {

        if (config.Components.Count == 0)
            throw new ConfigException("components: at least one component is required.");

        if (config.Filters.MinimumSeverity == Severity.Unknown)
            throw new ConfigException(
                $"filters.severity: '{config.Filters.Severity}' is not valid. Use None, Low, Medium, High or Critical.");

        foreach (var c in config.Components.Where(c => c.Apt is not null))
        {
            if (config.Os is null)
                throw new ConfigException($"components: {c.Name} has an apt version, so set 'os', e.g. os: Ubuntu:24.04:LTS.");
            if (c.Version is not null || c.VersionFrom is not null)
                throw new ConfigException($"components: {c.Name} has apt and version/versionFrom; use one.");
        }

        if (config.Notifiers.Any(n => string.IsNullOrWhiteSpace(n.Type)))
            throw new ConfigException("notifiers: every entry needs a 'type'.");
    }
}

/// <summary>components.yml as written; components may be strings or mappings.</summary>
internal sealed class RawConfig
{
    public List<object?> Components { get; set; } = [];
    public FilterConfig Filters { get; set; } = new();
    public List<NotifierConfig> Notifiers { get; set; } = [];
    public string? Os { get; set; }
    public bool PullRequests { get; set; }
    public bool CloseFixed { get; set; }
}

public sealed class ConfigException(string message, Exception? inner = null) : Exception(message, inner);
