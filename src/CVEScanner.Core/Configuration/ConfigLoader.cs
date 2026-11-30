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
        ScannerConfig config;
        try
        {
            config = Deserializer.Deserialize<ScannerConfig?>(yaml) ?? new ScannerConfig();
        }
        catch (YamlDotNet.Core.YamlException ex)
        {
            throw new ConfigException($"Invalid YAML: {ex.Message}", ex);
        }

        Validate(config);
        return config;
    }

    private static void Validate(ScannerConfig config)
    {
        config.Components = config.Components
            .Where(c => !string.IsNullOrWhiteSpace(c))
            .Select(c => c.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (config.Components.Count == 0)
            throw new ConfigException("components: at least one component is required.");

        if (config.Filters.MinimumSeverity == Severity.Unknown)
            throw new ConfigException(
                $"filters.severity: '{config.Filters.Severity}' is not valid. Use None, Low, Medium, High or Critical.");

        if (config.Notifiers.Any(n => string.IsNullOrWhiteSpace(n.Type)))
            throw new ConfigException("notifiers: every entry needs a 'type'.");
    }
}

public sealed class ConfigException(string message, Exception? inner = null) : Exception(message, inner);
