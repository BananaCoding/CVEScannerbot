using CVEScanner.Core.Models;

namespace CVEScanner.Core.Notifications;

/// <summary>
/// A notification plugin. Sends the CVEs found in one scan somewhere
/// (MS Teams, Azure DevOps, Slack, email, ...).
/// </summary>
public interface INotifier
{
    /// <summary>Human-readable name used in logs, e.g. "MS Teams".</summary>
    string Name { get; }

    Task NotifyAsync(IReadOnlyList<CveRecord> cves, CancellationToken cancellationToken);
}

/// <summary>
/// Creates an <see cref="INotifier"/> from a notifiers[] entry in components.yml.
/// Register one factory per plugin type in <see cref="NotifierRegistry"/>.
/// </summary>
public interface INotifierFactory
{
    /// <summary>Value of 'type' in components.yml that selects this plugin, e.g. "teams".</summary>
    string Type { get; }

    INotifier Create(NotifierContext context);
}

/// <summary>What a factory gets to build its notifier.</summary>
public sealed class NotifierContext(IReadOnlyDictionary<string, string> settings, HttpClient httpClient)
{
    public IReadOnlyDictionary<string, string> Settings { get; } = settings;

    /// <summary>Shared HttpClient. Do not dispose.</summary>
    public HttpClient HttpClient { get; } = httpClient;

    public string? Get(string key) =>
        Settings.TryGetValue(key, out var v) && !string.IsNullOrWhiteSpace(v) ? v : null;

    public string GetRequired(string key) =>
        Get(key) ?? throw new NotifierConfigException($"Missing required setting '{key}'.");

    /// <summary>
    /// Reads a secret from the environment variable named by setting <paramref name="envKey"/>,
    /// or <paramref name="defaultEnvVar"/> when that setting is absent. Secrets never come from the YAML.
    /// </summary>
    public string GetSecretFromEnvironment(string envKey, string defaultEnvVar)
    {
        var envVar = Get(envKey) ?? defaultEnvVar;
        return Environment.GetEnvironmentVariable(envVar) is { Length: > 0 } value
            ? value
            : throw new NotifierConfigException($"Environment variable '{envVar}' is not set.");
    }
}

public sealed class NotifierConfigException(string message) : Exception(message);
