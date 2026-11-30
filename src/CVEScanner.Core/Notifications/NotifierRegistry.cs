using CVEScanner.Core.Configuration;

namespace CVEScanner.Core.Notifications;

/// <summary>
/// Maps notifier 'type' names to factories. The CLI registers the built-in plugins.
/// Future: discover external plugin assemblies (AssemblyLoadContext) from a plugins folder.
/// </summary>
public sealed class NotifierRegistry
{
    private readonly Dictionary<string, INotifierFactory> _factories = new(StringComparer.OrdinalIgnoreCase);

    public NotifierRegistry Register(INotifierFactory factory)
    {
        _factories[factory.Type] = factory;
        return this;
    }

    public IReadOnlyCollection<string> RegisteredTypes => _factories.Keys;

    public IReadOnlyList<INotifier> CreateAll(IEnumerable<NotifierConfig> configs, HttpClient httpClient)
    {
        var notifiers = new List<INotifier>();
        foreach (var config in configs.Where(c => c.Enabled))
        {
            if (!_factories.TryGetValue(config.Type, out var factory))
                throw new NotifierConfigException(
                    $"Unknown notifier type '{config.Type}'. Available: {string.Join(", ", RegisteredTypes)}.");

            try
            {
                notifiers.Add(factory.Create(new NotifierContext(config.Settings, httpClient)));
            }
            catch (NotifierConfigException ex)
            {
                throw new NotifierConfigException($"Notifier '{config.Type}': {ex.Message}");
            }
        }
        return notifiers;
    }
}
