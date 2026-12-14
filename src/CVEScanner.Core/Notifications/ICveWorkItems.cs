namespace CVEScanner.Core.Notifications;

/// <summary>
/// A notifier that keeps one open item per CVE (e.g. Azure DevOps work items) and can close it.
/// Used by closeFixed: items whose CVE the current versions no longer have are closed.
/// </summary>
public interface ICveWorkItems
{
    /// <summary>Open items this tool created.</summary>
    Task<IReadOnlyList<OpenCveWorkItem>> GetOpenAsync(CancellationToken cancellationToken);

    Task CloseAsync(OpenCveWorkItem item, string reason, CancellationToken cancellationToken);

    /// <summary>True when the CVE already has an item (open or closed; a Removed one doesn't count).</summary>
    Task<bool> ExistsAsync(string cveId, CancellationToken cancellationToken);
}

/// <param name="Title">e.g. "[High] CVE-2026-1: PostgreSQL 18.6": the components after ": " are the ones it was opened for.</param>
public sealed record OpenCveWorkItem(int Id, string CveId, string Title)
{
    /// <summary>"PostgreSQL 18.6", ... from the title.</summary>
    public IReadOnlyList<string> Components =>
        Title.IndexOf(": ", StringComparison.Ordinal) is var i and >= 0
            ? Title[(i + 2)..].Split(", ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            : [];

    /// <summary>True when the item was opened for this component (its name, with or without a version).</summary>
    public bool IsFor(string componentName) => Components.Any(c =>
        c.Equals(componentName, StringComparison.OrdinalIgnoreCase) ||
        c.StartsWith(componentName + " ", StringComparison.OrdinalIgnoreCase));
}
