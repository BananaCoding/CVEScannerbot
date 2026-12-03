using System.CommandLine;
using CVEScanner.Cli;
using CVEScanner.Core.Configuration;
using CVEScanner.Core.Notifications;
using CVEScanner.Core.Output;
using CVEScanner.Core.Scanning;
using CVEScanner.Core.Sources;
using CVEScanner.Notifiers.AzureDevOps;
using CVEScanner.Notifiers.Teams;

Console.OutputEncoding = System.Text.Encoding.UTF8;

var registry = new NotifierRegistry()
    .Register(new TeamsNotifierFactory())
    .Register(new AzureDevOpsNotifierFactory());

// ---- scan ---------------------------------------------------------------
var configOption = new Option<FileInfo>("--config", "-c")
{
    Description = "Path to components.yml.",
    DefaultValueFactory = _ => new FileInfo("components.yml"),
};
var sinceOption = new Option<string>("--since", "-s")
{
    Description = "Look back this far: 30m, 24h, 7d (max ~30d), an ISO date, or 'auto' " +
                  "(in Azure Pipelines: continue from the last successful scan, so nothing is repeated or missed).",
    DefaultValueFactory = _ => "24h",
};
var dryRunOption = new Option<bool>("--dry-run") { Description = "Print results only; do not send notifications." };
var includeUpdatedOption = new Option<bool>("--include-updated")
{
    Description = "Also report older CVEs whose record changed in the window (e.g. newly scored). Default: newly published only.",
};
var failOnFindingsOption = new Option<bool>("--fail-on-findings")
{
    Description = "Exit with code 1 when matching CVEs are found (useful in CI pipelines).",
};
var projectDirOption = new Option<DirectoryInfo?>("--project-dir")
{
    Description = "Folder that versionFrom paths are relative to (default: the folder of components.yml). " +
                  "In a pipeline that checks out several repos, use the folder that contains them all.",
};
var outputOption = new Option<FileInfo?>("--output", "-o")
{
    Description = "Also write the report to this file (e.g. to publish as a pipeline artifact).",
};

var scan = new Command("scan", "Fetch recent CVEs from cve.org, filter by components.yml, and notify.")
{
    configOption, sinceOption, dryRunOption, includeUpdatedOption, failOnFindingsOption, outputOption, projectDirOption,
};
scan.SetAction(async (parse, ct) =>
{
    try
    {
        var configFile = parse.GetValue(configOption)!;
        // Versions with versionFrom are read from the project's files next to components.yml.
        var config = VersionDetector.Apply(ConfigLoader.LoadFile(configFile.FullName),
            parse.GetValue(projectDirOption)?.FullName ?? configFile.DirectoryName ?? Directory.GetCurrentDirectory(), Warn, Log);
        var dryRun = parse.GetValue(dryRunOption);

        using var http = HttpClientFactory.Create();
        var window = await ScanWindowResolver.ResolveAsync(
            parse.GetValue(sinceOption)!, DateTimeOffset.UtcNow, http, Environment.GetEnvironmentVariable, ct);
        var notifiers = dryRun ? [] : registry.CreateAll(config.Notifiers, http);
        var source = new CveOrgSource(http, Log);

        var sources = string.Join(" + ", new[]
        {
            config.Components.Any(c => c.Apt is null) ? source.Name : null,
            config.Components.Any(c => c.Apt is not null) ? $"OSV.dev ({config.Os})" : null,
        }.OfType<string>());
        Log($"Scanning {sources} {window.Description} for: {string.Join(", ", config.Components)} " +
            $"(severity >= {config.Filters.MinimumSeverity}){(dryRun ? " [dry run]" : "")}");

        var result = await new CveScanner(source, notifiers, Log, new OsvAptSource(http))
            .RunAsync(config, window.Since, dryRun, ct, includeUpdated: parse.GetValue(includeUpdatedOption), until: window.Until);
        var failures = result.NotifierFailures.ToList();

        // apt packages with a fix: propose the upgrade as a PR that changes the version in components.yml.
        foreach (var upgrade in result.Upgrades ?? [])
        {
            if (dryRun || !config.PullRequests)
            {
                Log($"{upgrade.Component}: upgrade to {upgrade.Target} fixes {string.Join(", ", upgrade.Cves.Select(c => c.Id).Distinct())}" +
                    (config.PullRequests ? " [dry run: no PR]" : ""));
                continue;
            }
            try
            {
                await AzureDevOpsPullRequests.FromEnvironment(http, configFile.FullName, Environment.GetEnvironmentVariable, Log)
                    .ProposeAsync(upgrade, ct);
            }
            catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or ConfigException)
            {
                failures.Add($"Pull request for {upgrade.Component.Name}: {ex.Message}");
                Log($"Pull request for {upgrade.Component.Name}: FAILED - {ex.Message}");
            }
        }

        var report = CveTextFormatter.FormatAll(result.Matches);
        Console.WriteLine();
        Console.WriteLine(report);
        Log($"Done: {result.Matches.Count} match(es) out of {result.ScannedCount} changed CVE(s).");

        if (parse.GetValue(outputOption) is { } outputFile)
        {
            outputFile.Directory?.Create();
            await File.WriteAllTextAsync(outputFile.FullName, report, ct);
            Log($"Report written to {outputFile.FullName}");
        }

        // Inside Azure Pipelines: show each finding as a warning on the run summary.
        if (AzurePipelines.IsRunning)
        {
            foreach (var line in AzurePipelines.LoggingCommands(result.Matches, failures))
                Console.WriteLine(line);

            // Remember this window: the next "--since auto" run starts where this one ended.
            if (window.AdvancesHistory && !dryRun && failures.Count == 0)
            {
                Console.WriteLine(AzurePipelines.AddBuildTag(PipelineHistory.ScannedTag));
                Log($"Marked this run as scanned up to {window.Until:u}.");
            }
        }

        if (failures.Count > 0) return ExitCodes.NotifierFailed;
        return result.Matches.Count > 0 && parse.GetValue(failOnFindingsOption) ? ExitCodes.FindingsFound : ExitCodes.Ok;
    }
    catch (Exception ex) when (ex is ConfigException or NotifierConfigException or FormatException)
    {
        Console.Error.WriteLine($"Configuration error: {ex.Message}");
        return ExitCodes.ConfigError;
    }
    catch (HttpRequestException ex)
    {
        Console.Error.WriteLine($"Request failed: {ex.Message}");
        return ExitCodes.SourceError;
    }
});

// ---- init ---------------------------------------------------------------
var initPathArg = new Argument<FileInfo>("path")
{
    Description = "Where to write the sample config.",
    DefaultValueFactory = _ => new FileInfo("components.yml"),
};
var init = new Command("init", "Create a sample components.yml.") { initPathArg };
init.SetAction(parse =>
{
    var file = parse.GetValue(initPathArg)!;
    if (file.Exists)
    {
        Console.Error.WriteLine($"{file.FullName} already exists; not overwriting.");
        return ExitCodes.ConfigError;
    }
    File.WriteAllText(file.FullName, SampleConfig.Yaml);
    Console.WriteLine($"Created {file.FullName}");
    return ExitCodes.Ok;
});

// ---- notifiers ----------------------------------------------------------
var listNotifiers = new Command("notifiers", "List available notifier plugins.");
listNotifiers.SetAction(_ =>
{
    foreach (var type in registry.RegisteredTypes) Console.WriteLine(type);
    return ExitCodes.Ok;
});

var root = new RootCommand("CVEScanner — watch cve.org for vulnerabilities in the components you use.")
{
    scan, init, listNotifiers,
};
return await root.Parse(args).InvokeAsync();

static void Log(string message) => Console.Error.WriteLine($"[{DateTime.Now:HH:mm:ss}] {message}");

static void Warn(string message)
{
    Log("WARNING: " + message);
    if (AzurePipelines.IsRunning) Console.WriteLine(AzurePipelines.Warning(message));
}
