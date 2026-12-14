# CVEScanner

A .NET command-line tool that watches [cve.org](https://www.cve.org/) for new vulnerabilities in the components you use and sends them to MS Teams, Azure DevOps or any other notifier plugin.

Inspired by [CVE-Notifier](https://github.com/agent3137/CVE-Notifier).

## Install

**As a .NET tool** (requires the [.NET 11 SDK or runtime](https://dotnet.microsoft.com/download/dotnet/11.0)):

```bash
dotnet tool install -g CVEScanner
```

**Without .NET**: download the standalone binary (.NET is built in) from the [latest release](https://github.com/BananaCoding/CVEScannerbot/releases/latest). Files: `cvescanner-linux-x64`, `cvescanner-linux-arm64`, `cvescanner-win-x64.exe`, plus `SHA256SUMS`.

```bash
curl -fsSL -o cvescanner https://github.com/BananaCoding/CVEScannerbot/releases/latest/download/cvescanner-linux-x64
chmod +x cvescanner
./cvescanner scan --config components.yml --dry-run
```

To pin a version, replace `latest/download` with `download/v0.4.0`.

## Usage

```bash
cvescanner init                      # writes a sample components.yml
cvescanner scan --dry-run            # print matches, send nothing
cvescanner scan --since 7d           # look back 7 days (max ~30d)
cvescanner scan --since auto         # in Azure Pipelines: continue from the last successful scan
cvescanner scan --include-updated    # also older CVEs whose record changed (e.g. newly scored)
cvescanner scan -c ./my.yml --fail-on-findings   # exit 1 if anything matched (CI)
cvescanner scan -o report.txt        # also write the report to a file
cvescanner notifiers                 # list available notifier plugins
```

### components.yml

```yaml
components:
  - name: nginx
    version: 1.24.0       # only CVEs that affect 1.24.0
  - name: PostgreSQL
    version: "16.2"
  - name: Ruby On Rails   # no version = any version
    products: [rails]     # extra names CVE records use for the product

filters:
  severity: "High"        # High = High and Critical
  includeUnscored: false
  includeUnverifiedVersions: true
  includeOtherProducts: false

notifiers:
  - type: teams
    settings:
      webhookUrlEnv: CVESCANNER_TEAMS_WEBHOOK
      # title: Duty Planner     # optional; in Azure Pipelines it defaults to the project name
  - type: azuredevops
    settings:
      organization: your-org
      project: your-project
      workItemType: User Story
      patEnv: AZDO_PAT
```

The Teams card's header names the project ("🚨 CVEScanner — SWAP Duty Planner: 3 new CVE(s) found"), so alerts from several projects in one chat can be told apart. In Azure Pipelines it also has an **Open the pipeline run** button.

#### Version check

When a component has a `version`, CVEScanner reads the CVE record's `affected` list (from the CNA and from CISA's ADP data) and compares versions by their numbers (`1.24` = `1.24.0` < `1.24.10`):

| Result | Meaning | Reported? |
|---|---|---|
| **affected** | your version is in an affected range (e.g. `1.20.0` to `< 1.25.3`, `1.24.x`, or listed exactly) | yes |
| **not affected** | the record has version data and your version is outside it (or listed as `unaffected`) | no |
| **not verified** | the record has no usable version data (`n/a`, commit hashes) | yes, marked "please check manually" |
| **other product** | the record's affected list names other products only (e.g. *pgjdbc*, or *psqlODBC* from the PostgreSQL vendor); your component is only mentioned in the text | no (set `includeOtherProducts: true` to show them, marked "likely not yours") |

Set `includeUnverifiedVersions: false` to report only **affected** CVEs. Many CVEs get their version data days after they are published, so also run with `--include-updated`: the CVE is reported when its record is updated to say your version is affected, not missed. With the Azure DevOps notifier, a CVE that already has a work item (open or closed) is not sent to any notifier again, so Teams posts each CVE once even when its record keeps changing. Versions are compared against the CVE's **product** name, not the vendor; if the records call your software something else, add it under `products:` (e.g. Ruby On Rails → `rails`, `actionpack`).

**Which version to upgrade to:** for an affected version, CVEScanner also says where the fix is, taken from the end of the affected range your version is in (or the first `unaffected` version above yours). It picks the closest fix in your release line, not the newest major version:

```
Version Check: Ruby On Rails 7.1.3 is affected, upgrade Ruby On Rails to 7.1.4 or later
```

When the record lists no fix yet, it says `is affected (no fixed version listed yet, check the references)`. CVEScanner never changes your code: a developer upgrades and runs the tests (Dependabot or Renovate can open upgrade PRs if you want that automated).

#### Versions read automatically from the project (`versionFrom`)

Instead of typing versions, point each component at the project file that already has it. CVEScanner reads it on every scan, so when developers upgrade (e.g. `bundle update rails`), the next scan uses the new version. No database, nothing to keep in sync.

```yaml
components:
  - name: Ruby On Rails
    products: [rails]
    versionFrom: Gemfile.lock        # "    rails (7.1.3)" under specs:
  - name: nginx
    versionFrom: Dockerfile          # "FROM nginx:1.24.0-alpine"
  - name: PostgreSQL
    package: postgres                # image/gem name, if different from name/products
    versionFrom: docker-compose.yml  # "image: postgres:16.2"
```

| File | What is read | Name looked up |
|---|---|---|
| `Gemfile.lock` (any `*.lock` in that format) | the installed gem version | `package`, else the first of `products`, else `name` |
| `Dockerfile` (`Dockerfile.*`, `*.dockerfile`) | `FROM` image tags | same |
| `docker-compose.yml` / `compose.yaml` (any `.yml`/`.yaml`) | `image:` tags | same |
| `.csproj` / `.props` (incl. `Directory.Packages.props`), or **a folder** of them | NuGet `PackageReference` / `PackageVersion` versions | same (e.g. `package: Azure.Identity`) |
| same, with `package: dotnet` | the .NET version from `<TargetFramework>` (`net10.0` → `10.0`) | |

.NET example (a whole solution folder; `bin`/`obj` are skipped):

```yaml
components:
  - name: .NET
    package: dotnet
    versionFrom: services/PriceCalculation
  - name: Azure Identity
    package: Azure.Identity
    versionFrom: services/PriceCalculation
```

NuGet only lists the packages a project references directly; for transitive packages also run `dotnet list package --vulnerable --include-transitive`.

- Paths are relative to `components.yml` (or to `--project-dir`) and must stay inside that folder. A pipeline that checks out several repos can pass `--project-dir $(Build.SourcesDirectory)` and use paths like `RepoA/services/...`, so one `components.yml` covers them all.
- Several versions in one file (e.g. two `postgres` images) are all checked.
- Dockerfile `ARG NAME=value` defaults are filled in, so `ARG RUBY_VERSION=4.0.10` + `FROM ruby:$RUBY_VERSION-slim` reads as `4.0.10`.
- Native gems listed once per platform in `Gemfile.lock` (`nokogiri (1.19.7-x86_64-linux-gnu)`, ...) count as one version.
- A typed `version:` wins over `versionFrom`.
- If the file or the name is missing, or the image isn't pinned (`latest`, `${VARIABLE}`), CVEScanner prints a warning (a pipeline warning in Azure DevOps) and checks **every** version of that component, so nothing is missed silently.
- Software that isn't in the project files (e.g. installed directly on a server) still needs a typed `version:`, or `apt:` for Ubuntu/Debian packages (below).

Version data is read in both forms CVE records use: CVE JSON ranges (`version` + `lessThan`) and GitHub advisory strings (`">= 8.1, < 8.1.4.1"`). Ruby-style pre-releases (`4.0.0.beta23`) compare as their numeric part.

A product name must **start with** the component name (`Microsoft .NET 10.0` is .NET; `Telerik UI for .NET MAUI` is not). Where that is still too loose, set `exactProduct: true`: e.g. for `Ruby`, so MongoDB's "Ruby Driver" is not taken for the Ruby language.

Running two versions? List the component twice, once per version. The result shows as `Version Check:` in the text report, the Teams card and the work item.

#### Server packages installed with apt (`apt`)

Ubuntu and Debian fix security bugs without changing the upstream version (nginx stays 1.24.0 for the whole of Ubuntu 24.04), so cve.org's version ranges don't fit them. For these, type the **apt package version** and the release; CVEScanner checks them against the distro's own data on [OSV.dev](https://osv.dev) (free, no key) and gives the package version that fixes them.

```yaml
os: Ubuntu:24.04:LTS                         # OSV ecosystem, e.g. Ubuntu:22.04:LTS, Debian:12
pullRequests: true                           # optional, Azure Pipelines only (below)
components:
  - { name: nginx, apt: 1.24.0-2ubuntu7.5 }
  - { name: mysql-8.0, apt: 8.0.39-0ubuntu0.24.04.2 }
```

`name` (or `package`) is the **source package**, which is what OSV lists. On the server:

```sh
dpkg-query -W -f='${source:Package} ${source:Version}\n' nginx mysql-server-8.0 openssl openssh-server
```

```
Version Check: nginx 1.24.0-2ubuntu7.5 is affected, upgrade nginx to 1.24.0-2ubuntu7.20 or later
```

- Every run asks OSV for all open CVEs of that version, so a fix published days after the CVE is still picked up. Alerts are sent only for records that changed in the scan window (`--since`), so the same CVE isn't posted every day.
- The severity is the distro's rating (Ubuntu priority), filtered by `filters.severity` as usual.
- Only apt packages configured? cve.org is not downloaded at all, so the scan takes seconds.

**Pull requests (`pullRequests: true`):** in Azure Pipelines, for each package with a fix, CVEScanner opens a PR into the branch the pipeline ran on that changes its `apt:` version to the fixed one (the highest fix among its CVEs at `filters.severity`). DevOps upgrades the server, checks the version, then merges the PR, so `components.yml` always says what the server runs.

- Branch `bug/cve-<package>-<version>`. A PR for the same package and version is never opened again (open, merged or abandoned); a newer fix opens a new PR and abandons the older open one.
- Uses `SYSTEM_ACCESSTOKEN` (no PAT). Give the project's Build Service **Contribute**, **Create branch** and **Contribute to pull requests** on the repository.
- `components.yml` must be in the repository the pipeline checks out (`$(Build.SourcesDirectory)`). With `--dry-run`, or without `pullRequests`, the upgrade is only printed.

#### Close fixed work items (`closeFixed`)

After an upgrade, change the version in `components.yml`; the next scan closes the work items it no longer applies to.

```yaml
closeFixed: true
components:
  - name: PostgreSQL
    version: "18.7"          # was 18.6: its open CVE work items are re-checked against 18.7
```

- Every run (not `--dry-run`) re-checks the open work items tagged `CVEScanner` that have a CVE ID in the title, for the components named in the title.
- It closes one only on a clear answer: the CVE record says every one of those versions is **not affected** or names **another product** (the component was only mentioned in the text; kept with `includeOtherProducts: true`), or, for `apt:` packages, OSV.dev no longer lists the CVE for the installed version. "Not verified", components no longer in the file, and records that can't be read stay open. So a "not verified" card closes by itself once the record gets version data that rules your version out.
- Closing sets the state to `closedState` (Azure DevOps notifier setting, default `Closed`; use `Done` for Scrum/Basic) and adds a comment, e.g. *Closed by CVEScanner: PostgreSQL 18.7 not affected.* Reopen it if that's wrong.

### Output

```
🚨 CVE-2026-12345 🚨
Summary: nginx ... allows remote attackers to ...
Severity: High - CVSS v3.1: 7.5
Published Time: 2026-11-20T14:02:11
Matched Components: nginx
Known Exploited (CISA KEV): No
Link: https://www.cve.org/CVERecord?id=CVE-2026-12345
References:
https://...
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | Matches found (only with `--fail-on-findings`) |
| 2 | Configuration error |
| 3 | CVE source unreachable |
| 4 | One or more notifiers failed |

## Secrets

Secrets never go in `components.yml` or in code. Each notifier reads its secret from an environment variable whose name you set in the config:

| Notifier | Default env var | What it holds |
|---|---|---|
| `teams` | `CVESCANNER_TEAMS_WEBHOOK` | Teams Workflows webhook URL |
| `azuredevops` | `AZDO_PAT` | Personal Access Token with *Work Items: Read & Write* |

In CI, store these as pipeline or GitHub secrets.

## Run on Azure DevOps Pipelines

A ready-to-copy sample is in [`samples/azure-devops/`](samples/azure-devops/):

- [`pipeline.yml`](samples/azure-devops/pipeline.yml) runs daily at 08:00 (Bangkok time), installs the tool, scans, notifies, and publishes `cve-report.txt` as an artifact. It can also be run manually, with options for look-back window, dry run, and failing the run on findings.
- [`components.yml`](samples/azure-devops/components.yml) is a config that uses the pipeline's own token for Azure DevOps work items.

The sample installs .NET 11 and the NuGet tool. For a project that doesn't use .NET, you can skip both: replace the install steps with a download of the standalone binary (see [Install](#install)) and run `./cvescanner` instead of `cvescanner`.

**Setup**

1. Copy both files into the repo you want to scan from (`components.yml` at the repo root), then **Pipelines > New pipeline > Existing Azure Pipelines YAML file**.
2. **Pipelines > Library > + Variable group** named `cvescanner-secrets`. Add `CVESCANNER_TEAMS_WEBHOOK` and click the lock icon so it's **secret**. Allow the pipeline to use the group. (The group must exist even if Teams is disabled; otherwise remove that line from `pipeline.yml`.)
3. For work items: **Project settings > Boards > Project configuration > Areas >** your area **> Security**. Give **`<Project> Build Service (<Org>)`** *Edit work items in this node*. If the work items go to a different project than the pipeline, also turn off *Limit job authorization scope to current project* in the project's pipeline settings.

In the run, every finding appears as a warning on the summary page and the step turns orange (*succeeded with issues*). It goes red only with `failOnFindings`, or when a notifier fails.

**Azure DevOps auth options** (`azuredevops` notifier):

| Where it runs | Settings | Secret |
|---|---|---|
| Azure Pipelines (recommended) | `patEnv: SYSTEM_ACCESSTOKEN`, `authScheme: Bearer` | `$(System.AccessToken)`: short-lived, nothing to store |
| Anywhere else | `patEnv: AZDO_PAT` (default), `authScheme: Basic` (default) | a PAT with *Work Items: Read & Write*, kept in a secret store |

**Where the work items go** (`azuredevops` notifier): one work item per CVE, of type `workItemType` (default `User Story`).

| Settings | Result |
|---|---|
| no `parent`, no `iterationPath` | in the backlog (use `User Story` or `Bug`: a `Task` with no parent shows in neither the backlog nor the taskboard) |
| `iterationPath: Project\Sprint 7` | in that sprint |
| `parent: 12345`, `workItemType: Task` | a child of work item 12345, in its area and sprint, so it shows in that row of the taskboard. Move the parent to the next sprint and new items follow it. `areaPath`/`iterationPath` in the config still win. |

With `parent`, the parent is read once per run, only when there is something to create. If it can't be read (wrong ID, deleted, no permission), the notifier fails and the run goes red.

### How it remembers what was already reported (no database, no state file)

The sample pipeline uses `--since auto`. The pipeline's own run history is the memory:

1. When a real scan (not `--dry-run`) finishes and every notifier succeeded, CVEScanner tags the run `cvescanner-scanned`.
2. The next run asks the Azure DevOps Build API for the latest tagged run of the same pipeline and scans from **that run's start time** up to **its own start time**.
3. cve.org's delta log lists each CVE as "new" exactly once, so back-to-back windows mean **no repeats and no gaps**:
   - a missed or failed day is caught up by the next run (up to ~30 days, the delta log's limit);
   - a failed notifier leaves the run untagged, so the next run retries that window (Teams may then show those CVEs again; Azure DevOps work items are still de-duplicated);
   - dry runs and manual runs with a fixed `--since` (e.g. `7d`) never move the window.

Needs `SYSTEM_ACCESSTOKEN: $(System.AccessToken)` in the scan step's `env` (already in the sample). Outside a pipeline, `auto` simply means the last 24h.

## How it works

1. **Source:** reads the CVE Program's official delta log ([CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5)) to find CVEs published in the scan window (`--since`, or `auto` in pipelines) (plus updated ones with `--include-updated`), then fetches each record from the public CVE Services API (`cveawg.mitre.org`).
2. **Filter:** whole-word, case-insensitive match of each component against the affected products and the summary. Keeps CVEs whose highest CVSS score (CNA or CISA ADP) is at or above `filters.severity`.
3. **apt packages:** components with `apt:` are checked on OSV.dev instead (see above), and with `pullRequests: true` their upgrades are proposed as PRs.
4. **Notify:** sends the matches to every enabled notifier plugin. One failing notifier does not stop the others.

> Note: many fresh CVEs have no CVSS score yet. Set `includeUnscored: true` to see them anyway.

## Writing a notifier plugin

Implement two interfaces from `CVEScanner.Core.Notifications`:

```csharp
public sealed class SlackNotifier(HttpClient http, Uri webhook) : INotifier
{
    public string Name => "Slack";
    public Task NotifyAsync(IReadOnlyList<CveRecord> cves, CancellationToken ct) { /* ... */ }
}

public sealed class SlackNotifierFactory : INotifierFactory
{
    public string Type => "slack";   // matches `type:` in components.yml
    public INotifier Create(NotifierContext ctx) =>
        new SlackNotifier(ctx.HttpClient, new Uri(ctx.GetSecretFromEnvironment("webhookUrlEnv", "SLACK_WEBHOOK")));
}
```

Then register it in `src/CVEScanner.Cli/Program.cs`. Loading external plugin DLLs at runtime is on the roadmap.

## Project layout

```
src/
  CVEScanner.Cli/                    # the dotnet tool (System.CommandLine)
  CVEScanner.Core/                   # config, models, cve.org and OSV.dev sources, filter, formatter, plugin interfaces
  CVEScanner.Notifiers.Teams/        # MS Teams plugin
  CVEScanner.Notifiers.AzureDevOps/  # Azure DevOps work item plugin, and the apt upgrade pull requests
tests/
  CVEScanner.Tests/                  # xUnit; all HTTP is faked, no network
```

## Development

```bash
dotnet build
dotnet test
dotnet run --project src/CVEScanner.Cli -- scan --dry-run
```

### Releasing to NuGet

Push a tag `vX.Y.Z`. The `release` workflow builds, tests, packs and pushes to nuget.org with **NuGet Trusted Publishing**: no long-lived API key is stored anywhere. It then builds the standalone binaries and attaches them to a GitHub release for the tag, using the workflow's own `GITHUB_TOKEN`.

One-time setup:

1. nuget.org → your profile → **Trusted Publishing** → Create: Repository Owner `BananaCoding`, Repository `CVEScannerbot`, Workflow File `release.yml`, Environment `nuget`.
2. GitHub → Settings → Secrets and variables → Actions → secret `NUGET_USER` = the nuget.org profile name (not the email) of the policy owner.
