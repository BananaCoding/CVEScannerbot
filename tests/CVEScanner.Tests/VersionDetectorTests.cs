using CVEScanner.Core.Configuration;

namespace CVEScanner.Tests;

public sealed class VersionDetectorTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("cvescanner-test-").FullName;
    private readonly List<string> _warnings = [];

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private void WriteFile(string name, string content) => File.WriteAllText(Path.Combine(_dir, name), content);

    private List<ComponentConfig> Apply(string yaml) =>
        VersionDetector.Apply(ConfigLoader.Parse(yaml), _dir, _warnings.Add).Components;

    private const string GemfileLock = """
        GEM
          remote: https://rubygems.org/
          specs:
            actionpack (7.1.3)
              rack (>= 2.2.4)
              rails-html-sanitizer (~> 1.6)
            nokogiri (1.16.2-x86_64-linux)
            rails (7.1.3)
              actionpack (= 7.1.3)

        PLATFORMS
          x86_64-linux

        DEPENDENCIES
          rails (~> 7.1)
        """;

    [Fact]
    public void Reads_gem_version_from_gemfile_lock()
    {
        WriteFile("Gemfile.lock", GemfileLock);

        var rails = Assert.Single(Apply("""
            components:
              - { name: Ruby On Rails, products: [rails], versionFrom: Gemfile.lock }
            """));

        Assert.Equal("7.1.3", rails.Version);   // the installed spec, not the "~> 7.1" constraint
        Assert.Empty(_warnings);
    }

    [Fact]
    public void Gem_with_platform_suffix_and_explicit_package()
    {
        WriteFile("Gemfile.lock", GemfileLock);
        var nokogiri = Assert.Single(Apply("components: [ { name: Nokogiri, package: nokogiri, versionFrom: Gemfile.lock } ]"));
        Assert.Equal("1.16.2", nokogiri.Version);   // platform suffix dropped
    }

    [Fact]
    public void Native_gem_listed_per_platform_counts_as_one_version()
    {
        WriteFile("Gemfile.lock", """
            GEM
              specs:
                nokogiri (1.19.7-aarch64-linux-gnu)
                  racc (~> 1.4)
                nokogiri (1.19.7-arm64-darwin)
                  racc (~> 1.4)
                nokogiri (1.19.7-x86_64-linux-gnu)
                  racc (~> 1.4)
            """);

        var nokogiri = Assert.Single(Apply("components: [ { name: nokogiri, versionFrom: Gemfile.lock } ]"));
        Assert.Equal("1.19.7", nokogiri.Version);
    }

    [Fact]
    public void Dockerfile_arg_defaults_are_filled_in()
    {
        // The Rails 8 default Dockerfile.
        WriteFile("Dockerfile", """
            # syntax=docker/dockerfile:1
            ARG RUBY_VERSION=4.0.10
            FROM docker.io/library/ruby:$RUBY_VERSION-slim AS base
            ARG NODE_VERSION
            FROM node:${NODE_VERSION} AS assets
            FROM base AS build
            """);

        var components = Apply("""
            components:
              - { name: Ruby, package: ruby, versionFrom: Dockerfile }
              - { name: Node.js, package: node, versionFrom: Dockerfile }
            """);

        Assert.Equal("4.0.10-slim", components[0].Version);
        Assert.Null(components[1].Version);                        // ARG without a default: not pinned
        Assert.Contains("${NODE_VERSION}", Assert.Single(_warnings));
    }

    [Fact]
    public void Reads_image_tag_from_dockerfile()
    {
        WriteFile("Dockerfile", """
            FROM --platform=linux/amd64 node:20.11 AS build
            RUN npm ci
            FROM docker.io/library/nginx:1.24.0-alpine@sha256:abc123 AS runtime
            COPY --from=build /app/dist /usr/share/nginx/html
            """);

        var nginx = Assert.Single(Apply("components: [ { name: nginx, versionFrom: Dockerfile } ]"));
        Assert.Equal("1.24.0-alpine", nginx.Version);
    }

    [Fact]
    public void Reads_image_tags_from_compose_and_keeps_each_version()
    {
        WriteFile("docker-compose.yml", """
            services:
              db:
                image: postgres:16.2
              reporting-db:
                image: "postgres:15.6"   # legacy
              cache:
                image: redis:7.2
            """);

        var postgres = Apply("components: [ { name: PostgreSQL, package: postgres, versionFrom: docker-compose.yml } ]");

        Assert.Equal(["16.2", "15.6"], postgres.Select(c => c.Version));
        Assert.All(postgres, c => Assert.Equal("PostgreSQL", c.Name));
    }

    [Theory]
    [InlineData("image: nginx:latest", "'latest'")]
    [InlineData("image: nginx", "'latest'")]
    [InlineData("image: nginx:${NGINX_VERSION}", "${NGINX_VERSION}")]
    public void Unpinned_image_warns_and_scans_all_versions(string line, string expected)
    {
        WriteFile("compose.yaml", "services:\n  web:\n    " + line + "\n");

        var nginx = Assert.Single(Apply("components: [ { name: nginx, versionFrom: compose.yaml } ]"));

        Assert.Null(nginx.Version);
        Assert.Contains(expected, Assert.Single(_warnings));
    }

    [Fact]
    public void Missing_file_or_package_warns_and_scans_all_versions()
    {
        WriteFile("Gemfile.lock", GemfileLock);

        var components = Apply("""
            components:
              - { name: nginx, versionFrom: Dockerfile }
              - { name: Sinatra, package: sinatra, versionFrom: Gemfile.lock }
            """);

        Assert.All(components, c => Assert.Null(c.Version));
        Assert.Contains(_warnings, w => w.Contains("'Dockerfile' not found"));
        Assert.Contains(_warnings, w => w.Contains("'sinatra' not found in Gemfile.lock"));
    }

    [Fact]
    public void Typed_version_wins_over_version_from()
    {
        WriteFile("Gemfile.lock", GemfileLock);
        var rails = Assert.Single(Apply("components: [ { name: rails, version: 7.0.8, versionFrom: Gemfile.lock } ]"));
        Assert.Equal("7.0.8", rails.Version);
    }

    [Fact]
    public void Version_from_must_stay_inside_the_project_folder()
    {
        var ex = Assert.Throws<ConfigException>(() => Apply("components: [ { name: nginx, versionFrom: ../outside/Dockerfile } ]"));
        Assert.Contains("inside the project folder", ex.Message);
    }

    [Fact]
    public void Unsupported_file_type_is_a_config_error()
    {
        WriteFile("versions.txt", "nginx 1.24.0");
        Assert.Throws<ConfigException>(() => Apply("components: [ { name: nginx, versionFrom: versions.txt } ]"));
    }

    // ---- .NET -------------------------------------------------------------

    private const string ApiCsproj = """
        <Project Sdk="Microsoft.NET.Sdk">
          <PropertyGroup>
            <TargetFramework>net10.0</TargetFramework>
          </PropertyGroup>
          <ItemGroup>
            <PackageReference Include="Azure.Identity" Version="1.21.0" />
            <PackageReference Include="Microsoft.EntityFrameworkCore.Design" Version="10.0.9">
              <PrivateAssets>all</PrivateAssets>
            </PackageReference>
            <PackageReference Include="Newtonsoft.Json">
              <Version>13.0.3</Version>
            </PackageReference>
          </ItemGroup>
        </Project>
        """;

    private void WriteProject(string relativePath, string content)
    {
        var full = Path.Combine(_dir, relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllText(full, content);
    }

    [Fact]
    public void Reads_nuget_versions_from_csproj()
    {
        WriteProject("Api/Api.csproj", ApiCsproj);

        var components = Apply("""
            components:
              - { name: Azure Identity, package: Azure.Identity, versionFrom: Api/Api.csproj }
              - { name: Newtonsoft.Json, versionFrom: Api/Api.csproj }
            """);

        Assert.Equal(["1.21.0", "13.0.3"], components.Select(c => c.Version));   // attribute and <Version> child
        Assert.Empty(_warnings);
    }

    [Fact]
    public void Reads_dotnet_version_from_target_framework()
    {
        WriteProject("Api/Api.csproj", ApiCsproj);
        WriteProject("Legacy/Legacy.csproj",
            "<Project><PropertyGroup><TargetFrameworks>net8.0;netstandard2.0;net48</TargetFrameworks></PropertyGroup></Project>");

        var dotnet = Apply("components: [ { name: .NET, package: dotnet, versionFrom: . } ]");

        // net10.0 and net8.0; netstandard2.0 and net48 (.NET Framework) are not ".NET" versions.
        Assert.Equal(["10.0", "8.0"], dotnet.Select(c => c.Version).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Folder_reads_every_project_and_central_package_versions_but_skips_bin_obj()
    {
        WriteProject("src/Api/Api.csproj", ApiCsproj);
        WriteProject("src/Data/Data.csproj",
            """<Project><ItemGroup><PackageReference Include="azure.identity" Version="1.21.0" /></ItemGroup></Project>""");
        WriteProject("Directory.Packages.props",
            """<Project><ItemGroup><PackageVersion Include="Azure.Identity" Version="1.20.0" /></ItemGroup></Project>""");
        WriteProject("src/Api/obj/project.assets.props",
            """<Project><ItemGroup><PackageReference Include="Azure.Identity" Version="0.0.1" /></ItemGroup></Project>""");

        var identity = Apply("components: [ { name: Azure Identity, package: Azure.Identity, versionFrom: . } ]");

        Assert.Equal(["1.20.0", "1.21.0"], identity.Select(c => c.Version).Order(StringComparer.Ordinal));
    }

    [Theory]
    [InlineData("$(AzureSdkVersion)")]
    [InlineData("[1.0,2.0)")]
    public void Msbuild_property_or_range_warns_and_scans_all_versions(string version)
    {
        WriteProject("Api.csproj", $"""<Project><ItemGroup><PackageReference Include="Azure.Identity" Version="{version}" /></ItemGroup></Project>""");

        var identity = Assert.Single(Apply("components: [ { name: Azure Identity, package: Azure.Identity, versionFrom: Api.csproj } ]"));

        Assert.Null(identity.Version);
        Assert.Contains(version, Assert.Single(_warnings));
    }

    [Fact]
    public void Base_directory_can_hold_several_repos()
    {
        // --project-dir pointing at the folder where a pipeline checked out several repos.
        WriteProject("RepoA/services/Api.csproj", ApiCsproj);
        WriteProject("RepoB/Worker.csproj",
            """<Project><ItemGroup><PackageReference Include="Azure.Identity" Version="1.13.2" /></ItemGroup></Project>""");

        var identity = Apply("""
            components:
              - { name: Azure Identity, package: Azure.Identity, versionFrom: RepoA }
              - { name: Azure Identity, package: Azure.Identity, versionFrom: RepoB }
            """);

        Assert.Equal(["1.21.0", "1.13.2"], identity.Select(c => c.Version));
    }

    [Fact]
    public void Upgrade_in_the_file_is_picked_up_on_the_next_scan()
    {
        const string yaml = "components: [ { name: rails, versionFrom: Gemfile.lock } ]";

        WriteFile("Gemfile.lock", GemfileLock);
        Assert.Equal("7.1.3", Assert.Single(Apply(yaml)).Version);

        WriteFile("Gemfile.lock", GemfileLock.Replace("rails (7.1.3)", "rails (7.1.4)"));   // bundle update rails
        Assert.Equal("7.1.4", Assert.Single(Apply(yaml)).Version);
    }
}
