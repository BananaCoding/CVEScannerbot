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
        Assert.Equal("1.16.2-x86_64-linux", nokogiri.Version);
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
