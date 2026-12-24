# Internal package names

Looking a package up on a public registry tells that registry its name. So does a package manager that resolves it. When you tell cdxgen which names belong to your organization, it sends those names only to hosts you trust.

```shell
cdxgen -t js \
  --internal-package-prefix @acme/ \
  --internal-registry https://npm.corp.example/ \
  -o bom.json .
```

## What is protected

Four rules apply while at least one pattern is in force.

1. cdxgen's own requests that name an internal package go only to trusted hosts, redirects included. The same applies to requests made by the cdxrs fetch helper.
2. An internal component is not enriched from any other host, and cdxgen does not read its disk cache for it.
3. A package tool that cdxgen runs is shown to keep internal names on trusted hosts, is given settings for the run that make it do so, or is skipped.
4. Patterns and trusted hosts are never written to the BOM, the egress report or an error message.

The BOM still lists internal components, because that is its purpose. Use `--exclude` or the other filters to leave them out.

## What is not protected

Build scripts, lifecycle scripts, plugins and extensions are programs, and they can open their own connections. This covers `setup.py`, `build.rs`, npm install scripts, Maven plugins, Gradle and sbt build definitions, MSBuild targets and Composer plugins. cdxgen checks how a package tool is configured, not what the code it runs does. For a project you do not trust, restrict the network of the whole run, or do not install dependencies.

Other limits:

- A private registry that forwards unknown names to a public upstream asks that upstream about your names. cdxgen cannot see that hop. See [Registry side](#registry-side).
- Requests from the machine that are not cdxgen's, such as an IDE or a registry mirror daemon, are outside its reach.
- Data that a build already downloaded into `node_modules`, `site-packages` or a local Maven repository is read as the project's own. If the build installed a public package under an internal name, the BOM describes that package. The [audit rules](#audit-rules) find this where a lock file records the source.
- Unless secure mode or server mode is on, a registry that the scanned project's own configuration routes a name to is trusted for that run. Scan third-party code in secure mode.
- Unicode is not normalized beyond lowercasing, so a look-alike of an internal name is a different name. It is reported by the audit, not withheld.

## Patterns

Give patterns with `--internal-package-prefix` (repeatable, or separated by commas), `--internal-package-prefix-file`, `CDXGEN_INTERNAL_PACKAGE_PREFIX`, `CDXGEN_INTERNAL_PACKAGE_PREFIX_FILE`, or `internal-package-prefix` in a project configuration file. Patterns from all sources are combined. Nothing removes a pattern that another source added.

A pattern is a name prefix (`acme-`, `@acme/`, `com.acme.`), or uses `*` for any run of characters, in which case it must match the whole name (`*acme*`). Without `pkg:` it applies to every package type, and `acme` also matches the npm scope `@acme`. With `pkg:` and a purl type it applies to that type only: `pkg:npm/@acme/`, `pkg:maven/com.acme`, `pkg:pypi/acme-`, `pkg:golang/git.acme.corp/`, `pkg:nuget/Acme.`, `pkg:docker/acme/`. Versions, qualifiers and subpaths are not allowed.

Names are compared without case. PyPI treats `-`, `_` and `.` as one separator, and Cargo treats `_` as `-`. A prefix that matches too much costs a missing license, not a leaked name, so anchor a prefix at a separator when you need to be exact.

A pattern file is UTF-8 with one pattern per line. Empty lines and lines that start with `#` are skipped. A list of many patterns belongs in a file, because environment variables have a size limit. An invalid pattern of the operator ends the run before anything is asked of a registry, and the message gives the position, not the text.

A typed pattern limits which tools are checked. An untyped pattern concerns every ecosystem, so prefer typed patterns when a tool is skipped for names it can never see.

## Trusted hosts

A host receives internal names when it is:

- named by `--internal-registry` or `CDXGEN_INTERNAL_REGISTRY` (a URL or a host name, with a port to limit it to that port),
- the host of a registry base URL variable such as `NPM_URL`, `PYPI_URL` or `MAVEN_CENTRAL_URL`, when it is not a public registry,
- a registry that your own configuration (user-level `.npmrc`, `NuGet.Config` and so on) routes internal names to,
- a registry that the project's configuration routes internal names to, except in secure mode, in server mode and in `cdx-audit`. A registry that is configured only inside a scanned container image is never trusted.

A public registry is trusted only when `--internal-registry` names it. An organization that keeps private repositories on github.com may want to trust `api.github.com` and supply a token.

The host of what you typed as the thing to scan, such as a git URL or an image reference, may be asked about that thing and nothing else.

## Detection

Detection is on by default. cdxgen reads the configuration of the project and of the operator, and treats a name as internal when it is routed to one non-public registry and nowhere else. A mirror of everything, an extra or fallback index and a `resolved` URL in a lock file are not such routes.

| Configuration | What becomes internal |
| --- | --- |
| `.npmrc`, `pnpm-workspace.yaml`, `.yarnrc`, `.yarnrc.yml`, `bunfig.toml` | Scopes with their own registry |
| `nuget.config` `packageSourceMapping` | Patterns mapped to a non-public source |
| `pyproject.toml`, `uv.toml` | Packages pinned to an explicit uv index, a Poetry source of priority `explicit`, or a pdm source with `include_packages` |
| `Pipfile` | Packages with their own `index` |
| `Cargo.toml`, `Cargo.lock`, `.cargo/config.toml` | Crates from a registry other than crates.io |
| `Gemfile`, `Gemfile.lock` | Gems of a private `source` |
| `composer.json` | Patterns of a canonical repository with `only` |
| `Podfile`, `.swiftpm` registries | Pods and Swift scopes with their own source |
| Gradle `exclusiveContent`, Maven repository filter files | Groups served only by a private repository |

Turn it off with `--no-internal-package-detect` or `CDXGEN_INTERNAL_PACKAGE_DETECT=false`.

`GOPRIVATE`, `GONOPROXY` and `GONOSUMDB` are a source of internal names even when you use none of the options on this page, and also when detection is off. A machine that sets them gets the behaviour described here for Go modules, including the BOM properties.

Detection changes what a BOM holds: a package routed by your own configuration loses public metadata such as licenses, unless a trusted host supplies it.

## Policy levels

`--internal-package-policy` (or `CDXGEN_INTERNAL_PACKAGE_POLICY`) says how much a run gives up. The strictest of the values given applies.

| Level | cdxgen's own lookups | A package tool that cannot be shown safe | Guessed names and jar hash searches | Exit status |
| --- | --- | --- | --- | --- |
| `metadata-only` | Withheld | Runs, with a warning | As usual, except for matching names | Normal |
| `safe` (default) | Withheld | Skipped | As usual, except for matching names | Normal |
| `strict` | Withheld, and so is a registry URL cdxgen cannot read | Skipped | Off | 6 if a tool was skipped or a request refused |

Under `strict` the BOM is written first. Exit status 6 means that the BOM may be incomplete, or that cdxgen tried a request that its HTTP guard refused.

A configuration file in the scanned project can add patterns and raise the level. It cannot lower the level, remove a pattern, name a trusted host or turn detection off.

## Package tools

Before cdxgen runs a tool that can reach a registry, a check reads the configuration the tool would use and answers one of three things:

- **safe**: the configuration already keeps internal names on trusted hosts.
- **made-safe**: cdxgen added settings for this run only, such as environment variables, a Gradle init script or a temporary Maven settings file. Your files are not changed.
- **unsafe**: neither can be shown. A configuration that cannot be read or parsed is unsafe.

A skipped tool usually means a less complete dependency tree. The [build introspection report](CLI.md) names what to configure. A command it would otherwise suggest, such as `npm install`, is marked blocked when running it could send an internal name to a public registry, since a command you run yourself gets none of the checks and settings cdxgen applies.

| Ecosystem | What to configure | Limits of the check |
| --- | --- | --- |
| npm, pnpm, Yarn, Bun, Deno | Give each internal scope a trusted registry in `.npmrc`. An unscoped internal name needs a trusted default registry | Lifecycle scripts |
| pip, uv, Poetry, pdm, Pipenv, conda | pip: one trusted `index-url` and no public `extra-index-url`. uv: an `explicit = true` index with `tool.uv.sources`. Poetry: a source with priority `explicit` | Build backends and `setup.py` |
| Maven | A mirror in `settings.xml` with `<mirrorOf>*</mirrorOf>` or `external:*` on a trusted host, or `MAVEN_CENTRAL_MIRROR` naming one. cdxgen then writes the mirror for the run, so that host has to serve every artifact the build needs. Without such a mirror, see [Maven repository filtering](#maven-repository-filtering) | Code that extensions, plugins and the wrapper script run |
| Gradle | Nothing. cdxgen adds an init script that keeps internal groups away from untrusted repositories. It needs Gradle 6 or later | Build scripts, tasks that download by URL, other Gradle processes and Tooling API builds that the build starts |
| sbt | A repositories file that lists only trusted hosts. With sbt 2, pass `--server`. A build that sets resolver keys such as `externalResolvers` is skipped | The build definition can open its own connections or replace resolvers |
| Mill, Leiningen, Clojure CLI, Bazel, scala-cli | No configuration can be shown safe, so these are skipped | |
| Go | Set `GOPRIVATE` or give golang patterns. cdxgen sets `GOPRIVATE`, `GONOPROXY` and `GONOSUMDB` for the run | |
| Cargo | `registry = "acme"` on internal dependencies, or source replacement to a trusted registry | `build.rs` and procedural macros. With a lock file, an unsafe run can go on offline |
| .NET | `packageSourceMapping` for internal IDs, or only trusted sources | MSBuild targets |
| Ruby | A mirror of every source to a trusted host, or a `Gemfile.lock` that lists every gem. A `source "..." do` block is not enough, because Bundler asks the global source for a dependency that the block's source lacks | A Gemfile is a Ruby program and is read only in its static form |
| PHP | A composer repository for internal names, with `exclude` for them on every public repository | Plugins and scripts are not run |
| Swift | A registry per internal scope, or a lock file without internal registry packages | |
| CocoaPods | Only trusted sources, or a lock file that lists every pod with a trusted source first | |
| Container images | Write the registry host in image references. A name without one goes to Docker Hub or the unqualified search registries | |

For Yarn, the settings of Yarn 1 (`.npmrc` and `.yarnrc`) and of Yarn 2 and later (`.yarnrc.yml`) are both checked, whatever `packageManager` or `devEngines.packageManager` says. cdxgen tells Corepack to ignore those fields, and a Yarn installed without Corepack does not read them, so either generation may be the one that runs. A registry that only one of them is configured with is given to the other for the run (`npm_config_registry` and the scope variables, or `YARN_NPM_REGISTRY_SERVER`). Yarn 2 and later has no variable for the registry of a scope. When only the internal scopes are mapped, in `.npmrc` or `.yarnrc`, it is given the registry of a scope as its default and asks that registry for public packages too.

Maven 4 also reads `maven.properties`, `maven-user.properties` and `maven-system.properties` from the `.mvn` directory of the project, where they can name another `settings.xml`. A project with one of these files is skipped, with a mirror too.

### Maven repository filtering

Without a mirror on a trusted host, Maven 3.10 and Maven 4.0.0-rc-7 can still be made safe. cdxgen turns on Maven's remote repository filtering for the run, with rule files in a temporary directory:

- A repository or mirror on a trusted host serves every group.
- Central and every other repository of your settings and of the project's POMs serve every group except the internal ones.
- A repository that only the POM of a dependency or of a remote parent declares is not asked at all. Declare it in `settings.xml` or in the project if the build needs it.

This needs all of the following, and the run is skipped otherwise:

- Every Maven pattern ends where a part of the group ends: `pkg:maven/com.acme.` (groups below `com.acme`), `pkg:maven/com.acme/` (the group `com.acme` itself) or `pkg:maven/com.acme:core`. Give the first two to cover a group and everything below it. `pkg:maven/com.acme` also matches `com.acmeinc`, which Maven's filter cannot express. A group may have at most 16 letters, because every spelling in upper and lower case is listed.
- cdxgen runs `mvn` from an installed Maven, not the wrapper or the daemon. cdxgen prefers the `mvnw` of a project that has one, so such a project needs a mirror.
- No setting, property file, variable or argument mentions `aether.remoteRepositoryFilter` or the repository key functions, since a profile in `settings.xml` can switch the filter off for one repository. No `mavenrc` file has content.
- Your local repository has no `groupId-*.txt` filter files in `.remoteRepositoryFilters`. Your prefix filter files keep working.
- The system is not Windows.

Maven 3.8 has no such filter. The filter of Maven 3.9 can only list the groups a repository may serve, and asks a repository that has no list about everything, so both need a mirror.

## Confining package tools

`--internal-registry-only` (or `CDXGEN_INTERNAL_REGISTRY_ONLY=true`) is for organizations whose mirrors serve everything. It does not depend on patterns: every package tool that can reach a registry runs under [safer-exec](https://github.com/cdxgen/safer-exec), and its network connections can only go through a local proxy that admits the trusted hosts and loopback. The sandbox confines the network only. The tool sees the same files and environment as without the option, and its child processes are confined with it.

```shell
cdxgen -t js --install-deps \
  --internal-registry https://npm.corp.example/ \
  --internal-registry-only \
  --egress-report egress.json \
  -o bom.json .
```

The hosts admitted are those of `--internal-registry`, `CDXGEN_INTERNAL_REGISTRY` and the registry base URL variables such as `NPM_URL`. Hosts that the scanned project or a `.npmrc` routes names to are not added. Name every host the tools need, including download hosts that the mirror redirects to. Loopback is reachable on the same ports as the trusted hosts, so a mirror on `localhost:4873` is named with that port.

A tool that cannot be confined is not run. The end-of-run summary and the `reason` field of the [egress report](#egress-report) say why:

| Case | Why it is skipped |
| --- | --- |
| No trusted host is named | There is nothing to allow |
| `@cdxgen/safer-exec` is not installed | No sandbox |
| Linux below kernel 6.7, or without Landlock | Connections that ignore the proxy cannot be blocked |
| Linux, and a trusted host has a port other than 80 or 443 | Opening the port would open it to every host |
| macOS inside another sandbox | The sandbox cannot be started |
| Windows, Bun or Deno | Not supported |
| Gradle, sbt, Mill, Bazel, scala-cli, .NET, NuGet, MSBuild, Maven Daemon, Docker, Podman, nerdctl and Buildah | They hand work to a daemon or build server that would not be confined |
| Maven | It reads no proxy setting from the environment, so it could reach no registry |

Before the first tool of a run, cdxgen checks on the machine itself that a direct connection is blocked. Each confined tool takes a few seconds longer to start.

The policy level does not loosen this: under `metadata-only` a tool that cannot be confined is skipped too, and under `strict` a skipped tool or a refused host ends the run with exit status 6. With patterns, the checks in [Package tools](#package-tools) still apply first.

The proxy settings of your machine are replaced for the confined tool, and the proxy does not chain to another one, so a registry that is only reachable through a corporate proxy cannot be used with this option.

What is confined is TCP traffic. On Linux, UDP (including DNS lookups) and Unix sockets are not restricted, and on macOS the system resolver stays reachable, so a hostile build script can still send data in a host name, and on Linux can reach a local daemon such as Docker. The option is not a sandbox for code you do not trust. It also covers only package tools: a `make` target or a CMake download that cdxgen starts is not confined.

Refused public registry hosts are named in the egress report. Other refused hosts are only counted, because their names may hold internal names.

## Uploading the BOM

The BOM holds the internal names. When internal packages are declared or detected, cdxgen does not upload it to a Dependency-Track or TEA server that only the config file of the working directory names, because that file is usually part of the scanned project. Name the server on the command line or in the environment, or trust its host with `--internal-registry`. Registry settings of the project do not make its host trusted for an upload.

## Registry side

cdxgen cannot stop a registry from forwarding a name to its upstream. Configure the registry:

- Artifactory: add exclude patterns for your names to every remote repository.
- Nexus Repository: add routing rules that block your names on proxy repositories.
- Verdaccio: leave `proxy` out of the `packages` entry of your scopes.

Publishing or reserving your names on the public registries also removes the dependency confusion risk for those names.

## BOM properties

An internal component carries `cdx:pkg:internal=true` and `cdx:pkg:internalSource`, the kind of source that matched it. The metadata carries counts. No pattern or trusted host is written. An internal component gets no link to its page on a public registry, so opening the references of a BOM sends no internal name there. A download address that a lock file recorded stays. See [CUSTOM_PROPERTIES.md](CUSTOM_PROPERTIES.md#internal-package-properties).

A tool that reads the BOM later, including `cdx-audit` and server mode, keeps marked components internal even without your patterns. A mark in an input BOM can only make a component more private.

When `evinse` reads a BOM that did not mark a component which your patterns call internal, it removes that component's description, licenses, publisher, authors, supplier, hashes, registry properties and references to untrusted hosts, because it cannot tell where they came from. Generate the BOM with the same patterns to keep the data that the project and your registries supplied.

If your consumers must not learn which components are internal, remove the `cdx:pkg:*` properties before you share the BOM.

## Audit rules

`--bom-audit` and `cdx-audit` include the `internal-packages` rules, which read only the BOM and contact no one. See [BOM_AUDIT.md](BOM_AUDIT.md#internal-packages-dependency-confusion-exposure).

## Egress report

`--egress-report <file>` (or `CDXGEN_EGRESS_REPORT`) writes a JSON report when the run ends, and a run with patterns also prints a one-line summary. The report holds:

- the policy level, the number of patterns by source kind and the number of trusted hosts,
- the number of requests cdxgen made, by public registry host, with all other hosts only counted,
- the lookups withheld, by ecosystem and reason,
- the requests the HTTP guard refused,
- the package tools checked, with their verdict, and the reason when one could not be confined.

It counts cdxgen's own requests, and under `--internal-registry-only` the hosts that the proxy refused a confined tool. It does not see what an unconfined tool, a build script or another process sent. Use a proxy or a firewall log for that.

## Server mode

The operator's settings are the floor for every request. A request may send `internalPackagePrefix` to add patterns (at most 200, each up to 256 characters) and `internalPackagePolicy` to raise the level, in the query or the body. Pattern files, trusted hosts, detection, confinement and the report path cannot be set by a request. Concurrent requests do not see each other's patterns. No host that a scanned project names is trusted.

Under `strict`, a request whose scan skipped a tool or refused a request answers `422` with the error `Internal Package Policy Not Met` and the BOM in the `bom` field. The egress report of a server covers every request since it started.

## Other commands

`cdx-audit` and `evinse` accept the same options and read the same `CDXGEN_INTERNAL_*` variables. `cdx-audit` treats everything it scans as third-party code, and it looks up no package that its `--allowlist-file` lists. `cdxi` and the other commands use the variables. `tracebom` refuses to trace a package tool that could reach an untrusted host: trace it without network access, or use `--proxy-egress` and allow only trusted hosts. `CDXGEN_INTERNAL_REGISTRY_ONLY` applies the same rule without patterns.

Without patterns, a mark in an input BOM withholds the lookups of that component, but package tools are not checked.

## After you add patterns

Delete cdxgen's fetch cache once (`cdxrs-fetch` inside the cache directory, see [ENV.md](ENV.md)). Earlier runs may have stored URLs that hold internal names, and CI systems often upload cache directories.

Downstream tools send purls to their own services. In Dependency-Track, add the same names to the internal component settings. OWASP dep-scan makes lookups of its own that these options do not control.
