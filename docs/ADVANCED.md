# Advanced Usage

## Include pattern

cdxgen uses the default set of glob patterns to locate language-specific package manifests and lock files. To customise these patterns, use the argument `--include-regex`.

Example:

Parse only the pyproject.toml files present in directories ending with google.

```shell
--include-regex "**/*google/pyproject.toml"
```

Parse only the requirements.txt files present in directories ending with nvidia.

```shell
--include-regex "**/*nvidia/requirements.txt"
```

Combine this with `--exclude`, `--exclude-type`, and other filters to customise the exact set of manifests and lock files used for the generated BOM.

## Exclude project types, files, and directories

To exclude specific [project types](https://cdxgen.github.io/cdxgen/#/PROJECT_TYPES) from the BOM, use the `--exclude-type` argument. Multiple values are allowed.

Example:

Generate an SBOM for all types except js

```shell
--exclude-type js
```

Generate an SBOM for all types except github and dotnet

```shell
--exclude-type github --exclude-type dotnet
```

Generate a JavaScript SBOM but drop shipped AI skill files and MCP config artifacts:

```shell
cdxgen -t js --exclude-type ai-skill --exclude-type mcp
```

Use the argument `--exclude` to provide a glob pattern for files and directories to exclude from the BOM. Multiple values are allowed.

Example:

Exclude quickstarts directory.

```shell
--exclude "**/quickstarts/**"
```

Brace expansion is supported. `{openshift,kubernetes}-maven-plugin` in the below example, expands to `openshift-maven-plugin` and `kubernetes-maven-plugin`.

```shell
--exclude "**/quickstarts/**" --exclude "**/{openshift,kubernetes}-maven-plugin/**"
```

A pattern is matched against each path relative to the scanned directory, and it is anchored at that directory. It is not matched against the working directory the command runs in, and a leading `./` makes it match nothing. When scanning `/work/app`, the file `/work/app/src/test/a.js` is `src/test/a.js` for matching. `*` matches within one path segment, so `src/*/test/**` excludes `src/app/test/a.js` but not `src/app/deep/test/a.js`. A trailing `**` matches everything below a directory at any depth, and a leading `**/` lets the pattern match at any depth: `test/**` excludes only the top-level `test` directory, while `**/test/**` also excludes `src/test` and `src/app/test`. Use a leading `**/` whenever the same directory name occurs in nested places. The patterns apply to every part of the document that reads the tree: the component lists, the formulation section (including its git file list), the source evidence and cryptography inventory, and the container manifest notes. A manifest outside the excluded tree that names a file inside it, such as a `docker-compose.yml` whose `build.dockerfile` points into an excluded directory, is still read, but the excluded build file is not reported.

### Excluding packages using package manager configuration

Some package managers support filtering dependencies. For example, maven `dependency:tree` command supports [filtering](https://maven.apache.org/plugins/maven-dependency-plugin/examples/filtering-the-dependency-tree.html). It is possible to use some of the existing [environment variables](./ENV.md) to utilize these features.

Java maven example:

```shell
export MVN_ARGS="-Dexcludes=:::*-SNAPSHOT"
```

Gradle example:

```shell
export GRADLE_ARGS="--configuration runtimeClasspath"
```

## Symbolic links in the scanned tree

A project directory may come from someone else, so cdxgen treats every file it
reads from it as untrusted. A file read from the scanned tree must resolve
inside the directory the scan started from, must be a regular file, and is
read only up to a size cap. A symbolic link that stays inside the tree is
followed: `CLAUDE.md -> AGENTS.md`, `requirements.txt -> requirements/base.txt`,
pnpm's links into `node_modules/.pnpm` and a Hugging Face snapshot that links
into `../../blobs` all work. A link that leads out of the tree is not followed,
and the file behind it is skipped as if it were absent. The path is walked one
name at a time from the scan root, and a link is followed only when its target,
as written, stays inside the root, so cdxgen never looks up a host path on the
way and a BOM cannot tell whether such a path exists. A device, a FIFO or a
procfs file reached through a link is never read.

This covers the CI configurations (Jenkins, GitHub Actions, GitLab CI,
CircleCI, Azure Pipelines) and the README scan of the formulation section,
the Cargo, pyproject and build-script reads of the Rust formulation, the make,
CMake, `go.mod`, pip requirements and .NET build files of the formulation
section, vendored C headers of `-sys` crates, the JVM wrapper and build files, local parent poms
and reactor modules, installed `package.json` files under `--deep` and in the
lockfile-less `node_modules` fallback, pnpm `link:` and `file:` values,
requirements files, the Zig `zig-pkg` tree, Go licence notices under
`vendor/`, Terraform's lock file and `.terraform` directory, the C and C++ build
files (`CMakeCache.txt`, CMake presets and compiler files, FetchContent
scripts, `.gitmodules`, `compile_commands.json`, vcpkg lists, vendored licence
and version files and the headers counted as the project's own), and the
`-t ai` source, model card and config reads.

Some layouts legitimately link out of the tree: a monorepo whose
`node_modules` or `vendor/` is a link to a shared directory, a pnpm global
virtual store (`enableGlobalVirtualStore`), a `.terraform` directory kept on
another volume, or a CMake build directory outside the source tree. cdxgen does
not follow those links. Scan the real directory instead, for example the
directory that holds both the project and the shared `node_modules`, or move
the build tree inside the project. For CMake, `--cmake-cache <file>` still
names a `CMakeCache.txt` outside the project when secure mode is off. A single
file given as the scan path, such as `cdxgen -t ai model.gguf`, is read
wherever its own link leads.

## Filtering components

cdxgen can filter the components and the dependency tree before writing to a BOM json file. Three kinds of filters are allowed:

### Required only filter

Pass `--required-only` to only store components with the `scope` attribute set to `required`. These are usually considered direct dependencies.

```shell
cdxgen -t java -o /tmp/bom.json -p --required-only
```

Languages supported:

- Java with Maven
- Java with Gradle
- Node.js
- Go
- Php

For Gradle, the scope comes from the configurations that resolved a dependency. Runtime classpaths (including Android variants such as `debugRuntimeClasspath` and Kotlin targets such as `jvmRuntimeClasspath`), Kotlin/Native klibraries, the Gradle 6 `compile` and `default` configurations, and the Shadow plugin's `shadow` configuration give `required`. Test configurations give `optional`. Everything else gives `excluded`: compile-only dependencies (like Maven's `provided`), annotation processors, compiler and code-quality classpaths, configurations of included builds that build Gradle plugins, and any configuration no rule names. A dependency keeps the strongest scope among the configurations that list it. Platforms and BOMs, such as `jackson-bom`, become `pkg:maven/...?type=pom` components with the `excluded` scope.

Two projects that declare the same coordinates stay separate components. In Gradle, a subproject that shares its group, name and version with an earlier one, such as `:legacy:util` and `:shared:util`, gets its project path as the purl subpath (`pkg:maven/com.example/util@1.0?type=jar#shared/util`). In Maven, an independent pom.xml that repeats another project's coordinates gets its directory, relative to the scanned path, as the subpath. A Gradle module that shares the root project's coordinates is the root's own artifact and stays merged with it.

### Purl and properties filter

Use `--filter` to filter components containing the string in the purl or components.properties.value. Since the purl string includes the namespace (group), you can use this argument as a namespace filter too. Filters are case-insensitive.

Example 1: Filter all "springframework" packages (purl or namespace)

```shell
cdxgen -t java -o /tmp/bom.json -p --filter org.springframework
```

Example 2: Filter components belonging to the gradle profile "debugAndroidTestCompileClasspath" or "debugRuntimeClasspath"

```shell
cdxgen -t gradle -o /tmp/bom.json -p --filter debugAndroidTestCompileClasspath --filter debugRuntimeClasspath
```

### Include only filter

Use `--only` to include only those components containing the string in the purl. This can be used to generate BOM with "first party" components only.

```shell
cdxgen -t java -o /tmp/bom.json -p --only org.springframework
```

### Minimum confidence filter

Use `--min-confidence` with a value between 0 and 1 to filter components based on the confidence of their purl [identify](https://cyclonedx.org/docs/1.6/json/#components_items_evidence_identity_oneOf_i0_items_field). The logic involves looking for `field=purl` in `evidence.identity` and collecting the maximum `confidence` value. This is then compared against the minimum confidence passed as an argument.

```shell
cdxgen -t c . --min-confidence 0.1
```

The above would filter out all the zero confidence components in c/c++, so use it with caution.

### Analysis technique filter

Use `--technique` to list the techniques that cdxgen is allowed to use for the xBOM generation. Leaving this argument or using the value `auto` enables default behaviour.

Example 1 - only allow manifest-analysis:

```shell
cdxgen -t c . --technique manifest-analysis
```

Example 2 - allow manifest-analysis and source-code-analysis:

```shell
cdxgen -t c . --technique manifest-analysis --technique source-code-analysis
```

List of supported techniques:

- auto (default)
- source-code-analysis
- binary-analysis
- manifest-analysis
- hash-comparison
- instrumentation
- filename

Currently, this capability is implemented as a filter during post-processing, so unlikely to yield any performance benefits.

### Component type filter

Use `--component-type` to include only selected CycloneDX component types in the generated BOM. The option is repeatable and is validated against the selected `--spec-version` before scanning starts. Leaving this argument unset preserves the default behaviour.

This option is a filter, not an inventory enabler. It cannot make cdxgen generate component classes that are not implemented for the selected project type. For example, passing `--component-type machine-learning-model` does not enable machine-learning model discovery; if the scan would not otherwise produce machine-learning model components, filtering to that type can result in an empty component list.

Example - include only libraries and frameworks:

```shell
cdxgen -t docker alpine:3.20 --component-type library --component-type framework
```

The accepted values depend on the CycloneDX spec version:

- `1.4`: `application`, `framework`, `library`, `container`, `operating-system`, `device`, `firmware`, `file`
- `1.5`: all `1.4` values plus `platform`, `device-driver`, `machine-learning-model`, `data`
- `1.6`, `1.7`, and `2.0`: all `1.5` values plus `cryptographic-asset`

For example, `--spec-version 1.5 --component-type cryptographic-asset` is rejected early because CycloneDX 1.5 does not define `cryptographic-asset`. When older spec versions are requested, cdxgen also removes component types unsupported by that schema during post-processing so generated BOMs remain schema-valid.

The dedicated `cbom` command does not accept `--component-type`; use `cdxgen --include-crypto` instead when you need normal SBOM generation plus component-type filtering.

### Library internals of the JavaScript and TypeScript crypto scan

The JavaScript and TypeScript crypto scan reads the project's own files.
`--include-crypto-node-modules` (environment `CDXGEN_INCLUDE_CRYPTO_NODE_MODULES`) adds the
installed libraries: the walk enters `node_modules`, including pnpm's store
in `node_modules/.pnpm`, follows pnpm's top-level links into it, and
attributes every crypto use it finds to the purl of the package that owns
the file, so the BOM reads "leftpad provides SHA-512" instead of "the
application uses SHA-512". The walk follows a link only when its target
resolves inside the scanned directory, and each real file is analysed
once, so a package reached through both its link and the store is one
analysis at the stable path. `--deep` widens the walk to nested
directories of the project and never into the installed libraries; the
generic `--include-node-modules-dir` option keeps controlling dependency
discovery for every ecosystem and is unchanged by this one.

### Traffic Light Protocol classification

Use `--tlp-classification` to record a [Traffic Light Protocol (TLP)](https://www.first.org/tlp/) classification under `metadata.distributionConstraints.tlp`. This field is defined by CycloneDX 1.7 and above; cdxgen omits it when downgrading to 1.6 or earlier so the generated document stays schema-valid.

The accepted values match the CycloneDX 1.7 `tlpClassification` enum exactly: `CLEAR`, `GREEN`, `AMBER`, `AMBER_AND_STRICT`, `RED`.

```shell
cdxgen -t npm . --spec-version 1.7 --tlp-classification AMBER
```

When the classification is weak (`CLEAR`, `GREEN`, or `AMBER`), cdxgen redacts known sensitive property values (credentials, bearer tokens, signed URL parameters, and the `cdx:mcp:*` command/endpoint fields) before emitting the BOM, because a weakly-scoped document must not carry material that could be redistributed unintentionally. `AMBER_AND_STRICT` and `RED` preserve those values.

## PEP 770 embedded SBOMs (Python)

[PEP 770](https://peps.python.org/pep-0770/) (Final, 2025) lets a Python distribution carry one or more SBOM documents in a reserved `<dist>.dist-info/sboms/` directory. There is no metadata field, presence in the directory is the sole signal, and both CycloneDX and SPDX are permitted.

cdxgen discovers embedded SBOMs in installed distributions (`site-packages/<dist>.dist-info/sboms/*`) and inside wheels, and merges them into the Python BOM:

- Bundled components become **dependencies of the distribution that supplied them**, never orphan top-level siblings. The embedded dependency graph is preserved.
- An embedded SBOM is a stronger assertion than cdxgen's inference, so on conflict the embedded component wins; the merge records rather than discards.
- Ecosystems cdxgen does not otherwise handle (C libraries, `generic` purls) are passed through faithfully. A component keeps the purl its document stated and gets none when it states none: cdxgen does not derive a `pkg:pypi` purl for a bundled library the document never called a PyPI package, and does not look such a component up on PyPI, even with `FETCH_LICENSE=true`. A component the document gives no bom-ref gets one built from its type, group, name and version (`library:madler/zlib:1.3.1`), which is not a purl. A component the document lists only by name and version stays separate from a PyPI package of the same name the scan found, since the name alone does not say which ecosystem the document meant.
- Each embedded component carries `cdx:embeddedSbom:source` (the distribution name) and `cdx:embeddedSbom:format` (`cyclonedx-1.5`, `spdx-2.3`, …), and a CycloneDX 1.7 citation attributes them to the distribution component that declared them, naming PEP 770 as the provenance.

The embedded data is untrusted third-party input: cdxgen bounds its size (documents larger than 5 MiB are skipped, as is an SPDX document whose relationships would come out more than four times as long as the document itself once each `spdxId` is replaced by the package URL it stands for), never follows references out of it, validates the shape before merging, and skips an invalid document with a warning rather than failing the run. Properties the document supplies in the `cdx:` and `internal:` namespaces are dropped from its components: those names record what cdxgen itself observed, and `--bom-audit` reads them as such. Members that do not fit the CycloneDX schema, such as a version that is a number, are left out as well, and a license id SPDX does not list is kept as the license name. The same applies to documents fetched over TEA.

The same 5 MiB bound applies to every metadata file cdxgen reads out of an archive without extracting it, such as a wheel's `METADATA` or a `.nupkg` package's `.nuspec`. The bound counts the bytes that actually come out of the decompressor, not the size the archive declares, so an entry that inflates past it is skipped.

## TEA, Transparency Exchange API

The [Transparency Exchange API](https://github.com/CycloneDX/transparency-exchange-api) (ECMA TC54 TG1) is a standard for exchanging transparency artefacts (SBOMs, VEX, attestations) between systems. The consumer API is the current conformance base (spec version 0.4.0); the publisher API exists as a **draft recommendation** in `spec/publisher/` and is subject to change.

### Fetching upstream SBOMs (`--tea-fetch`)

```bash
cdxgen -t js /path/to/repo --tea-fetch urn:tei:uuid:cdxgen.github.io:d4d9f54a-abcf-11ee-ac79-1a52914d44b1
```

cdxgen resolves the TEI via `/.well-known/tea` discovery (HTTPS only, per the spec), selects the endpoint with the highest matching API version and priority, resolves the TEI to a product release, downloads the latest Collection's BOM artifacts, and merges the upstream components into the generated BOM. Fetched components are tagged `cdx:tea:source` / `cdx:tea:collection` and carry a CycloneDX 1.7 citation. The merge uses the same rule as PEP 770: the upstream document is a stronger assertion than cdxgen's inference, so it wins on conflict and the conflict is recorded rather than discarded. A fetch failure only warns; the locally generated BOM stands.

Every checksum a Collection declares must match, and an artifact whose checksums all use algorithms this client cannot compute is rejected rather than merged unverified: remote content whose integrity was asserted and then not checked is worse than fetching nothing. An artifact that declares no checksum at all is a publisher decision, and is merged with a warning. Documents over 5 MiB are skipped, as with PEP 770. At most 32 BOM documents are downloaded from one Collection, and at most 100,000 components and dependencies are merged from them; further documents are skipped with a warning. The `cdx:tea:source` label is the artifact URL without its query and fragment when that fits in 256 characters, and the artifact name otherwise.

A download URL may be pre-signed or carry userinfo. Warnings, `cdx:tea:source` and the citation name the artifact by scheme, host and path only.

The TEA token (`--tea-token` or `TEA_TOKEN`) goes only to the origin of the TEA server that the TEI's domain advertises in its `/.well-known/tea` document. The well-known document itself is public and is requested without the token. The discovery request, and the Collection and artifact requests, carry the token only when their URL has that origin: a server that only the discovery response names, and an artifact that a Collection places on another host, are contacted without it. When `--tea-fetch` comes from a config file in the working directory rather than the command line or `CDXGEN_TEA_FETCH`, no request of the fetch carries the token, because the TEI then comes from the scanned project.

### Publishing (`--tea-publish`)

```bash
cdxgen -t js /path/to/repo -o bom.json \
  --tea-publish https://cdxgen.github.io/tea \
  --tea-leaf-identifier 123e4567-e89b-12d3-a456-426614174000 \
  --tea-author-name "Jane Doe" \
  --tea-artifact-url https://cdxgen.github.io/downloads/bom.json
```

The generated BOM is published as a TEA Artifact in a Collection via the draft publisher API's `POST /collection`. Collection versioning is owned by the server: publish the first collection with the default `--tea-reason INITIAL_RELEASE`, and subsequent updates with `ARTIFACT_UPDATED`, `ARTIFACT_ADDED`, `ARTIFACT_REMOVED`, or `VEX_UPDATED`; the server increments the collection version.

- The BOM is written locally **before** the publish attempt, so a publish failure never costs you your SBOM; the failure is reported and cdxgen exits with status `3` (distinct from other errors).
- Credentials (`--tea-token` or `TEA_TOKEN`) are sent only as an `Authorization: Bearer` header, are never logged, and never reach the BOM. When `--tea-publish` comes from a config file in the working directory, the publish request is sent without the token.
- `--tea-artifact-url` must be reachable by the TEA server; by default cdxgen uses the local output path, which most servers cannot fetch.

## Go dependency sources

cdxgen resolves every `go.mod` of a project on its own with `go list -deps`, which lists the modules whose packages the build of that module imports. When `go list` fails for a module, for example without a network or with a cold module cache, that module alone is read from its `go.mod`, together with `go mod graph` when that command works. The `cdx:go:dependencySource` property on the component of each module says which of the two answered. A project that is released with an overlay, a module mode, build tags or a `GOEXPERIMENT` needs these settings to get the modules of its release; see [Build settings](GO_EVINSE_GOLEM.md#build-settings).

npm packages can ship Go files that are no part of the module around them. `aws-cdk`, for example, holds project templates named `%name%.template.go`, which `go list ./...` rejects. When a module has Go files below a `node_modules` directory, or directories whose Go files all match an `--exclude` pattern, cdxgen first lists the module with `go list -e` and passes only the other packages to `go list -deps`. Go itself expands `./...` for that list, so build constraints, nested modules and the `ignore` directive of `go.mod` apply as usual. An excluded package that another package imports is still resolved as its dependency.

`go list` answers for the GOOS, GOARCH and build tags of the host that runs the scan, so one commit can give different components on Linux and on macOS. A dependency that only a `linux` file imports is absent from a scan made on macOS. When `go list` matches no package of a module, that module is read from its `go.mod` and `go mod graph` too. This happens when only the manifests were checked out, and when every Go file is excluded for the host, for example by a `//go:build windows` line on Linux or by `import "C"` with `CGO_ENABLED=0`. In the second case cdxgen prints a warning that names the module, because the components can include modules this host does not build. Set `GOOS`, `GOARCH`, `CGO_ENABLED` or `GOFLAGS=-tags=...` to scan for another target.

A project with a `vendor` directory also keeps the modules that `vendor/modules.txt` names and `go list` does not. Tests, other platforms or unset build tags use them, or nothing does, so they are scoped `optional` and `--required-only` leaves them out. When `go list` cannot answer, and with the `go-mod-only` feature flag, the scopes come from `go.mod`: a direct requirement is `required` and an `// indirect` one is `optional`. A direct requirement for which `vendor/modules.txt` lists no package is `optional` too, because nothing in the project imports it on any platform.

Build settings narrow that list. When `GOFLAGS`, from the environment or from `go env -w`, holds `-tags`, `-overlay` or `-modfile`, or one of the `--golem-*` build settings is given, the vendored modules that `go list` does not name are left out, because the settings describe one build. `-mod` in `GOFLAGS` does not narrow the list, because it selects no packages and CI images often set `-mod=vendor` for every command; `--golem-mod` does. If `go list` fails for the vendored module, all of its vendored modules stay. `GOOS`, `GOARCH`, `CGO_ENABLED` and `GOEXPERIMENT` from the environment do not narrow the list: they select the platform or the toolchain, CI images often set them for every command, and the modules of the other platforms stay as `optional` components. Use `--required-only` to leave them out, or `--golem-goexperiment` to describe the build of an experiment.

For components that depend on the repository alone, use the `go-mod-only` feature flag:

```shell
cdxgen -t go --feature-flags go-mod-only /src
```

The `GO_MOD_ONLY` environment variable set to `true` is the same switch. cdxgen then starts no go process to read the project, takes the requirements each `go.mod` declares, direct and indirect, and ignores `USE_GOSUM`. The requirement list of a module with `go 1.17` or later holds every module of its build, including the ones only tests or other platforms use. An older `go.mod` lists only some of them. Other features that run go, such as `--include-formulation` and Evinse, are not affected by the flag.

## Go Evinse data-flow and crypto-flow evidence

For Go projects, generate the base SBOM first and then enrich it with `evinse -l go`. The Go Evinse path uses the optional `golem` helper from `@cdxgen/cdxgen-plugins-bin` to attach occurrence evidence, call-stack frames, usage scopes, security signals, crypto components, and data-flow/crypto-flow properties.

Routine semantic evidence:

```shell
cdxgen -t go -o bom.json /absolute/path/to/go/project
evinse -i bom.json -o bom.evinse.json -l go --golem-callgraph static /absolute/path/to/go/project
```

Bounded data-flow and crypto-flow evidence:

```shell
evinse -i bom.json -o bom.evinse.json -l go \
  --with-data-flow \
  --golem-dataflow crypto \
  --golem-dataflow-pattern-packs crypto \
  /absolute/path/to/go/project
```

`--deep` enables the same Golem data-flow collection with performance safeguards. cdxgen caps worker count and `GOMAXPROCS`, applies slice and trace limits, skips generated files by default, and skips tests unless `--golem-tests` is supplied. Use `--golem-memory-limit 4GiB`, narrower `--golem-patterns`, or `--golem-dataflow crypto` when a large repository needs predictable CI runtime.

The enriched BOM uses `cdx:golem:*` properties. High-value pivots include `cdx:golem:dataFlowMode`, `cdx:golem:dataFlowSliceCount`, `cdx:golem:cryptoDataFlow`, `cdx:golem:cryptoDataFlowCount`, `cdx:golem:cryptoAlgorithms`, `cdx:golem:usageScopes`, `cdx:golem:securitySignalSeverity`, `cdx:golem:localReplacement`, and `cdx:golem:vendored`. Rendered crypto components are `type: "cryptographic-asset"` and intentionally do not have purls.

After enrichment, run the focused audit and inspect interactively:

```shell
cdx-audit --bom bom.evinse.json --direct-bom-audit --categories golem
cdxi bom.evinse.json
```

## Code inside npm packages

Some npm packages ship more than JavaScript. esbuild and the native TypeScript compiler are Go programs, and other packages carry .NET tools, Rust programs or Java archives. A lockfile does not list what those files were built from. When the packages of a JavaScript project are installed, cdxgen reads these files and adds the components they name:

| File in the package            | What is added |
| ------------------------------ | --- |
| Go program (ELF, Mach-O or PE) | The compiled modules and the standard library, as `pkg:golang/stdlib@<version>` |
| Rust program                   | The crates that `cargo auditable` recorded. Without that record, the crates whose source paths are in the program. A crate from a git repository or another registry has no purl, since the program does not name its source |
| Any other program              | The .NET runtime, and libraries such as OpenSSL or zlib that leave their version in the program |
| `*.deps.json`                  | The NuGet packages of a .NET program, and the .NET runtime when it is shipped with it. The one inside a single-file program is read as well |
| `.jar`, `.war` or `.ear`       | The Maven package, the libraries folded into it, and the jars inside it |
| `*.cdx.json` or `bom.json`     | The software components the CycloneDX document lists |

```shell
npm ci --ignore-scripts
cdxgen -t js --no-install-deps -o bom.json .
```

The programs are read only when the project type `binary` is named as well, as in `cdxgen -t js -t binary`, because this can add a minute or more to a scan. [blint](https://github.com/owasp-dep-scan/blint) reads them. Install it with `pip install blint`, set `BLINT_CMD` when it is not on the `PATH`, or use the cdxgen container image. cdxgen reads the archives, the text files and the `deps.json` inside a single-file .NET program itself, without `-t binary` and without blint. When `-t binary` is passed and blint is missing, one warning says how many programs were not read.

Each added component has a `cdx:npm:bundledIn` property with the purl of the npm package that ships it, and that npm package depends on it in the `dependencies` of the BOM. The occurrences in its evidence are the files that hold it. Two versions of a module in two programs are two components. A component that is in the BOM already is not listed again and only gains the property.

An added component has the scope of the npm package that ships it. Packages with programs for one operating system are usually optional dependencies, so `--required-only` leaves out both the package and what it carries. Files matched by `--exclude` are not read.

What a program states about itself counts for more than a CycloneDX document beside it. When every Go program of a package names its modules, the Go modules that only the document lists are left out. When the document lists a declared dependency of the package, it describes the installed dependencies, and its npm packages are left out.

A program that was packed, for example with UPX, says nothing about its contents until it is unpacked, which neither blint nor cdxgen does. The BOM does not mark such programs. When a package has one, or one that was not read, all Go modules of its document are listed.

Everything the installed package holds is read, because all of it was shipped. That includes programs and archives in folders for tests, examples and documentation. `--exclude "**/test/**"` leaves them out, together with everything else below folders of that name.

When the scanned directory is also a Go project, a version of the Go standard library that both the project and an npm package use is one component, `pkg:golang/stdlib@<version>`.

Only installed packages that the BOM lists are read, so a scan of a lockfile alone is unchanged. Neither cdxgen nor blint runs any of the files. cdxgen follows no link out of the scanned directory and starts blint in an empty directory, without its component database, so blint downloads nothing. The libraries that the system loads for a program and the algorithms that blint finds in it are not part of the package and are left out. A program that says nothing about its contents adds nothing, which is the case for most C and C++ programs and for packed ones.

What blint reports sets the limits of what is listed. For a Go module with a `replace` directive it names the original module and not the replacement. The version of the main module of a Go program is not reported, so that module is listed only when a CycloneDX document in the package names it.

The coordinates of a Java archive without a Maven descriptor come from its manifest and file name and have a low confidence. The zip archives that Yarn Plug'n'Play keeps in its cache are not opened, but the packages it unpacks to `.yarn/unplugged` are read. A package in the `node_modules` of another one that the BOM does not list is read only when the `bundledDependencies` of the outer package names it, and the outer package is then the one that ships its contents.

The work is bounded: cdxgen visits up to 500,000 directories below the `node_modules` directories and reads files of up to 4 GB together. When one of these bounds is reached, a warning says that components are missing. blint reads one program at a time. Most take a second or two, but one of 100 MB can take most of a minute and more than 1 GB of memory. A program larger than 256 MB, or one that takes longer than two minutes, is left out, and after ten minutes no more programs are read. The warning about unread programs names the reason. A file that cannot be read costs only its own components, and `CDXGEN_DEBUG_MODE=debug` names it.

Pass `--no-bundled-components` to switch this off.

## Rust programs in images

A compiled Rust program contains its dependencies, and no package manager has a record of them. With the `image-rust-crates` feature flag, a scan of a container image or an unpacked root file system lists the crates of the Rust programs in it.

```shell
pip install blint
cdxgen -t oci --feature-flags image-rust-crates -o bom.json <image>
```

The `IMAGE_RUST_CRATES` environment variable set to `true` is the same switch. [blint](https://github.com/owasp-dep-scan/blint) reads the crates and has to be installed. Set `BLINT_CMD` when blint is not on the `PATH`. Without the flag, cdxgen neither looks for Rust programs in an image nor starts blint for them.

cdxgen searches the programs and native libraries of the image for text that the Rust compiler leaves in them, and hands the ones that have it to a single run of blint. That includes programs that an operating system package installed, as it does for Go programs, and native extensions of Python, Node.js and Ruby packages. blint reads the programs and starts none of them.

There are two ways to know the crates of a program, and the `cdx:cargo:crateList` property on the file component of the program and on each crate tells them apart:

| Value      | On a program                                                                                                 | On a crate                                                                            |
| ---------- | ------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------- |
| `embedded` | `cargo auditable` wrote the list of crates into the program when it was built                                | At least one program has it in such a list. The confidence is 0.9                      |
| `partial`  | blint recognised crates by the paths of source files in the program. It has more crates than the BOM lists   | It is known from such paths alone. The confidence is 0.6                              |
| `unknown`  | blint named no crate of the program, does not say how it knows them, or could not be run | blint does not say how it knows the crate |

The program depends on the crates that it uses itself. With an embedded list, the crates also depend on each other. The occurrences of a crate are the programs that hold it. Crates that were only used to build a program, and the crates of its own source, are left out. A crate from a git repository or another registry is listed without a purl, and `cdx:cargo:sourceKind` names the kind of source. Crates that came with the standard library have `cdx:cargo:standardLibrary`; a newer Rust version updates those. A crate that the [embedded SBOM](#pep-770-embedded-sboms-python) of a Python wheel names as well is listed once, at the top level.

A program is not found when it was built so that it has neither the list nor any source path, for example with `panic=immediate-abort`, or when it was packed with a tool such as UPX. Removing the symbols alone does not hide it. A Go program with a linked Rust library is read only when the library names a crate: reading a large one takes minutes, and only the Rust standard library would be listed.

The scan takes longer: the search reads every program of the image once, and blint then takes from a few seconds to several minutes, depending on the size of the Rust programs. It is stopped after the time in `CDXGEN_TIMEOUT_MS`, which is 20 minutes by default. Programs larger than 512 MB are left out. When blint is missing, too slow or fails, one warning names the reason and the number of programs whose crates are missing, and the scan goes on.

## JavaScript bundles

A bundle holds the code of some packages and loads others at run time. The lockfiles alone do not tell which: the one beside the sources lists everything the project installs, and the one beside the bundle lists only what is installed there. With the `bundler-metadata` feature flag, cdxgen reads the metadata that the bundler wrote and joins the two.

```shell
cdxgen -t js --feature-flags bundler-metadata /src
```

The `BUNDLER_METADATA` environment variable set to `true` is the same switch. Nothing else has to be configured. cdxgen looks below the scanned directory for `.json` files that hold Webpack or Rspack stats or an esbuild metafile, whatever their names are, and for `package-lock.json`, `npm-shrinkwrap.json` and `pnpm-lock.yaml`. A usual layout is:

```text
project/
  source/package.json, package-lock.json, src/
  layer/package.json, package-lock.json, app.js, stats.json
```

The lockfile that accounts for the packages in the metadata is the one the bundle was built from. The nearest other lockfile at or above the output files, or at or above the metadata, is the one it is deployed with. A project with a single lockfile uses it for both. The build can have run in another directory or container, since paths are matched by their package folders.

Each component has a `cdx:bundler:role` property that tells how it relates to the bundles:

| Role           | Meaning                                                                                                     | Scope                                                                                     |
| -------------- | ----------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `bundled`      | The code of the package is in an output file                                                                | `required`                                                                                |
| `external`     | An output file loads the package at run time, directly or through another external package                  | `required`, or `optional` when every import or lockfile entry that leads to it is optional |
| `unreferenced` | The deployment lockfile installs the package, and no bundle in the metadata loads it                         | `excluded`, or `optional` for an optional npm dependency and when the metadata has gaps   |

The evidence of a component names the output files that hold or load it, or the metadata file when that lists no output files. For an unreferenced package it names the deployment lockfile. Unreferenced packages are listed only when the deployment lockfile is not the one the bundle was built from. `--required-only` leaves them out.

A package that is bundled and also loaded at run time has both roles. When the two copies have different versions, the BOM lists both versions. Packages that were imported but removed by tree shaking are not listed, and neither are the bundler and other build tools.

### Writing the metadata

For Webpack and Rspack, write the stats from a plugin or from the callback of the build. The default options leave out modules, and Rspack lists none at all.

```js
import { writeFileSync } from "node:fs";

compiler.hooks.done.tap("stats", (stats) => {
  writeFileSync(
    "layer/stats.json",
    JSON.stringify(
      stats.toJson({
        all: false,
        version: true,
        errorsCount: true,
        outputPath: true,
        modules: true,
        nestedModules: true,
        orphanModules: true,
        reasons: true,
        chunks: true,
        ids: true,
        children: true,
      }),
    ),
  );
});
```

For esbuild, build with `metafile: true` and write `result.metafile` to a file, or pass `--metafile=layer/meta.json` on the command line.

### When the metadata is incomplete

cdxgen prints a warning for whatever it cannot account for, records it in a `cdx:bundler:gap` property such as `hidden-modules:28`, and marks the project as incomplete in `compositions`. The scan fails with `--fail-on-error` when a gap can hide a package that ships or a link between two packages. External imports that no lockfile installs are named in `cdx:bundler:unresolved`.

When there is no bundler metadata, cdxgen prints a warning and scans the project as usual. When there is metadata but it cannot be matched to a lockfile, no BOM is made for the JavaScript project, since a BOM of the lockfiles would answer another question.

Lockfiles of Yarn and Bun, Module Federation and packages without a lockfile are not supported. The metadata is input like any other file in the project, so use metadata from a build you trust.

## Automatic compositions

When using any filters, cdxgen would automatically set the [compositions.aggregate](https://cyclonedx.org/docs/1.5/json/#compositions_items_aggregate) property to "incomplete" or "incomplete_first_party_only".

To disable this behavior, pass `--no-auto-compositions`.

## Build fidelity rules

The `build-fidelity` rule pack (`data/rules/build-fidelity.yaml`) reviews a
finished BOM for signs that it does not faithfully represent the project's real
dependency set: a resolver that never ran, a lockfile that was ignored, or
components missing the coordinates a healthy scan produces.

Key facts about the pack:

- It is **not** part of a default `--bom-audit` run. The category only activates
  when explicitly requested with `--bom-audit-categories build-fidelity` or
  through the `--introspect` reflection step, which is its primary consumer.
- Every rule reads only BOM structure, so all rules support dry runs in full.
- Each rule names the fidelity `tier-signal` it demotes the ecosystem to:
  `resolved` (resolver ran) > `lockfile` (complete lockfile read) >
  `manifest` (declared dependencies only) > `heuristic` (inferred from
  artifacts) > `absent` (markers found, nothing produced).
- Rules declare `applies-to` (a list of purl types) so that ecosystems with no
  resolver cdxgen can drive stay silent. BOMs from unsupported project types
  and container/rootfs inventories are never fidelity findings.

| Rule           | Fires when                                                                          | Tier signal |
| -------------- | ----------------------------------------------------------------------------------- | ----------- |
| `BF-GEN-001`   | More than half of the components appear nowhere in `dependencies[]`                 | `manifest`  |
| `BF-GEN-002`   | More than 20% of components have no version                                         | `heuristic` |
| `BF-GEN-003`   | More than 10% of package components have no purl, except the Go stdlib              | `heuristic` |
| `BF-GEN-004`   | No component carries a hash or identity evidence in npm/cargo scans                 | `heuristic` |
| `BF-GEN-005`   | `metadata.lifecycles` claims `post-build` but no component has evidence             | `manifest`  |
| `BF-GEN-006`   | A supported ecosystem's BOM has zero components (typed parent purl)                 | `absent`    |
| `BF-GEN-007`   | 10+ dependency nodes but at most one carries `dependsOn` entries                    | `manifest`  |
| `BF-JVM-001`   | `pkg:maven` components exist with no dependency graph (pom.xml fallback)            | `manifest`  |
| `BF-JVM-002`   | Maven graph holds fewer than half as many edges as maven components                 | `manifest`  |
| `BF-JVM-003`   | Maven BOM built from jar scanning only (no evidence, hashes, or graph)              | `heuristic` |
| `BF-JVM-004`   | `cdx:gradle:GradleRootPath` marker present but no `pkg:maven` components            | `absent`    |
| `BF-JS-001`    | `pkg:npm` components exist but none carries an integrity hash                       | `manifest`  |
| `BF-JS-002`    | More than half of `pkg:npm` components have range versions (`^`, `~`, `>`, `*`)     | `manifest`  |
| `BF-JS-003`    | `cdx:npm:isWorkspace` marker with at most one dependency node                       | `manifest`  |
| `BF-PY-001`    | `pkg:pypi` components are referenced by no dependency node                          | `manifest`  |
| `BF-PY-002`    | `pkg:pypi` components with no hashes, no graph position, and no provenance property | `manifest`  |
| `BF-PY-003`    | More than 20% of `pkg:pypi` components have range or absent versions                | `heuristic` |
| `BF-GO-001`    | `pkg:golang` components in a graph where no node has `dependsOn` entries            | `manifest`  |
| `BF-RB-001`    | `pkg:gem` components in a graph where no node has `dependsOn` entries               | `manifest`  |
| `BF-RS-001`    | `pkg:cargo` components in a graph where no node has `dependsOn` entries             | `manifest`  |
| `BF-CS-001`    | `pkg:nuget` components in a graph where no node has `dependsOn` entries             | `manifest`  |
| `BF-SWIFT-001` | `pkg:swift` components with no dependency graph (ceiling shape)                     | `lockfile`  |

The generic coverage threshold (50%) and the scoped rules were calibrated
against measured BOM pairs; the thresholds and their measuring notes live as
comments in `data/rules/build-fidelity.yaml`.

## Build introspection

The build-fidelity rules are one input of build introspection, the feature
that turns them into a verdict. Run with `--introspect` (or
`--profile introspect`, or `CDXGEN_INTROSPECT=true`) and cdxgen joins three
evidence sources (the build ledger it recorded during the run, the
build-fidelity rule findings, and the ecosystem markers it finds on disk) into a per-ecosystem fidelity verdict, an overall score, and a ranked list of
remediations. Introspection measures the environment the user actually has: it
never installs dependencies and never implies `--bom-audit`. The full feature
page, tiers, report anatomy, the agent loop, and a worked degraded-to-repaired
transition with both real reports, lives in
[docs/INTROSPECTION.md](./INTROSPECTION.md).

A degraded run looks like this:

```shell
$ MVN_CMD=/nonexistent/mvn cdxgen -t java --introspect -o bom.json .
Build introspection: overall manifest (45/100), confidence high
Build introspection: 3 remediation(s) ranked
Build introspection: markdown report: bom.json.introspection.md
Build introspection: json report: bom.json.introspection.json
```

The markdown report names what is missing, ranks the fixes by expected score
gain, and reproduces the exact invocation:

````markdown
# cdxgen build introspection

Overall: manifest (45/100), the SBOM is missing transitive dependencies for java; 2 remediation(s) proposed.

## What to fix

### 1. Maven build failed; only the direct dependencies declared in pom.xml were captured

- Remediation: `jvm.maven.manifest-fallback` (source: ledger), ecosystem: `java`, confidence: high
- Score: 45 → 100 (tier `resolved`); expected overall gain: +55.00
- Also resolves: `BF-JVM-001`

POSIX:

```sh
sdk install java {{version}}
sdk install maven {{version}}
mvn -q package -DskipTests
```
````

The fix is in the agent's or developer's hands, not cdxgen's: build the
project (or let `--install-deps` drive the resolver), then re-run. The report
ends with the original invocation, so the improved re-run is a copy-paste:

```shell
$ cdxgen -t java --no-install-deps -o bom.json . --introspect
Build introspection: overall resolved (100/100), confidence high
Build introspection: 0 remediation(s) ranked
```

Because the inputs fingerprint in the report moves only when the resolved
toolchain moves, an automation loop can diff consecutive JSON reports to prove
the fix took effect instead of trusting the exit status.

The verdict also travels inside the BOM: eight `cdx:introspection:*` metadata
properties plus document-level annotations (one summary, one per actionable
remediation), documented in `docs/CUSTOM_PROPERTIES.md`. Pass
`--no-introspect-annotate` to keep the BOM untouched. When the report matters
more than the BOM, the CI gate `--introspect-fail-below <n>` exits with
status 4 after the BOM is written if the overall score is below the threshold;
see `docs/CLI.md`.

## Output streams and log discipline

cdxgen follows a strict stream contract:

- **stdout** carries the payload only, the BOM document when no `-o` file is
  given, or when you use `-o -` to write the BOM to stdout.
- **stderr** carries every diagnostic: progress, banners, warnings, the
  environment audit table, audit findings, and debug/trace logs.

This keeps stdout machine-parseable. To write the BOM directly to stdout (for
piping into another tool), use:

```bash
cdxgen -t js -o - . | jq '.components | length'
```

### Verbosity and progress flags

| Flag                          | Env equivalent                                      | Effect                                                  |
| ----------------------------- | --------------------------------------------------- | ------------------------------------------------------- |
| `-q`, `--quiet`               | `CDXGEN_LOG_LEVEL=silent`                           | Errors only                                             |
| `--verbose`                   | `CDXGEN_LOG_LEVEL=verbose`                          | + per-file/per-manifest detail                          |
| `--verbose --verbose`         | `CDXGEN_LOG_LEVEL=debug`, `CDXGEN_DEBUG_MODE=debug` | + debug output                                          |
| `--no-progress`               | `CDXGEN_NO_PROGRESS=true`                           | Force static (non-animated) output                      |
| `--color=always\|never\|auto` | `CDXGEN_COLOR`, `NO_COLOR`, `FORCE_COLOR`           | Color control                                           |
| `--log-format=json`           | `CDXGEN_LOG_FORMAT=json`                            | NDJSON records to stderr; disables the live region      |
|                               | `CDXGEN_UNICODE=false`                              | Use ASCII markers and spinner instead of unicode glyphs |
|                               | `CDXGEN_PLAIN=true`                                 | Plain mode: one line per event, nothing redrawn         |
|                               | `CDXGEN_TERMINAL_FEATURES=false`                    | No tab progress, links or synchronized output           |

When both a flag and its env equivalent are set, the **env var wins** so
existing CI configurations keep working unchanged.

`-v` prints the version, unchanged from v12. `--verbose` therefore has no short
form; repeat the long flag or set `CDXGEN_LOG_LEVEL=debug`.

The live progress region animates only when stderr is an interactive terminal.
Under a pipe or redirect, with `CI=true`, when `TERM` is `dumb` or `unknown`, in
server mode, inside worker threads, or with `--no-progress`, each phase emits a
single static summary line and no ANSI escape byte is written.

Unicode glyphs (the braille spinner and the `✔`/`✖`/`→` markers) are used
everywhere except legacy Windows consoles, which are detected by the absence of
`WT_SESSION`. Set `CDXGEN_UNICODE=true` or `false` to override the guess.

While the live region is on, a worker thread draws it, so it keeps moving while
cdxgen waits for a build tool such as Maven, Gradle, Go or npm. Where a worker
cannot start, for example under `node --permission` without `--allow-worker`,
cdxgen draws on the main thread and the region stands still during such waits.
The region is cleared while a child process writes to the terminal itself.

When cdxgen exits, on an uncaught error and on a signal that ends it (Ctrl-C and
SIGTERM, on Unix also SIGHUP and SIGQUIT, on Windows also Ctrl-Break), it clears
the region and the tab progress and shows the cursor again. The signal then has
its usual effect, so a shell still sees which one ended cdxgen. Ctrl-Z leaves a
clean terminal too, and the region returns when the scan is continued. On Deno,
Ctrl-Z stops the scan without this cleanup. SIGKILL cannot be caught.

A signal other than Ctrl-C that arrives while cdxgen waits for a build tool ends
cdxgen at once, without starting the next tool. The last row may then stay on
screen and the cursor may stay hidden, which `reset` or `tput cnorm` corrects.
Ctrl-C ends the build tool as well, after which cdxgen restores the terminal and
ends. On Deno, Ctrl-C during a build does the same as SIGTERM: cdxgen ends at
once, and the build tool may go on. As the first process of a container (PID 1),
cdxgen acts on a signal only after the build tool has ended.

A scan that outlives its terminal, such as a disowned job, goes on without the
display. When a program that embeds cdxgen listens for one of these signals,
cdxgen restores the terminal and leaves the rest to that program.

### Plain mode and screen readers

A screen reader reads out every redrawn line, so an animated spinner is noise.
Set `CDXGEN_PLAIN=true` to get plain mode: cdxgen prints one line when a step
starts and one when it ends, and never moves the cursor back over a line or
redraws it. Each outcome has its own character as well as its own colour
(`✔` success, `✖` failure, `→` skipped, or `+`, `x` and `~` with
`CDXGEN_UNICODE=false`). Screen readers often announce the ASCII characters more
predictably, and `NO_COLOR=1` removes colour. These settings help readers who
prefer less motion too.

### Terminal features

In an interactive run cdxgen can show progress on the terminal tab or taskbar
(OSC 9;4), turn paths it wrote into links (OSC 8) and draw each frame at once
(synchronized output, mode 2026). A terminal gets a sequence only when its own
documentation says it understands it:

| Terminal (how it is recognised)              | Tab progress     | Links            | Synchronized output          |
| -------------------------------------------- | ---------------- | ---------------- | ---------------------------- |
| Windows Terminal (`WT_SESSION`)              | yes [1]          | yes [2]          | yes, from 1.23.20211.0 [3]   |
| iTerm2 (`TERM_PROGRAM=iTerm.app`)            | from 3.6.6 [4]   | from 3.1 [5]     | when `TERM_FEATURES` has `Sy` [6] |
| Ghostty (`TERM_PROGRAM=ghostty`)             | from 1.2.0 [7]   | yes [8]          | yes [9]                      |
| VS Code terminal (`TERM_PROGRAM=vscode`)     | from 1.97 [10]   | from 1.89 [11]   | from 1.108 [12]              |
| GNOME Terminal and other VTE (`VTE_VERSION`) | no               | from 0.50 [13]   | no                           |

Windows Terminal names no version, and one that predates synchronized output
ignores the sequence. VS Code shows the progress only when `${progress}` is part
of its tab title or description setting. Any other terminal receives none of
these sequences, and neither does any terminal inside tmux or screen, or output
that is not a terminal. Over SSH the variables above are usually not passed on,
so the features stay off. Set `CDXGEN_TERMINAL_FEATURES=false` to turn them
off.

[1]: https://learn.microsoft.com/en-us/windows/terminal/tutorials/progress-bar-sequences
[2]: https://devblogs.microsoft.com/commandline/windows-terminal-preview-1-4-release/
[3]: https://github.com/microsoft/terminal/releases/tag/v1.23.20211.0
[4]: https://iterm2.com/downloads/stable/iTerm2-3_6_6.changelog
[5]: https://iterm2.com/downloads/stable/iTerm2-3_1_0.changelog
[6]: https://iterm2.com/feature-reporting/
[7]: https://ghostty.org/docs/install/release-notes/1-2-0
[8]: https://ghostty.org/docs/vt/osc/8
[9]: https://ghostty.org/docs/help/synchronized-output
[10]: https://code.visualstudio.com/updates/v1_97
[11]: https://code.visualstudio.com/updates/v1_89
[12]: https://github.com/microsoft/vscode-docs/blob/main/release-notes/v1_108.md
[13]: https://gist.github.com/egmontkob/eb114294efbcd5adb1944c9f3cb5feda

## Purl source resolution

cdxgen can accept a package URL (`pkg:*`) as the input path. By default the scan runs in artifact mode: it downloads the artifact the registry publishes for the purl's version, verifies its integrity hash against the one the registry documents, and scans the extracted contents. A purl without a version stands for the latest stable version the registry names (the `latest` dist-tag, PyPI's `info.version`, the crate's `max_stable_version`, the newest stable Packagist version, RubyGems' and pub.dev's latest, and the `release` of `maven-metadata.xml`), and `metadata.component` carries that version. The input purl stays on `metadata.component`, the verified digests land in its `hashes[]`, and the `cdx:purl:registry`, `cdx:purl:artifactFile` and `cdx:purl:artifactSha256` properties record the download. Pass `--purl-source repo` to resolve the purl to a cloneable repository URL and scan that instead. Purl types that are already source references (`github`, `bitbucket`, `generic`) keep the repository behavior in both modes.

Supported purl types for artifact mode, with the archive each registry publishes:

- `pkg:npm/...` (tarball from the version document's `dist.tarball`, verified against `dist.integrity`)
- `pkg:pypi/...` (source distribution from the PyPI JSON API, falling back to a wheel when the release has none; `digests.sha256`)
- `pkg:maven/...` (jar from the repository layout against the resolved repository base, plus the `-sources` jar when the repository publishes one; sibling `.sha256` or `.sha1` checksum files)
- `pkg:cargo/...` (crate from crates.io; the version's checksum)
- `pkg:gem/...` (gem from RubyGems; the `sha256` the versions API publishes)
- `pkg:composer/...` (dist archive from Packagist; verified when the dist carries a `shasum`)
- `pkg:pub/...` (archive from pub.dev; `archive_sha256`)

Artifact mode is strict about what it accepts and what it writes:

- A digest field the registry publishes must be a digest of the right length; a malformed one refuses the artifact instead of leaving it unverified. A registry that publishes no hash at all leaves the artifact unverified, which the run states.
- The download is capped while it streams, whether or not the server declares a length. The cap is 50 MiB, and `CDXGEN_PURL_ARTIFACT_MAX_BYTES` changes it.
- Unless `CDXGEN_ALLOWED_HOSTS` is set, the download must come from the registry host or from the content host of the purl type: `registry.npmjs.org` for npm, `files.pythonhosted.org` for PyPI, `repo1.maven.org` and `repo.maven.apache.org` for maven, `static.crates.io` for cargo, `rubygems.org` for gem, `api.github.com` and `codeload.github.com` for composer, and `pub.dev` and `storage.googleapis.com` for pub. A registry document that names another host is refused, and the message names the setting that allows it.
- A tar archive is extracted with regular files and directories only. Symbolic links, hard links, devices and FIFOs are dropped, owners and permission bits are not applied, and the entry count and the declared size are bounded (the size by `CDXGEN_UNZIP_MAX_BYTES` and `CDXGEN_UNZIP_MAX_RATIO`).
- The `-sources` jar of a maven artifact is extracted only when the repository publishes a `.sha256` or `.sha1` file for it and the download matches; otherwise it is skipped.
- Maven coordinates must be plain path segments, and a maven purl with a `classifier` or `repository_url` qualifier, or a `type` other than `jar`, is refused with a pointer to `--purl-source repo`.

Supported purl types for repository resolution with `--purl-source repo`:

- `pkg:npm/...` (registry metadata lookup)
- `pkg:pypi/...` (registry metadata lookup; the repository is read from the `project_urls` map, with `Source`, `Repository`, `Source Code`, `Code`, `Homepage` and `GitHub` spellings read case-insensitively and a URL on a known forge preferred)
- `pkg:gem/...` (registry metadata lookup)
- `pkg:cargo/...` (registry metadata lookup)
- `pkg:pub/...` (registry metadata lookup)
- `pkg:golang/...` (the module host's `?go-get=1` go-import meta tag, the module proxy's `.info` `Origin` record, or the structural `<host>/<org>/<repo>` mapping for github.com and bitbucket.org modules; the proxy is the first `https://` entry of `GOPROXY`, defaulting to proxy.golang.org; the repository recorded is the canonical one the meta tag or proxy names)
- `pkg:github/...` (direct repository mapping)
- `pkg:bitbucket/...` (direct repository mapping)
- `pkg:maven/...` (POM `scm` metadata lookup; version required)
- `pkg:composer/...` (Packagist metadata lookup)
- `pkg:generic/...` (requires `vcs_url` or `download_url` qualifier)

Any other type, such as `nuget`, `hex`, `cocoapods`, `swift`, `conan` or `gitlab`, is refused by both modes with a message that names the modes that can read it.

A repository-mode scan keeps the input purl on `metadata.component`, whatever the clone's manifests say, and records the checkout on the same component: the `cdx:purl:repository`, `cdx:purl:ref` and `cdx:purl:directory` properties (documented in [CUSTOM_PROPERTIES.md](./CUSTOM_PROPERTIES.md)) carry the resolved repository URL without credentials, the git ref that was checked out, and the package directory inside a multi-module clone. The clone of a maven purl is narrowed to the module whose pom.xml or Gradle publishing block declares the purl's coordinates, a PyPI purl to the directory whose manifest names the project, a Cargo purl to the workspace member, and a golang module to its subdirectory. The git ref for the purl's version is matched against the repository's tags in the shapes projects publish: the version and its `v` prefix, `<name>-<version>`, `<name>_<version>`, `release-<version>`, `rel/<version>`, the npm name forms, a golang module's `<subdirectory>/v<version>`, and, for a maven version of exactly `<major>.<minor>`, the `r<major>rv<minor>` form Bouncy Castle publishes (1.80 is tagged r1rv80). Without a match the repository's default branch is scanned, and the run says so.

Examples:

```shell
cdxgen -t js -o bom.json "pkg:npm/lodash@4.17.21"
cdxgen -t js -o bom.json "pkg:generic/example@1.0.0?vcs_url=git+https://github.com/cdxgen/cdxgen.git"
cdxgen -t java -o bom.json --purl-source repo "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.80"
cdxgen -t go -o bom.json --purl-source repo "pkg:golang/golang.org/x/crypto@v0.31.0"
```

Unsupported or malformed purl source types fail fast with explicit validation errors in both CLI and server mode.

## Git URL sources with a ref and subdirectory

A forge tree URL names more than a repository, and cdxgen reads the parts:

- `https://github.com/<owner>/<repo>/tree/<ref>/<subdir>`
- `https://gitlab.com/<group>/<repo>/-/tree/<ref>/<subdir>`
- `https://bitbucket.org/<owner>/<repo>/src/<ref>/<subdir>`

The repository is cloned at the ref and the scan runs inside the subdirectory, which must exist in the clone. `--git-branch` keeps priority over a ref spelled in the URL. A query string or fragment on the URL is ignored. The ref is read as one path segment, since the URL alone cannot say where a ref that contains slashes (`feature/x`) ends and the subdirectory begins; name such a ref in full with `--git-branch`. A ref that is not a safe git ref name, or a subdirectory that would leave the clone (traversal segments, backslashes, percent escapes, Windows drive forms, dangerous Unicode), fails the run before anything is cloned.

## Evidence artefacts of a temporary scan

With `--evidence` or `--include-crypto`, the atom file, the slice files and the enriched evinse output are written beside the output file. When the scan target is a temporary clone or an extracted artifact, the run keeps those artefacts in a directory of its own under the cdxgen temp root and removes it when the run ends, so only the BOM named with `-o` survives; the enriched BOM is still written to `-o`. Slice files named explicitly (`--usages-slices-file` and its siblings) are written where the operator named them.

## Configuration files

Tired of passing command line arguments to cdxgen?

JSON format

- .cdxgenrc
- .cdxgen.json

YAML format

- .cdxgen.yml
- .cdxgen.yaml

Examples:

```json
{
  "type": "java",
  "print": true,
  "output": "bom.json"
}
```

```yaml
# Java type
type: java
# Print the BOM as table and tree
print: true
# Set the output file
output: bom.json
# Only include these components in the BOM
only: org.springframework
```

cdxgen reads the config file from the directory it runs in, which is often the project being scanned, so the file carries that project's trust. A config file may set the command-line options by their long name, in kebab-case or camelCase, or by the aliases `o`, `t`, `r`, `p`, `c`, `q` and `exclude-regex`. Any other key, including yargs' `extends`, is ignored with a warning. The options `allowed-agent-marketplaces` and `bom-audit-include-bundled` (a scanned repository must not approve its own marketplaces or hide bundled content from the audit), `bom-audit-rules-dir` (the JSONata conditions of a rules directory run synchronously, so a project that names one could keep the scan busy), `evidence`, the `*-slices-file` options (`deps-slices-file`, `usages-slices-file`, `callsites-slices-file`, `data-flow-slices-file`, `reachables-slices-file` and `semantics-slices-file`), `scalasem-command`, `server`, `server-host`, `server-port`, `skip-dt-tls-check`, `feature-flags`, `generate-key-and-sign`, `tui` and `help` are left to the command line and `CDXGEN_` environment variables, and so are project types that inventory the host rather than the project, such as `os`, `hbom` or `vscode-extension`. A `profile` or `technique` taken from the file does not turn on evidence collection (the `research`, `threat-modeling`, `introspect` and `ml-deep` profiles and the `source-code-analysis` technique do when the operator chooses them), and the `operational` profile taken from the file does not add the `os` project type. A project type in the file must be one cdxgen knows by exactly that name, as listed in [PROJECT_TYPES.md](PROJECT_TYPES.md); any other, including a differently capitalized name such as `Java`, is ignored with a warning. Path options such as `output` must stay inside the config's directory after symbolic links are resolved. A value with a `..` segment is refused, because the file system follows a link before it takes the parent. Each `exclude` or `include-regex` pattern may be at most 512 characters long, and together they may stand for at most 128 patterns once brace expressions such as `{test,tests}` or `{1..9}` are expanded and glob has split the `..` segments from the `**` segments before them, because every expanded pattern is matched against every file. A pattern with commas and no braces, such as `test,tests`, counts once for each entry, because the evidence filters read it as a list. A `server-url` that only the config file names is ignored, with a warning, when the Dependency-Track API key comes from the command line or the environment, so the key is not sent to a server the scanned project chose; name the server on the command line or in `CDXGEN_SERVER_URL` to send it. When [internal packages](INTERNAL_PACKAGES.md) are declared or detected, the BOM is not uploaded to a `server-url` or `tea-publish` server that only the config file names, unless `--internal-registry` trusts its host. Patterns past that limit are dropped with a warning, in the order they appear, and braces whose expansion depends on the rest of the pattern, such as `{a}` or an unclosed `{`, count as over the limit. A `filter` or `only` list may hold at most 128 terms, because every term is searched for in every component, and the terms past that are dropped with a warning. An `include-regex` pattern that is absolute or has a `..` segment is dropped as well, because it would search outside the project. It cannot turn installs on when `--no-install-deps` is on the command line, or in secure mode unless `--install-deps` is passed there. In secure mode it cannot name a C/C++ compilation database either: `compile-commands` is then taken only from the command line or `CDXGEN_COMPILE_COMMANDS`, and the file's value is ignored with a warning. An `introspect: true` or `profile: introspect` in the file still produces the introspection report, but does not let the project's build tools run while installs are off. An `include-formulation`, `include-crypto` or crypto-collecting `profile` in the file does not add the scanning host's crypto libraries, certificates, authorized keys and keychain items to formulation either; both formulation and crypto collection must be asked for on the command line or through `CDXGEN_` environment variables for that. When `--bom-audit` or `CDXGEN_BOM_AUDIT` turns the BOM audit on, the file's `profile` and `bom-audit-*` settings are ignored with a warning, because a profile such as `ml-tiny` strips the component properties the audit rules read and the `bom-audit-*` options narrow what it checks. In secure mode the file's `bom-audit` and `bom-audit-*` settings are always ignored. Settings such as `install-deps`, `introspect`, `deep`, `server-url`, `type`, `exclude`, `exclude-type` and `license-policy` print a notice when a config file sets them.

### Environment variables

All command line arguments can also be passed as environment variables using the "CDXGEN\_" prefix.

```shell
export CDXGEN_TYPE=java
export CDXGEN_PROJECT_NAME=foo
```

Environment variables override values from the configuration files.

### Config value ordering

- Command-line arguments
- Environment variables
- Configuration files (JSON first, followed by yaml)

### Custom metadata properties

Properties such as the owning team or a cost centre can be added to `metadata.properties` next to the ones cdxgen discovers. Unlike other options, the sources are combined rather than overridden:

```shell
cdxgen -t java --metadata-property team=payments --metadata-property tier=1 .
export CDXGEN_METADATA_PROPERTIES='{"team":"payments","tag":["pci","eu"]}'
```

```yaml
metadataProperties:
  team: payments
  # a list repeats the property once per value
  tag:
    - pci
    - eu
```

A config file may also use the flag's own spelling, `metadata-property: [team=payments]`, and `CDXGEN_METADATA_PROPERTY=team=payments` sets a single property. When several sources set the same name, that name takes its values from the source that wins in the order above; every other name is kept from wherever it was set. Values pass the same credential redaction as the discovered properties, and never replace a discovered property.

The `cdx:` and `internal:` namespaces hold the facts cdxgen establishes itself, such as `cdx:bom:componentSrcFiles`. A config file lives in the tree being scanned, so it cannot set properties in those namespaces: cdxgen warns and ignores them. Pass such a property on the command line or in the environment when it is intentional.

## Evinse Mode / SaaSBOM

Evinse (Evinse Verification Is Nearly SBOM Evidence) generates component evidence and SaaSBOM data for supported languages. The tool is powered by [atom](https://github.com/AppThreat/atom) for Java, JavaScript, TypeScript, Python, and C/C++ flows, by [dosai](https://github.com/owasp-dep-scan/dosai) for .NET flows, and by `golem` for Go semantic evidence. cdxgen also supports `--evidence` during BOM generation. This section focuses on direct `evinse` usage for advanced workflows. See [`EVINSE.md`](EVINSE.md) for the dedicated command guide.

<img src="_media/occurrence-evidence.png" alt="occurrence evidence" width="256">

<img src="_media/callstack-evidence.png" alt="occurrence evidence" width="256">

<img src="_media/saasbom-services.png" alt="occurrence evidence" width="256">

### Pre-requisites

- The atom companion (native binary on most platforms; Java > 23 only on the jar-based darwin-amd64, windows-arm64, and linux-arm64-musl triples)
- Application source code
- Input SBOM in CycloneDX >1.5 format. Use cdxgen to generate one.

### Usage

```shell
evinse -h
Options:
  -i, --input                    Input SBOM file. Default bom.json
                                                           [default: "bom.json"]
  -o, --output                   Output file. Default bom.evinse.json
                                                    [default: "bom.evinse.json"]
  -l, --language                 Application language
  [choices: "java", "jar", "javascript", "python", "android", "cpp"] [default: "
                                                                          java"]
      --force                    Force creation of the database
                                                      [boolean] [default: false]
      --skip-maven-collector     Skip collecting jars from maven and gradle cach
                                 es. Can speedup re-runs if the data was cached
                                 previously.          [boolean] [default: false]
      --with-deep-jar-collector  Enable collection of all jars from maven cache
                                 directory. Useful to improve the recall for cal
                                 lstack evidence.     [boolean] [default: false]
      --annotate                 Include contents of atom slices as annotations
                                                      [boolean] [default: false]
      --with-data-flow           Enable inter-procedural data-flow slicing.
                                                      [boolean] [default: false]
      --with-reachables          Enable auto-tagged reachable slicing. Requires
                                 SBOM generated with --deep mode.
                                                      [boolean] [default: false]
      --exclude, --exclude-regex Additional glob pattern(s) to ignore during
                                 Atom evidence generation.          [array]
      --usages-slices-file       Use an existing usages slices file.
                                                 [default: "usages.slices.json"]
      --callsites-slices-file    Use an existing callsites slices file (JS/TS).
      --data-flow-slices-file    Use an existing data-flow slices file.
                                              [default: "data-flow.slices.json"]
      --reachables-slices-file   Use an existing reachables slices file.
                                             [default: "reachables.slices.json"]
  -p, --print                    Print the evidences as table          [boolean]
      --version                  Show version number                   [boolean]
  -h                             Show help                             [boolean]
```

To generate an SBOM with evidence for a java project.

```shell
evinse -i bom.json -o bom.evinse.json <path to the application>
```

By default, only occurrence evidence is determined by creating usages slices. To generate callstack evidence, pass either `--with-data-flow` or `--with-reachables`.

#### Reachability-based call stack evidence

atom supports reachability-based evidence generation for Java, JavaScript, and TypeScript applications. Reachability refers to data flows that originate from entry points (sources) ending at a sink (which are invocations to external libraries). The technique used is called "Forward-Reachability".

Two necessary prerequisites for this slicing mode are that the input SBOM must be generated with cdxgen and in deep mode (only for java, jars, python type) and must be placed within the application directory.

```shell
cd <path to the application>
cdxgen -t java --deep -o bom.json --evidence .
```

```shell
cd <path to the application>
cdxgen -t python --deep -o bom.json --evidence .
```

For JavaScript and TypeScript applications, deep mode is optional.

```shell
cd <path to the application>
cdxgen -t js -o bom.json .
evinse -i bom.json -o bom.evinse.json -l js --with-reachables .
```

#### Data flow-based call stack evidence

Often reachability cannot be computed reliably due to the presence of wrapper libraries or mitigating layers. Further, the repository being analyzed could be a common module containing only the sink methods without entry points (sources). In such cases, data-flow-based slicing can be used to compute call stack using a "Reverse-Reachability" algorithm. This is however a time and resource-consuming operation and might even require atom to be run externally in [java mode](https://cdxgen.github.io/cdxgen/#/ADVANCED?id=use-atom-in-java-mode).

```shell
evinse -i bom.json -o bom.evinse.json --with-data-flow <path to the application>
```

#### Performance tuning

To improve performance, you can cache the generated usages and data-flow slices file along with the bom file.

```shell
evinse -i bom.json -o bom.evinse.json --usages-slices-file usages.json --data-flow-slices-file data-flow.json --with-data-flow <path to the application>
```

#### Other languages

For .NET projects, generate the input BOM in deep mode so dosai can add source-backed occurrence evidence and API endpoint services. Use `--profile research` when you also want dosai data-flow call stacks and crypto analysis.

```shell
cdxgen -t dotnet --deep --evidence -o bom.json <path to the application>
evinse -i bom.json -o bom.evinse.json -l dotnet --profile research <path to the application>
```

dosai-derived services are sanitized before being written to the BOM. cdxgen strips URL credentials, query strings, and fragments, and emits authorization policy and role counts rather than raw policy or role values.

For JavaScript or TypeScript projects, pass `-l javascript`.

```shell
evinse -i bom.json -o bom.evinse.json --usages-slices-file usages.json --data-flow-slices-file data-flow.json -l javascript --with-data-flow <path to the application>
```

For Go projects, generate the base BOM first and then run `evinse -l go`. When the optional `golem` binary is available from `@cdxgen/cdxgen-plugins-bin`, Evinse maps Go module inventory to semantic source evidence.

```shell
cdxgen -t go -o bom.json <path to the application>
evinse -i bom.json -o bom.evinse.json -l go --golem-callgraph static <path to the application>
```

Golem adds occurrence and call-stack evidence plus `cdx:golem:*` properties for usage scopes, occurrence kinds, security signals, local replacements, vendoring, private module candidates, license-file evidence, build directives, generated files, native artifacts, and Go toolchain directives.

Use `--golem-callgraph static` for normal CI, and use `rta` or `vta` for more precise root-based call graph evidence where higher runtime and memory use are acceptable. Use `--golem-tags` when build tags change the reachable packages, and `--golem-tests` when test-only dependency use is part of the review.

After enrichment, import the BOM into `cdxi` and use `.golemsummary`, `.golemhotspots`, `.golemcoverage`, `.occurrences`, and `.callstack`. To audit the Golem properties, run `cdx-audit --bom bom.evinse.json --direct-bom-audit --categories golem`.

See [Go Evinse with Golem](GO_EVINSE_GOLEM.md), [the Go Evinse threat model](GO_EVINSE_GOLEM_THREAT_MODEL.md), and [the Go Evinse tutorial](LESSON14.md) for the complete workflow.

#### Excluding source paths from Atom evidence

When cdxgen or evinse invokes atom to create occurrence, reachability, or data-flow evidence, `--exclude` glob patterns are converted to Scala/Java-compatible regular expressions and applied to Atom evidence. Directory fragments are also forwarded through `CHEN_IGNORE_DIRS`, which Atom applies across supported frontends. For JavaScript and TypeScript, the same directory fragments are forwarded through `ASTGEN_IGNORE_DIRS` to improve astgen traversal performance.

```shell
cdxgen -t js --profile research --exclude "**/fixtures/**" --exclude "**/*.spec.js" -o bom.json <path to the application>
```

The same behavior applies when running evinse directly:

```shell
evinse -i bom.json -o bom.evinse.json -l javascript --exclude "**/fixtures/**" <path to the application>
```

This prevents excluded source files and directories from contributing package usage and occurrence evidence. cdxgen extracts stable literal directory fragments from excludes such as `**/fixtures/**` and merges them with any existing `CHEN_IGNORE_DIRS` value before invoking Atom. For JavaScript and TypeScript projects, directory fragments are also merged with `ASTGEN_IGNORE_DIRS`; full glob patterns such as `**/*.spec.js` are converted to regular expressions for evidence filtering.

For Python with cached usages and reachables file.

```shell
evinse -i bom.json -o bom.evinse.json --usages-slices-file usages.json --reachables-slices-file reachables.json -l python --with-reachables <path to the application>
```

## Generate SBOM from maven or gradle cache

There could be Java applications with complex dependency requirements. Or you might be interested in cataloging your Maven or gradle cache.
A bonus of this mode is that the resulting SBOM would have a property called `internal:Namespaces` with a list of class names belonging to each jar. An entry name longer than 4096 characters is not listed, and the names kept stop at 16 MiB for one jar and at 128 MiB for one run, with a warning.

Android libraries published as `.aar` files are read too. Their class names come from `classes.jar` and every jar under `libs/` inside the `.aar`, and the hashes are those of the `.aar` file itself. Each inner jar is copied to a temporary file to be read, so a dry run lists no class names for an `.aar`.

A `--deep` or `--resolve-class` scan of a Maven project gets the same property. In a project of several modules that was not installed with `mvn install`, Maven cannot copy the dependencies of a module that uses another one. cdxgen then reads the jars Maven did copy, and the others from the local Maven repository, where Maven has downloaded them. The modules themselves have no class names until they are built, and a message says how many jars were read when one of a library is missing.

### Generate evidence of usage

After generating an SBOM from a cache, you can look for evidence of direct usage with evinse.

```shell
# compile or build your application
evinse -i <bom from cache> -o bom.evinse.json <application path>
# Generate data-flow evidence (Takes a while)
# evinse -i <bom from cache> -o bom.evinse.json --with-data-flow <application path>
```

Evinse would populate `component.evidence` objects with occurrences (default) and call stack (in data-flow mode). Those without evidence are either transitive or unused dependencies.

## Rust crate metadata from the local Cargo registry

crates.io asks automated clients for [at most one request per second, made serially](https://crates.io/policies). cdxgen honours that, which means a `FETCH_LICENSE` run over a few hundred crates would otherwise spend several minutes waiting on the registry.

To avoid the wait, cdxgen reads the local Cargo registry under `CARGO_HOME` (default `~/.cargo`) before it asks crates.io. Two things there answer most of the question:

- `registry/src/<registry>/<name>-<version>/Cargo.toml`: the manifest Cargo normalised at publish time, carrying the license, description, repository, homepage and minimum Rust version.
- `registry/index/<registry>/.cache/...`: the sparse index, carrying the checksum, feature table, yanked flag and publish time.

A crate answered this way is marked `cdx:cargo:metadataSource=local-registry` and costs no request. Crates the local registry cannot account for, typically ones the lockfile pins but the build never compiled, still go to crates.io, one per second.

```shell
# Populate the local registry first, and the SBOM run does far less network I/O
cargo fetch
FETCH_LICENSE=true cdxgen -t rust -o bom.json .
```

What the local registry cannot supply is **publisher identity**: the index records when a version was published, but not by whom. The publisher-drift, ownership and release-cadence signals therefore have no local equivalent, so `cdx-audit` deliberately takes the registry path for Rust and pays the rate limit. Set `CARGO_METADATA_SOURCE=registry` to force that behaviour for SBOM generation too.

## Mixed Java Projects

If a java project uses maven and gradle, maven is selected for SBOM generation under default settings. To force cdxgen to use gradle, use the argument `-t gradle`. Similarly, use `-t scala` for scala SBT.

## Generating container SBOM on Windows

cdxgen supports generating container SBOM for Linux images on Windows. Follow the steps listed below.

- Ensure cdxgen-plugins-bin >= 2.2.0 is installed.

```shell
npm install -g @cdxgen/cdxgen-plugins-bin
```

- Run "Docker for Desktop" as an administrator with the 'Exposing daemon on TCP without TLS' setting turned on.
  Run Powershell terminal as administrator. Without this, cdxgen would fail while extracting symlinks.
- Invoke cdxgen with `-t docker`

```shell
cdxgen -t docker -o bom.json <image name>
```

## Generate SBOM with evidence for the cdxgen repo

Why not?

```shell
cdxgen -t php -t js -t jar -t ruby --exclude "**/test/**" -o bom.json
evinse -i bom.json -o bom.evinse.json -l javascript

# Don't be surprised to see the service endpoint offered by cdxgen!
# Review the reachables.slices.json and file any vulnerabilities or bugs!
```

## Use Atom in Java mode

For large projects (> 1 million lines of code), atom must be invoked separately for the slicing operation. Follow the instructions below.

- Download the latest [atom.zip release](https://github.com/AppThreat/atom/releases)

```shell
unzip atom.zip
cd atom-1.0.0/bin

# Java project
./atom -J-Xmx16g usages -o app.atom --slice-outfile usages.json -l java <path to repo>

# C project
./atom -J-Xmx16g usages -o app.atom --slice-outfile usages.json -l c <path to repo>

node bin/cdxgen.js -o bom.json -t c --usages-slices-file usages.json <path to repo>
```

Change 16g to 32g or above for very large projects. For the Linux kernel, a minimum of 128GB is required.

## Customize metadata.authors in BOM

Use the argument `--author` to override the author name. Use double quotes when the name includes spaces. Multiple values are allowed.

```
cdxgen --author "OWASP Foundation" --author "Apache Foundation" -t java ...
```

## metadata.tools records the tools that ran

Besides cdxgen itself, the BOM's `metadata.tools.components` names every external helper and build tool this run started, such as the bundled plugin helpers (trivy, osquery, dosai, sourcekitten, golem) and the build tools cdxgen ran or provisioned (mvn, gradle, sbt, pnpm). A binary that is missing or whose spawn was blocked is not listed, and neither are wrapper shells or the Node.js runtime. Bundled helpers are reported with the version and identity of the `cdxgen-plugins-bin` package that ships them, and only the helper names cdxgen knows (cargo-auditable, cdxrs, cdxui, dosai, golem, kosi, osquery, rusi, sourcekitten, trivy and trustinspector) are looked up in the plugins manifest, so a manifest entry cannot change what is reported for git or a build tool; the JVM build tools cdxgen provisions carry the version it resolved; other tools carry a version only when cdxgen already knew it, since cdxgen never runs a tool just to learn its version. The executed tools follow any tools passed in by the caller, sorted by name, and cdxgen comes last. A run that started nothing external keeps the tools block exactly as before. For spec version 1.4 output the entries appear in the legacy `tools` array instead. In server mode the list is reset between scans, but scans that overlap in time share it.

## Generate bash/zsh command completions

Run the commands such as cdxgen, evinse, etc with completion as the argument.

```shell
cdxgen completion >> ~/.zshrc

# cdxgen completion >> ~/.bashrc

# evinse completion >> ~/.zshrc
```

## BOM Profile

With profiles, cdxgen can generate a BOM that is optimized for a specific use case or purpose. The default is `generic`.

| Profile            | Purpose                                                                   | Configurations enabled                 |
| ------------------ | ------------------------------------------------------------------------- | -------------------------------------- |
| appsec             | BOM will be consumed by application security for vulnerability management | Enable deep mode                       |
| research           | BOM for security research                                                 | Enables deep and evidence mode         |
| operational        | Generate OBOM                                                             | projectType set to os                  |
| license-compliance | Fetch license data                                                        | Set FETCH_LICENSE environment variable |

## BOM lifecycles

By default, cdxgen attempts to generate a BOM for the `build` lifecycle [phase](https://cyclonedx.org/docs/1.5/json/#tab-pane_metadata_lifecycles_items_oneOf_i0) for applications and `post-build` phase for container images. Using the argument, `--no-install-deps` it is possible to generate `pre-build` BOM for certain languages and ecosystems (Eg: Python) by disabling the package installation feature. Or explicitly pass `--lifecycle post-build` to generate an SBOM for android, dotnet, and go binaries.

Example:

```shell
cdxgen -t android --lifecycle post-build -o bom.json <path to apks>
```

```shell
cdxgen -t dotnet --lifecycle post-build -o bom.json <path to dotnet binaries>
```

```shell
cdxgen -t go --lifecycle post-build -o bom.json <path to go binaries>
```

## Legacy dotnet and Java projects

To obtain transitive dependencies and a complete dependency tree for dotnet projects, `dotnet restore` command needs to be executed. Recent versions of cdxgen would attempt to restore all the solution and .csproj files when there are no `project.assets.json` files found.

This, however, requires the correct version of dotnet SDK to be installed. The official container image bundles version 8.0 of the SDK.

```shell
docker run --rm -v /tmp:/tmp -v $(pwd):/app:rw -it ghcr.io/cdxgen/cdxgen -r /app -o bom.json -t dotnet
```

If the project requires a different version of the SDK, such as .Net core 3.1 or dotnet 6.0, then try with the below custom [images](https://github.com/cdxgen/cdxgen/ci/base-images).

```shell
docker run --rm -v /tmp:/tmp -v $(pwd):/app:rw -it ghcr.io/cdxgen/cdxgen-dotnet:v14 -r /app -o bom.json -t dotnet
```

If the project requires legacy frameworks such as .Net Framework 4.6/4.7, then a Windows operating system or container is required to generate the SBOM correctly. A workaround is to commit the project.assets.json and the lock files to the repository from Windows and run cdxgen from Linux as normal.

For Java projects that require a specific runtime, use the custom images `ghcr.io/cdxgen/cdxgen-java11:v14` (Java 11), `ghcr.io/cdxgen/cdxgen-java17:v14` (Java 17), `ghcr.io/cdxgen/cdxgen-java21:v14` (Java 21) or `ghcr.io/cdxgen/cdxgen-java25:v14` (Java 25). Alternatively, use Java version aliases via CLI as shown.

```shell
cdxgen -t java11
cdxgen -t java17
cdxgen -t java25
cdxgen -t java26
```

[sdkman](https://sdkman.io) must be installed and setup for these arguments to work.

### Java4Shell and the container images

Java4Shell (CVE-2026-114938) is a heap overflow in the HotSpot C2 Base64 decode intrinsic on x86-64 CPUs with AVX-512 VBMI. It affects OpenJDK 17.0.6 and later from any vendor, and ARM64 is not affected. cdxgen itself is Node.js, but the images bundle JDKs and cdxgen runs Maven, Gradle and sbt on the code it scans. Every cdxgen image that installs a JDK therefore sets `JAVA_TOOL_OPTIONS` to include `-XX:+IgnoreUnrecognizedVMOptions -XX:-UseBASE64Intrinsics`, next to the values the image already carried (`-Dfile.encoding=UTF-8`, and `--enable-native-access=ALL-UNNAMED` in the bun and deno images). The first flag lets JDK 8 start, because it does not know the second. Both are harmless on ARM64 and ppc64le. The flags stay until every pinned JDK is a build that fixes the defect.

Outside the images, set the same variable for the JVMs cdxgen starts, and stop any Gradle daemon that is already running so that it picks up the new value:

```shell
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS} -XX:+IgnoreUnrecognizedVMOptions -XX:-UseBASE64Intrinsics"
gradle --stop
```

On a Linux x86-64 host whose `/proc/cpuinfo` lists `avx512f`, `avx512bw`, `avx512vbmi` and `bmi2`, cdxgen prints a one-line warning when the JDK it runs is 17.0.6 or later and none of `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS` and `_JAVA_OPTIONS` contains `-XX:-UseBASE64Intrinsics`. cdxgen only warns; it does not add JVM flags to your own builds. To check an image, `java -XX:+PrintFlagsFinal -version | grep UseBASE64Intrinsics` should report `false`.

### sdkman and non-root users in the images

In `ghcr.io/cdxgen/cdxgen`, everything under `/opt`, including the sdkman candidates, is read-only for the `cyclonedx` user. That is deliberate: project build scripts run as that user and cannot replace the bundled JDK and build tools. A type such as `-t java17` still works for a JDK the image does not carry. When the sdkman candidates directory is not writable, cdxgen installs the JDK into a per-user overlay: a directory under `~/.cdxgen/sdkman` (or under the temporary directory when the home is not writable, or at `CDXGEN_SDKMAN_OVERLAY_DIR`) that links sdkman's own scripts and keeps its own candidates, tmp and archives. `JAVA_HOME` and the `PATH` then name the JDK in the overlay, and the bundled candidates stay read-only. The overlay needs network access to sdkman's servers and a home or temporary directory that the user can write to, so a container run with a read-only root file system and no writable temporary directory cannot install extra JDKs. In that case, or when the install fails for another reason, cdxgen prints what sdkman reported, names the JDK that stays active, and records the requested and the used version as a `tool.mismatch` event in the tool ledger. Use an image that bundles the JDK you need (`ghcr.io/cdxgen/cdxgen-java17:v14`, or one of the Temurin images) instead.

### Pinning JVM build tools

The JVM build tools themselves can be pinned the same way by appending an sdkman version to the tool type. cdxgen installs exactly that version with sdkman, sets `MAVEN_HOME`/`GRADLE_HOME`/`SBT_HOME` plus the matching command variables, and uses it for dependency resolution, overriding any wrapper scripts the project may contain.

```shell
cdxgen -t maven3.9.9 -t java17     # Maven 3.9.9 plus a Temurin 17 JDK
cdxgen -t gradle8.14               # resolves the newest stable 8.14.x
cdxgen -t sbt1.10.11
cdxgen -t scala3.6.4
```

Version identifiers must be exact sdkman identifiers (see `sdk list maven`), except that a partial prefix such as `maven3.9` is resolved to the newest stable matching release. A compatible JDK is derived automatically from the tool requirements (Maven 4 and Gradle 9 need Java 17+, for example) and provisioned first when the current Java is older. When no JDK type is passed, cdxgen defaults to Java 21. `MAVEN_TOOL`, `GRADLE_TOOL`, `SBT_TOOL`, and `SCALA_TOOL` environment variables can declare the same pins without CLI types.

With the `jvm-tool-setup` feature flag, cdxgen can also derive the toolchain from the repository itself before generating the BOM:

```shell
cdxgen --feature-flags jvm-tool-setup -t java /src
```

In this mode, versions are read from a `.sdkmanrc` file, the `MAVEN_VERSION`/`GRADLE_VERSION`/`SBT_VERSION`/`SCALA_VERSION` environment hints used by container images, and Gradle/Maven wrapper properties or sbt's `project/build.properties`. Projects that pin a tool through a wrapper are left alone, the wrapper provisions its own distribution, and only JDK compatibility is checked. Repositories that use a tool without a wrapper get a sensible default installed when no usable command exists.

Since the versions come from the repository, review them before scanning code you do not trust: a repository can ask for an old build tool, and cdxgen would install and run it. Use `--dry-run` to see the toolchain first.

#### Previewing the toolchain with a dry run

`--dry-run` reports the toolchain cdxgen would set up without downloading, installing, or executing anything. Each install, each JDK decision, and each command variable that would be rewritten appears in the activity summary as a blocked entry:

```shell
cdxgen --dry-run --feature-flags jvm-tool-setup -t java /src
```

```
| ACT-0096 | java | maven  | provision | sdkman:maven@3.0.4 | blocked                                       |
|          |      |        |           |                    | Would install maven 3.0.4 with sdkman:        |
|          |      |        |           |                    | pinned by the project's .sdkmanrc.            |
| ACT-0100 | java | gradle | discover  | gradle@8.14.3      | completed                                     |
|          |      |        |           |                    | Detected gradle 8.14.3 pinned by the          |
|          |      |        |           |                    | project's build tool wrapper. Nothing would   |
|          |      |        |           |                    | be installed because the project provisions   |
|          |      |        |           |                    | it itself.                                    |
| ACT-0101 | java | java   | decision  | java>=17           | blocked                                       |
```

Tool versions are left unresolved in this mode, because resolving a partial pin such as `maven3.9` means querying sdkman over the network. The JDK is reported as a requirement rather than an install unless a `javaNN` type was passed explicitly, since cdxgen would run `java --version` to decide whether the active JDK is new enough, and a dry run does not run it.

### Gradle dependency lockfiles

A Gradle build that uses [dependency locking](https://docs.gradle.org/current/userguide/dependency_locking.html) commits a `gradle.lockfile` per project directory, and cdxgen can read those files without running Gradle. Both the Gradle 6+ layout (`gradle.lockfile`, plus `buildscript-gradle.lockfile` and `settings-gradle.lockfile` for the buildscript classpaths) and the Gradle 4.8 to 5.x layout (`gradle/dependency-locks/<configuration>.lockfile`) are parsed. The versions in a lockfile are the ones Gradle resolved, so the components carry them with full identity confidence, scoped by the configurations that lock them: a buildscript or settings lock is build tooling with the `excluded` scope.

The lockfiles are read instead of a Gradle run when dependency installation is disabled, or when the `gradle-prefer-lockfile` feature flag asks for it:

```shell
cdxgen --feature-flags gradle-prefer-lockfile -t gradle /src
```

The `GRADLE_PREFER_LOCKFILE` environment variable set to `true` is the same switch; see [ENV.md](ENV.md). The preference stops every Gradle invocation, `gradle properties` included. A scan with dependency installation disabled skips only `gradle dependencies`, so `gradle properties` still names the root project and the subprojects wherever project tooling is allowed. When Gradle runs and succeeds it enforces the lockfiles itself, so cdxgen does not parse them a second time; when a Gradle run yields no components of its own, the lockfiles are the fallback. The version catalog `gradle/libs.versions.toml`, which declares coordinates without resolving them, is used when neither Gradle nor the lockfiles produced any components.

When nothing ran `gradle properties`, the primary component of a lockfile-only BOM is named after `rootProject.name` in `settings.gradle` or `settings.gradle.kts` when that is a plain string literal, and after the build's directory otherwise. The same name is used when the tree also holds a Maven project in a subdirectory, which is then listed as a part of the main component.

A lockfile says nothing about which module depends on which, so lockfile-only components carry no dependency edges, and the scan records `jvm.gradle.lockfile-only` in the build ledger to say so. Custom `dependencyLocking.lockFile` paths, the Nebula `dependencies.lock` and Palantir `versions.lock` formats are not read.

### Gradle verification metadata

A Gradle build can commit a `gradle/verification-metadata.xml`, written by [`gradle --write-verification-metadata`](https://docs.gradle.org/current/userguide/dependency_verification.html), which records the checksums and PGP key ids Gradle verified for every artifact it resolved. cdxgen reads that file without running Gradle, the way it reads the lockfiles. The digests it records are merged into every maven component of the scan whose coordinates match: a digest of the artifact itself, which the local-cache lookup computed from the jar, is the stronger claim and always wins, and the recorded digests only fill the algorithms the component still lacks. Where the file records a different digest for an algorithm the component already has, the component keeps its own digest and gains `cdx:gradle:verificationMismatch=true`, which the `INT-016` audit rule reports. A released Maven version does not change after publishing, so a stale file cannot explain a mismatch; the likely causes are an artifact republished on a mirror or internal repository, or a corrupted or tampered cache. SNAPSHOT versions are not compared, because the file can record several timestamped builds of one. A matched component also names the verification methods and, when the artifact is signed, the PGP key ids in `cdx:gradle:*` properties, and the primary component of the BOM records whether the build verifies metadata and signatures at all.

The file records what Gradle verified when it was written; it travels with the source, and cdxgen does not re-check the digests against the artifacts. Trust rules, key-server URIs, origins and reasons are counted or dropped rather than evaluated, and the keyring file the configuration may name is not read.

When neither a Gradle run, nor the lockfiles, nor a version catalog produced any components, the coordinates of the verification file can stand in as the last resort. Because the file may be stale and cannot tell a runtime dependency from build tooling, this fallback is off by default and runs only with the `gradle-verification-fallback` feature flag (or the `GRADLE_VERIFICATION_FALLBACK` variable):

```shell
cdxgen --feature-flags gradle-verification-fallback -t gradle /src
```

With the flag, a component is emitted for each coordinate that has a main jar or aar artifact, marked `cdx:gradle:verificationMetadata=true` and scoped `optional`, since the file cannot tell what the component's scope is, and the scan records `jvm.gradle.verification-metadata-only` in the build ledger to say so. A default run only enriches.

### Maven Central rate limits

Maven Central answers heavy consumers with HTTP 429 and keeps an IP blocked for longer the more requests arrive during a block. cdxgen keeps its own traffic to Central small:

- POMs, licences, hashes and jar coordinates are read from the local Maven repository, the Gradle module cache and the Coursier cache first, including every parent POM. A project that has been built usually needs no request at all. `MAVEN_CACHE_DIR`, `-Dmaven.repo.local`, `<localRepository>`, `GRADLE_USER_HOME`, `GRADLE_RO_DEP_CACHE` and `COURSIER_CACHE` are honoured.
- A jar also carries its own metadata: the `pom.xml` under `META-INF/maven` inside it, chosen by the `pom.properties` that matches the jar's own coordinates even in a shaded jar, and the `Bundle-License` the MANIFEST names. Both are read in the local phase, before any remote POM, and a licence the package already has always wins.
- License enrichment fetches POMs remotely only with `FETCH_LICENSE=true`, and never for snapshots or the project's own modules.
- A Maven reactor is resolved once, from its aggregator: the recursive `dependency:tree` writes one tree per module, and a member `pom.xml` whose tree came back is not run again. Poms outside the reactor, and every pom after a failed aggregator run, still run on their own.
- The search for jars by their SHA-1 is throttled soon. While it is paused, cdxgen asks deps.dev, which knows the files of Maven Central by their SHA-1 too. Only the checksum is sent.
- After the first 429, cdxgen stops contacting that host for ten minutes, or for as long as `Retry-After` asks, and prints one warning. The jar hash search on central.sonatype.com treats a throttled client the same way: that host answers an over-eager consumer with HTTP 404 and a `Retry-After` header, so a 404 that carries `Retry-After` opens the same circuit as a 429, while a 404 without the header stays a genuine miss. Only the `Retry-After` header turns a 404 into a throttle; rate-limit reset headers that some hosts send with every answer never do.
- The build tools are stopped as well. When Maven, Gradle or sbt reports an HTTP 429 from its repository, cdxgen runs no further resolution with that tool in the scan: no text-format `dependency:tree` retry, no parent `-N` retry, no Maven run for the remaining pom files, no `copy-dependencies`, no further Gradle task or properties round, no per-subproject sbt retry and no further sbt build. The direct dependencies each remaining `pom.xml` declares are still parsed. Mill and scala-cli resolve in one run, which is reported the same way. In every case one warning names the setting that moves that tool to a mirror: a `<mirror>` in the Maven `settings.xml` or `MVNW_REPOURL` for the wrapper, a repository in a Gradle init script, `~/.sbt/repositories` with `-Dsbt.override.build.repos=true` for sbt, or Coursier's `mirror.properties` with `central.from` and `central.to` for Mill and scala-cli, where several `from` URLs are separated by semicolons. The finding is recorded under the `build.rate-limited` remediation, and a 429 is never read as a missing artifact.

When enrichment needs the network and Central is limiting you, point cdxgen at a repository manager or a mirror, and keep the build tools away from Central:

```shell
export MAVEN_CENTRAL_URL=https://maven-central.storage-download.googleapis.com/maven2/
export MVN_ARGS="-o"            # Maven resolves from ~/.m2 only
export GRADLE_ARGS="--offline"  # Gradle resolves from its cache only
export SEARCH_MAVEN_ORG=false   # skip the jar lookups on Maven Central and deps.dev
cdxgen -t java -o bom.json .
```

`MAVEN_CENTRAL_URL` only changes where cdxgen itself fetches POMs from. Maven, Gradle and sbt keep using the repositories their own configuration names.

To move the build tools as well, set `MAVEN_CENTRAL_MIRROR`:

```shell
export MAVEN_CENTRAL_MIRROR=true   # or eu, asia, or a https:// URL of your own mirror
cdxgen -t java -o bom.json .
```

cdxgen then sends Maven Central to Google's mirror for itself and for every JVM build tool it runs, without changing the scanned project or your home directory: Maven and the Maven wrapper get a generated global `settings.xml` (or `MVNW_REPOURL`), Gradle a generated init script, sbt a generated repositories file named in `SBT_OPTS`, the Coursier tools the `COURSIER_REPOSITORIES` environment variable, Bazel a `--repo_env` flag, and the Clojure CLI a `-Sdeps` repository override (Leiningen a `lein update-in` transformation). Only the default Central URLs move: a repository your own settings, init script or build declares is never replaced, and a `MAVEN_CENTRAL_URL` you set explicitly still wins for cdxgen's own lookups. The BOM keeps reporting Maven Central URLs. Mill resolves through Coursier libraries that have no project-free override, so there the env var covers the Coursier-driven parts. The injections are skipped in secure mode and removed with the run.

### Other registry rate limits

Every registry request cdxgen makes, batched or not, waits behind one rate gate per host. Within a run:

- a request that keeps failing with a server error or HTTP 429 is retried with back-off, honouring `Retry-After`, and then left alone for the rest of that pass;
- a host that answers HTTP 429 to three requests is not contacted for ten minutes, or for as long as `Retry-After` asks up to an hour, and cdxgen prints one warning. The pause ends with the run, except for Maven Central and the GitHub API, whose limits apply to this machine whichever run asked;
- a request and its retries are given two minutes. A `Retry-After` that ends later is not waited out: the request fails, and the host is paused at once (for at most an hour, as above);
- a document that answered 404 or 410 is not asked for again;
- when GitHub's API reports that its rate limit is used up, it is not called again until the reset time it gives. Set `GITHUB_TOKEN` to raise the limit from 60 to 5,000 requests an hour.

The affected components keep the metadata found in lockfiles, manifests and local caches.

## Published .NET applications in container images

Container image and root filesystem scans read the `<app>.deps.json` that `dotnet publish` writes beside a .NET application and list the NuGet packages it ships as `pkg:nuget` components. A self-contained application also gets a `platform` component for each .NET runtime pack it carries. A package for which `deps.json` lists no files is left out, because the runtime replaced its files and the image does not contain them. So is one whose files are not beside the `deps.json`. The dependencies that `deps.json` states between the remaining packages are kept. The tools of the .NET SDK, such as MSBuild and `dotnet format`, are published applications too, so an image with the SDK lists the packages that they ship. When a class library's `deps.json` in the same folder names another version of a package, the version the application lists is kept. An application published as a single file (`PublishSingleFile`) keeps `deps.json` inside the executable. cdxgen reads it from there, without running the program, and gives the path of the executable as the location of the packages. This covers Linux, Windows and macOS programs built for .NET Core 3.0 and later, wherever they are in the image. A program compiled with Native AOT, one published without a `deps.json`, and a macOS universal binary list no packages. When the `deps.json` of an application cannot be read, `CDXGEN_DEBUG_MODE=debug` names the file and the reason.

## PHP archives and PEAR packages in container images

Container image and root filesystem scans list the Composer packages inside PHP archives, such as `composer.phar`, PHPUnit and PHPStan. These are files with the extension `.phar`, and PHP archives without an extension in a `bin` or `sbin` directory. cdxgen reads their table of contents and a few files that describe the packages, and runs no PHP. The packages come from Composer's `installed.json`. An archive without it can have an `installed.php`, which states no licences and no dependencies, or the `composer.lock` and `manifest.txt` that PHPUnit puts in its archives. A package whose files are not in the archive is left out. The program itself is a component of the type `application`. Archives in the phar, tar and zip formats are read, with single files compressed by deflate. An archive that is compressed as a whole, or with bzip2, is not read.

The packages that the PEAR and PECL installers put in an image are read from their registry, the `.reg` files below `.registry` in the PHP library directory. The purl specification has no type for them, so they are `pkg:generic/<channel>/<name>@<version>` components, such as `pkg:generic/pear.php.net/Archive_Tar@1.6.0`, with `cdx:purl:proposedType` = `pear`. Their dependencies are the packages of the same registry that they require.

## Lockfiles and build files in container images

An image often holds files that name packages it does not contain. In container image and root filesystem scans, cdxgen leaves out the manifests, lockfiles and build files inside an installed package, for example the `pom.xml` of a gem or the `go.mod` of an npm package, because they describe how that package was developed.

A `Gemfile.lock` lists the gems of every Bundler group, including test tools. When at least a quarter of its gems are installed in the image, only those that are there are listed, together with gems that the lockfile takes from git or from a directory of the project. When the bundle is not in the image, the lockfile is the only record of it and all its gems are listed.

## Perl and CPAN distributions in container images

Container image and root filesystem scans list the distributions that CPAN clients installed, and read no more than text files for it. Where cpanm left its records (`.meta/<distribution>/install.json` and `MYMETA.json` in the library directory), they give the name, version, author and licence of a distribution and the other distributions it needs. Otherwise, the `.packlist` that every installer writes names a module, and `perllocal.pod` or the `$VERSION` of the module gives the version. The name of the distribution is then derived from the module, so the confidence is 0.8 and no dependencies are known. A distribution whose files are gone, or whose version cannot be read, is left out, and so are the modules that come with Perl.

The purl is `pkg:cpan/<author>/<name>@<version>` when the author is known and `pkg:cpan/<name>@<version>` otherwise. A distribution that an operating system package installed has `cdx:os:installedBy`, as in the other ecosystems.

A `perl` that no package owns, such as `/usr/local/bin/perl` of the Docker Official image, also gets a `platform` component, `pkg:generic/perl@<version>` with a CPE. Its version is read from `Config.pm`, or from `CORE/patchlevel.h`, in the library directory below the same prefix.

PHP extensions that were compiled without the PECL installer have no entry in the registry, and nothing beside them states a version. They are listed as `file` components with their path and hashes, for example `pkg:generic/apcu.so#usr/local/lib/php/extensions/no-debug-non-zts-20250925/apcu.so`. This applies to `/usr/local` and `/opt` too, and `CDXGEN_MAX_UNPACKAGED_FILES` does not limit it. An extension that the registry names is listed as its package only.

## Python packages inside wheels

Distributions keep wheels of pip and setuptools, for example below `/usr/share/python-wheels` or in `ensurepip/_bundled`, from which Python fills new virtual environments. These wheels hold copies of other packages in a `_vendor` directory, such as urllib3 in pip. Scans of images, root filesystems and projects with several parts list the wheel and the copies, like those of an installed pip or setuptools. The versions come from `vendor.txt` or from the metadata of each copy, and a copy whose files are not in the wheel is left out. The evidence of each component names the wheel and the file inside it. Nothing is extracted or run.

## Erlang applications in container images

Container image and root filesystem scans list the compiled Erlang and Elixir applications they find, such as the plugins of RabbitMQ or the content of a mix release. Each has a resource file `ebin/<name>.app`, from which cdxgen reads the name, the version, the description and the applications it needs, without evaluating the file. The applications are `pkg:otp/<name>@<version>` components with dependencies between them. An application is a `pkg:hex` component only when the `hex_metadata.config` of its Hex package lies beside `ebin`, because nothing else in an image says where it came from. Applications inside `.ez` archives and inside escripts, such as `rabbitmqctl` and `rebar3`, are read from the archive, and the path of the archive is their occurrence. An escript is found in directories named `bin`, `sbin`, `escript` or `escripts`, or by the extension `.escript`.

The applications of Erlang/OTP itself are listed one by one, since each has its own version and advisories name them, for example `pkg:otp/ssh`. An installation with a `releases/<major>/OTP_VERSION` file also becomes the platform component `pkg:generic/erlang@<version>`, which depends on the applications in its `lib` directory.

## Language runtimes and package stores in container images

Many images build the runtime of a language from source or unpack it below `/usr/local` or `/opt`, where no operating system package owns it. Container image and root filesystem scans list such a runtime as a `platform` component, for example `pkg:generic/python@3.13.18`, with a CPE where the NVD has a product for it. Besides PHP, Node.js, Ruby and Perl, this covers Python, PyPy, Deno, Bun, Lua, LuaJIT, R, Julia and Dart. The version is read from a file of the installation, such as `patchlevel.h` in the headers of Python, or from a string in the executable, and is never found by running it. Installations of pyenv, uv and similar tools count as well. A virtual environment adds no runtime of its own, and neither does a runtime that an operating system package owns. When the version cannot be read with certainty, there is no component.

The packages that were installed for these languages are listed from the records of their package managers, with the licence and the dependencies between them when the records state these:

| Packages                | Read from                                                                       | purl type  |
| ----------------------- | ------------------------------------------------------------------------------- | ---------- |
| R libraries             | `DESCRIPTION` of each built package, without the base packages of R             | `cran`     |
| LuaRocks trees          | `rocks-5.x/<name>/<version>/rock_manifest` and the rockspec beside it           | `luarocks` |
| Julia depots            | `packages/<name>/<slug>/Project.toml`                                           | `julia`    |
| pub cache of Dart       | `hosted/pub.dev/<name>-<version>/pubspec.yaml`                                  | `pub`      |
| Haskell                 | `package.conf.d` of GHC and `package.db` of the store of cabal                  | `hackage`  |
| opam switches           | `.opam-switch/switch-state` and the opam file of each installed package         | `opam`     |
| npm packages of Deno    | `npm/registry.npmjs.org/<name>/<version>/package.json` in the cache of Deno     | `npm`      |
| ROS 1 and ROS 2         | `share/<name>/package.xml` of an installation, such as `/opt/ros/jazzy`         | `generic`  |

Only packages whose files are in the image are listed, not those that an environment or a lockfile merely declares. The libraries that come with GHC have versions of their own and are listed as dependencies of the platform component `pkg:generic/ghc@<version>`. Packages of opam without a source, such as `base-unix` and `conf-gmp`, only stand for a choice or for something the system has, and are left out.

The purl specification has no type for ROS, so its packages are listed as `pkg:generic/ros/<name>@<version>` with the property `cdx:purl:proposedType=ros`. Vulnerability databases do not know these purls. The dependencies are those that a package needs when it runs, and a `package.xml` in a source tree is not read.

An application that is only named after the directory it was found in and states no version is not listed in an image scan. Its dependencies are those of the image.

## Nydus - next-generation container image

[Nydus](https://github.com/dragonflyoss/nydus) enhances the current OCI image specification by improving container launch speed, image space and network bandwidth efficiency, and data integrity. cdxgen container images are available in nydus format with the `-nydus` suffix.

```
ghcr.io/cdxgen/cdxgen:master-nydus
```

### Example invocation using nerdctl

```shell
sudo nerdctl --snapshotter nydus run --rm -v $HOME/.m2:/root/.m2 -v $(pwd):/app ghcr.io/cdxgen/cdxgen:master-nydus -p -t java /app
```

## Lima VM usage

Refer to the dedicated [readme](../contrib/lima/README.md). Rancher Desktop on macOS with nerdctl is supported by default.

## Export as protobuf binary

Pass the argument `--export-proto` to serialize and export the BOM as a protobuf binary.

```shell
--export-proto --proto-bin-file bom.cdx.bin
```

The resulting protobuf BOM can be consumed directly by companion commands such as:

- `cdx-convert -i bom.cdx -o bom.spdx.json`
- `cdx-validate -i bom.cdx`
- `hbom diagnostics --input hbom.cdx`

`hbom` can also emit a protobuf sidecar with `--export-proto --proto-bin-file hbom.cdx`.

> **Empty dependsOn note:** protobuf omits empty repeated fields, so a dependency entry with no dependents is serialized without a `dependsOn` key at all. When cdxgen reads a `.cdx` file back (`readBinary` with `asJson=true`), it restores `dependsOn: []` on every such entry, so a JSON BOM and its protobuf round-trip produce identical dependency lists. If you parse `.cdx` files with your own tooling, treat a missing `dependsOn` as empty rather than as a malformed entry; a validator that reads `dependsOn.length` directly will otherwise report false schema failures on valid protobuf input.

> **Signature note:** keep the original JSON BOM when you need JSF signature verification. Local protobuf BOM input is supported for decode and structural processing, but `cdx-proto` does not currently preserve JSF signature blocks, so `cdx-verify` and `cdx-validate --public-key ...` require the source JSON BOM.

## Include formulation

Pass the argument `--include-formulation` to collect the following information under the `formulation` section. It is also included by default in these cases, with a privacy notice that names the case (cdxgen#859):

- the environment variable `CI` is `true`, which GitHub Actions, GitLab CI and most CI services set
- the `research` or `introspect` profile runs
- a BOM audit runs (`--bom-audit`, or a profile that turns it on), since some audit rules read the formulation section
- an OS project type is requested, such as `-t os`, `-t linux`, `-t windows` or `-t macos`, which is what the `obom` command does
- the `cbom` command runs

When `--server-url` is set, the notice names the server the formulation will be submitted to. In secure mode with `--server-url`, formulation is not turned on automatically, because secure mode does not submit it. An explicit `--no-include-formulation`, `--include-formulation=false` or `CDXGEN_INCLUDE_FORMULATION=false` wins over every case above, and cdxgen prints a note saying which trigger it overrode. HBOM-only invocations never collect formulation. With `--include-crypto` (which the `cbom` command and the `research` profile set), an explicit `--include-formulation` also adds the scanning host's crypto libraries, certificates, authorized keys and keychain items from osquery; formulation turned on by one of the cases above leaves that host material out.

Formulation is not what satisfies the generation context element of the CISA 2026 minimum elements: `CISA-MIN-004` reads `metadata.lifecycles`, which cdxgen fills without formulation.

- git metadata such as files in the tree, origin url, branch, and build environment variables. Variables whose names start with `GIT_`, `ANDROID_`, `DENO_`, `DOTNET_`, `JAVA_`, `SDKMAN_`, `CARGO_`, `CONDA_`, `RUST`, `GEM_`, `SCALA_`, `MAVEN_` or `GRADLE_` are listed. A value is recorded only for names that hold a location or a version (names ending in `_HOME`, `_PATH`, `_ROOT` or `_VERSION`) and for `GIT_BRANCH`, `GIT_COMMIT`, `GIT_LOCAL_BRANCH`, `GIT_PREVIOUS_COMMIT`, `GIT_PREVIOUS_SUCCESSFUL_COMMIT`, `GIT_DEPTH`, `GIT_STRATEGY`, `RUSTUP_TOOLCHAIN`, `CONDA_DEFAULT_ENV`, `CONDA_SHLVL`, `DENO_DIR` and `DOTNET_ROOT`, and only when neither the name nor the value looks like a credential. Every other variable, such as `MAVEN_OPTS`, `GRADLE_OPTS` or a Jenkins `credentials()` variable, appears as its name alone (a plain string in `environmentVars`). A URL in a recorded value keeps only its scheme, host and path; userinfo, query string and fragment are removed
- CI workflows from GitHub Actions, GitLab CI, Jenkins, CircleCI and Azure Pipelines files. Names, conditions, commands and properties copied from these files, and from any other formulation parser, go through the same sanitizer as other BOM properties: URLs lose their userinfo, query string and fragment, and recognised token shapes read `[redacted]`. A reference without a scheme, such as `--registry=//user:password@host/npm/`, is treated as a URL when the part before `@` holds a `:`. Commands, step names and `*:command` properties also lose credential values passed as literal arguments: the value after flags such as `--password`, `--token`, `--api-key` or `--secret` (spaced or after `=`), `-D` and `-P` properties with such names, curl's `-u user:password`, the `-p` of `docker login` and other registry clients, a password attached to `-p` of the MySQL clients, `Authorization:` and similar header values, and `NAME=value` assignments whose name marks a credential each read `[redacted]`, while the executable and the other arguments stay. A value that is a variable reference such as `$TOKEN` or `${{ secrets.TOKEN }}` is kept. A Jenkins `when` block is recorded as its directive names only (`cdx:jenkins:stage:when`, for example `anyOf,branch,environment`). Credentials in shapes these checks do not recognise are kept, so review the section before sharing a BOM built from pipelines that hold credentials
- build tools versions (Java, Python, Node.js, gcc, dotnet, rustc, Go, Ruby, RubyGems, Bundler, PHP and Composer)
- build inputs cdxgen can read without running a build: `Cargo.toml` (build dependencies, build-script capabilities), make and CMake files (target, include and variable names), `go.mod` (module, toolchain), pip requirements and constraints files, and .NET `project.assets.json` restore output and `.csproj` files. Go binaries are read by the binary/OBOM path through the bounded buildinfo reader, not by formulation. Build files larger than 2 MB (32 MB for `project.assets.json`) are skipped without being read, lines longer than 4096 characters are ignored, and the file search honours `--exclude`. Each build-input component records its file relative to the scanned directory. A build file that is a symbolic link is read when the link stays inside that directory and skipped when it leads out of it, as described in [Symbolic links in the scanned tree](#symbolic-links-in-the-scanned-tree). OS inventories (`-t os` and the `obom` command) skip this discovery and the CI and README scans, because their path is usually a home directory or `/` rather than a project.

The `Node.js` component carries `pkg:generic/node@<version>` and `cpe:2.3:a:nodejs:node.js:<version>`, without a `bom-ref`, like the other toolchains. Each library the running Node.js reports (`process.versions`) is a nested component with `cdx:node:linkage`, `bundled` or `shared`: Homebrew and distro builds link brotli, OpenSSL, zlib and others as shared libraries, so their versions are the shared libraries' and updating Node.js alone does not update them. The `brotli` entry also carries `cdx:brotli:c:blockSwitchFix`, read from the decoder the runtime actually uses (the node binary, or the shared `libbrotlidec`), because `process.versions.brotli` stays `1.2.0` after the CVE-2026-111497 fix.

The `ruby` component is named by the version `ruby --version` prints, `pkg:generic/ruby@3.4.8` with `cpe:2.3:a:ruby-lang:ruby:3.4.8:*:*:*:*:*:*:*` (or `pkg:generic/jruby`, `pkg:generic/truffleruby`), and keeps the whole line as its description, with `cdx:ruby:patchlevel` and `cdx:ruby:platform`. When the executable on the `PATH` belongs to the operating system or a package manager that patches it (`/usr/bin`, a Nix or Guix store), the CPE is left out, since distros backport fixes under the old upstream version; Homebrew builds the upstream release and keeps it. An rbenv, asdf or mise shim is followed to the interpreter it runs (`ruby -e 'print RbConfig.ruby'`), and keeps no CPE when it cannot be followed. `rubygems` (`pkg:generic/rubygems` with `cpe:2.3:a:rubygems:rubygems`) and `bundler` (`pkg:gem/bundler` with `cpe:2.3:a:bundler:bundler`) follow it. A container image or root filesystem scan records none of the toolchains or OS crypto libraries of the machine that runs cdxgen, since the image was built elsewhere; the image's own Ruby is read from its files.

The `go` component is named by the version `go version` prints, parsed, `pkg:generic/go@1.27.4` with `cpe:2.3:a:golang:go:1.27.4:*:*:*:*:*:*:*`, and keeps the whole banner as its description. A development build, whose banner names a commit instead of a release, records a probe failure rather than a component. The version also fills the `go` entry of `metadata.tools` when the run went on to execute go. Like the other toolchains it carries no `bom-ref` in the formulation, so the same `pkg:generic/go` toolchain found in a scanned image cannot collide with it.

The `php` and `composer` components are `platform` components with the `pkg:generic` purl type and a CPE, for example `pkg:generic/php@8.5.11` and `cpe:2.3:a:php:php:8.5.11:*:*:*:*:*:*:*`. A probe of the `PATH` cannot tell which package manager installed the tool, so it names no distro or package manager. A PHP that reports a distro revision, such as Ubuntu 22.04's `8.1.2-1ubuntu2.14`, keeps that version and gets no CPE, because the distro backports fixes under the old upstream number. Like the other toolchains they carry no `bom-ref`, so the same `pkg:generic/php` runtime found in a scanned image cannot collide with them. They describe the machine that generated the BOM, not the runtime of what it describes: container image and OS scans identify PHP by the package that installed it, or, for PHP built from source, by the files found there. Use `PHP_CMD` and `COMPOSER_CMD` to choose the commands (see [ENV.md](ENV.md)).

The `dotnet` component's version is the SDK's, the version `dotnet --version` prints. .NET advisories name runtime versions, not SDK versions, so the component itself carries no purl and no CPE; each shared framework `dotnet --list-runtimes` reports becomes a nested component named by the runtime pack its `deps.json` records, for example `pkg:nuget/Microsoft.NETCore.App.Runtime.osx-arm64@8.0.33`, with `cdx:dotnet:sharedFramework` and `cdx:dotnet:runtimeIdentifier` (see [CUSTOM_PROPERTIES.md](CUSTOM_PROPERTIES.md)). The CPE uses the product names NVD uses: `.net` for .NET 5.0 and later, `.net_core` before it, `asp.net_core` for ASP.NET Core, and none for WindowsDesktop. The version and update fields follow the NVD CPE dictionary. A pre-release goes in the update field, so `11.0.0-rc.3.26522.148` is `cpe:2.3:a:microsoft:.net:11.0.0:rc3`. A preview is `preview.<N>` for .NET 7, 8 and 10 and `preview<N>` for every other version and product. A .NET Core x.y.0 release and its pre-releases have a two-part version (`.net_core:3.1`, `.net_core:3.0:preview9`), as do the .NET 5.0 pre-releases (`.net:5.0:rc1`), and every other version keeps three parts. A pre-release of any other kind gets no CPE, because NVD names no such version. Like the other toolchains the nested components carry no `bom-ref`, so a self-contained project whose `project.assets.json` lists the very same runtime pack cannot collide with them, and they record no host paths. When a runtime's deps.json cannot be read, it keeps its name, its version and its CPE, without a purl: without the runtime identifier of the pack there is no correct nuget purl.

Example:

```
"formulation": [
    {
      "bom-ref": "f8324846-fad6-4927-a8e7-49379f57489b",
      "components": [
        {
          "type": "file",
          "name": ".gitattributes",
          "version": "eba1110b5794582b53554bb1e4224b860d4e173f"
        },
        {
          "type": "file",
          "name": "README_zh.md",
          "version": "70e6883720e454e3f2fe30c9730b3e56c35adc28"
        },
        {
          "type": "file",
          "name": "docker-compose.yml",
          "version": "7e9c878ee725717b3922225f26b99931332ae6c8"
        },
        {
          "type": "file",
          "name": "pom.xml",
          "version": "8da3449df64e6eb1d63ca3ca5fbd123a374d738e"
        },
        {
          "type": "file",
          "name": "src/main/java/org/joychou/Application.java",
          "version": "41169b9a018f38ee62e300047d5a6bd93562f512"
        },
        {
          "type": "file",
          "name": "src/main/resources/url/url_safe_domain.xml",
          "version": "ee81efcf364e18221c401e03f1d890348fe73e87"
        },
        {
          "type": "platform",
          "name": "dotnet",
          "version": "8.0.101",
          "description": "Microsoft.AspNetCore.App 6.0.26 [/usr/share/dotnet/shared/Microsoft.AspNetCore.App]\\nMicrosoft.AspNetCore.App 8.0.1 [/usr/share/dotnet/shared/Microsoft.AspNetCore.App]\\nMicrosoft.NETCore.App 6.0.26 [/usr/share/dotnet/shared/Microsoft.NETCore.App]\\nMicrosoft.NETCore.App 8.0.1 [/usr/share/dotnet/shared/Microsoft.NETCore.App]"
        },
        {
          "type": "platform",
          "name": "rustc",
          "version": "rustc 1.75.0 (82e1608df 2023-12-21)",
          "description": "cargo 1.75.0 (1d8b05cdd 2023-11-20)"
        },
        {
          "type": "platform",
          "name": "go",
          "version": "go version go1.21.6 linux/amd64"
        }
      ],
      "workflows": [
        {
          "bom-ref": "9f66ea8d-b1b7-4c79-8294-376903ec1bc8",
          "uid": "c451097b-5c74-49db-ada7-81bd77cdb390",
          "inputs": [
            {
              "source": {
                "ref": "git@github.com:HooliCorp/java-sec-code.git"
              },
              "environmentVars": [
                {
                  "name": "internal:GIT_BRANCH",
                  "value": "master"
                }
              ]
            }
          ],
          "taskTypes": [
            "clone"
          ]
        }
      ]
    }
  ]
```

## Generate Cryptography Bill of Materials (CBOM)

Use the `cbom` alias to generate a CBOM. This is primarily useful for ecosystems where cdxgen can identify cryptographic libraries and related evidence.

```shell
cbom -t java
# cdxgen -t java --include-crypto --evidence --deep --spec-version 1.7 .
```

```shell
cbom -t python
# cdxgen -t python --include-crypto --evidence --deep --spec-version 1.7 .
```

For .NET projects, cdxgen invokes dosai crypto analysis when `--include-crypto` or the `research` profile is enabled. dosai-discovered algorithms are emitted as CycloneDX `cryptographic-asset` components only when they can be mapped to a known OID, and cryptographic assets are intentionally emitted without package URLs.

```shell
cbom -t dotnet
# cdxgen -t dotnet --include-crypto --evidence --deep --spec-version 1.7 .
```

Using the `cbom` alias sets the following options:

- includeCrypto: true
- evidence: true
- deep: true
- specVersion: 1.7

### Turning the evidence step off

`--no-evidence` (also `--evidence=false` or `CDXGEN_EVIDENCE=false`) turns the evidence step off for `cbom` and for `cdxgen --include-crypto`, whatever profile or technique is selected. A config file cannot set `evidence`. The `saasbom` command ignores the flag with a warning, since the SaaSBOM is built from the evidence. `cbom --no-deep` also turns deep mode off.

Without the step the BOM has no data-flow or call-stack evidence. JavaScript, TypeScript and .NET sources are still scanned for cryptography directly (.NET through dosai), and certificates, keys and configuration files are still read. Algorithms used in other languages, such as Java, Python, PHP, Ruby, Go, Rust, Kotlin, Scala and Swift, come mostly or wholly from the evidence step, so a CBOM of such a project, or of a mixed one, may be missing them.

### Choosing a command for JavaScript and TypeScript

```shell
# Call sites with data-flow and call-stack evidence (the default)
cbom -t js /path/to/project

# A fast inventory of call sites, without atom
cbom -t js --no-evidence /path/to/project
```

`--no-install-deps` does not change which of the project's own crypto calls are found, because the source scan reads the project's files and leaves `node_modules` out unless `--include-crypto-node-modules` is given. It does limit package evidence: without `node_modules` there is no installed-package evidence, and a project without a lock file lists fewer dependencies.

For service-oriented evidence collection, use the `saasbom` alias or the dedicated [`evinse` guide](EVINSE.md).

### The shape of a cryptographic-asset component

A CBOM is not an SBOM with a different component type. `cryptographic-asset`
components are described by `cryptoProperties` rather than by a purl, and they
intentionally carry **no purl at all**, an algorithm is not a package. This is
what one looks like:

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "crypto/algorithm/hmacWithSHA256@1.2.840.113549.2.9",
  "name": "hmacWithSHA256",
  "description": "HMAC-SHA-256 message authentication scheme",
  "cryptoProperties": {
    "assetType": "algorithm",
    "oid": "1.2.840.113549.2.9",
    "algorithmProperties": {
      "algorithmFamily": "HMAC",
      "primitive": "mac",
      "cryptoFunctions": ["tag"]
    }
  },
  "properties": [
    { "name": "cdx:crypto:primitive", "value": "mac" },
    { "name": "cdx:crypto:sourceLocation", "value": "src/auth.js:12:9" },
    {
      "name": "cdx:crypto:sourceType",
      "value": "js-ast:node:crypto.createHmac"
    }
  ]
}
```

#### `algorithmFamily` (CycloneDX 1.7)

`algorithmFamily` is a closed enum of 99 values (`AES`, `SHA-2`,
`ML-DSA`, `RSASSA-PSS`, `ChaCha20`, `bcrypt`, …), defined in
`data/cryptography-defs.schema.json`. cdxgen resolves it from the detected
algorithm name in three stages:

1. the name already is a family (`AES`, `Whirlpool`);
2. the name compacts to a family, so spelling and punctuation do not matter
   (`md5` → `MD5`, `ml-dsa` → `ML-DSA`);
3. an ordered rule matches a composite or OID spelling. Order matters here:
   `sha256WithRSAEncryption` is `RSASSA-PKCS1`, not `SHA-2`, because the
   signature scheme is the family and the hash is a parameter of it.

**When no rule matches, the field is left unset.** The algorithm is still fully
identified by its OID and name, and a wrong family is worse than an absent one, since it would silently mis-group assets in any query that pivots on family.

#### `primitive` comes from the algorithm, not the call

`primitive` is also a closed enum (`hash`, `kdf`, `mac`, `signature`,
`block-cipher`, `kem`, …). cdxgen decides it from what the algorithm identity
alone means: `sha-256` is a `hash`, `hmacWithSHA256` is a `mac`,
`aes256-GCM` is `ae`, `x25519` is `key-agree`, `ml-kem-768` is a `kem`. The
same algorithm resolves to the same primitive whatever order the scanned files
sort in, and however many calls use it.

When the identity alone decides nothing (`rsaEncryption` signs and encrypts,
`ecPublicKey` names a key of any EC scheme, bare `aes` states no mode), the
usages decide: an RSA key that is only ever encrypted with becomes `pke`, one
that is only ever signed with becomes `signature`. Encryption implies `pke`
only for an asymmetric family; a symmetric cipher the table does not list
keeps no primitive. An algorithm whose usages
disagree carries no primitive rather than a misleading `unknown`.

A detector may still report a kind the enum cannot express. rusi, for
instance, reports kinds like `key-generation`. cdxgen drops the
non-conforming value from the structured field so the document stays
schema-valid, and keeps the raw detection on a property:
`cdx:rusi:crypto:kind` for rusi-sourced assets. Nothing detected is lost.

`cdx:crypto:primitive` records the primitive of each individual usage of the
component, resolved the same way, so **query the properties, not the
structured field, when you need every usage**. A digest that appears as an
argument is always a `hash` there: the `sha256` of `crypto.sign('sha256', data,
key)` is the hash the key turns into a signature scheme, not a MAC and not the
scheme itself. The old non-enum labels (`hmac`, `cipher`, `key-generation`,
`key-management`) no longer appear in the property.

`cryptoFunctions` carries what the code does with the algorithm, as the union
of its usages in schema order: `generateKeyPairSync('ed25519')` gives
`["keygen"]`, `createCipheriv('aes-256-gcm', …)` gives `["encrypt"]`, an
`id-ecDH` key that is generated and then agreed over gives
`["keygen", "keyderive"]`. A symmetric cipher's `mode` (`ecb`, `cbc`, `gcm`,
…, the 1.7 enum) is set from its name, so the cipher-mode rules see it.

#### Keys made or loaded in JavaScript source

For every call that makes or loads key material, cdxgen emits a
`related-crypto-material` component, one per key site and material type, never
merged across sites. Generated calls (`generateKeyPairSync`, `createECDH`
plus `generateKeys`, `subtle.generateKey`, jose `generateKeyPair` and
`generateSecret`), loaded calls (`createPrivateKey`, `createSecretKey`,
`createPublicKey`, `KeyObject.from`, `setPrivateKey`, `subtle.importKey`,
jose `importPKCS8`/`importSPKI`/`importX509`/`importJWK`), derived and
unwrapped keys (`subtle.deriveKey`, `subtle.unwrapKey`) and the secrets handed
straight to a MAC or an HMAC JWS all produce one:

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "crypto/related-crypto-material/private-key/js:sign.js:5:16",
  "name": "private-key@sign.js:5:16",
  "cryptoProperties": {
    "assetType": "related-crypto-material",
    "relatedCryptoMaterialProperties": {
      "type": "private-key",
      "size": 2048,
      "relatedCryptographicAssets": [
        { "type": "algorithm", "ref": "crypto/algorithm/rsaEncryption@1.2.840.113549.1.1.1-2048" },
        { "type": "algorithm", "ref": "crypto/algorithm/sha256WithRSAEncryption@1.2.840.113549.1.1.11" },
        { "type": "publicKey", "ref": "crypto/related-crypto-material/public-key/js:sign.js:5:16" }
      ]
    }
  },
  "properties": [
    { "name": "cdx:crypto:keyOrigin", "value": "generated" },
    { "name": "cdx:crypto:keyScope", "value": "module" },
    { "name": "cdx:crypto:sourceType", "value": "js-ast:node:crypto.generateKeyPairSync" },
    { "name": "cdx:crypto:sourceLocation", "value": "sign.js:5:16" }
  ]
}
```

`relatedCryptographicAssets` links the key to the algorithm it is made from,
the algorithms of the operations it flows into (a `crypto.sign('sha256', data,
rsaKey)` on a tracked key resolves to `sha256WithRSAEncryption` with `sign`,
and its digest is recorded as a hash), and the other half of a pair. Only
components that exist in the BOM are linked. `size` is written for the
modulus of an RSA, RSA-PSS or DSA key, the prime length of a finite-field DH
key (`generateKeyPairSync('dh', { primeLength })`, `createDiffieHellman(1024)`)
and the length of a symmetric key. It is never written for EC, EdDSA,
X25519/X448 or the ML schemes, whose sizes mean something else.

The origin vocabulary is closed: `generated`, `derived`, `unwrapped`, `file`,
`environment`, `literal`, `parameter` and `unknown`, repeatable when one
binding has several possible origins. Both sides of a fallback count, so
`process.env.HMAC_SECRET || "dev-secret"` gives `environment` and `literal`,
and a string built from literal parts (`"prefix" + id`, a template with
literal text) is a `literal` origin. `keyPath` names the file a key was read
from when the path is a literal or a constant; a path held in a parameter is
not recorded. `keyScope` says whether a module-level binding holds the key
(`module`) or it lives only inside a function (`call`).

Bindings follow JavaScript scoping: a parameter or a block-scoped `const`
shadows an outer binding of the same name, and a local `crypto`, `jwt` or
`subtle` that is not the library is not treated as one.

The analysis is file-local plus one step across files: a key imported from a
relative path (`import`, `require`, a namespace or a `module.exports` object)
resolves when that module exports a tracked key; a use further away is not
linked. Key values, PEM bodies, literals and environment values are never
copied into any field, property, description or log. The location and the
origin are the facts, not the secret. A JWE `enc` of `A128CBC-HS256` and its siblings are skipped and
logged whole rather than split, because writing `aes128-CBC` would report an
authenticated composite as unauthenticated CBC.

#### `ellipticCurve` and the deprecated `curve`

1.7 replaces the free-text `curve` with an `ellipticCurve` enum using namespaced
names (`nist/P-256`, `secg/secp256k1`, `brainpool/brainpoolP256r1`,
`other/Ed25519`, `bls/BLS12-381`). cdxgen maps the common aliases, `P-256`,
`prime256v1`, `secp256r1` and `P256` all resolve, and:

> when a curve name cannot be mapped to the enum, cdxgen writes the deprecated
> free-text `curve` instead of dropping it.

Losing a cryptographic fact to satisfy an enum is the wrong trade. An unmappable
curve is still a curve worth recording, so it degrades to the older field rather
than disappearing.

#### Parameter sets and the names Node.js reports

A generated key states its parameters at the call site, and cdxgen writes them
into the component. `generateKeyPairSync("rsa", { modulusLength: 2048 })` sets
`parameterSetIdentifier` to `"2048"`, and `generateKeyPairSync("ec", {
namedCurve: "prime256v1" })` emits an `ecPublicKey` component whose
`ellipticCurve` (or the deprecated `curve` below 1.7) carries the curve.
`createECDH(curve)` and WebCrypto `ECDH` keys become `id-ecDH` (RFC 5480) with
their curve, and `createDiffieHellman(2048)` or `getDiffieHellman("modp14")`
becomes `dhKeyAgreement` (PKCS #3) with the prime length or group as its
parameter set. Node's `rsa` key type is RSA encryption, so the component is
`rsaEncryption` (PKCS #1) rather than the ambiguous X.500 `rsa` OID. The
modulus length, group and curve are part of the component identity, so RSA-2048
and RSA-4096 are two components, not one. A key length that the algorithm name
already states, such as the 256 of `aes256-GCM`, adds nothing.

The source analysis accepts the names Node.js takes, which come from OpenSSL.
They map to the name in `data/crypto-oid.json` that carries the OID the OpenSSL
object registry or the NIST algorithm registry assigns: `aes-256-gcm` and
`id-aes256-GCM` to `aes256-GCM`, `aes128` (OpenSSL's alias for `aes-128-cbc`)
to `aes128-CBC`, `des3` to `des-EDE3-CBC`, `camellia-128-cbc` to
`camellia128-cbc`, `RSA-SHA256` to `sha256WithRSAEncryption`, `RSA-SHA3-256` to
`id-rsassa-pkcs1-v1_5-with-sha3-256`, `sha2-512/256` to `sha-512/256`, and so
on for ARIA, SM3, SM4, BLAKE2, AES-XTS and the other spellings. WebCrypto
algorithm objects map with their hash and key length: `{ name: "ECDSA" }` with a
curve is an `ecPublicKey`, with `hash: "SHA-384"` it is `ecdsaWithSHA384`, and
`RSA-OAEP`, `RSA-PSS`, `RSASSA-PKCS1-v1_5`, `HMAC`, `HKDF` and `AES-KW` follow
the same pattern. PBKDF2 has one OID
for every hash, so the hash is its parameter set and part of the name
(`PBKDF2-SHA-256`), and a PBKDF2 call whose hash cannot be read stays `PBKDF2`.
HKDF with SHA-256, SHA-384 or SHA-512 has an OID of its own
(`hkdfWithSha256`); with another hash it is recorded by name, as `HKDF-SHA-1`.
jsonwebtoken calls contribute the names in `algorithm` and
`algorithms`, and a `jwt.sign` call that names no algorithm records HS256,
the library's default, with the source type `jsonwebtoken.sign:default`.

A name passed to a crypto call through a function parameter is read from the
calls of that function in the same file, so `const pick = (name) =>
crypto.createHash(name); pick("sha384")` records SHA-384 at the `createHash`
call. When the name comes from the environment (`process.env`,
`import.meta.env` or `Deno.env`), directly or through a variable, the
component carries `cdx:crypto:runtimeConfigurable=true`: the algorithm
recorded is the fallback in the code, and the one used at run time may differ.

#### The four raw RSA calls, their options and their padding

`publicEncrypt`, `privateDecrypt`, `privateEncrypt` and `publicDecrypt` say
RSA whatever key they take, so the entry is recorded even when the first
argument is the key itself (`publicEncrypt(key, data)`), and the two
private-key calls are recorded with the `sign` and `verify` operations they
perform. The options argument is read the same way however the call writes
it: an object literal in the call, behind a name with one assignment, built
from a spread, or passed through a TypeScript wrapper. A name assigned more
than once, or written after its declaration through a member
(`options.padding = …`) or `Object.assign`, leaves the options it writes
unknown.

For every option the analysis keeps absent, stated and unreadable apart. An
absent option takes the Node.js default (OAEP for `publicEncrypt` and
`privateDecrypt`, PKCS #1 v1.5 for `privateEncrypt` and `publicDecrypt`), an
option that resolves to a known value is that value, and an option the
source states but the analysis cannot read (a parameter, a call result, an
unresolved spread or import) is unknown, and the scanner then records only
what the call itself proves: `rsaEncryption`, never `id-RSAES-OAEP`. The
padding each RSA usage runs with is written on a per-usage property,
`cdx:crypto:padding`, from the CycloneDX enum (`oaep`, `pkcs1v15`, `raw`,
`unknown`; `rsassa-pss` needs no padding value), and the structured
`algorithmProperties.padding` is set only when all usages of the component
agree. The padding never enters the bom-ref, so one algorithm stays one
component.

With no `oaepHash` the OAEP calls run with SHA-1, a digest no line of the
source names; it is recorded as `sha-1` with role hash and the source type
`js-ast:<call>:hash:default`, so a migration report finds the SHA-1 that
would otherwise be invisible.

For `crypto.sign` and `crypto.verify` (and the trailing `sign` or `verify`
of a `createSign` or `createVerify` object, chained or held by a name) the
tracked key decides the scheme: `sha256` beside an `rsa` key is
`sha256WithRSAEncryption`, beside an EC key `ecdsaWithSHA256`, and so on
over the full digest tables including SHA-3 and the unusual SHA-2 lengths.
An `RSA-` prefixed digest name (`RSA-SHA256`) is a digest alias of OpenSSL,
not a scheme: beside a tracked key of any type the key decides, and nothing
named with `WithRSAEncryption` is recorded for that call. Only when the key
is not tracked, or is loaded without a stated type (`createPrivateKey(pem)`),
does the name keep giving the RSA scheme, with its digest as a hash. PSS padding
refines an RSA scheme to `rsassa-pss` with the digest as its companion
hash; it never makes a scheme, so an EC key with a PSS constant still signs
ECDSA. The companion hash takes none of the key's parameters: the
`sha-256` of a 4096-bit RSA signature is the same component as every other
`sha-256`. An `rsa-pss` key generated with `hashAlgorithm` signs a null digest
with that hash.

Several names have no OID in any registry and are skipped rather than emitted
without one: AES in CTR, CFB1, CFB8, CBC-CTS, OCB, SIV and GCM-SIV modes, the
inverse key wraps, ChaCha20 without Poly1305, Keccak, cSHAKE, SHA-256/192,
`md5-sha1`, and HMAC or HKDF without a hash. A WebCrypto `AES-GCM` call that
states no key length cannot be told apart from AES-128-GCM and AES-256-GCM, and
`diffieHellman({ privateKey, publicKey })` takes its algorithm from the key
objects, so both are skipped as well. Every skipped name is logged with its
source location, and a debug run (`CDXGEN_DEBUG_MODE=debug`) sums the distinct
skipped names up in one warning.

#### Downgrading below 1.7

`algorithmFamily` and `ellipticCurve` are 1.7 additions. With
`--spec-version 1.6` both are removed and the deprecated `curve` is preserved,
because 1.6 has no other way to express the curve:

```shell
cbom -t java --spec-version 1.6 .
```

Certificate `certificateFileExtension` and `fingerprint` are stripped on the
same path.

## Choosing a Container Image

cdxgen publishes several images because different users care about different things: exact language-version alignment, smaller pulls, stronger runtime restrictions, or broad all-in-one convenience.

This section gives you a faster way to choose than reading the full table top to bottom.

### ASCII decision tree

```text
need a cdxgen image
   |
   +--> just need a broad default image?
   |        |
   |        +--> use ghcr.io/cdxgen/cdxgen:latest
   |
   +--> need stricter runtime permissions?
   |        |
   |        +--> use cdxgen-secure:latest or cdxgen-deno:latest
   |
   +--> need a specific SDK version?
   |        |
   |        +--> use the matching language-specific image
   |
   +--> need the smallest practical image?
            |
            +--> prefer an alpine variant if your toolchain allows it
```

### Mermaid decision tree

```mermaid
flowchart TD
    A[choose a cdxgen image] --> B{need the default broad toolset?}
    B -->|yes| C[ghcr.io/cdxgen/cdxgen:latest]
    B -->|no| D{need stronger permission defaults?}
    D -->|yes| E[cdxgen-secure or cdxgen-deno]
    D -->|no| F{need a specific SDK or runtime version?}
    F -->|yes| G[use a language-specific image]
    F -->|no| H{need a smaller image?}
    H -->|yes| I[prefer an alpine variant]
    H -->|no| C
```

## Fast recommendations by scenario

| Scenario                                                         | Recommended image                                                      |
| ---------------------------------------------------------------- | ---------------------------------------------------------------------- |
| you want the least thinking and broadest compatibility           | `ghcr.io/cdxgen/cdxgen:latest`                                         |
| you want Node.js permission restrictions by default              | `ghcr.io/cdxgen/cdxgen-secure:latest`                                  |
| you prefer Deno runtime and permissions                          | `ghcr.io/cdxgen/cdxgen-deno:latest`                                    |
| you need an exact Java, .NET, Python, Ruby, Go, or Swift runtime | the matching language-specific image from the table below              |
| you care a lot about image size                                  | an Alpine variant if the ecosystem and native dependencies tolerate it |

## How to think about the major image families

### 1. Default all-in-one images

These are the best starting point for most teams. They trade image size for convenience and broad tool coverage.

| Image                                 | Best for                                              |
| ------------------------------------- | ----------------------------------------------------- |
| `ghcr.io/cdxgen/cdxgen:latest`        | general use, local experimentation, broad CI coverage |
| `ghcr.io/cdxgen/cdxgen-deno:latest`   | users who want Deno runtime behavior                  |
| `ghcr.io/cdxgen/cdxgen-secure:latest` | environments that prefer stricter runtime permissions |

### 2. Language-specific images

Use these when the project depends on a runtime or SDK version that matters for dependency resolution. That often applies to Java, .NET, Python, Ruby, Go, and Swift projects.

A good rule is this. If the project build itself is version-sensitive, your cdxgen image probably should be too.

### 3. Alpine variants

Alpine images are smaller and often faster to pull. They are a strong choice in CI when you already know the target ecosystem behaves well with musl-based user space.

They are a weaker choice when the workflow depends on native extensions or tooling that assumes glibc behavior.

## Scenario walkthroughs

### Scenario A: default project scanning in CI

If your repo is mostly lockfile-driven and does not need an exact old SDK, start with:

```bash
docker run --rm -v $(pwd):/app ghcr.io/cdxgen/cdxgen:latest -r /app -t java -o bom.json
```

### Scenario B: legacy Java project

If the project only builds or resolves correctly on Java 11 or Java 17, use a matching image rather than hoping the default image behaves the same way.

```bash
docker run --rm -v $(pwd):/app ghcr.io/cdxgen/cdxgen-java11:v14 -r /app -t java -o bom.json
```

### Scenario C: security-sensitive environment

If the runtime environment itself is highly controlled, prefer an image whose permission posture matches that expectation.

```bash
docker run --rm -v $(pwd):/app ghcr.io/cdxgen/cdxgen-secure:latest -r /app -t js -o bom.json
```

### Scenario D: exact Python version alignment

```bash
docker run --rm -v $(pwd):/app ghcr.io/cdxgen/cdxgen-python311:v14 -r /app -t py -o bom.json
```

## Special note for .NET Framework users

Classic .NET Framework support is a special case. If the project truly depends on Windows-specific tooling, you may need to run on Windows or rely on committed assets and lock files rather than expecting Linux-container parity.

## A practical selection order

If you are still undecided, use this order.

1. start with `ghcr.io/cdxgen/cdxgen:latest`
2. switch to a language-specific image only if runtime alignment clearly matters
3. switch to `secure` or `deno` if the environment requires that permission model
4. switch to Alpine only after confirming native-dependency behavior is acceptable

## Custom Container Images

Below table summarizes all available container image versions. These images include additional language-specific build tools and development libraries to enable automatic restore and build operations.

| Language | Version                      | Container Image Tags                                                                                                                                                     | Comments                                                                                                                                  |
| -------- | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Java     | 25                           | ghcr.io/cdxgen/cdxgen:latest                                                                                                                                             | Default all-in-one container image with all the latest and greatest tools with Node 26 runtime. Permission model is opt-in.               |
| Java     | 25                           | ghcr.io/cdxgen/cdxgen-deno:latest                                                                                                                                        | Default all-in-one container image with all the latest and greatest tools with deno runtime. Uses deno permissions model by default.      |
| Java     | 25                           | ghcr.io/cdxgen/cdxgen-secure:latest                                                                                                                                      | Secure all-in-one container image with all the latest and greatest tools with Node 26 runtime. Uses Node.js permissions model by default. |
| Java     | 8                            | ghcr.io/cdxgen/cdxgen-temurin-java8:v14                                                                                                                                  | Java 8 version.                                                                                                                           |
| Java     | 11                           | ghcr.io/cdxgen/cdxgen-java11-slim:v14, ghcr.io/cdxgen/cdxgen-java11:v14                                                                                                  | Java 11 version.                                                                                                                          |
| Java     | 17                           | ghcr.io/cdxgen/cdxgen-java17-slim:v14, ghcr.io/cdxgen/cdxgen-java17:v14                                                                                                  | Java 17 version.                                                                                                                          |
| Java     | 21                           | ghcr.io/cdxgen/cdxgen-java21-slim:v14, ghcr.io/cdxgen/cdxgen-java21:v14, ghcr.io/cdxgen/cdxgen-temurin-java21:v14, ghcr.io/cdxgen/cdxgen-alpine-java21:v14               | Java 21 version.                                                                                                                          |
| Java     | 24                           | ghcr.io/cdxgen/cdxgen-temurin-java24:v14, ghcr.io/cdxgen/cdxgen-alpine-java24:v14                                                                                        | Java 24 version.                                                                                                                          |
| Java     | 25                           | ghcr.io/cdxgen/cdxgen-java25-slim:v14, ghcr.io/cdxgen/cdxgen-java25:v14, ghcr.io/cdxgen/cdxgen-temurin-java25:v14, ghcr.io/cdxgen/cdxgen-alpine-java25:v14               | Java 25 LTS version. Ships Gradle 9; Gradle 8 cannot run on Java 25.                                                                      |
| Java     | 26                           | ghcr.io/cdxgen/cdxgen-temurin-java26:v14, ghcr.io/cdxgen/cdxgen-alpine-java26:v14                                                                                        | Java 26 version. Ships Gradle 9; Gradle 8 cannot run on Java 26.                                                                                                                          |
| Java     | 27                           | ghcr.io/cdxgen/cdxgen-temurin-java27:v14, ghcr.io/cdxgen/cdxgen-alpine-java27:v14                                                                                        | Java 27 version. Ships Gradle 9; Gradle 8 cannot run on Java 27.                                                                          |
| Dotnet   | .Net Framework 4.6 - 4.8     | ghcr.io/cdxgen/cdxgen-debian-dotnet8:v14                                                                                                                                 | .Net Framework                                                                                                                            |
| Dotnet   | .Net Core 2.1, 3.1, .Net 5.0 | ghcr.io/cdxgen/cdxgen-debian-dotnet8:v14                                                                                                                                 | Invoke with --platform=linux/amd64 for better compatibility.                                                                              |
| Dotnet   | .Net 6, .Net 7               | ghcr.io/cdxgen/cdxgen-debian-dotnet8:v14                                                                                                                                 | .Net 8 SDK with roll-forward                                                                                                              |
| Dotnet   | .Net 8                       | ghcr.io/cdxgen/cdxgen-debian-dotnet8:v14, ghcr.io/cdxgen/cdxgen-dotnet8:v14 (amd64 only)                                                                                 | .Net 8                                                                                                                                    |
| Dotnet   | .Net 9                       | ghcr.io/cdxgen/cdxgen-debian-dotnet9:v14, ghcr.io/cdxgen/cdxgen-alpine-dotnet9:v14, ghcr.io/cdxgen/cdxgen-dotnet9:v14 (amd64 only)                                       | .Net 9                                                                                                                                    |
| Dotnet   | .Net 10                      | ghcr.io/cdxgen/cdxgen-ubuntu-dotnet10:v14, ghcr.io/cdxgen/cdxgen-alpine-dotnet10:v14                                                                                     | .Net 10. No debian variant exists upstream.                                                                                               |
| Dotnet   | .Net 11                      | ghcr.io/cdxgen/cdxgen-ubuntu-dotnet11:v14, ghcr.io/cdxgen/cdxgen-alpine-dotnet11:v14                                                                                     | .Net 11. No debian variant exists upstream.                                                                                               |
| php      | 8.3                          | ghcr.io/cdxgen/cdxgen-debian-php83:v14, ghcr.io/cdxgen/cdxgen-alpine-php83:v14                                                                                           | php 8.3                                                                                                                                   |
| php      | 8.4                          | ghcr.io/cdxgen/cdxgen-debian-php84:v14, ghcr.io/cdxgen/cdxgen-alpine-php84:v14                                                                                           | php 8.4                                                                                                                                   |
| php      | 8.5                          | ghcr.io/cdxgen/cdxgen-debian-php85:v14, ghcr.io/cdxgen/cdxgen-alpine-php85:v14                                                                                           | php 8.5                                                                                                                                   |
| php      | 8.6                          | ghcr.io/cdxgen/cdxgen-debian-php86:v14, ghcr.io/cdxgen/cdxgen-alpine-php86:v14                                                                                           | php 8.6                                                                                                                                   |
| Python   | 3.6                          | ghcr.io/cdxgen/cdxgen-python36:v14                                                                                                                                       | No dependency tree                                                                                                                        |
| Python   | 3.9                          | ghcr.io/cdxgen/cdxgen-opensuse-python39:v14, ghcr.io/cdxgen/cdxgen-python39:v14                                                                                          |                                                                                                                                           |
| Python   | 3.10                         | ghcr.io/cdxgen/cdxgen-opensuse-python310:v14, ghcr.io/cdxgen/cdxgen-python310:v14                                                                                        |                                                                                                                                           |
| Python   | 3.11                         | ghcr.io/cdxgen/cdxgen-python311:v14                                                                                                                                      |                                                                                                                                           |
| Python   | 3.12                         | ghcr.io/cdxgen/cdxgen-python312:v14, ghcr.io/cdxgen/cdxgen-alpine-python312:v14, ghcr.io/cdxgen/cdxgen-debian-python312:v14                                              |                                                                                                                                           |
| Python   | 3.13                         | ghcr.io/cdxgen/cdxgen-python313:v14, ghcr.io/cdxgen/cdxgen-alpine-python313:v14, ghcr.io/cdxgen/cdxgen-debian-python313:v14                                              |                                                                                                                                           |
| Python   | 3.14                         | ghcr.io/cdxgen/cdxgen-alpine-python314:v14, ghcr.io/cdxgen/cdxgen-debian-python314:v14                                                                                   |                                                                                                                                           |
| Node.js  | 24                           | ghcr.io/cdxgen/cdxgen-alpine-node24:v14, ghcr.io/cdxgen/cdxgen-debian-node24:v14                                                                                         | Node.js 24 is the secondary supported runtime.                                                                                            |
| Node.js  | 25                           | ghcr.io/cdxgen/cdxgen-alpine-node25:v14                                                                                                                                  |                                                                                                                                           |
| Node.js  | 26                           | ghcr.io/cdxgen/cdxgen:latest, ghcr.io/cdxgen/cdxgen-alpine-node26:v14, ghcr.io/cdxgen/cdxgen-debian-node26:v14, ghcr.io/cdxgen/cdxgen-node:v14                           | Primary runtime. Includes rolling alias `cdxgen-node`.                                                                                    |
| Ruby     | 4.0.x                        | ghcr.io/cdxgen/cdxgen:v14                                                                                                                                                | Supports automatic Ruby installation for 3.4.x. Example: Pass `-t ruby3.4.1` to install Ruby 3.4.1.                                       |
| Ruby     | 3.3.6                        | ghcr.io/cdxgen/cdxgen-debian-ruby33:v14, ghcr.io/cdxgen/cdxgen-alpine-ruby33:v14                                                                                         | Supports automatic Ruby installation for 3.3.x. Example: Pass `-t ruby3.3.1` to install Ruby 3.3.1.                                       |
| Ruby     | 3.4.x                        | ghcr.io/cdxgen/cdxgen-debian-ruby34:v14                                                                                                                                  | Supports automatic Ruby installation for 3.4.x. Example: Pass `-t ruby3.4.0` to install Ruby 3.4.0.                                       |
| Ruby     | 2.5.0                        | ghcr.io/cdxgen/cdxgen-ruby25:v14                                                                                                                                         | Supports automatic Ruby installation for 2.5.x. Example: Pass `-t ruby2.5.1` to install Ruby 2.5.1.                                       |
| Ruby     | 2.6.10                       | ghcr.io/cdxgen/cdxgen-debian-ruby26:v14                                                                                                                                  | Supports automatic Ruby installation for 2.6.x. Example: Pass `-t ruby2.6.1` to install Ruby 2.6.1.                                       |
| Ruby     | 3.4.5                        | ghcr.io/cdxgen/cdxgen-alpine-ruby34:v14                                                                                                                                  | Ruby 3.4.5                                                                                                                                |
| Ruby     | 4.0.x                        | ghcr.io/cdxgen/cdxgen-debian-ruby4:v14, ghcr.io/cdxgen/cdxgen-alpine-ruby4:v14                                                                                           | Ruby 4.0.x                                                                                                                                |
| Ruby     | 1.8.x                        | ghcr.io/cdxgen/debian-ruby18:master                                                                                                                                      | Base image for `bundle install` only. No cdxgen equivalent with Ruby 1.8.x. `--deep` mode and research profile unsupported.               |
| Swift    | 6.3.x                        | ghcr.io/cdxgen/cdxgen-debian-swift:v14                                                                                                                                   | Swift 6                                                                                                                                   |
| golang   | 1.23                         | ghcr.io/cdxgen/cdxgen-debian-golang123:v14, ghcr.io/cdxgen/cdxgen-alpine-golang123:v14                                                                                   | Golang 1.23                                                                                                                               |
| golang   | 1.24                         | ghcr.io/cdxgen/cdxgen-debian-golang124:v14, ghcr.io/cdxgen/cdxgen-alpine-golang124:v14                                                                                   | Golang 1.24                                                                                                                               |
| golang   | 1.25                         | ghcr.io/cdxgen/cdxgen-debian-golang125:v14, ghcr.io/cdxgen/cdxgen-alpine-golang125:v14                                                                                   | Golang 1.25                                                                                                                               |
| golang   | 1.26                         | ghcr.io/cdxgen/cdxgen-debian-golang126:v14, ghcr.io/cdxgen/cdxgen-alpine-golang126:v14                                                                                   | Golang 1.26                                                                                                                               |
| golang   | 1.27                         | ghcr.io/cdxgen/cdxgen-debian-golang127:v14, ghcr.io/cdxgen/cdxgen-debian-golang:v14, ghcr.io/cdxgen/cdxgen-alpine-golang127:v14, ghcr.io/cdxgen/cdxgen-alpine-golang:v14 | Golang 1.27. Includes rolling aliases.                                                                                                    |
| Rust     | 1                            | ghcr.io/cdxgen/cdxgen-debian-rust, ghcr.io/cdxgen/cdxgen-debian-rust1:v14                                                                                                | This is a rolling version that will get the latest released version. Currently, 1.87.                                                     |
| Elixir   | 1.20.x                       | ghcr.io/cdxgen/cdxgen-debian-elixir1:v14, ghcr.io/cdxgen/cdxgen-alpine-elixir1:v14                                                                                       | Elixir 1.20 with Erlang/OTP 29 for mix/hex projects.                                                                                      |
| Dart     | 3.13.x                       | ghcr.io/cdxgen/cdxgen-debian-dart3:v14                                                                                                                                   | Dart 3 SDK for pub projects. No official Alpine Dart image exists.                                                                        |

Replace `:v14` with a release version tag or sha256 hash for fine-grained control over the image tag.

## cdxgen badge

Copy the below block to your markdown files to show your support for cdxgen.

```markdown
[![SBOM](https://img.shields.io/badge/SBOM-with_%E2%9D%A4%EF%B8%8F_by_cdxgen-FF753D)](https://github.com/cdxgen/cdxgen)
```
