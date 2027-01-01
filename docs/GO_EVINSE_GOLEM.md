# Go Evinse with Golem

Go Evinse uses the `golem` helper from `@cdxgen/cdxgen-plugins-bin` to enrich a Go SBOM with semantic source evidence. The integration is designed for reviewers who need to connect Go module inventory to actual source usage, call graph edges, build directives, native artifacts, and security-sensitive API signals.

The result is still a normal CycloneDX JSON BOM. Golem-derived facts are written as component evidence and `cdx:golem:*` custom properties so existing CycloneDX tools can store the file while cdxgen, `cdxi`, and BOM audit rules can make the extra context useful.

## Quick start

```bash
cdxgen -t go -o bom.json /absolute/path/to/go/project
evinse -i bom.json -o bom.evinse.json -l go /absolute/path/to/go/project
cdxi bom.evinse.json
```

Inside `cdxi`, start with:

```text
.golemsummary
.golemhotspots
.golemcoverage
.occurrences
.callstack
```

For a focused audit pass:

```bash
cdxgen -t go -o bom.json /absolute/path/to/go/project
evinse -i bom.json -o bom.evinse.json -l go /absolute/path/to/go/project
cdx-audit --bom bom.evinse.json --direct-bom-audit --categories golem
```

## What Golem contributes

Golem reads Go packages through the Go toolchain and emits a JSON report. cdxgen maps that report into CycloneDX as follows:

```
Go source tree
   |
   v
golem analyze --format json --callgraph <mode>
   |
   v
golem.json
   |
   v
evinse -l go
   |
   +--> component.evidence.occurrences
   +--> component.evidence.callstack.frames
   +--> component.properties: cdx:golem:*
   +--> metadata.component.properties: cdx:golem:*
   +--> cryptographic-asset components for golem.crypto evidence
   +--> crypto data-flow properties and call-stack frames when enabled
   +--> services[] from golem.services (#4498)
```

The integration keeps source evidence compact. It records file names, line numbers, categories, counts, symbol kinds, scopes, and module identity. It does not copy raw environment values, command output, generated file contents, or embedded secrets into the BOM.

golem reports every file by its absolute path on the scanning host. The evidence names a file below the analyzed directory relative to it (`cmd/main.go`), a file of another module, such as a dependency in the module cache, as `<module path>@<version>/<path in the module>`, and any other file, such as one of the standard library, by its base name. Occurrence locations, call-stack frames and `cdx:golem:crypto:sourceLocation` follow the same rule, so two scans of one commit on different hosts name the same files.

## Projects with several modules

golem analyzes one module per run when the directory it is given holds a `go.mod` or a `go.work`. cdxgen therefore looks for the `go.mod` files of the project, leaving out excluded paths and the `vendor`, `testdata`, `build`, `test-fixtures` and `_`-prefixed directories, and runs golem once in each module directory, one after the other. It prints how many modules it analyzes and merges the reports into one, whose directory is the scanned one. Evidence, services, the memory-safety SARIF document and the report kept with `--semantics-slices-file` all come from that merged report. A directory without a `go.mod` or `go.work` that holds two or more modules is handled the same way, and a project with a single module at its root gets a single run.

golem exits successfully with an empty report when it cannot load anything, for example when the `vendor` directory disagrees with `go.mod`. cdxgen treats a report without a main module that carries a diagnostic as a failed analysis, prints the first diagnostic, and fails the run under `--fail-on-error`. A module that the `go.work` in effect does not list fails this way, so cdxgen first runs golem for it again with `GOWORK=off`. A module without Go files for the platform is not a failure. The evidence of the other modules is kept when one fails. `--golem-patterns` are relative to the scanned directory, so with them golem runs once, there. The data-flow limits such as `--golem-dataflow-max-slices` and `--golem-memory-limit` apply to each run.

Without `--golem-patterns`, golem analyzes `./...`. A module with Go files below `node_modules`, or in directories that `--exclude` covers, is analyzed with the import paths of its other packages, so those files contribute no evidence. When that list is too long for a Windows command line, golem keeps `./...`.

## Build settings

Some projects are released with an overlay, vendored modules, build tags or a `GOEXPERIMENT`. A plain load of such a project finds packages, and so modules, that the released program does not hold. Pass the settings of the release build to cdxgen, and both the Go components of the BOM and the golem analysis are those of that build:

```bash
CGO_ENABLED=0 cdxgen -t go --evidence -o bom.json \
  --golem-mod vendor --golem-overlay .overlay/overlay.json \
  --golem-goexperiment jsonv2 --golem-patterns . .
```

cdxgen runs neither `make` nor any other code of the project to find the settings or to prepare the build. Create the overlay file and the vendor directory first. A relative `--golem-overlay` starts at the working directory of cdxgen. Relative paths inside the overlay file start at the directory of the module, where go and golem run. The Go toolchain, the platform and cgo come from the environment: set `GOTOOLCHAIN`, `GOOS`, `GOARCH` and `CGO_ENABLED` as for the build. golem loads without cgo unless `--golem-cgo` is given, whatever `CGO_ENABLED` says. A module that only one of the two modes uses is otherwise in the component list and not in the golem report, or the other way round. golem names the packages that only cgo files import in `runtime.cgoOnlyImports` of its report, so that their modules are not taken for modules the build does not have.

When one of `--golem-overlay`, `--golem-mod`, `--golem-tags` and `--golem-goexperiment` is given, cdxgen passes all of them to `go list -deps`, and the modules of its answer are the Go components. A module that `vendor/modules.txt` or `go.mod` names but the build does not use is left out, and so are its edges in the dependency tree. The packages of `--golem-patterns` decide which modules a build has, so with one of the four settings the component list follows the patterns too, and only the module in the scanned directory is read. Without any of the four settings the patterns apply to golem alone and the component list does not change.

The go commands also follow `GOFLAGS`. With `-tags`, `-overlay` or `-modfile` there, the vendored modules that the build does not use are left out in the same way. `-mod` in `GOFLAGS` keeps them as `optional` components. `GOFLAGS` does not make the component list follow `--golem-patterns`.

If go cannot list the build, for example because the overlay file is missing or the vendor directory does not match `go.mod`, cdxgen reports it, fails under `--fail-on-error`, and reads the components from `go.mod`. That list can hold modules the build does not have. The `cdx:go:dependencySource` property is then `go-mod-graph` or `go-mod` and not `go-list`.

A golem whose `analyze` help does not document `--overlay`, `--mod` or `--goexperiment` is not run when that setting is given, because it would analyze another build. `evinse` passes the settings to golem and does not change the components of its input, so create the input BOM with the same settings. With `--golem-mod mod`, go may download modules and update `go.mod` and `go.sum`, as `go build -mod=mod` does.

## Which component gets the evidence

A package belongs to the module with the longest path above it, and the version is the one the using module selects: two modules of a project may require different versions of one dependency, and each use is recorded on the version it was compiled against. When golem names a version that the BOM does not have, the evidence goes to the module's component if the BOM holds exactly one version of it, and is left out if it holds several.

## CLI options

These options are accepted by `evinse` when `--language go` or `--language golang` is used.

| Option                                           | Default                       | Purpose                                                                                                                   |
| ------------------------------------------------ | ----------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `--deep`                                         | `false`                       | Enables Golem data-flow mode with cdxgen's bounded-performance defaults.                                                  |
| `--with-data-flow`                               | `false`                       | Enables Golem data-flow mode without also implying other cdxgen deep-mode behavior.                                       |
| `--profile research`                             | `generic`                     | Enables Golem data-flow mode for research-oriented Go evidence.                                                           |
| `--golem-command`                                | `GOLEM_CMD` or bundled plugin | Use a specific `golem` binary. Useful when testing a local helper build.                                                  |
| `--golem-callgraph`                              | `static` or `none`            | Main call graph mode. Accepted values are `none`, `static`, `cha`, `rta`, and `vta`.                                      |
| `--golem-dataflow`                               | `none` or `all`               | Data-flow mode: `none`, `security`, `crypto`, or `all`. Defaults to `all` with `--deep`, research, or `--with-data-flow`. |
| `--golem-dataflow-callgraph`                     | `none`                        | Call graph mode used for data-flow dynamic summary replay: `none`, `static`, `cha`, `rta`, or `vta`.                      |
| `--golem-dataflow-pattern-packs`                 | `all`                         | Comma-separated data-flow pattern packs. Use `crypto` for a focused crypto-flow pass.                                     |
| `--golem-dataflow-max-slices`                    | bounded by cdxgen             | Maximum data-flow slices emitted into the report.                                                                         |
| `--golem-dataflow-workers` / `--golem-max-procs` | capped CPU count              | Worker and scheduler caps used to avoid noisy CI resource spikes.                                                         |
| `--golem-dataflow-skip-generated`                | `true`                        | Skip generated files during data-flow materialization.                                                                    |
| `--golem-dataflow-skip-tests`                    | `true` unless tests enabled   | Skip test/example/benchmark files during data-flow materialization.                                                       |
| `--golem-memory-limit`                           | none                          | Optional Go soft memory limit such as `4GiB` or `800MiB`.                                                                 |
| `--golem-patterns`                               | `./...`                       | Comma-separated Go package patterns passed to Golem.                                                                      |
| `--golem-tags`                                   | none                          | Comma-separated Go build tags. See [Build settings](#build-settings).                                                     |
| `--golem-overlay`                                | none                          | Overlay file of `go build -overlay`, relative to the working directory.                                                   |
| `--golem-mod`                                    | none                          | Module mode of `go build -mod`: `vendor`, `readonly`, or `mod`.                                                           |
| `--golem-goexperiment`                           | none                          | `GOEXPERIMENT` value, such as `jsonv2`.                                                                                   |
| `--no-golem-include-stdlib`                      | included                      | Leave the Go standard library out. Its functions are part of the call graph by default, so that a call path to one named by an advisory of the Go toolchain is found. |
| `--golem-tests`                                  | `false`                       | Include Go test variants in package loading and evidence.                                                                 |
| `--golem-cgo`                                    | `false`                       | Load Go packages with cgo enabled, which runs the host C compiler with flags taken from the analysed code.                |
| `--golem-memory-safety`                          | `false`, on with `--memory-safety-sarif` | Run Golem's memory-safety inventory (`analyze --memory-safety`), whose findings follow the shared rusi/golem/kosi contract; see [Memory-safety findings](EVINSE.md#memory-safety-findings). A Golem whose `analyze` help does not document `--memory-safety` analyzes without the inventory. |

Recommended defaults for CI are `--golem-callgraph static` for ordinary occurrence/call graph evidence and `--deep` or `--with-data-flow --golem-dataflow crypto` for bounded data-flow review. cdxgen automatically lowers the main call graph to `none` when data-flow is enabled unless you request another supported mode, because data-flow already performs its own SSA-backed pass.

## cgo evidence and the host C compiler

By default golem loads packages with `CGO_ENABLED=0`, and cdxgen drops every `CGO_*_ALLOW` variable from the child's environment, because compiling a cgo preamble runs the host C compiler with flags the analysed repository chooses through `#cgo` directives, `.syso` files and `pkg-config` lines. The fixes for the flag checks are go1.26.11 and go1.27.4; older toolchains turn several of those inputs into commands run on the scanning host.

The Go/C boundary stays visible either way: golem reads the files that import "C" textually, and the BOM carries `cdx:golem:cgoMode`, the toolchain and its patch state, the risky flag names and risk categories per module, and the counts. `--golem-cgo` switches the load to `CGO_ENABLED=1` for the compiled view (call graphs and taint flows through cgo packages); when the report then says the toolchain is unpatched, cdxgen prints one warning. Note that `CGO_CFLAGS_ALLOW`-style variables re-open refused flags for every package in a build, and flags set in `CGO_CFLAGS` itself are never checked at all.

## Call graph modes

| Mode     | Use when                                                                                           | Trade-off                                                         |
| -------- | -------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| `none`   | You only need imports, usages, build directives, native artifacts, and security signal properties. | Fastest, no call graph frames from edges.                         |
| `static` | You want a good default for CI and routine AppSec review.                                          | Fast and broad, may include edges that are not runtime-reachable. |
| `rta`    | You want a better approximation from discovered `init` and `main` roots.                           | More precise than static for many applications, more expensive.   |

## Custom property families

Golem emits properties on two levels.

Metadata-level properties summarize the whole Go project and the helper run. Examples include `cdx:golem:toolVersion`, `cdx:golem:callGraphMode`, `cdx:golem:dataFlowMode`, `cdx:golem:dataFlowCallGraphMode`, `cdx:golem:noRecurse`, `cdx:golem:includeAllFlows`, `cdx:golem:packageCount`, `cdx:golem:fileCount`, `cdx:golem:securitySignalCount`, `cdx:golem:nativeArtifactCount`, `cdx:golem:goDirectiveVersion`, and `cdx:golem:toolchainDirective`.

Component-level properties explain how an individual Go module appears in the analyzed source. Examples include `cdx:golem:modulePath`, `cdx:golem:goVersion`, `cdx:golem:usageScopes`, `cdx:golem:occurrenceEvidenceKinds`, `cdx:golem:securitySignalCategory`, `cdx:golem:securitySignalSeverity`, `cdx:golem:vendored`, `cdx:golem:privateModuleCandidate`, `cdx:golem:licenseFileCount`, and `cdx:golem:localReplacement`.

## Services and SaaSBOM

Golem rolls the routes it finds into a `services[]` section, one service per server, such as a gin engine or a net/http listener, with each route's HTTP method, framework, and composed path. `evinse -l go`, `saasbom`, and `cdxgen -t go --profile research` map it into CycloneDX `services[]`, so a Go SaaSBOM lists its endpoints the way kosi (Kotlin) and dosai (.NET) already do.

Golem also rolls the outbound hosts the source calls into services of `kind: "external"`. Those are egress dependencies: they carry `x-trust-boundary: true`, the `cdx:golem:service:kind` property distinguishes them from servers, and their endpoints name full URLs.

Outbound URLs are treated as untrusted before they become endpoints. cdxgen keeps the scheme, host, and path, and drops userinfo, the query string, the fragment, and `;name=value` path parameters such as `;jsessionid=` or `;token=`. Webhook and bot URLs that authenticate by their path alone keep only their route: a Slack webhook becomes `https://hooks.slack.com/services`, and Discord, Microsoft Teams, Zapier, IFTTT, and Telegram bot URLs are cut the same way. Any other path on one of these hosts is dropped, so only the host remains, and so is a path that spells a route in a form the host would also accept (escaped, with doubled slashes or with a different case). A path segment that holds a recognisable token, such as a `ghp_` GitHub token, ends the path there.

Route paths are normalised to the placeholder spelling OpenAPI uses:

- gin, echo, and fiber `:id`, gin `*filepath`, chi and gorilla/mux `{id}` and `{id:[0-9]+}`, and Go 1.22 net/http `{id...}` all become `{id}`. gin and echo names run to the next `/`, so `:user-id` becomes `{user-id}`.
- Braces are matched by depth, the way gorilla/mux matches them, so a pattern with its own braces or slashes stays one variable: `{code:[0-9]{3}}` and `{rest:[a-z/]+}` become `{code}` and `{rest}`.
- fiber's optional marker and constraint are dropped (`:name?` and `:id<int>` become `{name}` and `{id}`), and fiber's `-` and `.` separate two parameters in one segment (`:from-:to`).
- A `:` or `*` placeholder is only recognised at the start of a segment, so a literal colon such as `/time/09:30` is left alone. echo's bare `*` catch-all and fiber's `+` have no placeholder name and are kept as written.

Go 1.22 net/http ServeMux patterns have the form `[METHOD ][HOST]/PATH`. golem reports them as written, with a `/` in front (`/GET /items/{id}`), so cdxgen splits the method into `cdx:service:httpMethod`, the host into `cdx:golem:service:host`, and keeps the path. `{$}`, which matches only a trailing slash, is removed: `GET /exact/{$}` becomes `/exact/`. A host pattern registered without a method reaches golem's report as a plain path (`/example.com/hosted`) and is kept as one.

Only routes become endpoints. The listener entry golem adds for an address a server binds, such as `:8080`, is kept as the service's `cdx:golem:service:host` property instead. Entries left behind by chained gorilla/mux calls such as `.Methods("GET")`, and the bare `/PATCH` golem reports for gin's `Handle("PATCH", path)`, are skipped. `cdx:service:httpMethod` only takes real HTTP methods, plus `any` for gin's and echo's `Any`.

CycloneDX types `services[].endpoints[]` as an IRI reference, which cannot hold braces, spaces, or `<>`. Every endpoint is therefore percent-encoded, as it is for every other evinse language, so `/users/{id}` is written as `/users/%7Bid%7D`. Endpoints from a merged OpenAPI document are encoded the same way, so a route both sources name has one spelling.

An OpenAPI document is merged over the golem services when present: the spec `--openapi-spec-file` names, or the `openapi.json` an earlier `atom-tools convert -t go -i <golem-report.json>` left in the repo. Both sources are kept, and they roll services up differently: golem lists one service per server, the OpenAPI flow one per path and method, so a route both name appears under both entries. Filter on `endpoints` when a single view is needed.

```shell
# Optional: reuse a converted spec instead of relying on golem's own services
golem analyze --dir . --format json --out golem-report.json
atom-tools convert -t go -i golem-report.json -o openapi.json
cdxgen -t go --profile research -o bom.json .
```

## Crypto and CBOM evidence

Golem emits a dedicated top-level `crypto` attribute in its JSON report. cdxgen consumes this during `evinse -l go` and renders CycloneDX `type: "cryptographic-asset"` components when the evidence is schema-safe:

- `crypto.assets[]` for algorithms and certificates. Algorithm components are emitted when an OID is available, either from Golem or cdxgen's `data/crypto-oid.json` catalog, or when the shared identity table resolves the asset's name (`ml-kem-768`, `ML-DSA-65` and the other post-quantum names resolve without an OID). The identity decides the component name and bom-ref, and its `algorithmFamily`, `parameterSetIdentifier` and `nistQuantumSecurityLevel` are written into `algorithmProperties`, so an `ml-kem-768` asset reads like the ML-KEM-768 component every other producer emits.
- `crypto.protocols[]` for protocols such as TLS, rendered with `cryptoProperties.assetType: "protocol"`. The per-site `crypto/tls.Config` records golem emits (one per configuration literal or field assignment) map their `minVersion` and `maxVersion` to `protocolProperties.version` (only the resolved values `ssl3.0`, `1.0`, `1.1`, `1.2` and `1.3`; an unresolved expression records nothing), their `cipherSuites` to `protocolProperties.cipherSuites`, and their `curvePreferences` to `cdx:crypto:tls:configuredGroups` and `cdx:crypto:tls:configuredHybridPq`, the same properties the configuration-file reader writes. How each value was read (`constant`, `literal`, `mixed`, `unknown`) travels as `cdx:golem:tls:*Source`.
- `crypto.materials[]` for key, token, nonce, salt, password, certificate-key-pair, and related material indicators. Raw values are never emitted.
- `crypto.operations[]` for source operations such as hash, encrypt/decrypt, sign/verify, key generation, key derivation, random generation, and TLS configuration. These are also used to add `dependencies[].provides` relationships from the Go component to rendered crypto assets when possible.
- `crypto.findings[]` for crypto-specific review findings such as weak MD5/SHA-1/DES usage, insecure TLS verification, and literal crypto-material indicators.

Metadata properties summarize this evidence with `cdx:golem:cryptoLibraryCount`, `cdx:golem:cryptoAssetCount`, `cdx:golem:cryptoOperationCount`, `cdx:golem:cryptoMaterialCount`, `cdx:golem:cryptoProtocolCount`, `cdx:golem:cryptoFindingCount`, `cdx:golem:cryptoAlgorithms`, `cdx:golem:cryptoMaterialTypes`, and `cdx:golem:cryptoProtocols`. The `tlsmlkem` and `tlssecpmlkem` GODEBUG settings the main module states travel as `cdx:go:godebug:tlsmlkem` and `cdx:go:godebug:tlssecpmlkem` with `cdx:go:godebug:<name>:sources` for the places that state them, the same `cdx:go:godebug` vocabulary the Go binary and go.mod writers use. Components that own crypto operations or findings receive compact properties such as `cdx:golem:cryptoOperationType`, `cdx:golem:cryptoAlgorithm`, `cdx:golem:cryptoFinding`, and `cdx:golem:cryptoFindingSeverity`. Rendered crypto assets carry `cdx:golem:crypto:*` properties for strength, source symbol, usage scope, and source location; they never receive purls.

## Data-flow and crypto-flow evidence

When data-flow is enabled, Golem emits `dataFlow` nodes, edges, slices, trace IDs, taint kinds, source/sink categories, severity, confidence, and performance counters. cdxgen converts this into:

- metadata properties such as `cdx:golem:dataFlowMode`, `cdx:golem:dataFlowSliceCount`, `cdx:golem:dataFlowSourceCount`, `cdx:golem:dataFlowSinkCount`, `cdx:golem:dataFlowNodeCount`, `cdx:golem:dataFlowEdgeCount`, `cdx:golem:dataFlowWorkerCount`, `cdx:golem:dataFlowElapsedMillis`, and truncation/sanitization counters when present;
- component properties such as `cdx:golem:dataFlowCategories`, `cdx:golem:dataFlowRuleId`, `cdx:golem:dataFlowSeverity`, `cdx:golem:dataFlowConfidence`, `cdx:golem:dataFlowTaintKinds`, and `cdx:golem:dataFlowSliceCount`;
- crypto-specific component properties such as `cdx:golem:cryptoDataFlow`, `cdx:golem:cryptoDataFlowCategories`, `cdx:golem:cryptoDataFlowRuleId`, `cdx:golem:cryptoDataFlowTaintKinds`, and `cdx:golem:cryptoDataFlowCount` when the source, sink, rule, or taint kind is crypto-related;
- `component.evidence.occurrences` entries for data-flow source/sink locations; and
- `component.evidence.callstack.frames` generated from ordered data-flow trace nodes.

The default deep-mode data-flow settings are intentionally bounded for CI: worker count and `GOMAXPROCS` are capped, generated files are skipped, tests are skipped unless `--golem-tests` is requested, and slice/trace limits are applied. For a narrow crypto investigation, use:

```bash
evinse -i bom.json -o bom.evinse.json -l go \
  --with-data-flow \
  --golem-dataflow crypto \
  --golem-dataflow-pattern-packs crypto \
  /absolute/path/to/go/project
```

Golem data-flow evidence remains secret-safe. The BOM records categories, rule IDs, taint kinds, source locations, and call-stack frames; it does not copy raw key material, plaintext, environment values, HTTP parameters, generated file contents, or full command strings.

See [cdx: Custom Properties](CUSTOM_PROPERTIES.md#golem-go-evinse-evidence) for the full inventory.

## BOM audit categories

Go Evinse properties are covered by three built-in BOM audit categories:

| Category            | Focus                                                                                    |
| ------------------- | ---------------------------------------------------------------------------------------- |
| `golem-security`    | Runtime security signals, crypto-flow/crypto findings, local replacement risk, and the golem memory-safety findings (GOLEM-MS rules, high confidence only). |
| `golem-performance` | Native boundaries, generated/embedded build inputs, and truncated data-flow coverage.    |
| `golem-compliance`  | Private modules, vendored modules without license-file evidence, and exclude directives. |

Run them directly against an enriched BOM:

```bash
cdx-audit --bom bom.evinse.json --direct-bom-audit --categories golem
```

This direct-audit pattern is the expected workflow because `evinse -l go` is the step that adds the Golem properties. The memory-safety findings need an explicit ask: run `evinse -l go --golem-memory-safety`, or pass `--memory-safety-sarif`, which implies it. A plain `evinse -l go` run does not request them. The per-finding messages live in the SARIF document that flag writes, and `.unsafehotspots` in the REPL lists the components carrying findings.

## Threat model summary

Go Evinse with Golem is meant to reduce uncertainty in these review questions:

1. Which Go modules are actually referenced by source code?
2. Which usages are runtime, test, benchmark, fuzz, or example scoped?
3. Which dependencies are touched by security-sensitive APIs?
4. Which builds rely on local replacements, vendored modules, generated code, embedded assets, cgo, or native sidecars?
5. Which private modules need internal provenance and license controls because public registry metadata is not enough?

It does not prove exploitability by itself. Treat the evidence as a prioritization and review layer. Pair it with vulnerability data, test results, code review, and runtime context before making release decisions.

## Practical workflow

```bash
# 1. Generate the base Go SBOM.
cdxgen -t go -o bom.json /absolute/path/to/go/project

# 2. Add semantic evidence, plus golem's memory-safety inventory.
evinse -i bom.json -o bom.evinse.json -l go --golem-callgraph static --golem-memory-safety --memory-safety-sarif memory-safety.sarif.json /absolute/path/to/go/project

# 3. Audit Golem-derived properties.
cdx-audit --bom bom.evinse.json --direct-bom-audit --categories golem

# 4. Explore interactively.
cdxi bom.evinse.json
```

Use `--golem-tests` when test-only dependency use matters for your decision. Keep it off for production-only triage when you want fewer test-scope signals. The memory-safety inventory needs a golem whose analyze help documents `--memory-safety`; an older golem analyzes without it and says so, and the BOM carries no memory-safety properties in that case.
