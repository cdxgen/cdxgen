# evinse, Add evidence and SaaSBOM context to an SBOM

`evinse` enriches an existing CycloneDX BOM with evidence such as occurrences, call stacks, reachability, and service metadata. Source evidence needs atom 4.0.0 or later, which cdxgen installs as an optional dependency.

It is the right tool when you already have a BOM and want to answer questions such as:

- Which dependencies are actually used?
- Which packages are reachable from entry points?
- Which services or API surfaces were inferred from the application?
- Which components carry evidence that can support review or verification?

## Who should use this

- **AppSec engineers**, prioritize exploitable or reachable dependencies
- **Developers**, understand which dependencies are exercised by the codebase
- **Platform teams**, generate SaaSBOM-style service evidence from supported projects

## Quick start

```shell
# Start from an existing SBOM
cdxgen -t java -o bom.json .

# Add occurrence evidence
evinse -i bom.json -o bom.evinse.json -l java .

# Add reachability-based evidence
evinse -i bom.json -o bom.evinse.json -l js --with-reachables .

# Add deeper data-flow evidence
evinse -i bom.json -o bom.evinse.json -l java --with-data-flow .
```

## CLI reference

| Flag                             | Default                  | Description                                                                                                          |
| -------------------------------- | ------------------------ | -------------------------------------------------------------------------------------------------------------------- |
| `-i, --input`                    | `bom.json`               | Input CycloneDX BOM                                                                                                  |
| `-o, --output`                   | `bom.evinse.json`        | Output enriched BOM                                                                                                  |
| `-l, --language`                 | `java`                   | Source language                                                                                                      |
| `--compile-commands`             | autodetected             | C/C++ `compile_commands.json` (or its directory) passed to atom; see [LESSON27.md](LESSON27.md)                       |
| `--golem-command`                | `GOLEM_CMD`              | Use a specific `golem` binary for Go Evinse                                                                          |
| `--golem-callgraph`              | `static` / `none`        | Go call graph mode: `none`, `static`, `cha`, `rta`, or `vta`                                                         |
| `--golem-dataflow`               | `none` / `all`           | Go data-flow mode: `none`, `security`, `crypto`, or `all`                                                            |
| `--golem-dataflow-callgraph`     | `none`                   | Call graph mode for Golem data-flow dynamic summary replay                                                           |
| `--golem-dataflow-pattern-packs` | `all`                    | Data-flow pattern packs such as `crypto`, `process`, `filesystem`, or `all`                                          |
| `--golem-dataflow-max-slices`    | bounded by cdxgen        | Maximum Golem data-flow slices to retain                                                                             |
| `--golem-dataflow-workers`       | capped CPU count         | Worker cap for predictable Go data-flow performance                                                                  |
| `--golem-max-procs`              | capped CPU count         | Go scheduler thread cap for Golem                                                                                    |
| `--golem-memory-limit`           | none                     | Optional Golem soft memory limit such as `4GiB`                                                                      |
| `--golem-patterns`               | `./...`                  | Comma-separated Go package patterns                                                                                  |
| `--golem-tags`                   | none                     | Comma-separated Go build tags                                                                                        |
| `--golem-overlay`                | none                     | Overlay file of `go build -overlay`; see [Build settings](GO_EVINSE_GOLEM.md#build-settings)                         |
| `--golem-mod`                    | none                     | Module mode of `go build -mod`: `vendor`, `readonly`, or `mod`                                                       |
| `--golem-goexperiment`           | none                     | `GOEXPERIMENT` value, such as `jsonv2`                                                                               |
| `--no-golem-include-stdlib`      | included                 | Leave the Go standard library out. Its functions are part of the call graph by default, so that a call path to one named by an advisory of the Go toolchain is found. |
| `--golem-tests`                  | off                      | Include Go test variants in Golem analysis                                                                           |
| `--golem-cgo`                    | off                      | Load Go packages with cgo enabled, which runs the host C compiler with flags taken from the analysed code            |
| `--golem-memory-safety`          | off, on with `--memory-safety-sarif` | Run Golem's memory-safety inventory for Go projects, whose findings follow the shared rusi/golem/kosi contract. Needs a Golem whose `analyze` help documents `--memory-safety`; an older one analyzes without the inventory. |
| `--rusi-command`                 | `RUSI_CMD`               | Use a specific `rusi` binary for Rust Evinse                                                                         |
| `--rusi-mode`                    | `analyze`                | Rusi analysis mode. analyze or cryptos                                                                               |
| `--rusi-backend`                 | `stable`                 | Rusi analysis backend. stable or compiler                                                                            |
| `--rusi-toolchain`               | `auto`                   | Rust toolchain for the Rusi compiler backend (e.g., auto, nightly, stable).                                          |
| `--rusi-callgraph`               | `static`                 | Rusi call graph mode.                                                                                                |
| `--rusi-dataflow`                | `none` or `security`     | Rusi data-flow mode. Defaults to security with --with-data-flow, research profile, or --deep, and none otherwise.    |
| `--rusi-patterns`                | off                      | Custom Rusi data-flow pattern JSON file.                                                                             |
| `--rusi-deps`                    | off, on with `--profile research` | Analyze the resolved dependency crates, so calls into dependencies resolve into dependency evidence. The dependency package cache under the cdxgen cache directory then pays off on the next run; `--no-cache` and secure mode disable it for the run. |
| `--rusi-memory-safety`           | off                      | Run rusi's memory-safety analysis for Rust projects, whose findings follow the shared rusi/golem/kosi contract. Needs a rusi that documents the memory-safety command; the compiler backend it drives makes the pass slower than the analyze run. |
| `--memory-safety-sarif`          | off                      | Write the memory-safety findings of the run as one combined SARIF 2.1.0 document (one run per tool that produced findings) to this path. A relative path resolves against the working directory, like `-o`, not against the scanned project. For Go it implies `--golem-memory-safety`. |
| `--no-cache`                     | off                      | Run without on-disk caches, such as rusi's dependency package cache (sets `CDXGEN_NO_CACHE` for the run).           |
| `--force`                        | off                      | Rebuild the evidence database                                                                                        |
| `--install-deps`                 | on, off in secure mode   | Let evinse run the project's build tools (Maven, SwiftPM, rusi's cargo). Pass `--no-install-deps` for untrusted code |
| `--skip-maven-collector`         | off                      | Skip Maven and Gradle cache collection                                                                               |
| `--with-deep-jar-collector`      | off                      | Collect more jars for better Java recall                                                                             |
| `--annotate`                     | off                      | Include atom slice contents as annotations                                                                           |
| `--with-data-flow`               | off                      | Enable inter-procedural data-flow slicing                                                                            |
| `--with-reachables`              | off                      | Enable reachability-based slicing                                                                                    |
| `--profile`                      | `generic`                | Use `research` to enable dosai data-flow and crypto analysis for .NET projects                                       |
| `--usages-slices-file`           | `usages.slices.json`     | Reuse an existing usages slice file                                                                                  |
| `--callsites-slices-file`        | none                     | Reuse an existing callsites slice file; one is written for every language atom covers when the usages slice is generated |
| `--data-flow-slices-file`        | `data-flow.slices.json`  | Reuse an existing data-flow slice file                                                                               |
| `--reachables-slices-file`       | `reachables.slices.json` | Reuse an existing reachables slice file and its `_1.json`, `_2.json`, ... chunks                                     |
| `--semantics-slices-file`        | `semantics.slices.json`  | Reuse an existing semantics slice file, or keep the golem, rusi, dosai or kosi report                                |
| `--openapi-spec-file`            | `openapi.json`           | Reuse an existing OpenAPI spec file                                                                                  |
| `-p, --print`                    | off                      | Print evidence tables after generation                                                                               |

## Supported languages

`evinse` accepts the following language identifiers:

- `java`, `jar`, `android`, `scala`
- `js`, `ts`, `javascript`, `nodejs`
- `py`, `python`
- `go`, `golang`
- `rust`, `rust-lang`, `rs`
- `kotlin`, `kt`
- `c`, `cpp`
- `csharp`, `cs`, `dotnet`, `vb`, `vbnet`, `visualbasic`, `f#`, `fs`, `fsharp`
- `php`, `ruby`, `swift`, `ios`

A `cdxgen --evidence` run without `-t` picks the language from the project: Scala for a directory with an sbt, Mill or scala-cli build, Java when the BOM lists Maven packages, and otherwise the language most of the BOM's packages belong to. Generic packages count as C only when the tree holds C or C++ sources. When the BOM lists no package in a supported language, the evidence analysis is skipped; pass `-t` to choose the language.

## Evidence modes

### Occurrence evidence

The default mode. It records where dependencies appear in the codebase.

Each occurrence has a `location`, written with `/` on every platform, and a `line` where the source
names one. An occurrence that comes from atom's `callsites` slice is one use site: it also carries
`offset`, the column of the use counted from 0, and `symbol`, the module and the member path joined
with `.` (`@nebular/theme.NbThemeModule`). Two uses on one line are two occurrences, and a
line-only occurrence from another source is dropped when a use site on the same line is recorded.
Running `evinse` again over its own output gives the same occurrences.

Occurrence evidence is read from the two slices atom writes in one run:

- The `callsites` slice is the source of the use-site occurrences for every language atom covers:
  JavaScript and TypeScript, Python, Java source and JVM bytecode (jar, class directories, DEX,
  APK), PHP, Ruby and C and C++. One slice record is one occurrence of the component its module
  resolves to. Attribution prefers the record's own `purl` when atom filled one, then the import or
  namespace claims of the BOM's components, then, for a standard-library record, the BOM's single
  runtime component. A record nothing claims gives no occurrence; `evinse` logs how many records
  each rule attributed.
- The `usages` slice still provides the services and endpoints (SaaSBOM), the user-defined types
  that filter the data-flow evidence, and the C and C++ include attribution. It also provides
  occurrences of its own: the callsites occurrences are added to the usages ones rather than
  replacing them, and a use site both slices found is counted once. Measured projects lost
  evidence when the usages occurrences were dropped (on java-sec-code the dom4j jars and on
  juice-shop 265 of 6790 occurrences came only from the usages slice), so no language takes its
  occurrences from the callsites slice alone yet; a language switches once its callsites evidence
  is known to keep the coverage the usages slice adds.

For PHP, Python and Ruby, a claim covers a name when it equals it or ends on a namespace or
member boundary of it, so `requests` does not claim `requests_oauthlib`, and only the longest
covering claim counts: `zope.interface` wins over `zope`. A PHP PSR-0 prefix such as `Twig_` covers
`Twig_Environment`. The `usages` slice credits every package sharing that longest claim, while a
`callsites` record with a shared claim is left unattributed. For Ruby, the `usages` slice also
credits the gems whose claims are nested below the name. An empty namespace claims nothing.

A Ruby `callsites` record that atom gave no package URL is matched by its constant path, whether the
gems are installed or not. The longest prefix of the path that a gem claims decides. On the same
prefix, the constants read from the installed gems with `--deep` (`internal:Namespaces`) come first,
then the table of known modules cdxgen ships, and then the name of the gem, compared without case
and separators: `Rack::MiniProfiler` belongs to `rack-mini-profiler` and `AASM` to `aasm`. A gem
named `<library>-rails` also stands for the library when no other gem claims it, as `turbo-rails`
does for `Turbo`. A match by the name of the gem is a guess. It is counted in the log line, recorded
as `naming-convention` in `cdx:gem:namesFrom`, not made for a gem whose constants were read, and
given up for a constant the project declares itself, also in a `.rb` file that atom could not parse.
Two gems with an equal claim leave the record unattributed. A record of a library that ships with
Ruby, such as `Date`, `JSON`, `URI` or `Logger`, goes to the gem of that library when the BOM lists
one that is not a default gem of the Ruby installation, because Bundler loads that release, and to
the Ruby runtime otherwise. Classes of the interpreter, such as `String` or `Time`, always go to the
runtime.

A PHP project with an installed vendor directory (`vendor`, or `config.vendor-dir` of
`composer.json`) is resolved the way composer's autoloader does it: `evinse` reads
`composer/installed.json`, tries the longest PSR-4 or PSR-0 prefix of a class first, falls back to
shorter ones while the class file does not exist, and credits the package that holds the file.
`laravel/ui` declares `Illuminate\Foundation\Auth\`, so without the files
`Illuminate\Foundation\Auth\User` is credited to it and not to `laravel/framework`. PHP is never
run, and no file outside the project is read.

When the lock file installs more than one version of an npm package, an occurrence belongs only to
the version the file loads. With `package-lock.json`, cdxgen follows Node.js resolution: it walks
up from the file's directory to the first `node_modules/<name>` the lock file installs, so a copy
nested under another package (`node_modules/debug/node_modules/ms`) is never credited with the
project's own imports, and a workspace member's file gets the copy installed under that member.
Where the lock file records no install locations, the file uses the version its workspace member,
or else the project, depends on directly; if neither names one, every version keeps the
occurrence. `evinse` keeps each slice record on the versions the input BOM's own import evidence
gives that file, so a callsites or usages record, which names a package but not a version, does
not spread to the other copies either. A declaration occurrence, which names the manifest a
component without observed usage is declared by rather than a use site, seeds nothing: the
post-processing of the evinse output writes it back for the components the slices left alone.

### Call stacks of cryptographic assets

A cryptographic asset carries `evidence.callstack` when golem, rusi, kosi, dosai or atom shows a path from an entry point (an HTTP handler or `main`) to the call that uses it, and `cdx:crypto:exposedBy` names the routes that reach it. A use without a proven path gets neither. In JavaScript and TypeScript a call also gets a stack from the data flows or the calls inside the project, whether or not an entry point reaches it, and each occurrence states `reachedFrom` and `reachedBy`. See [custom properties](CUSTOM_PROPERTIES.md) for the engine and granularity properties of each.

Kotlin handlers are call graph roots only when their annotations resolve, which needs the framework jars on the classpath. CycloneDX 1.5 has no cryptographic assets, so none of this appears there.

### Python crypto from atom slices

With `--include-crypto`, cdxgen reads the atom reachables of a Python project and marks each algorithm with `cdx:crypto:sourceType` `atom:crypto-flow`. It reads the class from the node's `fullName`, so an import alias does not hide it. This covers the `cryptography` key classes (X25519, X448, Ed25519, Ed448, ML-KEM, ML-DSA, RSA, DSA, DH), ciphers, AEAD classes, digests, MACs and KDFs, and the matching calls of PyCryptodome, PyNaCl, pyOpenSSL, `hashlib`, `hmac` and argon2.

A call that takes part in no flow is read from the atom usages slice of the same run and marked `atom:crypto-usage`. Examples are a class attribute (`ALGORITHM = SHA1()`), a `Cipher` kept on `self` and a class that first gets another name (`Algorithm = SHA256`). This slice states no arguments, so such an entry has a name, a file and a line, and neither a key size nor a call stack. Where a flow already names the algorithm at that line, nothing is added.

A key on an elliptic curve is named for its use: `ECDH-P256` where the function that names the curve only agrees on secrets, and `ECDSA-P256` where it signs or shows no use, for example because the key is returned. One component stands for all keys on a curve, so a curve used for both is `ECDSA`.

An AES key size is read only from the expression that is the key argument, such as `AES(os.urandom(32))`, `get_random_bytes(16)`, a bytes literal, `AESGCM.generate_key(bit_length=256)` or the `AES128` and `AES256` classes. A nonce, a variable or `key_size // 8` states nothing.

An algorithm whose size or mode is unknown, or that has no registered OID, is still listed, without `cryptoProperties.oid`: for example `AES`, `AES-CTR`, `AES-256-CTR`, `AES-GCM`, `XSalsa20-Poly1305` or `Argon2id`. Its `bom-ref` is `crypto/algorithm/<name>@<name>`. On one file and line, a name that states less (`AES`, `AES-CTR`) gives way to the fuller one.

Only what atom puts in a slice can be listed, so the absence of an asset does not show that the code uses no cryptography. A class picked at run time, from a table (`TABLE[name]()`), by a condition or with `getattr`, is not named, and neither is a variable that is assigned more than once. A module variable that replaces an imported name (`SHA512 = Mine`) is still read as the import.

### Reachability evidence

Use `--with-reachables` when you need entry-point-to-sink style reachability signals. This is often the best trade-off for AppSec triage.

### Data-flow evidence

Use `--with-data-flow` when you need deeper call-stack evidence and are willing to spend more time and compute. For Go, this enables Golem data-flow mode; use `--golem-dataflow crypto` and `--golem-dataflow-pattern-packs crypto` for a focused crypto-flow pass.

### Go evidence powered by Golem

For Go projects, `evinse -l go` uses the bundled `golem` helper from `@cdxgen/cdxgen-plugins-bin` when available. Golem maps Go modules to semantic source evidence and emits occurrence, call-stack, usage-scope, build, native-artifact, security-signal, crypto, and data-flow context.

A project with several Go modules, with or without a `go.work`, gets one golem run per module and one merged set of evidence, so a dependency used only by a nested module has occurrences and call stacks too. See [Projects with several modules](GO_EVINSE_GOLEM.md#projects-with-several-modules).

```shell
cdxgen -t go -o bom.json /absolute/path/to/go/project
evinse -i bom.json -o bom.evinse.json -l go --golem-callgraph static /absolute/path/to/go/project

# Bounded data-flow and crypto-flow evidence. This is the same mode enabled by --deep.
evinse -i bom.json -o bom.evinse.json -l go --with-data-flow --golem-dataflow crypto --golem-dataflow-pattern-packs crypto /absolute/path/to/go/project
```

The enriched BOM includes:

- `component.evidence.occurrences` for import and symbol usage locations
- `component.evidence.callstack.frames` from usage, call graph, and data-flow trace evidence when available
- component-level `cdx:golem:*` properties such as usage scopes, occurrence evidence kinds, security signal category/severity, vendoring, private-module hints, license-file counts, and replacement status
- data-flow properties such as `cdx:golem:dataFlowMode`, `cdx:golem:dataFlowSliceCount`, `cdx:golem:dataFlowCategories`, `cdx:golem:dataFlowTaintKinds`, and `cdx:golem:cryptoDataFlowCount`
- crypto properties and schema-valid `cryptographic-asset` components for algorithms, protocols, certificates, and related crypto material indicators
- metadata-level `cdx:golem:*` properties such as tool version, call graph/data-flow modes, package/module/file counts, build directive counts, native artifact counts, performance counters, and Go toolchain directives

Use `--golem-callgraph static` for routine CI when you do not need data-flow. Use `--deep` or `--with-data-flow` for Golem data-flow; cdxgen applies worker, scheduler, slice, trace, generated-file, and test-file safeguards automatically. Use `rta` or `vta` only when an investigation needs more precision and can tolerate more time and memory. Use `--golem-tests` when test-only dependencies are part of the review. Use `--golem-memory-safety` (implied by `--memory-safety-sarif`) when the `unsafe.Pointer`, cgo, and reflect seams of the project are part of the review; see [Memory-safety findings](#memory-safety-findings).

After enrichment, import the BOM into `cdxi` and use `.golemsummary`, `.golemhotspots`, `.golemcoverage`, `.occurrences`, and `.callstack`. For focused policy review, run `cdx-audit --bom bom.evinse.json --direct-bom-audit --categories golem`.

### Rust evidence powered by rusi

For Rust projects, `evinse -l rust` uses the bundled `rusi` help from `@cdxgen/cdxgen-plugins-bin` when available.

`--rusi-deps` analyzes the resolved dependency crates too, so a call from the
project into a dependency resolves into dependency evidence instead of staying
external: call-graph edges land on dependency functions and data-flow slices
can cross the project boundary. `--profile research` implies it. The option
needs a rusi whose help documents `--deps`; an older one analyzes the project
alone, exactly as without the option.

Dependency analysis is what makes the dependency package cache pay off. Rusi
caches what it computes per dependency package under its cache directory and
reloads it on the next run, so the second evinse run over the same checkout
re-analyzes only what changed. cdxgen points rusi at
`<cdxgen cache directory>/rusi` by setting `RUSI_CACHE_DIR` in the rusi
process only; a `RUSI_CACHE_DIR` you set yourself wins, so CI can keep the
cache across jobs by pointing it at a directory the job restores (for example
an `actions/cache` step keyed on `Cargo.lock`). `--no-cache`, `CDXGEN_NO_CACHE`
and secure mode disable the cache for the run, and a rusi without
`--no-cache` support gets `--deps` alone and no cache variables. The
compiler backend (`--rusi-backend compiler`) keeps its per-crate outputs in
the same cache directory, with or without `--rusi-deps`.

### Keeping the Kotlin report of kosi

For Kotlin projects, `evinse -l kotlin` and `cdxgen -t kotlin --evidence` run `kosi` and remove its report after reading it. Pass `--semantics-slices-file` with a path other than the default `semantics.slices.json` (for example `./semantics.slices.json` or an absolute path) to keep the report of the full analysis there, with its call graph, data-flow slices and endpoints. A run without the option leaves no file behind.

```shell
cdxgen -t kotlin --evidence --semantics-slices-file "$(pwd)/kotlin-semantics.slices.json" -o bom.json .
```

A file at that path that kosi did not write, such as a golem or rusi report or an atom slice, is left alone, and the report goes beside it as `kotlin-<file name>`; when that name holds another file too, the report is not kept and cdxgen says so. A kosi report an earlier run left at either path is removed when a run starts, so a failed or disabled run leaves none. The golem, rusi and dosai reports are written to the named path whatever it holds, so give each analyzer of a repository its own path.

### Memory-safety findings

Rusi, golem and kosi each analyze the places where their memory-safe language
opts out of it: `unsafe` and trait misuse in Rust, `unsafe.Pointer`, cgo and
the reflect boundary in Go, and the JNI, `sun.misc.Unsafe`, Foreign Function
and Memory API and Kotlin/Native seams in Kotlin. Their findings follow one
shared contract, and evinse projects them onto the BOM the same way under each
tool's prefix.

- `evinse -l go` runs Golem's analyze with the memory-safety inventory when
  `--golem-memory-safety` is set, or when `--memory-safety-sarif` names a
  path, and reads the findings the report carries under
  `memorySafetyFindings`. A Golem whose help does not document
  `--memory-safety` analyzes without the inventory, and the run says so.
  `evinse -l kotlin` collects the findings kosi's analyze reports carry under
  `memorySafetyFindings`.
- `evinse -l rust --rusi-memory-safety` additionally runs rusi's
  memory-safety command, which drives the compiler backend, and reads the
  findings it produces. A rusi without the command, or one whose compiler
  backend cannot run for the toolchain, degrades to the evidence of the
  analyze run alone.
- Findings that name a purl attach to that component; findings in the
  analyzed project's own code anchor on the project component.

Per component carrying findings, the BOM gets
`cdx:<tool>:memorySafety:ruleIds`, `cdx:<tool>:memorySafety:cwes`,
`cdx:<tool>:memorySafety:findingCount` and
`cdx:<tool>:memorySafety:maxConfidence`, plus `evidence.occurrences` for the
finding sites and the sites of their evidence flows, without code snippets.
The metadata component gets the run's total and one count per rule id. The
finding messages never enter the BOM: they stay in the tools' own reports and
in the SARIF document below. See
[Memory-safety findings](CUSTOM_PROPERTIES.md#memory-safety-findings) in
CUSTOM_PROPERTIES.md for the full property list.

`--memory-safety-sarif <path>` writes the run's findings as one combined
SARIF 2.1.0 document beside the enriched BOM, with one run per tool that
produced findings. A relative path resolves against the working directory
the same way `-o` does, so the document never lands inside the scanned
project. Each run lists only the rules that fired, maps critical
and high severities to `error`, medium to `warning` and low to `note`, sets
`partialFingerprints["memorySafetyFinding/v1"]` to the finding's stable
fingerprint, and renders the evidence flow as `codeFlows`. `%SRCROOT%` names
the directory the finding files are relative to. A run whose tools produced
no findings still writes the document, with no runs in it.

```shell
cdxgen -t rust -o bom.json /absolute/path/to/crate
evinse -i bom.json -o bom.evinse.json -l rust --rusi-memory-safety --memory-safety-sarif memory-safety.sarif.json /absolute/path/to/crate
```

For Go, the SARIF path alone turns the inventory on:

```shell
cdxgen -t go -o bom.json /absolute/path/to/go/project
evinse -i bom.json -o bom.evinse.json -l go --memory-safety-sarif memory-safety.sarif.json /absolute/path/to/go/project
```

After enrichment, import the BOM into `cdxi` and use `.unsafehotspots` to
list the components that carry findings. For policy review, run
`cdx-audit --bom bom.evinse.json --direct-bom-audit --categories rusi` (or
`golem`, or `kosi`); the packs report high-confidence findings in runtime
code.

The same flags work on the generation path: `cdxgen --evidence
--memory-safety-sarif <path>` enriches and writes the SARIF document in one
run for the languages it evidences, and the flag stays out of `cdxgen
--help` by design because the evinse form is the primary entry point.

### .NET evidence powered by dosai

For .NET projects, `evinse` uses the bundled `dosai` helper from `@cdxgen/cdxgen-plugins-bin` when available:

- `dosai methods` adds occurrence evidence from package reachability and method-call slices.
- `dosai ApiEndpoints` are converted into CycloneDX `services` for SaaSBOM views.
- `dosai dataflows` adds call-stack evidence when `--with-data-flow` is used.
- `--dosai-dependency-flows` chooses which package methods the `dosai dataflows`
  and `dosai crypto` runs follow. `all` analyses every method of the package
  assemblies; `reachable` only the methods the application's code reaches.
  On the sample in cdxgen/cdxgen#4981, `reachable` took 21 s against 5 min 50 s
  for `all`, but it can miss a flow, such as the one in
  owasp-dep-scan/dosai#158, so no cdxgen profile changes dosai's default.
  `DOSAI_DEPENDENCY_FLOWS` sets the same choice from the environment, and a
  dosai build that predates the flag runs with its own mode after one warning.
- `--profile research` enables both data-flow and crypto analysis for .NET projects.
- dosai schema 5.0.0 (.NET 11 / C# 15) outputs are consumed as-is: the schema
  change over 4.x is additive, so occurrence, call-stack, service, and crypto
  evidence keeps working. Post-quantum algorithms (`ML-DSA`, `ML-KEM`,
  `SLH-DSA`) map to CBOM components with their NIST parameter-set OIDs when
  the call-site context names one (e.g. `MLDsaAlgorithm.MLDsa65`); `X25519`
  maps always. Families without a single OID, such as generic AES key wrap,
  stay out of the BOM rather than carrying a wrong OID. Set `DOSAI_CMD` to
  point at a newer dosai build than the bundled one.
- `--exclude` globs are passed to dosai so excluded directories, such as
  vendored build output, are not analysed. They are read the way the atom
  evidence filter reads them: a relative pattern like `BuildOutput/**` or
  `*.Designer.cs` matches at any depth, an absolute path under the scanned
  directory is anchored to it, and excluding a directory excludes everything
  beneath it. Brace groups, numeric ranges, and comma separated lists are
  expanded. Character classes, extglobs, escapes, negated patterns, and
  patterns with shell metacharacters cannot be expressed in dosai and are
  skipped with a warning. Dosai matches case-sensitively on Linux. A dosai build without `--exclude` support runs
  without the patterns.
- When the input BOM was created with `--deep` in the same run, cdxgen reuses
  the dosai methods slice from `deps.slices.json` as the usages slice instead
  of running dosai a second time. `--evidence` implies `--deep`, so this
  covers `cdxgen --evidence` as well. `--deps-slices-file` takes an absolute
  path as given and resolves a relative one against the scanned directory. An
  existing `deps.slices.json` is reused only when it is newer than the files
  dosai analyses under the scanned directory (the C#, VB, and F# sources, the
  project and MSBuild files, the Razor templates, and `packages.config`, but
  not `bin`, `obj`, `node_modules`, or `.git`). A slice that predates an edit
  holds the occurrences of the sources as they were when it was written, so
  cdxgen regenerates it instead of reusing it, in the BOM leg and again for
  the usages analysis if it stayed stale. The slice is still not checked
  against the current `--exclude` patterns, so one created with different
  patterns or by an older cdxgen release can ignore your current excludes;
  delete the file to force a fresh analysis. Pass `--usages-slices-file` to
  prefer your own slice; it is used as given, whatever its age.
- In secure mode, `cdxgen` never reuses a slices file that already exists
  inside the scanned directory, whether it is the default `deps.slices.json` or
  `semantics.slices.json` or one named with a `--*-slices-file` option. Such a
  file came with the scanned tree, not from this run, so cdxgen warns and
  writes the run's own slices to a new temporary directory instead. A slices
  file outside the scanned directory is reused as before. The standalone
  `evinse` command is not affected, since it exists to reuse the slices an
  earlier `cdxgen` run wrote.
- A `--deep` run that does not run evidence or crypto analysis writes a trimmed
  methods report: dosai is invoked with `--sections` naming the sections cdxgen
  reads, and `Metadata.OmittedSections` in the file names what was left out.
  An evidence run (`--evidence` or `--include-crypto`, including
  `--profile research`) regenerates such a trimmed file in full before evinse
  uses it, so dosai still runs once per scan. evinse never reuses a trimmed
  file on its own: it runs dosai again for the full report. To get the full
  report on disk, run with `--evidence`, or run dosai methods directly without
  `--sections`. `--usages-slices-file` is the user's choice and is used as
  given; the ledger records a degradation when it leaves out a section cdxgen
  reads, and another when the persisted semantics report is partial.
- dosai's package URLs are matched to the BOM by version. When the BOM holds
  a package in several versions (two projects restoring different versions),
  a record whose purl names no version the BOM has is given to the version of
  the project its source file belongs to, and to none when its file is in no
  single project. The same applies to a package `.dll` that several versions
  ship. A library caller of `createBom` that passes no `depsSlicesFile` gets
  the dosai report in a temporary directory of that scan, removed afterwards.
- dosai reports of any size are read. A report larger than one JavaScript
  string can hold (about 512 MB; `dotnet/efcore` produces 1.9 GB) is read in
  bounded runs that keep only what cdxgen uses: the package reachability
  facts, the call-graph nodes and edges they reference, the method calls into
  package assemblies, and the services, endpoints, and AI components. The
  report persisted to `--semantics-slices-file` is then assembled from the
  native dosai files, so it stays complete.

```shell
cdxgen -t dotnet --deep --evidence -o bom.json .
evinse -i bom.json -o bom.evinse.json -l dotnet --profile research .
```

Service endpoints are sanitized before being written to the BOM: URL credentials, query strings, and fragments are removed, and raw authorization policy or role names are summarized as counts rather than copied into properties.

### Swift evidence powered by SourceKitten

For Swift Package Manager projects, `evinse -l swift` (and `cdxgen -t swift --evidence`) uses `sourcekitten`: the bundled helper from `@cdxgen/cdxgen-plugins-bin` on macOS, the build shipped in the cdxgen container images that include Swift, or `SOURCEKITTEN_CMD`. SourceKitten links the Swift runtime of the toolchain that built it, and Linux Swift has no stable ABI, so on Linux outside the images, build it from source with the Swift toolchain you use and set `SOURCEKITTEN_CMD`. SourceKitten is always optional: generating the BOM from `Package.swift` and `Package.resolved` never needs it, and a machine without a full Xcode install only loses the deeper evidence. cdxgen probes the binary before using it and, when it is missing or unusable, prints one message naming the remedy while the evidence is limited to import declarations:

- The project is built once with `swift package clean` and `swift build -c debug --verbose`. Both SwiftPM build engines are supported: llbuild, and Swift Build, the default from Swift 6.4 (Xcode 27). Pass extra build arguments, such as `--build-system native`, with `SWIFT_BUILD_ARGS`.
- Each module's compiler arguments and sources come from llbuild's build description (`.build/<triple>/debug/description.json`) or from the verbose build output (`builtin-SwiftDriver` lines for Swift Build). `.build/workspace-state.json`, and for Swift Build `.build/manifest.pif`, say which package each module belongs to; clang modules are found through their module maps.
- Every non-test source of the root package is indexed with its own module's arguments and source list. The declaring module of each reference is recovered from its USR with `swift demangle`, so an occurrence always points at a line the compiler resolved to a module of that package: `swift-argument-parser` gets the lines using `ArgumentParser`, and members re-exported through another module (`Fluent` re-exports `FluentKit`) are attributed to the package that declares them. Import declarations are recorded as well, which gives C packages such as `swift-cmark` their occurrences and keeps import evidence when part of the build fails.
- SourceKit can only load modules produced by its own compiler version. The toolchain is identified by running `swift -print-target-info` in the project directory, so swiftly's `.swift-version`, `xcrun`, and `SWIFT_CMD` are all honoured; with installs off (`--no-install-deps`, the pre-build lifecycle or secure mode) it and `swift demangle` run from the temp directory instead, and sourcekitten is pointed at it through `XCODE_DEFAULT_TOOLCHAIN_OVERRIDE` on macOS or `LINUX_SOURCEKIT_LIB_PATH` on Linux. A private module cache is used for every run and removed afterwards.
- Packages that only the root package's test targets, or library targets only tests depend on, use are scoped `optional`, together with the packages reachable only through them. With `--required-only`, they are dropped unless the evidence shows the sources use them. Packages whose manifests predate target-based dependency resolution (tools-version 5.2) can declare test frameworks at package level, and stay required.
- A `--semantics-slices-file` is reused only when it is a semantics slice of the same project directory that is not older than the input SBOM, so reports of other analyzers and slices of other projects under the default `semantics.slices.json` name are never mistaken for it. The same rule applies to Scala slices (see below).
- Projects that need `xcodebuild` are not supported. Sources generated by build plugins are type-checked but not reported, and the tests are not indexed.

```shell
cdxgen -t swift --evidence -o bom.json .
# Narrow the BOM to the packages the shipped code needs
cdxgen -t swift --evidence --required-only -o bom.json .
```

### Scala evidence through scalasem

Scala projects carry their dependencies through the JVM BOM path (`-t sbt`, `-t mill`, `-t scala-cli`, `-t scala3`), and the evidence step treats every one of those project types the same as `evinse -l scala`. A `cdxgen --evidence` run that names no project type takes the same path when the directory has an sbt, Mill or scala-cli build. The analyzer is scalasem from `@appthreat/atom-parsetools`; atom is never invoked for Scala evidence. See [SCALA_EVINSE.md](SCALA_EVINSE.md) for the full pipeline.

- Occurrences, crypto assets, services and call stacks come straight from the scalasem report, with source file and line. Components are joined through the dependency classpath the report records, the `internal:Namespaces` properties and the jar namespace map, so the join also works for builds that report no namespaces. Components emitted from sbt, Mill and scala-cli builds name their artifacts the same way: the Scala binary suffix (`_3`, `_2.13`) is stripped and the version it carried is recorded in `cdx:scala:compilerVersion`, which is what vulnerability matching needs.
- A version 1 semantics slice is still read when the files it lists exist in this project: its used types join onto the report evidence instead of replacing it.
- Usages and reachables slices the user passes are read as for any other language, and the routes of a `--openapi-spec-file` merge with the report's into one service each.
- A `--semantics-slices-file` other than the default name is used as given, a relative one from the working directory, and a report is reused only when it is a version 2 report of the same project directory that is not older than the input SBOM.
- A failed or degraded run is never silent: the reason is printed once and recorded as `cdx:scalasem:diagnostic` properties, and `--fail-on-error` claims the exit status when evidence is missing.

## Practical guidance

- Generate the input BOM with `cdxgen` first.
- For Java and Python, deeper evidence quality usually improves when the input BOM was created with `--deep`.
- Reuse slice files in CI to reduce repeat analysis time.
- Import the enriched BOM into [`cdxi`](REPL.md) and use `.occurrences`, `.callstack`, `.services`, `.formulation`, or the Go-specific `.golemsummary`, `.golemhotspots`, and `.golemcoverage` commands for interactive review.
- Service endpoints are percent-encoded for every language, because CycloneDX types `services[].endpoints[]` as an IRI reference, which cannot hold braces, spaces, or `<>`. A route template such as `/users/{id}`, whether it comes from an OpenAPI document, kosi, scalasem, dosai, golem, or a usages slice, is written as `/users/%7Bid%7D`. Service names keep the readable template (`service-users{id}-get`), so match routes by name or decode the endpoint.

## Example workflow

```shell
cdxgen -t python --deep -o bom.json .
evinse -i bom.json -o bom.evinse.json -l python --with-reachables .
cdxi bom.evinse.json
```

## Related docs

- [Advanced Usage](ADVANCED.md)
- [Go Evinse with Golem](GO_EVINSE_GOLEM.md)
- [REPL / cdxi](REPL.md)
- [CLI Usage](CLI.md)
