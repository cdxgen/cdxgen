# CLI Usage

## Overview

In CLI mode, you can invoke cdxgen with Source Code, Container Image, or Binary Artifact as input to generate a Software Bill-of-Materials document. This can be subsequently used for a range of use cases as shown.

## Command map

The package ships multiple CLI entry points. Use this table as the top-level navigation map.

| Command        | Purpose                                                                                                  | Standalone release binary | Dedicated docs                     |
| -------------- | -------------------------------------------------------------------------------------------------------- | ------------------------- | ---------------------------------- |
| `cdxgen`       | Generate CycloneDX and SPDX BOMs from source, images, binaries, git URLs, or purls                       | yes                       | [CLI Usage](CLI.md)                |
| `aibom`        | Generate AI-BOM-oriented inventories from source, Hugging Face references, Modelfiles, or GGUF artifacts | yes                       | [AI_BOM.md](AI_BOM.md)             |
| `hbom`         | Generate a CycloneDX hardware BOM for the current host, with optional protobuf export                    | yes (`hbom`, `hbom-slim`) | [HBOM.md](HBOM.md)                 |
| `cdx-audit`    | Explainable upstream dependency risk prioritization from existing BOMs                                   | yes                       | [CDX_AUDIT.md](CDX_AUDIT.md)       |
| `cdx-convert`  | Convert CycloneDX JSON or protobuf to SPDX 3.0.1 JSON-LD, or to another CycloneDX spec version           | yes                       | [CDX_CONVERT.md](CDX_CONVERT.md)   |
| `cdx-sign`     | Sign a CycloneDX BOM                                                                                     | yes                       | [CDX_SIGN.md](CDX_SIGN.md)         |
| `cdx-validate` | Validate structure, compliance, and signatures                                                           | yes                       | [CDX_VALIDATE.md](CDX_VALIDATE.md) |
| `cdx-verify`   | Verify BOM signatures                                                                                    | yes                       | [CDX_VERIFY.md](CDX_VERIFY.md)     |
| `cbom`         | Generate CBOM-oriented inventories with crypto and evidence defaults                                     | yes                       | [CLI Usage](CLI.md)                |
| `obom`         | Generate live OS/runtime inventories; equivalent default type is `os`                                    | yes                       | [OBOM_LESSONS.md](OBOM_LESSONS.md) |
| `saasbom`      | Generate SaaSBOM-oriented inventories with service-evidence defaults                                     | yes                       | [CLI Usage](CLI.md)                |
| `tracebom`     | Dynamic SBOM via process tracing                                                                         | yes                       | [TRACEBOM.md](TRACEBOM.md)         |
| `evinse`       | Add evidence, call stacks, reachability, and service data                                                | no                        | [EVINSE.md](EVINSE.md)             |
| `cdxi`         | Explore BOMs interactively in the REPL                                                                   | no                        | [REPL.md](REPL.md)                 |

## Aliases and entry-point behavior

Some commands are focused aliases rather than separate implementations.

| Alias                                         | Equivalent behavior                                                                                                                              |
| --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `aibom`                                       | `cdxgen -t ai --include-formulation --bom-audit-categories ai-bom`                                                                               |
| `obom`                                        | `cdxgen -t os`                                                                                                                                   |
| `hbom`                                        | dedicated HBOM command backed by `@cdxgen/cdx-hbom`; includes `hbom diagnostics` and `hbom commands`; equivalent library path: `cdxgen -t hbom`                      |
| `spdxgen`                                     | `cdxgen --format spdx`                                                                                                                           |
| `cbom`                                        | `cdxgen` with `includeCrypto`, `evidence`, `deep`, and CycloneDX `1.7` defaults suited for CBOM generation; rejects `-t os`: use `obom` instead, and rejects `--component-type`: use `cdxgen --include-crypto` when you need component-type filtering; takes `--no-evidence` and `--no-deep` |
| `saasbom`                                     | `cdxgen` with `evidence`, `deep`, and CycloneDX `1.7` defaults suited for service-evidence collection                                            |
| `cdxgen-secure`                               | `cdxgen` in secure mode, with dependency installation always off, under Node.js, Bun and Deno alike                                              |
| `aibom`, `cbom`, `obom`, `saasbom`, `spdxgen` | still accept the regular `cdxgen` flags in addition to their alias behavior                                                                      |

`cbom` is a command, not a value of `-t`. To collect cryptographic assets with `cdxgen`, pass `--include-crypto`; `-t cbom` alone selects no packages and prints a hint.

### Choosing a command for a JavaScript or TypeScript CBOM

`cbom -t js <dir>` is the default. It reads the sources for cryptographic calls and then runs the evidence step, in which atom slices the code for data flows and call stacks. On a large project the evidence step takes most of the time.

`cbom -t js --no-evidence <dir>` skips that step and gives a fast inventory of call sites, certificates, keys and configuration. It has no data-flow or call-stack evidence and leaves out any algorithm that only atom finds. The [CBOM guide](ADVANCED.md#generate-cryptography-bill-of-materials-cbom) covers the other languages.

`--no-install-deps` does not change which of the project's own crypto calls are found, because the source scan reads the project's files and not its installed packages. It does limit what is known about packages: without `node_modules` there is no installed-package evidence, and a project without a lock file lists fewer dependencies.

Each of these commands has an entry file of its own under `bin/`, so it keeps its behavior however it is launched, including through the Windows shims of npm, the shims of pnpm, and Bun. A link named after an alias that points at `bin/cdxgen.js` selects the alias only under runtimes that keep the link's name, which Bun does not.

Installing `@cdxgen/cdxgen` from npm exposes the commands in the command map plus the aliases in this section. The standalone `aibom`, `cbom`, `obom`, and `saasbom` release binaries preserve the same alias behavior. The `cbom`, `obom`, and `saasbom` binaries also include protobuf export support, so `--export-proto --proto-bin-file <file>` works without installing optional npm dependencies separately.

## HBOM command

Use `hbom` when you want a hardware BOM for the current host rather than a software inventory.

- Supported collector targets currently come from `@cdxgen/cdx-hbom` (`darwin/arm64`, `linux/amd64`, `linux/arm64`, `windows/amd64`, and `windows/arm64`). Windows needs `@cdxgen/cdx-hbom` 0.6.0 or later and uses the Windows PowerShell 5.1 that ships with Windows.
- `hbom` dynamically loads the optional hardware collector only when you invoke the command or request `cdxgen -t hbom`.
- Standalone release assets ship as both `hbom-<os>-<arch>` and `hbom-<os>-<arch>-slim`. The standard `hbom` binary bundles `@cdxgen/cdx-hbom` plus the matching `@cdxgen/cdxgen-plugins-bin*` helpers, while `hbom-slim` keeps only `@cdxgen/cdx-hbom`.
- Do not mix `hbom` with software project types in the same run. Generate SBOMs and HBOMs separately.
- `--dry-run` for HBOM still returns a read-only partial BOM when safe local discovery is possible, while blocking collector commands and output writes.
- Use `hbom diagnostics` when you want a fast summary of missing native utilities and permission-sensitive enrichments before deciding whether to install packages or rerun with `--privileged`. On Windows, `--privileged` is only useful from an already-elevated (**Run as administrator**) session; see [Permissions](PERMISSIONS.md#hbom-permissions).

Examples:

```shell
hbom -o hbom.json
hbom -o hbom.json --export-proto --proto-bin-file hbom.cdx
hbom -p
hbom diagnostics
hbom diagnostics --input hbom.json
hbom diagnostics --input hbom.cdx
hbom commands # JSON list of the native commands HBOM can run
hbom --platform linux --arch amd64 --privileged -o linux-hbom.json
hbom --privileged -o hbom.json # Windows: from an elevated prompt, adds TPM, BitLocker and disk reliability data
cdxgen -t hbom -o hbom.json .
```

## Dry-run mode

Use `--dry-run` when you want a read-only review of what cdxgen would attempt.

- cdxgen reads local project files only.
- It blocks child-process execution, filesystem writes, temp-dir creation, repository cloning, protobuf export, signing, and remote submission.
- At the end of the run, cdxgen prints an activity summary table that highlights what completed and what was intentionally blocked.
- `--bom-audit` still runs the in-memory formulation audit in dry-run mode, but the predictive dependency audit only plans targets and skips registry metadata fetches, upstream repository cloning, and child SBOM generation.
- HBOM dry-runs are more granular: the optional `@cdxgen/cdx-hbom` collector records the exact blocked hardware commands and can still return a partial hardware BOM from safe local discovery.

Example:

```shell
cdxgen --dry-run -t js -p .
```

ASAR example:

```shell
cdxgen --dry-run -t asar -o bom.json /absolute/path/to/app.asar
```

In normal mode, `-t asar` adds archive file inventory, SHA-256 hashes, per-file evidence, JavaScript capability summaries, and embedded Node.js package inventory from manifests shipped inside the archive.

## Build introspection

`--introspect` turns on build introspection: cdxgen records structured
build-adequacy events while it runs, grades each scanned ecosystem against a
fidelity tier ladder (`resolved` > `lockfile` > `manifest` > `heuristic` >
`absent`), and reports how much the build environment limited the BOM's
completeness. Introspection measures the environment the user actually has, so
it never installs dependencies and never implies `--bom-audit`.

```shell
cdxgen -t java --introspect -o bom.json .
```

What a run produces:

- A markdown report next to the BOM (`bom.json.introspection.md` by default)
  with the verdict, per-ecosystem scores, ranked remediations, and the exact
  invocation to reproduce the run.
- A JSON report (`bom.json.introspection.json` by default) with the same
  verdict as a versioned document for remediation loops.
- A short console summary naming both report paths. Reports are written before
  the summary prints, so the paths it names exist.
- With `--introspect-annotate` (the default), eight
  `cdx:introspection:*` metadata properties plus document-level annotations
  inside the BOM itself, so a consumer who receives only the BOM still learns
  how much to trust it.

Destinations: pass `--introspect-report <path>` and `--introspect-json <path>`
to choose your own paths. `-` writes the markdown report to stderr. When the
BOM goes to stdout (`-o -`) or no output file is produced, the reports default
to `cdxgen-introspection.md` and `cdxgen-introspection.json` in the working
directory and the summary names where they went.

Without `--introspect` on the command line, `CDXGEN_INTROSPECT=true` is an
equivalent, and `--profile introspect` bundles introspection with annotations,
formulation, and evidence collection. `--no-introspect` keeps introspection off
even under the profile and warns; the profile's other settings still apply.

Under `--dry-run`, the report is produced with every remediation marked
blocked (nothing can be fixed without executing commands) and no file is
written; the markdown report goes to stderr.

### Evidence in the reports

A remediation the ledger ranked carries an `evidence` block, the failed
command, its exit code, the diagnosed cause, and an `outputExcerpt` of at
most the last 2000 characters of the command's combined output, in both
reports and in the markdown's "Failed command output" block, so the entry an
agent is about to act on shows the failure it fixes. Excerpts are redacted
with the same field-aware redactor as every other free-text field: sensitive
assignments and space-separated credential flags (`--password x`,
`-p x`, `--registry-token x`, `PGPASSWORD=x`), echoed `Authorization` and
`Cookie` headers, 32+-character token runs beside a credential name, URL
userinfo and query strings, and the user's home directory path. Set
`CDXGEN_INTROSPECT_NO_OUTPUT=true` to suppress excerpts entirely while
keeping the exit codes and causes.

### Version pins in the reports

cdxgen reads the version pins a project declares through its well-known tool
pin files, `.tool-versions`, `.nvmrc`, `.java-version`, `.python-version`,
`pyproject.toml`, `go.mod`, `rust-toolchain`/`rust-toolchain.toml`,
`package.json`, `global.json`, `.sdkmanrc`, and the Gradle/Maven wrapper
properties, and records what it found in the introspection reports.
Install commands in remediation actions substitute the strongest source that
answers: a version the build itself named in a mismatch report first, then a
pin file, then a `-t` type pin, then any other recorded expectation. Each
resolved action names the source in `versionFrom` with the reason in
`versionSource`; when nothing answers, the command keeps its `{{version}}`
placeholder and the action says so with `versionSourceMissing: true`: the
version is then the user's decision, never an invention.

### CI gate

`--introspect-fail-below <n>` fails the run when the overall introspection
score is below `n` (0-100):

```shell
cdxgen -t java --introspect --introspect-fail-below 70 -o bom.json .
```

The BOM and the reports are always written first, the gate never withholds
output. The exit status is **4**, distinct from the generic failure status 1,
so a CI job can tell "cdxgen failed to generate the SBOM" (exit 1) from "the
SBOM was generated but is not good enough" (exit 4). The two need different
responses: retry or fix the tooling for the first, fix the build environment
and re-generate for the second.

`--fail-on-error` interacts with introspection the same way: the failing
extractor stops immediately and takes no incomplete-result fallback, but on
an introspected run the BOM and both reports are still written and the exit
status is **5**, "an extractor failed", distinct from 1 (no BOM), 4 (a
below-threshold score) and 0. Without `--introspect`, `--fail-on-error` still
exits 1 and writes no BOM. When a deferred failure and a failed gate both
apply, the failure wins the exit status. A failure that leaves no BOM at all (an
image archive that cannot be exported, say) keeps exit 1, because
there is no verdict to read.

Every dependency extractor defers this way: the JVM, JavaScript, Python,
Ruby, PHP, .NET, Go, Rust, Clojure, Swift, CocoaPods and container
collectors, plus deep-mode environment provisioning. BOM _submission_
failures are unchanged and keep their own exit status.

## Agent marketplace allowlist

`--allowed-agent-marketplaces` takes a comma-separated list of approved
marketplace sources, for example
`github:anthropics/claude-plugins-official,npm:@opencode-ai/plugin`. The same
list is read from the `CDXGEN_ALLOWED_AGENT_MARKETPLACES` environment
variable, which is the form to use where the command line is fixed, such as a
CI job or a container image. The values match the reduced marketplace sources
a BOM carries in `cdx:agent:marketplaceSource`, so a source configured in the
harness as `github.com/acme/agents` is written `github:acme/agents`.

The list is trimmed and compared in lower case on both sides, and library,
server and `cdx-audit` callers get the same behavior through the
`allowedAgentMarketplaces` option or the environment variable. A
configuration file in the scanned project cannot set it, because a
repository must not approve its own marketplaces.

With an allowlist configured, the `ai-agent` audit category reports every
artifact that records a `cdx:agent:marketplaceSource` (plugins, extensions
and skills read from a marketplace) when that source is not in the list
(AGT-014). A value with several comma-separated sources is reported when any
of them is not approved. Harness-bundled content and marketplace checkouts
that are not installed (`cdx:agent:installed=false`) are skipped. The rule
does not look at MCP servers directly. Without an allowlist, that rule stays
silent. The option mirrors the
allowlists the harnesses themselves enforce: Claude Code's
`strictKnownMarketplaces` and the `allowed_sources` of a Codex
`requirements.toml`, whose names the BOM carries as `cdx:agent:allowedSources`
for AGT-016. See docs/BOM_AUDIT.md for the rules and
docs/AGENTIC_INVENTORY.md for the origin properties they read.

`--bom-audit-include-bundled` keeps harness-bundled skills and plugins in the
BOM audit. By default the audit skips them in every rule, because what a
harness ships is vendor content and not an install decision. Like the allowlist, this switch can only
come from the command line or the library options, not from a configuration
file in the scanned project. Like the other `--bom-audit-*` options it is
hidden from `--help`.

### Introspection in `cdx-audit`

`cdx-audit --direct-bom-audit --introspect <bom.json>` grades a BOM it did not
generate, including the previous iteration's BOM, which is how a remediation
loop compares progress without re-running generation. Verdicts from audited
BOMs rest on BOM structure alone and carry `ledger.source: "none"` in the JSON
to say so.

For source-based scans, the primary positional input accepted by `cdxgen` can be:

- a local filesystem path such as `.` or `/path/to/repo`
- a git URL such as `https://github.com/org/repo.git`
- a package URL (purl) such as `pkg:npm/lodash@4.17.21`

When given a git URL, cdxgen clones the repository first. A forge tree URL that names a ref and subdirectory (`https://github.com/<owner>/<repo>/tree/<ref>/<subdir>`, GitLab's `/-/tree/<ref>/<subdir>`, Bitbucket's `/src/<ref>/<subdir>`) is cloned at that ref and scanned inside the subdirectory; `--git-branch` keeps priority over the ref in the URL. When given a purl, cdxgen by default downloads the artifact the registry publishes for the purl's exact version, verifies its integrity hash against the one the registry documents, and scans the extracted contents. Pass `--purl-source repo` to keep the previous behavior of resolving the purl to source repository metadata, cloning the resolved source, and performing the normal scan; the scan then keeps the input purl on `metadata.component` and records the resolved repository, ref and package directory in the `cdx:purl:repository`, `cdx:purl:ref` and `cdx:purl:directory` properties. Purl types that are already source references (`github`, `bitbucket`, `generic`) keep the repository behavior in both modes. See the [CBOM section of the README](../README.md#generate-cryptography-bill-of-materials-cbom) for the properties and hashes an artifact scan records, and [ADVANCED.md](./ADVANCED.md) for the purl types each mode supports and where the evidence artefacts of a temporary scan go.

Quick cache-catalog examples:

```bash
# Catalogue the local Cargo cache
cdxgen -t cargo-cache -o cargo-cache-bom.json .
```

```mermaid
flowchart LR
    A[Source Code] --> B([fa:fa-terminal cdxgen])
    A1[Container Image] --> B([fa:fa-terminal cdxgen])
    A2[Binary Artifact] --> B([fa:fa-terminal cdxgen])
    B --> C(fa:fa-file SBOM)---|fa:fa-hashtag Sign| C
    C --> D{Use Cases}
    subgraph BOM Use Cases
      D -->|Break build| E[fa:fa-shield Invoke depscan]
      D -->|Vulnerability Management| F[fa:fa-shield-halved Dependency Track]
      D -->|License Compliance| G[fa:fa-rectangle-list Dependency Track]
    end
```

## Installing

Install the npm package when you want the full multi-command CLI surface.

**npm**:

```shell
npm install -g @cdxgen/cdxgen --omit=optional --ignore-scripts --min-release-age=2
```

**pnpm**:

```shell
pnpm add -g @cdxgen/cdxgen --ignore-scripts --config.minimum-release-age=2880
```

**bun**:

```shell
bun install -g @cdxgen/cdxgen --ignore-scripts
```

You can also invoke any packaged command without a global install:

```shell
corepack pnpm dlx @cdxgen/cdxgen --help
corepack pnpm dlx --package=@cdxgen/cdxgen hbom --help
corepack pnpm dlx --package=@cdxgen/cdxgen cdx-audit --help
corepack pnpm dlx --package=@cdxgen/cdxgen cdx-convert --help
corepack pnpm dlx --package=@cdxgen/cdxgen cdx-validate --help
corepack pnpm dlx --package=@cdxgen/cdxgen cdx-sign --help
corepack pnpm dlx --package=@cdxgen/cdxgen cdx-verify --help
corepack pnpm dlx --package=@cdxgen/cdxgen evinse --help
corepack pnpm dlx --package=@cdxgen/cdxgen cdxi --help
```

If you are a [Homebrew](https://brew.sh/) user, you can also install [cdxgen](https://formulae.brew.sh/formula/cdxgen) via:

```shell
$ brew install cdxgen
```

Deno install is also supported.

```shell
deno install --allow-read --allow-env --allow-run --allow-sys=uid,systemMemoryInfo,gid,homedir --allow-write --allow-net -n cdxgen "npm:@cdxgen/cdxgen/cdxgen"
```

You can also use the cdxgen container image

```bash
docker run --rm -v /tmp:/tmp -v $(pwd):/app:rw -t ghcr.io/cdxgen/cdxgen -r /app -o /app/bom.json
```

### Standalone release binaries

GitHub Releases publish single-file executables for `cdxgen`, `cdxgen-slim`, `cbom`, `obom`, `saasbom`, `hbom`, `hbom-slim`, `cdx-audit`, `cdx-convert`, `cdx-sign`, `cdx-validate`, and `cdx-verify`.

For HBOM, use `hbom-<os>-<arch>` when you want the dedicated hardware collector together with the companion `@cdxgen/cdxgen-plugins-bin*` bundle, or `hbom-<os>-<arch>-slim` when you only need `@cdxgen/cdx-hbom` in the standalone executable.

The focused alias binaries use smaller dependency profiles than full `cdxgen`: `cbom` and `saasbom` include the Atom analysis packages needed for evidence collection, while `obom` includes the target platform plugin bundle pruned to runtime OS helpers. All three also include `@cdxgen/cdx-proto`, which brings in `@bufbuild/protobuf`, for `--export-proto`.

Use the asset name that matches your platform, for example `cdx-audit-linux-amd64`, `cdx-audit-darwin-arm64`, or `cdx-audit-windows-amd64.exe`.

Each binary extracts itself into a cache directory on its first run, and on Linux and macOS extracts its large native plugins as scans need them; see [First run and the extraction cache](README.md#first-run-and-the-extraction-cache) for the cache location and the variables that control it.

#### Linux

```bash
VERSION="v13.0.0"
ASSET="cdx-audit-linux-amd64"
BASE_URL="https://github.com/cdxgen/cdxgen/releases/download/${VERSION}"

curl -fsSLO "${BASE_URL}/${ASSET}"
curl -fsSLO "${BASE_URL}/${ASSET}.sha256"
sha256sum -c "${ASSET}.sha256"
chmod +x "${ASSET}"
./"${ASSET}" --help
```

#### macOS

```bash
VERSION="v13.0.0"
ASSET="cdx-audit-darwin-arm64"
BASE_URL="https://github.com/cdxgen/cdxgen/releases/download/${VERSION}"

curl -fsSLO "${BASE_URL}/${ASSET}"
curl -fsSLO "${BASE_URL}/${ASSET}.sha256"
shasum -a 256 -c "${ASSET}.sha256"
chmod +x "${ASSET}"
./"${ASSET}" --help
```

#### Windows (PowerShell)

```powershell
$Version = "v13.0.0"
$Asset = "cdx-audit-windows-amd64.exe"
$BaseUrl = "https://github.com/cdxgen/cdxgen/releases/download/$Version"

Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $Asset
Invoke-WebRequest -Uri "$BaseUrl/$Asset.sha256" -OutFile "$Asset.sha256"
$Expected = (Get-Content "$Asset.sha256" | Select-Object -First 1).Trim().Split()[0]
$Actual = (Get-FileHash $Asset -Algorithm SHA256).Hash.ToLowerInvariant()
if ($Actual -ne $Expected.ToLowerInvariant()) {
  throw "SHA256 mismatch for $Asset"
}
.\$Asset --help
```

#### GitHub Actions with the GitHub CLI

```yaml
permissions:
  contents: read

steps:
  - name: Download cdx-audit standalone binary
    env:
      GH_TOKEN: ${{ github.token }}
    run: |
      gh release download v13.0.0 \
        --repo cdxgen/cdxgen \
        --pattern 'cdx-audit-linux-amd64' \
        --pattern 'cdx-audit-linux-amd64.sha256'
      sha256sum -c cdx-audit-linux-amd64.sha256
      chmod +x cdx-audit-linux-amd64
      ./cdx-audit-linux-amd64 --help
```

To use the deno version, use `ghcr.io/cdxgen/cdxgen-deno` as the image name.

```bash
docker run --rm -v /tmp:/tmp -v $(pwd):/app:rw -t ghcr.io/cdxgen/cdxgen-deno -r /app -o /app/bom.json
```

In deno applications, cdxgen could be directly imported without any conversion.

```ts
import { createBom, submitBom } from "npm:@cdxgen/cdxgen";
```

## Getting Help

`cdxgen --help` prints the common options with examples. The rest are listed by
topic:

```shell
cdxgen --help audit      # one topic
cdxgen --help all        # every option
cdxgen --help license    # options that mention a word
```

`evinse`, `hbom`, `tracebom` and the `cdx-` commands answer `--help` the same
way. `aibom`, `cbom`, `obom` and `saasbom` show only the options that fit them.
`cdxgen completion` prints a shell completion script that offers options and
project types.

A mistyped option or project type, and a path the command has no use for, end
the run with status 1 before anything is scanned. All boolean options accept a
`--no-` prefix.

The tables below are generated from the same definitions as `--help`, by
`node contrib/gen-cli-docs.mjs`.

<!-- BEGIN generated option tables -->

#### cdxgen: Input and output (`--help output`)

| Option | Description |
| ------ | ----------- |
| `-o, --output <value>` | Output file. Default bom.json. Use -o - to write the BOM to stdout. |
| `--evinse-output <value>` | Create bom with evidence as a separate file. Default bom.json |
| `-p, --print` | Print the SBOM as a table with tree. |
| `--required-only` | Include only the packages with required scope on the SBOM. Would set compositions.aggregate to incomplete unless --no-auto-compositions is passed. |
| `--validate` | Validate the generated SBOM using json schema. Defaults to true. Pass --no-validate to disable. |
| `--spec-version <number>` | CycloneDX Specification version to use. Defaults to 1.7. Accepted generation targets: 1.6, 1.7, 2.0. (1.4 and 1.5 are rejected as generation targets; downgrade the serialized output if a legacy document is required.) |
| `--filter <value>` | Filter components containing this word in purl or component.properties.value. Multiple values allowed. |
| `--only <value>` | Include components only containing this word in purl. Useful to generate BOM with first party components alone. Multiple values allowed. |
| `--author <value>` | The person(s) who created the BOM. Set this value if you're intending the modify the BOM and claim authorship. Default: OWASP Foundation. |
| `--lifecycle <value>` | Product lifecycle for the generated BOM. Choices: pre-build, build, post-build. |
| `--include-release-notes` | Attach CycloneDX releaseNotes to the cdxgen tool component in metadata. |
| `--release-notes-current-tag <value>` | Current git tag used to build CycloneDX releaseNotes for cdxgen metadata. |
| `--release-notes-previous-tag <value>` | Previous git tag used to build CycloneDX releaseNotes for cdxgen metadata. |
| `--export-proto` | Serialize and export BOM as protobuf binary. |
| `--format <value>` | Export format(s). Supports cyclonedx, spdx, repeated --format flags, or a comma-separated list such as cyclonedx,spdx. |
| `--proto-bin-file <value>` | Path for the serialized protobuf binary. Default: bom.cdx. |
| `--include-formulation` | Generate formulation section with git metadata, build tools and build inputs. On by default when CI=true, for BOM audits, the research and introspect profiles, OS project types and the cbom command; --no-include-formulation turns it off. |
| `--license-ref` | Synthesize custom LicenseRef IDs for unresolved licenses. |
| `--metadata-property <value>` | Custom property to add to the BOM metadata, as name=value. Repeat the flag for several properties. Combined with the properties of the CDXGEN_METADATA_PROPERTIES environment variable and of a config file. |
| `--json-pretty` | Pretty-print the generated BOM json. |
| `--min-confidence <number>` | Minimum confidence needed for the identity of a component from 0 - 1, where 1 is 100% confidence. |
| `--technique <value>` | Analysis technique to use Choices: auto, source-code-analysis, binary-analysis, manifest-analysis, hash-comparison, instrumentation, filename. |
| `--component-type <value>` | CycloneDX component type(s) to include. Choices are validated against --spec-version. Choices: application, framework, library, container, platform, operating-system, device, device-driver, firmware, file, machine-learning-model, data, cryptographic-asset. |
| `--tlp-classification <value>` | Traffic Light Protocol (TLP) classification recorded under metadata.distributionConstraints.tlp (CycloneDX 1.7+). One of: CLEAR, GREEN, AMBER, AMBER_AND_STRICT, RED. See https://www.first.org/tlp/ for guidance. Choices: CLEAR, GREEN, AMBER, AMBER_AND_STRICT, RED. |
| `--auto-compositions` | Automatically set compositions when the BOM was filtered. Defaults to true |

#### cdxgen: What to scan (`--help scan`)

| Option | Description |
| ------ | ----------- |
| `-t, --type <value>` | Project type. Please refer to https://cdxgen.github.io/cdxgen/#/PROJECT_TYPES for supported languages/platforms. |
| `--exclude-type <value>` | Project types to exclude. Please refer to https://cdxgen.github.io/cdxgen/#/PROJECT_TYPES for supported languages/platforms. |
| `-r, --recurse` | Recurse mode suitable for mono-repos. Defaults to true. Pass --no-recurse to disable. |
| `-c, --resolve-class` | Resolve class names for packages. jars only for now. |
| `--deep` | Perform deep searches for components. Useful while scanning C/C++ apps, live OS and oci images. |
| `--git-branch <value>` | Git branch to clone when the source is a git URL or purl |
| `--purl-source <value>` | How a purl source is scanned: artifact downloads, verifies and extracts the release the registry publishes for the purl's version (default); repo clones the repository the registry points at Choices: artifact, repo. |
| `--fail-on-error` | Fail if any dependency extractor fails. |
| `--dry-run` | Read-only mode. cdxgen only performs file reads and reports blocked writes, command execution, temp creation, network access, and submissions. |
| `--profile <value>` | BOM profile to use for generation. Default generic. Choices: appsec, research, operational, threat-modeling, license-compliance, generic, machine-learning, ml, deep-learning, ml-deep, ml-tiny, introspect. |
| `--include-regex <value>` | glob pattern to include. This overrides the default pattern used during auto-detection. |
| `--exclude, --exclude-regex <value>` | Additional glob pattern(s) to ignore |
| `--no-ignore` | Disable default ignore lists during scanning. |
| `--caxa-app-dir <value>` | Directory of the app a caxa binary extracts. With -t caxa, also records the native tools, the vendored PHP, Ruby and Java packages, and the npm integrity hashes found there. |
| `--firmware-max-bytes <number>` | Largest firmware image to open, in bytes. Larger images in a directory are named in the BOM and not opened. Defaults to 4 GiB. |
| `--firmware-max-depth <number>` | How many levels of nested parts are opened in a firmware image. Defaults to the limit of romi, which is 64. |
| `--include <value>` | An older name of --include-regex. |

#### cdxgen: Build tools (`--help build-tools`)

| Option | Description |
| ------ | ----------- |
| `--cmake-cache <value>` | Path to the CMakeCache.txt of a configured C/C++ build. Overrides the lookup in the build directories of the CMake presets, build*/, out/, builddir/ and cmake-build-*/. |
| `--compile-commands <value>` | Path to the compile_commands.json of a C/C++ build, or a directory holding one. atom then parses each file with its build's include paths, macros and language. Overrides the lookup in the project root and its build directories (those of the CMake presets, build*/, out/, builddir/, cmake-build-*/), which is skipped in secure mode. |
| `--install-deps` | Install dependencies automatically for some projects. Defaults to true but disabled for containers, oci and AI scans (the types ai, mcp and ai-skill, alone or combined), where it is opt-in. Use --no-install-deps to disable this feature. |
| `--package-extensions` | Apply npm packageExtensions manifest repairs on --deep scans. Defaults to true, matching npm. Pass --no-package-extensions to produce a BOM that reflects manifests as published. |
| `--feature-flags <value>` | Experimental feature flags to enable. Advanced users only. Choices: safe-pip-install, suggest-build-tools, ruby-docker-install, resolve-gradle-distribution, gradle-prefer-lockfile, gradle-verification-fallback, jvm-tool-setup, go-mod-only, bundler-metadata, image-rust-crates. |

#### cdxgen: Evidence and analysis (`--help analysis`)

| Option | Description |
| ------ | ----------- |
| `--no-babel` | Do not use babel to perform usage analysis for JavaScript/TypeScript projects. |
| `--bundled-components` | List the Go modules, NuGet packages, crates and Java archives that installed npm packages carry in compiled programs and archives. The programs are read only with -t binary, by blint. Defaults to true. Pass --no-bundled-components to disable. |
| `--evidence` | Generate SBOM with evidence for supported languages. The cbom and saasbom commands turn this on; --no-evidence turns it off for cbom and for --include-crypto. |
| `--scalasem` | Run the Scala semantic analyzer for the evidence of Scala projects. Use --no-scalasem to skip it. Default: true. |
| `--scalasem-command <value>` | Use a specific scalasem script for the Scala evidence. Defaults to SCALASEM_CMD. |
| `--scalasem-include-tests` | Include test sources in the Scala evidence, tagged with their usage scope. |
| `--deps-slices-file <value>` | Path for the parsedeps slice file created by atom. Default: deps.slices.json. |
| `--usages-slices-file <value>` | Path for the usages slices file created by atom. |
| `--callsites-slices-file <value>` | Path for the callsites slices file created by atom. |
| `--data-flow-slices-file <value>` | Path for the data-flow slices file created by atom. |
| `--reachables-slices-file <value>` | Path for the reachables slices file created by atom. |
| `--semantics-slices-file <value>` | Path for the semantics slices file. Default: semantics.slices.json. |
| `--openapi-spec-file <value>` | Path for the openapi specification file (SaaSBOM). |
| `--memory-safety-sarif <value>` | With --evidence, write the memory-safety findings of the run as one combined SARIF 2.1.0 document to this path. |
| `--introspect` | Reflect on how the build environment limited BOM completeness and write an introspection report. Enabled by --profile introspect or CDXGEN_INTROSPECT=true. Pass --no-introspect to keep it off. |
| `--introspect-report <value>` | Path for the markdown introspection report. Defaults to &lt;output>.introspection.md; '-' writes the report to stderr. |
| `--introspect-json <value>` | Path for the JSON introspection report consumed by remediation loops. Defaults to &lt;output>.introspection.json. |
| `--introspect-fail-below <number>` | CI gate: exit with status 4 after the BOM is written when the overall introspection score is below this 0-100 threshold. Absent means the gate never fails. |
| `--introspect-annotate` | Carry the introspection verdict inside the BOM as metadata properties and annotations. Enabled with --introspect; pass --no-introspect-annotate to keep the BOM untouched. Default: true. |
| `--include-crypto` | Include crypto libraries as components. |
| `--dosai-dependency-flows <value>` | Which package methods the dosai data-flow and crypto analysis of .NET projects follows: all analyses every method of the package assemblies, reachable only the methods the application's code reaches, which is much faster but can miss a flow. Defaults to the DOSAI_DEPENDENCY_FLOWS environment variable, and to dosai's own default when neither is set. Choices: all, reachable. |
| `--include-crypto-node-modules` | Scan the JavaScript library internals under node_modules in the crypto source analysis, attributing what it finds to the package that owns it. Off by default: the source crypto scan reads the project's own files. (Env: CDXGEN_INCLUDE_CRYPTO_NODE_MODULES) |
| `--experimental-mcp-pinning` | Experimental: record an explicit pinning state (cdx:mcp:pinning) and composition (cdx:mcp:composition) for MCP server components. Off by default; the emitted property names are subject to change until the CycloneDX agent-BOM proposal is ratified. |
| `--with-data-flow` | Enable inter-procedural data-flow slicing. |
| `--with-reachables` | Enable auto-tagged reachable slicing. Requires SBOM generated with --deep mode. |
| `--with-deep-jar-collector` | Enable collection of all jars from maven cache directory. Useful to improve the recall for callstack evidence. |
| `--skip-maven-collector` | Skip collecting jars from maven and gradle caches. Can speedup re-runs if the data was cached previously. |
| `--annotate` | Include contents of atom slices as annotations |
| `--force` | Force creation of the database |
| `--golem-command <value>` | Use a specific golem binary for Go Evinse analysis. |
| `--golem-callgraph <value>` | Golem call graph mode for Go Evinse analysis. |
| `--golem-dataflow <value>` | Golem data-flow mode for Go Evinse analysis. Defaults to all with --with-data-flow, research profile, or --deep, and none otherwise. |
| `--golem-dataflow-callgraph <value>` | Golem call graph mode used only for data-flow dynamic summary replay. |
| `--golem-dataflow-patterns <value>` | Custom Golem data-flow pattern JSON file. |
| `--golem-dataflow-pattern-packs <value>` | Comma-separated Golem data-flow pattern packs: all, base, http, frameworks, data, filesystem, process, crypto, native, config, cloud. |
| `--golem-dataflow-max-slices <number>` | Maximum Golem data-flow slices to emit. |
| `--golem-dataflow-workers <number>` | Golem data-flow worker count. Defaults to a capped CPU count for predictable performance. |
| `--golem-dataflow-large-repo-functions <number>` | Function count at which Golem large-repo data-flow safeguards apply. |
| `--golem-dataflow-max-function-instructions <number>` | Skip Golem per-function data-flow materialization above this SSA instruction count in large repos. |
| `--golem-dataflow-max-trace-nodes <number>` | Maximum ordered Golem data-flow node IDs retained per trace. |
| `--golem-dataflow-max-trace-edges <number>` | Maximum ordered Golem data-flow edge IDs retained per trace. |
| `--golem-dataflow-skip-generated` | Skip generated files during Golem data-flow analysis. |
| `--golem-dataflow-skip-tests` | Skip test/example/benchmark files during Golem data-flow analysis. |
| `--golem-max-procs <number>` | Maximum Go scheduler threads for Golem. Defaults to a capped CPU count when data-flow is enabled. |
| `--golem-memory-limit <value>` | Optional Golem Go soft memory limit such as 4GiB or 800MiB. |
| `--golem-progress` | Emit coarse Golem progress logs to stderr during analysis. |
| `--golem-patterns <value>` | Comma-separated go/packages patterns for golem, and for the Go components of the BOM when --golem-overlay, --golem-mod, --golem-tags or --golem-goexperiment is given. |
| `--golem-tags <value>` | Comma-separated Go build tags for golem and for the Go components of the BOM. |
| `--golem-overlay <value>` | JSON file that the project is built with as go build -overlay, relative to the working directory. The Go components of the BOM and the golem analysis are then those of that build. |
| `--golem-mod <value>` | Module mode that the project is built with as go build -mod. The Go components of the BOM and the golem analysis are then those of that build. Choices: vendor, readonly, mod. |
| `--golem-goexperiment <value>` | GOEXPERIMENT value that the project is built with, such as jsonv2. The Go components of the BOM and the golem analysis are then those of that build. |
| `--golem-tests` | Include Go test variants in golem analysis. |
| `--golem-include-stdlib` | Include the Go standard library in golem analysis. On by default; --no-golem-include-stdlib leaves it out, for a smaller report. |
| `--golem-cgo` | Let golem load Go packages with cgo enabled, which runs the host C compiler with flags taken from the analysed code. Off by default; a Go toolchain older than go1.26.11 or go1.27.4 turns #cgo directives into commands run on the scanning host. |
| `--golem-memory-safety` | Run golem's memory-safety inventory for Go projects, whose findings follow the shared rusi/golem/kosi contract. Needs a golem whose analyze help documents --memory-safety; an older one analyzes without the inventory. Implied by --memory-safety-sarif. |
| `--rusi-command <value>` | Use a specific rusi binary for Rust Evinse analysis. |
| `--rusi-mode <value>` | Rusi analysis mode. |
| `--rusi-backend <value>` | Rusi analysis backend. |
| `--rusi-toolchain <value>` | Rust toolchain for the Rusi compiler backend (e.g., auto, nightly, stable). |
| `--rusi-callgraph <value>` | Rusi call graph mode. |
| `--rusi-dataflow <value>` | Rusi data-flow mode. Defaults to security with --with-data-flow, research profile, or --deep, and none otherwise. |
| `--rusi-patterns <value>` | Custom Rusi data-flow pattern JSON file. |
| `--rusi-deps` | Analyze the resolved dependency crates too, so a call into a dependency resolves into dependency evidence and reuse of the dependency analysis between runs pays off. Implied by --profile research; needs a rusi that documents --deps. The dependency package cache lives under the cdxgen cache directory unless RUSI_CACHE_DIR is set, and is disabled by --no-cache and in secure mode. |
| `--rusi-memory-safety` | Run rusi's memory-safety analysis for Rust projects, whose findings follow the shared rusi/golem/kosi contract. Needs a rusi that documents the memory-safety command; the compiler backend it drives makes the pass slower than the analyze run. |

#### cdxgen: Audit and compliance (`--help audit`)

| Option | Description |
| ------ | ----------- |
| `--license-policy <value>` | Path to a license compliance policy YAML file. |
| `--standard <value>` | The list of standards which may consist of regulations, industry or organizational-specific standards, maturity models, best practices, or any other requirements which can be evaluated against or attested to. Choices: asvs-5.0, asvs-4.0.3, bsimm-v13, masvs-2.0.0, nist_ssdf-1.1, pcissc-secure-slc-1.1, scvs-1.0.0, ssaf-DRAFT-2023-11. |
| `--env-audit` | Display a pre-generation environment and configuration security assessment |
| `--bom-audit` | Perform post-generation security audit of BOM data |
| `--bom-audit-rules-dir <value>` | Directory containing additional YAML audit rules (merged with built-in) |
| `--bom-audit-categories <value>` | Comma-separated list of rule categories to enable (default: all) |
| `--bom-audit-min-severity <value>` | Minimum severity to report: low, medium, or high (default: low) Choices: low, medium, high. |
| `--bom-audit-policy <value>` | Post-quantum rule profile for the cbom-pqc category: nist-ir-8547 (default), which follows the NIST Cryptographic Algorithm Transitions page that supersedes the IR 8547 dates, or cnsa-2.0 Choices: nist-ir-8547, cnsa-2.0. |
| `--bom-audit-fail-severity <value>` | Severity threshold for secure mode failure (default: high) Choices: high, medium, low. |
| `--bom-audit-scope <value>` | Predictive audit target scope. Use 'required' to scan only dependencies with scope=required (missing scope is treated as required). Choices: all, required. Default: all. |
| `--bom-audit-max-targets <number>` | Optional upper bound for predictive audit targets. By default cdxgen scans required dependencies first and expands to at least 50 targets. |
| `--allowed-agent-marketplaces <value>` | Comma-separated list of approved agent marketplace sources (github:owner/repo, npm:name). Mirrors the strictKnownMarketplaces and Codex allowed_sources policies. Also read from CDXGEN_ALLOWED_AGENT_MARKETPLACES. |
| `--bom-audit-include-bundled` | Keep harness-bundled skills and plugins in the BOM audit. By default the audit skips content the harness itself ships. |
| `--bom-audit-include-trusted` | Include packages already marked with trusted publishing metadata in predictive BOM audit target selection. |
| `--bom-audit-only-trusted` | Restrict predictive BOM audit target selection to packages marked with trusted publishing metadata. |

#### cdxgen: Signing (`--help signing`)

| Option | Description |
| ------ | ----------- |
| `--generate-key-and-sign` | Generate a public/private key pair for SBOM_SIGN_ALGORITHM and then sign the generated SBOM: with the JSON Signature Format (JSF, RS512 by default) at 1.x, or the JSON Signature Scheme (JSS, ITU-T X.590; Ed25519 by default) at --spec-version 2.0. |

#### cdxgen: Dependency-Track (`--help dependency-track`)

| Option | Description |
| ------ | ----------- |
| `--server-url <value>` | Dependency track url. Eg: https://deptrack.cyclonedx.io |
| `--skip-dt-tls-check` | Skip TLS certificate check when calling Dependency-Track. |
| `--api-key <value>` | Dependency track api key |
| `--project-group <value>` | Dependency track project group |
| `--project-name <value>` | Dependency track project name. Default use the directory name |
| `--project-version <value>` | Dependency track project version |
| `--project-tag <value>` | Dependency track project tag. Multiple values allowed. |
| `--project-id <value>` | Dependency track project id. Either provide the id or the project name and version together |
| `--parent-project-id <value>` | Dependency track parent project id |
| `--parent-project-name <value>` | Dependency track parent project name |
| `--parent-project-version <value>` | Dependency track parent project version |
| `--auto-create` | Dependency track autoCreate value for BOM uploads |
| `--is-latest` | Dependency track isLatest value for BOM uploads |

#### cdxgen: Transparency Exchange (TEA) (`--help tea`)

| Option | Description |
| ------ | ----------- |
| `--tea-fetch <value>` | Fetch upstream SBOMs for a Transparency Exchange Identifier (TEI, e.g. urn:tei:uuid:products.example.com:&lt;uuid>) and merge them into the generated BOM. |
| `--tea-publish <value>` | Publish the generated BOM as a TEA Artifact in a Collection at the given TEA server URL (draft publisher API). |
| `--tea-leaf-identifier <value>` | UUID of the TEA leaf/release that the published Collection belongs to (required with --tea-publish). |
| `--tea-collection-name <value>` | Artifact name used with --tea-publish. Defaults to '&lt;project> sbom'. |
| `--tea-reason <value>` | Collection update reason with --tea-publish: INITIAL_RELEASE, ARTIFACT_UPDATED, ARTIFACT_ADDED, ARTIFACT_REMOVED, or VEX_UPDATED. Choices: INITIAL_RELEASE, VEX_UPDATED, ARTIFACT_UPDATED, ARTIFACT_REMOVED, ARTIFACT_ADDED. Default: INITIAL_RELEASE. |
| `--tea-author-name <value>` | Author name recorded in the published TEA Collection. |
| `--tea-author-email <value>` | Author email recorded in the published TEA Collection. |
| `--tea-artifact-url <value>` | Publicly reachable URL where the published BOM artifact can be downloaded. Defaults to the local output path, which a TEA server will usually not be able to fetch, so supply this whenever the BOM is hosted somewhere. |
| `--tea-token <value>` | Bearer token for TEA authentication. Sent only as an Authorization header and never logged. May also be supplied via the TEA_TOKEN environment variable. |

#### cdxgen: Internal package names (`--help internal-packages`)

| Option | Description |
| ------ | ----------- |
| `--internal-package-prefix <value>` | Package names that are internal, such as @acme/, pkg:maven/com.acme or acme-*. Internal names are sent only to --internal-registry hosts. Repeat the flag for several patterns. |
| `--internal-package-prefix-file <value>` | File with one internal package pattern per line. |
| `--internal-registry <value>` | URL or host of a registry, mirror or forge that may receive internal package names. Repeat the flag for several. |
| `--internal-package-policy <value>` | How much a run gives up to keep internal names in: metadata-only, safe (default) or strict. |
| `--internal-package-detect` | Treat names that the configuration routes only to another registry as internal. Pass --no-internal-package-detect to turn this off. Default: true. |
| `--internal-registry-only` | Run package tools in a sandbox that reaches only --internal-registry hosts and loopback. A tool that cannot be confined is skipped. |
| `--egress-report <value>` | Write a report of the hosts contacted and the requests withheld to this file. |

#### cdxgen: Hardware inventory (`--help hardware`)

| Option | Description |
| ------ | ----------- |
| `--include-runtime` | For HBOM runs, also collect OBOM runtime inventory and emit a merged host view with strict hardware/runtime topology links. |
| `--platform <value>` | Platform of the image to scan with -t oci or docker, or the platform HBOM collection targets with -t hbom. |
| `--arch <value>` | Override the architecture for -t hbom. |
| `--sensitive` | For -t hbom, include raw identifiers instead of redacted defaults. |
| `--privileged` | For -t hbom, enable privileged enrichment: sudo retries on Linux, the elevated-only batch on Windows. |
| `--plist-enrichment` | For -t hbom, enable plist-based enrichment (macOS only). |
| `--command-enrichment` | For -t hbom, run optional command-based enrichment. Pass --no-command-enrichment to disable it. |
| `--strict` | For -t hbom, fail instead of returning partial results when enrichment fails. |
| `--firmware-image-boms <value>` | For -t hbom, BOM of a firmware image, written by cdxgen -t firmware, to link to the firmware of this host by ESRT GUID. Repeat the flag for several files. |
| `--allow-partial` | For -t hbom, return partial results when enrichment fails. |
| `--timeout <number>` | For -t hbom, per-command timeout in milliseconds. |

#### cdxgen: Dynamic tracing (`--help tracing`)

| Option | Description |
| ------ | ----------- |
| `--trace-cmd <value>` | Command to run and trace. See tracebom. |
| `--trace-working-dir <value>` | Working directory of the traced command. See tracebom. |
| `--trace-period <number>` | Stop tracing after this many seconds. See tracebom. |
| `--trace-timeout-ms <number>` | Trace timeout in milliseconds. See tracebom. |
| `--trace-max-processes <number>` | Maximum processes in the sandbox. See tracebom. |
| `--trace-crypto` | Trace cryptographic libraries. See tracebom. |
| `--trace-crypto-probe-mode <value>` | tls-only or operations. See tracebom. |
| `--trace-exec` | Log every child process. See tracebom. |
| `--trace-dry-run` | Deny every write and network connection. See tracebom. |
| `--trace-strict` | Treat sandbox setup warnings as errors. See tracebom. |
| `--trace-disable-network` | Disable network in the sandbox. See tracebom. |
| `--trace-enable-diff` | Track filesystem changes. See tracebom. |
| `--trace-block-fork` | Prevent the command from forking. See tracebom. |
| `--trace-block-interpreters` | Block exempted interpreters. See tracebom. |
| `--trace-deny-persistence-writes` | Deny writes to persistence locations. See tracebom. |
| `--trace-private-tmp` | Use private temporary directories. See tracebom. |
| `--trace-protect-home <value>` | Isolate the home directory. See tracebom. |
| `--trace-proxy-egress` | Route traffic through the egress proxy. See tracebom. |
| `--trace-allow-loopback` | Allow loopback connections. See tracebom. |
| `--trace-allow-hidden` | Allow hidden files. See tracebom. |
| `--trace-policy <value>` | Named safer-exec ecosystem policy. See tracebom. |
| `--trace-policy-file <value>` | safer-exec JSON policy file. See tracebom. |

#### cdxgen: Server mode (`--help server`)

| Option | Description |
| ------ | ----------- |
| `--server` | Run cdxgen as a server |
| `--server-host <value>` | Listen address Default: 127.0.0.1. |
| `--server-port <number>` | Listen port Default: 9090. |

#### cdxgen: General (`--help general`)

| Option | Description |
| ------ | ----------- |
| `--activity-report <value>` | Render the activity report as JSON or JSON Lines. Choices: json, jsonl. |
| `--no-banner` | Do not show the donation banner. Set this attribute if you are an active sponsor for OWASP CycloneDX. |
| `--tui` | Launch the terminal user interface (cdxui) |
| `-h, --help` | Show help |
| `--verbose` | Show more detail. Give it twice for debug output. (Env: CDXGEN_LOG_LEVEL, CDXGEN_DEBUG_MODE) |
| `-q, --quiet` | Show errors only, apart from a requested result. (Env: CDXGEN_LOG_LEVEL=silent) |
| `--progress` | Live progress region. Pass --no-progress to force static output. (Env: CDXGEN_NO_PROGRESS) Default: true. |
| `--plain` | One line per event and nothing redrawn, for screen readers and logs. (Env: CDXGEN_PLAIN) |
| `--color <value>` | When to colorize output. auto detects the terminal. (Env: CDXGEN_COLOR, NO_COLOR, FORCE_COLOR) Choices: auto, always, never. Default: auto. |
| `--log-format <value>` | Diagnostic log format. json emits NDJSON records to stderr and disables the live region. (Env: CDXGEN_LOG_FORMAT) Choices: text, json. Default: text. |
| `--rust` | Use Rust-native (cdxrs) acceleration where available. Pass --no-rust to force the JS path. Default: true. |
| `--cache` | Use the on-disk metadata cache for registry lookups. Pass --no-cache to bypass it for this run; answers are still remembered within the run. Default: true. |
| `--cache-ttl <number>` | Override the metadata cache TTL in seconds. 0 means never expire. Default: 86400 (24h). |

#### evinse: Input and output (`--help output`)

| Option | Description |
| ------ | ----------- |
| `-i, --input <value>` | Input SBOM file. Default bom.json |
| `-o, --output <value>` | Output file. Default bom.evinse.json |
| `-p, --print` | Print the evidences as table |

#### evinse: Evidence and analysis (`--help analysis`)

| Option | Description |
| ------ | ----------- |
| `-l, --language <value>` | Application language Choices: java, jar, kotlin, kt, js, ts, javascript, nodejs, py, python, android, go, golang, rust, rs, rust-lang, csharp, cs, c, cpp, dotnet, php, swift, ios, ruby, scala, vb, vbnet, visualbasic, f#, fs, fsharp. Default: java. |
| `--profile <value>` | Evidence profile. The research profile enables data-flow and crypto analysis where supported. Choices: generic, research. Default: generic. |
| `--deep` | Enable deeper evidence collection. For Go, this enables Golem data-flow with performance safeguards so crypto flows can be captured. |
| `--compile-commands <value>` | Path to the compile_commands.json of a C/C++ build, or a directory holding one, for atom to parse each file as its build does. Overrides the lookup in the project root and its build directories (those of the CMake presets, build*/, out/, builddir/, cmake-build-*/), which is skipped in secure mode. |
| `--golem-command <value>` | Use a specific golem binary for Go Evinse analysis. |
| `--golem-callgraph <value>` | Golem call graph mode for Go Evinse analysis. Choices: none, static, cha, rta, vta. Default: static. |
| `--golem-dataflow <value>` | Golem data-flow mode for Go Evinse analysis. Defaults to all with --with-data-flow, research profile, or --deep, and none otherwise. Choices: none, security, crypto, all. |
| `--golem-dataflow-callgraph <value>` | Golem call graph mode used only for data-flow dynamic summary replay. Choices: none, static, cha, rta, vta. Default: static. |
| `--golem-dataflow-patterns <value>` | Custom Golem data-flow pattern JSON file. |
| `--golem-dataflow-pattern-packs <value>` | Comma-separated Golem data-flow pattern packs: all, base, http, frameworks, data, filesystem, process, crypto, native, config, cloud. |
| `--golem-dataflow-max-slices <number>` | Maximum Golem data-flow slices to emit. |
| `--golem-dataflow-workers <number>` | Golem data-flow worker count. Defaults to a capped CPU count for predictable performance. |
| `--golem-dataflow-large-repo-functions <number>` | Function count at which Golem large-repo data-flow safeguards apply. |
| `--golem-dataflow-max-function-instructions <number>` | Skip Golem per-function data-flow materialization above this SSA instruction count in large repos. |
| `--golem-dataflow-max-trace-nodes <number>` | Maximum ordered Golem data-flow node IDs retained per trace. |
| `--golem-dataflow-max-trace-edges <number>` | Maximum ordered Golem data-flow edge IDs retained per trace. |
| `--golem-dataflow-skip-generated` | Skip generated files during Golem data-flow analysis. |
| `--golem-dataflow-skip-tests` | Skip test/example/benchmark files during Golem data-flow analysis. |
| `--golem-max-procs <number>` | Maximum Go scheduler threads for Golem. Defaults to a capped CPU count when data-flow is enabled. |
| `--golem-memory-limit <value>` | Optional Golem Go soft memory limit such as 4GiB or 800MiB. |
| `--golem-progress` | Emit coarse Golem progress logs to stderr during analysis. |
| `--golem-patterns <value>` | Comma-separated go/packages patterns for golem, and for the Go components of the BOM when --golem-overlay, --golem-mod, --golem-tags or --golem-goexperiment is given. Default: ./.... |
| `--golem-tags <value>` | Comma-separated Go build tags for golem and for the Go components of the BOM. |
| `--golem-overlay <value>` | JSON file that the project is built with as go build -overlay, relative to the working directory. The Go components of the BOM and the golem analysis are then those of that build. |
| `--golem-mod <value>` | Module mode that the project is built with as go build -mod. The Go components of the BOM and the golem analysis are then those of that build. Choices: vendor, readonly, mod. |
| `--golem-goexperiment <value>` | GOEXPERIMENT value that the project is built with, such as jsonv2. The Go components of the BOM and the golem analysis are then those of that build. |
| `--golem-tests` | Include Go test variants in golem analysis. |
| `--golem-include-stdlib` | Include the Go standard library in golem analysis. On by default; --no-golem-include-stdlib leaves it out, for a smaller report. |
| `--golem-cgo` | Let golem load Go packages with cgo enabled, which runs the host C compiler with flags taken from the analysed code. Off by default; a Go toolchain older than go1.26.11 or go1.27.4 turns #cgo directives into commands run on the scanning host. |
| `--golem-memory-safety` | Run golem's memory-safety inventory for Go projects, whose findings follow the shared rusi/golem/kosi contract. Needs a golem whose analyze help documents --memory-safety; an older one analyzes without the inventory. Implied by --memory-safety-sarif. |
| `--rusi-command <value>` | Use a specific rusi binary for Rust Evinse analysis. |
| `--rusi-mode <value>` | Rusi analysis mode. Choices: analyze, cryptos. Default: analyze. |
| `--rusi-backend <value>` | Rusi analysis backend. Choices: stable, compiler. Default: stable. |
| `--rusi-toolchain <value>` | Rust toolchain for the Rusi compiler backend (e.g., auto, nightly, stable). Default: auto. |
| `--rusi-callgraph <value>` | Rusi call graph mode. Choices: none, static. Default: static. |
| `--rusi-dataflow <value>` | Rusi data-flow mode. Defaults to security with --with-data-flow, research profile, or --deep, and none otherwise. Choices: none, security, security-deps. |
| `--rusi-patterns <value>` | Custom Rusi data-flow pattern JSON file. |
| `--rusi-deps` | Analyze the resolved dependency crates too, so a call into a dependency resolves into dependency evidence and reuse of the dependency analysis between runs pays off. Implied by --profile research; needs a rusi that documents --deps. The dependency package cache lives under the cdxgen cache directory unless RUSI_CACHE_DIR is set, and is disabled by --no-cache and in secure mode. |
| `--rusi-memory-safety` | Run rusi's memory-safety analysis for Rust projects, whose findings follow the shared rusi/golem/kosi contract. Needs a rusi that documents the memory-safety command; the compiler backend it drives makes the pass slower than the analyze run. |
| `--memory-safety-sarif <value>` | Write the memory-safety findings of the run as one combined SARIF 2.1.0 document (one run per tool that produced findings) to this path, alongside the enriched BOM. For Go it implies --golem-memory-safety. |
| `--skip-maven-collector` | Skip collecting jars from maven and gradle caches. Can speedup re-runs if the data was cached previously. |
| `--install-deps` | Let evinse run the project's own build tools, such as Maven and SwiftPM, to collect evidence. On by default, and off in secure mode. Pass --no-install-deps for projects you do not trust. |
| `--with-deep-jar-collector` | Enable collection of all jars from maven cache directory. Useful to improve the recall for callstack evidence. |
| `--annotate` | Include contents of atom slices as annotations |
| `--with-data-flow` | Enable inter-procedural data-flow slicing. |
| `--with-reachables` | Enable auto-tagged reachable slicing. Requires SBOM generated with --deep mode. |
| `--exclude, --exclude-regex <value>` | Additional glob pattern(s) to ignore during Atom evidence generation. |
| `--no-ignore` | Disable default ignore lists during scanning. |
| `--dosai-dependency-flows <value>` | Which package methods the dosai data-flow and crypto analysis of .NET projects follows: all analyses every method of the package assemblies, reachable only the methods the application's code reaches, which is much faster but can miss a flow. Defaults to the DOSAI_DEPENDENCY_FLOWS environment variable, and to dosai's own default when neither is set. Choices: all, reachable. |
| `--usages-slices-file <value>` | Use an existing usages slices file. Default: usages.slices.json. |
| `--callsites-slices-file <value>` | Use an existing callsites slices file. |
| `--scalasem-command <value>` | Use a specific scalasem script for Scala evidence analysis. Defaults to SCALASEM_CMD. |
| `--scalasem-include-tests` | Include test sources in the Scala semantic evidence, tagged with their usage scope. |
| `--scalasem` | Run the Scala semantic analyzer for Scala projects. Use --no-scalasem to skip it and keep the plain BOM. Default: true. |
| `--data-flow-slices-file <value>` | Use an existing data-flow slices file. Default: data-flow.slices.json. |
| `--reachables-slices-file <value>` | Use an existing reachables slices file. Default: reachables.slices.json. |
| `--semantics-slices-file <value>` | Use an existing semantics slices file. Default: semantics.slices.json. |
| `--openapi-spec-file <value>` | Use an existing openapi specification file (SaaSBOM). Default: openapi.json. |

#### evinse: Internal package names (`--help internal-packages`)

| Option | Description |
| ------ | ----------- |
| `--internal-package-prefix <value>` | Package names that are internal, such as @acme/, pkg:maven/com.acme or acme-*. Internal names are sent only to --internal-registry hosts. Repeat the flag for several patterns. |
| `--internal-package-prefix-file <value>` | File with one internal package pattern per line. |
| `--internal-registry <value>` | URL or host of a registry, mirror or forge that may receive internal package names. Repeat the flag for several. |
| `--internal-package-policy <value>` | How much a run gives up to keep internal names in: metadata-only, safe (default) or strict. |
| `--internal-package-detect` | Treat names that the configuration routes only to another registry as internal. Pass --no-internal-package-detect to turn this off. Default: true. |
| `--internal-registry-only` | Run package tools in a sandbox that reaches only --internal-registry hosts and loopback. A tool that cannot be confined is skipped. |
| `--egress-report <value>` | Write a report of the hosts contacted and the requests withheld to this file. |

#### evinse: General (`--help general`)

| Option | Description |
| ------ | ----------- |
| `--cache` | Use on-disk caches, such as rusi's dependency package cache. Pass --no-cache to run without them. Default: true. |
| `--force` | Force creation of the database |
| `--verbose` | Show more detail. Give it twice for debug output. (Env: CDXGEN_LOG_LEVEL, CDXGEN_DEBUG_MODE) |
| `-q, --quiet` | Show errors only, apart from a requested result. (Env: CDXGEN_LOG_LEVEL=silent) |
| `--progress` | Live progress region. Pass --no-progress to force static output. (Env: CDXGEN_NO_PROGRESS) Default: true. |
| `--plain` | One line per event and nothing redrawn, for screen readers and logs. (Env: CDXGEN_PLAIN) |
| `--color <value>` | When to colorize output. auto detects the terminal. (Env: CDXGEN_COLOR, NO_COLOR, FORCE_COLOR) Choices: auto, always, never. Default: auto. |
| `--log-format <value>` | Diagnostic log format. json emits NDJSON records to stderr and disables the live region. (Env: CDXGEN_LOG_FORMAT) Choices: text, json. Default: text. |

#### hbom: Input and output (`--help output`)

| Option | Description |
| ------ | ----------- |
| `-o, --output <value>` | Output file. Default hbom.json |
| `-p, --print` | Print the generated HBOM to stdout instead of writing a file. |
| `--pretty` | Pretty-print the generated HBOM JSON. Default: true. |
| `--validate` | Validate the generated HBOM using the CycloneDX schema. Default: true. |
| `--export-proto` | Serialize and export the generated HBOM as a protobuf binary. |
| `--proto-bin-file <value>` | Path for the serialized protobuf HBOM binary. Default: hbom.cdx. |
| `--spec-version <number>` | CycloneDX specification version to use. HBOM currently supports 1.7 only. Choices: 1.7. Default: 1.7. |
| `-i, --input <value>` | Read an existing HBOM JSON or protobuf file instead of collecting a fresh live inventory. Primarily useful with the diagnostics command. |
| `--json` | Print the diagnostics summary as JSON instead of human-readable text. Only applies to the diagnostics command. |

#### hbom: Hardware inventory (`--help hardware`)

| Option | Description |
| ------ | ----------- |
| `--dry-run` | Read-only mode. Report the requested HBOM collection and block host probing plus filesystem writes. |
| `--platform <value>` | Override platform selection. |
| `--arch <value>` | Override architecture selection. |
| `--sensitive` | Include raw identifiers instead of redacted defaults. |
| `--no-command-enrichment` | Disable optional command-based enrichment. |
| `--include-runtime` | Collect OBOM runtime inventory alongside the HBOM and emit a merged host view with strict topology links. |
| `--firmware-image-boms <value>` | BOM of a firmware image, written by cdxgen -t firmware, to link to the firmware of this host by ESRT GUID. Repeat the flag for several files. |
| `--privileged` | Enable privileged enrichment for documented permission-sensitive sources. Linux: privileged enrichment and non-interactive sudo retries. Windows: the TPM, BitLocker, storage-reliability and Secure Boot batch, which only an already-elevated (Run as administrator) session can read; HBOM never prompts for UAC and records permission-denied diagnostics otherwise. No effect on macOS. |
| `--plist-enrichment` | Enable additional plist-based enrichment. Darwin only; ignored on Linux and Windows. |
| `--strict` | Fail instead of returning partial results when enrichment fails. |
| `--timeout <number>` | Per-command timeout in milliseconds. Increase this on slower hosts such as Raspberry Pi systems. |
| `--type <value>` | Compatibility project type flag. Only 'hbom' or 'hardware' are accepted. |

#### hbom: General (`--help general`)

| Option | Description |
| ------ | ----------- |
| `--verbose` | Show more detail. Give it twice for debug output. (Env: CDXGEN_LOG_LEVEL, CDXGEN_DEBUG_MODE) |
| `-q, --quiet` | Show errors only, apart from a requested result. (Env: CDXGEN_LOG_LEVEL=silent) |
| `--progress` | Live progress region. Pass --no-progress to force static output. (Env: CDXGEN_NO_PROGRESS) Default: true. |
| `--plain` | One line per event and nothing redrawn, for screen readers and logs. (Env: CDXGEN_PLAIN) |
| `--color <value>` | When to colorize output. auto detects the terminal. (Env: CDXGEN_COLOR, NO_COLOR, FORCE_COLOR) Choices: auto, always, never. Default: auto. |
| `--log-format <value>` | Diagnostic log format. json emits NDJSON records to stderr and disables the live region. (Env: CDXGEN_LOG_FORMAT) Choices: text, json. Default: text. |
| `-h, --help` | Show help |

#### tracebom: Input and output (`--help output`)

| Option | Description |
| ------ | ----------- |
| `-o, --output <value>` | Output SBOM file path. Default: bom.json. |
| `--spec-version <number>` | CycloneDX specification version. Default: 1.7. |
| `--project-name <value>` | Override component name. |
| `--project-version <value>` | Override component version. |
| `--print` | Print BOM to stdout. |

#### tracebom: Dynamic tracing (`--help tracing`)

| Option | Description |
| ------ | ----------- |
| `--cmd <value>` | Command to execute and trace for dynamic library SBOM generation. |
| `-d, --working-dir <value>` | Working directory for the traced process. |
| `--read-paths <value>` | Comma-separated extra filesystem read paths for the sandbox. |
| `--write-paths <value>` | Comma-separated sandbox write paths (overrides default of OS tmpdir). |
| `--max-memory <number>` | Max memory MB for sandbox. Defaults to 512, except under --strict, which applies no default. 0 requests no limit. |
| `--max-processes <number>` | Max process count for sandbox. Defaults to 64, except under --strict, which applies no default. 0 requests no limit. |
| `--timeout <number>` | Trace timeout in milliseconds. Defaults to 60000. |
| `--disable-network` | Disable network inside sandbox. This is the default, unless --trace-http-urls, --proxy-egress or --allow-host is set. |
| `--trace-http-urls` | Enable eBPF-based HTTP URL tracing (Linux only, kernel >= 5.8). Requires CAP_BPF. |
| `--trace-period <number>` | Stop tracing after N seconds (for long-running or persistent commands). |
| `--max-cpu <number>` | Max CPU cores as fractional number (e.g. 0.5 for half a core). |
| `--allow-envs <value>` | Comma-separated list of host environment variables allowed to pass through the sandbox. |
| `--allow-hidden` | Allow reading and writing to hidden files and directories. Default: true. |
| `--allow-listen <value>` | Comma-separated IP addresses or ip:port strings to allow the sandboxed process to bind/listen to. |
| `--crypto-probe-mode <value>` | Crypto tracing depth: tls-only, or operations to also record digest and cipher calls, including those a TLS library makes by itself (Linux only). Choices: tls-only, operations. Default: tls-only. |
| `--diff` | Enable filesystem mutation diffing (tracks created/modified/deleted files). |
| `--strict` | Treat sandbox setup warnings as hard errors. |
| `--allow-host <value>` | Comma-separated hostnames to allow network access to. Every other host stays blocked: egress goes through --proxy-egress unless another network option is set. |
| `--allow-port <value>` | Comma-separated TCP ports to allow network access to. |
| `--allow-url <value>` | Comma-separated URL allow rules for fine-grained HTTP access control (Linux only, requires --trace-http-urls). |
| `--block-fork` | Prevent the traced process from forking new processes. |
| `--trace-exec` | Log every child process spawned by the traced command. |
| `--allow-exec <value>` | Comma-separated list of executables the traced command is allowed to run. |
| `--block-exec <value>` | Comma-separated list of executables to block from running. |
| `--trace-crypto` | Trace cryptographic libraries and TLS parameters: eBPF on Linux, crypto DLLs on Windows (elevated prompt), and TLS handshakes through --proxy-egress on every platform. Default: true. |
| `--proxy-egress` | Route all outbound traffic through safer-exec's hostname-pinning egress proxy. Only --allow-host (and --allow-url) hosts are reachable; allowed and denied targets are recorded as services. Enables the network. This is the default when --allow-host is set without --disable-network, --trace-http-urls or --sandbox-dry-run. |
| `--allow-loopback` | Allow the traced process to connect to loopback addresses. |
| `--sandbox-dry-run` | Deny every filesystem write and network connection and record the attempted operations as counts in the BOM metadata. |
| `--policy <value>` | Apply a named safer-exec ecosystem policy (for example npm, pnpm, pypi, uv, maven, cargo, gomod, nuget) before the other sandbox options. |
| `--policy-file <value>` | Apply a safer-exec JSON policy file. |
| `--block-interpreters` | Block interpreters that carry sandbox or task-port exemptions (macOS only). |
| `--deny-persistence-writes` | Deny writes to auto-execution and persistence locations such as LaunchAgents, shell rc files and cron directories. Paths in --write-paths stay writable. |
| `--private-tmp` | Give the traced process private /tmp and /var/tmp mounts (Linux only). |
| `--protect-home <value>` | Isolate $HOME inside the sandbox (Linux only). Choices: off, read-only, tmpfs. Default: off. |

#### tracebom: General (`--help general`)

| Option | Description |
| ------ | ----------- |
| `--verbose` | Show more detail. Give it twice for debug output. (Env: CDXGEN_LOG_LEVEL, CDXGEN_DEBUG_MODE) |
| `-q, --quiet` | Show errors only, apart from a requested result. (Env: CDXGEN_LOG_LEVEL=silent) |
| `--progress` | Live progress region. Pass --no-progress to force static output. (Env: CDXGEN_NO_PROGRESS) Default: true. |
| `--plain` | One line per event and nothing redrawn, for screen readers and logs. (Env: CDXGEN_PLAIN) |
| `--color <value>` | When to colorize output. auto detects the terminal. (Env: CDXGEN_COLOR, NO_COLOR, FORCE_COLOR) Choices: auto, always, never. Default: auto. |
| `--log-format <value>` | Diagnostic log format. json emits NDJSON records to stderr and disables the live region. (Env: CDXGEN_LOG_FORMAT) Choices: text, json. Default: text. |
| `-h, --help` | Show help |

#### cdx-audit: Input and output (`--help output`)

| Option | Description |
| ------ | ----------- |
| `--bom <value>` | Path to a CycloneDX JSON BOM file. |
| `--bom-dir <value>` | Directory containing one or more CycloneDX JSON BOM files. |
| `--workspace-dir <value>` | Optional directory to reuse git clones for purl-to-source enrichment. With --direct-bom-audit, the git history under this directory is also read for AI provenance. |
| `--reports-dir <value>` | Optional directory to store generated per-purl SBOMs and findings. |
| `--report <value>` | Output format. Choices: console, json, sarif, markdown. Default: console. |
| `-o, --report-file <value>` | Write the report to this file. Defaults to stdout. |
| `--output <value>` | An older name of --report-file. |

#### cdx-audit: Audit and compliance (`--help audit`)

| Option | Description |
| ------ | ----------- |
| `--direct-bom-audit` | Evaluate audit rules directly against the supplied BOM(s) instead of running only the predictive dependency audit. |
| `--ai-provenance` | Detect AI/LLM/agent authorship and tool-use signals during audit. Enabled by default. Pass --no-ai-provenance to disable. |
| `--git-ai-notes-ref <value>` | Git notes reference path for git-ai line-level attribution. AI human-oversight / process-rigor evaluation runs automatically alongside AI provenance. Set GITHUB_TOKEN / GITLAB_TOKEN to enrich with pull/merge request review data. Default: refs/notes/ai. |
| `--rules-dir <value>` | Directory containing additional YAML audit rules (merged with built-in). Applies to direct BOM audit and predictive child-SBOM rule evaluation. |
| `--categories <value>` | Comma-separated rule categories. In predictive mode this applies to generated child SBOMs (default: ai-agent, ci-permission, dependency-source, package-integrity). In direct BOM audit mode it applies to the supplied BOM(s) themselves (default: obom-runtime for OBOMs, all categories otherwise). |
| `--min-severity <value>` | Minimum final target severity to include in console, SARIF or markdown output. Choices: low, medium, high, critical. Default: low. |
| `--fail-severity <value>` | Exit with code 3 when any target reaches this final severity or above. Choices: low, medium, high, critical. Default: high. |
| `--max-targets <number>` | Optional safety limit for the number of unique npm/PyPI purls to analyze. |
| `--scope <value>` | Target selection scope. Use 'required' to scan only components with CycloneDX scope=required (missing scope is treated as required). Choices: all, required. Default: all. |
| `--include-trusted` | Include packages already marked with trusted publishing metadata in predictive audit target selection. |
| `--only-trusted` | Restrict predictive audit target selection to packages marked with trusted publishing metadata. |
| `--prioritize-direct-runtime` | Prioritize direct runtime dependencies ahead of optional, development-only, or platform-specific transitive packages during target selection. Default: true. |
| `--allowlist-file <value>` | Optional JSON array or newline-delimited file of purl prefixes to exclude from predictive audit target selection in addition to the built-in well-known allowlist. |
| `--private-namespace <value>` | Comma-separated private package namespaces or name prefixes; repeat the option to add more. An npm scope (@acme, or acme for a scoped package) matches that scope exactly; other names match exactly or at a -, _, . or / boundary, PyPI names after PEP 503 normalisation and Cargo names with _ read as -. In direct BOM audit mode the public registry is asked about each matching name and one it holds is reported as a dependency-confusion finding. Predictive mode only marks the matching components and counts them in its summary; it does not ask the public registries, so it reports no finding for them. |
| `--fetch-registry-metadata` | Direct BOM audit mode: look the BOM's npm, PyPI and Cargo components up in their registries before the rules run, so the rules that read registry metadata (deprecation, yanked releases, missing versions, package age) can evaluate a BOM generated without it. Makes network requests; ignored with --offline. |
| `--offline` | Run without any network access. Direct BOM audit mode skips the registry lookups, the OCI registry probes and the forge API requests of AI oversight, and still reads the local git history for AI provenance; predictive mode plans its targets and reports every target as skipped with the reason. |
| `--time-budget-minutes <number>` | Stop starting new work once this many minutes have passed since the run began. The clock covers the registry lookups too. Predictive mode reports the targets it did not start as skipped and skips default-branch rechecks; direct BOM audit mode skips the remaining registry and public-registry lookups. The summary sets timeBudgetExhausted and counts what was cut. |
| `--skip-default-branch-recheck` | Skip rechecking critical/high findings against the default branch to detect issues already fixed upstream. |
| `--policy <value>` | Post-quantum rule profile for the cbom-pqc category: nist-ir-8547 (default), which follows the NIST Cryptographic Algorithm Transitions page that supersedes the IR 8547 dates, or cnsa-2.0. The profile selects which pack rules apply; every other category is unaffected. Choices: nist-ir-8547, cnsa-2.0. |
| `--license-policy <value>` | Path to a license compliance policy YAML file. Evaluates every component license in the BOM(s) and reports prohibited and warning-level violations as a separate table. Error-level (prohibited) violations cause a non-zero exit. |
| `--introspect` | Include a build-fidelity introspection verdict for each audited BOM. The BOM was not generated by this run, so the verdict rests on BOM structure alone. |

#### cdx-audit: Internal package names (`--help internal-packages`)

| Option | Description |
| ------ | ----------- |
| `--internal-package-prefix <value>` | Package names that are internal, such as @acme/, pkg:maven/com.acme or acme-*. Internal names are sent only to --internal-registry hosts. Repeat the flag for several patterns. |
| `--internal-package-prefix-file <value>` | File with one internal package pattern per line. |
| `--internal-registry <value>` | URL or host of a registry, mirror or forge that may receive internal package names. Repeat the flag for several. |
| `--internal-package-policy <value>` | How much a run gives up to keep internal names in: metadata-only, safe (default) or strict. |
| `--internal-package-detect` | Treat names that the configuration routes only to another registry as internal. Pass --no-internal-package-detect to turn this off. Default: true. |
| `--internal-registry-only` | Run package tools in a sandbox that reaches only --internal-registry hosts and loopback. A tool that cannot be confined is skipped. |
| `--egress-report <value>` | Write a report of the hosts contacted and the requests withheld to this file. |

#### cdx-audit: General (`--help general`)

| Option | Description |
| ------ | ----------- |
| `--verbose` | Show more detail. Give it twice for debug output. (Env: CDXGEN_LOG_LEVEL, CDXGEN_DEBUG_MODE) |
| `-q, --quiet` | Show errors only, apart from a requested result. (Env: CDXGEN_LOG_LEVEL=silent) |
| `--progress` | Live progress region. Pass --no-progress to force static output. (Env: CDXGEN_NO_PROGRESS) Default: true. |
| `--plain` | One line per event and nothing redrawn, for screen readers and logs. (Env: CDXGEN_PLAIN) |
| `--color <value>` | When to colorize output. auto detects the terminal. (Env: CDXGEN_COLOR, NO_COLOR, FORCE_COLOR) Choices: auto, always, never. Default: auto. |
| `--log-format <value>` | Diagnostic log format. json emits NDJSON records to stderr and disables the live region. (Env: CDXGEN_LOG_FORMAT) Choices: text, json. Default: text. |

#### cdx-convert: Input and output (`--help output`)

| Option | Description |
| ------ | ----------- |
| `-i, --input <value>` | Input CycloneDX BOM JSON or protobuf file. Default: bom.json. |
| `-o, --output <value>` | Output file. Defaults to &lt;input>.spdx.json, or &lt;input>-&lt;to>.&lt;ext> when --to names a CycloneDX version. |
| `--to <value>` | Conversion target. 'spdx' exports SPDX 3.0.1 JSON-LD. A CycloneDX spec version (1.5, 1.6, 1.7, 2.0) cross-converts the BOM to that version instead. Default: spdx. |
| `--validate` | Validate the converted output against its schema. Pass --no-validate to skip. Default: true. |
| `--fail-on-loss` | Exit 2, without writing the output, when the conversion loses data: a CycloneDX 2.0 input's read losses for a 1.x or SPDX target, values the 2.0 render drops, dependency references it leaves out, or field paths the target version does not define. |
| `--json-pretty` | Pretty-print generated JSON output. |

#### cdx-convert: General (`--help general`)

| Option | Description |
| ------ | ----------- |
| `--verbose` | Show more detail. Give it twice for debug output. (Env: CDXGEN_LOG_LEVEL, CDXGEN_DEBUG_MODE) |
| `-q, --quiet` | Show errors only, apart from a requested result. (Env: CDXGEN_LOG_LEVEL=silent) |
| `--progress` | Live progress region. Pass --no-progress to force static output. (Env: CDXGEN_NO_PROGRESS) Default: true. |
| `--plain` | One line per event and nothing redrawn, for screen readers and logs. (Env: CDXGEN_PLAIN) |
| `--color <value>` | When to colorize output. auto detects the terminal. (Env: CDXGEN_COLOR, NO_COLOR, FORCE_COLOR) Choices: auto, always, never. Default: auto. |
| `--log-format <value>` | Diagnostic log format. json emits NDJSON records to stderr and disables the live region. (Env: CDXGEN_LOG_FORMAT) Choices: text, json. Default: text. |

#### cdx-sign: Input and output (`--help output`)

| Option | Description |
| ------ | ----------- |
| `-i, --input <value>` | Input SBOM json to sign. Default: bom.json. |
| `-o, --output <value>` | Output signed SBOM json. Defaults to overwriting input. |
| `--attach <value>` | Attach the signed SBOM to the specified OCI image reference natively. |

#### cdx-sign: Signing (`--help signing`)

| Option | Description |
| ------ | ----------- |
| `-k, --private-key <value>` | Private key in PEM format, or the shared secret file for HS256, HS384, and HS512. |
| `-a, --algorithm <value>` | Signature algorithm (e.g., RS512, ES256, Ed25519). It must match the key type. For a CycloneDX 2.0 (JSS) document it defaults to ES256/ES384/ES512 by curve, RS256 for rsa, PS256 for rsa-pss, Ed25519 or Ed448. |
| `-m, --mode <value>` | Signature mode. Use 'signers' for multi-signing, 'chain' for sequential chaining. At 2.0 (JSS), 'replace' removes every existing JSS signature, 'signers' appends a root signature (X.590 clause 7.1), and 'chain' countersigns the only root signature (X.590 clause 7.2). Choices: replace, signers, chain. Default: replace. |
| `--verify-existing-with <value>` | Public key (PEM) of an earlier signer. Before a new entry is appended, every existing chain entry (--mode chain), or at least one existing entry (--mode signers), must verify with one of these keys. |
| `--allow-unverified-history` | With --mode chain or signers, append even when the existing signature entries cannot be verified with --verify-existing-with. |
| `--embed-public-key` | Embed the signer's public key in the root signature, which binds the signature to that key. Not used for HMAC (HS*) algorithms. Pass --no-embed-public-key to leave it out. Default: true. |
| `--key-id <value>` | Optional identifier for the key (keyId) to embed in the signature block. |
| `--sign-components` | Sign granular components. Defaults to true, or false when appending a signers or chain signature to a signed BOM. |
| `--sign-services` | Sign granular services. Defaults to true, or false when appending a signers or chain signature to a signed BOM. |
| `--sign-annotations` | Sign granular annotations. Defaults to true, or false when appending a signers or chain signature to a signed BOM. |

#### cdx-sign: General (`--help general`)

| Option | Description |
| ------ | ----------- |
| `--verbose` | Show more detail. Give it twice for debug output. (Env: CDXGEN_LOG_LEVEL, CDXGEN_DEBUG_MODE) |
| `-q, --quiet` | Show errors only, apart from a requested result. (Env: CDXGEN_LOG_LEVEL=silent) |
| `--progress` | Live progress region. Pass --no-progress to force static output. (Env: CDXGEN_NO_PROGRESS) Default: true. |
| `--plain` | One line per event and nothing redrawn, for screen readers and logs. (Env: CDXGEN_PLAIN) |
| `--color <value>` | When to colorize output. auto detects the terminal. (Env: CDXGEN_COLOR, NO_COLOR, FORCE_COLOR) Choices: auto, always, never. Default: auto. |
| `--log-format <value>` | Diagnostic log format. json emits NDJSON records to stderr and disables the live region. (Env: CDXGEN_LOG_FORMAT) Choices: text, json. Default: text. |

#### cdx-validate: Input and output (`--help output`)

| Option | Description |
| ------ | ----------- |
| `-i, --input <value>` | Input SBOM JSON or protobuf file, or an OCI reference. Default: bom.json. |
| `--platform <value>` | Platform to use when resolving an OCI reference (passed to oras). |
| `-r, --report <value>` | Output format. Choices: console, json, sarif, annotations. Default: console. |
| `-o, --report-file <value>` | Write the report to this file. Defaults to stdout. Required for the 'annotations' reporter when you want to save the annotated BOM. |

#### cdx-validate: Audit and compliance (`--help audit`)

| Option | Description |
| ------ | ----------- |
| `--schema` | Run the CycloneDX JSON-schema validation. Pass --no-schema to skip. Default: true. |
| `--deep` | Run the deep purl/ref/metadata checks from lib/validator/bomValidator.js. Pass --no-deep to skip. Default: true. |
| `-b, --benchmark <value>` | Comma-separated list of compliance benchmark aliases to include in the scorecards (scvs, scvs-l1, scvs-l2, scvs-l3, cra, cisa, cisa-ai, cbom-completeness). Defaults to all; cbom-completeness is scored by default only for a BOM with cryptographic assets. |
| `--categories <value>` | Comma-separated list of compliance rule categories to evaluate (compliance-scvs, compliance-cra, compliance-cisa, compliance-cisa-ai, cbom-completeness). Defaults to all; the cbom-completeness rules run by default only on a BOM with cryptographic assets. |
| `--min-severity <value>` | Drop findings below this severity from the output (benchmark scoring is unaffected). Choices: info, low, medium, high, critical. Default: info. |
| `--fail-severity <value>` | Exit with code 3 when any failing finding is at or above this severity. Choices: info, low, medium, high, critical. Default: high. |
| `--include-manual` | Include non-automatable manual-review findings in the output. Pass --no-include-manual to hide them. Default: true. |
| `--include-pass` | Include passing findings in the output (useful for audits). Defaults to false. |
| `--strict` | Treat a failing schema or deep validation as a non-zero exit (code 2). |

#### cdx-validate: Signing (`--help signing`)

| Option | Description |
| ------ | ----------- |
| `--public-key <value>` | Path to a PEM public key. When set, cdx-validate also verifies the BOM signature. |
| `--secret-key <value>` | Path to the shared secret for HMAC (HS256, HS384, HS512) signatures. HMAC signatures are only accepted with this option. |
| `--nested-signatures` | Also verify component, service, and annotation signatures, as cdx-verify does. Pass --no-nested-signatures to verify only the root signature. Default: true. |
| `--require-signature` | Exit non-zero (4) when signature verification fails. Needs --public-key or --secret-key, and is on by default when one is given; pass --no-require-signature to only report the result. |

#### cdx-validate: General (`--help general`)

| Option | Description |
| ------ | ----------- |
| `--verbose` | Show more detail. Give it twice for debug output. (Env: CDXGEN_LOG_LEVEL, CDXGEN_DEBUG_MODE) |
| `-q, --quiet` | Show errors only, apart from a requested result. (Env: CDXGEN_LOG_LEVEL=silent) |
| `--progress` | Live progress region. Pass --no-progress to force static output. (Env: CDXGEN_NO_PROGRESS) Default: true. |
| `--plain` | One line per event and nothing redrawn, for screen readers and logs. (Env: CDXGEN_PLAIN) |
| `--color <value>` | When to colorize output. auto detects the terminal. (Env: CDXGEN_COLOR, NO_COLOR, FORCE_COLOR) Choices: auto, always, never. Default: auto. |
| `--log-format <value>` | Diagnostic log format. json emits NDJSON records to stderr and disables the live region. (Env: CDXGEN_LOG_FORMAT) Choices: text, json. Default: text. |

#### cdx-verify: Input and output (`--help output`)

| Option | Description |
| ------ | ----------- |
| `-i, --input <value>` | Input CycloneDX JSON or protobuf BOM to verify. Default bom.json |
| `--platform <value>` | The platform to validate. No default |

#### cdx-verify: Signing (`--help signing`)

| Option | Description |
| ------ | ----------- |
| `--public-key <value>` | Trusted public key in PEM format. Repeat to trust several keys; a signature entry verifies when one of them verifies it. CycloneDX 2.0 (JSS) documents need at least one: the public_key embedded in a JSS entry is never trusted on its own, and an entry whose public_key is one of these keys must verify with it. |
| `--secret-key <value>` | File holding the shared secret for HMAC (HS256, HS384, HS512) signatures. HMAC signatures are only accepted with this option. Not supported for CycloneDX 2.0 (JSS) documents. |
| `--deep` | Strictly verify all nested component, service, and annotation signatures against the provided keys (at 2.0: inventories, their components, compositions, and annotations). Pass --no-deep to verify only the root signature. Default: true. |
| `--require-all` | Require every entry of a signers or chain signature to verify with one of the keys, instead of at least one. At 2.0 every JSS signature object, countersignatures included, must verify with one of the keys, and every key must verify a root signature object. |
| `--allow-nested-only` | Accept a BOM without a root signature when every component, service, and annotation carries a signature that verifies (at 2.0: every inventory, inventory component, composition, and annotation). No signature then covers the other members of the BOM. |

#### cdx-verify: General (`--help general`)

| Option | Description |
| ------ | ----------- |
| `--verbose` | Show more detail. Give it twice for debug output. (Env: CDXGEN_LOG_LEVEL, CDXGEN_DEBUG_MODE) |
| `-q, --quiet` | Show errors only, apart from a requested result. (Env: CDXGEN_LOG_LEVEL=silent) |
| `--progress` | Live progress region. Pass --no-progress to force static output. (Env: CDXGEN_NO_PROGRESS) Default: true. |
| `--plain` | One line per event and nothing redrawn, for screen readers and logs. (Env: CDXGEN_PLAIN) |
| `--color <value>` | When to colorize output. auto detects the terminal. (Env: CDXGEN_COLOR, NO_COLOR, FORCE_COLOR) Choices: auto, always, never. Default: auto. |
| `--log-format <value>` | Diagnostic log format. json emits NDJSON records to stderr and disables the live region. (Env: CDXGEN_LOG_FORMAT) Choices: text, json. Default: text. |
| `-h, --help` | Show help |

<!-- END generated option tables -->

## Internal package names

Looking a package up on a public registry tells that registry its name. For the
packages of your organisation, name them with `--internal-package-prefix` and
list the registries that may see them with `--internal-registry`:

```shell
cdxgen -t js --internal-package-prefix @acme/ \
  --internal-registry https://npm.corp.example/ -o bom.json .
```

A pattern is a name prefix (`acme-`), a name with `*` wildcards (`*acme*`), or
either of them limited to one purl type (`pkg:maven/com.acme`). A pattern file
holds one pattern per line; empty lines and lines that start with `#` are
skipped. A mistake in an operator's pattern ends the run before anything is
asked of a registry.

cdxgen does not send a request that names an internal package to a host that is
not trusted, redirects included. The trusted hosts are those of
`--internal-registry` and those a registry base URL variable such as `NPM_URL`
points at when it is not a public registry. The Go variables `GOPRIVATE`,
`GONOPROXY` and `GONOSUMDB` count as patterns for Go modules.

`--internal-package-policy` says what happens to a package tool (Maven, npm, pip
and so on) that could ask an untrusted registry for an internal name.

| Level           | Effect                                                             |
| --------------- | ------------------------------------------------------------------ |
| `metadata-only` | cdxgen's own requests are withheld; a package tool runs, with a warning |
| `safe`          | The default. Such a package tool is skipped                        |
| `strict`        | As `safe`, and a registry URL cdxgen cannot read is withheld, no names are guessed for lookups, and the exit status is 6 if a tool was skipped or a request refused |

A configuration file in the scanned project may add patterns and raise the
level. It can neither remove the operator's patterns nor lower the level, and it
cannot name trusted registries.

`--internal-registry-only` runs package tools in a sandbox that reaches only the
trusted registries, and skips a tool it cannot confine.

`--egress-report <file>` writes what was contacted and what was withheld. See
[Internal package names](INTERNAL_PACKAGES.md) for what is protected, the
limits, detection and the settings each ecosystem needs.

## Source input examples

The examples below all use the same positional source argument slot. Replace `.` with a git URL or a supported purl when needed.

### Local path

```shell
cdxgen -t java -o bom.json .
```

You can also scan an explicit absolute path:

```shell
cdxgen -t js -o /tmp/bom.json /Users/me/work/my-app
```

### Missing, unreadable and empty inputs

A path that does not exist, or that cdxgen cannot read, ends the run with exit code 1 and a message that names the path, for every project type except the ones that ignore the path or fall back to a default location (`os`, `hbom`, `helm-index`, `gradle-index`, `sbt-index`, `maven-index`, `maven-repo`, `cargo-cache`, `agentic`, `vscode-extension` and `chrome-extension`). Nine of them read the host, a cache or the agent tool directories of the current user; the last two read the extensions installed for the current user when the path holds none. An input that looks like a container image and is not a path (`ghcr.io/owner/image:1`, `image@sha256:...`, `name:latest`, or any image reference with `-t docker`) is pulled, and a pull that fails ends the run with exit code 1 for every project type. With no `-t`, a missing path written like an image with a tag or digest (`ubuntu:22.04`) gets a hint to pass `-t docker`. A link given as the scan root, with or without a trailing slash, is scanned as the directory it points to; a link to a file keeps its own name. Every entry of a comma-separated list has to exist. A package URL, a git URL, a Hugging Face reference with `-t ai` and a container image are not local paths, and the check leaves them to the code that fetches them.

When `-t` names a project type that finds nothing in an existing path, cdxgen writes an empty BOM and exits 0, so that the output file always exists. The subject is the scanned project, or the one named with `--project-name` and `--project-version`. A file given to a type that scans directories gets the same empty BOM and a warning that names the directory to pass. With `--bom-audit` the audit runs on the empty BOM. A CI file that no parser could read is named in the BOM by a `cdx:ci:unparsedFile` property, and in secure mode it fails the audit.

### Git URL

```shell
cdxgen -t java -o bom.json --git-branch main https://github.com/HooliCorp/java-sec-code.git
```

Another example using the default branch:

```shell
cdxgen -t js -o bom.json https://github.com/cdxgen/cdxgen.git
```

### Package URL (purl)

```shell
cdxgen -t js -o bom.json "pkg:npm/lodash@4.17.21"
```

For other ecosystems, pass the purl directly as the source input:

```shell
cdxgen -t python -o bom.json "pkg:pypi/requests@2.32.3"
cdxgen -t java -o bom.json "pkg:maven/org.apache.logging.log4j/log4j-core@2.24.3"
```

For purl inputs of the types `npm`, `pypi`, `maven`, `cargo`, `gem`, `composer` and `pub`, cdxgen downloads the artifact the registry publishes, checks it against the registry's digest, extracts it to a temporary directory, and runs the normal SBOM + post-processing pipeline on it. A purl without a version stands for the latest stable release the registry names. With `--purl-source repo`, and always for the types below that are source references, cdxgen resolves registry metadata to locate a repository URL and clones the source instead.

Supported purl source types:

- `npm`, `pypi`, `gem`, `cargo`, `pub`, `maven` (version required for a repository scan), `composer` (artifact download, or registry metadata lookup with `--purl-source repo`)
- `golang` (repository scan only: the module host's go-import tag, the module proxy or the structural host mapping)
- `github`, `bitbucket` (direct repository mapping)
- `generic` (requires `vcs_url` or `download_url` qualifier)

> **Security note:** Registry metadata can be inaccurate or malicious. Validate the resolved repository URL before relying on the SBOM.

## Export formats

CycloneDX remains the default export format.

Use `--format spdx` to emit an SPDX 3.0.1 JSON-LD document:

```shell
cdxgen -t nodejs --format spdx -o bom.spdx.json .
```

Use `--format cyclonedx,spdx` to emit both formats in one run. The `--output`
path is used for the CycloneDX file and cdxgen writes a sibling `*.spdx.json`
file for the SPDX export:

```shell
cdxgen -t nodejs --format cyclonedx,spdx -o bom.cdx.json .
```

You can also repeat `--format` to request both outputs:

```shell
cdxgen -t nodejs --format cyclonedx --format spdx -o bom.cdx.json .
```

If the output file already ends with `.spdx.json`, cdxgen automatically selects
the SPDX export format:

```shell
cdxgen -t nodejs -o bom.spdx.json .
```

When `--validate` is enabled, cdxgen validates the generated SPDX 3.0.1 export
after converting the final CycloneDX BOM.

## Converting an existing BOM

Use the dedicated `cdx-convert` command to convert an existing CycloneDX JSON
or protobuf file into SPDX JSON-LD:

```shell
cdx-convert -i bom.json -o bom.spdx.json
cdx-convert -i bom.cdx -o bom.spdx.json
```

`cdx-convert` supports CycloneDX 1.6, 1.7 and 2.0 inputs and exports SPDX 3.0.1.

Pass `--to` with a CycloneDX specification version to convert between CycloneDX
versions instead. Fields the target version does not define are listed on stderr
before the file is written:

```shell
cdx-convert -i bom.json --to 1.6              # writes bom-1_6.json
cdx-convert -i bom.json --to 1.6 -o old.cdx   # writes protobuf
```

Refer to [cdx-convert, CycloneDX converter](CDX_CONVERT.md) for complete usage.

## Dynamic Process Tracing (Dynamic SBOM)

Dynamic tracing is performed with the dedicated `tracebom` command, which runs a target command under the `@cdxgen/safer-exec` sandbox on Linux, macOS, or Windows and records the shared libraries and DLLs it loads at runtime, the HTTP URLs it opens, and the services it contacts:

```shell
tracebom --cmd "node app.js" --working-dir /path/to/project
tracebom --cmd "node app.js" -d /path/to/project -o bom.json
```

- `--cmd`: The command line to execute and trace (e.g. `tracebom --cmd "node app.js"`).
- `--working-dir` (alias `-d`): Optional. The working directory for command execution.

The `--trace-cmd` and `--trace-working-dir` flags are not registered on `cdxgen -t dynamic`; they live on `tracebom` as `--cmd` and `--working-dir`. See [tracebom](TRACEBOM.md) for the full flag reference.

Dynamic trace SBOMs tag discovered libraries as `scope=required` with CycloneDX verification `evidence` technique set to `instrumentation`.
