[![SBOM](https://img.shields.io/badge/SBOM-with_%E2%9D%A4%EF%B8%8F_by_cdxgen-FF753D)](https://github.com/cdxgen/cdxgen)
[![AI-DECLARATION: pair](https://img.shields.io/badge/䷼%20AI--DECLARATION-pair-ffedd5?labelColor=ffedd5)](./AI-DECLARATION.md)
[![JSR][badge-jsr]][jsr-cdxgen]
[![NPM][badge-npm]][npmjs-cdxgen]
[![GitHub Releases][badge-github-releases]][github-releases]
[![NPM Downloads][badge-npm-downloads]][npmjs-cdxgen]
[![GitHub License][badge-github-license]][github-license]
[![GitHub Contributors][badge-github-contributors]][github-contributors]
[![SWH][badge-swh]][swh-cdxgen]

# CycloneDX Generator (cdxgen)

<img src="./docs/_media/cdxgen.png" width="200" height="auto" />

cdxgen is a CLI tool, library, [REPL](./ADVANCED.md), and server to create, validate, sign, and verify software BOMs. It generates CycloneDX JSON BOMs and supports SPDX 3.0.1 JSON-LD export. CycloneDX is a full-stack BOM specification that is easily created, human and machine-readable, and simple to parse. The tool generates BOMs targeting CycloneDX specification versions 1.6, 1.7, and 2.0, and the output can be downgraded to 1.4 or 1.5 for legacy consumers.

Supported BOM formats:

- Hardware (HBOM) - For supported live hosts such as Apple Silicon macOS, Linux amd64/arm64, and Windows amd64/arm64 systems.
- Software (SBOM) - For many languages and container images.
- Cryptography (CBOM) - For keystores, certificates, key material, source-level algorithms, TLS and SSH configuration, deployment manifests, and signing provenance, with a post-quantum migration view.
- Operations (OBOM) - For Linux container images and VMs running Linux or Windows operating systems.
- Software-as-a-Service (SaaSBOM) - For Java, Python, JavaScript, TypeScript, and PHP projects.
- AI/ML (AI-BOM) - For prompt files, AI services, MCP configs, and model metadata with explainable AI-governance, security, performance, and agentic findings.
- Attestations (CDXA) - Generate SBOM with templates for multiple standards. Sign the BOM document at a granular level to improve authenticity.
- Vulnerability Disclosure Report (VDR) - Use cdxgen with [OWASP depscan](https://github.com/owasp-dep-scan/dep-scan) to automate the generation of VDR at scale.

Supported output document formats:

- CycloneDX JSON (primary native format)
- SPDX 3.0.1 JSON-LD (`cdxgen --format spdx` or `cdx-convert`)

## Choose your path

| Persona               | What cdxgen helps you do                                                                                             | First command                                                              | Read next                                                                                                       |
| --------------------- | -------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| **Developers**        | Generate a CycloneDX BOM from a local repo, git URL, purl, or container image                                        | `cdxgen -o bom.json .`                                                     | [CLI Usage][docs-cli], [Supported Project Types][docs-project-types]                                            |
| **AI platform teams** | Generate AI/ML BOMs, catalog prompt/model/MCP surfaces, and run AI-BOM governance                                    | `aibom .`                                                                  | [AI-BOM Guide](docs/AI_BOM.md), [AI-BOM lesson](docs/LESSON15.md)                                               |
| **Hardware teams**    | Generate an HBOM or merged HBOM+OBOM host view for the current host                                                  | `hbom -o hbom.json`                                                        | [HBOM guide](docs/HBOM.md), [HBOM lesson](docs/LESSON13.md)                                                     |
| **AppSec**            | Enrich BOMs with evidence, run BOM audit rules, and feed downstream security workflows                               | `cdxgen -o bom.json --profile appsec --evidence --bom-audit .`             | [BOM Audit](docs/BOM_AUDIT.md), [Threat Model](docs/THREAT_MODEL.md)                                            |
| **Build engineers**   | Grade how completely the SBOM captured the project, and get ranked fixes when the build environment degraded it      | `cdxgen --profile introspect --introspect-fail-below 70 -o bom.json .`     | [Build Introspection](docs/INTROSPECTION.md), [Fidelity loop skill](.agents/skills/sbom-fidelity-loop/SKILL.md) |
| **SOC analysts**      | Build OBOM inventories for live hosts and triage runtime posture issues                                              | `obom -o obom.json --deep --bom-audit --bom-audit-categories obom-runtime` | [OBOM lessons](docs/OBOM_LESSONS.md), [Server Usage][docs-server]                                               |
| **Compliance teams**  | Validate BOM quality, check SCVS/CRA posture, and export SPDX deliverables                                           | `cdx-validate -i bom.json --benchmark scvs-l2,cra`                         | [cdx-validate](docs/CDX_VALIDATE.md), [cdx-convert](docs/CDX_CONVERT.md), [Permissions][docs-permissions]       |
| **Security Teams**    | Dynamically trace executions to capture cryptographic activities, CBOM properties, software components, and services | `tracebom --cmd "npm test" --trace-crypto -o cbom.json`                    | [Threat Model](docs/THREAT_MODEL.md)                                                                            |

<details>
<summary>Role-based quick starts</summary>

#### For developers

Start with a local path, git URL, or purl and generate a BOM in one command. Confirm ecosystem coverage in [Supported Project Types][docs-project-types] before wiring cdxgen into CI.

#### For hardware and platform teams

Use `hbom` when you need a CycloneDX hardware inventory for the current host rather than a software dependency graph. Start with the [HBOM guide](docs/HBOM.md) and the [HBOM lesson](docs/LESSON13.md) for supported platforms, enrichment options, and validation workflows. Run `hbom --dry-run` first for a read-only partial HBOM plus the exact list of blocked hardware probe commands, and `hbom diagnostics` for a summary of missing native utilities and permission-denied enrichments before deciding whether to install host packages or rerun with `--privileged`. Use `hbom --include-runtime` for one topology-aware CycloneDX host document that merges hardware inventory with runtime evidence using strict, non-guessing joins.

#### For AppSec

Use `--profile appsec`, `--evidence`, and `--bom-audit` when you want richer security context, and combine generation with [BOM Audit](docs/BOM_AUDIT.md), [cdx-validate](docs/CDX_VALIDATE.md), signing, and verification for a fuller secure-SBOM workflow. Use `tracebom` to dynamically profile applications and services and capture negotiated TLS cipher suites, protocols, cryptographic libraries, dynamically resolved software components, and services in CycloneDX 1.7 format.

#### For AI platform and governance teams

Use `--include-formulation` plus `--bom-audit --bom-audit-categories ai-bom` when you want one AI-BOM workflow for prompt files, AI services, MCP configs, and model metadata. Use `aibom` when you want the same defaults in one dedicated CLI, including direct Hugging Face purls and URLs, Modelfile, and `.gguf` inputs. Start with the [AI-BOM Guide](docs/AI_BOM.md) and the [AI-BOM lesson](docs/LESSON15.md) for the preferred alias, review flow, and category breakdown.

#### For SOC analysts

Use `obom` for live-system and runtime inventory on Linux, Windows, and macOS hosts. The [OBOM lessons](docs/OBOM_LESSONS.md) cover host triage, persistence review, Linux GTFOBins-backed runtime analysis, hardening drift review, and incident-response evidence.

#### For compliance and platform governance

Use `cdx-validate` to assess structural and compliance posture, then `cdx-convert` when SPDX output is required. Review [Permissions][docs-permissions] and hardened-environment guidance before adopting cdxgen in controlled pipelines.

</details>

## Why cdxgen?

Most SBOM tools are like simple barcode scanners. For easy applications, they parse a few package manifests and list components based on those files without any deeper inspection. A typical application might also have several repos, components, and libraries with complex build requirements, and per-language or per-manifest techniques either do not work in enterprise environments or lack the confidence that compliance and automated analysis need. cdxgen is the universal polyglot SBOM generator built for those cases.

**Our philosophy:**

- _Explainability:_ Don't list, but explain with evidence.
- _Precision:_ Try using multiple techniques to improve precision, even if it takes extra time.
- _Personas:_ Cater to the needs of a range of personas such as security researchers, compliance auditors, developers, and SOC.
- _Machine Learning:_ Optimize the generated data for Machine Learning (ML) purposes by considering the various model properties.
- _Safety:_ Execute external build tools and handle untrusted inputs defensively, with hardened defaults, a [secure mode](docs/PERMISSIONS.md) for sensitive environments, and a read-only `--dry-run` mode for review-first workflows.

## Documentation

The [documentation site][docs-homepage] carries the full usage, tutorial, and support content. These are the pages most readers want first.

Guides:

- [CLI Usage][docs-cli], [Supported Project Types][docs-project-types], [Environment Variables][docs-env-vars], [Advanced Usage][docs-advanced-usage], [Server Usage][docs-server], [REPL Guide](docs/REPL.md)
- BOM types: [HBOM](docs/HBOM.md), [AI-BOM](docs/AI_BOM.md), [MCP Inventory](docs/MCP.md), [OBOM lessons](docs/OBOM_LESSONS.md), [Cryptography BOM](docs/CBOM_CERTIFICATES.md), [Post-quantum migration](docs/PQC_MIGRATION.md)
- Security and quality: [BOM Audit](docs/BOM_AUDIT.md), [cdx-audit](docs/CDX_AUDIT.md), [cdx-validate](docs/CDX_VALIDATE.md), [cdx-sign](docs/CDX_SIGN.md), [cdx-verify](docs/CDX_VERIFY.md), [cdx-convert](docs/CDX_CONVERT.md), [tracebom](docs/TRACEBOM.md), [Custom Properties](docs/CUSTOM_PROPERTIES.md)
- Ops and safety: [Permissions][docs-permissions], [Threat Model](docs/THREAT_MODEL.md), [Security Policy](SECURITY.md), [Deprecations](docs/DEPRECATIONS.md), [Support][docs-support]

For AI agents that drive cdxgen, see the [Coding Agent Plugin](agent-plugin/README.md), the [installation guide](docs/AGENT_PLUGINS.md), the [agent CI recipes](docs/AGENT_CI.md), and the [Migration to v13](MIGRATING-TO-V13.md) notes. The tutorials are hands-on lessons that grow with every release, from [your first Java SBOM](docs/LESSON1.md) to [critiquing a finished BOM](docs/LESSON36.md); the full list lives in the documentation sidebar.

## Installing

> [!IMPORTANT]
> **The npm package was renamed in v13.** v13 and later are published as
> [`@cdxgen/cdxgen`][npmjs-cdxgen]. v12 and earlier are published as
> [`@cyclonedx/cdxgen`][npmjs-cdxgen-v12], which stays on npm and continues to
> receive fixes on the `release/12.0.x` branch until July 2027 (planned), but
> does not receive v13 features.
>
> Upgrading means changing the package name, not just the version:
>
> ```shell
> npm uninstall -g @cyclonedx/cdxgen
> npm install -g @cdxgen/cdxgen --ignore-scripts --min-release-age=2
> ```
>
> The `cdxgen` command, the CLI flags, and the container images are unchanged.
> If you import cdxgen as a library, update the specifier:
> `import { createBom } from "@cdxgen/cdxgen"`.

cdxgen is distributed three ways. The **standalone executables** and **container
images** are the recommended choice for CI, production, and any environment
where you want a self-contained tool with no Node.js dependency. The npm package
is an alternative when you already manage JavaScript tooling or need cdxgen as a
library. See [npm and JavaScript package managers](#npm-and-javascript-package-managers)
below.

Regardless of how you install, the following commands are available:

| Command         | Purpose                                                                                                              | Standalone GitHub release binary |
| --------------- | -------------------------------------------------------------------------------------------------------------------- | -------------------------------- |
| `cdxgen`        | Generate CycloneDX / SPDX BOMs from source, images, binaries, git URLs, or purls                                     | yes                              |
| `aibom`         | Generate CycloneDX AI/ML BOMs from source, Hugging Face URLs/purls, Modelfiles, or GGUF artifacts (`-t ai` defaults) | yes                              |
| `hbom`          | Generate a CycloneDX hardware BOM for the current host                                                               | yes (`hbom`, `hbom-slim`)        |
| `tracebom`      | Trace command execution to capture dynamic CBOM, cryptographic properties, software components, and services         | yes                              |
| `cdx-audit`     | Prioritize existing BOM dependencies for upstream supply-chain review using explainable risk signals                 | yes                              |
| `cdx-convert`   | Convert CycloneDX JSON to SPDX 3.0.1 JSON-LD                                                                         | yes                              |
| `cdx-sign`      | Sign BOMs with JSF signatures                                                                                        | yes                              |
| `cdx-validate`  | Validate BOMs and benchmark posture                                                                                  | yes                              |
| `cdx-verify`    | Verify BOM signatures                                                                                                | yes                              |
| `cdxi`          | Open the interactive REPL                                                                                            | no                               |
| `evinse`        | Add evidence, reachability, and service context                                                                      | no                               |
| `cbom`          | Alias for CBOM-oriented `cdxgen` defaults                                                                            | yes                              |
| `obom`          | Alias for `cdxgen -t os`                                                                                             | yes                              |
| `saasbom`       | Alias for SaaSBOM-oriented `cdxgen` defaults                                                                         | yes                              |
| `spdxgen`       | Alias for `cdxgen --format spdx`                                                                                     | use `cdxgen`                     |
| `cdxgen-secure` | `cdxgen` in secure mode, with dependency installation always off                                                     | use `cdxgen`                     |

Standalone GitHub release binaries are published for `cdxgen`, `cdxgen-slim`, `aibom`, `cbom`, `obom`, `saasbom`, `hbom`, `hbom-slim`, `cdx-audit`, `cdx-convert`, `cdx-sign`, `cdx-validate`, `cdx-verify`, and `tracebom`.

<details>
<summary>What the release binaries bundle, and what the companion commands do</summary>

`hbom` release binaries bundle both `@cdxgen/cdx-hbom` and the matching `@cdxgen/cdxgen-plugins-bin*` companion helpers for the target platform. `hbom-slim` keeps the dedicated hardware collector (`@cdxgen/cdx-hbom`) but omits the companion plugin bundle when you want the smallest single-file HBOM executable.

The `cbom` and `saasbom` release binaries bundle the Atom analysis stack (`@appthreat/atom` and `@appthreat/atom-parsetools`) plus protobuf export support (`@cdxgen/cdx-proto`, which installs `@bufbuild/protobuf`). As of atom 3, `cbom` and `saasbom` embed a native atom binary and need no JDK on linux-amd64, linux-arm64 (glibc), linux-amd64-musl, darwin-arm64, and windows-amd64. On the jar-kind triples (darwin-amd64, windows-arm64, and linux-arm64-musl), the embedded atom still runs on the JVM and requires Java 23 or newer. The bundled atom-parsetools includes the `parsa` platform package for the target, so the JavaScript and TypeScript type maps behind usage evidence are produced natively on every triple that has one. The `obom` release binary bundles the matching platform plugin package, pruned to runtime OS inventory helpers, plus the same protobuf export support. These aliases therefore support `--export-proto --proto-bin-file <file>` without requiring a separate npm install.

`cdx-audit` is designed to accelerate upstream dependency review with explainable, evidence-backed risk prioritization. It complements provenance, reproducibility, and manual investigation rather than replacing them. Beyond the basic `cdx-audit --bom bom.json` usage, it supports three reporters (`--report console|json|sarif`), scope selection (`--scope all|required`), trusted-publishing filters (`--include-trusted` and `--only-trusted`), and license policies via `--license-policy`. Non-zero exit codes on findings make it easy to gate CI pipelines. See the [cdx-audit guide](docs/CDX_AUDIT.md) for the full reference.

For AI-heavy repositories, cdxgen also supports an AI-BOM workflow via the `aibom` command or the `-t ai` project type aliases (`ai`, `aibom`, `ai-bom`). This emits AI service and model evidence and pairs naturally with the `ai-bom` BOM-audit category alias for governance, security, performance, AI-agent, and MCP findings.

For host inventories, `hbom --include-runtime` produces a merged HBOM + OBOM view with strict topology links such as interface-name, driver-module, storage/runtime (including Windows drive letters), and explicit secure-boot trust matches, plus a `host-topology` BOM audit pack for higher-confidence host findings. When the live hardware collector reports missing utilities or permission-sensitive enrichments, use `hbom diagnostics` (or inspect the derived `cdx:hbom:analysis:*` summary properties) before deciding whether a rerun with `--privileged` is justified. On Windows, `--privileged` only helps from an already-elevated session, and a non-administrator over SSH or WinRM is denied every WMI query; see [HBOM permissions](docs/PERMISSIONS.md#hbom-permissions).

</details>

### Standalone executables (recommended)

For a self-contained tool with no runtime dependencies, download a published
release asset and verify its hash before executing it. This is the recommended
method for CI and production use.

Common asset names:

- `cdxgen-linux-amd64`
- `cdxgen-linux-amd64-musl`
- `cdxgen-darwin-arm64`
- `cdxgen-windows-amd64.exe`
- `aibom-linux-amd64`
- `aibom-darwin-arm64`
- `aibom-windows-amd64.exe`
- `hbom-linux-amd64`
- `hbom-linux-amd64-slim`
- `hbom-darwin-arm64`
- `hbom-windows-amd64.exe`
- `cdx-audit-linux-amd64`
- `cdx-audit-darwin-arm64`
- `cdx-audit-windows-amd64.exe`
- `cdx-convert-*`, `cdx-sign-*`, `cdx-validate-*`, `cdx-verify-*`

#### Linux

```bash
VERSION="v13.13.0"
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
VERSION="v13.13.0"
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
$Version = "v13.13.0"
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
  - name: Download cdx-audit release binary
    env:
      GH_TOKEN: ${{ github.token }}
    run: |
      gh release download v13.13.0 \
        --repo cdxgen/cdxgen \
        --pattern 'cdx-audit-linux-amd64' \
        --pattern 'cdx-audit-linux-amd64.sha256'
      sha256sum -c cdx-audit-linux-amd64.sha256
      chmod +x cdx-audit-linux-amd64
      ./cdx-audit-linux-amd64 --help
```

Package managers that install the standalone executable with a single command:

If you are a [Homebrew][homebrew-homepage] user, you can install [cdxgen][homebrew-cdxgen] via:

```shell
$ brew install cdxgen
```

If you are a [Winget][winget-homepage] user on windows, you can also install cdxgen via:

```shell
winget install cdxgen
```

### Container images

You can also use the cdxgen container image with node, deno, or bun runtime versions.

The default version uses Node.js 26

```bash
docker run --rm -e CDXGEN_DEBUG_MODE=debug -v /tmp:/tmp -v $(pwd):/app:rw -t ghcr.io/cdxgen/cdxgen:latest -r /app -o /app/bom.json
```

To use the deno version, use `ghcr.io/cdxgen/cdxgen-deno` as the image name.

```bash
docker run --rm -e CDXGEN_DEBUG_MODE=debug -v /tmp:/tmp -v $(pwd):/app:rw -t ghcr.io/cdxgen/cdxgen-deno:latest -r /app -o /app/bom.json
```

For the bun version, use `ghcr.io/cdxgen/cdxgen-bun` as the image name.

```bash
docker run --rm -e CDXGEN_DEBUG_MODE=debug -v /tmp:/tmp -v $(pwd):/app:rw -t ghcr.io/cdxgen/cdxgen-bun:latest -r /app -o /app/bom.json
```

### npm and JavaScript package managers

The npm package is an alternative when you already have Node.js >= 24 available
or need cdxgen as a library. It is the least self-contained option because it
relies on a JavaScript runtime and optional native companions.

Install the npm package without the optional binary plugins for basic SBOM generation.

**npm**:

```shell
npm install -g @cdxgen/cdxgen --omit=optional --ignore-scripts --min-release-age=2
```

For a full and rich experience with support for multiple BOM types, remove `--omit=optional`.

```shell
npm install -g @cdxgen/cdxgen --ignore-scripts --min-release-age=2
```

The optional dependencies also decide how JavaScript and TypeScript usage evidence is computed. `@appthreat/atom-parsetools` 2.0.0 writes the type maps for that evidence with its `parsa` binary, which type checks with TypeScript 7's checker and runs about four times faster than the TypeScript 6 fallback. The binary ships as `@appthreat/parsa-<os>-<cpu>` platform packages for Linux and Windows on x64 and arm64 and for Apple silicon Macs, listed as optional dependencies, so a plain install brings the one matching the host. Intel Macs, and installs with `--omit=optional` (or pnpm's `--no-optional`), keep TypeScript 6 instead; astgen's own settings, such as `ASTGEN_TYPES` and `ASTGEN_NATIVE_BIN`, are documented in [atom-parsetools' ASTGEN.md](https://github.com/AppThreat/atom-parsetools/blob/main/docs/ASTGEN.md).

**pnpm**:

```shell
pnpm add -g @cdxgen/cdxgen --ignore-scripts --config.minimum-release-age=2880
```

**bun**:

```shell
bun install -g @cdxgen/cdxgen --ignore-scripts
```

To run cdxgen without installing (hotloading), use the [pnpm dlx](https://pnpm.io/cli/dlx) command.

```shell
corepack pnpm dlx @cdxgen/cdxgen --help
```

You can call any packaged command the same way:

```shell
corepack pnpm dlx --package=@cdxgen/cdxgen cdx-audit --help
corepack pnpm dlx --package=@cdxgen/cdxgen cdx-convert --help
corepack pnpm dlx --package=@cdxgen/cdxgen cdx-validate --help
corepack pnpm dlx --package=@cdxgen/cdxgen cdx-sign --help
corepack pnpm dlx --package=@cdxgen/cdxgen cdx-verify --help
corepack pnpm dlx --package=@cdxgen/cdxgen hbom --help
corepack pnpm dlx --package=@cdxgen/cdxgen hbom diagnostics --help
corepack pnpm dlx --package=@cdxgen/cdxgen evinse --help
corepack pnpm dlx --package=@cdxgen/cdxgen cdxi --help
```

cdxgen also runs under the [bun](https://bun.sh) runtime, including `bunx --bun @cdxgen/cdxgen`. Bun projects using a text lockfile (`bun.lock`) are supported as an SBOM target via the `bun` project type (`-t bun`); the legacy binary lockfile (`bun.lockb`) is not parsed, so regenerate a text lockfile with `bun install --save-text-lockfile`.

```shell
bun install -g @cdxgen/cdxgen --ignore-scripts
```

cdxgen also runs under the [deno](https://deno.com) runtime. Deno projects with a lockfile (`deno.lock`, versions 2 - 5) are supported as an SBOM target via the `deno` project type (`-t deno`); `jsr:` imports are recorded under the `@jsr` npm-compat scope, `npm:` imports as regular npm components and remote `https://` imports as generic components.

```shell
deno install --allow-read --allow-env --allow-run --allow-sys=uid,systemMemoryInfo,gid,homedir --allow-write --allow-net -n cdxgen "npm:@cdxgen/cdxgen/cdxgen"
```

In deno applications, cdxgen could be directly imported without any conversion.

```ts
import { createBom, submitBom } from "npm:@cdxgen/cdxgen@^13";
```

## Common workflows

| Goal                                                       | First command                                                                                               | Read next                                       |
| ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| Generate a BOM from the current repository                 | `cdxgen -o bom.json .`                                                                                      | [CLI Usage][docs-cli]                           |
| Generate a BOM from a git URL                              | `cdxgen -o bom.json https://github.com/example/project.git`                                                 | [CLI Usage][docs-cli]                           |
| Generate a BOM from a package URL                          | `cdxgen -o bom.json "pkg:npm/lodash@4.17.21"`                                                               | [CLI Usage][docs-cli]                           |
| Generate a dynamically traced CBOM for an application      | `tracebom --cmd "npm test" --trace-crypto -o cbom.json`                                                     | [Threat Model](docs/THREAT_MODEL.md)            |
| Generate and audit an AI-BOM from the current repository   | `cdxgen -r --include-formulation -o aibom.json --bom-audit --bom-audit-categories ai-bom .`                 | [AI-BOM Guide](docs/AI_BOM.md)                  |
| Scan a container image                                     | `cdxgen ghcr.io/owasp-dep-scan/depscan:nightly -o bom.json -t docker`                                       | [Server Usage][docs-server]                     |
| Audit a generated BOM for built-in supply-chain findings   | `cdxgen -o bom.json --bom-audit .`                                                                          | [BOM Audit](docs/BOM_AUDIT.md)                  |
| Prioritize an existing BOM for upstream risk-driven review | `cdx-audit --bom bom.json`                                                                                  | [cdx-audit](docs/CDX_AUDIT.md)                  |
| Re-audit a saved AI-BOM directly later                     | `cdx-audit --bom aibom.json --direct-bom-audit --categories ai-bom`                                         | [AI-BOM Guide](docs/AI_BOM.md)                  |
| Enrich and audit a Go BOM with Golem semantic evidence     | `evinse -i bom.json -o bom.evinse.json -l go /absolute/path/to/go/project`                                  | [Go Evinse with Golem](docs/GO_EVINSE_GOLEM.md) |
| Re-audit a saved OBOM or BOM directly later                | `cdx-audit --bom obom.json --direct-bom-audit --categories obom-runtime`                                    | [cdx-audit](docs/CDX_AUDIT.md)                  |
| Validate a BOM against structural and compliance checks    | `cdx-validate -i bom.json`                                                                                  | [cdx-validate](docs/CDX_VALIDATE.md)            |
| Convert CycloneDX JSON to SPDX JSON-LD                     | `cdx-convert -i bom.json -o bom.spdx.json`                                                                  | [cdx-convert](docs/CDX_CONVERT.md)              |
| Generate an OBOM for live-system triage                    | `obom -o obom.json --deep --bom-audit --bom-audit-categories obom-runtime`                                  | [OBOM lessons](docs/OBOM_LESSONS.md)            |
| Review an offline rootfs for hardening drift               | `cdxgen /absolute/path/to/rootfs -t rootfs -o bom.json --bom-audit --bom-audit-categories rootfs-hardening` | [BOM Audit](docs/BOM_AUDIT.md)                  |

Most BOM work follows the same path from source to a signed, reviewed document. Each step is optional, and every box is a command shipped with cdxgen.

```mermaid
flowchart LR
    src[Project, image, purl, or git URL] --> cdxgen[cdxgen or an alias such as cbom, obom, aibom]
    cdxgen --> evinse[evinse: evidence, reachability, memory safety]
    evinse --> audit[bom-audit and cdx-audit: findings and priorities]
    audit --> validate[cdx-validate: structural and compliance checks]
    validate --> sign[cdx-sign and cdx-verify: authenticity]
    sign --> convert[cdx-convert: SPDX output]
    convert --> publish[Dependency-Track or the Transparency Exchange API]
```

For the full option reference, use `cdxgen --help` or visit [CLI Usage][docs-cli]. Every companion command, from `cbom` to `spdxgen`, exposes the same built-in help.

## Common usage

The smallest useful run scans the current directory and writes `bom.json`.

```shell
cdxgen -o bom.json
```

The primary positional input is a local filesystem path (default: the current directory), a git URL that cdxgen clones before scanning, or a package URL (purl) that cdxgen resolves and then scans.

```shell
# Local path
cdxgen -o bom.json .

# Git URL
cdxgen -t java -o bom.json --git-branch main https://github.com/HooliCorp/java-sec-code.git

# Package URL (purl)
cdxgen -t js -o bom.json "pkg:npm/lodash@4.17.21"
```

For a Java project, cdxgen automatically detects maven, gradle, or sbt and builds the BOM accordingly. Pass `-p` to print the SBOM as a table, and `-r` to recursively generate a single BOM for a multi-language tree.

<details>
<summary>Input formats and generation options in depth</summary>

A forge tree URL that names a ref and subdirectory is cloned at that ref and scanned inside the subdirectory, so `https://github.com/owner/repo/tree/v1.2.0/src/app` scans `src/app` at the v1.2.0 tag. GitLab's `/-/tree/<ref>/<subdir>` and Bitbucket's `/src/<ref>/<subdir>` forms are read the same way, and `--git-branch` keeps priority over a ref spelled in the URL. This works anywhere cdxgen expects its primary source input, so a git URL can be used in place of `.` or any other local path.

A purl input is resolved to a repository, cloned, and scanned. Supported purl source types: `npm`, `pypi`, `gem`, `cargo`, `pub`, `golang` (resolved through the module host's go-import meta tag, the module proxy named by `GOPROXY`, or the structural github.com and bitbucket.org mapping; the repository recorded is the canonical one the meta tag or proxy names), `github`, `bitbucket`, `maven` (version required), `composer`, and `generic` (with `vcs_url` or `download_url` qualifier). Any other type, such as `nuget`, `hex`, `cocoapods`, `swift`, `conan` or `gitlab`, is refused by both modes.

> **Warning:** Repository URLs resolved from registries may be inaccurate or malicious. Review resolved sources before trusting generated output.

The default specification used by cdxgen is 1.7. To generate BOM for a different specification version, such as 1.6, pass the version number using the `--spec-version` argument. Accepted values are 1.6, 1.7, and 2.0. Versions 1.4 and 1.5 are only available as output downgrades, not as generation targets; generate at 1.6 or higher and then use `cdx-convert --to 1.5` for legacy consumers.

```shell
# 1.6 is supported by most tools
cdxgen -r -o bom.json --spec-version 1.6
```

Use repeated `--component-type` values to include only selected CycloneDX component types. This is a filter, not an inventory enabler: passing a type such as `machine-learning-model` does not enable machine-learning model discovery, and filtering to a type that the scan does not generate can produce an empty component list. The allowed values are validated against `--spec-version`; for example, `cryptographic-asset` requires 1.6 or newer, and unsupported component types are pruned during compatibility downgrades. The dedicated `cbom` command does not accept `--component-type`; use `cdxgen --include-crypto` for normal generation plus filtering.

```shell
cdxgen -t docker alpine:3.20 --spec-version 1.6 --component-type library --component-type data
```

For C or Python, cdxgen uses the bundled atom companion. On linux-amd64, linux-arm64 (glibc), linux-amd64-musl, darwin-arm64, and windows-amd64, atom ships as a native binary and needs no JDK. Only the jar-based triples (darwin-amd64, windows-arm64, and linux-arm64-musl) run atom on the JVM.

```shell
cdxgen -t c -o bom.json
```

On the jar-based triples, atom requires Java 23 or newer and is known to freeze with Java 8 or 11, so ensure a suitable version is installed and the JAVA_HOME environment variable is configured correctly. If in doubt, use the cdxgen container image.

</details>

## Universal SBOM

By passing the type argument `-t universal`, cdxgen could be forced to opportunistically collect as many components and services as possible by scanning all package, container, and Kubernetes manifests. The resulting SBOM could have over a thousand components, thus requiring additional triaging before use with traditional SCA tools.

## SBOM server

Invoke cdxgen with `--server` argument to run it in server mode. By default, it listens to port `9090`, which can be customized with the arguments `--server-host` and `--server-port`.

```shell
cdxgen --server
```

Or use the container image.

```bash
docker run --rm -v /tmp:/tmp -p 9090:9090 -v $(pwd):/app:rw -t ghcr.io/cdxgen/cdxgen -r /app --server --server-host 0.0.0.0
```

Use curl or your favorite tool to pass arguments to the `/sbom` route. Arguments can be passed either via the query string or as a JSON body; the [server usage][docs-server] page has the full reference.

<details>
<summary>Server request examples</summary>

Check the health endpoint to see whether the server is up.

```shell
curl "http://127.0.0.1:9090/health"
```

Scan a local path.

```shell
curl "http://127.0.0.1:9090/sbom?path=/Volumes/Work/sandbox/vulnerable-aws-koa-app&multiProject=true&type=js"
```

Scan a git repo.

```shell
curl "http://127.0.0.1:9090/sbom?url=https://github.com/HooliCorp/vulnerable-aws-koa-app.git&multiProject=true&type=js"
```

Pass credentials to authenticate.

```shell
curl "http://127.0.0.1:9090/sbom?url=https://<access_token>@github.com/some/repo.git&multiProject=true&type=js"
curl "http://127.0.0.1:9090/sbom?url=https://<username>:<password>@bitbucket.org/some/repo.git&multiProject=true&type=js"
```

POST the arguments as JSON.

```bash
curl -H "Content-Type: application/json" http://localhost:9090/sbom -XPOST -d $'{"url": "https://github.com/HooliCorp/vulnerable-aws-koa-app.git", "type": "nodejs", "multiProject": "true"}'
```

</details>

### Review-first dry runs

When you want to inspect what cdxgen would do before allowing side effects, use `--dry-run`.

```shell
cdxgen --dry-run -p -t js .
```

Dry-run mode keeps cdxgen read-only: it reads local files, blocks writes/exec/temp creation/cloning/submission, and prints an activity summary table for both beginners and power users. When available, the recorded activity data also captures archive extraction intent, command I/O volume, and followed symlink-resolution traces.

### Docker compose

```shell
git clone https://github.com/cdxgen/cdxgen.git
docker compose up
```

## War file support

cdxgen can generate a BOM file from a given war file.

```shell
# cdxgen -t java app.war
cdxgen app.war
```

## Resolving licenses

cdxgen can automatically query public registries such as maven, npm, or nuget to resolve the package licenses. This is a time-consuming operation and is disabled by default. To enable, set the environment variable `FETCH_LICENSE` to `true`, as shown. Ensure that `GITHUB_TOKEN` is set or provided by [built-in GITHUB_TOKEN in GitHub Actions][github-rate-limit], otherwise rate limiting might prevent license resolving.

```bash
export FETCH_LICENSE=true
```

## Dependency Tree

cdxgen can retain the dependency tree under the `dependencies` attribute for the package manifests listed below.

`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, Maven (pom.xml), Gradle, Scala SBT, Python (requirements.txt, setup.py, pyproject.toml, poetry.lock), .NET (packages.lock.json, project.assets.json, paket.lock, .nuspec/.nupkg), Go (go.mod), PHP (composer.lock), Ruby (Gemfile.lock), and Rust (Cargo.lock).

Installed Ruby gems that no `Gemfile.lock` describes get a partial tree. cdxgen reads the runtime dependencies from the gemspecs under `specifications/`, without running Ruby, and links a gem to a dependency only when exactly one gem installed in the same gem home satisfies the requirement. A requirement that no installed version or several versions satisfy adds no edge, and development dependencies are never linked. A gem home inside a directory that has a `Gemfile.lock`, or outside the scanned directory when there is one, is left as the lockfile describes it.

## Plugins

`cdxgen` can be extended with external binary plugins to support more SBOM use cases. These are installed as optional dependencies and can be used without a global install.

```shell
pnpm dlx @cdxgen/cdxgen-plugins-bin
```

## Coding agent plugin

The cdxgen toolkit is also packaged as a plugin for coding agents, so agents drive the correct command and flags, including the dry-run-first and no-auto-install safety constraints, instead of guessing. It is meant for Claude Code, OpenAI Codex, the GitHub Copilot CLI and app, Cursor, Gemini CLI, Kiro and opencode, and has been tried in Claude Code and Codex so far.

```shell
claude plugin marketplace add cdxgen/cdxgen
claude plugin install cdxgen@cdxgen-plugins
```

```shell
codex plugin marketplace add cdxgen/cdxgen
codex plugin add cdxgen@cdxgen-plugins
```

It ships skills covering SBOM generation, container and rootfs scans, OBOM/HBOM, CBOM, AI-BOM and MCP inventory, BOM auditing, signing, validation, conversion, evidence enrichment, runtime tracing, and Dependency-Track publishing. See [agent-plugin/README.md](agent-plugin/README.md) and the [installation guide](docs/AGENT_PLUGINS.md) for each client. To run cdxgen through an agent in GitHub Actions, see the [agent CI recipes](docs/AGENT_CI.md).

## Rust accelerator (cdxrs)

cdxgen ships with an optional Rust accelerator binary, `cdxrs`, which speeds up hot paths such as registry metadata lookups where available. Use the `--rust` and `--no-rust` arguments to toggle it, or set the environment variable `CDXGEN_RS_DISABLE=all` to force the JavaScript path. See the [cdxrs protocol](./docs/CDXRS_PROTOCOL.md) document for implementation details.

## Metadata cache

cdxgen caches registry metadata on disk to speed up repeat runs. Use the `cdxgen cache <info|clear>` subcommand to inspect or purge the cache, the `--cache` and `--cache-ttl` arguments to control it per run, or the `CDXGEN_NO_CACHE` and `CDXGEN_CACHE_TTL` environment variables for the same effect.

## Docker / OCI container support

`docker` type is automatically detected based on the presence of values such as `sha256` or `docker.io` prefix etc in the path.

```shell
cdxgen odoo@sha256:4e1e147f0e6714e8f8c5806d2b484075b4076ca50490577cdf9162566086d15e -o /tmp/bom.json
```

You can also pass `-t docker` with repository names. Only the `latest` tag would be pulled if none was specified.

```shell
cdxgen shiftleft/scan-slim -o /tmp/bom.json -t docker
```

For offline or staged scans, point cdxgen at a locally reconstructed root filesystem directory. The container pipeline accepts `-t docker`, `-t rootfs`, or `-t oci-dir` for this mode.

```shell
cdxgen /tmp/remote_target -o /tmp/bom.json -t rootfs
```

With the packaged helpers installed, rootfs and container BOMs gain repository trust-source components, deep keyring / CA-store `cryptographic-asset` components, native CycloneDX origin fields such as `supplier`, `manufacturer`, and `authors` for OS package trust metadata, plus additional package trust-state properties such as `PackageArchitecture`, `PackageSource`, and `PackageStatus`.

You can also pass the .tar file of a container image.

```shell
docker pull shiftleft/scan-slim
docker save -o /tmp/slim.tar shiftleft/scan-slim
podman save -q --format oci-archive -o /tmp/slim.tar shiftleft/scan-slim
cdxgen /tmp/slim.tar -o /tmp/bom.json -t docker
```

<details>
<summary>Podman in rootless mode, and WSL Containers on Windows</summary>

#### Podman in rootless mode

Set up podman in either [rootless][podman-github-rootless] or [remote][podman-github-remote] mode, and start the podman socket required for API access on Linux.

```shell
systemctl --user enable --now podman.socket
systemctl --user start podman.socket
podman system service -t 0 &
```

#### WSL Containers (wslc) on Windows

On Windows, Docker Desktop is optional when [WSL Containers][wsl-containers-docs] is available. cdxgen automatically uses the `wslc` CLI (included with WSL 2.9.3 or higher) to pull, inspect, and export images whenever the docker CLI is not installed, so image scans such as the below work with just WSL:

```shell
wsl --update
cdxgen alpine:latest -t oci -o bom.json
```

Set `DOCKER_CMD=wslc` to prefer wslc even when a docker CLI is installed. See [Generating container SBOM on Windows](./ADVANCED.md#generating-container-sbom-on-windows) for requirements, including the nested virtualization needed when Windows itself runs inside a VM.

</details>

## Generate OBOM for a live system

You can use the `obom` command to generate an OBOM for a live system or a VM for compliance and vulnerability management purposes. Linux, Windows, and macOS are supported in this mode, though some macOS tables require elevated privileges and Full Disk Access.

```shell
# obom is an alias for cdxgen -t os
obom
# cdxgen -t os
```

This feature is powered by osquery, which is [installed](https://github.com/cdxgen/cdxgen-plugins-bin/blob/main/build.sh#L8) along with the binary plugins. cdxgen opportunistically detects as many components, apps, and extensions as possible using the platform-specific default queries under `data/queries*.json`. The Linux profile includes dedicated `sysctl_hardening` and `mount_hardening` snapshots, GTFOBins enrichment for privileged and network-active runtime rows, Secure Boot certificate inventory, and improved npm package discovery.

<details>
<summary>Trust enrichment with the optional trustinspector helper</summary>

When the optional `trustinspector` helper is available, OBOM collection also carries macOS code-signing authority, team ID, and notarization assessment metadata for discovered application paths, Windows Authenticode signer and timestamp metadata for discovered executable paths, and the Windows WDAC active-policy inventory. Path inspection is batched, so large host inventories keep their trust metadata instead of stopping at the first few hundred paths.

</details>

Container and rootfs BOMs also summarize how many executable and shared-library file components were discovered outside OS package ownership. Look for `cdx:container:unpackagedExecutableCount` and `cdx:container:unpackagedSharedLibraryCount` in metadata, or use `.unpackagedbins` and `.unpackagedlibs` in `cdxi` for an interactive pivot.

The process would take several minutes and result in an SBOM file with thousands of components of various types, such as operating-system, device-drivers, files, and data.

For practical SOC/IR and compliance workflows, see the dedicated [OBOM lessons](./docs/OBOM_LESSONS.md). For macOS-specific setup and permission caveats, see [OBOM macOS troubleshooting](./docs/OBOM_MACOS_TROUBLESHOOTING.md). For compact before/after examples of the new trust metadata, see [Trust enrichment BOM diff examples](./docs/TRUST_ENRICHMENT_DIFF.md).

## Generate Cryptography Bill of Materials (CBOM)

Use the `cbom` alias to generate a CBOM. One document combines four kinds of evidence: algorithm inventory from source analysis (JavaScript and TypeScript `node:crypto`, WebCrypto, and JWT call sites, plus Java, Go, Python, Rust, Kotlin, .NET, and Scala flows through the evidence tools), certificates and key material from keystores, PEM bundles, and JWK files, protocol and infrastructure configuration from nginx, Apache, OpenSSL, `java.security`, OpenSSH, strongSwan, HAProxy, OpenVPN, WireGuard, Terraform, Kubernetes, cert-manager, Envoy, Istio, and cloud TLS policies, and signing provenance from Sigstore bundles and npm and PyPI provenance statements.

```shell
cbom -t java
# cdxgen -t java --include-crypto -o bom.json .

# Add source-derived crypto algorithms for a JS or TS project
cdxgen --include-crypto -o bom.json /absolute/path/to/js-project

# Scan library internals under node_modules too, attributed to each package
cdxgen --include-crypto --include-crypto-node-modules -o bom.json .
```

Every algorithm use keeps one identity across producers, with post-quantum parameter sets and security levels on the post-quantum families, and each key material sighting carries its origin, scope, and encryption state as public facts; private keys never enter the BOM.

When reviewing the result in `cdxi`, use `.cryptos` for the full cryptographic asset view, `.certs` and `.certchain` for certificates and their issuer chains, `.pqc` for the post-quantum migration view grouped by the six actions of the NSA advisory, and `.cryptocsv` to export one row per algorithm use. `.pqcdiff` compares the loaded CBOM with an earlier one, which is how a migration measures its own progress.

The CBOM carries the facts the audit and validation layers grade. The opt-in `cbom-pqc` category (`--bom-audit --bom-audit-categories cbom-pqc`, with `--bom-audit-policy nist-ir-8547` or `cnsa-2.0`) reports migration findings per advisory action, and `cdx-validate --benchmark cbom-completeness` checks that the document answers what a migration plan depends on. See [PQC migration](./docs/PQC_MIGRATION.md) for the workflow and the [CBOM guide](./docs/CBOM_CERTIFICATES.md) for the certificate and key model.

### Scanning a purl in artifact mode

A purl passed as the scan source is scanned in artifact mode by default. cdxgen downloads the artifact the registry publishes for the purl's exact version, digests the bytes locally, and compares the digest with the hash the registry documents. A mismatch aborts the scan, so a BOM is never produced from a tampered artifact. The verified archive is extracted into a temporary directory and scanned there, so an npm package scan sees the published tarball instead of the repository, without its development files, and a maven package scan describes the jar itself instead of falling back to the repository's default branch. Artifact lookups reuse the `NPM_URL`, `PYPI_URL`, `RUBYGEMS_V1_URL`, `RUBYGEMS_V2_URL`, `RUST_CRATES_URL`, `PUB_DEV_URL`, `PACKAGIST_URL`, `MAVEN_CENTRAL_URL` and `MAVEN_CENTRAL_MIRROR` overrides the registry lookups already honor.

Artifact mode reads purls of the types `npm`, `pypi`, `maven`, `cargo`, `gem`, `composer` and `pub`. `pkg:maven/org.bouncycastle/bcprov-jdk18on@1.80` scans the published jar, and a purl without a version stands for the latest stable release the registry names. Purl types that are already source references (`github`, `bitbucket`, `generic`) and `golang` are scanned from a repository, and `--purl-source repo` resolves the purl to a repository and clones it for every type that has one. A repository-mode scan keeps the input purl on `metadata.component` as well, and records the resolved repository, the git ref that was checked out and the package directory inside a multi-module clone in the `cdx:purl:repository`, `cdx:purl:ref` and `cdx:purl:directory` properties (documented in [CUSTOM_PROPERTIES.md](./docs/CUSTOM_PROPERTIES.md)).

The generated BOM keeps the input purl as `metadata.component`, whatever manifests the artifact carries, and records the download on it: the `cdx:purl:registry`, `cdx:purl:artifactFile` and `cdx:purl:artifactSha256` properties (documented in [CUSTOM_PROPERTIES.md](./docs/CUSTOM_PROPERTIES.md)) name the registry, the release file and its SHA-256, and the verified digests, hex-encoded, sit in `hashes[]` of the same component. The temporary directories are removed after the scan. A `CDXGEN_ALLOWED_PATHS` allow-list must include the temporary directory for command line artifact scans when it is configured; the server scans the extracted directory the way it scans a clone.

```shell
# Scan the published PyJWT release (default artifact mode)
cbom 'pkg:pypi/pyjwt@2.10.1'

# Scan the published Bouncy Castle jar instead of cloning its repository
cbom 'pkg:maven/org.bouncycastle/bcprov-jdk18on@1.80'

# Restore the previous repository-cloning behavior
cbom 'pkg:maven/org.bouncycastle/bcprov-jdk18on@1.80' --purl-source repo
```

## Generating SaaSBOM and component evidences

See [evinse mode](./ADVANCED.md) in the advanced documentation.

---

## BOM signing

cdxgen signs BOMs with the JSON Signature Format (JSF) and supports granular signatures (signing individual components, services, and annotations), parallel multi-signatures (`signers`), and sequential signature chains (`chain`).

To enable automatic signing during BOM generation, set the following environment variables:

- `SBOM_SIGN_ALGORITHM`: JSF Algorithm. Examples: `RS512`, `ES256`, `Ed25519`, `HS256`. It must match the key type.
- `SBOM_SIGN_PRIVATE_KEY`: Location of the private key (PEM format), or of the shared secret for `HS256`, `HS384`, and `HS512`
- `SBOM_SIGN_PUBLIC_KEY`: Optional. Location of the public key to embed. It must belong to the private key.
- `SBOM_SIGN_MODE`: Optional. Signature mode (`replace`, `signers`, `chain`). Default is `replace`.

To quickly generate a test key pair for `SBOM_SIGN_ALGORITHM` and sign your first BOM, you can run cdxgen with the `--generate-key-and-sign` argument.

When signing is configured (`SBOM_SIGN_ALGORITHM` plus a private key), cdxgen signs the BOM it writes, prints, or submits to Dependency-Track, and exits with status 1 if it cannot sign it, including when the key file is missing. A private key without `SBOM_SIGN_ALGORITHM` leaves the BOM unsigned and prints a warning; set `SBOM_SIGN_ALGORITHM=none` to opt out explicitly.

BOMs signed with cdxgen 13.2.0 or earlier must be re-signed with the current `cdx-sign` before they verify. See [cdx-sign](docs/CDX_SIGN.md#re-signing-boms-from-earlier-releases).

<details>
<summary>Advanced signing, validation, and verification commands</summary>

For complex supply chain orchestration, use the bundled `cdx-sign` CLI. It lets multiple entities (for example a Builder and an Auditor) co-sign an existing BOM without modifying its original data.

```shell
# Append a parallel multi-signature (Auditor co-signing) after checking the Builder's signature
# Note: Granular component signing is disabled to preserve the Builder's original signature payload.
cdx-sign -i bom.json -k auditor_private.pem -a ES256 --key-id "auditor-qa" --mode signers --no-sign-components --verify-existing-with builder_public.pem
```

Use the bundled `cdx-validate` command to validate CycloneDX BOMs against structural, deep, and compliance checks. The [cdx-validate guide](./docs/CDX_VALIDATE.md) has the usage and the benchmark catalog.

Use the bundled `cdx-verify` command to check BOM signatures. By default, `cdx-verify` performs strict deep verification: it mathematically validates the top-level BOM signature and the signatures of every nested component, service, and annotation against the provided public key. The [signing lesson](./docs/LESSON6.md) walks through the sign and verify commands.

```shell
# Perform strict deep verification (default)
cdx-verify -i bom.json --public-key public.key

# Verify ONLY the top-level root signature (useful for verifying a multi-signer who didn't sign nested components)
cdx-verify -i bom.json --public-key auditor_public.key --no-deep

# Require every co-signer
cdx-verify -i bom.json --public-key builder_public.key --public-key auditor_public.key --require-all
```

Both tools also run through pnpm without a global install:

```shell
pnpm dlx @cdxgen/cdxgen cdx-verify -i bom.json --public-key public.key
pnpm dlx @cdxgen/cdxgen cdx-sign -i bom.json -k private.key
```

</details>

---

## Automatic usage detection

For node.js projects, lock files are parsed initially, so the SBOM would include all dependencies, including dev ones. An AST parser powered by babel-parser is then used to detect packages that are imported and used by non-test code. Such imported packages would automatically set their scope property to `required` in the resulting SBOM. A package with no observed usage keeps the scope from the lock file, since packages loaded from configuration, bundler entrypoints, stylesheets, or plugins are invisible to import analysis. A package imported only for its TypeScript types is scoped `excluded`, and a package that only such packages depend on is scoped `optional`. You can turn off this analysis by passing the argument `--no-babel`. Scope property would then be set based on the `dev` attribute in the lock file.

Single-file component frameworks are handled natively by this analysis: `.vue` and `.svelte` templates are segmented position-preservingly so script imports recover with correct file and line evidence. For Svelte and SvelteKit, cdxgen also collects framework usage signals: SvelteKit virtual modules such as `$app/stores` are attributed to `@sveltejs/kit`, `$lib/*` imports resolve through `kit.alias`, `svelte.config.js` adapters and preprocessors are recorded, CSS preprocessor packages implied by `<style lang="...">` blocks are captured together with their `@use`/`@import` package references, npm script executables such as `svelte-kit sync` and `svelte-check` are listed, and rune usage (`$state`, `$derived`, ...) marks `svelte` required even in components that never import it. This works in every installation; when the optional `@appthreat/atom-parsetools` package is present, template expressions also contribute usage occurrences.

This attribute can be later used for various purposes. For example, [dep-scan][depscan-github] uses this attribute to prioritize vulnerabilities. Unfortunately, tools such as dependency track, do not include this feature and might over-report the CVEs.

With the argument `--required-only`, you can limit the SBOM only to include packages with the scope "required", commonly called production or non-dev dependencies. Combine with `--no-babel` to limit this list to only non-dev dependencies based on the `dev` attribute being false in the lock files.

For go, `go list -deps` lists the modules the project's packages import, and a module is scoped `required` when go.mod requires it directly and `optional` when the requirement is `// indirect`. Modules that only `vendor/modules.txt` adds, for tests, other platforms or unset build tags, are `optional`. With `USE_GOSUM=true`, `go mod why` scopes each go.sum module instead: `required` when the module or workspace its go.sum belongs to needs it, tests and every platform included, and `optional` when go reports that none does. If `go mod why` fails, or cannot download the sources it reads, no module of that go.sum is scoped `optional`. For php, composer lock file is parsed to distinguish required (packages) from optional (packages-dev).

## Automatic services detection

cdxgen can automatically detect names of services from YAML manifests such as docker-compose, Kubernetes, or Skaffold manifests. These would be populated under the `services` attribute in the generated SBOM. With [evinse](./ADVANCED.md), additional services could be detected by parsing common annotations from the source code.

## Conversion to SPDX format

For direct conversion of an existing CycloneDX JSON BOM to SPDX JSON-LD, use
the bundled `cdx-convert` command:

```shell
cdx-convert -i bom.json -o bom.spdx.json
```

`cdx-convert` currently supports CycloneDX 1.6, 1.7, and 2.0 inputs, accepts and
produces protobuf, and exports SPDX 3.0.1 JSON-LD. The `--to` argument accepts
either `spdx` or a CycloneDX spec version (1.5, 1.6, or 1.7) for
CycloneDX-to-CycloneDX cross-version conversion, which is also the recommended
way to produce 1.5 output for legacy consumers.

Use `cdxgen --format spdx` (or `--format cyclonedx,spdx`) when generating BOMs.
Use the [CycloneDX CLI][cyclonedx-cli-github] tool for advanced use cases such
as diff and merging.

To distribute BOMs through the Transparency Exchange API (TEA), use the
`--tea-fetch` and `--tea-publish` arguments. See the [TEA lesson](docs/LESSON20.md)
for usage.

## Including .NET Global Assembly Cache dependencies in the results

For `dotnet` and `dotnet-framework`, SBOM could include components without a version number. Often, these components begin with the prefix `System.`.

Global Assembly Cache (GAC) dependencies (System Runtime dependencies) must be made available in the build output of the project for version detection. A simple way to have the dotnet build copy the GAC dependencies into the build directory is to place the file `Directory.Build.props` into the root of the project and ensure the contents include the following:

```
<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
<ItemDefinitionGroup>
  <Reference>
    <Private>True</Private>
  </Reference>
</ItemDefinitionGroup>
</Project>
```

Then, run cdxgen cli with the `--deep` argument.

## License

Permission to modify and redistribute is granted under the terms of the Apache 2.0 license. See the [LICENSE][github-license] file for the full license.

## Integration as library

cdxgen is [ESM only](https://gist.github.com/sindresorhus/a39789f98801d908bbc7ff3ecc99d99c) and could be imported and used with both deno and Node.js >= 24

Minimal example:

```ts
import { createBom, submitBom } from "npm:@cdxgen/cdxgen@^13";
```

See the [Deno Readme](./contrib/deno/README.md) for detailed instructions.

```javascript
import { createBom, submitBom } from "@cdxgen/cdxgen";
const bomNSData = await createBom(filePath, options);
if (!bomNSData.bomJson) {
  // No BOM was produced. exportFailure names the cause, such as a path that
  // does not exist or cannot be read, or an image that cannot be exported.
  throw new Error(bomNSData.exportFailure || "No BOM was produced");
}
// Submission to dependency track server
const dbody = await submitBom(args, bomNSData.bomJson);
```

On the command line, a path that does not exist or cannot be read ends the run with exit code 1, and so does a scan that produces no BOM. When `-t` names a project type that finds nothing in an existing path, cdxgen writes an empty BOM with the scanned project as its subject and exits 0. In server mode, such a scan answers 422 with the reason.

## Contributing

Please check out our [open issues][github-contribute] if you are interested in helping. Reproducible labs, gap analyses, adversarial reviews of what has landed, and performance profiles on real projects help the project most, and each has its own issue form. The [contributing guide](https://github.com/cdxgen/.github/blob/main/CONTRIBUTING.md#what-helps-the-project-most) explains why, the [lab format](https://github.com/cdxgen/.github/blob/main/labs/README.md) describes what a lab holds, and the [examples](https://github.com/cdxgen/.github/blob/main/labs/EXAMPLES.md) show reports from the community that were fixed quickly.

### Codeberg Mirror

The project is mirrored on [Codeberg](https://codeberg.org/cdxgen/cdxgen). Users can clone the repository using the following URL:

```shell
git clone https://codeberg.org/cdxgen/cdxgen.git
```

The maintainers accept Pull Requests (PRs) against the Codeberg repository.

> **Note:** The Codeberg repository is currently synced manually from GitHub.

Before raising a PR, please run the following commands.

```shell
corepack enable pnpm
pnpm install:frozen
# Generate types using jsdoc syntax
pnpm run gen-types
# Run biomejs formatter and linter with auto fix
pnpm run lint
# Run poku tests
pnpm test
```

### Testing main branch

Use `pnpm add -g` command to quickly test the main branch.

```shell
corepack pnpm bin -g
corepack pnpm setup
corepack pnpm add -g https://github.com/cdxgen/cdxgen
cdxgen --help
```

### Testing main branch (No Global Install)

To quickly test the latest main branch without installing globally, you can use `pnpm` in a local or temporary environment.

```shell
corepack enable
pnpm install --prefer-offline
pnpm dlx cdxgen --help
```

## Sponsors

<div style="display: flex; align-items: center; gap: 20px;">
  <img src="./docs/_media/GithubLogo-LightBg.png" width="180" height="180">
  <img src="./docs/_media/MicrosoftLogo.png" width="180" height="180">
</div>

Some features are funded through [NGI Zero Core](https://nlnet.nl/core), a fund established by [NLnet](https://nlnet.nl) with financial support from the European Commission's [Next Generation Internet](https://ngi.eu) program. Learn more at the [NLnet project page](https://nlnet.nl/project/OWASP-dep-scan).

[<img src="https://nlnet.nl/logo/banner.png" alt="NLnet foundation logo" width="20%" />](https://nlnet.nl)
[<img src="https://nlnet.nl/image/logos/NGI0_tag.svg" alt="NGI Zero Logo" width="20%" />](https://nlnet.nl/core)

cdxgen is an OWASP Foundation production project.

[<img src="https://owasp.org/assets/images/logo.png" width="20%" />](https://owasp.org)

## cdxgen badge

Copy the below block to your markdown files to show your support for cdxgen.

```markdown
[![SBOM](https://img.shields.io/badge/SBOM-with_%E2%9D%A4%EF%B8%8F_by_cdxgen-FF753D)](https://github.com/cdxgen/cdxgen)
```

<!-- LINK LABELS -->
<!-- Badges -->

[badge-github-contributors]: https://img.shields.io/github/contributors/cdxgen/cdxgen
[badge-github-license]: https://img.shields.io/github/license/cdxgen/cdxgen
[badge-github-releases]: https://img.shields.io/github/v/release/cdxgen/cdxgen
[badge-jsr]: https://img.shields.io/jsr/v/%40cdxgen/cdxgen
[badge-npm]: https://img.shields.io/npm/v/%40cdxgen%2Fcdxgen
[badge-npm-downloads]: https://img.shields.io/npm/dy/%40cdxgen%2Fcdxgen
[badge-swh]: https://archive.softwareheritage.org/badge/origin/https://github.com/cdxgen/cdxgen/

<!-- cdxgen github project -->

[github-contribute]: https://github.com/cdxgen/cdxgen/contribute
[github-contributors]: https://github.com/cdxgen/cdxgen/graphs/contributors
[github-license]: https://github.com/cdxgen/cdxgen/blob/master/LICENSE
[github-releases]: https://github.com/cdxgen/cdxgen/releases

<!-- cdxgen documentation site -->

[docs-homepage]: https://cdxgen.github.io/cdxgen
[docs-advanced-usage]: https://cdxgen.github.io/cdxgen/#/ADVANCED
[docs-cli]: https://cdxgen.github.io/cdxgen/#/CLI
[docs-env-vars]: https://cdxgen.github.io/cdxgen/#/ENV
[docs-permissions]: https://cdxgen.github.io/cdxgen/#/PERMISSIONS
[docs-project-types]: https://cdxgen.github.io/cdxgen/#/PROJECT_TYPES
[docs-server]: https://cdxgen.github.io/cdxgen/#/SERVER
[docs-support]: https://cdxgen.github.io/cdxgen/#/SUPPORT

<!-- web links-->

[cyclonedx-cli-github]: https://github.com/CycloneDX/cyclonedx-cli
[depscan-github]: https://github.com/owasp-dep-scan/dep-scan
[github-rate-limit]: https://docs.github.com/en/rest/overview/rate-limits-for-the-rest-api#primary-rate-limit-for-github_token-in-github-actions
[homebrew-homepage]: https://brew.sh
[homebrew-cdxgen]: https://formulae.brew.sh/formula/cdxgen
[winget-homepage]: https://learn.microsoft.com/en-us/windows/package-manager/winget/
[jsr-cdxgen]: https://jsr.io/@cdxgen/cdxgen
[librariesio]: https://libraries.io/npm/@cdxgen%2Fcdxgen
[npmjs-cdxgen]: https://www.npmjs.com/package/@cdxgen/cdxgen
[npmjs-cdxgen-v12]: https://www.npmjs.com/package/@cyclonedx/cdxgen
[podman-github-rootless]: https://github.com/containers/podman/blob/master/docs/tutorials/rootless_tutorial.md
[podman-github-remote]: https://github.com/containers/podman/blob/master/docs/tutorials/mac_win_client.md
[wsl-containers-docs]: https://learn.microsoft.com/en-us/windows/wsl/wsl-container
[swh-cdxgen]: https://archive.softwareheritage.org/browse/origin/?origin_url=https://github.com/cdxgen/cdxgen
