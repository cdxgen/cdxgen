# BOM Audit

cdxgen includes a built-in, post-generation BOM audit engine that evaluates your CycloneDX SBOM against a set of security and supply-chain rules. The engine uses [JSONata](https://jsonata.org/) expressions to query the BOM structure and [YAML rule files](https://github.com/CycloneDX/cdxgen/tree/master/data/rules) to define what constitutes a finding.

## Quick start

```bash
# Generate an SBOM with audit findings
cdxgen -o bom.json --bom-audit

# Audit with only CI permission rules
cdxgen -o bom.json --bom-audit --bom-audit-categories ci-permission

# Audit an Electron ASAR release artifact
cdxgen -t asar -o bom.json --bom-audit --bom-audit-categories asar-archive /absolute/path/to/app.asar

# Audit an offline rootfs for hardening drift
cdxgen /absolute/path/to/rootfs -t rootfs -o bom.json --bom-audit --bom-audit-categories rootfs-hardening

# Generate and audit a host HBOM with the built-in HBOM rule packs
cdxgen -t hbom -o hbom.json --bom-audit .

# Generate and audit the BOM of a firmware image
cdxgen -t firmware -o firmware.json --bom-audit /absolute/path/to/firmware.bin

# Audit a saved firmware BOM
cdx-audit --bom firmware.json --direct-bom-audit --categories firmware

# Generate and audit an AI/ML BOM with the preferred AI-BOM alias
cdxgen -r --include-formulation -o aibom.json --bom-audit --bom-audit-categories ai-bom .

# Audit only the security-focused HBOM rules
cdxgen -t hbom -o hbom.json --bom-audit --bom-audit-categories hbom-security .

# Generate and audit a merged HBOM + OBOM host view
cdxgen -t hbom --include-runtime -o host-view.json --bom-audit .

# Audit only the host-topology correlation rules
cdxgen -t hbom --include-runtime -o host-view.json --bom-audit --bom-audit-categories host-topology .

# Audit a previously generated HBOM with the full HBOM alias pack
cdx-audit --bom hbom.json --direct-bom-audit --categories hbom

# Re-audit a saved AI-BOM later
cdx-audit --bom aibom.json --direct-bom-audit --categories ai-bom

# Audit with high-severity findings only
cdxgen -o bom.json --bom-audit --bom-audit-min-severity high

# Add your own rules directory
cdxgen -o bom.json --bom-audit --bom-audit-rules-dir ./my-rules

# Predictive audit only required npm/PyPI dependencies
cdxgen -o bom.json --bom-audit --bom-audit-scope required

# Include packages that already have trusted publishing metadata
cdxgen -o bom.json --bom-audit --bom-audit-include-trusted

# Audit only trusted-publishing-backed packages
cdxgen -o bom.json --bom-audit --bom-audit-only-trusted

# Audit a Go Evinse BOM enriched with Golem semantic properties
cdx-audit --bom bom.evinse.json --direct-bom-audit --categories golem
```

For Go projects, run `evinse -l go --deep` or `evinse -l go --with-data-flow --golem-dataflow crypto` before `cdx-audit` when you want Golem data-flow and crypto-flow properties such as `cdx:golem:dataFlowSliceCount`, `cdx:golem:cryptoDataFlow`, and `cdx:golem:cryptoDataFlowCount` to participate in review and prioritization.

> **Note:** `cdxgen` supports reading both OCI Referrers and BuildKit `in-toto` attestations natively. When working with container images, you can directly pass the OCI image reference to tools like `cdx-validate` and `cdx-verify` to automatically fetch and evaluate attached SBOMs.

> **Note:** `--bom-audit` automatically enables `--include-formulation` to collect CI/CD workflow data. For AI/ML scans, the discovered AI and agentic inventory is written to the top-level `components[]` and `services[]`. The formulation section may include sensitive data such as emails and environment details. Always review the generated SBOM before distribution.

## Dry-run mode

`--bom-audit` works with `--dry-run`, but the two audit layers behave differently:

- **Formulation audit** continues to run normally because it evaluates the already-generated BOM in memory.
- **Predictive dependency audit** switches to planning mode. cdxgen still selects candidate npm/PyPI/Cargo targets, but it does not fetch registry metadata, clone upstream repositories, or generate child SBOMs.

The categories that work best in dry-run mode are the formulation-centric ones:

- `asar-archive`
- `ai-agent`
- `ai-bom` (alias for `ai-governance,ai-security,ai-performance,ai-agent,mcp-server`)
- `ai-inventory` (alias for `ai-agent,mcp-server`)
- `ai-oversight`
- `ai-provenance` (alias for `ai-provenance,ai-oversight`)
- `cargo` (alias for `cargo-security,cargo-compliance`), also available as `rust`
- `cargo-security`
- `cargo-compliance`
- `cbom` (alias for `cbom-security,cbom-compliance`)
- `cbom-compliance`
- `cbom-pqc` (opt-in only; a default audit never activates it, `--bom-audit-categories cbom-pqc` or `cdx-audit --categories cbom-pqc` does)
- `cbom-security`
- `go-security`
- `php-security`
- `brotli-security`
- `chrome-extension`
- `ci-permission`
- `container-risk`
- `dependency-source`
- `golem-security`
- `golem-performance`
- `golem-compliance`
- `scala-security`
- `scala-compliance`
- `rusi-security`
- `kosi-security`
- `firmware-security` (only FWS-007, since a dry run does not read the image)
- `hbom-security`
- `hbom-performance`
- `hbom-compliance`
- `host-topology`
- `internal-packages`
- `mcp-server`
- `obom-runtime`
- `vscode-extension`

The `cargo` rules read the `cdx:cargo:*` properties cdxgen emits for Rust projects. The native-library rules - `CARGO-SEC-001`, `CARGO-SEC-002`, `CARGO-SEC-003` and `CARGO-COMP-001` - depend on the `links` and resolved-feature evidence that only `cargo metadata` provides, so generate the BOM with `--deep` before auditing it, otherwise those rules have nothing to assert on. `CARGO-SEC-004` and `CARGO-SEC-005` also look at `formulation.components`, because a build dependency and a proc-macro crate are moved there rather than staying in the assembly.

`package-integrity` is only partially covered in dry-run mode. Rules that can be evaluated from the current BOM still run, but predictive upstream analysis is intentionally skipped. `asar-archive` rules are mostly dry-run friendly because cdxgen can still read ASAR headers and file contents natively, recurse into nested archives, and evaluate Electron header-signing metadata in memory, but embedded npm install-script findings remain partial because temp extraction is still blocked.

Built-in BOM audit rules now declare an explicit `dry-run-support` tag with one of these values:

- `full`: the rule is expected to evaluate normally in dry-run mode
- `partial`: the rule can still match, but dry-run BOM generation may omit some supporting metadata
- `no`: the rule depends on metadata that dry-run intentionally does not collect

When you run `cdxgen --bom-audit --dry-run`, the BOM audit summary reports how many of the active rules are tagged `no` and how many are tagged `partial`.
If the summary reports any `partial` or `no` rules, treat the dry-run result as coverage guidance only and re-run without `--dry-run` before treating a clean result as complete.

## How it works

The audit runs as a post-processing step after BOM generation:

1. **Load rules**, Built-in rules from `data/rules/` are loaded first. If `--bom-audit-rules-dir` is specified, user rules are merged in.
2. **Evaluate**, Each rule's JSONata `condition` expression is evaluated against the full BOM. Matching components or workflows become findings.
3. **Report**, Findings are printed to the console with severity icons and optionally embedded as CycloneDX annotations in the output BOM.
4. **Gate**, In secure mode (`CDXGEN_SECURE_MODE=true`), findings at or above `--bom-audit-fail-severity` cause a non-zero exit code. So does a CI configuration file (GitHub Actions, GitLab CI, Jenkins, CircleCI or Azure Pipelines) that cdxgen found but could not parse, because the audit never saw its contents; cdxgen lists those files before it exits. In secure mode the `bom-audit` and `bom-audit-*` settings of a config file in the working directory are ignored with a warning, so only the command line and `CDXGEN_` environment variables shape the audit.

```
┌──────────────────────┐
│  createBom(path, opt)│
│   + postProcess()    │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│   auditBom(bomJson)  │
│                      │
│  ┌────────────────┐  │
│  │  loadRules()   │  │  ← data/rules/*.yaml + user rules
│  └───────┬────────┘  │
│          │           │
│  ┌───────▼────────┐  │
│  │ evaluateRules() │  │  ← JSONata conditions against BOM
│  └───────┬────────┘  │
│          │           │
│  ┌───────▼────────┐  │
│  │ formatFindings  │  │  ← console output + CycloneDX annotations
│  └────────────────┘  │
└──────────────────────┘
```

## CLI options

| Option                        | Type    | Default | Description                                                                                                                                                               |
| ----------------------------- | ------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--bom-audit`                 | boolean | `false` | Enable post-generation security audit                                                                                                                                     |
| `--bom-audit-rules-dir`       | string  |,       | Directory containing additional YAML rule files (merged with built-in rules). Only the command line or `CDXGEN_BOM_AUDIT_RULES_DIR` may set it; a config file in the scanned tree is ignored with a warning                                                                                            |
| `--bom-audit-categories`      | string  | all     | Comma-separated list of rule categories to enable. Unknown categories are rejected, and aliases such as `ai-inventory` and `hbom` expand to their built-in category sets. |
| `--bom-audit-min-severity`    | string  | `low`   | Minimum severity to report: `low`, `medium`, `high`                                                                                                                       |
| `--bom-audit-policy`          | string  | `nist-ir-8547` | Post-quantum rule profile for the `cbom-pqc` category: `nist-ir-8547` (follows the NIST Cryptographic Algorithm Transitions page) or `cnsa-2.0`. A pack rule applies only under the profile its `policy` field names; every other category is unaffected |
| `--bom-audit-fail-severity`   | string  | `high`  | Severity level at or above which findings cause secure mode failure (e.g., `medium` fails on medium, high, and critical)                                                  |
| `--bom-audit-scope`           | string  | `all`   | Predictive dependency audit target scope: `all` or `required`                                                                                                             |
| `--bom-audit-max-targets`     | number  | auto    | Predictive dependency audit cap. By default cdxgen prioritizes direct runtime and required targets first and expands to at least 50 targets                               |
| `--bom-audit-include-trusted` | boolean | `false` | Include predictive audit targets that already carry trusted publishing metadata                                                                                           |
| `--allowed-agent-marketplaces` | string |,       | Comma-separated approved agent marketplace sources for AGT-014. Also `CDXGEN_ALLOWED_AGENT_MARKETPLACES`; command line and library options only |
| `--bom-audit-include-bundled` | boolean | `false` | Keep harness-bundled skills and plugins in the audit scope; command line and library options only |
| `--bom-audit-only-trusted`    | boolean | `false` | Restrict predictive audit targets to trusted-publishing-backed packages only                                                                                              |

## Predictive dependency target selection

When `--bom-audit` is enabled, cdxgen narrows predictive dependency audit targets before cloning upstream repositories:

- packages with trusted publishing metadata (`cdx:cargo:trustedPublishing=true`, `cdx:npm:trustedPublishing=true`, or `cdx:pypi:trustedPublishing=true`) are skipped by default
- built-in well-known purl prefixes such as `pkg:npm/%40babel`, `pkg:npm/npm`, and `pkg:npm/%40types` are skipped by default
- `--bom-audit-scope required` keeps only dependencies with CycloneDX `scope=required` (missing scope is treated as required)
- unless you override it, cdxgen caps the predictive dependency audit to `max(50, required-target-count)` and prioritizes direct runtime and required targets first
- explicit `scope=required` and richer `evidence.occurrences` act as prioritization indicators when cdxgen trims the queue
- Cargo runtime-facing crates stay ahead of build-only workspace helper crates when the predictive queue is truncated

Use the trusted-publishing switches to override the default:

- `--bom-audit-include-trusted` includes both trusted-publishing-backed and non-trusted packages
- `--bom-audit-only-trusted` scans only trusted-publishing-backed packages

Passing both trusted switches together is invalid and causes cdxgen to exit with an error.

HBOM-only runs are intentionally different: when `projectType` is `hbom`/`hardware` (or you use the dedicated `hbom` command), cdxgen skips the predictive dependency audit entirely and defaults the audit categories to `hbom-security,hbom-performance,hbom-compliance`.

When you also pass `--include-runtime`, cdxgen keeps the same predictive-audit skip behavior but extends the default categories to `hbom-security,hbom-performance,hbom-compliance,host-topology`.

For the project type `firmware` and its aliases `uefi`, `bios`, `rom` and `fw`, the default audit category is `firmware-security`.

## Built-in rule categories

### `ci-permission`: CI/CD Permission Security

Rules that evaluate GitHub Actions, GitLab CI, and other CI/CD workflow data for privilege and supply-chain risks.

| Rule   | Severity | Description                                                                                  |
| ------ | -------- | -------------------------------------------------------------------------------------------- |
| CI-001 | high     | Unpinned GitHub Action in a workflow with write permissions                                  |
| CI-002 | high     | OIDC token (`id-token: write`) granted to non-official action                                |
| CI-003 | medium   | GitHub Action pinned to a mutable tag instead of SHA                                         |
| CI-004 | medium   | Workflow uses `pull_request_target` trigger                                                  |
| CI-021 | medium   | Heuristic review: high-risk trigger, no explicit permissions block, and sensitive operations |
| CI-018 | high     | Fork-reachable or privileged workflow dispatches downstream workflows/events                 |
| CI-019 | critical | Dispatch chain combines explicit fork context with sensitive credentials                     |
| CI-009 | medium   | Workflow file contains hidden Unicode characters                                             |
| CI-010 | medium   | npm/PyPI publish step uses legacy token-based publishing                                     |
| CI-025 | high     | Onboarded workflow runs an action no lockfile entry covers                                   |
| CI-026 | medium   | Workflow has no pin list in the repository's actions lockfile                                |
| CI-027 | medium   | Reusable workflow call on a mutable ref, which the lockfile does not cover                   |
| CI-028 | high     | Actions lockfile cannot be parsed or its version is unsupported                              |
| CI-029 | low      | A job reads a GitHub App private key from the `secrets` context for a token step             |
| CI-030 | medium   | A job gets a GitHub App token through OIDC in a workflow that a high-risk trigger can start  |
| CI-031 | medium   | A job gets a GitHub App token that covers the whole installation without a permission request |

The pinning rules CI-001, CI-003 and INT-012 skip a reference that a GitHub Actions lockfile (`actions.lock`) pins, and CI-012 hands repositories that keep such a lockfile to CI-027. A repository that follows GitHub's guidance and writes readable tag refs, relying on the lockfile for pinning, therefore raises no pinning findings once every reference of an onboarded workflow has a lock entry. The lockfile checks are offline: cdxgen compares the workflow files against the lockfile it finds beside them and reports uncovered references, workflows without a pin list, mutable reusable workflow calls, and lockfiles it cannot read. Unlike `gh actions-lock --verify`, these checks do not contact GitHub, so they cannot confirm that a lock entry is still reachable or that its repository identity matches; run `gh actions-lock --verify` for the online half.

The app token rules CI-029, CI-030 and CI-031 read the `with` inputs of `actions/create-github-app-token` steps in the workflow file, and the workflow's triggers. They cannot see the app's workload federation policy, whether the app is private, or who owns it, so CI-030 asks for review instead of proving that the policy trusts a high-risk event. A private key passed through an `env` variable is not recognised, and a token created inside a local or composite action is not seen.

### `dependency-source`: Dependency Source Integrity

Rules that check package manager data for non-registry, local, or mutable dependency sources.

| Rule    | Severity | Description                                                       |
| ------- | -------- | ----------------------------------------------------------------- |
| PKG-001 | high     | npm package with install script from non-registry source          |
| PKG-002 | high     | Go module uses local `replace` directive                          |
| PKG-003 | high     | Swift package uses local checkout path                            |
| PKG-004 | high     | Nix flake missing reproducibility metadata (revision or nar_hash) |
| PKG-005 | medium   | Ruby gem tracks mutable branch without commit pin                 |
| PKG-006 | medium   | Python package from non-default PyPI registry                     |
| PKG-007 | high     | Cargo dependency tracks mutable git source without immutable pin  |
| PKG-008 | high     | Cargo dependency uses local path source                           |
| PKG-012 | high     | Terraform module from mutable VCS reference                       |
| PKG-013 | low      | Terraform registry module not pinned to an exact version          |
| PKG-014 | high     | Terraform module source embeds credentials                        |

### `package-integrity`: Package Integrity and Lifecycle

Rules that detect deprecated, yanked, tampered, or suspicious packages.

| Rule    | Severity | Description                                                               |
| ------- | -------- | ------------------------------------------------------------------------- |
| INT-001 | medium   | npm package has install-time execution hooks                              |
| INT-002 | high     | npm package name or version mismatch (possible dependency confusion)      |
| INT-003 | medium   | Deprecated Go module                                                      |
| INT-004 | high     | Yanked Ruby gem                                                           |
| INT-005 | low      | Deprecated npm package                                                    |
| INT-006 | medium   | Dart pub uses non-default registry                                        |
| INT-007 | low      | Maven package contains shaded/relocated classes                           |
| INT-008 | medium   | README file contains hidden Unicode characters                            |
| INT-009 | critical | npm lifecycle hook contains obfuscated or encoded install-time execution  |
| INT-010 | high     | Cargo crate has been yanked from crates.io                                |
| INT-011 | medium   | Rust project uses Cargo build.rs or native build helpers                  |
| INT-012 | medium   | Rust native build uses mutable Cargo toolchain setup action               |
| INT-013 | medium   | Rust native build is exercised by Cargo workflow build/test/package steps |
| INT-014 | high     | Collider package is missing a valid wrap hash integrity pin               |
| INT-015 | low      | Ruby gem compiles native extensions at install time                       |
| INT-016 | high     | Gradle verification metadata disagrees with the artifact digest           |
| INT-017 | high     | Private npm package name resolves from the public registry                |
| INT-018 | high     | Private PyPI package name resolves from the public index                  |
| INT-019 | high     | Private Cargo crate name resolves from crates.io                          |
| INT-020 | high     | npm version the registry does not list                                    |
| INT-021 | high     | PyPI version the index does not list                                      |
| INT-022 | high     | Cargo version crates.io does not list                                     |
| INT-023 | low      | npm package first published inside the one-year quarantine window         |
| INT-024 | low      | PyPI package first published inside the one-year quarantine window        |
| INT-025 | low      | Cargo crate first published inside the one-year quarantine window         |
| INT-026 | low      | npm package without any release in six years (reads `cdx:npm:latestPublishTime`; a BOM generated before that property existed carries only `cdx:npm:lastModifiedTime` and is not reported until its registry metadata is fetched again) |
| INT-027 | low      | PyPI package without any release in six years                             |
| INT-028 | low      | Cargo crate without any release in six years                              |
| INT-029 | low      | npm version ships or builds native code (platform constraint, node-gyp, an install script running node-gyp, node-gyp-build, prebuild-install or node-pre-gyp, a node-pre-gyp binary, platform packages in optionalDependencies) |
| INT-030 | high     | PyPI release in use has been yanked                                       |
| INT-031 | low      | npm package whose newest release is deprecated while the version in use is not |

The private-namespace rules INT-017 to INT-019 fire when `cdx-audit --private-namespace` (or the matching `bomAuditPrivateNamespace` audit option) names a component and the public registry holds that name. An npm scope prefix (`@acme`, or `acme` for a scoped package) matches that scope exactly; other names match exactly or at a `-`, `_`, `.` or `/` boundary, PyPI names after PEP 503 normalisation and Cargo names with `_` read as `-`, so `acme` marks `acme-client` and `acme_utils` but never `acmecorp` or `@acmecorp/x`: `cdx-audit` marks the matching components and, in direct BOM audit mode, asks the public registry about each name, recording the answer as `cdx:<type>:publicRegistry`; see [CDX_AUDIT.md](CDX_AUDIT.md). INT-005 reports the deprecation of the version in use; INT-031 reports a deprecation of the newest release alone, naming that release. INT-026 reads the newest release time (`cdx:npm:latestPublishTime`), not the packument's modification time, which a deprecation or a dist-tag change moves. The time rules INT-023 to INT-028 read their timestamps through `$timeMillis`, so a value they cannot read skips that component instead of stopping the rule for the whole BOM. INT-005, INT-010, INT-020 to INT-031 read registry metadata properties; they evaluate only where a BOM carries them, which takes one registry fetch at generation time or at audit time (`cdx-audit --fetch-registry-metadata` in direct mode; the predictive mode always looks them up). INT-029 does not count a `bin` entry, which names a script rather than native code.

### `internal-packages`: Dependency confusion exposure

Rules for the names your organization declares as internal. They read only the BOM and contact no registry. They have nothing to report unless the run has [internal package patterns](INTERNAL_PACKAGES.md) or the BOM already marks components with `cdx:pkg:internal`.

| Rule    | Severity | Description                                                                                             |
| ------- | -------- | ------------------------------------------------------------------------------------------------------- |
| IPK-001 | high     | Internal package that a lock file or manifest says came from a public registry                          |
| IPK-002 | medium   | Internal npm package without a scope, which no registry setting can route on its own                    |
| IPK-003 | low      | Package that is not internal but whose name differs from an internal one by separators or look-alikes   |
| IPK-004 | high     | Internal Python package in a requirements file that offers both a public index and another one          |

IPK-001 sees the sources that cdxgen records: npm, pnpm, Yarn, Bun and Deno resolved URLs, Python distribution URLs and registries, Gemfile.lock remotes, and the Cargo.lock and pubspec.lock entries that use the default registry. Maven, Gradle, NuGet, Go and Composer do not record where an artifact came from, so it cannot report them. IPK-004 is found while the BOM is generated, from the requirements file; a BOM audited later keeps the finding it was made with.

### Advanced predictive heuristics

Beyond the YAML rule matches above, the current rollout also adds a small number of deliberately high-signal source heuristics for `cdx-audit` scans:

- **GitHub Actions lateral movement:** downstream `workflow_dispatch` / `repository_dispatch` chains launched from fork-reachable or privileged workflows
- **npm install-time concealment:** base64-decoding or otherwise obfuscated lifecycle hooks, including referenced JS files analyzed through the Babel-based source analyzer
- **PyPI packaging surfaces:** shallow heuristics for suspicious logic in `setup.py` and package `__init__.py`
- **Cargo registry and native build signals:** yanked crates, mutable git/path dependencies, build-only workspace helpers, and Cargo build.rs/native-helper build surfaces
- **Cargo workflow tie-ins:** mutable Cargo setup actions plus Cargo build/test/package/publish workflow steps correlated with native build surfaces

The Python detections are intentionally conservative phase-1 heuristics. They are meant to catch obviously suspicious packaging behavior today while a deeper Python static-analysis path is developed separately.

### `golem-security`, `golem-performance`, `golem-compliance`: Go Evinse semantic evidence review

Rules that evaluate `cdx:golem:*` properties emitted by `evinse -l go` when the `golem` helper is available. These rules are intended to run after the base Go SBOM has been enriched into `bom.evinse.json`.

```bash
cdxgen -t go -o bom.json /absolute/path/to/go/project
evinse -i bom.json -o bom.evinse.json -l go /absolute/path/to/go/project
cdx-audit --bom bom.evinse.json --direct-bom-audit --categories golem
```

`golem` is an alias for `golem-security,golem-performance,golem-compliance`.

| Rule           | Category          | Severity | Description                                                            |
| -------------- | ----------------- | -------- | ---------------------------------------------------------------------- |
| GOLEM-SEC-001  | golem-security    | medium   | Runtime Go dependency has a high-severity semantic security signal     |
| GOLEM-SEC-002  | golem-security    | low      | Go crypto material flows into a crypto sink                            |
| GOLEM-SEC-003  | golem-security    | low      | Go component has a cryptographic finding                               |
| GOLEM-SEC-008  | golem-security    | low      | Go component sets a custom TLS root CA pool                            |
| GOLEM-SEC-009  | golem-security    | medium   | Go component installs a custom certificate verification callback       |
| GOLEM-SEC-010  | golem-security    | high     | Go component sets InsecureSkipVerify together with custom verification |
| GOLEM-SEC-011  | golem-security    | low      | Go component appends an embedded PEM bundle to an x509 pool            |
| GOLEM-SEC-012  | golem-security    | high     | Go component carries cgo build inputs the patched toolchains refuse    |
| GOLEM-SEC-013  | golem-security    | medium   | Go analysis ran with cgo enabled on an unpatched toolchain or with CGO allow overrides |
| GOLEM-SEC-004  | golem-security    | low      | Go module uses a local replacement in analyzed source                  |
| GOLEM-PERF-001 | golem-performance | low      | Go project crosses a native code boundary                              |
| GOLEM-PERF-002 | golem-performance | low      | Go project relies on generated or embedded build inputs                |
| GOLEM-PERF-003 | golem-performance | low      | Go data-flow evidence was truncated or sanitized                       |
| GOLEM-COMP-001 | golem-compliance  | low      | Go module appears private or workspace-local                           |
| GOLEM-COMP-002 | golem-compliance  | medium   | Vendored Go module lacks license-file evidence                         |
| GOLEM-COMP-003 | golem-compliance  | low      | Go module graph uses exclude directives                                |
| GOLEM-COMP-004 | golem-compliance  | low      | cgo packages were seen only textually, so call-graph and data-flow evidence is missing |

These rules use properties such as `cdx:golem:securitySignalSeverity`, `cdx:golem:usageScopes`, `cdx:golem:cryptoDataFlow`, `cdx:golem:cryptoFinding`, `cdx:golem:localReplacement`, `cdx:golem:privateModuleCandidate`, `cdx:golem:vendored`, `cdx:golem:licenseFileCount`, `cdx:golem:nativeArtifactCount`, `cdx:golem:goGenerateCount`, `cdx:golem:goEmbedCount`, `cdx:golem:dataFlowTruncated`, and `cdx:golem:goModExcludeCount`. The cgo rules use `cdx:golem:cgo:riskCategories`, `cdx:golem:cgo:riskyFlags`, `cdx:golem:cgoMode`, `cdx:golem:cgoToolchainPatched`, `cdx:golem:cgoEnvOverrideNames` and `cdx:golem:cgoUnloadedPackageCount`.

Typical reviewer actions:

- inspect `.occurrences` and `.callstack` for dependencies with security signals before deciding whether the signal is reachable and relevant
- review `cdx:golem:cryptoDataFlow*` and `cdx:golem:cryptoFinding*` evidence for key provenance, algorithm safety, TLS settings, and secret-handling risks
- remove local replacements from release builds or document why a local or vendored source is part of the release baseline
- verify internal provenance, access-control, license, and vulnerability intake for private module candidates
- review native, generated, and embedded asset surfaces for reproducibility, license coverage, and cross-platform build behavior
- treat truncated data-flow evidence as coverage-limited and rerun with narrower patterns or larger limits before relying on a clean result
- document why each `go.mod` exclude directive exists and verify the selected module versions are safe and reproducible

### `scala-security`, `scala-compliance`: Scala Evinse semantic evidence review

Rules that evaluate `cdx:scalasem:*` properties and the crypto assets emitted by `evinse -l scala` and `cdxgen --evidence` for Scala projects. Run them after the enriched BOM exists.

```bash
cdxgen -t scala --evidence -o bom.evinse.json /absolute/path/to/scala/project
cdx-audit --bom bom.evinse.json --direct-bom-audit --categories scala
```

`scala` is an alias for `scala-security,scala-compliance`.

| Rule           | Category         | Severity | Description                                                      |
| -------------- | ---------------- | -------- | ---------------------------------------------------------------- |
| SCALA-SEC-001  | scala-security   | medium   | Scala source uses a weak cryptographic algorithm in runtime code |
| SCALA-SEC-002  | scala-security   | medium   | Scala source calls an outbound service over plaintext transport  |
| SCALA-SEC-003  | scala-security   | low      | Admin-like Scala endpoint is not marked as authenticated         |
| SCALA-SEC-004  | scala-security   | medium   | Scala source uses a weak algorithm that has no registry OID      |
| SCALA-COMP-001 | scala-compliance | low      | Scala semantic evidence is incomplete                            |

SCALA-SEC-001 reads crypto assets with `cdx:scalasem:crypto:weak` whose `cdx:scalasem:usageScopes` include `main` or `generated`, so test-only use is left out. SCALA-SEC-002 reads outbound services with a `cdx:scalasem:service:kind` and an `http://` or `ws://` endpoint other than a loopback address. SCALA-SEC-003 matches whole `admin`, `internal`, `manage` and `debug` path segments of inbound routes with a `cdx:scalasem:endpoint:framework`; the source analysis does not see middleware or gateways, so the rule is a prompt for review rather than a verdict. SCALA-SEC-004 reads `cdx:scalasem:crypto:weakFinding`, which records weak algorithms the OID registry cannot name. SCALA-COMP-001 reads `cdx:scalasem:degraded` on the metadata component and lists the `cdx:scalasem:diagnostic:*` properties.

Typical reviewer actions:

- open the call sites of a weak algorithm finding and move them to a modern algorithm, mode and key size
- switch plaintext `http://` and `ws://` targets to encrypted transports, or a local socket for same-host peers
- confirm admin-like routes are protected by middleware or a gateway, and require authentication where they are not
- build the project before scanning when the diagnostics of a degraded run name missing class files or a missing classpath

### `rusi-security`, `golem-security` (memory-safety packs), `kosi-security`: Memory-safety findings review

Rules that evaluate the `cdx:<tool>:memorySafety:*` properties the evinse
runs emit for the findings of the shared rusi/golem/kosi memory-safety
contract. Run them after the enriched BOM exists. `rusi` is an alias for
`rusi-security`, and `kosi` is an alias for `kosi-security`; the golem
memory-safety rules join the existing `golem-security` category.

```bash
cdxgen -t rust -o bom.json /absolute/path/to/crate
evinse -i bom.json -o bom.evinse.json -l rust --rusi-memory-safety --memory-safety-sarif memory-safety.sarif.json /absolute/path/to/crate
cdx-audit --bom bom.evinse.json --direct-bom-audit --categories rusi
```

For Go, run `evinse -l go --golem-memory-safety` (or pass
`--memory-safety-sarif`, which implies it) and audit with `--categories golem-security`;
a plain `evinse -l go` run does not ask golem for these findings.

Each rule is one rule id of the shared contract, keyed on
`cdx:<tool>:memorySafety:ruleIds`, and carries the severity the rule registry
gives it. A rule fires only when the component's
`cdx:<tool>:memorySafety:maxConfidence` is `high`: the analyzers raise a
finding's confidence when its evidence is strong (rusi for a `pub` type
parameter, golem's cgo rules that need no path sensitivity), so what reaches
the audit is the subset worth a reviewer's time. The memory-safety analyses
cover the project's runtime sources, so test-only code is not part of what
the packs see. The per-finding messages stay out of the BOM on purpose; they
are in the SARIF file a `--memory-safety-sarif` run writes next to it.

Rusi Rust rules (`rusi-security`):

| Rule               | Category       | Severity | Description                                                                     |
| ------------------ | -------------- | -------- | -------------------------------------------------------------------------------- |
| RUSI-MS-SEND-001   | rusi-security  | high     | Send or Sync implemented for a type parameter with no such bound                 |
| RUSI-MS-TRUST-001  | rusi-security  | high     | Memory sized or indexed with the result of an untrusted method call              |
| RUSI-MS-TRUST-002  | rusi-security  | medium   | One untrusted method called twice on one value, the second result bounding the first |
| RUSI-MS-TRUST-003  | rusi-security  | medium   | Bytes from an untrusted call passed to an API that requires valid UTF-8          |
| RUSI-MS-PANIC-001  | rusi-security  | high     | An invariant left broken across a call that may unwind                           |
| RUSI-MS-PANIC-002  | rusi-security  | medium   | A Drop type filled from MaybeUninit fields while calling code that may unwind    |
| RUSI-MS-PANIC-003  | rusi-security  | medium   | An invariant broken across a generic Allocator call that may unwind              |
| RUSI-MS-SYS-001    | rusi-security  | medium   | Process-wide state written while only a read guard is held                       |
| RUSI-MS-SYS-002    | rusi-security  | low      | A process exit reachable from a drop or thread-local destructor path             |
| RUSI-MS-SYS-003    | rusi-security  | low      | A process-wide resource released on a path a spawned thread can reach            |

Golem Go rules (`golem-security`, alongside the GOLEM-SEC rules above):

| Rule               | Category       | Severity | Description                                                        |
| ------------------ | -------------- | -------- | -------------------------------------------------------------------- |
| GOLEM-MS-PTR-001   | golem-security | high     | A uintptr from unsafe.Pointer stored in memory and converted back   |
| GOLEM-MS-PTR-002   | golem-security | medium   | An unsafe pointer offset no guard bounds by the object extent       |
| GOLEM-MS-HDR-001   | golem-security | high     | A slice or string header built by hand instead of taken from a real value |
| GOLEM-MS-SLICE-001 | golem-security | medium   | An unsafe.Slice length no guard bounds by its base extent           |
| GOLEM-MS-STR-001   | golem-security | medium   | An unsafe string kept live while its bytes are written again        |
| GOLEM-MS-CGO-001   | golem-security | low      | C memory lost on at least one path                                  |
| GOLEM-MS-CGO-002   | golem-security | high     | C memory freed or used twice                                        |
| GOLEM-MS-CGO-003   | golem-security | medium   | A Go pointer handed to C that reaches memory containing Go pointers |
| GOLEM-MS-MMAP-001  | golem-security | high     | A mapping used or stored after Munmap                               |
| GOLEM-MS-KEEP-001  | golem-security | low      | A finalizer-released field used through uintptr after the object's last use |
| GOLEM-MS-REFL-001  | golem-security | medium   | A reflect raw address fed into pointer arithmetic or unsafe.Slice   |

Kosi Kotlin rules (`kosi-security`):

| Rule                 | Category      | Severity | Description                                                       |
| -------------------- | ------------- | -------- | ------------------------------------------------------------------- |
| KOSI-MS-JNI-001      | kosi-security | medium   | A buffer passed to a native method with a length that is not its size |
| KOSI-MS-JNI-002      | kosi-security | medium   | Untrusted data passed into a native method argument                  |
| KOSI-MS-UNSAFE-001   | kosi-security | medium   | An Unsafe read or write at an offset no guard bounds                 |
| KOSI-MS-UNSAFE-002   | kosi-security | medium   | Native memory freed, reused or lost against its allocation lifecycle |
| KOSI-MS-FFM-001      | kosi-security | medium   | A segment reinterpreted with an untrusted or unbounded size          |
| KOSI-MS-FFM-002      | kosi-security | low      | A segment reinterpreted into an arena that outlives its owner        |
| KOSI-MS-JNA-001      | kosi-security | medium   | A JNA Pointer used at an offset no guard bounds                      |
| KOSI-MS-KN-001       | kosi-security | medium   | A memScoped or pinned allocation outliving its scope                 |
| KOSI-MS-KN-002       | kosi-security | medium   | A StableRef used after dispose, or never disposed                    |
| KOSI-MS-BUF-001      | kosi-security | low      | The raw address of a direct ByteBuffer taken and passed on           |

Typical reviewer actions:

- read the finding sites through `.occurrences` on the component, and open the SARIF file for the message, the fingerprint, and the evidence flow of each finding
- treat a high-confidence finding in a released component as a defect to fix, and the rest of the pack's silence as absence of high-confidence evidence, not absence of risk
- re-run evinse after the fix; a finding set that survives an unrelated edit is identifiable by the fingerprint, which leaves the line numbers out

### `asar-archive`: Electron ASAR release artifact review

Rules that evaluate packaged Electron `.asar` artifacts for dynamic execution, capability overlap, integrity mismatches, nested archive evidence, and Electron signing metadata.

| Rule     | Severity | Description                                                   |
| -------- | -------- | ------------------------------------------------------------- |
| ASAR-001 | high     | Archived JavaScript with eval or dynamic loading              |
| ASAR-002 | high     | Archived JavaScript with network plus file or hardware access |
| ASAR-003 | high     | Declared ASAR integrity mismatch                              |
| ASAR-004 | high     | Embedded npm package with install-time scripts inside ASAR    |
| ASAR-005 | high     | Electron ASAR signing metadata failed verification            |
| ASAR-006 | high     | Opaque entry beside code that decrypts and loads WebAssembly  |

Notes for reviewers:

- nested archives are surfaced as chained identities such as `outer.asar#/nested/core.asar#/src/main.js`
- archive-internal paths are normalized to forward slashes, even when the outer archive lives on Windows
- `cdx:asar:signingScope=header-only` means Electron signing evidence verifies the ASAR header hash scope, not all packed payload bytes

### `host-topology`: Strict HBOM + OBOM host-view correlation

Rules that only apply when a host BOM contains both hardware inventory and runtime inventory linked by explicit identifiers.

| Rule    | Severity | Description                                                                                 |
| ------- | -------- | ------------------------------------------------------------------------------------------- |
| HMX-001 | medium   | A wired interface with live runtime address evidence is negotiated at degraded speed/duplex |
| HMX-002 | high     | A wireless interface has live runtime address evidence while link security is weak          |
| HMX-003 | medium   | A merged host view contains zero strict HBOM ↔ OBOM topology links                          |
| HMX-004 | high     | A mounted storage device with explicit runtime evidence is reporting degraded health        |
| HMX-005 | high     | An explicit HBOM Secure Boot trust anchor matches revoked runtime certificate evidence      |
| HMX-006 | critical | A HotSpot JDK affected by Java4Shell (CVE-2026-114938) runs on a CPU with AVX-512 VBMI      |
| HMX-007 | medium   | An affected HotSpot JDK runs on a host whose HBOM lists no CPU features                     |

HMX-006 and HMX-007 read `cdx:java:base64IntrinsicExposure`, which cdxgen computes in JavaScript for each JDK component from its version and VM: `exposed` for a HotSpot JDK from 17.0.6 on, `not-affected` for older JDKs and for OpenJ9 or Semeru, and `mitigated` when every process of a probed JDK runs with `-XX:-UseBASE64Intrinsics` or `-XX:UseAVX=0`, `1` or `2`. The bound is open-ended; fixed builds go into `JAVA4SHELL_FIXED_VERSIONS` in `lib/inventory/java4shell.js` once vendors publish them. The CPU side is `cdx:hbom:cpuFeatures` of the processor component (`avx512f`, `avx512bw`, `avx512vbmi` and `bmi2` must all be listed). Both rules run with `cdxgen -t hbom --include-runtime --bom-audit`.

These rules are intentionally conservative. They rely on derived `cdx:hostview:*` properties produced only from exact, evidence-backed joins such as interface-name equality, driver-module equality, storage device-node or mount-path equality, logical-drive identifiers, and explicit Secure Boot certificate identifiers. They do **not** infer links from fuzzy naming similarity.

### `mcp-server`: MCP server exposure and trust posture

Rules that evaluate MCP server inventory emitted from JavaScript/TypeScript source analysis.

| Rule    | Severity | Description                                                             |
| ------- | -------- | ----------------------------------------------------------------------- |
| MCP-001 | critical | Streamable HTTP MCP server exposes tools without authentication         |
| MCP-002 | high     | Streamable HTTP MCP server endpoint is reachable without authentication |
| MCP-003 | medium   | Network-exposed MCP server relies on a non-official SDK or wrapper      |
| MCP-004 | high     | Configured MCP HTTP endpoint lacks any discovered auth posture          |
| MCP-005 | critical | MCP configuration exposes inline credentials                            |
| MCP-006 | high     | MCP configuration suggests confused-deputy risk                         |
| MCP-007 | high     | MCP configuration forwards or passes through bearer-like credentials    |
| MCP-008 | medium   | Build/post-build SBOM includes an MCP configuration file                |
| MCP-009 | medium   | MCP configuration relies on deprecated protocol features                |
| MCP-010 | low      | MCP bundle declares secret configuration fields                         |
| MCP-011 | medium   | MCP bundle ships precompiled platform binaries                          |
| MCP-012 | critical | MCP server launches a privileged container or mounts a runtime socket |
| MCP-013 | high     | MCP server launches with host namespace sharing                         |

### `ai-agent`: AI agent instruction and MCP governance

Rules that evaluate AI agent instruction files, skill files, and inferred MCP surfaces referenced only from those files.

| Rule    | Severity | Description                                                                    |
| ------- | -------- | ------------------------------------------------------------------------------ |
| AGT-001 | medium   | AI agent instruction or skill file contains hidden Unicode characters          |
| AGT-002 | high     | AI agent instructions reference a public MCP endpoint without auth hints       |
| AGT-003 | medium   | AI agent instructions reference MCP surfaces not otherwise declared in the BOM |
| AGT-004 | high     | AI agent instructions reference tunneled or reverse-proxied MCP exposure       |
| AGT-005 | medium   | AI agent instructions reference non-official MCP wrappers or packages          |
| AGT-006 | critical | AI agent instruction or skill file contains inline credential patterns         |
| AGT-007 | medium   | Build/post-build SBOM includes an AI instruction or skill file                 |
| AGT-008 | critical | AI agent configuration disables sandboxing                                     |
| AGT-009 | high     | AI agent configuration bypasses permission prompts                             |
| AGT-010 | high     | Third-party plugin ships hooks or MCP servers                                  |
| AGT-011 | medium   | Vendor-listed plugin without a pinned source revision                          |
| AGT-012 | medium   | Skill shadows a harness-bundled skill                                          |
| AGT-013 | low      | User-local skill ships scripts                                                 |
| AGT-014 | high     | Agent content from a marketplace outside the approved allowlist                |
| AGT-015 | high     | Blocklisted extension is installed                                             |
| AGT-016 | high     | Plugin from a marketplace outside the managed allowlist                        |
| AGT-017 | high     | opencode agent or policy allows every tool                                     |

AGT-017 reads the `cdx:opencode:permission:allowAll` property the opencode
parsers stamp on an agent definition or a settings file whose permissions
or policies allow every action on every resource or every shell command
(an unrestricted shell reaches everything the other tools do), in either the V1 record
form or the V2 rule list form of the configuration. The widest permission
an agent can have is a review finding on its own, and the rule states it
without waiting for the agent to misuse it.

AGT-010 to AGT-016 read the origin properties the scanner records for agent
skills, plugins and MCP servers (see docs/AGENTIC_INVENTORY.md), so they can
tell harness-bundled content from an install a stranger controls. The rules
on plugin and marketplace trust need that context to be meaningful: a
plugin from the vendor's own marketplace with a pinned source is a different
risk from the same file sitting in a bundled location after someone edited
it.

Two of the rules need configuration beyond the BOM. AGT-014 compares
`cdx:agent:marketplaceSource` against the approved sources given with
`--allowed-agent-marketplaces` or `CDXGEN_ALLOWED_AGENT_MARKETPLACES`, and
stays silent when no allowlist is configured. AGT-016 compares a plugin's
marketplace against the sources a Codex `requirements.toml` allowlists when
it restricts marketplaces, which the BOM carries as
`cdx:agent:allowedSources`.

By default the audit skips harness-bundled skills and plugins in every rule.
What the harness itself ships is vendor content, not an install decision, and without the
skip every bundled file would produce content findings nobody can act on.
The BOM still lists the bundled components; only the audit scope changes.
Pass `--bom-audit-include-bundled` to audit them like everything else.

The skip removes harness-bundled components and services (and the dependency
edges that name them) from the BOM the rules see. A rule sees the BOM without
that content; this includes custom rules loaded with `--bom-audit-rules-dir`,
so a custom rule that must describe bundled content needs the run to pass
`--bom-audit-include-bundled`.

AGT-014 reads every artifact that records `cdx:agent:marketplaceSource`, splits
comma-separated values, compares them in lower case and skips harness-bundled
content and checkouts marked `cdx:agent:installed=false`. It reports once per
installable unit: a component whose `cdx:agent:pluginRef` names a plugin that is
also in the BOM (its skills and hooks files) is covered by the finding on that
plugin, while marketplace listings and standalone artifacts are reported on
their own. AGT-016 treats a
managed policy that restricts marketplaces with an empty allowlist as one that
allows none, so every enabled plugin with a marketplace is reported.

### `ai-inventory`: Umbrella alias for AI inventory review

Use `ai-inventory` with `--bom-audit-categories` when you want one switch that enables both `ai-agent` and `mcp-server` findings for AI instruction files, skill files, MCP configs, and discovered MCP services.

### `ai-bom`: Preferred umbrella alias for AI-BOM review

Use `ai-bom` when you want one switch that enables:

- `ai-governance`
- `ai-security`
- `ai-performance`
- `ai-agent`
- `mcp-server`

This is the recommended category for AI-heavy repositories because it combines prompt/config governance, AI endpoint hygiene, local-model sizing signals, AI instruction review, and MCP exposure checks in one pass.

### `ai-governance`: Prompt/config and model-governance review

| Rule    | Severity | Description                                                   |
| ------- | -------- | ------------------------------------------------------------- |
| AIG-001 | medium   | Build/post-build SBOM includes a prompt or model-routing file |
| AIG-002 | medium   | AI inference service is used without an explicit model ID     |

### `ai-security`: AI endpoint transport review

| Rule    | Severity | Description                                              |
| ------- | -------- | -------------------------------------------------------- |
| AIS-001 | high     | AI inference service uses insecure remote HTTP transport |
| AIS-002 | high     | Model appears unlocked or abliterated                    |
| AIS-003 | high     | Model artifact or source file uses unsafe pickle deserialization. One finding per artifact: reported on the file component, and on a model only when no flagged file stands behind it |
| AIS-004 | low      | ONNX model artifact file lacks exporter provenance       |

### `ai-performance`: Local-model capacity and sizing review

| Rule    | Severity | Description                                           |
| ------- | -------- | ----------------------------------------------------- |
| AIP-001 | medium   | Local AI model advertises a very large context window |
| AIP-002 | medium   | Large local AI model lacks quantization metadata      |

Both rules read their numeric property through the `$safeNumber` helper, so a model without `cdx:ai:contextWindow` or `cdx:ai:parameterCount`, or with a non-numeric value, simply does not match instead of stopping the rule for the rest of the BOM.

Every rule that reads a number from a property or from `cryptoProperties` (for instance CBS-003, HBP-009 and the GOLEM-SEC counters) uses `$safeNumber` the same way, so an empty value or text such as `n/a` makes the rule skip that component. `auditBom.poku.js` evaluates every loaded rule against a BOM in which each property any rule reads holds an empty, non-numeric, zero or numeric value, and fails on any evaluation error.

### `ai-oversight`

Rules that evaluate the `cdx:ai:oversight:*` properties emitted by the AI oversight collector at the BOM document root. They check whether AI-assisted code was merged with adequate independent human review and detect rubber-stamping or quality gate bypassing. Use `--bom-audit-categories ai-provenance` to enable both `ai-provenance` and `ai-oversight`.

| Rule      | Severity | Description                                                                         |
| --------- | -------- | ----------------------------------------------------------------------------------- |
| AIOVS-001 | high     | High fraction of AI-authored commits or PRs lacks independent human review          |
| AIOVS-002 | high     | AI commits weaken CI gates by deleting tests, silencing failures, or skipping lints |
| AIOVS-003 | medium   | High self-merge or self-approval rate for AI-authored commits                       |
| AIOVS-004 | medium   | Low share of AI commits or PRs has verified independent human approval              |
| AIOVS-005 | low      | Files touched by AI commits have weak CODEOWNERS coverage                           |
| AIOVS-006 | medium   | Overall AI human oversight score falls into the weak band                           |

### `ai-provenance`

Rules that evaluate the `cdx:ai:codegen:*` properties emitted by the AI provenance collector (see [AI_PROVENANCE.md](AI_PROVENANCE.md)). They surface governance, licensing, and intellectual-property considerations when AI, LLMs, or coding agents contribute to a project. The `ai-provenance` name also works as an alias that enables both `ai-provenance` and `ai-oversight`.

| Rule       | Severity | Description                                                                              |
| ---------- | -------- | ---------------------------------------------------------------------------------------- |
| AIPROV-001 | low      | AI, LLM, or coding-agent involvement detected in development, testing, review, or triage |
| AIPROV-002 | medium   | High-confidence authorship signals such as bot committers or AI co-author trailers       |

### Standards mapping

The AI, MCP, and AI-agent rule sets now carry standards metadata that can be surfaced in audit annotations and downstream compliance workflows. The current mappings focus on:

- **OWASP AI Top 10** for plugin, agency, and supply-chain exposure themes
- **OWASP Top 10 for Agentic Applications (2026)** for agent goal, tool, privilege, communication, and agentic supply-chain exposure themes
- **EU AI Act** for documentation, transparency, oversight, and robustness review themes
- **EU Cyber Resilience Act** for software-component documentation, secure defaults, credential handling, and network exposure review themes
- **NIST AI RMF** for governance, mapping, and risk-management review flows
- **NIST SSDF** for provenance, interface hardening, and automation/build instruction review

Typical reviewer use:

- **acceptable**, localhost-only, official SDK or config, explicit auth posture, no inline credentials
- **needs review**, public endpoint references, non-official wrappers, tunneled exposure, or undeclared MCP/config references
- **block**, inline credentials, unauthenticated public MCP endpoints, or confused-deputy / token-passthrough indicators

Treat these mappings as reviewer guidance rather than a full certification crosswalk.

### `obom-runtime`: Operational Runtime and Host Posture

Rules that evaluate OBOM runtime components from osquery-derived host telemetry for persistence, endpoint control gaps, suspicious startup/runtime behavior, Linux GTFOBins-enriched activity, hardening drift, and Windows LOLBAS / ATT&CK-aligned abuse patterns.

Recent additions broaden the Linux and trust-aware host coverage:

- live Linux GTFOBins enrichment is applied to osquery runtime rows such as elevated processes and privileged listeners
- Linux hardening checks review dedicated `sysctl_hardening` and `mount_hardening` query-pack entries inspired by Lynis and CIS baselines
- trustinspector-backed properties such as `cdx:windows:authenticode:*`, `cdx:windows:wdac:*`, and `cdx:darwin:notarization:*` are used directly in the built-in rules

| Rule         | Severity | Description                                                          |
| ------------ | -------- | -------------------------------------------------------------------- |
| OBOM-LNX-001 | high     | Linux systemd unit sourced from temporary path                       |
| OBOM-LNX-002 | high     | Linux sudoers broad privilege rule                                   |
| OBOM-LNX-003 | medium   | Root authorized_keys entry without restrictions                      |
| OBOM-LNX-004 | high     | Linux shell history contains suspicious download-execute pattern     |
| OBOM-LNX-005 | critical | Docker API exposed over unauthenticated TCP port                     |
| OBOM-LNX-006 | high     | Privileged Linux listener exposed on a non-local interface           |
| OBOM-LNX-007 | high     | Administrative Linux surface running with elevated privileges        |
| OBOM-LNX-010 | critical | Elevated Linux process launched from user-writable or unusual path   |
| OBOM-LNX-014 | critical | Linux reverse shell behavior detected in live process telemetry      |
| OBOM-LNX-015 | high     | Linux process uses LD_PRELOAD from writable or temporary path        |
| OBOM-LNX-016 | high     | Linux cron entry fetches remote content or runs from writable path   |
| OBOM-LNX-017 | medium   | Linux sysctl posture diverges from common hardening baseline         |
| OBOM-LNX-018 | high     | Linux temporary mount is missing key hardening flags                 |
| OBOM-LNX-019 | high     | Live Linux runtime artifact matches GTFOBins execution helper        |
| OBOM-LNX-020 | high     | Privileged listener on a non-local interface from a writable path    |
| OBOM-LNX-021 | medium   | Linux APT source uses plaintext HTTP transport                       |
| OBOM-LNX-022 | medium   | Linux authorized_keys entry uses deprecated ssh-rsa algorithm        |
| OBOM-LNX-023 | medium   | Linux snap installed in devmode confinement                          |
| OBOM-WIN-001 | high     | Windows drive without BitLocker protection                           |
| OBOM-WIN-002 | high     | Windows Security Center unhealthy state                              |
| OBOM-WIN-003 | critical | Windows Run key references temporary/script execution path           |
| OBOM-WIN-004 | high     | Hidden scheduled task uses suspicious execution path                 |
| OBOM-WIN-005 | critical | Auto-start Windows service points to user-writable path              |
| OBOM-WIN-006 | high     | Windows persistence surface references LOLBAS execution helper       |
| OBOM-WIN-007 | critical | Windows WMI or AppCompat persistence uses LOLBAS                     |
| OBOM-WIN-008 | high     | Windows startup or process activity uses network-capable LOLBAS      |
| OBOM-WIN-009 | critical | Network-facing Windows listener is a LOLBAS execution helper         |
| OBOM-WIN-010 | critical | Windows persistence artifact uses LOLBAS with UAC-bypass context     |
| OBOM-WIN-011 | high     | Windows Public profile inbound firewall allow rule                   |
| OBOM-WIN-012 | critical | Windows startup or listener binary has invalid Authenticode status   |
| OBOM-WIN-013 | high     | Windows host has no active WDAC policies                             |
| OBOM-MAC-001 | high     | macOS firewall disabled or stealth mode off                          |
| OBOM-MAC-002 | critical | macOS launchd item from user-writable temporary path                 |
| OBOM-MAC-003 | medium   | macOS firewall exception for binary in untrusted user path           |
| OBOM-MAC-004 | medium   | macOS launchd override disables Apple-managed service                |
| OBOM-MAC-005 | high     | macOS Gatekeeper enforcement is disabled or weakened                 |
| OBOM-MAC-006 | medium   | macOS running app launches from Downloads, Desktop, or temp path     |
| OBOM-MAC-007 | high     | macOS startup or application artifact failed notarization assessment |

### `hbom-security`, `hbom-performance`, `hbom-compliance`: Hardware inventory review

Rules that evaluate CycloneDX HBOMs generated by `cdxgen -t hbom` (or the dedicated `hbom` command output when later passed to `cdx-audit`) for hardware security posture, performance degradation signals, and governance completeness.

When you run `cdxgen -t hbom --bom-audit` without specifying categories, cdxgen automatically enables:

- `hbom-security`
- `hbom-performance`
- `hbom-compliance`

You can also use the alias `hbom` with `--bom-audit-categories` to enable the full HBOM review pack in one switch.

#### `hbom-security`: Hardware security posture

| Rule    | Severity | Description                                                    |
| ------- | -------- | -------------------------------------------------------------- |
| HBS-001 | high     | Storage component is explicitly unencrypted                    |
| HBS-002 | high     | Connected wireless adapter uses weak or missing link security  |
| HBS-003 | high     | Removable storage is attached without encryption or lock proof |
| HBS-004 | medium   | HBOM exposes raw hardware identifiers                          |
| HBS-005 | high     | External expansion bus reports permissive security posture     |
| HBS-006 | medium   | HBOM exposes raw cellular or subscriber identifiers            |
| HBS-007 | medium   | Network boot is tried before the installed system |
| HBS-008 | low      | Network boot is active as a fallback |

Typical reviewer actions:

- enable or verify disk / volume encryption before distributing the host
- remove or re-baseline removable media that is attached without lock or encryption assurance
- move wireless links to WPA2/WPA3-class protections and confirm SSID policy
- share redacted HBOMs externally unless raw identifiers are explicitly required

#### `hbom-performance`: Hardware capacity and degradation signals

| Rule    | Severity | Description                                                     |
| ------- | -------- | --------------------------------------------------------------- |
| HBP-001 | medium   | Storage volume has low free capacity headroom                   |
| HBP-002 | high     | Storage health is degraded or wear is near exhaustion           |
| HBP-003 | high     | Thermal zone reports sustained high temperature                 |
| HBP-004 | medium   | Battery health is degraded                                      |
| HBP-005 | medium   | Active wired link is operating below expected duplex/bandwidth  |
| HBP-006 | high     | Installed memory is only partially online                       |
| HBP-007 | medium   | Battery design capacity has materially degraded                 |
| HBP-008 | medium   | USB device requires more current than the bus reports available |
| HBP-009 | medium   | Cellular modem reports weak signal quality                      |

Typical reviewer actions:

- free storage or relocate logs/caches before patching, indexing, or builds begin to fail
- replace worn SSDs or failing storage before latency-sensitive workloads degrade further
- inspect cooling, dust, fan policy, and workload placement when thermal zones stay hot
- replace batteries or adjust charging policy for mobile devices with poor health
- investigate link negotiation, cabling, switch policy, and memory-online drift before blaming application performance alone

#### `hbom-compliance`: Governance and evidence completeness

| Rule    | Severity | Description                                               |
| ------- | -------- | --------------------------------------------------------- |
| HBC-001 | medium   | HBOM inventory lacks firmware or board provenance         |
| HBC-002 | medium   | Managed asset identity is incomplete                      |
| HBC-003 | medium   | HBOM collector evidence is incomplete                     |
| HBC-004 | medium   | Storage inventory lacks encryption posture evidence       |
| HBC-005 | medium   | HBOM uses non-redacted identifier policy                  |
| HBC-006 | medium   | HBOM collector is missing optional enrichment commands    |
| HBC-007 | medium   | HBOM collector hit permission-denied enrichments          |
| HBC-008 | medium   | HBOM collector is missing firmware-management enrichment  |
| HBC-009 | medium   | HBOM board and BIOS provenance was blocked by permissions |
| HBC-010 | medium   | HBOM display and DRM evidence is incomplete               |

These rules are mapped where practical to common governance references such as:

- **NIST SP 800-53** (`CM-8`, `SC-28`, `SI-7`)
- **CIS Controls v8** asset inventory, removable-media, and encryption expectations
- **ISO/IEC 27001** inventory and cryptography controls

Typical reviewer actions:

- confirm that CMDB / asset-management fields can reconcile the HBOM to the physical device
- preserve collector command evidence so the inventory is reproducible during audit or incident review
- capture explicit storage encryption posture for governed devices
- prefer redacted identifier policy for broadly shared BOMs
- use `hbom diagnostics` or the derived `cdx:hbom:analysis:*` summary properties to identify missing host packages before accepting a partial Linux HBOM
- rerun with `--privileged` only when the diagnostic evidence shows permission-denied enrichments that are worth collecting and your target environment allows non-interactive sudo
- install `fwupdmgr`, `edid-decode`, or other reported native helpers when you need the richer firmware-management or display evidence introduced by newer HBOM collectors
- use `cdxi` pivots such as `.hbomdiagnostics`, `.hbomfirmware`, `.hbombuses`, and `.hbompower` when you want to inspect the exact hardware surfaces behind the findings

Windows HBOMs are covered by the same packs, driven by the properties the Windows collector emits:

- HBS-001 reports `cdx:hbom:isEncrypted=false` on a volume. On Windows that value comes only from the privileged BitLocker batch, so a run without `--privileged` from an elevated session reports HBC-004 (no encryption posture evidence) instead.
- HBP-002 also fires for a `cdx:hbom:healthStatus` of `Warning` or `Unhealthy` (the Windows Storage API health state), next to `smartStatus` and wear. `Healthy` and `Unknown` do not fire.
- HBC-001 and HBC-009 have Windows variants. A network-logon HBOM has no board or firmware provenance (HBC-001) because every WMI query was denied (HBC-009, keyed on the `windows-cim-platform:network-logon` diagnostic). The elevated-only `windows-cim-privileged` batch carries no board or BIOS fields, so its denials surface through HBC-007 instead.
- HBC-004 and HBC-007 advice names the Windows recovery steps: a local or elevated session, and `--privileged` from an elevated prompt for BitLocker, TPM and reliability data.
- HBC-008 (`fwupdmgr`) and the EDID and DRM ids behind HBC-010 stay Linux-only: Windows has no such command whose absence could be reported.
- HMX-003 does not fire on a Windows host view whose drive-letter volumes link to the osquery `logical_drives` rows.

### `firmware-security`: Firmware image review

Rules that evaluate the BOM of a firmware image, as `cdxgen -t firmware` writes it (see [Firmware SBOMs](FIRMWARE.md)). `cdxgen -t firmware --bom-audit` runs this category by default, and `firmware` is an alias of it for `--bom-audit-categories` and `cdx-audit --categories`.

| Rule    | Severity | Description                                                                 |
| ------- | -------- | --------------------------------------------------------------------------- |
| FWS-001 | low      | The network boot stack (PXE, HTTP boot or iPXE) is present                  |
| FWS-002 | medium   | Modules come from a DEBUG or NOOPT build                                    |
| FWS-003 | medium   | The UEFI Shell, or a test or diagnostic application, is present             |
| FWS-004 | high     | An update capsule has a payload without a signature                         |
| FWS-005 | high     | The digest in a signature differs from the digest of the signed content     |
| FWS-006 | low      | The image has software and no embedded SBOM                                 |
| FWS-007 | low      | Part of the image was not read, so the BOM is incomplete                    |
| FWS-008 | high     | An embedded Linux filesystem starts a telnet server or a network shell      |
| FWS-009 | medium   | The root directory of a filesystem is world-writable                        |
| FWS-010 | critical | The Secure Boot PK or KEK is a known test key (PKfail, CVE-2024-8105)       |
| FWS-011 | low      | Microsoft certificates of 2011 are present without their 2023 replacements  |
| FWS-012 | medium   | A trusted Secure Boot certificate has a short RSA key or a SHA-1 signature  |

Each rule reports one finding for each image and names at most twelve of the parts it is about. The rules with severity `low` give information and do not claim a weakness: a finding that the network stack is present does not say that the modules in it are vulnerable.

How to read the results:

- FWS-004 reads update capsules only. Modules inside a volume, coreboot images and raw flash images are normally not signed one by one, so a missing signature there is not reported.
- FWS-005 compares digests. cdxgen does not verify the signatures of an image, so a signature without a finding is not proven to be valid.
- FWS-007 also limits the other rules. Where part of an image was not read, the absence of a finding proves nothing. `.firmware` in `cdxi` shows which part it was.
- FWS-010 compares the subject and the SHA-256 fingerprint of a certificate with the list in [`data/firmware-test-keys.json`](https://github.com/cdxgen/cdxgen/blob/master/data/firmware-test-keys.json), which names a public source for each entry. A test key that is not in the list is not found.
- FWS-011 is about dates that have passed: the certificates ended between June and October 2026. Firmware does not check these dates at boot, so systems keep starting. They need the 2023 certificates for boot loaders and database updates that are signed with the new keys.
- FWS-012 leaves out `dbx`, whose certificates are refused and not trusted. No rule judges whether `dbx` is up to date, because the current list is not part of cdxgen.

The rules refer to NIST SP 800-53 (`nist-800-53`), to the firmware resiliency guidelines NIST SP 800-193 (`nist-800-193`), and to Annex I of the EU Cyber Resilience Act (`eu-cra`).

### `rootfs-hardening`: Offline host and golden-image hardening review

Rules that evaluate reconstructed root filesystems, mounted images, and other offline host snapshots for repository trust, privileged helpers, stale trust anchors, and suspicious service definitions.

Use this category when you want image-baseline checks that do not depend on live osquery collection.

Generated image and rootfs BOMs also carry `cdx:container:unpackagedExecutableCount` and `cdx:container:unpackagedSharedLibraryCount` metadata properties, plus a metadata annotation sentence summarizing the same counts. These counts track executable and shared-library file components discovered from `collectExecutables()` and `collectSharedLibs()` after OS package ownership has been excluded. A package can list a file by a link to its directory, such as `/bin/cat` where `/bin` is a link to `usr/bin`, so the links between the directories of the image are followed before the paths are compared. cdxgen extracts image layers without their links. Where `/bin`, `/sbin`, `/lib*` or `/usr/sbin` is missing for that reason, the file is looked up in the directory of a merged `/usr`. A file that no package lists is still counted, also in such a directory. The `file` components of packages carry `internal:is_executable` and `internal:is_shared_library` too, so use the dependencies to tell them apart: a packaged file is in the `provides` of its package. Any other file that no package owns, such as `/etc/os-release` of an Alpine image, has `internal:is_file`, also when it has the executable bit, and is not counted. CycloneDX 1.5 and earlier have no `provides`, and there only the counts tell.

| Rule    | Severity | Description                                                     |
| ------- | -------- | --------------------------------------------------------------- |
| RFS-001 | high     | Enabled OS repository uses plaintext HTTP transport             |
| RFS-002 | critical | YUM repository has package signature checks disabled            |
| RFS-003 | high     | Offline trust anchor is marked expired                          |
| RFS-004 | critical | Offline image retains setuid GTFOBins execution helper          |
| RFS-005 | critical | Offline service executes from writable or temporary path        |
| RFS-006 | high     | Offline service pre-start step fetches or shells remote content |

### `container-risk`: Container Escape, Privilege, and Post-Exploit Tooling

Rules that evaluate collected container executables against GTFOBins-derived enrichment plus MITRE ATT&CK for Containers, Peirates/CDK/DEEPCE playbook knowledge, and Docker seccomp guidance to highlight container breakout helpers, privileged execution primitives, offensive toolkits, and seccomp-sensitive escape helpers.

When a finding or count summary needs manual follow-up, import the BOM into `cdxi` and pivot with `.unpackagedbins` or `.unpackagedlibs` to inspect only the native file components that were not matched to OS package ownership.

| Rule    | Severity | Description                                                         |
| ------- | -------- | ------------------------------------------------------------------- |
| CTR-001 | critical | Container image ships setuid/setgid GTFOBins execution primitive    |
| CTR-002 | critical | Container image includes privileged container-escape helper         |
| CTR-003 | high     | Container image includes privileged GTFOBins library-load primitive |
| CTR-004 | high     | Container image retains privileged GTFOBins exfiltration primitive  |
| CTR-005 | medium   | Container image includes mutable-path remote-execution helper       |
| CTR-006 | high     | Container image ships dedicated offensive container toolkit         |
| CTR-007 | medium   | Container image includes seccomp-sensitive namespace escape helper  |
| CTR-008 | medium   | Container dependency relies on the mutable 'latest' tag             |

### `vscode-extension`: VS Code Extension Security

Rules that evaluate VS Code extension metadata for install-time execution, always-on activation, workspace trust posture, and privileged capabilities.

| Rule    | Severity | Description                                                         |
| ------- | -------- | ------------------------------------------------------------------- |
| VSC-001 | critical | VS Code extension has install-time lifecycle scripts                |
| VSC-002 | high     | Always-on extension (`*` activation) exposes terminal access        |
| VSC-003 | high     | Extension runs in untrusted workspaces with filesystem access       |
| VSC-006 | high     | Extension contributes debugger/authentication provider capabilities |
| VSC-007 | high     | Workspace-context extension executes code                           |
| VSC-010 | high     | Extension folder is on disk but not in the editor's registry        |
| VSC-011 | medium   | Extension was installed from a local `.vsix` file                   |
| VSC-012 | high     | Two copies of one extension build have different entry files       |

### `chrome-extension`: Chromium Browser Extension Security

Rules that evaluate Chrome/Chromium/Edge/Brave extension metadata for broad site access, request interception, early script injection, autofill, and capability-derived risk posture (file/device/code-injection/fingerprinting).

| Rule    | Severity | Description                                                                           |
| ------- | -------- | ------------------------------------------------------------------------------------- |
| CHE-001 | high     | Extension has broad host access (`<all_urls>` or wildcard host permissions)           |
| CHE-002 | critical | Extension can intercept and block web requests (`webRequest` + `webRequestBlocking`)  |
| CHE-003 | high     | Extension injects content scripts at `document_start` with broad host access          |
| CHE-004 | medium   | Autofill-capable extension has broad host permissions                                 |
| CHE-005 | high     | Extension combines broad host scope with file/device/bluetooth capabilities           |
| CHE-006 | critical | Extension has code-injection capability with broad host scope                         |
| CHE-007 | high     | Extension has fingerprinting capability indicators with broad host scope              |
| CHE-008 | high     | AI-assistant extension has code-injection capability on OpenAI/Claude/Copilot domains |

### `cbom-security`

Rules that evaluate cryptographic assets in a CBOM for weak or deprecated algorithms, insecure cipher modes, insufficient key sizes, and outdated protocol versions. Use `--bom-audit-categories cbom` or `crypto-bom` to enable both `cbom-security` and `cbom-compliance`.

| Rule    | Severity | Description                                                                                                      |
| ------- | -------- | ---------------------------------------------------------------------------------------------------------------- |
| CBS-001 | high     | Weak or deprecated cryptographic algorithm such as MD5, SHA-1, RC4, DES, or Blowfish, DSA (FIPS 186-5 no longer approves signature generation), or a composite signature with a weak digest (sha1WithRSAEncryption, md5WithRSAEncryption, dsa-with-sha1, ecdsa-with-SHA1) |
| CBS-002 | high     | Algorithm uses ECB mode, or CBC without authenticated encryption. The CBC part of a composite JOSE label such as `A128CBC-HS256`, marked `cdx:crypto:composite`, is authenticated by its HMAC sibling (RFC 7518 section 5.2) and is not flagged |
| CBS-003 | high     | Symmetric security level below 128 bits, an asymmetric algorithm below the 112 bits SP 800-57 still allows, or a private or public key too short for its algorithm family: below 2048 bits for RSA, DSA, ElGamal and finite-field DH, below 224 bits for elliptic, Edwards and Montgomery curves. See [How CBS-003 judges a key](#how-cbs-003-judges-a-key) |
| CBS-004 | critical | Outdated TLS or DTLS protocol version such as SSL, TLS 1.0, or TLS 1.1                                           |
| CBS-005 | high     | RSA encryption run with `RSA_NO_PADDING` (`cdx:crypto:padding` of `raw` on an encrypting `rsaEncryption`)         |
| CBS-006 | medium   | RSA encryption run with PKCS #1 v1.5 padding instead of OAEP (`cdx:crypto:padding` of `pkcs1v15` on an `rsaEncryption` whose primitive is `pke`). NIST disallows PKCS #1 v1.5 for key transport |
| CBC-003 | high     | Certificate or key SPKI SHA-256 is one of the eight intermediates Go 1.27.3/1.26.10 distrust (CVE-2026-111943)   |
| CBC-004 | high     | Certificate issued under a Go-distrusted key, by `issuerSpkiSha256` or `authorityKeyId` match                    |
| CBC-005 | low      | Classical-only CA certificate valid past 2032, after which NIST plans to disallow quantum-vulnerable algorithms (a `notValidAfter` of 2033-01-01T00:00:00Z or later); quantum-resistant means a row of the shared post-quantum algorithm table, so the RFC 10073 composites and the stateful hash-based signatures are not classical either |
| CBC-006 | medium   | Post-quantum public key certified with a classical signature (a composite, stateful or pre-hash key counts as post-quantum)  |
| CBC-007 | low      | Key or signature algorithm known only by its dotted OID (composite or pre-standard)                              |
| CBC-008 | medium   | RSA public exponent that FIPS 186-5 does not allow for signature keys: even, 2^16 or below, or 2^256 or above   |
| CBC-009 | low      | Certificate with `cdx:crypto:parseIssues` or `cdx:crypto:certificateReadable=false`: strict TLS stacks refuse it, or its public key does not decode |
| CBC-010 | medium   | Certificate carries a HashML-DSA public key, which RFC 9881 section 8.3 forbids in X.509 |
| CBC-011 | high     | CA certificate whose key is ECDSA P-256, which Chrome stops trusting on 15 March 2027 |
| CBC-012 | low      | Host trust store holds a CA certificate whose key is ECDSA P-256                                        |
| CBC-013 | high     | X.509 certificate issued under an ECDSA P-256 CA key, matched by `issuerSpkiSha256` or `authorityKeyId`       |
| CBC-014 | high     | Public key that decodes but gives no security: a point of small order (`low-order-public-key`) or an all-zero ML-DSA or ML-KEM vector (`zero-public-key`) |
| CBS-007 | medium   | TLS group configuration in nginx, Apache, openssl.cnf or java.security that leaves out post-quantum key exchange |
| CBS-008 | low      | Observed TLS client offered no post-quantum key exchange (a `dynamic-<host>-<port>` service with `cdx:crypto:tls:pqOutcome` of `not-offered`) |
| CBS-009 | high     | TLS cipher suite list with static RSA key exchange (`TLS_RSA_WITH_*`, or an OpenSSL name with no ECDHE/DHE part such as `AES128-SHA`), which has no forward secrecy |
| CBS-010 | medium   | `java.security` `jdk.tls.disabledAlgorithms` list that leaves out SSLv3, TLSv1, TLSv1.1, RC4, DES, 3DES or MD5; an explicit list replaces the JDK default |
| CBS-011 | high     | OpenSSH KexAlgorithms, Ciphers, MACs or HostKeyAlgorithms that name a 1024-bit or SHA-1 MODP group (`diffie-hellman-group-exchange-sha1` included), a CBC cipher, an MD5 or SHA-1 MAC, or an `ssh-dss` host key |
| CBS-012 | high     | strongSwan or libreswan IKE or ESP proposal naming 3DES, MD5, SHA-1, a MODP group under 2048 bits (`modp768`, `modp1024`, `modp1536`), or one of the IKE groups 22 to 24 (`modp1024s160`, `modp2048s224`, `modp2048s256`), whose FIPS 186-type parameters NIST disallows; the libreswan names `dh1`, `dh2`, `dh5` and `dh22` to `dh24` count as well |
| CBS-013 | critical | Certificate with a test or sample platform-key marker ("DO NOT TRUST", "DO NOT SHIP", "Test PK", "Test Platform Key"; the PKfail class, CVE-2024-8105) in a firmware context: the BOM holds a `firmware` component, or the certificate carries a Secure Boot or UEFI variable-store property |

#### How CBS-003 judges a key

A key size means something only together with the family of the key: 256 bits is a normal size for an elliptic curve and far too short for RSA. CBS-003 therefore looks up the family first and then applies the smallest size that NIST SP 800-57 Part 1 Rev. 5, Table 2, gives 112 bits of security.

| Family                                                        | Reported below |
| ------------------------------------------------------------- | -------------- |
| RSA (with RSA-PSS and RSA-OAEP), DSA, ElGamal, finite-field DH | 2048 bits      |
| Elliptic curves, Ed25519, Ed448, X25519, X448                 | 224 bits       |
| Post-quantum (ML-KEM, ML-DSA, SLH-DSA, LMS, XMSS and others)  | never by size  |
| Not stated in the BOM                                         | 224 bits, and from 572 to 2047 bits |

The family comes from the first of these sources that states one: `cdx:crypto:keyAlgorithmOid` or `cdx:crypto:publicKeyAlgorithmOid`, the component `algorithmRef` names, the `algorithm` entries of `relatedCryptographicAssets` in their order, and `cdx:crypto:algorithm`. A linked digest, HMAC or cipher suite names no key family and is passed over.

A key whose family the BOM does not state is reported below 224 bits, because that is too short for RSA and for a curve alike, and from 572 to 2047 bits, because the largest NIST curve has 571 bits and RSA needs 2048. Between 224 and 571 bits it is not reported: the key is most likely on a curve, and an audit that marks every such key would hide the real findings.

A public key is reported only when CBS-003 does not already report the algorithm it is linked to, so one weak certificate key gives one finding. The message states either the security strength of an algorithm or the size of a key, with the minimum it was compared with.

CBC-008 reads `cdx:crypto:rsaPublicExponent` on public-key components (FIPS
186-5 section 5.1 item (e) and appendix A.1.1: the exponent is odd and
2^16 < e < 2^256). The exponent is a decimal string, compared as text because
JSONata numbers lose precision above 2^53. An exponent Go refuses but FIPS
allows (2^64+1, 2^255+1) is not reported by CBC-008; CBC-009 reports the
certificate instead. CBC-009 fires on a certificate that a strict parser (Go,
rustls and BoringSSL-based clients) refuses although OpenSSL reads it, on one
whose public key does not decode although a strict parser may accept the
certificate, and on an entry no reader could parse; see the states and codes in
[CBOM_CERTIFICATES.md](CBOM_CERTIFICATES.md#certificate-states-and-parse-issues).

CBC-014 fires on a key that parsers accept but that anyone can break: a small-order
X25519, X448, Ed25519 or Ed448 point, or an ML-DSA or ML-KEM key whose
polynomial vector is zero. CBC-009 does not report a certificate for these codes
alone. One key gives one finding where the BOM allows it: the code is on the
public-key component when a key file holds the key, and the certificates with
the same SPKI SHA-256 are then left out. A key that only certificates hold is
reported on each of those certificates.

CBC-010 fires on the certificate whose `cdx:crypto:parseIssues` carries
`hash-ml-dsa-key-in-certificate`, the code both readers write for an SPKI
whose algorithm is one of the HashML-DSA pre-hash key forms (RFC 9881
section 8.3). It states the conformance fact only; it is not a judgment
about the security level.

CBC-011 and CBC-013 carry the CA-key distrust Chrome announced on
3 December 2026: from 15 March 2027 it stops trusting certification
authority keys that use ECDSA P-256, so a site whose certificate chains
through such a CA gets a full-page interstitial
([the announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)).
The key is recognised through its public-key component (ECDSA-P256, or the
ECDH name when the key's only recorded use is agreement), reached from the
certificate either through `relatedCryptographicAssets` or through
`certificateProperties.subjectPublicKeyRef`, the shape safer-exec writes.
CBC-013 matches the issuer the way CBC-004 matches the Go-distrusted keys:
by `cdx:crypto:issuerSpkiSha256` or `cdx:crypto:unverifiedIssuerSpkiSha256`
against the P-256 public-key components, and by `authorityKeyId` against a
P-256 CA's `subjectKeyId`. A leaf whose own key is P-256 stays out: Chrome
distrusts CA keys, not leaf keys. An OpenSSH certificate stays out as well,
whatever key signed it, because ssh and sshd check it and Chrome never does.
It does not make a P-256 CA count as deployed either.

The engine's severity is static per rule, so the trust-store case the
issue asks to keep quiet is its own rule id: CBC-011 reports a P-256 CA a
server presents or a bundle ships at high severity, and CBC-012 reports
one that sits in a host trust store at low. A certificate counts as in a
trust store when `cdx:crypto:hostStore` is set or `cdx:crypto:trustDomain`
is ca-store or a package manager; `generic` is what
a plain directory scan writes and keeps the full severity, otherwise
every scanned CA would read as trust material. A scan without the plugin
has no `trustDomain` fact, so the certificates its reader took from the
host CA directories count through `cdx:crypto:sourceType` `ca-store`
instead, the fact the Node reader writes for those directories.

A CA that the system distrusts is never trust material, whichever other
store holds it, and neither CBC-011 nor CBC-012 reports it. It carries the
trust domain `ca-distrusted`, the source type `ca-blocklist`, or a list of
rejected purposes that leaves none a CA store trusts. CBC-005, CBC-013 and
PQC-006 leave distrusted certificates out too, and a distrusted leaf is no
sign that its issuer is deployed. A CA that a store only lists
(`ca-deselected`, such as a line that starts with `!` in
`etc/ca-certificates.conf`) is not in the trust store either, so CBC-012
stays quiet, and CBC-011 reports it only with the deployed evidence below.
The rules read this from `$certificateTrust`.

Each of the domains names a system location of the coverage table in
`lib/inventory/rootfsCerts.js` (the rows of trustinspector's rootfs mode):
ca-store the CA store directories update-ca-trust(8) and
update-ca-certificates(8) maintain, and apt, rpm, apk, pacman, xbps and
portage the key locations of these package managers, which
[CBOM_CERTIFICATES.md](CBOM_CERTIFICATES.md) lists.
The plugin derives the domains from the file path, so cdxgen keeps a
value only where one of the material's paths lies in that domain's
location, and writes `generic` for one the scanned tree does not confirm;
both readers therefore name a system location, never a project directory.
A project's own `deploy/ca-certificates` or `deploy/keyrings` directory
is a plain directory scan, keeps the full severity, and is never read as
trust-store shipping.

Three facts move a CA certificate back to the deployed severity of
CBC-011, wherever the trust facts put it, because path-only trust-store
detection cannot tell shipping from deployment: a `tls://` occurrence,
which is a server observed presenting the certificate; a non-CA
certificate of the BOM that names the CA as its issuer, by
`authorityKeyId` against its `subjectKeyId` or by an issuer SPKI hash
against the CA key's SPKI hash, wherever the two files sit; or a
ca-store file that holds a leaf naming no issuer, which is a chain such
as `fullchain.pem` a server was configured with. A leaf that names
another certificate of the BOM does not vouch for a CA of its file that
the leaf did not name, so a root whose intermediate and leaf are
deployed elsewhere keeps the low severity of CBC-012. CBC-012 stays
quiet for a CA with deployed evidence, and CBC-011's message names the
presenting servers (`and was presented by tls://host:port`); its
evidence carries the same list under `presentedBy`.

CBC-005, CBC-006, PQC-006 and PQC-007 decide "classical" from the
certificate's key and signature algorithm OIDs through the shared
post-quantum algorithm table (`data/crypto-pq-algorithms.json`): every row
of the table is quantum-resistant, and only an OID outside it is
classical. The table covers the FIPS 203/204/205 sets and their pre-hash
forms, the RFC 10073 composites (1.3.6.1.5.5.7.6.37 to .54), and the
stateful hash-based signatures HSS/LMS, XMSS and XMSS^MT, which NIST IR
8547 (final, October 2026, Table 3) lists as the post-quantum signature
algorithms beside ML-DSA and SLH-DSA; the paragraph after the table covers
the pre-hash forms. So CBC-005 does not call a composite, stateful or
pre-hash CA classical, and CBC-006 does not call a composite, stateful or
pre-hash signature classical when the key it certifies is post-quantum
(issue 4983, issue 5040). An algorithm whose OID is outside the table,
such as SM2 (reported by CBC-007), counts as classical for these rules.
PQC-007 reads the key OID of a leaf certificate as well, so a classical
key certified with a quantum-resistant signature is reported when the
certificate stays valid past its cutoff.

PQC-006 and PQC-007 take the cutoff from the key. A certificate or key is
reported when it is still valid on 2028-01-01 if the key it holds, or the
issuer key when the BOM records it, is on a curve under 384 bits, because NIST
disallows those curves after 2027. Every other classical key is reported when
it is still valid on 2029-01-01, because NIST deprecates it after 2028. A key NIST
already disallows, such as RSA-1024 or P-192, has the date of the NIST catalog,
2026-12-30, as its cutoff, and the message says that it is disallowed now. The
curve is read from the key itself: a signature OID such as ecdsa-with-SHA256
names a digest and no curve. An SSH certificate that never expires is reported
as well. A key that NIST disallows today, such as RSA-1024 or P-192, is
reported when it is still valid on 2026-12-30, the date of the catalog.
CBC-005 uses one cutoff, 2033-01-01, for every CA.

CBS-007 fires on the `protocol` component the cbom scan builds for a
configuration file that names key-exchange groups explicitly
(`cdx:crypto:tls:configuredHybridPq` of `false`). An explicit list replaces
the library default, so a list written before hybrid groups existed turns
post-quantum key exchange off even after the TLS library behind it is
upgraded to one whose default includes X25519MLKEM768. Files whose setting
means "the library default" (`ssl_ecdh_curve auto`, an absent property), a
commented-out setting, and openssl.cnf sections nothing refers to are not
read and cannot fire the rule. A `crypto/tls.Config` site the golem
analyzer saw carries the same facts (`cdx:crypto:sourceLocation`,
`cdx:crypto:tls:configSource` of `golem`, the group list, and both
resolved versions), so the rule reads a golem site the way it reads a
configuration file. A finding on a golem site appears when the saved BOM
is audited afterwards (`cdx-audit --bom <file>`), because the audit inside
the generation (`cdxgen --bom-audit`) runs before the evidence step
attaches golem components.

CBS-008 is the client side: a traced run watched the TLS client of that
egress service offer only classical groups, so no server could have selected
a hybrid one. The `defaultKeyExchange` property of the library component in
the same BOM usually explains it, which is why the rule's severity is low:
the fix is the library upgrade or override CBS-007's sibling properties
describe, not a per-server change. `server-declined` stays a recorded
property without a rule, because the server that declined the hybrid offer
is usually outside the BOM owner's control, and there is nothing the owner of
the client can change about a peer's choice.

### `go-security`

Rules for Go binaries in container and rootfs BOMs.

| Rule       | Severity | Description                                                                                                                                                                            |
| ---------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| GO-TLS-001 | high     | Go binary built with a toolchain lacking the CVE-2026-111943 distrust list (before go1.26.10, go1.27.0–go1.27.2, and all older lines; release candidates of newer lines carry the fix) |
| GO-CGO-001 | medium   | Go binary built with cgo by a toolchain predating the cgo flag checks (before go1.26.11, go1.27.0–go1.27.3, and all older lines): a provenance concern, not a binary exploit |
| GO-HTTP-001 | low     | Go binary predates the CVE-2026-97054 net/http MaxBytesReader fix (same version floors); the rule cannot tell whether the binary serves HTTP |
| GO-SUM-001 | medium   | An installed Go toolchain (the `platform` component `pkg:generic/go`) that checks only the Ed25519 signature of sum.golang.org and not the ML-DSA-44 one: before go1.26.12, go1.27.0 to go1.27.4, and every older line. A program an old toolchain built is not flagged, because the check belongs to the go command |
| GO-TLSAUTH-001 | high | Go binary records GODEBUG `tlsauth=pq` but cannot honour it: the Go 1.26 line does not support the setting, and the v1.0.0 FIPS 140-3 module has no ML-DSA, so the program panics at startup |

Custom SPKI deny lists are documented with an example in
`docs/cbom-custom-spki-denylist.yaml`, loaded via `--bom-audit-rules-dir`.

### `php-security`

Rules for source-built PHP in container, rootfs and OS (`obom`) BOMs. The
version comes from the `cdx:php:buildVersion` property on `php`, `php-fpm`,
`php-cgi`, `phpdbg`, `libphp*.so` and `frankenphp` file components. Only PHP
that no package manager owns carries it. PHP that dpkg, rpm, apk, Homebrew or
Chocolatey installed is identified by that package, with the package manager's
purl, and is left to the vulnerability database, because distro backports keep
the upstream version number: it has neither the property nor a
`pkg:generic/php` component. The rules never read PHP configuration, so a
mitigation never suppresses a finding, and never look at the `php` that
`--include-formulation` records for the build host.

| Rule        | Severity | Description                                                                                                                                                                             |
| ----------- | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| PHP-RCE-001 | critical | A network-reachable PHP SAPI (`fpm`, `cgi`, `libphp`, `frankenphp`) older than 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12, affected by CVE-2026-109618 and CVE-2026-109619 (unauthenticated RCE) |
| PHP-RCE-002 | medium   | The same vulnerable build in `cli` or `phpdbg`; not network-reachable itself, but its web SAPIs are                                                                                     |

A pre-release of 8.6 (`8.6.0alpha*`, `8.6.0beta*`, `8.6.0RC1`–`RC3`) is
flagged because the fix landed in `php-8.6.0RC4`; RC4 and later are not.
Builds from the php-src `PHP-<M.m>-CVE-2026-109618-109619` backport branches
keep their old version number, so 8.1-and-older findings are false positives
for those builds.

### `anacron-backdoor`

Rules for CVE-2026-159651, the backdoor in anacron 2.3-46 to 2.3-53 that runs a
matching 4096-byte `/tmp` file as root. Ubuntu 26.10 shipped it as
`2.3-50ubuntu1`; the fixed versions are `2.3-53.1` and, on Ubuntu 26.10,
`2.3-50ubuntu1.1`.

| Rule        | Severity | Description                                                                                                                     |
| ----------- | -------- | ------------------------------------------------------------------------------------------------------------------------------- |
| ANACRON-001 | critical | An affected anacron package is installed (container, rootfs and OS BOMs)                                                        |
| ANACRON-002 | critical | A file's SHA-256 equals the payload digest hardcoded in the backdoor                                                            |
| ANACRON-003 | high     | A file of 4096 bytes or more, not owned by root, is at `/tmp/anacron-XXXXXXX` (OS BOMs, from the `anacron_temp_files` category) |

The backdoor appends output to the payload it ran, so the digest of a used file
no longer matches ANACRON-002. ANACRON-003 reports such a file by its path, and
its first 4096 bytes still have the digest. Run `obom` as root, because osquery
cannot hash a file it may not read. A clean result covers the files present
during the scan only; an attacker can delete the payload afterwards.

### `brotli-security`

Rules for Brotli decoders that ship inside files no package version describes:
Node.js, the Python `Brotli` and `brotlicffi` wheels, the PHP and Ruby
extensions, the .NET runtime's native libraries, static binaries, Go binaries
built with `github.com/andybalholm/brotli`, and Brotli sources vendored into a
C or C++ tree. They read `cdx:brotli:c:blockSwitchFix` and
`cdx:brotli:go:blockSwitchFix`, which container, rootfs and OS (`obom`) scans
record on native files no package manager owns and C/C++ source scans record on
vendored brotli directories. The fix state is read from the decoder's own
error-name table, not from a version, so Node.js 24.22.1, which still reports
`process.versions.brotli` as `1.2.0`, is not flagged. Files an OS package owns
(`libbrotli1`, `brotli-libs`) are not read; they and their packages are left to
the vulnerability database, which knows the distro's backports. A pip-installed
`Brotli` wheel is a component of its own (`pkg:pypi/brotli`) and its
`_brotli*.so` is also read, so both a PyPI advisory and `BROTLI-RCE-001` can
point at it.

An extension module (a Python `.so` or `.pyd`, a PHP, Ruby or Node.js addon,
the .NET runtime's compression library) becomes a file component only when a
decoder is found in it, and it is not counted in
`cdx:container:unpackagedSharedLibraryCount`. One scan reads at most 4096
executables and libraries, 4096 extension modules and 16 GiB in all; a file
over 2 GiB is not read and carries `cdx:brotli:probe=too-large`. When a cap
leaves files unread, the `binary.brotli-probe.capped` degradation is recorded,
so a clean result is never mistaken for a complete one.

| Rule           | Severity | Description                                                                                                                       |
| -------------- | -------- | --------------------------------------------------------------------------------------------------------------------------------- |
| BROTLI-RCE-001 | high     | A native file embeds Google's C decoder without the CVE-2026-111497 fix (possible code execution from a crafted stream)           |
| BROTLI-RCE-002 | high     | A vendored brotli source tree lacks the fix, so everything built from it inherits the bug                                          |
| BROTLI-RCE-003 | low      | A native file embeds the C decoder, but the linker dropped the error-name table, so its fix state has to be settled from its release |
| BROTLI-DOS-001 | medium   | A Go binary embeds andybalholm/brotli older than v1.2.7, which panics on the same crafted stream                                   |

### `cbom-compliance`

Rules that evaluate certificate assets in a CBOM for expiry and trust-validation problems. Use `--bom-audit-categories cbom` or `crypto-bom` to enable both `cbom-security` and `cbom-compliance`.

| Rule    | Severity | Description                                                                         |
| ------- | -------- | ----------------------------------------------------------------------------------- |
| CBC-001 | high     | Certificate's `notValidAfter` is in the past (compared with `$now()` at audit time) |
| CBC-002 | medium   | Certificate expires within 30 days                                                  |

Both rules name an X.509 certificate by its subject, else by its
`subjectAlternativeName` when the BOM states one, else by the component name.
An OpenSSH certificate is named by its kind (`host` or `user`), its key ID, its
principals and the file it was found in, for example `OpenSSH host certificate
'lab-host' for lab.example.org in '/etc/ssh/host20.cert'`. The type takes the
place of an empty key ID, and after the third principal only the number of the
others is given. Findings therefore name people and hosts. The limits and
escapes that apply to these names in a BOM of cdxgen (see
[CBOM_CERTIFICATES.md](CBOM_CERTIFICATES.md#openssh-certificates)) apply to the
names in a BOM of another tool as well.

#### Findings on files an OS package installed

In the BOM of a container or root filesystem, a finding of any `cbom` rule on
a cryptographic asset says which OS packages own its files. The evidence has
`installedBy` and `installedByCount`, and `locationsWithoutPackage` and
`locationsWithoutPackageCount` for the files no package owns; the lists stop
at five entries. The mitigation points at a package update when a package
owns every file. The severity does not change, because an expired root is
still in use until the package is updated. To leave out the findings that
only a package update can settle, keep those without `installedBy` or with a
`locationsWithoutPackageCount` above zero.

### `cbom-pqc`: post-quantum migration review (opt-in)

The post-quantum migration pack reads the facts cdxgen writes about the transition (#4950 to #4959): the NIST class, status and transition dates on each classified asset, the CNSA status, the TLS default key exchange and its migration target, the replacement algorithm and API, and the agility facts. It is an opt-in category, so a default audit cannot mix migration findings into the misuse findings; select it with `--bom-audit-categories cbom-pqc` in cdxgen or `--categories cbom-pqc` in `cdx-audit`. The `--bom-audit-policy` option of cdxgen and the `--policy` option of `cdx-audit` select the profile: `nist-ir-8547` (the default) or `cnsa-2.0`. The `nist-ir-8547` profile keeps its name for compatibility and follows NIST's [Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions/timelines) page, whose dates supersede those of IR 8547; [PQC_MIGRATION.md](PQC_MIGRATION.md#the-nist-schedules) lists them. A rule of a pack applies only when its `policy` field names the active profile; rules of every other category are unaffected, and turning the pack on leaves the `cbom-security` findings of a scan unchanged.

| Rule    | Severity | Profile      | Finds                                                                                                                                                   |
| ------- | -------- | ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| PQC-001 | medium   | nist-ir-8547 | A quantum-vulnerable key-establishment algorithm, or RSA key transport NIST does not approve (`key-transport-not-approved`), in a project that configures or serves TLS, DTLS or QUIC, one finding per algorithm; also a classical group a protocol's `tlsGroups` state that no component stands for, one finding per protocol                                  |
| PQC-002 | medium   | nist-ir-8547 | A TLS stack whose default is classical while a release with a hybrid default exists; the finding names `hybridPqFrom` and the override setting to drop  |
| PQC-003 | medium   | nist-ir-8547 | A configured group list (nginx, Apache, openssl.cnf, java.security, Node.js code, golem crypto/tls sites) that leaves out the hybrid groups its TLS stack negotiates by default |
| PQC-004 | low      | cnsa-2.0     | A configured or stated group list that keeps classical-only groups beside the hybrid groups                                                                       |
| PQC-005 | low      | nist-ir-8547 | A pre-standard hybrid (X25519Kyber768Draft00) as a default, configured, observed or stated group                                                                |
| PQC-006 | medium   | nist-ir-8547 | A root, intermediate or code-signing certificate valid past 2027 (key or known issuer key on a curve under 384 bits) or past 2028 (any other), or with a key NIST disallows now, with classical key and signature algorithms only (quantum-resistant means a row of the shared post-quantum algorithm table, so the composites and the stateful hash-based signatures are not classical) |
| PQC-007 | low      | nist-ir-8547 | A leaf certificate or key with a classical algorithm valid past 2027 (curve under 384 bits) or past 2028 (any other), or with a key NIST disallows now (a composite, stateful or pre-hash algorithm is not classical)                                                     |
| PQC-008 | low      | nist-ir-8547 | A package repository signing key whose algorithm is quantum-vulnerable                                                                                  |
| PQC-009 | low      | nist-ir-8547 | SSH key exchange without mlkem768x25519-sha256 or sntrup761x25519-sha512, or a classical SSH host key. NIST has approved neither half of the sntrup761 hybrid, so mlkem768x25519-sha256 is the choice that follows NIST                                                   |
| PQC-010 | low      | cnsa-2.0     | An algorithm recorded outside the CNSA suites (`cdx:crypto:cnsa:status=outside-cnsa`), or a protocol's stated TLS group outside them (`cdx:crypto:cnsa:groupsOutside`); its mitigation plans migration to CNSA 2.0 by December 31, 2031 under the current CNSA 2.0 FAQ (October 2026, Ver. 2.2), with the CNSSP 15 transition no later than 2030, ahead of the per-category 2033 dates in the September 2022 CNSA 2.0 announcement |
| PQC-011 | medium   | nist-ir-8547 | A source module whose resolved toolchain checks only the Ed25519 signature of sum.golang.org and not the ML-DSA-44 one (before go1.26.12, go1.27.0 to go1.27.4, and every older line); GO-SUM-001 is the counterpart for an installed toolchain |
| PQC-012 | high     | nist-ir-8547 | The main module states GODEBUG `tlsauth=pq` but resolves with a Go 1.26 toolchain, which does not support the setting, so the program panics at startup |
| PQC-013 | medium   | nist-ir-8547 | An algorithm on an elliptic curve under 384 bits, deprecated now and disallowed after 2027 (`cdx:crypto:pqc:disallowedAfter` of `2027`); the classical half of a hybrid, and key establishment PQC-001 already reports in the same BOM, are left out |
| PQC-014 | low      | nist-ir-8547 | A hash, MAC or key derivation that loses NIST approval after 2030 (classes `symmetric-112-bit` and `legacy-hash-construction`); plain SHA-1 is reported by CBS-001 |
| PQC-015 | medium   | nist-ir-8547 | An algorithm NIST disallows today for new protection (`cdx:crypto:pqc:status` of `disallowed`), such as RSA-1024, P-192, DSA, a SHA-1 signature, IKE groups 22 to 24, X25519 or PKCS #1 v1.5 key transport; the classical half of a hybrid, and key establishment PQC-001 already reports in the same BOM, are left out. A rule cannot see which categories a run evaluates, so with `cbom-security` also on, the same component may have a CBS-001, CBS-003, CBS-005 or CBS-006 finding as well |

PQC-003 joins a configured group list to the TLS stack the BOM records for it: an OpenSSL or LibreSSL package for nginx, Apache and openssl.cnf lists, a JDK for java.security, a Node.js runtime for group lists set in code, and the Go stack the TLS default table wrote for the program (a `cdx:crypto:tls:defaultSource` of `go@...`) for a `crypto/tls.Config` site the golem analyzer saw, whose `cdx:crypto:tls:defaultKeyExchange` is `hybrid-pq`. The Go stack is read from the metadata component a source scan records the program with as well as from the components, because a source scan puts those facts on the metadata component and only a container scan puts them on the binary's component. A golem site stays quiet when the program states `cdx:go:godebug:tlsmlkem=0`, which a source scan and golem record on the metadata component, because the stack then negotiates no hybrid group by default and the explicit classical list is no downgrade. A list whose stack the BOM does not record gives no finding. A finding on a golem site appears when the saved BOM is audited afterwards (`cdx-audit --bom <file>`), because the audit inside the generation (`cdxgen --bom-audit`) runs before the evidence step attaches golem components. PQC-002 and PQC-005 read the TLS facts the metadata component carries as well as the components, because a source scan writes a Go main module's default there; a metadata component whose bom-ref is also listed in `components[]` is reported once. PQC-009 reads the SSH configuration facts the sshd_config and ssh_config reader writes on the protocol component. Its key-exchange half judges a plain `KexAlgorithms` list as written, and a list that starts with `+` or `^` (which keeps the built-in default in the effective list) or `-` by `cdx:crypto:ssh:effectiveKeyExchange`, so it stays quiet when that fact is `hybrid-pq` or when no default could be resolved. Its host key half checks every comma-separated entry of `cdx:crypto:ssh:hostKeyAlgorithms`, including the FIDO `sk-` types, and the message names only the half that fired. The reader follows `Include` inside the scanned tree, so the list PQC-009 judges is the one sshd uses. Components that state cryptography are read wherever they are nested, as if they were listed in `components[]`, and one that is also listed there is reported once. Every rule has a passing and a failing fixture in `lib/stages/postgen/auditBomPqc.poku.js`.

PQC-012 is the one high-severity rule of the pack, because `tlsauth=pq` on a toolchain that cannot honour it stops the program at startup rather than describing a weaker default to migrate from. PQC-011 and PQC-012 read `cdx:go:resolvedToolchain` on the metadata component, the toolchain that resolved the module graph: a `go` or `toolchain` directive is only a lower bound the go command may exceed, so a module whose resolved toolchain the scan did not record gives no finding. The FIPS 140-3 module a build links is chosen by `GOFIPS140` at build time, so only GO-TLSAUTH-001, on a binary, can read it.

## Writing custom rules

Rules are YAML files placed in a directory and loaded via `--bom-audit-rules-dir`. Each file can contain a single rule object or a YAML array of rules.

### Rule schema

```yaml
- id: CUSTOM-001 # Required: unique identifier
  name: "Human-readable name" # Optional: display name (defaults to id)
  description: "Long description" # Optional: detailed explanation
  severity: high # Required: critical, high, medium, or low
  category: my-category # Required: grouping for --bom-audit-categories
  variables: # Optional: JSONata expressions evaluated once against the BOM and bound as $name
    scripted: components[$prop($, 'cdx:npm:hasInstallScript') = 'true']
  condition: | # Required: JSONata expression returning matches
    components[
      $prop($, 'cdx:npm:hasInstallScript') = 'true'
    ]
  location: | # Optional: JSONata expression for finding location
    { "bomRef": $."bom-ref", "purl": purl }
  message: "Template with {{ name }}" # Required: message template with {{ expr }} interpolation
  mitigation: "How to fix this" # Optional: remediation guidance
  attack: # Optional: MITRE ATT&CK metadata propagated to findings / SARIF / annotations
    tactics: [TA0001, TA0004]
    techniques: [T1195.001]
  evidence: | # Optional: JSONata expression for evidence data
    { "key": $prop($, 'cdx:npm:risky_scripts') }
```

### Available JSONata helpers

The rule engine registers custom functions for working with CycloneDX properties:

| Function                      | Description                                                                                                                                     | Example                                                                                    |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| `$prop(obj, name)`            | Extract a property value by name                                                                                                                | `$prop($, 'cdx:npm:hasInstallScript')`                                                     |
| `$nullSafeProp(obj, name)`    | Extract a property value but return `""` when it is missing; useful for string matching                                                         | `$nullSafeProp($, 'cdx:github:workflow:triggers') ~> $contains('pull_request')`            |
| `$hasProp(obj, name)`         | Check if property exists                                                                                                                        | `$hasProp($, 'cdx:npm:risky_scripts')`                                                     |
| `$hasProp(obj, name, value)`  | Check if property equals value                                                                                                                  | `$hasProp($, 'cdx:npm:isLink', 'true')`                                                    |
| `$p(obj, name)`               | Short alias for `$prop`                                                                                                                         | `$p($, 'cdx:go:local_dir')`                                                                |
| `$hasP(obj, name, value)`     | Short alias for `$hasProp`                                                                                                                      | `$hasP($, 'cdx:gem:yanked', 'true')`                                                       |
| `$propBool(obj, name)`        | Extracts property and normalizes to JS boolean ( true / false / null ). Case-insensitive and null-safe.                                         | `$propBool($, 'cdx:github:workflow:hasWritePermissions') = true`                           |
| `$propList(obj, name)`        | Splits comma-separated property strings into a trimmed JSONata array. Returns [] if missing.                                                    | `$propList($, 'cdx:github:workflow:triggers')`                                             |
| `$listContains(val, target)`  | Safely checks if val (array or string) contains target. Works with both $propList output and raw strings.                                       | `$listContains($propList($, 'cdx:vscode-extension:contributes'), 'terminal-access')`       |
| `$safeStr(val)`               | Guarantees a trimmed string return. Converts null/undefined to "" . Ideal for regex matching and template interpolation.                        | `$match($safeStr($prop($, 'cdx:npm:versionSpecifiers')), /^\^/)`                           |
| `$propValues(obj, name)`      | Returns every value of a repeatable property (such as `cdx:crypto:sourceType`) as an array.                                                     | `'observed-tls' in $propValues($, 'cdx:crypto:sourceType')`                                |
| `$certEndMillis(val)`         | Certificate end of validity in epoch milliseconds. A date-only value is valid through the end of that UTC day; unparseable values give nothing. | `$certEndMillis(cryptoProperties.certificateProperties.notValidAfter) < $toMillis($now())` |
| `$transitionCutoff(component)` | RFC 3339 moment from which a certificate or key that is still valid outlives the next change of its NIST status: `2028-01-01T00:00:00Z` when its key, or its issuer's key where the BOM records it, is on a curve under 384 bits, `2026-12-30T00:00:00Z` (the catalog date) when that key is disallowed today, otherwise `2029-01-01T00:00:00Z`. Gives nothing for a component that is not a cryptographic asset. It does not say whether the algorithm is quantum-vulnerable. | `$certEndMillis(cryptoProperties.certificateProperties.notValidAfter) >= $toMillis($transitionCutoff($))` |
| `$certificateLabel(obj)` | The words that name a certificate component at the start of a message, as CBC-001 and CBC-002 use them. | `$certificateLabel($)` |
| `$isOpenSshCertificate(obj)` | `true` for an OpenSSH certificate, `false` for an X.509 one. A component that states no format counts as X.509 unless its other facts say SSH. | `$not($isOpenSshCertificate($))` |
| `$certificateTrust(obj)` | What the trust stores of the scanned system say about a certificate: `distrusted`, `trusted`, `deselected` (a store lists it without trusting it) or `none` (it is in no trust store). Distrust in one place wins over trust in another. | `$certificateTrust($) = 'trusted'` |
| `$transitionCutoff(obj)` | The date from which a certificate or key that is still valid outlives the next change of its NIST status: `2028-01-01T00:00:00Z` for a curve under 384 bits, `2029-01-01T00:00:00Z` for any other classical key, and `2026-12-30T00:00:00Z` for one NIST disallows already. A certificate takes the earliest date of its own key and its issuer's key. Gives nothing for a component that is not a cryptographic asset. | `$certEndMillis(cryptoProperties.certificateProperties.notValidAfter) >= $toMillis($transitionCutoff($))` |
| `$timeMillis(val)`            | An ISO 8601 date or date-time in epoch milliseconds; a date and time without a zone is UTC. Unlike `$toMillis`, a value it cannot read gives nothing instead of an error, so the rule skips that component only. | `$timeMillis($prop($, 'cdx:npm:latestPublishTime')) < $toMillis($now())` |
| `$startsWith(str, prefix)`    | String prefix check                                                                                                                             | `$startsWith(purl, 'pkg:nix/')`                                                            |
| `$endsWith(str, suffix)`      | String suffix check                                                                                                                             | `$endsWith(name, '-beta')`                                                                 |
| `$arrayContains(arr, value)`  | Check array membership                                                                                                                          | `$arrayContains(tags, 'deprecated')`                                                       |
| `$auditComponents(bom)`       | Return a deduplicated array of top-level BOM components plus any `formulation[].components`                                                     | `$auditComponents($)[$prop($, 'cdx:github:action:isShaPinned') = 'false']`                 |
| `$auditServices(bom)`         | Return a deduplicated array of top-level BOM services                                                                                           | `$auditServices($)[$contains($safeStr($prop($, 'cdx:service:ExecStart')), '/tmp/')]`       |
| `$auditWorkflows(bom)`        | Return a deduplicated array of all `formulation[].workflows` entries                                                                            | `$auditWorkflows($)[$prop($, 'cdx:github:workflow:hasHighRiskTrigger') = 'true']`          |
| `$formulationComponents(bom)` | Return only `formulation[].components`                                                                                                          | `$formulationComponents($)[$prop($, 'cdx:github:step:type') = 'run']`                      |

### Message templates

The `message` field supports `{{ expression }}` syntax for dynamic content. The template context includes the matched component/item plus the full BOM:

```yaml
message: "Package '{{ name }}@{{ version }}' from registry {{ $prop($, 'cdx:pypi:registry') }}"
```

An expression that has no value for the matched item prints `unknown`; use
`$firstNonEmpty()` or a condition for better words. The text stays as written
when the expression does not compile, and when it has no value and follows a
`$`, so that a mitigation can quote a GitHub Actions `${{ }}` expression. A
value taken from the BOM is never evaluated as a template.

### Condition patterns

#### Match components by property value

```yaml
condition: |
  components[
    $prop($, 'cdx:npm:hasInstallScript') = 'true'
  ]
```

#### Match components by property existence

```yaml
condition: |
  components[
    $hasProp($, 'cdx:go:local_dir')
  ]
```

#### Combine multiple conditions

```yaml
condition: |
  $auditComponents($)[
    $prop($, 'cdx:github:action:isShaPinned') = 'false'
    and (
      $prop($, 'cdx:github:workflow:hasWritePermissions') = 'true'
      or $prop($, 'cdx:github:job:hasWritePermissions') = 'true'
    )
  ]
```

#### Match workflow data

```yaml
condition: |
  $auditWorkflows($)[
    $nullSafeProp($, 'cdx:github:workflow:triggers') ~> $contains('pull_request_target')
  ]
```

#### Correlate matches with the rest of the BOM

The predicate of a `condition` runs for every component, and `message`, `location` and `evidence` run for every finding. A BOM-wide lookup placed in any of them, such as `$count($$.components[...])`, is repeated each time, so its cost grows with the square of the BOM size. Put such lookups in `variables` instead. Each entry is evaluated once against the full BOM, in order, and is available as `$name` to the later entries and to every other expression of the rule. Keep the lists copied into `evidence` short, because every finding carries its own copy.

```yaml
variables:
  gitPackages: |
    components[$startsWith(purl, 'pkg:cargo/') and $hasProp($, 'cdx:cargo:git')]
  gitPackagePurls: |
    $gitPackages[[0..24]].purl
condition: |
  $count($gitPackages) > 0 ? $auditComponents($)[
    $prop($, 'cdx:github:action:disablesBuildCache') = 'true'
  ]
evidence: |
  { "matchingPackageCount": $count($gitPackages), "matchingPackages": $gitPackagePurls }
```

### ATT&CK metadata in outputs

When a rule defines an `attack:` block, cdxgen carries that metadata through to:

- BOM-audit finding objects as `attackTactics` / `attackTechniques`
- CycloneDX annotations as `cdx:audit:attack:tactics` / `cdx:audit:attack:techniques`
- SARIF rule/result `properties` and SARIF tags like `ATT&CK:TA0004`

This keeps the rule schema lightweight while making ATT&CK-aligned detections available to downstream reporting and triage pipelines.

#### Use purl-based filtering

```yaml
condition: |
  components[
    $startsWith(purl, 'pkg:nix/')
    and $prop($, 'cdx:nix:revision') = null
  ]
```

## Output formats

### Console output

Findings are printed with severity-coded icons:

```
Formulation audit: 3 finding(s)

⛔ [CUSTOM-001] Critical finding message
🔴 [CI-001] Unpinned GitHub Action 'actions/setup-node@v3' in workflow with write permissions
🟡 [CI-003] GitHub Action 'actions/checkout@v3' pinned to mutable tag (not SHA)
🔵 [INT-005] npm package 'leftpad@0.0.1' is deprecated
```

### CycloneDX annotations

When the BOM spec version is ≥ 1.4, findings are embedded as annotations:

```json
{
  "annotations": [
    {
      "subjects": ["urn:uuid:..."],
      "annotator": {
        "component": { "name": "cdxgen", "version": "..." }
      },
      "timestamp": "2025-01-01T00:00:00.000Z",
      "text": "Unpinned GitHub Action 'actions/setup-node@v3' in workflow with write permissions",
      "properties": [
        { "name": "cdx:audit:ruleId", "value": "CI-001" },
        { "name": "cdx:audit:severity", "value": "high" },
        { "name": "cdx:audit:category", "value": "ci-permission" },
        { "name": "cdx:audit:mitigation", "value": "Pin action to full SHA..." }
      ]
    }
  ]
}
```

Audit and validation annotations now render their properties as markdown tables instead of JSON blobs, which improves readability in Dependency-Track, GitHub, and other CycloneDX annotation consumers.

## Environment variables

| Variable                  | Description                                             |
| ------------------------- | ------------------------------------------------------- |
| `CDXGEN_DEBUG_MODE=debug` | Show verbose audit logging                              |
| `CDXGEN_SECURE_MODE=true` | Enable secure mode (audit failures cause non-zero exit) |

## Relationship to custom properties

The audit rules are powered by the [cdx: Custom Properties](CUSTOM_PROPERTIES.md) that cdxgen adds to BOM components, workflows, and metadata. See that document for the full inventory of available properties and their value semantics.

## Frequently asked questions

**Q: Does `--bom-audit` slow down BOM generation?**

`--bom-audit` now has two layers:

1. the original in-memory BOM audit, which evaluates JSONata expressions against the generated BOM
2. a predictive dependency audit for npm and PyPI components, which may resolve source repositories and generate child SBOMs

For projects without npm/PyPI dependencies, the overhead is usually minimal. For npm/PyPI-heavy projects, the predictive pass can add noticeable time because it may query registries and inspect upstream source repositories.

To keep large projects responsive, the predictive pass now prints a preflight hint for larger target sets, skips trusted-publishing-backed packages by default, and prioritizes required dependencies before optional ones when a target cap applies.

**Q: What are the limitations of `--bom-audit --dry-run`?**

Dry-run BOM audit is intentionally conservative:

1. formulation findings are complete only to the extent that the generated BOM captured the relevant metadata
2. predictive dependency audit is limited to candidate-target planning
3. registry metadata enrichment, upstream repository cloning, and child SBOM generation are skipped
4. categories that depend heavily on predictive upstream inspection, especially parts of `package-integrity`, will produce fewer findings than a normal run

**Q: Can I disable specific built-in rules?**

Use `--bom-audit-categories` to restrict which categories run. Individual rule disabling is planned for a future release.

**Q: How does provenance affect the predictive audit score?**

Registry-visible provenance such as trusted publishing, provenance URLs, and verified uploaders is treated as a score reducer and confidence input. Missing provenance is only used as a weak contextual detector and is never intended to produce a high-severity finding on its own.

**Q: How do I use this in CI/CD pipelines?**

```yaml
# GitHub Actions example
- name: Generate SBOM with audit
  run: |
    cdxgen -o bom.json --bom-audit --bom-audit-fail-severity high
  env:
    CDXGEN_SECURE_MODE: "true"
```

In secure mode, any finding at or above `--bom-audit-fail-severity` causes a non-zero exit code, failing the pipeline step, and so does a CI configuration file that cdxgen could not parse.
