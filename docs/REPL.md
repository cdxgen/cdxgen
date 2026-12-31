# REPL / cdxi, Explore BOMs interactively

`cdxi` opens an interactive shell for creating, importing, querying, and reviewing CycloneDX BOMs.

It is useful when you want fast, ad hoc investigation without writing one-off scripts.

## Who should use this

- **Developers**, inspect dependencies, services, formulation data, and evidence quickly
- **AppSec engineers**, triage audit annotations, provenance signals, and dependency relationships
- **IR / platform teams**, pivot through OBOM categories and runtime inventory interactively

## Quick start

```shell
# Start an empty REPL
cdxi

# Import a BOM immediately
cdxi bom.json

# Import an enriched evidence BOM
cdxi bom.evinse.json
```

If `bom.json` exists in the current directory, `cdxi` imports it automatically.

## Common workflows

### Create a BOM and inspect it

```text
.create .
.summary
.aibom
.print
.tree
```

### Search and query

```text
.search spring
.query components[name ~> /spring/i]
.sort name
.inspect pkg:npm/lodash@4.17.21
```

### Review provenance and trusted publishing

```text
.trusted
.provenance
```

### Review source-derived crypto inventory

```text
.cryptos
.sourcecryptos
```

### Review certificates and the post-quantum migration view

```text
.certs
.certchain <bom-ref|spki-prefix|cert-prefix>
.pqc
.pqc <action>
.pqcdiff <old-bom.json>
.cryptocsv
```

`.certs` prints the certificate components with role, issuer, expiry, and SPKI prefix, and `.certchain` walks the issuer chain above one certificate and the certificates issued under it. `.pqc` prints the post-quantum migration view grouped by the actions of the NSA advisory plus a group for certificates the algorithm tables cannot assess (`inventory`, `tls`, `ca`, `resign`, `update`, `triage`, `unassessed`), and `.pqc <action>` lists the items of one action. The `resign` action lists the signing keys and certificates that outlive their date on NIST's algorithm transitions page: the end of 2027 for a curve under 384 bits, the end of 2028 for any other classical key, and every one whose key NIST disallows now. Both classify a BOM another tool wrote on read, so the view works on foreign CBOMs. `.pqcdiff` compares the loaded CBOM with an earlier file and reports assets added, removed, and changed. The earlier file may be CycloneDX JSON or protobuf, at 1.x or 2.0, or SPDX 3 JSON-LD, whatever the version of the loaded one; the number of parts of a 2.0 file that could not be read is printed with its name, and a file that is not a BOM is reported as such and not compared. SPDX has no crypto assets of its own, so an SPDX file is compared only when it is an export of cdxgen that carries them. `.cryptocsv` prints the inventory as CSV with one row per algorithm use. See [PQC_MIGRATION.md](PQC_MIGRATION.md) for the workflow these commands serve.

### Review unpackaged native file inventory from images and rootfs snapshots

```text
.unpackagedbins
.unpackagedlibs
```

### Review audit output carried in annotations

```text
.auditfindings
.auditactions
.dispatchedges
```

### Review Cargo-native hotspots and workflows

```text
.cargohotspots
.cargoworkflows
```

### Review Go Evinse and Golem evidence

```text
.golemsummary
.golemhotspots
.golemcoverage
.golemtips
```

### Review Scala Evinse evidence

```text
.scalasemsummary
```

### Review evidence and services

```text
.occurrences
.callstack
.services
.formulation
```

### OBOM investigation pivots

```text
.osinfocategories
.processes
.services_snapshot
.startup_items
.obomtips
```

### Firmware investigation pivots

```text
.firmware
.firmwaremodules
.firmwaresboms
.firmwarekeys
```

### HBOM investigation pivots

```text
.hbomsummary
.hbomdiagnostics
.hbomfirmware
.hbombuses
.hbompower
.hbomtips
```

## Command reference

### BOM lifecycle

| Command          | Description                                                                                              |
| ---------------- | -------------------------------------------------------------------------------------------------------- |
| `.create <path>` | Generate a BOM for a local path and load it into the session                                             |
| `.import <path>` | Import a CycloneDX JSON BOM, SPDX JSON-LD BOM, or `.cdx` / `.proto` binary                               |
| `.save [path]`   | Save the current BOM; an imported CycloneDX 2.0 BOM is saved as a 2.0 document rendered from the model   |
| `.summary`       | Print a high-level BOM summary                                                                           |
| `.aibom`         | Render an operator-friendly AI-BOM view with pedigree, datasets, licenses, and quantization explanations |
| `.sbom`          | Print the current BOM object                                                                             |
| `.exit`          | Exit the shell                                                                                           |

### Query and navigation

| Command                            | Description                                            |
| ---------------------------------- | ------------------------------------------------------ |
| `.search <text>`                   | Case-insensitive search across common component fields |
| `.query <jsonata>`                 | Run a raw JSONata expression                           |
| `.sort <field-or-jsonata-order>`   | Sort components and print the result                   |
| `.inspect <name-or-purl-fragment>` | Print the full JSON for a matching component           |
| `.update \| query \| object \|`    | Modify components with a JSONata update expression     |

### Inventory views

| Command           | Description                                                                                     |
| ----------------- | ----------------------------------------------------------------------------------------------- |
| `.print`          | Print components as a table                                                                     |
| `.tree`           | Print the dependency tree                                                                       |
| `.provides`       | Print the `provides` tree                                                                       |
| `.cryptos`        | Show `cryptographic-asset` components                                                           |
| `.sourcecryptos`  | Show source-derived crypto algorithm components                                                 |
| `.certs`          | Show certificate components with role, issuer, expiry and SPKI prefix                           |
| `.certchain`      | Show the issuer chain above a certificate (`.certchain <bom-ref|spki-prefix|cert-prefix>`)      |
| `.pqc`            | Print the post-quantum migration view; `.pqc <action>` lists one of the advisory actions    |
| `.pqcdiff`        | Compare the loaded CBOM with another (`.pqcdiff <old-bom.json>`)                                |
| `.cryptocsv`      | Print the crypto inventory as CSV, one row per algorithm use                                    |
| `.unpackagedbins` | Show executable file components not owned by OS packages                                        |
| `.unpackagedlibs` | Show shared library file components not owned by OS packages                                    |
| `.instrumented`   | Show dynamically instrumented libraries and verification evidence                               |
| `.frameworks`     | Show framework components                                                                       |
| `.licenses`       | Show license distribution                                                                       |
| `.tagcloud`       | Show a text cloud from component descriptions and tags                                          |
| `.validate`       | Validate the current BOM against CycloneDX JSON Schema; an imported 2.0 BOM is validated as 2.0 |

### Provenance and trust

| Command       | Description                                       |
| ------------- | ------------------------------------------------- |
| `.trusted`    | Show components with trusted publishing metadata  |
| `.provenance` | Show components with registry provenance evidence |

### Audit-oriented commands

| Command          | Description                                                                   |
| ---------------- | ----------------------------------------------------------------------------- |
| `.auditfindings` | Summarize `--bom-audit` and `cdx-audit` annotations from the loaded BOM       |
| `.auditactions`  | Show `cdx-audit` next actions and upstream guidance                           |
| `.dispatchedges` | Show correlated sender → receiver workflow edges captured by predictive audit |

These commands are most useful after importing a BOM generated with `--bom-audit` or a BOM annotated by `cdx-audit`.

### Cargo-oriented commands

| Command           | Description                                                                               |
| ----------------- | ----------------------------------------------------------------------------------------- |
| `.cargohotspots`  | Show Cargo package components with high-signal source, workspace, target, or build fields |
| `.cargoworkflows` | Show Cargo-native formulation entries plus Cargo-related GitHub Actions/setup/run steps   |

These commands are most useful after importing a Cargo SBOM generated with `--include-formulation`, `--bom-audit`, or both.

### Go Evinse and Golem commands

| Command          | Description                                                                                  |
| ---------------- | -------------------------------------------------------------------------------------------- |
| `.golemsummary`  | Summarize Golem tool metadata, call graph mode, counts, build surface, and evidence coverage |
| `.golemhotspots` | Show Go components with security, local replacement, private module, or vendored signals     |
| `.golemcoverage` | Show Go components with Golem occurrence, scope, or call-stack evidence                      |
| `.golemtips`     | Print suggested Go Evinse/Golem investigation pivots                                         |

These commands are most useful after importing a BOM generated with `evinse -i bom.json -o bom.evinse.json -l go`. Pair them with `.occurrences`, `.callstack`, and `.auditfindings` for source evidence and BOM audit triage.

### Memory-safety commands

| Command            | Description                                                                                    |
| ------------------ | ------------------------------------------------------------------------------------------------ |
| `.unsafehotspots`  | Show components carrying rusi, golem, or kosi memory-safety findings                            |

It reads the `cdx:<tool>:memorySafety:*` properties of a BOM generated with `evinse -l go --golem-memory-safety`, `evinse -l kotlin`, or `evinse -l rust --rusi-memory-safety --memory-safety-sarif memory-safety.sarif.json`. The finding messages are not in the BOM; the SARIF file holds them beside it.

### Scala Evinse command

| Command            | Description                                                                                  |
| ------------------ | -------------------------------------------------------------------------------------------- |
| `.scalasemsummary` | Summarize the scalasem run context, its diagnostics, and the occurrence and service coverage |

It works on a BOM generated with `evinse -l scala` or `cdxgen --evidence` for a Scala project, and says so when the loaded BOM carries no scalasem properties.

### Evidence and SaaSBOM review

| Command            | Description                              |
| ------------------ | ---------------------------------------- |
| `.occurrences`     | Show components with occurrence evidence |
| `.callstack`       | Show components with call-stack evidence |
| `.services`        | Show services                            |
| `.vulnerabilities` | Show vulnerabilities from a VDR          |
| `.formulation`     | Show formulation data                    |

### HBOM and host hardware review

| Command            | Description                                                                             |
| ------------------ | --------------------------------------------------------------------------------------- |
| `.firmware`        | Show the parts of a firmware image as a tree, with sizes and unread parts              |
| `.firmwaremodules` | List UEFI modules. Give a name or GUID to filter, as in `.firmwaremodules UefiPxeBcDxe` |
| `.firmwaresboms`   | List the SBOMs embedded in a firmware image and what they describe                     |
| `.firmwarekeys`    | List the Secure Boot variables and their certificates                                  |
| `.hbomsummary`     | Summarize HBOM host metadata, evidence coverage, class mix, and diagnostics             |
| `.hbomclasses`     | Show component counts by HBOM hardware class                                            |
| `.hbomevidence`    | Show collector profile plus command and observed-file evidence                          |
| `.hbomdiagnostics` | Show parsed command diagnostics, issue counts, and install/privilege hints              |
| `.hbomfirmware`    | Show firmware, board, TPM, and update-managed components plus host firmware provenance  |
| `.hbombuses`       | Show USB, PCI, display-link, and external-expansion components with bus-security pivots |
| `.hbompower`       | Show power and battery components with detailed runtime and design-capacity telemetry   |
| `.hbomtips`        | Print suggested HBOM investigation pivots                                               |

### OBOM and runtime inventory

| Command             | Description                                                                                                                  |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `.osinfocategories` | List available osquery-derived categories                                                                                    |
| `.obomtips`         | Print suggested OBOM investigation pivots                                                                                    |
| `.<category>`       | Run a built-in OS-query category command such as `.processes`, `.services_snapshot`, `.scheduled_tasks`, or `.startup_items` |

## Input types

`cdxi` can import:

- CycloneDX JSON BOMs
- SPDX JSON-LD documents, converted into a CycloneDX-like interactive view
- protobuf `.cdx` / `.proto` BOMs
- OCI references such as `ghcr.io/...` or `docker.io/...` when a CycloneDX attachment is present

## REPL history

History is stored under `$HOME/.config/.cdxgen/.repl_history`.

Set `CDXGEN_REPL_HISTORY` to override the history file location.

## Security notes

- `.create` can invoke the same dependency-resolution paths as `cdxgen`; treat untrusted source trees with the same caution you would use for CLI scans. It follows the same install rule as well: installs, and with them the scanned project's own build tooling, are off in secure mode (`CDXGEN_SECURE_MODE=true` or Node.js `--permission`) and in dry-run mode. `cdxi` has no `--install-deps` option, so set `CDXGEN_INSTALL_DEPS=false` to turn installs off for a session, or `CDXGEN_INSTALL_DEPS=true` to turn them back on in secure mode.
- `.query` and `.update` execute JSONata expressions against the loaded BOM. They are powerful and intended for trusted interactive use. An update names the location and the new members, as in `.update components[name = 'a']|{'scope': 'required'}`.
- Imported audit annotations may contain repository URLs, workflow file paths, and remediation notes. Review before sharing screenshots or session logs.

## Cargo analyst tips

- Generate Cargo BOMs with `--include-formulation` to surface build.rs, native-helper, and workspace metadata.
- Add `--bom-audit` when you want Cargo-native workflow/build correlations such as mutable Cargo setup actions or Cargo build/test steps against native build surfaces.
- Use `.cargohotspots` first to identify yanked crates, local/git sources, and build-only workspace helpers.
- Use `.cargoworkflows` next to compare Cargo formulation signals with the exact GitHub Actions/setup/cache/build steps seen in CI.

## Container, rootfs, and CBOM tips

- Use `.unpackagedbins` and `.unpackagedlibs` after importing a container or rootfs BOM when you want to inspect executable or shared-library file components that were not traced back to OS package ownership.
- Use `.sourcecryptos` after importing a CBOM or an SBOM generated with `--include-crypto` when you want just the source-derived crypto algorithms detected from JavaScript or TypeScript AST analysis.
- Pair `.sourcecryptos` with `.inspect <name>` when you want the exact `cdx:crypto:sourceLocation` and `internal:SrcFile` evidence for a detected algorithm.

## Related docs

- [CLI Usage](CLI.md)
- [BOM Audit](BOM_AUDIT.md)
- [cdx-audit](CDX_AUDIT.md)
- [evinse](EVINSE.md)
- [Go Evinse with Golem](GO_EVINSE_GOLEM.md)
- [OBOM lessons](OBOM_LESSONS.md)
