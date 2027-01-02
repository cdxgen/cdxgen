# Migrating to cdxgen v14

This document lists what changes for users of cdxgen when they move from 13.x to 14.0.0. Each entry says who notices the change and what to do about it. It covers only changes that are already on the master branch, and grows until 14.0.0 is released.

The BOM itself, the output files, the reports in JSON, SARIF and Markdown, and the exit status of a correct command line are the same as before for the changes listed here, except where an entry says otherwise. Most entries concern the diagnostic output, which cdxgen writes to standard error.

## Mistakes on the command line end the run

An unknown option, an unknown value of `--type` or `--exclude-type`, or a second path now ends the run with exit status 1 before anything is scanned or written. This applies to `cdxgen` and the commands that share its options, and to `evinse`, `hbom`, `tracebom`, `cdxi` and the `cdx-` commands. cdxgen suggests a correction and never applies one.

In v13 such a run finished with exit status 0. In `cdxgen --bogus-flag /path` the path was taken as the value of the option, so the current folder was scanned.

```console
# Before (v13)
$ cdxgen --ouput sbom.json .
(the BOM of the current folder is written to bom.json, exit status 0)

# After (v14)
$ cdxgen --ouput sbom.json .
Unknown option --ouput. Did you mean --output?

$ cdxgen -t java . lib
cdxgen takes one path. Not used: 'lib'.
```

Scripts that pass an option that never had an effect stop working. Fix or remove the option that the message names, and run one command for each path. These cases are easy to miss:

- A value written against a short option, such as `-tjava`, was never read as a value. Write `-t java`.
- `-t cbom` never selected anything. Run the `cbom` command, or add `--include-crypto` to another type.
- `cdx-audit -r sarif` never chose a report format. Use `--report sarif`.
- `hbom` has no `--bom-audit`. Use `cdxgen -t hbom --bom-audit`.
- `tracebom`, `cdx-convert`, `cdx-sign`, `cdx-verify` and `cdx-audit` take no path. Name the files with options, such as `cdx-convert -i bom.json`.

Keys in a config file and unknown `CDXGEN_` environment variables are treated as before. A project type given through `CDXGEN_TYPE` is checked like `--type`.

## `--help` prints the common options

`cdxgen --help` printed every option in one list of more than 240 lines. It now prints the common options with examples. Use `cdxgen --help all` for the whole list, `cdxgen --help <topic>` for one topic, and `cdxgen --help <word>` to search. Options that were hidden, such as those of `--bom-audit`, are listed under their topic. The other commands follow the same layout.

A script that searches the help text for an option needs `--help all`.

## Failures and warnings have codes

Failures and warnings are printed as a code, a sentence, the path or package concerned and what to do about it. [docs/MESSAGES.md](docs/MESSAGES.md) describes every code.

```console
# Before (v13)
npm install has failed. Generated SBOM will be empty or with a lower precision.
(the error output of npm)

# After (v14)
CDX1301 The npm install failed, so the BOM is empty or less precise (/src/app). Run with --verbose to see the npm output, or pass --no-install-deps and commit the lock file.
```

Anything that matches the old sentences needs to match the code instead. The first message of a kind is printed when it happens, and repeats are counted in the closing summary. Security messages are always printed. With `--verbose` every message is printed.

The output of a build tool or helper that failed, such as Maven, Gradle, npm, pip, go, cargo, docker, atom or trivy, is printed only with `--verbose`, in debug mode or with `--fail-on-error`. Before, much of it was always printed. Stack traces are printed only in debug mode.

The table below names the codes of the messages that scripts most often match.

| Old text (start) | Code |
| --- | --- |
| `<path> doesn't exist` | CDX1001 |
| `Unable to resolve repository URL for purl` | CDX1011 |
| Git clone failures | CDX1012, CDX1817, CDX1818 |
| Manifests and lock files that cannot be read or parsed | CDX1112, CDX1113, CDX1306, CDX1412 |
| `*** GRADLE BUILD ERRORS ***` and Gradle dependency failures | CDX1201 to CDX1204 |
| Maven, sbt, Bazel and Mill failures and tips | CDX1205 to CDX1215 |
| `npm install has failed` and its tips | CDX1301 to CDX1304 |
| `Generating an SBOM without a lockfile is risky` | CDX1305 |
| `Found a Deno manifest (deno.json/deno.jsonc) without a deno.lock` | CDX1321 |
| `Package name/version spoofing detected` | CDX1308 |
| Entries whose paths point outside the project | CDX1316, CDX1317 |
| `Virtual env creation has failed`, and poetry, pip, uv and pixi failures | CDX1401 to CDX1411 |
| `go mod graph command has failed`, `go list -deps command has failed` | CDX1501, CDX1502 |
| cargo failures | CDX1531 to CDX1533 |
| .NET restore and `project.assets.json` failures | CDX1561 to CDX1565 |
| `Bundle install has failed` | CDX1601 to CDX1605 |
| `composer install` failures | CDX1631 to CDX1633 |
| Swift and CocoaPods failures | CDX1661 to CDX1664 |
| Container daemon, pull and extraction failures | CDX1701 to CDX1710 |
| osquery failures | CDX1731 to CDX1733 |
| Registry rate limits and lookups | CDX1801 to CDX1806 |
| Dependency-Track and TEA failures | CDX1807, CDX1810 to CDX1816, CDX1819 |
| atom, dosai, golem, rusi, kosi and scalasem failures | CDX1901 to CDX1917 |
| `Failed to parse <file>`, `is not a readable SBOM` (cdx-validate) | CDX1150, CDX1151 |

## A run ends with a summary

Every run that writes a BOM now ends with a summary on standard error: the number of components, how they divide by ecosystem, the main notes, the files written and one suggested command. When a build tool failed, the first line starts with `Partial result:`. Without a terminal the summary is a few plain lines:

```console
3,293 components from 1 ecosystem in 4.5s
Found: npm 3,293
BOM: /path/bom.json (CycloneDX 1.7)
Next: cdx-validate -i /path/bom.json
```

`evinse`, `hbom`, `tracebom`, `cdx-audit` and `cdx-validate` end in the same way. Scripts that read the last line of standard error see these lines. Pass `--quiet`, or `--log-format json` and read the `run.summary` record.

The environment audit prints one line instead of its table. The table is printed with `--env-audit` or `--verbose`, and when a high or critical finding ends a run in secure mode. The line about internal packages is left out when the default policy had nothing to withhold.

## The JSON log has more records

With `--log-format json` the progress of a run is written as records with an `event` field and the fields of that event, beside the `ts`, `level` and `msg` of every record. [docs/PROGRESS_EVENTS.md](docs/PROGRESS_EVENTS.md) lists them. A failed build tool also writes a record of level `error`, whether or not `--fail-on-error` is set.

Readers that reject unknown keys, count lines or treat every `error` record as a failed run need a change. Ignore unknown keys, select records by `event`, and use the exit status to tell whether the run failed.

## The terminal shows a board of ecosystems

On a terminal, one board with a row for each ecosystem replaces the lines `Generating BOM`, `Scanning n paths` and `412 npm in <path>`. It keeps moving while build tools run. Without a terminal, and with `--verbose`, those lines are printed as before.

`--plain`, or `CDXGEN_PLAIN=true`, prints one line per event and redraws nothing, which suits screen readers. `CDXGEN_TERMINAL_FEATURES=false` turns off the progress of the terminal tab, links and synchronised drawing in the terminals that support them. `NO_COLOR` turns off colour in every command. Times of a minute or more are written as `2m 05s` instead of `125.0s`, also without a terminal.

Tables printed on a terminal are narrowed to its width, and become a list on a narrow one. Without a terminal the layout is unchanged.

## All commands take the same output options

`--quiet`, `--verbose`, `--no-progress`, `--plain`, `--color` and `--log-format` now work in every command that did not have them: `evinse`, `hbom`, `tracebom` and the `cdx-` commands.

## cdx-validate and cdx-audit print a short report on a terminal

On a terminal the default report shows the verdict first and then the findings grouped by rule. `cdx-audit` says that nothing was audited when no package could be analysed; the exit status is unchanged. Pass `--verbose` for the full tables. Reports written to a file or a pipe are unchanged. A script that runs these commands in a pseudo-terminal and reads the tables needs `--verbose` or a pipe.

Text that libraries print during an audit goes to standard error, so it no longer mixes with the report. In the progress lines of `cdx-audit`, a colon instead of a dash stands between the package and its status.

## cdx-sign and cdx-convert print one result line

`cdx-sign` wrote its result to standard output. It now writes one line to standard error, so that nothing but a payload goes to standard output:

```console
# Before (v13)
Successfully signed BOM and saved to 'bom.json'
Mode: replace | Algorithm: Ed25519 | KeyId: release

# After (v14)
Signed bom.json: JSF Ed25519, key id release, mode replace, written to bom.json
```

`cdx-convert` prints `Converted a.json: CycloneDX 1.7 to SPDX 3.0.1, written to b.json` in place of `Successfully converted`. Scripts that match the old lines should use the exit status. Failures end with CDX1170 (`cdx-sign`), CDX1171 (`cdx-convert`) or CDX1172 (`--fail-on-loss`, which still exits with status 2).

## evinse writes its progress to standard error

Lines such as `Creating usages slice` and `created successfully` moved from standard output to standard error, and the banner is gone. Only the tables of `--print` are written to standard output. `CDXGEN_LOG_STREAM=stdout` brings the old stream back.

## tracebom leaves the terminal to the traced program

When standard input, output and error of `tracebom` are a terminal and neither `--print` nor `--trace-period` is given, the output of the traced program is shown and the program can read from the terminal. Before, its output was discarded and it had no input. Its standard output is a pipe, so a program that checks for a terminal does not find one.

`tracebom` also prints one line about the sandbox before the trace. On macOS it reads the refusals of the sandbox from the system log, which adds about half a second.

## cdxi

The symbols at the start of its lines are the ones of the other commands instead of emojis, and it uses no colour when its output is piped or `NO_COLOR` is set. The prompt is `cdx> ` where Unicode is turned off. The messages of a scan started with `.create` go to standard error.

## Container images use the tag v14

The container images of this version have the tag `v14`, such as `ghcr.io/cdxgen/cdxgen-python312:v14`. Replace `:v13` in scripts and pipelines to move to it. The tag `v13` stays on the 13.x releases. Until 14.0.0 is released, `v14` is a preview that is built from the master branch every week, or every night for the language images.

## BOMs of Linux systems have more components

Scans of container images and Linux root filesystems now read the package databases of opkg, used by OpenWrt and Yocto, and the apk database of OpenWrt. These packages were missing before. The scans also describe the device firmware in `/lib/firmware`, nested in the package that installed it. [docs/FIRMWARE.md](docs/FIRMWARE.md) describes these components.

The purl specification has no `opkg` type, so a package of an opkg database is written as `pkg:generic/<distribution>/<name>@<version>`, such as `pkg:generic/openwrt/dropbear@2024.86-r1`, with the property `cdx:purl:proposedType`. A comparison with a BOM from v13 shows the new components as added. Create the baseline again, and check policies that count components or reject `pkg:generic`.

The packages of Arch Linux and its derivatives, such as Manjaro, and of Void Linux are listed as well, with their licences, dependencies and files. Until now these scans reported the programs and libraries of such a system as files without a package. A pacman package is written as an OBOM writes it, such as `pkg:alpm/arch/zlib@1:1.3.2-4?arch=x86_64`. There is no purl type for xbps, so a package of Void Linux is written as `pkg:generic/void/openssl@3.5.10_1`, with the same property.

## BOMs of JavaScript projects have more components

When the npm packages of a project are installed, cdxgen also lists what they carry in Java archives, `*.deps.json` files and CycloneDX documents. These components have a `cdx:npm:bundledIn` property that names the npm package. With `-t js -t binary` it also lists what is in compiled programs, such as the Go modules and the Go standard library inside esbuild. blint reads the programs, which can add a minute or more to a scan. When it is not installed, the warning `CDX1320` says that they were not read. Pass `--no-bundled-components` for the previous result. [Code inside npm packages](docs/ADVANCED.md#code-inside-npm-packages) lists the files that are read.

## CBOMs name the hash of PBKDF2 and HKDF

A PBKDF2 component carries the hash of its pseudorandom function in its name and parameter set, such as `PBKDF2-SHA-1` or `PBKDF2-SHA-256`, where JavaScript, TypeScript, Java, Kotlin, Scala, Python or Swift source states it. It was `PBKDF2` before, and it still is where the hash cannot be read and in C#, PHP and Ruby. One `PBKDF2` component can become several. In JavaScript and TypeScript, HKDF with a hash that has no HKDF OID is now recorded as well, such as `HKDF-SHA-1`.

A strongSwan or libreswan proposal with one of the IKE groups 22 to 24 gives `FFDH-modp22`, `FFDH-modp23` or `FFDH-modp24`, and one that always adds ML-KEM gives a combiner such as `x25519-ke1_mlkem768`.

A comparison with a CBOM from v13 shows these components as removed and added. Create the baseline again, and check policies that match the name `PBKDF2`.

## Post-quantum dates follow the NIST transitions page

The `cdx:crypto:pqc:*` properties and the `cbom-pqc` rules follow NIST's Cryptographic Algorithm Transitions page of 30 December 2026 instead of the dates of NIST IR 8547. P-256 and Ed25519 are now deprecated and are disallowed after 2027. RSA from 2048 bits, P-384 and P-521 are deprecated after 2028 and disallowed after 2032. The new property `cdx:crypto:pqc:status` states the present status, and `cdx:crypto:pqc:disallowedIn` is no longer written. The policy is still named `nist-ir-8547`. [docs/PQC_MIGRATION.md](docs/PQC_MIGRATION.md#the-nist-schedules) lists the dates.

The audit reports more: the rules PQC-013, PQC-014 and PQC-015 are new, and CBC-005, PQC-006 and PQC-007 report certificates that end earlier than before. Read `cdx:crypto:pqc:disallowedAfter` where a policy read `disallowedIn`.

## cdxgen is no longer published to JSR

Version 14 is published to npm and not to [JSR](https://jsr.io/@cdxgen/cdxgen). The versions already on JSR stay there, and new 13.x releases are still published to it. Deno can import the npm package:

```ts
// Before (v13)
import { createBom } from "jsr:@cdxgen/cdxgen";

// After (v14)
import { createBom } from "npm:@cdxgen/cdxgen";
```

In `deno.json`, change the entry under `imports` in the same way. An import of `jsr:@cdxgen/cdxgen` without a version keeps working, but stays on 13.x. This does not change how cdxgen scans Deno projects and their `jsr:` dependencies.

## Library users

The first two entries are additions, and existing calls work as before. `createBom(path, { onProgress })` calls the function with the events in [docs/PROGRESS_EVENTS.md](docs/PROGRESS_EVENTS.md).

`ui.pause(fn)` in `lib/core/ui.js` draws nothing until `fn` has finished. Before, the display could return while `fn` was still running.

The package no longer has the files `data/license-db.json` and `data/license-aliases.json`. The same content is in `data/license-db.json.gz` and `data/license-aliases.json.gz`, which keeps the package small. Code that reads the files directly has to decompress them first.
