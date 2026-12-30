# Known vulnerabilities that are not fixed in cdxgen 12.x

This document lists the published vulnerabilities that remain in the 12.x line of cdxgen (`@cyclonedx/cdxgen`). It was prepared for 12.9.4 from `pnpm audit` and the published cdxgen security advisories, as they stood on 30 December 2026. Advisories published after that date are not included.

The 12.x line is in maintenance mode and supports Node.js 20. Users who need these fixes should move to [`@cdxgen/cdxgen`](https://www.npmjs.com/package/@cdxgen/cdxgen) 13.x, which needs a newer Node.js.

A listed CVE affects the version of the package that cdxgen installs. It has not been assessed whether each one can be exploited through cdxgen.

## Dependencies that cannot be upgraded

### tar 7.5.24

These 33 CVEs are fixed only in `tar` 8, which needs Node.js 22 or later. cdxgen uses `tar` to unpack container images and their layers, so the content of a scanned image reaches this code. Until you can move to 13.x, scan only images that you trust, or run cdxgen in a disposable container with limited memory and no access to sensitive files.

| CVE | Advisory | Severity | Fixed in tar | Summary |
| --- | --- | --- | --- | --- |
| CVE-2026-140118 | [GHSA-343g-5v7x-x325](https://github.com/advisories/GHSA-343g-5v7x-x325) | high | 8.0.0 | Uncapped linkpath drives quadratic getDirs in async path reservation causing uncatchable OOM DoS |
| CVE-2026-140119 | [GHSA-5qxq-cgm8-6j7r](https://github.com/advisories/GHSA-5qxq-cgm8-6j7r) | high | 8.0.0 | async extract: deep symlink linkpath reaches quadratic getDirs, causing uncatchable heap-exhaustion DoS |
| CVE-2026-140229 | [GHSA-9239-v992-p74f](https://github.com/advisories/GHSA-9239-v992-p74f) | high | 8.0.0 | Denial of service via unbounded memory allocation bypassing maxDecompressionRatio |
| CVE-2026-140230 | [GHSA-xm6h-2993-3ch9](https://github.com/advisories/GHSA-xm6h-2993-3ch9) | high | 8.0.0 | PathReservations.getDirs() quadratic memory amplification via unbounded symlink linkpath depth, uncatchable OOM process kill |
| CVE-2026-140231 | [GHSA-9hmx-4f52-v64x](https://github.com/advisories/GHSA-9hmx-4f52-v64x) | high | 8.0.0 | Decompression within the ratio limit is buffered in memory without backpressure, and zero-size entries queue without bound |
| CVE-2026-140234 | [GHSA-wpwg-r92p-fjjh](https://github.com/advisories/GHSA-wpwg-r92p-fjjh) | high | 8.0.0 | Incomplete NUL-byte truncation in ustar, GNU, and PAX names causes name differentials and async crashes |
| CVE-2026-140235 | [GHSA-rgjp-p5j7-w36x](https://github.com/advisories/GHSA-rgjp-p5j7-w36x) | high | 8.0.0 | parses PAX extended headers by newline-splitting instead of length-delimiting, causing record dropping and forged-field injection |
| CVE-2026-140236 | [GHSA-qv2w-fc3h-pm27](https://github.com/advisories/GHSA-qv2w-fc3h-pm27) | high | 8.0.0 | Archive framing differential from PAX size still being applied to GNU/PAX meta entries via ReadEntry and related size/precedence inconsistencies |
| CVE-2026-140238 | [GHSA-mpg7-vg3p-wc3m](https://github.com/advisories/GHSA-mpg7-vg3p-wc3m) | high | 8.0.0 | Newline injection in PAX extended-header records enables entry-attribute forgery (path overwrite → npm postinstall RCE on Windows) |
| CVE-2026-140239 | [GHSA-ffhw-4r4q-5cwv](https://github.com/advisories/GHSA-ffhw-4r4q-5cwv) | high | 8.0.0 | Global PAX extended header injects attacker-controlled linkpath into tar.Parser entries, bypassing strict-mode validation |
| CVE-2026-140240 | [GHSA-7c32-79xj-j3jp](https://github.com/advisories/GHSA-7c32-79xj-j3jp) | high | 8.0.2 | A small archive exhausts memory or CPU through path-reservation bookkeeping |
| CVE-2026-140241 | [GHSA-72fp-85cc-g945](https://github.com/advisories/GHSA-72fp-85cc-g945) | high | 8.0.0 | crashes the process with an uncaught exception on a 4-byte zstd magic header when the Node runtime lacks native zstd |
| CVE-2026-140244 | [GHSA-mhqm-9wj8-w7r4](https://github.com/advisories/GHSA-mhqm-9wj8-w7r4) | high | 8.0.0 | Symlink containment bypass via nested symlink + '..' (lexical linkpath check) |
| CVE-2026-140245 | [GHSA-jmj2-9c5q-vw73](https://github.com/advisories/GHSA-jmj2-9c5q-vw73) | high | 8.0.0 | Symlink linkpath containment bypass via entry paths ending in '/.' |
| CVE-2026-140246 | [GHSA-hqgx-p3r3-2cfg](https://github.com/advisories/GHSA-hqgx-p3r3-2cfg) | high | 8.0.0 | SymbolicLink extraction escapes the extraction directory on non-Windows hosts via a backslash separator differential |
| CVE-2026-140247 | [GHSA-gvrf-jx37-rjv5](https://github.com/advisories/GHSA-gvrf-jx37-rjv5) | high | 8.0.0 | Symlink linkpath escape check is lexical: '..' after an in-archive symlink creates symlinks outside the extraction directory |
| CVE-2026-140248 | [GHSA-6wwr-g865-f46r](https://github.com/advisories/GHSA-6wwr-g865-f46r) | high | 8.0.0 | Nested symlink target can escape node-tar extraction root |
| CVE-2026-140249 | [GHSA-4pf9-5fpx-xmr6](https://github.com/advisories/GHSA-4pf9-5fpx-xmr6) | high | 8.0.0 | Symlink target escapes the extraction directory through an in-archive symlink chain |
| CVE-2026-140250 | [GHSA-3wwj-8j6r-q339](https://github.com/advisories/GHSA-3wwj-8j6r-q339) | high | 8.0.0 | Symlink containment bypass via chained symlinks lets tar.x() create links that resolve outside the extraction directory (regression since 7.5.5) |
| CVE-2026-140251 | [GHSA-98v3-7xjr-fg83](https://github.com/advisories/GHSA-98v3-7xjr-fg83) | high | 8.0.0 | async extraction deadlocks permanently when an entry's linkpath is a hierarchical relative of its own path |
| CVE-2026-140252 | [GHSA-25mm-r35j-6hgm](https://github.com/advisories/GHSA-25mm-r35j-6hgm) | high | 8.0.0 | UnpackSync never completes sync-stream extraction after any failing entry (PEND/UNPEND imbalance) |
| CVE-2026-140237 | [GHSA-p96f-8xj2-g85p](https://github.com/advisories/GHSA-p96f-8xj2-g85p) | moderate | 8.0.0 | ReadEntry pending PAX size reapplication permits metadata-body file smuggling |
| CVE-2026-161993 | [GHSA-fv35-hr65-fh5c](https://github.com/advisories/GHSA-fv35-hr65-fh5c) | moderate | 8.0.0 | Archive paths of repeated `c:` roots cost quadratic CPU on extraction |
| CVE-2026-162093 | [GHSA-5vw7-xqq4-x9hg](https://github.com/advisories/GHSA-5vw7-xqq4-x9hg) | moderate | 8.1.4 | Quadratic splitPrefix() on header re-encode (delete / create @archive) enables O(N^2) CPU-amplification DoS from untrusted archive bytes |
| CVE-2026-162097 | [GHSA-8282-h5g3-523j](https://github.com/advisories/GHSA-8282-h5g3-523j) | moderate | 8.0.5 | ignores the ustar path prefix when the version field isn't '00', unlike GNU tar and Python |
| CVE-2026-162099 | [GHSA-844h-fxvq-x544](https://github.com/advisories/GHSA-844h-fxvq-x544) | moderate | 8.0.5 | prefers a PAX path over a preceding GNU long name, unlike Python tarfile |
| CVE-2026-162100 | [GHSA-p4w4-63wp-74wq](https://github.com/advisories/GHSA-p4w4-63wp-74wq) | moderate | 8.0.5 | Trailing-slash regular-file header coerced to Directory discards native size, smuggling body bytes as extra entries past GNU tar |
| CVE-2026-162101 | [GHSA-5mp5-f8vr-fwgg](https://github.com/advisories/GHSA-5mp5-f8vr-fwgg) | moderate | 8.0.4 | Oversized PAX header is silently ignored, causing a parser differential that hides archive entries from other tar implementations |
| CVE-2026-162102 | [GHSA-qm2x-gh7j-rqqf](https://github.com/advisories/GHSA-qm2x-gh7j-rqqf) | moderate | 8.0.3 | After a header the parser refuses, its body is read as headers and its PAX fields go to the next entry |
| CVE-2026-161970 | [GHSA-q375-c72j-q2hj](https://github.com/advisories/GHSA-q375-c72j-q2hj) | low | 8.2.1 | Windows Drive Root Bypasses preservePaths False in PackBase.#finish() via Post-Strip winchars.decode() |
| CVE-2026-162021 | [GHSA-2h56-6pjq-xv8m](https://github.com/advisories/GHSA-2h56-6pjq-xv8m) | low | 8.1.6 | A header with a checksum of 8 digits fails, so the parser reads the body of the entry as headers and shows entries that other tar programs do not show |
| CVE-2026-162094 | [GHSA-9pfw-68pj-348w](https://github.com/advisories/GHSA-9pfw-68pj-348w) | low | 8.1.3 | PAX record key with leading whitespace is honored by GNU tar but ignored by node-tar, causing an entry-name differential |
| CVE-2026-162095 | [GHSA-hjrx-998g-jwmr](https://github.com/advisories/GHSA-hjrx-998g-jwmr) | low | 8.1.1 | does not consume GNU oldgnu sparse (typeflag 'S') continuation blocks, causing an entry-framing differential |

### domutils 3.2.2

These 6 CVEs are fixed only in `domutils` 4.1.0. The package is installed through `cheerio`, and the newest `cheerio` release (1.2.0) does not work with `domutils` 4: selecting an element fails with `adapter.isTag is not a function`. cdxgen uses `cheerio` only to read the license and the repository link from Go package pages, by default on pkg.go.dev.

| CVE | Advisory | Severity | Fixed in domutils | Summary |
| --- | --- | --- | --- | --- |
| CVE-2026-145164 | [GHSA-67qx-9g9r-35qr](https://github.com/advisories/GHSA-67qx-9g9r-35qr) | high | 4.1.0 | Nested feed items multiply media objects in getFeed() |
| CVE-2026-145165 | [GHSA-42h4-gpjh-8xhf](https://github.com/advisories/GHSA-42h4-gpjh-8xhf) | high | 4.1.0 | Many nodes from deeply nested or wide documents cause excessive CPU use in removeSubsets() |
| CVE-2026-145158 | [GHSA-pvqx-4ghw-x6gp](https://github.com/advisories/GHSA-pvqx-4ghw-x6gp) | moderate | 4.1.0 | Comparing the positions of deeply nested nodes takes quadratic time |
| CVE-2026-145166 | [GHSA-5pwf-qwq7-cwxj](https://github.com/advisories/GHSA-5pwf-qwq7-cwxj) | moderate | 4.1.0 | Deeply nested documents overflow the call stack in findOne(), existsOne() and getElementById() |
| CVE-2026-145167 | [GHSA-f3vc-4w2g-4762](https://github.com/advisories/GHSA-f3vc-4w2g-4762) | moderate | 4.1.0 | Deeply nested documents overflow the call stack during text extraction |
| CVE-2026-145168 | [GHSA-qx47-vpjg-465w](https://github.com/advisories/GHSA-qx47-vpjg-465w) | moderate | 4.1.0 | Deeply nested documents make find() and findAll() take quadratic time |

## Fixed in the images and binaries, not in npm installations

`package.json` has pnpm overrides that select fixed versions of the packages below. From 12.9.4 they apply to the container images, the standalone binaries and a source checkout installed with pnpm. npm and other package managers ignore the overrides of a dependency, so an installation of `@cyclonedx/cdxgen` from npm can still contain the affected versions. To fix that, add the same versions to the overrides of your own project.

| CVE | Package | Severity | Version in the overrides |
| --- | --- | --- | --- |
| CVE-2026-133245 | parse5 | high | 8.1.1 |
| CVE-2026-118764 | minimatch | moderate | 11.0.28 |
| CVE-2026-140006 | minimatch | moderate | 11.0.28 |
| CVE-2026-137196 | glob | moderate | 15.0.11 |
| CVE-2026-141399 | css-what | moderate | 8.1.0 |
| CVE-2026-141400 | css-what | moderate | 8.1.0 |
| CVE-2026-141401 | css-what | moderate | 8.1.0 |

## Vulnerabilities in cdxgen itself

These advisories affect 12.x, and no 12.x release contains the complete fix. They have no CVE identifiers. The advisories describe the affected features and, where there are any, the workarounds. Version 13.12.1 had not been released when this list was made.

| Advisory | Severity | Fixed in `@cdxgen/cdxgen` | Summary |
| --- | --- | --- | --- |
| [GHSA-2m6r-6qmf-pj6p](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-2m6r-6qmf-pj6p) | high | 13.8.0 | Scanned project's build tooling can run although installs are off or secure mode was requested |
| [GHSA-3f44-hm6h-jhgp](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-3f44-hm6h-jhgp) | high | 13.8.0 | Denial of service from server requests, git hosts, package registries and TEA servers |
| [GHSA-3j5q-wq9r-59wc](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-3j5q-wq9r-59wc) | high | 13.8.0 | Package names from scanned Python metadata reach pip install as options |
| [GHSA-5qmg-32jg-748j](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-5qmg-32jg-748j) | high | 13.8.0 | tracebom trusts library paths reported by the traced program after the sandbox exits |
| [GHSA-g4w7-2q9v-h6q2](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-g4w7-2q9v-h6q2) | high | 13.8.0 | Windows: executables in the scanned repository run in place of git, go, node or dotnet |
| [GHSA-xmpw-48gx-8x9x](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-xmpw-48gx-8x9x) | high | 13.8.0 | Git host, server path and registry host allowlists can be bypassed through parser differences |
| [GHSA-246q-m53q-rj22](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-246q-m53q-rj22) | medium | 13.8.0 | Quadratic-time parsing and backtracking regular expressions in project file parsers allow denial of service |
| [GHSA-374f-wc4j-7gvh](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-374f-wc4j-7gvh) | medium | 13.9.0 | Registry, API and forge credentials are sent to hosts that scanned content or project files choose |
| [GHSA-3g3f-mwj3-2p7p](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-3g3f-mwj3-2p7p) | medium | 13.8.0 | Crafted container images and root filesystems stall or crash image scans |
| [GHSA-4cc7-jx94-rr7r](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-4cc7-jx94-rr7r) | medium | 13.8.0 | Credentials in scanned project files are copied into the BOM without sanitizing |
| [GHSA-5pc2-gg7c-37c9](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-5pc2-gg7c-37c9) | medium | 13.9.0 | Evidence, output and cache paths let a scanned tree make cdxgen write or delete files outside the scan |
| [GHSA-5r38-vc2v-59w2](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-5r38-vc2v-59w2) | medium | 13.12.1 | Scanned Cargo and pnpm projects can read package manifests outside the scanned directory into the BOM |
| [GHSA-6pc3-x5q2-853p](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-6pc3-x5q2-853p) | medium | 13.8.0 | Unbounded memory growth from crafted project files crashes cdxgen and its server |
| [GHSA-6pwr-9gq6-x9vv](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-6pwr-9gq6-x9vv) | medium | 13.8.0 | Credentials printed to logs and to the dry-run activity summary |
| [GHSA-6vww-36x2-c89f](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-6vww-36x2-c89f) | medium | 13.9.0 | Denial of service from crafted project files, source files, archives and container images |
| [GHSA-9p6r-xq8f-m9jp](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-9p6r-xq8f-m9jp) | medium | 13.9.0 | Secrets from scanned content, the operator environment and options are copied into BOMs, logs and reports |
| [GHSA-hg24-7q3v-56qv](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-hg24-7q3v-56qv) | medium | 13.8.0 | Formulation section records the operator's credentials from the environment |
| [GHSA-hxx2-g8w7-cqx4](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-hxx2-g8w7-cqx4) | medium | 13.8.0 | Scanned content can make cdxgen read host files outside the scanned tree into the BOM |
| [GHSA-j245-jvvh-96gf](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-j245-jvvh-96gf) | medium | 13.12.1 | Scanned Electron archives and other project files can link to files outside the scanned directory and copy them into the BOM, or stall a scan |
| [GHSA-qx8f-v3pp-598r](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-qx8f-v3pp-598r) | medium | 13.8.0 | Server mode: clients can obtain host inventories that the host-scope refusal should block |
| [GHSA-rwjh-mqfm-9qxr](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-rwjh-mqfm-9qxr) | medium | 13.9.0 | Denial of service from server requests, git hosts, registries, TEA servers, remote documents and crafted BOMs |
| [GHSA-w6h8-55ch-5h4h](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-w6h8-55ch-5h4h) | medium | 13.8.0 | Scanned repository can make the --bom-audit gate pass and replace tool metadata |
| [GHSA-w9pw-r782-3752](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-w9pw-r782-3752) | medium | 13.8.0 | Registry and API tokens are used for requests that scanned or remote content chooses |
| [GHSA-wmjx-38ff-fh2w](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-wmjx-38ff-fh2w) | medium | 13.8.0 | Repository-supplied slices and analyzer output stall or crash evidence generation |
| [GHSA-367g-m2q9-pwqh](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-367g-m2q9-pwqh) | low | 13.9.0 | cdx-sign and cdx-verify gaps, audit findings hidden by an embedded SBOM, and terminal escapes in output |
| [GHSA-6f4g-m372-8939](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-6f4g-m372-8939) | low | 13.8.0 | Terminal escape sequences in a BOM can make cdx-verify display a forged success line |
| [GHSA-9232-cjmp-gg6q](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-9232-cjmp-gg6q) | low | 13.9.0 | Server mode: state, caches and credentials are shared between scans of different clients |
| [GHSA-c6q7-gww9-hr98](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-c6q7-gww9-hr98) | low | 13.8.0 | Network-path URLs keep their credentials in BOM text such as recorded CI commands |
| [GHSA-ppmx-4m2g-8j3m](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-ppmx-4m2g-8j3m) | low | 13.10.0 | Scanned repository can make the automatic npm or pnpm install write outside the project or run an older pnpm |
| [GHSA-xf67-rmrx-h6mp](https://github.com/cdxgen/cdxgen/security/advisories/GHSA-xf67-rmrx-h6mp) | low | 13.9.0 | Scanned content and server requests can read host files and directories outside the allowed or scanned tree |

GHSA-qp92-6qfc-m3qp is not in this table, because its fixes were backported in 12.9.3.

## What this list does not cover

Operating system packages and language toolchains in the container images are not listed. Several images are built for language versions that no longer get security updates, such as Python 3.6, Ruby 2.5 and 2.6, .NET 6 and 7, and Java 24. Scan the image you use to see its current state. The native tools installed through `@appthreat/atom` and `@cdxgen/cdxgen-plugins-bin` are not covered either, because `pnpm audit` does not look inside them.
