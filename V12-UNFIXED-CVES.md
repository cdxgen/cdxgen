# Known vulnerabilities that are not fixed in cdxgen 12.x

This document lists the published vulnerabilities that remain in the 12.x line of cdxgen (`@cyclonedx/cdxgen`). It was prepared for 12.9.4 from `pnpm audit`, `govulncheck`, OSV, the NVD and the published security advisories of cdxgen and its tools, as they stood on 30 December 2026. Advisories published after that date are not included.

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

## Native tools installed with cdxgen

The optional packages `@appthreat/atom` 2.5.6, `@appthreat/atom-parsetools` 1.3.0, `@cdxgen/cdxgen-plugins-bin` 2.5.1 and `@cdxgen/safer-exec` 0.15.0 contain compiled programs and Java archives that `pnpm audit` does not look inside. The published npm packages were inspected directly. 12.x keeps these versions, because newer ones change analysis results or behaviour, so nothing in this section is fixed in 12.9.4.

### Advisories for the tools themselves

These advisories have no CVE identifiers.

| Advisory | Tool | Severity | Fixed in | Summary |
| --- | --- | --- | --- | --- |
| [GHSA-w3qw-66gm-2786](https://github.com/AppThreat/atom/security/advisories/GHSA-w3qw-66gm-2786) | atom | high | atom 4.0.4 | atom can start atom-tools, scalasem or java from the scanned project |
| [GHSA-m3wq-gc63-jh79](https://github.com/AppThreat/chen/security/advisories/GHSA-m3wq-gc63-jh79) | atom (chen 2.5.24) | high | chen 4.0.6 | chen can start a program from the scanned project on Windows |
| [GHSA-979r-253q-6r53](https://github.com/AppThreat/chen/security/advisories/GHSA-979r-253q-6r53) | atom (chen 2.5.24) | medium | chen 4.0.6 | chen frontends follow symbolic links out of the analysed input |
| [GHSA-pmj4-grx8-v3p3](https://github.com/AppThreat/atom-parsetools/security/advisories/GHSA-pmj4-grx8-v3p3) | atom-parsetools | medium | atom-parsetools 2.0.1 | astgen, parsa, phpastgen and rbastgen follow links out of the input and start programs by bare name |
| [GHSA-w5rr-fmp2-8qrf](https://github.com/cdxgen/cdxgen-plugins-bin/security/advisories/GHSA-w5rr-fmp2-8qrf) | golem | high | plugins-bin after 4.3.1 | golem runs the C compiler with cgo flags from the analyzed Go repository |
| [GHSA-8rm8-w5gm-mfc7](https://github.com/owasp-dep-scan/dosai/security/advisories/GHSA-8rm8-w5gm-mfc7) | dosai | high | plugins-bin after 4.3.1 | Dosai runs a dotnet or Rscript startup file supplied by the scanned repository |
| [GHSA-4jff-2hrg-c2f7](https://github.com/owasp-dep-scan/dosai/security/advisories/GHSA-4jff-2hrg-c2f7) | dosai | high | plugins-bin after 4.4.0 | Dosai runs an Rscript or dotnet from a `node_modules/.bin` directory above the scan root |
| [GHSA-vgqx-7wfc-vqv7](https://github.com/owasp-dep-scan/dosai/security/advisories/GHSA-vgqx-7wfc-vqv7) | dosai | high | plugins-bin after 4.4.0 | Dosai runs a dotnet executable shipped inside the scanned repository during the runtime probe |
| [GHSA-q9f2-58q3-5prc](https://github.com/owasp-dep-scan/dosai/security/advisories/GHSA-q9f2-58q3-5prc) | dosai | medium | plugins-bin after 4.3.1 | Dosai nupkg extraction writes files outside its extraction directory |
| [GHSA-xw6q-2fqc-8gww](https://github.com/owasp-dep-scan/dosai/security/advisories/GHSA-xw6q-2fqc-8gww) | dosai | medium | plugins-bin after 4.4.0 | Dosai spends quadratic time on crafted project, template and source files |
| [GHSA-2556-xrx6-226q](https://github.com/owasp-dep-scan/dosai/security/advisories/GHSA-2556-xrx6-226q) | dosai | medium | plugins-bin after 4.4.0 | Dosai hangs or runs out of memory on special files in the scanned repository |
| [GHSA-v2cv-mp5j-7hx6](https://github.com/owasp-dep-scan/dosai/security/advisories/GHSA-v2cv-mp5j-7hx6) | dosai | medium | plugins-bin after 4.4.0 | Dosai MCP server `--mcp-root` confinement can be bypassed by replacing a checked path before it is read |
| [GHSA-pw49-7944-6r5w](https://github.com/owasp-dep-scan/dosai/security/advisories/GHSA-pw49-7944-6r5w) | dosai | medium | plugins-bin after 4.4.0 | Dosai binds analyzed code against assemblies outside the vetted package folders, named by the scanned repository |
| [GHSA-pcmw-37fw-m8wj](https://github.com/owasp-dep-scan/dosai/security/advisories/GHSA-pcmw-37fw-m8wj) | dosai | low | plugins-bin after 4.3.1 | Dosai MCP server `--mcp-root` confinement can be bypassed |
| [GHSA-jv79-w3m9-6jg4](https://github.com/owasp-dep-scan/dosai/security/advisories/GHSA-jv79-w3m9-6jg4) | dosai | low | plugins-bin after 4.4.0 | Dosai MCP server exits on a malformed patterns file named by a tool call |
| [GHSA-pcc7-vfrp-p83g](https://github.com/owasp-dep-scan/dosai/security/advisories/GHSA-pcc7-vfrp-p83g) | dosai | low | plugins-bin after 4.4.0 | Dosai credits the scanned repository's own code with a referenced package's purl |
| [GHSA-wchq-qmxx-w7c6](https://github.com/owasp-dep-scan/dosai/security/advisories/GHSA-wchq-qmxx-w7c6) | dosai | low | plugins-bin after 4.4.0 | Dosai drops package reachability for calls past a per-file limit without saying so |

### Go: trivy, golem, trustinspector and safer-exec

The Go version and module versions recorded in the binaries match 151 advisories in the Go vulnerability database: 147 for trivy (0.68.2), 31 for golem, 48 for trustinspector and 32 for the safer-exec runtime for Linux. golem, trivy and trustinspector are built with Go 1.25.11, and safer-exec with Go 1.26.4.

The published binaries are stripped, so scanners can only compare versions. To find out which vulnerable functions are really in them, the same sources were built again for linux-amd64 with their symbol tables and checked with `govulncheck`. The vulnerable functions of 97 advisories are linked into trivy, 2 into trustinspector, 1 into safer-exec and none into golem. Where an advisory names no function, any code from the affected module counts. A linked function is not always called by the tool.

| CVE or advisory | Package | Fixed in | Affected version in | Function linked into | Summary |
| --- | --- | --- | --- | --- | --- |
| CVE-2026-111943 | Go standard library | 1.26.10 | golem, safer-exec, trivy, trustinspector | trivy | Distrust compromised intermediate certificates in crypto/x509 |
| CVE-2026-33818 | Go standard library | 1.25.13 | golem, safer-exec, trivy, trustinspector | trivy, trustinspector | Enforce maximum recursion depth in encoding/asn1 |
| CVE-2026-39821 | Go standard library | 1.25.13 | golem, safer-exec, trivy, trustinspector | trivy | Invoking failure to reject ASCII-only Punycode-encoded labels in golang.org/x/net/idna |
| CVE-2026-39822 | Go standard library | 1.25.12 | golem, safer-exec, trivy, trustinspector | none | Root escape via symlink plus trailing slash in os |
| CVE-2026-42505 | Go standard library | 1.25.12 | golem, safer-exec, trivy, trustinspector | trivy | Invoking Encrypted Client Hello privacy leak in crypto/tls |
| CVE-2026-56853 | Go standard library | 1.25.13 | golem, safer-exec, trivy, trustinspector | trivy | Apply ReadHeaderTimeout when doing unencrypted HTTP/2 check in net/http |
| CVE-2026-56857 | Go standard library | 1.26.9 | golem, trivy, trustinspector | none | Root.Mkdir(All) can follow junctions out of the root on Windows in os |
| CVE-2026-56858 | Go standard library | 1.25.13 | golem, safer-exec, trivy, trustinspector | trivy | Fix Javascript regexp context tracking in html/template |
| CVE-2026-56859 | Go standard library | 1.25.13 | golem, safer-exec, trivy, trustinspector | trivy | Add recursion depth guard during decode in encoding/xml |
| CVE-2026-56860 | Go standard library | 1.25.13 | golem, safer-exec, trivy, trustinspector | trivy | Avoid quadratic complexity in resolvePath in net/url |
| CVE-2026-56862 | Go standard library | 1.25.13 | golem, safer-exec, trivy, trustinspector | trivy | Limit handshake messages we are willing to accept post-handshake in crypto/tls |
| CVE-2026-56866 | Go standard library | 1.26.9 | golem, safer-exec, trivy, trustinspector | trivy | HTTP/1 client connection desynchronization after CONNECT rejection in net/http |
| CVE-2026-78659 | Go standard library | 1.26.9 | golem, safer-exec, trivy, trustinspector | trivy | HTTP/2 server memory exhaustion due to Trailer headers in net/http |
| CVE-2026-78660 | Go standard library | 1.26.9 | golem, safer-exec, trivy, trustinspector | trivy | HTTP/2 transport accepts malformed framing-related headers in net/http |
| CVE-2026-78663 | Go standard library | 1.26.9 | golem, safer-exec, trivy, trustinspector | trivy | Double flow control refund on HTTP/2 server streams in net/http |
| CVE-2026-78667 | Go standard library | 1.26.9 | golem, safer-exec, trivy, trustinspector | none | Lack of limit on size of parsed Range headers in net/http |
| CVE-2026-78669 | Go standard library | 1.26.9 | golem, safer-exec, trivy, trustinspector | trivy | Excessive CPU consumption from repeated initial window changes in net/http |
| CVE-2026-94439 | Go standard library | 1.26.9 | golem, safer-exec, trivy, trustinspector | trivy | HTTP/1 server connection desynchronization after 2xx CONNECT response in net/http |
| CVE-2026-94440 | Go standard library | 1.26.9 | golem, safer-exec, trivy, trustinspector | trivy | Memory limit bypass when parsing MIME headers in net/textproto, mime/multipart |
| CVE-2026-94448 | Go standard library | 1.26.9 | golem, safer-exec, trivy, trustinspector | trivy | Reset context tracking on consecutive template expressions in html/template |
| CVE-2026-97030 | Go standard library | 1.26.9 | golem, safer-exec, trivy, trustinspector | trivy | Recognize yield as regexp preceder keyword in html/template |
| CVE-2026-97031 | Go standard library | 1.26.9 | golem, safer-exec, trivy, trustinspector | trivy | Reject malformed ECH outer extension references in crypto/tls |
| CVE-2026-97032 | Go standard library | 1.26.9 | golem, safer-exec, trivy, trustinspector | trivy | HTTP/2 server crash due to HPACK encoder race in net/http |
| CVE-2026-97044 | Go standard library | 1.26.12 | golem, safer-exec, trivy, trustinspector | trivy | Excessive CPU consumption in IDNA processing in net/http |
| CVE-2026-97047 | Go standard library | 1.26.12 | golem, safer-exec, trivy, trustinspector | trivy | Excessive CPU usage in ReverseProxy when forwarding many trailers in net/http/httputil |
| CVE-2026-97048 | Go standard library | 1.26.12 | golem, safer-exec, trivy, trustinspector | trivy | Excessive allocations in media type parsing in net/http, net/http/httputil, and mime/multipart |
| CVE-2026-97049 | Go standard library | 1.26.12 | golem, safer-exec, trivy, trustinspector | trivy | Small field names can pin large Content-Disposition headers in memory in mime/multipart |
| CVE-2026-97053 | Go standard library | 1.26.12 | golem, safer-exec, trivy, trustinspector | trivy | HTTPS proxy HTTP/2 connection pooled under target authority in net/http |
| CVE-2026-97054 | Go standard library | 1.26.11 | golem, safer-exec, trivy, trustinspector | trivy | HTTP/1 server crash due to MaxBytesReader header race in net/http |
| CVE-2026-54448 | github.com/aquasecurity/trivy | 0.71.0 | trivy | trivy | Trivy: Helm chart tar bomb causes OOM via unbounded io.ReadAll in parser in github.com/aquasecurity/trivy |
| CVE-2026-55092 | github.com/aquasecurity/trivy | 0.71.1 | trivy | trivy | Path traversal via crafted vulnerability database or other downloaded artifacts in github.com/aquasecurity/trivy |
| CVE-2026-63328 | github.com/aquasecurity/trivy | 0.72.0 | trivy | trivy | Trivy Plugin Manager has Path Traversal that Allows Arbitrary File Write in github.com/aquasecurity/trivy |
| GHSA-xmrv-pmrh-hhx2 | github.com/aws/aws-sdk-go-v2/service/s3 | 1.97.3 | trivy | trivy | DoS due to Panic in AWS SDK for Go v2 SDK EventStream Decoder in github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream |
| CVE-2026-10722 | github.com/cilium/ebpf | 0.22.0 | safer-exec | safer-exec | Integer overflow in BTF parsing in github.com/cilium/ebpf |
| CVE-2026-1229 | github.com/cloudflare/circl | 1.6.3 | trivy | trivy | CIRCL has an incorrect calculation in secp384r1 CombinedMult in github.com/cloudflare/circl |
| CVE-2026-46680 | github.com/containerd/containerd | none | trivy | trivy | containerd user ID handling bypass allows runAsNonRoot evasion in github.com/containerd/containerd |
| CVE-2026-47262 | github.com/containerd/containerd | none | trivy | trivy | containerd image-triggered runtime DoS via unbounded group parsing in github.com/containerd/containerd |
| CVE-2026-50195 | github.com/containerd/containerd | none | trivy | none | CRI checkpoint import allows local image tag poisoning in github.com/containerd/containerd/v2 |
| CVE-2026-53488 | github.com/containerd/containerd | none | trivy | trivy | containerd CRI , image-config `LABEL` flows to restart-monitor `binary://` logger: host-root command execution from an image pull in github.com/containerd/containerd |
| CVE-2026-53489 | github.com/containerd/containerd | none | trivy | none | Arbitrary host CRI log file read via symlink following in CRI checkpoint restore in github.com/containerd/containerd/v2 |
| CVE-2026-53492 | github.com/containerd/containerd | none | trivy | none | CRI checkpoint restore CDI annotation smuggling in github.com/containerd/containerd/v2 |
| CVE-2026-53493 | github.com/containerd/containerd | none | trivy | trivy | Containerd has image-pull DoS via crafted OCI index graph amplification in github.com/containerd/containerd |
| CVE-2026-53495 | github.com/containerd/containerd | none | trivy | trivy | containerd: CRI ExecSync Goroutine Leak Leads to Node-Level Denial of Service in github.com/containerd/containerd |
| CVE-2026-95837 | github.com/containerd/containerd | none | trivy | none | Checkpoint restore bypasses destination security context in github.com/containerd/containerd/v2 |
| CVE-2026-95838 | github.com/containerd/containerd | none | trivy | trivy | containerd: Unpack DoS via repeated opaque whiteouts in github.com/containerd/containerd |
| CVE-2026-95839 | github.com/containerd/containerd | none | trivy | trivy | containerd image-triggered daemon crash via malformed digest in subject-annotated descriptor in github.com/containerd/containerd/v2 |
| CVE-2025-15558 | github.com/docker/cli | 29.2.0+incompatible | trivy | none | Docker CLI Plugins: Uncontrolled Search Path Element Leads to Local Privilege Escalation on Windows in github.com/docker/cli |
| CVE-2026-85747 | github.com/docker/distribution | 2.8.4-0.20260923142519-db037680f2ac+incompatible | trivy | none | Distribution: Client does not verify returned content against requested digest in github.com/distribution/distribution |
| CVE-2026-33997 | github.com/docker/docker | none | trivy | none | Moby has an Off-by-one error in its plugin privilege validation in github.com/docker/docker |
| CVE-2026-34040 | github.com/docker/docker | none | trivy | none | Moby has AuthZ plugin bypass when provided oversized request bodies in github.com/docker/docker |
| CVE-2026-41567 | github.com/docker/docker | none | trivy | none | Docker: 'PUT /containers/{id}/archive' executes container binary on the host in github.com/docker/docker |
| CVE-2026-41568 | github.com/docker/docker | none | trivy | none | Race condition in 'docker cp' in github.com/docker/docker allows creation of arbitrary files |
| CVE-2026-42306 | github.com/docker/docker | none | trivy | none | Race condition in 'docker cp' in github.com/docker/docker allows bind mount redirection |
| CVE-2026-92542 | github.com/docker/docker | none | trivy (Linux) | none | Moby allows unprivileged local users to inject frames into encrypted Swarm overlay networks in github.com/docker/docker |
| GHSA-3fxj-6jh8-hvhx | github.com/go-chi/chi/v5 | 5.3.0 | trivy | none | Chi has an IP spoofing vulnerability in middleware.RealIP in github.com/go-chi/chi |
| GHSA-9g5q-2w5x-hmxf | github.com/go-chi/chi/v5 | 5.3.0 | trivy | none | Chi Middleware vulnerable to IP spoofing via X-Forwarded-For header in github.com/go-chi/chi |
| GHSA-mqqf-5wvp-8fh8 | github.com/go-chi/chi/v5 | 5.2.4 | trivy | none | Open redirect vulnerability in the RedirectSlashes middleware in github.com/go-chi/chi |
| GHSA-rjr7-jggh-pgcp | github.com/go-chi/chi/v5 | 5.3.0 | trivy | none | Chi's RealIP Middleware allows IP spoofing via unvalidated X-Forwarded-For header in github.com/go-chi/chi |
| GHSA-rqrp-8cg2-5958 | github.com/go-chi/chi/v5 | 5.5.0 | trivy | none | Route context mutation in SupressNotFound middleware in github.com/go-chi/chi |
| CVE-2026-44740 | github.com/go-git/go-billy/v5 | 5.9.0 | trivy | trivy | Go-billy: Symlink resolution lack of cycle detection leads to infinite loop in github.com/go-git/go-billy |
| CVE-2026-44973 | github.com/go-git/go-billy/v5 | 5.9.0 | trivy | trivy | Go-billy has path traversal vulnerabilities in github.com/go-git/go-billy |
| CVE-2026-25934 | github.com/go-git/go-git/v5 | 5.16.5 | trivy | trivy | Improper verification of data integrity values for .idx and .pack files in github.com/go-git/go-git |
| CVE-2026-33762 | github.com/go-git/go-git/v5 | 5.17.1 | trivy | trivy | Missing validation decoding Index v4 files leads to panic in github.com/go-git/go-git |
| CVE-2026-34165 | github.com/go-git/go-git/v5 | 5.17.1 | trivy | trivy | Maliciously crafted idx file can cause asymmetric memory consumption in github.com/go-git/go-git |
| CVE-2026-41506 | github.com/go-git/go-git/v5 | 5.18.0 | trivy | trivy | Go-git: Credential leak via cross-host redirect in smart HTTP transport in github.com/go-git/go-git |
| CVE-2026-45022 | github.com/go-git/go-git/v5 | 5.19.0 | trivy | trivy | Go-git: Improper parsing of specially crafted objects may lead to inconsistent interpretation in github.com/go-git/go-git |
| CVE-2026-45570 | github.com/go-git/go-git/v5 | 5.19.1 | trivy | trivy | Improper single-quote escaping in go-git SSH transport in github.com/go-git/go-git |
| CVE-2026-45571 | github.com/go-git/go-git/v5 | 5.19.1 | trivy | trivy | Go-git: Crafted repositories may modify main and submodule .git directories in github.com/go-git/go-git |
| CVE-2026-71556 | github.com/go-git/go-git/v5 | 5.19.2 | trivy | trivy | Worktree operations may follow symlinks in github.com/go-git/go-git |
| CVE-2026-71557 | github.com/go-git/go-git/v5 | 5.19.2 | trivy | trivy | Path traversal via crafted reference names in github.com/go-git/go-git |
| GHSA-w5pp-99ch-qj29 | github.com/go-git/go-git/v5 | 5.19.1 | trivy | trivy | Go-git: Malformed Git object data may cause panics or resource exhaustion in github.com/go-git/go-git |
| CVE-2026-34986 | github.com/go-jose/go-jose/v4 | 4.1.4 | trivy | trivy | Go JOSE Panics in JWE decryption in github.com/go-jose/go-jose |
| GHSA-4w3g-jfj2-cw2q | github.com/go-jose/go-jose/v4 | 4.1.5 | trivy | none | Panic during CBC-HMAC processing in github.com/go-jose/go-jose |
| GHSA-6mp9-8xrw-74r4 | github.com/go-jose/go-jose/v4 | 4.1.5 | trivy | trivy | Panics in JSON parsing and CBC-HMAC processing in github.com/go-jose/go-jose |
| GHSA-mgcc-cww5-fp2q | github.com/go-jose/go-jose/v4 | 4.1.6 | trivy | trivy | Denial of service when parsing JWKs with RSA keys in github.com/go-jose/go-jose |
| GHSA-vvm8-gf78-28g4 | github.com/go-jose/go-jose/v4 | 4.1.5 | trivy | trivy | Stack exhaustion when parsing deeply nested JSON in github.com/go-jose/go-jose |
| CVE-2026-85280 | github.com/go-openapi/swag/yamlutils | 0.27.1 | trivy | trivy | go-openapi swag: Uncontrolled resource consumption via YAML anchor/alias expansion in YAMLToJSON ("billion laughs") (DoS) in github.com/go-openapi/swag/yamlutils |
| CVE-2026-4660 | github.com/hashicorp/go-getter | 1.8.6 | trivy | trivy | HashiCorp's go-getter library may allow arbitrary file reads in github.com/hashicorp/go-getter |
| GHSA-pmwq-pjrm-6p5r | github.com/in-toto/in-toto-golang | 0.11.0 | trivy | none | in-toto-golang and in-toto-python have inconsistent negation behavior in github.com/in-toto/in-toto-golang |
| CVE-2026-116591 | github.com/klauspost/compress | 1.20.2 | trivy | trivy | Panic on two-block frames in github.com/klauspost/compress |
| GHSA-259r-337f-4rfw | github.com/klauspost/compress | 1.18.7 | trivy | none | OOB read in github.com/klauspost/compress/s2 |
| CVE-2026-33747 | github.com/moby/buildkit | 0.28.1 | trivy | trivy | BuildKit's Malicious frontend can cause file escape outside of storage root in github.com/moby/buildkit |
| CVE-2026-33748 | github.com/moby/buildkit | 0.28.1 | trivy | trivy | BuildKit Git URL subdir component can cause access to restricted files in github.com/moby/buildkit |
| CVE-2026-61711 | github.com/moby/buildkit | 0.31.1 | trivy | trivy | BuildKit: Custom frontend could bypass Seccomp/AppArmor in github.com/moby/buildkit |
| CVE-2026-61712 | github.com/moby/buildkit | 0.31.1 | trivy | none | BuildKit has a possible runtime DoS via unbounded group parsing in github.com/moby/buildkit |
| CVE-2026-35469 | github.com/moby/spdystream | 0.5.1 | trivy | trivy | Uncontrolled resource consumption when parsing SPDY frames in github.com/moby/spdystream |
| CVE-2026-61801 | github.com/moby/sys/user | 0.4.1 | trivy | none | Possible DoS via unbounded parsing of user and group database files in github.com/moby/sys/user |
| CVE-2026-22703 | github.com/sigstore/cosign/v2 | 2.6.2 | trivy | trivy | Cosign verification accepts any valid Rekor entry under certain conditions in github.com/sigstore/cosign |
| CVE-2026-24122 | github.com/sigstore/cosign/v2 | none | trivy | trivy | Cosign considered signatures valid with expired intermediate certificates when transparency log verification is skipped in github.com/sigstore/cosign |
| CVE-2026-39395 | github.com/sigstore/cosign/v2 | 2.6.3 | trivy | trivy | Cosign's verify-blob-attestation reports false positive when payload parsing fails in github.com/sigstore/cosign |
| CVE-2026-23831 | github.com/sigstore/rekor | 1.5.0 | trivy | trivy | Rekor's COSE v0.0.1 entry type nil pointer dereference in Canonicalize via empty Message in github.com/sigstore/rekor |
| CVE-2026-24117 | github.com/sigstore/rekor | 1.5.0 | trivy | trivy | Rekor affected by Server-Side Request Forgery (SSRF) via provided public key URL in github.com/sigstore/rekor |
| CVE-2026-48702 | github.com/sigstore/rekor | 1.5.2 | trivy | trivy | Rekor has an OOM Condition due to Unbounded gzip Decompression in Alpine APK Parsing Logic in github.com/sigstore/rekor |
| CVE-2026-24137 | github.com/sigstore/sigstore | 1.10.4 | trivy | none | Sigstore legacy TUF client allows for arbitrary file writes with target cache path traversal in github.com/sigstore/sigstore |
| CVE-2025-66564 | github.com/sigstore/timestamp-authority | none | trivy | none | Sigstore Timestamp Authority allocates excessive memory during request parsing in github.com/sigstore/timestamp-authority |
| CVE-2026-39984 | github.com/sigstore/timestamp-authority | none | trivy | trivy | Sigstore Timestamp Authority has Improper Certificate Validation in verifier in github.com/sigstore/timestamp-authority |
| CVE-2026-49835 | github.com/sigstore/timestamp-authority | none | trivy | trivy | Sigstore Timestamp Authority has OOM due to unbounded metric label cardinality in github.com/sigstore/timestamp-authority |
| CVE-2026-2303 | go.mongodb.org/mongo-driver | 1.17.7 | trivy | none | Mongo-go-driver: Heap Out-of-Bounds Read in GSSAPI Error Handling in go.mongodb.org/mongo-driver |
| CVE-2026-128086 | go.opentelemetry.io/otel | 1.47.0 | trivy | none | Memory allocation amplification in W3C baggage parsing in go.opentelemetry.io/otel |
| CVE-2026-29181 | go.opentelemetry.io/otel | 1.41.0 | trivy | trivy | OpenTelemetry-Go: Multi-value baggage header extraction causes excessive allocations in go.opentelemetry.io/otel |
| CVE-2026-24051 | go.opentelemetry.io/otel/sdk | 1.40.0 | trivy | trivy | OpenTelemetry Go SDK Vulnerable to Arbitrary Code Execution via PATH Hijacking in go.opentelemetry.io/otel/sdk |
| CVE-2026-39883 | go.opentelemetry.io/otel/sdk | 1.43.0 | trivy | none | Opentelemetry-go: BSD kenv command not using absolute path enables PATH hijacking in go.opentelemetry.io/otel/sdk |
| CVE-2026-81870 | go.opentelemetry.io/otel/sdk | 1.45.0 | trivy | trivy | OpenTelemetry-Go: Exporter config logging may leak endpoint URLs in info logs in go.opentelemetry.io/otel/exporters/otlp/otlptrace |
| CVE-2026-128085 | go.opentelemetry.io/otel/trace | 1.47.0 | trivy | trivy | AttributeValueLengthLimit bypass via U+FFFD runes in go.opentelemetry.io/otel/sdk |
| CVE-2025-47913 | golang.org/x/crypto | 0.43.0 | trustinspector | none | Potential denial of service in golang.org/x/crypto/ssh/agent |
| CVE-2025-47914 | golang.org/x/crypto | 0.45.0 | trustinspector | none | Malformed constraint may cause denial of service in golang.org/x/crypto/ssh/agent |
| CVE-2025-58181 | golang.org/x/crypto | 0.45.0 | trustinspector | none | Unbounded memory consumption in golang.org/x/crypto/ssh |
| CVE-2026-39827 | golang.org/x/crypto | 0.52.0 | trivy, trustinspector | trivy | Invoking memory leak when rejecting channels can lead to DoS in golang.org/x/crypto/ssh |
| CVE-2026-39828 | golang.org/x/crypto | 0.52.0 | trivy, trustinspector | none | Invoking bypass of certificate restrictions in golang.org/x/crypto/ssh |
| CVE-2026-39829 | golang.org/x/crypto | 0.52.0 | trivy, trustinspector | trivy | Invoking pathological RSA/DSA parameters may cause DoS in golang.org/x/crypto/ssh |
| CVE-2026-39830 | golang.org/x/crypto | 0.52.0 | trivy, trustinspector | trivy | Invoking client can cause server deadlock on unexpected responses in golang.org/x/crypto/ssh |
| CVE-2026-39831 | golang.org/x/crypto | 0.52.0 | trivy, trustinspector | trivy | Invoking bypass of FIDO/U2F security keys physical interaction in golang.org/x/crypto/ssh |
| CVE-2026-39832 | golang.org/x/crypto | 0.52.0 | trivy, trustinspector | trivy | Invoking agent constraints dropped when forwarding keys in golang.org/x/crypto/ssh/agent |
| CVE-2026-39833 | golang.org/x/crypto | 0.52.0 | trivy, trustinspector | none | Invoking key constraints not enforced in golang.org/x/crypto/ssh/agent |
| CVE-2026-39834 | golang.org/x/crypto | 0.52.0 | trivy, trustinspector | trivy | Invoking infinite loop on large channel writes in golang.org/x/crypto/ssh |
| CVE-2026-39835 | golang.org/x/crypto | 0.52.0 | trivy, trustinspector | trivy | Invoking server panic during CheckHostKey/Authenticate in golang.org/x/crypto/ssh |
| CVE-2026-42508 | golang.org/x/crypto | 0.52.0 | trivy, trustinspector | trivy | Invoking auth bypass via unenforced `@revoked` status in golang.org/x/crypto/ssh/knownhosts |
| CVE-2026-46595 | golang.org/x/crypto | 0.52.0 | trivy | none | Invoking VerifiedPublicKeyCallback permissions skip enforcement in golang.org/x/crypto/ssh |
| CVE-2026-46597 | golang.org/x/crypto | 0.52.0 | trivy, trustinspector | trivy | Invoking byte arithmetic causes underflow and panic in golang.org/x/crypto/ssh |
| CVE-2026-46598 | golang.org/x/crypto | 0.52.0 | trivy, trustinspector | none | Invoking pathological inputs can lead to client panic in golang.org/x/crypto/ssh/agent |
| CVE-2026-56854 | golang.org/x/crypto | 0.55.0 | trivy, trustinspector | none | Source-address critical option not enforced for non-public-key auth callbacks in golang.org/x/crypto/ssh |
| CVE-2026-56855 | golang.org/x/crypto | 0.56.0 | trivy, trustinspector | trivy | Prevent DoS on deadlocked established channel in golang.org/x/crypto/ssh |
| CVE-2026-78662 | golang.org/x/crypto | 0.56.0 | trivy, trustinspector | trivy | Prevent DoS on deadlocked undecided channel in golang.org/x/crypto/ssh |
| GO-2026-5932 | golang.org/x/crypto | 0.58.1-0.20261009181718-2f1f834330b2 | trivy, trustinspector | trivy, trustinspector | The golang.org/x/crypto/openpgp package is unmaintained, unsafe by design, and has known security issues |
| CVE-2026-56864 | golang.org/x/mod | 0.40.0 | golem, trivy | none | Ignore unrelated, unauthenticated hashes in Lookup in golang.org/x/mod/sumdb |
| CVE-2026-56865 | golang.org/x/mod | 0.40.0 | golem, trivy | none | Fix transparency log tile verification bypass in golang.org/x/mod/sumdb/tlog |
| CVE-2026-25680 | golang.org/x/net | 0.55.0 | trivy | none | Invoking denial of service when parsing arbitrary HTML in golang.org/x/net/html |
| CVE-2026-25681 | golang.org/x/net | 0.55.0 | trivy | none | Invoking incorrect handling of character references in DOCTYPE nodes in golang.org/x/net/html |
| CVE-2026-27136 | golang.org/x/net | 0.55.0 | trivy | none | Invoking duplicate attributes can cause XSS in golang.org/x/net/html |
| CVE-2026-33814 | golang.org/x/net | 0.53.0 | trivy | trivy | Infinite loop in HTTP/2 transport when given bad SETTINGS_MAX_FRAME_SIZE in net/http/internal/http2 in golang.org/x/net |
| CVE-2026-42502 | golang.org/x/net | 0.55.0 | trivy | none | Invoking incorrect handling of HTML elements in foreign content in golang.org/x/net/html |
| CVE-2026-42506 | golang.org/x/net | 0.55.0 | trivy | none | Invoking incorrect handling of namespaced elements in foreign content in golang.org/x/net/html |
| CVE-2026-46600 | golang.org/x/net | 0.56.0 | safer-exec, trivy | none | Parsing an invalid SVCB or HTTPS RR can panic in golang.org/x/net/dns/dnsmessage |
| CVE-2026-78661 | golang.org/x/net | 0.62.0 | safer-exec, trivy | none | Avoid quadratic complexity when coalescing text nodes in html in golang.org/x/net |
| CVE-2026-97045 | golang.org/x/net | 0.62.0 | safer-exec, trivy | none | Check all ancestor namespace transitions when rendering raw text in html in golang.org/x/net |
| CVE-2026-39824 | golang.org/x/sys | 0.44.0 | trivy (Windows) | none | Invoking integer overflow in NewNTUnicodeString in golang.org/x/sys/windows |
| CVE-2026-56851 | golang.org/x/text | 0.41.0 | trivy | none | Panic parsing crafted input in x/text/secure/precis in golang.org/x/text |
| CVE-2026-56852 | golang.org/x/text | 0.39.0 | trivy | trivy | Infinite loop on invalid input in golang.org/x/text |
| CVE-2026-33186 | google.golang.org/grpc | 1.79.3 | trivy | trivy | Authorization bypass in gRPC-Go via missing leading slash in :path in google.golang.org/grpc |
| CVE-2026-84303 | google.golang.org/grpc | 1.83.1 | trivy | trivy | Bypass of xDS RBAC HTTP filter header matching in google.golang.org/grpc |
| CVE-2026-84304 | google.golang.org/grpc | 1.83.1 | trivy | trivy | Heap Memory Exhaustion (OOM) via HTTP/2 DATA Frame Fragmentation in google.golang.org/grpc |
| CVE-2026-84445 | google.golang.org/grpc | 1.82.2 | trivy | trivy | Server panic via missing authority or Host headers in google.golang.org/grpc |
| GHSA-hrxh-6v49-42gf | google.golang.org/grpc | 1.82.1 | trivy | trivy | Vulnerabilities in the xDS RBAC authorization engine and the HTTP/2 transport server implementation in google.golang.org/grpc |
| CVE-2026-35206 | helm.sh/helm/v3 | 3.20.2 | trivy | none | Helm Chart extraction output directory collapse via Chart.yaml name dot-segment in helm.sh/helm |
| CVE-2026-48978 | oras.land/oras-go/v2 | 2.6.1 | trivy | trivy | Oras-go: Malicious registry can hijack Bearer token realm to exfiltrate credentials and refresh tokens in oras.land/oras-go |
| CVE-2026-50151 | oras.land/oras-go/v2 | 2.6.1 | trivy | trivy | Oras-go: Blob upload vulnerable to credential forwarding via unvalidated Location header in oras.land/oras-go |
| CVE-2026-50162 | oras.land/oras-go/v2 | 2.6.1 | trivy | none | Oras-go: File store write outside workingDir via symlink traversal in oras.land/oras-go |
| CVE-2026-50163 | oras.land/oras-go/v2 | 2.6.2 | trivy | none | Hardlink path traversal during tar extraction in oras.land/oras-go |
| CVE-2026-85731 | oras.land/oras-go/v2 | 2.6.2 | trivy | trivy | Arbitrary file write outside file.Store root via symlink-chain bypass in tar extraction (pushDir) in oras.land/oras-go |
| CVE-2026-85732 | oras.land/oras-go/v2 | 2.6.2 | trivy | trivy | Blind SSRF via unvalidated Link header URL in pagination allows internal network probing in oras.land/oras-go |
| GHSA-vh4v-2xq2-g5cg | oras.land/oras-go/v2 | 2.6.1 | trivy | trivy | ORAS Go forwards registry credentials across registry redirects in oras.land/oras-go |

### .NET: dosai

The `dosai` 3.0.5 binaries contain the .NET runtime 10.0.2, which 38 published advisories cover. Its bundled NuGet packages have none.

| CVE | Advisory | Severity | Platforms | Summary |
| --- | --- | --- | --- | --- |
| CVE-2026-135352 | [GHSA-xgmw-vgg5-rr4v](https://github.com/advisories/GHSA-xgmw-vgg5-rr4v) | critical | Windows | Microsoft QUIC Remote Code Execution Vulnerability |
| CVE-2026-111497 | [GHSA-p3jp-9v83-76w9](https://github.com/advisories/GHSA-p3jp-9v83-76w9) | high | all | .NET Brotli Decoder Out-of-bounds Write Vulnerability |
| CVE-2026-114151 | [GHSA-fpxj-5c99-g7vj](https://github.com/advisories/GHSA-fpxj-5c99-g7vj) | high | Windows | Visual Studio Remote Code Execution Vulnerability |
| CVE-2026-114152 | [GHSA-xf35-v9jh-g65w](https://github.com/advisories/GHSA-xf35-v9jh-g65w) | high | Windows | Visual Studio Remote Code Execution Vulnerability |
| CVE-2026-114158 | [GHSA-r8h3-p8p6-ggp7](https://github.com/advisories/GHSA-r8h3-p8p6-ggp7) | high | Windows | Visual Studio Remote Code Execution Vulnerability |
| CVE-2026-114159 | [GHSA-3cgx-w6gm-fqrx](https://github.com/advisories/GHSA-3cgx-w6gm-fqrx) | high | Windows | Visual Studio Remote Code Execution Vulnerability |
| CVE-2026-118745 | [GHSA-x8x8-p968-x646](https://github.com/advisories/GHSA-x8x8-p968-x646) | high | Windows | Visual Studio Remote Code Execution Vulnerability |
| CVE-2026-128145 | [GHSA-jhxf-6qff-p2jg](https://github.com/advisories/GHSA-jhxf-6qff-p2jg) | high | all | .NET Denial of Service Vulnerability |
| CVE-2026-133284 | [GHSA-qq45-j3hf-6c4j](https://github.com/advisories/GHSA-qq45-j3hf-6c4j) | high | Linux | .NET Security Feature Bypass Vulnerability |
| CVE-2026-133285 | [GHSA-v6gj-8rrw-2vg5](https://github.com/advisories/GHSA-v6gj-8rrw-2vg5) | high | all | .NET Denial of Service Vulnerability |
| CVE-2026-133290 | [GHSA-h75v-rcgg-854x](https://github.com/advisories/GHSA-h75v-rcgg-854x) | high | Linux | ASP.NET Core Elevation of Privilege Vulnerability |
| CVE-2026-133293 | [GHSA-f3q6-ghr7-mw27](https://github.com/advisories/GHSA-f3q6-ghr7-mw27) | high | Windows | .NET Remote Code Execution Vulnerability |
| CVE-2026-136570 | [GHSA-mr7c-36pq-2g89](https://github.com/advisories/GHSA-mr7c-36pq-2g89) | high | all | .NET Denial of Service Vulnerability |
| CVE-2026-139922 | [GHSA-g8h8-gjm6-rcx9](https://github.com/advisories/GHSA-g8h8-gjm6-rcx9) | high | Windows | Microsoft QUIC Remote Code Execution Vulnerability |
| CVE-2026-26127 | [GHSA-73j8-2gch-69rq](https://github.com/advisories/GHSA-73j8-2gch-69rq) | high | all | .NET Denial of Service Vulnerability |
| CVE-2026-26131 | [GHSA-crjq-wm6x-6qx7](https://github.com/advisories/GHSA-crjq-wm6x-6qx7) | high | Linux | .NET Elevation of Privilege Vulnerability |
| CVE-2026-32175 | [GHSA-rg75-q538-x34v](https://github.com/advisories/GHSA-rg75-q538-x34v) | high | Windows | .NET Core Tampering Vulnerability |
| CVE-2026-47302 | [GHSA-cvvh-rhrc-wg4q](https://github.com/advisories/GHSA-cvvh-rhrc-wg4q) | high | all | .NET Denial of Service Vulnerability |
| CVE-2026-50524 | [GHSA-w7cw-xp7h-6j5j](https://github.com/advisories/GHSA-w7cw-xp7h-6j5j) | high | all | .NET Denial of Service Vulnerability |
| CVE-2026-50528 | [GHSA-qvw7-jm5c-6hqw](https://github.com/advisories/GHSA-qvw7-jm5c-6hqw) | high | all | .NET Security Feature Bypass Vulnerability |
| CVE-2026-50651 | [GHSA-wp74-jgxh-gv4q](https://github.com/advisories/GHSA-wp74-jgxh-gv4q) | high | all | .NET Denial of Service Vulnerability |
| CVE-2026-57108 | [GHSA-rp2p-6cmp-jxj9](https://github.com/advisories/GHSA-rp2p-6cmp-jxj9) | high | Linux and macOS | .NET Denial of Service Vulnerability |
| CVE-2026-58280 | [GHSA-mc4q-93x5-f6hj](https://github.com/advisories/GHSA-mc4q-93x5-f6hj) | high | all | .NET and Visual Studio Denial of Service Vulnerability |
| CVE-2026-62898 | [GHSA-c494-m2fq-59mx](https://github.com/advisories/GHSA-c494-m2fq-59mx) | high | Windows | .NET Information Disclosure Vulnerability |
| CVE-2026-62901 | [GHSA-m93f-wj8c-rp8p](https://github.com/advisories/GHSA-m93f-wj8c-rp8p) | high | all | .NET Denial of Service Vulnerability |
| CVE-2026-69651 | [GHSA-3rxq-g8rj-r2cf](https://github.com/advisories/GHSA-3rxq-g8rj-r2cf) | high | all | .NET and Visual Studio Denial of Service Vulnerability |
| CVE-2026-70197 | [GHSA-4mpw-cpwj-hxxj](https://github.com/advisories/GHSA-4mpw-cpwj-hxxj) | high | Windows | .NET and Visual Studio Remote Code Execution Vulnerability |
| CVE-2026-96225 | [GHSA-w6wh-p4g7-mpj2](https://github.com/advisories/GHSA-w6wh-p4g7-mpj2) | high | Linux and macOS | .NET and Visual Studio Elevation of Privilege Vulnerability |
| CVE-2026-96231 | [GHSA-2j93-m82w-73j2](https://github.com/advisories/GHSA-2j93-m82w-73j2) | high | Linux and macOS | .NET and Visual Studio Elevation of Privilege Vulnerability |
| CVE-2026-96233 | [GHSA-87vj-4hqv-22p9](https://github.com/advisories/GHSA-87vj-4hqv-22p9) | high | all | .NET and Visual Studio Denial of Service Vulnerability |
| CVE-2026-109475 | [GHSA-3g4v-f5gv-c7xf](https://github.com/advisories/GHSA-3g4v-f5gv-c7xf) | moderate | Linux and macOS | .NET Denial of Service Vulnerability |
| CVE-2026-133301 | [GHSA-jwwr-vjj5-fwh3](https://github.com/advisories/GHSA-jwwr-vjj5-fwh3) | moderate | Linux | .NET Security Feature Bypass Vulnerability |
| CVE-2026-45491 | [GHSA-7q4v-2mr6-5gpx](https://github.com/advisories/GHSA-7q4v-2mr6-5gpx) | moderate | all | .NET Tampering Vulnerability |
| CVE-2026-50659 | [GHSA-74jp-vm22-8q8x](https://github.com/advisories/GHSA-74jp-vm22-8q8x) | moderate | all | .NET Spoofing Vulnerability |
| CVE-2026-62899 | [GHSA-r6mh-95jw-g7qg](https://github.com/advisories/GHSA-r6mh-95jw-g7qg) | moderate | Linux and macOS | .NET Security Feature Bypass Vulnerability |
| CVE-2026-62909 | [GHSA-9mr8-pwpw-3j2w](https://github.com/advisories/GHSA-9mr8-pwpw-3j2w) | moderate | Linux and macOS | .NET Elevation of Privilege Vulnerability |
| CVE-2026-66822 | [GHSA-wxxw-5cvc-53j7](https://github.com/advisories/GHSA-wxxw-5cvc-53j7) | moderate | all | .NET and Visual Studio Information Disclosure Vulnerability |
| CVE-2026-32178 | [GHSA-vmwf-m9c5-3jvc](https://github.com/advisories/GHSA-vmwf-m9c5-3jvc) | low | all | .NET Spoofing Vulnerability |

### Java and Rust libraries: atom, rusi and cdxui

| CVE or advisory | Package | Fixed in | Tools | Summary |
| --- | --- | --- | --- | --- |
| [CVE-2026-102554](https://github.com/advisories/GHSA-xxph-c9ww-hj94) | com.google.guava:guava 33.6.0-jre | 33.7.2 | atom | Google Guava: CompactHashMap/CompactHashSet/MapMakerInternalMap deserialization triggers uncontrolled memory allocation |
| [CVE-2026-77420](https://github.com/advisories/GHSA-5q95-hrpc-m3w3) | org.jline:jline-reader 3.19.0 | 3.30.15, 4.3.1 | atom | JLine: ReDoS via `HISTORY_IGNORE` Configuration Variable |
| [CVE-2026-21452](https://github.com/advisories/GHSA-cw39-r4h6-8j3x) | org.msgpack:msgpack-core 0.9.10 | 0.9.11 | atom | MessagePack for Java Vulnerable to Remote DoS via Malicious EXT Payload Allocation |
| [CVE-2026-59990](https://github.com/advisories/GHSA-cc4v-rvgp-2pf3) | org.typelevel:jawn-parser_3 1.6.0 | 1.7.0 | atom | Jawn: Uncontrolled nesting depth in JSON parser |
| [CVE-2026-61814](https://github.com/advisories/GHSA-w4cm-gvhj-cgw6) | org.typelevel:jawn-parser_3 1.6.0 | 1.7.0 | atom | Jawn: Quadratic parsing effort in AsyncParser |
| [RUSTSEC-2026-0190](https://rustsec.org/advisories/RUSTSEC-2026-0190.html) | anyhow 1.0.102 | 1.0.103 | rusi | Unsoundness in `Error::downcast_mut()` |
| [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html) | serde_json 1.0.150 | 1.0.157 | cdxui, rusi | Deserializing RawValue from Map skips JSON validation |
| [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html) | serde_json 1.0.150 | 1.0.157 | cdxui, rusi | Parsing Value from untrusted input can overflow stack |
| [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659.html) | serde_json 1.0.150 | 1.0.156 | cdxui, rusi | Deserialization of `bool` in a map key can produce non-UTF-8 error message |
| [RUSTSEC-2026-0002](https://rustsec.org/advisories/RUSTSEC-2026-0002.html) | lru 0.12.5 | 0.16.3 | cdxui | `IterMut` violates Stacked Borrows by invalidating internal pointer |
| [RUSTSEC-2026-0253](https://rustsec.org/advisories/RUSTSEC-2026-0253.html) | lru 0.12.5 | 0.18.2 | cdxui | Potential use-after-free due to lack of panic safety in `LruCache::pop()` |

### C and C++: osquery

osquery 5.23.0 is included for Linux, macOS on arm64 and Windows. Three advisories cover osquery itself: CVE-2026-54000 and CVE-2026-54001 (both high, Windows only) and CVE-2026-46388 (medium).

The libraries below are the versions named in the osquery 5.23.0 library manifest, matched by version in the NVD and by commit in OSV. Several are used only in the Linux build. Matches that concern only command-line programs, bindings for other languages or other projects were left out. The osquery maintainers have marked some of the older ones as not applicable to osquery.

| Library | CVEs and OSV identifiers |
| --- | --- |
| openssl 3.6.1 | CVE-2026-2673, CVE-2026-7383, CVE-2026-9076, CVE-2026-14456, CVE-2026-14457, CVE-2026-18798, CVE-2026-28386, CVE-2026-28387, CVE-2026-28388, CVE-2026-28389, CVE-2026-28390, CVE-2026-31789, CVE-2026-31790, CVE-2026-34180, CVE-2026-34181, CVE-2026-34182, CVE-2026-34183, CVE-2026-35188, CVE-2026-35189, CVE-2026-35191, CVE-2026-42764, CVE-2026-42765, CVE-2026-42766, CVE-2026-42767, CVE-2026-42768, CVE-2026-42769, CVE-2026-42770, CVE-2026-42772, CVE-2026-45445, CVE-2026-45446, CVE-2026-45447, CVE-2026-54872, CVE-2026-54873, CVE-2026-54874, CVE-2026-54875, CVE-2026-54876, CVE-2026-63072, CVE-2026-63073, CVE-2026-63074, CVE-2026-63075, CVE-2026-63076, CVE-2026-72897, CVE-2026-75803, CVE-2026-75804, CVE-2026-75805, CVE-2026-75806, CVE-2026-77696, CVE-2026-84782, CVE-2026-84784 |
| expat 2.7.4 | CVE-2026-32776, CVE-2026-32777, CVE-2026-32778, CVE-2026-41080, CVE-2026-45186, CVE-2026-50219, CVE-2026-56131, CVE-2026-56132, CVE-2026-56403, CVE-2026-56404, CVE-2026-56405, CVE-2026-56406, CVE-2026-56407, CVE-2026-56408, CVE-2026-56409, CVE-2026-56410, CVE-2026-56411, CVE-2026-56412, CVE-2026-66046, CVE-2026-72522, CVE-2026-76641, CVE-2026-76957, CVE-2026-77214, CVE-2026-93990, CVE-2026-102633, CVE-2026-113351, CVE-2026-115506, CVE-2026-117610, CVE-2026-118370, CVE-2026-124317, CVE-2026-134703, CVE-2026-137951, CVE-2026-137992, CVE-2026-139881, CVE-2026-141595, CVE-2026-141596, CVE-2026-154165 |
| sqlite 3.42.0 | CVE-2023-7104, CVE-2025-6965, CVE-2025-70873, CVE-2026-11822, CVE-2026-11824, CVE-2026-119371, CVE-2026-119372, CVE-2026-119373, CVE-2026-119374, CVE-2026-119375, CVE-2026-119376, CVE-2026-119377, CVE-2026-119378, CVE-2026-119379, CVE-2026-119591 |
| thrift 0.17.0 | CVE-2026-41604, CVE-2026-41605, CVE-2026-41606, CVE-2026-41607, CVE-2026-43868, CVE-2026-43869, CVE-2026-43870, CVE-2026-48145, CVE-2026-48586, CVE-2026-55969, CVE-2026-55970, CVE-2026-55971, CVE-2026-58662 |
| libgcrypt 1.8.1 | CVE-2018-0495, CVE-2018-6829, CVE-2019-13627, CVE-2021-33560, CVE-2021-40528 |
| libdpkg 1.21.7 | CVE-2022-1664, CVE-2025-6297, CVE-2026-2219, CVE-2026-91094 |
| util-linux 2.35.2 | CVE-2021-3995, CVE-2021-3996, CVE-2021-37600, CVE-2026-13595 |
| sleuthkit 4.11.0 | OSV-2021-908, OSV-2021-1309, OSV-2021-1775, CVE-2026-40025, CVE-2026-40026 |
| libarchive 3.8.1 | CVE-2025-64031, CVE-2026-45110 |
| zlib 1.3.1 | CVE-2026-27171, CVE-2026-85091 |
| yara 4.5.4 | CVE-2026-88341, CVE-2026-142639 |
| aws-sdk-cpp | CVE-2026-19642, CVE-2026-19643 |
| aws-c-http | CVE-2026-12043 |
| aws-c-event-stream | CVE-2026-5190 |
| s2n | CVE-2026-16317, CVE-2026-16318 |
| lzma 5.4.4 | CVE-2026-34743 |
| libcap 2.59 | CVE-2023-2603 |
| libcryptsetup 1.7.5 | CVE-2021-4122 |
| libmagic 5.45 | OSV-2023-505, OSV-2023-1398 |
| zstd 1.4.0 | OSV-2020-405, OSV-2020-691 |

No advisories were found for SourceKitten 0.37.3 and its Swift packages, or for the Ruby and PHP packages in atom-parsetools.

## What this list does not cover

Operating system packages and language toolchains in the container images are not listed. Several images are built for language versions that no longer get security updates, such as Python 3.6, Ruby 2.5 and 2.6, .NET 6 and 7, and Java 24. Scan the image you use to see its current state.
