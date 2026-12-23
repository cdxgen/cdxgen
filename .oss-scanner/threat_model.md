# Threat model

This file guides Anthropic's OSS Scanner. The full threat model is in `docs/THREAT_MODEL.md` and the disclosure policy, including what we treat as out of scope, is in `SECURITY.md`. Where this file and those disagree, `SECURITY.md` wins.

This entry covers the whole cdxgen organization. The other repositories are not enrolled on their own, so report what you find in them here. Their source is in the image under `/org`, and "The other cdxgen repositories" below says what each one is and what it must guarantee.

## What this project does and where untrusted input enters

cdxgen generates CycloneDX documents (SBOM, CBOM, OBOM, SaaSBOM, AI-BOM and others) from source trees, container images, archives, binaries and live hosts. It ships as the `@cdxgen/cdxgen` npm package, container images and single-file binaries. It runs as a CLI (`bin/cdxgen.js`), a library (`lib/cli/index.js`), an HTTP server (`cdxgen --server`, `lib/server/server.js`) and a family of companion commands: `cdx-audit`, `cdx-convert`, `cdx-validate`, `cdx-sign`, `cdx-verify`, `evinse`, `cdxi`, `hbom` and `tracebom`. People run it in CI and in hosted services against code they did not write, so treat everything it is pointed at as hostile.

Untrusted input:

- The project being scanned. That means manifests, lockfiles, build files and configs for more than 30 ecosystems (`lib/ecosystems/`, `lib/parsers/`, `lib/inventory/`), and also the names of files and directories in the tree, which flow into paths, purls and the arguments of commands cdxgen runs.
- Archives and images: Docker and OCI image archives and their layers (`lib/managers/docker.js`, `lib/managers/oci.js`, `lib/managers/binary.js`), jars and wars, wheels, nupkgs, VSIX and Chrome extensions, Electron ASAR archives (`lib/ecosystems/asarutils.js`), caxa executables (`lib/ecosystems/caxa.js`), and model files such as GGUF, ONNX and safetensors (`lib/parsers/`).
- Network responses: registry metadata from npm, PyPI, Maven Central, crates.io, the Go proxy, NuGet, Hugging Face and others, fetched through `cdxgenAgent` (`lib/core/httpClient.js`, `lib/inventory/fetchBatch.js`), and git repositories cloned for remote scans and by `cdx-audit`.
- Requests to the HTTP server. Every query and body field of `/sbom` is attacker controlled, including `path`, git URLs, purls and the scan options.
- BOM documents read back by `cdx-verify`, `cdx-validate`, `cdx-convert`, `cdx-audit`, `cdxi` and `evinse`, including every field of their signature blocks.
- The output of helper binaries (trivy, osquery, golem and others from `cdxgen-plugins-bin`, and atom) produced from scanned content. The scanned content itself is also untrusted input to those helpers.

Trusted input: CLI flags, environment variables and config files set by the operator, including glob and regex options such as `--exclude` and `--include-regex`. The operator owns the machine cdxgen runs on.

## What cdxgen must guarantee

In its default mode cdxgen runs the project's own build tools (npm, pnpm, Maven, Gradle, pip, Go, Cargo, dotnet and others) to resolve dependencies, and those tools can run code from the project through install scripts, plugins or `setup.py`. That is documented behaviour and not a vulnerability. The guarantees we make are narrower, and breaking any of them is in scope.

Commands go through `safeSpawnSync` (`lib/core/fs.js`) as argument arrays. Scanned content must never choose the command, add options or flags the operator did not ask for, or reach a shell. GHSA-5vwr-qchf-q4pf was a directory name with shell metacharacters reaching Maven through `shell: true`. Look for other places where project-controlled names, versions, URLs or paths become arguments, especially arguments that start with `-`.

Secure mode (`CDXGEN_SECURE_MODE=true`, or Node.js `--permission`) turns off package installation and enforces `CDXGEN_ALLOWED_COMMANDS`, `CDXGEN_ALLOWED_HOSTS`, `CDXGEN_ALLOWED_PATHS`, HTTPS only and no redirects. Getting past any of these from scanned content or a server request is in scope.

Installs are also off outside secure mode with `--no-install-deps`, `--lifecycle pre-build` and the other cases listed under "Which tools run with installs off" in `docs/THREAT_MODEL.md`. Whenever installs are off, cdxgen must not run the scanned project's own build tooling, and a way to make it do so is in scope. Running it after the operator passed `--install-deps` or `--introspect` is not, except where `docs/THREAT_MODEL.md` still promises a limit, such as not running pip on a project it would build from source in secure mode.

Archive and image extraction stays inside the temporary directory cdxgen created for it. Reading or writing outside it through `..`, absolute paths, symlinks, hard links or device entries is in scope.

In server mode, `isAllowedPath`, `isAllowedWinPath`, `validateAndRejectGitSource`, `hardenedGitCommand` and the host allowlists in `lib/inventory/source.js` are the boundary. Escaping a configured path or host allowlist, cloning over a disallowed protocol, or running hooks or config from a cloned repository is in scope. The server has no authentication by design, and when `CDXGEN_SERVER_ALLOWED_PATHS` is unset any local path can be scanned. Neither of those is a finding.

Credentials such as registry tokens, the Dependency-Track API key, Docker registry auth and the values of secret-like environment variables must not end up in BOMs, in normal logs, or in requests to a host they were not configured for. GHSA-qhh4-458h-xwh2 was a substring host match that forwarded Docker registry credentials to a different registry.

`cdx-verify`, `cdx-validate --require-signature`, `verifyBom` and `verifyNode` (`lib/helpers/bomSigner.js`) must reject any BOM that the key holder did not sign or that was changed after signing. GHSA-7m2v-pj5r-fjww was an algorithm confusion that let anyone holding the public key forge an HMAC signature.

BOM properties, annotations and evidence must not copy secrets or secret-bearing values from scanned content: URLs with userinfo or signed query strings, full command lines, environment values. The shared sanitizers are in `lib/core/propertySanitizer.js`.

## The other cdxgen repositories

Each checkout under `/org` follows the default branch of its repository. A finding in any of them is in scope whether or not cdxgen reaches the faulty code, because these packages are also used on their own. Where a repository has its own `SECURITY.md` or threat model, read it first: it decides what is in scope there.

- `/org/cdxgen-plugins-bin` holds the source of the native helpers under `thirdparty/`: `golem` (Go), `rusi`, `cdxrs` and `cdxui` (Rust), `kosi` (Kotlin), `trustinspector` (Go) and the `trivy-cdxgen` wrapper (Go). They read hostile source trees, root file systems, certificates, key stores and BOMs. They must not run code from what they analyse in their default modes, read or write outside it through links, or copy secrets into their reports. The threat models are `thirdparty/golem/THREAT_MODEL.md`, `thirdparty/rusi/THREAT_MODEL.md` and `thirdparty/kosi/THREAT_MODEL.md`.
- `/org/safer-exec` runs a command in a sandbox. The Node.js part is in `npm/src/` and the engine in `go/`. The sandboxed command is the attacker. Escaping a control that the configuration turned on, or a control that fails open without an error, is in scope. A control that is off by default and was left off is not. See `THREAT-MODEL.md`.
- `/org/caxa` packs an application into one executable. The builder is in `source/` and the runtime stub in `stubs/` (Rust). Extraction outside the cache directory, one packaged application reusing or poisoning the cache of another, and code loaded from the directory the executable starts in are in scope. See `SECURITY.md` and `docs/THREAT_MODEL.md`.
- `/org/cdx-hbom` collects the hardware inventory of a live host. Command injection, privileged commands without `--privileged`, and identifiers that should have been redacted are in scope. See `SECURITY.md` and `docs/THREAT_MODEL.md`.
- `/org/cdx-purl` and `/org/cdx-proto` parse package URLs and protobuf BOMs from untrusted text. Slow parsing, unbounded memory, prototype pollution, and a package URL that changes meaning when it is parsed and written again are in scope.

Report a fault once, in the repository whose code has to change. If cdxgen should also check the value it passes or reads, say so in the same report.

## Components that matter most / least

Most important:

- `lib/core/fs.js` (`safeSpawnSync`, `safeExtractArchive` and the other safe wrappers), `lib/core/activity.js` (secure mode, `hasDangerousUnicode`) and `lib/core/httpClient.js`.
- `lib/inventory/source.js` and `lib/server/server.js`.
- Command construction in the BOM builders under `lib/cli/` (`jvmBom.js`, `jsBom.js`, `managedBom.js`, `nativeBom.js`, `index.js`), together with `lib/ecosystems/gradleutils.js`, `lib/managers/piptree.js` and `lib/stages/pregen/pregen.js`, which installs toolchains.
- Archive and image handling: `lib/managers/docker.js`, `lib/managers/oci.js`, `lib/managers/binary.js`, `lib/managers/containerutils.js`, `lib/inventory/deps.js`, `lib/ecosystems/ecosystems.js`, `lib/ecosystems/asarutils.js`, `lib/ecosystems/caxa.js`, `lib/ecosystems/chromextutils.js` and `lib/helpers/vsixutils.js`.
- Signing and verification: `lib/helpers/bomSigner.js`, `bin/sign.js`, `bin/verify.js`.
- Binary parsers that size buffers or loops from header fields, such as `lib/parsers/gguf.js`, `lib/parsers/onnx.js` and `lib/parsers/safetensors.js`.
- `lib/stages/pregen/envAudit.js`, which inspects `NODE_OPTIONS` and similar variables at startup.

Everything else under `lib/` and `bin/` is in scope too, including `lib/audit/`, which clones and scores third-party packages, and `lib/helpers/remote/dependency-track.js`, which uploads BOMs with an API key.

Lower priority: `lib/third-party/arborist/` is a fork of npm's arborist and matters only where cdxgen's changes or usage cause the problem. Out of scope: `contrib/`, `ci/`, `docs/`, `test/`, the generated `types/`, and `.github/`. In the repositories under `/org`, `docs/`, `test/`, `tests/`, `testdata/`, `bench/`, `examples/` and `contrib/` are out of scope. Bugs inside tools that other projects maintain (npm, Maven, Trivy itself, osquery, SourceKitten, dosai, atom) belong to those projects, although how our code invokes them and parses their output is ours.

## How you rate severity

- **critical**: code execution in the cdxgen process, or a command of the attacker's choosing run by cdxgen, triggered by scanned content, a registry or git response, or a server request, without relying on a build tool's documented ability to run project code. Credentials sent to a host the attacker controls.
- **high**: argument or option injection into a command cdxgen runs. Writing content the attacker chooses outside the scanned tree or cdxgen's temporary directory. Running the project's build tooling while installs are off. Escaping a configured server path or host allowlist, or bypassing a secure-mode control, when that leads to code execution, a request to an internal host or the contents of files. Defeating the git clone hardening. Signature verification accepting a forged or altered BOM. Credentials written into a BOM. Escaping a safer-exec control that the configuration turned on, or extracting a caxa payload outside its cache directory.
- **medium**: any other bypass of an allowlist or a secure-mode control. Overwriting or deleting files outside the scanned tree without control of what is written. Copying the contents of host files into a BOM. Secrets or secret-bearing values from scanned content copied into BOM output or normal logs. Requests to a host outside a configured `CDXGEN_ALLOWED_HOSTS`. Algorithmic denial of service (ReDoS, exponential parsing) or huge allocations from small untrusted input. Prototype pollution with no impact shown beyond the current process.
- **low**: a crash on malformed input that ends with the process and leaves nothing behind. Disclosing only the existence, names or hashes of files outside the scanned tree. State shared between server clients that exposes no credentials.

Report one root cause once. The same quadratic loop, missing size limit or missing link check in several parsers is one report that lists each place.

The same scale applies to the repositories under `/org`. Read "cdxgen" as the package that has the fault.

These are not vulnerabilities:

- Code run by a build tool that cdxgen invokes with installs on. With installs off it is in scope, as above.
- A BOM that is incomplete or wrong because the scanned content lies about itself, unless the lie defeats a check cdxgen presents as a security control, such as signature verification.
- Anything that needs control of the operator's CLI flags, environment variables or config, including ReDoS through operator-supplied patterns.
- Details printed only with `CDXGEN_DEBUG_MODE`, `CDXGEN_TRACE_MODE` or `CDXGEN_THINK_MODE`.
- Time and memory that grow with the size of a large project.
- CVEs in dependencies with no reachable path in cdxgen.

A report should include the input that triggers the issue or a script that builds it, the exact command or request, and the commit.

## How to exercise it

The checkout is built at `/src` and the package's commands are on `PATH`: `cdxgen`, `cdx-audit`, `cdx-convert`, `cdx-validate`, `cdx-sign`, `cdx-verify`, `cdxi`, `evinse`, `hbom`, `tracebom` and the mode aliases such as `obom`. For example, `cdxgen -t js -o /tmp/bom.json /src/test/data/package-json/legacy-licenses`. Image archives produced by `docker save` can be scanned with `cdxgen -t docker -o /tmp/bom.json /path/to/image.tar`.

The image has Node.js 26, pnpm, Python 3 and git. It has no JDK, Maven, Gradle, Go, .NET or Cargo, and there is no network. To see the commands cdxgen would run against a crafted project, put a stub with the tool's name first on `PATH` that logs its arguments, or run with `--dry-run`, which blocks command execution and writes and prints a table of the commands, paths and hosts cdxgen would have touched. `CDXGEN_DEBUG_MODE=debug` logs commands as they run. Registry lookups fail offline and cdxgen falls back to local data. To serve crafted registry responses, run a local HTTP server and point cdxgen at it with the override variables in `docs/ENV.md`, such as `NPM_URL`.

Secure mode is `CDXGEN_SECURE_MODE=true` plus the allowlist variables, and the Node.js permission model is set through `NODE_OPTIONS` as shown in `docs/PERMISSIONS.md`. The server starts with `cdxgen --server --server-host 127.0.0.1 --server-port 9090` and answers `curl 'http://127.0.0.1:9090/sbom?path=/src/test/data&type=js'`. The request options are described in `docs/SERVER.md` and `lib/server/openapi.yaml`.

The repositories under `/org` have no Go, Rust or Kotlin toolchain in this image. Use the helpers built from the last release instead: `/src/node_modules/@cdxgen/cdxgen-plugins-bin-linux-*/plugins/<name>/` and the `safer-exec-rt` engine that `@cdxgen/safer-exec` installs. They can be older than the source under `/org`, so check that the faulty code is in the version you ran, and say when a finding rests on reading the source only. Golem needs the `go` command and rusi needs `cargo`, so most of their analysis cannot run here. caxa is built and runs with `node /org/caxa/build/index.mjs`. The tests of `cdx-hbom` and `cdx-purl` run with `node --test` in their directories. The cdx-hbom test of the retry with sudo fails here because the image runs as root, and that is expected.

`pnpm test` runs every poku suite in under a minute. A single suite runs with `node lib/core/fs.poku.js`. Fixtures, many of them crafted edge cases, live under `test/`. Two suites need network access and fail here for that reason alone: `lib/ecosystems/ecosystems.poku.js` and `lib/inventory/licenseFetchJourney.repo.poku.js`. Any other failure is worth a look.

## Anything to leave alone

Findings in `lib/third-party/arborist/` that also exist in upstream npm arborist should go to npm. Warnings that `auditEnvironment` prints about the scanner's own environment (running as root, debug variables) are expected here.
