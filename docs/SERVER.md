# Server Usage

## Overview

```mermaid
sequenceDiagram
    actor User
    User->>+cdxgen server: Invoke /sbom
    cdxgen server-->>-User: SBOM Response
```

## Running as a server

Invoke cdxgen with `--server` argument to run it in server mode. By default, it listens to port `9090`, which can be customized with the arguments `--server-host` and `--server-port`.

```shell
cdxgen --server
```

Or use the container image.

```bash
docker run --rm --security-opt no-new-privileges --cap-drop ALL -v /tmp:/tmp -p 9090:9090 -v $(pwd):/app:rw -t ghcr.io/cdxgen/cdxgen -r /app --server --server-host 0.0.0.0
```

Use curl or your favorite tool to pass arguments to the `/sbom` route.

## API Specification

View the latest [cdxgen server API specification](https://github.com/cdxgen/cdxgen/blob/master/lib/server/openapi.yaml) online via [Swagger Editor](https://editor.swagger.io/?url=https://raw.githubusercontent.com/CycloneDX/cdxgen/master/lib/server/openapi.yaml).

## Server arguments

Arguments can be passed either via the query string or as a JSON body. The following arguments are supported.

| Argument             | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| path                 | Absolute local path to scan.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| url                  | Remote source to scan. Supports Git URLs (`https://...git`, `ssh://...`, `git@...`) and package URLs (`pkg:npm/...`, `pkg:pypi/...`, `pkg:gem/...`, `pkg:cargo/...`, `pkg:pub/...`, `pkg:github/...`, `pkg:bitbucket/...`, `pkg:maven/...`, `pkg:composer/...`, `pkg:golang/...`, `pkg:generic/...` with `vcs_url` or `download_url`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| type                 | Project type. Supports passing multiple types separated by `,`. For example, "dotnet java"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| multiProject         | [boolean]                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| requiredOnly         | Include only the packages with required scope on the SBOM. [boolean]                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| noBabel              | Do not use babel to perform usage analysis for JavaScript/TypeScript projects. [boolean]                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| bundledComponents    | List the Go modules, NuGet packages, crates and Java archives that installed npm packages carry in compiled programs and archives. The programs are read only with -t binary, by blint. Defaults to the value of `deep`, when the request or the server start-up states one. [boolean] |
| installDeps          | Install dependencies automatically for some projects. Defaults to true but disabled for containers and oci scans. [boolean] [default: true]                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| purlSource           | How a purl in `url` is scanned: `artifact` (default) downloads, verifies and extracts the release the registry publishes for its version, `repo` clones the repository the registry points at. Any other value is refused with a 400 answer. [default: artifact]                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| projectId            | The UUID of the project. You must provide the UUID or the projectName and projectVersion (or all three).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| projectName          | Dependency Track project name. Default use the directory name.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| projectGroup         | Dependency Track project group.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| projectVersion       | Dependency Track project version [default: ""]                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| parentUUID           | UUID of the parent project. You must provide the UUID or both parentProjectName and parentProjectVersion.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| parentProjectName    | Name of the parent project.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| parentProjectVersion | Version of the parent project.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| serverUrl            | URL to the Dependency Track API server.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| apiKey               | API key for the Dependency Track API server.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| specVersion          | CycloneDX Specification version to use. [default: 1.5]                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| format               | Export format. Supports `cyclonedx` and `spdx` (also accepts comma-separated/repeated values; server returns SPDX when `spdx` is requested).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| filter               | Filter components containing this word in purl. Multiple values allowed. [array]                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| only                 | Include components only containing this word in purl. Useful to generate BOM with first party components alone. Multiple values allowed.[array]                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| autoCompositions     | Automatically set compositions when the BOM was filtered. [boolean] [default: true]                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| gitBranch            | Git branch used when cloning the repository. If not specified will use the default branch assigned to the repository.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| lifecycle            | Product lifecycle for the generated BOM. Choices are pre-build, build, post-build.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| deep                 | Perform deep searches for components. Useful while scanning C/C++ apps, live OS and oci images. [boolean] [default: false]                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| profile              | BOM profile to use for generation. Default generic. Choices are appsec, research.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| exclude              | Additional global pattern(s) to ignore. [array]                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| includeCrypto        | Include crypto libraries as components. Useful for generating CBOM. A request with `includeCrypto`, or with `profile` set to `research`, also runs the evidence (atom) phase the CLI runs after generation, so the response carries the occurrences, call stacks and cryptographic assets the CLI produces. The phase works on a single scanned path and needs a spec version of 1.5 or above, otherwise the inventory-only BOM is returned. It writes the enriched BOM, the atom file and the slice files to a temporary directory of its own under the temp root, together with a temporary copy of the input BOM, and removes all of them when the request ends, whether it succeeded or not. The `--*-slices-file` options of the server do not apply to it. With formulation on, the crypto packages, certificates and keys of the server host are inventoried only when the server was started with `--include-crypto`. [boolean] [default: false] |
| standard             | The list of standards which may consist of regulations, industry or organizational-specific standards, maturity models, best practices, or any other requirements which can be evaluated against or attested to. Choices are asvs-4.0.3, bsimm-v13, masvs-2.0.0, nist_ssdf-1.1,pcissc-secure-slc-1.1, scvs-1.0.0, ssaf-DRAFT-2023-11.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |

> **Note:** The `--*-slices-file` options the server was started with, including their defaults, do not apply to requests. Every scan writes its atom and dosai slices to a temporary directory of its own, so no request starts from the slices of another.

A scan that cannot be carried out, such as a corrupt image archive, or that produces no SBOM answers `422` with `{"error": "Unable to generate SBOM", "details": "<reason>"}`. Before, the answer was `200` with an empty body. A path that does not exist still answers `404`. A project type that finds nothing in an existing directory answers `200` with an empty SBOM.

Every error body has the same two fields, `error` and `details`, and `details` is one text (it was a list of texts for a failed Dependency-Track submission). A request that names a Dependency-Track server (`serverUrl` and `apiKey`) is checked before the scan: arguments that cannot be submitted, such as `parentProjectName` without `parentProjectVersion`, answer `400` with `{"error": "Invalid Dependency-Track Submission Arguments", "details": "<what to provide>"}`. After the scan, an upload that fails answers `500` with `{"error": "Unable to submit the SBOM to the Dependency-Track server", "details": "<text>"}` and no BOM, where it used to answer `200` with the BOM and ignore the failure unless Dependency-Track had sent an error list. A refused connection, a timeout, an answer that is not a success (4xx, 5xx and redirects, which are not followed) and an unreadable answer all give the same `details`, `The Dependency-Track submission failed.`, so the text does not tell what is listening at the address; the reason, without the address or the key, is written to the server log. When Dependency-Track itself sends an error list, `details` holds its entries joined by `; `. A `200` answer with a body that is not JSON gives `The Dependency-Track server answered 200 with a body that is not JSON, so the upload may have been accepted.`, because a retry could upload twice.

## Ways to use server mode

### Scanning a local path

```shell
curl "http://127.0.0.1:9090/sbom?path=/Volumes/Work/sandbox/vulnerable-aws-koa-app&multiProject=true&type=js"
```

### Requesting SPDX output

```shell
curl "http://127.0.0.1:9090/sbom?path=/Volumes/Work/sandbox/vulnerable-aws-koa-app&multiProject=true&type=js&format=spdx"
```

### Scanning a git repo

```shell
curl "http://127.0.0.1:9090/sbom?url=https://github.com/HooliCorp/vulnerable-aws-koa-app.git&multiProject=true&type=js"
```

### Scanning from a purl

```shell
curl "http://127.0.0.1:9090/sbom?url=pkg:npm/lodash@4.17.21&type=js&multiProject=true"
```

> **Warning:** For purl requests, cdxgen resolves the artifact or the repository URL from registry metadata. Registry metadata may be inaccurate or malicious.

If you need to pass credentials to authenticate, prefer short-lived tokens sourced from environment variables so they do not end up committed to docs snippets or copied directly into shell history.

```shell
export GITHUB_TOKEN="<short-lived-token>"
curl "http://127.0.0.1:9090/sbom?url=https://${GITHUB_TOKEN}@github.com/some/repo.git&multiProject=true&type=js"
```

> **Security note:** URL-based credentials can still leak through process lists, logs, proxies, and shell history. Restrict server access, prefer short-lived credentials, and avoid exposing the cdxgen server directly to untrusted networks.

A password in the URL (`user:token@`) is used for that request only. For such a URL git runs without the credential helpers of the server account, so a helper like `store` or `cache` does not save the token and offer it to later requests for the same host. A URL without a password still gets what the helpers of the server account have saved.

You can POST the arguments.

```bash
curl -H "Content-Type: application/json" http://localhost:9090/sbom -XPOST -d $'{"url": "https://github.com/HooliCorp/vulnerable-aws-koa-app.git", "type": "nodejs", "multiProject": "true"}'
```

Using requests.post in Python:

```python
import requests
data = {
    "url": f"https://user:{github_api_key}@github.com/{organization}/{repository}.git",
    "serverUrl": dependencytrack_api_url,
    "apiKey": dependencytrack_api_key,
    "projectId": project_uuid,
    "projectName": project_name,
    "projectVersion": project_version,
    "parentUUID": parent_uuid
}
response = requests.post(url=cdxgen_server_url, json=data)
```

## Security and Hardening

When running `cdxgen` in server mode, especially if exposed to a network, it is highly recommended to configure the following environment variables to harden the server against Server-Side Request Forgery (SSRF) and Remote Code Execution (RCE) attacks.

### 1. Restricting Git Protocols

By default, `cdxgen` safely restricts Git clones to standard secure protocols (`https`, `git`, and `ssh`) and strictly blocks dangerous transport helpers like `ext::` or `fd::` at the application and OS level to prevent command execution.

You can further restrict allowed Git protocols using `CDXGEN_GIT_ALLOW_PROTOCOL` (preferred) or `CDXGEN_SERVER_GIT_ALLOW_PROTOCOL` (server-mode alias).

```shell
# Only allow HTTPS and SSH clones
export CDXGEN_GIT_ALLOW_PROTOCOL="https:ssh"
cdxgen --server
```

_(Note: SCP-style SSH URLs like `git@github.com:repo.git` are fully supported, automatically normalized, and validated securely)._

cdxgen checks a Git URL against the host that git itself will connect to, not only the host that the JavaScript URL parser reports. URLs that the two read differently are rejected with `400 Invalid URL Format`. This covers backslashes (`https://allowed.com\@other.com/repo`), whitespace and control characters, a `?` or `#` before the first slash (`ssh://allowed.com#@other.com/repo`), more than one `@` in the authority, percent-encoded or numeric hosts, `git@host/path` forms that git treats as local paths, and ssh or git remotes with `@[` in the path (`ssh://allowed.com/x@[other.com]/repo`), which git reads as the host.

### 2. Restricting Allowed Hosts

To prevent SSRF and ensure the server only clones repositories from trusted sources, configure an allowlist of hostnames using `CDXGEN_GIT_ALLOWED_HOSTS` (preferred) or `CDXGEN_SERVER_ALLOWED_HOSTS` (server-mode alias).

While an allowlist is set, git does not follow HTTP redirects, so an allowed host cannot send a clone to a host the list does not name. A repository that has been renamed or moved, which GitHub and GitLab serve through a redirect, has to be requested by its current URL.

```shell
export CDXGEN_GIT_ALLOWED_HOSTS="github.com,gitlab.com"
cdxgen --server
curl "http://127.0.0.1:9090/sbom?url=https://github.com/HooliCorp/vulnerable-aws-koa-app.git&multiProject=true&type=js"
```

### 3. Restricting Allowed Local Paths

If the server processes local paths instead of Git URLs, you must restrict which directories it can access using `CDXGEN_ALLOWED_PATHS` (preferred) or `CDXGEN_SERVER_ALLOWED_PATHS` (server-mode alias).

```shell
export CDXGEN_ALLOWED_PATHS="/mnt/work,/mnt/work2"
cdxgen --server
curl "http://127.0.0.1:9090/sbom?path=/mnt/work/vulnerable-aws-koa-app&multiProject=true&type=js"
```

A .NET scan looks for `Directory.Packages.props` in the directories above the scanned one, the way MSBuild does. With allowed paths set, that search ends at the first directory they do not cover, so list the repository root when the versions of a scanned subdirectory come from a props file kept there. A file these import by another name is read outside the scanned directory only when it belongs to the same git repository (a home directory does not count as one) or sits beside or below the importing file, and the allowed paths cover it.

### 4. Request options cannot widen the operator's settings

Some options make a scan install packages or run the scanned project's own build, which executes code from the scanned repository. For example, `deep=true` makes Rust scans run `cargo check`, which runs the project's `build.rs`. When the server runs in secure mode, or was started with `--no-install-deps`, a request can turn `installDeps` and `deep` off but cannot turn them on. Only a literal `false` from the request changes them. Profiles that imply `deep`, such as `appsec` and `research`, are limited the same way. Start the server with `--deep` or `--install-deps` if every request should be allowed to use them.

The server also refuses the following requests, whatever mode it runs in:

- Project types that inventory the server host rather than the scan path, such as `os`, `hbom`, `vscode-extension`, `chrome-extension`, `agentic`, and the Maven, Gradle, sbt, Cargo and Helm cache types. Start the server with `-t <type>` to allow one of them.
- For the same reason, a C/C++ scan does not map the headers it finds to the development packages installed on the server host (through osquery, `dpkg` or `rpm`) or to the server user's Conan cache unless the server was started with a C/C++ type such as `-t c`. The rest of the C/C++ scan is unaffected.
- A comma-separated `path`. It names several directories, and each one has to pass `CDXGEN_SERVER_ALLOWED_PATHS` (real path included) and exist, otherwise the request is refused with 403 or 404.
- A `type` or `excludeType` list of more than 1024 entries. Both lists are read for every ecosystem of every scanned path, so a long one multiplies the work of a scan. `excludeType` is split at commas as `type` is.
- `exclude` patterns that use braces, are longer than 512 characters, or number more than 128. A pattern with commas counts once for each comma separated entry, because the evidence filters read it as a list. Every pattern is matched against every file the scan walks, and brace expansion multiplies them, so either can keep the server busy for minutes. A pattern with `..` segments after `**` counts as the most patterns glob can split it into, a number that doubles with every further `**` or `..`, so a pattern that repeats `**/../a/` a few times is refused as well.
- A `filter` or `only` list of more than 128 terms. Every term is searched for in every component of the BOM.
- A `serverUrl` on another origin than the one the server was started with, when the request reuses the operator's API key. In secure mode such a `serverUrl` also needs `CDXGEN_ALLOWED_HOSTS`, which every redirect hop is checked against as well.
- A `path`, or a `file://` git `url` when `file` is in `CDXGEN_GIT_ALLOW_PROTOCOL`, whose real location, after following symlinks, is outside `CDXGEN_ALLOWED_PATHS`. For a `file://` URL this covers every location git opens for it (`<path>/.git`, `<path>`, `<path>.git/.git` and `<path>.git`) and the target of a `.git` file, and a URL that holds `?` or `#` is refused, because git reads both as part of the path. git also follows links kept inside a repository's own git directory, such as alternates, so allowing `file` means trusting what the allowed directories hold.
- A `path` longer than 4096 characters, which is answered with `400 Path Too Long` before any allowlist check. A `path` that passes the allowlist but does not exist is answered with `404 Path Not Found` instead of an empty BOM.
- A Dependency-Track upload (`serverUrl` with `apiKey`) at `specVersion` 2.0. Dependency-Track does not ingest the CycloneDX 2.0 draft, so the server answers `400` with the error `Unsupported Spec Version For Dependency-Track` before scanning. The CLI refuses `--server-url` with `--api-key` at `--spec-version 2.0` the same way, before generating. Use `specVersion` 1.7 for uploads.

`failOnError` never applies to server requests, so a failing scan returns an error to its client instead of stopping the server. A git clone that fails answers `500` with an `Unable to clone repository` error instead of an empty BOM. The BOM is serialized before the status line is sent, so a BOM that cannot be serialized (for example one larger than the JavaScript engine's maximum string length) answers `500` with an `Unable to serialize SBOM` error instead of leaving the request open. Repositories are cloned with `core.symlinks=false`, so a link in a cloned repository is checked out as a plain file and cannot point the scan at files on the server.

### 5. Internal package names

Start the server with `--internal-package-prefix` and `--internal-registry`, or the `CDXGEN_INTERNAL_*` variables, to keep your package names in. A request can add patterns with `internalPackagePrefix` and raise the level with `internalPackagePolicy`, and nothing else. Under `strict`, an incomplete scan answers `422` with the BOM in the `bom` field. See [Internal package names](INTERNAL_PACKAGES.md#server-mode).

### 6. Limiting what a container can do

Unless installs are off, a scan can run the build tools of the scanned project, so code from a repository named in a request runs as the user of the container. Start the container with `--security-opt no-new-privileges` and `--cap-drop ALL` to keep that code from becoming root through a setuid program, which is how flaws such as CVE-2026-136270 in glibc are used. The provided `docker-compose.yml` sets both.

```shell
docker run --rm --security-opt no-new-privileges --cap-drop ALL \
  -p 127.0.0.1:9090:9090 -v $(pwd):/app:ro \
  -t ghcr.io/cdxgen/cdxgen --server --server-host 0.0.0.0 --no-install-deps
```

`--no-install-deps` keeps requests from running the build tools of the scanned project, but a project without a lockfile, such as most Gradle builds, may then list no dependencies. The server has no authentication, so publish its port only on an address that trusted clients can reach. The images also ship without `sudo` and without setuid or setgid files. An image that runs as root, such as `cdxgen-deno` or `cdxgen-bun`, loses the right to read or write files of other users when all capabilities are dropped, so add `--user` with the owner of the mounted directory.

## Health endpoint

Use the /health endpoint to check if the SBOM server is up and running.

```shell
curl "http://127.0.0.1:9090/health"
```

## Docker compose

Use the provided docker-compose file to quickly launch a cdxgen server instance.

```shell
git clone https://github.com/cdxgen/cdxgen.git
docker compose up
```
