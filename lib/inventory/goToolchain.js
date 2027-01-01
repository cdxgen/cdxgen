// The one place a Go toolchain version becomes a component, for the source
// scan, the container scan, the OS scan and formulation alike. Go 1.27.4 and
// 1.26.11 (2026-11-10) fixed twelve CVEs, eleven of them in cmd/go and cgo,
// so a BOM has to name the toolchain that resolved a project's dependencies
// and the one an image carries (issue #4849).
//
// A toolchain version is read, never executed: from the output of `go version`
// or `go env GOVERSION`, and from the VERSION file every GOROOT carries next
// to bin/go. Version comparison in Go follows internal/gover, which since
// 1.21 keeps the language version apart from the first release of its cycle:
// 1.21 < 1.21rc1 < 1.21.0, with the kinds ordering "" < alpha < beta < rc.
// The version is therefore kept in the form Go itself reports ("1.21" stays
// "1.21"; it is not normalized to "1.21.0"), so the CPE and the purl name the
// release the vendor named.
//
// NVD's CPE for Go is cpe:2.3:a:golang:go. cdx-purl accepts no
// `pkg:golang/toolchain` and no `pkg:golang/stdlib`, so the toolchain's
// identity is `pkg:generic/go`, as PHP's and Ruby's runtimes are `pkg:generic`.

import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

import { readScanFileText } from "../core/boundedFile.js";
import { safeExistsSync } from "../core/fs.js";
import { applyPurl, tryBuildPurl } from "./purl.js";

// The body of a Go version after the `go` prefix: 1.27.4, 1.21, 1.28rc1,
// 1.19beta1, 1.9.2rc2. A development build carries a dash and a commit hash
// instead of a release number.
const VERSION_BODY_RE = /^\d+(?:\.\d+)*(?:(?:alpha|beta|rc)\d+)?$/;
// The longest a version token may be, enough for every Go grammar form.
const MAX_VERSION_TOKEN_LENGTH = 32;

/**
 * The most Go-named files one scan opens in search of a toolchain version.
 *
 * @type {number}
 */
export const MAX_GO_PROBES = 64;

// The VERSION file of a GOROOT holds one line, `go1.27.1`. Reading a bounded
// first line is enough; the rest of the file is never looked at.
export const GO_VERSION_FILE_MAX_BYTES = 64;
export const GO_VERSION_FILE_NAME = "VERSION";
// The build of a GOROOT writes its version here as well. Some distributions
// leave the VERSION file out.
const GO_BOOTSTRAP_FILE = "src/internal/buildcfg/zbootstrap.go";
const GO_BOOTSTRAP_FILE_MAX_BYTES = 4096;

/**
 * Parse the version from the output of `go version`, `go env GOVERSION`, or
 * the first line of a GOROOT's VERSION file.
 *
 * Accepted forms:
 * - `go version go1.27.4 darwin/arm64` -> `1.27.4`
 * - `go version go1.26.10 X:boringcrypto darwin/arm64` -> `1.26.10`
 * - `go1.28rc1`, `go1.19beta1` -> `1.28rc1`, `1.19beta1`
 * - `go1.21` -> `1.21`: since Go 1.21 a patchless version names the language
 *   version, which Go keeps apart from `1.21.0` (1.21 < 1.21rc1 < 1.21.0), so
 *   it is not rewritten. For a cycle before 1.21, Go itself reads a missing
 *   patch as `.0`, but the reported form is kept there too.
 * - `go1.21.3-mycorp` -> `1.21.3`: a dash after a release names a
 *   custom-built suffix, which Go's own version reader strips.
 * - `go version devel go1.28-9d1f2f0 <date> <arch>` -> undefined, and the
 *   same for a VERSION file holding a commit-named snapshot: a development
 *   build is no release, and its commit matches no advisory.
 *
 * @param {string} text command output or the first line of a VERSION file
 * @returns {string|undefined} the version without the `go` prefix, or
 *   undefined when the text names no released Go toolchain
 */
export function parseGoVersionOutput(text) {
  if (typeof text !== "string") {
    return undefined;
  }
  const line = text.split(/\r?\n/, 1)[0].trim();
  if (!line || line.length > MAX_VERSION_TOKEN_LENGTH * 4) {
    return undefined;
  }
  const tokens = line.split(/\s+/);
  // A source build reports itself as `devel go1.NN-hash ...`, and so does
  // `go env GOVERSION` on one; the banner puts the marker after
  // `go version`.
  if (tokens.includes("devel")) {
    return undefined;
  }
  for (const token of tokens) {
    if (!token.startsWith("go")) {
      continue;
    }
    const body = token.slice(2);
    // Only a digit after the prefix makes this a version, so plain words that
    // start with go are skipped.
    if (!body || body.length > MAX_VERSION_TOKEN_LENGTH || !/^\d/.test(body)) {
      continue;
    }
    const dash = body.indexOf("-");
    if (dash !== -1) {
      const release = body.slice(0, dash);
      // A dash after a release names the suffix of a rebuild, which Go's own
      // version reader strips. A dash after a patchless version names the
      // commit of a development snapshot, which is no release.
      if (release.split(".").length < 3) {
        continue;
      }
      if (!VERSION_BODY_RE.test(release)) {
        continue;
      }
      return release;
    }
    if (!VERSION_BODY_RE.test(body)) {
      continue;
    }
    return body;
  }
  return undefined;
}

// The file the go command reads in a workspace: it lists the modules of the
// workspace, and its go and toolchain lines decide for all of them.
export const GO_WORK_FILE_NAME = "go.work";
// A go.work lists the modules of a workspace and a few directives. 64 KiB is
// far more than any real one needs.
export const GO_WORK_FILE_MAX_BYTES = 64 * 1024;

/**
 * The released version a `toolchain` directive names. The value is spelled
 * with the `go` prefix, as `go env GOVERSION` spells a toolchain, so the same
 * release reader answers: `go1.22.1` becomes `1.22.1`, `go1.28rc1` becomes
 * `1.28rc1`, and the suffix of a rebuilt toolchain is stripped, so
 * `go1.21.3-mycorp` becomes `1.21.3`.
 *
 * @param {string|undefined} toolchainDirective value of the `toolchain` line
 *   as written, `default` included
 * @returns {string|undefined} the version without the `go` prefix, or
 *   undefined for `default` and for anything that names no released version
 */
export function goToolchainDirectiveVersion(toolchainDirective) {
  return parseGoVersionOutput(toolchainDirective);
}

/**
 * The toolchain a `go` directive stands for. The `go` line names the language
 * version a module requires, and Go reads it as a toolchain: since Go 1.21 a
 * two-part `go 1.N` resolves to the toolchain `go1.N.0`, while before 1.21
 * the release itself is named `1.N`, so `go 1.20` stands for `go1.20`. An
 * explicit patch names the release as it is, and a pre-release names the
 * toolchain released under that spelling (`go1.22rc1`).
 *
 * @param {string|undefined} goDirective value of the `go` line as written
 * @returns {string|undefined} the toolchain version without the `go` prefix,
 *   or undefined for `default` and for anything that names no version
 */
export function goDirectiveToolchainVersion(goDirective) {
  if (typeof goDirective !== "string" || !goDirective) {
    return undefined;
  }
  // The release reader skips `default` and every spelling that names no
  // release, so a prefixed read answers the same question.
  const version = parseGoVersionOutput(`go${goDirective}`);
  if (!version) {
    return undefined;
  }
  const parts = version.split(".");
  if (parts.length < 2) {
    // A bare major version is no `go` line Go accepts.
    return undefined;
  }
  if (parts.length === 2 && /^\d+$/.test(parts[1])) {
    const minor = Number(parts[1]);
    return minor >= 21 ? `${parts[0]}.${parts[1]}.0` : version;
  }
  return version;
}

/**
 * The toolchain a module's directives declare, for versioning the source
 * BOM's standard library. The `toolchain` line is a suggestion Go resolves
 * first, so it wins over the `go` line, which is only a minimum.
 *
 * @param {{go: (string|undefined), toolchain: (string|undefined)}|undefined}
 *   directives the shape parseGoModDirectives returns
 * @returns {{version: string, source: string}|undefined} the declared
 *   version without the `go` prefix and where it came from,
 *   `toolchain-directive` or `go-directive`, or undefined when neither line
 *   names a version
 */
export function declaredGoToolchain(directives) {
  const toolchainVersion = goToolchainDirectiveVersion(directives?.toolchain);
  if (toolchainVersion) {
    return { version: toolchainVersion, source: "toolchain-directive" };
  }
  const goVersion = goDirectiveToolchainVersion(directives?.go);
  if (goVersion) {
    return { version: goVersion, source: "go-directive" };
  }
  return undefined;
}

/**
 * Find the go.work file that applies to a module: the first one in the
 * module's directory and then in each parent directory, up to and including
 * the directory the scan started from. The go command keeps this search up to
 * the root of the file system, but a scan must not read outside the directory
 * it scans, so the search stops there; that is also where it stops when the
 * scan directory is neither the module directory nor one of its ancestors.
 *
 * @param {string} moduleDir directory of the module's go.mod
 * @param {string|undefined} scanDir directory the scan started from
 * @returns {string|undefined} absolute path of the go.work file, or undefined
 *   when there is none within the scanned tree
 */
export function findGoWorkFile(moduleDir, scanDir) {
  if (typeof moduleDir !== "string" || !moduleDir) {
    return undefined;
  }
  let dir = resolve(moduleDir);
  let stop;
  if (typeof scanDir === "string" && scanDir) {
    stop = resolve(scanDir);
    // Continue climbing only while the stop is the module directory itself or
    // one of its ancestors. relative answers "" for the former, and a path
    // that climbs out for a directory outside it: ".." itself, a segment
    // that continues past the separator after "..", or an absolute path when
    // the two sit on different drives (Windows). A child whose name begins
    // with two dots, such as <scan>/..tools/m, is inside the tree.
    const rel = relative(stop, dir);
    if (
      rel !== "" &&
      (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel))
    ) {
      stop = undefined;
    }
  }
  for (;;) {
    const candidate = join(dir, GO_WORK_FILE_NAME);
    if (safeExistsSync(candidate)) {
      return candidate;
    }
    const parent = dirname(dir);
    if (!stop || dir === stop || parent === dir) {
      return undefined;
    }
    dir = parent;
  }
}

/**
 * The CPE that lets a downstream scanner match a Go toolchain version. NVD
 * names the product golang:go and keeps a pre-release in the update field,
 * as in cpe:2.3:a:golang:go:1.28:rc1:*:*:*:*:*:*.
 *
 * @param {string} version Go version without the `go` prefix
 * @returns {string} CPE 2.3 string
 */
export function goCpe(version) {
  const match = /^(\d+(?:\.\d+)*)(alpha|beta|rc)(\d+)$/.exec(version || "");
  if (!match) {
    return `cpe:2.3:a:golang:go:${version}:*:*:*:*:*:*:*`;
  }
  return `cpe:2.3:a:golang:go:${match[1]}:${match[2]}${match[3]}:*:*:*:*:*:*`;
}

/**
 * A Go toolchain is one `platform` component per distinct version, like the
 * PHP and Ruby runtime components. Its identity is `pkg:generic/go`: cdx-purl
 * refuses `pkg:golang/toolchain`, and no package manager owns a toolchain
 * whose VERSION file was read from a GOROOT.
 *
 * @param {string} version Go version without the `go` prefix
 * @returns {Object} component with `purl` and `bom-ref`
 */
export function createGoToolchainComponent(version) {
  return applyPurl(
    {
      type: "platform",
      name: "go",
      version,
      cpe: goCpe(version),
      licenses: [{ license: { id: "BSD-3-Clause" } }],
    },
    tryBuildPurl({ type: "generic", name: "go", version }),
  );
}

/**
 * The bom-ref of the toolchain component for a version.
 *
 * @param {string} version Go version without the `go` prefix
 * @returns {string} bom-ref, which is the toolchain's purl
 */
export function goToolchainRef(version) {
  return createGoToolchainComponent(version)["bom-ref"];
}

// The Go standard library has no module path, so `pkg:golang/stdlib@v<x>` is
// not a purl cdx-purl will build (the same reason trivy's stdlib purl is
// dropped further up). The bom-ref below is the decoded form of that string,
// exactly the ref trivy-produced stdlib components already carry, so both
// paths land on one component. Trivy reports the stdlib version without the
// `go` prefix (`v1.27.2`) while buildinfo keeps it (`go1.27.2`).
function goStdlibRef(goVersion) {
  // "go1.26.10 X:boringcrypto" names the toolchain go1.26.10.
  return `pkg:golang/stdlib@v${goVersion.split(/\s/)[0].replace(/^go/, "")}`;
}

/**
 * The Go standard library component for a toolchain version: one `library`
 * component, statically linked into every Go binary built with it. Source
 * scans and container scans build it through this function, so a stdlib of
 * one version is one component whichever scan found it.
 *
 * @param {string} goVersion the toolchain version as Go spells it, with the
 *   `go` prefix (`go1.27.2`)
 * @returns {Object} component with the shared bom-ref, the `v`-prefixed
 *   version trivy reports and, for a released version, the Go CPE
 */
export function goStdlibComponent(goVersion) {
  const stdlibRef = goStdlibRef(goVersion);
  const version = stdlibRef.slice("pkg:golang/stdlib@".length);
  const component = {
    "bom-ref": stdlibRef,
    name: "stdlib",
    type: "library",
    version,
    group: "",
    licenses: [{ license: { id: "BSD-3-Clause" } }],
  };
  // NVD files standard library vulnerabilities under the Go product, so the
  // CPE of the toolchain release lets a scanner match them without a purl.
  const release = parseGoVersionOutput(`go${version.slice(1)}`);
  if (release) {
    component.cpe = goCpe(release);
  }
  return component;
}

/**
 * The name the `go` executable of a GOROOT carries.
 *
 * @param {string} [platform] `win32` names `go.exe`, everything else `go`
 * @returns {string}
 */
export function goBinaryName(platform) {
  return platform === "win32" ? "go.exe" : "go";
}

/**
 * Whether a file name is one a Go toolchain installs its launcher under:
 * `go`, `go.exe`, and the `go1.x.y` downloads `golang.org/dl` places beside
 * it in the sdk tree.
 *
 * @param {string} fileName basename or path of the candidate
 * @returns {string|undefined} `go` for the launcher, `sdk-go` for a
 *   version-named download, or undefined
 */
export function classifyGoBinary(fileName) {
  if (typeof fileName !== "string" || !fileName) {
    return undefined;
  }
  const name = fileName.split(/[\\/]/).pop();
  if (name === "go" || name === "go.exe") {
    return "go";
  }
  return /^go1\.\d+(\.\d+)?(\.exe)?$/.test(name) ? "sdk-go" : undefined;
}

/**
 * Read the toolchain version a GOROOT reports about itself, from the first
 * line of its VERSION file, or from the file its build generated when there is
 * none. The file is read through the bounded file
 * helpers, so only a regular file inside the scan root is opened, the read
 * is capped, and nothing in the tree is executed.
 *
 * @param {string} goRoot absolute path of the GOROOT
 * @param {string|undefined} rootDir directory the GOROOT must live in: an
 *   extracted rootfs or the real root of a host probe
 * @param {(a: string, b: number, c: string) => (string|undefined)} [readText]
 *   bounded text reader, `readScanFileText` unless a test brings one
 * @returns {{version: string, source: string}|undefined} source is
 *   `version-file`
 */
export function readGoToolchainVersion(goRoot, rootDir, readText) {
  if (typeof goRoot !== "string" || !goRoot) {
    return undefined;
  }
  const reader = readText || readScanFileText;
  // Trailing separators are trimmed with a loop: a /[\\/]+$/ regex backtracks
  // quadratically on a path from an image config that holds many slashes.
  let end = goRoot.length;
  while (end > 0 && (goRoot[end - 1] === "/" || goRoot[end - 1] === "\\")) {
    end--;
  }
  const root = goRoot.slice(0, end);
  const text = reader(
    `${root}/${GO_VERSION_FILE_NAME}`,
    GO_VERSION_FILE_MAX_BYTES,
    rootDir,
  );
  const version = parseGoVersionOutput(
    text ||
      /^const version = `([^`]+)`/m.exec(
        reader(
          `${root}/${GO_BOOTSTRAP_FILE}`,
          GO_BOOTSTRAP_FILE_MAX_BYTES,
          rootDir,
        ) || "",
      )?.[1],
  );
  return version ? { version, source: "version-file" } : undefined;
}

/**
 * The GOROOT whose source tree holds a go.mod file.
 *
 * @param {string} goModFile path of the go.mod
 * @param {string} scanDir directory the scan started from, where the search ends
 * @returns {string|undefined} directory of the GOROOT, or undefined when the
 *   module is not part of a Go toolchain
 */
export function findGoRoot(goModFile, scanDir) {
  const top = resolve(scanDir);
  let dir = dirname(resolve(goModFile));
  while (!safeExistsSync(join(dir, "src", "cmd", "go.mod"))) {
    const parent = dirname(dir);
    if (dir === top || parent === dir) {
      return undefined;
    }
    dir = parent;
  }
  return dir;
}

/**
 * The properties a Go launcher file component carries once its GOROOT's
 * VERSION file was read. They belong on `file` components only: a toolchain a
 * package manager installed is identified by its package, and distros backport
 * fixes under the old upstream version.
 *
 * @param {{version: string, source: string}} build result of
 *   readGoToolchainVersion
 * @returns {{name: string, value: string}[]} properties to append
 */
export function goToolchainProperties(build) {
  return [
    { name: "cdx:go:toolchainVersion", value: build.version },
    { name: "cdx:go:toolchainVersionSource", value: build.source },
  ];
}

/**
 * Start collecting the Go toolchain components and edges of one scan.
 *
 * @returns {{runtimeComponents: Object[], dependencies: Object[], runtimeRefs: Set<string>}}
 */
export function createGoToolchainInventory() {
  return { runtimeComponents: [], dependencies: [], runtimeRefs: new Set() };
}

/**
 * Tag a Go launcher file component with its toolchain facts and link it to
 * the toolchain component of its version, creating that component on first
 * use. Mutates the component in place, as the PHP and Ruby collectors do.
 *
 * @param {{runtimeComponents: Object[], dependencies: Object[], runtimeRefs: Set<string>}} inventory
 *   accumulator from createGoToolchainInventory
 * @param {Object} component file component, with a `properties` array
 * @param {{version: string, source: string}} build result of
 *   readGoToolchainVersion
 */
export function attachGoToolchain(inventory, component, build) {
  component.properties.push(...goToolchainProperties(build));
  const toolchain = createGoToolchainComponent(build.version);
  const toolchainRef = toolchain["bom-ref"];
  if (!inventory.runtimeRefs.has(toolchainRef)) {
    inventory.runtimeRefs.add(toolchainRef);
    inventory.runtimeComponents.push(toolchain);
    inventory.dependencies.push({ ref: toolchainRef, dependsOn: [] });
  }
  if (component["bom-ref"]) {
    inventory.dependencies.push({
      ref: component["bom-ref"],
      dependsOn: [toolchainRef],
    });
  }
}
