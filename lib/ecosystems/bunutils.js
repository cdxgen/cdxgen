import { createHash } from "node:crypto";
import { closeSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import process from "node:process";
import { gunzipSync } from "node:zlib";

import { build } from "@cdxgen/cdx-purl";
import { entries as tarEntries } from "tar";

import { DEBUG_MODE, isDryRun, isSecureMode } from "../core/activity.js";
import {
  openRegularFile,
  readRegularTextFile,
  realPathWithin,
} from "../core/boundedFile.js";
import { shouldFetchPackageMetadata } from "../core/env.js";
import {
  getAllFiles,
  getTmpDir,
  safeCopyFileSync,
  safeExistsSync,
  safeMkdirSync,
  safeMkdtempSync,
  safeRmSync,
  safeSpawnSync,
} from "../core/fs.js";
import {
  findOnPath,
  untrustedDirectoryBunOptions,
} from "../core/invocation.js";
import { isPathInsideProject } from "../core/lockPaths.js";
import { isWin } from "../core/paths.js";
import { isDependencyInstallAllowed } from "../core/projectTooling.js";
import { sanitizeBomUrl } from "../core/propertySanitizer.js";
import { getNpmMetadata } from "./ecosystems.js";
import {
  buildNpmGitDistributionIntakeRefs,
  buildNpmGitPurlQualifiers,
  buildNpmRegistryTarballUrl,
  classifyNpmManifestSource,
  loadNpmrcConfig,
  normalizeNpmRegistryUrl,
  setNpmDevelopmentProperty,
  setNpmOptionalProperty,
  setNpmPeerProperty,
} from "./npmutils.js";

const DEFAULT_NPM_REGISTRY = "https://registry.npmjs.org/";

// The newest `lockfileVersion` of bun.lock this parser knows (bun 1.4 and 1.5).
const MAX_BUN_LOCKFILE_VERSION = 3;

// Caps on the project files read or copied while parsing a bun lockfile.
const MAX_PROJECT_TEXT_BYTES = 5 * 1024 * 1024;
// Caps on a local package tarball, packed and unpacked.
const MAX_TARBALL_BYTES = 32 * 1024 * 1024;
const MAX_UNPACKED_TARBALL_BYTES = 128 * 1024 * 1024;
const MAX_BINARY_LOCKFILE_BYTES = 100 * 1024 * 1024;
const MAX_WORKSPACE_MANIFESTS = 5000;
const BUN_CONVERSION_TIMEOUT_MS = 120_000;
// Nothing listens on port 1, so a bun older than `--offline` cannot download
// anything either.
const UNREACHABLE_PROXY = "http://127.0.0.1:1";

// The dependency groups bun writes for a package or workspace, with the kind
// of edge each one declares.
const DEPENDENCY_GROUP_KINDS = [
  ["dependencies", "dependency"],
  ["optionalDependencies", "optional"],
  ["peerDependencies", "peer"],
  ["devDependencies", "dev"],
];

/**
 * Split a bun.lock package descriptor (eg `@babel/parser@7.29.7`,
 * `left-pad@1.3.0` or `foo@git+https://github.com/foo/bar#abcdef`) into its
 * group, name and version/specifier components.
 *
 * @param {string} descriptor The `name@specifier` descriptor string.
 * @returns {{group: string, name: string, version: string}} Parsed pieces. The
 *   version is returned verbatim, so non-registry specifiers (git/tarball URLs)
 *   are preserved for the caller to handle.
 */
export function parseBunDescriptor(descriptor) {
  // The name may itself start with `@` (scoped package), so look for the `@`
  // that separates name from specifier, i.e. the first one not at index 0.
  const atIndex = descriptor.indexOf("@", 1);
  let fullName = descriptor;
  let version = "";
  if (atIndex > 0) {
    fullName = descriptor.substring(0, atIndex);
    version = descriptor.substring(atIndex + 1);
  }
  let group = "";
  let name = fullName;
  if (fullName.startsWith("@")) {
    const slashIndex = fullName.indexOf("/");
    if (slashIndex > 0) {
      group = fullName.substring(0, slashIndex);
      name = fullName.substring(slashIndex + 1);
    }
  }
  return { group, name, version };
}

/**
 * Split a bun.lock package key into its package-name segments. A key is the
 * dependency path bun nested the package under (eg `@isaacs/cliui/wrap-ansi`),
 * where every segment is a package name, so scoped names (`@scope/name`)
 * count as a single segment despite containing `/`.
 *
 * @param {string} key The lockfile package key.
 * @returns {string[]} The package names composing the key.
 */
function keySegments(key) {
  const parts = key.split("/");
  const segments = [];
  for (let i = 0; i < parts.length; i++) {
    if (parts[i].startsWith("@") && i + 1 < parts.length) {
      segments.push(`${parts[i]}/${parts[i + 1]}`);
      i++;
    } else {
      segments.push(parts[i]);
    }
  }
  return segments;
}

/**
 * Determine whether a bun version specifier points at a non-registry source
 * (git, tarball URL, workspace or local path).
 *
 * Bun writes a local tarball as a bare path (`localdep@./localdep.tgz`) rather
 * than a `file:` specifier, so relative and absolute paths count too.
 *
 * @param {string} version The specifier extracted from the descriptor.
 * @returns {boolean} True when the specifier is not a plain semver version.
 */
function isNonRegistrySpecifier(version) {
  if (!version) {
    return false;
  }
  return (
    version.startsWith("./") ||
    version.startsWith("../") ||
    version.startsWith("/") ||
    version.startsWith("git") ||
    version.includes("://") ||
    version.startsWith("github:") ||
    version.startsWith("gitlab:") ||
    version.startsWith("bitbucket:") ||
    version.startsWith("workspace:") ||
    version.startsWith("file:") ||
    version.startsWith("link:")
  );
}

/**
 * Remove credentials from a URL specifier (`https://...tgz`,
 * `git+https://...#commit`, `git+ssh://git@...`) before it becomes part of
 * the component identity: the password, the query string and the user name,
 * unless the transport is ssh where `git@` is part of the address. The
 * fragment of a git URL names the commit and is kept, while that of an http(s)
 * tarball URL is removed. Specifiers that are not URLs with a
 * host (versions, `github:owner/repo`, `workspace:`, `file:`, paths) are
 * returned unchanged.
 *
 * @param {string} specifier The specifier extracted from the descriptor.
 * @returns {string} The specifier without credentials.
 */
function stripSpecifierCredentials(specifier) {
  if (!specifier?.includes("://")) {
    return specifier;
  }
  let parsed;
  try {
    parsed = new URL(specifier);
  } catch {
    return specifier;
  }
  const keepUsername = /(?:^|\+)ssh:$/u.test(parsed.protocol);
  // The fragment of a git URL names the commit; that of a tarball URL does not.
  const isHttp = /^https?:$/u.test(parsed.protocol);
  if (
    !parsed.host ||
    (!parsed.password &&
      !parsed.search &&
      !(isHttp && parsed.hash) &&
      (!parsed.username || keepUsername))
  ) {
    return specifier;
  }
  parsed.password = "";
  if (!keepUsername) {
    parsed.username = "";
  }
  parsed.search = "";
  if (isHttp) {
    parsed.hash = "";
  }
  return parsed.toString();
}

/**
 * Normalize a lockfile `os`/`cpu` value. Bun writes a single string for the
 * common one-value case (eg `"darwin"`), a negated string (eg `"!linux"`), an
 * array for several values and the string `"none"` when the manifest named no
 * platform bun recognizes (eg `cpu: ["wasm32"]`), which carries no usable
 * value, so both shapes have to be handled (see `Negatable.toJson` in bun's
 * npm.zig, `Negatable::to_json` in the Rust port).
 *
 * @param {string|string[]} value The raw `os`/`cpu` metadata value.
 * @returns {string|undefined} Comma-joined value, or undefined when absent.
 */
function normalizeOsCpu(value) {
  if (Array.isArray(value)) {
    return value.length ? value.join(", ") : undefined;
  }
  if (typeof value === "string" && value.length && value !== "none") {
    return value;
  }
  return undefined;
}

/**
 * Read a text file of the scanned project. Only a regular file that stays
 * inside the project and under the size cap is read; a symbolic link, a `..`
 * escape or an absolute path elsewhere gives undefined.
 *
 * @param {string} rootDir Directory the file must stay inside
 * @param {string} baseDir Directory a relative path starts from
 * @param {string} path Path as the lockfile or manifest writes it
 * @returns {string|undefined} File content, or undefined
 */
function readProjectFile(rootDir, baseDir, path) {
  const file = resolve(baseDir, path);
  if (!isPathInsideProject(file, rootDir)) {
    return undefined;
  }
  return readRegularTextFile(file, MAX_PROJECT_TEXT_BYTES, rootDir);
}

/**
 * The path a `file:`, `link:` or local tarball specifier points at, relative
 * to the project root. `link:name` refers to a package registered with
 * `bun link`, which is not a path.
 *
 * @param {string} specifier The specifier extracted from the descriptor.
 * @returns {string|undefined} The path without its protocol and leading `./`
 */
function localSpecifierPath(specifier) {
  let path;
  if (specifier.startsWith("file:")) {
    path = specifier.slice("file:".length);
  } else if (specifier.startsWith("link:")) {
    const target = specifier.slice("link:".length);
    path = /^\.{0,2}\//u.test(target) ? target : undefined;
  } else if (/^\.{0,2}\//u.test(specifier)) {
    path = specifier;
  }
  return path?.startsWith("./") ? path.slice(2) : path;
}

/**
 * The name and version of a `package.json` text.
 *
 * @param {string|undefined} text Manifest content
 * @returns {{name: string, version: string}|undefined} Both, or undefined
 */
function manifestIdentity(text) {
  try {
    const { name, version } = JSON.parse(text);
    return typeof name === "string" && typeof version === "string" && version
      ? { name, version }
      : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The first top-level `package.json` of a package tarball inside the project,
 * read in memory. The tarball is read only when its bytes match the integrity
 * the lockfile records.
 *
 * @param {string} file Path of the tarball
 * @param {string} rootDir Directory the tarball must stay inside
 * @param {string|undefined} integrity Integrity string of the lockfile
 * @returns {string|undefined} Manifest content, or undefined
 */
async function readTarballManifest(file, rootDir, integrity) {
  if (!integrity || !isPathInsideProject(file, rootDir)) {
    return undefined;
  }
  const [algorithm, digest] = integrity.split("-");
  if (!["sha1", "sha256", "sha384", "sha512"].includes(algorithm)) {
    return undefined;
  }
  const opened = openRegularFile(file, rootDir);
  if (!opened) {
    return undefined;
  }
  let manifest;
  try {
    if (opened.size > MAX_TARBALL_BYTES) {
      return undefined;
    }
    const packed = readFileSync(opened.fd);
    if (createHash(algorithm).update(packed).digest("base64") !== digest) {
      return undefined;
    }
    const unpacked = gunzipSync(packed, {
      maxOutputLength: MAX_UNPACKED_TARBALL_BYTES,
    });
    // The tar reader would decompress a second layer without this limit.
    const magic = unpacked.subarray(0, 4).toString("hex");
    if (magic.startsWith("1f8b") || magic === "28b52ffd") {
      return undefined;
    }
    for await (const entry of tarEntries(unpacked)) {
      const parts = entry.path.split("/").filter((part) => part !== ".");
      if (
        entry.type === "File" &&
        parts.length === 2 &&
        parts[1] === "package.json"
      ) {
        if (entry.size <= MAX_PROJECT_TEXT_BYTES) {
          manifest = await entry.text();
        }
        break;
      }
    }
  } catch {
    return undefined;
  } finally {
    closeSync(opened.fd);
  }
  return manifest;
}

/**
 * Where a `bun install` puts the package a lockfile key names. A workspace
 * member's own packages sit in its `node_modules`, and the isolated linker
 * keeps what the root does not declare under `node_modules/.bun`.
 *
 * @param {string} key Lockfile package key
 * @param {Object} workspaces The `workspaces` section of the lockfile
 * @returns {string[]} Directories relative to the lockfile, most exact first
 */
function installDirCandidates(key, workspaces) {
  const segments = keySegments(key);
  const members = Object.entries(workspaces).filter(([path]) => path);
  const nested = (names) =>
    join(...names.flatMap((name) => ["node_modules", name]));
  const member = members.find(([, ws]) => ws.name === segments[0]);
  if (member && segments.length > 1) {
    return [join(member[0], nested(segments.slice(1)))];
  }
  const candidates = [nested(segments)];
  if (segments.length === 1) {
    for (const [path, ws] of members) {
      if (DEPENDENCY_GROUP_KINDS.some(([group]) => ws[group]?.[segments[0]])) {
        candidates.push(join(path, nested(segments)));
      }
    }
    candidates.push(join("node_modules", ".bun", nested(segments)));
  }
  return candidates;
}

/**
 * The version of a git, tarball or local package, which bun.lock does not
 * record: from a local directory's own `package.json`, from a local tarball
 * matching the recorded integrity, or else from the installed package of the
 * same name.
 *
 * @returns {{version: string, source: string, installDir?: string}|undefined}
 *   The version and the file it was read from, or undefined
 */
async function findUnlockedVersion({
  key,
  fullName,
  specifier,
  integrity,
  bunTag,
  workspaces,
  lockDir,
  rootDir,
}) {
  const localPath = localSpecifierPath(specifier);
  if (localPath) {
    const manifestFile = resolve(lockDir, localPath, "package.json");
    const manifest = manifestIdentity(
      readProjectFile(rootDir, lockDir, manifestFile),
    );
    if (manifest) {
      return { version: manifest.version, source: manifestFile };
    }
    const tarball = resolve(lockDir, localPath);
    const packed = manifestIdentity(
      await readTarballManifest(tarball, rootDir, integrity),
    );
    if (packed?.name === fullName) {
      return { version: packed.version, source: tarball };
    }
    // Only a tarball, which has an integrity, is looked up further.
    if (!integrity) {
      return undefined;
    }
  }
  for (const candidate of installDirCandidates(key, workspaces)) {
    const installDir = resolve(lockDir, candidate);
    const manifestFile = join(installDir, "package.json");
    const installed = manifestIdentity(
      readProjectFile(rootDir, lockDir, manifestFile),
    );
    if (installed?.name !== fullName) {
      continue;
    }
    // bun tags an installed git package with the commit it unpacked.
    const tag = readProjectFile(rootDir, lockDir, join(installDir, ".bun-tag"));
    if (tag !== undefined && bunTag && tag.trim() !== bunTag) {
      continue;
    }
    return { version: installed.version, source: manifestFile, installDir };
  }
  return undefined;
}

/**
 * The properties of a package that `patchedDependencies` patches, named like
 * the `cdx:pnpm:*` ones. bun.lock records the patch path but no hash, so the
 * hash is taken from the patch file, with CRLF line endings read as LF as pnpm
 * does, and is left out when the file cannot be read.
 *
 * @param {string} rootDir Directory the patch must stay inside
 * @param {string} lockDir Directory of the lockfile
 * @param {string} patchFile Patch path the lockfile records
 * @returns {Array<{name: string, value: string}>} Properties
 */
function patchProperties(rootDir, lockDir, patchFile) {
  const properties = [{ name: "cdx:bun:patched", value: "true" }];
  if (!isPathInsideProject(resolve(lockDir, patchFile), rootDir)) {
    return properties;
  }
  const content = readProjectFile(rootDir, lockDir, patchFile);
  if (content !== undefined) {
    properties.push({
      name: "cdx:bun:patchHash",
      value: createHash("sha256")
        .update(content.replaceAll("\r\n", "\n"))
        .digest("hex"),
    });
  }
  properties.push({ name: "cdx:bun:patchFile", value: patchFile });
  return properties;
}

/**
 * Copy a regular file of the project into the conversion directory, when it
 * stays inside the project and is under the size cap.
 */
function copyProjectFile(projectDir, targetDir, path, maxBytes) {
  const source = resolve(projectDir, path);
  if (!isPathInsideProject(source, projectDir)) {
    return false;
  }
  const opened = openRegularFile(source, projectDir);
  if (!opened) {
    return false;
  }
  closeSync(opened.fd);
  if (opened.size > maxBytes) {
    return false;
  }
  const target = join(targetDir, relative(resolve(projectDir), source));
  safeMkdirSync(dirname(target), { recursive: true });
  safeCopyFileSync(source, target);
  return true;
}

/**
 * The bun to convert a lockfile with: one found on PATH outside the scanned
 * project, version 1.2 or later.
 */
function findBunForConversion(projectDir, env) {
  const bun = findOnPath(isWin ? "bun.exe" : "bun");
  if (!bun || realPathWithin(bun, projectDir)) {
    return undefined;
  }
  const result = safeSpawnSync(bun, ["--version"], {
    cwd: getTmpDir(),
    env,
    timeout: BUN_CONVERSION_TIMEOUT_MS,
  });
  const [major, minor] = String(result.stdout || "")
    .trim()
    .split(".")
    .map(Number);
  return major > 1 || (major === 1 && minor >= 2) ? bun : undefined;
}

/**
 * Convert a binary `bun.lockb` to the text `bun.lock` with a locally installed
 * bun. bun never runs in the scanned project: the lockfile, the `package.json`
 * files and the patches are copied to a private temporary directory, without
 * `bunfig.toml`, `.npmrc` or `.env`, and bun runs there offline with scripts
 * disabled. Nothing is run when installs are disabled, or in dry-run or secure
 * mode.
 *
 * @param {string} lockbFile Path to bun.lockb
 * @param {Object} [options] CLI options (`installDeps`)
 * @returns {{lockFile: string, cleanup: Function}|undefined} The text lockfile
 *   and the function that removes its directory, or undefined
 */
export function convertBunBinaryLockfile(lockbFile, options = {}) {
  if (!isDependencyInstallAllowed(options) || isDryRun || isSecureMode) {
    return undefined;
  }
  const projectDir = dirname(resolve(lockbFile));
  const env = {
    ...process.env,
    BUN_OPTIONS: untrustedDirectoryBunOptions(),
    HTTP_PROXY: UNREACHABLE_PROXY,
    HTTPS_PROXY: UNREACHABLE_PROXY,
    http_proxy: UNREACHABLE_PROXY,
    https_proxy: UNREACHABLE_PROXY,
    NO_PROXY: "",
    no_proxy: "",
  };
  const bun = findBunForConversion(projectDir, env);
  if (!bun) {
    return undefined;
  }
  const tempDir = safeMkdtempSync(join(getTmpDir(), "cdxgen-bun-lockb-"));
  const cleanup = () => safeRmSync(tempDir, { recursive: true, force: true });
  let converted;
  try {
    const workDir = join(tempDir, "project");
    safeMkdirSync(workDir);
    if (
      !copyProjectFile(
        projectDir,
        workDir,
        "bun.lockb",
        MAX_BINARY_LOCKFILE_BYTES,
      )
    ) {
      return undefined;
    }
    const manifests = getAllFiles(projectDir, "**/package.json", options)
      .filter(
        (file) =>
          !relative(projectDir, resolve(file))
            .split(/[\\/]/u)
            .includes("node_modules"),
      )
      .slice(0, MAX_WORKSPACE_MANIFESTS);
    for (const manifest of [join(projectDir, "package.json"), ...manifests]) {
      copyProjectFile(projectDir, workDir, manifest, MAX_PROJECT_TEXT_BYTES);
    }
    let patches = {};
    try {
      patches = JSON.parse(
        readProjectFile(projectDir, projectDir, "package.json") || "{}",
      ).patchedDependencies;
    } catch {
      // bun reports the manifest it cannot read
    }
    for (const patch of Object.values(patches || {})) {
      if (typeof patch === "string") {
        copyProjectFile(projectDir, workDir, patch, MAX_PROJECT_TEXT_BYTES);
      }
    }
    const result = safeSpawnSync(
      bun,
      [
        "install",
        "--offline",
        "--frozen-lockfile",
        "--save-text-lockfile",
        "--lockfile-only",
        "--ignore-scripts",
      ],
      {
        cwd: workDir,
        env: { ...env, BUN_INSTALL_CACHE_DIR: join(tempDir, "cache") },
        timeout: BUN_CONVERSION_TIMEOUT_MS,
      },
    );
    const lockFile = join(workDir, "bun.lock");
    if (result.status === 0 && safeExistsSync(lockFile)) {
      converted = { lockFile, cleanup };
    } else if (DEBUG_MODE) {
      console.log(result.stderr || result.error);
    }
    return converted;
  } finally {
    if (!converted) {
      cleanup();
    }
  }
}

/**
 * Parse a bun text lockfile (`bun.lock`, lockfileVersion 1-3; v1 was written
 * by the Zig implementation in bun 1.2.x-1.3.x and v2/v3 by the Rust one in
 * bun 1.4+ - the content shape is identical, only parse strictness changed).
 *
 * Bun's text lockfile is JSONC (JSON with trailing commas). It records the
 * workspace roots under `workspaces` and the fully resolved dependency tree
 * under `packages`, where nested duplicate versions are keyed by their
 * dependency path (eg `"parent/child"`). The entry layout after the leading
 * `"name@version"` descriptor depends on the resolution type (see the
 * Stringifier in bun's bun.lock.rs):
 * - npm: `["name@version", tarballUrlOrEmpty, { dependencies, bin, os, ... }, "sha512-..."]`
 * - git/github: `["name@git+repo", { ... }, ".bun-tag", "sha512-..."]`
 * - tarball/folder/symlink: `["name@url", { ... }, "sha512-..."]`
 * - workspace: `["name@workspace:path"]`
 * so the elements are recognised by shape instead of fixed indices.
 *
 * The binary lockfile (`bun.lockb`) is intentionally not supported - callers
 * should ask users to regenerate it with `bun install --save-text-lockfile`.
 *
 * A warning is printed when the file cannot be parsed, or when its
 * `lockfileVersion` is newer than the ones above, in which case it is still
 * read as far as the known layout allows.
 *
 * @param {string} bunLockFile Path to the bun.lock file.
 * @param {Object} [options] Parsing options: `parentComponent`, `projectRoot`
 *   (the directory files read for the lockfile must stay inside, by default
 *   that of the lockfile) and `srcFile` (the lockfile to name as evidence and to
 *   take local paths from, when the parsed one was converted from it).
 * @returns {Promise<{pkgList: Array, dependenciesList: Array}>} Parsed packages
 *   and dependency graph, matching the shape of the other lockfile parsers.
 */
export async function parseBunLock(bunLockFile, options = {}) {
  let pkgList = [];
  const dependenciesList = [];
  if (!safeExistsSync(bunLockFile)) {
    return { pkgList, dependenciesList };
  }
  const srcFile = options.srcFile || bunLockFile;
  const lockDir = dirname(srcFile);
  const rootDir = options.projectRoot || lockDir;
  const npmrcConfig = loadNpmrcConfig(rootDir);
  const defaultRegistry =
    normalizeNpmRegistryUrl(npmrcConfig.registry) || DEFAULT_NPM_REGISTRY;
  const rawData = readFileSync(bunLockFile, "utf8");
  let lockData;
  try {
    // Strip JSONC trailing commas (bun.lock does not use comments) before
    // parsing. Package names, versions and integrity hashes never contain the
    // `,}`/`,]` sequences this targets, so the replacement is safe.
    const jsonText = rawData.replace(/,(\s*[}\]])/g, "$1");
    lockData = JSON.parse(jsonText);
  } catch (err) {
    console.log(
      `Unable to parse ${bunLockFile}. The dependencies it locks are missing from the BOM.`,
    );
    if (DEBUG_MODE) {
      console.log(err);
    }
    return { pkgList, dependenciesList };
  }
  if (lockData.lockfileVersion > MAX_BUN_LOCKFILE_VERSION) {
    console.log(
      `${bunLockFile} has lockfileVersion ${Number(lockData.lockfileVersion)}, which is newer than the versions cdxgen supports (up to ${MAX_BUN_LOCKFILE_VERSION}). Components and dependencies may be missing or inaccurate. Please update cdxgen.`,
    );
  }
  const packages = lockData.packages || {};
  const workspaces = lockData.workspaces || {};

  // First pass: build per-key metadata and purl/bom-ref lookups. Bun keys
  // nested duplicate versions by dependency path (eg `parent/child`), which we
  // handle per-lookup in resolveDepRef below.
  const infoForKey = new Map();
  const patchedDependencies = lockData.patchedDependencies || {};
  // Recorded per bom-ref, since one version can sit under several keys.
  const aliasesByRef = new Map();
  const patchByRef = new Map();
  // The versions read for git, tarball and local packages, per descriptor, so
  // that every key of one package agrees, and where each was read.
  const unlockedVersions = new Map();
  const versionSourceByRef = new Map();
  for (const [key, entry] of Object.entries(packages)) {
    if (!Array.isArray(entry) || typeof entry[0] !== "string") {
      continue;
    }
    const { group, name, version } = parseBunDescriptor(entry[0]);
    if (
      !name ||
      unlockedVersions.has(entry[0]) ||
      version.startsWith("workspace:") ||
      version === "root:" ||
      !isNonRegistrySpecifier(version)
    ) {
      continue;
    }
    const strings = entry.slice(1).filter((el) => typeof el === "string");
    const found = await findUnlockedVersion({
      key,
      fullName: group ? `${group}/${name}` : name,
      specifier: version,
      integrity: strings.find((el) => /^sha\d+-/.test(el)),
      bunTag: strings.find((el) => el && !/^sha\d+-/.test(el)),
      workspaces,
      lockDir,
      rootDir,
    });
    if (found) {
      unlockedVersions.set(entry[0], found);
    }
  }
  for (const [key, entry] of Object.entries(packages)) {
    if (!Array.isArray(entry) || !entry.length) {
      continue;
    }
    const descriptor = entry[0];
    if (typeof descriptor !== "string") {
      continue;
    }
    const parsedDescriptor = parseBunDescriptor(descriptor);
    const { group, name } = parsedDescriptor;
    // Everything below (version, purl, bom-ref, qualifiers, properties and
    // external references) derives from the specifier, so clean it once here.
    const version = stripSpecifierCredentials(parsedDescriptor.version);
    if (!name || !version || version === "root:") {
      continue;
    }
    const isWorkspaceDep = version.startsWith("workspace:");
    const isGitDep =
      version.startsWith("git") ||
      version.startsWith("github:") ||
      version.startsWith("gitlab:") ||
      version.startsWith("bitbucket:");
    const isNonRegistry = isGitDep || isNonRegistrySpecifier(version);
    // The elements after the descriptor depend on the resolution type, so
    // recognise them by shape: the metadata object, the integrity hash and,
    // for npm packages on a custom registry, the tarball URL. The git
    // `.bun-tag` string is not needed.
    let meta = {};
    let integrity;
    let tarballUrl;
    let sawMeta = false;
    for (const el of entry.slice(1)) {
      if (el && typeof el === "object" && !Array.isArray(el)) {
        if (!sawMeta) {
          meta = el;
          sawMeta = true;
        }
      } else if (typeof el === "string" && el.length) {
        if (/^sha\d+-/.test(el)) {
          integrity = integrity || el;
        } else if (!isNonRegistry) {
          // A private registry's tarball URL may carry a user name, password
          // or signed query string, none of which belongs in the BOM.
          tarballUrl = tarballUrl || sanitizeBomUrl(el);
        }
      }
    }
    // Workspace members point back at their manifest via `workspace:<path>`;
    // use the version declared there. bun.lock records none for git, tarball
    // and local dependencies, so theirs comes from what was read above.
    let componentVersion = version;
    const localPath = localSpecifierPath(version);
    if (isWorkspaceDep) {
      const wsEntry = workspaces[version.slice("workspace:".length)];
      componentVersion = wsEntry?.version || null;
    } else if (isNonRegistry) {
      componentVersion = unlockedVersions.get(descriptor)?.version ?? null;
    }
    let qualifiers = null;
    if (isGitDep) {
      qualifiers = buildNpmGitPurlQualifiers(version, group, npmrcConfig);
    } else if (isNonRegistry && !isWorkspaceDep) {
      qualifiers = { download_url: version };
    }
    const purlString = build({
      type: "npm",
      namespace: group || null,
      name: name,
      version: componentVersion,
      qualifiers: qualifiers || null,
    });
    const bomRef = decodeURIComponent(purlString);
    if (unlockedVersions.has(descriptor)) {
      versionSourceByRef.set(bomRef, unlockedVersions.get(descriptor));
    }
    const installedAs = keySegments(key).at(-1);
    if (installedAs !== (group ? `${group}/${name}` : name)) {
      if (!aliasesByRef.has(bomRef)) {
        aliasesByRef.set(bomRef, new Set());
      }
      aliasesByRef.get(bomRef).add(installedAs);
    }
    const patchKey = `${group ? `${group}/` : ""}${name}@${
      isWorkspaceDep ? componentVersion : parsedDescriptor.version
    }`;
    if (typeof patchedDependencies[patchKey] === "string") {
      patchByRef.set(bomRef, patchedDependencies[patchKey]);
    }
    infoForKey.set(key, {
      group,
      name,
      version,
      componentVersion,
      registry: tarballUrl || "",
      meta,
      integrity,
      purlString,
      bomRef,
      localPath,
      isGitDep,
      isWorkspaceDep,
      isNonRegistry,
    });
  }

  // Index the keys as a tree of package segments (eg `a/@scope/b/c` is the
  // path `a`, `@scope/b`, `c`). The lockfile chooses how deep a key nests and
  // how many names an entry lists, so a dependency is resolved by stepping
  // through this tree rather than by rebuilding a key string for every level
  // of every name. A node `nests` when a package is keyed directly under it:
  // a dependency can only resolve at those levels.
  const keyTree = { children: new Map(), nests: false };
  for (const [key, info] of infoForKey.entries()) {
    let parent = keyTree;
    let node = keyTree;
    for (const segment of keySegments(key)) {
      parent = node;
      node = parent.children.get(segment);
      if (!node) {
        node = { children: new Map(), nests: false };
        parent.children.set(segment, node);
      }
    }
    node.bomRef = info.bomRef;
    parent.nests = true;
  }

  // List the levels a dependency referenced from `parentKey` can resolve at,
  // innermost first. They are the same for every dependency of an entry, and
  // for every entry of a workspace member, so each key is walked only once.
  const levelsForKey = new Map();
  const resolutionLevels = (parentKey) => {
    let levels = levelsForKey.get(parentKey);
    if (!levels) {
      levels = [keyTree];
      let node = keyTree;
      for (const segment of parentKey ? keySegments(parentKey) : []) {
        node = node.children.get(segment);
        if (!node) {
          break;
        }
        if (node.nests) {
          levels.push(node);
        }
      }
      levels.reverse();
      levelsForKey.set(parentKey, levels);
    }
    return levels;
  };

  // Resolve a dependency name referenced from `parentKey` to the bom-ref of
  // the concrete package bun installed for it. Bun walks up the parent's key
  // one package segment at a time (eg for `a/@scope/b/c` it tries
  // `a/@scope/b/c/<dep>`, `a/@scope/b/<dep>`, `a/<dep>`, then `<dep>`) and
  // uses the first entry it finds, so a version nested at an intermediate
  // level must win over the top-level one.
  const resolveDepRef = (parentKey, depName) => {
    for (const level of resolutionLevels(parentKey)) {
      const bomRef = level.children.get(depName)?.bomRef;
      if (bomRef) {
        return bomRef;
      }
    }
    return undefined;
  };

  // Resolve the dependency groups an entry declares to the packages bun
  // installed for them, tagging each edge with how it was declared. A name
  // listed in `optionalPeers` is an optional peer: bun binds it to a package
  // some other edge installed, but never installs one for it. Registry
  // packages never carry devDependencies (bun does not install them), while
  // workspaces and `file:` folders do. bun 1.4.4 and later list under
  // `unresolved` the optional dependencies it could not install although a
  // package of that name is locked for someone else, so they get no edge.
  const addEdges = (edges, parentKey, meta) => {
    const optionalPeers = new Set(
      Array.isArray(meta.optionalPeers) ? meta.optionalPeers : [],
    );
    const unresolved = new Set(
      Array.isArray(meta.unresolved) ? meta.unresolved : [],
    );
    for (const [group, kind] of DEPENDENCY_GROUP_KINDS) {
      for (const depName of Object.keys(meta[group] || {})) {
        if (
          (kind === "optional" || kind === "peer") &&
          unresolved.has(depName)
        ) {
          continue;
        }
        const ref = resolveDepRef(parentKey, depName);
        if (!ref) {
          continue;
        }
        const edgeKind =
          kind === "peer" && optionalPeers.has(depName) ? "optionalPeer" : kind;
        if (!edges.has(ref)) {
          edges.set(ref, new Set());
        }
        edges.get(ref).add(edgeKind);
      }
    }
  };

  // Collect the edges of every package, unioned per bom-ref since the same
  // version can be nested under several keys (or aliases). A workspace
  // member's own entry has no metadata: its dependencies come from its
  // `workspaces` entry and resolve under the member's package name (bun nests
  // a member's own versions there, eg `pkg-a/strip-ansi`). Bun marks each
  // copy installed from a parent's bundleDependencies, so a version counts as
  // bundled only when no copy of it was installed on its own.
  const edgesByRef = new Map();
  const memberRefs = new Set();
  const bundledRefs = new Set();
  const unbundledRefs = new Set();
  for (const [key, info] of infoForKey.entries()) {
    if (!edgesByRef.has(info.bomRef)) {
      edgesByRef.set(info.bomRef, new Map());
    }
    if (info.meta.bundled === true) {
      bundledRefs.add(info.bomRef);
    } else {
      unbundledRefs.add(info.bomRef);
    }
    const edges = edgesByRef.get(info.bomRef);
    if (info.isWorkspaceDep) {
      memberRefs.add(info.bomRef);
      const wsEntry = workspaces[info.version.slice("workspace:".length)];
      if (wsEntry) {
        const fullName = info.group ? `${info.group}/${info.name}` : info.name;
        addEdges(edges, wsEntry.name || fullName, wsEntry);
      }
    } else {
      addEdges(edges, key, info.meta);
    }
  }
  // The root resolves at the top level. Bun makes every workspace member a
  // dependency of the root, whether or not the root declares it.
  const rootEdges = new Map();
  if (workspaces[""]) {
    addEdges(rootEdges, "", workspaces[""]);
  }
  for (const ref of memberRefs) {
    if (!rootEdges.has(ref)) {
      rootEdges.set(ref, new Set());
    }
    rootEdges.get(ref).add("workspace");
  }

  // The catalogs that pin a version, from the `catalog:` specifiers of the
  // root and the workspace members.
  const catalogsByRef = new Map();
  for (const [path, workspace] of Object.entries(workspaces)) {
    for (const [group] of DEPENDENCY_GROUP_KINDS) {
      for (const [depName, spec] of Object.entries(workspace[group] || {})) {
        if (typeof spec !== "string" || !spec.startsWith("catalog:")) {
          continue;
        }
        const ref = resolveDepRef(path ? workspace.name : "", depName);
        if (!ref) {
          continue;
        }
        if (!catalogsByRef.has(ref)) {
          catalogsByRef.set(ref, new Set());
        }
        catalogsByRef.get(ref).add(spec.slice("catalog:".length) || "default");
      }
    }
  }

  // Walk the graph from the root following only the given edge kinds.
  const reachableVia = (kinds) => {
    const seen = new Set();
    const stack = [];
    const visit = (edges) => {
      for (const [ref, edgeKinds] of edges) {
        if (seen.has(ref)) {
          continue;
        }
        for (const kind of edgeKinds) {
          if (kinds.includes(kind)) {
            seen.add(ref);
            stack.push(ref);
            break;
          }
        }
      }
    };
    visit(rootEdges);
    while (stack.length) {
      visit(edgesByRef.get(stack.pop()));
    }
    return seen;
  };
  // Like npm's dev/optional/peer flags, a package is development-only,
  // optional or peer-only when every path from the root reaches it through
  // that kind of edge. Production follows required peers (bun auto-installs
  // them) but not optional peers, which never install anything themselves.
  const installedRefs = reachableVia([
    "dependency",
    "optional",
    "peer",
    "optionalPeer",
    "dev",
    "workspace",
  ]);
  const prodRefs = reachableVia([
    "dependency",
    "optional",
    "peer",
    "workspace",
  ]);
  const nonOptionalRefs = reachableVia([
    "dependency",
    "peer",
    "dev",
    "workspace",
  ]);
  const nonPeerRefs = reachableVia([
    "dependency",
    "optional",
    "dev",
    "workspace",
  ]);

  // Second pass: emit the package list and dependency graph.
  const seenRefs = new Set();
  for (const info of infoForKey.values()) {
    if (seenRefs.has(info.bomRef)) {
      continue;
    }
    seenRefs.add(info.bomRef);
    const {
      group,
      name,
      version,
      componentVersion,
      registry,
      meta,
      integrity,
      purlString,
    } = info;
    const properties = [{ name: "internal:SrcFile", value: srcFile }];
    const externalReferences = [];

    // Resolve the distribution (tarball) URL. Bun leaves the registry field
    // empty for the default npm registry, so synthesise the tarball URL in
    // that case; otherwise use the recorded resolution.
    let resolvedUrl;
    if (registry && typeof registry === "string" && registry.length) {
      resolvedUrl = registry;
    } else if (info.isGitDep || version.includes("://")) {
      // The commit or URL bun resolved.
      resolvedUrl = version;
    } else if (!info.isNonRegistry) {
      resolvedUrl = buildNpmRegistryTarballUrl(
        defaultRegistry,
        group,
        name,
        componentVersion,
      );
    }
    if (resolvedUrl) {
      properties.push({ name: "internal:ResolvedUrl", value: resolvedUrl });
      externalReferences.push({ type: "distribution", url: resolvedUrl });
    }
    if (info.isGitDep && componentVersion) {
      externalReferences.push(
        ...(buildNpmGitDistributionIntakeRefs(
          group,
          name,
          componentVersion,
          npmrcConfig,
        ) || []),
      );
    }
    if (info.isNonRegistry && !info.isWorkspaceDep) {
      const manifestSource = classifyNpmManifestSource(version);
      if (manifestSource) {
        properties.push({
          name: "cdx:npm:manifestSourceType",
          value: manifestSource.type,
        });
        properties.push({
          name: "cdx:npm:manifestSource",
          value: manifestSource.value,
        });
      }
      if (info.localPath) {
        properties.push({
          name: "cdx:npm:resolvedPath",
          value: info.localPath,
        });
      }
      if (version.startsWith("link:")) {
        properties.push({ name: "cdx:npm:isLink", value: "true" });
      }
    }
    if (info.isNonRegistry) {
      properties.push({ name: "cdx:npm:isRegistryDependency", value: "false" });
    }
    if (info.isWorkspaceDep) {
      properties.push({ name: "cdx:npm:isWorkspace", value: "true" });
    }
    // npm lockfiles record the same bundleDependencies marker as `inBundle`.
    if (bundledRefs.has(info.bomRef) && !unbundledRefs.has(info.bomRef)) {
      properties.push({ name: "cdx:npm:inBundle", value: "true" });
    }
    const aliases = aliasesByRef.get(info.bomRef);
    if (aliases) {
      properties.push({
        name: "cdx:bun:alias",
        value: [...aliases].sort().join(","),
      });
    }
    const catalogs = catalogsByRef.get(info.bomRef);
    if (catalogs) {
      properties.push({
        name: "cdx:bun:catalog",
        value: [...catalogs].sort().join(","),
      });
    }
    const patchFile = patchByRef.get(info.bomRef);
    if (patchFile) {
      properties.push(...patchProperties(rootDir, lockDir, patchFile));
    }
    if (meta.bin) {
      const binValue =
        typeof meta.bin === "object"
          ? Object.keys(meta.bin).join(", ")
          : meta.bin;
      properties.push({ name: "cdx:npm:bin", value: binValue });
      properties.push({ name: "cdx:npm:has_binary", value: "true" });
    }
    const osValue = normalizeOsCpu(meta.os);
    if (osValue) {
      properties.push({ name: "cdx:npm:os", value: osValue });
    }
    const cpuValue = normalizeOsCpu(meta.cpu);
    if (cpuValue) {
      properties.push({ name: "cdx:npm:cpu", value: cpuValue });
    }
    // bun 1.4.4 and later record the C library of a Linux build and whether a
    // package has install scripts.
    const libcValue = normalizeOsCpu(meta.libc);
    if (libcValue) {
      properties.push({ name: "cdx:npm:libc", value: libcValue });
    }
    if (meta.hasInstallScript === true) {
      properties.push({ name: "cdx:npm:hasInstallScript", value: "true" });
    }

    const pkgObj = {
      group: group || "",
      name,
      version: componentVersion ?? undefined,
      purl: purlString,
      "bom-ref": info.bomRef,
      _integrity: integrity || undefined,
      properties,
      evidence: {
        identity: {
          field: "purl",
          confidence: 1,
          methods: [
            {
              technique: "manifest-analysis",
              confidence: 1,
              value: srcFile,
            },
          ],
        },
      },
    };
    if (externalReferences.length) {
      pkgObj.externalReferences = externalReferences;
    }
    // A version the lockfile does not record also names the file it was read
    // from, as the other parsers do for an installed package.
    const versionSource = versionSourceByRef.get(info.bomRef);
    if (versionSource) {
      // The component is still identified by the lockfile.
      pkgObj.evidence.identity.concludedValue = srcFile;
      pkgObj.evidence.identity.methods.push({
        technique: "manifest-analysis",
        confidence: 1,
        value: versionSource.source,
      });
      if (versionSource.installDir) {
        properties.push({
          name: "internal:LocalNodeModulesPath",
          value: versionSource.installDir,
        });
      }
    }
    // Packages that are not reachable through production dependencies are
    // development-only tooling.
    const ref = info.bomRef;
    if (!prodRefs.has(ref)) {
      pkgObj.scope = "optional";
      setNpmDevelopmentProperty(pkgObj);
    }
    if (installedRefs.has(ref) && !nonOptionalRefs.has(ref)) {
      pkgObj.scope = "optional";
      setNpmOptionalProperty(pkgObj);
    }
    if (installedRefs.has(ref) && !nonPeerRefs.has(ref)) {
      setNpmPeerProperty(pkgObj);
    }
    pkgList.push(pkgObj);
    dependenciesList.push({
      ref,
      dependsOn: [...edgesByRef.get(ref).keys()].sort(),
    });
  }

  // Add the dependency entry for the workspace root.
  if (options.parentComponent?.["bom-ref"]) {
    dependenciesList.push({
      ref: options.parentComponent["bom-ref"],
      dependsOn: [...rootEdges.keys()].sort(),
    });
  }

  // The shared metadata gate: FETCH_LICENSE and the provenance fetch that
  // --bom-audit turns on both reach the registry from here.
  if (shouldFetchPackageMetadata()) {
    if (DEBUG_MODE) {
      console.log(
        `About to fetch npm registry metadata for ${pkgList.length} packages in parseBunLock`,
      );
    }
    pkgList = await getNpmMetadata(pkgList);
  }
  return { pkgList, dependenciesList };
}
