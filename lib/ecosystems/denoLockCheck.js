import "../core/directoryOrder.js";

import { dirname, join, relative, resolve, sep } from "node:path";

import { Ignore } from "glob";

import { readScanFileText } from "../core/boundedFile.js";
import { isScanFile } from "../core/fs.js";
import { boundUntrustedGlobPatterns } from "../core/globPatterns.js";
import { isPathInsideProject } from "../core/lockPaths.js";
import { parseJsonLike } from "../inventory/jsonLike.js";
import { findDenoJson } from "./denoutils.js";
import { parsePnpmWorkspace, parseYarnWorkspace } from "./parsers-js.js";

// Lock files of the other JavaScript package managers. They pin npm packages,
// but neither jsr: packages nor modules imported from a URL.
const PNPM_LOCK_FILE = "pnpm-lock.yaml";
const WORKSPACES_LOCK_FILES = [
  "package-lock.json",
  "npm-shrinkwrap.json",
  "yarn.lock",
  "bun.lock",
  "bun.lockb",
];
const NPM_LOCK_FILES = [PNPM_LOCK_FILE, ...WORKSPACES_LOCK_FILES];

const MAX_MANIFEST_BYTES = 16 * 1024 * 1024;
// As many member patterns as the workspace parsers of parsers-js.js accept.
const MEMBER_PATTERN_BUDGET = 1024;

const isObject = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);

// The path test comes first, so that a path outside the scan root is never
// looked up on the host.
const isFileInScan = (file, scanRoot) =>
  isPathInsideProject(file, scanRoot) && isScanFile(file, scanRoot);

/**
 * Read a JSON or JSONC file without reporting one that cannot be parsed: the
 * BOM takes nothing from the files read here, so it lacks nothing.
 *
 * @param {string} file Path of the file
 * @param {string} scanRoot Directory being scanned
 * @returns {Object|undefined} The parsed object, or undefined
 */
function readConfig(file, scanRoot) {
  if (!isFileInScan(file, scanRoot)) {
    return undefined;
  }
  try {
    const config = parseJsonLike(
      readScanFileText(file, MAX_MANIFEST_BYTES, scanRoot),
    );
    return isObject(config) ? config : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Build the test that tells whether a directory is a member of a workspace.
 * The patterns are matched against directory names that were already found, and
 * are never searched for on disk.
 *
 * @param {string} rootDir Directory of the workspace root
 * @param {string[]} [included] Patterns of the members
 * @param {string[]} [excluded] Patterns that leave members out
 * @returns {(dir: string) => boolean} The test
 */
function workspaceMemberTest(rootDir, included = [], excluded = []) {
  const matcherOf = (patterns) => {
    // Members are written with "/" on every platform.
    const matcher = new Ignore([], { platform: "linux" });
    const { accepted } = boundUntrustedGlobPatterns(patterns, {
      budget: MEMBER_PATTERN_BUDGET,
      keepInTree: true,
    });
    for (const pattern of accepted) {
      try {
        matcher.add(pattern);
      } catch {
        // A pattern that cannot be compiled matches nothing.
      }
    }
    return matcher;
  };
  const includes = matcherOf(included);
  const excludes = matcherOf(excluded);
  return (dir) => {
    if (dir === rootDir || !isPathInsideProject(dir, rootDir)) {
      return false;
    }
    const name = relative(rootDir, dir).split(sep).join("/");
    const entry = { fullpath: () => `/${name}`, relative: () => name };
    return includes.ignored(entry) && !excludes.ignored(entry);
  };
}

/**
 * The membership test of the workspace that a Deno manifest declares.
 *
 * @param {string} rootDir Directory of the manifest
 * @param {Object} [config] Parsed manifest
 * @returns {((dir: string) => boolean)|undefined} The test, or undefined when
 *   the manifest declares no workspace
 */
function denoMemberTest(rootDir, config) {
  const members = Array.isArray(config?.workspace)
    ? config.workspace
    : config?.workspace?.members;
  if (!Array.isArray(members)) {
    return undefined;
  }
  const patterns = members.filter((member) => typeof member === "string");
  const withoutDot = (pattern) =>
    pattern.startsWith("./") ? pattern.slice(2) : pattern;
  // Deno leaves out a directory that a "!" pattern names, wherever in the list
  // the pattern is.
  return workspaceMemberTest(
    rootDir,
    patterns.filter((p) => !p.startsWith("!")).map(withoutDot),
    patterns
      .filter((p) => p.startsWith("!"))
      .map((p) => withoutDot(p.slice(1))),
  );
}

/** The package name of an `npm:` or `jsr:` specifier. */
function specifierPackage(specifier) {
  let name = specifier.slice(specifier.indexOf(":") + 1);
  if (name.startsWith("/")) {
    name = name.slice(1);
  }
  const version = name.indexOf("@", 1);
  const parts = (version > 0 ? name.slice(0, version) : name).split("/");
  return parts.slice(0, name.startsWith("@") ? 2 : 1).join("/");
}

/**
 * The external dependencies that a Deno manifest, the import map it names and
 * the package.json beside it declare.
 *
 * @param {string} dir Directory of the manifest
 * @param {Object} config Parsed manifest
 * @param {Object} [packageJson] Parsed package.json of the directory
 * @param {Set<string>} localNames Packages of the same workspace, which Deno
 *   takes from the workspace and does not lock
 * @param {string} scanRoot Directory being scanned
 * @returns {{npm: boolean, beyondNpm: boolean}} Whether there are npm packages,
 *   and whether there are jsr: packages or modules on a web server, which an
 *   npm lock file cannot pin
 */
function declaredDependencies(dir, config, packageJson, localNames, scanRoot) {
  const found = { npm: false, beyondNpm: false };
  const add = (specifier) => {
    if (typeof specifier !== "string") {
      return;
    }
    if (/^https?:/i.test(specifier)) {
      found.beyondNpm = true;
    } else if (
      /^(?:npm|jsr):/i.test(specifier) &&
      !localNames.has(specifierPackage(specifier))
    ) {
      found[/^npm:/i.test(specifier) ? "npm" : "beyondNpm"] = true;
    }
  };
  let importMap = config;
  // Deno reads importMap only when the manifest has no imports or scopes.
  if (
    !config.imports &&
    !config.scopes &&
    typeof config.importMap === "string"
  ) {
    add(config.importMap);
    importMap = readConfig(resolve(dir, config.importMap), scanRoot);
  }
  for (const map of [
    importMap?.imports,
    ...Object.values(importMap?.scopes ?? {}),
  ]) {
    if (isObject(map)) {
      Object.values(map).forEach(add);
    }
  }
  // Deno writes no lock file for peer and optional dependencies alone, nor for
  // packages taken from a directory.
  for (const group of [
    packageJson?.dependencies,
    packageJson?.devDependencies,
  ]) {
    if (isObject(group)) {
      found.npm ||= Object.entries(group).some(
        ([name, version]) =>
          typeof version === "string" &&
          !/^(?:file|link|portal|workspace):/i.test(version) &&
          !localNames.has(name),
      );
    }
  }
  return found;
}

/**
 * Find the Deno projects that declare external dependencies which no lock file
 * pins. The members of a Deno workspace share the lock file and the `lock`
 * setting of the workspace root, as they do in Deno, so a workspace is judged
 * as one project and named by its root.
 *
 * A project is returned only when something shows that it needs a lock file:
 * an npm:, jsr: or http(s): entry in its imports, scopes or import map, or a
 * dependency in the package.json beside its manifest. Sources may also import
 * such specifiers directly. They are not read here, so a project that declares
 * its dependencies nowhere else is missed. Nothing is known of a project whose
 * manifest, or a Deno manifest above it, cannot be parsed, so it is left out.
 *
 * These cover a project:
 * - `"lock": false` in its manifest;
 * - its deno.lock, or the file its `lock` setting names;
 * - the same at the root of the npm workspace that includes it, which Deno
 *   shares with the members;
 * - for npm packages, the lock file of another package manager beside the
 *   manifest or at the root of a workspace that includes the directory.
 *
 * @param {string[]} manifestFiles Paths of deno.json and deno.jsonc files
 * @param {string} scanRoot Directory being scanned; nothing outside it is read
 * @returns {string[]} Directories of the projects without a lock file
 */
export function findDenoProjectsWithoutLock(manifestFiles, scanRoot) {
  const topDir = resolve(scanRoot);
  // The value is undefined for a manifest that cannot be parsed.
  const configs = new Map();
  for (const manifestFile of manifestFiles) {
    const dir = dirname(resolve(manifestFile));
    // Deno reads deno.json when deno.jsonc is there as well.
    const file = configs.has(dir) ? undefined : findDenoJson(dir, scanRoot);
    if (file) {
      configs.set(dir, readConfig(file, scanRoot));
    }
  }

  const memoize = (read) => {
    const known = new Map();
    return (dir) => {
      if (!known.has(dir)) {
        known.set(dir, read(dir));
      }
      return known.get(dir);
    };
  };
  const packageJsonOf = memoize((dir) =>
    readConfig(join(dir, "package.json"), scanRoot),
  );
  const denoMembers = memoize((dir) => denoMemberTest(dir, configs.get(dir)));
  const npmMembers = memoize((dir) => {
    if (!packageJsonOf(dir)?.workspaces) {
      return undefined;
    }
    const { packages, excludePackages } = parseYarnWorkspace(
      join(dir, "package.json"),
      scanRoot,
    );
    return workspaceMemberTest(dir, packages, excludePackages);
  });
  const pnpmMembers = memoize((dir) => {
    const file = join(dir, "pnpm-workspace.yaml");
    if (!isFileInScan(file, scanRoot)) {
      return undefined;
    }
    const { packagePatterns, excludePackages } = parsePnpmWorkspace(
      file,
      scanRoot,
    );
    return workspaceMemberTest(dir, packagePatterns, excludePackages);
  });

  // The directories above one, up to and including the scan root.
  const parentsOf = (dir) => {
    const parents = [];
    for (
      let parent = dirname(dir);
      dir !== topDir && isPathInsideProject(parent, topDir);
      parent = dirname(parent)
    ) {
      parents.push(parent);
      if (parent === topDir) {
        break;
      }
    }
    return parents;
  };
  const rootOf = (dir, membersOf) =>
    parentsOf(dir).find((parent) => membersOf(parent)?.(dir));
  // npm and pnpm skip a directory without a package.json.
  const npmRootOf = memoize((dir) =>
    packageJsonOf(dir) ? rootOf(dir, npmMembers) : undefined,
  );
  const pnpmRootOf = memoize((dir) =>
    packageJsonOf(dir) ? rootOf(dir, pnpmMembers) : undefined,
  );

  const hasFile = (dir, names) =>
    names.some((name) => isFileInScan(join(dir, name), scanRoot));
  // Whether the lock setting or the deno.lock of a directory settles the case.
  const isDenoLockSettled = (dir) => {
    const lock = configs.get(dir)?.lock;
    const lockPath = isObject(lock) ? lock.path : lock;
    return (
      lock === false ||
      hasFile(dir, ["deno.lock"]) ||
      (typeof lockPath === "string" &&
        isFileInScan(resolve(dir, lockPath), scanRoot))
    );
  };
  const hasNpmLock = (dir, rootDir) => {
    const npmRoot = npmRootOf(dir);
    const pnpmRoot = pnpmRootOf(dir);
    return (
      hasFile(dir, NPM_LOCK_FILES) ||
      hasFile(rootDir, NPM_LOCK_FILES) ||
      (npmRoot !== undefined && hasFile(npmRoot, WORKSPACES_LOCK_FILES)) ||
      (pnpmRoot !== undefined && hasFile(pnpmRoot, [PNPM_LOCK_FILE]))
    );
  };

  const projects = new Map();
  for (const dir of configs.keys()) {
    // Deno workspaces do not nest: a workspace root is no member of another.
    const rootDir = denoMembers(dir) ? dir : (rootOf(dir, denoMembers) ?? dir);
    if (!projects.has(rootDir)) {
      projects.set(rootDir, []);
    }
    projects.get(rootDir).push(dir);
  }

  const needsLock = ([rootDir, dirs]) => {
    const isUnreadable = (dir) => configs.has(dir) && !configs.get(dir);
    if (
      [rootDir, ...parentsOf(rootDir)].some(isUnreadable) ||
      isDenoLockSettled(rootDir)
    ) {
      return false;
    }
    const npmRoot = npmRootOf(rootDir);
    if (npmRoot !== undefined && isDenoLockSettled(npmRoot)) {
      return false;
    }
    const readable = dirs.filter((dir) => configs.get(dir));
    const localNames = new Set(
      readable.flatMap((dir) => [
        configs.get(dir).name,
        packageJsonOf(dir)?.name,
      ]),
    );
    return readable.some((dir) => {
      const { npm, beyondNpm } = declaredDependencies(
        dir,
        configs.get(dir),
        packageJsonOf(dir),
        localNames,
        scanRoot,
      );
      return beyondNpm || (npm && !hasNpmLock(dir, rootDir));
    });
  };
  return [...projects].filter(needsLock).map(([rootDir]) => rootDir);
}
