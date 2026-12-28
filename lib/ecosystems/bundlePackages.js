/**
 * Matches what a bundler's metadata names to the packages of npm and pnpm
 * lockfiles: the modules a bundle holds to the lockfile it was built from, and
 * the imports it leaves external to the lockfile it is deployed with.
 *
 * Paths from the metadata are compared as text. A path that no lockfile
 * accounts for is recorded as a gap, never matched by name alone.
 */

import { readFileSync, realpathSync } from "node:fs";
import { isBuiltin } from "node:module";
import { basename, dirname, join, posix, resolve } from "node:path";

import { isScanFile } from "../core/fs.js";
import { parseAllDocuments } from "../core/yaml.js";
import { addBundleGap } from "../parsers/bundleMetadata.js";
import { isNpmOptionalDependency } from "./npmutils.js";
import {
  parsePkgJson,
  parsePkgLock,
  parsePnpmLock,
  pnpmVirtualStoreDirNames,
} from "./parsers-js.js";

/** The lockfiles a bundle can be matched to, in order of preference. */
export const BUNDLE_LOCKFILES = [
  "package-lock.json",
  "npm-shrinkwrap.json",
  "pnpm-lock.yaml",
];

const NODE_MODULES = "node_modules/";
const MAX_FIRST_PARTY_CHECKS = 20;
const MAX_ROOT_CANDIDATES = 500;

/**
 * @typedef {Object} BundleLock
 * @property {"npm"|"pnpm"} kind
 * @property {string} file Path of the lockfile
 * @property {string} dir Real path of its directory, with forward slashes
 * @property {Object} root Component of the project the lockfile belongs to
 * @property {Map<string, Object>} byRef Packages by bom-ref
 * @property {Map<string, Object[]>} byName Packages by full name
 * @property {Map<string, Object>} byLocation Packages by the folder they are installed in, relative to dir
 * @property {Map<string, Object>} byStoreDir pnpm only: packages by virtual store folder
 * @property {Map<string, Object|undefined>} members Workspace members by folder, relative to dir
 * @property {Map<string, Object>} direct Packages the deployed project itself can load, by the name it uses
 * @property {Map<string, string[]>} dependencies bom-ref to the bom-refs it depends on
 *
 * @typedef {Object} UsedPackage
 * @property {Object} pkg Package as the lock parser gave it
 * @property {Set<"bundled"|"external"|"unreferenced">} roles
 * @property {Set<string>} files Output files that hold or load it
 * @property {Set<string>} dependsOn bom-refs
 * @property {boolean} required Whether some use of it is not optional
 */

/** A path of any platform with forward slashes. */
export const toPosix = (path) => path.replaceAll("\\", "/");
const fullName = (pkg) => (pkg.group ? `${pkg.group}/${pkg.name}` : pkg.name);
const hasDrive = (path) => /^[A-Za-z]:\//.test(path);
const isRooted = (path) => path.startsWith("/") || hasDrive(path);

/** The package name a specifier or a path below node_modules starts with. */
function leadingPackageName(specifier) {
  const parts = specifier.split("/");
  return parts[0].startsWith("@") ? parts.slice(0, 2).join("/") : parts[0];
}

/** The path below a directory, or undefined when it lies elsewhere. */
function pathBelow(path, dir) {
  const prefix = dir.endsWith("/") ? dir : `${dir}/`;
  const matches = hasDrive(prefix)
    ? path.toLowerCase().startsWith(prefix.toLowerCase())
    : path.startsWith(prefix);
  return matches ? path.slice(prefix.length) : undefined;
}

/** A module path with forward slashes and without a query. */
function modulePath(path) {
  const slashed = toPosix(path);
  const query = slashed.indexOf("?", slashed.lastIndexOf("/") + 1);
  return posix.normalize(query === -1 ? slashed : slashed.slice(0, query));
}

/** The folder of the package a path lies in, up to the last node_modules. */
function packageFolder(path) {
  const at = `/${path}`.lastIndexOf(`/${NODE_MODULES}`);
  if (at === -1) {
    return undefined;
  }
  const start = at + NODE_MODULES.length;
  const name = leadingPackageName(path.slice(start));
  return name
    ? {
        folder: path.slice(0, start) + name,
        name,
        parent: path.slice(0, Math.max(0, at - 1)),
      }
    : undefined;
}

function addPackage(lock, pkg) {
  const ref = pkg["bom-ref"];
  if (!lock.byRef.has(ref)) {
    lock.byRef.set(ref, pkg);
    const name = fullName(pkg);
    const named = lock.byName.get(name);
    if (named) {
      named.push(pkg);
    } else {
      lock.byName.set(name, [pkg]);
    }
  }
}

/** Name and version in a pnpm key such as `/@a/b@1.0.0(peer@2.0.0)`. */
function splitPnpmKey(key) {
  const text = (key.startsWith("/") ? key.slice(1) : key).split("(")[0];
  const lead = leadingPackageName(text);
  const at = lead.indexOf("@", 1);
  // Before lockfile version 6 a slash parts the two: `/@a/b/1.0.0_peer@2.0.0`
  const end = at > 0 ? at : lead.length;
  const version = text.slice(end + 1).split("_")[0];
  return end > 0 && version ? { name: text.slice(0, end), version } : undefined;
}

function findPnpmPackage(lock, name, version) {
  const named = lock.byName.get(name) || [];
  return (
    named.find((pkg) => pkg.version === version) ||
    // A git or tarball entry is keyed by its source and not by its version
    (version.includes(":") && named.length === 1 ? named[0] : undefined)
  );
}

async function loadPnpmLock(lock, scanRoot) {
  const documents = parseAllDocuments(readFileSync(lock.file, "utf8"));
  const content = documents.at(-1)?.toJS() || {};
  const manifest = join(dirname(lock.file), "package.json");
  if (isScanFile(manifest, scanRoot)) {
    const [project] = await parsePkgJson(manifest, true, true);
    if (project) {
      lock.root = { ...project, type: "application" };
    }
  }
  const parsed = await parsePnpmLock(
    lock.file,
    lock.root,
    [],
    {},
    {},
    {},
    scanRoot,
  );
  for (const pkg of parsed?.pkgList || []) {
    addPackage(lock, pkg);
  }
  for (const key of new Set([
    ...Object.keys(content.packages || {}),
    ...Object.keys(content.snapshots || {}),
  ])) {
    const parts = splitPnpmKey(key);
    const pkg = parts && findPnpmPackage(lock, parts.name, parts.version);
    if (!pkg) {
      continue;
    }
    for (const folder of [
      ...pnpmVirtualStoreDirNames(key),
      `${parts.name.replace("/", "+")}@${parts.version}`,
    ]) {
      lock.byStoreDir.set(folder, pkg);
    }
  }
  for (const folder of Object.keys(content.importers || {})) {
    if (folder === "." || posix.normalize(folder).startsWith("..")) {
      continue;
    }
    const memberManifest = join(dirname(lock.file), folder, "package.json");
    const [member] = isScanFile(memberManifest, scanRoot)
      ? await parsePkgJson(memberManifest, true, true)
      : [];
    if (member?.["bom-ref"]) {
      member.type = "library";
      addPackage(lock, member);
    }
    lock.members.set(posix.normalize(folder), member);
  }
  // Without workspaces, older lockfiles keep the root's lists at the top
  const importer = content.importers?.["."] || content;
  for (const field of [
    "devDependencies",
    "optionalDependencies",
    "dependencies",
  ]) {
    for (const [name, entry] of Object.entries(importer[field] || {})) {
      const spec = `${(typeof entry === "object" ? entry?.version : entry) ?? ""}`;
      if (spec.startsWith("link:")) {
        const member = lock.members.get(posix.normalize(spec.slice(5)));
        if (member) {
          lock.direct.set(name, member);
        }
        continue;
      }
      const version = spec.split("(")[0].split("_")[0];
      // `odd: is-odd@2.0.0` installs is-odd under another name
      const alias = version.includes(":") ? undefined : splitPnpmKey(version);
      const pkg = alias
        ? findPnpmPackage(lock, alias.name, alias.version)
        : findPnpmPackage(lock, name, version);
      if (pkg) {
        lock.direct.set(name, pkg);
      }
    }
  }
  return parsed?.dependenciesList;
}

async function loadNpmLock(lock, scanRoot, options) {
  const parsed = await parsePkgLock(lock.file, {
    ...options,
    // The tree comes from the lockfile, not from what is on disk
    deep: false,
    scanRoot,
  });
  const [root, ...packages] = parsed.pkgList;
  lock.root = root || lock.root;
  for (const pkg of packages) {
    addPackage(lock, pkg);
    const location = pkg.properties?.find(
      (property) => property.name === "internal:LocalNodeModulesPath",
    )?.value;
    if (!location) {
      continue;
    }
    const folder = toPosix(location);
    lock.byLocation.set(folder, pkg);
    if (!`/${folder}`.includes(`/${NODE_MODULES}`)) {
      lock.members.set(folder, pkg);
    } else if (folder.lastIndexOf(NODE_MODULES) === 0) {
      lock.direct.set(folder.slice(NODE_MODULES.length), pkg);
    }
  }
  return parsed.dependenciesList;
}

/**
 * Parse a lockfile into the lookups a bundle is matched with.
 *
 * @param {string} file package-lock.json, npm-shrinkwrap.json or pnpm-lock.yaml
 * @param {string} scanRoot Directory being scanned
 * @param {Object} [options] CLI options
 * @returns {Promise<BundleLock>} The parsed lockfile
 */
export async function loadBundleLockfile(file, scanRoot, options = {}) {
  const lock = {
    kind: basename(file) === "pnpm-lock.yaml" ? "pnpm" : "npm",
    file,
    dir: toPosix(realpathSync(dirname(file))),
    root: {
      group: "",
      name: basename(dirname(resolve(file))),
      type: "application",
    },
    byRef: new Map(),
    byName: new Map(),
    byLocation: new Map(),
    byStoreDir: new Map(),
    members: new Map(),
    direct: new Map(),
    dependencies: new Map(),
  };
  const dependencies =
    lock.kind === "pnpm"
      ? await loadPnpmLock(lock, scanRoot)
      : await loadNpmLock(lock, scanRoot, options);
  for (const { ref, dependsOn } of dependencies || []) {
    lock.dependencies.set(ref, [
      ...new Set([...(lock.dependencies.get(ref) || []), ...(dependsOn || [])]),
    ]);
  }
  return lock;
}

/** The package installed in a node_modules folder, or undefined. */
function packageInFolder(place, lock) {
  if (lock.kind === "npm") {
    return lock.byLocation.get(place.folder);
  }
  const store = place.parent.slice(place.parent.lastIndexOf("/") + 1);
  let pkg = lock.byStoreDir.get(store);
  if (!pkg) {
    const at = store.indexOf("@", 1);
    const suffix = at > 0 ? store.indexOf("_", at) : -1;
    pkg = suffix > 0 ? lock.byStoreDir.get(store.slice(0, suffix)) : undefined;
  }
  if (pkg) {
    return fullName(pkg) === place.name ? pkg : undefined;
  }
  // With the hoisted linker a folder names no version
  const named = lock.byName.get(place.name) || [];
  return `/${place.parent}/`.includes("/.pnpm/") || named.length !== 1
    ? undefined
    : named[0];
}

/**
 * Find what a module belongs to.
 *
 * @param {string} path Module path relative to the lockfile's directory, or one that could not be made so
 * @param {BundleLock} lock Lockfile the bundle was built from
 * @returns {{pkg?: Object, project?: boolean, gap?: string, sample?: string}} The package, the project itself, or the reason there is neither
 */
export function findModuleOwner(path, lock) {
  if (isRooted(path) || path === ".." || path.startsWith("../")) {
    return { gap: "outside-root", sample: path };
  }
  const place = packageFolder(path);
  if (place) {
    const pkg = packageInFolder(place, lock);
    return pkg ? { pkg } : { gap: "unmapped", sample: place.folder };
  }
  for (let dir = posix.dirname(path); dir !== "."; dir = posix.dirname(dir)) {
    if (lock.members.has(dir)) {
      const pkg = lock.members.get(dir);
      return pkg ? { pkg } : { project: true };
    }
  }
  return { project: true };
}

/** Every directory above a path, nearest first, the path included. */
function withParents(path) {
  const dirs = [path];
  while (posix.dirname(dirs.at(-1)) !== dirs.at(-1)) {
    dirs.push(posix.dirname(dirs.at(-1)));
  }
  return dirs;
}

/** The deepest directory that holds every one of the paths. */
function commonDirectory(paths) {
  let common = paths[0].split("/");
  for (const path of paths) {
    const parts = path.split("/");
    let shared = 0;
    while (shared < common.length && parts[shared] === common[shared]) {
      shared++;
    }
    common = common.slice(0, shared);
  }
  return common.join("/") || "/";
}

/**
 * The functions that may turn the paths of a build into paths relative to a
 * lockfile's directory. A build made on this machine names that directory. For
 * one made elsewhere every directory above its packages is a candidate, and
 * for relative paths every folder of the project a bundler may have run in.
 */
function pathMappers(paths, lock, metadataDir) {
  const rooted = paths.filter(isRooted);
  const mappers = [];
  if (rooted.length) {
    const here = rooted.some((path) => pathBelow(path, lock.dir) !== undefined);
    const packages = rooted
      .map((path) => `${path}`.split(`/${NODE_MODULES}`))
      .filter((parts) => parts.length > 1)
      .map((parts) => parts[0] || "/");
    const roots = here
      ? [lock.dir]
      : packages.length
        ? withParents(commonDirectory(packages))
        : [];
    for (const root of roots) {
      mappers.push({
        root,
        map: (path) =>
          isRooted(path) ? (pathBelow(path, root) ?? path) : path,
      });
    }
    return mappers;
  }
  const below = pathBelow(metadataDir, lock.dir);
  const folders = new Set([
    ".",
    ...(below ? withParents(below) : []),
    ...lock.members.keys(),
  ]);
  for (const folder of [...folders].slice(0, MAX_ROOT_CANDIDATES)) {
    mappers.push({
      root: posix.join(lock.dir, folder),
      map: (path) => posix.join(folder, path),
    });
  }
  return mappers;
}

/**
 * Choose the lockfile a bundle was built from: the one that accounts for the
 * most package folders the bundle names. Between equals, the one whose
 * project holds the bundle's own source files wins, then the one nearest to
 * the metadata.
 *
 * @param {import("../parsers/bundleMetadata.js").BundleModel} model Bundle
 * @param {BundleLock[]} locks Lockfiles found by the scan
 * @param {string} metadataDir Directory of the metadata file
 * @param {string} scanRoot Directory being scanned
 * @returns {{lock: BundleLock, root: string, map: (path: string) => string, matched: number, folders: number, ambiguous: boolean}|undefined} The choice with the number of package folders the bundle names and of those the lockfile accounts for; ambiguous when another choice is as good and gives other packages. Undefined without a lockfile
 */
export function chooseSourceLock(model, locks, metadataDir, scanRoot) {
  const paths = [
    ...new Set(
      [...model.modules.values()]
        .filter((module) => module.ships && module.path)
        .map((module) => modulePath(module.path)),
    ),
  ];
  const folders = new Map();
  const ownFiles = [];
  for (const path of paths) {
    const place = packageFolder(path);
    if (place) {
      folders.set(place.folder, path);
    } else if (ownFiles.length < MAX_FIRST_PARTY_CHECKS) {
      ownFiles.push(path);
    }
  }
  const metadata = toPosix(realpathSync(metadataDir));
  let best;
  for (const lock of locks) {
    for (const mapper of pathMappers(paths, lock, metadata)) {
      let matched = 0;
      const owners = [];
      for (const path of folders.values()) {
        const { pkg } = findModuleOwner(mapper.map(path), lock);
        matched += pkg ? 1 : 0;
        owners.push(pkg?.["bom-ref"]);
      }
      if (best && matched < best.matched) {
        continue;
      }
      const present = ownFiles.filter((path) => {
        const own = mapper.map(path);
        return (
          !isRooted(own) &&
          !own.startsWith("../") &&
          isScanFile(join(lock.dir, own), scanRoot)
        );
      }).length;
      const distance = pathBelow(`${metadata}/`, lock.dir)?.split("/").length;
      const candidate = {
        lock,
        root: mapper.root,
        map: mapper.map,
        matched,
        folders: folders.size,
        ambiguous: false,
        owners: owners.join("\n"),
        rank: [matched, present, -(distance ?? Number.MAX_SAFE_INTEGER)],
      };
      const order = best
        ? candidate.rank
            .map((value, i) => value - best.rank[i])
            .find((difference) => difference !== 0)
        : 1;
      if (order > 0) {
        best = candidate;
      } else if (order === undefined && candidate.owners !== best.owners) {
        best.ambiguous = true;
      }
    }
  }
  return best;
}

/** The entry of the package an importer id belongs to, created on first use. */
function usePackage(used, pkg, role, required) {
  const ref = pkg["bom-ref"];
  const entry = used.get(ref) || {
    pkg,
    roles: new Set(),
    files: new Set(),
    dependsOn: new Set(),
    required: false,
  };
  entry.roles.add(role);
  entry.required ||= required;
  used.set(ref, entry);
  return entry;
}

/** Add a package the bundle loads, with all it depends on. */
function useRuntimeTree(used, lock, pkg, required, files) {
  const direct = usePackage(used, pkg, "external", required);
  for (const file of files) {
    direct.files.add(file);
  }
  const stack = [[pkg["bom-ref"], required]];
  const visited = new Map();
  while (stack.length) {
    const [ref, needed] = stack.pop();
    if (visited.get(ref) || (visited.has(ref) && !needed)) {
      continue;
    }
    visited.set(ref, needed);
    const entry = used.get(ref);
    for (const childRef of lock.dependencies.get(ref) || []) {
      const child = lock.byRef.get(childRef);
      if (!child) {
        continue;
      }
      const childNeeded = needed && !isNpmOptionalDependency(child);
      usePackage(used, child, "external", childNeeded);
      entry.dependsOn.add(childRef);
      stack.push([childRef, childNeeded]);
    }
  }
}

/**
 * Resolve one bundle to packages and to the edges between them.
 *
 * @param {import("../parsers/bundleMetadata.js").BundleModel} model Bundle; what cannot be resolved is added to its gaps
 * @param {{lock: BundleLock, map: (path: string) => string}} source Lockfile the bundle was built from
 * @param {BundleLock|undefined} runtimeLock Lockfile the bundle is deployed with
 * @param {Map<string, UsedPackage>} used Packages found so far, by bom-ref; added to
 * @returns {{rootDependsOn: Set<string>, unresolved: Set<string>}} bom-refs the project's own modules import, and the names of externals without a package
 */
export function resolveBundle(model, source, runtimeLock, used) {
  // The owner of each module: a bom-ref, or null for the project itself
  const owners = new Map();
  const rootDependsOn = new Set();
  const unresolved = new Set();
  for (const [id, module] of model.modules) {
    if (!module.ships || !module.path) {
      continue;
    }
    const owner = findModuleOwner(
      source.map(modulePath(module.path)),
      source.lock,
    );
    if (owner.gap) {
      addBundleGap(model.gaps, owner.gap, 1, owner.sample);
      continue;
    }
    owners.set(id, owner.pkg ? owner.pkg["bom-ref"] : null);
    if (owner.pkg) {
      const entry = usePackage(used, owner.pkg, "bundled", true);
      for (const file of module.files) {
        entry.files.add(file);
      }
    }
  }
  for (const [id, external] of model.externals) {
    if (!external.ships) {
      continue;
    }
    const { request } = external;
    if (request === undefined) {
      addBundleGap(model.gaps, "global-external", 1, external.label);
      continue;
    }
    if (
      isBuiltin(request) ||
      request.startsWith(".") ||
      request.startsWith("#") ||
      isRooted(toPosix(request)) ||
      request.includes(":")
    ) {
      continue;
    }
    const name = leadingPackageName(request);
    const pkg = runtimeLock?.direct.get(name);
    if (!pkg) {
      // The bundle works without a package it only tries to load
      if (!external.optional) {
        addBundleGap(model.gaps, "unresolved-external", 1, name);
        unresolved.add(name);
      }
      continue;
    }
    owners.set(id, pkg["bom-ref"]);
    useRuntimeTree(
      used,
      runtimeLock,
      pkg,
      !external.optional && !isNpmOptionalDependency(pkg),
      external.files,
    );
  }
  for (const [id, owner] of owners) {
    if (!model.modules.has(id)) {
      continue;
    }
    const dependsOn =
      owner === null ? rootDependsOn : used.get(owner).dependsOn;
    // A module without an owner, such as a re-export that ships nothing,
    // passes its own imports on
    const stack = [...(model.imports.get(id) || [])];
    const visited = new Set(stack);
    while (stack.length) {
      const target = stack.pop();
      if (owners.has(target)) {
        const targetOwner = owners.get(target);
        if (targetOwner !== null && targetOwner !== owner) {
          dependsOn.add(targetOwner);
        }
        continue;
      }
      for (const next of model.imports.get(target) || []) {
        if (!visited.has(next)) {
          visited.add(next);
          stack.push(next);
        }
      }
    }
  }
  return { rootDependsOn, unresolved };
}

/**
 * Add the packages of a deployment lockfile that no bundle loads.
 *
 * @param {BundleLock} lock Lockfile a bundle is deployed with
 * @param {Map<string, UsedPackage>} used Packages found so far; added to
 */
export function addUnreferencedPackages(lock, used) {
  for (const [ref, pkg] of lock.byRef) {
    if (used.get(ref)?.roles.has("external")) {
      continue;
    }
    const isNew = !used.has(ref);
    const entry = usePackage(used, pkg, "unreferenced", false);
    // The edges of a bundled package are the ones its bundle shows
    if (isNew) {
      for (const childRef of lock.dependencies.get(ref) || []) {
        if (lock.byRef.has(childRef)) {
          entry.dependsOn.add(childRef);
        }
      }
    }
  }
}
