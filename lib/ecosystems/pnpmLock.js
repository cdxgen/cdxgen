/**
 * The shapes of a pnpm lockfile, read into the one the rest of cdxgen uses.
 *
 * A lockfile in format v13 (`lockfile.format: v13`, pnpm 12 and later) says
 * what one in format v9 does, in other places. `projects` holds the importers.
 * A dependency whose version follows from its specifier is the specifier
 * alone. An entry of `packages` carries its integrity and its dependencies
 * itself, and lists its sets of peers under `snapshots`. `settings` holds the
 * catalogs and the patches. pnpm's own reader is the reference:
 * https://github.com/pnpm/pnpm/tree/main/pnpm/crates/lockfile/src/next_format
 */
import { parse, satisfies, validRange } from "semver";

const DEPENDENCY_FIELDS = [
  "dependencies",
  "devDependencies",
  "optionalDependencies",
  "peerDependencies",
];

const isMap = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);

/** Entries of a map in the lockfile, none for anything else. */
const entriesOf = (map) => (isMap(map) ? Object.entries(map) : []);

/** A version or a path as text. YAML reads an unquoted `1.0` as a number. */
function textOf(value) {
  return typeof value === "string"
    ? value
    : typeof value === "number"
      ? String(value)
      : undefined;
}

/**
 * Whether cdxgen knows the layout of a lockfile version. pnpm numbered its
 * formats up to 9 and then took the number of the pnpm major that writes the
 * format by default, which is 13.
 *
 * @param {number} version `lockfileVersion` as a number
 * @returns {boolean} False for a version newer than those, or between them
 */
export function isKnownPnpmLockVersion(version) {
  return !(version >= 10) || Math.floor(version) === 13;
}

/**
 * Cut the peers and the patch hash off a lock key or a version, which pnpm
 * writes as groups in parentheses at the end: `a@1.0.0(b@2.0.0(c@3.0.0))`.
 * A path may hold parentheses of its own. pnpm ends such a path with a slash
 * (`file:my(app)/`), so only groups that end the text are cut.
 *
 * @param {string} text Lock key or version
 * @returns {string} The text in front of the groups
 */
export function stripPnpmPeerGroups(text) {
  let end = text.length;
  while (text[end - 1] === ")") {
    let depth = 0;
    let at = end - 1;
    for (; at >= 0; at--) {
      if (text[at] === ")") {
        depth++;
      } else if (text[at] === "(" && --depth === 0) {
        break;
      }
    }
    if (at < 1) {
      break;
    }
    end = at;
  }
  return text.slice(0, end);
}

/**
 * Split `name@rest` at the @ that ends the name, which is not the one a scope
 * begins with.
 *
 * @param {string} text Lock key, alias or `npm:` target
 * @returns {string[]} The name, and the rest where there is one
 */
export function splitPnpmName(text) {
  const at = text.indexOf("@", 1);
  return at < 0 ? [text] : [text.slice(0, at), text.slice(at + 1)];
}

/** v13 writes the `runtime:` protocol of v9 as `tool:`. */
function runtimeSpelled(text) {
  if (text.startsWith("tool:")) {
    return `runtime:${text.slice("tool:".length)}`;
  }
  const [name, rest] = splitPnpmName(text);
  return rest?.startsWith("tool:") ? `${name}@${runtimeSpelled(rest)}` : text;
}

/**
 * Index paths by package name. A name that two paths claim stands for neither.
 *
 * @param {string[][]} claims Name and path pairs
 * @returns {Map<string, string|undefined>} Path by name
 */
function pathsByName(claims) {
  const paths = new Map();
  for (const [name, path] of claims) {
    paths.set(name, paths.has(name) ? undefined : path);
  }
  return paths;
}

/**
 * The path from one project to another. Both are relative to the lockfile and
 * may lead out of its directory, as in a Rush repository.
 *
 * @param {string} from Path of the project that has the dependency
 * @param {string} to Path of the project it links to
 * @returns {string} Relative path with forward slashes
 */
function pathBetween(from, to) {
  const segments = (path) =>
    path.split("/").filter((segment) => segment && segment !== ".");
  const base = segments(from);
  const target = segments(to);
  let common = 0;
  while (common < base.length && base[common] === target[common]) {
    common++;
  }
  return (
    [...base.slice(common).map(() => ".."), ...target.slice(common)].join(
      "/",
    ) || "."
  );
}

/**
 * The version that follows from the specifier of a project's dependency, where
 * pnpm wrote no version next to it.
 *
 * @param {string} name Name the dependency is installed under
 * @param {string} specifier Specifier as the lockfile records it
 * @param {Object} known What a specifier can refer to: `catalogs`, the paths of
 *   the `injected` packages and of the `linked` projects by name, and the
 *   project's own path, `from`
 * @returns {string|undefined} The version as v9 writes it, or undefined when
 *   none follows
 */
function impliedVersion(name, specifier, known) {
  if (specifier.startsWith("workspace:")) {
    // Without a range, the target is the range of the dependency's own name
    const [target, range] = splitPnpmName(specifier.slice("workspace:".length));
    const project = range === undefined ? name : target;
    const injected = known.injected.get(project);
    if (injected !== undefined) {
      return project === name
        ? `file:${injected}`
        : `${project}@file:${injected}`;
    }
    const linked = known.linked.get(project);
    return linked === undefined
      ? undefined
      : `link:${pathBetween(known.from, linked)}`;
  }
  if (specifier.startsWith("catalog:")) {
    const catalog = specifier.slice("catalog:".length).trim() || "default";
    const entry = known.catalogs?.[catalog]?.[name];
    const pinned = textOf(entry?.specifier ?? entry);
    const version = textOf(entry?.version);
    if (!pinned?.startsWith("npm:")) {
      return version ?? pinned;
    }
    const [target, range] = splitPnpmName(pinned.slice("npm:".length));
    return `${target}@${version ?? range}`;
  }
  return specifier.startsWith("npm:")
    ? specifier.slice("npm:".length)
    : specifier;
}

function readProject(project, known) {
  const importer = {};
  for (const [field, declared] of entriesOf(project)) {
    if (!field.toLowerCase().endsWith("dependencies")) {
      continue;
    }
    importer[field] = Object.fromEntries(
      entriesOf(declared).flatMap(([name, entry]) => {
        const written = textOf(entry?.specifier ?? entry);
        if (written === undefined) {
          return [];
        }
        const specifier = runtimeSpelled(written);
        const version =
          textOf(entry.version) ?? impliedVersion(name, specifier, known);
        return version === undefined
          ? []
          : [[name, { specifier, version: runtimeSpelled(version) }]];
      }),
    );
  }
  return importer;
}

/** The versions of a dependency map. An entry may be a declaration alone. */
function readVersions(dependencies) {
  return entriesOf(dependencies).flatMap(([name, entry]) => {
    const version = textOf(entry?.version ?? entry);
    return version === undefined ? [] : [[name, runtimeSpelled(version)]];
  });
}

/**
 * The v9 snapshots of a `packages` entry, one for each set of peers. A key
 * names the bound peers as v9 does, but not the peers of those peers.
 *
 * @param {string} key Key of the entry, `name@version`
 * @param {Object} entry The entry
 * @returns {Array[]} Key and snapshot pairs
 */
function readSnapshots(key, entry) {
  const listed = Array.isArray(entry.snapshots) ? entry.snapshots : [];
  const variants = listed.length ? listed : [{}];
  const keys = new Set();
  return variants.map((variant) => {
    const bound = [entry, variant].flatMap((holder) =>
      entriesOf(holder?.peerDependencies).filter(([, peer]) => peer?.version),
    );
    // `below` marks a peer that a dependency further down declares
    const peers = (optional) =>
      Object.fromEntries(
        bound.filter(
          ([name, peer]) =>
            !peer.below &&
            Boolean(entry.peerDependencies?.[name]?.optional) === optional,
        ),
      );
    const merged = (field, ownPeers) =>
      Object.fromEntries(
        [entry[field], variant?.[field], ownPeers].flatMap(readVersions),
      );
    const suffix = readVersions(Object.fromEntries(bound))
      .sort(([a], [b]) => (a < b ? -1 : 1))
      .map(([name, version]) =>
        version.indexOf("@", 1) > 0 ? `(${version})` : `(${name}@${version})`,
      )
      .join("");
    let snapshotKey = `${key}${suffix}`;
    for (let copy = 2; keys.has(snapshotKey); copy++) {
      snapshotKey = `${key}${suffix}(${copy})`;
    }
    keys.add(snapshotKey);
    const snapshot = {
      dependencies: merged("dependencies", peers(false)),
      optionalDependencies: merged("optionalDependencies", peers(true)),
    };
    if (entry.optional || variant?.optional) {
      snapshot.optional = true;
    }
    return [snapshotKey, snapshot];
  });
}

/**
 * Give a parsed pnpm lockfile document the shape of format v9.
 *
 * @param {Object} lock Parsed lockfile document, or the boot document in front
 *   of it
 * @returns {Object} The same document unless it is in format v13
 */
export function toPnpmLockV9(lock) {
  // node_modules/.pnpm/lock.yaml keeps the v9 shape under the new version, so
  // the shape decides and not the version alone
  if (!(Number.parseFloat(lock?.lockfileVersion) >= 10) || lock.importers) {
    return lock;
  }
  const { catalogs, patchedDependencies } = lock.settings || {};
  const packages = [];
  const snapshots = [];
  for (const [writtenKey, written] of entriesOf(lock.packages)) {
    const key = runtimeSpelled(writtenKey);
    const entry = isMap(written) ? written : {};
    const {
      dependencies: _dependencies,
      optionalDependencies: _optionalDependencies,
      peerDependencies: _peerDependencies,
      snapshots: _snapshots,
      optional: _optional,
      integrity,
      ...metadata
    } = entry;
    if (integrity) {
      metadata.resolution = { ...entry.resolution, integrity };
    }
    packages.push([key, metadata]);
    snapshots.push(...readSnapshots(key, entry));
  }
  const projects = entriesOf(lock.projects);
  const injected = pathsByName(
    packages.flatMap(([key]) => {
      const [name, version] = splitPnpmName(key);
      return version?.startsWith("file:")
        ? [[name, version.slice("file:".length)]]
        : [];
    }),
  );
  const linked = pathsByName(
    projects.flatMap(([path, project]) =>
      typeof project?.name === "string" ? [[project.name, path]] : [],
    ),
  );
  return {
    ...lock,
    catalogs,
    patchedDependencies,
    importers: Object.fromEntries(
      projects.map(([path, project]) => [
        path,
        readProject(project, { catalogs, injected, linked, from: path }),
      ]),
    ),
    packages: Object.fromEntries(packages),
    snapshots: Object.fromEntries(snapshots),
  };
}

/** The dependency maps of an entry or an importer, with text for versions. */
function cleanDependencies(holder, toEntry) {
  const cleaned = isMap(holder) ? { ...holder } : {};
  for (const field of DEPENDENCY_FIELDS) {
    if (field in cleaned) {
      cleaned[field] = Object.fromEntries(
        entriesOf(cleaned[field]).flatMap(([name, value]) => {
          const version = textOf(value?.version ?? value);
          return version ? [[name, toEntry(version, value)]] : [];
        }),
      );
    }
  }
  return cleaned;
}

/**
 * Read a lockfile document of any version into maps the parser can rely on.
 * Every importer is under `importers`, also that of a project without a
 * workspace, whose lists older formats keep at the top. A section, an entry or
 * a dependency that is not what pnpm writes is left out, so a damaged lockfile
 * costs what is damaged and not the whole BOM.
 *
 * @param {Object} document Parsed lockfile document
 * @returns {Object} Lockfile with `importers`, `packages` and `snapshots`. A
 *   dependency of an importer is `{specifier, version}`, any other a version
 */
export function normalizePnpmLock(document) {
  const lock = isMap(document) ? toPnpmLockV9(document) : {};
  const entries = (section) =>
    Object.fromEntries(
      entriesOf(section).map(([key, entry]) => [
        key,
        cleanDependencies(entry, (version) => version),
      ]),
    );
  const importers = isMap(lock.importers)
    ? lock.importers
    : DEPENDENCY_FIELDS.some((field) => isMap(lock[field]))
      ? {
          ".": Object.fromEntries(
            DEPENDENCY_FIELDS.map((field) => [field, lock[field]]),
          ),
        }
      : {};
  return {
    ...lock,
    importers: Object.fromEntries(
      Object.entries(importers).map(([path, importer]) => [
        path,
        cleanDependencies(importer, (version, value) => ({
          specifier: value?.specifier,
          version,
        })),
      ]),
    ),
    packages: entries(lock.packages),
    snapshots: entries(lock.snapshots),
  };
}

/**
 * Index `patchedDependencies` of a lockfile. A key names one version, a range
 * of versions, or the package alone, and pnpm prefers them in that order. pnpm
 * 9 and 10 record `{hash, path}` where later versions record the hash.
 *
 * @param {Object} patchedDependencies The section of the lockfile
 * @returns {(name: string, version: string) => {key: string, hash: string, path: string|undefined}|undefined}
 *   Finds the patch applied to a package
 */
export function indexPnpmPatches(patchedDependencies) {
  const patches = new Map();
  const ranges = [];
  for (const [key, value] of entriesOf(patchedDependencies)) {
    const hash = textOf(value?.hash ?? value);
    if (!hash) {
      continue;
    }
    const patch = { key, hash, path: textOf(value?.path) };
    const [name, range] = splitPnpmName(key);
    if (range !== undefined && !parse(range) && validRange(range)) {
      ranges.push({ name, range, patch });
    }
    patches.set(key, patch);
  }
  return (name, version) =>
    patches.get(`${name}@${version}`) ||
    ranges.find(
      (entry) => entry.name === name && satisfies(version, entry.range),
    )?.patch ||
    patches.get(name);
}
