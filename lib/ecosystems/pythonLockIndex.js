import { isDeepStrictEqual } from "node:util";

import { satisfiesPep440Constraint } from "../parsers/pep440.js";

// The most locked versions of one package that are considered for a
// dependency which does not state the version it means. A package is locked
// once per range of Python versions or platforms, so a real lock file holds a
// handful; without a bound, a crafted one costs versions x dependencies.
const MAX_CANDIDATES = 64;

// The keys, besides the version, that tell apart the entries of one package
// in uv.lock (`source`) and in pylock.toml (the others).
const SOURCE_KEYS = ["source", "index", "vcs", "directory", "archive"];

const PYTHON_VERSION_CLAUSE =
  /^python_version\s*(==|!=|<=|>=|<|>|~=)\s*(['"])([0-9.*]+)\2$/;

const PYTHON_VERSIONS = [
  "2.7",
  ...Array.from({ length: 40 }, (_, minor) => `3.${minor}`),
];

/**
 * The Python versions an environment marker leaves possible, as far as its
 * `python_version` clauses say. Every other clause is taken as possibly true,
 * and a marker with parentheses is not read, so the answer errs towards
 * keeping a version.
 *
 * @param {string} marker PEP 508 environment marker
 * @returns {string[]} The Python versions, such as `3.11`
 */
function possiblePythonVersions(marker) {
  if (typeof marker !== "string" || /[()]/.test(marker)) {
    return PYTHON_VERSIONS;
  }
  const alternatives = marker
    .replace(/\s+/g, " ")
    .split(" or ")
    .map((alternative) =>
      alternative
        .split(" and ")
        .map((clause) => PYTHON_VERSION_CLAUSE.exec(clause.trim()))
        .filter(Boolean)
        .map((match) => `${match[1]}${match[3]}`)
        .join(","),
    );
  return PYTHON_VERSIONS.filter((version) =>
    alternatives.some(
      (constraint) => satisfiesPep440Constraint(version, constraint) !== false,
    ),
  );
}

/**
 * The parts of a list that satisfy a condition, or the whole list when none
 * does. A lock file that contradicts itself still gets its edges.
 *
 * @param {Object[]} candidates List to narrow
 * @param {Function} condition Condition
 * @returns {Object[]} The narrowed list
 */
function narrow(candidates, condition) {
  if (candidates.length < 2) {
    return candidates;
  }
  const kept = candidates.filter(condition);
  return kept.length ? kept : candidates;
}

/**
 * The packages of a python lock file, looked up by the dependencies that name
 * them. One package can be locked at several versions, each for its own range
 * of Python versions or platforms.
 */
export class PythonLockIndex {
  #byName = new Map();
  #byVersion = new Map();
  #normalizeName;

  /**
   * @param {Function} normalizeName Normalises a package name for comparison
   */
  constructor(normalizeName) {
    this.#normalizeName = normalizeName;
  }

  /**
   * Add a package entry of the lock file.
   *
   * @param {Object} entry Package entry
   * @param {string} ref The bom-ref of the package
   */
  add(entry, ref) {
    const name = this.#normalizeName(entry.name);
    if (!name) {
      return;
    }
    const candidate = {
      ref,
      entry,
      marker: entry.markers ?? entry.marker,
    };
    for (const [index, key] of [
      [this.#byName, name],
      [this.#byVersion, `${name} ${entry.version}`],
    ]) {
      if (index.has(key)) {
        index.get(key).push(candidate);
      } else {
        index.set(key, [candidate]);
      }
    }
  }

  /**
   * Whether a package is locked at more than one version.
   *
   * @param {string} name Package name
   * @returns {boolean} true when it is
   */
  hasSeveralVersions(name) {
    const candidates = this.#byName.get(this.#normalizeName(name));
    return !!candidates?.some((c) => c.ref !== candidates[0].ref);
  }

  /**
   * The locked packages a dependency can resolve to.
   *
   * uv.lock and pylock.toml state the version, or the source of a package
   * without one, whenever a name alone is ambiguous. poetry.lock and pdm.lock
   * record the constraint the depending package declares, so every version
   * that satisfies it is returned, except those locked for Python versions
   * the depending package or the dependency excludes.
   *
   * @param {Object} dependency Dependency
   * @param {string} dependency.name Package name
   * @param {string} [dependency.version] The locked version it names
   * @param {string} [dependency.constraint] Version constraint
   * @param {string} [dependency.marker] Environment marker
   * @param {Object} [dependent] Package entry the dependency belongs to
   * @returns {string[]} The bom-refs, without duplicates
   */
  resolve(dependency, dependent) {
    const name = this.#normalizeName(dependency.name);
    let candidates = this.#byName.get(name);
    if (!candidates) {
      // An import name such as `yaml` for the distribution `pyyaml`
      candidates = this.#byName.get(`py${name}`) || [];
    } else if (candidates.length > 1 && dependency.version !== undefined) {
      candidates = this.#byVersion.get(`${name} ${dependency.version}`) || [];
    }
    candidates = candidates.slice(0, MAX_CANDIDATES);
    for (const key of SOURCE_KEYS) {
      if (dependency[key] !== undefined) {
        candidates = narrow(candidates, ({ entry }) =>
          isDeepStrictEqual(entry[key], dependency[key]),
        );
      }
    }
    if (dependency.version === undefined && candidates.length > 1) {
      candidates = narrow(
        candidates,
        ({ entry }) =>
          satisfiesPep440Constraint(
            entry.version,
            dependency.constraint ?? "",
          ) !== false,
      );
      const possible = [
        dependency.marker,
        dependent?.markers ?? dependent?.marker,
      ].map((marker) => new Set(possiblePythonVersions(marker)));
      candidates = narrow(candidates, ({ marker }) =>
        possiblePythonVersions(marker).some((version) =>
          possible.every((versions) => versions.has(version)),
        ),
      );
    }
    return [...new Set(candidates.map(({ ref }) => ref))];
  }
}
