import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { parseToml } from "../core/toml.js";
import { reportUnparseableFile } from "../core/unparseableFile.js";
import { tryBuildPurl } from "../inventory/purl.js";
import { getLicenses } from "../inventory/spdx.js";
import { hexGitComponent } from "../parsers/hexGit.js";

/**
 * Gleam package parser.
 *
 * Gleam resolves dependencies through Hex, so packages are identified with the
 * registered `hex` purl type (`pkg:hex/<name>@<version>`). Two kinds of
 * dependency do not come from Hex: a git checkout carries its repository as
 * the `vcs_url` qualifier of the purl, and a package in a local directory gets
 * a `pkg:generic` purl.
 *
 * Two files are consulted:
 *   - `gleam.toml` is the manifest. It has the project name and version, and
 *     the requirements in `[dependencies]` and `[dev_dependencies]`. Before
 *     Gleam 1.15 the second table was spelled `[dev-dependencies]`, which
 *     Gleam still reads.
 *   - `manifest.toml` is the lock file that the Gleam build tool writes. It
 *     pins every resolved package and names the packages each one requires,
 *     but does not tell development requirements from the others.
 *
 * A requirement that the lock file does not resolve, which is all of them when
 * there is no lock file, is reported from the manifest without a version.
 */

const GLEAM_TARGETS = new Map([
  ["erlang", "erlang"],
  ["erl", "erlang"],
  ["javascript", "javascript"],
  ["js", "javascript"],
]);

const FULL_COMMIT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;

/**
 * Parse a Gleam project from its `gleam.toml` manifest and optional
 * `manifest.toml` lock.
 *
 * @param {string} gleamTomlFile Path to `gleam.toml`
 * @param {string} [manifestTomlFile] Path to `manifest.toml`, if present
 * @returns {{ pkgList: object[], dependencies: object[], rootInputs?: string[], localPackages?: Map<string, string>, parentComponent: object }}
 *   The packages, the edges between them, the bom-refs of the direct
 *   dependencies, the bom-ref of each local package by its directory, and the
 *   component of the project
 */
export function parseGleamProject(gleamTomlFile, manifestTomlFile) {
  const manifest = readTomlFile(gleamTomlFile);
  if (!manifest) {
    return { pkgList: [], dependencies: [], parentComponent: {} };
  }
  const requirements = declaredRequirements(manifest);
  const lock = manifestTomlFile ? readTomlFile(manifestTomlFile) : undefined;
  const lockedPackages = readLockedPackages(lock);
  const lockedNames = new Set(lockedPackages.map((pkg) => pkg.name));

  const directNames = new Set(requirements.keys());
  for (const name of Object.keys(asTable(lock?.requirements))) {
    directNames.add(name);
  }
  // A package that a runtime dependency also needs is a runtime package, even
  // when the project lists it under its development dependencies.
  const isDevRequirement = (name) => requirements.get(name)?.dev === true;
  const runtimeNames = reachableNames(
    [...directNames].filter((name) => !isDevRequirement(name)),
    lockedPackages,
  );
  const devNames = reachableNames(
    [...directNames].filter(isDevRequirement),
    lockedPackages,
  );
  const context = (name, srcFile) => ({
    direct: directNames.has(name),
    dev: devNames.has(name) && !runtimeNames.has(name),
    srcFile,
  });

  const pkgList = lockedPackages.map((pkg) =>
    gleamPackage(pkg, context(pkg.name, manifestTomlFile)),
  );
  for (const [name, { requirement }] of requirements) {
    if (!lockedNames.has(name)) {
      pkgList.push(gleamPackage(requirement, context(name, gleamTomlFile)));
    }
  }

  const refByName = new Map(pkgList.map((pkg) => [pkg.name, pkg["bom-ref"]]));
  const localPackages = new Map();
  for (const { name, source, path } of [
    ...lockedPackages,
    ...[...requirements.values()].map(({ requirement }) => requirement),
  ]) {
    if (source === "local" && path) {
      localPackages.set(
        resolve(dirname(gleamTomlFile), path),
        refByName.get(name),
      );
    }
  }
  return {
    pkgList,
    dependencies: lockedPackages.map((pkg) => ({
      ref: refByName.get(pkg.name),
      dependsOn: [
        ...new Set(
          pkg.requirements.map((name) => refByName.get(name)).filter(Boolean),
        ),
      ].sort(),
    })),
    rootInputs: [...directNames]
      .map((name) => refByName.get(name))
      .filter(Boolean),
    localPackages,
    parentComponent: projectComponent(manifest, gleamTomlFile),
  };
}

/**
 * Read a TOML file. A file that cannot be read or parsed is reported.
 *
 * @param {string} file Path of the file
 * @returns {object|undefined} Parsed document
 */
function readTomlFile(file) {
  try {
    return parseToml(readFileSync(file, "utf-8"));
  } catch (error) {
    reportUnparseableFile(file, "gleam", error);
    return undefined;
  }
}

/**
 * @param {unknown} value Value of a TOML document
 * @returns {object} The value when it is a table, otherwise an empty one
 */
function asTable(value) {
  return value && typeof value === "object" && !Array.isArray(value)
    ? value
    : {};
}

/**
 * @param {unknown} value Value of a TOML document
 * @returns {string|undefined} The value when it is a string with any text
 */
function asText(value) {
  return typeof value === "string" && value.trim() ? value : undefined;
}

/**
 * @param {unknown} value Value of a TOML document
 * @returns {string[]} The strings of an array, and none for any other value
 */
function asTextList(value) {
  return Array.isArray(value) ? value.filter(asText) : [];
}

/**
 * Build the component of the project that a gleam.toml describes.
 *
 * @param {object} manifest Parsed gleam.toml
 * @param {string} gleamTomlFile Path to gleam.toml
 * @returns {object} Component, empty when the project has no name
 */
function projectComponent(manifest, gleamTomlFile) {
  const name = asText(manifest.name);
  if (!name) {
    return {};
  }
  const version = asText(manifest.version);
  const target = GLEAM_TARGETS.get(manifest.target);
  const licences = asTextList(manifest.licences ?? manifest.licenses);
  return {
    type: "application",
    name,
    ...(version ? { version } : {}),
    description: asText(manifest.description) || `Gleam project: ${name}`,
    ...(licences.length
      ? { licenses: getLicenses({ license: licences }) }
      : {}),
    properties: [
      { name: "internal:SrcFile", value: gleamTomlFile },
      ...(target ? [{ name: "cdx:gleam:target", value: target }] : []),
    ],
  };
}

/**
 * The requirements a gleam.toml declares. A value is a version range, or a
 * table with `version` for a Hex package, `git`, `ref` and optionally `path`
 * for a git repository, or `path` alone for a local directory.
 *
 * Gleam refuses a package that is in both dependency tables. It is taken to be
 * a runtime dependency here.
 *
 * @param {object} manifest Parsed gleam.toml
 * @returns {Map<string, {dev: boolean, requirement: object}>} Requirement of
 *   each package, in the form that `gleamPackage` takes
 */
function declaredRequirements(manifest) {
  const requirements = new Map();
  for (const [table, dev] of [
    [manifest.dependencies, false],
    [manifest.dev_dependencies, true],
    [manifest["dev-dependencies"], true],
  ]) {
    for (const [name, value] of Object.entries(asTable(table))) {
      if (!asText(name) || requirements.has(name)) {
        continue;
      }
      const { git, ref, path } = asTable(value);
      const requirement = { name };
      if (git !== undefined) {
        // The ref may be a branch, a tag or a short commit. Only a full commit
        // is known to name one state of the repository.
        Object.assign(requirement, {
          source: "git",
          repo: git,
          commit: ref,
          path,
        });
      } else if (path !== undefined) {
        Object.assign(requirement, { source: "local", path: asText(path) });
      }
      requirements.set(name, { dev, requirement });
    }
  }
  return requirements;
}

/**
 * The packages of a manifest.toml, without the entries that have no name.
 *
 * @param {object|undefined} lock Parsed manifest.toml
 * @returns {object[]} Packages whose `requirements` and `build_tools` are lists
 *   of strings
 */
function readLockedPackages(lock) {
  const packages = new Map();
  for (const pkg of Array.isArray(lock?.packages) ? lock.packages : []) {
    const name = asText(asTable(pkg).name);
    if (!name || packages.has(name)) {
      continue;
    }
    packages.set(name, {
      name,
      version: asText(pkg.version),
      source: asText(pkg.source),
      repo: pkg.repo,
      commit: pkg.commit,
      path: asText(pkg.path),
      checksum: pkg.outer_checksum,
      requirements: asTextList(pkg.requirements),
      build_tools: asTextList(pkg.build_tools),
    });
  }
  return [...packages.values()];
}

/**
 * The name, version, purl and bom-ref of a package.
 *
 * Only a package from Hex gets a `pkg:hex` purl without a `vcs_url`, since that
 * names the package of the registry. A package from elsewhere whose repository
 * is unknown or cannot be published gets a `pkg:generic` purl.
 *
 * @param {object} pkg Package of the lock file or requirement of the manifest
 * @returns {object} Component fields
 */
function gleamIdentity({ name, version, source, repo, commit, path }) {
  if (source === "git") {
    const revision = asText(commit);
    return hexGitComponent({
      name,
      commit: FULL_COMMIT.test(revision) ? revision : undefined,
      url: repo,
      subpath: path,
    });
  }
  const type = !source || source === "hex" ? "hex" : "generic";
  const purl = tryBuildPurl({ type, name, version });
  return {
    name,
    ...(version ? { version } : {}),
    ...(purl
      ? { purl, "bom-ref": decodeURIComponent(purl) }
      : { "bom-ref": `library:${name}:${version || ""}` }),
  };
}

/**
 * Build a component-like package record for a Gleam dependency.
 *
 * Scope reflects CycloneDX semantics: packages that only development needs are
 * `optional`, everything else is `required`. The direct/transitive distinction
 * is recorded as a property because it is useful for triage but is not a
 * CycloneDX scope.
 *
 * @param {object} pkg Package of the lock file or requirement of the manifest
 * @param {object} context Place of the package in the project
 * @param {boolean} context.direct Whether the project itself requires it
 * @param {boolean} context.dev Whether only development needs it
 * @param {string} context.srcFile File the package was read from
 * @returns {object} Package record
 */
function gleamPackage(pkg, { direct, dev, srcFile }) {
  const properties = [
    { name: "internal:SrcFile", value: srcFile },
    {
      name: "cdx:gleam:dependency",
      value: direct ? "direct" : "transitive",
    },
  ];
  if (dev) {
    properties.push({ name: "cdx:gleam:scope", value: "development" });
  }
  if (["git", "local"].includes(pkg.source)) {
    properties.push({ name: "cdx:gleam:source", value: pkg.source });
  }
  if (pkg.build_tools?.length) {
    properties.push({
      name: "cdx:gleam:build_type",
      value: pkg.build_tools.join(","),
    });
  }
  const component = {
    ...gleamIdentity(pkg),
    type: "library",
    scope: dev ? "optional" : "required",
    properties,
  };
  // The checksum is the SHA-256 of the tarball that the Hex registry serves.
  if (
    (!pkg.source || pkg.source === "hex") &&
    /^[0-9a-f]{64}$/i.test(asText(pkg.checksum) || "")
  ) {
    component._integrity = `sha256-${pkg.checksum.toLowerCase()}`;
  }
  return component;
}

/**
 * The names reachable from a set of root names through the `requirements` of
 * each package, with the roots themselves.
 *
 * @param {string[]} roots Starting package names
 * @param {Array<{name: string, requirements: string[]}>} packages Lock packages
 * @returns {Set<string>} All reachable names
 */
function reachableNames(roots, packages) {
  const byName = new Map(packages.map((pkg) => [pkg.name, pkg]));
  const visited = new Set();
  const stack = [...roots];
  while (stack.length) {
    const current = stack.pop();
    if (visited.has(current)) {
      continue;
    }
    visited.add(current);
    for (const name of byName.get(current)?.requirements || []) {
      if (!visited.has(name)) {
        stack.push(name);
      }
    }
  }
  return visited;
}
