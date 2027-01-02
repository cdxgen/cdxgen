/**
 * Dependencies between the packages installed in an image, read from the
 * metadata each package was installed with: the package.json of an npm package
 * and the METADATA of a Python distribution.
 *
 * Both name what a package needs, not which copy it gets. That is looked up the
 * way the runtime does, among the packages that were found. A dependency that
 * is not there, or cannot be told apart, gives no edge.
 */
import { lstatSync, realpathSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";

import { realPathWithin } from "../core/boundedFile.js";
import {
  normalizePep503Name,
  splitRequirementMarker,
} from "./parsers-python.js";

/**
 * Turn pairs of bom-refs into CycloneDX dependencies.
 *
 * @param {Iterable<[string|undefined, string|undefined]>} pairs What depends on
 *   what. A pair that lacks a side or names one package twice is left out
 * @returns {Object[]} One entry for each package that depends on another
 */
function toDependencies(pairs) {
  const targets = new Map();
  for (const [from, to] of pairs) {
    if (from && to && from !== to) {
      targets.set(from, (targets.get(from) ?? new Set()).add(to));
    }
  }
  return [...targets].map(([ref, dependsOn]) => ({
    ref,
    dependsOn: [...dependsOn].sort(),
  }));
}

/**
 * List the packages an npm package can load at run time. Those needed for its
 * development are not installed with it, so finding one is a coincidence.
 *
 * @param {Object} manifest Parsed package.json
 * @returns {string[]} Names as they are written in node_modules
 */
export function npmRuntimeDependencies(manifest) {
  const names = new Set();
  for (const field of [
    "dependencies",
    "optionalDependencies",
    "peerDependencies",
  ]) {
    const listed = manifest?.[field];
    for (const name of Object.keys(
      listed && typeof listed === "object" ? listed : {},
    )) {
      if (/^(?:@[\w.~-]+\/)?\w[\w.~-]*$/.test(name)) {
        names.add(name);
      }
    }
  }
  return [...names];
}

/**
 * Link npm packages to the copies of their dependencies that Node.js loads: the
 * one in the node_modules of the package itself, else the one in the nearest
 * directory above it.
 *
 * @param {{file: string, component: Object, requires: string[]}[]} installed
 *   Packages with the path of their package.json
 * @param {string} root Directory that was scanned. Nothing above it is read
 * @returns {Object[]} CycloneDX dependencies
 */
export function linkInstalledNpmPackages(installed, root) {
  const packages = new Map(
    installed.map(({ file, component }) => [
      dirname(resolve(file)),
      component["bom-ref"],
    ]),
  );
  // The directory above a scanned node_modules is where its names resolve.
  const top = resolve(
    root,
    basename(resolve(root)) === "node_modules" ? ".." : ".",
  );
  let realRoot;
  // pnpm and workspaces keep a package elsewhere and link to it.
  const findLinked = (directory) => {
    const isLink = lstatSync(directory, {
      throwIfNoEntry: false,
    })?.isSymbolicLink();
    const target = isLink ? realPathWithin(directory, root) : undefined;
    if (!target) {
      return undefined;
    }
    realRoot ??= realpathSync(root);
    return packages.get(resolve(root, relative(realRoot, target)));
  };
  const candidates = new Map();
  const find = (directory) => {
    if (!candidates.has(directory)) {
      candidates.set(
        directory,
        packages.get(directory) ?? findLinked(directory),
      );
    }
    return candidates.get(directory);
  };
  const resolveFrom = (start, name) => {
    let directory = start;
    for (;;) {
      if (basename(directory) !== "node_modules") {
        const found = find(join(directory, "node_modules", name));
        if (found) {
          return found;
        }
      }
      if (directory === top || directory === dirname(directory)) {
        return undefined;
      }
      directory = dirname(directory);
    }
  };
  return toDependencies(
    installed.flatMap(({ file, component, requires }) =>
      requires.map((name) => [
        component["bom-ref"],
        resolveFrom(dirname(resolve(file)), name),
      ]),
    ),
  );
}

// What a marker sees in an image: CPython on Linux.
const LINUX_ENVIRONMENT = {
  implementation_name: "cpython",
  os_name: "posix",
  platform_python_implementation: "CPython",
  platform_system: "Linux",
  sys_platform: "linux",
};
const MARKER_TOKEN =
  /\s*(?:([()])|([<>=!~]{1,3})|"([^"]*)"|'([^']*)'|([A-Za-z_][\w.]*))/y;
const MAX_MARKER_DEPTH = 20;
const FLIPPED = { "<": ">", "<=": ">=", ">": "<", ">=": "<=" };

function compareMarkerVersion(variable, operator, literal, [major, minor]) {
  const match = /^(\d{1,5})(?:\.(\d{1,5}))?(\.\d{1,5})?$/.exec(literal);
  if (!match) {
    return undefined;
  }
  const order = major - Number(match[1]) || minor - Number(match[2] ?? 0);
  // The directory of an environment tells no patch version.
  if (!order && (match[3] || variable === "python_full_version")) {
    return undefined;
  }
  return {
    "<": order < 0,
    "<=": order <= 0,
    ">": order > 0,
    ">=": order >= 0,
    "==": order === 0,
    "!=": order !== 0,
  }[operator];
}

function compareMarker(left, operator, right, environment) {
  let [variable, literal] = [left.name, right.text];
  if (!variable) {
    [variable, literal] = [right.name, left.text];
    operator = FLIPPED[operator] ?? operator;
  }
  // Nothing tells whether an extra was asked for.
  if (/^(?:extras?|dependency_groups)$/.test(variable ?? "")) {
    return operator === "!=" || operator === "not in";
  }
  if (literal === undefined) {
    return undefined;
  }
  if (variable === "python_version" || variable === "python_full_version") {
    return environment.python
      ? compareMarkerVersion(variable, operator, literal, environment.python)
      : undefined;
  }
  const value = Object.hasOwn(environment, variable)
    ? environment[variable]
    : undefined;
  if (value === undefined) {
    return undefined;
  }
  const isIn = left.name ? literal.includes(value) : value.includes(literal);
  return {
    "==": value === literal,
    "!=": value !== literal,
    in: isIn,
    "not in": !isIn,
  }[operator];
}

/**
 * Whether the environment marker of a Python requirement holds for an installed
 * distribution. An extra counts as not asked for, since the metadata does not
 * tell.
 *
 * @param {string} marker Environment marker of PEP 508
 * @param {Object} [environment] Values of the marker variables that are known,
 *   and `python` with the major and minor version
 * @returns {boolean|undefined} undefined when it depends on something unknown.
 *   A marker that cannot be read does not hold
 */
export function evaluateMarker(marker, environment = {}) {
  const tokens = [];
  MARKER_TOKEN.lastIndex = 0;
  const text = marker.trim();
  while (MARKER_TOKEN.lastIndex < text.length) {
    const match = MARKER_TOKEN.exec(text);
    if (!match) {
      return false;
    }
    const [, bracket, operator, double, single, word] = match;
    tokens.push({
      symbol: bracket ?? operator ?? (/^(?:and|or|in|not)$/.test(word) && word),
      name: word,
      text: double ?? single,
    });
  }
  let at = 0;
  const take = (symbol) => tokens[at]?.symbol === symbol && ++at > 0;
  const fail = () => {
    throw new SyntaxError("not a marker");
  };
  const readOperand = () => {
    const token = tokens[at++];
    return token && !token.symbol ? token : fail();
  };
  const readTerm = (depth) => {
    if (take("(")) {
      const value = depth < MAX_MARKER_DEPTH ? readAny(depth + 1) : fail();
      return take(")") ? value : fail();
    }
    const left = readOperand();
    let operator = tokens[at++]?.symbol;
    if (operator === "not" && take("in")) {
      operator = "not in";
    }
    return /^(?:[<>=!~]{1,3}|in|not in)$/.test(operator || "")
      ? compareMarker(left, operator, readOperand(), environment)
      : fail();
  };
  // Each reads on after a decided value, so that the rest is checked too.
  const readAll = (depth) => {
    let value = readTerm(depth);
    while (take("and")) {
      const next = readTerm(depth);
      value = value === false || next === false ? false : value && next;
    }
    return value;
  };
  const readAny = (depth) => {
    let value = readAll(depth);
    while (take("or")) {
      const next = readAll(depth);
      value = value || next || (value === next ? value : undefined);
    }
    return value;
  };
  try {
    const value = readAny(0);
    return at === tokens.length && value;
  } catch (_err) {
    return false;
  }
}

/**
 * The requirements of a distribution in a `.egg-info` directory. setuptools
 * wrote them to `requires.txt` before it began to write them to PKG-INFO. Those
 * of an extra are in a section `[name]`, and those with a marker in a section
 * `[:marker]`.
 * https://setuptools.pypa.io/en/latest/deprecated/python_eggs.html
 *
 * @param {string} text Text of `requires.txt`
 * @returns {string[]} Requirements in the form of Requires-Dist, without those
 *   of extras
 */
export function parseEggRequirements(text) {
  const requirements = [];
  let extra = "";
  let marker = "";
  for (const line of text.split("\n")) {
    const value = line.trim();
    if (value.startsWith("[") && value.endsWith("]")) {
      const colon = value.indexOf(":");
      extra = value.slice(1, colon < 0 ? -1 : colon);
      marker = colon < 0 ? "" : value.slice(colon + 1, -1);
    } else if (value && !value.startsWith("#") && !extra) {
      requirements.push(marker ? `${value}; ${marker}` : value);
    }
  }
  return requirements;
}

// The directory of packages that holds the record of a distribution:
// `a.dist-info/METADATA`, `a.egg-info/PKG-INFO`, `a.egg/EGG-INFO/PKG-INFO` or
// the file `a.egg-info`
function packagesDirectoryOf(file) {
  const directory = dirname(file);
  if (!["METADATA", "PKG-INFO"].includes(basename(file))) {
    return directory;
  }
  return basename(directory) === "EGG-INFO"
    ? dirname(dirname(directory))
    : dirname(directory);
}

/**
 * Link Python distributions to those they require in the same directory of
 * packages.
 *
 * @param {{file: string, component: Object, requires: string[]}[]} installed
 *   Distributions with the path of their METADATA, PKG-INFO or .egg-info file and their
 *   Requires-Dist values
 * @param {(component: Object) => string|undefined} refOf Gives the bom-ref that
 *   a distribution has in the BOM, if it is there
 * @returns {Object[]} CycloneDX dependencies
 */
export function linkInstalledPythonPackages(installed, refOf) {
  const environments = new Map();
  for (const { file, component } of installed) {
    const directory = packagesDirectoryOf(file);
    const names = environments.get(directory) ?? new Map();
    environments.set(directory, names);
    const name = normalizePep503Name(component.name);
    const ref = refOf(component);
    // Two versions beside each other are the remains of an update.
    names.set(name, names.has(name) && names.get(name) !== ref ? null : ref);
  }
  return toDependencies(
    installed.flatMap(({ file, component, requires }) => {
      const directory = packagesDirectoryOf(file);
      const python =
        /[\\/]python(\d)(?:\.(\d{1,3}))?[\\/](?:site|dist)-packages/.exec(
          directory,
        );
      const environment = python ? { ...LINUX_ENVIRONMENT } : {};
      if (python?.[2]) {
        environment.python = [Number(python[1]), Number(python[2])];
      }
      return requires.map((requirement) => {
        const { body, marker } = splitRequirementMarker(requirement);
        const name = /^\w[\w.-]*/.exec(body)?.[0];
        return marker && evaluateMarker(marker, environment) === false
          ? []
          : [
              refOf(component),
              environments.get(directory).get(normalizePep503Name(name)),
            ];
      });
    }),
  );
}
