// Matching the constants of Ruby callsites records against the gems of a BOM.
// The names come from the scanned project's files, so they are only ever map
// keys.

import { readProjectConstants } from "../ecosystems/rubyConstants.js";
import {
  comparableConstant,
  gemConventionNames,
  rubyRuntimeGem,
} from "../ecosystems/rubyutils.js";
import { splitPurlLoose } from "../inventory/purl.js";

const MAX_CONSTANT_SEGMENTS = 32;

const hasProperty = (component, name, value) =>
  component.properties?.some((p) => p.name === name && p.value === value);

/**
 * The constant paths the scanned sources declare, from the user-defined types
 * of the usages slice: `app/models/balance.rb:<main>.Balance.SyncCache`.
 *
 * @param {Object} userDefinedTypesMap Type names as keys
 * @returns {Set<string>} Paths separated by `::`
 */
function declaredConstants(userDefinedTypesMap) {
  const declared = new Set();
  const marker = ":<main>.";
  for (const typeName of Object.keys(userDefinedTypesMap || {})) {
    const at = typeName.indexOf(marker);
    if (at < 0) {
      continue;
    }
    const segments = typeName.slice(at + marker.length).split(".");
    if (segments.every((segment) => /^[A-Z]\w*$/.test(segment))) {
      declared.add(segments.join("::"));
    }
  }
  return declared;
}

/**
 * Create the check whether a constant is one the project declares, for the
 * files whose types atom does not list: those it could not parse or left out.
 * The project is read when the first constant is checked.
 *
 * @param {string|undefined} directory Project directory
 * @returns {Function} `(name, file)`, true when the project declares `name` at
 *   the top level, or in a module that `file` opens, where Ruby looks first
 */
function projectDeclarations(directory) {
  let byFile;
  let all;
  return (name, file) => {
    if (!directory) {
      return false;
    }
    byFile ??= readProjectConstants(directory);
    all ??= new Set([...byFile.values()].flat());
    return (
      all.has(name) ||
      (byFile.get(`${file ?? ""}`.replaceAll("\\", "/")) || []).some((scope) =>
        all.has(`${scope}::${name}`),
      )
    );
  };
}

function addTo(map, key, gem) {
  if (!map.has(key)) {
    map.set(key, new Set());
  }
  map.get(key).add(gem);
}

/**
 * Create the lookup of the gem a Ruby constant belongs to.
 *
 * The longest prefix of the constant that a gem claims decides. Claims on the
 * same prefix rank in this order: names collected from the gem
 * (`internal:Namespaces`), the table of known modules, the gem's name in camel
 * case, and the library a `-rails` gem wraps. The last two are guesses. They
 * are not made for a gem whose names were collected, and they give way to a
 * constant the scanned project declares itself. Two gems with an equal claim
 * leave the constant unattributed.
 *
 * @param {Object[]} components Components of the BOM that have a purl
 * @param {Object[]} collectedClaims Claims `{purl, names}` from collected names
 * @param {Object} userDefinedTypesMap Types the scanned sources declare
 * @param {string} [projectDir] Directory of the scanned sources
 * @returns {{gemOf: Function, runtimeGemOf: Function}} `gemOf(module, file)`
 *   returns `{purls, namesFrom}` or undefined; `runtimeGemOf(module)` the purls of the
 *   gem that replaces a library of the Ruby runtime
 */
export function createRubyConstantResolver(
  components,
  collectedClaims,
  userDefinedTypesMap,
  projectDir,
) {
  const collected = new Map();
  const known = new Map();
  const convention = new Map();
  const wrapped = new Map();
  const comparableWrapped = new Map();
  const comparableConvention = new Map();
  const purlsByGem = new Map();
  const runtimePurls = new Map();
  const declared = declaredConstants(userDefinedTypesMap);
  const isDeclaredByProject = projectDeclarations(projectDir);
  const gemNameOf = (purl) => {
    const parts = splitPurlLoose(purl);
    return parts?.type === "gem" ? parts.name : undefined;
  };
  const collectedGems = new Set();
  for (const { purl, names } of collectedClaims) {
    const gem = gemNameOf(purl);
    if (!gem || !names.length) {
      continue;
    }
    addTo(purlsByGem, gem, purl);
    collectedGems.add(gem);
    for (const name of names) {
      addTo(collected, name.replace(/^::/, ""), gem);
    }
  }
  for (const component of components) {
    const gem = gemNameOf(component.purl);
    if (!gem) {
      continue;
    }
    addTo(purlsByGem, gem, component.purl);
    // A default gem is part of the Ruby installation, unless a lock file or an
    // installed gem names another release of it
    if (!hasProperty(component, "cdx:gem:defaultGem", "true")) {
      addTo(runtimePurls, gem, component.purl);
    }
    const names = gemConventionNames(gem);
    for (const name of names.known) {
      addTo(known, name, gem);
    }
    if (collectedGems.has(gem)) {
      continue;
    }
    for (const name of names.convention) {
      addTo(convention, name, gem);
      addTo(comparableConvention, comparableConstant(name), gem);
    }
    for (const name of names.wrapped) {
      addTo(wrapped, name, gem);
      addTo(comparableWrapped, comparableConstant(name), gem);
    }
  }
  const facts = [
    [collected, "installed-files"],
    [known, "known-modules"],
  ];
  // The name as written settles what the comparison without case cannot, such
  // as `FooBar` between the gems foo_bar and foobar
  const guesses = [
    [convention, comparableConvention],
    [wrapped, comparableWrapped],
  ];
  return {
    gemOf(module, file) {
      const segments = `${module ?? ""}`
        .replace(/^::/, "")
        .split("::", MAX_CONSTANT_SEGMENTS);
      for (; segments.length; segments.pop()) {
        const name = segments.join("::");
        for (const [claims, namesFrom] of facts) {
          const gems = claims.get(name);
          if (gems) {
            return gems.size === 1
              ? { purls: [...purlsByGem.get([...gems][0])], namesFrom }
              : undefined;
          }
        }
        if (declared.has(name)) {
          return undefined;
        }
        const comparable = comparableConstant(name);
        for (const [exact, claims] of guesses) {
          const gems = claims.get(comparable);
          if (!gems) {
            continue;
          }
          if (isDeclaredByProject(name, file)) {
            return undefined;
          }
          const best = gems.size === 1 ? gems : exact.get(name);
          return best?.size === 1
            ? {
                purls: [...purlsByGem.get([...best][0])],
                namesFrom: "naming-convention",
              }
            : undefined;
        }
      }
      return undefined;
    },
    runtimeGemOf(module) {
      const purls = runtimePurls.get(
        rubyRuntimeGem(`${module ?? ""}`.replace(/^::/, "")),
      );
      return purls ? [...purls] : [];
    },
  };
}

/**
 * Record on a gem where the constant names its use sites were matched by come
 * from. The sources of an earlier run are kept, since its use sites are too.
 *
 * @param {Object} component Component, updated in place
 * @param {Set<string>|undefined} sources Values of `cdx:gem:namesFrom`
 */
export function recordGemNamesFrom(component, sources) {
  if (!sources?.size) {
    return;
  }
  component.properties ??= [];
  const property = component.properties.find(
    (p) => p.name === "cdx:gem:namesFrom",
  );
  const value = [
    ...new Set([
      ...(property?.value || "").split(",").filter(Boolean),
      ...sources,
    ]),
  ]
    .sort()
    .join(",");
  if (property) {
    property.value = value;
  } else {
    component.properties.push({ name: "cdx:gem:namesFrom", value });
  }
}
