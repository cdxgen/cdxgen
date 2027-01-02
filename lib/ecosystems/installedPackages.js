// Package managers that keep a record of what they installed need the same last
// step: a component with evidence for each package, and a dependency where a
// package needs another one that is installed as well.

import { maxSatisfying } from "semver";

import { sanitizeBomText } from "../core/propertySanitizer.js";
import { applyPurl } from "../inventory/purl.js";

const MAX_TEXT_LENGTH = 1024;

/**
 * @typedef {Object} InstalledPackage
 * @property {string|null} purl Its purl. A package without one is left out
 * @property {string} name Name
 * @property {string} version Version
 * @property {string} [group] Group
 * @property {*} [description] Description. Anything but text is ignored
 * @property {string|string[]} [license] Licence, as getLicenses() takes it
 * @property {string} location Path of the record below the root
 * @property {string} tree Directory that one installation shares
 * @property {number} [confidence] Confidence of the evidence. 1 by default
 * @property {Object[]} [properties] Further properties
 * @property {string[]} [provides] The names other packages need it by. Its own
 *   name by default
 * @property {(string|[string, string])[]} [needs] Names it needs, each alone or
 *   with a semantic version range
 */

/**
 * A package that is needed, out of those with its name. Without a range that
 * tells between several, there is no telling which one is used.
 */
function choose(candidates, range) {
  if (candidates.size > 1 && range) {
    const chosen = maxSatisfying([...candidates.values()], range, {
      loose: true,
    });
    return [...candidates].find(([, version]) => version === chosen)?.[0];
  }
  return candidates.size === 1 ? [...candidates.keys()][0] : undefined;
}

/**
 * Describe installed packages as components.
 *
 * @param {Iterable<InstalledPackage>} packages What the records state
 * @param {{acrossTrees?: boolean}} [options] `acrossTrees` is false when a
 *   package never uses one of another installation
 * @returns {{components: Object[], dependencies: Object[]}} Components, and a
 *   dependency entry for each
 */
export function describeInstalledPackages(
  packages,
  { acrossTrees = true } = {},
) {
  const components = new Map();
  const edges = new Map();
  const index = new Map();
  const listed = [];
  const keyOf = (tree, name) => `${tree}\n${name}`;
  for (const entry of packages) {
    const { purl, name, version, tree, confidence = 1 } = entry;
    if (!purl) {
      continue;
    }
    const location = `/${entry.location}`;
    const component = applyPurl(
      {
        type: "library",
        ...(entry.group ? { group: entry.group } : {}),
        name,
        version,
        description:
          typeof entry.description === "string" && entry.description.trim()
            ? sanitizeBomText(
                entry.description.trim().slice(0, MAX_TEXT_LENGTH),
              )
            : undefined,
        // The schema has no such key. listComponents() reads it, and not every
        // component passes through there.
        ...(entry.license?.length ? { license: entry.license } : {}),
        scope: "required",
        properties: [
          { name: "internal:SrcFile", value: location },
          ...(entry.properties || []),
        ],
        evidence: {
          identity: [
            {
              field: "purl",
              confidence,
              methods: [
                {
                  technique: "manifest-analysis",
                  confidence,
                  value: location,
                },
              ],
              concludedValue: location,
            },
          ],
          occurrences: [{ location }],
        },
      },
      purl,
    );
    const ref = component["bom-ref"];
    if (components.has(ref)) {
      components.get(ref).evidence.occurrences.push({ location });
    } else {
      components.set(ref, component);
      edges.set(ref, new Set());
    }
    listed.push([ref, entry]);
    for (const provided of entry.provides || [name]) {
      for (const key of [keyOf(tree, provided), keyOf("", provided)]) {
        if (!index.has(key)) {
          index.set(key, new Map());
        }
        index.get(key).set(ref, version);
      }
    }
  }
  for (const [ref, { tree, needs }] of listed) {
    for (const need of needs || []) {
      const [name, range] = Array.isArray(need) ? need : [need];
      const candidates =
        index.get(keyOf(tree, name)) ||
        (acrossTrees && index.get(keyOf("", name)));
      const target = candidates && choose(candidates, range);
      if (target && target !== ref) {
        edges.get(ref).add(target);
      }
    }
  }
  return {
    components: [...components.values()],
    dependencies: [...edges].map(([ref, dependsOn]) => ({
      ref,
      dependsOn: [...dependsOn].sort(),
    })),
  };
}
