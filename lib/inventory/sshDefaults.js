/**
 * Default SSH key-exchange facts by implementation and version (#5007),
 * from data/ssh-key-exchange-defaults.json. A component the table decides
 * gains `cdx:crypto:ssh:defaultKeyExchange`, `defaultHybridPq` and
 * `defaultSource`; a configured KexAlgorithms list on a protocol component
 * still wins over the default in the effective resolution
 * (tlsKeyExchange.js), and an implementation with no row claims nothing.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";
import {
  comparableVersion,
  compareSegments,
  purlVersion,
} from "./tlsKeyExchange.js";

const sshDefaultsTable = JSON.parse(
  readFileSync(
    join(dirNameStr, "data", "ssh-key-exchange-defaults.json"),
    "utf-8",
  ),
);

// A version as comparableVersion reads it: percent-decoded (a purl spells a
// Debian epoch "1%3A9.6p1"), without the "v" of Go module versions, and
// without the OpenSSH portable release suffix ("9.6p1" is upstream 9.6).
function sshComparableVersion(text) {
  let value = String(text ?? "").trim();
  try {
    value = decodeURIComponent(value);
  } catch {
    // Keep the raw text when it is not valid percent-encoding.
  }
  value = value.replace(/^v(?=\d)/, "").replace(/(\d)p\d+/, "$1");
  return comparableVersion(value);
}

function compareToBound(version, bound) {
  return compareSegments(version, comparableVersion(bound) || [0]);
}

function componentNameAndVersion(component) {
  let name = String(component?.name || "").toLowerCase();
  let version = component?.version;
  const purl = String(component?.purl || "");
  const match = /^pkg:([^/]+)\/(.+)$/.exec(purl);
  if (match) {
    const type = match[1];
    const rest = match[2].split("?")[0].split("#")[0];
    const at = rest.lastIndexOf("@");
    if (at > 0) {
      if (!version) {
        version = purlVersion(component);
      }
      const pathPart = rest.slice(0, at);
      // A Go module is matched by its whole module path; every other
      // ecosystem by the package name, its last path segment.
      name =
        type === "golang"
          ? pathPart.toLowerCase()
          : pathPart.split("/").pop().toLowerCase();
    }
  }
  return { name, version: version ? String(version) : undefined };
}

/**
 * The SSH defaults entry deciding one component, or undefined.
 *
 * @param {Object} component
 * @returns {Object|undefined} The matched data-table entry
 */
export function matchSshDefault(component) {
  const { name, version: rawVersion } = componentNameAndVersion(component);
  const version = sshComparableVersion(rawVersion);
  if (!name || !version) {
    return undefined;
  }
  for (const entry of sshDefaultsTable.libraries) {
    // A Go subpackage component (golang.org/x/crypto/ssh) is decided by
    // its module's row, not only the exact module path (review L5).
    if (
      !entry.names.some(
        (rowName) => name === rowName || name.startsWith(`${rowName}/`),
      )
    ) {
      continue;
    }
    if (entry.minVersion && compareToBound(version, entry.minVersion) < 0) {
      continue;
    }
    if (entry.maxVersion && compareToBound(version, entry.maxVersion) >= 0) {
      continue;
    }
    return entry;
  }
  return undefined;
}

/**
 * Enriches every component the SSH defaults table decides, once per BOM.
 * A component already carrying a default gains nothing.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with SSH default properties added
 */
export function applySshKeyExchangeDefaults(bomJson) {
  const components = Array.isArray(bomJson?.components)
    ? bomJson.components
    : [];
  const rootComponent = bomJson?.metadata?.component;
  const candidates = rootComponent
    ? [rootComponent, ...components]
    : components;
  for (const component of candidates) {
    if (
      component.properties?.some(
        (property) => property.name === "cdx:crypto:ssh:defaultKeyExchange",
      )
    ) {
      continue;
    }
    const entry = matchSshDefault(component);
    if (!entry) {
      continue;
    }
    component.properties = [
      ...(component.properties || []),
      {
        name: "cdx:crypto:ssh:defaultKeyExchange",
        value: entry.defaultKex,
      },
      {
        name: "cdx:crypto:ssh:defaultHybridPq",
        value: String(entry.class === "hybrid-pq"),
      },
      {
        name: "cdx:crypto:ssh:defaultSource",
        value: entry.id,
      },
    ];
  }
  return bomJson;
}
