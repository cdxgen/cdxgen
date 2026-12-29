/**
 * Default SSH key-exchange facts by implementation and version (#5007),
 * from data/ssh-key-exchange-defaults.json. A component the table decides
 * gains `cdx:crypto:ssh:defaultKeyExchange`, `defaultHybridPq` and
 * `defaultSource`; a configured KexAlgorithms list on a protocol component
 * still wins over the default in the effective resolution
 * (tlsKeyExchange.js), and an implementation with no row claims nothing. A row
 * whose hybrid depends on a run-time provider claims no default either; the
 * component records the requirement instead.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";
import { OS_PACKAGE_PURL_TYPES } from "./osPackagePurl.js";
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

// The rows by id: a classical row names the row that records the hybrid, for
// the URL and the run-time requirement a migration step gives.
const sshRows = new Map(sshDefaultsTable.libraries.map((row) => [row.id, row]));

// A version as comparableVersion reads it: percent-decoded (a purl spells a
// Debian epoch "1%3A9.6p1"), without the "v" of Go module versions, and
// without the OpenSSH portable release suffix ("9.6p1" is upstream 9.6) or
// the prefix of a Dropbear release tag ("DROPBEAR_2025.88").
function sshComparableVersion(text) {
  let value = String(text ?? "").trim();
  try {
    value = decodeURIComponent(value);
  } catch {
    // Keep the raw text when it is not valid percent-encoding.
  }
  value = value
    .replace(/^(?:v|DROPBEAR_)(?=\d)/i, "")
    .replace(/(\d)p\d+/, "$1");
  return comparableVersion(value);
}

function compareToBound(version, bound) {
  return compareSegments(version, comparableVersion(bound) || [0]);
}

// The rows' namespaces column: an entry naming its package namespaces (the
// empty string for none) matches no package of another one.
function inRowNamespace(entry, namespace) {
  return !entry.namespaces || entry.namespaces.includes(namespace);
}

// A pre-release marker of the upstream version: "2.0.0-beta.1", "5.1.0rc1",
// "0.12.0~rc1" or "3.0.0-M8". The text after the "-" of an operating-system
// package is its revision, so only the part before it is read there.
const PRERELEASE =
  /(?:[-.~](?:alpha|beta|rc|dev|pre)|\d(?:a|b|rc)\d|\.dev\d|[-~]M\d)/i;

// Whether a version is a pre-release of a release a row starts or ends at: it
// may or may not carry that release's default, so neither row claims it. The
// OpenSSH and x/crypto rows keep their numeric comparison.
function isPreReleaseOfBound(entry, rawVersion, version, purlType) {
  if (
    entry.implementation === "openssh" ||
    entry.implementation === "x/crypto"
  ) {
    return false;
  }
  let upstream = String(rawVersion).replace(/^\d+(?::|%3A)/i, "");
  if (OS_PACKAGE_PURL_TYPES.has(purlType)) {
    upstream = upstream.split("-")[0];
  }
  return (
    PRERELEASE.test(upstream) &&
    [entry.minVersion, entry.maxVersion].some(
      (bound) => bound && compareToBound(version, bound) === 0,
    )
  );
}

// The Python package name a distribution writes with the interpreter version
// ("python3-paramiko", "python3.12-paramiko", "python313-paramiko",
// "py3-paramiko"), as "python-paramiko".
const DISTRO_PYTHON_PREFIX = /^(?:python3(?:\.?\d+)?|py3)-/;

// Whether a row names this component as a distribution package of it, or as
// an upstream build of it.
function isDistroPackage(entry, { name, purlType }) {
  const key = name.replace(DISTRO_PYTHON_PREFIX, "python-");
  // A package can be named like an Object.prototype member
  return Boolean(
    entry.distroPackages &&
      Object.hasOwn(entry.distroPackages, key) &&
      entry.distroPackages[key].includes(purlType),
  );
}

function isUpstreamBuild(entry, { name, purlType, namespace }) {
  return Boolean(
    entry.names.includes(name) &&
      entry.upstreamIdentities?.[purlType]?.includes(namespace),
  );
}

// Whether a row's names, ecosystems and namespaces columns cover a component.
function isNamedByRow(entry, { name, purlType, namespace }) {
  // A Go subpackage component (golang.org/x/crypto/ssh) is decided by its
  // module's row, not only the exact module path (review L5).
  if (
    !entry.names.some(
      (rowName) => name === rowName || name.startsWith(`${rowName}/`),
    )
  ) {
    return false;
  }
  // The ecosystems column keeps an OpenSSH row to operating-system packages
  // and the upstream identity; the golang row names the module ecosystem,
  // whose module paths are identities themselves. A row without the column
  // matches every ecosystem, as the table always did.
  if (
    entry.ecosystems?.length &&
    !(purlType && entry.ecosystems.includes(purlType)) &&
    !(
      entry.implementation === "openssh" &&
      isOpensshUpstreamIdentity({ name, purlType, namespace })
    )
  ) {
    return false;
  }
  return inRowNamespace(entry, namespace);
}

// The purl types that name a source checkout or an upstream build, the
// places an upstream identity such as pkg:github/openssh/openssh-portable
// or a generic openssh-portable release is credible.
const UPSTREAM_PURL_TYPES = new Set([
  "github",
  "gitlab",
  "bitbucket",
  "generic",
]);

function componentNameAndVersion(component) {
  let name = String(component?.name || "").toLowerCase();
  let version = component?.version;
  let purlType;
  let namespace = "";
  const purl = String(component?.purl || "");
  const match = /^pkg:([^/]+)\/(.+)$/.exec(purl);
  if (match) {
    purlType = match[1].toLowerCase();
    const rest = match[2].split("?")[0].split("#")[0];
    const at = rest.lastIndexOf("@");
    const pathPart = at > 0 ? rest.slice(0, at) : rest;
    // A Go module is matched by its whole module path; every other
    // ecosystem by the package name, its last path segment.
    name =
      purlType === "golang"
        ? pathPart.toLowerCase()
        : pathPart.split("/").pop().toLowerCase();
    if (at > 0 && !version) {
      version = purlVersion(component);
    }
    const slash = pathPart.indexOf("/");
    if (slash > 0) {
      namespace = pathPart.slice(0, slash).toLowerCase();
    }
  }
  return {
    name,
    version: version ? String(version) : undefined,
    purlType,
    namespace,
  };
}

// The OpenSSH upstream identity of a non-operating-system component: the
// project's namespace (openssh/openssh-portable) or the release tarball's
// name. A package that only shares the name of an OS package, a PyPI
// openssh-server for one, is not OpenSSH (#5083).
function isOpensshUpstreamIdentity({ name, purlType, namespace }) {
  if (!purlType || !UPSTREAM_PURL_TYPES.has(purlType)) {
    return false;
  }
  return namespace === "openssh" || name === "openssh-portable";
}

/**
 * The SSH defaults entry deciding one component, or undefined.
 *
 * @param {Object} component
 * @returns {Object|undefined} The matched data-table entry
 */
export function matchSshDefault(component) {
  const {
    name,
    version: rawVersion,
    purlType,
    namespace,
  } = componentNameAndVersion(component);
  const version = sshComparableVersion(rawVersion);
  if (!name || !version) {
    return undefined;
  }
  const identity = { name, purlType, namespace };
  for (const entry of sshDefaultsTable.libraries) {
    if (
      !isDistroPackage(entry, identity) &&
      !isUpstreamBuild(entry, identity) &&
      !isNamedByRow(entry, identity)
    ) {
      continue;
    }
    if (entry.minVersion && compareToBound(version, entry.minVersion) < 0) {
      continue;
    }
    if (entry.maxVersion && compareToBound(version, entry.maxVersion) >= 0) {
      continue;
    }
    if (isPreReleaseOfBound(entry, rawVersion, version, purlType)) {
      return undefined;
    }
    return entry;
  }
  return undefined;
}

// The Go facts of the whole BOM for rows whose default depends on the
// toolchain that built the module (the x/crypto/ssh hybrid is built only
// with Go 1.24 or later): every exact toolchain the BOM names, and the
// highest lower bound the root component's go and toolchain directives set.
function goToolchainFacts(bomJson) {
  const components = Array.isArray(bomJson?.components)
    ? bomJson.components
    : [];
  const rootComponent = bomJson?.metadata?.component;
  const propertyValue = (component, name) =>
    component?.properties?.find((property) => property.name === name)?.value;
  const exact = [];
  for (const component of rootComponent
    ? [rootComponent, ...components]
    : components) {
    for (const name of ["cdx:go:resolvedToolchain", "cdx:go:buildVersion"]) {
      const toolchain = comparableVersion(propertyValue(component, name) ?? "");
      if (toolchain) {
        exact.push(toolchain);
      }
    }
  }
  let bound;
  if (rootComponent) {
    for (const name of [
      "cdx:go:workGoDirective",
      "cdx:go:workToolchainDirective",
      "cdx:go:goDirective",
      "cdx:go:toolchainDirective",
      "cdx:go:toolchain",
    ]) {
      const directive = comparableVersion(
        propertyValue(rootComponent, name) ?? "",
      );
      if (directive && (!bound || compareSegments(directive, bound) > 0)) {
        bound = directive;
      }
    }
  }
  return { exact, bound };
}

/**
 * Whether the BOM pins every Go build to the toolchain a row asks for:
 * every exact toolchain it names must reach the version, or the directives'
 * lower bound must, because a go line below it leaves the real toolchain
 * unknown (the go command may resolve a newer one).
 *
 * @param {{exact: number[][], bound: number[]|undefined}} facts goToolchainFacts
 * @param {string} minVersion The row's minGoToolchain, as written
 * @returns {boolean}
 */
function toolchainKnownAtLeast(facts, minVersion) {
  const min = comparableVersion(minVersion);
  if (!min) {
    return false;
  }
  if (facts.exact.length) {
    return facts.exact.every(
      (toolchain) => compareSegments(toolchain, min) >= 0,
    );
  }
  return Boolean(facts.bound) && compareSegments(facts.bound, min) >= 0;
}

/**
 * Enriches every component the SSH defaults table decides, once per BOM.
 * A component already carrying a default gains nothing, and a row whose
 * minGoToolchain the BOM cannot prove gains nothing either.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with SSH default properties added
 */
export function applySshKeyExchangeDefaults(bomJson) {
  const goToolchain = goToolchainFacts(bomJson);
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
        (property) =>
          property.name === "cdx:crypto:ssh:defaultKeyExchange" ||
          property.name === "cdx:crypto:ssh:defaultRequires",
      )
    ) {
      continue;
    }
    // The Debian source package of an installed binary package names the
    // same release; it is not installed itself, and giving it the facts
    // would list one OpenSSH twice in a migration plan.
    if (/[?&]arch=source(?:&|#|$)/.test(String(component.purl || ""))) {
      continue;
    }
    const entry = matchSshDefault(component);
    if (!entry) {
      continue;
    }
    if (
      entry.minGoToolchain &&
      !toolchainKnownAtLeast(goToolchain, entry.minGoToolchain)
    ) {
      continue;
    }
    const { purlType } = componentNameAndVersion(component);
    // A hybrid that needs a run-time provider the BOM cannot show: say what
    // it needs, and claim no default.
    if (entry.requires) {
      component.properties = [
        ...(component.properties || []),
        { name: "cdx:crypto:ssh:defaultRequires", value: entry.requires },
        { name: "cdx:crypto:ssh:defaultSource", value: entry.id },
      ];
      continue;
    }
    const properties = [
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
    // Red Hat, Fedora and CentOS Stream packages take the key exchange list
    // from the system crypto policy, which replaces the upstream order the
    // row states; the fact says so, and the effective resolution does not
    // use the upstream default for them (#5083).
    if (
      (entry.implementation === "openssh" ||
        entry.implementation === "libssh") &&
      purlType === "rpm"
    ) {
      properties.push({
        name: "cdx:crypto:ssh:cryptoPolicyMayOverride",
        value: "true",
      });
    }
    // The version that changes the default, the fact a migration plan
    // reads; a row already at a hybrid default carries no move (#5083).
    if (entry.class === "classical" && entry.hybridPqFrom) {
      properties.push(
        { name: "cdx:crypto:ssh:hybridPqFrom", value: entry.hybridPqFrom },
        ...(entry.hybridPqFromSource
          ? [
              {
                name: "cdx:crypto:ssh:hybridPqSource",
                value: entry.hybridPqFromSource,
              },
            ]
          : []),
        ...(sshRows.get(entry.hybridPqFromSource)?.source
          ? [
              {
                name: "cdx:crypto:ssh:hybridPqSourceUrl",
                value: sshRows.get(entry.hybridPqFromSource).source,
              },
            ]
          : []),
        ...(sshRows.get(entry.hybridPqFromSource)?.requires
          ? [
              {
                name: "cdx:crypto:ssh:hybridPqRequires",
                value: sshRows.get(entry.hybridPqFromSource).requires,
              },
            ]
          : []),
      );
    }
    component.properties = [...(component.properties || []), ...properties];
  }
  return bomJson;
}
