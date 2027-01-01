/**
 * First-version-of-PQ-API facts per crypto library (#5008), from
 * data/crypto-pq-library-versions.json. A component the table decides
 * gains `cdx:crypto:pqc:libraryReadyFrom` (the first version offering a
 * post-quantum API) and `cdx:crypto:pqc:libraryHasPqApi` (whether the
 * component's own version reaches it) - the cheapest readiness fact a
 * migration plan has, and one no runtime table can state for a library.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";
import { flattenComponents } from "./componentTree.js";
import { tryBuildPurl } from "./purl.js";
import { compareVersions } from "./toolRequirements.js";

const pqLibraryTable = JSON.parse(
  readFileSync(
    join(dirNameStr, "data", "crypto-pq-library-versions.json"),
    "utf-8",
  ),
);

// A prerelease marker after the numeric core: rc, alpha, beta, dev, pre,
// a PEP 440 a/b/c suffix ("48.0.0a1"), Maven's SNAPSHOT and milestones,
// Go's "1.24rc1".
const PRERELEASE_TAIL =
  /^[-._+]?(?:rc|alpha|beta|dev|pre|preview|snapshot|ea|milestone|m\d|a\d|b\d|c\d)/i;

// A Debian tilde sorts before the release it follows ("3.5.0~rc1-1ubuntu1",
// "1.80~b1", "3.5.0~git20250101" all precede 3.5.0), so a tilde tail is a
// prerelease. The repack marks that Debian also spells with a tilde
// ("~dfsg", "~ds", "~repack") name the same upstream release.
const TILDE_REPACK_TAIL = /^~(?:dfsg|ds|repack)/i;

function isPrereleaseTail(tail) {
  if (tail.startsWith("~")) {
    return !TILDE_REPACK_TAIL.test(tail);
  }
  return PRERELEASE_TAIL.test(tail);
}

/**
 * Split a library version into its numeric core and whether it is a
 * prerelease. A leading `v` or `go` ("v1.24.1", "go1.24.1") is dropped, a
 * leading Debian or RPM epoch ("1:1.79b") is dropped, a letter release
 * suffix ("1.1.1w", "1.79b") stays out of the core without making the
 * version a prerelease, and a Debian revision ("3.0.2-0ubuntu1.18") or an
 * Alpine "-rN" stays behind the core the same way. A Debian tilde tail
 * ("3.5.0~rc1-1ubuntu1", "1.80~b1") marks a prerelease.
 *
 * @param {string} version A version string
 * @returns {{core: string, prerelease: boolean}|undefined} The parts, or
 *   undefined when the version does not start with a number
 */
export function parseLibraryVersion(version) {
  let text = String(version ?? "").trim();
  try {
    // A purl spells a Debian epoch "1%3A1.79b"; the reader that decodes the
    // rest of the purl may not have reached this value yet.
    text = decodeURIComponent(text);
  } catch {
    // Keep the raw text when it is not valid percent-encoding.
  }
  text = text.replace(/^(?:go|v)/i, "").replace(/^\d+:/, "");
  const match = /^\d+(?:\.\d+)*/.exec(text);
  if (!match) {
    return undefined;
  }
  return {
    core: match[0],
    prerelease: isPrereleaseTail(text.slice(match[0].length)),
  };
}

/**
 * Whether a library version carries the API first released in
 * `firstVersion`. A prerelease of that first version does not: the API may
 * still change before the release, and a 1.79-SNAPSHOT or a 48.0.0rc1 is
 * not the release the table names. A prerelease of a later version does.
 *
 * @param {string} version The component's version
 * @param {string} firstVersion The first release with the API
 * @returns {boolean|undefined} The answer, or undefined for a version that
 *   cannot be read
 */
export function versionHasPqApi(version, firstVersion) {
  const parsed = parseLibraryVersion(version);
  const first = parseLibraryVersion(firstVersion);
  if (!parsed || !first) {
    return undefined;
  }
  const comparison = compareVersions(parsed.core, first.core);
  return comparison > 0 || (comparison === 0 && !parsed.prerelease);
}

// The purl a component is identified by: its purl, or a bom-ref that is a
// purl (the Go stdlib component carries only `pkg:golang/stdlib@v1.x`).
function componentPurl(component) {
  for (const candidate of [component?.purl, component?.["bom-ref"]]) {
    if (typeof candidate === "string" && candidate.startsWith("pkg:")) {
      return candidate;
    }
  }
  return "";
}

function componentIdentity(component) {
  let name = String(component?.name || "").toLowerCase();
  let namespace = component?.group ? String(component.group).toLowerCase() : "";
  let version = component?.version;
  let purlType;
  const match = /^pkg:([^/]+)\/(.+)$/.exec(componentPurl(component));
  if (match) {
    purlType = match[1].toLowerCase();
    const rest = match[2].split("?")[0].split("#")[0];
    const at = rest.lastIndexOf("@");
    const path = (at > 0 ? rest.slice(0, at) : rest)
      .split("/")
      .map((segment) => decodeURIComponent(segment).toLowerCase());
    name = path.pop();
    namespace = path.join("/");
    // The purl is the package's identity, so its version wins over a
    // version field that disagrees with it.
    if (at > 0) {
      version = decodeURIComponent(rest.slice(at + 1));
    }
  }
  return {
    name,
    namespace,
    version: version ? String(version) : undefined,
    purlType,
  };
}

function packageMatches(pkg, identity) {
  if (!pkg.names.includes(identity.name)) {
    return false;
  }
  if (identity.purlType) {
    return (
      identity.purlType === pkg.purlType &&
      pkg.namespaces.includes(identity.namespace)
    );
  }
  // A component without a purl is matched by name, and by its group when
  // the row names one.
  return (
    pkg.namespaces.includes("") || pkg.namespaces.includes(identity.namespace)
  );
}

/**
 * The PQ-library table entry deciding one component, or undefined.
 *
 * @param {Object} component
 * @returns {Object|undefined} The matched entry
 */
export function matchPqLibrary(component) {
  const identity = componentIdentity(component);
  if (!identity.name || !identity.version) {
    return undefined;
  }
  return pqLibraryTable.libraries.find((entry) =>
    entry.packages.some((pkg) => packageMatches(pkg, identity)),
  );
}

/**
 * The package and version a component moves to for its post-quantum API:
 * the first version the table names, under the package that replaces the
 * component's own when that one was discontinued (bcprov-jdk15on stopped at
 * 1.70, so its move is to bcprov-jdk18on).
 *
 * @param {Object} component A component the table decides
 * @returns {{name: string, version: string}|undefined} The target, or
 *   undefined when no row decides the component
 */
export function pqLibraryUpgradeTarget(component) {
  const identity = componentIdentity(component);
  const entry = matchPqLibrary(component);
  if (!entry) {
    return undefined;
  }
  const pkg = entry.packages.find((candidate) =>
    packageMatches(candidate, identity),
  );
  return {
    name: pkg?.successors?.[identity.name] || identity.name,
    version: entry.firstPqVersion,
  };
}

function propertyValueOf(component, name) {
  return component?.properties?.find((property) => property.name === name)
    ?.value;
}

// Whether the table entry is the Go standard library's, the one component
// whose version needs the module's toolchain facts (issue #5083).
function isGoStdlibEntry(entry, identity) {
  return Boolean(
    entry.packages.some(
      (pkg) => pkg.purlType === "golang" && pkg.names.includes("stdlib"),
    ) &&
      identity.purlType === "golang" &&
      identity.name === "stdlib",
  );
}

// The values cdx:go:stdlibVersionSource takes, where nativeBom.js got the
// version of the stdlib component it wrote.
const GO_STDLIB_VERSION_SOURCES = new Set([
  "goroot",
  "toolchain-directive",
  "go-directive",
  "go-env",
]);

/**
 * The Go standard library version the readiness decision reads, with the
 * source it came from. The stdlib component of a source scan is versioned
 * from the toolchain the project declares (the go.work that applies first,
 * then go.mod, the `toolchain` line before the `go` line) and from the
 * scanner's own `go env GOVERSION` only when nothing is declared, so its
 * version is the answer and `cdx:go:stdlibVersionSource` on the root says
 * which of those it was. The readiness never reads the scanner host's Go
 * beside that: the same module scanned on a machine with another Go gives
 * the same facts, and they agree with the TLS default the module's own
 * directives decide (#5083). A stdlib component the scan did not derive
 * from a module (a Go binary in an image) is read by its own version.
 *
 * @param {Object|undefined} rootComponent The BOM's metadata component
 * @param {string} componentVersion The version the stdlib component names
 * @returns {{version: string, source: string}}
 */
export function goStdlibReadinessVersion(rootComponent, componentVersion) {
  const source = propertyValueOf(rootComponent, "cdx:go:stdlibVersionSource");
  return {
    version: componentVersion,
    source: GO_STDLIB_VERSION_SOURCES.has(source)
      ? source
      : "component-version",
  };
}

/**
 * Enriches every component the PQ-library table decides, once per BOM.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with library-readiness properties added
 */
export function applyPqLibraryReadiness(bomJson) {
  const components = flattenComponents(bomJson?.components);
  const rootComponent = bomJson?.metadata?.component;
  const candidates = rootComponent
    ? [rootComponent, ...components]
    : components;
  for (const component of candidates) {
    if (
      component.properties?.some(
        (property) => property.name === "cdx:crypto:pqc:libraryReadyFrom",
      )
    ) {
      continue;
    }
    const entry = matchPqLibrary(component);
    if (!entry) {
      continue;
    }
    const identity = componentIdentity(component);
    // The Go standard library records where its version came from (#5083).
    const readinessVersion = isGoStdlibEntry(entry, identity)
      ? goStdlibReadinessVersion(rootComponent, identity.version)
      : { version: identity.version, source: "component-version" };
    const hasPqApi = versionHasPqApi(
      readinessVersion.version,
      entry.firstPqVersion,
    );
    if (hasPqApi === undefined) {
      continue;
    }
    const properties = [
      {
        name: "cdx:crypto:pqc:libraryReadyFrom",
        value: entry.firstPqVersion,
      },
      {
        name: "cdx:crypto:pqc:libraryHasPqApi",
        value: String(hasPqApi),
      },
      {
        name: "cdx:crypto:pqc:libraryVersionSource",
        value: readinessVersion.source,
      },
      {
        name: "cdx:crypto:pqc:librarySource",
        value: entry.id,
      },
    ];
    // A discontinued package's move names its successor, so a consumer
    // reads "move to 1.79" with the right artifact (#5083).
    const pkg = entry.packages.find((candidate) =>
      packageMatches(candidate, identity),
    );
    const successorName = pkg?.successors?.[identity.name];
    if (successorName) {
      // The successor at the version to move to, in the packaging the
      // component's own purl states, so the value names one artifact.
      const packaging = /[?&]type=([^&#]+)/.exec(componentPurl(component))?.[1];
      const successorPurl = tryBuildPurl({
        type: pkg.purlType,
        namespace: identity.namespace || pkg.namespaces[0],
        name: successorName,
        version: entry.firstPqVersion,
        ...(packaging
          ? { qualifiers: { type: decodeURIComponent(packaging) } }
          : {}),
      });
      if (successorPurl) {
        properties.push({
          name: "cdx:crypto:pqc:librarySuccessorPurl",
          value: String(successorPurl),
        });
      }
    }
    component.properties = [...(component.properties || []), ...properties];
  }
  return bomJson;
}
