/**
 * TLS key-exchange defaults for the libraries that bundle a TLS stack
 * (cdxgen/cdxgen). The facts come from data/tls-key-exchange-defaults.json,
 * whose every entry cites the upstream release note, changelog, commit or
 * source file that states the default; this module adds no fact of its own.
 *
 * applyTlsKeyExchangeDefaults runs once per BOM from postProcess. It makes
 * one pass over the components: a component that is one of the versioned
 * libraries in the data file, with a version that can be compared, gains the
 * cdx:crypto:tls:defaultKeyExchange, cdx:crypto:tls:defaultGroups and
 * cdx:crypto:tls:defaultSource properties, plus cdx:crypto:tls:defaultOverride
 * when a GODEBUG-style override entry matched. When a version is unknown, out
 * of range, or not comparable, or when a rustls component does not say which
 * crypto provider it uses, the component gains nothing: the BOM never
 * guesses.
 *
 * How each library is recognised:
 *
 * - Go: a component carrying cdx:go:resolvedToolchain, cdx:go:toolchainDirective,
 *   cdx:go:toolchain, cdx:go:buildVersion, cdx:go:goDirective or
 *   cdx:go:moduleGoVersion (the resolved toolchain decides when several are
 *   present; the go directive is only a minimum, so it is consulted last).
 *   The go.mod godebug block reaches the root component as the
 *   cdx:go:godebug property, and tlsmlkem=0, tlskyber=0 or tlssecpmlkem=0
 *   there selects the matching override entry.
 * - OpenSSL: an OS package called openssl, libssl3, libssl3t64, libssl1.1,
 *   libssl1.0.0, libcrypto3 or openssl-libs (the upstream version inside the
 *   distro version string decides: backports do not change the default
 *   groups), or a traced crypto library with the cdx:dynamic:cryptoLibrary
 *   property naming OpenSSL.
 * - rustls: pkg:cargo/rustls with provider evidence in the same BOM (an
 *   aws-lc-rs or aws-lc-sys crate, or a ring crate) and, where the build
 *   recorded them, the cdx:cargo:resolvedFeatures feature list.
 * - Chromium: an OS package called chromium, chromium-browser, chrome,
 *   google-chrome, google-chrome-stable or google-chrome-beta. Electron:
 *   pkg:npm/electron, whose version is the Electron release.
 * - Node.js: the runtime component the container scan builds (name node,
 *   pkg:generic/node, cdx:node:buildVersion) or a nodejs OS package.
 * - JDK: the platform component named java, or an OS package or process row
 *   carrying cdx:java:version or cdx:java:runtimeVersion.
 *
 * Runtimes that use the operating system's TLS library (Python, .NET, Ruby,
 * PHP) are deliberately absent: their answer is the system OpenSSL entry.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";

const defaultsData = JSON.parse(
  readFileSync(
    join(dirNameStr, "data", "tls-key-exchange-defaults.json"),
    "utf-8",
  ),
);

// OS package names that carry OpenSSL, by their deb, rpm, apk and Homebrew
// names.
const OPENSSL_PACKAGE_NAMES = new Set([
  "openssl",
  "openssl@3",
  "openssl@1.1",
  "libssl",
  "libssl1.0.0",
  "libssl1.1",
  "libssl3",
  "libssl3t64",
  "libcrypto3",
  "openssl-libs",
]);

// OS package names that carry Chromium's browser.
const CHROMIUM_PACKAGE_NAMES = new Set([
  "chromium",
  "chromium-browser",
  "chrome",
  "google-chrome",
  "google-chrome-stable",
  "google-chrome-beta",
]);

const OS_PACKAGE_PURL_TYPES = new Set(["deb", "rpm", "apk", "alpm", "brew"]);

// Go version properties in the order they decide: the toolchain that
// resolved the modules is the fact, the go directive only a minimum.
const GO_VERSION_PROPERTIES = [
  "cdx:go:resolvedToolchain",
  "cdx:go:toolchainDirective",
  "cdx:go:toolchain",
  "cdx:go:buildVersion",
  "cdx:go:goDirective",
  "cdx:go:moduleGoVersion",
];

/**
 * The leading numeric segments of a version string, so comparisons ignore a
 * distro suffix, an epoch ("1:3.5.8-1.el9_8"), a build ("25.0.5+12") or an
 * update level ("1.8.0_392"), and accept the "go" prefix of Go build
 * versions. A string that starts with anything else ("unknown-pre-1.18")
 * yields undefined: the version cannot be compared, so nothing is claimed.
 *
 * @param {string} text Raw version string
 * @returns {number[]|undefined} Numeric segments, or undefined
 */
export function comparableVersion(text) {
  let value = String(text ?? "").trim();
  if (value.startsWith("go")) {
    value = value.slice(2);
  }
  const epoch = value.indexOf(":");
  if (epoch > 0 && /^\d+$/.test(value.slice(0, epoch))) {
    value = value.slice(epoch + 1);
  }
  if (!/^\d/.test(value)) {
    return undefined;
  }
  const segments = [];
  // A hyphen starts the distro revision ("3.5.1-1+deb13u1", "3.5.8-1.el9_8"),
  // which does not change the upstream version.
  for (const part of value.split("-")[0].split(/[._+]/)) {
    if (!/^\d+$/.test(part)) {
      break;
    }
    segments.push(Number(part));
    if (segments.length >= 6) {
      break;
    }
  }
  return segments.length ? segments : undefined;
}

function compareSegments(left, right) {
  const length = Math.max(left.length, right.length);
  for (let index = 0; index < length; index++) {
    const a = left[index] ?? 0;
    const b = right[index] ?? 0;
    if (a !== b) {
      return a < b ? -1 : 1;
    }
  }
  return 0;
}

function inRange(version, entry) {
  if (
    entry.minVersion !== null &&
    entry.minVersion !== undefined &&
    compareSegments(version, comparableVersion(entry.minVersion)) < 0
  ) {
    return false;
  }
  if (
    entry.maxVersion !== null &&
    entry.maxVersion !== undefined &&
    compareSegments(version, comparableVersion(entry.maxVersion)) >= 0
  ) {
    return false;
  }
  return true;
}

function propertyValue(component, name) {
  return component.properties?.find((property) => property.name === name)
    ?.value;
}

// The purl's package name (after any namespace, before @ and qualifiers).
function purlName(component) {
  const purl = component.purl;
  if (typeof purl !== "string" || !purl.startsWith("pkg:")) {
    return undefined;
  }
  let path = purl.slice(4);
  const at = path.indexOf("@");
  if (at >= 0) {
    path = path.slice(0, at);
  }
  const question = path.indexOf("?");
  if (question >= 0) {
    path = path.slice(0, question);
  }
  const slash = path.lastIndexOf("/");
  return slash >= 0 ? path.slice(slash + 1) : path;
}

function purlType(component) {
  const purl = component.purl;
  if (typeof purl !== "string" || !purl.startsWith("pkg:")) {
    return undefined;
  }
  return purl.slice(4, purl.indexOf("/", 4)) || undefined;
}

// The version the purl carries, for OS package rows whose version field the
// merge dropped: pkg:deb/debian/libssl3@3.5.1-1+deb13u1 is 3.5.1.
function purlVersion(component) {
  const purl = component.purl;
  if (typeof purl !== "string") {
    return undefined;
  }
  const at = purl.indexOf("@");
  if (at < 0) {
    return undefined;
  }
  const end = purl.indexOf("?", at);
  return purl.slice(at + 1, end >= 0 ? end : undefined);
}

// A component's version, from the field every component carries or from its
// purl.
function componentVersion(component) {
  return (
    (typeof component.version === "string" && component.version) ||
    purlVersion(component)
  );
}

function isOsPackage(component) {
  return OS_PACKAGE_PURL_TYPES.has(purlType(component) ?? "");
}

/**
 * The enabled Cargo features a build recorded, when the scan ran cargo
 * metadata; undefined when the BOM says nothing about features.
 *
 * @param {Object} component
 * @returns {string[]|undefined}
 */
function cargoResolvedFeatures(component) {
  const value = propertyValue(component, "cdx:cargo:resolvedFeatures");
  if (typeof value !== "string" || !value.length) {
    return undefined;
  }
  return value.split(",").map((feature) => feature.trim());
}

function isGoComponent(component) {
  return GO_VERSION_PROPERTIES.some((name) =>
    component.properties?.some((property) => property.name === name),
  );
}

function goVersion(component) {
  for (const name of GO_VERSION_PROPERTIES) {
    const version = comparableVersion(propertyValue(component, name));
    if (version) {
      return version;
    }
  }
  return undefined;
}

function goOverrideSettings(component) {
  const value = propertyValue(component, "cdx:go:godebug");
  if (typeof value !== "string" || !value.length) {
    return new Map();
  }
  const settings = new Map();
  for (const setting of value.split(",")) {
    const eq = setting.indexOf("=");
    if (eq > 0) {
      settings.set(setting.slice(0, eq).trim(), setting.slice(eq + 1).trim());
    }
  }
  return settings;
}

function isOpensslComponent(component) {
  if (
    String(
      propertyValue(component, "cdx:dynamic:cryptoLibrary") || "",
    ).toLowerCase() === "openssl"
  ) {
    return true;
  }
  const name = String(purlName(component) ?? component.name).toLowerCase();
  if (!OPENSSL_PACKAGE_NAMES.has(name)) {
    return false;
  }
  // The names are distro library names, but npm also has an openssl package,
  // so a purl of another ecosystem stays out. A component without a purl is
  // a file or traced component, where the name alone is unambiguous.
  return isOsPackage(component) || !component.purl;
}

function isRustlsComponent(component) {
  return (
    purlType(component) === "cargo" &&
    (purlName(component) === "rustls" || component.name === "rustls")
  );
}

function isElectronComponent(component) {
  return (
    (purlType(component) === "npm" || purlType(component) === "generic") &&
    (purlName(component) === "electron" || component.name === "electron")
  );
}

function isChromiumComponent(component) {
  if (!isOsPackage(component)) {
    return false;
  }
  return CHROMIUM_PACKAGE_NAMES.has(
    String(purlName(component) ?? component.name).toLowerCase(),
  );
}

function isNodeComponent(component) {
  if (
    isOsPackage(component) &&
    String(purlName(component) ?? component.name).toLowerCase() === "nodejs"
  ) {
    return true;
  }
  const name = String(component.name ?? "").toLowerCase();
  return (
    name === "node" &&
    (component.type === "platform" ||
      propertyValue(component, "cdx:node:buildVersion") !== undefined)
  );
}

function isJdkComponent(component) {
  if (
    propertyValue(component, "cdx:java:version") !== undefined ||
    propertyValue(component, "cdx:java:runtimeVersion") !== undefined
  ) {
    return true;
  }
  return component.name === "java" && component.type === "platform";
}

function jdkVersion(component) {
  return (
    comparableVersion(componentVersion(component)) ??
    comparableVersion(propertyValue(component, "cdx:java:version")) ??
    comparableVersion(propertyValue(component, "cdx:java:runtimeVersion"))
  );
}

/**
 * Identifies the library a component is, per the match keys of
 * data/tls-key-exchange-defaults.json. Returns the match key and the
 * component's comparable version, both undefined when it is none of the
 * libraries or its version cannot be compared.
 *
 * @param {Object} component
 * @param {Object} context Pre-collected facts of the whole BOM
 * @returns {{library: string|undefined, version: number[]|undefined}}
 */
function identifyComponent(component) {
  if (isGoComponent(component)) {
    return { library: "go", version: goVersion(component) };
  }
  if (isOpensslComponent(component)) {
    return {
      library: "openssl",
      version: comparableVersion(componentVersion(component)),
    };
  }
  if (isRustlsComponent(component)) {
    return {
      library: "rustls",
      version: comparableVersion(componentVersion(component)),
    };
  }
  if (isElectronComponent(component)) {
    return {
      library: "electron",
      version: comparableVersion(componentVersion(component)),
    };
  }
  if (isChromiumComponent(component)) {
    return {
      library: "chromium",
      version: comparableVersion(componentVersion(component)),
    };
  }
  if (isNodeComponent(component)) {
    return {
      library: "node",
      version: comparableVersion(componentVersion(component)),
    };
  }
  if (isJdkComponent(component)) {
    return { library: "jdk", version: jdkVersion(component) };
  }
  return { library: undefined, version: undefined };
}

function featureSatisfied(component, entry) {
  const features = cargoResolvedFeatures(component);
  if (entry.feature) {
    return features?.includes(entry.feature) === true;
  }
  if (entry.featureUnlessAbsent) {
    // The feature is on unless the build recorded its features and the
    // feature is not among them.
    return (
      features === undefined || features.includes(entry.featureUnlessAbsent)
    );
  }
  if (entry.featureAbsent) {
    return features !== undefined && !features.includes(entry.featureAbsent);
  }
  return true;
}

/**
 * The data file entry that decides a component's default key exchange, or
 * undefined when the BOM says nothing that decides one. Entries are matched
 * in file order, so a condition entry precedes the broader entry it refines.
 *
 * @param {Object} component
 * @param {Object} context Pre-collected facts of the whole BOM
 * @returns {Object|undefined}
 */
export function matchTlsKeyExchangeEntry(component, context) {
  const { library, version } = identifyComponent(component);
  if (!library || !version) {
    return undefined;
  }
  const godebug = goOverrideSettings(component);
  for (const entry of defaultsData.libraries[library]?.entries || []) {
    if (!inRange(version, entry)) {
      continue;
    }
    if (entry.override) {
      // An override entry matches only when the component carries the
      // setting it names, as godebug:tlsmlkem=0 in a Go component.
      const [setting, value] = entry.override
        .replace(/^godebug:/, "")
        .split("=");
      if (godebug.get(setting) !== value) {
        continue;
      }
      return entry;
    }
    if (entry.provider && !context.providers.has(entry.provider)) {
      continue;
    }
    if (!featureSatisfied(component, entry)) {
      continue;
    }
    return entry;
  }
  return undefined;
}

/**
 * The cdx:crypto:tls:* properties a matched entry adds to the component, or
 * undefined when no entry matched. defaultGroups is left out when the entry
 * records no group list.
 *
 * @param {Object} component
 * @param {Object} context Pre-collected facts of the whole BOM
 * @returns {Object[]|undefined}
 */
export function tlsKeyExchangeProperties(component, context) {
  const entry = matchTlsKeyExchangeEntry(component, context);
  if (!entry) {
    return undefined;
  }
  const properties = [
    {
      name: "cdx:crypto:tls:defaultKeyExchange",
      value: entry.class,
    },
  ];
  if (entry.groups?.length) {
    properties.push({
      name: "cdx:crypto:tls:defaultGroups",
      value: entry.groups.join(","),
    });
  }
  properties.push({
    name: "cdx:crypto:tls:defaultSource",
    value: entry.id,
  });
  if (entry.override) {
    properties.push({
      name: "cdx:crypto:tls:defaultOverride",
      value: entry.override,
    });
  }
  return properties;
}

/**
 * Enriches every component the data file decides, once per BOM, in one pass
 * over the components. Returns the BOM unchanged when it has no components.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with the default key-exchange properties added
 */
export function applyTlsKeyExchangeDefaults(bomJson) {
  const components = bomJson?.components;
  if (!Array.isArray(components) || !components.length) {
    return bomJson;
  }
  // Package names of the whole BOM decide the rustls crypto provider, which
  // no single component states on its own.
  const providers = new Set();
  for (const component of components) {
    const name = String(
      purlName(component) ?? component.name ?? "",
    ).toLowerCase();
    if (name === "aws-lc-rs" || name === "aws-lc-sys") {
      providers.add("aws-lc-rs");
    } else if (name === "ring" || name === "ring-sys") {
      providers.add("ring");
    }
  }
  const context = { providers };
  for (const component of components) {
    if (
      component.properties?.some(
        (property) => property.name === "cdx:crypto:tls:defaultKeyExchange",
      )
    ) {
      continue;
    }
    const properties = tlsKeyExchangeProperties(component, context);
    if (properties) {
      component.properties = [...(component.properties || []), ...properties];
    }
  }
  return bomJson;
}
