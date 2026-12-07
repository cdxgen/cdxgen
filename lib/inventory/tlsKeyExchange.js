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
 * - Go: the main module of a source scan (the component with
 *   cdx:go:goDirective, usually metadata.component) and Go binaries
 *   (cdx:go:buildVersion). Go turns a hybrid group on per release, but the
 *   main module's go line sets the GODEBUG defaults: a go line older than the
 *   release that turned a group on keeps it off (tlsmlkem=0 below go 1.24)
 *   whatever toolchain builds the module. The go.mod godebug block, and for a
 *   binary the DefaultGODEBUG line the linker recorded, travel as
 *   cdx:go:godebug. Dependency modules decide nothing.
 * - OpenSSL: an OS package called openssl, libssl3, libssl3t64, libssl1.1,
 *   libssl1.0.0, libcrypto3 or openssl-libs (the upstream version inside the
 *   distro version string decides: backports do not change the default
 *   groups), or a traced crypto library with the cdx:dynamic:cryptoLibrary
 *   property naming OpenSSL.
 * - rustls: pkg:cargo/rustls whose crypto provider is known, from its own
 *   cdx:cargo:resolvedFeatures or from the aws-lc-rs or ring crate the
 *   dependency graph lists under it; with both providers or neither, nothing
 *   is claimed.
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

// OS package names of the additional TLS stacks the data file records.
const NSS_PACKAGE_NAMES = new Set(["nss", "libnss", "libnss3", "mozilla-nss"]);
const LIBRESSL_PACKAGE_NAMES = new Set([
  "libressl",
  "libressl-devel",
  "libssl-libressl",
]);
const ENVOY_PACKAGE_NAMES = new Set(["envoy"]);
const CADDY_PACKAGE_NAMES = new Set(["caddy"]);
const HAPROXY_PACKAGE_NAMES = new Set(["haproxy"]);

// The Apple operating systems whose TLS is the system stack the OS 26
// releases turned hybrid.
const APPLE_OS_NAMES = new Set([
  "macos",
  "ios",
  "ipados",
  "tvos",
  "watchos",
  "visionos",
]);

// Runtimes and services that use the operating system's TLS library, so
// their answer is the OpenSSL (or LibreSSL) entry of the same BOM.
const OS_TLS_RUNTIME_NAMES = new Set([
  "python",
  "python3",
  "ruby",
  "php",
  "dotnet",
  "nginx",
  "apache",
  "apache2",
  "httpd",
  "curl",
]);

const OS_PACKAGE_PURL_TYPES = new Set(["deb", "rpm", "apk", "alpm", "brew"]);

// The crypto/tls GODEBUG settings that turn a default hybrid group off, with
// the Go minor release that turned the group on. A main module whose go line
// is older than that release gets the setting's old value "0" by default
// (internal/godebugs/table.go: Changed 23, 24 and 26, Old "0"), whatever
// toolchain builds it.
const GO_TLS_SETTINGS = {
  tlskyber: 23,
  tlsmlkem: 24,
  tlssecpmlkem: 26,
};

// A toolchain newer than any release the data file knows, for a source
// module whose toolchain is only bounded from below.
const GO_TOOLCHAIN_CEILING = [1, 999];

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
  const name = slash >= 0 ? path.slice(slash + 1) : path;
  // Homebrew names such as openssl@3 reach the purl percent-encoded.
  try {
    return decodeURIComponent(name);
  } catch {
    return name;
  }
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

function goGodebugSettings(component) {
  const value = propertyValue(component, "cdx:go:godebug");
  const settings = new Map();
  if (typeof value !== "string" || !value.length) {
    return settings;
  }
  for (const setting of value.split(",")) {
    const eq = setting.indexOf("=");
    if (eq > 0) {
      settings.set(setting.slice(0, eq).trim(), setting.slice(eq + 1).trim());
    }
  }
  return settings;
}

/**
 * What a Go component says about the program's TLS defaults: the toolchain
 * range that builds it and the crypto/tls GODEBUG values in effect.
 *
 * A binary (cdx:go:buildVersion) names its toolchain exactly, and its
 * cdx:go:godebug carries the TLS settings of the DefaultGODEBUG line the
 * linker recorded, which already folds in the main module's go line.
 *
 * A source module is the main module of its go.mod: the root component with
 * cdx:go:goDirective. Its go line sets the default of each setting (older
 * than the release that turned a group on means "0"), a godebug
 * `default=go1.N` line moves that base, and an explicit godebug setting wins.
 * The toolchain is the resolved one when go list ran; otherwise it is only
 * known to be at least the go and toolchain directives. A dependency
 * module's own go line (cdx:go:moduleGoVersion) decides nothing: only the
 * main module's go.mod and the toolchain set the program's defaults.
 *
 * @param {Object} component
 * @returns {{low: number[], high: number[], settings: Map<string,string>, reason: Map<string,string>}|undefined}
 */
function goTlsFacts(component) {
  const godebug = goGodebugSettings(component);
  const buildVersion = propertyValue(component, "cdx:go:buildVersion");
  if (buildVersion !== undefined) {
    const toolchain = comparableVersion(buildVersion);
    if (!toolchain) {
      return undefined;
    }
    const settings = new Map();
    const reason = new Map();
    for (const name of Object.keys(GO_TLS_SETTINGS)) {
      if (godebug.has(name)) {
        settings.set(name, godebug.get(name));
        reason.set(name, `godebug:${name}=${godebug.get(name)}`);
      }
    }
    return { low: toolchain, high: toolchain, settings, reason };
  }
  const goLine = comparableVersion(
    propertyValue(component, "cdx:go:goDirective"),
  );
  if (!goLine) {
    return undefined;
  }
  let base = goLine;
  let baseReason = `go-directive:go${goLine.join(".")}`;
  const defaultLine = godebug.get("default");
  if (defaultLine !== undefined) {
    const parsed = comparableVersion(defaultLine);
    if (!parsed) {
      return undefined;
    }
    base = parsed;
    baseReason = `godebug:default=${defaultLine}`;
  }
  const settings = new Map();
  const reason = new Map();
  for (const [name, changed] of Object.entries(GO_TLS_SETTINGS)) {
    if (godebug.has(name)) {
      settings.set(name, godebug.get(name));
      reason.set(name, `godebug:${name}=${godebug.get(name)}`);
    } else if (compareSegments(base, [1, changed]) < 0) {
      settings.set(name, "0");
      reason.set(name, baseReason);
    }
  }
  const resolved = comparableVersion(
    propertyValue(component, "cdx:go:resolvedToolchain"),
  );
  if (resolved) {
    return { low: resolved, high: resolved, settings, reason };
  }
  let low = goLine;
  for (const name of ["cdx:go:toolchainDirective", "cdx:go:toolchain"]) {
    const directive = comparableVersion(propertyValue(component, name));
    if (directive && compareSegments(directive, low) > 0) {
      low = directive;
    }
  }
  return { low, high: GO_TOOLCHAIN_CEILING, settings, reason };
}

// The data file entry a toolchain picks under the given GODEBUG values,
// with the reason of the setting that turned a default off.
function goEntryFor(toolchain, settings, reason) {
  const entryById = (id) =>
    defaultsData.libraries.go.entries.find((entry) => entry.id === id);
  const off = (name) => settings.get(name) === "0";
  if (compareSegments(toolchain, [1, 23]) < 0) {
    return { entry: entryById("go@<1.23.0") };
  }
  if (compareSegments(toolchain, [1, 24]) < 0) {
    return off("tlskyber")
      ? { entry: entryById("go@tlskyber-off"), reason: reason.get("tlskyber") }
      : { entry: entryById("go@>=1.23.0,<1.24.0") };
  }
  if (off("tlsmlkem")) {
    return {
      entry: entryById("go@tlsmlkem-off"),
      reason: reason.get("tlsmlkem"),
    };
  }
  if (compareSegments(toolchain, [1, 26]) < 0) {
    return { entry: entryById("go@>=1.24.0,<1.26.0") };
  }
  return off("tlssecpmlkem")
    ? {
        entry: entryById("go@tlssecpmlkem-off"),
        reason: reason.get("tlssecpmlkem"),
      }
    : { entry: entryById("go@>=1.26.0") };
}

/**
 * The data file entry a Go component decides, with the toolchain the match
 * used. When only a lower bound of the toolchain is known, the lowest and
 * the newest toolchain must give the same class and groups; otherwise the
 * BOM does not say which applies.
 *
 * @param {Object} component
 * @returns {{entry: Object, reason: (string|undefined), version: number[]|undefined}|undefined}
 */
function matchGoEntry(component) {
  const facts = goTlsFacts(component);
  if (!facts) {
    return undefined;
  }
  const lowest = goEntryFor(facts.low, facts.settings, facts.reason);
  if (compareSegments(facts.low, facts.high) === 0) {
    return { ...lowest, version: facts.low };
  }
  const newest = goEntryFor(facts.high, facts.settings, facts.reason);
  if (
    lowest.entry.class !== newest.entry.class ||
    lowest.entry.groups.join(",") !== newest.entry.groups.join(",")
  ) {
    return undefined;
  }
  return { ...lowest, version: facts.low };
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

function osPackageNameIn(component, names) {
  if (!isOsPackage(component)) {
    return false;
  }
  return names.has(String(purlName(component) ?? component.name).toLowerCase());
}

function isBctlsComponent(component) {
  if (purlType(component) !== "maven") {
    return false;
  }
  const name = String(purlName(component) ?? component.name).toLowerCase();
  return name.startsWith("bctls");
}

function isAppleOsComponent(component) {
  return (
    component.type === "operating-system" &&
    APPLE_OS_NAMES.has(String(component.name ?? "").toLowerCase())
  );
}

/**
 * A runtime or service whose TLS is the operating system's library, so its
 * default key exchange is whatever the system OpenSSL (or LibreSSL) package
 * of the same BOM offers, not a bundled stack.
 *
 * @param {Object} component
 * @returns {boolean}
 */
function isOsTlsRuntimeComponent(component) {
  const name = String(component.name ?? "").toLowerCase();
  if (component.type === "platform") {
    return OS_TLS_RUNTIME_NAMES.has(name);
  }
  // An OS package row of one of the runtimes (a distribution php or nginx
  // package, say) has no bundled TLS of its own.
  return (
    isOsPackage(component) &&
    OS_TLS_RUNTIME_NAMES.has(String(purlName(component) ?? name).toLowerCase())
  );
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
  if (osPackageNameIn(component, NSS_PACKAGE_NAMES)) {
    return {
      library: "nss",
      version: comparableVersion(componentVersion(component)),
    };
  }
  if (osPackageNameIn(component, LIBRESSL_PACKAGE_NAMES)) {
    return {
      library: "libressl",
      version: comparableVersion(componentVersion(component)),
    };
  }
  if (isBctlsComponent(component)) {
    return {
      library: "bctls",
      version: comparableVersion(componentVersion(component)),
    };
  }
  if (osPackageNameIn(component, ENVOY_PACKAGE_NAMES)) {
    return {
      library: "envoy",
      version: comparableVersion(componentVersion(component)),
    };
  }
  if (osPackageNameIn(component, CADDY_PACKAGE_NAMES)) {
    return {
      library: "caddy",
      version: comparableVersion(componentVersion(component)),
    };
  }
  if (osPackageNameIn(component, HAPROXY_PACKAGE_NAMES)) {
    return {
      library: "haproxy",
      version: comparableVersion(componentVersion(component)),
    };
  }
  if (isAppleOsComponent(component)) {
    return {
      library: "apple",
      version: comparableVersion(componentVersion(component)),
    };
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
  return matchTlsKeyExchange(component, context)?.entry;
}

function matchTlsKeyExchange(component, context) {
  if (
    propertyValue(component, "cdx:go:buildVersion") !== undefined ||
    propertyValue(component, "cdx:go:goDirective") !== undefined
  ) {
    const goMatch = matchGoEntry(component);
    return goMatch ? { ...goMatch, library: "go" } : undefined;
  }
  const { library, version } = identifyComponent(component);
  if (!library || !version) {
    return undefined;
  }
  let provider;
  if (library === "rustls") {
    provider = rustlsProvider(component, context);
    if (!provider) {
      return undefined;
    }
  }
  for (const entry of defaultsData.libraries[library]?.entries || []) {
    if (entry.override || !inRange(version, entry)) {
      continue;
    }
    if (entry.provider && entry.provider !== provider) {
      continue;
    }
    if (!featureSatisfied(component, entry)) {
      continue;
    }
    return { entry, library, version };
  }
  return undefined;
}

/**
 * The first version of the component's TLS library whose default is
 * hybrid post-quantum, for a component whose current default is classical
 * or pre-standard hybrid (cdxgen/cdxgen#4958): the release line the
 * component can move to, from the same data file the current default came
 * from. A conditional entry (a GODEBUG-style override, or a crate feature
 * that states a build's choice) is never a target, and a rustls candidate
 * must name the provider the component was matched with, so a ring build
 * has no target at all and the property says so.
 *
 * @param {Object} match The matched entry, library and version
 * @returns {{from: string, sourceId: string}|{from: string}|undefined}
 *   The version and entry id to name, or undefined for a hybrid component
 */
function hybridPqTarget(match) {
  const { entry, library, version, reason } = match;
  if (entry.class !== "classical" && entry.class !== "pre-standard-hybrid") {
    return undefined;
  }
  const candidates = (defaultsData.libraries[library]?.entries || []).filter(
    (candidate) =>
      candidate.class === "hybrid-pq" &&
      !candidate.override &&
      !candidate.feature &&
      (!candidate.provider || candidate.provider === entry.provider),
  );
  if (!candidates.length) {
    return { from: "never" };
  }
  const ordered = candidates.sort((left, right) =>
    compareSegments(
      comparableVersion(left.minVersion) ?? [0],
      comparableVersion(right.minVersion) ?? [0],
    ),
  );
  // A component an override pins below its library's default (a go binary
  // built with tlsmlkem=0 on a 1.25 toolchain) reaches the hybrid default
  // by removing the setting, not by upgrading, so its target is the first
  // version whose default is hybrid. A component a version holds back
  // moves to the first hybrid line at or above its own version (a JDK 26
  // names 27, not the 25.0.5 backport below it).
  const target =
    reason || version === undefined
      ? ordered[0]
      : (ordered.find(
          (candidate) =>
            compareSegments(
              comparableVersion(candidate.minVersion) ?? [0],
              version,
            ) >= 0,
        ) ?? ordered[0]);
  return { from: target.minVersion, sourceId: target.id };
}

// rustls features that select its crypto provider; the feature was spelled
// aws_lc_rs before it gained the aws-lc-rs alias.
const RUSTLS_PROVIDER_FEATURES = {
  "aws-lc-rs": "aws-lc-rs",
  aws_lc_rs: "aws-lc-rs",
  ring: "ring",
};

/**
 * The crypto provider a rustls component was built with: its own resolved
 * features when cargo metadata recorded them, otherwise the provider crates
 * the dependency graph lists under that rustls. With both providers, or
 * neither, the default is not decided by the build and nothing is claimed.
 *
 * @param {Object} component A rustls component
 * @param {Object} context Facts of the whole BOM
 * @returns {string|undefined} aws-lc-rs or ring
 */
function rustlsProvider(component, context) {
  const providers = new Set();
  const features = cargoResolvedFeatures(component);
  if (features) {
    for (const feature of features) {
      if (RUSTLS_PROVIDER_FEATURES[feature]) {
        providers.add(RUSTLS_PROVIDER_FEATURES[feature]);
      }
    }
  } else {
    for (const ref of context.dependsOn?.get(component["bom-ref"]) || []) {
      const provider = context.providerByRef?.get(ref);
      if (provider) {
        providers.add(provider);
      }
    }
  }
  return providers.size === 1 ? [...providers][0] : undefined;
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
  const match = matchTlsKeyExchange(component, context);
  if (!match?.entry) {
    return undefined;
  }
  return matchedTlsKeyExchangeProperties(match);
}

/**
 * The cdx:crypto:tls:* properties of one matched entry, as
 * tlsKeyExchangeProperties writes them.
 *
 * @param {Object} match A matchTlsKeyExchange result
 * @returns {Object[]|undefined}
 */
function matchedTlsKeyExchangeProperties(match) {
  const { entry, reason } = match;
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
  if (reason) {
    properties.push({
      name: "cdx:crypto:tls:defaultOverride",
      value: reason,
    });
  }
  // What to move to: the first version of this library whose default is
  // hybrid post-quantum. A release line with no such version says so.
  const target = hybridPqTarget(match);
  if (target) {
    properties.push({
      name: "cdx:crypto:tls:hybridPqFrom",
      value: target.from,
    });
    if (target.sourceId) {
      properties.push({
        name: "cdx:crypto:tls:hybridPqSource",
        value: target.sourceId,
      });
    }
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
  const components = Array.isArray(bomJson?.components)
    ? bomJson.components
    : [];
  const rootComponent = bomJson?.metadata?.component;
  const candidates = rootComponent
    ? [rootComponent, ...components]
    : components;
  if (!candidates.length) {
    return bomJson;
  }
  // The rustls crypto provider is the provider crate the dependency graph
  // lists under that rustls; no single component states it on its own.
  const providerByRef = new Map();
  for (const component of components) {
    if (purlType(component) !== "cargo" || !component["bom-ref"]) {
      continue;
    }
    const name = String(purlName(component) ?? "").toLowerCase();
    if (name === "aws-lc-rs") {
      providerByRef.set(component["bom-ref"], "aws-lc-rs");
    } else if (name === "ring") {
      providerByRef.set(component["bom-ref"], "ring");
    }
  }
  const dependsOn = new Map();
  for (const dependency of bomJson?.dependencies || []) {
    if (dependency?.ref && Array.isArray(dependency.dependsOn)) {
      dependsOn.set(dependency.ref, dependency.dependsOn);
    }
  }
  const context = { providerByRef, dependsOn };
  // The system OpenSSL row the OS-linked runtimes inherit: the first
  // OpenSSL package component whose entry the data file decides, with the
  // package that decided it, or LibreSSL when the image ships no OpenSSL.
  let systemTls;
  for (const component of components) {
    if (!isOpensslComponent(component) && !isLibreSslComponent(component)) {
      continue;
    }
    const match = matchTlsKeyExchange(component, context);
    if (match?.entry) {
      systemTls = { match, component };
      break;
    }
  }
  for (const component of candidates) {
    if (
      component.properties?.some(
        (property) => property.name === "cdx:crypto:tls:defaultKeyExchange",
      )
    ) {
      continue;
    }
    let properties;
    if (isNodeComponent(component) && isOsPackage(component)) {
      // A Node.js an OS package carries is a distribution build linked to
      // the system OpenSSL, so the bundled-OpenSSL entries of the node rows
      // would lie about it: it inherits the system row or claims nothing.
      properties = inheritedTlsProperties(component, systemTls);
    } else {
      properties = tlsKeyExchangeProperties(component, context);
      if (!properties) {
        properties = inheritedTlsProperties(component, systemTls);
      }
    }
    if (properties) {
      component.properties = [...(component.properties || []), ...properties];
    }
  }
  return bomJson;
}

function isLibreSslComponent(component) {
  const traced = String(
    propertyValue(component, "cdx:dynamic:cryptoLibrary") || "",
  ).toLowerCase();
  if (traced === "libressl") {
    return true;
  }
  return osPackageNameIn(component, LIBRESSL_PACKAGE_NAMES);
}

/**
 * The system TLS library's default, written on a runtime that uses the
 * operating system's library (Python, Ruby, PHP, .NET on Linux, nginx,
 * Apache, curl) and on a Node.js that an OS package carries (a distribution
 * build linked to the system OpenSSL, not the bundled one). The properties
 * are the system library's own, with cdx:crypto:tls:defaultSource naming
 * the package and cdx:crypto:tls:defaultInherited recording the
 * inheritance, so a reader can tell it from a native default.
 *
 * @param {Object} component The runtime component
 * @param {{match: Object, component: Object}|undefined} systemTls The
 *   matched OpenSSL or LibreSSL row of the BOM
 * @returns {Object[]|undefined}
 */
function inheritedTlsProperties(component, systemTls) {
  if (!systemTls) {
    return undefined;
  }
  const isOsNode = isNodeComponent(component) && isOsPackage(component);
  const usesSystemTls = isOsTlsRuntimeComponent(component) || isOsNode;
  if (!usesSystemTls) {
    return undefined;
  }
  const { match, component: libraryComponent } = systemTls;
  const properties = matchedTlsKeyExchangeProperties(match);
  if (!properties) {
    return undefined;
  }
  const source =
    libraryComponent.purl ||
    `${libraryComponent.name}@${libraryComponent.version ?? ""}`;
  const inherited = properties.filter(
    (property) =>
      property.name !== "cdx:crypto:tls:defaultSource" &&
      property.name !== "cdx:crypto:tls:hybridPqSource",
  );
  return [
    ...inherited,
    { name: "cdx:crypto:tls:defaultSource", value: source },
    { name: "cdx:crypto:tls:hybridPqSource", value: `${match.entry.id}` },
    { name: "cdx:crypto:tls:defaultInherited", value: "openssl" },
  ];
}
