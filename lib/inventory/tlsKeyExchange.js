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
 *   libssl1.0.0, libcrypto3, openssl-libs or the SUSE libopenssl3 and
 *   libopenssl1_1 (the upstream version inside the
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
 *   pkg:generic/node, cdx:node:buildVersion) or a NodeSource nodejs OS
 *   package, both of which bundle OpenSSL.
 * - JDK: the platform component named java, or an OS package or process row
 *   carrying cdx:java:version or cdx:java:runtimeVersion.
 *
 * Runtimes that use the operating system's TLS library (Python, .NET, Ruby,
 * PHP, including versioned package names such as python3.12 or php8.2-cli)
 * are deliberately absent: they inherit the entry of the system OpenSSL or
 * LibreSSL package (a deb, rpm or apk component). The package the runtime
 * depends on in the BOM dependency graph decides; without that link the
 * system packages decide only when they all give the same default. A
 * distribution nodejs package inherits only through the dependency graph.
 * A distribution haproxy package inherits only from a package it depends on
 * directly; the haproxy entry of the data file is for AWS-LC builds.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";
import { flattenComponents } from "./componentTree.js";
import { PQ_GROUPS, tlsGroupName } from "./tlsGroupConfig.js";
import {
  createTlsResolutionContext,
  resolveTlsKeyExchange,
} from "./tlsServerKeyExchange.js";

const defaultsData = JSON.parse(
  readFileSync(
    join(dirNameStr, "data", "tls-key-exchange-defaults.json"),
    "utf-8",
  ),
);

// The SSH default rows by id, so a KexAlgorithms list that modifies the
// default (+, ^ or -) resolves against the row that decided the default.
const sshDefaultRows = new Map(
  JSON.parse(
    readFileSync(
      join(dirNameStr, "data", "ssh-key-exchange-defaults.json"),
      "utf-8",
    ),
  ).libraries.map((row) => [row.id, row]),
);

// OS package names that carry OpenSSL, by their deb, rpm (Fedora and SUSE),
// apk and Homebrew names.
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
  "libcrypto1.1",
  "openssl-libs",
  "libopenssl3",
  "libopenssl1_1",
  "libopenssl1_0_0",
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
// A distribution's haproxy package is linked to the system OpenSSL. The
// AWS-LC builds HAProxy publishes are named haproxy-awslc
// (https://www.haproxy.com/downloads).
const HAPROXY_PACKAGE_NAMES = new Set(["haproxy"]);
const HAPROXY_AWSLC_PACKAGE_NAMES = new Set(["haproxy-awslc"]);
const AWSLC_PACKAGE_PREFIXES = ["aws-lc", "awslc", "libaws-lc", "libssl-awslc"];

// The Apple operating systems whose TLS is the system stack the OS 26
// releases turned hybrid.
// The Apple systems whose TLS stack the apple rows describe. Apple's page
// names no tvOS or watchOS release, so those systems claim nothing.
const APPLE_OS_NAMES = new Set(["macos", "ios", "ipados", "visionos"]);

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

// Package suffixes of the runtimes above that are still the same interpreter
// linked to the system library ("php8.2-cli", "php-fpm").
const OS_TLS_RUNTIME_SUFFIXES = ["-cli", "-fpm"];
// The runtimes whose distribution packages carry a version in the name
// ("python3.12", "ruby3.1", "php83").
const VERSIONED_RUNTIME_PREFIXES = ["python", "ruby", "php"];

const OS_PACKAGE_PURL_TYPES = new Set(["deb", "rpm", "apk", "alpm", "brew"]);
// The package types whose OpenSSL or LibreSSL package is the system library
// a runtime of the same image links to. A traced or file component, or a
// package of another ecosystem, is never that library.
const SYSTEM_TLS_PURL_TYPES = new Set(["deb", "rpm", "apk"]);
// How far down the dependency graph the system TLS package of a runtime is
// looked for (python3 -> python3.11 -> libpython3.11-stdlib -> libssl3).
const SYSTEM_TLS_SEARCH_DEPTH = 8;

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
// crypto/tls GODEBUG settings whose default the go line does not move: only
// an explicit setting counts. tlsdemote256ecc=0 restores the group order the
// 17 December 2026 releases changed; tlskex and tlsauth restrict what
// crypto/tls allows at all.
const GO_TLS_EXPLICIT_SETTINGS = ["tlsdemote256ecc", "tlskex", "tlsauth"];

// The release lines that carry the crypto/tls change of Go 1.26.12, Go
// 1.27.5 and Go 1.28 (https://go.dev/blog/go-256ecc-pqc): the key is the
// minor release, the value the first patch release of that line with the
// change. Every line from 1.28 on ships it, and no line before 1.26 does.
const TLS_PQC_BACKPORT_FIRST_PATCH = { 26: 12, 27: 5 };

/**
 * Whether a toolchain carries the crypto/tls change the Go team shipped in
 * Go 1.26.12, Go 1.27.5 and Go 1.28: P-384 and P-521 ahead of X25519 and
 * P-256, the narrowed key-share list, and the tlskex and tlsauth settings.
 * go.dev/doc/godebug names only the 1.27.5 backport, but
 * src/crypto/tls/defaults.go at the go1.26.12 tag carries the same change
 * (diffed against go1.26.11), and the internal/godebugs table there lists
 * tlskex and tlsauth.
 *
 * @param {number[]} toolchain comparableVersion of the toolchain
 * @returns {boolean}
 */
export function hasTlsPqcBackport(toolchain) {
  if (toolchain[0] !== 1) {
    return true;
  }
  const minor = toolchain[1] ?? 0;
  const firstPatch = TLS_PQC_BACKPORT_FIRST_PATCH[minor];
  if (firstPatch === undefined) {
    return minor >= 28;
  }
  return (toolchain[2] ?? 0) >= firstPatch;
}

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
    // A Go build version may carry experiments after a space
    // ("go1.26.10 X:boringcrypto"), and a pre-release ("go1.28rc1") is not
    // the release it precedes, so it cannot be compared.
    value = value.slice(2).split(/\s/)[0];
    if (/[a-z]/.test(value)) {
      return undefined;
    }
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

/**
 * Orders two comparableVersion results, a missing segment reading as 0.
 *
 * @param {number[]} left
 * @param {number[]} right
 * @returns {number} -1, 0 or 1
 */
export function compareSegments(left, right) {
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
export function purlVersion(component) {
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
 * cdx:go:goDirective. Its go line (or, in workspace mode, the go line of
 * go.work in cdx:go:workGoDirective) sets the default of each setting (older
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
    for (const name of [
      ...Object.keys(GO_TLS_SETTINGS),
      ...GO_TLS_EXPLICIT_SETTINGS,
    ]) {
      if (godebug.has(name)) {
        settings.set(name, godebug.get(name));
        reason.set(name, `godebug:${name}=${godebug.get(name)}`);
      }
    }
    return { low: toolchain, high: toolchain, settings, reason };
  }
  // In workspace mode the go command takes the default GODEBUG values from
  // the go line of go.work rather than the main module's go.mod, the same
  // precedence nativeBom.js uses for the standard library component.
  const workGoLine = comparableVersion(
    propertyValue(component, "cdx:go:workGoDirective"),
  );
  const goLine =
    workGoLine ||
    comparableVersion(propertyValue(component, "cdx:go:goDirective"));
  if (!goLine) {
    return undefined;
  }
  let base = goLine;
  let baseReason = workGoLine
    ? `go-work-directive:go${goLine.join(".")}`
    : `go-directive:go${goLine.join(".")}`;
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
  for (const name of GO_TLS_EXPLICIT_SETTINGS) {
    if (godebug.has(name)) {
      settings.set(name, godebug.get(name));
      reason.set(name, `godebug:${name}=${godebug.get(name)}`);
    }
  }
  const resolved = comparableVersion(
    propertyValue(component, "cdx:go:resolvedToolchain"),
  );
  if (resolved) {
    return { low: resolved, high: resolved, settings, reason };
  }
  let low = goLine;
  for (const name of [
    "cdx:go:workToolchainDirective",
    "cdx:go:toolchainDirective",
    "cdx:go:toolchain",
  ]) {
    const directive = comparableVersion(propertyValue(component, name));
    if (directive && compareSegments(directive, low) > 0) {
      low = directive;
    }
  }
  return { low, high: GO_TOOLCHAIN_CEILING, settings, reason };
}

// The data file entry a toolchain picks under the given GODEBUG values,
// with the reason of the setting that turned a default off. tlskex, which
// exists from Go 1.26.12, Go 1.27.5 and Go 1.28, narrows the groups of
// whatever entry the toolchain picks; on a toolchain without the setting
// the name does not exist and is ignored. When tlskex=pq leaves no hybrid
// group, the answer is undefined: the BOM claims nothing rather than guess.
function goEntryFor(toolchain, settings, reason) {
  const entryById = (id) =>
    defaultsData.libraries.go.entries.find((entry) => entry.id === id);
  const off = (name) => settings.get(name) === "0";
  const backport = hasTlsPqcBackport(toolchain);
  // tlsdemote256ecc=0 restores the old order under every other setting.
  const demoted = backport && !off("tlsdemote256ecc");
  let picked;
  if (compareSegments(toolchain, [1, 23]) < 0) {
    picked = { entry: entryById("go@<1.23.0") };
  } else if (compareSegments(toolchain, [1, 24]) < 0) {
    picked = off("tlskyber")
      ? { entry: entryById("go@tlskyber-off"), reason: reason.get("tlskyber") }
      : { entry: entryById("go@>=1.23.0,<1.24.0") };
  } else if (off("tlsmlkem")) {
    picked = {
      entry: entryById(demoted ? "go@tlsmlkem-off-demoted" : "go@tlsmlkem-off"),
      reason: reason.get("tlsmlkem"),
    };
  } else if (compareSegments(toolchain, [1, 26]) < 0) {
    picked = { entry: entryById("go@>=1.24.0,<1.26.0") };
  } else if (off("tlssecpmlkem")) {
    picked = {
      entry: entryById(
        demoted ? "go@tlssecpmlkem-off-demoted" : "go@tlssecpmlkem-off",
      ),
      reason: reason.get("tlssecpmlkem"),
    };
  } else if (!backport) {
    // From the backport releases P-384 and P-521 precede X25519 and P-256,
    // whatever go line the main module declares; tlsdemote256ecc=0 restores
    // the order. The lines before them keep it: the 1.26 line to 1.26.11 and
    // the 1.27 line to 1.27.4.
    picked = {
      entry: entryById(
        compareSegments(toolchain, [1, 27]) < 0
          ? "go@>=1.26.0,<1.26.12"
          : "go@>=1.27.0,<1.27.5",
      ),
    };
  } else if (!demoted) {
    picked = {
      entry: entryById("go@tlsdemote256ecc-off"),
      reason: reason.get("tlsdemote256ecc"),
    };
  } else {
    picked = {
      entry: entryById(
        compareSegments(toolchain, [1, 27]) < 0
          ? "go@>=1.26.12,<1.27.0"
          : "go@>=1.27.5",
      ),
    };
  }
  const tlskex = settings.get("tlskex");
  // On a toolchain without the setting the name does not exist and the
  // program runs with the full default list, so the filter applies to the
  // backported toolchains only.
  if (
    !backport ||
    !picked?.entry?.groups?.length ||
    !tlskex ||
    tlskex === "all" ||
    (tlskex !== "no256ecc" && tlskex !== "pq")
  ) {
    return picked;
  }
  const filtered =
    tlskex === "no256ecc"
      ? picked.entry.groups.filter(
          (group) => group !== "x25519" && group !== "secp256r1",
        )
      : picked.entry.groups.filter((group) => PQ_GROUPS.has(group));
  // tlskex=pq together with tlsmlkem=0 leaves no group to offer, which
  // the data file states no default for.
  if (!filtered.length) {
    return undefined;
  }
  // A filtered copy, never the data file's own entry. A setting that
  // already decided the entry stays the override, since it is the one that
  // sets the class.
  return {
    entry: { ...picked.entry, groups: filtered },
    reason: picked.reason ?? `godebug:tlskex=${tlskex}`,
  };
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
  if (!lowest) {
    return undefined;
  }
  if (compareSegments(facts.low, facts.high) === 0) {
    return { ...lowest, version: facts.low };
  }
  const newest = goEntryFor(facts.high, facts.settings, facts.reason);
  if (!newest) {
    return undefined;
  }
  // The groups are compared as sets: the release lines without the
  // 17 December 2026 backport reorder the classical groups against the
  // backported ones without changing which groups a toolchain offers, so a
  // go line whose toolchain may be either side of it still has a known
  // default. A tlskex setting only a backported toolchain honours makes the
  // two answers differ, and the BOM claims nothing.
  const groupSet = (entry) => [...entry.groups].sort().join(",");
  if (
    lowest.entry.class !== newest.entry.class ||
    groupSet(lowest.entry) !== groupSet(newest.entry)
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
  // a file or traced component, where the name alone is unambiguous. A
  // generic purl is also in: a JS dependency would carry an npm purl, so a
  // `pkg:generic/openssl` component comes from binary or rootfs
  // identification (blint naming a statically linked OpenSSL inside a
  // vendor binary, #5010), which is exactly the evidence this match needs.
  return (
    isOsPackage(component) ||
    !component.purl ||
    purlType(component) === "generic"
  );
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

// The directories whose executables an image's own packages or its build
// (the official python images compile into /usr/local) put on the PATH. An
// interpreter elsewhere (/opt, a uv or pyenv tree) may carry its own OpenSSL
// and is left alone.
const SYSTEM_EXECUTABLE_DIRS = [
  "/usr/local/bin/",
  "/usr/local/sbin/",
  "/usr/bin/",
  "/usr/sbin/",
  "/bin/",
  "/sbin/",
];

/**
 * An unpackaged executable a container or root file system scan found in a
 * system binary directory, such as /usr/local/bin/python3.12 in the official
 * python images, which build Python against the image's libssl.
 *
 * @param {Object} component
 * @returns {boolean}
 */
function isSystemExecutable(component) {
  if (component.type !== "file" || purlType(component) !== "generic") {
    return false;
  }
  if (propertyValue(component, "internal:is_executable") !== "true") {
    return false;
  }
  const path = String(propertyValue(component, "internal:SrcFile") ?? "");
  return SYSTEM_EXECUTABLE_DIRS.some(
    (dir) => path.startsWith(dir) && !path.slice(dir.length).includes("/"),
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
    return isOsTlsRuntimeName(name);
  }
  if (isSystemExecutable(component)) {
    return isOsTlsRuntimeName(name);
  }
  // An OS package row of one of the runtimes (a distribution php or nginx
  // package, say) has no bundled TLS of its own.
  return (
    isOsPackage(component) &&
    isOsTlsRuntimeName(String(purlName(component) ?? name).toLowerCase())
  );
}

/**
 * Is this lower-case name one of the OS-linked runtimes, by itself, with a
 * version in the name ("python3.12", "ruby3.1", "php83") or with a -cli or
 * -fpm suffix ("php8.2-cli", "php-cli")?
 *
 * @param {string} name Lower-case component or package name
 * @returns {boolean}
 */
function isOsTlsRuntimeName(name) {
  let base = name;
  for (const suffix of OS_TLS_RUNTIME_SUFFIXES) {
    if (base.endsWith(suffix)) {
      base = base.slice(0, -suffix.length);
      break;
    }
  }
  if (OS_TLS_RUNTIME_NAMES.has(base)) {
    return true;
  }
  for (const prefix of VERSIONED_RUNTIME_PREFIXES) {
    if (!base.startsWith(prefix)) {
      continue;
    }
    const rest = base.slice(prefix.length);
    if (
      rest.length > 0 &&
      rest[0] >= "0" &&
      rest[0] <= "9" &&
      [...rest].every((ch) => ch === "." || (ch >= "0" && ch <= "9"))
    ) {
      return true;
    }
  }
  return false;
}

/**
 * A Node.js an OS package carries that is a distribution build linked to
 * the system OpenSSL. NodeSource packages (version "22.20.0-1nodesource1")
 * are the upstream build with its bundled OpenSSL, so they are not.
 *
 * @param {Object} component
 * @returns {boolean}
 */
function isDistributionNode(component) {
  return (
    isNodeComponent(component) &&
    isOsPackage(component) &&
    !String(componentVersion(component) ?? "")
      .toLowerCase()
      .includes("nodesource")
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
function identifyComponent(component, context) {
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
  if (isAwsLcHaproxy(component, context)) {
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

// A HAProxy built with AWS-LC: the package HAProxy publishes under that name,
// or a haproxy package the dependency graph links to AWS-LC itself.
function isAwsLcHaproxy(component, context) {
  if (osPackageNameIn(component, HAPROXY_AWSLC_PACKAGE_NAMES)) {
    return true;
  }
  return (
    osPackageNameIn(component, HAPROXY_PACKAGE_NAMES) &&
    (context.dependsOn?.get(component["bom-ref"]) || []).some((ref) =>
      context.awsLcRefs?.has(ref),
    )
  );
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
    propertyValue(component, "cdx:go:goDirective") !== undefined ||
    propertyValue(component, "cdx:go:workGoDirective") !== undefined
  ) {
    const goMatch = matchGoEntry(component);
    return goMatch ? { ...goMatch, library: "go" } : undefined;
  }
  const { library, version } = identifyComponent(component, context);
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
  const components = flattenComponents(bomJson?.components);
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
  const awsLcRefs = new Set();
  for (const component of components) {
    const packageName = String(
      purlName(component) ?? component.name,
    ).toLowerCase();
    if (
      isOsPackage(component) &&
      AWSLC_PACKAGE_PREFIXES.some((prefix) => packageName.startsWith(prefix))
    ) {
      awsLcRefs.add(component["bom-ref"]);
    }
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
  const context = { providerByRef, dependsOn, awsLcRefs };
  // The system OpenSSL and LibreSSL packages the OS-linked runtimes may
  // inherit from, each with the entry the data file decides for it (none
  // when its version cannot be compared).
  const systemTlsPackages = new Map();
  for (const component of components) {
    if (
      !SYSTEM_TLS_PURL_TYPES.has(purlType(component) ?? "") ||
      (!isOpensslComponent(component) && !isLibreSslComponent(component))
    ) {
      continue;
    }
    const match = matchTlsKeyExchange(component, context);
    systemTlsPackages.set(component, match?.entry ? match : undefined);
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
    if (isDistributionNode(component)) {
      // A Node.js a distribution package carries is linked to the system
      // OpenSSL, so the bundled-OpenSSL entries of the node rows would lie
      // about it. It inherits only from an OpenSSL package the dependency
      // graph shows it uses, and otherwise claims nothing.
      properties = inheritedTlsProperties(
        component,
        systemTlsFor(component, systemTlsPackages, dependsOn, true),
      );
    } else {
      properties = tlsKeyExchangeProperties(component, context);
      if (!properties && osPackageNameIn(component, HAPROXY_PACKAGE_NAMES)) {
        // Only the package's own dependency counts: in RPM images systemd
        // depends on OpenSSL, so a longer path says nothing about linking.
        properties = inheritedTlsProperties(
          component,
          systemTlsFor(component, systemTlsPackages, dependsOn, true, 1),
        );
      } else if (!properties) {
        properties = inheritedTlsProperties(
          component,
          systemTlsFor(component, systemTlsPackages, dependsOn, false),
        );
      }
    }
    if (properties) {
      component.properties = [...(component.properties || []), ...properties];
    }
  }
  return bomJson;
}

/**
 * The system TLS package a runtime uses, with its matched entry. The package
 * the runtime depends on in the BOM dependency graph wins, nearest first.
 * Without such a link the BOM's system TLS packages are used only when they
 * all give the same default, because guessing between OpenSSL 1.1 and 3.5
 * would be worse than saying nothing; a runtime that must show the link
 * (a distribution Node.js) gets nothing without it. Packages whose version
 * the data file cannot decide make the answer unknown.
 *
 * @param {Object} runtime The runtime component
 * @param {Map<Object, Object|undefined>} packages System TLS packages and
 *   their matches
 * @param {Map<string, string[]>} dependsOn The BOM dependency graph
 * @param {boolean} requireLink Only a package the graph links counts
 * @param {number} [maxDepth] How far down the graph the package is looked for
 * @returns {{match: Object, component: Object}|undefined}
 */
function systemTlsFor(
  runtime,
  packages,
  dependsOn,
  requireLink,
  maxDepth = SYSTEM_TLS_SEARCH_DEPTH,
) {
  if (!packages.size) {
    return undefined;
  }
  const byRef = new Map();
  for (const component of packages.keys()) {
    if (typeof component["bom-ref"] === "string") {
      byRef.set(component["bom-ref"], component);
    }
  }
  let linked = [];
  const start = runtime["bom-ref"];
  if (typeof start === "string" && byRef.size) {
    const seen = new Set([start]);
    let frontier = [start];
    for (
      let depth = 0;
      depth < maxDepth && frontier.length && !linked.length;
      depth++
    ) {
      const next = [];
      for (const ref of frontier) {
        for (const child of dependsOn.get(ref) || []) {
          if (seen.has(child)) {
            continue;
          }
          seen.add(child);
          if (byRef.has(child)) {
            linked.push(byRef.get(child));
          }
          next.push(child);
        }
      }
      frontier = next;
    }
  }
  if (!linked.length) {
    if (requireLink) {
      return undefined;
    }
    linked = [...packages.keys()];
  }
  const matches = linked.map((component) => packages.get(component));
  if (matches.some((match) => !match)) {
    return undefined;
  }
  const decisions = new Set(
    matches.map((match) => `${match.library}|${match.entry.id}`),
  );
  if (decisions.size !== 1) {
    return undefined;
  }
  return { match: matches[0], component: linked[0] };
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
 * Apache, curl) and on a Node.js that a distribution package carries (a
 * build linked to the system OpenSSL, not the bundled one). The properties
 * are the system library's own, hybridPqFrom and hybridPqSource included,
 * with cdx:crypto:tls:defaultSource naming the package and
 * cdx:crypto:tls:defaultInherited (openssl or libressl) recording the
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
  const usesSystemTls =
    isOsTlsRuntimeComponent(component) ||
    isDistributionNode(component) ||
    osPackageNameIn(component, HAPROXY_PACKAGE_NAMES);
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
  // Every property is the library's own, hybridPqFrom and hybridPqSource
  // included (absent when the library is already hybrid-pq), except that
  // defaultSource names the package the default was inherited from.
  return [
    ...properties.map((property) =>
      property.name === "cdx:crypto:tls:defaultSource"
        ? { name: property.name, value: source }
        : property,
    ),
    {
      name: "cdx:crypto:tls:defaultInherited",
      value: match.library === "libressl" ? "libressl" : "openssl",
    },
  ];
}

function propertyValues(holder, name) {
  return (holder?.properties || [])
    .filter((property) => property.name === name && property.value)
    .map((property) => String(property.value));
}

const LOCAL_INFRA_SOURCES = new Set(["infra:haproxy", "infra:openvpn"]);

// A TLS protocol component a local stack serves takes the library default
// in the same BOM. A cloud listener (an `infra:` source other than HAProxy and
// OpenVPN, which run locally) is served by the provider's stack, and a client
// transport setting (`transport-config:`) describes a connection to another
// service, so neither does.
function servedByLocalStack(component) {
  const source = String(
    propertyValue(component, "cdx:crypto:tls:configSource") || "",
  );
  return (
    LOCAL_INFRA_SOURCES.has(source) ||
    (!source.startsWith("infra:") && !source.startsWith("transport-config:"))
  );
}

const EFFECTIVE_TLS_FACTS = new Set([
  "cdx:crypto:tls:effectiveKeyExchange",
  "cdx:crypto:tls:effectiveSource",
  "cdx:crypto:tls:effectiveConflict",
  "cdx:crypto:tls:effectiveFrom",
]);

function removeEffectiveTlsFacts(holder) {
  if (holder.properties) {
    holder.properties = holder.properties.filter(
      (property) => !EFFECTIVE_TLS_FACTS.has(property.name),
    );
  }
}

/**
 * The libraries of a BOM that serve TLS configurations: the system OpenSSL
 * and LibreSSL packages (or, without any, the OpenSSL or LibreSSL components
 * that are not part of a binary or a Cargo build) and the JDKs.
 *
 * @param {Object[]} components Flattened BOM components
 * @param {Set<string>} all Default classes of every component
 * @returns {Object} The libraries createTlsResolutionContext takes
 */
function servingLibraries(components, all) {
  const tlsLibraries = components.filter(
    (component) =>
      isOpensslComponent(component) || isLibreSslComponent(component),
  );
  let system = tlsLibraries.filter((component) =>
    SYSTEM_TLS_PURL_TYPES.has(purlType(component) ?? ""),
  );
  if (!system.length) {
    system = tlsLibraries.filter(
      (component) => !["generic", "cargo"].includes(purlType(component)),
    );
  }
  const classes = (list) =>
    new Set(
      list
        .map((component) =>
          propertyValue(component, "cdx:crypto:tls:defaultKeyExchange"),
        )
        .filter(Boolean),
    );
  return {
    all,
    systemTls: classes(system),
    jdk: classes(components.filter(isJdkComponent)),
    opensslVersions: system
      .filter(isOpensslComponent)
      .map((component) => comparableVersion(componentVersion(component)))
      .filter(Boolean),
    opensslDefaultClass: (version) =>
      defaultsData.libraries.openssl.entries.find((entry) =>
        inRange(version, entry),
      )?.class,
  };
}

const SSH_HYBRID_KEX = /mlkem|sntrup|kyber/i;

// An OpenSSH pattern list entry ("sntrup761x25519-sha512*") as a matcher.
function sshPatternMatches(pattern, name) {
  const regex = new RegExp(
    `^${pattern
      .toLowerCase()
      .replace(/[.+^${}()|[\]\\]/g, "\\$&")
      .replace(/\*/g, ".*")
      .replace(/\?/g, ".")}$`,
  );
  return regex.test(name.toLowerCase());
}

/**
 * The key-exchange class an SSH protocol component's KexAlgorithms list
 * configures. A replacement list decides by itself; a list that appends
 * (+), prepends (^) or removes (-) names is resolved against the default
 * row's hybrid algorithms, and stays unresolved without a single row.
 *
 * @param {Object} component SSH protocol component
 * @param {Object|undefined} defaultRow The ssh-key-exchange-defaults row
 * @returns {string|undefined} hybrid-pq, classical or undefined
 */
function sshConfiguredKexClass(component, defaultRow) {
  const offered = (
    propertyValue(component, "cdx:crypto:ssh:kexAlgorithms") || ""
  )
    .split(",")
    .filter(Boolean);
  const removed = (
    propertyValue(component, "cdx:crypto:ssh:kexAlgorithmsRemoved") || ""
  )
    .split(",")
    .filter(Boolean);
  const mode = propertyValue(component, "cdx:crypto:ssh:kexAlgorithmsMode");
  if (!mode) {
    if (!offered.length) {
      return undefined;
    }
    return offered.some((name) => SSH_HYBRID_KEX.test(name))
      ? "hybrid-pq"
      : "classical";
  }
  if (offered.some((name) => SSH_HYBRID_KEX.test(name))) {
    return "hybrid-pq";
  }
  if (!defaultRow) {
    return undefined;
  }
  const remaining = (defaultRow.defaultHybridKex || []).filter(
    (name) => !removed.some((pattern) => sshPatternMatches(pattern, name)),
  );
  return remaining.length ? "hybrid-pq" : "classical";
}

// SSH facts carry their own names: the cdx:crypto:tls:effective* facts
// describe TLS handshakes, and a reader must not count an sshd_config as a
// TLS endpoint. Replace, never append, as for the TLS facts.
function addSshEffectiveFact(holder, klass, source, conflictDefault) {
  const names = [
    "cdx:crypto:ssh:effectiveKeyExchange",
    "cdx:crypto:ssh:effectiveSource",
    "cdx:crypto:ssh:effectiveConflict",
    "cdx:crypto:ssh:defaultUnknown",
  ];
  holder.properties = (holder.properties || []).filter(
    (property) => !names.includes(property.name),
  );
  holder.properties.push(
    { name: names[0], value: klass },
    { name: names[1], value: source },
  );
  if (conflictDefault && conflictDefault !== klass) {
    holder.properties.push({ name: names[2], value: "true" });
  }
}

// The fact a lone SSH configuration carries when its effective key exchange
// cannot be decided: the configuration states no KexAlgorithms list and no
// component of the BOM names the OpenSSH implementation whose built-in
// default would decide, or a modifier list has no default row to resolve
// against. The unknown default is never written as an effective value; this
// property says why it could not be (#5083).
function addSshUnknownDefaultFact(component, reason) {
  component.properties = (component.properties || []).filter(
    (property) => property.name !== "cdx:crypto:ssh:defaultUnknown",
  );
  component.properties.push({
    name: "cdx:crypto:ssh:defaultUnknown",
    value: reason,
  });
}

// Why a lone SSH configuration has no resolvable default: no OpenSSH
// implementation in the BOM, several that disagree, or a package whose
// system crypto policy replaces the upstream order.
function sshUnknownReason(modifies, sources, classes, policyOverride) {
  const what = modifies
    ? "the KexAlgorithms list modifies the built-in default"
    : "the configuration states no KexAlgorithms";
  if (policyOverride) {
    return `${what} and the OpenSSH package is an RPM whose system crypto policy (crypto-policies) may replace the upstream default; the policy file was not read in the scanned tree`;
  }
  if (sources.size > 1 && (modifies || classes.size > 1)) {
    return `${what} and the BOM names several OpenSSH implementations whose built-in defaults differ (${[...sources].sort().join(", ")}), so the choice between them is ambiguous`;
  }
  return modifies
    ? `${what} and no component in this BOM names the OpenSSH implementation to resolve it against`
    : `${what} and no component in this BOM names the OpenSSH implementation whose built-in default decides`;
}

/**
 * Resolves one effective key exchange per role (#5009), as BOM facts:
 * `cdx:crypto:tls:effectiveKeyExchange` with `effectiveSource` of
 * `observed`, `configured` or `default`. Precedence is role-scoped, because
 * the three facts decide different ends of a connection: a traced client's
 * observed negotiation decides its own (client) services and never a
 * server's configured list, and a server configuration decides its protocol
 * component and never a client's default. Within a role, observed beats
 * configured beats default, and a configured-or-observed class that differs
 * from the unambiguous default of the library concerned is reported with
 * `effectiveConflict=true`. With several different defaults present no
 * default is guessed between them. How a TLS configuration component takes a
 * list from another file is resolveTlsKeyExchange's; `effectiveFrom` then
 * names that file.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with effective properties added
 */
export function applyEffectiveKeyExchange(bomJson) {
  const components = flattenComponents(bomJson?.components);
  const defaultClasses = new Set();
  // Only an OpenSSH implementation states what sshd and ssh negotiate by
  // default. A library row (golang.org/x/crypto/ssh) describes what a Go
  // program offers, and says nothing about an sshd_config found beside it.
  const sshDefaultClasses = new Set();
  const sshDefaultSources = new Set();
  let sshPolicyOverride = false;
  const subject = bomJson?.metadata?.component;
  for (const component of subject ? [subject, ...components] : components) {
    const tlsDefault = propertyValue(
      component,
      "cdx:crypto:tls:defaultKeyExchange",
    );
    if (tlsDefault && component !== subject) {
      defaultClasses.add(tlsDefault);
    }
    const sshDefault = propertyValue(
      component,
      "cdx:crypto:ssh:defaultHybridPq",
    );
    const sshSource = propertyValue(component, "cdx:crypto:ssh:defaultSource");
    if (
      sshDefault !== undefined &&
      sshDefaultRows.get(sshSource)?.implementation === "openssh"
    ) {
      sshDefaultClasses.add(sshDefault === "true" ? "hybrid-pq" : "classical");
      sshDefaultSources.add(sshSource);
      if (propertyValue(component, "cdx:crypto:ssh:cryptoPolicyMayOverride")) {
        sshPolicyOverride = true;
      }
    }
  }
  const sshDefaultClass =
    sshDefaultClasses.size === 1 && !sshPolicyOverride
      ? [...sshDefaultClasses][0]
      : undefined;
  const sshDefaultRow =
    sshDefaultSources.size === 1 && !sshPolicyOverride
      ? sshDefaultRows.get([...sshDefaultSources][0])
      : undefined;
  const singleDefault =
    defaultClasses.size === 1 ? [...defaultClasses][0] : undefined;
  const tlsContext = createTlsResolutionContext(
    components,
    servingLibraries(components, defaultClasses),
  );
  const addFact = (holder, klass, source, conflictDefault, from) => {
    if (!klass) {
      return;
    }
    // Replace, never append: evinse re-runs postProcess over BOMs that may
    // already carry the fact, and a second run must not duplicate it.
    removeEffectiveTlsFacts(holder);
    holder.properties = [
      ...holder.properties,
      {
        name: "cdx:crypto:tls:effectiveKeyExchange",
        value: klass,
      },
      {
        name: "cdx:crypto:tls:effectiveSource",
        value: source,
      },
    ];
    if (conflictDefault && conflictDefault !== klass) {
      holder.properties.push({
        name: "cdx:crypto:tls:effectiveConflict",
        value: "true",
      });
    }
    if (from) {
      holder.properties.push({
        name: "cdx:crypto:tls:effectiveFrom",
        value: from,
      });
    }
  };
  for (const component of components) {
    const cryptoProps = component.cryptoProperties;
    if (cryptoProps?.assetType !== "protocol") {
      continue;
    }
    const protocolType = cryptoProps.protocolProperties?.type;
    if (protocolType === "tls") {
      // A fact an earlier run wrote must not outlive the answer.
      removeEffectiveTlsFacts(component);
      const answer = resolveTlsKeyExchange(
        component,
        servedByLocalStack(component),
        tlsContext,
      );
      if (answer) {
        addFact(
          component,
          answer.klass,
          answer.source,
          answer.stackDefault,
          answer.from,
        );
      }
    } else if (protocolType === "ssh") {
      const configured = sshConfiguredKexClass(component, sshDefaultRow);
      if (configured) {
        addSshEffectiveFact(
          component,
          configured,
          "configured",
          sshDefaultClass,
        );
      } else if (
        sshDefaultClass &&
        !propertyValue(component, "cdx:crypto:ssh:kexAlgorithmsMode")
      ) {
        addSshEffectiveFact(component, sshDefaultClass, "default", undefined);
      } else {
        addSshUnknownDefaultFact(
          component,
          sshUnknownReason(
            Boolean(
              propertyValue(component, "cdx:crypto:ssh:kexAlgorithmsMode"),
            ),
            sshDefaultSources,
            sshDefaultClasses,
            sshPolicyOverride,
          ),
        );
      }
    }
  }
  // Client role: a traced service's observed negotiation decides that
  // service. `negotiated` with its group names the class; `not-offered` and
  // `server-declined` both observed a classical negotiation.
  for (const service of bomJson?.services || []) {
    const outcomes = propertyValues(service, "cdx:crypto:tls:pqOutcome");
    if (!outcomes.length) {
      continue;
    }
    const negotiatedGroups = propertyValues(
      service,
      "cdx:crypto:tls:negotiatedGroup",
    ).map(tlsGroupName);
    // `negotiated` means a hybrid group was selected. A recorded group
    // decides the class; without one the outcome alone is hybrid-pq.
    let klass = "classical";
    if (negotiatedGroups.some((group) => PQ_GROUPS.has(group))) {
      klass = "hybrid-pq";
    } else if (outcomes.includes("negotiated") && !negotiatedGroups.length) {
      klass = "hybrid-pq";
    }
    addFact(service, klass, "observed", singleDefault);
  }
  return bomJson;
}
