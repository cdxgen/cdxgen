import { readFileSync, statSync } from "node:fs";
import { cpus } from "node:os";
import { basename, isAbsolute, join, relative, resolve, sep } from "node:path";
import process from "node:process";

import { DEBUG_MODE } from "../core/activity.js";
import { compareCodeUnits } from "../core/compare.js";
import {
  getTmpDir,
  safeExistsSync,
  safeMkdtempSync,
  safeRmSync,
  safeSpawnSync,
  safeWriteSync,
} from "../core/fs.js";
import { dirNameStr } from "../core/paths.js";
import {
  copyLargeReport,
  reportPluginRunFailure,
  resolvePluginSourceDir,
} from "../core/pluginRun.js";
import {
  encodeUriReference,
  hasInlineCredential,
  sanitizeBomEndpointUrl,
} from "../core/propertySanitizer.js";
import { appendUniqueProperty } from "../inventory/depsUtils.js";
import { appendCryptoOccurrence } from "../inventory/evidenceUtils.js";
import { occurrenceLocationKey } from "../inventory/occurrenceKey.js";
import { resolvePluginBinary } from "../inventory/plugins.js";
import {
  canonicalPurlFromLooseString,
  tryBuildPurl,
} from "../inventory/purl.js";
import { isLargeJsonFile } from "../parsers/largeJson.js";
import { golemCryptoReach } from "./golemCryptoReach.js";
import {
  findGolemModuleDirs,
  goWorkApplies,
  isFailedGolemReport,
  mergeGolemReports,
} from "./golemModules.js";
import { readLargeGolemReport } from "./golemReport.js";
import {
  findLeftOutGoDirs,
  goBuildSettings,
  listProjectGoPackages,
} from "./goModules.js";
import {
  addMemorySafetyEvidence,
  readMemorySafetyFindings,
} from "./memorySafety.js";

const GO_LANGUAGES = new Set(["go", "golang"]);
const GOLEM_CALLGRAPH_MODES = new Set(["none", "static", "cha", "rta", "vta"]);
const GOLEM_DATAFLOW_MODES = new Set(["none", "security", "crypto", "all"]);
const GOLEM_DATAFLOW_CALLGRAPH_MODES = new Set([
  "none",
  "static",
  "cha",
  "rta",
  "vta",
]);

import { recordDegradation } from "../core/buildLedger.js";
import { reportMessage } from "../core/messages.js";
import { recordAlgorithmArgument } from "../inventory/cryptoAgility.js";
import {
  applyAlgorithmProperties,
  resolveAlgorithmFamily,
} from "../inventory/cryptoAlgorithmFamily.js";
import { canonicalAlgorithm } from "../inventory/cryptoIdentity.js";
import { PQ_GROUPS } from "../inventory/tlsGroupConfig.js";

const GOLEM_CRYPTO_OIDS = JSON.parse(
  readFileSync(join(dirNameStr, "data", "crypto-oid.json"), "utf-8"),
);
// The key types golem names by a size or a curve: an RSA modulus, and the EC
// algorithms, whose curve golem proves at the call.
const RSA_ENCRYPTION_OID = "1.2.840.113549.1.1.1";
const EC_PUBLIC_KEY_OID = "1.2.840.10045.2.1";
const ECDH_OID = "1.3.132.1.12";

const GOLEM_CRYPTO_PRIMITIVES = new Set([
  "drbg",
  "mac",
  "block-cipher",
  "stream-cipher",
  "signature",
  "hash",
  "pke",
  "xof",
  "kdf",
  "key-agree",
  "kem",
  "ae",
  "combiner",
  "other",
  "unknown",
]);

function golemBin() {
  return resolvePluginBinary("golem");
}

function addSetValue(map, key, value) {
  if (!key || !value) {
    return;
  }
  map[key] ??= new Set();
  map[key].add(value);
}

function addPropertyValue(map, key, name, value) {
  if (!key || value === undefined || value === null || value === "") {
    return;
  }
  map[key] ??= [];
  appendUniqueProperty(map[key], name, value);
}

// Releases whose go command checks the flags of #cgo directives.
const CGO_FIXED_GO_VERSIONS = "go1.26.11 or go1.27.4";

/**
 * Build the function that names a file of a golem report in the BOM. golem
 * names every position by the absolute path of its file on the scanning host,
 * which would tell a BOM's readers the account name, the workspace layout and
 * the module cache location. A file below the analyzed directory is named
 * relative to it, as the other evidence collectors name theirs; a file of
 * another module, such as a dependency in the module cache, below that
 * module's `path@version`; any other file, such as one of the standard
 * library, by its base name. A name that is not absolute is kept as it is.
 *
 * @param {object} [golemReport={}] Parsed golem analysis report
 * @returns {(a: string) => string} Maps a file name golem reports to the
 *   name the BOM keeps
 */
function golemFileNamer(golemReport = {}) {
  const roots = [
    golemReport.options?.directory,
    golemReport.runtime?.workingDir,
  ].map((dir) => ({ dir, prefix: "" }));
  const modules = [
    ...(golemReport.rootModules || []),
    ...(golemReport.modules || []),
  ]
    .filter((module) => module?.path && typeof module.dir === "string")
    .sort((left, right) => right.dir.length - left.dir.length);
  for (const module of modules) {
    roots.push({
      dir: module.dir,
      prefix: `${module.path}${module.version ? `@${module.version}` : ""}/`,
    });
  }
  const names = new Map();
  return (filename) => {
    if (typeof filename !== "string" || !isAbsolute(filename)) {
      return filename;
    }
    if (!names.has(filename)) {
      let name = basename(filename);
      for (const { dir, prefix } of roots) {
        if (typeof dir !== "string" || !isAbsolute(dir)) {
          continue;
        }
        const rel = relative(dir, filename);
        if (
          rel &&
          rel !== ".." &&
          !rel.startsWith(`..${sep}`) &&
          !isAbsolute(rel)
        ) {
          name = `${prefix}${rel.split(sep).join("/")}`;
          break;
        }
      }
      names.set(filename, name);
    }
    return names.get(filename);
  };
}

function rangeLocation(range, fileName) {
  const start = range?.start;
  if (!start?.filename) {
    return undefined;
  }
  return occurrenceLocationKey(fileName(start.filename), start.line);
}

function positionLocation(position, fileName) {
  if (!position?.filename) {
    return undefined;
  }
  return occurrenceLocationKey(fileName(position.filename), position.line);
}

function purlWithoutVersion(purl) {
  return purl?.split("?")[0].split("#")[0].split("@")[0];
}

function modulePurl(module) {
  // cdxgen reports a module that a replace directive swapped out under the
  // replacement's coordinates, which golem names as replace.purl. A directory
  // replacement has none, and its versionless component matches module.purl.
  return module?.replace?.purl || module?.purl || module?.PURL;
}

// The canonical form of every purl an alias map was asked about, so a report
// naming one module in many usages parses its purl once.
const purlMatchKeyCache = new WeakMap();

/**
 * The form two purls of one module share. Golem prints a module path as Go
 * does, keeping its upper-case letters (github.com/BurntSushi/toml), while
 * cdxgen components carry the canonical golang purl, which lower-cases them.
 * Canonicalising both sides also reads an unescaped `+incompatible` like the
 * escaped one.
 *
 * @param {string} purl A purl from the report or a component
 * @param {Map} purlAliasMap The alias map the key belongs to
 * @returns {string} The canonical purl, or the purl itself when it cannot be
 *   parsed
 */
function purlMatchKey(purl, purlAliasMap) {
  let cache = purlMatchKeyCache.get(purlAliasMap);
  if (!cache) {
    cache = new Map();
    purlMatchKeyCache.set(purlAliasMap, cache);
  }
  if (!cache.has(purl)) {
    cache.set(purl, canonicalPurlFromLooseString(purl) || purl);
  }
  return cache.get(purl);
}

function createPurlAliasMap(components = []) {
  const purlAliasMap = new Map();
  const versionsByName = new Map();
  for (const component of components) {
    // The maps of an evidence run are keyed by these purls, so a value that is
    // not a purl is not one to key them by.
    if (
      typeof component?.purl !== "string" ||
      !component.purl.startsWith("pkg:")
    ) {
      continue;
    }
    const key = purlMatchKey(component.purl, purlAliasMap);
    purlAliasMap.set(key, component.purl);
    const name = purlWithoutVersion(key);
    if (name) {
      const versions = versionsByName.get(name) || new Map();
      versionsByName.set(name, versions.set(key.split("?")[0], component.purl));
    }
  }
  // A version the BOM lacks, or none at all, is credited to the module's only
  // component. With several versions the report does not say which is meant.
  for (const [name, versions] of versionsByName) {
    if (versions.size === 1 && !purlAliasMap.has(name)) {
      purlAliasMap.set(name, versions.values().next().value);
    }
  }
  return purlAliasMap;
}

function resolveComponentPurl(purl, purlAliasMap) {
  if (!purl) {
    return undefined;
  }
  const key = purlMatchKey(purl, purlAliasMap);
  return (
    purlAliasMap.get(key) ||
    // A package subpath (`#internal`) names a part of the module.
    purlAliasMap.get(key.split("#")[0]) ||
    purlAliasMap.get(purlWithoutVersion(key))
  );
}

function addResolvedPurl(purls, purl, purlAliasMap) {
  const resolvedPurl = resolveComponentPurl(purl, purlAliasMap);
  if (resolvedPurl) {
    purls.add(resolvedPurl);
  }
}

function addResolvedPurls(purls, values, purlAliasMap) {
  for (const value of values || []) {
    addResolvedPurl(purls, value, purlAliasMap);
  }
}

// The modules of a report keyed by path, built once per modules array so that
// looking up the module of a symbol does not scan every module for every
// call-graph edge, signal and data-flow node.
const modulesByPathCache = new WeakMap();

function modulesByPath(modules) {
  let byPath = modulesByPathCache.get(modules);
  if (!byPath) {
    byPath = new Map();
    for (const module of modules) {
      if (!module?.path) {
        continue;
      }
      const known = byPath.get(module.path);
      if (known === undefined) {
        byPath.set(module.path, module);
      } else if (known && modulePurl(known) !== modulePurl(module)) {
        // Two versions of one path, as a report over several modules can
        // hold: the path alone does not say which one a symbol belongs to.
        byPath.set(module.path, null);
      }
    }
    modulesByPathCache.set(modules, byPath);
  }
  return byPath;
}

/**
 * The module of a symbol or package path: the longest module path that is the
 * value itself or is followed by "." or "/" in it.
 *
 * @param {string} [symbol] Symbol name or package path
 * @param {Array<object>} [modules=[]] Modules of the golem report
 * @returns {object|undefined} The module, or undefined when none matches or the
 *   matching path has several versions
 */
function symbolModule(symbol, modules = []) {
  if (!symbol) {
    return undefined;
  }
  const byPath = modulesByPath(modules);
  for (
    let end = symbol.length;
    end > 0;
    end = Math.max(
      symbol.lastIndexOf(".", end - 1),
      symbol.lastIndexOf("/", end - 1),
    )
  ) {
    const match = byPath.get(symbol.slice(0, end));
    if (match !== undefined) {
      return match || undefined;
    }
  }
  return undefined;
}

function frameFromUsage(usage, fileName) {
  const start = usage?.range?.start;
  if (!start?.filename) {
    return undefined;
  }
  return {
    package: usage.enclosing?.id?.split("|")[0] || "",
    module: usage.enclosing?.kind || "",
    function: usage.enclosing?.name || "",
    line: start.line || undefined,
    column: start.column || undefined,
    fullFilename: fileName(start.filename),
  };
}

function frameFromEdge(edge, fileName) {
  const position = edge?.position;
  if (!position?.filename) {
    return undefined;
  }
  return {
    package: edge.sourceId?.split(".").slice(0, -1).join(".") || "",
    module: edge.callType || "",
    function: edge.sourceName || edge.sourceId || "",
    line: position.line || undefined,
    column: position.column || undefined,
    fullFilename: fileName(position.filename),
  };
}

function frameFromCallGraphNode(node, fallbackName, fileName) {
  const position = node?.position;
  if (!position?.filename) {
    return undefined;
  }
  return {
    package:
      node.packagePath ||
      (fallbackName || "").split(".").slice(0, -1).join("."),
    module: node.kind || "",
    function: node.label || node.name || fallbackName || "",
    line: position.line || undefined,
    column: position.column || undefined,
    fullFilename: fileName(position.filename),
  };
}

function frameLocationKey(frame) {
  if (!frame?.fullFilename) {
    return undefined;
  }
  return `${frame.fullFilename}#${frame.line || ""}#${frame.column || ""}`;
}

function dedupeFrames(frames = []) {
  const seen = new Set();
  const out = [];
  for (const frame of frames) {
    const key = frameLocationKey(frame);
    if (!key || seen.has(key)) {
      continue;
    }
    seen.add(key);
    out.push(frame);
  }
  return out;
}

function frameFromDataFlowNode(node, fallbackFunction, fileName) {
  const position = node?.position;
  if (!position?.filename) {
    return undefined;
  }
  const functionName = node.function || fallbackFunction || "";
  return {
    package: node.packagePath || functionName.split(".").slice(0, -1).join("."),
    module: node.kind || node.category || "",
    function: functionName || node.symbol || node.name || "",
    line: position.line || undefined,
    column: position.column || undefined,
    fullFilename: fileName(position.filename),
  };
}

function addFrame(dataFlowFrames, purl, frame) {
  if (!purl || !frame) {
    return;
  }
  dataFlowFrames[purl] ??= [];
  dataFlowFrames[purl].push([frame]);
}

function addCountProperty(properties, name, count) {
  if (count && count > 0) {
    appendUniqueProperty(properties, name, count);
  }
}

function normalizedPositiveInteger(value) {
  const intValue = Number.parseInt(value, 10);
  if (Number.isFinite(intValue) && intValue > 0) {
    return intValue;
  }
  return undefined;
}

function sortedCsv(values) {
  const filteredValues = [...new Set((values || []).filter(Boolean))].sort();
  return filteredValues.length ? filteredValues.join(",") : undefined;
}

function incrementNestedCount(map, key, name) {
  if (!key || !name) {
    return;
  }
  map[key] ??= {};
  map[key][name] = (map[key][name] || 0) + 1;
}

function incrementCount(map, key) {
  if (!key) {
    return;
  }
  map[key] = (map[key] || 0) + 1;
}

function isCryptoDataFlowSlice(slice) {
  return [
    slice?.sourceCategory,
    slice?.sinkCategory,
    slice?.ruleId,
    slice?.ruleName,
    ...(slice?.taintKinds || []),
  ]
    .filter(Boolean)
    .some((value) => String(value).toLowerCase().includes("crypto"));
}

function cryptoBomRef(kind, name, version) {
  return `crypto/${kind}/${encodeURIComponent(name)}@${encodeURIComponent(version || name)}`;
}

function safeCryptoPrimitive(primitive) {
  if (GOLEM_CRYPTO_PRIMITIVES.has(primitive)) {
    return primitive;
  }
  return primitive ? "other" : undefined;
}

function cryptoSourceLocation(item, fileName) {
  const start = item?.range?.start;
  if (!start?.filename) {
    return undefined;
  }
  return `${fileName(start.filename)}:${start.line || 0}:${start.column || 0}`;
}

function appendCryptoComponentProperty(component, name, value) {
  component.properties ??= [];
  appendUniqueProperty(component.properties, name, value);
}

function appendGolemCryptoOccurrence(component, item, fileName) {
  const start = item?.range?.start;
  if (!start?.filename) {
    return;
  }
  recordAlgorithmArgument(
    component,
    appendCryptoOccurrence(component, item, fileName(start.filename), start),
    item,
  );
}

function mergeCryptoComponent(componentsByRef, component, item, fileName) {
  const existing = componentsByRef.get(component["bom-ref"]);
  if (!existing) {
    componentsByRef.set(component["bom-ref"], component);
    appendCryptoComponentProperty(
      component,
      "cdx:golem:crypto:sourceLocation",
      cryptoSourceLocation(item, fileName),
    );
    appendGolemCryptoOccurrence(component, item, fileName);
    return component;
  }
  appendCryptoComponentProperty(
    existing,
    "cdx:golem:crypto:sourceLocation",
    cryptoSourceLocation(item, fileName),
  );
  appendGolemCryptoOccurrence(existing, item, fileName);
  return existing;
}

// The compact upper-case names golem prints that no identity OID answers,
// and the OID each of them states. HMAC-SHA-1 is RFC 8017's
// id-hmacWithSHA1 (1.2.840.113549.2.7), the identifier the registry's
// HMAC variant pattern spells; the PKIX hmacSHA OID (1.3.6.1.5.5.8.1.2)
// shares the derived registry name, so the derived map refuses the guess.
// HMAC-SHA-512/224 and HMAC-SHA-512/256 are the RSADSI OIDs OpenSSL's
// objects.txt registers (rsadsi 2 12 and 2 13). ECDSA is the curve-less
// id-ecPublicKey (RFC 5480), which names the key type.
const GOLEM_NAME_OIDS = new Map([
  ["ECDSA", "1.2.840.10045.2.1"],
  ["HMACSHA1", "1.2.840.113549.2.7"],
  ["HMACSHA512224", "1.2.840.113549.2.12"],
  ["HMACSHA512256", "1.2.840.113549.2.13"],
]);

// The bare constructions a name states without an OID or a parameter set, and
// HPKE and the hybrid KEMs it uses, which have none registered: the component
// keeps its name and the family the name decides, and no OID is invented for
// it.
const GOLEM_OIDLESS_NAMES = new Set([
  "HMAC",
  "HKDF",
  "HPKE",
  "MLDSA",
  "MLKEM768P256",
  "MLKEM768X25519",
  "MLKEM1024P384",
]);

const compactGolemName = (name) =>
  String(name || "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "");

function oidOfGolemName(name) {
  const compact = compactGolemName(name);
  return compact ? GOLEM_NAME_OIDS.get(compact) : undefined;
}

// What golem states about an algorithm, for canonicalAlgorithm. golem 4.7.0
// states a name and an OID; a later report adds the RSA modulus length and
// the curve it proved, which decide the identity.
function golemAlgorithmContext(asset, algorithmMetadata) {
  const { curve, keySize } = asset.properties || {};
  const family = String(asset.name).split("-")[0];
  if (curve && (family === "ECDSA" || family === "ECDH")) {
    return {
      oid: family === "ECDSA" ? EC_PUBLIC_KEY_OID : ECDH_OID,
      curve,
      name: asset.name,
    };
  }
  const keyBits = Number(keySize);
  if (family === "RSA" && Number.isInteger(keyBits) && keyBits > 0) {
    return { oid: RSA_ENCRYPTION_OID, keyBits, name: asset.name };
  }
  return {
    oid: asset.oid || algorithmMetadata?.oid,
    name: asset.name,
  };
}

function cryptoAlgorithmComponent(asset) {
  const algorithmMetadata = GOLEM_CRYPTO_OIDS[asset.name];
  // An asset whose OID is unknown resolves through its name: the shared
  // identity table carries the post-quantum names golem prints
  // ("ml-kem-768", "ML-DSA-65") and the stateful hash-based ones, so a
  // name-only asset lands on the same component an OID-carrying one does.
  const identity = canonicalAlgorithm(
    golemAlgorithmContext(asset, algorithmMetadata),
  );
  const oid =
    identity?.oid ||
    asset.oid ||
    algorithmMetadata?.oid ||
    oidOfGolemName(asset.name);
  if (!oid && !GOLEM_OIDLESS_NAMES.has(compactGolemName(asset.name))) {
    // A name neither the identity table nor the fallback answers: the
    // asset is dropped, and the degradation says so instead of the drop
    // staying silent (issue 4957).
    recordDegradation("golem.crypto.algorithm-unresolved", {
      ecosystem: "go",
      tool: "golem",
      impact: "none",
      command: "golem analyze",
      detail: `The golem asset "${asset.name}" names no algorithm the identity tables resolve, so it contributes no component to the CBOM.`,
    });
    return undefined;
  }
  const primitive = safeCryptoPrimitive(asset.primitive);
  const algorithmProperties = {
    ...(primitive ? { primitive } : {}),
    // The family of a name the identity table does not answer, so a bare
    // HMAC, HKDF or ML-DSA component still carries what the audit rules
    // read.
    ...(!oid && !identity
      ? resolveAlgorithmFamily(asset.name)
        ? { algorithmFamily: resolveAlgorithmFamily(asset.name) }
        : {}
      : {}),
    // Every field the identity answers: a policy reads the family, the
    // parameter set and the NIST category of an ML-KEM or ML-DSA asset the
    // way it reads them on the JavaScript path (issue 4930, 4957).
    ...(identity?.algorithmFamily
      ? { algorithmFamily: identity.algorithmFamily }
      : {}),
    ...(identity?.parameterSetIdentifier
      ? { parameterSetIdentifier: identity.parameterSetIdentifier }
      : {}),
    ...(identity?.ellipticCurve
      ? { ellipticCurve: identity.ellipticCurve }
      : {}),
    ...(Number.isInteger(identity?.nistQuantumSecurityLevel)
      ? { nistQuantumSecurityLevel: identity.nistQuantumSecurityLevel }
      : {}),
  };
  // The identity decides the name and the ref, so a golem ml-kem-768 asset
  // is the same ML-KEM-768 component every other producer emits. A bare
  // construction (HMAC, HKDF, ML-DSA) names no OID: the component keeps
  // its name for a ref and carries the family the name decides.
  const component = {
    type: "cryptographic-asset",
    name: identity?.name || asset.name,
    "bom-ref": identity?.bomRef || cryptoBomRef("algorithm", asset.name, oid),
    description:
      algorithmMetadata?.description ||
      `${asset.primitive || "cryptographic"} algorithm detected by golem`,
    cryptoProperties: {
      assetType: "algorithm",
      ...(oid ? { oid } : {}),
      ...(Object.keys(algorithmProperties).length
        ? { algorithmProperties }
        : {}),
    },
    properties: [],
  };
  // The family and the classical security level the algorithm's name and
  // OID decide, so a golem sha-1 or RSA asset carries what the audit rules
  // read, the same way a certificate component does.
  applyAlgorithmProperties(component, { name: component.name });
  appendCryptoComponentProperty(
    component,
    "cdx:crypto:divergence",
    identity?.divergence,
  );
  appendCryptoComponentProperty(
    component,
    "cdx:golem:crypto:strength",
    asset.strength,
  );
  appendCryptoComponentProperty(
    component,
    "cdx:golem:crypto:symbol",
    asset.symbol,
  );
  appendCryptoComponentProperty(
    component,
    "cdx:golem:crypto:usageScope",
    asset.usageScope,
  );
  return component;
}

function cryptoCertificateComponent(asset) {
  const component = {
    type: "cryptographic-asset",
    name: asset.name || "X.509 certificate",
    "bom-ref": cryptoBomRef(
      "certificate",
      asset.name || "X.509 certificate",
      "x509",
    ),
    description: "Certificate asset detected by golem source analysis",
    cryptoProperties: {
      assetType: "certificate",
      algorithmProperties: { primitive: "unknown" },
    },
    properties: [],
  };
  appendCryptoComponentProperty(
    component,
    "cdx:golem:crypto:symbol",
    asset.symbol,
  );
  appendCryptoComponentProperty(
    component,
    "cdx:golem:crypto:usageScope",
    asset.usageScope,
  );
  return component;
}

// The versions golem resolves for a crypto/tls.Config site ("ssl3.0",
// "1.0", "1.1", "1.2", "1.3"). A site whose expression does not fold
// reports "unknown", which states no version and records none.
const GOLEM_TLS_VERSIONS = new Set(["ssl3.0", "1.0", "1.1", "1.2", "1.3"]);

// The per-site properties a crypto/tls.Config record carries since
// plugins-bin#282, mapped onto the same facts the configuration-file and
// traced producers write: configured groups with their hybrid flag, cipher
// suites and the versions. The *Source siblings say how each value was
// read (constant, literal, mixed, unknown); they travel as golem
// properties, because a value read from a runtime expression is weaker
// evidence than a literal.
function golemTlsSiteFacts(protocol) {
  const properties = protocol.properties || {};
  const version = GOLEM_TLS_VERSIONS.has(properties.minVersion)
    ? properties.minVersion
    : GOLEM_TLS_VERSIONS.has(properties.maxVersion)
      ? properties.maxVersion
      : protocol.version;
  let groups = properties.curvePreferences
    ? String(properties.curvePreferences)
        .split(",")
        .map((group) => group.trim())
        .filter(Boolean)
    : undefined;
  // A curve golem could not resolve names no group: emitting a list that
  // contains "unknown" would let CBS-007 and PQC-003 read a pin the
  // program never stated. The same holds for a list whose source golem
  // could not tell, so the rules never read a runtime expression as a
  // configuration (issue 4957).
  if (
    groups?.some((group) => group.toLowerCase() === "unknown") ||
    properties.curvePreferencesSource === "unknown"
  ) {
    groups = undefined;
  }
  const hybridPq = groups?.length
    ? groups.some((group) => PQ_GROUPS.has(group))
    : undefined;
  const suites = properties.cipherSuites
    ? String(properties.cipherSuites)
        .split(",")
        .map((suite) => suite.trim())
        .filter((suite) => suite && suite !== "unknown")
        .map((name) => ({ name }))
    : undefined;
  return {
    version,
    // Both resolved versions travel, not only the one the component's
    // version field folds to: a site that pins a floor and a ceiling
    // states two facts (issue 4957).
    minVersion: GOLEM_TLS_VERSIONS.has(properties.minVersion)
      ? properties.minVersion
      : undefined,
    maxVersion: GOLEM_TLS_VERSIONS.has(properties.maxVersion)
      ? properties.maxVersion
      : undefined,
    groups,
    hybridPq,
    suites,
    sources: {
      minVersion: properties.minVersionSource,
      maxVersion: properties.maxVersionSource,
      groups: properties.curvePreferencesSource,
      suites: properties.cipherSuitesSource,
    },
  };
}

function cryptoProtocolComponent(protocol, fileName) {
  const protocolType = protocol.type || "unknown";
  const isTlsSite = protocolType === "tls" && Boolean(protocol.properties);
  const site = isTlsSite ? golemTlsSiteFacts(protocol) : undefined;
  // A per-site tls.Config record carries the settings of one call site, so
  // it keeps its own bom-ref keyed by file and line, the way a
  // configuration-file component does. The ref golem's generic protocol
  // record builds (crypto/protocol/TLS@tls) would fold every site into the
  // first one and drop each site's version, suites, groups and hybrid
  // state on the merge (issue 4957).
  const siteLocation = isTlsSite
    ? cryptoSourceLocation(protocol, fileName)
    : undefined;
  const bomRef = siteLocation
    ? `crypto/protocol/tls-site/${encodeURIComponent(siteLocation)}`
    : cryptoBomRef(
        "protocol",
        protocol.name || protocolType,
        protocol.version || protocolType,
      );
  const component = {
    type: "cryptographic-asset",
    name: protocol.name || protocolType.toUpperCase(),
    "bom-ref": bomRef,
    description: "Cryptographic protocol detected by golem source analysis",
    cryptoProperties: {
      assetType: "protocol",
      protocolProperties: {
        type: ["tls", "ssh", "ipsec", "ike", "sstp", "wpa"].includes(
          protocolType,
        )
          ? protocolType
          : "other",
        // A record with no per-site properties is a generic protocol
        // sighting; its version is the only one there is, so it stays on
        // the component instead of living in the ref alone (issue 4957).
        ...(site?.version
          ? { version: site.version }
          : protocol.version
            ? { version: protocol.version }
            : {}),
        ...(site?.suites?.length ? { cipherSuites: site.suites } : {}),
      },
    },
    properties: [],
  };
  // The per-site facts the configuration-file reader writes, so CBS-007
  // and the PQC rules read a pinned group list the same way whichever
  // producer saw it. The source location itself is appended on merge, the
  // way every crypto component's is.
  if (site) {
    // CBS-007 and PQC-003 read the location and the kind of source, the
    // way they read them on the configuration-file and traced components
    // (issue 4957).
    if (siteLocation) {
      appendCryptoComponentProperty(
        component,
        "cdx:crypto:sourceLocation",
        siteLocation,
      );
    }
    appendCryptoComponentProperty(
      component,
      "cdx:crypto:tls:configSource",
      "golem",
    );
    if (site.minVersion) {
      appendCryptoComponentProperty(
        component,
        "cdx:crypto:tls:minVersion",
        site.minVersion,
      );
    }
    if (site.maxVersion) {
      appendCryptoComponentProperty(
        component,
        "cdx:crypto:tls:maxVersion",
        site.maxVersion,
      );
    }
    if (site.groups?.length) {
      appendCryptoComponentProperty(
        component,
        "cdx:crypto:tls:configuredGroups",
        site.groups.join(","),
      );
      if (site.hybridPq !== undefined) {
        appendCryptoComponentProperty(
          component,
          "cdx:crypto:tls:configuredHybridPq",
          String(site.hybridPq),
        );
      }
    }
    for (const [fact, source] of Object.entries(site.sources || {})) {
      appendCryptoComponentProperty(
        component,
        `cdx:golem:tls:${fact}Source`,
        source,
      );
    }
  }
  appendCryptoComponentProperty(
    component,
    "cdx:golem:crypto:symbol",
    protocol.symbol,
  );
  appendCryptoComponentProperty(
    component,
    "cdx:golem:crypto:usageScope",
    protocol.usageScope,
  );
  return component;
}

// A key golem ties to an algorithm is a component of its own for each
// algorithm, size and curve; a key without one is the indicator of its type.
function cryptoMaterialComponent(material, algorithm) {
  const materialType = material.type || "unknown";
  const name = algorithm
    ? `${algorithm.name} ${materialType}`
    : material.name || materialType;
  const size = Number(material.properties?.keySize);
  const component = {
    type: "cryptographic-asset",
    name,
    "bom-ref": cryptoBomRef("material", name, materialType),
    description:
      "Related cryptographic material indicator detected by golem source analysis; raw values are not emitted",
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: {
        type: materialType,
        ...(algorithm ? { algorithmRef: algorithm["bom-ref"] } : {}),
        ...(Number.isInteger(size) && size > 0 ? { size } : {}),
      },
    },
    properties: [],
  };
  appendCryptoComponentProperty(
    component,
    "cdx:golem:crypto:symbol",
    material.symbol,
  );
  appendCryptoComponentProperty(
    component,
    "cdx:golem:crypto:usageScope",
    material.usageScope,
  );
  return component;
}

function addScopedProperties(componentPropertiesMap, purl, scopeCounts = {}) {
  const scopes = Object.keys(scopeCounts).filter(
    (scope) => scopeCounts[scope] > 0,
  );
  if (!purl || !scopes.length) {
    return;
  }
  addPropertyValue(
    componentPropertiesMap,
    purl,
    "cdx:golem:usageScopes",
    sortedCsv(scopes),
  );
  addPropertyValue(
    componentPropertiesMap,
    purl,
    "cdx:golem:testOnly",
    scopes.length > 0 && scopes.every((scope) => scope !== "runtime"),
  );
  for (const [scope, count] of Object.entries(scopeCounts)) {
    addCountProperty(
      (componentPropertiesMap[purl] ??= []),
      `cdx:golem:${scope}UsageCount`,
      count,
    );
  }
}

function addOccurrenceKindProperties(
  componentPropertiesMap,
  purl,
  kindCounts = {},
) {
  const kinds = Object.keys(kindCounts).filter((kind) => kindCounts[kind] > 0);
  if (!purl || !kinds.length) {
    return;
  }
  addPropertyValue(
    componentPropertiesMap,
    purl,
    "cdx:golem:occurrenceEvidenceKinds",
    sortedCsv(kinds),
  );
  for (const [kind, count] of Object.entries(kindCounts)) {
    addCountProperty(
      (componentPropertiesMap[purl] ??= []),
      `cdx:golem:${kind}OccurrenceCount`,
      count,
    );
  }
}

function addMetadataProperties(properties, golemReport = {}) {
  appendUniqueProperty(
    properties,
    "cdx:golem:toolVersion",
    golemReport.tool?.version,
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:callGraphMode",
    golemReport.callGraph?.mode || golemReport.options?.callGraphMode,
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:dataFlowMode",
    golemReport.dataFlow?.mode || golemReport.options?.dataFlowMode,
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:dataFlowCallGraphMode",
    golemReport.options?.dataFlowCallGraphMode,
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:noRecurse",
    golemReport.options?.noRecurse,
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:includeAllFlows",
    golemReport.options?.includeAllFlows,
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:dataFlowPacks",
    sortedCsv(golemReport.options?.dataFlowPacks),
  );
  addCountProperty(
    properties,
    "cdx:golem:packageCount",
    golemReport.stats?.packageCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:moduleCount",
    golemReport.stats?.moduleCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:fileCount",
    golemReport.stats?.fileCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:generatedFileCount",
    golemReport.stats?.generatedFileCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:importCount",
    golemReport.stats?.importCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:declarationCount",
    golemReport.stats?.declarationCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:usageCount",
    golemReport.stats?.usageCount,
  );
  for (const scope of ["runtime", "test", "benchmark", "fuzz", "example"]) {
    addCountProperty(
      properties,
      `cdx:golem:${scope}UsageCount`,
      golemReport.stats?.[`${scope}UsageCount`],
    );
  }
  addCountProperty(
    properties,
    "cdx:golem:buildDirectiveCount",
    golemReport.stats?.buildDirectiveCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:nativeArtifactCount",
    golemReport.stats?.nativeArtifactCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:securitySignalCount",
    golemReport.stats?.securitySignalCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowSourceCount",
    golemReport.stats?.dataFlowSourceCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowSinkCount",
    golemReport.stats?.dataFlowSinkCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowSliceCount",
    golemReport.stats?.dataFlowSliceCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:diagnosticCount",
    golemReport.stats?.diagnosticCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:goModReplaceCount",
    golemReport.stats?.goModReplaceCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:goModExcludeCount",
    golemReport.stats?.goModExcludeCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:vendorModuleCount",
    golemReport.stats?.vendorModuleCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:workspaceModuleCount",
    golemReport.stats?.workspaceModuleCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:privateModuleHintCount",
    golemReport.stats?.privateModuleHintCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:licenseFileModuleCount",
    golemReport.stats?.licenseFileModuleCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:callGraphNodeCount",
    golemReport.callGraph?.stats?.nodeCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:callGraphEdgeCount",
    golemReport.callGraph?.stats?.edgeCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowNodeCount",
    golemReport.dataFlow?.stats?.nodeCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowEdgeCount",
    golemReport.dataFlow?.stats?.edgeCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowSummaryCount",
    golemReport.dataFlow?.stats?.summaryCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowCandidateFunctionCount",
    golemReport.dataFlow?.stats?.candidateFunctionCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowFunctionCount",
    golemReport.dataFlow?.stats?.functionCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowSkippedFunctionCount",
    golemReport.dataFlow?.stats?.skippedFunctionCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowInstructionCount",
    golemReport.dataFlow?.stats?.instructionCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowWorkerCount",
    golemReport.dataFlow?.stats?.workerCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowElapsedMillis",
    golemReport.dataFlow?.stats?.elapsedMillis,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowUniqueFlowCount",
    golemReport.dataFlow?.stats?.uniqueFlowCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowDuplicateSliceCount",
    golemReport.dataFlow?.stats?.duplicateSliceCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowDuplicateGroupCount",
    golemReport.dataFlow?.stats?.duplicateGroupCount,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowMaxPathLength",
    golemReport.dataFlow?.stats?.maxPathLength,
  );
  addCountProperty(
    properties,
    "cdx:golem:dataFlowSanitizedSliceCount",
    golemReport.dataFlow?.stats?.sanitizedSliceCount,
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:dataFlowTruncated",
    golemReport.dataFlow?.stats?.truncated,
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:dataFlowTruncationReasons",
    sortedCsv(golemReport.dataFlow?.stats?.truncationReasons),
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:buildDirectiveKinds",
    sortedCsv(
      (golemReport.buildDirectives || []).map((directive) => directive.kind),
    ),
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:nativeArtifactKinds",
    sortedCsv(
      (golemReport.nativeArtifacts || []).map((artifact) => artifact.kind),
    ),
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:securitySignalCategories",
    sortedCsv(
      (golemReport.securitySignals || []).map((signal) => signal.category),
    ),
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:securitySignalSeverities",
    sortedCsv(
      (golemReport.securitySignals || []).map((signal) => signal.severity),
    ),
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:generatorKinds",
    sortedCsv((golemReport.files || []).map((file) => file.generatedBy)),
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:goDirectiveVersion",
    golemReport.supplyChain?.goDirectiveVersion,
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:toolchainDirective",
    golemReport.supplyChain?.toolchainDirective,
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:goWorkPresent",
    golemReport.supplyChain?.goWorkPresent,
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:vendorDirectoryPresent",
    golemReport.supplyChain?.vendorDirectoryPresent,
  );
  addCountProperty(
    properties,
    "cdx:golem:goGenerateCount",
    (golemReport.buildDirectives || []).filter(
      (directive) => directive.kind === "go-generate",
    ).length,
  );
  addCountProperty(
    properties,
    "cdx:golem:goEmbedCount",
    (golemReport.buildDirectives || []).filter(
      (directive) => directive.kind === "go-embed",
    ).length,
  );
}

function addSupplyChainProperties(
  componentPropertiesMap,
  metadataProperties,
  purlAliasMap,
  supplyChain = {},
) {
  for (const directive of supplyChain.replaces || []) {
    appendUniqueProperty(
      metadataProperties,
      "cdx:golem:replaceModule",
      directive.modulePath,
    );
    appendUniqueProperty(
      metadataProperties,
      "cdx:golem:replaceTargetPathKind",
      directive.targetPathKind,
    );
    appendUniqueProperty(
      metadataProperties,
      "cdx:golem:localReplacementPresent",
      directive.localReplacement,
    );
  }
  for (const directive of supplyChain.excludes || []) {
    appendUniqueProperty(
      metadataProperties,
      "cdx:golem:excludeModule",
      directive.modulePath,
    );
  }
  for (const module of supplyChain.modules || []) {
    const purl = resolveComponentPurl(module.purl || module.PURL, purlAliasMap);
    if (!purl) {
      continue;
    }
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:vendored",
      module.vendored,
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:privateModuleCandidate",
      module.privateModuleCandidate,
    );
    addCountProperty(
      (componentPropertiesMap[purl] ??= []),
      "cdx:golem:licenseFileCount",
      module.licenseFiles?.length,
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:licenseFiles",
      sortedCsv(module.licenseFiles),
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:replacementModule",
      module.properties?.replacementModule,
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:localReplacement",
      module.properties?.localReplacement,
    );
  }
}

function addModuleProperties(
  componentPropertiesMap,
  purlAliasMap,
  modules = [],
) {
  for (const module of modules) {
    const purl = resolveComponentPurl(modulePurl(module), purlAliasMap);
    if (!purl) {
      continue;
    }
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:modulePath",
      module.path,
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:goVersion",
      module.goVersion,
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:mainModule",
      module.main,
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:replacementModule",
      module.replace?.path,
    );
  }
}

/**
 * Project the golem report's cgo object into metadata-level properties.
 *
 * Only names, versions, booleans and counts are mapped. Flag values, paths
 * and environment values never appear in a golem report's cgo object, and
 * none are reintroduced here. A report from a golem release without the cgo
 * object maps to nothing.
 *
 * @param {Array<object>} properties Metadata properties to append to.
 * @param {object} [golemReport={}] Parsed golem analysis report.
 */
function addCgoMetadataProperties(properties, golemReport = {}) {
  const cgo = golemReport.cgo;
  if (!cgo || typeof cgo !== "object") {
    return;
  }
  appendUniqueProperty(properties, "cdx:golem:cgoMode", cgo.mode);
  appendUniqueProperty(
    properties,
    "cdx:golem:cgoToolchainVersion",
    cgo.toolchainVersion,
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:cgoToolchainPatched",
    cgo.toolchainPatched,
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:cgoEnvOverrideNames",
    sortedCsv(cgo.envOverrideNames),
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:cgoRiskyFlags",
    sortedCsv(cgo.riskyFlags),
  );
  appendUniqueProperty(
    properties,
    "cdx:golem:cgoRiskCategories",
    sortedCsv(cgo.riskCategories),
  );
  for (const [name, count] of Object.entries({
    packageCount: cgo.packageCount,
    fileCount: cgo.fileCount,
    directiveCount: cgo.directiveCount,
    riskyFlagCount: cgo.riskyFlagCount,
    pkgConfigCount: cgo.pkgConfigCount,
    sysoCount: cgo.sysoCount,
    sysoInvalidCount: cgo.sysoInvalidCount,
    unloadedPackageCount: cgo.unloadedPackageCount,
  })) {
    addCountProperty(
      properties,
      `cdx:golem:cgo${name[0].toUpperCase()}${name.slice(1)}`,
      count,
    );
  }
}

/**
 * The versionless golang purl of a module path, or undefined when the path
 * cannot form one (a path without a "/" has no namespace).
 *
 * @param {string} [modulePath] Go module path such as example.com/app
 * @returns {string|undefined} purl such as pkg:golang/example.com/app
 */
function goModulePathPurl(modulePath) {
  const slash = modulePath?.lastIndexOf("/") ?? -1;
  if (slash <= 0) {
    return undefined;
  }
  return (
    tryBuildPurl({
      type: "golang",
      namespace: modulePath.slice(0, slash),
      name: modulePath.slice(slash + 1),
    }) || undefined
  );
}

/**
 * Project the golem report's per-package cgo findings onto the owning
 * module's component. The module path each summary carries is what ties a
 * finding to a dependency component, including for packages golem saw only
 * textually because cgo was off and the loader never returned them.
 *
 * @param {Object<string, Array<object>>} componentPropertiesMap Properties by component purl.
 * @param {object} purlAliasMap Component purl alias map.
 * @param {object} [golemReport={}] Parsed golem analysis report.
 */
function addCgoPackageProperties(
  componentPropertiesMap,
  purlAliasMap,
  golemReport = {},
) {
  const cgo = golemReport.cgo;
  const modules = golemReport.modules || [];
  if (!cgo || typeof cgo !== "object" || !Array.isArray(cgo.packages)) {
    return;
  }
  const byPath = modulesByPath(modules);
  for (const summary of cgo.packages) {
    if (!summary?.packagePath) {
      continue;
    }
    const module =
      (summary.modulePath && byPath.get(summary.modulePath)) ||
      symbolModule(summary.packagePath, modules);
    // A merged report states on the summary which version its run selected.
    // A module whose packages all import "C" never loads with cgo off, so
    // golem's module list does not name it; its path still identifies the
    // component.
    const purl = resolveComponentPurl(
      summary.modulePurl ||
        modulePurl(module) ||
        goModulePathPurl(summary.modulePath),
      purlAliasMap,
    );
    if (!purl) {
      continue;
    }
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:cgo:modulePath",
      summary.modulePath,
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:cgo:riskyFlags",
      sortedCsv(summary.riskyFlags),
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:cgo:riskCategories",
      sortedCsv(summary.riskCategories),
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:cgo:unloaded",
      summary.loaded === false ? true : undefined,
    );
    addCountProperty(
      (componentPropertiesMap[purl] ??= []),
      "cdx:golem:cgo:directiveCount",
      summary.directiveCount,
    );
    addCountProperty(
      (componentPropertiesMap[purl] ??= []),
      "cdx:golem:cgo:pkgConfigCount",
      summary.pkgConfigCount,
    );
    addCountProperty(
      (componentPropertiesMap[purl] ??= []),
      "cdx:golem:cgo:sysoCount",
      summary.sysoCount,
    );
    addCountProperty(
      (componentPropertiesMap[purl] ??= []),
      "cdx:golem:cgo:sysoInvalidCount",
      summary.sysoInvalidCount,
    );
  }
}

function addSignalProperties(
  componentPropertiesMap,
  purlAliasMap,
  golemReport = {},
) {
  const modules = golemReport.modules || [];
  for (const signal of golemReport.securitySignals || []) {
    const module = symbolModule(signal.packagePath, modules);
    const purl = resolveComponentPurl(modulePurl(module), purlAliasMap);
    if (!purl) {
      continue;
    }
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:securitySignalCategory",
      signal.category,
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:securitySignalSeverity",
      signal.severity,
    );
  }
}

function addCryptoEvidence(
  componentPropertiesMap,
  metadataProperties,
  purlAliasMap,
  golemReport,
  cryptoComponentsByRef,
  cryptoGeneratePurls,
  fileName,
) {
  const crypto = golemReport?.crypto;
  if (!crypto) {
    return;
  }
  addCountProperty(
    metadataProperties,
    "cdx:golem:cryptoLibraryCount",
    crypto.libraries?.length,
  );
  addCountProperty(
    metadataProperties,
    "cdx:golem:cryptoAssetCount",
    crypto.assets?.length,
  );
  addCountProperty(
    metadataProperties,
    "cdx:golem:cryptoOperationCount",
    crypto.operations?.length,
  );
  addCountProperty(
    metadataProperties,
    "cdx:golem:cryptoMaterialCount",
    crypto.materials?.length,
  );
  addCountProperty(
    metadataProperties,
    "cdx:golem:cryptoProtocolCount",
    crypto.protocols?.length,
  );
  addCountProperty(
    metadataProperties,
    "cdx:golem:cryptoFindingCount",
    crypto.findings?.length,
  );
  appendUniqueProperty(
    metadataProperties,
    "cdx:golem:cryptoAlgorithms",
    sortedCsv(
      (crypto.assets || []).map((asset) =>
        asset.assetType === "algorithm" ? asset.name : undefined,
      ),
    ),
  );
  appendUniqueProperty(
    metadataProperties,
    "cdx:golem:cryptoMaterialTypes",
    sortedCsv((crypto.materials || []).map((material) => material.type)),
  );
  appendUniqueProperty(
    metadataProperties,
    "cdx:golem:cryptoProtocols",
    sortedCsv((crypto.protocols || []).map((protocol) => protocol.type)),
  );
  // The post-quantum TLS GODEBUG settings the main module states
  // (tlsmlkem, tlssecpmlkem; plugins-bin#282). No configuration site owns
  // them, so they land on the metadata component with the places that
  // state them; a run that sets none adds nothing. A sources value names
  // files the way every golem location does: golem prints the absolute
  // path of its host and joins the entries of one list with ";" (every
  // other property value with ","), so the value is split on ";" and each
  // path:line entry goes through the same relativising helper, and no
  // absolute host path reaches the BOM (issue 4957). The property keeps
  // the comma-joined form of the cdx:go:godebug vocabulary the docs state.
  for (const [key, value] of Object.entries(crypto.properties || {})) {
    if (!key.startsWith("godebug:") || value === undefined) {
      continue;
    }
    const name = key.slice(8);
    if (name.endsWith(":sources") && typeof value === "string") {
      const relativised = value
        .split(";")
        .map((entry) => entry.trim())
        .filter(Boolean)
        .map((entry) => fileName(entry))
        .join(",");
      // The settings share the cdx:go:godebug vocabulary the Go binary and
      // go.mod writers use (cdx:go:godebug is their comma-joined summary);
      // per-setting values and their sources carry the setting beside it.
      appendUniqueProperty(
        metadataProperties,
        `cdx:go:godebug:${name}`,
        relativised,
      );
      continue;
    }
    appendUniqueProperty(metadataProperties, `cdx:go:godebug:${name}`, value);
  }
  const componentRefByAssetId = new Map();
  // The places each component is used at, for the call stack and exposure
  // evidence.
  const sitesByRef = new Map();
  const addSite = (ref, functionId, item) => {
    if (!sitesByRef.has(ref)) {
      sitesByRef.set(ref, []);
    }
    sitesByRef.get(ref).push({
      functionId,
      range: item.range,
      symbol: item.symbol,
    });
  };
  // One walk over the assets builds their components, merges them and maps
  // each asset id to its component ref for the operations below. The
  // component builders run once per asset, so an unresolved algorithm
  // name records its degradation once (issue 4957).
  for (const asset of crypto.assets || []) {
    let component;
    if (asset.assetType === "algorithm") {
      component = cryptoAlgorithmComponent(asset);
    } else if (asset.assetType === "certificate") {
      component = cryptoCertificateComponent(asset);
    }
    if (component) {
      mergeCryptoComponent(cryptoComponentsByRef, component, asset, fileName);
      componentRefByAssetId.set(asset.id, component["bom-ref"]);
      addSite(component["bom-ref"], asset.function, asset);
    }
  }
  for (const protocol of crypto.protocols || []) {
    mergeCryptoComponent(
      cryptoComponentsByRef,
      cryptoProtocolComponent(protocol, fileName),
      protocol,
      fileName,
    );
  }
  // An asset is one record per algorithm and function, so the operations
  // carry the other call sites of the same function.
  const operationsAt = new Map();
  const place = (item) =>
    `${item.range?.start?.filename}:${item.range?.start?.line}:${item.range?.start?.column}`;
  for (const operation of crypto.operations || []) {
    const ref = componentRefByAssetId.get(operation.assetId);
    const component = cryptoComponentsByRef.get(ref);
    if (!component) {
      continue;
    }
    appendGolemCryptoOccurrence(component, operation, fileName);
    addSite(ref, operation.function, operation);
    const key = place(operation);
    if (!operationsAt.has(key)) {
      operationsAt.set(key, []);
    }
    operationsAt.get(key).push(operation);
    if (/^(?:issue|request)-certificate$/.test(operation.operationType)) {
      const { isCA } = operation.properties || {};
      appendCryptoComponentProperty(
        component,
        "cdx:golem:crypto:certificateIssuance",
        `${operation.operationType}${isCA ? ` isCA=${isCA}` : ""} at ${cryptoSourceLocation(operation, fileName)}`,
      );
    }
  }
  for (const material of crypto.materials || []) {
    // golem 4.7.0 records the result of ecdh.X25519() as a shared secret;
    // that call returns the curve.
    if (
      material.symbol === "crypto/ecdh.X25519" &&
      material.type === "shared-secret"
    ) {
      continue;
    }
    // golem 4.7.0 does not tie a key to its algorithm, but the operation at
    // the same place names the asset.
    const operations = operationsAt.get(place(material)) || [];
    const assetId =
      material.properties?.assetId ||
      (operations.length === 1 ? operations[0].assetId : undefined);
    const algorithm = cryptoComponentsByRef.get(
      componentRefByAssetId.get(assetId),
    );
    const component = cryptoMaterialComponent(
      material,
      algorithm?.cryptoProperties?.assetType === "algorithm"
        ? algorithm
        : undefined,
    );
    mergeCryptoComponent(cryptoComponentsByRef, component, material, fileName);
    for (const operation of operations) {
      if (operation.assetId === assetId) {
        addSite(component["bom-ref"], operation.function, operation);
      }
    }
  }
  addCryptoReachEvidence(
    cryptoComponentsByRef,
    sitesByRef,
    golemReport,
    fileName,
  );
  const modules = golemReport.modules || [];
  for (const operation of crypto.operations || []) {
    const module = symbolModule(operation.packagePath, modules);
    const purl = resolveComponentPurl(modulePurl(module), purlAliasMap);
    if (!purl) {
      continue;
    }
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:cryptoOperationType",
      operation.operationType,
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:cryptoAlgorithm",
      operation.algorithm,
    );
    const assetRef = componentRefByAssetId.get(operation.assetId);
    if (assetRef) {
      cryptoGeneratePurls[purl] ??= new Set();
      cryptoGeneratePurls[purl].add(assetRef);
    }
  }
  for (const finding of crypto.findings || []) {
    const module = symbolModule(finding.packagePath, modules);
    const purl = resolveComponentPurl(modulePurl(module), purlAliasMap);
    if (!purl) {
      continue;
    }
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:cryptoFinding",
      finding.ruleId,
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:cryptoFindingSeverity",
      finding.severity,
    );
  }
  for (const slice of golemReport.dataFlow?.slices || []) {
    if (!isCryptoDataFlowSlice(slice)) {
      continue;
    }
    const module = symbolModule(slice.sinkPackagePath, modules);
    const purl =
      resolveComponentPurl(slice.sinkPurl, purlAliasMap) ||
      resolveComponentPurl(modulePurl(module), purlAliasMap);
    if (!purl) {
      continue;
    }
    const asset = (crypto.assets || []).find(
      (item) =>
        item.symbol === slice.sinkSymbol ||
        (item.name && slice.sinkSymbol?.toLowerCase().includes(item.name)),
    );
    const assetRef = componentRefByAssetId.get(asset?.id);
    if (assetRef) {
      cryptoGeneratePurls[purl] ??= new Set();
      cryptoGeneratePurls[purl].add(assetRef);
    }
  }
}

// Call stack, exposure and protected-data evidence of the crypto components.
function addCryptoReachEvidence(
  componentsByRef,
  sitesByRef,
  golemReport,
  fileName,
) {
  const describe = golemCryptoReach(golemReport, fileName, (endpoint) =>
    golemServerRoute(endpoint, {}),
  );
  for (const [ref, sites] of sitesByRef) {
    const component = componentsByRef.get(ref);
    const { callstack, exposedBy, protects, engine } = describe(sites);
    if (callstack) {
      component.evidence = { ...component.evidence, callstack };
      appendCryptoComponentProperty(
        component,
        "cdx:golem:crypto:callstackEngine",
        engine,
      );
      appendCryptoComponentProperty(
        component,
        "cdx:golem:crypto:callstackGranularity",
        "function",
      );
    }
    if (exposedBy.length) {
      appendCryptoComponentProperty(
        component,
        "cdx:crypto:exposedBy",
        exposedBy.join(", "),
      );
    }
    if (protects.length) {
      appendCryptoComponentProperty(
        component,
        "cdx:crypto:protects",
        protects.join(", "),
      );
    }
  }
}

function dataFlowNodeCache(golemReport = {}) {
  const nodeCache = new Map();
  for (const node of golemReport.dataFlow?.nodes || []) {
    nodeCache.set(node.id, node);
  }
  return nodeCache;
}

function resolveDataFlowSlicePurls(slice, nodeCache, modules, purlAliasMap) {
  const purls = new Set();
  addResolvedPurls(purls, slice.purls, purlAliasMap);
  addResolvedPurls(purls, [slice.sourcePurl, slice.sinkPurl], purlAliasMap);
  // The module of a package path is only a stand-in for a purl the slice
  // does not give: the slice's own purls name the version that is used.
  for (const [purl, packagePath] of [
    [slice.sourcePurl, slice.sourcePackagePath],
    [slice.sinkPurl, slice.sinkPackagePath],
  ]) {
    if (!resolveComponentPurl(purl, purlAliasMap)) {
      addResolvedPurl(
        purls,
        modulePurl(symbolModule(packagePath, modules)),
        purlAliasMap,
      );
    }
  }
  for (const nodeId of slice.nodeIds || []) {
    const node = nodeCache.get(nodeId);
    const resolvedPurl =
      resolveComponentPurl(node?.purl, purlAliasMap) ||
      resolveComponentPurl(modulePurl(node?.module), purlAliasMap) ||
      resolveComponentPurl(
        modulePurl(symbolModule(node?.packagePath, modules)),
        purlAliasMap,
      );
    if (resolvedPurl) {
      purls.add(resolvedPurl);
    }
  }
  return purls;
}

function dataFlowSliceFrames(slice, nodeCache, fileName) {
  const frames = [];
  for (const nodeId of slice.nodeIds || []) {
    const node = nodeCache.get(nodeId);
    const frame = frameFromDataFlowNode(node, slice.sinkFunction, fileName);
    if (frame) {
      frames.push(frame);
    }
  }
  if (!frames.length) {
    for (const nodeId of [slice.sourceId, slice.sinkId]) {
      const node = nodeCache.get(nodeId);
      const frame = frameFromDataFlowNode(node, slice.sinkFunction, fileName);
      if (frame) {
        frames.push(frame);
      }
    }
  }
  return frames;
}

function addDataFlowEvidence(
  golemReport,
  purlAliasMap,
  purlLocationMap,
  dataFlowFrames,
  componentPropertiesMap,
  scopeCountsMap,
  occurrenceKindCountsMap,
  metadataProperties,
  fileName,
) {
  const dataFlow = golemReport.dataFlow;
  if (!dataFlow) {
    return;
  }
  const nodeCache = dataFlowNodeCache(golemReport);
  const modules = golemReport.modules || [];
  const dataFlowCounts = {};
  const cryptoDataFlowCounts = {};
  const slices = [...(dataFlow.slices || [])].sort(
    (left, right) =>
      Number(isCryptoDataFlowSlice(right)) -
      Number(isCryptoDataFlowSlice(left)),
  );
  for (const slice of slices) {
    const purls = resolveDataFlowSlicePurls(
      slice,
      nodeCache,
      modules,
      purlAliasMap,
    );
    if (!purls.size) {
      continue;
    }
    const frames = dataFlowSliceFrames(slice, nodeCache, fileName);
    const category = [slice.sourceCategory, slice.sinkCategory]
      .filter(Boolean)
      .join("->");
    const taintKinds = sortedCsv(slice.taintKinds);
    const sourceNode = nodeCache.get(slice.sourceId);
    const sinkNode = nodeCache.get(slice.sinkId);
    for (const purl of purls) {
      incrementCount(dataFlowCounts, purl);
      incrementNestedCount(occurrenceKindCountsMap, purl, "dataFlowSlice");
      incrementNestedCount(scopeCountsMap, purl, slice.sinkScope || "runtime");
      addSetValue(
        purlLocationMap,
        purl,
        positionLocation(sourceNode?.position, fileName),
      );
      addSetValue(
        purlLocationMap,
        purl,
        positionLocation(sinkNode?.position, fileName),
      );
      if (frames.length) {
        dataFlowFrames[purl] ??= [];
        dataFlowFrames[purl].push(frames);
      }
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:golem:dataFlowCategories",
        category,
      );
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:golem:dataFlowRuleId",
        slice.ruleId,
      );
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:golem:dataFlowSeverity",
        slice.severity,
      );
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:golem:dataFlowConfidence",
        slice.confidence,
      );
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:golem:dataFlowTaintKinds",
        taintKinds,
      );
      if (isCryptoDataFlowSlice(slice)) {
        incrementCount(cryptoDataFlowCounts, purl);
        addPropertyValue(
          componentPropertiesMap,
          purl,
          "cdx:golem:cryptoDataFlow",
          true,
        );
        addPropertyValue(
          componentPropertiesMap,
          purl,
          "cdx:golem:cryptoDataFlowCategories",
          category,
        );
        addPropertyValue(
          componentPropertiesMap,
          purl,
          "cdx:golem:cryptoDataFlowRuleId",
          slice.ruleId,
        );
        addPropertyValue(
          componentPropertiesMap,
          purl,
          "cdx:golem:cryptoDataFlowTaintKinds",
          taintKinds,
        );
      }
    }
  }
  addCountProperty(
    metadataProperties,
    "cdx:golem:cryptoDataFlowCount",
    Object.values(cryptoDataFlowCounts).reduce((sum, count) => sum + count, 0),
  );
  for (const [purl, count] of Object.entries(dataFlowCounts)) {
    addCountProperty(
      (componentPropertiesMap[purl] ??= []),
      "cdx:golem:dataFlowSliceCount",
      count,
    );
  }
  for (const [purl, count] of Object.entries(cryptoDataFlowCounts)) {
    addCountProperty(
      (componentPropertiesMap[purl] ??= []),
      "cdx:golem:cryptoDataFlowCount",
      count,
    );
  }
}

function normalizedGolemDataFlowMode(options = {}) {
  let dataFlowMode = String(
    options.golemDataflow || options.golemDataFlow || "",
  ).toLowerCase();
  if (!dataFlowMode) {
    if (options.withDataFlow || options.profile === "research") {
      dataFlowMode = "all";
    } else if (options.deep) {
      dataFlowMode = "all";
    } else {
      dataFlowMode = "none";
    }
  }
  if (!GOLEM_DATAFLOW_MODES.has(dataFlowMode)) {
    return "none";
  }
  return dataFlowMode;
}

function normalizedGolemCallGraphMode(options = {}) {
  let callgraphMode = String(options.golemCallgraph || "static").toLowerCase();
  if (!GOLEM_CALLGRAPH_MODES.has(callgraphMode)) {
    // An unrecognised mode falls back to the default. It used to fall back to
    // the data-flow mode ("security", "all"), which is not a call-graph mode
    // and made golem reject the run.
    callgraphMode = "static";
  }
  return callgraphMode;
}

function normalizedGolemDataFlowCallGraphMode(options = {}) {
  let callgraphMode = String(
    options.golemDataflowCallgraph || "static",
  ).toLowerCase();
  if (!GOLEM_DATAFLOW_CALLGRAPH_MODES.has(callgraphMode)) {
    callgraphMode = "static";
  }
  return callgraphMode;
}

function availableCpuCount() {
  try {
    return cpus()?.length || 1;
  } catch {
    // Deno denies the probe without --allow-sys=cpus; a worker-count hint
    // must not abort the analysis, so fall back to a single worker.
    return 1;
  }
}

function appendGolemDataFlowArgs(args, dataFlowMode, options = {}) {
  if (dataFlowMode === "none") {
    return;
  }
  const cpuCount = availableCpuCount();
  const performanceWorkerCount = Math.max(1, Math.min(cpuCount, 4));
  const dataFlowCallgraph = normalizedGolemDataFlowCallGraphMode(options);
  const dataFlowPacks =
    options.golemDataflowPatternPacks ||
    (dataFlowMode === "crypto" ? "crypto" : "all");
  const dataFlowMaxSlices =
    normalizedPositiveInteger(options.golemDataflowMaxSlices) ||
    (options.deep ? 250 : 1000);
  const dataFlowWorkers =
    normalizedPositiveInteger(options.golemDataflowWorkers) ||
    performanceWorkerCount;
  const maxProcs =
    normalizedPositiveInteger(options.golemMaxProcs) || performanceWorkerCount;
  args.push("--dataflow", dataFlowMode);
  args.push("--dataflow-callgraph", dataFlowCallgraph);
  args.push("--dataflow-pattern-packs", String(dataFlowPacks));
  args.push("--dataflow-max-slices", String(dataFlowMaxSlices));
  args.push("--dataflow-workers", String(dataFlowWorkers));
  args.push("--max-procs", String(maxProcs));
  args.push(
    "--dataflow-large-repo-functions",
    String(
      normalizedPositiveInteger(options.golemDataflowLargeRepoFunctions) ||
        1000,
    ),
  );
  args.push(
    "--dataflow-max-function-instructions",
    String(
      normalizedPositiveInteger(options.golemDataflowMaxFunctionInstructions) ||
        200,
    ),
  );
  args.push(
    "--dataflow-max-trace-nodes",
    String(normalizedPositiveInteger(options.golemDataflowMaxTraceNodes) || 64),
  );
  args.push(
    "--dataflow-max-trace-edges",
    String(
      normalizedPositiveInteger(options.golemDataflowMaxTraceEdges) || 128,
    ),
  );
  if (options.golemDataflowPatterns) {
    args.push("--dataflow-patterns", String(options.golemDataflowPatterns));
  }
  if (options.golemMemoryLimit) {
    args.push("--memory-limit", String(options.golemMemoryLimit));
  }
  if (options.golemDataflowSkipGenerated ?? true) {
    args.push("--dataflow-skip-generated");
  }
  if (options.golemDataflowSkipTests ?? !options.golemTests) {
    args.push("--dataflow-skip-tests");
  }
  if (options.golemProgress) {
    args.push("--progress");
  }
}

function addImportEvidence(
  golemReport,
  purlAliasMap,
  purlLocationMap,
  componentPropertiesMap,
  scopeCountsMap,
  occurrenceKindCountsMap,
  fileName,
) {
  for (const importUsage of golemReport.imports || []) {
    const purl = resolveComponentPurl(
      modulePurl(importUsage.module),
      purlAliasMap,
    );
    if (!purl) {
      continue;
    }
    addSetValue(
      purlLocationMap,
      purl,
      rangeLocation(importUsage.range, fileName),
    );
    incrementNestedCount(
      scopeCountsMap,
      purl,
      importUsage.usageScope || "runtime",
    );
    incrementNestedCount(occurrenceKindCountsMap, purl, "import");
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:importDirect",
      importUsage.direct,
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:importAliasKind",
      importUsage.aliasKind,
    );
  }
}

function addUsageEvidence(
  golemReport,
  purlAliasMap,
  purlLocationMap,
  dataFlowFrames,
  componentPropertiesMap,
  scopeCountsMap,
  occurrenceKindCountsMap,
  fileName,
) {
  for (const usage of golemReport.usages || []) {
    const purl = resolveComponentPurl(modulePurl(usage.module), purlAliasMap);
    if (!purl) {
      continue;
    }
    addSetValue(purlLocationMap, purl, rangeLocation(usage.range, fileName));
    addFrame(dataFlowFrames, purl, frameFromUsage(usage, fileName));
    incrementNestedCount(scopeCountsMap, purl, usage.usageScope || "runtime");
    incrementNestedCount(
      occurrenceKindCountsMap,
      purl,
      usage.call ? "symbolCall" : "symbolReference",
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:symbolKind",
      usage.symbolKind,
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:usageKind",
      usage.kind,
    );
    addPropertyValue(
      componentPropertiesMap,
      purl,
      "cdx:golem:usageScope",
      usage.usageScope || "runtime",
    );
  }
}

function addCallGraphEvidence(
  golemReport,
  purlAliasMap,
  purlLocationMap,
  dataFlowFrames,
  fileName,
) {
  const modules = golemReport.modules || [];
  const callGraphNodeMap = new Map();
  for (const node of golemReport.callGraph?.nodes || []) {
    if (node?.id) {
      callGraphNodeMap.set(node.id, node);
      // Two versions of a module share the ids of their functions.
      callGraphNodeMap.set(`${node.id}\0${node.purl || ""}`, node);
    }
  }
  const localModules = new Set(
    modules.filter((module) => module.main).map((module) => module.path),
  );
  const localPurls = new Set(
    modules
      .filter((module) => module.main)
      .map((module) => resolveComponentPurl(modulePurl(module), purlAliasMap))
      .filter(Boolean),
  );
  for (const edge of golemReport.callGraph?.edges || []) {
    const sourceModule = symbolModule(edge.sourceId, modules);
    const targetModule = symbolModule(edge.targetId, modules);
    const sourcePurl = resolveComponentPurl(edge.sourcePurl, purlAliasMap);
    const resolvedSourcePurl =
      sourcePurl ||
      resolveComponentPurl(modulePurl(sourceModule), purlAliasMap);
    if (
      resolvedSourcePurl
        ? !localPurls.has(resolvedSourcePurl)
        : !sourceModule?.path || !localModules.has(sourceModule.path)
    ) {
      continue;
    }
    const purls = new Set();
    addResolvedPurls(purls, [edge.sinkPurl, edge.targetPurl], purlAliasMap);
    if (!purls.size) {
      addResolvedPurl(purls, modulePurl(targetModule), purlAliasMap);
    }
    addResolvedPurls(purls, edge.purls, purlAliasMap);
    purls.delete(resolvedSourcePurl);
    if (!purls.size && resolvedSourcePurl) {
      purls.add(resolvedSourcePurl);
    }
    if (!purls.size) {
      continue;
    }
    for (const purl of purls) {
      addSetValue(
        purlLocationMap,
        purl,
        rangeLocation({ start: edge.position }, fileName),
      );
      const sourceFrame =
        frameFromEdge(edge, fileName) ||
        frameFromCallGraphNode(
          callGraphNodeMap.get(edge.sourceId),
          edge.sourceName,
          fileName,
        );
      const targetFrame = frameFromCallGraphNode(
        callGraphNodeMap.get(`${edge.targetId}\0${edge.sinkPurl || ""}`) ||
          callGraphNodeMap.get(edge.targetId),
        edge.targetName,
        fileName,
      );
      const edgeFrames = dedupeFrames([sourceFrame, targetFrame]);
      if (edgeFrames.length) {
        dataFlowFrames[purl] ??= [];
        dataFlowFrames[purl].push(edgeFrames);
      }
    }
  }
}

/**
 * Determine whether a project language is a Go variant that should trigger golem analysis.
 *
 * @param {string} language Project language identifier.
 * @returns {boolean} True when the language maps to a Go variant.
 */
export function isGolemGoLanguage(language) {
  return GO_LANGUAGES.has(String(language || "").toLowerCase());
}

/**
 * Read and parse a golem analysis JSON report file. A report too large for one
 * JavaScript string is read in pieces and holds only the fields cdxgen uses.
 *
 * @param {string} jsonFile Path to the golem JSON report.
 * @returns {object|undefined} Parsed report object, or undefined when the file
 *   is missing, cannot be parsed, needs more memory than this process may use,
 *   or holds something other than a JSON object such as `null`.
 */
export function readGolemJsonFile(jsonFile) {
  if (!jsonFile || !safeExistsSync(jsonFile)) {
    return undefined;
  }
  try {
    const report = isLargeJsonFile(jsonFile)
      ? readLargeGolemReport(jsonFile)
      : JSON.parse(readFileSync(jsonFile, "utf-8"));
    return report && typeof report === "object" && !Array.isArray(report)
      ? report
      : undefined;
  } catch (_err) {
    return undefined;
  }
}

/**
 * The environment the golem child runs in.
 *
 * By default the analysis must not let the analysed repository drive the host
 * C compiler: a package's `#cgo` directives, `.syso` files and pkg-config
 * lines choose the compiler's flags, and on a Go toolchain older than
 * go1.26.11 / go1.27.4 that is command execution on the scanning host. The
 * environment pins CGO_ENABLED=0, which every golem release honours, and
 * drops the CGO_*_ALLOW variables because each of them re-opens what the
 * patched toolchain refuses for every package in the build. With
 * `options.golemCgo` the analyst asked for the compiled view, so the
 * environment states CGO_ENABLED=1 instead and the rest is inherited.
 *
 * @param {object} [options={}] Evinse options.
 * @returns {object} The child process environment for the golem invocation.
 */
export function golemSpawnEnv(options = {}) {
  if (options.golemCgo) {
    return { ...process.env, CGO_ENABLED: "1" };
  }
  const env = { ...process.env, CGO_ENABLED: "0" };
  for (const key of Object.keys(env)) {
    if (key.startsWith("CGO_") && key.endsWith("_ALLOW")) {
      delete env[key];
    }
  }
  return env;
}

const golemHelpTexts = new Map();

/**
 * The help text of a golem subcommand, asked once per executable and
 * subcommand and remembered, so every capability check below reads the same
 * probe. An empty string stands for a binary that could not answer. golem
 * prints the flag list of a `--help` run to stderr, so both streams are read.
 *
 * @param {string} executable Path of the golem binary
 * @param {string} mode Golem subcommand, such as `analyze`
 * @returns {string} The help text, or an empty string
 */
function golemHelpText(executable, mode) {
  const key = `${executable}\0${mode}`;
  if (!golemHelpTexts.has(key)) {
    const probe = safeSpawnSync(executable, [mode, "--help"], { shell: false });
    golemHelpTexts.set(
      key,
      probe?.status === 0
        ? `${probe?.stdout || ""}\n${probe?.stderr || ""}`
        : "",
    );
  }
  return golemHelpTexts.get(key);
}

/**
 * Whether the installed golem's analyze run can carry the memory-safety
 * inventory (`--memory-safety`), whose findings follow the shared
 * rusi/golem/kosi contract. The answer comes from the analyze help text, so
 * it follows the binary and not a version number, and it is remembered per
 * executable like the other probes.
 *
 * @param {string} executable Path of the golem binary
 * @returns {boolean} True when `analyze --help` documents `--memory-safety`
 */
export function golemSupportsMemorySafety(executable) {
  // Go's flag package spells a flag with one dash in the usage text, and a
  // custom usage may spell it with two; a plain "memory-safety" in a
  // description, such as "run the memory-safety inventory", names no flag.
  // The flag name must end at whitespace or the end of the line, so a
  // different flag that starts with it, such as -memory-safety-sarif, does not
  // count.
  return /(^|\s)--?memory-safety(\s|$)/m.test(
    golemHelpText(executable, "analyze"),
  );
}

/**
 * The settings golem loads the project with. A library caller can pass the
 * build tags of golem as `options.tags` too.
 *
 * @param {object} options Options forwarded to golem.
 * @returns {object|undefined} The settings from {@link goBuildSettings}
 */
function golemBuildSettings(options) {
  return goBuildSettings({
    ...options,
    golemTags: options.golemTags || options.tags,
  });
}

/**
 * The analyze flags of the overlay, the module mode and GOEXPERIMENT, and those
 * of them the installed golem does not document. The help text prints every
 * flag at the start of a line, so a flag that only a description mentions does
 * not count.
 *
 * @param {string} executable Path of the golem binary
 * @param {object} options Options forwarded to golem.
 * @returns {{args: string[], unsupported: string[]}} The arguments, and the
 *   names of the flags golem would reject
 */
function golemBuildArgs(executable, options) {
  const wanted = [
    [
      "--overlay",
      options.golemOverlay && resolve(String(options.golemOverlay)),
    ],
    ["--mod", options.golemMod],
    ["--goexperiment", options.golemGoexperiment],
  ].filter(([, value]) => value);
  if (!wanted.length) {
    return { args: [], unsupported: [] };
  }
  const helpText = golemHelpText(executable, "analyze");
  const documented = new Set(
    helpText.split("\n").map((line) => line.trim().split(/\s/, 1)[0]),
  );
  return {
    args: wanted.flatMap(([flag, value]) => [flag, String(value)]),
    // Without a help text nothing is known: golem runs with the flags, and
    // fails if it does not have them.
    unsupported: helpText
      ? wanted
          .map(([flag]) => flag)
          .filter(
            (flag) => !documented.has(flag) && !documented.has(flag.slice(1)),
          )
      : [],
  };
}

/**
 * Invoke the golem analyzer binary over a source directory to produce a JSON report.
 *
 * Assembles the analyze invocation (callgraph mode, data-flow mode, patterns,
 * tags, tests, stdlib flags) from the options and writes the result to
 * `outputFile`.
 *
 * @param {string} src Source directory to analyze.
 * @param {string} outputFile Destination path for the JSON report.
 * @param {object} [options={}] Options controlling golem behavior.
 * @returns {boolean} True when the analysis succeeded and the report was written.
 */
export function runGolemAnalysis(src, outputFile, options = {}) {
  const run = spawnGolem(src, outputFile, options);
  if (run && !run.ok) {
    reportPluginRunFailure(run.failure);
  }
  return Boolean(run?.ok);
}

/**
 * The `--patterns` of a module that holds Go packages which are no part of the
 * project, in `node_modules` or an excluded directory: its other packages, by
 * import path. golem keeps its default otherwise, and when the list would not
 * fit a Windows command line.
 *
 * @param {string} moduleDir Directory golem runs in
 * @param {string} scanDir Directory the exclude patterns are relative to
 * @param {object} options Options forwarded to golem.
 * @param {object} env Environment of the golem process.
 * @returns {string|undefined} Comma-separated import paths
 */
function golemProjectPatterns(moduleDir, scanDir, options, env) {
  if (!safeExistsSync(join(moduleDir, "go.mod"))) {
    return undefined;
  }
  const leftOut = findLeftOutGoDirs(moduleDir, scanDir, options.exclude);
  if (!leftOut.size) {
    return undefined;
  }
  const settings = golemBuildSettings(options);
  const patterns = listProjectGoPackages(moduleDir, leftOut, {
    env: { ...env, ...settings?.env },
    flags: settings?.flags,
  })?.join(",");
  return patterns && patterns.length < 30000 ? patterns : undefined;
}

/**
 * Run golem once without reporting a failure, so that a caller which can try
 * again reports only the attempt that counts.
 *
 * @param {string} src Source directory to analyze.
 * @param {string} outputFile Destination path for the JSON report.
 * @param {object} options Options controlling golem behavior.
 * @param {object} [run] How to run golem.
 * @param {object} [run.env] Environment of the golem process.
 * @param {string[]} [run.extraArgs] Further arguments of `golem analyze`.
 * @param {string} [run.scanDir] Directory the exclude patterns are relative to
 * @returns {{ok: boolean, failure?: object}|undefined} The outcome, with what
 *   reportPluginRunFailure needs, or undefined when golem cannot be run
 */
function spawnGolem(
  src,
  outputFile,
  options,
  { env = golemSpawnEnv(options), extraArgs = [], scanDir } = {},
) {
  const executable = options.golemCommand || golemBin();
  if (!executable || !src || !outputFile) {
    return undefined;
  }
  // This throws for a module mode go does not have, before golem runs.
  golemBuildSettings(options);
  const build = golemBuildArgs(executable, options);
  if (build.unsupported.length) {
    // Without these flags golem would analyze another build than the one asked
    // for, so an older golem is not run at all.
    reportMessage(
      "CDX1910",
      { tool: "golem", name: build.unsupported.join(", ") },
      { ecosystem: "go" },
    );
    return undefined;
  }
  const dataFlowMode = normalizedGolemDataFlowMode(options);
  const callgraphMode = normalizedGolemCallGraphMode(options);
  // cdxgen may run with its working directory already inside the project
  // while the source argument is relative to a repository root; a plain
  // resolve would join the two into a directory that does not exist. The
  // helper checks the result and falls back to the working directory when it
  // is itself the Go module under analysis.
  const analysisDir = resolvePluginSourceDir(src, ["go.mod", "go.work"]);
  const args = [
    "analyze",
    "--dir",
    analysisDir,
    "--format",
    "json",
    "--callgraph",
    callgraphMode,
    "--out",
    resolve(outputFile),
    ...extraArgs,
  ];
  appendGolemDataFlowArgs(args, dataFlowMode, options);
  const patterns =
    options.golemPatterns ||
    golemProjectPatterns(analysisDir, scanDir || analysisDir, options, env);
  if (patterns) {
    args.push("--patterns", String(patterns));
  }
  if (options.golemTags || options.tags) {
    args.push("--tags", String(options.golemTags || options.tags));
  }
  args.push(...build.args);
  if (options.golemTests || options.tests) {
    args.push("--tests");
  }
  // Advisories of the Go toolchain name functions of the standard library, and
  // a call path to one of them needs its nodes in the graph.
  if (options.golemIncludeStdlib !== false) {
    args.push("--include-stdlib");
  }
  // Memory-safety findings are an explicit choice: the --golem-memory-safety
  // option, or --memory-safety-sarif, whose document exists to carry exactly
  // these findings and would hold no golem run without the inventory. Only a
  // golem whose analyze help documents --memory-safety gets the flag, so an
  // older release keeps analyzing instead of failing on an unknown flag.
  const wantMemorySafety =
    options.golemMemorySafety === true || Boolean(options.memorySafetySarif);
  if (wantMemorySafety) {
    if (golemSupportsMemorySafety(executable)) {
      args.push("--memory-safety");
    } else {
      reportMessage(
        "CDX1910",
        { tool: "golem", name: "memory-safety" },
        { ecosystem: "go" },
      );
    }
  }
  if (DEBUG_MODE) {
    console.log("Executing", executable, args.join(" "));
  }
  const result = safeSpawnSync(executable, args, {
    cwd: analysisDir,
    shell: false,
    env,
  });
  if (result?.status !== 0 || result?.error || !safeExistsSync(outputFile)) {
    return {
      ok: false,
      failure: {
        tool: "golem",
        ecosystem: "go",
        executable,
        args,
        dir: analysisDir,
        result,
        outputFile,
        options,
      },
    };
  }
  return { ok: true };
}

/**
 * Run golem for one directory and read its report. golem exits successfully
 * with an empty report when it can load nothing, so a report without a main
 * module that explains itself counts as a failure. A module that is not part of
 * the go.work in effect fails that way, and is tried again on its own. The
 * failure of the attempt that counts is reported once.
 *
 * @param {string} src Directory to run golem in.
 * @param {string} outputStem Path of the report file, without `.json`.
 * @param {object} options Options forwarded to golem.
 * @param {string[]} [extraArgs] Further arguments of `golem analyze`.
 * @param {string} [scanDir] Directory the exclude patterns are relative to
 * @returns {{report: object|undefined, outputFile: string}|undefined} The report
 *   and the file golem wrote it to, or undefined when the analysis failed. A
 *   report golem wrote that cannot be read, such as one too large for the
 *   memory of this process, comes back as its file alone.
 */
function runGolemForDir(
  src,
  outputStem,
  options,
  extraArgs = [],
  scanDir = undefined,
) {
  const dir = resolvePluginSourceDir(src, ["go.mod", "go.work"]);
  const attempt = (outputFile, env) => {
    const run = spawnGolem(src, outputFile, options, {
      env,
      extraArgs,
      scanDir,
    });
    const report = run?.ok ? readGolemJsonFile(outputFile) : undefined;
    return { run, report, outputFile };
  };
  let outcome = attempt(`${outputStem}.json`, golemSpawnEnv(options));
  if (!outcome.run) {
    return undefined;
  }
  const unreadable = () => outcome.run.ok && !outcome.report;
  if (
    !unreadable() &&
    isFailedGolemReport(outcome.report) &&
    goWorkApplies(dir)
  ) {
    const alone = attempt(`${outputStem}-nowork.json`, {
      ...golemSpawnEnv(options),
      GOWORK: "off",
    });
    if (!isFailedGolemReport(alone.report) || !outcome.report) {
      outcome = alone;
    }
  }
  if (!isFailedGolemReport(outcome.report)) {
    return outcome;
  }
  const reason = unreadable()
    ? `the report for ${dir} could not be read; it may be too large, at ${statSync(outcome.outputFile).size} bytes`
    : outcome.report?.diagnostics?.[0]?.message;
  reportPluginRunFailure({
    ...(outcome.run.failure || {
      tool: "golem",
      ecosystem: "go",
      executable: options.golemCommand || golemBin(),
      dir,
      result: {},
      outputFile: outcome.outputFile,
      options,
    }),
    reason,
  });
  return unreadable() ? outcome : undefined;
}

/**
 * Run golem in every module directory, one after the other, and merge the
 * reports into one report of the analyzed directory. A module that cannot be
 * analyzed is left out.
 *
 * @param {string} analysisDir Directory the analysis was asked for.
 * @param {string[]} moduleDirs Module directories to run golem in.
 * @param {string} tempDir Directory of this run for the reports.
 * @param {object} options Options forwarded to golem.
 * @param {(a: object) => void} keep Keeps a merged report for other tools. It
 *   gets no module whose report was read in pieces, as that one lacks fields
 *   those tools need.
 * @returns {object|undefined} The merged report, or undefined when no module
 *   could be analyzed.
 */
function analyzeGolemModules(analysisDir, moduleDirs, tempDir, options, keep) {
  if (moduleDirs.length > 1) {
    console.log(
      `golem: analyzing ${moduleDirs.length} Go modules below ${analysisDir}.`,
    );
  }
  const runs = [];
  const largeRuns = [];
  const failed = [];
  for (const [index, dir] of moduleDirs.entries()) {
    // Every module has its own run, so golem must not look for more of them.
    const outcome = runGolemForDir(
      dir,
      join(tempDir, `golem-${index}`),
      options,
      ["--no-recurse"],
      analysisDir,
    );
    if (!outcome?.report) {
      failed.push(`golem could not analyze ${dir}`);
    } else if (isLargeJsonFile(outcome.outputFile)) {
      largeRuns.push({ dir, report: outcome.report });
      failed.push(`the report of ${dir} is too large to be merged whole`);
    } else {
      runs.push({ dir, report: outcome.report });
    }
  }
  const merged = mergeGolemReports(runs, analysisDir);
  if (merged && failed.length) {
    merged.diagnostics = [
      ...(merged.diagnostics || []),
      ...failed.map((message) => ({ kind: "recurse", message })),
    ];
  }
  if (merged) {
    keep(merged);
  }
  if (!largeRuns.length) {
    return merged;
  }
  // The files of the merged report are relative to the analyzed directory.
  const first = merged ? [{ dir: analysisDir, report: merged }] : [];
  return mergeGolemReports([...first, ...largeRuns], analysisDir);
}

/**
 * Orchestrate a full golem run: execute the analyzer, read the report, and clean up.
 *
 * A project with several modules gets one golem run per module and one merged
 * report, unless `options.golemPatterns` is given: patterns are relative to the
 * analyzed directory.
 *
 * golem writes the report to a temporary directory that is removed after
 * parsing. When `options.semanticsSlicesFile` is set a copy is persisted there.
 *
 * @param {string} src Source directory to analyze.
 * @param {object} [options={}] Options forwarded to {@link runGolemAnalysis}.
 * @returns {object|undefined} Parsed golem report, or undefined on failure.
 */
export function analyzeGolemProject(src, options = {}) {
  // When a semantics-slices path is provided (--semantics-slices-file), persist
  // the full raw golem report there and keep it. Downstream tools (e.g. depscan)
  // can then consume the complete report - call graph, data-flow slices,
  // security signals, usages - which cdxgen only projects a subset of into the
  // SBOM evidence. go does not otherwise use the semantics slice (atom is never
  // run for go), so the path is free to carry the golem report. Without it,
  // the report is written to a temp dir and deleted after parsing (default).
  const durablePath = options.semanticsSlicesFile
    ? resolve(options.semanticsSlicesFile)
    : undefined;
  // golem always writes into a directory of this run, and cdxgen copies the
  // report to the durable path. The default path is semantics.slices.json in
  // the working directory, which is usually the scanned repository. Given
  // that path, golem follows a symbolic link committed there and overwrites
  // the file the link points at; safeWriteSync() replaces the link instead.
  const tempDir = safeMkdtempSync(join(getTmpDir(), "golem-"));
  try {
    const analysisDir = resolvePluginSourceDir(src, ["go.mod", "go.work"]);
    const moduleDirs = options.golemPatterns
      ? []
      : findGolemModuleDirs(analysisDir, options);
    let report;
    let outputFile;
    const keep = (write) => {
      if (!durablePath) {
        return;
      }
      try {
        write();
      } catch (err) {
        reportMessage(
          "CDX1911",
          { tool: "golem", path: durablePath, reason: err.message },
          { ecosystem: "go", subject: durablePath },
        );
      }
    };
    if (moduleDirs.length) {
      report = analyzeGolemModules(
        analysisDir,
        moduleDirs,
        tempDir,
        options,
        (merged) =>
          keep(() => safeWriteSync(durablePath, JSON.stringify(merged))),
      );
    } else {
      const outcome = runGolemForDir(src, join(tempDir, "golem"), options);
      report = outcome?.report;
      outputFile = outcome?.outputFile;
    }
    // A report cdxgen cannot read is still kept for the tools that can.
    if (!report && !outputFile) {
      return undefined;
    }
    if (outputFile) {
      keep(() =>
        isLargeJsonFile(outputFile)
          ? copyLargeReport(outputFile, durablePath)
          : safeWriteSync(durablePath, readFileSync(outputFile)),
      );
    }
    // The toolchain verdict comes from golem's own probe, which saw the load
    // environment cdxgen built, so no second probe runs here.
    if (
      options.golemCgo &&
      report?.cgo?.mode === "enabled" &&
      report.cgo.toolchainPatched === false
    ) {
      reportMessage(
        "CDX1912",
        {
          name: report.cgo.toolchainVersion || "an unversioned toolchain",
          version: CGO_FIXED_GO_VERSIONS,
        },
        { ecosystem: "go" },
      );
    }
    return report;
  } finally {
    if (tempDir?.startsWith(getTmpDir())) {
      safeRmSync(tempDir, { recursive: true, force: true });
    }
  }
}

/**
 * Project a golem report into CycloneDX component evidence, properties, and crypto assets.
 *
 * Aggregates import/usage/call-graph/data-flow evidence and crypto signals from
 * the report, attaching per-component properties and occurrence evidence while
 * collecting any derived cryptographic-asset components.
 *
 * @param {object} [golemReport={}] Parsed golem analysis report.
 * @param {Array<object>} [components=[]] Existing BOM components to match against.
 * @param {Object} [options={}] Evidence options; `options.projectPurl` names
 *   the component that receives the memory-safety findings of the project's
 *   own code.
 * @returns {{componentPropertiesMap: Object<string, Array<object>>, cryptoComponents: Array<object>, cryptoGeneratePurls: Object<string, boolean>, dataFlowFrames: Object<string, Array>, metadataProperties: Array<object>, purlLocationMap: Object<string, Array>}}
 *   Projected evidence maps and crypto components.
 */
export function collectGolemEvidence(
  golemReport = {},
  components = [],
  options = {},
) {
  const purlAliasMap = createPurlAliasMap(components);
  const purlLocationMap = {};
  const dataFlowFrames = {};
  const componentPropertiesMap = {};
  const metadataProperties = [];
  const scopeCountsMap = {};
  const occurrenceKindCountsMap = {};
  const cryptoComponentsByRef = new Map();
  const cryptoGeneratePurls = {};
  const fileName = golemFileNamer(golemReport);
  addMetadataProperties(metadataProperties, golemReport);
  addSupplyChainProperties(
    componentPropertiesMap,
    metadataProperties,
    purlAliasMap,
    golemReport.supplyChain,
  );
  addModuleProperties(
    componentPropertiesMap,
    purlAliasMap,
    golemReport.modules || [],
  );
  addImportEvidence(
    golemReport,
    purlAliasMap,
    purlLocationMap,
    componentPropertiesMap,
    scopeCountsMap,
    occurrenceKindCountsMap,
    fileName,
  );
  addUsageEvidence(
    golemReport,
    purlAliasMap,
    purlLocationMap,
    dataFlowFrames,
    componentPropertiesMap,
    scopeCountsMap,
    occurrenceKindCountsMap,
    fileName,
  );
  addCallGraphEvidence(
    golemReport,
    purlAliasMap,
    purlLocationMap,
    dataFlowFrames,
    fileName,
  );
  addDataFlowEvidence(
    golemReport,
    purlAliasMap,
    purlLocationMap,
    dataFlowFrames,
    componentPropertiesMap,
    scopeCountsMap,
    occurrenceKindCountsMap,
    metadataProperties,
    fileName,
  );
  addSignalProperties(componentPropertiesMap, purlAliasMap, golemReport);
  addCgoMetadataProperties(metadataProperties, golemReport);
  addCgoPackageProperties(componentPropertiesMap, purlAliasMap, golemReport);
  addCryptoEvidence(
    componentPropertiesMap,
    metadataProperties,
    purlAliasMap,
    golemReport,
    cryptoComponentsByRef,
    cryptoGeneratePurls,
    fileName,
  );
  addMemorySafetyEvidence(
    readMemorySafetyFindings(golemReport, "golem"),
    "golem",
    {
      resolvePurl: (purl) => resolveComponentPurl(purl, purlAliasMap),
      projectPurl: options.projectPurl,
      componentPropertiesMap,
      purlLocationMap,
      metadataProperties,
    },
  );
  for (const [purl, scopeCounts] of Object.entries(scopeCountsMap)) {
    addScopedProperties(componentPropertiesMap, purl, scopeCounts);
  }
  for (const [purl, kindCounts] of Object.entries(occurrenceKindCountsMap)) {
    addOccurrenceKindProperties(componentPropertiesMap, purl, kindCounts);
  }
  return {
    componentPropertiesMap,
    cryptoComponents: Array.from(cryptoComponentsByRef.values()).sort(
      (left, right) =>
        compareCodeUnits(
          `${left.name}:${left["bom-ref"]}`,
          `${right.name}:${right["bom-ref"]}`,
        ),
    ),
    cryptoGeneratePurls,
    dataFlowFrames,
    metadataProperties,
    purlLocationMap,
  };
}

// The methods a route can be registered for: the RFC 9110 methods, PATCH,
// and the catch-all that gin's and echo's Any register.
const GOLEM_HTTP_METHODS = new Set([
  "get",
  "head",
  "post",
  "put",
  "delete",
  "connect",
  "options",
  "trace",
  "patch",
  "any",
]);

// An RFC 9110 token, which is what net/http accepts as a pattern's method.
const HTTP_METHOD_TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

// The host of a net/http pattern: a name or address with an optional port.
const GO_PATTERN_HOST = /^[A-Za-z0-9.:[\]-]+$/;

// Hosts whose URL path carries the credential itself — webhook and bot URLs
// that authenticate by the path alone — with the route each keeps. Everything
// below that route, the team, channel and hook ids and the secret, is dropped,
// and so is a path on one of these hosts that is none of the routes.
const GOLEM_SECRET_PATH_ROUTES = [
  ["hooks.slack.com", ["/services/", "/workflows/", "/triggers/"]],
  ["discord.com", ["/api/webhooks/"]],
  ["discordapp.com", ["/api/webhooks/"]],
  ["hooks.zapier.com", ["/hooks/catch/", "/hooks/standard/"]],
  ["maker.ifttt.com", ["/trigger/"]],
  ["api.telegram.org", ["/bot", "/file/bot"]],
  ["outlook.office.com", ["/webhook/", "/webhookb2/"]],
  ["webhook.office.com", ["/webhookb2/"]],
];

/**
 * Append a property to a service definition unless the same name and value are
 * already there, so repeated endpoints of one service do not repeat their
 * framework or method.
 *
 * @param {Object[]} properties Property array, appended to in place
 * @param {string} name Property name
 * @param {string} value Property value, skipped unless a non-empty string
 */
function appendGolemServiceProperty(properties, name, value) {
  if (typeof value !== "string" || !value) {
    return;
  }
  if (
    !properties.some((known) => known.name === name && known.value === value)
  ) {
    properties.push({ name, value });
  }
}

/**
 * The method a golem endpoint names, lower-cased the way the OpenAPI flow
 * spells `cdx:service:httpMethod`, or undefined when it is not an HTTP
 * method. golem takes the selector of a chained gorilla/mux call for the
 * method, so `.Methods("GET", "POST")` arrives as `METHODS` and
 * `.PathPrefix("/products")` as `PATHPREFIX`; neither names one.
 *
 * @param {unknown} method Method a golem endpoint reports
 * @returns {string|undefined} The lower-cased method
 */
function golemHttpMethod(method) {
  if (typeof method !== "string") {
    return undefined;
  }
  const lowered = method.trim().toLowerCase();
  return GOLEM_HTTP_METHODS.has(lowered) ? lowered : undefined;
}

/**
 * The host a golem service names, without the `/` golem puts in front of a
 * listener address that has a host (`/127.0.0.1:9095`) and without userinfo.
 *
 * @param {unknown} host Host a golem service reports
 * @returns {string|undefined} The host
 */
function golemServiceHost(host) {
  if (typeof host !== "string") {
    return undefined;
  }
  return host.slice(host.lastIndexOf("@") + 1).replace(/^\/+/, "") || undefined;
}

/**
 * Index of the brace that closes the one at `open`, counting nesting the way
 * gorilla/mux's braceIndices does, so the `{3}` of `{code:[0-9]{3}}` stays
 * inside the variable. -1 when the braces are unbalanced.
 *
 * @param {string} text Route path
 * @param {number} open Index of an opening brace
 * @returns {number} Index of the closing brace, or -1
 */
function closingBraceIndex(text, open) {
  let depth = 0;
  for (let index = open; index < text.length; index++) {
    if (text[index] === "{") {
      depth++;
    } else if (text[index] === "}" && --depth === 0) {
      return index;
    }
  }
  return -1;
}

/**
 * The OpenAPI spelling of a braced variable. gorilla/mux, chi and iris write
 * `{name:pattern}`; Go 1.22 net/http writes `{name...}` for a trailing
 * wildcard and `{$}` for an exact match of a trailing slash, which names no
 * parameter and is dropped.
 *
 * @param {string} raw Text between the braces
 * @returns {string} The placeholder
 */
function bracedPlaceholder(raw) {
  let name = raw.split(":", 1)[0].trim();
  if (name.endsWith("...")) {
    name = name.slice(0, -3);
  }
  if (name === "$") {
    return "";
  }
  return name ? `{${name}}` : `{${raw}}`;
}

/**
 * The name of a `:name` parameter starting at `start` and the index after it.
 * gin and echo end the name at the next `/`, so `:user-id` names `user-id`.
 * fiber also ends it at `-` and `.`, which lets one segment hold two
 * parameters (`:from-:to`), and allows a constraint and an optional marker
 * after it (`:id<int>?`); both are dropped.
 *
 * @param {string} routePath Route path
 * @param {number} start Index after the colon
 * @param {boolean} fiber Whether the route is a fiber route
 * @returns {{name: string, end: number}|undefined} The parameter
 */
function colonParameter(routePath, start, fiber) {
  const stops = fiber ? "/-.<?" : "/<?";
  let end = start;
  while (end < routePath.length && !stops.includes(routePath[end])) {
    end++;
  }
  const name = routePath.slice(start, end);
  if (!name) {
    return undefined;
  }
  if (routePath[end] === "<") {
    const close = routePath.indexOf(">", end);
    if (close >= 0) {
      end = close + 1;
    }
  }
  if (routePath[end] === "?") {
    end++;
  }
  return { name, end };
}

/**
 * Normalise a Go route path to the placeholder spelling OpenAPI — and
 * therefore the rest of the services a BOM carries — uses. gin, echo and
 * fiber write `:id`, gin writes `*filepath`, chi and gorilla/mux write `{id}`
 * or `{id:[0-9]+}`, and Go 1.22's net/http patterns write `{id...}`; all
 * become `{id}`. Braces are matched by depth, so a regular expression with
 * its own braces or slashes (`{code:[0-9]{3}}`, `{rest:[a-z/]+}`) stays one
 * variable. A fiber constraint or optional marker (`:id<int>`, `:name?`) is
 * dropped, and net/http's `{$}` is removed. A `:` or `*` placeholder is only
 * recognised at the start of a segment — or, for fiber, after a `-` or `.` —
 * so a literal colon such as `/time/09:30` is left alone. Values that do not
 * start with `/` are returned as they are, and so is echo's catch-all, whose
 * bare `*` names no placeholder.
 *
 * @param {string} routePath Path a golem endpoint reports
 * @param {string} [framework] Framework the route was registered with
 * @returns {string} The normalised path
 */
export function normalizeGolemRoutePath(routePath, framework) {
  if (typeof routePath !== "string" || !routePath.startsWith("/")) {
    return routePath;
  }
  const fiber = framework === "fiber";
  let normalized = "";
  let index = 0;
  while (index < routePath.length) {
    const character = routePath[index];
    const previous = routePath[index - 1];
    if (character === "{") {
      const close = closingBraceIndex(routePath, index);
      if (close < 0) {
        // gorilla/mux rejects unbalanced braces; keep the rest as written.
        normalized += routePath.slice(index);
        break;
      }
      normalized += bracedPlaceholder(routePath.slice(index + 1, close));
      index = close + 1;
      continue;
    }
    if (
      character === ":" &&
      (previous === "/" || (fiber && (previous === "-" || previous === ".")))
    ) {
      const parameter = colonParameter(routePath, index + 1, fiber);
      if (parameter) {
        normalized += `{${parameter.name}}`;
        index = parameter.end;
        continue;
      }
    }
    if (character === "*" && previous === "/") {
      let end = routePath.indexOf("/", index);
      if (end < 0) {
        end = routePath.length;
      }
      const name = routePath.slice(index + 1, end);
      if (/^[A-Za-z0-9_]+$/.test(name)) {
        normalized += `{${name}}`;
        index = end;
        continue;
      }
    }
    normalized += character;
    index++;
  }
  return normalized;
}

/**
 * Split a route golem reports into the `[METHOD ][HOST]/PATH` parts of a Go
 * 1.22 net/http ServeMux pattern. golem puts a `/` in front of the pattern it
 * read, so `GET /items/{id}` arrives as `/GET /items/{id}` and
 * `GET example.com/items` as `/GET example.com/items`. A method followed by a
 * space or tab is split off, and so is a host between the method and the
 * path. Without a method, only a value that starts with `/` is a route: the
 * `:8080` a listener reports and the `GET` that a gorilla/mux
 * `.Methods("GET")` call leaves behind are not, and give undefined. A host
 * pattern without a method reaches golem's report as a plain path
 * (`/example.com/items`) and stays one.
 *
 * @param {string} routePath Path a golem endpoint reports
 * @returns {{method: (string|undefined), host: (string|undefined), path: string}|undefined}
 *   The parts, or undefined when the value is not a route
 */
export function parseGolemRoutePattern(routePath) {
  if (typeof routePath !== "string") {
    return undefined;
  }
  const body = routePath.startsWith("/") ? routePath.slice(1) : routePath;
  const gap = body.search(/[ \t]/);
  if (gap > 0) {
    const method = body.slice(0, gap);
    const rest = body.slice(gap + 1).replace(/^[ \t]+/, "");
    const slash = rest.indexOf("/");
    if (HTTP_METHOD_TOKEN.test(method) && slash >= 0) {
      const host = rest.slice(0, slash);
      if (host && !GO_PATTERN_HOST.test(host)) {
        return undefined;
      }
      return { method, host: host || undefined, path: rest.slice(slash) };
    }
  }
  if (!routePath.startsWith("/")) {
    return undefined;
  }
  return { method: undefined, host: undefined, path: routePath };
}

/**
 * The route a golem endpoint of a server names: its CycloneDX endpoint, HTTP
 * method and, for a host-specific net/http pattern, host. Undefined when the
 * entry is not a route — the listener entry that repeats the address a server
 * binds, the leftovers of a chained gorilla/mux call, or the `/PATCH` golem
 * reports for gin's `Handle("PATCH", "/path")`, whose method it read as the
 * path. The path is sanitised the way the URL of an external service is, as
 * golem also reports an outbound call made through a function named like an
 * HTTP verb as a route.
 *
 * @param {object} endpoint Endpoint a golem server service reports
 * @param {object} service The service
 * @returns {{endpoint: string, method: (string|undefined), host: (string|undefined)}|undefined}
 *   The route
 */
function golemServerRoute(endpoint, service) {
  const routePath = endpoint.path;
  if (typeof routePath !== "string" || !routePath) {
    return undefined;
  }
  const listener = golemServiceHost(service.host);
  if (listener && routePath.replace(/^\//, "") === listener) {
    return undefined;
  }
  const pattern = parseGolemRoutePattern(routePath);
  if (!pattern) {
    return undefined;
  }
  const method =
    golemHttpMethod(endpoint.method) || golemHttpMethod(pattern.method);
  if (
    !method &&
    /^\/[A-Z]+$/.test(pattern.path) &&
    GOLEM_HTTP_METHODS.has(pattern.path.slice(1).toLowerCase())
  ) {
    return undefined;
  }
  const path = normalizeGolemRoutePath(
    pattern.path,
    endpoint.properties?.framework,
  ).split(/[?#]/, 1)[0];
  return {
    endpoint: encodeUriReference(
      sanitizeGolemEndpointPath(
        path,
        golemRouteHostname(endpoint, pattern, service),
      ),
    ),
    method,
    host: pattern.host,
  };
}

/**
 * The host name the route of a golem server endpoint belongs to. golem also
 * lists an outbound call such as `n.post("https://hooks.slack.com/…")` as a
 * route, with the URL beside the path and the URL's host as the service's
 * host, so the URL is asked first, then the host of a net/http pattern or,
 * without one, the host of the service. Empty when none of them names a host,
 * as for a route of a server that listens on `:8080`.
 *
 * @param {object} endpoint Endpoint a golem server service reports
 * @param {{host: (string|undefined)}} pattern Parts of the endpoint's route
 * @param {object} service The service
 * @returns {string} The host name, or an empty string
 */
function golemRouteHostname(endpoint, pattern, service) {
  const host = pattern.host || golemServiceHost(service.host);
  for (const url of [endpoint.url, host && `http://${host}`]) {
    if (typeof url !== "string") {
      continue;
    }
    try {
      const hostname = new URL(url).hostname;
      if (hostname) {
        return hostname;
      }
    } catch (_err) {
      // Not a URL, or a listener address without a host.
    }
  }
  return "";
}

/**
 * Reduce the path of a golem endpoint to what is safe to keep in a BOM:
 * `;name=value` path parameters such as `;jsessionid=` and `;token=` are
 * dropped, a path segment holding a token shape the BOM sanitizer recognises
 * ends the path there, and the path of a webhook or bot URL that
 * authenticates by its path keeps only its route (`/services` on
 * `hooks.slack.com`) and loses any other path on that host.
 *
 * @param {string} pathname Path, starting with a slash
 * @param {string} hostname Host name the path belongs to, empty when unknown
 * @returns {string} The sanitised path
 */
function sanitizeGolemEndpointPath(pathname, hostname) {
  const segments = [];
  const decodedSegments = [];
  for (const segment of pathname.split("/").slice(1)) {
    const bare = segment.split(";", 1)[0];
    let decoded = bare;
    try {
      decoded = decodeURIComponent(bare);
    } catch (_err) {
      // A malformed escape is checked as written.
    }
    if (hasInlineCredential(decoded)) {
      break;
    }
    segments.push(bare);
    decodedSegments.push(decoded);
  }
  const path = `/${segments.join("/")}`;
  // A host name written with its root dot is the same host.
  const bareHostname = hostname.replace(/\.$/, "");
  for (const [host, routes] of GOLEM_SECRET_PATH_ROUTES) {
    if (bareHostname !== host && !bareHostname.endsWith(`.${host}`)) {
      continue;
    }
    // The route is looked up in the path as the server reads it: escapes
    // decoded, repeated slashes collapsed and Discord's optional API version
    // (`/api/v10/webhooks/`) left out. A path that is none of the routes may
    // be one more spelling of a route, or a route that is not listed, so none
    // of it is kept.
    const routePath = `/${decodedSegments.join("/")}/`
      .replace(/\/{2,}/g, "/")
      .replace(/^\/api\/v\d+\//, "/api/");
    const route = routes.find((prefix) => routePath.startsWith(prefix));
    return route ? route.replace(/\/$/, "") : "/";
  }
  return path;
}

/**
 * Reduce an outbound URL golem reports to what is safe to keep in a BOM:
 * scheme, host and path, without userinfo, query, fragment or `;name=value`
 * path parameters such as `;jsessionid=` and `;token=`. Webhook and bot URLs
 * that authenticate by their path — Slack, Discord, Teams, Zapier, IFTTT,
 * Telegram — keep only their route (`https://hooks.slack.com/services`), and a
 * path segment holding a token shape the BOM sanitizer recognises ends the
 * path there. Undefined when the value is not a URL with a host.
 *
 * @param {string} value URL golem reports
 * @returns {string|undefined} The sanitised URL
 */
export function sanitizeGolemEndpointUrl(value) {
  if (typeof value !== "string") {
    return undefined;
  }
  let parsed;
  try {
    // sanitizeBomEndpointUrl returns what it cannot parse as it is, which
    // this parse then rejects.
    parsed = new URL(sanitizeBomEndpointUrl(value));
  } catch (_err) {
    return undefined;
  }
  if (!parsed.host) {
    return undefined;
  }
  const path = sanitizeGolemEndpointPath(parsed.pathname, parsed.hostname);
  return encodeUriReference(`${parsed.protocol}//${parsed.host}${path}`);
}

/**
 * The URL a golem endpoint of an external service names, sanitised, with its
 * HTTP method. golem reports the full URL; a report without one has the
 * service's scheme and host put in front of the path.
 *
 * @param {object} endpoint Endpoint a golem external service reports
 * @param {object} service The service
 * @returns {{endpoint: string, method: (string|undefined)}|undefined} The URL
 */
function golemExternalEndpoint(endpoint, service) {
  let url = endpoint.url;
  if (typeof url !== "string" || !url) {
    const host = golemServiceHost(service.host);
    if (
      !host ||
      typeof service.scheme !== "string" ||
      typeof endpoint.path !== "string" ||
      !endpoint.path.startsWith("/")
    ) {
      return undefined;
    }
    url = `${service.scheme}://${host}${endpoint.path}`;
  }
  const sanitized = sanitizeGolemEndpointUrl(url);
  return sanitized
    ? { endpoint: sanitized, method: golemHttpMethod(endpoint.method) }
    : undefined;
}

/**
 * Project the services and API endpoints of a golem report into evinse's
 * service map, so a Go `evinse`/`saasbom` run lists its services the way the
 * kosi (Kotlin) and dosai (.NET) collectors already do (#4498).
 *
 * golem rolls one service up per server it saw — a `gin` engine, a net/http
 * listener on `:8080` — and lists the routes registered on it, each with its
 * HTTP method and framework. Route paths are normalised to OpenAPI
 * placeholders and Go 1.22 ServeMux patterns are split into method, host and
 * path; entries that are not routes are skipped. It also rolls the outbound
 * hosts the source calls into services of `kind: "external"`; those carry
 * `x-trust-boundary: true`, since a host the application calls sits outside
 * its own trust boundary, and their URLs are sanitised before they become
 * endpoints. Route paths lose the same secrets, as golem lists some outbound
 * calls as routes too. Every endpoint is percent-encoded to an RFC 3986
 * reference. The map is keyed by the golem service id, which is unique per
 * server, while `name` carries the display name.
 *
 * HTTP methods are lower-cased to match the property values the OpenAPI flow
 * emits, so a consumer grouping by `cdx:service:httpMethod` sees one value
 * per method.
 *
 * @param {object|null} [golemReport={}] Parsed golem analysis report.
 * @param {Object} [servicesMap={}] Service map to populate.
 * @returns {Object} The service map
 */
export function collectGolemServices(golemReport = {}, servicesMap = {}) {
  const services = Array.isArray(golemReport?.services)
    ? golemReport.services
    : [];
  for (const service of services) {
    const id = typeof service?.id === "string" ? service.id : undefined;
    const name = typeof service?.name === "string" ? service.name : undefined;
    if (!id && !name) {
      continue;
    }
    // Only own keys: an id such as `__proto__` must not resolve to
    // Object.prototype in a plain object.
    const key = id || name;
    if (!Object.hasOwn(servicesMap, key)) {
      servicesMap[key] = {
        name: name || id,
        bomRef: id || name,
        endpoints: new Set(),
        properties: [],
      };
    }
    const definition = servicesMap[key];
    const external = service.kind === "external";
    if (external) {
      definition["x-trust-boundary"] = true;
    }
    const endpoints = Array.isArray(service.endpoints) ? service.endpoints : [];
    for (const endpoint of endpoints) {
      if (!endpoint || typeof endpoint !== "object") {
        continue;
      }
      const route = external
        ? golemExternalEndpoint(endpoint, service)
        : golemServerRoute(endpoint, service);
      if (route) {
        definition.endpoints.add(route.endpoint);
        appendGolemServiceProperty(
          definition.properties,
          "cdx:service:httpMethod",
          route.method,
        );
      }
      appendGolemServiceProperty(
        definition.properties,
        "cdx:golem:service:framework",
        endpoint.properties?.framework,
      );
      appendGolemServiceProperty(
        definition.properties,
        "cdx:golem:service:host",
        route?.host,
      );
    }
    appendGolemServiceProperty(
      definition.properties,
      "cdx:golem:service:kind",
      service.kind,
    );
    appendGolemServiceProperty(
      definition.properties,
      "cdx:golem:service:scheme",
      service.scheme,
    );
    appendGolemServiceProperty(
      definition.properties,
      "cdx:golem:service:host",
      golemServiceHost(service.host),
    );
    appendGolemServiceProperty(
      definition.properties,
      "cdx:golem:service:package",
      service.packagePath,
    );
  }
  return servicesMap;
}
