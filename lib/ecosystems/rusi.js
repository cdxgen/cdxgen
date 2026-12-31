import { readFileSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

import {
  DEBUG_MODE,
  isSecureMode,
  readEnvironmentVariable,
} from "../core/activity.js";
import {
  LEDGER_EVENT_IMPACTS,
  LEDGER_EVENT_KINDS,
  recordLedgerEvent,
} from "../core/buildLedger.js";
import { compareCodeUnits } from "../core/compare.js";
import {
  getAllFiles,
  getTmpDir,
  safeExistsSync,
  safeMkdtempSync,
  safeRmSync,
  safeSpawnSync,
  safeWriteSync,
} from "../core/fs.js";
import { reportMessage } from "../core/messages.js";
import { dirNameStr } from "../core/paths.js";
import {
  copyLargeReport,
  reportPluginRunFailure,
  resolvePluginSourceDir,
} from "../core/pluginRun.js";
import { isProjectToolingAllowed } from "../core/projectTooling.js";
import { resolveCacheDir } from "../inventory/cacheDir.js";
import { recordAlgorithmArgument } from "../inventory/cryptoAgility.js";
import { applyAlgorithmProperties } from "../inventory/cryptoAlgorithmFamily.js";
import { canonicalAlgorithm } from "../inventory/cryptoIdentity.js";
import {
  applyCryptoReach,
  callFrame,
  frameFile,
  indexCallEdges,
  reachOfSites,
  walkCallGraph,
} from "../inventory/cryptoReach.js";
import { appendUniqueProperty } from "../inventory/depsUtils.js";
import { appendCryptoOccurrence } from "../inventory/evidenceUtils.js";
import { occurrenceLocationKey } from "../inventory/occurrenceKey.js";
import { resolvePluginBinary } from "../inventory/plugins.js";
import {
  normalizeGroupName,
  PQ_GROUPS,
  weakestTlsVersion,
} from "../inventory/tlsGroupConfig.js";
import { normalizeTracedCryptoComponents } from "../inventory/tracedCrypto.js";
import {
  heapCanHold,
  isLargeJsonFile,
  readJsonFile,
} from "../parsers/largeJson.js";
import {
  createLibraryPurlResolver,
  MAX_UNDECIDED_VERSIONS,
} from "./libraryPurls.js";
import {
  addMemorySafetyEvidence,
  readMemorySafetyFindings,
} from "./memorySafety.js";

const RUST_LANGUAGES = new Set(["rust", "rs", "rust-lang"]);

const RUSI_CRYPTO_OIDS = JSON.parse(
  readFileSync(join(dirNameStr, "data", "crypto-oid.json"), "utf-8"),
);

/**
 * Resolves the rusi binary.
 *
 * @returns {string} The path to the rusi binary.
 */
function rusiBin() {
  return resolvePluginBinary("rusi");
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

function positionLocation(position) {
  if (!position?.filename) {
    return undefined;
  }
  return occurrenceLocationKey(position.filename, position.line);
}

/**
 * The crates that come with the compiler.
 */
const RUST_STANDARD_CRATES = new Set([
  "std",
  "core",
  "alloc",
  "proc_macro",
  "test",
]);

/**
 * Path roots that never name a dependency crate.
 */
const RUST_NON_CRATE_PATH_ROOTS = new Set([
  "crate",
  "self",
  "super",
  ...RUST_STANDARD_CRATES,
]);

/**
 * Most versions of one crate an import is credited to when the dependency
 * graph does not pick between them.
 */
export const MAX_UNDECIDED_CRATE_VERSIONS = MAX_UNDECIDED_VERSIONS;

/**
 * Identifier a Rust path spells a cargo component with: a crate named `cfg-if`
 * is written `cfg_if` in source.
 *
 * @param {Object} component Component from the BOM
 * @returns {string|undefined} Crate identifier; undefined for a component that is not a named cargo crate
 */
function crateIdentifier(component) {
  if (!component?.purl?.startsWith("pkg:cargo/") || !component.name) {
    return undefined;
  }
  return component.name.toLowerCase().replaceAll("-", "_");
}

/** Crate identifier of a cargo purl, such as `cfg_if`. */
function purlCrateIdentifier(purl) {
  return crateIdentifier({
    purl,
    name: purl.split(/[?#]/)[0].split("/").pop().split("@")[0],
  });
}

/**
 * Index the cargo components by the identifier a Rust path spells them with.
 *
 * A lock file can carry several versions of the same crate, so a name maps to
 * every matching purl.
 *
 * @param {Object[]} components Components from the BOM
 * @returns {Map<string, Set<string>>} Crate identifier to purls
 */
function createCrateNameIndex(components = []) {
  const crateNameIndex = new Map();
  for (const component of components) {
    const identifier = crateIdentifier(component);
    if (!identifier) {
      continue;
    }
    if (!crateNameIndex.has(identifier)) {
      crateNameIndex.set(identifier, new Set());
    }
    crateNameIndex.get(identifier).add(component.purl);
  }
  return crateNameIndex;
}

/**
 * Index the crates each cargo component depends on directly, by the identifier
 * a Rust path spells them with.
 *
 * A package can only name its own dependencies, so of several versions of a
 * crate in the BOM, the one an import refers to is the one the importing
 * package depends on.
 *
 * @param {Object[]} components Components from the BOM
 * @param {Object[]} dependencies Dependency graph from the BOM
 * @returns {Map<string, Map<string, Set<string>>>} Component purl to crate identifier to the purls depended on
 */
function createDirectCrateIndex(components = [], dependencies = []) {
  const crateByRef = new Map();
  for (const component of components) {
    const identifier = crateIdentifier(component);
    if (identifier) {
      crateByRef.set(component["bom-ref"] || component.purl, {
        identifier,
        purl: component.purl,
      });
    }
  }
  const directCrateIndex = new Map();
  for (const dependency of dependencies || []) {
    const owner = crateByRef.get(dependency?.ref);
    if (!owner) {
      continue;
    }
    for (const ref of dependency.dependsOn || []) {
      const crate = crateByRef.get(ref);
      if (!crate) {
        continue;
      }
      if (!directCrateIndex.has(owner.purl)) {
        directCrateIndex.set(owner.purl, new Map());
      }
      const purlsByIdentifier = directCrateIndex.get(owner.purl);
      if (!purlsByIdentifier.has(crate.identifier)) {
        purlsByIdentifier.set(crate.identifier, new Set());
      }
      purlsByIdentifier.get(crate.identifier).add(crate.purl);
    }
  }
  return directCrateIndex;
}

/**
 * Resolve the dependency crates a Rust path refers to.
 *
 * rusi reports an import against the package that declares it, so the imported
 * crate has to be recovered from the path itself. This is what turns an
 * `use hex::encode;` into usage evidence for the `hex` component.
 *
 * Of several versions of the crate, the ones the declaring package depends on
 * directly are meant. When the dependency graph names none of them, every
 * version is, unless there are more than `MAX_UNDECIDED_CRATE_VERSIONS`: then
 * none is.
 *
 * @param {string} importPath Rust path, such as `hex::encode`
 * @param {Map<string, Set<string>>} crateNameIndex Index from {@link createCrateNameIndex}
 * @param {string} [ownerPurl] purl of the package that declares the path
 * @param {Map<string, Map<string, Set<string>>>} [directCrateIndex] Index from {@link createDirectCrateIndex}
 * @returns {string[]} Matching component purls
 */
function resolveImportedCratePurls(
  importPath,
  crateNameIndex,
  ownerPurl,
  directCrateIndex,
) {
  if (!importPath || !crateNameIndex?.size) {
    return [];
  }
  const pathRoot = String(importPath)
    .replace(/^::/, "")
    .split("::")[0]
    .trim()
    .toLowerCase();
  if (!pathRoot || RUST_NON_CRATE_PATH_ROOTS.has(pathRoot)) {
    return [];
  }
  const purls =
    directCrateIndex?.get(ownerPurl)?.get(pathRoot) ||
    crateNameIndex.get(pathRoot);
  if (!purls || purls.size > MAX_UNDECIDED_CRATE_VERSIONS) {
    return [];
  }
  return [...purls].filter((purl) => purl !== ownerPurl);
}

/**
 * Create the function that finds the BOM components of a crate that a package
 * uses. A version that rusi names and the BOM holds is meant exactly. Otherwise
 * the versions the using package depends on directly are, as for an import.
 */
function createUsedCrateResolver(resolvePurls, directCrateIndex) {
  return (purl, ownerPurl) => {
    if (!purl) {
      return [];
    }
    const direct = directCrateIndex.get(resolvePurls(ownerPurl)[0]);
    return resolvePurls(purl, direct?.get(purlCrateIdentifier(purl)));
  };
}

function addResolvedPurls(purls, values, resolvePurls) {
  for (const value of values || []) {
    for (const purl of resolvePurls(value)) {
      purls.add(purl);
    }
  }
}

/**
 * The files of the project that no build has, whatever its target. rusi marks
 * the usages and call graph edges of such a file.
 */
function filesOutsideEveryBuild(rusiReport) {
  const { nodes = [], edges = [] } = rusiReport.call_graph || {};
  const fileOfNode = new Map(nodes.map((node) => [node.id, node.file_path]));
  const marked = (entries, fileOf) =>
    (entries || []).filter((entry) => entry.cfgDisabled).map(fileOf);
  return new Set(
    [
      ...marked(rusiReport.files, (file) => file.path),
      ...marked(rusiReport.usages, (usage) => usage.position?.filename),
      ...marked(edges, (edge) => fileOfNode.get(edge.source_id)),
    ].filter(Boolean),
  );
}

/**
 * Leave out of a report what is evidence of use but comes from a file that no
 * build has: imports, usages, calls and flows. Cryptographic assets, findings
 * and signals stay, because they describe the code and not a use.
 *
 * @param {Object} rusiReport The parsed JSON generated by rusi
 * @returns {Object} A copy of the report without those entries
 */
function withoutUnbuiltCode(rusiReport) {
  const unbuilt = filesOutsideEveryBuild(rusiReport);
  const built = (entry) =>
    !entry.cfgDisabled &&
    !unbuilt.has(entry.position?.filename || entry.file_path);
  const only = (section, key, isBuilt = built) =>
    section?.[key]
      ? { ...section, [key]: section[key].filter(isBuilt) }
      : section;
  const unmarked = (entry) => !entry.cfgDisabled;
  return {
    ...only(only(rusiReport, "imports"), "usages"),
    call_graph: only(
      only(rusiReport.call_graph, "edges", unmarked),
      "nodes",
      (node) => !unbuilt.has(node.file_path),
    ),
    data_flow: only(rusiReport.data_flow, "slices", unmarked),
  };
}

const RUST_IDENTIFIER = String.raw`(?:r#)?[\p{XID_Start}_]\p{XID_Continue}*`;

/**
 * A function or macro rusi names by its path, such as `connect`,
 * `std::env::var` or `crate::inner::r#try`.
 */
const RUST_PATH = new RegExp(
  `^(?:::)?${RUST_IDENTIFIER}(?:::${RUST_IDENTIFIER})*!?$`,
  "u",
);

/**
 * A package named the way cargo does, which also allows `-`.
 */
const CARGO_PACKAGE_NAME = /^[\p{XID_Continue}-]+$/u;

/**
 * Keep what rusi reports as a name only when it is one.
 *
 * rusi names a call by its callee. For a callee that is not a path, such as an
 * immediately called closure or a call on the result of a call, that is the
 * source text of the expression, string literals included, and the package
 * of a call graph node is cut from the same text. A frame is published in the
 * BOM, so it carries names and never the source they were read from.
 *
 * @param {*} value Name from the rusi report
 * @param {...RegExp} shapes What a name of this kind looks like
 * @returns {string} The name, or an empty string
 */
function reportedName(value, ...shapes) {
  return typeof value === "string" && shapes.some((shape) => shape.test(value))
    ? value
    : "";
}

function frameFromPosition(position, fallbackData = {}) {
  if (!position?.filename) {
    return undefined;
  }
  return {
    package: reportedName(
      fallbackData.packagePath,
      CARGO_PACKAGE_NAME,
      RUST_PATH,
    ),
    module: fallbackData.kind || "",
    function: reportedName(fallbackData.name, RUST_PATH),
    line: position.line || undefined,
    column: position.column || undefined,
    fullFilename: position.filename,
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

function incrementCount(map, key) {
  if (!key) {
    return;
  }
  map[key] = (map[key] || 0) + 1;
}

function cryptoBomRef(kind, name, detail) {
  return `crypto/${kind}/${encodeURIComponent(name)}@${encodeURIComponent(detail || name)}`;
}

function appendCryptoComponentProperty(component, name, value) {
  component.properties ??= [];
  appendUniqueProperty(component.properties, name, value);
}

function appendRusiCryptoOccurrence(component, item) {
  const occurrence = appendCryptoOccurrence(
    component,
    item,
    item?.position?.filename,
    item?.position,
  );
  recordAlgorithmArgument(component, occurrence, item);
}

function mergeCryptoComponent(componentsByRef, component, item) {
  const existing = componentsByRef.get(component["bom-ref"]);
  if (!existing) {
    componentsByRef.set(component["bom-ref"], component);
    appendCryptoComponentProperty(
      component,
      "cdx:rusi:crypto:sourceLocation",
      positionLocation(item?.position),
    );
    appendRusiCryptoOccurrence(component, item);
    return component;
  }
  appendCryptoComponentProperty(
    existing,
    "cdx:rusi:crypto:sourceLocation",
    positionLocation(item?.position),
  );
  appendRusiCryptoOccurrence(existing, item);
  return existing;
}

// The schema requires an oid for algorithm assets, so an algorithm the OID
// table cannot name is skipped rather than emitted invalid. rusi reports
// display-cased names ("SHA-256") while the table is lowercase ("sha-256").
function resolveCryptoAlgorithmMetadata(name) {
  if (!name) {
    return undefined;
  }
  const lowered = String(name).toLowerCase();
  return (
    RUSI_CRYPTO_OIDS[name] ||
    RUSI_CRYPTO_OIDS[lowered] ||
    RUSI_CRYPTO_OIDS[lowered.replace(/[\s_]+/g, "-")]
  );
}

function cryptoAlgorithmComponent(asset) {
  const algorithmName = asset.algorithm || asset.kind || "unknown";
  // A rusi that knows the OID states it; older reports are read by name.
  const tableMetadata = resolveCryptoAlgorithmMetadata(algorithmName);
  const algorithmMetadata = asset.properties?.oid
    ? { ...tableMetadata, oid: asset.properties.oid }
    : tableMetadata;
  if (!algorithmMetadata?.oid) {
    return undefined;
  }
  // The identity decides the name and the ref, so a rusi ml-kem-768 is the
  // same ML-KEM-768 component every other producer emits.
  const curve = asset.properties?.curve || asset.curve;
  const identity = canonicalAlgorithm({
    oid: algorithmMetadata.oid,
    name: asset.algorithm,
    keyBits: asset.properties?.keyBits,
    curve,
  });
  const component = {
    type: "cryptographic-asset",
    name: identity?.name || algorithmName,
    "bom-ref":
      identity?.bomRef ||
      cryptoBomRef("algorithm", algorithmName, algorithmMetadata.oid),
    description:
      algorithmMetadata.description ||
      "Cryptographic algorithm/component detected by rusi source analysis",
    cryptoProperties: {
      assetType: "algorithm",
      oid: identity?.oid || algorithmMetadata.oid,
      algorithmProperties: { primitive: asset.kind || "unknown" },
    },
    properties: [],
  };
  // rusi reports a free-form kind ("key-generation", "signing"), while the
  // schema closes `primitive` to an enum. The kind is kept as a property so a
  // value the enum cannot express is recorded rather than lost when
  // applyAlgorithmProperties drops it from the structured field.
  appendCryptoComponentProperty(component, "cdx:rusi:crypto:kind", asset.kind);
  appendCryptoComponentProperty(
    component,
    "cdx:crypto:divergence",
    identity?.divergence,
  );
  applyAlgorithmProperties(component, {
    name: identity?.name || asset.algorithm || asset.kind,
    primitive: asset.kind,
    curve,
  });
  appendCryptoComponentProperty(
    component,
    "cdx:rusi:crypto:provider",
    asset.provider,
  );
  appendCryptoComponentProperty(
    component,
    "cdx:rusi:crypto:operation",
    asset.operation,
  );
  appendCryptoComponentProperty(
    component,
    "cdx:rusi:crypto:symbol",
    asset.symbol,
  );
  return component;
}

const RUSI_TLS_GROUP = "tls-key-exchange-group";
const RUSI_TLS_VERSION = "tls-protocol-version";
const RUSI_TLS_CONFIG = "config-builder";

/**
 * The TLS protocol components and key-exchange algorithms of rusi's rustls
 * evidence. Groups and versions that rusi links to one configuration (the
 * same file and `tlsConfig`) become one protocol component; the others are
 * recorded on their own, without a link to any configuration.
 *
 * @param {Object[]} assets rusi crypto components of the rustls operations
 * @param {Map<string, Object>} componentsByRef Receives the components
 */
function addRusiTlsComponents(assets, componentsByRef) {
  const configs = new Map();
  for (const asset of assets) {
    const config = asset.properties?.tlsConfig;
    const key = config ? `${asset.file_path}:${config}` : "";
    if (!configs.has(key)) {
      configs.set(key, []);
    }
    configs.get(key).push(asset);
  }
  for (const [key, members] of configs) {
    const refs = new Set();
    const groups = [];
    for (const asset of members) {
      if (asset.operation !== RUSI_TLS_GROUP) {
        continue;
      }
      const group = asset.properties?.group;
      groups.push(group);
      // A hybrid group is its two halves and the combiner that pairs them.
      for (const component of normalizeTracedCryptoComponents([
        {
          type: "cryptographic-asset",
          name: group,
          cryptoProperties: { assetType: "algorithm" },
        },
      ])) {
        component.properties ??= [];
        mergeCryptoComponent(componentsByRef, component, asset);
        refs.add(component["bom-ref"]);
      }
    }
    const versions = [
      ...new Set(
        members
          .filter((asset) => asset.operation === RUSI_TLS_VERSION)
          .map((asset) => asset.properties?.tlsVersion),
      ),
    ].sort();
    // A group named outside a configuration says nothing about a protocol.
    if (!key && !versions.length) {
      continue;
    }
    const builder =
      members.find((asset) => asset.operation === RUSI_TLS_CONFIG) ||
      members[0];
    const role = builder.properties?.tlsRole;
    const sets = key ? [versions] : versions.map((version) => [version]);
    for (const set of sets) {
      const detail = key || set[0];
      const component = {
        type: "cryptographic-asset",
        name: "TLS",
        "bom-ref": cryptoBomRef("protocol", "TLS", detail),
        description: "TLS configuration detected by rusi source analysis",
        cryptoProperties: {
          assetType: "protocol",
          protocolProperties: { type: "tls" },
        },
        properties: [],
      };
      const protocol = component.cryptoProperties.protocolProperties;
      if (set.length) {
        protocol.version = weakestTlsVersion(set);
        appendCryptoComponentProperty(
          component,
          "cdx:crypto:tls:configuredVersions",
          set.join(","),
        );
        // with_protocol_versions() takes every version the configuration
        // allows, so the newest one listed is its ceiling.
        if (key) {
          appendCryptoComponentProperty(
            component,
            "cdx:crypto:tls:maxVersion",
            set.at(-1),
          );
        }
      }
      if (key && refs.size) {
        protocol.relatedCryptographicAssets = [...refs].map((ref) => ({
          type: "algorithm",
          ref,
        }));
        appendCryptoComponentProperty(
          component,
          "cdx:crypto:tls:configuredGroups",
          groups.join(","),
        );
        appendCryptoComponentProperty(
          component,
          "cdx:crypto:tls:configuredHybridPq",
          String(
            groups.some((group) => PQ_GROUPS.has(normalizeGroupName(group))),
          ),
        );
      }
      appendCryptoComponentProperty(
        component,
        "cdx:crypto:tls:configSource",
        "rusi",
      );
      appendCryptoComponentProperty(component, "cdx:rusi:crypto:tlsRole", role);
      for (const asset of members) {
        if (key || asset.properties?.tlsVersion === set[0]) {
          mergeCryptoComponent(componentsByRef, component, asset);
        }
      }
    }
  }
}

function cryptoMaterialComponent(material) {
  const materialType = material.kind || "unknown";
  const component = {
    type: "cryptographic-asset",
    name: material.name || materialType,
    "bom-ref": cryptoBomRef(
      "material",
      material.name || materialType,
      materialType,
    ),
    description:
      "Related cryptographic material indicator detected by rusi source analysis",
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: { type: materialType },
    },
    properties: [],
  };
  appendCryptoComponentProperty(
    component,
    "cdx:rusi:crypto:function",
    material.function,
  );
  appendCryptoComponentProperty(
    component,
    "cdx:rusi:crypto:confidence",
    material.confidence,
  );
  return component;
}

/**
 * Returns the backend rusi actually used. `options.backend` is only the
 * requested backend: when the compiler backend cannot run (missing
 * components, wrapper build failure), rusi still echoes "compiler" but falls
 * back to the stable source analysis. Compiler evidence was collected only
 * when rusi emits its compiler-source-evidence diagnostic; a backend-error
 * alone is not conclusive because native interop scanning reports failures
 * under that kind too.
 *
 * @param {Object} rusiReport Parsed rusi report
 * @returns {string|undefined} Effective backend name
 */
export function effectiveRusiBackend(rusiReport = {}) {
  const requested = rusiReport.options?.backend;
  if (requested !== "compiler") {
    return requested;
  }
  const collected = (rusiReport.diagnostics || []).some(
    (d) => d?.kind === "compiler-source-evidence",
  );
  return collected ? requested : "stable";
}

function addMetadataProperties(properties, rusiReport = {}) {
  appendUniqueProperty(
    properties,
    "cdx:rusi:schemaVersion",
    rusiReport.schema_version,
  );
  appendUniqueProperty(
    properties,
    "cdx:rusi:toolVersion",
    rusiReport.tool?.version,
  );
  appendUniqueProperty(
    properties,
    "cdx:rusi:rustcVersion",
    rusiReport.runtime?.rustc_version,
  );
  appendUniqueProperty(
    properties,
    "cdx:rusi:cargoVersion",
    rusiReport.runtime?.cargo_version,
  );
  appendUniqueProperty(properties, "cdx:rusi:host", rusiReport.runtime?.host);

  const options = rusiReport.options || {};
  const backend = effectiveRusiBackend(rusiReport);
  appendUniqueProperty(properties, "cdx:rusi:backend", backend);
  if (options.backend && options.backend !== backend) {
    appendUniqueProperty(
      properties,
      "cdx:rusi:requestedBackend",
      options.backend,
    );
  }
  appendUniqueProperty(
    properties,
    "cdx:rusi:analysisScope",
    options.analysis_scope,
  );
  appendUniqueProperty(
    properties,
    "cdx:rusi:callGraphMode",
    options.call_graph_mode,
  );
  appendUniqueProperty(
    properties,
    "cdx:rusi:dataFlowMode",
    options.data_flow_mode,
  );

  const stats = rusiReport.stats || {};
  addCountProperty(properties, "cdx:rusi:packageCount", stats.package_count);
  addCountProperty(properties, "cdx:rusi:fileCount", stats.file_count);
  addCountProperty(properties, "cdx:rusi:importCount", stats.import_count);
  addCountProperty(
    properties,
    "cdx:rusi:declarationCount",
    stats.declaration_count,
  );
  addCountProperty(properties, "cdx:rusi:usageCount", stats.usage_count);
  addCountProperty(
    properties,
    "cdx:rusi:securitySignalCount",
    stats.security_signal_count,
  );
  addCountProperty(
    properties,
    "cdx:rusi:cryptoLibraryCount",
    stats.crypto_library_count,
  );
  addCountProperty(
    properties,
    "cdx:rusi:cryptoComponentCount",
    stats.crypto_component_count,
  );
  addCountProperty(
    properties,
    "cdx:rusi:cryptoFindingCount",
    stats.crypto_finding_count,
  );
  addCountProperty(
    properties,
    "cdx:rusi:callGraphNodeCount",
    stats.call_graph_node_count,
  );
  addCountProperty(
    properties,
    "cdx:rusi:callGraphEdgeCount",
    stats.call_graph_edge_count,
  );
  addCountProperty(
    properties,
    "cdx:rusi:dataFlowNodeCount",
    stats.data_flow_node_count,
  );
  addCountProperty(
    properties,
    "cdx:rusi:dataFlowEdgeCount",
    stats.data_flow_edge_count,
  );
  addCountProperty(
    properties,
    "cdx:rusi:dataFlowSliceCount",
    stats.data_flow_slice_count,
  );
}

function addImportEvidence(
  rusiReport,
  resolvePurls,
  purlLocationMap,
  componentPropertiesMap,
  crateNameIndex,
  directCrateIndex,
) {
  for (const importUsage of rusiReport.imports || []) {
    for (const purl of resolvePurls(importUsage.purl)) {
      addSetValue(
        purlLocationMap,
        purl,
        positionLocation(importUsage.position),
      );
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:rusi:importPath",
        importUsage.path,
      );
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:rusi:importAlias",
        importUsage.alias,
      );
      // The import is also evidence about the crate being imported, which is the
      // component a consumer filters on.
      for (const cratePurl of resolveImportedCratePurls(
        importUsage.path,
        crateNameIndex,
        purl,
        directCrateIndex,
      )) {
        addSetValue(
          purlLocationMap,
          cratePurl,
          positionLocation(importUsage.position),
        );
        addPropertyValue(
          componentPropertiesMap,
          cratePurl,
          "cdx:rusi:importedBy",
          purl,
        );
        addPropertyValue(
          componentPropertiesMap,
          cratePurl,
          "cdx:rusi:importPath",
          importUsage.path,
        );
      }
    }
  }
}

/**
 * Occurrence evidence of the usages, for the package whose code has the usage
 * and, when a macro is used, for the crate the macro comes from.
 */
function addUsageEvidence(
  rusiReport,
  resolvePurls,
  purlLocationMap,
  dataFlowFrames,
  componentPropertiesMap,
  resolveUsedCrate,
) {
  for (const usage of rusiReport.usages || []) {
    const purls = new Set([
      ...resolvePurls(usage.purl),
      ...resolveUsedCrate(usage.targetPurl, usage.purl),
    ]);
    for (const purl of purls) {
      addSetValue(purlLocationMap, purl, positionLocation(usage.position));
      addFrame(
        dataFlowFrames,
        purl,
        frameFromPosition(usage.position, {
          packagePath: usage.package_path,
          kind: usage.kind,
          name: usage.name,
        }),
      );
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:rusi:usageKind",
        usage.kind,
      );
    }
  }
}

/**
 * Whether a call graph node is code of the project. The packages of the report
 * say which ones the workspace has.
 */
function createWorkspaceCheck(rusiReport) {
  const members = new Set(
    (rusiReport.packages || [])
      .filter((item) => item.module?.workspace_member && item.purl)
      .map((item) => item.purl),
  );
  return (node) =>
    Boolean(node) && (members.size ? members.has(node.purl) : node.local);
}

/**
 * The crate a call graph edge leads to. The edge of a macro can name it itself.
 */
function calledCratePurl(edge, target) {
  return edge.targetPurl?.includes("@")
    ? edge.targetPurl
    : target?.purl || edge.targetPurl;
}

/**
 * The call that an edge records: where it is, the components it is evidence
 * for, and the frames of the calling and the called function. Undefined when
 * the edge shows no use of another crate.
 */
function crateCall(edge, source, target, resolveUsedCrate) {
  const purl = calledCratePurl(edge, target);
  if (
    !source.file_path ||
    !(edge.line > 0) ||
    !purl ||
    purl === source.purl ||
    RUST_STANDARD_CRATES.has(purlCrateIdentifier(purl)) ||
    // Matched by the name of the method alone, so the crate is a guess.
    edge.matchedByName ||
    edge.call_type?.endsWith("-overapprox")
  ) {
    return undefined;
  }
  const position = {
    filename: source.file_path,
    line: edge.line,
    column: edge.column,
  };
  return {
    purls: resolveUsedCrate(purl, source.purl),
    position,
    frames: [
      frameFromPosition(source.position, {
        packagePath: source.package_path,
        kind: source.kind,
        name: source.canonical_name || source.name,
      }),
      frameFromPosition(position, {
        packagePath: target?.package_path,
        kind: edge.call_type,
        name: target?.canonical_name || target?.name || edge.callee_text,
      }),
    ],
  };
}

/**
 * The call of an edge that states its place and its purls itself.
 */
function describedCall(edge, source, target, resolvePurls) {
  const purls = new Set();
  addResolvedPurls(purls, edge.purls, resolvePurls);
  addResolvedPurls(purls, [edge.sourcePurl, edge.targetPurl], resolvePurls);
  return {
    purls,
    position: edge.position,
    frames: [
      frameFromPosition(edge.position, {
        packagePath: source?.package_path,
        kind: edge.call_type,
        name: edge.source_name,
      }),
      frameFromPosition(target?.position, {
        packagePath: target?.package_path,
        kind: target?.kind,
        name: edge.target_name,
      }),
    ],
  };
}

/**
 * Occurrence and callstack evidence of the calls from the workspace into
 * another crate. Several calls into one crate on one line are one place.
 */
function addCallGraphEvidence(
  rusiReport,
  resolvePurls,
  purlLocationMap,
  dataFlowFrames,
  resolveUsedCrate,
) {
  const { nodes = [], edges = [] } = rusiReport.call_graph || {};
  const nodesById = new Map(nodes.map((node) => [node.id, node]));
  const isWorkspaceCode = createWorkspaceCheck(rusiReport);
  const seen = new Map();
  for (const edge of edges) {
    const source = nodesById.get(edge.source_id);
    const target = nodesById.get(edge.target_id);
    let call;
    if (edge.position) {
      call = describedCall(edge, source, target, resolvePurls);
    } else if (isWorkspaceCode(source)) {
      call = crateCall(edge, source, target, resolveUsedCrate);
    }
    const location = positionLocation(call?.position);
    if (!location) {
      continue;
    }
    for (const purl of call.purls) {
      if (!seen.has(purl)) {
        seen.set(purl, new Set());
      }
      if (seen.get(purl).has(location)) {
        continue;
      }
      seen.get(purl).add(location);
      addSetValue(purlLocationMap, purl, location);
      dataFlowFrames[purl] ??= [];
      dataFlowFrames[purl].push(dedupeFrames(call.frames));
    }
  }
}

function addDataFlowEvidence(
  rusiReport,
  resolvePurls,
  purlLocationMap,
  dataFlowFrames,
  componentPropertiesMap,
) {
  const dataFlow = rusiReport.data_flow || {};
  const nodeMap = new Map();
  for (const node of dataFlow.nodes || []) {
    nodeMap.set(node.id, node);
  }

  const dataFlowCounts = {};
  for (const slice of dataFlow.slices || []) {
    const purls = new Set();
    addResolvedPurls(purls, slice.purls, resolvePurls);
    addResolvedPurls(purls, [slice.sourcePurl, slice.targetPurl], resolvePurls);

    for (const nodeId of slice.node_ids || []) {
      const node = nodeMap.get(nodeId);
      if (node?.purl) {
        addResolvedPurls(purls, [node.purl], resolvePurls);
      }
    }

    if (!purls.size) {
      continue;
    }

    const frames = [];
    for (const nodeId of slice.node_ids || []) {
      const node = nodeMap.get(nodeId);
      if (node) {
        const frame = frameFromPosition(node.position, {
          packagePath: node.package_path,
          kind: node.category || node.kind,
          name: node.name || node.function,
        });
        if (frame) frames.push(frame);
      }
    }

    const category = [slice.source_category, slice.sink_category]
      .filter(Boolean)
      .join("->");

    for (const purl of purls) {
      incrementCount(dataFlowCounts, purl);
      const sourceNode = nodeMap.get(slice.source_id);
      const sinkNode = nodeMap.get(slice.sink_id);

      addSetValue(
        purlLocationMap,
        purl,
        positionLocation(sourceNode?.position),
      );
      addSetValue(purlLocationMap, purl, positionLocation(sinkNode?.position));

      if (frames.length) {
        dataFlowFrames[purl] ??= [];
        dataFlowFrames[purl].push(frames);
      }

      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:rusi:dataFlowCategories",
        category,
      );
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:rusi:dataFlowRuleName",
        slice.rule_name,
      );
    }
  }

  for (const [purl, count] of Object.entries(dataFlowCounts)) {
    addCountProperty(
      (componentPropertiesMap[purl] ??= []),
      "cdx:rusi:dataFlowSliceCount",
      count,
    );
  }
}

function addSecuritySignals(rusiReport, resolvePurls, componentPropertiesMap) {
  for (const signal of rusiReport.security_signals || []) {
    for (const purl of resolvePurls(signal.purl)) {
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:rusi:securitySignalCategory",
        signal.category,
      );
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:rusi:securitySignalSeverity",
        signal.severity,
      );
    }
  }
}

function addCryptoEvidence(
  rusiReport,
  resolvePurls,
  cryptoComponentsByRef,
  cryptoGeneratePurls,
  componentPropertiesMap,
) {
  const crypto = rusiReport.crypto;
  if (!crypto) {
    return;
  }

  const tlsOperations = new Set([
    RUSI_TLS_GROUP,
    RUSI_TLS_VERSION,
    RUSI_TLS_CONFIG,
  ]);
  const isTls = (asset) =>
    asset.provider === "rustls" && tlsOperations.has(asset.operation);
  addRusiTlsComponents(
    (crypto.components || []).filter(isTls),
    cryptoComponentsByRef,
  );
  for (const comp of crypto.components || []) {
    if (isTls(comp)) {
      continue;
    }
    const component = cryptoAlgorithmComponent(comp);
    if (component) {
      mergeCryptoComponent(cryptoComponentsByRef, component, comp);
      for (const purl of resolvePurls(comp.purl)) {
        cryptoGeneratePurls[purl] ??= new Set();
        cryptoGeneratePurls[purl].add(component["bom-ref"]);
      }
    }
  }

  for (const material of crypto.materials || []) {
    const component = cryptoMaterialComponent(material);
    if (component) {
      mergeCryptoComponent(cryptoComponentsByRef, component, material);
    }
  }

  for (const finding of crypto.findings || []) {
    for (const purl of resolvePurls(finding.purl)) {
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:rusi:cryptoFindingCategory",
        finding.category,
      );
      addPropertyValue(
        componentPropertiesMap,
        purl,
        "cdx:rusi:cryptoFindingSeverity",
        finding.severity,
      );
    }
  }
}

// Calls rusi resolved to one callee. A call with several candidates, one that
// only the name connects with its target, and a higher-order or external one, is
// no proof that the program makes it.
function isProvenRusiCall(edge) {
  const type = edge.call_type || "";
  return (
    !edge.matchedByName &&
    !(edge.candidate_count > 1) &&
    (type === "static" || type === "trait-impl" || type.endsWith("-exact"))
  );
}

function rusiRouteLabel(endpoint) {
  const path = String(endpoint.path || "")
    .split(/[?#]/, 1)[0]
    .slice(0, 512);
  if (!path.startsWith("/")) {
    return undefined;
  }
  const method = String(endpoint.method || "").toUpperCase();
  return /^[A-Z]+$/.test(method) && method !== "ANY"
    ? `${method} ${path}`
    : path;
}

// The function a call site sits in: the caller of the call rusi recorded at
// that place, or at that line when only one function calls from it. Materials
// name their function themselves.
function rusiEnclosingIndex(edges, nodes) {
  const byPlace = new Map();
  const add = (key, id) => {
    const found = byPlace.get(key);
    byPlace.set(key, found === undefined || found === id ? id : null);
  };
  for (const edge of edges) {
    const file = nodes.get(edge.source_id)?.file_path;
    if (file && edge.line) {
      add(`${file}:${edge.line}:${edge.column}`, edge.source_id);
      add(`${file}:${edge.line}`, edge.source_id);
    }
  }
  return byPlace;
}

// Call stack and exposure of the crypto components, from the call graph and
// the routes rusi found. Without a proven path nothing is stated.
function addRusiCryptoReach(rusiReport, componentsByRef) {
  const callGraph = rusiReport.call_graph;
  if (!callGraph?.nodes?.length || !componentsByRef.size) {
    return;
  }
  const nodes = new Map();
  const functionByName = new Map();
  for (const node of callGraph.nodes) {
    if (node.external || !node.id) {
      continue;
    }
    nodes.set(node.id, node);
    const name = node.canonical_name || node.qualified_name;
    if (name) {
      functionByName.set(name, functionByName.has(name) ? null : node.id);
    }
  }
  const enclosing = rusiEnclosingIndex(callGraph.edges || [], nodes);
  const edges = indexCallEdges(
    (callGraph.edges || [])
      .filter(
        (edge) =>
          isProvenRusiCall(edge) &&
          nodes.has(edge.source_id) &&
          nodes.has(edge.target_id),
      )
      .map((edge) => ({
        sourceId: edge.source_id,
        targetId: edge.target_id,
        position: { line: edge.line, column: edge.column },
      })),
  );
  const entries = new Map();
  for (const endpoint of rusiReport.api_endpoints || []) {
    const id = functionByName.get(endpoint.handler);
    const label = rusiRouteLabel(endpoint);
    if (id && label) {
      if (!entries.has(id)) {
        entries.set(id, new Set());
      }
      entries.get(id).add(label);
    }
  }
  const roots = [...nodes.values()]
    .filter(
      (node) =>
        node.kind === "function" &&
        node.name === "main" &&
        String(node.canonical_name).split("::").length === 2,
    )
    .map((node) => node.id);
  const walk = walkCallGraph({ edges, entries, roots });
  const frameOf = (node, position) =>
    callFrame({
      module: node.package_path,
      package: node.package_path,
      function: node.canonical_name || node.name,
      fullFilename: frameFile(node.file_path),
      line: position?.line,
      column: position?.column,
    });
  for (const component of componentsByRef.values()) {
    const sites = [];
    for (const occurrence of component.evidence?.occurrences || []) {
      const { location, line, offset, symbol } = occurrence;
      const functionId =
        enclosing.get(`${location}:${line}:${offset}`) ||
        enclosing.get(`${location}:${line}`) ||
        functionByName.get(symbol);
      if (functionId) {
        sites.push({ functionId, location, line, column: offset });
      }
    }
    sites.sort(
      (left, right) =>
        compareCodeUnits(left.location, right.location) ||
        left.line - right.line ||
        left.column - right.column,
    );
    const { site, path, exposedBy } = reachOfSites(walk, sites);
    applyCryptoReach(component, {
      tool: "rusi",
      frames: path && [
        ...path.map((edge) => frameOf(nodes.get(edge.sourceId), edge.position)),
        frameOf(nodes.get(site.functionId), site),
      ],
      engine: `rusi-callgraph-${callGraph.mode || "static"}`,
      exposedBy,
    });
  }
}

/**
 * Checks if the provided language is a Rust language alias.
 *
 * @param {string} language The language to check.
 * @returns {boolean} True if the language is Rust.
 */
export function isRusiRustLanguage(language) {
  return RUST_LANGUAGES.has(String(language || "").toLowerCase());
}

// Heap one byte of a rusi report can take once parsed and turned into evidence,
// with a margin over the reports measured.
const HEAP_PER_BYTE = 5;

/**
 * Reads and parses the JSON output generated by rusi. A file too large for one
 * JavaScript string is read in pieces, unless the heap of this process is too
 * small for its content.
 *
 * @param {string} jsonFile Path to the rusi output file.
 * @returns {Object|undefined} Parsed JSON report or undefined.
 */
export function readRusiJsonFile(jsonFile) {
  if (!jsonFile || !safeExistsSync(jsonFile)) {
    return undefined;
  }
  try {
    if (!isLargeJsonFile(jsonFile)) {
      return JSON.parse(readFileSync(jsonFile, "utf-8"));
    }
    return heapCanHold(statSync(jsonFile).size * HEAP_PER_BYTE)
      ? readJsonFile(jsonFile)
      : undefined;
  } catch (_err) {
    return undefined;
  }
}

/**
 * Whether a `Cargo.toml` declares a workspace of its own.
 *
 * @param {string} manifest Path to a `Cargo.toml`
 * @returns {boolean} True when it has a `[workspace]` table
 */
function declaresCargoWorkspace(manifest) {
  try {
    return readFileSync(manifest, "utf-8")
      .split(/\r?\n/)
      .some((line) => line.trim().startsWith("[workspace"));
  } catch {
    return false;
  }
}

/**
 * Choose the directory rusi analyzes, and name the crates it leaves out.
 *
 * rusi runs `cargo metadata` in the directory it is given, so a repository
 * whose only `Cargo.toml` sits in a subdirectory needs that subdirectory. The
 * scanned directory is used when it holds a `Cargo.toml`. Otherwise a nested
 * Cargo workspace root is used (the nearest one), and failing that the crate
 * nearest to the scanned directory, with ties settled by path. `target`
 * directories and the `--exclude` patterns are skipped. One rusi run covers
 * one cargo project, so crates outside the chosen directory are returned in
 * `skipped`, relative to the scanned directory. When no crate is found the
 * scanned directory is returned, so rusi reports its own error for it.
 *
 * @param {string} dir The scanned directory.
 * @param {Object} [options] CLI options; `options.exclude` is honoured.
 * @returns {{dir: string, skipped: string[]}} The directory to pass to rusi
 * and the crates that analysis does not cover
 */
export function selectCargoProject(dir, options = {}) {
  if (safeExistsSync(join(dir, "Cargo.toml"))) {
    return { dir, skipped: [] };
  }
  const manifests = getAllFiles(dir, "**/Cargo.toml", {
    ...options,
    exclude: [...(options.exclude || []), "**/target/**"],
  });
  const depth = (crateDir) => relative(dir, crateDir).split(sep).length;
  const ordered = manifests
    .map((manifest) => ({
      crateDir: dirname(manifest),
      workspace: declaresCargoWorkspace(manifest),
    }))
    .sort(
      (a, b) =>
        depth(a.crateDir) - depth(b.crateDir) ||
        compareCodeUnits(a.crateDir, b.crateDir),
    );
  if (!ordered.length) {
    return { dir, skipped: [] };
  }
  const chosen = ordered.find((crate) => crate.workspace) || ordered[0];
  const inside = (crateDir) => {
    const rel = relative(chosen.crateDir, crateDir);
    return !rel.startsWith("..") && !isAbsolute(rel);
  };
  return {
    dir: chosen.crateDir,
    skipped: ordered
      .filter((crate) => !inside(crate.crateDir))
      .map((crate) => relative(dir, crate.crateDir)),
  };
}

/**
 * The directory rusi should analyze for a scanned directory, as chosen by
 * {@link selectCargoProject}.
 *
 * @param {string} dir The scanned directory.
 * @param {Object} [options] CLI options; `options.exclude` is honoured.
 * @returns {string} The directory to pass to rusi
 */
export function resolveCargoProjectDir(dir, options = {}) {
  return selectCargoProject(dir, options).dir;
}

const rusiHelpTexts = new Map();

/**
 * The help text of a rusi subcommand, asked once per executable and
 * subcommand and remembered, so every capability check below reads the same
 * probe. An empty string stands for a binary that could not answer.
 *
 * @param {string} executable Path of the rusi binary
 * @param {string} mode `analyze` or `cryptos`
 * @returns {string} The help text, or an empty string
 */
function rusiHelpText(executable, mode) {
  const key = `${executable}\0${mode}`;
  if (!rusiHelpTexts.has(key)) {
    const probe = safeSpawnSync(executable, [mode, "--help"], { shell: false });
    rusiHelpTexts.set(key, probe?.status === 0 ? `${probe?.stdout || ""}` : "");
  }
  return rusiHelpTexts.get(key);
}

/**
 * Whether the installed rusi can analyze resolved dependency crates
 * (`--deps`) and opt out of its on-disk cache (`--no-cache`).
 *
 * The answer comes from the subcommand's help text, so it follows the binary
 * and not a version number. The two flags do not have to be present
 * together: a rusi that knows `--deps` but not `--no-cache` reports
 * `{ deps: true, noCache: false }`, and cdxgen then passes `--deps` alone and
 * sets no cache variables.
 *
 * @param {string} executable Path of the rusi binary
 * @param {string} mode `analyze` or `cryptos`
 * @returns {{deps: boolean, noCache: boolean}} Which flags the binary documents
 */
export function rusiDepsSupport(executable, mode = "analyze") {
  const help = rusiHelpText(executable, mode);
  return {
    deps: /--deps\b/.test(help),
    noCache: /--no-cache\b/.test(help),
  };
}

/**
 * The environment a rusi child process runs with, pointing rusi's on-disk
 * cache (dependency packages and compiler backend outputs) into cdxgen's
 * cache directory.
 *
 * The user's own `RUSI_CACHE_DIR` wins: cdxgen only fills in a default when
 * the variable is unset. Environment variables are read through
 * `readEnvironmentVariable` so a dry-run reports them; the parent process's
 * environment is passed through for cargo and rustc, which the run needs,
 * and `process.env` is never written.
 *
 * @returns {Object} The child process environment.
 * @private
 */
export function rusiChildEnv() {
  const env = { ...process.env };
  // The user's own value is set explicitly, so the child gets it however the
  // caller assembled its environment; otherwise cdxgen's cache directory
  // keeps every tool's entries under one root, and the `rusi` subdirectory
  // matches the layout a standalone rusi run resolves on its own.
  const userCacheDir = readEnvironmentVariable("RUSI_CACHE_DIR");
  if (userCacheDir) {
    env.RUSI_CACHE_DIR = userCacheDir;
    return env;
  }
  const cacheDir = resolveCacheDir();
  if (cacheDir) {
    env.RUSI_CACHE_DIR = join(cacheDir, "rusi");
  }
  return env;
}

/**
 * Whether the installed rusi can analyze every crate below a directory in one
 * report (`--discover`, with `--exclude`). The answer comes from the help text
 * of the subcommand, so it follows the binary and not a version number, and it
 * is remembered per executable.
 *
 * @param {string} executable Path of the rusi binary
 * @param {string} mode `analyze` or `cryptos`
 * @returns {boolean} True when `--discover` is documented
 */
export function rusiSupportsMultiDir(executable, mode = "analyze") {
  return /--discover\b/.test(rusiHelpText(executable, mode));
}

/**
 * Whether the installed rusi carries the `memory-safety` subcommand, whose
 * findings follow the shared rusi/golem/kosi contract. The answer comes from
 * the subcommand's help text, so it follows the binary and not a version
 * number, and it is remembered per executable like the other probes.
 *
 * @param {string} executable Path of the rusi binary
 * @returns {boolean} True when `memory-safety --help` documents a directory
 */
export function rusiSupportsMemorySafety(executable) {
  return /--dir\b/.test(rusiHelpText(executable, "memory-safety"));
}

/**
 * Runs the standalone memory-safety pass and attaches its findings to the
 * report.
 *
 * A rusi whose `analyze` run carries no findings of its own can still
 * produce them through the dedicated subcommand, which drives the compiler
 * backend a second time over the project it was given. The pass runs only
 * when it was asked for (`--rusi-memory-safety`), when the binary
 * documents the subcommand, and when the report has none of its own: the
 * subcommand's output then fills `memory_safety_findings`, so the evidence
 * mapping and the persisted report read one shape whatever produced it.
 * Findings that exist already, or a pass that fails or comes back empty,
 * leave the report as the analyze run wrote it.
 *
 * @param {Object} report Parsed rusi report (mutated in place)
 * @param {string} analysisDir Directory the analyze run covered
 * @param {Object} options Evinse options
 * @param {string} tempDir Directory of this run
 * @returns {boolean} True when findings from the subcommand were attached
 */
function runRusiMemorySafetyPass(report, analysisDir, options, tempDir) {
  const requested = options.rusiMemorySafety === true;
  if (!requested || Array.isArray(report.memory_safety_findings)) {
    return false;
  }
  const executable = options.rusiCommand || rusiBin();
  if (!executable || !rusiSupportsMemorySafety(executable)) {
    reportMessage(
      "CDX1910",
      { tool: "rusi", name: "memory-safety" },
      { ecosystem: "rust" },
    );
    return false;
  }
  const findingsFile = join(tempDir, "memory-safety.json");
  const args = [
    "memory-safety",
    "--dir",
    analysisDir,
    "--format",
    "json",
    "--out",
    resolve(findingsFile),
  ];
  if (options.rusiToolchain) {
    args.push("--toolchain", options.rusiToolchain);
  }
  if (DEBUG_MODE) {
    console.log("Executing", executable, args.join(" "));
  }
  const result = safeSpawnSync(executable, args, {
    cwd: analysisDir,
    shell: false,
    // The pass drives cargo and rustc like the analyze run, and its cache
    // entries belong beside the others whether or not this binary documents
    // --no-cache, which the subcommand never has.
    env: rusiChildEnv(),
  });
  if (result?.status !== 0 || result?.error || !safeExistsSync(findingsFile)) {
    reportMessage(
      "CDX1909",
      {
        tool: "rusi",
        path: analysisDir,
        reason: "the memory-safety pass produced no findings",
      },
      { ecosystem: "rust", subject: analysisDir },
    );
    return false;
  }
  const findings = readRusiJsonFile(findingsFile);
  if (!Array.isArray(findings) || !findings.length) {
    return false;
  }
  report.memory_safety_findings = findings;
  if (report.stats) {
    report.stats.memory_safety_finding_count = findings.length;
  }
  return true;
}

/**
 * Invokes the rusi binary to analyze a codebase.
 *
 * @param {string} src Directory to analyze.
 * @param {string} outputFile Path to store the resulting JSON file.
 * @param {Object} options Options containing rusi configurations.
 * @returns {boolean} True if successful.
 */
export function runRusiAnalysis(src, outputFile, options = {}) {
  const executable = options.rusiCommand || rusiBin();
  if (!executable || !src || !outputFile) {
    return false;
  }
  // rusi runs cargo and rustc on the project, which follow its
  // `.cargo/config.toml` and `rust-toolchain.toml` and can compile its build
  // scripts, so it waits for permission to run the project's tooling.
  if (!isProjectToolingAllowed(options)) {
    console.log(
      "Skipping rusi since dependency installation is disabled. Rust evidence needs cargo to run on the project.",
    );
    return false;
  }

  // cdxgen may run with its working directory already inside the project
  // while the source argument is relative to a repository root; a plain
  // resolve would join the two into a directory that does not exist. The
  // helper checks the result and falls back to the working directory when it
  // is itself the cargo project under analysis.
  const scanDir = resolvePluginSourceDir(src, ["Cargo.toml"]);
  const selection = selectCargoProject(scanDir, options);
  const rusiMode = options.rusiMode === "cryptos" ? "cryptos" : "analyze";
  // A rusi that takes a root analyzes every crate below it into one report
  // whose paths are relative to that root, so no crate is left out. An older
  // rusi analyzes the one project chosen above, and the others are named.
  const discover =
    selection.skipped.length > 0 && rusiSupportsMultiDir(executable, rusiMode);
  const analysisDir = discover ? scanDir : selection.dir;
  const skipped = discover ? [] : selection.skipped;
  if (skipped.length) {
    // One rusi report describes one cargo project and its paths are relative
    // to it, so the other crates are named instead of silently left out.
    const shown = skipped.slice(0, 20).join(", ");
    const more = skipped.length > 20 ? `, and ${skipped.length - 20} more` : "";
    reportMessage(
      "CDX1505",
      { path: scanDir, name: `${shown}${more}` },
      {
        ecosystem: "rust",
        subject: relative(scanDir, analysisDir) || ".",
      },
    );
    recordLedgerEvent(LEDGER_EVENT_KINDS.EVIDENCE_DEGRADED, {
      ecosystem: "rust",
      tool: "rusi",
      impact: LEDGER_EVENT_IMPACTS.COMPONENTS,
      detail: `rusi analyzed ${relative(scanDir, analysisDir) || "."} only; ${skipped.length} other crate(s) get no rusi evidence: ${shown}${more}.`,
    });
  }
  const args = [rusiMode, "--dir", analysisDir, "--out", resolve(outputFile)];
  if (discover) {
    args.push("--discover");
    for (const pattern of options.exclude || []) {
      args.push("--exclude", pattern);
    }
  }

  // Set callgraph and data-flow args
  args.push("--callgraph", options.rusiCallgraph || "static");

  let dataFlow = options.rusiDataflow;
  if (!dataFlow) {
    dataFlow =
      options.withDataFlow || options.profile === "research"
        ? "security"
        : "none";
  }
  args.push("--dataflow", dataFlow);

  if (options.rusiBackend) {
    args.push("--backend", options.rusiBackend);
  }

  if (options.rusiToolchain) {
    args.push("--toolchain", options.rusiToolchain);
  }

  if (options.rusiPatterns) {
    args.push("--patterns", resolve(options.rusiPatterns));
  }

  // Dependency analysis is an explicit choice: the --rusi-deps option, or
  // the research profile, whose full-closure evidence is the point, the
  // same way the data-flow mode follows withDataFlow and the profile. Only
  // a rusi whose help documents --deps gets it.
  const depsSupport = rusiDepsSupport(executable, rusiMode);
  const wantDeps = options.rusiDeps === true || options.profile === "research";
  if (wantDeps && depsSupport.deps) {
    args.push("--deps");
  }

  // Secure mode forbids carrying state between processes: rusi's on-disk
  // cache is state an attacker who controls one scan could plant for the
  // next one to read, so it is disabled in secure mode, as it is when the
  // caller asks for no on-disk caching (CDXGEN_NO_CACHE, which evinse's
  // --no-cache sets). Only a rusi that documents --no-cache has a cache to
  // turn off or to point at cdxgen's cache directory; an older one gets
  // neither the flag nor the variable.
  const noCacheValue = readEnvironmentVariable("CDXGEN_NO_CACHE");
  const noCacheRequested =
    isSecureMode || noCacheValue === "true" || noCacheValue === "1";
  if (noCacheRequested && depsSupport.noCache) {
    args.push("--no-cache");
  }
  // The cache serves the dependency packages of a --deps run and the crate
  // outputs of the compiler backend, so the directory is set whenever the
  // binary has a cache, whichever of the two the run uses.
  const childEnv = depsSupport.noCache ? rusiChildEnv() : undefined;

  if (DEBUG_MODE) {
    console.log("Executing", executable, args.join(" "));
  }

  const result = safeSpawnSync(executable, args, {
    cwd: analysisDir,
    shell: false,
    env: childEnv,
  });

  if (result?.status !== 0 || result?.error || !safeExistsSync(outputFile)) {
    reportPluginRunFailure({
      tool: "rusi",
      ecosystem: "rust",
      executable,
      args,
      dir: analysisDir,
      result,
      outputFile,
      options,
    });
    return false;
  }
  return true;
}

/**
 * Orchestrates the execution of rusi and returns the parsed report.
 *
 * @param {string} src Directory to analyze.
 * @param {Object} options Configuration options.
 * @returns {Object|undefined} Parsed rusi report or undefined.
 */
export function analyzeRusiProject(src, options = {}) {
  // When a semantics-slices path is provided (--semantics-slices-file), persist
  // the full raw rusi report there and keep it. Downstream tools (e.g. depscan)
  // can then consume the complete report - call graph, data-flow slices,
  // security signals - which cdxgen only projects a subset of into the SBOM
  // evidence. rust does not otherwise use the semantics slice (atom is never
  // run for rust), so the path is free to carry the rusi report. Without it,
  // the report is written to a temp dir and deleted after parsing (default).
  const durablePath = options.semanticsSlicesFile
    ? resolve(options.semanticsSlicesFile)
    : undefined;
  // rusi always writes into a directory of this run, and cdxgen copies the
  // report to the durable path. The default path is semantics.slices.json in
  // the working directory, which is usually the scanned repository. Given
  // that path, rusi follows a symbolic link committed there and overwrites
  // the file the link points at; safeWriteSync() replaces the link instead.
  const tempDir = safeMkdtempSync(join(getTmpDir(), "rusi-"));
  const outputFile = join(tempDir, "rusi.json");
  try {
    if (!runRusiAnalysis(src, outputFile, options)) {
      return undefined;
    }
    const report = readRusiJsonFile(outputFile);
    if (!report && isLargeJsonFile(outputFile)) {
      reportMessage(
        "CDX1909",
        {
          tool: "rusi",
          path: src,
          reason: `the report could not be read; it may be too large, at ${statSync(outputFile).size} bytes`,
        },
        { ecosystem: "rust", subject: src },
      );
    }
    // The memory-safety pass runs before the report is kept, so a persisted
    // report carries the findings it produced. Its directory is the cargo
    // project the analyze run chose, which the subcommand analyzes as a
    // whole; a report the parse lost keeps its raw bytes below, as before.
    const attachedFindings = report
      ? runRusiMemorySafetyPass(
          report,
          resolveCargoProjectDir(
            resolvePluginSourceDir(src, ["Cargo.toml"]),
            options,
          ),
          options,
          tempDir,
        )
      : false;
    if (durablePath) {
      try {
        if (isLargeJsonFile(outputFile)) {
          // The findings of the memory-safety pass are not added to it: the
          // whole would not fit in one string either.
          copyLargeReport(outputFile, durablePath);
        } else if (report && attachedFindings) {
          safeWriteSync(durablePath, JSON.stringify(report));
        } else {
          safeWriteSync(durablePath, readFileSync(outputFile));
        }
      } catch (err) {
        reportMessage(
          "CDX1911",
          { tool: "rusi", path: durablePath, reason: err.message },
          { ecosystem: "rust", subject: durablePath },
        );
      }
    }
    return report;
  } finally {
    if (tempDir?.startsWith(getTmpDir())) {
      safeRmSync(tempDir, { recursive: true, force: true });
    }
  }
}

/**
 * Extracts and maps CycloneDX evidence structures from a rusi report.
 *
 * @param {Object} rusiReport The parsed JSON generated by rusi.
 * @param {Array} components The components present in the SBOM.
 * @param {Array} [dependencies] The dependency graph of the SBOM, which tells the versions of a crate apart.
 * @param {Object} [options={}] Evidence options; `options.projectPurl` names
 *   the component that receives the memory-safety findings of the project's
 *   own code.
 * @returns {Object} Maps representing evidence structures.
 */
export function collectRusiEvidence(
  rusiReport = {},
  components = [],
  dependencies = [],
  options = {},
) {
  const resolvePurls = createLibraryPurlResolver(components, {
    trustVersion: true,
  });
  const crateNameIndex = createCrateNameIndex(components);
  const directCrateIndex = createDirectCrateIndex(components, dependencies);
  const resolveUsedCrate = createUsedCrateResolver(
    resolvePurls,
    directCrateIndex,
  );
  const purlLocationMap = {};
  const dataFlowFrames = {};
  const componentPropertiesMap = {};
  const metadataProperties = [];
  const cryptoComponentsByRef = new Map();
  const cryptoGeneratePurls = {};

  const builtReport = withoutUnbuiltCode(rusiReport);

  addMetadataProperties(metadataProperties, rusiReport);
  addImportEvidence(
    builtReport,
    resolvePurls,
    purlLocationMap,
    componentPropertiesMap,
    crateNameIndex,
    directCrateIndex,
  );
  addUsageEvidence(
    builtReport,
    resolvePurls,
    purlLocationMap,
    dataFlowFrames,
    componentPropertiesMap,
    resolveUsedCrate,
  );
  addCallGraphEvidence(
    builtReport,
    resolvePurls,
    purlLocationMap,
    dataFlowFrames,
    resolveUsedCrate,
  );
  addDataFlowEvidence(
    builtReport,
    resolvePurls,
    purlLocationMap,
    dataFlowFrames,
    componentPropertiesMap,
  );
  addSecuritySignals(rusiReport, resolvePurls, componentPropertiesMap);
  addCryptoEvidence(
    builtReport,
    resolvePurls,
    cryptoComponentsByRef,
    cryptoGeneratePurls,
    componentPropertiesMap,
  );
  addRusiCryptoReach(builtReport, cryptoComponentsByRef);
  addMemorySafetyEvidence(
    readMemorySafetyFindings(rusiReport, "rusi"),
    "rusi",
    {
      resolvePurl: (purl) => resolvePurls(purl)[0],
      projectPurl: options.projectPurl,
      componentPropertiesMap,
      purlLocationMap,
      metadataProperties,
    },
  );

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
