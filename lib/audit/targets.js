import { readFileSync } from "node:fs";
import { join } from "node:path";

import { Purl } from "@cdxgen/cdx-purl";

import { readEnvironmentVariable } from "../core/activity.js";
import { currentPackagePolicy } from "../core/packagePolicy.js";
import { dirNameStr } from "../core/paths.js";
import {
  getCratesMetadata,
  getNpmMetadata,
  getPyMetadata,
} from "../ecosystems/ecosystems.js";
import {
  gatedGet,
  prefetchEnabled,
  prefetchJson,
} from "../inventory/fetchBatch.js";
import { hasTrustedPublishingProperties } from "../inventory/provenanceUtils.js";
import { isUntrustedInternalPurl } from "../inventory/source.js";
import { componentRegistryName } from "../stages/postgen/auditBom.js";

/** Set of purl types supported by the predictive audit (cargo, npm, pypi). */
const SUPPORTED_PURL_TYPES = new Set(["cargo", "npm", "pypi"]);
const NON_REQUIRED_SCOPES = new Set(["excluded", "optional"]);
const BUILTIN_PREDICTIVE_AUDIT_ALLOWLIST = Object.freeze(
  loadAllowlistPrefixes(
    join(dirNameStr, "data", "predictive-audit-allowlist.json"),
    "built-in predictive audit allowlist",
  ),
);

function normalizeAllowlistPrefix(prefix) {
  if (typeof prefix !== "string") {
    return undefined;
  }
  const normalizedPrefix = prefix.trim().toLowerCase();
  return normalizedPrefix.startsWith("pkg:") ? normalizedPrefix : undefined;
}

function normalizeAllowlistPrefixes(prefixes) {
  return [
    ...new Set((prefixes || []).map(normalizeAllowlistPrefix).filter(Boolean)),
  ];
}

function parseAllowlistPrefixes(rawContent, sourceLabel) {
  const trimmedContent = rawContent?.trim();
  if (!trimmedContent) {
    return [];
  }
  if (trimmedContent.startsWith("[") || trimmedContent.startsWith("{")) {
    const parsedValue = JSON.parse(trimmedContent);
    if (Array.isArray(parsedValue)) {
      return normalizeAllowlistPrefixes(parsedValue);
    }
    if (Array.isArray(parsedValue?.prefixes)) {
      return normalizeAllowlistPrefixes(parsedValue.prefixes);
    }
    throw new Error(
      `${sourceLabel} must be a JSON array or an object with a 'prefixes' array.`,
    );
  }
  return normalizeAllowlistPrefixes(
    trimmedContent
      .split(/\r?\n/u)
      .map((line) => line.replace(/\s+#.*$/u, "").trim())
      .filter(Boolean),
  );
}

function loadAllowlistPrefixes(filePath, sourceLabel) {
  let rawContent;
  try {
    rawContent = readFileSync(filePath, "utf8");
  } catch (error) {
    const errorCodeSuffix =
      typeof error?.code === "string" ? ` (${error.code})` : "";
    throw new Error(
      `Failed to load ${sourceLabel} from ${filePath}${errorCodeSuffix}.`,
      {
        cause: error,
      },
    );
  }
  try {
    return parseAllowlistPrefixes(rawContent, sourceLabel);
  } catch (error) {
    throw new Error(
      `Invalid ${sourceLabel} in ${filePath}. Use a JSON array, a JSON object with a 'prefixes' array, or newline-delimited purl prefixes.`,
      {
        cause: error,
      },
    );
  }
}

function customAllowlistPrefixes(options) {
  return options?.allowlistFile
    ? loadAllowlistPrefixes(options.allowlistFile, "predictive audit allowlist")
    : normalizeAllowlistPrefixes(options?.allowlistPrefixes);
}

function getAllowlistPrefixes(options) {
  return normalizeAllowlistPrefixes([
    ...BUILTIN_PREDICTIVE_AUDIT_ALLOWLIST,
    ...customAllowlistPrefixes(options),
  ]);
}

/**
 * Find the first allowlisted purl prefix that matches a component purl using
 * a real purl boundary.
 *
 * This avoids over-filtering when one package name is only a lexical prefix of
 * another package name (for example `pkg:npm/npm` vs `pkg:npm/npm-run-all`).
 *
 * @param {string | undefined} componentPurl Candidate component purl
 * @param {string[] | undefined} allowlistPrefixes Normalized allowlist prefixes
 * @returns {string | undefined} matched allowlist prefix, if any
 */
function findMatchingAllowlistPrefix(componentPurl, allowlistPrefixes) {
  const normalizedPurl = componentPurl?.toLowerCase();
  if (!normalizedPurl || !allowlistPrefixes?.length) {
    return undefined;
  }
  return allowlistPrefixes.find((prefix) => {
    if (!normalizedPurl.startsWith(prefix)) {
      return false;
    }
    const boundaryCharacter = normalizedPurl[prefix.length];
    return (
      // Purl boundaries after a matched prefix can be the version separator,
      // namespace/package separator, qualifier separator, or subpath separator.
      boundaryCharacter === undefined ||
      ["/", "@", "?", "#"].includes(boundaryCharacter)
    );
  });
}

/**
 * Normalize predictive audit target selection options.
 *
 * @param {number | object | undefined} options selector options or legacy maxTargets value
 * @returns {{
 *   allowlistPrefixes: string[],
 *   maxTargets: number | undefined,
 *   prioritizeDirectRuntime: boolean,
 *   scope: string | undefined,
 *   trusted: "exclude" | "include" | "only",
 * }} normalized options
 */
function normalizeTargetSelectionOptions(options) {
  if (typeof options === "number") {
    return {
      allowlistPrefixes: BUILTIN_PREDICTIVE_AUDIT_ALLOWLIST,
      maxTargets: options,
      prioritizeDirectRuntime: true,
      scope: undefined,
      trusted: "exclude",
    };
  }
  return {
    allowlistPrefixes: getAllowlistPrefixes(options),
    maxTargets: options?.maxTargets,
    prioritizeDirectRuntime: options?.prioritizeDirectRuntime ?? true,
    scope: options?.scope === "required" ? "required" : undefined,
    trusted:
      options?.trusted === "only"
        ? "only"
        : options?.trusted === "include"
          ? "include"
          : "exclude",
  };
}

/**
 * Determine whether a CycloneDX component scope should be treated as required.
 *
 * Missing scope is treated as required to match the main BOM filtering flow.
 *
 * @param {string | undefined} scope component scope
 * @returns {boolean} true when the component is required for predictive audit selection
 */
export function isRequiredComponentScope(scope) {
  if (!scope || typeof scope !== "string") {
    return true;
  }
  return !NON_REQUIRED_SCOPES.has(scope.toLowerCase());
}

function normalizeComponentScope(scope) {
  if (!scope || typeof scope !== "string") {
    return undefined;
  }
  return scope.toLowerCase();
}

function getComponentPropertyValue(component, propertyName) {
  return component?.properties?.find(
    (property) => property.name === propertyName,
  )?.value;
}

function getComponentPropertyValues(component, propertyName) {
  return (component?.properties || [])
    .filter((property) => property?.name === propertyName)
    .map((property) => property?.value)
    .filter((propertyValue) => typeof propertyValue === "string")
    .map((propertyValue) => propertyValue.trim())
    .filter(Boolean);
}

function hasTruthyComponentProperty(component, propertyName) {
  return getComponentPropertyValue(component, propertyName) === "true";
}

function hasNonEmptyComponentProperty(component, propertyName) {
  const propertyValue = getComponentPropertyValue(component, propertyName);
  return typeof propertyValue === "string" && propertyValue.trim().length > 0;
}

function extractRootDependencyRefs(bomJson) {
  const directRefs = new Set();
  const rootRef =
    bomJson?.metadata?.component?.["bom-ref"] ||
    bomJson?.metadata?.component?.bomRef ||
    bomJson?.metadata?.component?.purl;
  if (!rootRef || !Array.isArray(bomJson?.dependencies)) {
    return directRefs;
  }
  const rootDependency = bomJson.dependencies.find(
    (dependency) => dependency?.ref === rootRef,
  );
  if (!Array.isArray(rootDependency?.dependsOn)) {
    return directRefs;
  }
  for (const dependencyRef of rootDependency.dependsOn) {
    if (dependencyRef) {
      directRefs.add(dependencyRef);
    }
  }
  return directRefs;
}

function isPlatformSpecificComponent(component, type) {
  if (type === "npm") {
    return ["cdx:npm:cpu", "cdx:npm:libc", "cdx:npm:os"].some((propertyName) =>
      hasNonEmptyComponentProperty(component, propertyName),
    );
  }
  if (type === "pypi") {
    return [
      "cdx:pip:markers",
      "cdx:pypi:requiresPython",
      "cdx:python:requires_python",
    ].some((propertyName) =>
      hasNonEmptyComponentProperty(component, propertyName),
    );
  }
  if (type === "cargo") {
    return ["cdx:cargo:target"].some((propertyName) =>
      hasNonEmptyComponentProperty(component, propertyName),
    );
  }
  return false;
}

function isDevelopmentOnlyComponent(component, type) {
  if (type === "npm") {
    return hasTruthyComponentProperty(component, "cdx:npm:package:development");
  }
  if (type === "cargo") {
    const dependencyKinds = getComponentPropertyValues(
      component,
      "cdx:cargo:dependencyKind",
    ).map((value) => value.toLowerCase());
    return dependencyKinds.length
      ? dependencyKinds.every((value) => value === "dev")
      : false;
  }
  return false;
}

function isBuildOnlyWorkspaceCargoComponent(component) {
  const dependencyKinds = getComponentPropertyValues(
    component,
    "cdx:cargo:dependencyKind",
  ).map((value) => value.toLowerCase());
  return (
    dependencyKinds.length > 0 &&
    dependencyKinds.every((value) => value === "build") &&
    hasTruthyComponentProperty(
      component,
      "cdx:cargo:workspaceDependencyResolved",
    )
  );
}

function isRuntimeFacingCargoComponent(component, directDependency) {
  const dependencyKinds = getComponentPropertyValues(
    component,
    "cdx:cargo:dependencyKind",
  ).map((value) => value.toLowerCase());
  if (dependencyKinds.includes("runtime")) {
    return true;
  }
  return Boolean(
    directDependency &&
      !isDevelopmentOnlyComponent(component, "cargo") &&
      !isBuildOnlyWorkspaceCargoComponent(component),
  );
}

function getComponentOccurrenceCount(component) {
  return Array.isArray(component?.evidence?.occurrences)
    ? component.evidence.occurrences.length
    : 0;
}

function triagePriorityScore(target) {
  // Triage should start with the most user-actionable packages:
  // direct runtime dependencies first, then other required deps, then
  // deprioritize dev-only and platform-constrained packages.
  let priority = 0;
  if (target?.directDependency) {
    priority += 16;
  }
  if (target?.explicitRequiredScope) {
    priority += 8;
  }
  if (target?.required) {
    priority += 4;
  }
  if (target?.type === "cargo" && target?.runtimeFacingCargo) {
    priority += 6;
  }
  priority += Math.min(target?.occurrenceCount || 0, 6);
  if (!target?.developmentOnly) {
    priority += 2;
  }
  if (!target?.platformSpecific) {
    priority += 1;
  }
  if (target?.type === "cargo" && target?.buildOnlyWorkspace) {
    priority -= 5;
  }
  return priority;
}

/** How many crates are looked up between two time-budget checks. crates.io
 * admits one request a second, so a chunk runs for about this many seconds. */
const CARGO_LOOKUP_CHUNK = 15;

/** How many npm or PyPI packages are looked up between two time-budget
 * checks. Those registries answer concurrently through the batch; without
 * the batch each request waits for the one before, so the chunk is small. */
const REGISTRY_LOOKUP_CHUNK = 200;
const SEQUENTIAL_LOOKUP_CHUNK = 10;

/** The npm and PyPI properties the direct audit's registry rules read:
 * package age, release recency, version presence, deprecation and yank. The
 * predictive audit selects on provenance and trusted publishing alone, so it
 * copies only those back. Cargo answers all arrive under `cdx:cargo:` and
 * were never narrowed. */
const DIRECT_AUDIT_REGISTRY_PROPERTY_NAMES = new Set([
  "cdx:npm:packageCreatedTime",
  "cdx:npm:lastModifiedTime",
  "cdx:npm:latestPublishTime",
  "cdx:npm:publishTime",
  "cdx:npm:versionCount",
  "cdx:npm:versionMissing",
  "cdx:npm:versionUnpublished",
  "cdx:npm:deprecation_notice",
  "cdx:npm:latest_deprecation_notice",
  "cdx:npm:latest_deprecated_version",
  "cdx:npm:nativeBuildTool",
  "cdx:npm:os",
  "cdx:npm:cpu",
  "cdx:npm:libc",
  "cdx:npm:gypfile",
  "cdx:npm:binaryHost",
  "cdx:npm:binaryDownload",
  "cdx:npm:platformOptionalDependencies",
  "cdx:pypi:packageCreatedTime",
  "cdx:pypi:publishTime",
  "cdx:pypi:latestPublishTime",
  "cdx:pypi:versionCount",
  "cdx:pypi:versionMissing",
  "cdx:pypi:yanked",
  "cdx:pypi:yanked_reason",
]);

/** The properties only a registry lookup writes, per purl type. A component
 * carrying none of them was not answered by its registry, so the rules that
 * read registry metadata could not assess it. The lists leave out the names
 * a lockfile parser, an installed tree or the local Cargo index also write
 * (a deprecation notice, a yank mark, a publish time): those are registry
 * data too, but their presence does not say the lookup reached the registry. */
const REGISTRY_ANSWER_PROPERTY_NAMES = {
  cargo: [
    "cdx:cargo:packageCreatedTime",
    "cdx:cargo:versionCount",
    "cdx:cargo:versionMissing",
    "cdx:cargo:latestPublishTime",
    "cdx:cargo:publisher",
    "cdx:cargo:trustedPublishing",
    "cdx:cargo:provenanceUrl",
  ],
  npm: [
    "cdx:npm:binaryDownload",
    "cdx:npm:platformOptionalDependencies",
    "cdx:npm:packageCreatedTime",
    "cdx:npm:lastModifiedTime",
    "cdx:npm:latestPublishTime",
    "cdx:npm:versionCount",
    "cdx:npm:versionMissing",
    "cdx:npm:latest_deprecation_notice",
    "cdx:npm:trustedPublishing",
    "cdx:npm:provenanceUrl",
  ],
  pypi: [
    "cdx:pypi:packageCreatedTime",
    "cdx:pypi:versionCount",
    "cdx:pypi:versionMissing",
    "cdx:pypi:latestPublishTime",
    "cdx:pypi:yanked_reason",
    "cdx:pypi:trustedPublishing",
    "cdx:pypi:provenanceUrl",
  ],
};

/** The property that marks a component whose name starts with a private
 * namespace, and the one that records whether the public registry holds
 * that name. */
const PRIVATE_NAMESPACE_PROPERTIES = {
  cargo: ["cdx:cargo:privateNamespace", "cdx:cargo:publicRegistry"],
  npm: ["cdx:npm:privateNamespace", "cdx:npm:publicRegistry"],
  pypi: ["cdx:pypi:privateNamespace", "cdx:pypi:publicRegistry"],
};

/** Where a private name is asked about. Packages resolve from mirrors and
 * private indexes, and the registry lookups follow them there. The
 * dependency-confusion question is whether the public registry holds the
 * name, so that registry is asked directly, whatever the environment points
 * the other lookups at. */
const PUBLIC_REGISTRY_URL = {
  cargo: (name) =>
    `https://crates.io/api/v1/crates/${encodeURIComponent(name)}`,
  npm: (name) => `https://registry.npmjs.org/${encodeURIComponent(name)}`,
  pypi: (name) => `https://pypi.org/pypi/${encodeURIComponent(name)}/json`,
};

/** The npm registry's abbreviated document: enough to know the name is
 * taken, a fraction of the bytes of the full packument. */
const NPM_INSTALL_DOCUMENT = "application/vnd.npm.install-v1+json";

function privateNamespaceCandidate(component) {
  for (const [type, [markProperty]] of Object.entries(
    PRIVATE_NAMESPACE_PROPERTIES,
  )) {
    if (
      hasNonEmptyComponentProperty(component, markProperty) &&
      SUPPORTED_PURL_TYPES.has(type)
    ) {
      // The name is read the way the marking read it: from the purl, with
      // the npm scope's `@`, or from the group and name when the purl does
      // not parse.
      const registryName = componentRegistryName(component);
      return {
        type,
        fullName:
          registryName?.type === type ? registryName.fullName : undefined,
      };
    }
  }
  return undefined;
}

function isNotFoundStatus(status) {
  return status === 404 || status === 410;
}

/**
 * Ask the public registries whether the names marked as private exist there.
 *
 * A private name the public registry holds is the dependency-confusion
 * setup: a resolver that finds no private copy falls back to whatever public
 * package claims the name. Each marked component of a BOM is asked about
 * once per name, and the answer is recorded on it as
 * `cdx:<type>:publicRegistry`: `true` when the public registry holds the
 * name, `false` when it answered that it does not, and no property when it
 * did not answer (a transport failure, another error status, or offline
 * mode, when nothing is asked at all). The rules that report the confusion
 * fire on `true` alone, so an unanswered name is never reported as taken and
 * never passes as free: the returned counts state how many were unanswered.
 *
 * @param {{ source: string, bomJson: object }[]} inputBoms loaded input BOMs whose
 *   components already carry the private-namespace mark
 * @param {{ deadline?: number, offline?: boolean }} [options] `offline`, or a
 *   `deadline` (epoch milliseconds) already passed, asks nothing
 * @returns {Promise<{ matched: number, onPublicRegistry: number, notOnPublicRegistry: number, unknown: number }>} the counts
 */
export async function checkPrivateNamesOnPublicRegistry(
  inputBoms,
  { deadline, offline = false } = {},
) {
  const counts = {
    matched: 0,
    onPublicRegistry: 0,
    notOnPublicRegistry: 0,
    unknown: 0,
  };
  /** @type {Map<string, {type: string, fullName?: string, components: object[]}>} */
  const names = new Map();
  for (const inputBom of inputBoms || []) {
    const components = Array.isArray(inputBom?.bomJson?.components)
      ? inputBom.bomJson.components
      : [];
    for (const component of components) {
      const candidate = privateNamespaceCandidate(component);
      if (!candidate) {
        continue;
      }
      counts.matched += 1;
      const key = JSON.stringify([candidate.type, candidate.fullName || ""]);
      if (!names.has(key)) {
        names.set(key, { ...candidate, components: [] });
      }
      names.get(key).components.push(component);
    }
  }
  if (
    !names.size ||
    offline ||
    (deadline !== undefined && Date.now() >= deadline)
  ) {
    counts.unknown = counts.matched;
    return counts;
  }
  const requests = [];
  const requestOf = new Map();
  for (const candidate of names.values()) {
    if (!candidate.fullName) {
      continue;
    }
    const slash = candidate.fullName.indexOf("/");
    const request = {
      url: PUBLIC_REGISTRY_URL[candidate.type](candidate.fullName),
      // A component marked internal in the input BOM keeps its mark.
      identifier: {
        type: candidate.type,
        namespace: slash > 0 ? candidate.fullName.slice(0, slash) : "",
        name: candidate.fullName.slice(slash + 1),
        properties: candidate.components.flatMap(
          (component) => component.properties || [],
        ),
      },
    };
    if (candidate.type === "npm") {
      request.accept = NPM_INSTALL_DOCUMENT;
    }
    requests.push(request);
    requestOf.set(candidate, request);
  }
  const prefetched = await prefetchJson(requests);
  for (const candidate of names.values()) {
    let answer;
    const request = requestOf.get(candidate);
    if (request) {
      const entry = prefetched.get(request.url);
      if (entry?.ok) {
        answer = "true";
      } else if (entry && isNotFoundStatus(entry.status)) {
        answer = "false";
      } else if (
        !entry &&
        !(deadline !== undefined && Date.now() >= deadline)
      ) {
        // No batch answer (the batch is off under cassette replay), so the
        // request is made directly, under the same per-host gate, one name
        // at a time; a spent time budget leaves the rest unanswered.
        try {
          await gatedGet(request.url, {
            identifier: request.identifier,
            responseType: "json",
          });
          answer = "true";
        } catch (err) {
          answer = isNotFoundStatus(
            err?.response?.statusCode ?? err?.statusCode,
          )
            ? "false"
            : undefined;
        }
      }
    }
    const property = PRIVATE_NAMESPACE_PROPERTIES[candidate.type][1];
    for (const component of candidate.components) {
      if (!answer) {
        counts.unknown += 1;
        continue;
      }
      // A second check replaces an earlier answer instead of adding to it.
      component.properties = (
        Array.isArray(component.properties) ? component.properties : []
      ).filter((existing) => existing?.name !== property);
      component.properties.push({ name: property, value: answer });
      counts[answer === "true" ? "onPublicRegistry" : "notOnPublicRegistry"] +=
        1;
    }
  }
  return counts;
}

function registryMetadataPropertyName(propertyName, forDirectAudit = false) {
  return (
    propertyName?.startsWith("cdx:cargo:") ||
    propertyName?.startsWith("cdx:npm:trustedPublishing") ||
    propertyName?.startsWith("cdx:npm:provenance") ||
    propertyName?.startsWith("cdx:pypi:trustedPublishing") ||
    propertyName?.startsWith("cdx:pypi:provenance") ||
    propertyName === "cdx:pypi:uploaderVerified" ||
    (forDirectAudit && DIRECT_AUDIT_REGISTRY_PROPERTY_NAMES.has(propertyName))
  );
}

/**
 * Count what a direct audit can ask the registries about a BOM, and how many
 * of those components a registry has answered.
 *
 * A component is eligible when its purl is one the lookups read (npm, PyPI,
 * Cargo) and names a version. It is answered when it carries a property only
 * a registry lookup writes; the rest were never looked up, are served from a
 * private index the public registry does not hold, or the lookup failed, and
 * the report says how many they are instead of letting the rules that read
 * registry metadata pass over them in silence.
 *
 * Two kinds of npm, PyPI or Cargo component are not eligible and are counted
 * apart, so that `withoutMetadata` of zero is never read as everything
 * assessed: `unparseable` purls, and purls that name no version
 * (`withoutVersion`). `skippedByTimeBudget` counts the eligible components a
 * spent time budget left without a lookup; they are among `withoutMetadata`.
 *
 * @param {object} bomJson CycloneDX BOM
 * @param {{ skippedByTimeBudget?: Set<object> }} [options] the components the
 *   enrichment did not reach
 * @returns {{ components: number, eligible: number, answered: number, withoutMetadata: number, unparseable: number, withoutVersion: number, skippedByTimeBudget: number }} the counts
 */
export function registryCoverage(bomJson, options = {}) {
  const components = Array.isArray(bomJson?.components)
    ? bomJson.components
    : [];
  let eligible = 0;
  let answered = 0;
  let unparseable = 0;
  let withoutVersion = 0;
  let skippedByTimeBudget = 0;
  for (const component of components) {
    const purl = component?.purl;
    if (typeof purl !== "string") {
      continue;
    }
    const purlType = purl.match(/^pkg:([^/]+)\//i)?.[1]?.toLowerCase();
    if (!SUPPORTED_PURL_TYPES.has(purlType)) {
      continue;
    }
    let purlObj;
    try {
      purlObj = Purl.parse(purl);
    } catch {
      unparseable += 1;
      continue;
    }
    if (!purlObj?.version) {
      withoutVersion += 1;
      continue;
    }
    eligible += 1;
    if (options.skippedByTimeBudget?.has(component)) {
      skippedByTimeBudget += 1;
    }
    const present = new Set(
      (Array.isArray(component?.properties) ? component.properties : []).map(
        (property) => property?.name,
      ),
    );
    if (
      (REGISTRY_ANSWER_PROPERTY_NAMES[purlObj.type] || []).some((name) =>
        present.has(name),
      )
    ) {
      answered += 1;
    }
  }
  return {
    components: components.length,
    eligible,
    answered,
    withoutMetadata: eligible - answered,
    unparseable,
    withoutVersion,
    skippedByTimeBudget,
  };
}

function appendUniqueProperties(targetProperties, extraProperties) {
  const existing = new Set(
    (targetProperties || []).map((property) =>
      [property.name, property.value].join("="),
    ),
  );
  for (const property of extraProperties || []) {
    if (!property?.name) {
      continue;
    }
    const key = [property.name, property.value].join("=");
    if (existing.has(key)) {
      continue;
    }
    targetProperties.push(property);
    existing.add(key);
  }
}

/**
 * Record a property's value under its name.
 *
 * @param {Map<unknown, Set<unknown>>} valuesByName Values seen per name
 * @param {{name?: unknown, value?: unknown}} property Property
 * @returns {boolean} true when the name and value pair was not seen before
 */
function addPropertyValue(valuesByName, property) {
  let values = valuesByName.get(property.name);
  if (!values) {
    values = new Set();
    valuesByName.set(property.name, values);
  }
  if (values.has(property.value)) {
    return false;
  }
  values.add(property.value);
  return true;
}

function auditRegistryMetadataKey(type, namespace, name, version) {
  return [type, namespace || "", name || "", version || ""].join("|");
}

function buildRegistryMetadataCandidate(componentPurl, component) {
  let purlObj;
  try {
    purlObj = Purl.parse(componentPurl);
  } catch {
    return undefined;
  }
  if (!SUPPORTED_PURL_TYPES.has(purlObj.type) || !purlObj.version) {
    return undefined;
  }
  const auditMetadataKey = auditRegistryMetadataKey(
    purlObj.type,
    purlObj.namespace,
    purlObj.name,
    purlObj.version,
  );
  return {
    _auditMetadataKey: auditMetadataKey,
    group: purlObj.namespace,
    name: purlObj.name,
    properties: Array.isArray(component?.properties)
      ? component.properties.map((property) => ({ ...property }))
      : [],
    // A lockfile checksum is the evidence a crate came from crates.io, which
    // the Cargo lookup needs before it holds a missing version against it.
    ...(purlObj.type === "cargo" &&
    Array.isArray(component?.hashes) &&
    component.hashes.length
      ? { hashes: component.hashes.map((hash) => ({ ...hash })) }
      : {}),
    type: purlObj.type,
    version: purlObj.version,
  };
}

function restoreFetchPackageMetadata(originalFetchPackageMetadata) {
  if (originalFetchPackageMetadata === undefined) {
    delete process.env.CDXGEN_FETCH_PKG_METADATA;
    return;
  }
  process.env.CDXGEN_FETCH_PKG_METADATA = originalFetchPackageMetadata;
}

/**
 * Enrich input BOM components with registry provenance/trusted-publishing
 * metadata so audit target filtering can exclude trusted packages even when the
 * input BOM was generated without --bom-audit.
 *
 * With `forDirectAudit`, the properties the direct audit's registry rules read
 * (package age, release recency, version presence, deprecation, yank, native
 * code) are copied back as well, and a component that already carries
 * trusted-publishing properties is looked up too.
 *
 * With a `deadline` (epoch milliseconds), the lookups run in chunks and stop
 * once it passes; the components left without a lookup are returned.
 *
 * Packages that `allowlistFile` lists are not looked up, since the predictive
 * audit makes no target of them.
 *
 * @param {{ source: string, bomJson: object }[]} inputBoms loaded input BOMs
 * @param {{ allowlistFile?: string, deadline?: number, forDirectAudit?: boolean }} [options]
 *   what to look up and copy back, and when to stop
 * @returns {Promise<{ lookedUp: number, skippedByTimeBudget: Set<object> }>}
 *   how many distinct package versions were looked up, and the components a
 *   spent time budget left without a lookup
 */
export async function enrichInputBomsWithRegistryMetadata(
  inputBoms,
  { allowlistFile, deadline, forDirectAudit = false } = {},
) {
  const allowlistPrefixes = customAllowlistPrefixes({ allowlistFile });
  const cargoCandidates = [];
  const npmCandidates = [];
  const pypiCandidates = [];
  const componentRefs = new Map();
  // The lookups read a candidate's own properties to decide which registry can
  // hold the package, so those travel with it. They describe one component and
  // are not the registry's answer; only what a lookup adds is shared below,
  // and never under a name the component already has.
  const inputProperties = new Map();
  for (const inputBom of inputBoms || []) {
    const components = Array.isArray(inputBom?.bomJson?.components)
      ? inputBom.bomJson.components
      : [];
    for (const component of components) {
      const componentPurl = component?.purl;
      if (
        !componentPurl ||
        // Trusted-publishing properties are all the predictive audit selects
        // on, so for it a component that carries them needs no lookup. The
        // direct audit's rules read more than that (platform constraints,
        // deprecations, package age), which an earlier lookup may not have
        // recorded, so there every eligible component is looked up and a
        // property the component already carries keeps its value.
        (!forDirectAudit &&
          hasTrustedPublishingProperties(component?.properties || [])) ||
        findMatchingAllowlistPrefix(componentPurl, allowlistPrefixes)
      ) {
        continue;
      }
      const candidate = buildRegistryMetadataCandidate(
        componentPurl,
        component,
      );
      if (!candidate) {
        continue;
      }
      if (!componentRefs.has(candidate._auditMetadataKey)) {
        componentRefs.set(candidate._auditMetadataKey, []);
        inputProperties.set(
          candidate._auditMetadataKey,
          new Set(candidate.properties),
        );
        if (candidate.type === "cargo") {
          cargoCandidates.push(candidate);
        } else if (candidate.type === "npm") {
          npmCandidates.push(candidate);
        } else if (candidate.type === "pypi") {
          pypiCandidates.push(candidate);
        }
      }
      componentRefs.get(candidate._auditMetadataKey).push(component);
    }
  }
  const outcome = { lookedUp: 0, skippedByTimeBudget: new Set() };
  if (
    !cargoCandidates.length &&
    !npmCandidates.length &&
    !pypiCandidates.length
  ) {
    return outcome;
  }
  const originalFetchPackageMetadata = readEnvironmentVariable(
    "CDXGEN_FETCH_PKG_METADATA",
  );
  process.env.CDXGEN_FETCH_PKG_METADATA = "true";
  // A time budget is checked between chunks: crates.io admits one request a
  // second, so a thousand crates would otherwise run for a quarter of an hour
  // past it. The candidates a spent budget leaves out are counted, never
  // passed over in silence.
  const registryChunk = prefetchEnabled()
    ? REGISTRY_LOOKUP_CHUNK
    : SEQUENTIAL_LOOKUP_CHUNK;
  const lookUpInChunks = async (candidates, chunkSize, lookUp) => {
    const answered = [];
    for (let start = 0; start < candidates.length; start += chunkSize) {
      if (deadline !== undefined && Date.now() >= deadline) {
        for (const candidate of candidates.slice(start)) {
          for (const component of componentRefs.get(
            candidate._auditMetadataKey,
          ) || []) {
            outcome.skippedByTimeBudget.add(component);
          }
        }
        break;
      }
      const chunk = candidates.slice(start, start + chunkSize);
      answered.push(...(await lookUp(chunk)));
      outcome.lookedUp += chunk.length;
    }
    return answered;
  };
  try {
    const enrichedCandidates = [
      // The audit scores publisher drift, ownership and release cadence, none
      // of which the local Cargo registry records: it knows when a version was
      // published but not by whom. This path pays the registry's rate limit
      // deliberately rather than audit against metadata that cannot answer the
      // questions the rules ask. The direct audit's rules read none of the
      // publisher signals, so it skips the owners listing, which is a second
      // request per crate under the same one-request-per-second limit.
      ...(await lookUpInChunks(cargoCandidates, CARGO_LOOKUP_CHUNK, (chunk) =>
        getCratesMetadata(chunk, {
          fetchOwners: !forDirectAudit,
          preferLocalCache: false,
        }),
      )),
      ...(await lookUpInChunks(npmCandidates, registryChunk, (chunk) =>
        getNpmMetadata(chunk),
      )),
      // The version document answers the yank; the package's age and newest
      // release are only in the project document, which the direct audit's
      // rules read and the predictive audit does not.
      ...(await lookUpInChunks(pypiCandidates, registryChunk, (chunk) =>
        getPyMetadata(chunk, false, {
          fetchReleaseHistory: forDirectAudit,
        }),
      )),
    ];
    for (const candidate of enrichedCandidates) {
      const matchedComponents =
        componentRefs.get(candidate._auditMetadataKey) || [];
      // A property the component already carries keeps its value: the BOM's
      // own answer is not replaced by a second entry under the same name.
      const ownNames = new Set(
        [...(inputProperties.get(candidate._auditMetadataKey) || [])].map(
          (property) => property?.name,
        ),
      );
      const registryProperties = (candidate.properties || []).filter(
        (property) =>
          !ownNames.has(property?.name) &&
          registryMetadataPropertyName(property?.name, forDirectAudit),
      );
      if (!registryProperties.length) {
        continue;
      }
      for (const component of matchedComponents) {
        component.properties = Array.isArray(component.properties)
          ? component.properties
          : [];
        appendUniqueProperties(component.properties, registryProperties);
      }
    }
  } finally {
    restoreFetchPackageMetadata(originalFetchPackageMetadata);
  }
  return outcome;
}

function mergeTargetScope(existingTarget, nextTarget) {
  const mergedRequired = Boolean(
    existingTarget.required || nextTarget.required,
  );
  const existingScope = normalizeComponentScope(existingTarget.scope);
  const nextScope = normalizeComponentScope(nextTarget.scope);
  if (mergedRequired) {
    return existingScope === "required" || nextScope === "required"
      ? "required"
      : existingScope || nextScope;
  }
  return existingScope === "optional" || nextScope === "optional"
    ? "optional"
    : existingScope || nextScope;
}

/**
 * Normalize package names for safe matching and grouping.
 *
 * @param {string | undefined} packageName package name
 * @returns {string} normalized package name
 */
export function normalizePackageName(packageName) {
  if (!packageName || typeof packageName !== "string") {
    return "";
  }
  return packageName.toLowerCase().replace(/[-_.]+/g, "-");
}

/**
 * Extract npm and PyPI package-url targets from a CycloneDX BOM.
 *
 * @param {object} bomJson CycloneDX BOM
 * @param {string} sourceName source BOM path or label
 * @param {number | object | undefined} [options] selector options
 * @returns {{ targets: object[], skipped: object[] }} extracted targets and skipped components
 */
export function extractPurlTargetsFromBom(bomJson, sourceName, options) {
  const selectorOptions = normalizeTargetSelectionOptions(options);
  const targets = [];
  const skipped = [];
  const components = Array.isArray(bomJson?.components)
    ? bomJson.components
    : [];
  const rootDependencyRefs = extractRootDependencyRefs(bomJson);
  for (const component of components) {
    const componentScope = normalizeComponentScope(component?.scope);
    if (
      selectorOptions.scope === "required" &&
      !isRequiredComponentScope(componentScope)
    ) {
      continue;
    }
    const componentPurl = component?.purl;
    if (!componentPurl) {
      continue;
    }
    let purlObj;
    try {
      purlObj = Purl.parse(componentPurl);
    } catch {
      skipped.push({
        reason: "invalid-purl",
        source: sourceName,
        purl: componentPurl,
        bomRef: component?.["bom-ref"],
        name: component?.name,
      });
      continue;
    }
    if (!SUPPORTED_PURL_TYPES.has(purlObj.type)) {
      skipped.push({
        reason: "unsupported-ecosystem",
        source: sourceName,
        purl: componentPurl,
        bomRef: component?.["bom-ref"],
        name: component?.name,
        type: purlObj.type,
      });
      continue;
    }
    // A target is looked up and cloned, so an internal package is left out
    // unless its registry is trusted. Its name is not repeated in the report.
    if (isUntrustedInternalPurl(purlObj, component)) {
      currentPackagePolicy().recordSuppressed(
        purlObj.type,
        "untrusted-registry",
      );
      skipped.push({
        reason: "internal-package",
        source: sourceName,
        type: purlObj.type,
      });
      continue;
    }
    const matchedAllowlistPrefix = findMatchingAllowlistPrefix(
      componentPurl,
      selectorOptions.allowlistPrefixes,
    );
    if (matchedAllowlistPrefix) {
      skipped.push({
        reason: "allowlisted-purl-prefix",
        matchedPrefix: matchedAllowlistPrefix,
        source: sourceName,
        purl: componentPurl,
        bomRef: component?.["bom-ref"],
        name: component?.name,
        type: purlObj.type,
      });
      continue;
    }
    targets.push({
      bomRef: component?.["bom-ref"],
      buildOnlyWorkspace:
        purlObj.type === "cargo"
          ? isBuildOnlyWorkspaceCargoComponent(component)
          : false,
      name: purlObj.name,
      namespace: purlObj.namespace,
      purl: componentPurl,
      properties: Array.isArray(component?.properties)
        ? component.properties.map((property) => ({ ...property }))
        : [],
      qualifiers: purlObj.qualifiers,
      directDependency:
        Boolean(component?.["bom-ref"]) &&
        rootDependencyRefs.has(component["bom-ref"]),
      explicitRequiredScope: componentScope === "required",
      developmentOnly: isDevelopmentOnlyComponent(component, purlObj.type),
      occurrenceCount: getComponentOccurrenceCount(component),
      platformSpecific: isPlatformSpecificComponent(component, purlObj.type),
      required: isRequiredComponentScope(componentScope),
      runtimeFacingCargo:
        purlObj.type === "cargo"
          ? isRuntimeFacingCargoComponent(
              component,
              Boolean(component?.["bom-ref"]) &&
                rootDependencyRefs.has(component["bom-ref"]),
            )
          : false,
      scope: componentScope,
      source: sourceName,
      trustedPublishing: hasTrustedPublishingProperties(component?.properties),
      type: purlObj.type,
      version: purlObj.version,
    });
  }
  return { skipped, targets };
}

/**
 * Merge targets across many BOMs by purl.
 *
 * @param {{ source: string, bomJson: object }[]} inputBoms input BOMs
 * @param {number | object | undefined} [options] selector options or a legacy maxTargets value
 * @returns {{
 *   skipped: object[],
 *   stats: {
 *     availableTargets: number,
 *     nonRequiredTargets: number,
 *     requiredTargets: number,
 *     trustedTargets: number,
 *     trustedTargetsExcluded: number,
 *     truncatedTargets: number,
 *   },
 *   targets: object[],
 * }} merged targets and skipped components
 */
export function collectAuditTargets(inputBoms, options) {
  const selectorOptions = normalizeTargetSelectionOptions(options);
  const allowlistedTargetPurls = new Set();
  const skipped = [];
  const targetMap = new Map();
  // Per purl, the values seen for each property name among the properties
  // merged so far, so that merging many occurrences of one purl stays linear
  // in the number of properties. Built on the first merge of a purl.
  const mergedPropertyValues = new Map();
  for (const inputBom of inputBoms) {
    const extracted = extractPurlTargetsFromBom(
      inputBom.bomJson,
      inputBom.source,
      selectorOptions,
    );
    for (const skippedEntry of extracted.skipped) {
      skipped.push(skippedEntry);
      if (
        skippedEntry?.reason === "allowlisted-purl-prefix" &&
        skippedEntry?.purl
      ) {
        allowlistedTargetPurls.add(skippedEntry.purl);
      }
    }
    for (const target of extracted.targets) {
      const existing = targetMap.get(target.purl);
      if (existing) {
        existing.directDependency = Boolean(
          existing.directDependency || target.directDependency,
        );
        existing.explicitRequiredScope = Boolean(
          existing.explicitRequiredScope || target.explicitRequiredScope,
        );
        // A package stays dev-only or platform-specific only when every observed
        // occurrence carries that constraint. Any runtime/general occurrence
        // should lift the deprioritization signal for triage ordering.
        existing.developmentOnly = Boolean(
          existing.developmentOnly && target.developmentOnly,
        );
        existing.occurrenceCount =
          (existing.occurrenceCount || 0) + (target.occurrenceCount || 0);
        existing.platformSpecific = Boolean(
          existing.platformSpecific && target.platformSpecific,
        );
        existing.buildOnlyWorkspace = Boolean(
          existing.buildOnlyWorkspace && target.buildOnlyWorkspace,
        );
        existing.required = Boolean(existing.required || target.required);
        existing.runtimeFacingCargo = Boolean(
          existing.runtimeFacingCargo || target.runtimeFacingCargo,
        );
        existing.scope = mergeTargetScope(existing, target);
        existing.trustedPublishing = Boolean(
          existing.trustedPublishing || target.trustedPublishing,
        );
        existing.sources.add(target.source);
        if (target.bomRef) {
          existing.bomRefs.add(target.bomRef);
        }
        let valuesByName = mergedPropertyValues.get(target.purl);
        if (!valuesByName) {
          valuesByName = new Map();
          for (const property of existing.properties) {
            addPropertyValue(valuesByName, property);
          }
          mergedPropertyValues.set(target.purl, valuesByName);
        }
        for (const property of target.properties || []) {
          if (addPropertyValue(valuesByName, property)) {
            existing.properties.push(property);
          }
        }
        continue;
      }
      targetMap.set(target.purl, {
        ...target,
        bomRefs: new Set(target.bomRef ? [target.bomRef] : []),
        sources: new Set([target.source]),
      });
    }
  }
  let targets = [...targetMap.values()].map((target) => ({
    ...target,
    bomRefs: [...target.bomRefs].sort(),
    normalizedName: normalizePackageName(target.name),
    sources: [...target.sources].sort(),
  }));
  targets.sort((left, right) => {
    if (selectorOptions.prioritizeDirectRuntime) {
      const scoreDelta = triagePriorityScore(right) - triagePriorityScore(left);
      if (scoreDelta !== 0) {
        return scoreDelta;
      }
    }
    return left.purl.localeCompare(right.purl);
  });
  const trustedTargets = targets.filter((target) => target.trustedPublishing);
  if (selectorOptions.trusted === "only") {
    targets = trustedTargets;
  } else if (selectorOptions.trusted === "exclude") {
    targets = targets.filter((target) => !target.trustedPublishing);
  }
  const requiredTargets = targets.filter((target) => target.required);
  const nonRequiredTargets = targets.filter((target) => !target.required);
  const directRuntimeTargets = targets.filter(
    (target) =>
      target.directDependency &&
      target.required &&
      !target.developmentOnly &&
      !target.platformSpecific,
  );
  const developmentOnlyTargets = targets.filter(
    (target) => target.developmentOnly,
  );
  const platformSpecificTargets = targets.filter(
    (target) => target.platformSpecific,
  );
  const buildOnlyWorkspaceTargets = targets.filter(
    (target) => target.type === "cargo" && target.buildOnlyWorkspace,
  );
  const cargoRuntimeFacingTargets = targets.filter(
    (target) => target.type === "cargo" && target.runtimeFacingCargo,
  );
  const availableTargets = targets.length;
  if (
    typeof selectorOptions.maxTargets === "number" &&
    selectorOptions.maxTargets > 0
  ) {
    targets = [...requiredTargets, ...nonRequiredTargets].slice(
      0,
      selectorOptions.maxTargets,
    );
  }
  return {
    skipped,
    stats: {
      availableTargets,
      allowlistedTargetsExcluded: allowlistedTargetPurls.size,
      directRuntimeTargets: directRuntimeTargets.length,
      buildOnlyWorkspaceTargets: buildOnlyWorkspaceTargets.length,
      cargoRuntimeFacingTargets: cargoRuntimeFacingTargets.length,
      developmentOnlyTargets: developmentOnlyTargets.length,
      nonRequiredTargets: nonRequiredTargets.length,
      platformSpecificTargets: platformSpecificTargets.length,
      requiredTargets: requiredTargets.length,
      trustedTargets: trustedTargets.length,
      trustedTargetsExcluded:
        selectorOptions.trusted === "exclude" ? trustedTargets.length : 0,
      truncatedTargets: Math.max(0, availableTargets - targets.length),
    },
    targets,
  };
}

export { SUPPORTED_PURL_TYPES };
