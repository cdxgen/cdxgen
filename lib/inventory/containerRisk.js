import { basename } from "node:path";

import { readDataJson } from "../core/dataFiles.js";
import { getGtfoBinsMetadata } from "./gtfobins.js";

let loadedIndex;

// Read on first use, so that importing this module cannot fail.
function containerRiskIndex() {
  loadedIndex ??= readDataJson("container-knowledge-index.json", [
    "entries",
    "sources",
  ]);
  return loadedIndex;
}

function normalizeCandidate(candidate) {
  if (!candidate || typeof candidate !== "string") {
    return undefined;
  }
  const trimmed = basename(candidate.trim()).toLowerCase();
  if (!trimmed) {
    return undefined;
  }
  return trimmed;
}

function uniqueSortedStrings(values) {
  return Array.from(
    new Set(
      values.filter(
        (value) => typeof value === "string" && value.trim().length,
      ),
    ),
  ).sort();
}

function resolveContainerEntry(name, linkedName, gtfoMetadata) {
  const directCandidate = normalizeCandidate(name);
  if (directCandidate && containerRiskIndex().entries?.[directCandidate]) {
    return {
      canonicalName: directCandidate,
      entry: containerRiskIndex().entries[directCandidate],
      matchSource: "basename",
    };
  }
  const linkedCandidate = normalizeCandidate(linkedName);
  if (linkedCandidate && containerRiskIndex().entries?.[linkedCandidate]) {
    return {
      canonicalName: linkedCandidate,
      entry: containerRiskIndex().entries[linkedCandidate],
      matchSource: "symlink",
    };
  }
  const gtfoCandidate = normalizeCandidate(gtfoMetadata?.canonicalName);
  if (gtfoCandidate && containerRiskIndex().entries?.[gtfoCandidate]) {
    return {
      canonicalName: gtfoCandidate,
      entry: containerRiskIndex().entries[gtfoCandidate],
      matchSource: "gtfobins",
    };
  }
  return undefined;
}

function resolveKnowledgeSourceRefs(sourceKeys) {
  const refs = [];
  for (const sourceKey of sourceKeys || []) {
    const ref = containerRiskIndex().sources?.[sourceKey];
    if (ref) {
      refs.push(ref);
    }
  }
  return uniqueSortedStrings(refs);
}

/**
 * Resolve container-risk metadata for a binary, considering a linked alias name
 * and GTFOBins-derived techniques.
 *
 * @param {string} name Binary name to look up
 * @param {string} [linkedName] Optional symlinked/linked binary name used as a fallback match
 * @returns {Object|undefined} Merged risk metadata (attack tactics/techniques, risk tags,
 * offense tools, seccomp details) or undefined when no entry matches
 */
export function getContainerRiskMetadata(name, linkedName) {
  const gtfoMetadata = getGtfoBinsMetadata(name, linkedName);
  const resolvedEntry = resolveContainerEntry(name, linkedName, gtfoMetadata);
  if (!resolvedEntry) {
    return undefined;
  }
  const attackTactics = uniqueSortedStrings(
    resolvedEntry.entry.attackTactics || [],
  );
  const attackTechniques = uniqueSortedStrings([
    ...(resolvedEntry.entry.attackTechniques || []),
    ...(gtfoMetadata?.mitreTechniques || []),
  ]);
  const knowledgeSources = uniqueSortedStrings(
    resolvedEntry.entry.sourceKeys || [],
  );
  const knowledgeSourceRefs = resolveKnowledgeSourceRefs(knowledgeSources);
  const offenseTools = uniqueSortedStrings(
    resolvedEntry.entry.offenseTools || [],
  );
  const riskTags = uniqueSortedStrings([
    ...(resolvedEntry.entry.riskTags || []),
    ...(gtfoMetadata?.riskTags || []),
  ]);
  const seccompBlockedSyscalls = uniqueSortedStrings(
    resolvedEntry.entry.seccompBlockedSyscalls || [],
  );
  return {
    attackTactics,
    attackTechniques,
    canonicalName: resolvedEntry.canonicalName,
    knowledgeSourceRefs,
    knowledgeSources,
    matchSource: resolvedEntry.matchSource,
    offenseTools,
    riskTags,
    seccompBlockedSyscalls,
    seccompProfile: resolvedEntry.entry.seccompProfile || "",
  };
}

/**
 * Build `cdx:container:*` custom properties for a binary matched against the
 * container-risk index.
 *
 * @param {string} name Binary name to look up
 * @param {string} [linkedName] Optional symlinked/linked binary name used as a fallback match
 * @returns {Object[]} CycloneDX custom properties; empty when the binary is not matched
 */
export function createContainerRiskProperties(name, linkedName) {
  const metadata = getContainerRiskMetadata(name, linkedName);
  if (!metadata) {
    return [];
  }
  const properties = [
    { name: "cdx:container:matched", value: "true" },
    { name: "cdx:container:name", value: metadata.canonicalName },
    { name: "cdx:container:matchSource", value: metadata.matchSource },
  ];
  if (metadata.attackTactics.length) {
    properties.push({
      name: "cdx:container:attackTactics",
      value: metadata.attackTactics.join(","),
    });
  }
  if (metadata.attackTechniques.length) {
    properties.push({
      name: "cdx:container:attackTechniques",
      value: metadata.attackTechniques.join(","),
    });
  }
  if (metadata.knowledgeSources.length) {
    properties.push({
      name: "cdx:container:knowledgeSources",
      value: metadata.knowledgeSources.join(","),
    });
  }
  if (metadata.knowledgeSourceRefs.length) {
    properties.push({
      name: "cdx:container:knowledgeSourceRefs",
      value: metadata.knowledgeSourceRefs.join(","),
    });
  }
  if (metadata.offenseTools.length) {
    properties.push({
      name: "cdx:container:offenseTools",
      value: metadata.offenseTools.join(","),
    });
  }
  if (metadata.riskTags.length) {
    properties.push({
      name: "cdx:container:riskTags",
      value: metadata.riskTags.join(","),
    });
  }
  if (metadata.seccompBlockedSyscalls.length) {
    properties.push({
      name: "cdx:container:seccompBlockedSyscalls",
      value: metadata.seccompBlockedSyscalls.join(","),
    });
  }
  if (metadata.seccompProfile) {
    properties.push({
      name: "cdx:container:seccompProfile",
      value: metadata.seccompProfile,
    });
  }
  return properties;
}
