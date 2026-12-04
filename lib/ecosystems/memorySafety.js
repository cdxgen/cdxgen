import { dirname, resolve } from "node:path";

import { safeExistsSync, safeWriteSync } from "../core/fs.js";
import { appendUniqueProperty } from "../inventory/depsUtils.js";
import { occurrenceLocationKey } from "../inventory/occurrenceKey.js";

/**
 * The shared memory-safety finding contract of rusi, golem and kosi
 * (scripts/memsafe/README.md in cdxgen-plugins-bin). Each analyzer reports
 * its findings in one shape and cdxgen projects them onto the BOM: grouped
 * per component purl as CycloneDX properties, as occurrence evidence for the
 * finding and flow sites, and, on request, as a combined SARIF 2.1.0
 * document. Finding messages name APIs and functions and never carry
 * argument values or source text, so they could be published safely, but the
 * BOM still does not receive them: the properties keep the shape of the
 * findings (rule ids, CWEs, counts, confidence) and the messages stay in the
 * tools' own outputs and in the SARIF file.
 */

// The report section each analyzer fills. rusi's report spells its sections
// in snake_case, golem and kosi in camelCase.
export const MEMORY_SAFETY_FINDINGS_KEYS = {
  rusi: "memory_safety_findings",
  golem: "memorySafetyFindings",
  kosi: "memorySafetyFindings",
};

// The rule id prefixes each analyzer uses, as the finding schema pins them.
const TOOL_PREFIXES = {
  rusi: "RUSI",
  golem: "GOLEM",
  kosi: "KOSI",
};

const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };
const CONFIDENCE_ORDER = { high: 3, medium: 2, low: 1 };

/**
 * The SARIF level of a finding severity, as the shared contract maps it:
 * critical and high to `error`, medium to `warning`, low to `note`.
 *
 * @param {string} severity Finding severity
 * @returns {string} SARIF level
 */
export function memorySafetySarifLevel(severity) {
  if (severity === "critical" || severity === "high") {
    return "error";
  }
  if (severity === "medium") {
    return "warning";
  }
  return "note";
}

/**
 * The highest value of a rated field over a set of findings, in the order
 * the contract rates it.
 *
 * @param {Array<object>} findings Memory-safety findings
 * @param {"severity"|"confidence"} field Field to compare
 * @param {Object} order Rating order of the field's values
 * @returns {string|undefined} The highest value, or undefined without findings
 */
function maxRatedValue(findings, field, order) {
  let best;
  let bestRank = -1;
  for (const finding of findings) {
    const rank = order[finding?.[field]];
    if (typeof rank === "number" && rank > bestRank) {
      bestRank = rank;
      best = finding[field];
    }
  }
  return best;
}

/**
 * Whether a parsed value is a finding of the shared contract. The analyzers
 * validate their own output, so this is a shape check that keeps a stray
 * value in a report section from reaching the BOM, not a full validation.
 *
 * @param {*} value Candidate value from a report
 * @param {string} tool Analyzer whose finding is being read
 * @returns {boolean} True when the value has the finding shape
 */
export function isMemorySafetyFinding(value, tool) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const prefix = TOOL_PREFIXES[tool];
  return (
    typeof value.ruleId === "string" &&
    (!prefix || value.ruleId.startsWith(`${prefix}-MS-`)) &&
    Number.isInteger(value.cwe) &&
    typeof value.kind === "string" &&
    typeof value.severity === "string" &&
    typeof value.confidence === "string" &&
    typeof value.message === "string" &&
    typeof value.file === "string" &&
    Number.isInteger(value.line) &&
    Number.isInteger(value.column) &&
    typeof value.function === "string" &&
    Array.isArray(value.flow) &&
    typeof value.fingerprint === "string" &&
    (!value.purl || typeof value.purl === "string")
  );
}

/**
 * Reads the memory-safety findings of one analyzer from its report.
 *
 * A report from a tool that produced no findings, or from a release older
 * than the memory-safety mode, carries no section and maps to an empty list,
 * so a caller never has to check for the section first.
 *
 * @param {object} [report={}] Parsed analyzer report
 * @param {string} tool `rusi`, `golem` or `kosi`
 * @returns {Array<object>} Findings of the shared contract the report carries
 */
export function readMemorySafetyFindings(report, tool) {
  const findings = report?.[MEMORY_SAFETY_FINDINGS_KEYS[tool] || ""];
  if (!Array.isArray(findings)) {
    return [];
  }
  return findings.filter((finding) => isMemorySafetyFinding(finding, tool));
}

/**
 * Distinct findings of one tool, in a stable order.
 *
 * The same site can reach cdxgen twice (kosi reports the all pass and the
 * reachable pass, and a re-run of evinse reads its own BOM), so findings are
 * deduplicated on the fingerprint that survives unrelated edits, plus the
 * site for a fingerprint a caller repeated across passes.
 *
 * @param {Array<object>} findings Findings of one tool
 * @returns {Array<object>} Distinct findings, ordered by rule id, file, line and column
 */
export function distinctMemorySafetyFindings(findings = []) {
  const seen = new Set();
  const out = [];
  for (const finding of findings) {
    const key = [
      finding.fingerprint,
      finding.ruleId,
      finding.file,
      finding.line,
      finding.column,
    ].join("\0");
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    out.push(finding);
  }
  return out.sort(
    (left, right) =>
      compareStrings(left.ruleId, right.ruleId) ||
      compareStrings(left.file, right.file) ||
      (left.line || 0) - (right.line || 0) ||
      (left.column || 0) - (right.column || 0),
  );
}

function compareStrings(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function sortedCsv(values) {
  const unique = [...new Set(values.filter(Boolean))].sort(compareStrings);
  return unique.length ? unique.join(",") : undefined;
}

/**
 * Groups memory-safety findings of one analyzer onto BOM components.
 *
 * Per component the group adds the `cdx:<tool>:memorySafety:ruleIds`,
 * `:cwes`, `:findingCount` and `:maxConfidence` properties, and collects the
 * distinct sites of the findings and their flows as occurrence evidence
 * locations; the caller that owns the BOM turns those into
 * `evidence.occurrences` without code snippets. The run's total and per-rule
 * counts land in the metadata properties. A finding that names no purl is
 * evidence about the analyzed project's own code, so it attaches to the
 * project purl the caller passes; without one it is dropped, because no
 * component carries a purl it was not born with.
 *
 * Message text, flow notes and fingerprints never enter the properties: the
 * properties describe what fired and how sure the analyzer was, and the
 * messages stay in the tool's own report and in the SARIF document.
 *
 * @param {Array<object>} findings Findings of the shared contract
 * @param {string} tool `rusi`, `golem` or `kosi`
 * @param {object} [options={}] Maps to fill and the joins to resolve with
 * @param {function(string): (string|undefined)} [options.resolvePurl] Maps a
 *   finding purl to the purl of a component in this BOM
 * @param {string} [options.projectPurl] Purl of the analyzed project's
 *   component, which receives the findings of the project's own code
 * @param {Object<string, Array<object>>} [options.componentPropertiesMap={}]
 *   Component properties by purl, filled in place
 * @param {Object<string, Set<string>>} [options.purlLocationMap={}]
 *   Occurrence locations by purl, filled in place
 * @param {Array<object>} [options.metadataProperties=[]] Metadata
 *   properties, filled in place
 * @returns {{groupedPurls: string[]}} The component purls that received findings
 */
export function addMemorySafetyEvidence(
  findings,
  tool,
  {
    resolvePurl,
    projectPurl,
    componentPropertiesMap = {},
    purlLocationMap = {},
    metadataProperties = [],
  } = {},
) {
  const byPurl = new Map();
  for (const finding of findings) {
    const purl =
      (finding.purl && resolvePurl?.(finding.purl)) ||
      (!finding.purl && projectPurl) ||
      undefined;
    if (!purl) {
      continue;
    }
    let bucket = byPurl.get(purl);
    if (!bucket) {
      bucket = [];
      byPurl.set(purl, bucket);
    }
    bucket.push(finding);
  }
  for (const [purl, grouped] of byPurl.entries()) {
    const properties = (componentPropertiesMap[purl] ??= []);
    addProperty(
      properties,
      `cdx:${tool}:memorySafety:ruleIds`,
      sortedCsv(grouped.map((finding) => finding.ruleId)),
    );
    addProperty(
      properties,
      `cdx:${tool}:memorySafety:cwes`,
      sortedCsv(grouped.map((finding) => finding.cwe)),
    );
    appendUniqueProperty(
      properties,
      `cdx:${tool}:memorySafety:findingCount`,
      grouped.length,
    );
    addProperty(
      properties,
      `cdx:${tool}:memorySafety:maxConfidence`,
      maxRatedValue(grouped, "confidence", CONFIDENCE_ORDER),
    );
    // The finding site and every site of its flow are where a reviewer
    // looks; they become evidence.occurrences without code snippets.
    const locations = (purlLocationMap[purl] ??= new Set());
    for (const finding of grouped) {
      for (const site of [finding, ...(finding.flow || [])]) {
        const location = occurrenceLocationKey(site.file, site.line);
        if (location) {
          locations.add(location);
        }
      }
    }
  }
  const total = findings.length;
  if (total > 0) {
    appendUniqueProperty(
      metadataProperties,
      `cdx:${tool}:memorySafety:findingCount`,
      total,
    );
    const byRule = new Map();
    for (const finding of findings) {
      byRule.set(finding.ruleId, (byRule.get(finding.ruleId) || 0) + 1);
    }
    for (const ruleId of [...byRule.keys()].sort(compareStrings)) {
      appendUniqueProperty(
        metadataProperties,
        `cdx:${tool}:memorySafety:findings:${ruleId}`,
        byRule.get(ruleId),
      );
    }
  }
  return { groupedPurls: Array.from(byPurl.keys()) };
}

function addProperty(properties, name, value) {
  if (value !== undefined) {
    appendUniqueProperty(properties, name, value);
  }
}

// The SARIF driver identity is the analyzer's, as the golden document pins
// it: the tools live in cdxgen-plugins-bin.
const PLUGINS_INFORMATION_URI = "https://github.com/cdxgen/cdxgen-plugins-bin";

function cweHelpUri(cwe) {
  return `https://cwe.mitre.org/data/definitions/${cwe}.html`;
}

function directoryUri(dirPath) {
  // A directory URI ends in a slash. Every segment of the path is
  // percent-encoded the way a URI path segment is, with the drive-letter
  // colon of a Windows path kept, because `file:///C:/dir/` is the
  // conventional spelling and a colon is legal in a path segment.
  const normalized = String(dirPath || "")
    .replaceAll("\\", "/")
    .replace(/\/+$/, "");
  if (!normalized) {
    return undefined;
  }
  const encoded = normalized
    .split("/")
    .map((segment) =>
      segment ? encodeURIComponent(segment).replaceAll("%3A", ":") : "",
    )
    .join("/");
  return `${encoded.startsWith("/") ? "file://" : "file:///"}${encoded}/`;
}

function physicalLocation(site, uriBaseId) {
  return {
    artifactLocation: {
      uri: site.file,
      ...(uriBaseId ? { uriBaseId } : {}),
    },
    region: {
      startLine: site.line,
      startColumn: site.column,
    },
  };
}

function sarifResult(finding, ruleIndexByRuleId, uriBaseId) {
  return {
    ruleId: finding.ruleId,
    ruleIndex: ruleIndexByRuleId.get(finding.ruleId),
    level: memorySafetySarifLevel(finding.severity),
    message: { text: finding.message },
    locations: [
      {
        physicalLocation: physicalLocation(finding, uriBaseId),
      },
    ],
    partialFingerprints: {
      "memorySafetyFinding/v1": finding.fingerprint,
    },
    ...(Array.isArray(finding.flow) && finding.flow.length
      ? {
          codeFlows: [
            {
              threadFlows: [
                {
                  locations: finding.flow.map((step) => ({
                    location: {
                      physicalLocation: physicalLocation(step, uriBaseId),
                      message: { text: `${step.role}: ${step.note}` },
                    },
                  })),
                },
              ],
            },
          ],
        }
      : {}),
  };
}

/**
 * The SARIF run of one tool's findings, in the layout the shared contract's
 * golden document pins: fired rules only, in id order, each with its CWE,
 * kind and default level, and one result per finding with the fingerprint
 * and the flow.
 *
 * cdxgen holds no copy of the rule registry, so a rule entry derives its
 * metadata from the findings that fired: the lowest CWE they report, the
 * most severe level among them for the default configuration, and the
 * highest confidence. The analyzers' own SARIF output stays the authority
 * on the registry values; this document's job is to carry the findings of a
 * cdxgen run next to the BOM.
 *
 * @param {string} tool `rusi`, `golem` or `kosi`
 * @param {Array<object>} toolFindings The tool's findings
 * @param {string} [srcRoot] Directory the finding files are relative to,
 *   published as the `%SRCROOT%` URI base
 * @returns {object} SARIF run
 */
export function memorySafetySarifRun(tool, toolFindings, srcRoot) {
  const findings = distinctMemorySafetyFindings(toolFindings);
  const ruleIndexByRuleId = new Map();
  const rules = [];
  const findingsByRule = new Map();
  for (const finding of findings) {
    if (!findingsByRule.has(finding.ruleId)) {
      findingsByRule.set(finding.ruleId, []);
      ruleIndexByRuleId.set(finding.ruleId, rules.length);
      rules.push(finding.ruleId);
    }
    findingsByRule.get(finding.ruleId).push(finding);
  }
  const uriBaseId = srcRoot ? "%SRCROOT%" : undefined;
  return {
    tool: {
      driver: {
        name: tool,
        informationUri: PLUGINS_INFORMATION_URI,
        rules: rules.map((ruleId) => {
          const ruleFindings = findingsByRule.get(ruleId);
          const cwe = Math.min(...ruleFindings.map((finding) => finding.cwe));
          const kind = ruleFindings[0].kind;
          const severity = maxRatedValue(
            ruleFindings,
            "severity",
            SEVERITY_ORDER,
          );
          const confidence = maxRatedValue(
            ruleFindings,
            "confidence",
            CONFIDENCE_ORDER,
          );
          return {
            id: ruleId,
            name: kind,
            shortDescription: { text: `CWE-${cwe} ${kind}` },
            helpUri: cweHelpUri(cwe),
            defaultConfiguration: {
              level: memorySafetySarifLevel(severity),
            },
            properties: {
              tags: ["memory-safety", `CWE-${cwe}`, kind],
              confidence,
            },
          };
        }),
      },
    },
    ...(srcRoot
      ? {
          originalUriBaseIds: {
            "%SRCROOT%": { uri: directoryUri(srcRoot) },
          },
        }
      : {}),
    results: findings.map((finding) =>
      sarifResult(finding, ruleIndexByRuleId, uriBaseId),
    ),
  };
}

const SARIF_SCHEMA =
  "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

/**
 * Builds the combined SARIF 2.1.0 document of a cdxgen run's memory-safety
 * findings: one run per tool that produced findings, rusi, golem and kosi in
 * that order.
 *
 * @param {Object<string, object>} [findingsByTool={}] Findings by tool name
 * @param {Object<string, string>} [srcRoots={}] Directory each tool's finding
 *   files are relative to, by tool name
 * @returns {object} SARIF 2.1.0 document
 */
export function buildMemorySafetySarif(findingsByTool = {}, srcRoots = {}) {
  const runs = ["rusi", "golem", "kosi"]
    .filter((tool) => findingsByTool[tool]?.length)
    .map((tool) =>
      memorySafetySarifRun(tool, findingsByTool[tool], srcRoots[tool]),
    );
  return {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs,
  };
}

/**
 * Writes the combined SARIF document of a run's memory-safety findings to
 * the path the `--memory-safety-sarif` option names. An empty run writes a
 * document with no runs, so a consumer of the file can rely on it existing.
 *
 * @param {string} sarifFile Path to write the document to
 * @param {Object<string, object>} [findingsByTool={}] Findings by tool name
 * @param {Object<string, string>} [srcRoots={}] Directory each tool's finding
 *   files are relative to, by tool name
 * @returns {boolean} True when the document was written
 */
export function writeMemorySafetySarif(
  sarifFile,
  findingsByTool = {},
  srcRoots = {},
) {
  if (!sarifFile) {
    return false;
  }
  try {
    const parent = dirname(sarifFile);
    if (parent && !safeExistsSync(parent)) {
      return false;
    }
    safeWriteSync(
      sarifFile,
      JSON.stringify(buildMemorySafetySarif(findingsByTool, srcRoots), null, 2),
    );
    return safeExistsSync(sarifFile);
  } catch (err) {
    console.warn(
      `The memory-safety SARIF document could not be written to ${sarifFile} (${err.message}).`,
    );
    return false;
  }
}

/**
 * The absolute path a SARIF document is written to, resolved for the
 * caller's working directory.
 *
 * @param {string} sarifFile SARIF path from the CLI
 * @param {string} workingDir Directory the path is relative to
 * @returns {string|undefined} Absolute path, or undefined without a name
 */
export function resolveMemorySafetySarifFile(sarifFile, workingDir) {
  if (!sarifFile) {
    return undefined;
  }
  return resolve(workingDir || ".", sarifFile);
}
