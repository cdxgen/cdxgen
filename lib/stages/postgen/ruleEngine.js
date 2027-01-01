/**
 * JSONata-powered rule engine for audits
 * Loads YAML rules and evaluates them against CycloneDX BOMs
 */
import "../../core/directoryOrder.js";

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import { Purl } from "@cdxgen/cdx-purl";

import { DEBUG_MODE, readEnvironmentVariable } from "../../core/activity.js";
import { parseCertificateEndMillis } from "../../core/certificateTime.js";
import { DataFileError } from "../../core/dataFiles.js";
import { safeExistsSync } from "../../core/fs.js";
import { thoughtLog } from "../../core/logger.js";
import { sanitizeBomText } from "../../core/propertySanitizer.js";
import {
  boundUntrustedName,
  MAX_UNTRUSTED_NAME_CHARS,
} from "../../core/untrustedText.js";
import { parse as loadYaml } from "../../core/yaml.js";
import {
  isClassicalSignatureAlgorithmOid,
  isPostQuantumAlgorithmOid,
} from "../../inventory/cryptoIdentity.js";
import {
  createTransitionIndex,
  transitionValidityCutoff,
} from "../../inventory/pqcMigration.js";

export { parseCertificateEndMillis };

// Packages and locations a finding lists; a CA can be in hundreds of files.
const MAX_OWNERSHIP_ENTRIES = 5;

let jsonata;

try {
  ({ default: jsonata } = await import("jsonata"));
} catch {
  jsonata = () => {
    throw new Error(
      "BOM audit rule evaluation requires the optional `jsonata` dependency. Install optional dependencies or add `jsonata` to use `--bom-audit`.",
    );
  };
}

/**
 * Helper: Extract property value from CycloneDX properties array
 * Usage in JSONata: $prop(component, 'cdx:github:action:isShaPinned')
 * Returns string value or null if not found
 */
function extractProperty(obj, propName) {
  if (!obj?.properties || !Array.isArray(obj.properties)) {
    return null;
  }
  const prop = obj.properties.find((p) => p?.name === propName);
  return prop?.value ?? null;
}

function dedupeObjectsByIdentity(items) {
  const seen = new Set();
  const deduped = [];
  (items || []).forEach((item) => {
    if (!item) {
      return;
    }
    const key =
      item["bom-ref"] ||
      item.purl ||
      `${item.type || "unknown"}:${item.name || "unnamed"}:${item.version || ""}`;
    if (seen.has(key)) {
      return;
    }
    seen.add(key);
    deduped.push(item);
  });
  return deduped;
}

function getFormulationEntries(bomJson) {
  return Array.isArray(bomJson?.formulation) ? bomJson.formulation : [];
}

function getFormulationComponents(bomJson) {
  return getFormulationEntries(bomJson).flatMap(
    (entry) => entry?.components || [],
  );
}

function getAuditComponents(bomJson) {
  return dedupeObjectsByIdentity([
    ...(Array.isArray(bomJson?.components) ? bomJson.components : []),
    ...getFormulationComponents(bomJson),
  ]);
}

function getAuditWorkflows(bomJson) {
  return dedupeObjectsByIdentity(
    getFormulationEntries(bomJson).flatMap((entry) => entry?.workflows || []),
  );
}

function flattenServices(services, result = []) {
  if (!Array.isArray(services)) {
    return result;
  }
  for (const service of services) {
    if (!service) {
      continue;
    }
    result.push(service);
    if (Array.isArray(service.services) && service.services.length) {
      flattenServices(service.services, result);
    }
  }
  return result;
}

function getAuditServices(bomJson) {
  const formulationServices = getFormulationEntries(bomJson).flatMap(
    (entry) => entry?.services || [],
  );
  return dedupeObjectsByIdentity(
    flattenServices([...(bomJson?.services || []), ...formulationServices]),
  );
}

function normalizeAttackMetadata(rule) {
  const tactics = Array.isArray(rule?.attack?.tactics)
    ? rule.attack.tactics
    : [];
  const techniques = Array.isArray(rule?.attack?.techniques)
    ? rule.attack.techniques
    : [];
  return {
    tactics: tactics
      .filter((value) => typeof value === "string" && value.trim().length > 0)
      .map((value) => value.trim()),
    techniques: techniques
      .filter((value) => typeof value === "string" && value.trim().length > 0)
      .map((value) => value.trim()),
  };
}

function normalizeStandardsMetadata(rule) {
  if (!rule?.standards || typeof rule.standards !== "object") {
    return undefined;
  }
  const normalized = {};
  for (const [standardName, entries] of Object.entries(rule.standards)) {
    const values = Array.isArray(entries) ? entries : [entries];
    const filtered = values
      .filter((value) => typeof value === "string" && value.trim().length > 0)
      .map((value) => value.trim());
    if (filtered.length) {
      normalized[standardName] = filtered;
    }
  }
  return Object.keys(normalized).length ? normalized : undefined;
}

function normalizeDryRunSupport(rule) {
  const rawValue =
    typeof rule?.["dry-run-support"] === "string"
      ? rule["dry-run-support"]
      : typeof rule?.dryRunSupport === "string"
        ? rule.dryRunSupport
        : undefined;
  if (rawValue !== undefined && !["no", "partial", "full"].includes(rawValue)) {
    if (DEBUG_MODE) {
      console.warn(
        `Rule ${rule?.id || "unknown"} has invalid dry-run-support '${rawValue}'; defaulting to 'partial'`,
      );
    }
    return "partial";
  }
  return ["no", "partial", "full"].includes(rawValue) ? rawValue : "partial";
}

/**
 * Helper: Check if property exists and equals expected value
 * Usage: $hasProp(component, 'cdx:foo', 'bar')
 */
function hasProperty(obj, propName, expectedValue) {
  const value = extractProperty(obj, propName);
  if (expectedValue === undefined) {
    return value !== null;
  }
  // A repeatable property (cdx:crypto:sourceType on a certificate found by
  // several producers) matches when any of its values does.
  return extractPropertyValues(obj, propName).includes(String(expectedValue));
}

function extractPropertyValues(obj, propName) {
  if (!Array.isArray(obj?.properties)) {
    return [];
  }
  return obj.properties
    .filter((p) => p?.name === propName && p.value !== undefined)
    .map((p) => String(p.value));
}

// The purposes a CA store trusts a certificate for.
const CA_STORE_PURPOSES = [
  "serverAuth",
  "clientAuth",
  "codeSigning",
  "emailProtection",
];

/**
 * What the trust stores of the scanned system say about a certificate.
 * Distrust in one place wins over trust in any other, as it does on the
 * system: a blocklist, a file that marks the certificate as distrusted, or an
 * OpenSSL reject list that leaves no purpose of a CA store. A certificate that
 * a store only lists is `deselected`.
 *
 * @param {object} component Certificate component
 * @returns {string} `distrusted`, `trusted`, `deselected`, or `none` for a
 *   certificate that is in no trust store
 */
export function certificateTrust(component) {
  const names = (name) => extractPropertyValues(component, name);
  const sourceTypes = names("cdx:crypto:sourceType");
  const domains = names("cdx:crypto:trustDomain");
  const rejected = names("cdx:crypto:trustRejectedPurposes").flatMap((value) =>
    value.split(","),
  );
  if (
    domains.includes("ca-distrusted") ||
    sourceTypes.includes("ca-blocklist") ||
    (!names("cdx:crypto:trustAcceptedPurposes").some(Boolean) &&
      (rejected.includes("any") ||
        CA_STORE_PURPOSES.every((purpose) => rejected.includes(purpose))))
  ) {
    return "distrusted";
  }
  const deselected = sourceTypes.includes("ca-deselected");
  if (
    names("cdx:crypto:hostStore").length ||
    sourceTypes.includes("ca-store") ||
    (!deselected && domains.some((domain) => domain && domain !== "generic"))
  ) {
    return "trusted";
  }
  return deselected ? "deselected" : "none";
}

// Principals of an OpenSSH certificate that a finding names.
const MAX_LABEL_PRINCIPALS = 3;

/**
 * Whether a certificate component is an OpenSSH certificate and not an X.509
 * one. A `cdx:crypto:ssh:*` property or the stated format settles it. A
 * `cdx:crypto:sourceType` of `ssh` counts only when neither a format nor a
 * subject or issuer is stated, because an X.509 file found in an ssh
 * directory has that sourceType too. Everything else, including a component
 * of another tool that states no format, is taken as X.509.
 *
 * @param {object} component Certificate component
 * @returns {boolean} true for an OpenSSH certificate
 */
export function isOpenSshCertificate(component) {
  const properties = component?.cryptoProperties?.certificateProperties;
  if (
    Array.isArray(component?.properties) &&
    component.properties.some((property) =>
      String(property?.name).startsWith("cdx:crypto:ssh:"),
    )
  ) {
    return true;
  }
  const format = String(properties?.certificateFormat ?? "")
    .trim()
    .toLowerCase();
  if (format) {
    return format.startsWith("ssh") || format.includes("openssh");
  }
  return (
    !properties?.subjectName &&
    !properties?.issuerName &&
    hasProperty(component, "cdx:crypto:sourceType", "ssh")
  );
}

/**
 * The words that name a certificate at the start of a finding. An X.509
 * certificate is named by its subject, else by its subjectAlternativeName,
 * else by the component name. An OpenSSH certificate is named by its kind,
 * its key ID (its type when it has none), its principals and the file it was
 * found in. Every value except the X.509 subject goes through the limits of
 * boundUntrustedName, whichever tool wrote the BOM.
 *
 * @param {object} component Certificate component
 * @returns {string} text such as `Certificate for Subject 'CN=example.org'`
 */
export function certificateLabel(component) {
  const properties = component?.cryptoProperties?.certificateProperties;
  const name = String(component?.name ?? "").trim();
  if (isOpenSshCertificate(component)) {
    return openSshCertificateLabel(component, name);
  }
  if (String(properties?.subjectName ?? "").trim()) {
    return `Certificate for Subject '${properties.subjectName}'`;
  }
  const extensions = properties?.certificateExtensions;
  const san = (Array.isArray(extensions) ? extensions : []).find(
    (extension) =>
      extension?.commonExtensionName === "subjectAlternativeName" &&
      String(extension.commonExtensionValue ?? "").trim(),
  )?.commonExtensionValue;
  if (san) {
    return `Certificate for subjectAlternativeName ${quoteName(san)}`;
  }
  return name ? `Certificate ${quoteName(name)}` : "Certificate without a name";
}

// A quote inside the value is escaped, so that a name cannot end its own
// quotes and go on as if it were part of the sentence.
const quoteName = (value) =>
  `'${boundUntrustedName(String(value).trim()).replaceAll("'", "\\'")}'`;

// A principal that reads as a user, host or service name stands as it is; one
// with a space, a comma or anything else that separates words is quoted.
const PLAIN_PRINCIPAL_RE = /^[A-Za-z0-9._@:/*?+%$[\]\\-]+$/;

const counted = (count, noun) => `${count} ${noun}${count === 1 ? "" : "s"}`;

function openSshCertificateLabel(component, name) {
  const kind = extractProperty(component, "cdx:crypto:ssh:certificateType");
  const keyId = String(
    extractProperty(component, "cdx:crypto:ssh:keyId") ?? "",
  ).trim();
  const principals = extractPropertyValues(
    component,
    "cdx:crypto:ssh:principal",
  );
  const stated = parseSafeNumber(
    extractProperty(component, "cdx:crypto:ssh:principalCount"),
  );
  const shown = principals
    .slice(0, MAX_LABEL_PRINCIPALS)
    .map((principal) =>
      principal.length <= MAX_UNTRUSTED_NAME_CHARS &&
      PLAIN_PRINCIPAL_RE.test(principal)
        ? boundUntrustedName(principal)
        : quoteName(principal),
    );
  // A BOM may list fewer principals than the certificate has.
  const total = Math.max(
    principals.length,
    Number.isSafeInteger(stated) ? stated : 0,
  );
  const locations = (
    Array.isArray(component?.evidence?.occurrences)
      ? component.evidence.occurrences
      : []
  )
    .map((occurrence) => occurrence?.location)
    .filter(Boolean);
  const words = ["OpenSSH"];
  if (kind === "host" || kind === "user") {
    words.push(kind);
  }
  words.push("certificate");
  if (keyId || name) {
    words.push(quoteName(keyId || name));
  }
  if (shown.length) {
    words.push("for", shown.join(", "));
    if (total > shown.length) {
      words.push(`and ${counted(total - shown.length, "more principal")}`);
    }
  } else if (total) {
    words.push(`for ${counted(total, "principal")}`);
  } else if (stated === 0) {
    words.push("with no principals");
  }
  if (locations.length) {
    words.push("in", quoteName(locations[0]));
    if (locations.length > 1) {
      words.push(`and ${counted(locations.length - 1, "more location")}`);
    }
  }
  return words.join(" ");
}

/**
 * Helper: Safe JSONata evaluation with timeout protection
 */
async function safeEvaluate(
  expression,
  context,
  bindings = undefined,
  timeoutMs = 5000,
) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`JSONata evaluation timeout after ${timeoutMs}ms`));
    }, timeoutMs);

    expression
      .evaluate(context, bindings)
      .then((result) => {
        clearTimeout(timer);
        resolve(result);
      })
      .catch((err) => {
        clearTimeout(timer);
        reject(err);
      });
  });
}

function getImageRef(val) {
  if (typeof val === "string") {
    return val;
  }
  if (val && typeof val === "object") {
    // Try extract from purl first
    if (val.purl && typeof val.purl === "string") {
      try {
        const purlObj = Purl.parse(val.purl);
        if (purlObj.type === "oci") {
          let repo = purlObj.name;
          const repoUrl = purlObj.qualifiers?.repository_url;
          if (repoUrl) {
            repo = repoUrl.replace(/^https?:\/\//, "");
          }
          if (purlObj.version) {
            if (purlObj.version.startsWith("sha256:")) {
              return `${repo}@${purlObj.version}`;
            }
            return `${repo}:${purlObj.version}`;
          }
          const tag = purlObj.qualifiers?.tag;
          if (tag) {
            return `${repo}:${tag}`;
          }
          return repo;
        }
      } catch {
        // ignore purl parse errors
      }
    }
    // Fallback to name/version
    if (val.name) {
      if (val.name.includes(":") || val.name.includes("@")) {
        return val.name;
      }
      if (val.version) {
        return `${val.name}:${val.version}`;
      }
      return val.name;
    }
  }
  return null;
}

/**
 * Registry SBOM lookups (`$hasSbom`/`$hasSignedSbom`) perform network I/O from
 * inside JSONata, whose whole-expression evaluation is bounded by safeEvaluate's
 * 5000ms timeout. A slow or unreachable registry must not consume that budget
 * and abort the rule (which would drop findings, e.g. CTR-009 stops reporting a
 * missing SBOM). Bound each probe well under the JSONata budget. A probe that
 * does not answer in time, or fails, leaves the question open: the helpers
 * return no value for it, so a rule built on them raises no finding for that
 * image. Only a lookup that answered that the image has no SBOM counts as "no
 * SBOM found".
 */
const SBOM_PROBE_TIMEOUT_MS = Number(
  readEnvironmentVariable("CDXGEN_SBOM_PROBE_TIMEOUT_MS") || 2500,
);

/**
 * Resolve a probe promise, or fall back to a default if it rejects or does not
 * settle within the timeout. Never rejects.
 *
 * @param {Promise} promise probe promise
 * @param {*} fallback value to resolve with on timeout/error
 * @param {number} [ms] timeout in milliseconds
 * @returns {Promise} resolves with the probe result or the fallback
 */
function probeWithTimeout(promise, fallback, ms = SBOM_PROBE_TIMEOUT_MS) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(fallback), ms);
    if (typeof timer?.unref === "function") {
      timer.unref();
    }
    Promise.resolve(promise)
      .then((value) => {
        clearTimeout(timer);
        resolve(value);
      })
      .catch(() => {
        clearTimeout(timer);
        resolve(fallback);
      });
  });
}

/**
 * All registry lookups of one rule evaluation share this budget, which stays
 * below the 5000ms safeEvaluate timeout however many images the BOM names.
 * Lookups still waiting for a slot when it is spent fail closed.
 */
const SBOM_PROBE_BUDGET_MS = 3500;

/** Registry lookups of one rule evaluation that may run at the same time. */
const SBOM_PROBE_CONCURRENCY = 8;

/** Stands in for the answer of a lookup that timed out or failed. */
const UNANSWERED = Symbol("unanswered");

/**
 * Create the registry lookups of one rule evaluation. JSONata awaits the
 * helpers one container component after another, so the lookups are started
 * ahead of it (see {@link startSbomProbes}) and run SBOM_PROBE_CONCURRENCY at a
 * time. Each image is looked up once, however many helpers ask about it, and
 * every lookup is bounded by CDXGEN_SBOM_PROBE_TIMEOUT_MS and by what is left
 * of the shared budget. A lookup that timed out, failed, or never got a slot
 * resolves `{ answered: false }`; one the registry answered resolves
 * `{ answered: true, bom }`, with `bom` undefined when the image has no SBOM.
 *
 * @param {Function} [getBomWithOras] Registry lookup, `(image) => Promise`
 * @returns {{probe: (image: string) => Promise<{answered: boolean, bom?: object}>}} Lookups
 */
function createSbomProbes(getBomWithOras) {
  const deadline = Date.now() + SBOM_PROBE_BUDGET_MS;
  const results = new Map();
  const queue = [];
  let active = 0;
  let budgetWarned = false;
  const unanswered = (image, resolve, reason) => {
    thoughtLog(
      `The SBOM lookup for ${sanitizeBomText(image)} ${reason}, so no finding is raised for it.`,
    );
    resolve({ answered: false });
  };
  const pump = () => {
    while (active < SBOM_PROBE_CONCURRENCY && queue.length) {
      const { image, resolve } = queue.shift();
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) {
        if (!budgetWarned) {
          budgetWarned = true;
          console.warn(
            `Registry SBOM lookups exceeded ${SBOM_PROBE_BUDGET_MS}ms; the remaining container images are left unchecked for an attached SBOM.`,
          );
        }
        unanswered(image, resolve, "got no slot within the shared budget");
        continue;
      }
      active++;
      probeWithTimeout(
        Promise.resolve().then(() =>
          getBomWithOras(image, undefined, { reportErrors: true }),
        ),
        UNANSWERED,
        Math.min(SBOM_PROBE_TIMEOUT_MS, remainingMs),
      ).then((bom) => {
        active--;
        if (bom === UNANSWERED) {
          unanswered(image, resolve, "did not answer in time or failed");
        } else {
          resolve({ answered: true, bom });
        }
        pump();
      });
    }
  };
  return {
    probe(image) {
      if (!results.has(image)) {
        results.set(
          image,
          new Promise((resolve) => {
            queue.push({ image, resolve });
            pump();
          }),
        );
      }
      return results.get(image);
    },
  };
}

/**
 * Start the registry lookups a rule is going to ask for: one per container
 * component, when its condition calls `$hasSbom` or `$hasSignedSbom`.
 *
 * @param {object} rule Audit rule
 * @param {object} bomJson BOM under audit
 * @param {{probe: Function}} probes Lookups of this evaluation
 */
function startSbomProbes(rule, bomJson, probes) {
  if (
    typeof rule?.condition !== "string" ||
    !/\$has(?:Signed)?Sbom\b/.test(rule.condition)
  ) {
    return;
  }
  for (const component of getAuditComponents(bomJson)) {
    if (component?.type !== "container") {
      continue;
    }
    const image = getImageRef(component);
    if (image) {
      probes.probe(image);
    }
  }
}

/**
 * Turn the approved agent marketplace sources into a clean list: an array or
 * a comma-separated string, trimmed, lowercased and without empty entries.
 * When the caller passes nothing, CDXGEN_ALLOWED_AGENT_MARKETPLACES is read,
 * so library, server and cdx-audit callers get the same allowlist as the
 * command line.
 *
 * @param {string[]|string|undefined} value Allowlist as the caller gave it
 * @returns {string[]} Normalised allowlist, empty when none is in force
 */
export function normalizeAllowedAgentMarketplaces(value) {
  const given =
    value === undefined || value === null || value === ""
      ? readEnvironmentVariable("CDXGEN_ALLOWED_AGENT_MARKETPLACES")
      : value;
  const entries = Array.isArray(given)
    ? given
    : typeof given === "string"
      ? given.split(",")
      : [];
  return [
    ...new Set(
      entries
        .map((entry) => String(entry).trim().toLowerCase())
        .filter(Boolean),
    ),
  ];
}

/**
 * Register custom JSONata functions for CycloneDX property access
 */
function registerCdxHelpers(expression, helpers = {}) {
  const probes =
    helpers.sbomProbes ??
    (helpers.getBomWithOras
      ? createSbomProbes(helpers.getBomWithOras)
      : undefined);
  // Without an image reference or a lookup there is nothing to ask, which
  // reads as an answer of "no SBOM". A lookup that did not answer returns no
  // value, so `$not()` of it and any `and` with it hold for no component.
  const probeSbom = async (val) => {
    const image = getImageRef(val);
    return image && probes ? await probes.probe(image) : { answered: true };
  };
  expression.registerFunction("hasSbom", async (val) => {
    const probe = await probeSbom(val);
    return probe.answered ? probe.bom !== undefined : undefined;
  });

  expression.registerFunction("hasSignedSbom", async (val) => {
    const probe = await probeSbom(val);
    if (!probe.answered) return undefined;
    const bom = probe.bom;
    if (!bom) return false;
    if (bom.signature) return true;
    if (
      Array.isArray(bom.components) &&
      bom.components.some((c) => c.signature)
    )
      return true;
    if (Array.isArray(bom.services) && bom.services.some((s) => s.signature))
      return true;
    if (
      Array.isArray(bom.annotations) &&
      bom.annotations.some((a) => a.signature)
    )
      return true;
    return false;
  });

  expression.registerFunction("prop", (obj, propName) =>
    extractProperty(obj, propName),
  );
  // The marketplaces the organisation approves, as reduced sources
  // (github:owner/repo, npm:name). An empty list means no allowlist is in
  // force, and the rule that uses it stays silent.
  const allowedAgentMarketplaces = normalizeAllowedAgentMarketplaces(
    helpers.allowedAgentMarketplaces,
  );
  expression.registerFunction(
    "allowedAgentMarketplaces",
    () => allowedAgentMarketplaces,
  );
  // True when a marketplace source value (one reduced source, or several
  // separated by commas) names a source outside the allowlist. The match
  // ignores case on both sides.
  expression.registerFunction("agentMarketplaceUnapproved", (value) =>
    String(value ?? "")
      .split(",")
      .map((source) => source.trim().toLowerCase())
      .filter(Boolean)
      .some((source) => !allowedAgentMarketplaces.includes(source)),
  );
  // Where the agent artifact came from: the scanned file for components the
  // parsers found, the recorded occurrence for components a harness reader
  // built.
  expression.registerFunction(
    "artifactLocation",
    (obj) =>
      extractProperty(obj, "internal:SrcFile") ||
      obj?.evidence?.occurrences?.[0]?.location ||
      "",
  );
  // The refs an agent plugin's contents hang from (skills, hooks, MCP
  // servers). A helper rather than a nested filter, because a filter binds
  // its own context and cannot see the component a rule is matching.
  expression.registerFunction(
    "agentChildren",
    (bomJson, bomRef) =>
      (bomJson?.dependencies || []).find((edge) => edge?.ref === bomRef)
        ?.dependsOn || [],
  );
  expression.registerFunction("certificateTrust", (obj) =>
    certificateTrust(obj),
  );
  expression.registerFunction("propValues", (obj, propName) =>
    extractPropertyValues(obj, propName),
  );
  expression.registerFunction("nullSafeProp", (obj, propName) => {
    const value = extractProperty(obj, propName);
    return value === null ? "" : value;
  });
  expression.registerFunction("hasProp", (obj, propName, expectedValue) =>
    hasProperty(obj, propName, expectedValue),
  );
  expression.registerFunction("p", (obj, propName) =>
    extractProperty(obj, propName),
  );
  expression.registerFunction("hasP", (obj, propName, expectedValue) =>
    hasProperty(obj, propName, expectedValue),
  );
  expression.registerFunction("startsWith", (str, prefix) => {
    if (typeof str !== "string" || typeof prefix !== "string") {
      return false;
    }
    return str.startsWith(prefix);
  });
  expression.registerFunction("endsWith", (str, suffix) => {
    if (typeof str !== "string" || typeof suffix !== "string") {
      return false;
    }
    return str.endsWith(suffix);
  });
  expression.registerFunction("arrayContains", (arr, value) => {
    if (!Array.isArray(arr)) return false;
    return arr.includes(value);
  });
  expression.registerFunction("propBool", (obj, propName) => {
    const val = extractProperty(obj, propName);
    if (val === null || val === undefined) {
      return null;
    }
    if (typeof val === "boolean") {
      return val;
    }
    if (typeof val === "string") {
      const normalized = val.trim().toLowerCase();
      if (normalized === "true") {
        return true;
      }
      if (normalized === "false") {
        return false;
      }
    }
    return null;
  });
  expression.registerFunction("propList", (obj, propName) => {
    const val = extractProperty(obj, propName);
    if (!val || typeof val !== "string") return [];
    return val
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  });
  expression.registerFunction("listContains", (val, target) => {
    if (Array.isArray(val)) {
      return val.some((item) => String(item).trim() === String(target).trim());
    }
    if (typeof val === "string") {
      return val
        .split(",")
        .some((item) => item.trim() === String(target).trim());
    }
    return false;
  });
  expression.registerFunction("safeStr", (val) => {
    return val === null || val === undefined ? "" : String(val).trim();
  });
  // End of validity in epoch milliseconds. A date-only value (2026-01-31)
  // is valid through the end of that day in UTC; a full RFC 3339 timestamp
  // is taken as is; anything else, or an impossible date, gives no value so
  // the rule skips the component.
  expression.registerFunction("certEndMillis", (val) =>
    parseCertificateEndMillis(val),
  );
  // Whether an algorithm OID names a quantum-resistant scheme. The answer
  // comes from the shared post-quantum algorithm table
  // (data/crypto-pq-algorithms.json) through isPostQuantumAlgorithmOid, so
  // CBC-005, CBC-006, PQC-006 and PQC-007 classify exactly the rows that
  // table lists: the FIPS 203/204/205 sets and their pre-hash forms, the
  // RFC 10073 composites, and the stateful hash-based signatures HSS/LMS,
  // XMSS and XMSS^MT of SP 800-208. An OID outside the table,
  // including the dotted OID of a scheme the table does not know, is not
  // quantum-resistant for these rules. Outside the table is not
  // automatically classical either, which is the separate question
  // classicalSignatureOid answers.
  expression.registerFunction("quantumResistantOid", (oid) =>
    isPostQuantumAlgorithmOid(oid),
  );
  // Whether an algorithm OID names a classical signature scheme the shared
  // tables know (RSA, RSASSA-PSS, ECDSA, DSA, SM2 and EdDSA), through
  // isClassicalSignatureAlgorithmOid. An OID outside the post-quantum table
  // and this one, or an OID that states no signature at all (id-alg-unsigned,
  // id-alg-mtcProof), is neither post-quantum nor classical, so CBC-006
  // demands a classical signature and CBC-007 reports what the tables cannot
  // name.
  expression.registerFunction("classicalSignatureOid", (oid) =>
    isClassicalSignatureAlgorithmOid(oid),
  );
  // The RFC 3339 moment from which a certificate or key that is still valid
  // outlives the next change of its NIST status, from
  // transitionValidityCutoff: earlier when its key or its issuer's key is on
  // a curve under 384 bits. Gives no value for anything but a cryptographic
  // asset.
  expression.registerFunction("transitionCutoff", (component) =>
    transitionValidityCutoff(
      component,
      helpers.transitionIndex?.() ?? createTransitionIndex(),
    ),
  );
  expression.registerFunction("isOpenSshCertificate", (component) =>
    isOpenSshCertificate(component),
  );
  expression.registerFunction("certificateLabel", (component) =>
    certificateLabel(component),
  );
  // A registry timestamp in epoch milliseconds. Unlike $toMillis, a value
  // that is not a date gives no value instead of an error, so one odd
  // timestamp skips its component rather than stopping the rule for the
  // whole BOM.
  expression.registerFunction("timeMillis", (val) => parseTimeMillis(val));
  expression.registerFunction("parseSizeBytes", (val) => {
    if (val === null || val === undefined || val === "") {
      return null;
    }
    if (typeof val === "number") {
      return Number.isFinite(val) ? val : null;
    }
    const normalizedValue = String(val).trim();
    if (!normalizedValue) {
      return null;
    }
    const matchedValue = normalizedValue.match(
      /^(\d+(?:\.\d+)?)\s*([kmgtpe]?i?b)?$/iu,
    );
    if (!matchedValue) {
      return null;
    }
    const numericValue = Number.parseFloat(matchedValue[1]);
    if (!Number.isFinite(numericValue)) {
      return null;
    }
    const unit = (matchedValue[2] || "").toLowerCase();
    const unitMap = {
      b: 1,
      kb: 1000,
      kib: 1024,
      mb: 1000 ** 2,
      mib: 1024 ** 2,
      gb: 1000 ** 3,
      gib: 1024 ** 3,
      tb: 1000 ** 4,
      tib: 1024 ** 4,
      pb: 1000 ** 5,
      pib: 1024 ** 5,
      eb: 1000 ** 6,
      eib: 1024 ** 6,
    };
    const multiplier = unitMap[unit || "b"];
    if (!multiplier) {
      return null;
    }
    return numericValue * multiplier;
  });
  // Numeric conversion that gives no value for an empty or non-numeric
  // input instead of throwing, so one component without the property
  // skips its rule rather than stopping the rule for the whole BOM.
  expression.registerFunction("safeNumber", (val) => parseSafeNumber(val));
  expression.registerFunction("firstNonEmpty", (...values) => {
    for (const value of values) {
      if (value === null || value === undefined) {
        continue;
      }
      if (Array.isArray(value)) {
        const candidate = value
          .map((entry) =>
            entry === null || entry === undefined ? "" : String(entry).trim(),
          )
          .filter(Boolean)
          .join(", ");
        if (candidate) {
          return candidate;
        }
        continue;
      }
      const candidate = String(value).trim();
      if (candidate) {
        return candidate;
      }
    }
    return "";
  });
  expression.registerFunction("isDarwinSystemPath", (value) => {
    if (typeof value !== "string") {
      return false;
    }
    const normalized = value.trim();
    return (
      normalized.startsWith("/bin/") ||
      normalized.startsWith("/sbin/") ||
      normalized.startsWith("/System/") ||
      normalized.startsWith("/usr/bin/") ||
      normalized.startsWith("/usr/libexec/") ||
      normalized.startsWith("/usr/sbin/") ||
      normalized.startsWith("/Library/Apple/System/") ||
      normalized.startsWith("/System/Volumes/Preboot/Cryptexes/")
    );
  });
  expression.registerFunction("isWindowsUserControlledPath", (value) => {
    if (typeof value !== "string") {
      return false;
    }
    const normalized = value.trim().replaceAll("/", "\\").toLowerCase();
    return (
      normalized.includes("\\users\\") ||
      normalized.includes("\\programdata\\") ||
      normalized.includes("\\appdata\\") ||
      normalized.includes("\\downloads\\") ||
      normalized.includes("\\desktop\\") ||
      normalized.includes("\\temp\\")
    );
  });
  expression.registerFunction("auditComponents", (bomJson) =>
    getAuditComponents(bomJson),
  );
  expression.registerFunction("auditWorkflows", (bomJson) =>
    getAuditWorkflows(bomJson),
  );
  expression.registerFunction("auditServices", (bomJson) =>
    getAuditServices(bomJson),
  );
  expression.registerFunction("formulationComponents", (bomJson) =>
    getFormulationComponents(bomJson),
  );
  // Formulation-derived rules need to know whether the formulation section
  // describes the run being reflected (whose probes the ledger already
  // counted) or a foreign BOM's record. The caller that read the evidence
  // passes its origin verdict through the options; without one, rules gated
  // on a specific origin stay silent.
  expression.registerFunction(
    "formulationOrigin",
    () => helpers?.formulationEvidence?.origin || "unknown",
  );
  // The toolchain mismatch a foreign BOM's formulation proves: the recorded
  // version of this runtime's own family differs from the runtime in use, so
  // the record describes another machine. Computed by the caller, which owns
  // the runtime facts.
  expression.registerFunction(
    "formulationRuntimeMismatch",
    () => helpers?.formulationEvidence?.runtimeMismatch,
  );
  return expression;
}

/**
 * Convert a property value to a number, or give no value when it is not
 * numeric. JSONata `$number` throws on an empty string, which an absent
 * property read through `$nullSafeProp` produces, and one such component
 * would stop its rule from firing on every other component.
 *
 * @param {*} value Property value
 * @returns {number | undefined} The number, or undefined when the value
 *   is empty or not numeric
 */
export function parseSafeNumber(value) {
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : undefined;
  }
  if (typeof value !== "string") {
    return undefined;
  }
  const text = value.trim();
  if (!/^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/u.test(text)) {
    return undefined;
  }
  const parsed = Number(text);
  return Number.isFinite(parsed) ? parsed : undefined;
}

/**
 * Epoch milliseconds of an ISO 8601 date or date-time, or undefined when the
 * value is not one. A date and time without a zone is read as UTC.
 *
 * @param {unknown} value timestamp
 * @returns {number | undefined} epoch milliseconds
 */
export function parseTimeMillis(value) {
  if (typeof value !== "string" || !value.trim()) {
    return undefined;
  }
  let text = value.trim();
  if (!/^\d{4}-\d{2}-\d{2}/.test(text)) {
    return undefined;
  }
  if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(text)) {
    text = `${text.replace(" ", "T")}Z`;
  }
  const millis = Date.parse(text);
  return Number.isNaN(millis) ? undefined : millis;
}

/**
 * Load and validate rules from a directory of YAML files
 *
 * @param {string} rulesDir - Path to directory containing .yaml rule files
 * @param {Object} [options]
 * @param {boolean} [options.builtin] The directory is the one cdxgen ships, so
 *   its absence is an error
 * @returns {Promise<Array>} Array of parsed rule objects
 */
export async function loadRules(rulesDir, { builtin = false } = {}) {
  const rules = [];
  // The rules that ship with cdxgen have to be there, or an audit would pass
  // for want of rules. A directory the user named is only reported.
  const unusable = (reason, message, err) => {
    if (builtin) {
      throw new DataFileError(rulesDir, reason, err);
    }
    if (DEBUG_MODE) {
      console.warn(message);
    }
    return rules;
  };
  if (!safeExistsSync(rulesDir)) {
    return unusable("was not found", `Rules directory not found: ${rulesDir}`);
  }
  try {
    if (!statSync(rulesDir)?.isDirectory()) {
      return unusable(
        "is not a directory",
        `Rules path is not a directory: ${rulesDir}`,
      );
    }
  } catch (err) {
    return unusable(
      `could not be read: ${err.message}`,
      `Cannot stat rules directory ${rulesDir}: ${err.message}`,
      err,
    );
  }
  let ruleFiles = [];
  try {
    ruleFiles = readdirSync(rulesDir);
  } catch (err) {
    return unusable(
      `could not be read: ${err.message}`,
      `Cannot read rules directory ${rulesDir}: ${err.message}`,
      err,
    );
  }
  if (builtin && !ruleFiles.some((file) => /\.ya?ml$/u.test(file))) {
    throw new DataFileError(rulesDir, "holds no rule files");
  }
  for (const file of ruleFiles) {
    if (!file.endsWith(".yaml") && !file.endsWith(".yml")) {
      continue;
    }
    const filePath = join(rulesDir, file);
    try {
      if (!statSync(filePath).isFile()) {
        continue;
      }
    } catch (_err) {
      continue;
    }
    try {
      const content = loadYaml(readFileSync(filePath, "utf-8"));
      const fileRules = Array.isArray(content) ? content : [content];
      for (const rule of fileRules) {
        if (!rule.id || typeof rule.id !== "string") {
          console.warn(`Rule in ${file} missing required field: id (string)`);
          continue;
        }
        if (!rule.condition || typeof rule.condition !== "string") {
          console.warn(
            `Rule ${rule.id} missing required field: condition (string)`,
          );
          continue;
        }
        if (!rule.message || typeof rule.message !== "string") {
          console.warn(
            `Rule ${rule.id} missing required field: message (string)`,
          );
          continue;
        }
        if (
          rule.variables !== undefined &&
          (!rule.variables ||
            typeof rule.variables !== "object" ||
            Array.isArray(rule.variables) ||
            Object.values(rule.variables).some((v) => typeof v !== "string"))
        ) {
          console.warn(
            `Rule ${rule.id} has invalid field: variables (map of name to string)`,
          );
          continue;
        }
        rule.severity = rule.severity || "medium";
        rule.category = rule.category || "unknown";
        rule.dryRunSupport = normalizeDryRunSupport(rule);
        const attack = normalizeAttackMetadata(rule);
        if (attack.tactics.length || attack.techniques.length) {
          rule.attack = attack;
        }
        if (!["critical", "high", "medium", "low"].includes(rule.severity)) {
          console.warn(
            `Rule ${rule.id} has invalid severity '${rule.severity}'; defaulting to 'medium'`,
          );
          rule.severity = "medium";
        }
        rules.push(rule);
      }
    } catch (err) {
      console.warn(`Failed to load rule file ${filePath}:`, err.message);
    }
  }
  if (DEBUG_MODE) {
    console.log(`Loaded ${rules.length} audit rules from ${rulesDir}`);
  }
  return rules;
}

// Stands in for a value the matched item does not have.
const MISSING_VALUE_TEXT = "unknown";

/**
 * Interpolate template strings with JSONata expressions
 * Supports {{ expression }} syntax for dynamic message/evidence generation.
 * An expression that gives no value, or fails on this item, prints `unknown`.
 * The text stays as written when the expression does not compile, so that the
 * author of the rule sees the mistake, and when it has no value and follows a
 * `$`, which is how advice quotes a GitHub Actions `${{ }}` expression.
 */
async function interpolateTemplate(
  template,
  context,
  options = {},
  bindings = undefined,
) {
  if (!template || typeof template !== "string") {
    return template;
  }
  // A single repetition that cannot run past the next {{, so an unclosed {{ is
  // scanned once instead of once per way of splitting the whitespace around
  // the expression. The expression is trimmed below.
  const templateRegex = /\{\{((?:(?!\{\{)[^}])+)}}/g;
  // The template is rebuilt from its own slices in one pass, so a value taken
  // from the BOM is never scanned for {{ }} again and never read as a
  // String.replace pattern such as `$&`.
  let result = "";
  let cursor = 0;
  for (const match of template.matchAll(templateRegex)) {
    const [fullMatch, expr] = match;
    let replacement = fullMatch;
    try {
      const expression = jsonata(expr.trim());
      if (template[match.index - 1] !== "$") {
        replacement = MISSING_VALUE_TEXT;
      }
      registerCdxHelpers(expression, options);
      const value = await safeEvaluate(expression, context, bindings);
      if (value !== undefined && value !== null) {
        replacement = String(value);
      }
    } catch (err) {
      if (DEBUG_MODE) {
        console.warn(
          `Template interpolation failed for '{{${expr}}}':`,
          err.message,
        );
      }
    }
    result += template.slice(cursor, match.index) + replacement;
    cursor = match.index + fullMatch.length;
  }
  result += template.slice(cursor);
  return result;
}

/**
 * Evaluate the optional `variables` of a rule, once, against the full BOM.
 * The results are bound as JSONata variables in every other expression of the
 * rule, so a BOM-wide lookup is not repeated for each component or finding.
 */
async function evaluateRuleVariables(rule, bomJson, options) {
  const bindings = {};
  for (const [name, expr] of Object.entries(rule.variables || {})) {
    const expression = jsonata(expr);
    registerCdxHelpers(expression, options);
    bindings[name] = await safeEvaluate(expression, bomJson, bindings);
  }
  return bindings;
}

/**
 * Which OS packages installed the files a cryptographic asset was found in,
 * read from the `installedBy` part of each occurrence's context. A finding on
 * such a file is settled by a package update, not by the administrator.
 *
 * @param {Object} component Component a rule matched
 * @returns {{evidence: Object, advice: string}|undefined} What to add to the
 *   finding, or undefined when no package owns any of the files
 */
function packageOwnership(component) {
  const occurrences = component?.evidence?.occurrences;
  if (
    component?.type !== "cryptographic-asset" ||
    !Array.isArray(occurrences)
  ) {
    return undefined;
  }
  const owners = new Set();
  const unowned = [];
  for (const occurrence of occurrences) {
    const owner = String(occurrence?.additionalContext ?? "")
      .split(";")
      .map((part) => part.trim())
      .find((part) => part.startsWith("installedBy="))
      ?.slice("installedBy=".length);
    if (owner) {
      owners.add(boundUntrustedName(owner));
    } else if (occurrence?.location) {
      unowned.push(occurrence.location);
    }
  }
  if (!owners.size) {
    return undefined;
  }
  const evidence = {
    installedBy: [...owners].sort().slice(0, MAX_OWNERSHIP_ENTRIES),
    installedByCount: owners.size,
    locationsWithoutPackage: unowned.slice(0, MAX_OWNERSHIP_ENTRIES),
    locationsWithoutPackageCount: unowned.length,
  };
  const packages = `the OS ${owners.size === 1 ? "package" : "packages"} in installedBy`;
  const advice = unowned.length
    ? `Some of the files belong to ${packages} and change with a package update; review the files in locationsWithoutPackage separately.`
    : `Every file it was found in belongs to ${packages}, so look for a package update first.`;
  return { evidence, advice };
}

/**
 * Evaluate a single rule against the BOM using JSONata
 * @param {Object} rule - Parsed rule object
 * @param {Object} bomJson - Full CycloneDX BOM object
 * @param {Object} [baseOptions] - Helpers for the rules, such as `getBomWithOras`
 * @returns {Promise<Array>} Array of matched findings
 */
export async function evaluateRule(rule, bomJson, baseOptions = {}) {
  const findings = [];
  // The registry lookups and the index of the BOM's keys and issuers are
  // shared by the condition, message, location and evidence of this rule. The
  // index is built when an expression first asks for it.
  let transitionIndex;
  const options = {
    ...baseOptions,
    transitionIndex: () => {
      transitionIndex ??= createTransitionIndex(bomJson);
      return transitionIndex;
    },
    sbomProbes: baseOptions.getBomWithOras
      ? createSbomProbes(baseOptions.getBomWithOras)
      : undefined,
  };
  try {
    if (options.sbomProbes) {
      startSbomProbes(rule, bomJson, options.sbomProbes);
    }
    const bindings = await evaluateRuleVariables(rule, bomJson, options);
    const conditionExpr = jsonata(rule.condition);
    registerCdxHelpers(conditionExpr, options);
    const conditionResult = await safeEvaluate(
      conditionExpr,
      bomJson,
      bindings,
    );
    const matches = Array.isArray(conditionResult)
      ? conditionResult.filter((m) => m !== null && m !== undefined)
      : conditionResult
        ? [conditionResult]
        : [];
    if (matches.length === 0) {
      return findings;
    }
    // The same for every match, so built once and not once per finding.
    const auditServices = getAuditServices(bomJson);
    const bomContext = {
      bom: bomJson,
      components: getAuditComponents(bomJson),
      workflows: getAuditWorkflows(bomJson),
      auditServices,
      formulationComponents: getFormulationComponents(bomJson),
      services: auditServices,
      metadata: bomJson.metadata || {},
    };
    for (const item of matches) {
      const attack = normalizeAttackMetadata(rule);
      const standards = normalizeStandardsMetadata(rule);
      const context = { ...item, ...bomContext };
      const message = await interpolateTemplate(
        rule.message,
        context,
        options,
        bindings,
      );
      let location = null;
      if (rule.location) {
        try {
          const locationExpr = jsonata(rule.location);
          registerCdxHelpers(locationExpr, options);
          location = await safeEvaluate(locationExpr, context, bindings);
        } catch (err) {
          if (DEBUG_MODE) {
            console.warn(
              `Failed to extract location for rule ${rule.id}:`,
              err.message,
            );
          }
        }
      }
      let evidence = null;
      if (rule.evidence) {
        try {
          const evidenceExpr = jsonata(rule.evidence);
          registerCdxHelpers(evidenceExpr, options);
          evidence = await safeEvaluate(evidenceExpr, context, bindings);
        } catch (err) {
          if (DEBUG_MODE) {
            console.warn(
              `Failed to extract evidence for rule ${rule.id}:`,
              err.message,
            );
          }
        }
      }
      const mitigation = await interpolateTemplate(
        rule.mitigation,
        context,
        options,
        bindings,
      );
      const ownership = packageOwnership(item);
      findings.push({
        attack,
        attackTactics: attack.tactics,
        attackTechniques: attack.techniques,
        standards,
        ruleId: rule.id,
        name: rule.name || rule.id,
        description: rule.description,
        severity: rule.severity,
        category: rule.category,
        message,
        mitigation: ownership
          ? [mitigation, ownership.advice].filter(Boolean).join(" ")
          : mitigation,
        location,
        evidence: ownership ? { ...evidence, ...ownership.evidence } : evidence,
        _match: item,
      });
    }
  } catch (err) {
    console.warn(
      `Failed to evaluate rule ${rule?.id || "unknown"}:`,
      err.message,
    );
    if (DEBUG_MODE && err.stack) {
      console.debug(err.stack);
    }
  }
  return findings;
}

/**
 * Order findings by severity, then by rule id.
 *
 * @param {Object[]} findings Findings to sort in place
 * @returns {Object[]} The sorted findings
 */
export function sortFindings(findings) {
  const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
  return findings.sort((a, b) => {
    const sevDiff = severityOrder[a.severity] - severityOrder[b.severity];
    return sevDiff !== 0 ? sevDiff : a.ruleId.localeCompare(b.ruleId);
  });
}

/**
 * Evaluate all rules against a BOM
 */
export async function evaluateRules(rules, bomJson, options = {}) {
  const allFindings = [];
  for (const rule of rules) {
    const findings = await evaluateRule(rule, bomJson, options);
    allFindings.push(...findings);
  }
  return sortFindings(allFindings);
}
