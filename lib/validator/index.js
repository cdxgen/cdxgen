/**
 * cdx-validate orchestrator.
 *
 * Combines cdxgen's existing structural validation
 * ({@link ./bomValidator.js}) with the compliance rule packs in
 * {@link ./complianceEngine.js} and (optionally) signature verification from
 * {@link ../helpers/bomSigner.js}.
 *
 * This module exposes a single high-level function, `validateBomAdvanced`,
 * and helpers to classify the result. It does *not* perform any I/O: the CLI
 * wrapper (`bin/validate.js`) is responsible for reading the input BOM.
 */

import {
  loadSharedSecret,
  signatureReportReasons,
  verifyBomSignatures,
} from "../helpers/bomSigner.js";
import { loadBomForAnalysis } from "../inventory/cyclonedx20.js";
import {
  findDuplicateBomRefs,
  findUnresolvedCryptoRefs,
  validateBom,
  validateMetadata,
  validateProps,
  validatePurls,
  validateRefs,
} from "./bomValidator.js";
import { buildBenchmarkReports, evaluateAll } from "./complianceEngine.js";

/**
 * Map of severity names to numeric ordering used for severity threshold
 * comparisons.
 *
 * @type {Object<string, number>}
 */
const SEVERITY_ORDER = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/**
 * Compute the summary block of the report.
 *
 * @param {Array<object>} findings
 * @returns {object}
 */
function summarize(findings) {
  let pass = 0;
  let failed = 0;
  let manual = 0;
  let errors = 0;
  let warnings = 0;
  for (const f of findings) {
    if (f.status === "pass") pass += 1;
    else if (f.status === "fail") failed += 1;
    else if (f.status === "manual") manual += 1;
    if (
      f.status === "fail" &&
      (f.severity === "high" || f.severity === "critical")
    ) {
      errors += 1;
    } else if (f.status === "fail") {
      warnings += 1;
    }
  }
  return {
    total: findings.length,
    pass,
    fail: failed,
    manual,
    errors,
    warnings,
    schemaValid: true,
    deepValid: true,
  };
}

/**
 * Filter findings by minimum severity and optional status inclusion rules.
 *
 * @param {Array<object>} findings
 * @param {object} opts
 * @param {string} [opts.minSeverity]    "info"..."critical".
 * @param {boolean} [opts.includeManual]  When false, drop manual findings from
 *                                        the final array (they are still in
 *                                        the benchmark scorecards).
 * @param {boolean} [opts.includePass]    When false, drop pass findings.
 * @returns {Array<object>}
 */
function filterFindings(findings, opts) {
  const min = SEVERITY_ORDER[(opts.minSeverity || "info").toLowerCase()] ?? 0;
  return findings.filter((f) => {
    if (!opts.includeManual && f.status === "manual") return false;
    if (!opts.includePass && f.status === "pass") return false;
    return (SEVERITY_ORDER[f.severity] ?? 0) >= min;
  });
}

/**
 * Validate a BOM.
 *
 * Validation is done in JavaScript. `cdxrs validate` is deliberately not used:
 * it rejects BOMs the JS validator accepts and reports its findings on stdout
 * rather than through the bridge, which turns a disagreement between the two
 * implementations into an unexplained non-zero exit.
 *
 * **No failure mode may abort SBOM generation.**
 *
 * @param {object} bomJson Parsed CycloneDX BOM.
 * @returns {Promise<{ valid: boolean, source: "js", findings: null }>}
 */
export async function validateGeneratedBom(bomJson) {
  const valid = (await validateBom(bomJson)) !== false;
  return { valid, source: "js", findings: null };
}

/**
 * Run schema + deep validation checks from the existing validator helpers and
 * capture their boolean results without letting them blow up the process.
 *
 * The schema check reads the document as given. The deep checks read the
 * 1.x-shaped model, which for a CycloneDX 2.0 document is what
 * loadBomForAnalysis reads from it.
 *
 * An exception is not a verdict on the BOM, so it is recorded in
 * `validationErrors` instead of silently counting as a plain failure.
 *
 * @param {object} bomJson Document as given
 * @param {object} internalBom The 1.x-shaped model of the document
 * @param {object} opts
 * @returns {Promise<{ schemaValid: boolean, deepValid: boolean, deepWarnings: string[], validationErrors: Array<{ stage: string, message: string> }, cryptoRefErrors: Array<{ path: string, ref: string }>, duplicateBomRefs: Array<{ ref: string, count: number, paths: string[] }> }>}
 */
async function runSchemaAndDeep(bomJson, internalBom, opts) {
  let schemaValid = true;
  let deepValid = true;
  const validationErrors = [];
  const cryptoRefErrors = [];
  const duplicateBomRefs = [];
  // What the deep checks accept with a warning (validatePurls).
  const deepWarnings = [];
  if (opts.schema !== false) {
    try {
      schemaValid = (await validateBom(bomJson, { deep: false })) !== false;
    } catch (err) {
      schemaValid = false;
      validationErrors.push({
        stage: "schema",
        message: err?.message || String(err),
      });
      if (opts.onError) opts.onError("schema", err);
    }
  }
  if (opts.deep !== false) {
    try {
      deepValid =
        validateMetadata(internalBom) !== false &&
        validatePurls(internalBom, { warnings: deepWarnings }) !== false &&
        validateRefs(internalBom) !== false &&
        validateProps(internalBom) !== false;
      // A crypto reference that names no component is a broken CBOM. It is
      // checked on its own so each reference is reported with its path.
      cryptoRefErrors.push(...findUnresolvedCryptoRefs(internalBom));
      if (cryptoRefErrors.length) {
        deepValid = false;
      }
      // A duplicated bom-ref merges two entities into one node of the
      // dependency graph. It is reported on its own, with every path that
      // declares it, so the report names the duplicate instead of only
      // carrying deepValid false.
      duplicateBomRefs.push(...findDuplicateBomRefs(internalBom));
      if (duplicateBomRefs.length) {
        deepValid = false;
      }
    } catch (err) {
      deepValid = false;
      validationErrors.push({
        stage: "deep",
        message: err?.message || String(err),
      });
      if (opts.onError) opts.onError("deep", err);
    }
  }
  return {
    schemaValid,
    deepValid,
    deepWarnings,
    validationErrors,
    cryptoRefErrors,
    duplicateBomRefs,
  };
}

/**
 * Read a BOM into the 1.x-shaped model the deep checks and compliance rules
 * walk. A 1.x document is used as is; a CycloneDX 2.0 document is read with
 * loadBomForAnalysis, whose losses name the parts those checks never see.
 * A read failure is recorded rather than thrown, and the checks then run on
 * the document as given.
 *
 * @param {object} bomJson Parsed CycloneDX BOM
 * @param {Array<{ stage: string, message: string }>} validationErrors Accumulator
 * @returns {{ internalBom: object, readLosses: Array<{ pointer: string, reason: string }> }}
 */
function readForRules(bomJson, validationErrors) {
  try {
    const { internalBom, losses } = loadBomForAnalysis(bomJson);
    return { internalBom, readLosses: losses };
  } catch (err) {
    validationErrors.push({
      stage: "read",
      message: err?.message || String(err),
    });
    return { internalBom: bomJson, readLosses: [] };
  }
}

/**
 * Run structural + compliance validation against a parsed BOM.
 *
 * The JSON schema check and signature verification read the document as
 * given. The deep checks and compliance rules read the 1.x-shaped model, so
 * the same project gives the same rule results at 1.x and at 2.0; for a 2.0
 * document `readLosses` lists what that model could not hold.
 *
 * @param {object} bomJson Parsed CycloneDX JSON BOM.
 * @param {object} [options]
 * @param {boolean} [options.schema]            Run JSON-Schema validation (default true).
 * @param {boolean} [options.deep]              Run purl/ref/metadata deep checks (default true).
 * @param {Array<string>} [options.benchmarks]  Aliases to include in the scorecards (default: all).
 * @param {Array<string>} [options.categories]  Restrict compliance rules to these categories.
 * @param {string} [options.minSeverity]        Minimum severity for returned findings.
 * @param {boolean} [options.includeManual]     Include manual-review findings (default true).
 * @param {boolean} [options.includePass]       Include passing findings (default false).
 * @param {string} [options.publicKey]          If set, verify the BOM signature with this public key.
 * @param {string|Buffer} [options.secretKey]   If set, verify an HMAC (HS*) BOM signature with this shared secret.
 * @param {boolean} [options.nestedSignatures]  Also verify component, service, and annotation signatures (default true), as cdx-verify does.
 *   Parse untrusted BOM text with `parseStrictJson()` from `lib/parsers/strictJson.js` when verifying signatures.
 * @returns {{
 *   schemaValid: boolean,
 *   deepValid: boolean,
 *   deepWarnings: string[],
 *   validationErrors: Array<{ stage: string, message: string }>,
 *   cryptoRefErrors: Array<{ path: string, ref: string }>,
 *   duplicateBomRefs: Array<{ ref: string, count: number, paths: string[] }>,
 *   readLosses: Array<{ pointer: string, reason: string }>,
 *   signatureVerified: boolean | null,
 *   signatureDetails: object | null,
 *   signatureEntries: Array<{ index: number, algorithm: any, keyId: any, verified: boolean }> | null,
 *   findings: Array<object>,
 *   allFindings: Array<object>,
 *   benchmarks: Array<object>,
 *   summary: object
 * }}
 */
export async function validateBomAdvanced(bomJson, options = {}) {
  const readErrors = [];
  const { internalBom, readLosses } = readForRules(bomJson, readErrors);
  const {
    schemaValid,
    deepValid,
    deepWarnings,
    validationErrors,
    cryptoRefErrors,
    duplicateBomRefs,
  } = await runSchemaAndDeep(bomJson, internalBom, options);
  validationErrors.unshift(...readErrors);
  const allFindings = evaluateAll(internalBom, {
    categories: options.categories,
    benchmarks: options.benchmarks,
  });
  const benchmarks = buildBenchmarkReports(allFindings, options.benchmarks);
  const filtered = filterFindings(allFindings, {
    minSeverity: options.minSeverity || "info",
    includeManual: options.includeManual !== false,
    includePass: options.includePass === true,
  });
  let signatureVerified = null;
  let signatureDetails = null;
  let signatureEntries = null;
  const verificationRequested =
    (options.publicKey !== undefined && options.publicKey !== null) ||
    (options.secretKey !== undefined && options.secretKey !== null);
  if (verificationRequested && bomJson?.signature) {
    try {
      const key = options.secretKey
        ? loadSharedSecret(options.secretKey)
        : options.publicKey;
      const signatureReport = verifyBomSignatures(bomJson, [key], {
        deep: options.nestedSignatures !== false,
      });
      signatureVerified = signatureReport.verified;
      signatureEntries =
        signatureReport.root?.entries.map(
          ({ index, algorithm, keyId, verified }) => ({
            index,
            algorithm,
            keyId,
            verified,
          }),
        ) ?? null;
      if (signatureReport.verified) {
        signatureDetails = signatureReport.root.match;
      } else {
        const reasons = signatureReportReasons(signatureReport);
        signatureDetails = {
          error: reasons.length
            ? [...new Set(reasons)].join(" ")
            : "No signature matched the key.",
        };
      }
    } catch (err) {
      signatureVerified = false;
      signatureDetails = { error: err?.message || String(err) };
    }
  } else if (verificationRequested) {
    // Verification key provided but BOM has no signature.
    signatureVerified = false;
    signatureDetails = { error: "BOM has no signature block." };
  }
  const summary = summarize(allFindings);
  summary.schemaValid = schemaValid;
  summary.deepValid = deepValid;
  return {
    schemaValid,
    deepValid,
    // Messages from the deep checks about content they accept: a
    // cryptographic asset without an oid or without algorithmProperties.
    deepWarnings,
    validationErrors,
    cryptoRefErrors,
    duplicateBomRefs,
    readLosses,
    signatureVerified,
    signatureDetails,
    signatureEntries,
    findings: filtered,
    allFindings,
    benchmarks,
    summary,
  };
}

/**
 * Decide whether a report should trigger a non-zero CLI exit.
 *
 * @param {object} report
 * @param {object} opts
 * @param {string} [opts.failSeverity] Severity level at or above which failing findings are considered a failure (default "high").
 * @param {boolean} [opts.strict]      When true, failing on any `fail` status regardless of severity, and a failing schema/deep validation also counts.
 * @param {boolean} [opts.requireSignature] Require a verified signature; a report that verified nothing (no key given) fails too.
 * @returns {{ shouldFail: boolean, reason: string | null }}
 */
export function shouldFail(report, opts = {}) {
  if (opts.requireSignature && report.signatureVerified !== true) {
    return {
      shouldFail: true,
      reason:
        report.signatureVerified === false
          ? "Signature verification failed."
          : "A signature is required, but none was verified.",
    };
  }
  if (opts.strict && report.schemaValid === false) {
    return { shouldFail: true, reason: "Schema validation failed." };
  }
  if (opts.strict && report.deepValid === false) {
    return { shouldFail: true, reason: "Deep validation failed." };
  }
  const threshold =
    SEVERITY_ORDER[(opts.failSeverity || "high").toLowerCase()] ??
    SEVERITY_ORDER.high;
  for (const f of report.allFindings || []) {
    if (f.status !== "fail") continue;
    const sev = SEVERITY_ORDER[f.severity] ?? 0;
    if (sev >= threshold) {
      return {
        shouldFail: true,
        reason: `Rule ${f.ruleId} failed with severity ${f.severity}.`,
      };
    }
  }
  return { shouldFail: false, reason: null };
}

export { buildBenchmarkReports, evaluateAll } from "./complianceEngine.js";
export { SEVERITY_ORDER };
