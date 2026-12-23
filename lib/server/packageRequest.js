/**
 * The internal package policy of one server request, and the egress report of
 * the server.
 *
 * The operator's settings are the floor. A request may add patterns and raise
 * the level. Every other part of the policy, such as trusted registries, the
 * pattern files, detection and the report path, is the operator's alone, and
 * a request parameter of that name is ignored.
 */

import { resolve } from "node:path";

import {
  addSummary,
  buildEgressReport,
  writeEgressReport,
} from "../cli/egressReport.js";
import { readEnvironmentVariable } from "../core/activity.js";
import {
  createPackagePolicy,
  INTERNAL_PATTERN_ERROR_CODE,
} from "../core/packagePolicy.js";

/**
 * The input the operator's policy is built from. The `cdxgen` command passes
 * it as `packagePolicyInput`; a caller of `start` may give the options alone.
 *
 * @param {Object} options Options the server was started with
 * @returns {Object} Input for `createPackagePolicy`
 */
export function operatorPolicyInput(options) {
  return (
    options.packagePolicyInput || {
      options: {
        internalPackagePrefix: options.internalPackagePrefix,
        internalPackagePrefixFile: options.internalPackagePrefixFile,
        internalRegistry: options.internalRegistry,
        internalRegistryOnly: options.internalRegistryOnly,
        internalPackagePolicy: options.internalPackagePolicy,
        internalPackageDetect: options.internalPackageDetect,
      },
    }
  );
}

/** The values of one request parameter, from the query and from the body. */
function parameterValues(name, query, body) {
  return [query?.[name], body?.[name]]
    .flat()
    .filter((value) => value !== undefined && value !== null);
}

/**
 * Build the policy of a request. `internalPackagePrefix` adds patterns, bounded
 * in number and length, and `internalPackagePolicy` can only raise the level.
 *
 * @param {Object} input From `operatorPolicyInput`
 * @param {Object} [query] Parsed query string
 * @param {Object} [body] Parsed request body
 * @returns {{policy: Object}|{status: number, error: string, details: string}}
 */
export function createRequestPolicy(input, query, body) {
  const invalid = (details) => ({
    status: 400,
    error: "Invalid Internal Package Options",
    details,
  });
  const patterns = parameterValues("internalPackagePrefix", query, body);
  const levels = parameterValues("internalPackagePolicy", query, body);
  if ([...patterns, ...levels].some((value) => typeof value !== "string")) {
    return invalid(
      "internalPackagePrefix and internalPackagePolicy must be strings.",
    );
  }
  try {
    return {
      policy: createPackagePolicy({
        ...input,
        options: { ...input.options, serverMode: true },
        extraPatterns: [
          { sourceKind: "server-request", patterns },
          ...levels.map((level) => ({
            sourceKind: "server-request",
            patterns: [],
            level,
          })),
        ],
      }),
    };
  } catch (err) {
    // The message gives a position and a reason code, never the text. One
    // about the operator's own settings stays in the server log.
    if (
      err.code === INTERNAL_PATTERN_ERROR_CODE &&
      err.message.includes("server-request")
    ) {
      return invalid(err.message);
    }
    console.error(err.message);
    return {
      status: 500,
      error: "Unable to generate SBOM",
      details: "The internal package policy of the server cannot be built.",
    };
  }
}

/**
 * The egress report of a server, which covers every request since it started
 * and is written again after each one.
 *
 * @param {Object} options Options the server was started with
 * @returns {{add: (policy: Object) => void}}
 */
export function createServerEgressReport(options) {
  const reportPath =
    options.egressReport || readEnvironmentVariable("CDXGEN_EGRESS_REPORT");
  if (!reportPath) {
    return {
      add() {
        // No report was asked for.
      },
    };
  }
  const operatorPolicy = createPackagePolicy(operatorPolicyInput(options));
  const total = structuredClone(operatorPolicy.summary());
  const file = resolve(String(reportPath));
  let requests = 0;
  const write = () =>
    writeEgressReport(
      file,
      buildEgressReport(total, {
        command: "cdxgen --server",
        policy: operatorPolicy,
        requests,
      }),
    );
  write();
  return {
    add(policy) {
      requests++;
      addSummary(total, policy.summary());
      write();
    },
  };
}
