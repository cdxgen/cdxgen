/**
 * What every way of generating a BOM does for the internal package policy
 * before the first lookup: read the exclusive routes of the project, and note
 * what the operator asked to have scanned.
 */
/**
 * Add the exclusive routes of the operator and of the scan roots to the policy
 * of the run. Each path is read once per policy, and a failure leaves the run
 * to go on with what it has.
 *
 * @param {string|string[]} [paths] Scan roots; anything else is left out
 * @param {Object} [details]
 * @param {boolean} [details.untrustedProject] The roots hold third-party code,
 *   so no host they name is trusted
 * @param {Object} [details.policy] The policy of the run
 * @returns {void}
 */
export declare function detectRoutesForRun(paths?: string | string[], { untrustedProject, policy }?: {
    untrustedProject?: boolean;
    policy?: Object;
}): void;
/**
 * Tell the policy what the operator asked to have scanned, so that its own host
 * may be asked about it. Call it only with what the operator typed: a
 * container image, a Hugging Face model or dataset, a git URL or a package
 * URL. Names found in project files are not scan targets.
 *
 * @param {string|string[]} input The source as typed
 * @param {Object} [options] Generation options
 * @param {Object} [policy] The policy of the run
 * @returns {void}
 */
export declare function registerScanTargets(input: string | string[], options?: Object, policy?: Object): void;
//# sourceMappingURL=packageRun.d.ts.map