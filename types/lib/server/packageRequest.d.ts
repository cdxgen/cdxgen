/**
 * The internal package policy of one server request, and the egress report of
 * the server.
 *
 * The operator's settings are the floor. A request may add patterns and raise
 * the level. Every other part of the policy, such as trusted registries, the
 * pattern files, detection and the report path, is the operator's alone, and
 * a request parameter of that name is ignored.
 */
/**
 * The input the operator's policy is built from. The `cdxgen` command passes
 * it as `packagePolicyInput`; a caller of `start` may give the options alone.
 *
 * @param {Object} options Options the server was started with
 * @returns {Object} Input for `createPackagePolicy`
 */
export declare function operatorPolicyInput(options: Object): Object;
/**
 * Build the policy of a request. `internalPackagePrefix` adds patterns, bounded
 * in number and length, and `internalPackagePolicy` can only raise the level.
 *
 * @param {Object} input From `operatorPolicyInput`
 * @param {Object} [query] Parsed query string
 * @param {Object} [body] Parsed request body
 * @returns {{policy: Object}|{status: number, error: string, details: string}}
 */
export declare function createRequestPolicy(input: Object, query?: Object, body?: Object): {
    policy: Object;
} | {
    status: number;
    error: string;
    details: string;
};
/**
 * The egress report of a server, which covers every request since it started
 * and is written again after each one.
 *
 * @param {Object} options Options the server was started with
 * @returns {{add: (policy: Object) => void}}
 */
export declare function createServerEgressReport(options: Object): {
    add: (policy: Object) => void;
};
//# sourceMappingURL=packageRequest.d.ts.map