/**
 * Declare the options of the cdxgen command and the commands that share it (aibom, cbom, obom, saasbom, spdxgen and cdxgen-secure)
 *
 * @param {object} [context] Runtime facts that change the defaults
 * @param {boolean} [context.secureMode] Secure mode is active
 * @param {boolean} [context.dryRun] Dry-run mode is active
 * @param {boolean} [context.debug] Debug mode is active
 * @returns {Record<string, object>} yargs option definitions, each with a `topic`
 */
export declare function cdxgenOptions({ secureMode, dryRun, debug, }?: {
    secureMode?: boolean;
    dryRun?: boolean;
    debug?: boolean;
}): Record<string, object>;
//# sourceMappingURL=cdxgen.d.ts.map