/**
 * The user settings.json of VS Code, per platform.
 *
 * @param {string} home Home directory to resolve against
 * @returns {string|undefined} The settings path, or undefined
 */
export declare function vscodeUserSettingsPath(home: string): string | undefined;
/**
 * Read the configured agent plugin marketplaces.
 *
 * @param {string} home Home directory the settings are read from
 * @param {Object} [options] Scan options; vscodeUserSettingsPath overrides
 *   the settings location for tests
 * @returns {string[]} Marketplace sources reduced to scheme, host and
 *   repository, sorted, without duplicates
 */
export declare function readVscodePluginMarketplaces(home: string, options?: Object): string[];
/**
 * Read the VS Code Copilot state into the shared harness registry shape.
 *
 * @param {Object} harnessDirs Resolved harness directories
 * @param {Object} [options] Scan options
 * @returns {Object} The registry state of the harness
 */
export declare function readCopilotRegistry(harnessDirs: Object, options?: Object): Object;
//# sourceMappingURL=copilotRegistry.d.ts.map