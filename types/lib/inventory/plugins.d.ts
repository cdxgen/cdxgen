/**
 * Determine the normalized plugin target tuple for the current runtime.
 *
 * @returns {{arch: string, extn: string, platform: string, pluginsBinSuffix: string}}
 */
export declare function getPluginsBinTarget(): {
    arch: string;
    extn: string;
    platform: string;
    pluginsBinSuffix: string;
};
/**
 * Resolve the cdxgen companion plugins directory for the current runtime.
 *
 * @returns {{
 *   arch: string,
 *   extn: string,
 *   extraNMBinPath: string|undefined,
 *   platform: string,
 *   pluginManifestFile: string|undefined,
 *   pluginVersion: string|undefined,
 *   pluginsBinSuffix: string,
 *   pluginsDir: string,
 * }}
 */
export declare function resolveCdxgenPlugins(): {
    arch: string;
    extn: string;
    extraNMBinPath: string | undefined;
    platform: string;
    pluginManifestFile: string | undefined;
    pluginVersion: string | undefined;
    pluginsBinSuffix: string;
    pluginsDir: string;
};
/**
 * Retrieve the default plugin runtime, recomputing it only when the
 * environment that influences plugin discovery changes.
 *
 * @returns {ReturnType<typeof resolveCdxgenPlugins>} The resolved plugin runtime.
 */
export declare function getDefaultPluginRuntime(): ReturnType<typeof resolveCdxgenPlugins>;
/**
 * Add the detected node_modules binary directory to PATH when present.
 *
 * @param {ReturnType<typeof resolveCdxgenPlugins>} [pluginRuntime] Detected plugin runtime.
 * @returns {ReturnType<typeof resolveCdxgenPlugins>} The resolved plugin runtime.
 */
export declare function setPluginsPathEnv(pluginRuntime?: ReturnType<typeof resolveCdxgenPlugins>): ReturnType<typeof resolveCdxgenPlugins>;
/**
 * The environment override command configured for a plugin tool, or
 * undefined when the bundled binary is the one that runs. Lets callers
 * tell an override (whose identity must be proven from the executed file)
 * from the bundled default without duplicating the name table.
 *
 * @param {string} toolName Tool identifier.
 * @returns {string|undefined} Configured override command
 */
export declare function pluginEnvCommand(toolName: string): string | undefined;
/**
 * Resolve a known plugin binary path, honoring explicit environment overrides.
 *
 * @param {string} toolName Tool identifier.
 * @param {ReturnType<typeof resolveCdxgenPlugins>} [pluginRuntime] Detected plugin runtime.
 * @returns {string|undefined} Resolved binary path or configured override.
 */
export declare function resolvePluginBinary(toolName: string, pluginRuntime?: ReturnType<typeof resolveCdxgenPlugins>): string | undefined;
/**
 * The spawn environment of a trustinspector child: the parent environment
 * with CDXGEN_KEYSTORE_PASSWORDS added when the run configures keystore
 * passwords, so a keystore the plugin could not open otherwise can be
 * read. The value travels in the environment only, never on the command
 * line and never in a log line; undefined leaves the child inheriting the
 * parent environment as before.
 *
 * @returns {object|undefined} the env option for the spawn, or undefined
 */
export declare function trustInspectorSpawnEnv(): object | undefined;
//# sourceMappingURL=plugins.d.ts.map