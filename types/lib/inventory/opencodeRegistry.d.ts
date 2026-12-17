/**
 * Read one entry of the `plugin` array of opencode.json: a spec string, or a
 * `["spec", { options }]` tuple. An npm spec such as
 * `opencode-example-plugin@0.3.1` or `@scope/pkg@1.0.0` gives a package
 * name and, when the spec pins an exact version, that version. A path spec
 * is a local plugin. Anything else, including URL and git specs and names
 * npm would refuse, gives undefined.
 *
 * @param {unknown} entry Array element
 * @returns {{ kind: "npm", name: string, version: string|undefined }|{ kind: "path", label: string, tag: string }|undefined}
 *   The parsed spec
 */
export declare function parsePluginSpec(entry: unknown): {
    kind: "npm";
    name: string;
    version: string | undefined;
} | {
    kind: "path";
    label: string;
    tag: string;
} | undefined;
/**
 * Read the OpenCode plugin state into the shared harness registry shape:
 * the npm plugins of the config folder's opencode.json, the local plugin
 * scripts, the user agents, the plugin SDK pin, and the managed-directory
 * plugins.
 *
 * @param {Object} harnessDirs Resolved harness directories
 * @param {Object} [options] Scan options
 * @returns {Object} The registry state of the harness
 */
export declare function readOpencodeRegistry(harnessDirs: Object, options?: Object): Object;
//# sourceMappingURL=opencodeRegistry.d.ts.map