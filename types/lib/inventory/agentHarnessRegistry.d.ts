/**
 * The parsed state of the harness registries, built once per scan.
 *
 * Each harness reader reports install records keyed by the install path they
 * cover, so a file found under a plugin's install directory is matched to
 * that plugin's origin record by path prefix, plus the components, services
 * and dependency edges that describe the plugins and their contents. A
 * reader that fails reports through thoughtLog and is skipped; a registry
 * problem is never fatal to the scan.
 *
 * @param {string} [homeDir] Home directory the registries are read from
 * @param {Object} [options] Scan options
 * @returns {{ harnessDirs: Object, records: Object[], inventories: Object }}
 *   The shared registry state
 */
export declare function loadHarnessRegistries(homeDir?: string, options?: Object): {
    harnessDirs: Object;
    records: Object[];
    inventories: Object;
};
/**
 * Attach the harness registries' inventory to a host-scan result: the
 * plugins and their contents become components and services depending from
 * the harness component the host scan already emitted, the managed policy
 * facts land on that component, and the structural counts are replaced by
 * what the registries record.
 *
 * The classifiers and readers live in lib/inventory, and lib/helpers cannot
 * import them at the same layer, so the host scan calls this after
 * collectAgenticTools() instead of the discovery helpers calling down.
 *
 * @param {{ components: Object[], services: Object[], dependencies: Object[] }} inventory
 *   Host-scan inventory, modified in place
 * @param {Object} [options] Scan options
 * @returns {Object} The registry state that was applied
 */
export declare function attachHarnessInventory(inventory: {
    components: Object[];
    services: Object[];
    dependencies: Object[];
}, options?: Object): Object;
//# sourceMappingURL=agentHarnessRegistry.d.ts.map