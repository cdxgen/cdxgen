/**
 * Default SSH key-exchange facts by implementation and version (#5007),
 * from data/ssh-key-exchange-defaults.json. A component the table decides
 * gains `cdx:crypto:ssh:defaultKeyExchange`, `defaultHybridPq` and
 * `defaultSource`; a configured KexAlgorithms list on a protocol component
 * still wins over the default in the effective resolution
 * (tlsKeyExchange.js), and an implementation with no row claims nothing.
 */
/**
 * The SSH defaults entry deciding one component, or undefined.
 *
 * @param {Object} component
 * @returns {Object|undefined} The matched data-table entry
 */
export declare function matchSshDefault(component: Object): Object | undefined;
/**
 * Enriches every component the SSH defaults table decides, once per BOM.
 * A component already carrying a default gains nothing, and a row whose
 * minGoToolchain the BOM cannot prove gains nothing either.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with SSH default properties added
 */
export declare function applySshKeyExchangeDefaults(bomJson: Object): Object;
//# sourceMappingURL=sshDefaults.d.ts.map