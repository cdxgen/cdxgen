export declare const ORDER_BITS_PROPERTY = "cdx:crypto:orderBits";
/**
 * The order size of a curve.
 *
 * @param {string} curve registry name, alias, OID or a common spelling
 *   (`nist/P-521`, `secp224k1`, `1.3.132.0.35`, `X25519`)
 * @returns {number|undefined} bit length of the prime subgroup order
 */
export declare function curveOrderBits(curve: string): number | undefined;
/**
 * The subgroup order size of a named finite-field Diffie-Hellman group.
 *
 * @param {string} name group name (`ffdhe2048`, `modp14`, `modp_2048`)
 * @returns {number|undefined} bit length of q
 */
export declare function groupOrderBits(name: string): number | undefined;
/**
 * The order size an algorithm asset states, from its curve field, a curve OID,
 * or a curve or group its parameter set or name spells. A curve field that
 * names an unknown curve answers nothing, whatever the name says.
 *
 * @param {Object} component CycloneDX component
 * @returns {number|undefined} order size in bits
 */
export declare function componentOrderBits(component: Object): number | undefined;
/**
 * Write cdx:crypto:orderBits on every algorithm asset whose order is known. A
 * value the BOM arrived with is recomputed, never trusted.
 *
 * @param {Object} bomJson CycloneDX BOM
 * @returns {Object} the same BOM
 */
export declare function applyOrderBitsProperties(bomJson: Object): Object;
//# sourceMappingURL=cryptoOrderBits.d.ts.map