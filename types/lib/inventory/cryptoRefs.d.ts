/**
 * Every bom-ref a component names in its cryptoProperties: the reference
 * fields, the `securedBy` algorithm of a key, the relatedCryptographicAssets
 * lists, and the cipher suites, IKEv2 transforms and cryptoRefArray of a
 * protocol. `holder[key]` is the place of the reference, so a caller can
 * rewrite it.
 *
 * @param {object} component Component
 * @returns {{holder: object, key: string|number, ref: string}[]} references
 */
export declare function cryptoRefsOfComponent(component: object): {
    holder: object;
    key: string | number;
    ref: string;
}[];
//# sourceMappingURL=cryptoRefs.d.ts.map