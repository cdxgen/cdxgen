/**
 * CNSA 2.0 and CNSA 1.0 status of cryptographic assets (cdxgen/cdxgen#4951).
 *
 * The facts come from data/cnsa-algorithms.json: the members of the CNSA 2.0
 * suite (AES-256, SHA-384, SHA-512, ML-KEM-1024, ML-DSA-87, LMS and XMSS),
 * the classical algorithms the transition terms still allow (RSA and
 * finite-field key establishment at 3072 bits or more, the P-384 and P-521
 * curves), and the algorithms the 2 December 2026 NSA advisory asks
 * organisations to flag as outside both suites (DSA, EdDSA, curves other
 * than P-384 and P-521, finite-field DH below 3072 bits, pairing-based
 * schemes, ML-KEM-512 and 768, ML-DSA-44 and 65, AES-128). Every row cites
 * the document that states it; this module adds no fact of its own.
 *
 * An asset resolves to `cnsa-2.0`, `cnsa-1.0` or `outside-cnsa` through, in
 * order: its OID, its post-quantum family and parameter set, its curve, its
 * compact name, its family, and its key size. A component that matches no
 * row carries no status: membership is never guessed, so an unknown
 * algorithm or a KDF family the suites say nothing about stays unlabelled
 * rather than being reported as a finding. An algorithm in both suites (AES,
 * SHA-384) records the stronger cnsa-2.0 status; the row note says the
 * CNSA 1.0 suite names it too.
 *
 * applyCnsaStatusProperties runs once per BOM from postProcess and writes
 * `cdx:crypto:cnsa:status` on the algorithm and key assets that resolve, so
 * a rule such as the CNSA profile's outside-CNSA rule reads one property on
 * either spec version.
 */
export declare const CNSA_STATUS_PROPERTY = "cdx:crypto:cnsa:status";
export declare const CNSA_GROUPS_OUTSIDE_PROPERTY = "cdx:crypto:cnsa:groupsOutside";
/**
 * The CNSA status of one cryptographic-asset component: `cnsa-2.0`,
 * `cnsa-1.0` or `outside-cnsa`, or undefined when no data row decides it.
 *
 * @param {object} component A component with cryptoProperties
 * @param {Map<string, object>} [algorithmsByRef] Components by bom-ref, to
 *   resolve a key's `algorithmRef`
 * @param {Map<string, string|undefined>} [statusesByRef] The resolved status
 *   of each algorithm so far; pass the same map for every asset of one BOM
 *   so that an algorithm is resolved once however many keys refer to it
 * @returns {string|undefined} The status, or undefined
 */
export declare function cnsaStatus(component: object, algorithmsByRef?: Map<string, object>, statusesByRef?: Map<string, string | undefined>): string | undefined;
/**
 * Write `cdx:crypto:cnsa:status` onto every algorithm and key asset a data
 * row decides. A status the component already carries is removed and
 * computed again, so a foreign BOM cannot hand-write its own and a second
 * run gives the same result as the first; an asset no row decides is left
 * without one. A protocol asset whose tlsGroups name a group outside both
 * suites that no component reports gains `cdx:crypto:cnsa:groupsOutside`,
 * recomputed in the same way.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with the status properties added
 */
export declare function applyCnsaStatusProperties(bomJson: Object): Object;
//# sourceMappingURL=cnsa.d.ts.map