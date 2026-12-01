export declare const SM2_CURVE_OID = "1.2.156.10197.1.301";
/**
 * Describe the curve a named-curve OID identifies.
 *
 * @param {string} oid curve OID
 * @returns {{name: string, bits: number|undefined, nist: boolean}|undefined}
 *   key name suffix source, field size and whether it is one of the five
 *   NIST prime curves; undefined for an OID outside the registry
 */
export declare function curveInfo(oid: string): {
    name: string;
    bits: number | undefined;
    nist: boolean;
} | undefined;
//# sourceMappingURL=ecCurves.d.ts.map