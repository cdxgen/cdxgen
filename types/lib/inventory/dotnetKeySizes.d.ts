/**
 * The kind of key an algorithm OID names.
 *
 * @param {string} oid Algorithm OID
 * @returns {"rsa"|"dsa"|"ec"|undefined} The kind, or undefined for any other algorithm
 */
export declare function dotnetKeyFamily(oid: string): "rsa" | "dsa" | "ec" | undefined;
/**
 * The curve an argument of the .NET type ECCurve names, in the context of
 * canonicalAlgorithm.
 *
 * @param {string} text Source of the argument
 * @returns {{curve?: string, curveOid?: string}|undefined} The curve, or undefined when the text names no known one
 */
export declare function dotnetCurve(text: string): {
    curve?: string;
    curveOid?: string;
} | undefined;
/**
 * The key size or curve the call of a dosai operation states.
 *
 * Only the size argument of a constructor or factory that creates a key is
 * read, and only when it is a plain number. A call whose size is a variable,
 * an expression or cut off states nothing.
 *
 * @param {Object} operation dosai CryptoOperation
 * @param {"rsa"|"dsa"|"ec"} family The kind of key the operation uses
 * @returns {{keyBits?: number, curve?: string, curveOid?: string}|undefined} Context for canonicalAlgorithm
 */
export declare function statedDotnetKey(operation: Object, family: "rsa" | "dsa" | "ec"): {
    keyBits?: number;
    curve?: string;
    curveOid?: string;
} | undefined;
/**
 * What a weak-key-size finding of dosai says about the key.
 *
 * dosai compares `ecdsa.KeySize = 256` with the 2048 bits an RSA key needs
 * (https://github.com/owasp-dep-scan/dosai/issues/206), so the finding for an
 * elliptic-curve key of 224 bits or more is `wrong`.
 *
 * @param {Object} finding dosai CryptoFinding
 * @returns {{family?: string, keyBits?: number, wrong?: boolean}|undefined} The key, or undefined for another finding
 */
export declare function weakKeyFinding(finding: Object): {
    family?: string;
    keyBits?: number;
    wrong?: boolean;
} | undefined;
/**
 * The key size or curve of each dosai asset and operation that has one, and
 * the operations each weak-key-size finding belongs to.
 *
 * A size in the code of a call wins over the number in a finding, because
 * dosai keeps one operation and one finding for each line, whichever of its
 * calls they came from. An asset has no code, so it takes what the operations
 * of its algorithm on the same line agree on.
 *
 * @param {Object} report dosai crypto report
 * @param {(name: string) => string|undefined} familyOf Kind of key an algorithm name of dosai stands for
 * @returns {{keys: Map<string, {keyBits?: number, curve?: string, curveOid?: string}>, findingOperations: Map<Object, string[]>}} Keys by dosai Id, and operation Ids by finding
 */
export declare function dotnetKeys(report: Object, familyOf: (name: string) => string | undefined): {
    keys: Map<string, {
        keyBits?: number;
        curve?: string;
        curveOid?: string;
    }>;
    findingOperations: Map<Object, string[]>;
};
//# sourceMappingURL=dotnetKeySizes.d.ts.map