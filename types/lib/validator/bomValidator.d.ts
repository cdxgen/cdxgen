/**
 * Validate the generated bom using jsonschema
 *
 * @param {object} bomJson content
 * @param {object} [options] Validation options
 * @param {boolean} [options.deep] Run the deep validators after the schema check. Defaults to true.
 *
 * @returns {Promise<Boolean>} true if the BOM is valid. false otherwise.
 */
export declare const validateBom: (bomJson: object, options?: {
    deep?: boolean;
}) => Promise<boolean>;
/**
 * Validate the generated SPDX export.
 *
 * @param {object|string} spdxJson SPDX json object
 * @returns {boolean} true if the SPDX export is valid
 */
export declare const validateSpdx: (spdxJson: object | string) => boolean;
/**
 * Validate the metadata object
 *
 * @param {object} bomJson Bom json object
 */
export declare const validateMetadata: (bomJson: object) => boolean;
/**
 * Validate the format of all purls
 *
 * A cryptographic asset needs neither `cryptoProperties.oid` nor
 * `cryptoProperties.algorithmProperties`: the specification requires only
 * `assetType`, and its own examples declare an algorithm by family and a
 * certificate without them. Both are warnings here, since cdxgen's output
 * always sets them.
 *
 * @param {object} bomJson Bom json object
 * @param {{ warnings?: string[] }} [options] `warnings`, when given, receives
 *   the cryptographic-asset warnings, so a caller can report them without the
 *   debug log.
 */
export declare const validatePurls: (bomJson: object, { warnings }?: {
    warnings?: string[];
}) => boolean;
/**
 * Validate the refs in dependencies block
 *
 * @param {object} bomJson Bom json object
 */
export declare const validateRefs: (bomJson: object) => boolean;
/**
 * Find every cryptographic reference that does not resolve inside the same
 * BOM: the crypto fields of a component, the `crypto/`-prefixed dependency
 * refs and the dependency edges of crypto components.
 *
 * @param {object} bomJson Bom json object
 * @returns {{path: string, ref: string}[]} each unresolved reference with
 *   the JSON path of the field that holds it
 */
export declare const findUnresolvedCryptoRefs: (bomJson: object) => {
    path: string;
    ref: string;
}[];
/**
 * Validate that every cryptographic reference resolves inside the same BOM.
 * A crypto asset without a bom-ref cannot be referenced at all; the invariant
 * checker (contrib/check-cbom-invariants.mjs) rejects a generated one.
 *
 * @param {object} bomJson Bom json object
 * @returns {boolean} true when every reference resolves
 */
export declare const validateCryptoRefIntegrity: (bomJson: object) => boolean;
/**
 * Validate the component properties
 *
 * @param {object} bomJson Bom json object
 */
export declare function validateProps(bomJson: object): boolean;
//# sourceMappingURL=bomValidator.d.ts.map