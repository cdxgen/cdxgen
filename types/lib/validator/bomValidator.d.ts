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
 * Find every bom-ref declared more than once in the scoped sections of a
 * BOM by different entities. One entry per duplicated ref, with every
 * JSON path that declares it, so a pathological document that repeats
 * one ref many times still yields one entry. The scan is a single pass
 * through a Map, and a missing, empty or non-string bom-ref is never
 * counted.
 *
 * Two component declarations of the same entity are not a collision,
 * because cdxgen emits that shape itself: the root package as both
 * metadata.component and a top-level component, a workspace member
 * or shared product in the nested components of a grouping parent as
 * well as in components, a component in a pedigree tree, and a component
 * repeated in a formulation section. A copy counts as the same entity
 * when every identity field both declarations carry agrees: type
 * (case-insensitively), group, name, version and purl, with an empty
 * string counting as missing. A field only one copy carries is not a
 * difference, so a copy missing its purl is still the same entity,
 * wherever the pair is declared.
 * A pair with one copy in the metadata tree and one top-level copy
 * does not compare type, because generated output lists the root
 * package as an application in the metadata tree and as a library in
 * components. When both declarations carry hashes,
 * their hash sets must also match. Two different packages sharing a ref
 * disagree on a field both carry and are still reported. A ref shared
 * across declaration kinds, such as a component and a service, is always
 * a collision.
 *
 * @param {object} bomJson Bom json object
 * @returns {{ ref: string, count: number, paths: string[] }[]} one entry
 *   per duplicated bom-ref, in first-seen order
 */
export declare const findDuplicateBomRefs: (bomJson: object) => {
    ref: string;
    count: number;
    paths: string[];
}[];
/**
 * Validate the refs in dependencies block
 *
 * @param {object} bomJson Bom json object
 */
export declare const validateRefs: (bomJson: object) => boolean;
/**
 * Find every `crypto/`-prefixed reference that does not resolve inside the
 * same BOM: the crypto fields of a component, nested ones included, the
 * dependency refs and the dependency edges. A CBOM whose key entries point at
 * an algorithm that is not there is broken, not lenient (issue 4930).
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