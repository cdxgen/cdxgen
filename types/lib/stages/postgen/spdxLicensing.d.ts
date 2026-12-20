/** SPDX 3.0.1 relationship type for the licenses a component declares. */
export declare const SPDX_HAS_DECLARED_LICENSE = "hasDeclaredLicense";
/** SPDX 3.0.1 relationship type for the licenses concluded about a component. */
export declare const SPDX_HAS_CONCLUDED_LICENSE = "hasConcludedLicense";
/**
 * Return the SPDX license expression that a CycloneDX license expression or
 * license id stands for, or undefined when the value is not a valid SPDX
 * license expression.
 *
 * A valid value follows the grammar of the "SPDX license expressions" annex of
 * SPDX 3.0.1, and every license and exception id in it is on the SPDX License
 * List. LicenseRef- and AdditionRef- references are kept as they are. Ids are
 * returned in the case the SPDX License List uses, since the annex matches
 * them without regard to case.
 *
 * @param {string} expression CycloneDX license expression or license id
 * @returns {string|undefined} The SPDX license expression, or undefined
 */
export declare function toSpdxLicenseExpression(expression: string): string | undefined;
/**
 * Create the mapper that turns CycloneDX component licenses into SPDX 3.0.1
 * SimpleLicensing elements for one SPDX document.
 *
 * Each distinct license expression becomes one LicenseExpression element,
 * shared by every package that uses it. A license name that is not an SPDX
 * license expression becomes a LicenseRef- reference, never an SPDX id, and
 * when the CycloneDX license carries its text, the text becomes a
 * SimpleLicensingText element that customIdToUri points to. Without text,
 * customIdToUri points to the license's http(s) URL when it has one, written
 * without credentials. A license with
 * `acknowledgement: concluded` is related to its component with
 * hasConcludedLicense; every other license with hasDeclaredLicense. Licenses
 * the component's evidence section detected join the declared ones, without
 * repeating a license the component already declares.
 *
 * @param {string} creationInfoId Id of the document's CreationInfo
 * @param {Function} allocateSpdxId Returns a unique spdxId for a prefix and a key
 * @returns {{reserveLicenseRefs: Function, mapLicenses: Function, elements: object[]}} The mapper
 */
export declare function createSpdxLicenseMapper(creationInfoId: string, allocateSpdxId: Function): {
    reserveLicenseRefs: Function;
    mapLicenses: Function;
    elements: object[];
};
//# sourceMappingURL=spdxLicensing.d.ts.map