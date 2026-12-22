/**
 * The license tables of `data/`, each read once on first use.
 */
/** @returns {{licenses: Object, exceptions: Object}} The SPDX License List */
export declare const loadSpdxLicenseList: () => {
    licenses: Object;
    exceptions: Object;
};
/** @returns {Object} License database entries by key */
export declare const loadLicenseDb: () => Object;
/** @returns {Object} SPDX identifiers by normalised license name */
export declare const loadLicenseAliases: () => Object;
/** @returns {Object} Replacements of deprecated SPDX identifiers */
export declare const loadLicenseDeprecations: () => Object;
//# sourceMappingURL=licenseData.d.ts.map