export declare const MAX_NAME_LENGTH = 256;
/**
 * Clean a text that an embedded SBOM states: known token shapes and URL
 * credentials are removed, control characters are replaced and the length is
 * bounded.
 *
 * @param {*} value Text or number from an embedded SBOM
 * @param {number} [maxLength] Longest text to keep
 * @returns {string} Clean text, empty when the value is not text or a number
 */
export declare function claimedText(value: any, maxLength?: number): string;
/**
 * Clean a text that people write for people, such as the name of a party or a
 * description. Email addresses are left out as well.
 *
 * @param {*} value Text from an embedded SBOM
 * @param {number} [maxLength] Longest text to keep
 * @returns {string} Clean text, possibly empty
 */
export declare function claimedProse(value: any, maxLength?: number): string;
/**
 * Check a web address that an embedded SBOM states.
 *
 * @param {*} value Address
 * @returns {string|undefined} The address without credentials, query and
 *   fragment, or undefined when it is not an http or https URL
 */
export declare function claimedUrl(value: any): string | undefined;
/**
 * Read a CoSWID tag.
 *
 * @param {Object} document The `document` of a `coswid` entry of a romi report
 * @returns {{fields: Object, tagId: string, tagCreator: string|undefined,
 *   versionScheme: string,
 *   links: {relation: string, tagId: string, href: string}[],
 *   files: {name: string, sha256: (string|undefined)}[]}|undefined} `fields`
 *   are fields of a CycloneDX component; undefined when the tag has no id or
 *   no software name
 */
export declare function readCoswidTag(document: Object): {
    fields: Object;
    tagId: string;
    tagCreator: string | undefined;
    versionScheme: string;
    links: {
        relation: string;
        tagId: string;
        href: string;
    }[];
    files: {
        name: string;
        sha256: (string | undefined);
    }[];
} | undefined;
//# sourceMappingURL=firmwareCoswid.d.ts.map