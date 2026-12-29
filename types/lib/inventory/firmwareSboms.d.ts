/**
 * Import the SBOMs that a vendor put in a firmware image.
 *
 * The report does not repeat CycloneDX and SPDX documents, so they are only
 * imported when the image was extracted. A document that cannot be read is
 * named by a `cdx:firmware:diagnostic` on the component that carried it.
 *
 * @param {Object} report romi/1 report
 * @param {Object} options Options
 * @param {string} options.imageSha256 SHA-256 of the image in hexadecimal
 * @param {Map<string, Object>} options.byPath Component of each node of the
 *   report; the components are changed in place
 * @param {string} [options.extractedDir] Directory that `romi extract` wrote
 * @returns {{sbomCount: number, dependencies: {ref: string, dependsOn: string[]}[]}}
 *   Number of documents and tags in the image, and the dependencies they state
 */
export declare function importFirmwareSboms(report: Object, options: {
    imageSha256: string;
    byPath: Map<string, Object>;
    extractedDir?: string;
}): {
    sbomCount: number;
    dependencies: {
        ref: string;
        dependsOn: string[];
    }[];
};
//# sourceMappingURL=firmwareSboms.d.ts.map