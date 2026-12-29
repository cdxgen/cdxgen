/**
 * Describe the Secure Boot keys of a firmware image.
 *
 * Deleted variables are left out, since firmware does not read them. Hashes
 * are counted and never listed. A certificate that is in several variables is
 * one component in each of them.
 *
 * @param {Object} report romi/1 report
 * @param {Object} options Options
 * @param {string} options.imageSha256 SHA-256 of the image in hexadecimal
 * @param {Map<string, Object>} options.byPath Component of each node of the
 *   report; the variable stores are changed in place
 * @returns {{certificateCount: number, dependencies: Object[]}} Number of
 *   certificate components. Containment is no dependency, so the list is empty
 */
export declare function importFirmwareKeys(report: Object, { imageSha256, byPath }: {
    imageSha256: string;
    byPath: Map<string, Object>;
}): {
    certificateCount: number;
    dependencies: Object[];
};
//# sourceMappingURL=firmwareKeys.d.ts.map