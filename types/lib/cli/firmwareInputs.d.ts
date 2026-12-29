/**
 * Finds the firmware images that a scan was pointed at: one file, the images
 * of a directory, and those in the update archives of vendors.
 */
/**
 * Largest image that a scan opens.
 *
 * @param {{firmwareMaxBytes?: number}} options CLI options
 * @returns {number} Size in bytes
 */
export declare function maxImageBytes(options: {
    firmwareMaxBytes?: number;
}): number;
/**
 * Find the images of a scan.
 *
 * A file that the user named is always an image, whatever it looks like,
 * except for a ZIP archive that holds images. In a directory only files with
 * the structure of an image count, and links are not followed.
 *
 * @param {string} path File or directory
 * @param {Object} options CLI options
 * @param {string} workDir Private directory for unpacked archives
 * @returns {Promise<{images: {file: string, location: string,
 *   format: string|undefined, note?: {code: string, message: string}}[],
 *   notes: {code: string, message: string}[], single: boolean}>} The images in
 *   a fixed order, what was left out, and whether the path itself is the image
 */
export declare function collectFirmwareInputs(path: string, options: Object, workDir: string): Promise<{
    images: {
        file: string;
        location: string;
        format: string | undefined;
        note?: {
            code: string;
            message: string;
        };
    }[];
    notes: {
        code: string;
        message: string;
    }[];
    single: boolean;
}>;
//# sourceMappingURL=firmwareInputs.d.ts.map