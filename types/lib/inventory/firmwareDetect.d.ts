/**
 * Recognizes firmware images by content. romi reads the images. This is what a
 * directory scan uses to find them, and what names the format of an image when
 * romi is not installed.
 */
/**
 * Name the format of a file from its content.
 *
 * @param {string} file Path of a regular file. A link is not followed.
 * @param {{rootDir?: string}} [options] Directory that the file must stay in
 * @returns {{format: string, image: boolean, size: number}|undefined} The
 *   format, named as romi names it, whether the file is a firmware image, and
 *   its size. Undefined when the file cannot be read.
 */
export declare function detectFirmwareFormat(file: string, { rootDir }?: {
    rootDir?: string;
}): {
    format: string;
    image: boolean;
    size: number;
} | undefined;
/**
 * Whether a Windows program carries an archive, as a self-extracting vendor
 * update does.
 *
 * @param {string} file Path of a program
 * @param {string} [rootDir] Directory that the file must stay in
 * @returns {boolean} Whether an archive or an installer was found in it
 */
export declare function carriesArchive(file: string, rootDir?: string): boolean;
//# sourceMappingURL=firmwareDetect.d.ts.map