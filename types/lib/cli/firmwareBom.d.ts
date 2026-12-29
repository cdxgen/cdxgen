/**
 * BOMs of firmware images. The model is described in docs/FIRMWARE.md.
 */
/**
 * Add tools that are not in a list yet. Every image and filesystem reports the
 * tools it was read with.
 *
 * @param {Object[]} tools Tool components, changed in place
 * @param {Object[]} found Tool components to add
 * @returns {void}
 */
export declare function addTools(tools: Object[], found: Object[]): void;
/**
 * The tools of a scan with those of its firmware images.
 *
 * @param {Object[]|{components: Object[]}|undefined} known Tools so far
 * @param {Object[]} found Tools of the images
 * @returns {Object[]|{components: Object[]}|undefined} All tools
 */
export declare function withScanTools(known: Object[] | {
    components: Object[];
} | undefined, found: Object[]): Object[] | {
    components: Object[];
} | undefined;
/**
 * Describe one image.
 *
 * @param {{file: string, name: string, format?: string}} input Image file
 * @param {Object} options CLI options
 * @param {string|undefined} extractedDir Directory for the filesystems of the
 *   image, or undefined to leave them out
 * @returns {Promise<{image: Object, components: Object[],
 *   dependencies: Object[], tools: Object[]}>} The image, what is in it, the
 *   dependencies between those components and the tools that were used
 */
export declare function describeFirmware(input: {
    file: string;
    name: string;
    format?: string;
}, options: Object, extractedDir: string | undefined): Promise<{
    image: Object;
    components: Object[];
    dependencies: Object[];
    tools: Object[];
}>;
/**
 * Create the BOM of a firmware image, or of the images in a directory.
 *
 * @param {string} path Image file, ZIP archive of images, or directory
 * @param {Object} options CLI options
 * @returns {Promise<Object>} BOM data
 */
export declare function createFirmwareBom(path: string, options: Object): Promise<Object>;
//# sourceMappingURL=firmwareBom.d.ts.map