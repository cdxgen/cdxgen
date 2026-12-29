/**
 * Views of a firmware BOM for the `.firmware*` commands of cdxi.
 *
 * Every function returns text or table rows and prints nothing. The names in
 * a firmware BOM were chosen by whoever built the image, so each value goes
 * through boundUntrustedName(), which writes control, bidirectional and
 * invisible characters as `\u` escapes.
 */
/**
 * Write a number of bytes in KiB, MiB or GiB.
 *
 * @param {string|number|undefined} size Size in bytes
 * @returns {string} For example `2 MiB`, or "" when the size is not a number
 */
export declare function formatFirmwareSize(size: string | number | undefined): string;
/**
 * Whether a BOM describes firmware images.
 *
 * @param {Object} bom CycloneDX BOM
 * @returns {boolean} true when a component is a firmware image or a part of one
 */
export declare function isFirmwareBom(bom: Object): boolean;
/**
 * Put the components of a firmware BOM into a tree. A part goes below the
 * component that `cdx:firmware:container` names, so the tree is the same for
 * a BOM whose components were flattened. A component without that property
 * stays below the component that it is nested in.
 *
 * @param {Object} bom CycloneDX BOM
 * @returns {{component: Object, children: Object[], parent?: Object}[]} The
 *   roots: the images, and parts whose container is not in the BOM
 */
export declare function firmwareTree(bom: Object): {
    component: Object;
    children: Object[];
    parent?: Object;
}[];
/**
 * Draw what the firmware images of a BOM contain, with the size, compression
 * and identity of each part. A part that was not read is marked `NOT READ`.
 *
 * @param {Object} bom CycloneDX BOM
 * @param {{unicode?: boolean}} [options] `unicode: false` draws in ASCII
 * @returns {string[]} Lines
 */
export declare function firmwareTreeLines(bom: Object, { unicode }?: {
    unicode?: boolean;
}): string[];
/**
 * List the executable modules of the images in a BOM.
 *
 * @param {Object} bom CycloneDX BOM
 * @param {string} [filter] Part of a name or of a GUID, in any case
 * @returns {{rows: string[][], total: number, complete: boolean}} Table rows
 *   with the heading first, the number of modules in the BOM, and whether
 *   every image was read completely
 */
export declare function firmwareModules(bom: Object, filter?: string): {
    rows: string[][];
    total: number;
    complete: boolean;
};
/**
 * List what the SBOM documents inside the images say, and which part of the
 * image each entry describes.
 *
 * @param {Object} bom CycloneDX BOM
 * @returns {{rows: string[][], documents: number}} Table rows with the heading
 *   first, and the number of embedded SBOM documents and tags
 */
export declare function firmwareEmbeddedSboms(bom: Object): {
    rows: string[][];
    documents: number;
};
/**
 * List the Secure Boot variables of the images and the certificates in them.
 *
 * @param {Object} bom CycloneDX BOM
 * @returns {{variables: string[][], certificates: string[][]}} Rows of the two
 *   tables, each with its heading first
 */
export declare function firmwareKeys(bom: Object): {
    variables: string[][];
    certificates: string[][];
};
//# sourceMappingURL=firmwareView.d.ts.map