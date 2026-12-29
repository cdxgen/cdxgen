/**
 * Bridge to romi, the firmware inspector of cdxgen-plugins-bin. This module is
 * the only place that starts it. No failure stops the BOM: each one is
 * returned with a code, and the caller states it on the image.
 *
 * The report is described by thirdparty/romi/JSON_ATTRIBUTE_REFERENCE.md in
 * cdxgen-plugins-bin.
 */
/**
 * Find the romi command. `ROMI_CMD` wins over the installed plugins.
 *
 * @returns {{command: string, version: string}|{failure: {code: string,
 *   message: string}}} The command and its version, or why there is none
 */
export declare function romiCommand(): {
    command: string;
    version: string;
} | {
    failure: {
        code: string;
        message: string;
    };
};
/**
 * Describe a firmware image.
 *
 * @param {string} file Path of the image
 * @param {{firmwareMaxDepth?: number, firmwareMaxBytes?: number}} [options]
 *   CLI options
 * @returns {{report: Object}|{failure: {code: string, message: string}}} A
 *   valid `romi/1` report, or why there is none
 */
export declare function romiScan(file: string, options?: {
    firmwareMaxDepth?: number;
    firmwareMaxBytes?: number;
}): {
    report: Object;
} | {
    failure: {
        code: string;
        message: string;
    };
};
/**
 * Describe a firmware image and write its filesystems and the SBOM documents
 * embedded in it below a directory. The `extractedTo` of a node is relative to
 * that directory.
 *
 * @param {string} file Path of the image
 * @param {string} destDir Directory that does not exist or is empty. The
 *   caller removes it.
 * @param {{firmwareMaxDepth?: number, firmwareMaxBytes?: number}} [options]
 *   CLI options
 * @returns {{report: Object}|{failure: {code: string, message: string}}} A
 *   valid `romi/1` report, or why there is none
 */
export declare function romiExtract(file: string, destDir: string, options?: {
    firmwareMaxDepth?: number;
    firmwareMaxBytes?: number;
}): {
    report: Object;
} | {
    failure: {
        code: string;
        message: string;
    };
};
//# sourceMappingURL=romi.d.ts.map