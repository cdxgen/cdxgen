import { Buffer } from "node:buffer";
/** The largest deps.json read, loose or inside a bundle. */
export declare const MAX_DEPS_JSON_BYTES: number;
/**
 * The smallest file that can be a bundle. The smallest host known, the one of
 * .NET 11 for 32-bit ARM, has about 20 KB before the files of the application.
 */
export declare const MIN_BUNDLE_BYTES: number;
export type OpenedFile = {
    /**
     * open file
     */
    fd: number;
    /**
     * size of the file
     */
    size: number;
    /**
     * bytes the caller lets this module read
     */
    budget: {
        left: number;
    };
};
export type BundledFile = {
    /**
     * path relative to the application
     */
    path: string;
    /**
     * where the file starts in the executable
     */
    offset: number;
    /**
     * size of the file
     */
    size: number;
    /**
     * bytes it takes in the executable, or 0
     * when it is not compressed. A number out of range is -1 in each of these
     */
    compressedSize: number;
};
export type DotnetBundle = {
    /**
     * parsed deps.json
     */
    depsJson?: Object;
    /**
     * files the manifest lists
     */
    files: BundledFile[];
    /**
     * why there is no depsJson, to follow the name of
     * the executable and a colon
     */
    problem?: string;
};
/**
 * Parse the bytes of a deps.json, which may start with a byte order mark.
 *
 * @param {Buffer} buffer bytes of the file
 * @returns {Object|undefined} parsed document
 */
export declare function parseDepsJson(buffer: Buffer): Object | undefined;
/**
 * Read the deps.json of a single-file .NET application.
 *
 * The file is untrusted and never run. An executable that is not such an
 * application costs a read of its headers and of its writable data.
 *
 * @param {string} absPath absolute path of the executable
 * @param {string} rootDir extracted root the file must stay under
 * @param {{left: number}} [budget] reduced by the number of bytes read
 * @returns {DotnetBundle|undefined} undefined when the file is not a bundle
 */
export declare function readDotnetBundle(absPath: string, rootDir: string, budget?: {
    left: number;
}): DotnetBundle | undefined;
/**
 * Read one file out of a single-file .NET application.
 *
 * @param {string} absPath absolute path of the executable
 * @param {string} rootDir extracted root the executable must stay under
 * @param {BundledFile} entry entry of the file in the bundle
 * @param {number} maxBytes largest file returned
 * @returns {Buffer|undefined} the content, or undefined when it is larger or
 *   does not match the entry
 */
export declare function readBundledFile(absPath: string, rootDir: string, entry: BundledFile, maxBytes: number): Buffer | undefined;
//# sourceMappingURL=dotnetBundle.d.ts.map