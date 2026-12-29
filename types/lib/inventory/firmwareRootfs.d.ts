import "../core/directoryOrder.js";
/**
 * Say what an extracted filesystem is.
 *
 * @param {string} rootDir Directory with the extracted files
 * @returns {{isRootfs: boolean, isOverlay: boolean, os: {id?: string, version?:
 *   string, name?: string}, properties: {name: string, value: string}[]}}
 *   `isRootfs` is true for a filesystem with programs or a package database,
 *   and `isOverlay` for a writable one that goes over a read-only root. The
 *   properties are the `cdx:firmware:` facts of the filesystem component. A
 *   fact that does not hold has no property.
 */
export declare function describeFirmwareRootfs(rootDir: string): {
    isRootfs: boolean;
    isOverlay: boolean;
    os: {
        id?: string;
        version?: string;
        name?: string;
    };
    properties: {
        name: string;
        value: string;
    }[];
};
//# sourceMappingURL=firmwareRootfs.d.ts.map