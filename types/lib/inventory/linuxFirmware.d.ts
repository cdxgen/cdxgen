import "../core/directoryOrder.js";
/**
 * Describe the device firmware in a root filesystem.
 *
 * @param {string} rootDir Root filesystem
 * @param {Object} [options] Options
 * @param {(file: string) => Object|undefined} [options.romiScan] Returns the
 *   romi report of a file, or undefined. Without it, microcode is described as
 *   far as WHENCE does.
 * @param {(location: string) => string|undefined} [options.ownerOf] bom-ref of
 *   the package that installed a file
 * @param {boolean} [options.deep] Whether the files of packages that WHENCE
 *   does not describe get a component each
 * @returns {{components: Object[], dependencies: Object[], nested:
 *   Map<string, Object[]>, diagnostics: Map<string, string[]>}} `components`
 *   are those that belong to no package. `nested` has the others by the
 *   bom-ref of their package, and `diagnostics` what was left out of each.
 *   There are no dependencies, since a package contains its firmware.
 */
export declare function linuxFirmwareComponents(rootDir: string, { romiScan, ownerOf, deep }?: {
    romiScan?: (file: string) => Object | undefined;
    ownerOf?: (location: string) => string | undefined;
    deep?: boolean;
}): {
    components: Object[];
    dependencies: Object[];
    nested: Map<string, Object[]>;
    diagnostics: Map<string, string[]>;
};
/**
 * Put the firmware of each package below the package, in place.
 *
 * @param {Object[]} packages Components of the installed packages
 * @param {{nested: Map<string, Object[]>, diagnostics: Map<string, string[]>}}
 *   firmware Result of linuxFirmwareComponents
 * @returns {Object[]} Components whose package is not in the list
 */
export declare function nestLinuxFirmware(packages: Object[], { nested, diagnostics }: {
    nested: Map<string, Object[]>;
    diagnostics: Map<string, string[]>;
}): Object[];
//# sourceMappingURL=linuxFirmware.d.ts.map