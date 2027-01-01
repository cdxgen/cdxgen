import "../core/directoryOrder.js";
/**
 * Split a `<name>-<version>_<revision>`, which xbps calls a pkgver.
 *
 * @param {string|undefined} pkgver Name and version
 * @returns {{name: string, version: string}|undefined} Its parts, or undefined
 *   when it is none
 */
export declare function splitPkgver(pkgver: string | undefined): {
    name: string;
    version: string;
} | undefined;
/**
 * The package name in a dependency: `glibc>=2.41_1`, `foo-1.0_1`, `foo<2` or
 * the shell pattern `foo-[0-9]*`.
 *
 * @param {string} dependency Entry of `run_depends`
 * @returns {string} Package name, possibly empty
 */
export declare function xbpsDependencyName(dependency: string): string;
/**
 * The paths in a `.<name>-files.plist`: files, links and configuration files.
 *
 * @param {string} text Text of the property list
 * @param {number} [maxFiles] Most paths to return
 * @returns {string[]} Absolute paths, without the directories
 */
export declare function parseXbpsFiles(text: string, maxFiles?: number): string[];
/**
 * Read the packages that xbps installed in a root filesystem.
 *
 * The purl specification has no `xbps` type, and no proposal for one. A
 * package is therefore named with the registered `generic` type and the
 * distribution as the namespace, as the packages of opkg are, and carries
 * `cdx:purl:proposedType=xbps`. The generic type permits neither `arch` nor
 * `distro` as a qualifier, so both are properties.
 *
 * @param {string} rootDir Root filesystem
 * @returns {{components: Object[], dependencies: Object[], entries: Object[]}}
 *   One component and one dependency entry for each package. `entries` has the
 *   component, bom-ref, installed files and maintainer of every package.
 */
export declare function readXbpsInstalledDb(rootDir: string): {
    components: Object[];
    dependencies: Object[];
    entries: Object[];
};
//# sourceMappingURL=xbpsInstalledDb.d.ts.map