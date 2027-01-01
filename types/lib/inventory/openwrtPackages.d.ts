/**
 * The CPE of a package whose upstream project is known for certain.
 *
 * @param {Object} record Package record
 * @returns {string|undefined} CPE 2.3 name
 */
export declare function openWrtPackageCpe(record: Object): string | undefined;
/**
 * Turn the licence field of a package into CycloneDX licences. An SPDX id or
 * expression is used as such. OpenWrt lists several licences with blanks
 * between them and Yocto writes `&` and `|`; both are read when every id in
 * them is known. Anything else is kept as text.
 *
 * @param {string|undefined} text Licence field
 * @returns {Object[]|undefined} CycloneDX licences
 */
export declare function packageLicenses(text: string | undefined): Object[] | undefined;
/**
 * Read a `Depends` field: groups separated by commas, each with alternatives
 * separated by `|`.
 *
 * @param {string|undefined} text Field value
 * @returns {string[][]} Names of each group, in the order of preference
 */
export declare function parseOpkgDepends(text: string | undefined): string[][];
/**
 * Read the `D:` or `p:` field of an apk record, whose entries are separated by
 * blanks. An entry that starts with `!` is a conflict.
 *
 * @param {string|undefined} text Field value
 * @returns {string[][]} One group for each entry
 */
export declare function parseApkNames(text: string | undefined): string[][];
/**
 * Build the components and the dependency graph of the packages of one
 * database.
 *
 * @param {Object[]} records Package records; each gets its `ref`
 * @param {Object} context Facts all of them share
 * @param {string} context.database Path of the database in the filesystem
 * @param {string} [context.namespace] Distribution id
 * @param {(record: Object) => string|null} context.purlOf Purl of a record
 * @param {(record: Object) => Object[]} [context.propertiesOf] Properties of a record
 * @param {(record: Object) => Object[]|undefined} [context.licensesOf] CycloneDX
 *   licences of a record, when its licence field is not in the form of opkg or apk
 * @param {(record: Object) => string|undefined} [context.cpeOf] CPE of a
 *   record, when the names of OpenWrt and Yocto sources do not apply
 * @returns {{components: Object[], dependencies: Object[], entries: Object[]}}
 *   `entries` has the bom-ref, the installed files and the maintainer of every
 *   package
 */
export declare function buildPackageInventory(records: Object[], context: {
    database: string;
    namespace?: string;
    purlOf: (record: Object) => string | null;
    propertiesOf?: (record: Object) => Object[];
    licensesOf?: (record: Object) => Object[] | undefined;
    cpeOf?: (record: Object) => string | undefined;
}): {
    components: Object[];
    dependencies: Object[];
    entries: Object[];
};
/**
 * Read a shell-style file of assignments, such as `/etc/openwrt_release`.
 *
 * @param {string} rootDir Root filesystem
 * @param {string} location Path of the file below the root
 * @returns {Object<string, string>} Values by name; empty when there is no file
 */
export declare function readReleaseFile(rootDir: string, location: string): Record<string, string>;
/**
 * The text as a distribution id or version that a purl and a property can
 * hold.
 *
 * @param {string|undefined} text Text of a release file
 * @returns {string|undefined} Lower-case token, or undefined
 */
export declare function distroToken(text: string | undefined): string | undefined;
/**
 * The operating system a root filesystem says it holds. `os-release` comes
 * first, then OpenWrt's own file, `lsb-release` and the build information that
 * Yocto writes. `/etc/version` of Yocto holds a version and no name.
 *
 * @param {string} rootDir Root filesystem
 * @returns {{id?: string, version?: string, name?: string}} What is known
 */
export declare function readRootfsIdentity(rootDir: string): {
    id?: string;
    version?: string;
    name?: string;
};
/**
 * Whether a root filesystem is OpenWrt or one of the systems built on it.
 *
 * @param {string} rootDir Root filesystem
 * @returns {boolean} true when a release file says so
 */
export declare function isOpenWrtRoot(rootDir: string): boolean;
/**
 * The facts of a path, or undefined where it cannot be read. The root of a scan
 * can be a file, and a link can lead through one, which `throwIfNoEntry` alone
 * does not cover.
 *
 * @param {string} path Host path
 * @returns {import("node:fs").Stats|undefined}
 */
export declare function statPath(path: string): import("node:fs").Stats | undefined;
/**
 * Whether a path of a root filesystem leads to a regular file inside it.
 *
 * @param {string} rootDir Root filesystem
 * @param {string} location Path below the root
 * @returns {boolean} false for a directory, a device and a link that leads out
 */
export declare function isRootfsFile(rootDir: string, location: string): boolean;
/**
 * Read the packages of an OpenWrt release that uses apk. OpenWrt keeps the
 * installed database at `/lib/apk/db/installed`, in the text format that
 * Alpine uses. Only the package files and the repository index have the format
 * of apk version 3. Trivy knows no OpenWrt release, so it gives these packages
 * no purl, and it drops every package whose version has a commit hash, such as
 * `2026.07.21~31cb3c89-r1`.
 *
 * @param {string} rootDir Root filesystem
 * @returns {{components: Object[], dependencies: Object[], entries: Object[]}}
 *   The packages, or empty lists when this is no such filesystem
 */
export declare function readOpenWrtApkDb(rootDir: string): {
    components: Object[];
    dependencies: Object[];
    entries: Object[];
};
//# sourceMappingURL=openwrtPackages.d.ts.map