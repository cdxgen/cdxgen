/**
 * The purl types an OS scan builds from what a package manager reports.
 * deb, rpm, apk and alpm belong to a distro; brew, macports, snap and flatpak
 * belong to none. brew, macports, snap and flatpak are not purl-spec types;
 * cdx-purl builds them as it builds `pkg:chocolatey`.
 */
export declare const OS_PACKAGE_PURL_TYPES: Set<string>;
/**
 * Whether a purl type is one of the OS package managers handled here.
 *
 * @param {string|undefined} type Purl type
 * @returns {boolean} true for the types in OS_PACKAGE_PURL_TYPES
 */
export declare function isOsPackagePurlType(type: string | undefined): boolean;
/**
 * Whether a value names an architecture. rpm says `(none)` and trivy says
 * `None` for a package that has none, such as an rpm's `gpg-pubkey` key record;
 * neither is an architecture, and neither belongs in a purl.
 *
 * @param {string|undefined|null} arch Architecture as a package manager reports it
 * @returns {boolean} true for a real architecture
 */
export declare function isRealArchitecture(arch: string | undefined | null): boolean;
/**
 * The epoch of an OS package, as the `epoch` qualifier carries it.
 *
 * An rpm keeps its epoch in a field of its own. A deb keeps it in its version
 * (`2:93`), so the version is read first. Epoch 0 and no epoch are the same,
 * and apk and Homebrew packages have none.
 *
 * @param {{type: string, version?: string, epoch?: string|number}} pkg Package
 * @returns {string|undefined} The epoch without leading zeros, or undefined
 */
export declare function osPackageEpoch(pkg: {
    type: string;
    version?: string;
    epoch?: string | number;
}): string | undefined;
/**
 * The version an OS package carries on its component and in its purl.
 *
 * - rpm: `[epoch:]version-release`, the form the container scan writes. The
 *   purl spec keeps the epoch out of an rpm version, but the container scan
 *   puts it in the version as well as in the `epoch` qualifier, and an OBOM must
 *   name the package the same way.
 * - deb: the version exactly as dpkg reports it, epoch included.
 * - macports: `version_revision`, the form `port installed` prints.
 * - apk, alpm, brew, snap and flatpak: the version as it is. A pacman version
 *   already holds its epoch and release (`1:1.3.2-4`).
 *
 * @param {{type: string, version?: string, release?: string, epoch?: string|number, revision?: string|number}} pkg Package
 * @returns {string} The version, or an empty string when the package has none
 */
export declare function osPackageVersion(pkg: {
    type: string;
    version?: string;
    release?: string;
    epoch?: string | number;
    revision?: string | number;
}): string;
/**
 * Build the purl of an OS package.
 *
 * deb, rpm and apk purls take their vendor (`ubuntu`, `almalinux`, `alpine`,
 * `wolfi`) and the `distro` and `distro_name` qualifiers from the distro, plus
 * `arch` and `epoch` from the package. alpm purls take the vendor (`arch`,
 * `manjaro`) and `arch` only: that is all the alpm type defines, and an Arch
 * system is rolling, with no release to name. A qualifier with no value is
 * left out. brew, macports and snap purls carry neither vendor nor qualifiers;
 * a flatpak purl carries the `arch` and `branch` of the flatpak ref.
 *
 * @param {Object} pkg The package
 * @param {string} pkg.type One of OS_PACKAGE_PURL_TYPES
 * @param {string} pkg.name Package name; a flatpak's application ID
 * @param {string} [pkg.version] deb: the dpkg version. rpm: the version tag only. apk: version-rN. macports: the version without its revision.
 * @param {string} [pkg.release] rpm release tag
 * @param {string|number} [pkg.epoch] rpm epoch tag
 * @param {string|number} [pkg.revision] MacPorts revision
 * @param {string} [pkg.arch] Package architecture
 * @param {string} [pkg.branch] flatpak branch (`stable`, `48`)
 * @param {{namespace?: string, distroId?: string, distroName?: string}} [distro]
 *   What getDistroInfo() reports; read from the host's os-release when left out
 * @returns {string|null} The purl, or null when the parts do not form a valid one
 */
export declare function buildOsPackagePurl(pkg: {
    type: string;
    name: string;
    version?: string;
    release?: string;
    epoch?: string | number;
    revision?: string | number;
    arch?: string;
    branch?: string;
}, distro?: {
    namespace?: string;
    distroId?: string;
    distroName?: string;
}): string | null;
/**
 * Build the purl of a package that opkg installed.
 *
 * The purl specification has no `opkg` type: the proposal
 * (package-url/purl-spec pull request 279) is open and its qualifiers are not
 * agreed. The registered `yocto` type names recipes and layers, which an opkg
 * database does not record. The package is therefore named with the registered
 * `generic` type, with the distribution as the namespace, and the component
 * carries `cdx:purl:proposedType=opkg`. The generic type permits neither
 * `arch` nor `distro` as a qualifier, so both are component properties.
 *
 * The purl stays the same when `opkg` is registered later, because stored
 * BOMs and advisories refer to it. That is why the type is not looked up.
 *
 * @param {{name: string, version?: string}} pkg Package as opkg names it
 * @param {string} [namespace] Distribution id, such as `openwrt` or `poky`
 * @returns {string|null} The purl, or null when the parts do not form a valid one
 */
export declare function buildOpkgPackagePurl(pkg: {
    name: string;
    version?: string;
}, namespace?: string): string | null;
/**
 * Give the OS packages of a distro that trivy does not recognise the purl that
 * trivy gives those of any other distro, in place.
 *
 * Trivy knows a fixed list of os-release IDs. It reads the package database of
 * every other distro too, but names its packages with a UUID and no purl. The
 * vendor is the ID of the distro itself, or the namespace that
 * OS_NAMESPACE_ALIAS has for it, never its `ID_LIKE` parent, since the packages
 * are not the parent's. A package whose type or distro cannot be told
 * stays without a purl, and so does a package that is not an OS package.
 *
 * Docker Hardened Images (`ID=dhi`) hold packages of two vendors. Those that
 * Docker built get the namespace `dhi`, also when trivy took the image for
 * Debian and named them, and the others `alpine` or `debian`.
 *
 * @param {Object} bom CycloneDX document that trivy wrote for the filesystem
 * @param {string} rootDir Root filesystem that trivy scanned
 * @returns {void}
 */
export declare function addMissingOsPackagePurls(bom: Object, rootDir: string): void;
//# sourceMappingURL=osPackagePurl.d.ts.map