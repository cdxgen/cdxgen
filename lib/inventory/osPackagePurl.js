// The one place that decides what purl an operating-system package gets.
//
// A package found by `cdxgen -t docker <image>` and by `obom` run inside that
// image must be the same package, so the OBOM rows, the file-to-package
// resolver and the container scan all name a deb, an rpm or an apk package with
// the vendor and the qualifiers set here and in getDistroInfo(): `arch`,
// `distro`, `distro_name` and, when the package has one, `epoch`. A pacman
// package has the vendor and only the `arch` qualifier the alpm type defines.
// Homebrew, MacPorts and snap packages have no distro, so their purl is the
// name and the version; a flatpak adds the `arch` and `branch` of its ref.
//
// None of these purls has a subpath. A subpath names a path inside a package;
// the dpkg directory or the source rpm of a row is not one.

import { safeExistsSync } from "../core/fs.js";
import { rootfsReadPath } from "../core/rootfsLinks.js";
import { APK_INSTALLED_DB_PATHS } from "./apkInstalledDb.js";
import {
  getDistroInfo,
  isCleanDistroQualifier,
  readOsRelease,
} from "./osinfo.js";
import { parsePurlLoose, tryBuildPurl } from "./purl.js";

/**
 * The purl types an OS scan builds from what a package manager reports.
 * deb, rpm, apk and alpm belong to a distro; brew, macports, snap and flatpak
 * belong to none. brew, macports, snap and flatpak are not purl-spec types;
 * cdx-purl builds them as it builds `pkg:chocolatey`.
 */
export const OS_PACKAGE_PURL_TYPES = new Set([
  "deb",
  "rpm",
  "apk",
  "alpm",
  "brew",
  "macports",
  "snap",
  "flatpak",
]);

/**
 * Whether a purl type is one of the OS package managers handled here.
 *
 * @param {string|undefined} type Purl type
 * @returns {boolean} true for the types in OS_PACKAGE_PURL_TYPES
 */
export function isOsPackagePurlType(type) {
  return OS_PACKAGE_PURL_TYPES.has(type);
}

/**
 * Whether a value names an architecture. rpm says `(none)` and trivy says
 * `None` for a package that has none, such as an rpm's `gpg-pubkey` key record;
 * neither is an architecture, and neither belongs in a purl.
 *
 * @param {string|undefined|null} arch Architecture as a package manager reports it
 * @returns {boolean} true for a real architecture
 */
export function isRealArchitecture(arch) {
  const value = `${arch ?? ""}`.trim().toLowerCase();
  return value !== "" && value !== "(none)" && value !== "none";
}

function isDigits(text) {
  if (!text) {
    return false;
  }
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 48 || code > 57) {
      return false;
    }
  }
  return true;
}

// An epoch is a non-negative integer, and 0 is the same as none. Anything else
// ("", "(none)", "null") is no epoch.
function normaliseEpoch(value) {
  const text = `${value ?? ""}`.trim();
  if (!isDigits(text)) {
    return undefined;
  }
  const digits = text.replace(/^0+/, "");
  return digits || undefined;
}

// dpkg writes a version as [epoch:]upstream[-revision]. A colon is only ever an
// epoch's separator when what comes before it is all digits.
function debVersionEpoch(version) {
  const colon = version.indexOf(":");
  if (colon <= 0) {
    return undefined;
  }
  const prefix = version.slice(0, colon);
  return isDigits(prefix) ? prefix : undefined;
}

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
export function osPackageEpoch(pkg) {
  switch (pkg?.type) {
    case "rpm":
      return normaliseEpoch(pkg.epoch);
    case "deb": {
      const fromVersion = debVersionEpoch(`${pkg.version ?? ""}`);
      return fromVersion === undefined
        ? normaliseEpoch(pkg.epoch)
        : normaliseEpoch(fromVersion);
    }
    default:
      return undefined;
  }
}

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
export function osPackageVersion(pkg) {
  const version = `${pkg?.version ?? ""}`;
  if (!version) {
    return "";
  }
  switch (pkg.type) {
    case "rpm": {
      const release = `${pkg.release ?? ""}`;
      const evr = release ? `${version}-${release}` : version;
      const epoch = osPackageEpoch(pkg);
      return epoch ? `${epoch}:${evr}` : evr;
    }
    case "deb": {
      if (debVersionEpoch(version) !== undefined) {
        return version;
      }
      const epoch = normaliseEpoch(pkg.epoch);
      return epoch ? `${epoch}:${version}` : version;
    }
    case "macports": {
      // Revision 0 is a real revision: `port installed` prints `@3.6.0_0`.
      const revision = `${pkg.revision ?? ""}`.trim();
      return isDigits(revision) ? `${version}_${revision}` : version;
    }
    default:
      return version;
  }
}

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
export function buildOsPackagePurl(pkg, distro) {
  const type = pkg?.type;
  const name = `${pkg?.name ?? ""}`;
  if (!isOsPackagePurlType(type) || !name) {
    return null;
  }
  const version = osPackageVersion(pkg) || null;
  switch (type) {
    case "brew":
    case "macports":
    case "snap":
      return tryBuildPurl({ type, name, version });
    case "flatpak": {
      const qualifiers = {};
      if (isRealArchitecture(pkg.arch)) {
        qualifiers.arch = `${pkg.arch}`.trim();
      }
      const branch = `${pkg.branch ?? ""}`.trim();
      if (branch) {
        qualifiers.branch = branch;
      }
      return tryBuildPurl({
        type,
        name,
        version,
        qualifiers: Object.keys(qualifiers).length ? qualifiers : null,
      });
    }
    default:
      break;
  }
  const { namespace, distroId, distroName } = distro || getDistroInfo();
  if (!namespace) {
    return null;
  }
  const qualifiers = {};
  if (isRealArchitecture(pkg.arch)) {
    qualifiers.arch = `${pkg.arch}`.trim();
  }
  if (type !== "alpm") {
    if (isCleanDistroQualifier(distroId)) {
      qualifiers.distro = distroId;
    }
    if (isCleanDistroQualifier(distroName)) {
      qualifiers.distro_name = distroName;
    }
    const epoch = osPackageEpoch(pkg);
    if (epoch) {
      qualifiers.epoch = epoch;
    }
  }
  return tryBuildPurl({
    type,
    namespace,
    name,
    version,
    qualifiers: Object.keys(qualifiers).length ? qualifiers : null,
  });
}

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
export function buildOpkgPackagePurl(pkg, namespace) {
  if (!pkg?.name) {
    return null;
  }
  return tryBuildPurl({
    type: "generic",
    namespace: namespace || null,
    name: pkg.name,
    version: pkg.version || null,
  });
}

// os-release(5) allows lower-case letters, digits, ".", "_" and "-" in an ID.
// The file belongs to the scanned image, so nothing else reaches a namespace.
const SAFE_DISTRO_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;

// Docker publishes the advisories for the packages it builds for its hardened
// images under `pkg:apk/dhi/` and `pkg:deb/dhi/`. Such an image can also hold
// packages that Alpine or Debian built, whose advisories are those of Alpine or
// Debian. The maintainer in the package database tells the two apart. The trivy
// wrapper of cdxgen-plugins-bin follows the same rule in thirdparty/trivy/distro.go.
const DHI_ID = "dhi";
const DHI_MAINTAINER = "<dhi@docker.com>";
const DHI_UPSTREAM = { apk: "alpine", deb: "debian" };

function trivyProperty(component, name) {
  return component?.properties?.find(
    (property) => property?.name === `aquasecurity:trivy:${name}`,
  )?.value;
}

/**
 * The package type of a root filesystem that holds a dpkg or an apk database.
 *
 * @param {string} rootDir Root filesystem
 * @returns {string|undefined} `deb` or `apk`, or undefined when neither
 *   database is there, or both are
 */
function dpkgOrApk(rootDir) {
  const holds = (paths) =>
    paths.some((path) => safeExistsSync(rootfsReadPath(rootDir, path)));
  const isDeb = holds(["var/lib/dpkg/status", "var/lib/dpkg/status.d"]);
  const isApk = holds(APK_INSTALLED_DB_PATHS);
  if (isDeb === isApk) {
    return undefined;
  }
  return isDeb ? "deb" : "apk";
}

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
export function addMissingOsPackagePurls(bom, rootDir) {
  const distroId = `${readOsRelease(rootDir).ID || ""}`.toLowerCase();
  // `linux` is the ID of a system that does not say which distro it is, and
  // `constructor` would find the inherited property in the alias tables.
  if (
    !SAFE_DISTRO_ID.test(distroId) ||
    distroId === "linux" ||
    distroId in Object.prototype
  ) {
    return;
  }
  const components = bom?.components || [];
  // Trivy lists OS packages under an operating-system component and gives both
  // the same type: `none`, or the family it assumes from the apk repositories.
  const osTypes = new Set(
    components
      .filter((component) => trivyProperty(component, "Class") === "os-pkgs")
      .map((component) => trivyProperty(component, "Type")),
  );
  if (!osTypes.size) {
    return;
  }
  const { namespace } = getDistroInfo(rootDir);
  const databaseType = dpkgOrApk(rootDir);
  const purls = new Map();
  for (const component of components) {
    const isDockerBuild =
      distroId === DHI_ID &&
      `${component.supplier?.name ?? ""}`.endsWith(DHI_MAINTAINER);
    if (
      (component.purl && !isDockerBuild) ||
      !component.version ||
      !osTypes.has(trivyProperty(component, "PkgType"))
    ) {
      continue;
    }
    const [, epoch, version] = /^(?:(\d+):)?(.*)$/s.exec(component.version);
    // Only the ID of an rpm ends with the architecture:
    // `glibc@2.36-59.mga9.x86_64`. A gpg-pubkey has none and keeps the dot.
    const id = trivyProperty(component, "PkgID") || "";
    const rpmId = `${component.name}@${version}.`;
    const isRpm = id.startsWith(rpmId);
    const type = isRpm ? "rpm" : databaseType;
    if (!type) {
      continue;
    }
    const arch = isRpm
      ? id.slice(rpmId.length)
      : trivyProperty(component, "PackageArchitecture") ||
        parsePurlLoose(component.purl)?.qualifiers?.arch;
    const qualifiers = {
      ...(isRealArchitecture(arch) ? { arch } : {}),
      ...(epoch ? { epoch } : {}),
    };
    const purl = tryBuildPurl({
      type,
      namespace:
        distroId === DHI_ID && !isDockerBuild
          ? DHI_UPSTREAM[type] || namespace
          : namespace,
      name: component.name,
      version,
      qualifiers: Object.keys(qualifiers).length ? qualifiers : null,
    });
    if (purl) {
      // The stream of a Red Hat module, as the qualifier that trivy adds. The
      // rpm type does not define it, so the purl builder would reject it.
      const label = trivyProperty(component, "Modularitylabel");
      const ref = label
        ? `${purl}${purl.includes("?") ? "&" : "?"}modularitylabel=${encodeURIComponent(`${label}`.toWellFormed())}`
        : purl;
      purls.set(component["bom-ref"], ref);
      component.purl = ref;
      component["bom-ref"] = ref;
    }
  }
  for (const dependency of bom.dependencies || []) {
    dependency.ref = purls.get(dependency.ref) || dependency.ref;
    dependency.dependsOn = dependency.dependsOn?.map(
      (ref) => purls.get(ref) || ref,
    );
  }
}
