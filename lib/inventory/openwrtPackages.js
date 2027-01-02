// What the opkg reader and the reader of OpenWrt's apk database share: the
// components of installed packages, the dependencies between them, their
// licences and the few CPEs that are known to be right. The readers of the
// pacman and xbps databases build their components here as well.
//
// The records come from files of a scanned image. Every value that reaches a
// component is stripped of control characters and bounded here.

import { lstatSync } from "node:fs";

import { readRegularTextFile } from "../core/boundedFile.js";
import { sanitizeBomText, sanitizeBomUrl } from "../core/propertySanitizer.js";
import { rootfsReadPath } from "../core/rootfsLinks.js";
import {
  APK_INSTALLED_DB_PATHS,
  readApkInstalledDb,
} from "./apkInstalledDb.js";
import { firmwareText } from "./firmwareModel.js";
import { readOsRelease } from "./osinfo.js";
import { buildOsPackagePurl } from "./osPackagePurl.js";
import {
  findLicenseId,
  isSpdxLicenseExpression,
  spdxLicenses,
} from "./spdx.js";

const MAX_RELEASE_FILE_BYTES = 64 * 1024;
const MAX_TEXT_LENGTH = 1024;
const MAX_LICENSE_LENGTH = 256;
// A virtual package can have many providers, and all of them are linked.
const MAX_PROVIDERS = 16;
const MAX_DEPENDS = 512;

/**
 * Packages whose upstream project has an entry in the National Vulnerability
 * Database, by the name of the source package in OpenWrt or Yocto. Each pair
 * was looked up in the CPE dictionary. A package that is not listed gets no
 * CPE.
 */
const UPSTREAM_CPES = {
  busybox: ["busybox", "busybox"],
  curl: ["haxx", "curl"],
  dnsmasq: ["thekelleys", "dnsmasq"],
  dropbear: ["dropbear_ssh_project", "dropbear_ssh"],
  e2fsprogs: ["e2fsprogs_project", "e2fsprogs"],
  glibc: ["gnu", "glibc"],
  hostapd: ["w1.fi", "hostapd"],
  iptables: ["netfilter", "iptables"],
  "json-c": ["json-c", "json-c"],
  "libjson-c": ["json-c", "json-c"],
  lua: ["lua", "lua"],
  mbedtls: ["trustedfirmware", "mbed_tls"],
  musl: ["musl-libc", "musl"],
  nginx: ["f5", "nginx"],
  openssl: ["openssl", "openssl"],
  openvpn: ["openvpn", "openvpn"],
  ppp: ["point-to-point_protocol_project", "point-to-point_protocol"],
  tcpdump: ["tcpdump", "tcpdump"],
  "wpa-supplicant": ["w1.fi", "wpa_supplicant"],
  wolfssl: ["wolfssl", "wolfssl"],
  zlib: ["zlib", "zlib"],
};

/**
 * The upstream version in a package version: `1.36.1` from `1.36.1-r2`, and
 * `6.6.73` from the version of the kernel package, which also has a hash. A
 * version that names a snapshot rather than a release gives nothing, because
 * no CPE has it.
 *
 * @param {string} version Package version
 * @param {boolean} [isKernel] Whether the package is the kernel
 * @returns {string|undefined} Release number of the upstream project
 */
function upstreamRelease(version, isKernel = false) {
  let release = `${version || ""}`;
  const tilde = release.indexOf("~");
  if (isKernel && tilde > 0) {
    release = release.slice(0, tilde);
  }
  release = release.replace(/-r?\d{1,9}$/, "");
  if (isKernel) {
    release = release.split("-", 1)[0];
  }
  return /^\d{1,9}(?:\.\d{1,9}){1,4}[a-z]?$/.test(release)
    ? release
    : undefined;
}

// OpenWrt names a source by the directory in its feed, Yocto by the recipe
// file: feeds/base/utils/busybox and busybox_1.36.1.bb.
function sourceNames(record) {
  const names = [];
  if (record.sourceName) {
    names.push(record.sourceName);
  }
  if (record.source) {
    const base = record.source.slice(record.source.lastIndexOf("/") + 1);
    names.push(base.endsWith(".bb") ? base.split("_", 1)[0] : base);
  }
  return names;
}

function isMuslUrl(url) {
  const host = URL.canParse(url) ? new URL(url).hostname : "";
  return host === "musl-libc.org" || host.endsWith(".musl-libc.org");
}

/**
 * The CPE of a package whose upstream project is known for certain.
 *
 * @param {Object} record Package record
 * @returns {string|undefined} CPE 2.3 name
 */
export function openWrtPackageCpe(record) {
  if (record.name === "kernel") {
    const release = upstreamRelease(record.version, true);
    return release
      ? `cpe:2.3:o:linux:linux_kernel:${release}:*:*:*:*:*:*:*`
      : undefined;
  }
  let pair;
  if (record.name === "libc" && isMuslUrl(record.url)) {
    pair = UPSTREAM_CPES.musl;
  } else if (record.name !== "hostapd-common") {
    // hostapd-common holds OpenWrt's own scripts.
    const known = sourceNames(record).find((name) =>
      Object.hasOwn(UPSTREAM_CPES, name),
    );
    pair = known
      ? record.name.startsWith("wpa-supplicant")
        ? UPSTREAM_CPES["wpa-supplicant"]
        : UPSTREAM_CPES[known]
      : undefined;
  }
  const release = pair ? upstreamRelease(record.version) : undefined;
  return release
    ? `cpe:2.3:a:${pair[0]}:${pair[1]}:${release}:*:*:*:*:*:*:*`
    : undefined;
}

/**
 * Turn the licence field of a package into CycloneDX licences. An SPDX id or
 * expression is used as such. OpenWrt lists several licences with blanks
 * between them and Yocto writes `&` and `|`; both are read when every id in
 * them is known. Anything else is kept as text.
 *
 * @param {string|undefined} text Licence field
 * @returns {Object[]|undefined} CycloneDX licences
 */
export function packageLicenses(text) {
  const value = firmwareText(text, MAX_LICENSE_LENGTH);
  if (!value) {
    return undefined;
  }
  const single = findLicenseId(value);
  if (spdxLicenses.includes(single)) {
    return [{ license: { id: single } }];
  }
  const expression = value.replaceAll("&", " AND ").replaceAll("|", " OR ");
  const words = expression.split(/[\s()]+/).filter(Boolean);
  const isOperator = (word) => ["AND", "OR", "WITH"].includes(word);
  const ids = words.filter((word) => !isOperator(word)).map(findLicenseId);
  if (ids.length && ids.every((id) => spdxLicenses.includes(id))) {
    if (ids.length === words.length) {
      return [...new Set(ids)].map((id) => ({ license: { id } }));
    }
    const normalized = expression
      .split(/([\s()]+)/)
      .map((part) =>
        !part || /^[\s()]+$/.test(part) || isOperator(part)
          ? part.replace(/\s+/g, " ")
          : findLicenseId(part),
      )
      .join("")
      .trim();
    if (isSpdxLicenseExpression(normalized)) {
      return [{ expression: normalized }];
    }
  }
  return [{ license: { name: sanitizeBomText(value) } }];
}

function dependencyName(text) {
  // `libfoo (>= 1.2)` in opkg, `libfoo>=1.2` or `libfoo~1.2` in apk.
  return text.trim().split(/[\s(<>=~]/, 1)[0];
}

/**
 * Read a `Depends` field: groups separated by commas, each with alternatives
 * separated by `|`.
 *
 * @param {string|undefined} text Field value
 * @returns {string[][]} Names of each group, in the order of preference
 */
export function parseOpkgDepends(text) {
  const groups = [];
  for (const part of `${text || ""}`.split(",", MAX_DEPENDS)) {
    const names = part.split("|").map(dependencyName).filter(Boolean);
    if (names.length) {
      groups.push(names);
    }
  }
  return groups;
}

/**
 * Read the `D:` or `p:` field of an apk record, whose entries are separated by
 * blanks. An entry that starts with `!` is a conflict.
 *
 * @param {string|undefined} text Field value
 * @returns {string[][]} One group for each entry
 */
export function parseApkNames(text) {
  return `${text || ""}`
    .split(/\s+/, MAX_DEPENDS)
    .filter((entry) => entry && !entry.startsWith("!"))
    .map((entry) => [dependencyName(entry)])
    .filter(([name]) => name);
}

/**
 * Link the installed packages. A dependency on a package that is not installed
 * gives no edge. A name that no package has is looked up among the names the
 * packages provide. Of several alternatives, the first that is installed
 * counts, and otherwise the first that another package provides.
 *
 * @param {Object[]} records Package records with `ref`, `depends`, `provides`
 * @returns {{ref: string, dependsOn: string[]}[]} One entry for each package
 */
function linkPackages(records) {
  const refsByName = new Map();
  const providers = new Map();
  for (const record of records) {
    refsByName.set(record.name, record.ref);
  }
  for (const record of records) {
    for (const [name] of record.provides || []) {
      const list = providers.get(name) || [];
      if (list.length < MAX_PROVIDERS && !list.includes(record.ref)) {
        list.push(record.ref);
      }
      providers.set(name, list);
    }
  }
  return records.map((record) => {
    const dependsOn = new Set();
    for (const names of record.depends || []) {
      const installed = names.find((name) => refsByName.has(name));
      const provided = names.find((name) => providers.has(name));
      const refs = installed
        ? [refsByName.get(installed)]
        : providers.get(provided) || [];
      for (const ref of refs) {
        dependsOn.add(ref);
      }
    }
    dependsOn.delete(record.ref);
    return { ref: record.ref, dependsOn: [...dependsOn].sort() };
  });
}

const isPrintableToken = (text) => /^[\x21-\x7e]{1,256}$/.test(text || "");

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
export function buildPackageInventory(records, context) {
  const components = [];
  const entries = [];
  const linked = [];
  const seen = new Set();
  for (const record of records) {
    // Neither opkg nor apk allows blanks or control characters in these.
    if (![record.name, record.version].every(isPrintableToken)) {
      continue;
    }
    const purl = context.purlOf(record);
    const ref = purl ? decodeURIComponent(purl) : undefined;
    if (!ref || seen.has(ref)) {
      continue;
    }
    seen.add(ref);
    record.ref = ref;
    linked.push(record);
    const component = {
      type: "library",
      group: context.namespace || "",
      name: record.name,
      version: record.version,
      purl,
      "bom-ref": ref,
      evidence: {
        identity: [
          {
            field: "purl",
            confidence: 1,
            methods: [
              {
                technique: "manifest-analysis",
                confidence: 1,
                value: context.database,
              },
            ],
          },
        ],
      },
    };
    const description = sanitizeBomText(
      firmwareText(record.description, MAX_TEXT_LENGTH),
    );
    if (description) {
      component.description = description;
    }
    const licenses = (
      context.licensesOf || (({ license }) => packageLicenses(license))
    )(record);
    if (licenses?.length) {
      component.licenses = licenses;
    }
    if (record.hashes?.length) {
      component.hashes = record.hashes;
    }
    const cpe = (context.cpeOf || openWrtPackageCpe)(record);
    if (cpe) {
      component.cpe = cpe;
    }
    const url = firmwareText(record.url, MAX_TEXT_LENGTH);
    if (/^https?:\/\/[^\s<>"]+$/i.test(url)) {
      component.externalReferences = [
        { type: "website", url: sanitizeBomUrl(url) },
      ];
    }
    const properties = (context.propertiesOf?.(record) || [])
      .map(({ name, value }) => ({
        name,
        value: sanitizeBomText(firmwareText(value, MAX_TEXT_LENGTH)),
      }))
      .filter(({ value }) => value);
    if (properties.length) {
      component.properties = properties;
    }
    components.push(component);
    entries.push({
      component,
      files: record.files || [],
      maintainer: firmwareText(record.maintainer, MAX_TEXT_LENGTH),
      ref,
    });
  }
  return { components, dependencies: linkPackages(linked), entries };
}

/**
 * Read a shell-style file of assignments, such as `/etc/openwrt_release`.
 *
 * @param {string} rootDir Root filesystem
 * @param {string} location Path of the file below the root
 * @returns {Object<string, string>} Values by name; empty when there is no file
 */
export function readReleaseFile(rootDir, location) {
  const values = Object.create(null);
  const text = readRegularTextFile(
    rootfsReadPath(rootDir, location),
    MAX_RELEASE_FILE_BYTES,
    rootDir,
  );
  for (const line of `${text || ""}`.split("\n")) {
    const separator = line.indexOf("=");
    const name = line.slice(0, Math.max(separator, 0)).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
      continue;
    }
    let value = line.slice(separator + 1).trim();
    if (
      value.length > 1 &&
      (value[0] === '"' || value[0] === "'") &&
      value.endsWith(value[0])
    ) {
      value = value.slice(1, -1);
    }
    values[name] = firmwareText(value, 256);
  }
  return values;
}

/**
 * The text as a distribution id or version that a purl and a property can
 * hold.
 *
 * @param {string|undefined} text Text of a release file
 * @returns {string|undefined} Lower-case token, or undefined
 */
export function distroToken(text) {
  const token = `${text || ""}`.trim().toLowerCase();
  return /^[a-z0-9][a-z0-9._+~-]{0,63}$/.test(token) ? token : undefined;
}

/**
 * The operating system a root filesystem says it holds. `os-release` comes
 * first, then OpenWrt's own file, `lsb-release` and the build information that
 * Yocto writes. `/etc/version` of Yocto holds a version and no name.
 *
 * @param {string} rootDir Root filesystem
 * @returns {{id?: string, version?: string, name?: string}} What is known
 */
export function readRootfsIdentity(rootDir) {
  const osRelease = readOsRelease(rootDir);
  const openWrt = readReleaseFile(rootDir, "etc/openwrt_release");
  const lsb = readReleaseFile(rootDir, "etc/lsb-release");
  const build = {
    ...readReleaseFile(rootDir, "etc/buildinfo"),
    ...readReleaseFile(rootDir, "etc/build"),
  };
  for (const [id, version, name] of [
    [osRelease.ID, osRelease.VERSION_ID, osRelease.PRETTY_NAME],
    [
      openWrt.DISTRIB_ID,
      openWrt.DISTRIB_RELEASE,
      openWrt.DISTRIB_DESCRIPTION || openWrt.DISTRIB_ID,
    ],
    [lsb.DISTRIB_ID, lsb.DISTRIB_RELEASE, lsb.DISTRIB_DESCRIPTION],
    [build.DISTRO, build.DISTRO_VERSION, undefined],
  ]) {
    if (distroToken(id)) {
      return {
        id: distroToken(id),
        version: distroToken(version),
        name: firmwareText(name, 256) || undefined,
      };
    }
  }
  const [line] = `${
    readRegularTextFile(
      rootfsReadPath(rootDir, "etc/version"),
      MAX_RELEASE_FILE_BYTES,
      rootDir,
    ) || ""
  }`.split("\n", 1);
  return { version: distroToken(line) };
}

/**
 * Whether a root filesystem is OpenWrt or one of the systems built on it.
 *
 * @param {string} rootDir Root filesystem
 * @returns {boolean} true when a release file says so
 */
export function isOpenWrtRoot(rootDir) {
  const release = readOsRelease(rootDir);
  return (
    `${release.ID || ""} ${release.ID_LIKE || ""}`
      .toLowerCase()
      .split(/\s+/)
      .includes("openwrt") ||
    Boolean(readReleaseFile(rootDir, "etc/openwrt_release").DISTRIB_ID)
  );
}

/**
 * The facts of a path, or undefined where it cannot be read. The root of a scan
 * can be a file, and a link can lead through one, which `throwIfNoEntry` alone
 * does not cover.
 *
 * @param {string} path Host path
 * @returns {import("node:fs").Stats|undefined}
 */
export function statPath(path) {
  try {
    return lstatSync(path, { throwIfNoEntry: false });
  } catch {
    return undefined;
  }
}

/**
 * Whether a path of a root filesystem leads to a regular file inside it.
 *
 * @param {string} rootDir Root filesystem
 * @param {string} location Path below the root
 * @returns {boolean} false for a directory, a device and a link that leads out
 */
export function isRootfsFile(rootDir, location) {
  return Boolean(statPath(rootfsReadPath(rootDir, location))?.isFile());
}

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
export function readOpenWrtApkDb(rootDir) {
  const location = isOpenWrtRoot(rootDir)
    ? APK_INSTALLED_DB_PATHS.find((path) => isRootfsFile(rootDir, path))
    : undefined;
  if (!location) {
    return { components: [], dependencies: [], entries: [] };
  }
  const { packages } = readApkInstalledDb({
    databaseFile: rootfsReadPath(rootDir, location),
    platform: "linux",
    relations: true,
    // Every file is wanted, since the scan tells owned files from others.
    wantedFiles: { has: () => true },
  });
  const { id, version } = readRootfsIdentity(rootDir);
  const namespace = id || "openwrt";
  const records = packages.map((pkg) => ({
    ...pkg,
    depends: parseApkNames(pkg.depends),
    provides: parseApkNames(pkg.provides),
    source: pkg.origin,
  }));
  return buildPackageInventory(records, {
    database: `/${location}`,
    namespace,
    purlOf: ({ name, version: packageVersion, arch }) =>
      buildOsPackagePurl(
        { type: "apk", name, version: packageVersion, arch },
        {
          namespace,
          distroId: version ? `${namespace}-${version}` : namespace,
        },
      ),
  });
}
