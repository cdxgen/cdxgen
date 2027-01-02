// The packages that pip, setuptools and other Python tools carry a copy of in a
// `_vendor` directory, installed or inside a wheel. Distributions keep wheels of
// pip and setuptools below /usr/share/python-wheels or ensurepip/_bundled, from
// which Python fills new virtual environments.

import { thoughtLog } from "../core/logger.js";
import { openZipArchive } from "../core/zipArchive.js";
import { parseBdistMetadata } from "./ecosystems.js";

const MAX_METADATA_BYTES = 5 * 1024 * 1024;
const MAX_LIST_BYTES = 1024 * 1024;
const MAX_TOTAL_BYTES = 32 * 1024 * 1024;
const MAX_VENDORED_PACKAGES = 1024;
const MAX_ENTRY_DEPTH = 16;
const PIN =
  /^\s{0,64}([A-Za-z0-9][\w.-]{0,127})\s{0,8}==\s{0,8}([\w.+!-]{1,128})/;
const OWN_METADATA = /^[^/]+\.dist-info\/METADATA$/;
const VENDOR_LIST = /(?:^|\/)_vendor\/(?:vendor|vendored)\.txt$/;
const VENDORED_METADATA =
  /(?:^|\/)_vendor\/(?:[^/]+\/)?[^/]+\.dist-info\/METADATA$/;

/**
 * List the packages that a `vendor.txt` pins and whose code is there. Most
 * copies have no metadata of their own. Distributions that remove the copies can
 * keep the file.
 *
 * @param {string} text Text of `_vendor/vendor.txt` or `vendored.txt`
 * @param {string} vendorFile Path of the file, for the evidence
 * @param {(module: string) => boolean} hasModule Whether a module, such as
 *   `pkg_resources` or `backports/tarfile`, is beside the file
 * @returns {Object[]} Components
 */
export function pinnedVendoredPackages(text, vendorFile, hasModule) {
  const pkgList = [];
  for (const line of text.split("\n")) {
    if (pkgList.length >= MAX_VENDORED_PACKAGES) {
      break;
    }
    const [, name, version] = PIN.exec(line) || [];
    if (!name) {
      continue;
    }
    // The only module of setuptools that pip carries is pkg_resources.
    const moduleName =
      name === "setuptools"
        ? "pkg_resources"
        : name.toLowerCase().replace(/-/g, "_");
    if (!hasModule(moduleName.split(".").join("/"))) {
      continue;
    }
    pkgList.push({
      name,
      version,
      properties: [{ name: "internal:SrcFile", value: vendorFile }],
      evidence: {
        identity: {
          field: "purl",
          confidence: 0.5,
          methods: [
            {
              technique: "manifest-analysis",
              confidence: 0.5,
              value: vendorFile,
            },
          ],
        },
      },
    });
  }
  return pkgList;
}

// Whether the archive holds a file that the RECORD of a package lists, other
// than those of the record itself. Without a RECORD there is no telling.
function holdsCode(record, baseDir, distInfo, names) {
  if (!record) {
    return true;
  }
  return record.split("\n").some((line) => {
    const file = line.split(",", 1)[0];
    return file && !file.startsWith(distInfo) && names.has(`${baseDir}${file}`);
  });
}

/**
 * List the package of a wheel and, when asked to, those it has a copy of. Only
 * packages whose files are in the wheel are listed.
 *
 * @param {string} wheel Absolute path of the wheel
 * @param {string} rootDir Directory that the wheel must be in
 * @param {boolean} withVendored Whether to list the copies too
 * @returns {Object[]|undefined} Components, or undefined when the file cannot be
 *   read as an archive
 */
export function readWheelPackages(wheel, rootDir, withVendored) {
  const archive = openZipArchive(wheel, rootDir, MAX_TOTAL_BYTES);
  if (!archive) {
    return undefined;
  }
  const pkgList = [];
  const addMetadata = (name) => {
    const text = archive.read(name, MAX_METADATA_BYTES);
    if (text) {
      pkgList.push(
        ...parseBdistMetadata(`${wheel}/${name}`, text).filter(
          (pkg) => pkg.name && pkg.version,
        ),
      );
    }
  };
  try {
    // Wheels can list their own metadata after that of the copies.
    const own = archive.names.find((name) => OWN_METADATA.test(name));
    if (own) {
      addMetadata(own);
    }
    if (!withVendored) {
      return pkgList;
    }
    // A name that leads out of the archive is no file of the wheel.
    const isPlain = (name) => {
      const parts = name.split("/");
      return (
        parts.length <= MAX_ENTRY_DEPTH &&
        !parts.some((part) => part === "" || part === "." || part === "..")
      );
    };
    const names = new Set(archive.names);
    const lists = [];
    const metadataFiles = [];
    for (const name of names) {
      if (VENDOR_LIST.test(name) && isPlain(name)) {
        lists.push(name);
      } else if (VENDORED_METADATA.test(name) && isPlain(name)) {
        metadataFiles.push(name);
      }
    }
    if (lists.length + metadataFiles.length > MAX_VENDORED_PACKAGES) {
      thoughtLog(
        `${wheel} has more copies of other packages than I read, so I am leaving some out.`,
      );
    }
    for (const name of lists.slice(0, MAX_VENDORED_PACKAGES)) {
      const baseDir = name.slice(0, name.lastIndexOf("/") + 1);
      const text = archive.read(name, MAX_LIST_BYTES);
      if (text) {
        pkgList.push(
          ...pinnedVendoredPackages(
            text,
            `${wheel}/${name}`,
            (module) =>
              names.has(`${baseDir}${module}.py`) ||
              names.has(`${baseDir}${module}/__init__.py`),
          ),
        );
      }
    }
    for (const name of metadataFiles.slice(0, MAX_VENDORED_PACKAGES)) {
      const distInfo = name.slice(0, name.lastIndexOf("/") + 1);
      const baseDir = distInfo.slice(
        0,
        distInfo.lastIndexOf("/", distInfo.length - 2) + 1,
      );
      if (
        holdsCode(
          archive.read(`${distInfo}RECORD`, MAX_LIST_BYTES),
          baseDir,
          distInfo.slice(baseDir.length),
          names,
        )
      ) {
        addMetadata(name);
      }
    }
    return pkgList;
  } finally {
    archive.close();
  }
}
