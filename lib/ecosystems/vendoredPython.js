// The packages that pip, setuptools and other Python tools carry a copy of in a
// `_vendor` directory, installed or inside a wheel. Distributions keep wheels of
// pip and setuptools below /usr/share/python-wheels or ensurepip/_bundled, from
// which Python fills new virtual environments.

import { Buffer } from "node:buffer";
import { closeSync, fstatSync, readSync } from "node:fs";
import { basename, join } from "node:path";

import { openRegularFile } from "../core/boundedFile.js";
import { getTmpDir, safeMkdtempSync, safeRmSync } from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { closeZip, openZip } from "../core/streamZip.js";
import { openZipArchive } from "../core/zipArchive.js";
import { applyPurl, pypiPurl } from "../inventory/purl.js";
import { parseBdistMetadata } from "./ecosystems.js";

const MAX_METADATA_BYTES = 5 * 1024 * 1024;
const MAX_LIST_BYTES = 1024 * 1024;
const MAX_TOTAL_BYTES = 32 * 1024 * 1024;
const MAX_VENDORED_PACKAGES = 1024;
const MAX_ENTRY_DEPTH = 16;
const PIN =
  /^\s{0,64}([A-Za-z0-9][\w.-]{0,127})\s{0,8}==\s{0,8}([\w.+!-]{1,128})/;
const MAX_WHEELS = 16;
const MAX_WHEEL_BYTES = 256 * 1024 * 1024;
const METADATA = /(?:^|\/)[^/]+\.dist-info\/METADATA$/;
const OWN_METADATA = /^[^/]+\.dist-info\/METADATA$/;
const PROGRAM = /(?:^|\/)[^/.]+$|\.(?:pyz|pex)$/;
const PROGRAM_DIRECTORY = /(?:^|\/)s?bin\/[^/]+$/;
const PYTHON_LINE = /^#![^\n]{0,256}\bpython[\d.]*\b/;
// Texts and data without an extension, such as LICENSE, of which images have many
const NO_PROGRAM =
  /(?:^|\/)(?:[A-Z\d_-]+|share\/(?:doc|licenses|locale|man|terminfo|zoneinfo)\/.*)$/;
const MAX_LINE_BYTES = 512;
const MAX_PROGRAMS = 1000;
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

// A name that leads out of the archive is no file of it.
function isPlain(name) {
  const parts = name.split("/");
  return (
    parts.length <= MAX_ENTRY_DEPTH &&
    !parts.some((part) => part === "" || part === "." || part === "..")
  );
}

// Whether the archive holds a file that the RECORD of a package lists, other
// than those of the record itself. Without a RECORD there is no telling.
function holdsCode(archive, names, metadataFile) {
  const distInfoDir = metadataFile.slice(0, metadataFile.lastIndexOf("/") + 1);
  const baseDir = distInfoDir.slice(
    0,
    distInfoDir.lastIndexOf("/", distInfoDir.length - 2) + 1,
  );
  const distInfo = distInfoDir.slice(baseDir.length);
  const record = archive.read(`${distInfoDir}RECORD`, MAX_LIST_BYTES);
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
      if (holdsCode(archive, names, name)) {
        addMetadata(name);
      }
    }
    return pkgList;
  } finally {
    archive.close();
  }
}

/**
 * List the Python packages in a jar. Java programs that run Python code, such as
 * Metabase, have them unpacked or as wheels.
 *
 * @param {string} jar Absolute path of the jar
 * @param {string} rootDir Directory that the jar must be in
 * @returns {Promise<Object[]>} Components with purls
 */
export async function readJarPythonPackages(jar, rootDir) {
  const archive = openZipArchive(jar, rootDir, MAX_TOTAL_BYTES);
  if (!archive) {
    return [];
  }
  const pkgList = [];
  let wheels;
  try {
    const names = new Set(archive.names.filter(isPlain));
    wheels = [...names].filter((name) => name.endsWith(".whl"));
    const metadataFiles = [...names].filter((name) => METADATA.test(name));
    for (const name of metadataFiles.slice(0, MAX_VENDORED_PACKAGES)) {
      const text =
        holdsCode(archive, names, name) &&
        archive.read(name, MAX_METADATA_BYTES);
      if (text) {
        pkgList.push(...parseBdistMetadata(`${jar}!/${name}`, text));
      }
    }
  } finally {
    archive.close();
  }
  if (wheels.length) {
    pkgList.push(...(await readPackedWheels(jar, wheels.slice(0, MAX_WHEELS))));
  }
  return pkgList
    .filter((pkg) => pkg.name && pkg.version)
    .map((pkg) => applyPurl(pkg, pypiPurl(pkg.name, pkg.version)));
}

// A program of any name, in any directory
function isPythonProgram(rootDir, file) {
  if (!PROGRAM.test(file) || NO_PROGRAM.test(file)) {
    return false;
  }
  const opened = openRegularFile(join(rootDir, file), rootDir);
  if (!opened) {
    return false;
  }
  try {
    if (
      !PROGRAM_DIRECTORY.test(file) &&
      !/\.p[^/]+$/.test(file) &&
      !(fstatSync(opened.fd).mode & 0o111)
    ) {
      return false;
    }
    const head = Buffer.alloc(MAX_LINE_BYTES);
    const length = readSync(opened.fd, head, 0, head.length, 0);
    return PYTHON_LINE.test(head.toString("latin1", 0, length));
  } catch {
    return false;
  } finally {
    closeSync(opened.fd);
  }
}

/**
 * List the packages in the Python programs of a root file system that are one
 * archive with a first line for the interpreter, as zipapp and PEX write them.
 *
 * @param {string} rootDir Root file system
 * @param {string[]} files listRootfsFiles() of it
 * @returns {Promise<{components: Object[], dependencies: Object[]}>}
 *   Components with purls, and a dependency entry for each
 */
export async function collectPythonPrograms(rootDir, files) {
  const components = new Map();
  const programs = files.filter((file) => isPythonProgram(rootDir, file));
  for (const file of programs.slice(0, MAX_PROGRAMS)) {
    const location = `/${file}`;
    for (const pkg of await readJarPythonPackages(
      join(rootDir, file),
      rootDir,
    )) {
      const known = components.get(pkg.purl);
      if (known) {
        known.evidence.occurrences.push({ location });
        continue;
      }
      components.set(pkg.purl, {
        ...pkg,
        properties: [{ name: "internal:SrcFile", value: location }],
        evidence: {
          identity: [
            {
              field: "purl",
              confidence: 1,
              methods: [
                {
                  technique: "manifest-analysis",
                  confidence: 1,
                  value: location,
                },
              ],
            },
          ],
          occurrences: [{ location }],
        },
      });
    }
  }
  return {
    components: [...components.values()],
    dependencies: [...components.values()].map((pkg) => ({
      ref: pkg["bom-ref"],
      dependsOn: [],
    })),
  };
}

// A wheel in a jar has to be a file of its own to be read.
async function readPackedWheels(jar, wheels) {
  const pkgList = [];
  const tempDir = safeMkdtempSync(join(getTmpDir(), "jar-wheels-"));
  if (!tempDir) {
    return pkgList;
  }
  let zip;
  try {
    zip = await openZip(jar);
    for (const [n, name] of wheels.entries()) {
      const entry = await zip.entry(name);
      if (!entry?.isFile || entry.size > MAX_WHEEL_BYTES) {
        continue;
      }
      const wheel = join(tempDir, `${n}-${basename(name)}`);
      await zip.extract(name, wheel);
      const packages = readWheelPackages(wheel, tempDir, true) ?? [];
      const place = (path) => path.replace(wheel, () => `${jar}!/${name}`);
      for (const pkg of packages) {
        for (const property of pkg.properties ?? []) {
          property.value = place(property.value);
        }
        for (const method of pkg.evidence?.identity?.methods ?? []) {
          method.value = place(method.value);
        }
        pkgList.push(pkg);
      }
    }
  } catch (_err) {
    thoughtLog(`I could not read the wheels in ${jar}.`);
  } finally {
    await closeZip(zip);
    safeRmSync(tempDir, { recursive: true, force: true });
  }
  return pkgList;
}
