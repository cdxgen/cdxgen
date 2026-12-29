// The firmware files that a Linux system loads into its devices, from
// /lib/firmware and /usr/lib/firmware.
//
// linux-firmware is one project and often one package, while its files come
// from many vendors with a version and a licence of their own. The files are
// grouped by the driver entries of WHENCE. Microcode files are opened by romi,
// which gives every update with the processors it is for.
//
// A file that a package owns is already in the BOM of a root filesystem, as a
// file component with its hash. When WHENCE does not describe such a file, the
// package gets a diagnostic with their number, and a component for each only
// in a deep scan: Ubuntu's linux-firmware has 6800 of them and no WHENCE. A
// file that no package owns always gets a component, up to a limit.

import "../core/directoryOrder.js";

import { createHash } from "node:crypto";
import { readdirSync } from "node:fs";
import { join } from "node:path";

import { hashRegularFile } from "../core/boundedFile.js";
import { resolveInRootfs } from "../core/rootfsLinks.js";
import {
  addFirmwareProperty,
  firmwareProperty,
  firmwareText,
} from "./firmwareModel.js";
import { readWhenceFiles } from "./linuxFirmwareWhence.js";
import { packageLicenses, statPath } from "./openwrtPackages.js";

const FIRMWARE_DIRS = ["usr/lib/firmware", "lib/firmware"];

const MAX_BLOBS = 50000;
const MAX_DEPTH = 12;
const MAX_BLOB_BYTES = 256 * 1024 * 1024;
const MAX_OCCURRENCES = 100;
const MAX_FILE_COMPONENTS = 500;
const MAX_DEEP_FILE_COMPONENTS = 20000;
const MAX_MICROCODE_FILES = 512;
const MAX_MICROCODE_COMPONENTS = 4096;
const MAX_SIGNATURES = 64;

const INTEL = { name: "Intel Corporation" };
const AMD = { name: "Advanced Micro Devices, Inc." };

/** Files next to the firmware that are texts about it. */
const isDocument = (name) =>
  /^(?:WHENCE|LICEN[CS]E|COPYING|NOTICE|README|GPL-|Makefile|check_whence)/i.test(
    name,
  );

// Firmware can be stored compressed, and WHENCE names the plain file.
const plainName = (path) => path.replace(/\.(?:xz|zst|gz)$/, "");

const digestOf = (...parts) =>
  createHash("sha256").update(parts.join("\0")).digest("hex");

/**
 * List the files below the firmware directories. A link is listed when it
 * leads to a file inside the root: distributions replace a second copy of a
 * file with a link. Linked directories are not entered.
 *
 * @param {string} rootDir Root filesystem
 * @returns {{blobs: Map<string, Object>, directories: string[], truncated:
 *   boolean}} Files by the name WHENCE gives them
 */
function listBlobs(rootDir) {
  const blobs = new Map();
  const directories = [];
  const seen = new Set();
  let truncated = false;
  for (const directory of FIRMWARE_DIRS) {
    const start = resolveInRootfs(rootDir, directory);
    // With a merged /usr both names are one directory.
    if (!start || seen.has(start)) {
      continue;
    }
    seen.add(start);
    directories.push(directory);
    const pending = [{ host: start, path: "", depth: 0 }];
    while (pending.length) {
      const { host, path, depth } = pending.pop();
      let names;
      try {
        names = readdirSync(host).sort();
      } catch {
        continue;
      }
      for (const name of names) {
        const relativePath = path ? `${path}/${name}` : name;
        const location = `/${directory}/${relativePath}`;
        let file = join(host, name);
        let stats = statPath(file);
        const isLink = Boolean(stats?.isSymbolicLink());
        if (isLink) {
          file = resolveInRootfs(rootDir, location);
          stats = file && statPath(file);
        } else if (stats?.isDirectory()) {
          if (depth < MAX_DEPTH) {
            pending.push({ host: file, path: relativePath, depth: depth + 1 });
          } else {
            truncated = true;
          }
          continue;
        }
        const key = plainName(relativePath);
        if (!stats?.isFile() || isDocument(name) || blobs.has(key)) {
          continue;
        }
        if (blobs.size >= MAX_BLOBS) {
          return { blobs, directories, truncated: true };
        }
        blobs.set(key, { file, isLink, location, size: stats.size });
      }
    }
  }
  return { blobs, directories, truncated };
}

function identityEvidence(technique, confidence, value) {
  return [
    { field: "name", confidence, methods: [{ technique, confidence, value }] },
  ];
}

function groupBy(items, keyOf) {
  const groups = new Map();
  for (const item of items) {
    const key = keyOf(item);
    const group = groups.get(key);
    if (group) {
      group.push(item);
    } else {
      groups.set(key, [item]);
    }
  }
  return groups;
}

// One component for the files of a driver entry that one package installed.
function driverComponent(rootDir, entry, files, owner) {
  const versions = [...new Set(files.map(({ version }) => version))];
  const hashOf = (blob) =>
    hashRegularFile(blob.file, MAX_BLOB_BYTES, rootDir) || "unknown";
  const component = {
    type: "firmware",
    name: entry.driver,
    "bom-ref": `linux-firmware:${digestOf(
      owner || "",
      entry.driver,
      ...files.map(({ blob }) => blob.location),
    ).slice(0, 32)}`,
    properties: [
      firmwareProperty("kind", "platform-blob"),
      firmwareProperty("format", "linux-firmware"),
      firmwareProperty(
        "size",
        files.reduce((total, { blob }) => total + blob.size, 0),
      ),
      firmwareProperty("fileCount", files.length),
    ],
    evidence: {
      identity: identityEvidence("manifest-analysis", 0.9, entry.source),
      occurrences: files.slice(0, MAX_OCCURRENCES).map(({ blob, version }) => {
        // The files of a package have file components with their hashes.
        const facts = [
          versions.length > 1 && version ? `version ${version}` : undefined,
          !owner && files.length > 1 ? `sha256 ${hashOf(blob)}` : undefined,
        ].filter(Boolean);
        return {
          location: firmwareText(blob.location),
          ...(facts.length ? { additionalContext: facts.join(", ") } : {}),
        };
      }),
    },
  };
  // Files of different versions have no version in common.
  if (versions.length === 1 && versions[0]) {
    component.version = versions[0];
  }
  if (entry.description) {
    component.description = entry.description;
  }
  const licenses = entry.licenses.flatMap((text) => packageLicenses(text));
  if (licenses.length) {
    // CycloneDX allows one expression or several licences, never both.
    const expression = licenses.find((license) => license.expression);
    component.licenses = expression ? [expression] : licenses;
  }
  if (files.length === 1) {
    const content = hashOf(files[0].blob);
    if (content !== "unknown") {
      component.hashes = [{ alg: "SHA-256", content }];
    }
  }
  return component;
}

// AMD writes family, model and stepping into the bits that CPUID returns.
function amdProcessor(signature) {
  const value = Number.parseInt(signature, 16);
  if (!Number.isSafeInteger(value)) {
    return undefined;
  }
  const family = ((value >> 8) & 0xf) + ((value >> 20) & 0xff);
  const model = ((value >> 4) & 0xf) | (((value >> 16) & 0xf) << 4);
  return [family, model, value & 0xf]
    .map((part) => part.toString(16).padStart(2, "0"))
    .join("-");
}

function isMicrocodeFile(path) {
  return /^(?:intel-ucode\/[0-9a-f]{2}-[0-9a-f]{2}-[0-9a-f]{2}(?:\.[a-z_]+)?|amd-ucode\/[\w.-]+\.bin)$/i.test(
    path,
  );
}

function microcodeComponent(node) {
  const { attributes = {} } = node;
  const isIntel = node.format === "intel-microcode";
  const level = isIntel ? attributes.revision : attributes.patchLevel;
  if (
    (!isIntel && node.format !== "amd-microcode-patch") ||
    typeof level !== "string" ||
    typeof node.sha256 !== "string"
  ) {
    return undefined;
  }
  const component = {
    type: "firmware",
    name: isIntel ? "Intel microcode" : "AMD microcode",
    version: firmwareText(level, 64),
    supplier: isIntel ? INTEL : AMD,
    "bom-ref": `linux-firmware:microcode:${firmwareText(node.sha256, 64)}`,
    hashes: [{ alg: "SHA-256", content: firmwareText(node.sha256, 64) }],
    properties: [
      firmwareProperty("kind", "microcode"),
      firmwareProperty("format", node.format),
      firmwareProperty("size", node.size),
    ],
    evidence: { occurrences: [] },
  };
  // One update serves several processors: Intel lists them in the update, AMD
  // in the table at the start of the file.
  const processors = isIntel
    ? [attributes, ...(attributes.extendedSignatures || [])]
    : [attributes.cpuid, ...(attributes.equivalentCpuIds || [])].map(
        (cpuid) => ({
          processorSignature: cpuid,
          familyModelStepping: amdProcessor(cpuid),
        }),
      );
  for (const processor of processors.slice(0, MAX_SIGNATURES)) {
    addFirmwareProperty(
      component,
      "processorSignature",
      processor?.processorSignature,
    );
    addFirmwareProperty(component, "cpu", processor?.familyModelStepping);
    addFirmwareProperty(component, "platformFlags", processor?.platformFlags);
  }
  return component;
}

/**
 * Open the microcode files with romi. The same Intel update is in the files of
 * several processors and becomes one component with every file as an
 * occurrence.
 *
 * @param {[string, Object][]} blobs Firmware files by name
 * @param {(file: string) => Object|undefined} romiScan Scanner
 * @param {(location: string) => string|undefined} ownerOf Package of a file
 * @returns {{found: {component: Object, owner?: string}[], described:
 *   Set<string>}} Updates, and the names of the files they came from
 */
function microcodeUpdates(blobs, romiScan, ownerOf) {
  const byRef = new Map();
  const described = new Set();
  const files = blobs.filter(
    ([path, blob]) => isMicrocodeFile(path) && !blob.isLink,
  );
  for (const [path, blob] of files.slice(0, MAX_MICROCODE_FILES)) {
    const report = romiScan(blob.file);
    for (const node of Array.isArray(report?.nodes) ? report.nodes : []) {
      const component = microcodeComponent(node);
      if (!component) {
        continue;
      }
      described.add(path);
      const known = byRef.get(component["bom-ref"]);
      if (!known && byRef.size >= MAX_MICROCODE_COMPONENTS) {
        continue;
      }
      const found = known || { component, owner: ownerOf(blob.location) };
      byRef.set(component["bom-ref"], found);
      const { occurrences } = found.component.evidence;
      if (
        occurrences.length < MAX_OCCURRENCES &&
        !occurrences.some(({ location }) => location === blob.location)
      ) {
        occurrences.push({
          location: blob.location,
          ...(Number.isSafeInteger(node.offset) ? { offset: node.offset } : {}),
        });
      }
    }
  }
  return { found: [...byRef.values()], described };
}

function fileComponent(rootDir, path, blob, diagnostic) {
  const content = hashRegularFile(blob.file, MAX_BLOB_BYTES, rootDir);
  const component = {
    type: "firmware",
    name: firmwareText(path, 512),
    "bom-ref": `linux-firmware:file:${digestOf(blob.location, content || "").slice(0, 32)}`,
    properties: [
      firmwareProperty("kind", "platform-blob"),
      firmwareProperty("format", "linux-firmware"),
      firmwareProperty("size", blob.size),
      firmwareProperty("diagnostic", diagnostic),
    ],
    evidence: {
      identity: identityEvidence("filename", 0.5, firmwareText(blob.location)),
      occurrences: [{ location: firmwareText(blob.location) }],
    },
  };
  if (content) {
    component.hashes = [{ alg: "SHA-256", content }];
  }
  return component;
}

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
export function linuxFirmwareComponents(
  rootDir,
  { romiScan, ownerOf = () => undefined, deep = false } = {},
) {
  const components = [];
  const nested = new Map();
  const diagnostics = new Map();
  const result = { components, dependencies: [], nested, diagnostics };
  const { blobs, directories, truncated } = listBlobs(rootDir);
  if (!blobs.size) {
    return result;
  }
  const add = (component, owner) => {
    if (!owner) {
      components.push(component);
    } else if (nested.has(owner)) {
      nested.get(owner).push(component);
    } else {
      nested.set(owner, [component]);
    }
  };
  const { entries, unread } = readWhenceFiles(rootDir, directories);
  const described = new Set();
  for (const entry of entries) {
    const files = [];
    for (const [path, version] of entry.files) {
      // Two WHENCE files, such as those of the AMD microcode, can describe the
      // same file. The first one counts.
      if (blobs.has(path) && !described.has(path)) {
        described.add(path);
        files.push({ blob: blobs.get(path), version });
      }
    }
    const byOwner = groupBy(files, ({ blob }) => ownerOf(blob.location));
    for (const [owner, owned] of byOwner) {
      add(driverComponent(rootDir, entry, owned, owner), owner);
    }
  }
  if (romiScan) {
    const updates = microcodeUpdates([...blobs], romiScan, ownerOf);
    for (const { component, owner } of updates.found) {
      add(component, owner);
    }
    for (const path of updates.described) {
      described.add(path);
    }
  }
  const reason = entries.length
    ? "in no entry of WHENCE"
    : unread.length
      ? "not described, because WHENCE could not be read"
      : "not described, because there is no WHENCE file";
  const remaining = [...blobs].filter(
    ([path, blob]) => !described.has(path) && !blob.isLink,
  );
  const limit = deep ? MAX_DEEP_FILE_COMPONENTS : MAX_FILE_COMPONENTS;
  const byOwner = groupBy(remaining, ([, blob]) => ownerOf(blob.location));
  let left = limit;
  for (const [owner, files] of byOwner) {
    const shown = owner && !deep ? [] : files.slice(0, left);
    left -= shown.length;
    for (const [path, blob] of shown) {
      add(
        fileComponent(
          rootDir,
          path,
          blob,
          `whence-missing: the file is ${reason}`,
        ),
        owner,
      );
    }
    const omitted = files.length - shown.length;
    if (!omitted) {
      continue;
    }
    const message = `whence-missing: ${omitted} firmware file${omitted === 1 ? " is" : "s are"} ${reason}`;
    if (owner) {
      diagnostics.set(owner, [message]);
    } else {
      components.push(summaryComponent(message, omitted));
    }
  }
  if (truncated) {
    components.push(
      summaryComponent(
        "limit-reached: the firmware directory has more files or levels than were read",
      ),
    );
  }
  return result;
}

// Holds what was left out when no package can carry the diagnostic.
function summaryComponent(diagnostic, fileCount) {
  const component = {
    type: "firmware",
    name: "linux-firmware",
    "bom-ref": `linux-firmware:summary:${digestOf(diagnostic).slice(0, 32)}`,
    properties: [
      firmwareProperty("kind", "platform-blob"),
      firmwareProperty("format", "linux-firmware"),
      firmwareProperty("diagnostic", diagnostic),
    ],
  };
  addFirmwareProperty(component, "fileCount", fileCount);
  return component;
}

/**
 * Put the firmware of each package below the package, in place.
 *
 * @param {Object[]} packages Components of the installed packages
 * @param {{nested: Map<string, Object[]>, diagnostics: Map<string, string[]>}}
 *   firmware Result of linuxFirmwareComponents
 * @returns {Object[]} Components whose package is not in the list
 */
export function nestLinuxFirmware(packages, { nested, diagnostics }) {
  const byRef = new Map(
    packages.map((component) => [component["bom-ref"], component]),
  );
  const orphans = [];
  for (const [owner, components] of nested) {
    const component = byRef.get(owner);
    if (component) {
      component.components = [...(component.components || []), ...components];
    } else {
      orphans.push(...components);
    }
  }
  for (const [owner, messages] of diagnostics) {
    for (const message of messages) {
      if (byRef.has(owner)) {
        addFirmwareProperty(byRef.get(owner), "diagnostic", message);
      }
    }
  }
  return orphans;
}
