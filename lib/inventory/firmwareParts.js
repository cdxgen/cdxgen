/**
 * Decides which parts of a romi report are components of a firmware BOM, and
 * what kind of component each one is. Parts that are not components are
 * described on the component around them.
 */

import { readDebugPath } from "./firmwareEdk2.js";
import { nodesBelow, strongestIdentity } from "./firmwareReportIndex.js";

const INTEL = "Intel Corporation";
const AMD = "Advanced Micro Devices, Inc.";

/** FFS file types that hold code, with the component type they map to. */
const MODULE_FILE_TYPES = new Map(
  [
    "security-core",
    "pei-core",
    "dxe-core",
    "peim",
    "driver",
    "combined-peim-driver",
    "smm",
    "smm-core",
    "combined-smm-dxe",
    "standalone-mm",
    "standalone-mm-core",
  ].map((type) => [type, "device-driver"]),
);
MODULE_FILE_TYPES.set("application", "application");

const FILESYSTEM_FORMATS = new Set([
  "cpio",
  "cramfs",
  "erofs",
  "ext",
  "fat",
  "jffs2",
  "romfs",
  "squashfs",
  "tar",
  "ubifs",
  "yaffs2",
]);

const BOOTLOADER_FORMATS = new Set([
  "barebox",
  "grub",
  "op-tee",
  "opensbi",
  "skiboot",
  "u-boot",
]);

const DATA_FORMATS = new Set(["device-tree", "u-boot-env"]);

/** Containers of other parts, and their names when the image gives none. */
const REGION_FORMATS = new Map([
  ["amd-psp-directory", "PSP directory"],
  ["android-boot", "Android boot image"],
  ["csme-partition", "CSME partition"],
  ["fip", "Firmware image package"],
  ["fit", "Flattened image tree"],
  ["flash-region", "Flash region"],
  ["fmap", "Flash map"],
  ["fmap-area", "Flash map area"],
  ["fmp-payload", "Update payload"],
  ["gpt", "Disk"],
  ["intel-flash", "Intel flash image"],
  ["mbr", "Disk"],
  ["partition", "Partition"],
  ["trx", "TRX image"],
  ["ubi", "UBI image"],
  ["uefi-capsule", "UEFI capsule"],
  ["uimage", "U-Boot image"],
]);

const REGION_SUPPLIERS = new Map([
  ["amd-psp-directory", AMD],
  ["csme-partition", INTEL],
]);

const CBFS_BOOTLOADER_TYPES = new Set([
  "bootblock",
  "fit-payload",
  "legacy-stage",
  "payload",
  "stage",
]);
const CBFS_BLOB_TYPES = new Set([
  "amdfw",
  "efi",
  "fsp",
  "mbi",
  "mma",
  "mrc",
  "vsa",
]);
const CBFS_SKIPPED_TYPES = new Set([
  "cbfs-header",
  "deleted",
  "ecbfs-mcache",
  "empty",
]);

const FFS_SKIPPED_STATES = new Set([
  "deleted",
  "header-construction",
  "header-invalid",
  "header-valid",
]);

/** The compressed or nested kernel of an image that carries one. */
function kernelRelease(node, index) {
  for (const candidate of [
    node,
    ...nodesBelow(index, node.id, undefined, 200),
  ]) {
    if (candidate.format !== "linux-kernel") {
      continue;
    }
    const release =
      strongestIdentity(index, candidate.id)?.version ||
      candidate.attributes?.release ||
      `${candidate.attributes?.kernelVersion || ""}`.split(" ", 1)[0];
    if (release) {
      return release;
    }
  }
  return undefined;
}

/**
 * CPE of a Linux kernel or of U-Boot. The build suffix of a vendor, as in
 * `6.8.0-31-generic`, is left out, since no vulnerability record knows it.
 *
 * @param {"kernel"|"u-boot"} product What was found
 * @param {string|undefined} release Release the image states
 * @returns {string|undefined} CPE, or undefined without a usable version
 */
export function firmwareSoftwareCpe(product, release) {
  const match = /^v?(\d{1,5}(?:\.\d{1,5}){1,3})(?:-(rc\d{1,3}))?(?![\w.])/.exec(
    release || "",
  );
  if (!match) {
    return undefined;
  }
  const subject =
    product === "kernel" ? "o:linux:linux_kernel" : "a:denx:u-boot";
  return `cpe:2.3:${subject}:${match[1]}:${match[2] || "*"}:*:*:*:*:*:*`;
}

function platformBlob(name, supplier, version) {
  return { kind: "platform-blob", type: "firmware", name, supplier, version };
}

function describeUefiFile(node, index, holdsParts) {
  const { type, state, guid } = node.attributes || {};
  if (type === "pad" || type === "ffs-reserved") {
    return undefined;
  }
  if (FFS_SKIPPED_STATES.has(state)) {
    return undefined;
  }
  const identity = strongestIdentity(index, node.id);
  const name = identity?.name || node.name || guid;
  const moduleType = MODULE_FILE_TYPES.get(type);
  if (moduleType) {
    return { kind: "module", type: moduleType, name, identity };
  }
  // A file that only wraps a volume or a vendor blob is described by it.
  return holdsParts
    ? undefined
    : { kind: "data", type: "data", name, identity };
}

function describeExecutable(node, index) {
  const parent = index.nodes.get(node.parent);
  if (parent?.format === "ffs-section") {
    const type = parent.attributes?.type;
    if (type === "pe32" || type === "te" || type === "pic") {
      return undefined;
    }
  }
  const identity = strongestIdentity(index, node.id);
  const path = node.attributes?.path;
  // The drivers of an option ROM are only numbered by their container.
  const debugName = readDebugPath(node.attributes?.debugPath)
    .path?.split("/")
    .at(-1)
    .replace(/\.[A-Za-z0-9]{1,8}$/, "");
  return {
    kind: "module",
    type:
      node.attributes?.subsystem === "efi-application"
        ? "application"
        : "device-driver",
    name:
      identity?.name ||
      (typeof path === "string" ? path : undefined) ||
      debugName ||
      node.name ||
      "EFI executable",
    identity,
  };
}

function describeMicrocode(node, index) {
  const { attributes = {} } = node;
  const intel = node.format === "intel-microcode";
  const level = intel ? attributes.revision : attributes.patchLevel;
  if (level === undefined) {
    // A file of several updates: every update is a component of its own.
    return undefined;
  }
  const identity = strongestIdentity(index, node.id);
  return {
    kind: "microcode",
    type: "firmware",
    name: identity?.name || (intel ? "Intel microcode" : "AMD microcode"),
    version: level,
    supplier: intel ? INTEL : AMD,
    identity,
  };
}

function describeCsme(node, index) {
  let identity = strongestIdentity(index, node.id);
  if (!identity) {
    for (const partition of index.children.get(node.id) || []) {
      identity ??= strongestIdentity(index, partition.id);
    }
  }
  return {
    ...platformBlob(
      "Intel CSME",
      INTEL,
      identity?.version || node.attributes?.version,
    ),
    identity,
  };
}

function describeCbfsFile(node, holdsParts) {
  const type = node.attributes?.type;
  if (CBFS_SKIPPED_TYPES.has(type)) {
    return undefined;
  }
  const name = node.name || type || "coreboot file";
  if (CBFS_BOOTLOADER_TYPES.has(type)) {
    return { kind: "bootloader", type: "firmware", name };
  }
  if (CBFS_BLOB_TYPES.has(type)) {
    return platformBlob(name);
  }
  return holdsParts ? undefined : { kind: "data", type: "data", name };
}

function describeRegion(node, index) {
  const { attributes = {} } = node;
  // An area that holds one repeated byte is padding.
  if (attributes.fill !== undefined || attributes.empty === true) {
    return undefined;
  }
  const identity = strongestIdentity(index, node.id);
  return {
    kind: "region",
    type: "firmware",
    name:
      attributes.imageName ||
      (node.format === "amd-psp-directory" ? undefined : node.name) ||
      attributes.region ||
      REGION_FORMATS.get(node.format),
    version: identity?.version,
    supplier: REGION_SUPPLIERS.get(node.format),
    identity,
  };
}

/**
 * Describe the component that a node becomes.
 *
 * @param {Object} node Node of the report
 * @param {Object} index Index of the report
 * @param {boolean} holdsParts Whether a node below this one is a component
 * @returns {{kind: string, type: string, name: string, version?: string,
 *   supplier?: string, cpe?: string, identity?: Object}|undefined} The
 *   component, or undefined when the node is described on the one around it
 */
export function describeFirmwarePart(node, index, holdsParts) {
  const { format, attributes = {} } = node;
  if (node.kind === "entry" && DATA_FORMATS.has(format)) {
    // One of the files of a filesystem, which are not components.
    return undefined;
  }
  if (FILESYSTEM_FORMATS.has(format)) {
    return {
      kind: "filesystem",
      type: "firmware",
      name: node.name || attributes.label || format,
    };
  }
  if (BOOTLOADER_FORMATS.has(format)) {
    const identity = strongestIdentity(index, node.id);
    const version = identity?.version || attributes.version;
    return {
      kind: "bootloader",
      type: "firmware",
      name: identity?.name || format,
      version,
      cpe:
        format === "u-boot"
          ? firmwareSoftwareCpe("u-boot", version)
          : undefined,
      identity,
    };
  }
  if (REGION_FORMATS.has(format)) {
    return describeRegion(node, index);
  }
  switch (format) {
    case "ffs-file":
      return describeUefiFile(node, index, holdsParts);
    case "pe":
    case "te":
      return describeExecutable(node, index);
    case "uefi-volume":
      return {
        kind: "volume",
        type: "firmware",
        name: node.name || attributes.volumeName || "UEFI volume",
      };
    case "ubi-volume":
      return {
        kind: "volume",
        type: "firmware",
        name: node.name || "UBI volume",
      };
    case "cbfs": {
      const identity = strongestIdentity(index, node.id);
      return {
        kind: "volume",
        type: "firmware",
        name: identity?.name || node.name || "CBFS",
        version: identity?.version,
        identity,
      };
    }
    case "cbfs-file":
      return describeCbfsFile(node, holdsParts);
    case "intel-csme":
      return describeCsme(node, index);
    case "intel-fsp": {
      const identity = strongestIdentity(index, node.id);
      const amd = `${attributes.imageId || ""}`.startsWith("AMD");
      return {
        ...platformBlob(
          `${amd ? "AMD" : "Intel"} ${attributes.component || "FSP"}`,
          amd ? AMD : INTEL,
          identity?.version || attributes.imageRevision,
        ),
        identity,
      };
    }
    case "amd-psp":
      return platformBlob("AMD PSP", AMD);
    case "amd-psp-entry":
      return platformBlob(
        attributes.typeName || node.name || "PSP entry",
        AMD,
        attributes.version,
      );
    case "intel-microcode":
    case "amd-microcode":
    case "amd-microcode-patch":
      return describeMicrocode(node, index);
    case "option-rom":
    case "option-rom-image":
      return {
        kind: "option-rom",
        type: "firmware",
        name:
          attributes.vendorId && attributes.deviceId
            ? `Option ROM ${attributes.vendorId}:${attributes.deviceId}`
            : "Option ROM",
      };
    case "uefi-variables":
      return {
        kind: "variable-store",
        type: "data",
        name: "UEFI variable store",
      };
    case "u-boot-env":
      return { kind: "data", type: "data", name: "U-Boot environment" };
    case "device-tree":
      return {
        kind: "data",
        type: "data",
        name: node.name || attributes.model || "Device tree",
      };
    case "linux-kernel": {
      const version = kernelRelease(node, index);
      return {
        kind: "kernel",
        type: "operating-system",
        name: "linux",
        version,
        cpe: firmwareSoftwareCpe("kernel", version),
        identity: strongestIdentity(index, node.id),
      };
    }
    default:
      return describeUnnamed(node, index, holdsParts);
  }
}

/** Parts whose content is not a known format, but whose container names them. */
function describeUnnamed(node, index, holdsParts) {
  const { attributes = {} } = node;
  const container = index.nodes.get(node.parent)?.format;
  if (container === "fip" && attributes.typeUuid) {
    return {
      kind: "bootloader",
      type: "firmware",
      name: attributes.description || node.name || attributes.typeUuid,
    };
  }
  if (container === "fmp-payload" || holdsParts) {
    return undefined;
  }
  if (container === "fit" && attributes.imageType) {
    return {
      kind: "region",
      type: "firmware",
      name: node.name || attributes.imageType,
    };
  }
  if (
    attributes.partitionNumber !== undefined &&
    attributes.fill === undefined
  ) {
    return {
      kind: "region",
      type: "firmware",
      name: node.name || `partition ${attributes.partitionNumber}`,
    };
  }
  return undefined;
}

/**
 * Whether what lies below a component is part of it and has no component of
 * its own.
 *
 * @param {Object} node Node that is a component
 * @returns {(below: Object) => boolean} Whether a node below it can be one
 */
export function allowsPartsBelow(node) {
  // The compressed payload of a kernel is the same kernel again.
  if (node.format === "linux-kernel") {
    return (below) => FILESYSTEM_FORMATS.has(below.format);
  }
  return () => true;
}
