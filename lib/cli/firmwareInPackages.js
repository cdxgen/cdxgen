/**
 * Finds the firmware images that the packages of an operating system install,
 * such as the UEFI builds of OVMF that a hypervisor starts its guests with.
 */

import "../core/directoryOrder.js";

import { readdirSync } from "node:fs";
import { basename, join } from "node:path";

import { compareCodeUnits } from "../core/compare.js";
import { detectFirmwareFormat } from "../inventory/firmwareDetect.js";
import { addFirmwareProperty } from "../inventory/firmwareModel.js";
import {
  findHostPathOwners,
  isPlainDirectory,
  listDirectory,
} from "../inventory/hostRuntimeProbe.js";
import { addTools, describeFirmware } from "./firmwareBom.js";
import { maxImageBytes } from "./firmwareInputs.js";

/** Directories that hold firmware images, by the directory around them. */
const FIRMWARE_DIRS = [
  [["lib"], /^firmware$/],
  [["usr", "lib"], /^(?:firmware|ipxe)$/],
  [
    ["usr", "share"],
    /^(?:AAVMF|OVMF|edk2.*|ipxe|ovmf|qemu|qemu-efi.*|seabios)$/,
  ],
];

/** Device firmware is in `lib/firmware` as well, under the suffix `.bin`. */
const IMAGE_NAMES = /\.(?:cap|fd|rom)$/i;
const MAX_DEPTH = 4;
const MAX_ENTRIES = 50_000;
const MAX_IMAGES = 200;

const PACKAGE_PURL = /^pkg:(?:apk|deb|rpm|alpm|opkg)\//;

function listImages(rootDir, options) {
  const images = [];
  let entries = 0;
  const visit = (segments, depth) => {
    let found;
    try {
      found = readdirSync(join(rootDir, ...segments), { withFileTypes: true });
    } catch {
      return;
    }
    found.sort((a, b) => compareCodeUnits(a.name, b.name));
    for (const entry of found) {
      if (++entries > MAX_ENTRIES || images.length >= MAX_IMAGES) {
        return;
      }
      const path = [...segments, entry.name];
      if (entry.isDirectory() && depth < MAX_DEPTH) {
        visit(path, depth + 1);
      } else if (entry.isFile() && IMAGE_NAMES.test(entry.name)) {
        const file = join(rootDir, ...path);
        const image = detectFirmwareFormat(file, { rootDir });
        if (image?.image && image.size <= maxImageBytes(options)) {
          images.push({ file, location: path.join("/"), format: image.format });
        }
      }
    }
  };
  for (const [around, names] of FIRMWARE_DIRS) {
    // With a merged /usr, /lib is a link and /usr/lib is searched instead.
    const isPlain = around.every((_name, index) =>
      isPlainDirectory(join(rootDir, ...around.slice(0, index + 1))),
    );
    if (!isPlain) {
      continue;
    }
    for (const name of listDirectory(join(rootDir, ...around))) {
      if (
        names.test(name) &&
        isPlainDirectory(join(rootDir, ...around, name))
      ) {
        visit([...around, name], 1);
      }
    }
  }
  return images;
}

/** Find the package component that installed a file. */
function ownerLookup(
  images,
  components,
  { rootDir, ownerByPath, executeOsQuery },
) {
  const byRef = new Map(
    components.map((component) => [component["bom-ref"], component]),
  );
  if (ownerByPath?.size) {
    return (location) => byRef.get(ownerByPath.get(location));
  }
  const byName = new Map();
  for (const component of components) {
    if (
      PACKAGE_PURL.test(component.purl || "") &&
      !byName.has(component.name)
    ) {
      byName.set(component.name, component);
    }
  }
  const { owners } = findHostPathOwners(
    { rootPath: rootDir, executeOsQuery },
    images.map(({ location }) => `/${location}`),
  );
  return (location) => byName.get(owners.get(`/${location}`)?.packageName);
}

/**
 * Describe the firmware images that packages installed, and nest each one in
 * the component of its package. An image without a known package is added
 * beside the packages.
 *
 * @param {Object[]} components Components of the operating system, changed in
 *   place
 * @param {{rootDir?: string, ownerByPath?: Map<string, string>,
 *   executeOsQuery?: Function}} system Root directory of the system, the
 *   bom-ref of the package that owns each path relative to it when that is
 *   known, and a function to ask the packages of this host
 * @param {Object} options CLI options
 * @returns {Promise<{count: number, dependencies: Object[], tools: Object[]}>}
 *   Number of images, and the dependencies and tools of their components
 */
export async function nestPackagedFirmware(components, system, options) {
  const rootDir = system.rootDir || "/";
  const images = listImages(rootDir, options);
  const dependencies = [];
  const tools = [];
  if (!images.length) {
    return { count: 0, dependencies, tools };
  }
  const ownerOf = ownerLookup(images, components, { ...system, rootDir });
  const known = new Map();
  for (const { file, location, format } of images) {
    const found = await describeFirmware(
      { file, name: basename(file), format },
      options,
    );
    const ref = found.image["bom-ref"];
    let image = known.get(ref);
    if (!image) {
      image = found.image;
      known.set(ref, image);
      if (found.components.length) {
        image.components = found.components;
      }
      dependencies.push(...found.dependencies);
      addTools(tools, found.tools);
      const owner = ownerOf(location);
      if (owner) {
        addFirmwareProperty(image, "container", owner["bom-ref"]);
        owner.components = [...(owner.components || []), image];
      } else {
        components.push(image);
      }
    }
    // The same build under several names is one image in several places.
    image.evidence ??= {};
    image.evidence.occurrences ??= [];
    image.evidence.occurrences.push({ location: `/${location}` });
  }
  return { count: known.size, dependencies, tools };
}
