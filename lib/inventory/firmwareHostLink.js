/**
 * Links the firmware of a host to the BOMs of firmware images.
 *
 * An HBOM states which firmware a host runs by its ESRT class GUID and
 * version. The BOM of an update capsule states the same pair for the image.
 * When the GUIDs are equal, the firmware component of the HBOM gets a BOM-Link
 * to the image, with a comment that says how the two versions compare.
 *
 * The BOMs are files that anybody can have written. Whatever goes from them
 * into the HBOM is checked or bounded here.
 */

import { realpathSync } from "node:fs";
import { basename } from "node:path";

import { readScanFile } from "../core/fs.js";
import { boundUntrustedName } from "../core/untrustedText.js";
import { isCycloneDxBom } from "./bomUtils.js";
import { flattenComponents, walkComponents } from "./componentTree.js";
import { loadBomForAnalysis } from "./cyclonedx20.js";
import { NETWORK_STACK_MODULES } from "./firmwareFacts.js";
import { firmwarePropertyValue } from "./firmwareModel.js";
import { firmwareTree } from "./firmwareView.js";
import { getPropertyValue } from "./inventoryStats.js";

/** Largest firmware image BOM that is read, in bytes. */
export const MAX_IMAGE_BOM_BYTES = 64 * 1024 * 1024;

/** Largest number of firmware image BOMs that are read for one HBOM. */
export const MAX_IMAGE_BOMS = 200;

/**
 * How every comment of a link starts. Rules HBS-007 and HBS-008 in
 * data/rules/hbom-security.yaml find the links by it.
 */
export const FIRMWARE_LINK_COMMENT = "Firmware image ";

const MAX_BOM_REF_LENGTH = 512;
const MAX_NAME_LENGTH = 120;
const MAX_LISTED_MODULES = 30;

const SERIAL_NUMBER =
  /^urn:uuid:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;
const GUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const NIL_GUID = "00000000-0000-0000-0000-000000000000";
const DECIMAL_VERSION = /^\d{1,20}$/;
// A module name that cannot be mistaken for a part of the sentence around it.
const PLAIN_NAME = /^[A-Za-z0-9_-]{1,64}$/;
// Characters that a bom-ref has no use for and that a reader cannot see.
const UNSEEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;

const NETWORK_MODULES = new Map(
  NETWORK_STACK_MODULES.map((name) => [name.toLowerCase(), name]),
);

function normalizeGuid(value) {
  const guid = String(value ?? "")
    .trim()
    .toLowerCase();
  return GUID.test(guid) && guid !== NIL_GUID ? guid : undefined;
}

function normalizeVersion(value) {
  const version = String(value ?? "").trim();
  return DECIMAL_VERSION.test(version) ? BigInt(version).toString() : undefined;
}

function shownName(value) {
  const name = boundUntrustedName(value);
  const short =
    name.length > MAX_NAME_LENGTH
      ? `${name.slice(0, MAX_NAME_LENGTH).replace(/\\(?:u[0-9a-f]{0,3})?$|[\uD800-\uDBFF]$/, "")}...`
      : name;
  return `'${short.replaceAll("'", "\\'")}'`;
}

/**
 * Build the BOM-Link of one component of a BOM.
 *
 * @param {Object} bom CycloneDX BOM that holds the component
 * @param {string} bomRef `bom-ref` of the component
 * @returns {string|undefined} `urn:cdx:<serial>/<version>#<bom-ref>`, or
 *   undefined when the BOM or the reference cannot be named that way
 */
export function bomLinkOf(bom, bomRef) {
  const serial = SERIAL_NUMBER.exec(
    typeof bom?.serialNumber === "string" ? bom.serialNumber : "",
  )?.[1];
  // The version of a BOM is 1 when the document does not state one.
  const version = bom?.version ?? 1;
  if (
    !serial ||
    !Number.isSafeInteger(version) ||
    version < 1 ||
    typeof bomRef !== "string" ||
    !bomRef.trim() ||
    bomRef.length > MAX_BOM_REF_LENGTH ||
    !bomRef.isWellFormed() ||
    UNSEEN.test(bomRef)
  ) {
    return undefined;
  }
  // encodeURI leaves `#` as it is, and a fragment cannot hold a second one.
  const fragment = encodeURI(bomRef).replaceAll("#", "%23");
  return `urn:cdx:${serial.toLowerCase()}/${version}#${fragment}`;
}

/**
 * Compare two firmware versions.
 *
 * @param {string|undefined} hostVersion Decimal version of the host
 * @param {string|undefined} imageVersion Decimal version of the image
 * @returns {"same"|"host-older"|"host-newer"|"unknown"} The result, which is
 *   `unknown` when one of the two is missing or not a decimal number
 */
export function compareFirmwareVersions(hostVersion, imageVersion) {
  const host = normalizeVersion(hostVersion);
  const image = normalizeVersion(imageVersion);
  if (host === undefined || image === undefined) {
    return "unknown";
  }
  if (host === image) {
    return "same";
  }
  return BigInt(host) < BigInt(image) ? "host-older" : "host-newer";
}

/** The components of an image, for a nested BOM and for a flattened one. */
function partsOf(node) {
  const parts = [];
  const pending = [...node.children];
  while (pending.length) {
    const next = pending.pop();
    parts.push(next.component);
    for (const child of next.children) {
      pending.push(child);
    }
  }
  return parts;
}

function networkModulesOf(parts) {
  const names = new Set();
  let unlisted = 0;
  for (const part of parts) {
    if (!["module", "data"].includes(firmwarePropertyValue(part, "kind"))) {
      continue;
    }
    const name = String(part.name ?? "").trim();
    const known = NETWORK_MODULES.get(name.toLowerCase());
    if (known) {
      names.add(known);
    } else if (firmwarePropertyValue(part, "edk2:package") === "NetworkPkg") {
      if (PLAIN_NAME.test(name)) {
        names.add(name);
      } else {
        unlisted++;
      }
    }
  }
  const sorted = [...names].sort();
  return {
    networkModules: sorted.slice(0, MAX_LISTED_MODULES),
    moreNetworkModules:
      unlisted + Math.max(0, sorted.length - MAX_LISTED_MODULES),
  };
}

/** Versions by GUID. A capsule can hold several payloads, each with its own. */
function esrtVersionsOf(image, parts) {
  const versions = new Map();
  for (const component of [image, ...parts]) {
    const guid = normalizeGuid(firmwarePropertyValue(component, "esrtGuid"));
    if (!guid) {
      continue;
    }
    if (!versions.has(guid)) {
      versions.set(guid, new Set());
    }
    const version = normalizeVersion(
      firmwarePropertyValue(component, "esrtVersion"),
    );
    if (version) {
      versions.get(guid).add(version);
    }
  }
  return versions;
}

/**
 * What a firmware image BOM says about its images, as far as a link needs it.
 *
 * @param {Object} bomJson BOM written by `cdxgen -t firmware`, at any version
 * @returns {{images: Object[], problems: string[]}} The images that can be
 *   linked, each with `name`, `url`, `versions` (a Map from a lower-case GUID
 *   to its decimal versions), `networkModules`, `moreNetworkModules` and
 *   `networkStack`, and the reasons why an image cannot be linked
 */
export function describeFirmwareImages(bomJson) {
  if (!isCycloneDxBom(bomJson)) {
    return { images: [], problems: ["is not a CycloneDX BOM"] };
  }
  const images = [];
  const problems = [];
  try {
    const { internalBom: bom } = loadBomForAnalysis(bomJson);
    const nodes = firmwareTree(bom).flatMap((root) => {
      const found = [];
      const pending = [root];
      while (pending.length) {
        const node = pending.pop();
        if (firmwarePropertyValue(node.component, "kind") === "image") {
          found.push(node);
        } else {
          pending.push(...node.children);
        }
      }
      return found;
    });
    for (const node of nodes) {
      const image = node.component;
      const parts =
        nodes.length === 1 && image === bom.metadata?.component
          ? flattenComponents([
              ...(image.components || []),
              ...(bom.components || []),
            ])
          : partsOf(node);
      const versions = esrtVersionsOf(image, parts);
      if (!versions.size) {
        continue;
      }
      const url = bomLinkOf(bom, image["bom-ref"]);
      if (!url) {
        problems.push(
          `cannot be linked, because the serial number, the version or the bom-ref of ${shownName(image.name)} is missing or not valid`,
        );
        continue;
      }
      images.push({
        name: String(image.name ?? ""),
        url,
        versions,
        networkStack: firmwarePropertyValue(image, "networkStack"),
        ...networkModulesOf(parts),
      });
    }
    if (!images.length && !problems.length) {
      problems.push("holds no firmware image with an ESRT GUID");
    }
  } catch {
    return { images: [], problems: ["could not be read as a firmware BOM"] };
  }
  return { images, problems };
}

/** The version that the ESRT states when it differs from the one of fwupd. */
function conflictingVersions(component) {
  const versions = [];
  for (const property of component.properties) {
    if (property?.name !== "cdx:hbom:esrtMismatch") {
      continue;
    }
    try {
      const mismatch = JSON.parse(property.value);
      if (mismatch?.property === "esrtVersion") {
        versions.push(normalizeVersion(mismatch.esrt));
      }
    } catch {
      // A value that is not JSON states no second version.
    }
  }
  return versions.filter(Boolean);
}

function describeComparison(link, host) {
  switch (link.comparison) {
    case "same":
      return `The host runs the same version, ${link.hostVersion}.`;
    case "host-older":
      return `The host runs version ${link.hostVersion}, which is older than version ${link.imageVersion} of the image.`;
    case "host-newer":
      return `The host runs version ${link.hostVersion}, which is newer than version ${link.imageVersion} of the image.`;
    default:
      if (host.conflicts.length) {
        return `The versions cannot be compared, because the sources of the host disagree on its version: ${[link.hostVersion, ...host.conflicts].join(" and ")}.`;
      }
      return `The versions cannot be compared, because ${link.hostVersion ? "the image" : "the host"} states no single decimal version.`;
  }
}

function describeNetworkStack({
  networkModules,
  moreNetworkModules,
  networkStack,
}) {
  if (networkModules.length || moreNetworkModules) {
    const names = networkModules.join(", ");
    const more = moreNetworkModules
      ? `${names ? " and " : ""}${moreNetworkModules} more`
      : "";
    return `Network stack modules in the image: ${names}${more}.`;
  }
  if (networkStack === "present") {
    return "The image has a network stack.";
  }
  return networkStack === "absent"
    ? "The image has no UEFI network stack."
    : "No network stack module was identified in the image, which does not show that it has none.";
}

function linkImage(host, image) {
  const versions = image.versions.get(host.guid);
  // Payloads for one GUID that differ in version leave open which one applies.
  const imageVersion = versions.size === 1 ? [...versions][0] : undefined;
  const results = new Set(
    [host.version, ...host.conflicts].map((version) =>
      compareFirmwareVersions(version, imageVersion),
    ),
  );
  const link = {
    url: image.url,
    imageName: image.name,
    hostVersion: host.version,
    imageVersion,
    comparison: results.size === 1 ? [...results][0] : "unknown",
    networkModules: image.networkModules,
  };
  link.comment = `${FIRMWARE_LINK_COMMENT}${shownName(image.name)} for ESRT GUID ${host.guid}. ${describeComparison(link, host)} ${describeNetworkStack(image)}`;
  return link;
}

/** Copy the HBOM along the path of each host and put its links there. */
function withReferences(hbom, hosts) {
  const linked = { ...hbom };
  for (const { path, links } of hosts) {
    let holder = linked;
    for (const [, index] of path.matchAll(/\[(\d+)\]/g)) {
      const copy = { ...holder.components[index] };
      holder.components = [...holder.components];
      holder.components[index] = copy;
      holder = copy;
    }
    const urls = new Set(links.map((link) => link.url));
    holder.externalReferences = [
      ...(holder.externalReferences || []).filter(
        (reference) => !(reference?.type === "bom" && urls.has(reference.url)),
      ),
      ...links.map(({ url, comment }) => ({ type: "bom", url, comment })),
    ];
  }
  return linked;
}

function linkImages(hbom, images) {
  const hosts = [];
  for (const { component, path } of walkComponents(hbom?.components)) {
    const guid = normalizeGuid(
      getPropertyValue(component, "cdx:hbom:esrtGuid"),
    );
    if (component.type !== "firmware" || !guid) {
      continue;
    }
    hosts.push({
      path,
      name: String(component.name ?? ""),
      guid,
      version: normalizeVersion(
        getPropertyValue(component, "cdx:hbom:esrtVersion"),
      ),
      conflicts: conflictingVersions(component),
    });
  }
  const byUrl = new Map();
  for (const image of images) {
    if (!byUrl.has(image.url)) {
      byUrl.set(image.url, image);
    }
  }
  for (const host of hosts) {
    host.links = [...byUrl.values()]
      .filter((image) => image.versions.has(host.guid))
      .map((image) => linkImage(host, image));
  }
  const matched = hosts.filter((host) => host.links.length);
  return {
    bomJson: matched.length ? withReferences(hbom, matched) : hbom,
    hosts: hosts.map(({ name, guid, version, links }) => ({
      name,
      guid,
      version,
      links,
    })),
  };
}

/**
 * Link the firmware components of an HBOM to the firmware images with the same
 * ESRT GUID. Neither the HBOM nor the image BOMs are changed.
 *
 * An empty `hosts` means that the HBOM states no ESRT GUID, so nothing is
 * known. A host without links has a GUID that none of the images has.
 *
 * @param {Object} hbom HBOM in the shape of CycloneDX 1.x
 * @param {Object[]} imageBoms Firmware image BOMs, at any version
 * @returns {{bomJson: Object, hosts: Object[], problems: string[]}} The HBOM
 *   with its links; for each firmware component its `name`, `guid`, `version`
 *   and `links`, each with `url`, `imageName`, `hostVersion`, `imageVersion`,
 *   `comparison`, `networkModules` and `comment`; and what is wrong with the
 *   image BOMs
 */
export function linkFirmwareImages(hbom, imageBoms) {
  const images = [];
  const problems = [];
  for (const [index, bom] of imageBoms.entries()) {
    const described = describeFirmwareImages(bom);
    images.push(...described.images);
    problems.push(
      ...described.problems.map(
        (problem) => `Firmware image BOM ${index + 1} ${problem}.`,
      ),
    );
  }
  return { ...linkImages(hbom, images), problems };
}

function readImageBom(file) {
  let content;
  try {
    // The user named this file, so a link that leads to it may be followed.
    content = readScanFile(realpathSync(file), MAX_IMAGE_BOM_BYTES);
  } catch {
    content = undefined;
  }
  if (!content) {
    return {
      problem: `could not be read, or is larger than ${MAX_IMAGE_BOM_BYTES / 1024 ** 2} MiB`,
    };
  }
  try {
    return { bom: JSON.parse(content.toString("utf8")) };
  } catch {
    return { problem: "is not JSON" };
  }
}

/**
 * Like {@link linkFirmwareImages}, for image BOMs in files. The files are read
 * one after the other, so that only one of them is in memory at a time.
 *
 * @param {Object} hbom HBOM in the shape of CycloneDX 1.x
 * @param {string[]} files Paths of firmware image BOMs in JSON
 * @returns {{bomJson: Object, hosts: Object[], problems: string[]}} As for
 *   {@link linkFirmwareImages}
 */
export function linkFirmwareImageFiles(hbom, files) {
  const images = [];
  const problems = [];
  if (files.length > MAX_IMAGE_BOMS) {
    problems.push(
      `Only the first ${MAX_IMAGE_BOMS} of ${files.length} firmware image BOMs were read.`,
    );
  }
  for (const file of files.slice(0, MAX_IMAGE_BOMS)) {
    const { bom, problem } = readImageBom(file);
    const described = problem
      ? { images: [], problems: [problem] }
      : describeFirmwareImages(bom);
    images.push(...described.images);
    problems.push(
      ...described.problems.map(
        (text) => `Firmware image BOM ${shownName(basename(file))} ${text}.`,
      ),
    );
  }
  return { ...linkImages(hbom, images), problems };
}

/**
 * Say in sentences why firmware of a host has no link to an image.
 *
 * @param {{hosts: Object[]}} result Answer of {@link linkFirmwareImages}
 * @returns {string[]} One line for each firmware without a link
 */
export function missingFirmwareLinks({ hosts }) {
  if (!hosts.length) {
    return [
      "The HBOM states no ESRT GUID for the firmware of this host, so it is unknown which firmware image it runs.",
    ];
  }
  return hosts
    .filter(({ links }) => !links.length)
    .map(
      ({ name, guid }) =>
        `No firmware image BOM has the ESRT GUID ${guid} of ${shownName(name)}.`,
    );
}
