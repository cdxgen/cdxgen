/**
 * Adds the packages of the root filesystems in a firmware image to the
 * component of their filesystem.
 */

import { realpathSync, statSync } from "node:fs";
import { join } from "node:path";

import { realPathWithin } from "../core/boundedFile.js";
import { isDeferredFailOnError } from "../core/deferredExit.js";
import { printErrorDetail } from "../core/toolOutput.js";
import { flattenComponents } from "../inventory/componentTree.js";
import { addFirmwareProperty } from "../inventory/firmwareModel.js";
import {
  addFirmwareDiagnostic,
  markFirmwareIncomplete,
} from "../inventory/firmwareReport.js";
import { describeFirmwareRootfs } from "../inventory/firmwareRootfs.js";
import { getOSPackages } from "../managers/binary.js";

const MAX_ROOT_FILESYSTEMS = 32;
const MAX_REWRITE_DEPTH = 24;

/**
 * Take the directory of an extracted tree out of every text of a value, so
 * that `/tmp/x/filesystems/0.1/etc/passwd` becomes `/etc/passwd`.
 *
 * @param {*} value Value to copy
 * @param {string[]} directories Paths under which the tree is known
 * @param {number} [depth] Nesting reached so far
 * @returns {*} Copy without the directories
 */
export function withoutTreePaths(value, directories, depth = 0) {
  if (typeof value === "string") {
    let text = value;
    for (const directory of directories) {
      text = text.replaceAll(directory, "");
    }
    return text;
  }
  if (!value || typeof value !== "object" || depth > MAX_REWRITE_DEPTH) {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => withoutTreePaths(item, directories, depth + 1));
  }
  if (value instanceof Set || value instanceof Map) {
    return undefined;
  }
  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => [
      key,
      withoutTreePaths(item, directories, depth + 1),
    ]),
  );
}

/** A copy of a value in which every known reference is the new one. */
function withNewRefs(value, refs) {
  if (typeof value === "string") {
    return refs.get(value) ?? value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => withNewRefs(item, refs));
  }
  return value && typeof value === "object"
    ? Object.fromEntries(
        Object.entries(value).map(([key, item]) => [
          key,
          withNewRefs(item, refs),
        ]),
      )
    : value;
}

/** The spellings of a directory, longest first. */
function directorySpellings(directory) {
  const names = new Set([directory, realpathSync(directory)]);
  for (const name of [...names]) {
    names.add(name.replaceAll("\\", "/"));
  }
  return [...names].sort((a, b) => b.length - a.length);
}

/**
 * Nest components in a filesystem. Two filesystems of an image can hold the
 * same package, so its bom-ref begins with that of the filesystem.
 *
 * @param {Object} filesystem Component of the filesystem, changed in place
 * @param {{components?: Object[], dependencies?: Object[]}} found Components
 *   and their dependencies
 * @param {string[]} directories Paths under which the filesystem was extracted
 * @returns {Object[]} The dependencies between the nested components
 */
export function nestInFilesystem(filesystem, found, directories) {
  const container = filesystem["bom-ref"];
  const refs = new Map();
  const nest = (component, around) => {
    const original = component["bom-ref"] || component.purl;
    const copy = withoutTreePaths(component, directories);
    if (original) {
      const base = `${container}/${withoutTreePaths(original, directories)}`;
      let ref = base;
      for (let suffix = 2; taken.has(ref); suffix++) {
        ref = `${base}#${suffix}`;
      }
      taken.add(ref);
      copy["bom-ref"] = ref;
      if (!refs.has(original)) {
        refs.set(original, ref);
      }
    }
    copy.properties = (copy.properties || []).filter(
      ({ name }) => name !== "cdx:firmware:container",
    );
    addFirmwareProperty(copy, "container", around);
    if (component.components?.length) {
      copy.components = component.components.map((inner) =>
        nest(inner, copy["bom-ref"] || around),
      );
    }
    return copy;
  };
  const taken = new Set(
    (filesystem.components || []).map((component) => component["bom-ref"]),
  );
  const nested = (found.components || []).map((component) =>
    nest(component, container),
  );
  for (const component of flattenComponents(nested)) {
    // A certificate names its key and its algorithms by their bom-refs.
    if (component.cryptoProperties) {
      component.cryptoProperties = withNewRefs(
        component.cryptoProperties,
        refs,
      );
    }
  }
  if (nested.length) {
    filesystem.components = [...(filesystem.components || []), ...nested];
  }
  const dependencies = [];
  for (const { ref, dependsOn, provides } of found.dependencies || []) {
    if (!refs.has(ref)) {
      continue;
    }
    const known = (list) => [
      ...new Set(
        (list || []).filter((to) => refs.has(to)).map((to) => refs.get(to)),
      ),
    ];
    const provided = known(provides);
    dependencies.push({
      ref: refs.get(ref),
      dependsOn: known(dependsOn),
      ...(provided.length ? { provides: provided } : {}),
    });
  }
  return dependencies;
}

/** The extracted filesystems of a report, with the component of each. */
function extractedFilesystems(report, byPath, extractedDir) {
  const found = [];
  const seen = new Set();
  for (const node of report.nodes) {
    const { path } = node.attributes || {};
    if (!path || !node.extractedTo || seen.has(node.parent)) {
      continue;
    }
    // Not every format has an entry for its root directory. The first entry
    // that was written tells where the root is.
    const inside = path === "/" ? "" : `/${path}`;
    if (!node.extractedTo.endsWith(inside)) {
      continue;
    }
    seen.add(node.parent);
    const root = node.extractedTo.slice(
      0,
      node.extractedTo.length - inside.length,
    );
    // The place comes from the report, so it is held to the extracted tree.
    const directory = realPathWithin(join(extractedDir, root), extractedDir);
    const component = byPath.get(node.id);
    if (directory && component && statSync(directory).isDirectory()) {
      found.push({ component, directory });
    }
  }
  return found;
}

/**
 * Describe the extracted filesystems of an image and add the packages of those
 * that are root filesystems.
 *
 * @param {Object} report romi report of the extraction
 * @param {{byPath: Map<string, Object>, extractedDir: string,
 *   options: Object}} context Components by node, the directory that romi
 *   wrote to and the CLI options
 * @param {{describe?: Function, packages?: Function}} [readers] Functions that
 *   read a filesystem
 * @returns {Promise<{dependencies: Object[], tools: Object[]}>} Dependencies
 *   of the packages and the tools that found them
 */
export async function addFilesystemPackages(
  report,
  { byPath, extractedDir, options },
  { describe = describeFirmwareRootfs, packages = getOSPackages } = {},
) {
  const dependencies = [];
  const tools = [];
  let roots = 0;
  for (const { component, directory } of extractedFilesystems(
    report,
    byPath,
    extractedDir,
  )) {
    const facts = describe(directory);
    const known = new Set(component.properties.map(({ name }) => name));
    component.properties.push(
      ...(facts.properties || []).filter(({ name }) => !known.has(name)),
    );
    if (!facts.isRootfs) {
      continue;
    }
    if (++roots > MAX_ROOT_FILESYSTEMS) {
      addFirmwareDiagnostic(
        component,
        "item-limit",
        `packages are read from ${MAX_ROOT_FILESYSTEMS} filesystems only`,
      );
      continue;
    }
    let inventory = {};
    try {
      inventory = await packages(directory, undefined, {
        ...options,
        allLayersExplodedDir: directory,
        exportData: undefined,
      });
    } catch (err) {
      if (isDeferredFailOnError(err)) {
        throw err;
      }
      printErrorDetail(err, options);
      addFirmwareDiagnostic(
        component,
        "packages-unread",
        "the package database of the filesystem could not be read",
      );
      markFirmwareIncomplete(byPath.get("0"));
    }
    if (
      inventory.osPackages &&
      !inventory.osPackages.some(({ purl }) => purl?.startsWith("pkg:"))
    ) {
      addFirmwareDiagnostic(
        component,
        "no-package-database",
        "the filesystem lists no installed packages, so its software is not described",
      );
    }
    dependencies.push(
      ...nestInFilesystem(
        component,
        {
          components: inventory.osPackages,
          dependencies: inventory.dependenciesList,
        },
        directorySpellings(directory),
      ),
    );
    tools.push(...(inventory.tools || []));
  }
  return { dependencies, tools };
}
