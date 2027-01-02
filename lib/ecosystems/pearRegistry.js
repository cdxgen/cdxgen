// Reader of the packages that the PEAR and PECL installers put in a root file
// system. They keep a registry below the PHP library directory,
// `.registry/<name>.reg` for packages of pear.php.net and
// `.registry/.channel.<channel>/<name>.reg` for those of other channels. Each
// file is the description of the package in the format of PHP's serialize().

import { join } from "node:path";

import { readRegularFile } from "../core/boundedFile.js";
import { sanitizeBomText } from "../core/propertySanitizer.js";
import { applyPurl, tryBuildPurl } from "../inventory/purl.js";
import { parseSerializedPhp } from "../parsers/phpData.js";

const REGISTRY_FILE =
  /(?:^|\/)\.registry\/(?:\.channel\.[^/]{1,255}\/)?[^/]+\.reg$/;
const MAX_REGISTRY_BYTES = 8 * 1024 * 1024;
const MAX_PACKAGES = 2048;
const DEFAULT_CHANNEL = "pear.php.net";
const PACKAGE_NAME = /^[A-Za-z][A-Za-z0-9_.]{0,127}$/;
const VERSION = /^[0-9A-Za-z][0-9A-Za-z.+~-]{0,63}$/;
const CHANNEL = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$/;

const textOf = (value) => {
  const text = typeof value === "object" ? value?._content : value;
  return typeof text === "string" && text.trim()
    ? sanitizeBomText(text.trim().slice(0, 1024))
    : undefined;
};

/**
 * Describe the package of one registry file, which follows version 2.0 or the
 * older version 1.0 of package.xml.
 *
 * @param {Object|undefined} entry Content of the file
 * @returns {{name: string, version: string, channel: string, license: (string|undefined), description: (string|undefined), needs: string[]}|undefined}
 *   The package, with the keys of the packages it requires
 */
function packageOf(entry) {
  const name = entry?.name ?? entry?.package;
  const version = entry?.version?.release ?? entry?.version;
  const channel = entry?.channel ?? DEFAULT_CHANNEL;
  if (
    typeof name !== "string" ||
    typeof version !== "string" ||
    typeof channel !== "string" ||
    !PACKAGE_NAME.test(name) ||
    !VERSION.test(version) ||
    !CHANNEL.test(channel)
  ) {
    return undefined;
  }
  // One requirement is stored by itself, several as a list.
  const required = entry.dependencies?.required?.package;
  const needs = (
    typeof required?.name === "string"
      ? [required]
      : Object.values(required || {})
  )
    .filter(
      (need) =>
        typeof need?.name === "string" &&
        typeof (need.channel ?? DEFAULT_CHANNEL) === "string",
    )
    .map((need) => keyOf(need.channel, need.name));
  return {
    name,
    version,
    channel,
    license: textOf(entry.license ?? entry.release_license),
    description: textOf(entry.summary),
    needs,
  };
}

// The installer ignores the case of names.
const keyOf = (channel, name) =>
  `${channel || DEFAULT_CHANNEL}/${name}`.toLowerCase();

/**
 * List the packages of the PEAR registries in a root file system.
 *
 * The purl specification has no `pear` type, so a package has the registered
 * `generic` type with its channel as the namespace, and
 * `cdx:purl:proposedType=pear`.
 *
 * @param {string} rootDir Root file system
 * @param {string[]} files listRootfsFiles() of it
 * @returns {{components: Object[], dependencies: Object[]}} Components, and a
 *   dependency entry for each
 */
export function collectPearPackages(rootDir, files) {
  const components = new Map();
  const edges = new Map();
  const registries = new Map();
  for (const file of files
    .filter((path) => REGISTRY_FILE.test(path))
    .slice(0, MAX_PACKAGES)) {
    const data = readRegularFile(
      join(rootDir, file),
      MAX_REGISTRY_BYTES,
      rootDir,
    );
    const found = data && packageOf(parseSerializedPhp(data));
    const purl =
      found &&
      tryBuildPurl({
        type: "generic",
        namespace: found.channel,
        name: found.name,
        version: found.version,
      });
    if (!purl) {
      continue;
    }
    const location = `/${file}`;
    const component = applyPurl(
      {
        type: "library",
        group: found.channel,
        name: found.name,
        version: found.version,
        description: found.description,
        license: found.license,
        scope: "required",
        properties: [
          { name: "internal:SrcFile", value: location },
          { name: "cdx:purl:proposedType", value: "pear" },
        ],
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
              concludedValue: location,
            },
          ],
          occurrences: [{ location }],
        },
      },
      purl,
    );
    const ref = component["bom-ref"];
    if (components.has(ref)) {
      components.get(ref).evidence.occurrences.push({ location });
    } else {
      components.set(ref, component);
      edges.set(ref, new Set());
    }
    const registry = file.slice(0, file.lastIndexOf("/.registry/") + 1);
    if (!registries.has(registry)) {
      registries.set(registry, new Map());
    }
    registries
      .get(registry)
      .set(keyOf(found.channel, found.name), { ref, needs: found.needs });
  }
  for (const installed of registries.values()) {
    for (const { ref, needs } of installed.values()) {
      for (const need of needs) {
        const target = installed.get(need)?.ref;
        if (target && target !== ref) {
          edges.get(ref).add(target);
        }
      }
    }
  }
  return {
    components: [...components.values()],
    dependencies: [...edges].map(([ref, dependsOn]) => ({
      ref,
      dependsOn: [...dependsOn].sort(),
    })),
  };
}
