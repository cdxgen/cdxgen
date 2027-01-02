// Reader of the packages that the PEAR and PECL installers put in a root file
// system. They keep a registry below the PHP library directory,
// `.registry/<name>.reg` for packages of pear.php.net and
// `.registry/.channel.<channel>/<name>.reg` for those of other channels. Each
// file is the description of the package in the format of PHP's serialize().

import { join } from "node:path";

import { readRegularFile } from "../core/boundedFile.js";
import { sanitizeBomText } from "../core/propertySanitizer.js";
import { tryBuildPurl } from "../inventory/purl.js";
import { parseSerializedPhp } from "../parsers/phpData.js";
import { describeInstalledPackages } from "./installedPackages.js";

const REGISTRY_FILE =
  /(?:^|\/)\.registry\/(?:\.channel\.[^/]{1,255}\/)?[^/]+\.reg$/;
// The directories that PHP loads extensions from: that of a build from source,
// named after the build options and the version of the API, that of Debian and
// Homebrew with the version alone, and that of Alpine and Fedora.
const EXTENSION_FILE =
  /(?:^|\/)(?:extensions\/(?:no-)?debug-(?:non-)?zts-\d{8}|(?:php|pecl)\/\d{8}|lib(?:32|64)?\/php[\d.]{0,8}\/modules)\/[^/]+\.so$/;
const MAX_EXTENSIONS = 4096;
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
 * @returns {{name: string, version: string, channel: string, license: (string|undefined), description: (string|undefined), needs: string[], extensions: string[]}|undefined}
 *   The package, with the keys of the packages it requires and the paths of its
 *   extensions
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
    extensions: extensionsOf(entry),
  };
}

// The installer adds to the description where it put each file. An extension has
// the role `ext`.
function extensionsOf(entry) {
  const files = entry.filelist;
  return (
    Object.values(files && typeof files === "object" ? files : {})
      .filter(
        (file) => file?.role === "ext" && typeof file.installed_as === "string",
      )
      .map((file) => file.installed_as.replace(/^\/+/, ""))
      // An entry cannot claim a file that is no extension.
      .filter((file) => EXTENSION_FILE.test(file))
  );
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
 * @returns {{components: Object[], dependencies: Object[], extensions: string[]}}
 *   Components, a dependency entry for each, and the paths of the extensions
 *   that they installed
 */
export function collectPearPackages(rootDir, files) {
  const packages = files
    .filter((path) => REGISTRY_FILE.test(path))
    .slice(0, MAX_PACKAGES)
    .map((file) => {
      const data = readRegularFile(
        join(rootDir, file),
        MAX_REGISTRY_BYTES,
        rootDir,
      );
      const found = data && packageOf(parseSerializedPhp(data));
      return (
        found && {
          ...found,
          purl: tryBuildPurl({
            type: "generic",
            namespace: found.channel,
            name: found.name,
            version: found.version,
          }),
          group: found.channel,
          properties: [{ name: "cdx:purl:proposedType", value: "pear" }],
          location: file,
          tree: file.slice(0, file.lastIndexOf("/.registry/") + 1),
          provides: [keyOf(found.channel, found.name)],
        }
      );
    })
    .filter(Boolean);
  return {
    ...describeInstalledPackages(packages, { acrossTrees: false }),
    extensions: packages.flatMap((found) => found.extensions),
  };
}

/**
 * The PHP extensions of a root file system that nothing describes. An extension
 * that was compiled without the PECL installer leaves no name or version, only
 * its file.
 *
 * @param {string[]} files listRootfsFiles() of it
 * @param {Iterable<string>} known Paths of files that are listed already or
 *   belong to a package, with or without a slash in front
 * @returns {string[]} Paths
 */
export function findUnnamedPhpExtensions(files, known) {
  const extensions = new Set(
    files.filter((file) => EXTENSION_FILE.test(file)).slice(0, MAX_EXTENSIONS),
  );
  if (extensions.size) {
    for (const path of known) {
      extensions.delete(path.replace(/^\/+/, ""));
    }
  }
  return [...extensions];
}
