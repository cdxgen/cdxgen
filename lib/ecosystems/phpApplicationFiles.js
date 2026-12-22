/**
 * What the detection of self-hosted PHP applications and of WordPress share:
 * reading the files of a scanned tree, checking a version read from them and
 * building a component from one.
 *
 * The scanned tree is untrusted. Files are read as text and never run, only
 * regular files are read, each must resolve inside the root of the scan, and
 * wp-config.php, which holds credentials, is never opened.
 */

import { basename, relative, resolve, sep } from "node:path";

import {
  readRegularTextFile,
  readScanFileHead,
  realPathWithin,
} from "../core/boundedFile.js";
import { safeExistsSync } from "../core/fs.js";

export const APP_VERSION_SOURCE_PROPERTY = "cdx:php:appVersionSource";
const MAX_VERSION_FILE_BYTES = 64 * 1024;
const VERSION_PATTERN = /^[0-9][0-9A-Za-z.+_-]{0,63}$/;

/**
 * Check a version read from the scanned tree. Text that does not look like a
 * version is not one, and is never copied into the BOM.
 *
 * @param {unknown} value Candidate
 * @returns {string|undefined} The version, or undefined
 */
export function validApplicationVersion(value) {
  return typeof value === "string" && VERSION_PATTERN.test(value)
    ? value
    : undefined;
}

/**
 * The real path of a file of the scanned tree that may be read.
 *
 * @param {string} file Absolute path
 * @param {string} rootDir Root of the scan
 * @returns {string|undefined} Real path, or undefined
 */
function readablePath(file, rootDir) {
  if (!safeExistsSync(file)) {
    return undefined;
  }
  const realFile = realPathWithin(file, rootDir);
  return realFile && basename(realFile).toLowerCase() !== "wp-config.php"
    ? realFile
    : undefined;
}

/**
 * Read a file of the scanned tree when it is a regular file of at most
 * `maxBytes` that resolves inside `rootDir`.
 *
 * @param {string} file Absolute path
 * @param {string} rootDir Root of the scan
 * @param {number} [maxBytes] Largest file read
 * @returns {string|undefined} Text, or undefined
 */
export function readApplicationFile(
  file,
  rootDir,
  maxBytes = MAX_VERSION_FILE_BYTES,
) {
  const realFile = readablePath(file, rootDir);
  return realFile ? readRegularTextFile(realFile, maxBytes) : undefined;
}

/**
 * Read the start of a file of the scanned tree, whatever its size, under the
 * same rules.
 *
 * @param {string} file Absolute path
 * @param {string} rootDir Root of the scan
 * @param {number} maxBytes Number of bytes read at most
 * @returns {string|undefined} Text, or undefined
 */
export function readApplicationFileHead(file, rootDir, maxBytes) {
  const realFile = readablePath(file, rootDir);
  return realFile ? readScanFileHead(realFile, maxBytes, rootDir) : undefined;
}

/**
 * The code of a PHP file, line by line: comments are removed, the lines left
 * are trimmed and lose their opening tag. A comment marker inside a quoted
 * string on its line is not a comment.
 *
 * @param {string} text File content
 * @returns {string[]} Code lines
 */
export function phpCodeLines(text) {
  const lines = [];
  let inBlockComment = false;
  for (const rawLine of text.split(/\r\n|\r|\n/)) {
    let code = "";
    let quote = "";
    for (let i = 0; i < rawLine.length; i++) {
      const char = rawLine[i];
      const next = rawLine[i + 1];
      if (inBlockComment) {
        if (char === "*" && next === "/") {
          inBlockComment = false;
          i++;
        }
        continue;
      }
      if (quote) {
        code += char;
        if (char === "\\") {
          code += next || "";
          i++;
        } else if (char === quote) {
          quote = "";
        }
        continue;
      }
      if (char === "/" && next === "*") {
        inBlockComment = true;
        code += " ";
        i++;
        continue;
      }
      if (char === "#" || (char === "/" && next === "/")) {
        break;
      }
      if (char === "'" || char === '"') {
        quote = char;
      }
      code += char;
    }
    code = code.trim();
    if (code.startsWith("<?php")) {
      code = code.slice(5).trim();
    }
    if (code) {
      lines.push(code);
    }
  }
  return lines;
}

/**
 * Path of a file relative to the root of the scan, with forward slashes.
 *
 * @param {string} rootDir Root of the scan
 * @param {string} file Absolute path
 * @returns {string} Relative path
 */
export function scanRelativePath(rootDir, file) {
  return relative(resolve(rootDir), resolve(file)).split(sep).join("/");
}

/**
 * Build a component of a detected application, with the file its version came
 * from as identity evidence and as `cdx:php:appVersionSource`.
 *
 * @param {Object} fields Component fields
 * @param {string} fields.purl Purl
 * @param {string} fields.name Component name
 * @param {string} [fields.group] Component group
 * @param {string} [fields.version] Version
 * @param {string} [fields.type] Component type
 * @param {string} [fields.description] Description
 * @param {string} [fields.versionSource] Path relative to the scan root
 * @param {string} [fields.location] File that shows the component is there,
 *   relative to the scan root; the version source unless there is no version
 * @param {Object[]} [fields.properties] Further properties
 * @param {Object[]} [fields.externalReferences] External references
 * @returns {Object} Component
 */
export function createApplicationComponent({
  purl,
  name,
  group = "",
  version,
  type = "application",
  description,
  versionSource,
  location = versionSource,
  properties = [],
  externalReferences,
}) {
  const component = {
    type,
    group,
    name,
    purl,
    "bom-ref": decodeURIComponent(purl),
    properties: [...properties],
  };
  if (version) {
    component.version = version;
  }
  if (description) {
    component.description = description;
  }
  if (externalReferences) {
    component.externalReferences = externalReferences;
  }
  if (versionSource) {
    component.properties.push({
      name: APP_VERSION_SOURCE_PROPERTY,
      value: versionSource,
    });
  }
  if (location) {
    component.evidence = {
      identity: [
        {
          field: "purl",
          confidence: 0.8,
          methods: [
            {
              technique: "source-code-analysis",
              confidence: 0.8,
              value: location,
            },
          ],
        },
      ],
      occurrences: [{ location }],
    };
  }
  return component;
}
