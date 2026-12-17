import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";

/**
 * The content side of the versioned catalog of harness-bundled skills,
 * shared by contrib/gen-agent-harness-catalog.js, which builds it in a
 * maintainer's checkout, and the tests that assert its shape. Scans read
 * the committed data/agent-harness-bundled.json and never build it.
 */

const SHA256_HEX = /^[0-9a-f]{64}$/u;

/**
 * Hash every file of an artifact folder, keyed by its path relative to the
 * folder.
 *
 * @param {string} artifactDir Folder holding one bundled artifact
 * @returns {Object} Relative paths and their SHA-256 digests
 */
export function hashArtifactFolder(artifactDir) {
  const files = {};
  const walk = (current) => {
    for (const entry of readdirSync(current).sort()) {
      const fullPath = join(current, entry);
      // A symbolic link is neither followed nor hashed: the catalog records
      // the files a release ships, not what a link points at.
      const stats = lstatSync(fullPath);
      if (stats.isSymbolicLink()) {
        continue;
      }
      if (stats.isDirectory()) {
        walk(fullPath);
      } else if (stats.isFile()) {
        const key = relative(artifactDir, fullPath).split(sep).join("/");
        files[key] = createHash("sha256")
          .update(readFileSync(fullPath))
          .digest("hex");
      }
    }
  };
  walk(artifactDir);
  return files;
}

/**
 * Merge the collected versions of one harness, keeping one content entry
 * per distinct file map, so a set of files that shipped unchanged across
 * releases is stored once and the versions reference the shared entry.
 *
 * @param {Object} versions Tag to `{ <artifact>: { <file>: <sha256> } }`
 * @returns {{ contents: Object, versions: Object }} The catalog section
 */
export function buildCatalogSection(versions) {
  const contents = {};
  const versionMap = {};
  for (const [tag, artifacts] of Object.entries(versions)) {
    versionMap[tag] = {};
    for (const [artifact, files] of Object.entries(artifacts)) {
      const contentKey = createHash("sha256")
        .update(
          JSON.stringify(
            Object.keys(files)
              .sort()
              .map((file) => [file, files[file]]),
          ),
        )
        .digest("hex")
        .slice(0, 16);
      contents[contentKey] = files;
      versionMap[tag][artifact] = contentKey;
    }
  }
  return { contents, versions: versionMap };
}

/**
 * Combine two catalog sections of one harness. The versions of both are
 * kept; when both name the same release tag, the artifacts of the second
 * replace those of the first with the same name and the rest stay.
 *
 * @param {Object|undefined} existing The section already in the catalog
 * @param {Object} incoming The section built from new input
 * @returns {{ contents: Object, versions: Object }} The merged section
 */
export function mergeCatalogSections(existing, incoming) {
  const versions = {};
  for (const source of [existing?.versions || {}, incoming?.versions || {}]) {
    for (const [tag, artifacts] of Object.entries(source)) {
      versions[tag] = { ...versions[tag], ...artifacts };
    }
  }
  return {
    contents: { ...existing?.contents, ...incoming?.contents },
    versions,
  };
}

/**
 * Split an `--input` value of the form `<harness>=<dir>:<version>`. The
 * version follows the last colon, so a directory that holds a Windows drive
 * letter keeps it.
 *
 * @param {string} input The option value
 * @returns {{ harness: string, dir: string, version: string }|undefined}
 *   The parts, or undefined when the value does not have that form
 */
export function parseCatalogInput(input) {
  const text = `${input ?? ""}`;
  const equals = text.indexOf("=");
  const colon = text.lastIndexOf(":");
  if (equals <= 0 || colon <= equals + 1 || colon === text.length - 1) {
    return undefined;
  }
  return {
    harness: text.slice(0, equals),
    dir: text.slice(equals + 1, colon),
    version: text.slice(colon + 1),
  };
}

/**
 * Every SHA-256 the catalog section holds.
 *
 * @param {Object} section A catalog section of contents and versions
 * @returns {string[]} The digests
 */
export function catalogHashes(section) {
  const hashes = [];
  for (const content of Object.values(section?.contents || {})) {
    hashes.push(...Object.values(content));
  }
  return hashes;
}

/**
 * Whether a digest is a lowercase 64-character SHA-256.
 *
 * @param {string} hash The digest to check
 * @returns {boolean} True when the shape matches
 */
export function isSha256Hex(hash) {
  return SHA256_HEX.test(`${hash ?? ""}`);
}
