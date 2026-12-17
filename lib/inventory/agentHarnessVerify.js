import { createHash } from "node:crypto";
import {
  closeSync,
  lstatSync,
  readdirSync,
  readlinkSync,
  readSync,
  realpathSync,
} from "node:fs";
import { join, sep } from "node:path";
import process from "node:process";

import {
  openRegularFile,
  readRegularTextFile,
  realPathWithin,
} from "../core/boundedFile.js";
import { thoughtLog } from "../core/logger.js";

/**
 * Verification of the skills a harness installs from its own binary.
 *
 * Codex compiles its `.system` skills into the executable and writes them to
 * `$CODEX_HOME/skills/.system/<name>/`. The check here compares every file of
 * those folders with the installed binary: a file the binary does not carry
 * was changed, added or planted after the install. Nothing is executed, the
 * PATH is never read, and no file list is kept in this repository, so the
 * answer is always about the harness that is installed on the scanned host.
 *
 * The binary embeds the skills with a macro in the style of `include_dir`.
 * Each file is stored as a table entry of four 64-bit words (path pointer,
 * path length, contents pointer, contents length) with the contents bytes
 * beside the path string. The check therefore looks for the file's bytes and,
 * when the binary uses that table, for an entry whose path length and
 * contents length equal the installed file's. The length entry is what makes
 * a file that was cut short at the end fail: a plain substring match accepts
 * it, because a prefix of the embedded text is still a substring. The table
 * layout was confirmed on the 64-bit macOS build of Codex 0.137.0 (all 49
 * files of the five bundled skills). The check is applied only when at least
 * one file of the installed folders has such an entry, so a build with a
 * different layout falls back to the substring match alone and a truncated
 * file is not detected there.
 */

/** Largest binary that is read. */
export const MAX_HARNESS_BINARY_BYTES = 512 * 1024 * 1024;
/** Largest single skill file compared. */
export const MAX_SKILL_FILE_BYTES = 1024 * 1024;
/** Most files compared for one skill folder. */
export const MAX_FILES_PER_SKILL = 256;
// Deepest folder level walked inside a skill.
const MAX_SKILL_DEPTH = 8;
// Bytes read from the binary per step.
const DEFAULT_CHUNK_BYTES = 8 * 1024 * 1024;
// Size of one table entry up to and including the contents length: path
// pointer, path length, contents pointer and contents length, 8 bytes each.
const ENTRY_WINDOW_BYTES = 32;
// Most binaries whose search results are kept for the process.
const MAX_CACHED_BINARIES = 8;
// Most links followed while resolving a path inside an image root.
const MAX_LINK_HOPS = 40;

const IGNORED_SKILL_FILES = new Set([".DS_Store"]);
const ARCH_TOKENS = new Set(["aarch64", "arm64", "x86_64", "x64", "i686"]);

// Binary path, size and mtime to the result of each needle searched so far.
const searchCache = new Map();

function toLength64(value) {
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64LE(BigInt(value));
  return buffer;
}

/**
 * The version in the name of a standalone release folder such as
 * `0.137.0-aarch64-apple-darwin`: the part before the target triple.
 *
 * @param {string} name Folder name
 * @returns {string|undefined} The version, or undefined for another shape
 */
export function versionFromReleaseDirName(name) {
  const segments = `${name ?? ""}`.split("-");
  const archAt = segments.findIndex((segment) => ARCH_TOKENS.has(segment));
  const version = (archAt === -1 ? segments : segments.slice(0, archAt)).join(
    "-",
  );
  return /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/u.test(version)
    ? version
    : undefined;
}

function segmentsOf(path) {
  return `${path}`.split(/[\\/]/u).filter((part) => part && part !== ".");
}

/**
 * Resolve a path inside an image root as the image's own system would: an
 * absolute link target starts at the image root, a `..` stops at it, and the
 * host is never consulted beyond the root folder. The answer is the host
 * path of the file, or undefined when a link leads outside `allowedPrefix`,
 * a link loop is found, or a name does not exist.
 *
 * @param {string} imageRoot Folder the image was extracted to
 * @param {string} imagePath Path inside the image
 * @param {string[]} allowedPrefix Segments the final path must start with
 * @returns {string|undefined} Host path of the target
 */
function resolveInImage(imageRoot, imagePath, allowedPrefix) {
  try {
    const rootReal = realpathSync(imageRoot);
    const parts = segmentsOf(imagePath);
    let current = [];
    let hops = 0;
    while (parts.length) {
      const part = parts.shift();
      if (part === "..") {
        current = current.slice(0, -1);
        continue;
      }
      const next = [...current, part];
      const hostPath = join(rootReal, ...next);
      if (!lstatSync(hostPath).isSymbolicLink()) {
        current = next;
        continue;
      }
      hops += 1;
      if (hops > MAX_LINK_HOPS) {
        return undefined;
      }
      const target = readlinkSync(hostPath);
      if (/^[\\/]/u.test(target) || /^[A-Za-z]:[\\/]/u.test(target)) {
        current = [];
      }
      parts.unshift(...segmentsOf(target.replace(/^[A-Za-z]:/u, "")));
    }
    const inside = allowedPrefix.every((segment, index) => {
      const actual = current[index];
      return (
        actual === segment ||
        (process.platform === "win32" &&
          actual?.toLowerCase() === segment.toLowerCase())
      );
    });
    return inside && current.length > allowedPrefix.length
      ? join(rootReal, ...current)
      : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Open a candidate binary only when it is a regular file that stays inside
 * its expected root after every link is resolved, and is not larger than the
 * cap.
 *
 * @returns {{ path: string, size: number, mtimeMs: number }|undefined}
 */
function acceptBinary(
  candidate,
  expectedRoot,
  imageRoot,
  imageRelative,
  maxBytes = MAX_HARNESS_BINARY_BYTES,
) {
  let resolved;
  if (imageRoot) {
    resolved = resolveInImage(
      imageRoot,
      candidate.imagePath,
      segmentsOf(imageRelative),
    );
  } else {
    resolved = realPathWithin(candidate.path, expectedRoot);
  }
  if (!resolved) {
    return undefined;
  }
  const opened = openRegularFile(resolved, imageRoot || expectedRoot);
  if (!opened) {
    return undefined;
  }
  try {
    if (opened.size > maxBytes) {
      return undefined;
    }
    return {
      path: resolved,
      size: opened.size,
      mtimeMs: lstatSync(resolved).mtimeMs,
    };
  } catch {
    return undefined;
  } finally {
    try {
      closeSync(opened.fd);
    } catch {
      // already closed
    }
  }
}

function listNames(dir) {
  try {
    return readdirSync(dir).sort();
  } catch {
    return [];
  }
}

function currentTargetMarkers() {
  const arch = process.arch === "arm64" ? "aarch64" : "x86_64";
  const os =
    process.platform === "darwin"
      ? "apple-darwin"
      : process.platform === "win32"
        ? "pc-windows"
        : "linux";
  return [arch, os];
}

function newestVersionDir(names) {
  return names
    .filter((name) => versionFromReleaseDirName(name))
    .sort((left, right) => left.localeCompare(right, "en", { numeric: true }))
    .at(-1);
}

/**
 * Locate the Codex binary a Codex home belongs to, without reading PATH or
 * running anything. Three install layouts are looked up, the first that
 * holds a regular file wins:
 *
 * 1. The standalone installer: `<codexDir>/packages/standalone/current/bin/codex`
 *    (`codex.exe` on Windows), where `current` links to a release folder named
 *    `<version>-<target triple>`.
 * 2. The npm package `@openai/codex`:
 *    `node_modules/@openai/codex/vendor/<target triple>/codex/codex`, under the
 *    npm library folders in `options.npmRoots`.
 * 3. The Homebrew cask: `<prefix>/Caskroom/codex/<version>/bin/codex`, the
 *    `binary "bin/codex"` stanza of the cask definition, under
 *    `options.caskRoots`.
 *
 * The npm and Homebrew folders belong to the machine, not to one home, so the
 * caller passes them only for the scanning user's own home. A link that leaves
 * the layout's folder is refused, and so is a binary over 512 MiB.
 *
 * @param {string} codexDir Codex home, as the scanned system names it
 * @param {Object} [options] Lookup options
 * @param {string} [options.imageRoot] Folder an image was extracted to; the
 *   Codex home is then a path inside the image
 * @param {string[]} [options.npmRoots] npm library folders to look in
 * @param {string[]} [options.caskRoots] Homebrew Caskroom folders to look in
 * @param {number} [options.maxBinaryBytes] Largest binary accepted
 * @returns {{ path: string, size: number, mtimeMs: number, version?: string, layout: string }|undefined}
 *   The binary, or undefined when none is installed
 */
export function findCodexBinary(codexDir, options = {}) {
  const imageRoot = options.imageRoot;
  const maxBytes = options.maxBinaryBytes || MAX_HARNESS_BINARY_BYTES;
  const names = ["codex", "codex.exe"];

  // 1. Standalone installer layout.
  const standaloneInImage = join(codexDir, "packages", "standalone");
  const standaloneHost = imageRoot
    ? join(imageRoot, standaloneInImage)
    : standaloneInImage;
  for (const name of names) {
    const inImage = join(standaloneInImage, "current", "bin", name);
    const binary = acceptBinary(
      {
        path: imageRoot ? join(imageRoot, inImage) : inImage,
        imagePath: inImage,
      },
      standaloneHost,
      imageRoot,
      standaloneInImage,
      maxBytes,
    );
    if (binary) {
      // The release folder the link points at carries the version.
      const releaseDir = binary.path.split(sep).slice(-3, -2)[0];
      return {
        ...binary,
        version: versionFromReleaseDirName(releaseDir),
        layout: "standalone",
      };
    }
  }

  if (imageRoot) {
    return undefined;
  }

  // 2. npm package layout.
  const [arch, os] = currentTargetMarkers();
  for (const npmRoot of options.npmRoots || []) {
    const packageRoot = join(npmRoot, "node_modules", "@openai", "codex");
    const triples = listNames(join(packageRoot, "vendor"));
    const triple =
      triples.find((name) => name.includes(arch) && name.includes(os)) ||
      (triples.length === 1 ? triples[0] : undefined);
    if (!triple) {
      continue;
    }
    for (const name of names) {
      const path = join(packageRoot, "vendor", triple, "codex", name);
      const binary = acceptBinary(
        { path },
        packageRoot,
        undefined,
        undefined,
        maxBytes,
      );
      if (!binary) {
        continue;
      }
      let version;
      const manifest = readRegularTextFile(
        join(packageRoot, "package.json"),
        256 * 1024,
        packageRoot,
      );
      try {
        const parsed = manifest ? JSON.parse(manifest) : undefined;
        if (parsed?.name === "@openai/codex") {
          version = `${parsed.version ?? ""}`.trim() || undefined;
        }
      } catch {
        // A malformed manifest only leaves the version out.
      }
      return { ...binary, version, layout: "npm" };
    }
  }

  // 3. Homebrew cask layout.
  for (const caskRoot of options.caskRoots || []) {
    const versionDir = newestVersionDir(listNames(caskRoot));
    if (!versionDir) {
      continue;
    }
    const stagedRoot = join(caskRoot, versionDir);
    const binary = acceptBinary(
      { path: join(stagedRoot, "bin", "codex") },
      stagedRoot,
      undefined,
      undefined,
      maxBytes,
    );
    if (binary) {
      return { ...binary, version: versionDir, layout: "homebrew-cask" };
    }
  }
  return undefined;
}

// Read a file of the installed skill without following a link out of its
// folder.
function readSkillFile(filePath, rootDir) {
  const opened = openRegularFile(filePath, rootDir);
  if (!opened) {
    return undefined;
  }
  try {
    if (opened.size > MAX_SKILL_FILE_BYTES) {
      return undefined;
    }
    const buffer = Buffer.alloc(opened.size);
    let total = 0;
    while (total < opened.size) {
      const read = readSync(
        opened.fd,
        buffer,
        total,
        opened.size - total,
        total,
      );
      if (read <= 0) {
        break;
      }
      total += read;
    }
    return total === opened.size ? buffer : undefined;
  } catch {
    return undefined;
  } finally {
    try {
      closeSync(opened.fd);
    } catch {
      // already closed
    }
  }
}

// The files of one skill folder, as needles. `unverifiable` is set when the
// folder holds something the binary cannot carry: a link, a file past the
// size cap, or more files than the cap allows.
function collectSkillFiles(skillDir, skillName) {
  const files = [];
  let unverifiable = false;
  const walk = (dir, prefix, depth) => {
    for (const entry of listNames(dir)) {
      if (IGNORED_SKILL_FILES.has(entry)) {
        continue;
      }
      const fullPath = join(dir, entry);
      let stats;
      try {
        stats = lstatSync(fullPath);
      } catch {
        unverifiable = true;
        continue;
      }
      if (stats.isSymbolicLink()) {
        unverifiable = true;
      } else if (stats.isDirectory()) {
        if (depth >= MAX_SKILL_DEPTH) {
          unverifiable = true;
        } else {
          walk(fullPath, `${prefix}${entry}/`, depth + 1);
        }
      } else if (stats.isFile()) {
        if (files.length >= MAX_FILES_PER_SKILL) {
          unverifiable = true;
          return;
        }
        const content = readSkillFile(fullPath, skillDir);
        if (!content) {
          unverifiable = true;
          continue;
        }
        const embeddedPath = `${skillName}/${prefix}${entry}`;
        files.push({
          isSkillFile: !prefix && entry === "SKILL.md",
          content,
          pathLength: Buffer.byteLength(embeddedPath),
          contentKey: createHash("sha256").update(content).digest("hex"),
        });
      } else {
        unverifiable = true;
      }
    }
  };
  walk(skillDir, "", 0);
  return { files, unverifiable };
}

// Search the binary once for every needle that has no recorded answer.
// `contents` maps a key to the bytes to find; `entries` maps a key to the
// path length and contents length of a table entry to find.
function searchBinary(binary, contents, entries, answers, chunkBytes) {
  const pendingContents = new Map(contents);
  const pendingEntries = new Map(entries);
  if (!pendingContents.size && !pendingEntries.size) {
    return;
  }
  const opened = openRegularFile(binary.path);
  if (!opened) {
    return;
  }
  let longest = ENTRY_WINDOW_BYTES;
  for (const bytes of pendingContents.values()) {
    longest = Math.max(longest, bytes.length);
  }
  // Every needle lies whole inside at least one window when each window
  // starts with the last `overlap` bytes of the one before.
  const overlap = longest - 1;
  const entryNeedles = new Map(
    [...pendingEntries].map(([key, entry]) => [
      key,
      {
        pathLength: toLength64(entry.pathLength),
        contentsLength: toLength64(entry.contentsLength),
      },
    ]),
  );
  const buffer = Buffer.alloc(overlap + chunkBytes);
  let carried = 0;
  let position = 0;
  let reachedEnd = true;
  try {
    while (position < opened.size) {
      const read = readSync(
        opened.fd,
        buffer,
        carried,
        Math.min(chunkBytes, opened.size - position),
        position,
      );
      if (read <= 0) {
        break;
      }
      position += read;
      const window = buffer.subarray(0, carried + read);
      for (const [key, bytes] of pendingContents) {
        if (window.indexOf(bytes) !== -1) {
          answers.set(key, true);
          pendingContents.delete(key);
        }
      }
      for (const [key, needle] of entryNeedles) {
        let from = ENTRY_WINDOW_BYTES / 2;
        let at = window.indexOf(needle.contentsLength, from);
        while (at !== -1) {
          // The path length sits two words before the contents length.
          if (window.compare(needle.pathLength, 0, 8, at - 16, at - 8) === 0) {
            answers.set(key, true);
            pendingEntries.delete(key);
            entryNeedles.delete(key);
            break;
          }
          from = at + 1;
          at = window.indexOf(needle.contentsLength, from);
        }
      }
      if (!pendingContents.size && !entryNeedles.size) {
        reachedEnd = false;
        break;
      }
      carried = Math.min(overlap, window.length);
      window.copy(buffer, 0, window.length - carried, window.length);
    }
  } catch {
    // An unreadable binary leaves the remaining needles unanswered.
    reachedEnd = false;
  } finally {
    try {
      closeSync(opened.fd);
    } catch {
      // already closed
    }
  }
  if (reachedEnd) {
    for (const key of pendingContents.keys()) {
      answers.set(key, false);
    }
    for (const key of pendingEntries.keys()) {
      answers.set(key, false);
    }
  }
}

/**
 * Compare every file of every skill folder under a Codex `.system` folder
 * with the installed binary, in one streaming pass over the binary. The
 * binary is read in chunks that overlap by the longest needle, and the pass
 * stops once every file has been found. The answers are kept per binary
 * (path, size and modification time) for the life of the process.
 *
 * A skill is verified when every file in its folder is found in the binary
 * and, when the binary carries the path and length table described at the top
 * of this file, has an entry of the same length. A link, a file over 1 MiB,
 * or more than 256 files in one skill folder cannot be genuine and fail the
 * skill.
 *
 * @param {string} systemDir Host path of the `.system` folder
 * @param {{ path: string, size: number, mtimeMs: number }} binary The binary
 * @param {Object} [options] Options
 * @param {number} [options.chunkBytes] Bytes read from the binary per step
 * @returns {Map<string, boolean>|undefined} Skill folder name to whether it
 *   is verified, or undefined when the binary holds none of the skills'
 *   SKILL.md paths and so does not embed them
 */
export function verifyCodexSystemSkills(systemDir, binary, options = {}) {
  const chunkBytes = options.chunkBytes || DEFAULT_CHUNK_BYTES;
  const skills = [];
  for (const name of listNames(systemDir)) {
    if (name.startsWith(".")) {
      continue;
    }
    const skillDir = join(systemDir, name);
    try {
      if (!lstatSync(skillDir).isDirectory()) {
        continue;
      }
    } catch {
      continue;
    }
    skills.push({ name, ...collectSkillFiles(skillDir, name) });
  }

  const cacheKey = `${binary.path}\0${binary.size}\0${binary.mtimeMs}\0${chunkBytes}`;
  if (!searchCache.has(cacheKey) && searchCache.size >= MAX_CACHED_BINARIES) {
    searchCache.clear();
  }
  const answers = searchCache.get(cacheKey) || new Map();
  searchCache.set(cacheKey, answers);

  const contents = new Map();
  const entries = new Map();
  // The path of each SKILL.md as the binary's table stores it. A binary that
  // holds none of them does not embed the skills.
  const pathKeys = [];
  for (const skill of skills) {
    if (skill.files.some((file) => file.isSkillFile)) {
      const key = `p:${skill.name}/SKILL.md`;
      pathKeys.push(key);
      if (!answers.has(key)) {
        contents.set(key, Buffer.from(`${skill.name}/SKILL.md`));
      }
    }
  }
  for (const skill of skills) {
    for (const file of skill.files) {
      const contentKey = `c:${file.contentKey}`;
      file.contentKey = contentKey;
      if (file.content.length && !answers.has(contentKey)) {
        contents.set(contentKey, file.content);
      }
      file.entryKey = `e:${file.pathLength}:${file.content.length}`;
      if (file.content.length && !answers.has(file.entryKey)) {
        entries.set(file.entryKey, {
          pathLength: file.pathLength,
          contentsLength: file.content.length,
        });
      }
    }
  }
  searchBinary(binary, contents, entries, answers, chunkBytes);

  if (pathKeys.length && !pathKeys.some((key) => answers.get(key) === true)) {
    thoughtLog(
      "The installed Codex binary holds none of the .system skill paths, so it is not compared with the skills",
    );
    return undefined;
  }
  // The table is trusted only when it is there for at least one file.
  const tableSeen = skills.some((skill) =>
    skill.files.some((file) => answers.get(file.entryKey) === true),
  );
  const result = new Map();
  for (const skill of skills) {
    const verified =
      !skill.unverifiable &&
      skill.files.every(
        (file) =>
          (file.content.length === 0 ||
            answers.get(file.contentKey) === true) &&
          (!tableSeen ||
            file.content.length === 0 ||
            answers.get(file.entryKey) === true),
      );
    result.set(skill.name, verified);
  }
  return result;
}
