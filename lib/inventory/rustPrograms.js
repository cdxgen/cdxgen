// The crates of the compiled Rust programs in an unpacked root file system.
// This module finds the programs and describes what blint read from them. It
// does not read crates out of a program itself.

import { closeSync, lstatSync, readSync } from "node:fs";
import { basename, join } from "node:path";

import { openRegularFile, scanFileMarkers } from "../core/boundedFile.js";
import { isWin } from "../core/paths.js";
import { readRustPrograms } from "./programBom.js";

/** The feature flag that lists the crates of the Rust programs in an image. */
export const RUST_CRATES_FLAG = "image-rust-crates";

/** Property that tells how the crates of a program are known. */
export const CRATE_LIST_PROPERTY = "cdx:cargo:crateList";

const MAX_PROGRAM_BYTES = 512 * 1024 * 1024;
const MAX_SCANNED_BYTES = 8 * 1024 * 1024 * 1024;
const MAX_PROGRAMS = 2000;

const PROGRAM_NAME = /\.(?:dll|dylib|exe|node|pyd|so)(?:\.\d{1,9}){0,4}$/i;

// The first four bytes of ELF and Mach-O files. A universal Mach-O file starts
// like a Java class, which has no Rust in it.
const PROGRAM_MAGIC = new Set([
  "7f454c46",
  "cffaedfe",
  "cefaedfe",
  "cafebabe",
  "cafebabf",
]);

// What the Rust compiler leaves in a program: the section of cargo auditable,
// and the paths of source files in the messages of a panic. They are still
// there when the symbols were stripped.
const MARKERS = [
  {
    text: Buffer.from(".dep-v0"),
    // The name of a section ends with a zero byte. A program that only knows
    // the name, as a scanner does, has other text there.
    accepts: ({ after }) => after[0] === 0,
  },
  {
    text: Buffer.from("/rustc/"),
    accepts: ({ after }) =>
      /^(?:[0-9a-f]{40}|\d{1,3}\.\d{1,3})/.test(after.toString("latin1")),
  },
  { text: Buffer.from("library/core/src/"), accepts: () => true },
  { text: Buffer.from("library/std/src/"), accepts: () => true },
  { text: Buffer.from("/index.crates.io-"), accepts: () => true },
];
// Those of them that say which crates a program has, other than the standard
// library
const CRATE_MARKERS = new Set([0, MARKERS.length - 1]);
// The header of the module list in a Go program
const GO_MARKER = Buffer.from("\xff Go buildinf:", "latin1");

function isRust(path, rootDir) {
  const scan = scanFileMarkers(
    path,
    rootDir,
    [...MARKERS.map(({ text }) => text), GO_MARKER],
    { maxBytes: MAX_PROGRAM_BYTES, contextBytes: 48 },
  );
  // A Go program can have a small Rust library linked in. When that names no
  // crate, only the standard library could be listed, and reading a large Go
  // program for it takes minutes.
  const isGo = scan?.hits[MARKERS.length]?.length > 0;
  return MARKERS.some(
    ({ accepts }, index) =>
      (!isGo || CRATE_MARKERS.has(index)) && scan?.hits[index]?.some(accepts),
  );
}

function isProgram(path, rootDir) {
  const opened = openRegularFile(path, rootDir);
  if (!opened) {
    return false;
  }
  const head = Buffer.alloc(4);
  try {
    readSync(opened.fd, head, 0, 4, 0);
  } catch {
    return false;
  } finally {
    closeSync(opened.fd);
  }
  return (
    PROGRAM_MAGIC.has(head.toString("hex")) ||
    head.toString("latin1", 0, 2) === "MZ"
  );
}

/**
 * Find the compiled Rust programs and libraries of a root file system. Every
 * file is read to its end at most once, and two names of one file count as one
 * program.
 *
 * @param {string} rootDir Directory holding the root file system
 * @param {string[]} files Paths of its files from `listRootfsFiles`
 * @param {Set<string>} [knownPrograms] Paths of files that are programs
 *   whatever their name and mode
 * @param {{bytes?: number, programs?: number, hasModes?: boolean}} [limits]
 *   Bounds on the bytes that are searched and the programs that are returned,
 *   and whether this host keeps the execute permission. On Windows, which does
 *   not, every file without an extension can be a program
 * @returns {{programs: {file: string, paths: string[]}[], unread: Map<string, number>}}
 *   The path of each program on this host and its paths in the image, and the
 *   number of files that were not searched by the reason
 */
export function findRustPrograms(
  rootDir,
  files,
  knownPrograms = new Set(),
  limits = {},
) {
  const maxPrograms = limits.programs ?? MAX_PROGRAMS;
  let bytesLeft = limits.bytes ?? MAX_SCANNED_BYTES;
  const hasModes = limits.hasModes ?? !isWin;
  const programs = [];
  const unread = new Map();
  const skip = (reason) => unread.set(reason, (unread.get(reason) ?? 0) + 1);
  const linkedFiles = new Map();
  for (const path of files) {
    const file = join(rootDir, path);
    let stats;
    try {
      stats = lstatSync(file);
    } catch {
      continue;
    }
    if (
      !stats.isFile() ||
      !(
        stats.mode & 0o111 ||
        (!hasModes && !basename(path).includes(".")) ||
        PROGRAM_NAME.test(path) ||
        knownPrograms.has(path)
      )
    ) {
      continue;
    }
    const identity =
      stats.nlink > 1 && stats.ino && `${stats.dev}:${stats.ino}`;
    if (identity && linkedFiles.has(identity)) {
      linkedFiles.get(identity)?.paths.push(`/${path}`);
      continue;
    }
    if (!isProgram(file, rootDir)) {
      continue;
    }
    let program;
    if (stats.size > MAX_PROGRAM_BYTES) {
      skip("too large");
    } else if (bytesLeft < stats.size || programs.length >= maxPrograms) {
      skip("too many programs");
    } else {
      bytesLeft -= stats.size;
      if (isRust(file, rootDir)) {
        program = { file, paths: [`/${path}`] };
        programs.push(program);
      }
    }
    if (identity) {
      linkedFiles.set(identity, program);
    }
  }
  return { programs, unread };
}

/**
 * Describe the crates of Rust programs from the BOM that blint wrote for them.
 *
 * @param {{paths: string[]}[]} programs Programs from
 *   `findRustPrograms`
 * @param {Object|undefined} bom Parsed BOM of the run. It is changed
 * @param {(program: Object, index: number) => string} nameOf Returns the file
 *   name under which blint saw a program
 * @returns {{unreadCount: number, components: Object[], dependencies: {ref: string, dependsOn: string[]}[], programs: {path: string, crateList: string, dependsOn: string[]}[]}}
 *   The crates with the edges between them, and for every path of a program how
 *   its crates are known and the refs of those it uses itself. `unreadCount` is
 *   the number of programs that the BOM does not have
 */
export function describeRustPrograms(programs, bom, nameOf) {
  const contents = readRustPrograms(bom);
  const { crates } = contents;
  const pathsByName = new Map(
    programs.map((program, index) => [nameOf(program, index), program.paths]),
  );
  const refOf = new Map(
    crates.map(({ key, component }) => [
      key,
      component.purl ? decodeURIComponent(component.purl) : key,
    ]),
  );
  const refsOf = (keys) =>
    keys.flatMap((key) => (refOf.has(key) ? [refOf.get(key)] : []));
  const components = crates.map(
    ({ key, component, programs: names, evidence, crateList, source }) => {
      const { technique, confidence } = evidence;
      return {
        ...component,
        "bom-ref": refOf.get(key),
        properties: [
          {
            name: CRATE_LIST_PROPERTY,
            value: crateList ?? "unknown",
          },
          ...(["git", "registry"].includes(source)
            ? [{ name: "cdx:cargo:sourceKind", value: source }]
            : []),
          ...(source === "standard-library"
            ? [{ name: "cdx:cargo:standardLibrary", value: "true" }]
            : []),
        ],
        evidence: {
          identity: [
            {
              field: component.purl ? "purl" : "name",
              confidence,
              methods: [
                {
                  technique,
                  confidence,
                  ...(crateList === "embedded" ? { value: ".dep-v0" } : {}),
                },
              ],
            },
          ],
          occurrences: names
            .flatMap((name) => pathsByName.get(name) ?? [])
            .sort()
            .map((location) => ({ location })),
        },
      };
    },
  );
  let unreadCount = 0;
  const described = programs.flatMap((program, index) => {
    const entry = contents.programs.get(nameOf(program, index));
    if (!entry) {
      unreadCount += 1;
    }
    return program.paths.map((path) => ({
      path,
      crateList: entry?.crateList ?? "unknown",
      dependsOn: entry ? refsOf(entry.dependsOn) : [],
    }));
  });
  return {
    unreadCount,
    components,
    dependencies: crates.map(({ key, dependsOn }) => ({
      ref: refOf.get(key),
      dependsOn: refsOf(dependsOn),
    })),
    programs: described,
  };
}
