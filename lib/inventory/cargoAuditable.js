// Reader of the dependency list cargo-auditable puts into a Rust program.
//
// The list is zlib-compressed JSON in a section named `.dep-v0`. Programs built
// without cargo-auditable have no such section, and nothing is reported for
// them.
// https://github.com/rust-secure-code/cargo-auditable/blob/master/PARSING.md

import { inflateSync } from "node:zlib";

import { readFileRange } from "./executableSections.js";

const SECTION_NAME = ".dep-v0";
const MAX_COMPRESSED_BYTES = 8 * 1024 * 1024;
const MAX_JSON_BYTES = 32 * 1024 * 1024;

/**
 * List the crates that were compiled into a Rust program.
 *
 * Crates that only ran during the build are left out. So are crates from a
 * local directory, since their name need not be the one of a published crate.
 * Of a crate from a git repository or another registry the list says no more
 * than that, so it may share its name with an unrelated crate of crates.io.
 *
 * @param {{fd: number, size: number}} file Open file and its size
 * @param {Object[]} images Images from readExecutableImages
 * @returns {{name: string, version: string, isPublic: boolean}[]} name and
 *   version of each crate, and whether it came from crates.io
 */
export function readAuditableCrates(file, images) {
  const crates = new Map();
  for (const image of images) {
    const section = image.sections.find((each) => each.name === SECTION_NAME);
    if (!section || section.size > MAX_COMPRESSED_BYTES) {
      continue;
    }
    let packages;
    try {
      packages = JSON.parse(
        inflateSync(readFileRange(file, section.offset, section.size), {
          maxOutputLength: MAX_JSON_BYTES,
        }).toString("utf8"),
      )?.packages;
    } catch {
      continue;
    }
    for (const crate of Array.isArray(packages) ? packages : []) {
      if (
        typeof crate?.name === "string" &&
        typeof crate.version === "string" &&
        crate.kind !== "build" &&
        crate.source !== "local"
      ) {
        const isPublic = crate.source === "crates.io";
        crates.set(`${crate.name}@${crate.version}:${isPublic}`, {
          name: crate.name,
          version: crate.version,
          isPublic,
        });
      }
    }
  }
  return [...crates.values()];
}
