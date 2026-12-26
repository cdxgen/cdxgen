#!/usr/bin/env node
// compact-data-files.js: remove the whitespace from the JSON files in data/.
//
// The repository keeps these files indented so that changes to them can be
// reviewed. The npm and JSR packages do not need the indentation, and JSR
// rejects a package over 20 MiB, so CI runs this script in its own checkout
// before it measures or publishes a package. It changes the files in place: do
// not commit the result.
//
// Only the whitespace between tokens is removed. Strings, numbers, the order of
// members and their escapes stay as they are written, which a round trip
// through JSON.stringify would not keep.
//
// Usage:
//   node ci/compact-data-files.js              // the data directory of the repository
//   node ci/compact-data-files.js <directory>  // another directory
//
// Exit codes:
//   0 - every file is compact
//   1 - a file is not valid JSON or would have changed; no file was written

import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

const dataDir = path.resolve(
  process.argv[2] ||
    path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "data"),
);

const STRING_OR_WHITESPACE = /"(?:[^"\\]|\\.)*"|[ \t\r\n]+/g;

const compacted = [];
let before = 0;
let after = 0;
for (const entry of readdirSync(dataDir, {
  recursive: true,
  withFileTypes: true,
})) {
  if (!entry.isFile() || !entry.name.endsWith(".json")) {
    continue;
  }
  const filePath = path.join(entry.parentPath, entry.name);
  const text = readFileSync(filePath, "utf-8");
  try {
    const content = text.replace(STRING_OR_WHITESPACE, (token) =>
      token.startsWith('"') ? token : "",
    );
    if (!isDeepStrictEqual(JSON.parse(content), JSON.parse(text))) {
      throw new Error("the compact form does not read back the same");
    }
    compacted.push([filePath, content]);
    before += Buffer.byteLength(text);
    after += Buffer.byteLength(content);
  } catch (err) {
    console.error(`${filePath}: ${err.message}`);
    process.exit(1);
  }
}
if (!compacted.length) {
  console.error(`No JSON files found in ${dataDir}.`);
  process.exit(1);
}
for (const [filePath, content] of compacted) {
  writeFileSync(filePath, content);
}
const mib = (bytes) => `${(bytes / 1024 / 1024).toFixed(2)} MiB`;
console.log(
  `Compacted ${compacted.length} JSON files: ${mib(before)} to ${mib(after)}.`,
);
