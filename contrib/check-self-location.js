#!/usr/bin/env node
// check-self-location.js: reject new ways for a lib/ module to work out where
// it is.
//
// In a bundled executable every module reports the same import.meta.url, so a
// path built from it points at the wrong place. Files of data/ and
// package.json are found with dirNameStr from lib/core/paths.js. The few other
// uses are listed below, each with the reason it is safe.
//
// Usage:
//   node contrib/check-self-location.js          // exit 1 on a new use
//   node contrib/check-self-location.js --json
//
// Exit codes:
//   0: only the listed uses exist
//   1: at least one use is not listed
//   2: internal error

import { readdirSync, readFileSync, realpathSync } from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);

const SELF_LOCATION =
  /\bimport\.meta\??\.(?:url|dirname|filename)\b|\b__(?:dirname|filename)\b/u;

// Each entry is the text a line has to contain, so that another use in the
// same file is still reported.
const ALLOWED = {
  // The one place that derives the root, and it handles bundled executables.
  "lib/core/paths.js": [
    "import.meta?.url",
    "file://${import.meta.url}",
    ": __dirname",
  ],
  // createRequire only needs a base to resolve installed packages and the
  // literal relative requires that a bundler follows.
  "lib/inventory/svelteUtils.js": ["createRequire(import.meta.url)"],
  "lib/inventory/traceRunner.js": ["createRequire(import.meta.url)"],
  "lib/validator/bomValidator.js": ["createRequire(import.meta.url)"],
  // A worker script, which is code and not a data file. cdxgen starts no
  // workers under Bun.
  "lib/inventory/analyzer.js": ['new URL("./astWorker.js", import.meta.url)'],
  // The worker script that draws progress. The main thread draws when a
  // bundled executable does not carry it.
  "lib/core/ui.js": ['new URL("./uiWorker.js", import.meta.url)'],
  // Looks for a cdx-hbom checkout beside the source tree and does without
  // it when there is none.
  "lib/inventory/hbomLoader.js": [
    "import.meta.url,",
    'new URL("../../cdx-hbom/src/common/cdx20.js", import.meta.url)',
  ],
};

const SKIPPED_DIRS = new Set(["node_modules", "third-party", "generated"]);

function* walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIPPED_DIRS.has(entry.name)) {
        yield* walk(full);
      }
    } else if (
      /\.[cm]?js$/u.test(entry.name) &&
      !entry.name.endsWith(".poku.js")
    ) {
      yield full;
    }
  }
}

/**
 * Find the lines of lib/ that locate themselves and are not allowed to.
 *
 * @param {string} repoRoot Directory that holds lib/
 * @returns {{file: string, line: number, text: string}[]} The offending lines
 */
export function findSelfLocations(repoRoot = REPO_ROOT) {
  const found = [];
  for (const file of walk(path.join(repoRoot, "lib"))) {
    const relFile = path.relative(repoRoot, file).split(path.sep).join("/");
    const allowed = ALLOWED[relFile] || [];
    const lines = readFileSync(file, "utf-8").split("\n");
    for (let i = 0; i < lines.length; i++) {
      const text = lines[i].trim();
      if (
        text.startsWith("*") ||
        text.startsWith("//") ||
        !SELF_LOCATION.test(text) ||
        allowed.some((part) => text.includes(part))
      ) {
        continue;
      }
      found.push({ file: relFile, line: i + 1, text });
    }
  }
  return found;
}

function main() {
  const found = findSelfLocations();
  if (process.argv.includes("--json")) {
    console.log(JSON.stringify({ found, total: found.length }, null, 2));
  } else if (found.length) {
    console.error(`✗ ${found.length} new use(s) of a module's own location:\n`);
    for (const use of found) {
      console.error(`  ${use.file}:${use.line}: ${use.text}`);
    }
    console.error(
      "\nUse dirNameStr from lib/core/paths.js, or list the use in contrib/check-self-location.js with its reason.",
    );
  } else {
    console.log("✓ No new uses of a module's own location in lib/.");
  }
  process.exit(found.length ? 1 : 0);
}

if (
  process.argv[1] &&
  realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  try {
    main();
  } catch (err) {
    console.error("check-self-location failed:", err);
    process.exit(2);
  }
}
