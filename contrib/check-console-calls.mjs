#!/usr/bin/env node
/**
 * Keep direct console calls and hand-written escape codes in lib/ from growing.
 *
 * Messages go through the catalogue in lib/core/messages.js or through ui.log,
 * and colour comes from ui.theme. The counts that remain are kept per file in a
 * committed baseline, and a count above its baseline fails the check.
 *
 * Usage:
 *   node contrib/check-console-calls.mjs                 # both checks
 *   node contrib/check-console-calls.mjs --only=console  # console calls
 *   node contrib/check-console-calls.mjs --only=escapes  # escape codes
 *   node contrib/check-console-calls.mjs --update        # rewrite the baseline
 */

import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import process from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BASELINE = join(ROOT, "contrib", "console-calls-baseline.json");

// The modules that write to the terminal and so may spell an escape code.
const ESCAPE_OWNERS = new Set(
  ["theme", "ui", "uiWorker", "terminalFeatures", "text"].map(
    (name) => `lib/core/${name}.js`,
  ),
);

export const CHECKS = {
  console: {
    label: "direct console call",
    pattern: /\bconsole\.(?:log|warn|error|info|debug|trace|table|dir)\s*\(/g,
    skip: () => false,
    advice: "Report a coded message with reportMessage, or use ui.log.",
  },
  escapes: {
    label: "hand-written escape code",
    pattern: /\\(?:x1[bB]|u001[bB]|u\{1[bB]\}|033)/g,
    skip: (file) => ESCAPE_OWNERS.has(file),
    advice: "Take colours from ui.theme.",
  },
};

function sourceFiles(dir) {
  const files = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name !== "third-party" && entry.name !== "node_modules") {
        files.push(...sourceFiles(path));
      }
    } else if (/\.m?js$/.test(entry.name) && !entry.name.includes(".poku.")) {
      files.push(path);
    }
  }
  return files;
}

/**
 * Count what one check looks for in every source file under lib/.
 *
 * @param {string} root Directory that holds lib/
 * @param {"console"|"escapes"} check Name of the check
 * @returns {Object<string, number>} Count by file path, for files with any
 */
export function countCalls(root, check) {
  const { pattern, skip } = CHECKS[check];
  const counts = {};
  for (const path of sourceFiles(join(root, "lib")).sort()) {
    const file = relative(root, path).split("\\").join("/");
    if (skip(file)) {
      continue;
    }
    const found = readFileSync(path, "utf-8").match(pattern)?.length;
    if (found) {
      counts[file] = found;
    }
  }
  return counts;
}

/**
 * The files whose count is above the baseline.
 *
 * @param {Object<string, number>} counts Counts of the tree
 * @param {Object<string, number>} [baseline] Committed counts
 * @returns {{file: string, count: number, allowed: number}[]} Increases
 */
export function increases(counts, baseline = {}) {
  return Object.entries(counts)
    .map(([file, count]) => ({ file, count, allowed: baseline[file] ?? 0 }))
    .filter(({ count, allowed }) => count > allowed);
}

function main(args) {
  const only = args.find((arg) => arg.startsWith("--only="))?.slice(7);
  if (only && !Object.hasOwn(CHECKS, only)) {
    console.error(`Unknown check: ${only}`);
    return 2;
  }
  const names = only ? [only] : Object.keys(CHECKS);
  if (args.includes("--update")) {
    let baseline = {};
    try {
      baseline = JSON.parse(readFileSync(BASELINE, "utf-8"));
    } catch {
      // The first run creates the file.
    }
    for (const name of names) {
      baseline[name] = countCalls(ROOT, name);
    }
    writeFileSync(BASELINE, `${JSON.stringify(baseline, null, 2)}\n`);
    console.log(`Wrote ${relative(ROOT, BASELINE)}`);
    return 0;
  }
  const baseline = JSON.parse(readFileSync(BASELINE, "utf-8"));
  let status = 0;
  for (const name of names) {
    const { label, advice } = CHECKS[name];
    const found = increases(countCalls(ROOT, name), baseline[name]);
    for (const { file, count, allowed } of found) {
      console.error(
        `${file}: ${count} ${label}(s), the baseline allows ${allowed}. ${advice}`,
      );
      status = 1;
    }
    if (!found.length) {
      console.log(`No file has more ${label}s than the baseline.`);
    }
  }
  return status;
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  process.exitCode = main(process.argv.slice(2));
}
