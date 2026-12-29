#!/usr/bin/env node
/**
 * Generate docs/MESSAGES.md from the catalogue in lib/core/messages.js.
 *
 * Usage:
 *   node contrib/gen-messages-doc.mjs            # generate
 *   node contrib/gen-messages-doc.mjs --check    # fail if the page is stale
 */

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";

import { MESSAGE_AREAS, MESSAGES } from "../lib/core/messages.js";

export const DOC_PATH = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "docs",
  "MESSAGES.md",
);

// Angle brackets and braces in a sentence must not be read as markup.
const prose = (text) => text.replace(/</g, "&lt;").replace(/>/g, "&gt;");

/**
 * Render the documentation page.
 *
 * @returns {string} Markdown of the whole page
 */
export function renderMessagesDoc() {
  const lines = [
    "# Messages",
    "",
    "When something goes wrong, cdxgen reports a code, what happened and what to do. A code is `CDX` followed by four digits. A code never changes its meaning and is never given to another message, so it is safe to search for it or to match it in a script.",
    "",
    "Words in braces, such as `{path}`, are filled in by cdxgen. Where a message names a container image, cdxgen uses the tag of your release.",
    "",
    "This page is generated from `lib/core/messages.js`. Run `node contrib/gen-messages-doc.mjs` after changing it.",
    "",
    "| Codes | Area |",
    "| --- | --- |",
  ];
  for (const { title, from, to } of Object.values(MESSAGE_AREAS)) {
    lines.push(`| CDX${from} to CDX${to} | ${title} |`);
  }
  for (const [area, { title }] of Object.entries(MESSAGE_AREAS)) {
    const entries = Object.values(MESSAGES)
      .filter((entry) => entry.area === area)
      .sort((a, b) => a.code.localeCompare(b.code));
    for (const entry of entries) {
      lines.push(
        "",
        `## ${entry.code}`,
        "",
        `${title}, ${entry.severity}.`,
        "",
        prose(entry.what),
        "",
        `**What to do:** ${prose(entry.action)}`,
      );
      if (entry.image !== undefined) {
        const name = entry.image ? `cdxgen-${entry.image}` : "cdxgen";
        lines.push("", `\`{image}\` is \`ghcr.io/cdxgen/${name}\`.`);
      }
    }
  }
  return `${lines.join("\n")}\n`;
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  const page = renderMessagesDoc();
  if (process.argv.includes("--check")) {
    let current = "";
    try {
      current = readFileSync(DOC_PATH, "utf8").replace(/\r\n/g, "\n");
    } catch {
      // A missing page is reported as stale.
    }
    if (current !== page) {
      console.error(
        "docs/MESSAGES.md is stale. Run node contrib/gen-messages-doc.mjs.",
      );
      process.exit(1);
    }
  } else {
    writeFileSync(DOC_PATH, page);
  }
}
