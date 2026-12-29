#!/usr/bin/env node
/**
 * Write the option tables of docs/CLI.md from the option definitions that the
 * commands and their --help use.
 *
 * Usage:
 *   node contrib/gen-cli-docs.mjs            # write the tables
 *   node contrib/gen-cli-docs.mjs --check    # fail if they differ from the file
 */

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const docFile = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "docs",
  "CLI.md",
);
const BEGIN = "<!-- BEGIN generated option tables -->";
const END = "<!-- END generated option tables -->";

// Some defaults come from the environment, which must not reach the file.
for (const name of Object.keys(process.env)) {
  if (/^(CDXGEN_|SBOM_SIGN_)|^(GOLEM|RUSI|SCALASEM)_CMD$/.test(name)) {
    delete process.env[name];
  }
}

const { formatDescription, formatFlags, topicsOf } = await import(
  "../lib/cli/help.js"
);
const { describeCommand } = await import("../lib/cli/options/index.js");

const cell = (text) =>
  text.replaceAll("|", "\\|").replaceAll("<", "&lt;").replace(/\s+/g, " ");

function tables(command, only) {
  const lines = [];
  const { options } = describeCommand(command);
  for (const topic of topicsOf(options)) {
    const entries = topic.entries.filter(([name]) => !only || only(name));
    if (!entries.length) {
      continue;
    }
    lines.push(
      `#### ${command}: ${topic.title} (\`--help ${topic.id}\`)`,
      "",
      "| Option | Description |",
      "| ------ | ----------- |",
      ...entries.map(
        ([name, definition]) =>
          `| \`${formatFlags(name, definition).replaceAll("|", "\\|")}\` | ${cell(formatDescription(definition))} |`,
      ),
      "",
    );
  }
  return lines;
}

const commands = [
  "cdxgen",
  "evinse",
  "hbom",
  "tracebom",
  "cdx-audit",
  "cdx-convert",
  "cdx-sign",
  "cdx-validate",
  "cdx-verify",
];
const generated = [
  BEGIN,
  "",
  ...commands.flatMap((command) => tables(command)),
  END,
].join("\n");

const current = readFileSync(docFile, "utf8").replaceAll("\r\n", "\n");
const start = current.indexOf(BEGIN);
const end = current.indexOf(END);
if (start === -1 || end === -1) {
  console.error(`${docFile} has no generated option tables markers.`);
  process.exit(1);
}
const next = `${current.slice(0, start)}${generated}${current.slice(end + END.length)}`;

if (process.argv.includes("--check")) {
  if (next !== current) {
    console.error(
      "docs/CLI.md is out of date. Run: node contrib/gen-cli-docs.mjs",
    );
    process.exit(1);
  }
} else {
  writeFileSync(docFile, next);
}
