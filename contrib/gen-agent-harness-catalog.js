#!/usr/bin/env node
// gen-agent-harness-catalog.js: build the versioned catalog of harness-bundled
// agent skills that data/agent-harness-bundled.json holds.
//
// This runs in a maintainer's checkout, never during a scan. For each harness
// and each release tag in the configured range it fetches the upstream source
// at that tag into a scratch directory and records every bundled artifact's
// name and the SHA-256 of each file the artifact contains. Scans read the
// committed catalog and never touch the network.
//
// Usage:
//   node contrib/gen-agent-harness-catalog.js \
//     --codex-tags rust-v0.137.0,rust-v0.138.0 \
//     --gemini-tags v0.20.0 \
//     --out data/agent-harness-bundled.json
//
// Cursor's skills-cursor folder and Claude Desktop's anthropic-skills plugin
// have no public source, so they stay out of the catalog (path evidence
// only) unless a maintainer supplies the files from an installed copy with
// --input <harness>=<dir>:<version>, recorded with the version they came
// from.

import { spawnSync } from "node:child_process";
import {
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import process from "node:process";

import {
  buildCatalogSection,
  hashArtifactFolder,
  mergeCatalogSections,
  parseCatalogInput,
} from "../lib/inventory/agentHarnessCatalog.js";

function parseArgs(argv) {
  const args = { out: "data/agent-harness-bundled.json", inputs: [] };
  for (let index = 2; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--out") {
      args.out = argv[++index];
    } else if (arg === "--codex-tags") {
      args.codexTags = argv[++index].split(",").filter(Boolean);
    } else if (arg === "--gemini-tags") {
      args.geminiTags = argv[++index].split(",").filter(Boolean);
    } else if (arg === "--input") {
      // <harness>=<dir>:<version>
      args.inputs.push(argv[++index]);
    } else if (arg === "--help" || arg === "-h") {
      process.stdout.write(`${process.argv[1]}: see the header comment\n`);
      process.exit(0);
    }
  }
  return args;
}

// One upstream repository per harness, with the folder its bundled skills
// ship in and the tag prefix the releases use.
const UPSTREAM = {
  codex: {
    repo: "https://github.com/openai/codex",
    folder: "codex-rs/skills/src/assets/samples",
    tagPrefix: "rust-v",
  },
  "gemini-cli": {
    repo: "https://github.com/google-gemini/gemini-cli",
    folder: "packages/core/src/skills/builtin",
    tagPrefix: "",
  },
};

function run(command, args, options) {
  const result = spawnSync(command, args, {
    encoding: "utf-8",
    ...options,
  });
  if (result.status !== 0) {
    throw new Error(
      `${command} ${args.join(" ")} failed: ${result.stderr || result.stdout}`,
    );
  }
  return result;
}

/**
 * Fetch one upstream tag and return { <artifact name>: { <file>: <sha256> } }
 * for its bundled skills folder.
 */
function collectUpstream(harness, tag, scratchDir) {
  const source = UPSTREAM[harness];
  const checkout = join(scratchDir, `${harness}-${tag.replace(/[^a-zA-Z0-9.-]/g, "-")}`);
  run("git", [
    "clone",
    "--quiet",
    "--depth",
    "1",
    "--branch",
    tag,
    source.repo,
    checkout,
  ]);
  const skillsDir = join(checkout, source.folder);
  const artifacts = {};
  for (const entry of readdirSync(skillsDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) {
      continue;
    }
    artifacts[entry.name] = hashArtifactFolder(join(skillsDir, entry.name));
  }
  return artifacts;
}

function main() {
  const args = parseArgs(process.argv);
  // Sections of harnesses this run does not rebuild, and the inputs merged
  // below, extend what the output file already holds.
  let previous = {};
  try {
    previous = JSON.parse(readFileSync(args.out, "utf-8"));
  } catch {
    // No earlier catalog to extend.
  }
  const catalog = {
    generatedAt: new Date().toISOString(),
    // The tags each harness section was built from, so a maintainer can
    // re-run the generator over the same range.
    range: {
      codex: args.codexTags || previous.range?.codex || [],
      "gemini-cli": args.geminiTags || previous.range?.["gemini-cli"] || [],
    },
    harnesses: { ...previous.harnesses },
  };
  const scratchDir = mkdtempSync(join(tmpdir(), "cdxgen-harness-catalog-"));
  try {
    for (const [harness, tags] of Object.entries({ codex: args.codexTags || [], "gemini-cli": args.geminiTags || [] })) {
      if (!tags.length) {
        continue;
      }
      const versions = {};
      for (const tag of tags) {
        process.stdout.write(`Fetching ${harness} at ${tag}\n`);
        versions[tag] = collectUpstream(harness, tag, scratchDir);
      }
      catalog.harnesses[harness] = buildCatalogSection(versions);
    }
    for (const input of args.inputs) {
      // <harness>=<dir>:<version>, for bundles no upstream source covers.
      const parsed = parseCatalogInput(input);
      if (!parsed) {
        process.stderr.write(
          `Ignoring --input ${input}: expected <harness>=<dir>:<version>\n`,
        );
        continue;
      }
      const artifacts = {
        [parsed.version]: {
          [basename(parsed.dir)]: hashArtifactFolder(parsed.dir),
        },
      };
      catalog.harnesses[parsed.harness] = mergeCatalogSections(
        catalog.harnesses[parsed.harness],
        buildCatalogSection(artifacts),
      );
    }
    if (!Object.keys(catalog.harnesses).length) {
      process.stderr.write("Nothing to catalog: pass --codex-tags or --gemini-tags\n");
      process.exit(2);
    }
    writeFileSync(args.out, `${JSON.stringify(catalog, null, 2)}\n`);
    process.stdout.write(`Catalog written to ${args.out}\n`);
  } finally {
    rmSync(scratchDir, { recursive: true, force: true });
  }
}

main();
