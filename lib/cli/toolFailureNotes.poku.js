import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { getNoteGroups, getNotes } from "../core/notes.js";
import { resetRunState } from "../core/runState.js";

const actualFs = await import("../core/fs.js");

const failed = { status: 1, stdout: "", stderr: "the tool failed" };

/**
 * A safeSpawnSync under which every tool fails, apart from the version probes
 * named in `answers`.
 */
const failingTools =
  (answers = {}) =>
  (command, args = []) => {
    const line = `${command.replace(/\.(cmd|exe|bat)$/, "")} ${args[0]}`;
    return line in answers
      ? { status: 0, stdout: answers[line], stderr: "" }
      : failed;
  };

const load = (modulePath, answers) =>
  esmock(modulePath, {
    "../core/fs.js": { ...actualFs, safeSpawnSync: failingTools(answers) },
  });

/** Run `scan` over a tree of files and return the notes of one message. */
async function scanFailing(files, code, scan) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-notes-"));
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, name)), { recursive: true });
    writeFileSync(join(root, name), content);
  }
  resetRunState();
  try {
    await scan(root);
    return {
      root,
      notes: getNotes().filter((note) => note.code === code),
      groups: getNoteGroups().filter((group) => group.code === code),
    };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** One note per project, all folded into one group of the ecosystem. */
function assertFolded(
  { root, notes, groups },
  { ecosystem, severity, subjects },
) {
  assert.deepStrictEqual(
    notes.map((note) => [note.ecosystem, note.severity, note.subject]).sort(),
    subjects.map((dir) => [ecosystem, severity, join(root, dir)]).sort(),
  );
  assert.strictEqual(groups.length, 1);
  assert.strictEqual(groups[0].count, subjects.length);
}

const options = (projectType, extra = {}) => ({
  multiProject: true,
  installDeps: true,
  specVersion: 1.7,
  projectType: [projectType],
  ...extra,
});

await describe("a failing tool gives a coded note", async () => {
  await it("folds cargo failures of a Rust scan", async () => {
    const { createRustBom } = await load("./nativeBom.js");
    const manifest = (name) =>
      `[package]\nname = "${name}"\nversion = "1.0.0"\n`;
    const result = await scanFailing(
      { "a/Cargo.toml": manifest("a"), "b/Cargo.toml": manifest("b") },
      "CDX1532",
      (root) => createRustBom(root, options("rust", { lifecycle: "build" })),
    );
    assertFolded(result, {
      ecosystem: "rust",
      severity: "error",
      subjects: ["a", "b"],
    });
  });

  await it("folds swift failures", async () => {
    const { createSwiftBom } = await load("./nativeBom.js");
    const result = await scanFailing(
      { "a/Package.swift": "", "b/Package.swift": "" },
      "CDX1664",
      (root) => createSwiftBom(root, options("swift")),
    );
    assertFolded(result, {
      ecosystem: "swift",
      severity: "error",
      subjects: ["a", "b"],
    });
  });

  await it("folds composer install failures of a PHP scan", async () => {
    const { createPHPBom } = await load("./managedBom.js", {
      "composer --version": "Composer version 2.8.0",
    });
    const manifest = '{ "require": { "psr/log": "^3.0" } }';
    const result = await scanFailing(
      { "a/composer.json": manifest, "b/composer.json": manifest },
      "CDX1632",
      (root) => createPHPBom(root, options("php")),
    );
    assertFolded(result, {
      ecosystem: "php",
      severity: "error",
      subjects: ["a", "b"],
    });
  });

  await it("folds bundle install failures of a Ruby scan", async () => {
    const { createRubyBom } = await load("./managedBom.js");
    const manifest = 'source "https://rubygems.org"\ngem "rake"\n';
    const result = await scanFailing(
      { "a/Gemfile": manifest, "b/Gemfile": manifest },
      "CDX1601",
      (root) => createRubyBom(root, options("ruby")),
    );
    assertFolded(result, {
      ecosystem: "ruby",
      severity: "error",
      subjects: ["a", "b"],
    });
  });

  await it("folds dosai failures of a .NET scan", async () => {
    const { runDosaiCommand } = await esmock("../inventory/dosai.js", {
      "../inventory/plugins.js": { resolvePluginBinary: () => "dosai" },
      "../core/fs.js": { ...actualFs, safeSpawnSync: failingTools() },
    });
    const result = await scanFailing({}, "CDX1904", (root) => {
      for (const dir of ["a", "b"]) {
        runDosaiCommand("methods", join(root, dir), join(root, `${dir}.json`));
      }
    });
    assertFolded(result, {
      ecosystem: "csharp",
      severity: "warning",
      subjects: ["a", "b"],
    });
  });
});
