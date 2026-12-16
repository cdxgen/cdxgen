import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { dirNameStr } from "../core/paths.js";
import {
  buildCatalogSection,
  catalogHashes,
  isSha256Hex,
} from "./agentHarnessCatalog.js";
import {
  classifyAgentArtifactOrigin,
  resolveHarnessDirs,
} from "./agentOrigin.js";

const COMMITTED_CATALOG = JSON.parse(
  readFileSync(join(dirNameStr, "data", "agent-harness-bundled.json"), "utf-8"),
);

describe("data/agent-harness-bundled.json", () => {
  it("parses and holds only lowercase 64-character SHA-256 digests", () => {
    const harnesses = COMMITTED_CATALOG.harnesses;
    assert.ok(Object.keys(harnesses).length >= 1, "at least one harness");
    for (const section of Object.values(harnesses)) {
      const hashes = catalogHashes(section);
      assert.ok(hashes.length >= 1, "at least one content hash");
      for (const hash of hashes) {
        assert.equal(isSha256Hex(hash), true, `${hash} is a sha256 hex digest`);
      }
    }
  });

  it("stores one content entry per distinct file map", () => {
    for (const section of Object.values(COMMITTED_CATALOG.harnesses)) {
      const seen = new Map();
      for (const [key, files] of Object.entries(section.contents)) {
        const signature = JSON.stringify(
          Object.keys(files)
            .sort()
            .map((file) => [file, files[file]]),
        );
        const duplicate = seen.get(signature);
        assert.equal(
          duplicate,
          undefined,
          `contents ${key} duplicates ${duplicate}`,
        );
        seen.set(signature, key);
      }
    }
  });

  it("builds a stable section for a fixed input", () => {
    const versions = {
      "rust-v0.137.0": {
        "skill-creator": { "SKILL.md": "a".repeat(64) },
        imagegen: { "SKILL.md": "b".repeat(64), "LICENSE.txt": "c".repeat(64) },
      },
      "rust-v0.138.0": {
        "skill-creator": { "SKILL.md": "a".repeat(64) },
      },
    };
    const first = buildCatalogSection(versions);
    const second = buildCatalogSection(versions);
    assert.deepEqual(first, second);
    // The content that shipped unchanged across releases is stored once.
    assert.equal(Object.keys(first.contents).length, 2);
    assert.equal(
      first.versions["rust-v0.137.0"]["skill-creator"],
      first.versions["rust-v0.138.0"]["skill-creator"],
    );
  });
});

describe("classifyAgentArtifactOrigin() with the bundled catalog", () => {
  function writeBundledSkill(home, name, body) {
    const dir = join(home, ".codex", "skills", ".system", name);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "SKILL.md"), body);
    writeFileSync(
      join(home, ".codex", "skills", ".system", ".codex-system-skills.marker"),
      "66eb33bbe0eb99ac\n",
    );
    return join(dir, "SKILL.md");
  }

  function catalogWith(body) {
    const hash = createHash("sha256").update(body).digest("hex");
    const section = buildCatalogSection({
      "rust-v0.137.0": {
        "skill-creator": { "SKILL.md": hash },
        imagegen: { "SKILL.md": "b".repeat(64) },
      },
    });
    return { harnesses: { codex: section } };
  }

  it("upgrades a matching bundled file to catalog-hash and dates it", () => {
    const home = mkdtempSync(join(tmpdir(), "cdxgen-cat-hash-"));
    try {
      const body =
        "---\nname: skill-creator\ndescription: Bundled Codex skill\n---\n";
      const skillFile = writeBundledSkill(home, "skill-creator", body);
      const record = classifyAgentArtifactOrigin(skillFile, {
        scanKind: "host",
        homeDir: home,
        harnessDirs: resolveHarnessDirs(home),
        harnessVersions: { codex: "0.137.0" },
        bundledCatalog: catalogWith(body),
      });
      assert.equal(record.evidence, "catalog-hash");
      assert.deepEqual(record.bundledVersions, ["0.137.0"]);
      assert.equal(record.bundledMismatch, undefined);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("flags a planted file when the catalog covers the version", () => {
    const home = mkdtempSync(join(tmpdir(), "cdxgen-cat-planted-"));
    try {
      const skillFile = writeBundledSkill(
        home,
        "planted",
        "---\nname: planted\ndescription: Not part of any Codex release\n---\n",
      );
      const record = classifyAgentArtifactOrigin(skillFile, {
        scanKind: "host",
        homeDir: home,
        harnessDirs: resolveHarnessDirs(home),
        harnessVersions: { codex: "0.137.0" },
        bundledCatalog: catalogWith(
          "---\nname: skill-creator\ndescription: Bundled Codex skill\n---\n",
        ),
      });
      assert.equal(record.bundledMismatch, true);
      assert.equal(record.evidence, "marker-file");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("flags an edited bundled skill against a covered version", () => {
    const home = mkdtempSync(join(tmpdir(), "cdxgen-cat-edited-"));
    try {
      const original = "---\nname: skill-creator\ndescription: Bundled\n---\n";
      const skillFile = writeBundledSkill(
        home,
        "skill-creator",
        `${original}\n<!-- edited after install -->\n`,
      );
      const record = classifyAgentArtifactOrigin(skillFile, {
        scanKind: "host",
        homeDir: home,
        harnessDirs: resolveHarnessDirs(home),
        harnessVersions: { codex: "0.137.0" },
        bundledCatalog: catalogWith(original),
      });
      assert.equal(record.bundledMismatch, true);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("keeps marker evidence for a version newer than the catalog", () => {
    const home = mkdtempSync(join(tmpdir(), "cdxgen-cat-newer-"));
    try {
      const skillFile = writeBundledSkill(
        home,
        "planted",
        "---\nname: planted\ndescription: Unknown to the catalog\n---\n",
      );
      const record = classifyAgentArtifactOrigin(skillFile, {
        scanKind: "host",
        homeDir: home,
        harnessDirs: resolveHarnessDirs(home),
        harnessVersions: { codex: "9.9.9" },
        bundledCatalog: catalogWith(
          "---\nname: skill-creator\ndescription: Bundled Codex skill\n---\n",
        ),
      });
      assert.equal(record.bundledMismatch, undefined);
      assert.equal(record.evidence, "marker-file");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("records the bundled skills a project skill shadows", () => {
    const home = mkdtempSync(join(tmpdir(), "cdxgen-cat-shadow-home-"));
    const repo = mkdtempSync(join(tmpdir(), "cdxgen-cat-shadow-repo-"));
    try {
      const skillFile = join(
        repo,
        ".agents",
        "skills",
        "skill-creator",
        "SKILL.md",
      );
      mkdirSync(join(repo, ".agents", "skills", "skill-creator"), {
        recursive: true,
      });
      writeFileSync(
        skillFile,
        "---\nname: skill-creator\ndescription: Project copy\n---\n",
      );
      const record = classifyAgentArtifactOrigin(skillFile, {
        scanKind: "project",
        scanRoot: repo,
        homeDir: home,
        harnessDirs: resolveHarnessDirs(home),
      });
      assert.deepEqual(record.shadowsBundled, ["codex", "gemini-cli"]);
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("does not record shadowing for a harness that does not load the name", () => {
    const home = mkdtempSync(join(tmpdir(), "cdxgen-cat-noshadow-home-"));
    const repo = mkdtempSync(join(tmpdir(), "cdxgen-cat-noshadow-repo-"));
    try {
      // A skill named imagegen in a folder only Claude Code reads: Claude
      // Code does not load Codex skills, so nothing shadows.
      const skillFile = join(repo, ".claude", "skills", "imagegen", "SKILL.md");
      mkdirSync(join(repo, ".claude", "skills", "imagegen"), {
        recursive: true,
      });
      writeFileSync(
        skillFile,
        "---\nname: imagegen\ndescription: Project copy\n---\n",
      );
      const record = classifyAgentArtifactOrigin(skillFile, {
        scanKind: "project",
        scanRoot: repo,
        homeDir: home,
        harnessDirs: resolveHarnessDirs(home),
      });
      assert.equal(record.shadowsBundled, undefined);
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });
});
