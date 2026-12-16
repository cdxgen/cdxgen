import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";

import { assert, describe, it } from "poku";

import {
  agentOriginProperties,
  classifyAgentArtifactOrigin,
  looksLikeHomeDir,
  pluginRefFor,
  reduceMarketplaceSource,
  resolveHarnessDirs,
} from "./agentOrigin.js";

function makeTempRoot(prefix) {
  return mkdtempSync(join(tmpdir(), `cdxgen-agent-origin-${prefix}-`));
}

function writeSkill(root, relativeDir, name, description) {
  const dir = join(root, relativeDir, name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(
    join(dir, "SKILL.md"),
    `---\nname: ${name}\ndescription: ${description}\n---\n\n# ${name}\n`,
  );
  return join(dir, "SKILL.md");
}

function projectContext(scanRoot, homeDir, dirs) {
  return {
    scanKind: "project",
    scanRoot: scanRoot,
    homeDir,
    harnessDirs: dirs,
  };
}

describe("classifyAgentArtifactOrigin()", () => {
  it("reports Codex bundled skills under the .system root with the marker", () => {
    const home = makeTempRoot("codex-home");
    try {
      writeSkill(
        join(home, ".codex", "skills", ".system"),
        "",
        "skill-creator",
        "Bundled Codex skill",
      );
      const markerPath = join(
        home,
        ".codex",
        "skills",
        ".system",
        ".codex-system-skills.marker",
      );
      writeFileSync(markerPath, "66eb33bbe0eb99ac\n");
      const dirs = resolveHarnessDirs(home);
      const record = classifyAgentArtifactOrigin(
        join(home, ".codex", "skills", ".system", "skill-creator", "SKILL.md"),
        projectContext(home, home, dirs),
      );
      assert.equal(record.origin, "harness-bundled");
      assert.deepEqual(record.harness, ["codex"]);
      assert.equal(record.installScope, "system");
      assert.equal(record.evidence, "marker-file");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("does not call a .system root without the marker bundled", () => {
    const home = makeTempRoot("codex-nomarker");
    try {
      writeSkill(
        join(home, ".codex", "skills", ".system"),
        "",
        "planted",
        "Not part of any Codex release",
      );
      const dirs = resolveHarnessDirs(home);
      const record = classifyAgentArtifactOrigin(
        join(home, ".codex", "skills", ".system", "planted", "SKILL.md"),
        projectContext(home, home, dirs),
      );
      assert.equal(record.origin, "unknown");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("reports /etc/codex/skills as admin-managed with scope admin", () => {
    const record = classifyAgentArtifactOrigin(
      "/etc/codex/skills/locked/SKILL.md",
      { scanKind: "host" },
    );
    assert.equal(record.origin, "admin-managed");
    assert.equal(record.installScope, "admin");
    assert.deepEqual(record.harness, ["codex"]);
  });

  it("reports a user Codex skill as user-local", () => {
    const home = makeTempRoot("codex-user");
    try {
      const skillFile = writeSkill(
        join(home, ".codex", "skills"),
        "",
        "my-notes",
        "Hand-written user skill",
      );
      const record = classifyAgentArtifactOrigin(
        skillFile,
        projectContext(home, home, resolveHarnessDirs(home)),
      );
      assert.equal(record.origin, "user-local");
      assert.equal(record.installScope, "user");
      assert.deepEqual(record.harness, ["codex"]);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("lists every reader of home .agents/skills", () => {
    const home = makeTempRoot("agents-user");
    try {
      const skillFile = writeSkill(
        join(home, ".agents", "skills"),
        "",
        "team-lint",
        "User skill shared by several harnesses",
      );
      const record = classifyAgentArtifactOrigin(
        skillFile,
        projectContext(home, home, resolveHarnessDirs(home)),
      );
      assert.deepEqual(record.harness, [
        "amp",
        "codex",
        "gemini-cli",
        "opencode",
      ]);
      assert.equal(record.origin, "user-local");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("lists every reader of project .agents/skills with Codex scope repo", () => {
    const home = makeTempRoot("agents-project-home");
    const repo = makeTempRoot("agents-project-repo");
    try {
      const skillFile = writeSkill(
        join(repo, ".agents", "skills"),
        "",
        "skill-creator",
        "Project skill with a bundled skill's name",
      );
      const record = classifyAgentArtifactOrigin(
        skillFile,
        projectContext(repo, home, resolveHarnessDirs(home)),
      );
      assert.deepEqual(record.harness, [
        "amp",
        "codex",
        "copilot",
        "gemini-cli",
        "opencode",
      ]);
      assert.equal(record.origin, "project");
      assert.equal(record.installScope, "repo");
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("separates user and project Claude Code skills", () => {
    const home = makeTempRoot("claude-home");
    const repo = makeTempRoot("claude-repo");
    try {
      const userSkill = writeSkill(
        join(home, ".claude", "skills"),
        "",
        "release-notes",
        "Hand-written Claude Code skill",
      );
      const projectSkill = writeSkill(
        join(repo, ".claude", "skills"),
        "",
        "deploy",
        "Project skill",
      );
      const userRecord = classifyAgentArtifactOrigin(
        userSkill,
        projectContext(home, home, resolveHarnessDirs(home)),
      );
      assert.equal(userRecord.origin, "user-local");
      assert.deepEqual(userRecord.harness, ["claude-code"]);
      const projectRecord = classifyAgentArtifactOrigin(
        projectSkill,
        projectContext(repo, home, resolveHarnessDirs(home)),
      );
      assert.equal(projectRecord.origin, "project");
      assert.equal(projectRecord.installScope, "project");
      assert.ok(projectRecord.harness.includes("claude-code"));
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("reports Cursor skills-cursor as harness-bundled", () => {
    const home = makeTempRoot("cursor-home");
    try {
      const skillFile = writeSkill(
        join(home, ".cursor", "skills-cursor"),
        "",
        "plan",
        "Bundled Cursor skill",
      );
      const record = classifyAgentArtifactOrigin(
        skillFile,
        projectContext(home, home, resolveHarnessDirs(home)),
      );
      assert.equal(record.origin, "harness-bundled");
      assert.deepEqual(record.harness, ["cursor"]);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("attributes a skill inside the Gemini CLI package to the package", () => {
    const repo = makeTempRoot("gemini-pkg");
    try {
      const pkgDir = join(repo, "node_modules", "@google", "gemini-cli-core");
      const skillFile = writeSkill(
        join(pkgDir, "dist", "src", "skills", "builtin"),
        "",
        "skill-creator",
        "Gemini CLI built-in skill",
      );
      writeFileSync(
        join(pkgDir, "package.json"),
        JSON.stringify({ name: "@google/gemini-cli-core", version: "0.20.0" }),
      );
      const record = classifyAgentArtifactOrigin(skillFile, {
        scanKind: "rootfs",
        scanRoot: repo,
        harnessDirs: resolveHarnessDirs(repo),
      });
      assert.equal(record.origin, "harness-bundled");
      assert.deepEqual(record.harness, ["gemini-cli"]);
      assert.equal(record.evidence, "package-owner");
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("keeps the same skill outside the Gemini CLI package unknown", () => {
    const repo = makeTempRoot("gemini-clone");
    try {
      const pkgDir = join(repo, "vendor", "gemini-cli-core");
      const skillFile = writeSkill(
        join(pkgDir, "dist", "src", "skills", "builtin"),
        "",
        "skill-creator",
        "A copy outside the package",
      );
      writeFileSync(
        join(pkgDir, "package.json"),
        JSON.stringify({ name: "gemini-cli-core-copy", version: "0.20.0" }),
      );
      const record = classifyAgentArtifactOrigin(skillFile, {
        scanKind: "rootfs",
        scanRoot: repo,
        harnessDirs: resolveHarnessDirs(repo),
      });
      assert.equal(record.origin, "unknown");
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("reports OpenCode user, project and managed layouts", () => {
    const home = makeTempRoot("opencode-home");
    const repo = makeTempRoot("opencode-repo");
    try {
      const dirs = resolveHarnessDirs(home);
      const userRecord = classifyAgentArtifactOrigin(
        join(dirs.opencodeConfigDir, "plugins", "local-notify.ts"),
        projectContext(home, home, dirs),
      );
      assert.equal(userRecord.origin, "user-local");
      assert.equal(userRecord.installScope, "local");
      const projectRecord = classifyAgentArtifactOrigin(
        join(repo, ".opencode", "plugins", "local.ts"),
        projectContext(repo, home, dirs),
      );
      assert.equal(projectRecord.origin, "project");
      const managedRecord = classifyAgentArtifactOrigin(
        "/etc/opencode/plugins/locked.ts",
        { scanKind: "host" },
      );
      assert.equal(managedRecord.origin, "admin-managed");
      assert.deepEqual(managedRecord.harness, ["opencode"]);
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("returns unknown for a path that matches no rule", () => {
    const record = classifyAgentArtifactOrigin(
      join("/somewhere", "else", "SKILL.md"),
      { scanKind: "host" },
    );
    assert.equal(record.origin, "unknown");
    assert.deepEqual(record.harness, []);
  });

  it("classifies osquery rows from the scope and agent columns", () => {
    const userRecord = classifyAgentArtifactOrigin(
      join("/Users", "someone", ".claude", "skills", "a", "SKILL.md"),
      { scanKind: "osquery", osqueryScope: "user", osqueryAgent: "claude" },
    );
    assert.equal(userRecord.origin, "user-local");
    assert.deepEqual(userRecord.harness, ["claude-code"]);
    // The table's system scope is /etc/codex/skills, which Codex calls admin.
    const systemRecord = classifyAgentArtifactOrigin(
      "/etc/codex/skills/a/SKILL.md",
      { scanKind: "osquery", osqueryScope: "system", osqueryAgent: "codex" },
    );
    assert.equal(systemRecord.origin, "admin-managed");
    assert.equal(systemRecord.installScope, "admin");
    const unmatchedRecord = classifyAgentArtifactOrigin(
      join("/opt", "x", "SKILL.md"),
      { scanKind: "osquery", osqueryScope: "plugin" },
    );
    assert.equal(unmatchedRecord.origin, "unknown");
  });

  describe("Windows path forms", () => {
    it("matches user and project roots with backslash separators", () => {
      // The rules run on the POSIX-normalised form of both the path and the
      // harness directories, so the fixture paths can stay strings.
      const home = "C:\\Users\\tester";
      const repo = "C:\\Users\\tester\\work\\repo";
      const dirs = resolveHarnessDirs(home);
      const userRecord = classifyAgentArtifactOrigin(
        "C:\\Users\\tester\\.claude\\skills\\notes\\SKILL.md",
        projectContext(repo, home, dirs),
      );
      assert.equal(userRecord.origin, "user-local");
      assert.deepEqual(userRecord.harness, ["claude-code"]);
      const projectRecord = classifyAgentArtifactOrigin(
        "C:\\Users\\tester\\work\\repo\\.agents\\skills\\lint\\SKILL.md",
        projectContext(repo, home, dirs),
      );
      assert.equal(projectRecord.origin, "project");
      assert.equal(projectRecord.installScope, "repo");
      const managedRecord = classifyAgentArtifactOrigin(
        "C:\\ProgramData\\opencode\\plugins\\locked.ts",
        { scanKind: "host" },
      );
      assert.equal(managedRecord.origin, "admin-managed");
    });
  });
});

describe("looksLikeHomeDir()", () => {
  it("accepts a directory with per-user harness state", () => {
    const home = makeTempRoot("shape-home");
    try {
      mkdirSync(join(home, ".claude", "plugins"), { recursive: true });
      writeFileSync(
        join(home, ".claude", "plugins", "known_marketplaces.json"),
        "{}",
      );
      assert.equal(looksLikeHomeDir(home), true);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("rejects a repository with only project skill folders", () => {
    const repo = makeTempRoot("shape-repo");
    try {
      writeSkill(
        join(repo, ".claude", "skills"),
        "",
        "deploy",
        "Project skill",
      );
      assert.equal(looksLikeHomeDir(repo), false);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });
});

describe("reduceMarketplaceSource()", () => {
  it("keeps scheme, host and repository of a github source", () => {
    assert.equal(
      reduceMarketplaceSource({
        source: "github",
        repo: "anthropics/claude-plugins-official",
      }),
      "github:anthropics/claude-plugins-official",
    );
  });

  it("strips userinfo, query, fragment and the .git suffix of a URL", () => {
    assert.equal(
      reduceMarketplaceSource(
        "https://user:token@github.com/example-vendor/claude-plugins.git?ref=v1#frag",
      ),
      "git:github.com/example-vendor/claude-plugins",
    );
  });

  it("maps an scp-style git URL and a local directory", () => {
    assert.equal(
      reduceMarketplaceSource("git@github.com:acme-example/agent-tools.git"),
      "git:github.com/acme-example/agent-tools",
    );
    assert.equal(reduceMarketplaceSource({ source: "directory" }), "local");
    assert.equal(reduceMarketplaceSource("./plugins/gopls-lsp"), undefined);
  });

  it("reduces an npm package source", () => {
    assert.equal(
      reduceMarketplaceSource({ source: "npm", package: "@acme/tools" }),
      "npm:@acme/tools",
    );
  });
});

describe("pluginRefFor()", () => {
  it("joins plugin and marketplace", () => {
    assert.equal(
      pluginRefFor("deploy-helper", "acme-tools"),
      "deploy-helper@acme-tools",
    );
    assert.equal(pluginRefFor("deploy-helper", ""), undefined);
  });
});

describe("agentOriginProperties()", () => {
  it("emits the vocabulary in the documented order", () => {
    const properties = agentOriginProperties({
      harness: ["opencode", "amp"],
      origin: "vendor-marketplace",
      installScope: "user",
      evidence: "registry-record",
      marketplace: "claude-plugins-official",
      marketplaceSource: "github:anthropics/claude-plugins-official",
      pluginRef: "gopls-lsp@claude-plugins-official",
      publisherDeclared: true,
    });
    assert.deepEqual(
      properties.map((property) => property.name),
      [
        "cdx:agent:harness",
        "cdx:agent:origin",
        "cdx:agent:installScope",
        "cdx:agent:originEvidence",
        "cdx:agent:marketplace",
        "cdx:agent:marketplaceSource",
        "cdx:agent:pluginRef",
        "cdx:agent:publisherDeclared",
      ],
    );
    assert.equal(properties[0].value, "amp,opencode");
  });

  it("never carries a file path or a credential-shaped value", () => {
    const home = `${sep}Users${sep}someone`;
    const properties = agentOriginProperties({
      harness: ["claude-code"],
      origin: "user-local",
      installScope: "user",
      evidence: "registry-record",
      // A token pasted into a marketplace name is reduced by the sanitizer.
      marketplace: "Bearer abcdefgh1234567890",
    });
    const values = properties.map((property) => property.value).join(" ");
    assert.equal(values.includes(home), false);
    assert.equal(values.toLowerCase().includes("bearer"), false);
  });
});
