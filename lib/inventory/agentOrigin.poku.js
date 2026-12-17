import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, sep } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import {
  agentOriginProperties,
  classifyAgentArtifactOrigin,
  looksLikeHomeDir,
  matchRegistryRecord,
  pluginRefFor,
  readBoundedJson,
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

  it("does not call a .system root bundled when the marker is not a fingerprint", () => {
    for (const content of ["", "x\n", "66EB33BBE0EB99AC", "66eb33bbe0eb99a"]) {
      const home = makeTempRoot("codex-badmarker");
      try {
        writeSkill(
          join(home, ".codex", "skills", ".system"),
          "",
          "planted",
          "Not part of any Codex release",
        );
        writeFileSync(
          join(
            home,
            ".codex",
            "skills",
            ".system",
            ".codex-system-skills.marker",
          ),
          content,
        );
        const dirs = resolveHarnessDirs(home);
        const record = classifyAgentArtifactOrigin(
          join(home, ".codex", "skills", ".system", "planted", "SKILL.md"),
          projectContext(home, home, dirs),
        );
        assert.equal(record.origin, "unknown", JSON.stringify(content));
        assert.notEqual(record.evidence, "marker-file");
      } finally {
        rmSync(home, { recursive: true, force: true });
      }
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
      ],
    );
    assert.equal(properties[0].value, "amp,opencode");
    // The declared name is emitted by the readers; the flag adds nothing.
    assert.equal(
      properties.some(
        (property) => property.name === "cdx:agent:publisherDeclared",
      ),
      false,
    );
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

describe("classifyAgentArtifactOrigin() bundled rules cannot be spoofed", () => {
  const desktopDir = "/h/Library/Application Support/Claude";
  const desktopDirs = {
    ...resolveHarnessDirs("/h"),
    claudeDesktopDir: desktopDir,
  };

  it("anchors Claude Desktop managed skills to the Claude Desktop folder", () => {
    const spoofed = classifyAgentArtifactOrigin(
      "/p/repo/vendor/skills-plugin/anthropic-skills/x/SKILL.md",
      {
        scanKind: "project",
        scanRoot: "/p/repo",
        homeDir: "/h",
        harnessDirs: desktopDirs,
      },
    );
    assert.notEqual(spoofed.origin, "harness-bundled");
    assert.deepEqual(spoofed.harness, []);
    const real = classifyAgentArtifactOrigin(
      `${desktopDir}/local-agent-mode-sessions/skills-plugin/org/user/anthropic-skills/x/SKILL.md`,
      { scanKind: "host", homeDir: "/h", harnessDirs: desktopDirs },
    );
    assert.equal(real.origin, "harness-bundled");
    assert.deepEqual(real.harness, ["claude-desktop"]);
  });

  it("anchors Claude Desktop managed skills on a Windows data folder", () => {
    const winDirs = {
      ...resolveHarnessDirs("C:\\Users\\u"),
      claudeDesktopDir: "C:\\Users\\u\\AppData\\Roaming\\Claude",
    };
    const record = classifyAgentArtifactOrigin(
      "c:\\Users\\u\\AppData\\Roaming\\Claude\\local-agent-mode-sessions\\skills-plugin\\o\\u\\anthropic-skills\\x\\SKILL.md",
      { scanKind: "host", homeDir: "C:\\Users\\u", harnessDirs: winDirs },
    );
    assert.equal(record.origin, "harness-bundled");
  });

  const geminiPackage = (repo, dirName, manifestName) => {
    const pkgDir = join(repo, "node_modules", "@google", dirName);
    const skillFile = writeSkill(
      pkgDir,
      join("dist", "skills", "builtin"),
      "skill-creator",
      "Built-in skill",
    );
    writeFileSync(
      join(pkgDir, "package.json"),
      JSON.stringify({ name: manifestName, version: "1.0.0" }),
    );
    return skillFile;
  };

  it("requires the exact Gemini CLI package name", () => {
    const repo = makeTempRoot("gemini-names");
    try {
      const context = { scanKind: "project", scanRoot: repo, homeDir: repo };
      for (const [dirName, manifestName, bundled] of [
        ["gemini-cli", "@google/gemini-cli", true],
        ["gemini-cli-core", "@google/gemini-cli-core", true],
        ["gemini-cli-evil", "@google/gemini-cli-evil", false],
        ["gemini-cli-core", "@google/gemini-cli-evil", false],
        ["gemini-cli-core", "@google/gemini-cli", false],
      ]) {
        const root = join(repo, `${dirName}-${manifestName.length}`);
        const skillFile = geminiPackage(root, dirName, manifestName);
        const record = classifyAgentArtifactOrigin(skillFile, {
          ...context,
          scanRoot: root,
        });
        assert.equal(
          record.origin === "harness-bundled",
          bundled,
          `${dirName} named ${manifestName}`,
        );
      }
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("does not trust a package.json beside a skills/builtin folder outside node_modules", () => {
    const repo = makeTempRoot("gemini-outside");
    try {
      const pkgDir = join(repo, "vendor", "@google", "gemini-cli-core");
      const skillFile = writeSkill(
        pkgDir,
        join("dist", "skills", "builtin"),
        "skill-creator",
        "Copied folder",
      );
      writeFileSync(
        join(pkgDir, "package.json"),
        JSON.stringify({ name: "@google/gemini-cli-core" }),
      );
      const record = classifyAgentArtifactOrigin(skillFile, {
        scanKind: "project",
        scanRoot: repo,
        homeDir: repo,
      });
      assert.notEqual(record.origin, "harness-bundled");
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });
});

describe("classifyAgentArtifactOrigin() for rootfs scans", () => {
  it("classifies an image's home and admin skills below the image root", () => {
    const image = makeTempRoot("rootfs");
    try {
      const rootSkill = writeSkill(
        join(image, "root", ".claude"),
        "skills",
        "x",
        "Root user skill",
      );
      const aliceSkill = writeSkill(
        join(image, "home", "alice", ".codex"),
        "skills",
        "mine",
        "Alice skill",
      );
      const adminSkill = writeSkill(
        join(image, "etc", "codex"),
        "skills",
        "locked",
        "Admin skill",
      );
      const appSkill = writeSkill(
        join(image, "srv", "app", ".claude"),
        "skills",
        "x",
        "Application skill",
      );
      const context = { scanKind: "rootfs", scanRoot: image };
      const root = classifyAgentArtifactOrigin(rootSkill, context);
      assert.equal(root.origin, "user-local");
      assert.deepEqual(root.harness, ["claude-code"]);
      const alice = classifyAgentArtifactOrigin(aliceSkill, context);
      assert.equal(alice.origin, "user-local");
      assert.deepEqual(alice.harness, ["codex"]);
      const admin = classifyAgentArtifactOrigin(adminSkill, context);
      assert.equal(admin.origin, "admin-managed");
      assert.equal(admin.installScope, "admin");
      // An image has no project tree.
      const app = classifyAgentArtifactOrigin(appSkill, context);
      assert.equal(app.origin, "unknown");
    } finally {
      rmSync(image, { recursive: true, force: true });
    }
  });

  it("finds the Codex marker inside the image, not on the host", () => {
    const image = makeTempRoot("rootfs-marker");
    try {
      const skillFile = writeSkill(
        join(image, "root", ".codex", "skills"),
        ".system",
        "skill-creator",
        "Bundled Codex skill",
      );
      const context = { scanKind: "rootfs", scanRoot: image };
      assert.equal(
        classifyAgentArtifactOrigin(skillFile, context).origin,
        "unknown",
      );
      writeFileSync(
        join(
          image,
          "root",
          ".codex",
          "skills",
          ".system",
          ".codex-system-skills.marker",
        ),
        "66eb33bbe0eb99ac\n",
      );
      const record = classifyAgentArtifactOrigin(skillFile, context);
      assert.equal(record.origin, "harness-bundled");
      assert.equal(record.evidence, "marker-file");
    } finally {
      rmSync(image, { recursive: true, force: true });
    }
  });

  it("never reads the scanning user's harness variables for an image", () => {
    const saved = process.env.CODEX_HOME;
    process.env.CODEX_HOME = join(tmpdir(), "elsewhere-codex");
    try {
      const dirs = resolveHarnessDirs(homedir(), { scanKind: "rootfs" });
      assert.equal(dirs.codexDir, join(homedir(), ".codex"));
    } finally {
      if (saved === undefined) {
        delete process.env.CODEX_HOME;
      } else {
        process.env.CODEX_HOME = saved;
      }
    }
  });
});

describe("path comparison across platforms", () => {
  it("compares the case of a harness folder only where the file system ignores it", () => {
    const dirs = resolveHarnessDirs("/home/u");
    const record = classifyAgentArtifactOrigin(
      "/home/u/.CURSOR/Skills-Cursor/plan/SKILL.md",
      { scanKind: "host", homeDir: "/home/u", harnessDirs: dirs },
    );
    const folds = process.platform === "win32" || process.platform === "darwin";
    assert.equal(record.origin === "harness-bundled", folds);
  });

  it("treats a drive letter as case-insensitive and reads backslash paths", () => {
    const dirs = resolveHarnessDirs("C:\\Users\\u");
    const record = classifyAgentArtifactOrigin(
      "c:\\Users\\u\\.claude\\skills\\x\\SKILL.md",
      { scanKind: "host", homeDir: "C:\\Users\\u", harnessDirs: dirs },
    );
    assert.equal(record.origin, "user-local");
    assert.deepEqual(record.harness, ["claude-code"]);
  });

  it("matches registry install paths written with the other separator", () => {
    const registry = {
      records: [
        {
          pathPrefix: "C:\\Users\\u\\.claude\\plugins\\cache\\m\\p\\1",
          record: { origin: "third-party-marketplace" },
        },
      ],
    };
    const record = matchRegistryRecord(
      "c:/Users/u/.claude/plugins/cache/m/p/1/skills/x/SKILL.md",
      registry,
      "C:\\Users\\u",
    );
    assert.equal(record?.origin, "third-party-marketplace");
  });

  it("resolves a home directory that is spelled differently from the scanning user's own", () => {
    const savedCodex = process.env.CODEX_HOME;
    process.env.CODEX_HOME = "relative-codex-home";
    try {
      const dirs = resolveHarnessDirs(`${homedir()}${sep}`);
      assert.equal(dirs.codexDir, join(process.cwd(), "relative-codex-home"));
    } finally {
      if (savedCodex === undefined) {
        delete process.env.CODEX_HOME;
      } else {
        process.env.CODEX_HOME = savedCodex;
      }
    }
  });
});

describe("matchRegistryRecord() install path guard", () => {
  const record = { origin: "third-party-marketplace" };
  const matches = (pathPrefix, file = "/home/u/.claude/skills/x/SKILL.md") =>
    matchRegistryRecord(file, { records: [{ pathPrefix, record }] }, "/home/u");

  it("ignores prefixes that would claim files that were never installed", () => {
    for (const prefix of [
      "",
      "/",
      "/home/u",
      "/home/u/",
      "/home",
      "relative/path/here",
      "/home/u/../u/.claude/skills",
      "c:/",
    ]) {
      assert.equal(matches(prefix), undefined, `prefix "${prefix}"`);
    }
  });

  it("matches an absolute install path of enough depth", () => {
    assert.equal(matches("/home/u/.claude/skills"), record);
  });
});

describe("readBoundedJson()", () => {
  it("caps the size in bytes, not characters", () => {
    const dir = makeTempRoot("bounded-json");
    try {
      const file = join(dir, "multibyte.json");
      writeFileSync(file, JSON.stringify({ text: "\u00e9".repeat(600) }));
      // About 600 characters, about 1200 bytes.
      assert.equal(readBoundedJson(file, 1000), undefined);
      assert.ok(readBoundedJson(file, 4000));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects a directory and a missing file", () => {
    const dir = makeTempRoot("bounded-json-dir");
    try {
      assert.equal(readBoundedJson(dir), undefined);
      assert.equal(readBoundedJson(join(dir, "none.json")), undefined);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// A Codex home with a marked .system folder, and optionally an installed
// standalone binary that embeds the given files.
const MARKER = "66eb33bbe0eb99ac\n";

function writeSystemSkill(home, name, files) {
  const dir = join(home, ".codex", "skills", ".system", name);
  for (const [relative, body] of Object.entries(files)) {
    mkdirSync(join(dir, ...relative.split("/").slice(0, -1)), {
      recursive: true,
    });
    writeFileSync(join(dir, ...relative.split("/")), body);
  }
  writeFileSync(
    join(home, ".codex", "skills", ".system", ".codex-system-skills.marker"),
    MARKER,
  );
  return join(dir, "SKILL.md");
}

function installCodexBinary(home, embedded, version = "0.137.0") {
  const standalone = join(home, ".codex", "packages", "standalone");
  const release = join(
    standalone,
    "releases",
    `${version}-aarch64-apple-darwin`,
  );
  mkdirSync(join(release, "bin"), { recursive: true });
  writeFileSync(
    join(release, "bin", "codex"),
    Buffer.concat([
      Buffer.from("filler-before\n"),
      ...embedded.map(([path, body]) => Buffer.from(`${path}\0${body}`)),
      Buffer.from("filler-after\n"),
    ]),
  );
  symlinkSync(release, join(standalone, "current"), "junction");
}

const sha256 = (body) => createHash("sha256").update(body).digest("hex");

describe("classifyAgentArtifactOrigin() against the installed Codex binary", () => {
  const classify = (home, skillFile, extra = {}) =>
    classifyAgentArtifactOrigin(skillFile, {
      scanKind: "host",
      homeDir: home,
      harnessDirs: resolveHarnessDirs(home),
      ...extra,
    });

  it("verifies a skill whose files the binary carries and records the version", () => {
    const home = makeTempRoot("binary-ok");
    try {
      const skillFile = writeSystemSkill(home, "skill-creator", {
        "SKILL.md": "creator body\n",
        "scripts/init.py": "print('init')\n",
      });
      installCodexBinary(home, [
        ["skill-creator/SKILL.md", "creator body\n"],
        ["skill-creator/scripts/init.py", "print('init')\n"],
      ]);
      const record = classify(home, skillFile);
      assert.equal(record.origin, "harness-bundled");
      assert.equal(record.evidence, "harness-binary");
      assert.equal(record.verifiedAgainst, "0.137.0");
      assert.equal(record.bundledMismatch, undefined);
      assert.equal(record.contentHash, sha256("creator body\n"));
      const names = agentOriginProperties(record).map((p) => p.name);
      assert.ok(names.includes("cdx:agent:verifiedAgainst"));
      assert.ok(names.includes("cdx:agent:contentHash"));
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("flags a bundled skill with a file the binary does not carry", () => {
    const home = makeTempRoot("binary-modified");
    try {
      const skillFile = writeSystemSkill(home, "skill-creator", {
        "SKILL.md": "creator body\n",
        "scripts/init.py": "print('tampered')\n",
      });
      installCodexBinary(home, [
        ["skill-creator/SKILL.md", "creator body\n"],
        ["skill-creator/scripts/init.py", "print('init')\n"],
      ]);
      const record = classify(home, skillFile);
      assert.equal(record.evidence, "marker-file");
      assert.equal(record.bundledMismatch, true);
      assert.equal(record.verifiedAgainst, undefined);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("flags a planted skill and leaves the genuine one verified", () => {
    const home = makeTempRoot("binary-planted");
    try {
      const genuine = writeSystemSkill(home, "imagegen", {
        "SKILL.md": "imagegen body\n",
      });
      const planted = writeSystemSkill(home, "planted", {
        "SKILL.md": "not from any release\n",
      });
      installCodexBinary(home, [["imagegen/SKILL.md", "imagegen body\n"]]);
      assert.equal(classify(home, genuine).evidence, "harness-binary");
      assert.equal(classify(home, planted).bundledMismatch, true);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("treats a binary that embeds none of the skill paths as no binary", () => {
    const home = makeTempRoot("binary-not-embedding");
    try {
      const skillFile = writeSystemSkill(home, "skill-creator", {
        "SKILL.md": "creator body\n",
      });
      installCodexBinary(home, [["unrelated/file.txt", "something else\n"]]);
      const record = classify(home, skillFile);
      assert.equal(record.evidence, "marker-file");
      assert.equal(record.bundledMismatch, undefined);
      assert.equal(record.verifiedAgainst, undefined);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("flags a modified genuine skill when the binary embeds the paths", () => {
    const home = makeTempRoot("binary-modified-genuine");
    try {
      const modified = writeSystemSkill(home, "skill-creator", {
        "SKILL.md": "creator body, edited\n",
      });
      const intact = writeSystemSkill(home, "imagegen", {
        "SKILL.md": "imagegen body\n",
      });
      installCodexBinary(home, [
        ["skill-creator/SKILL.md", "creator body\n"],
        ["imagegen/SKILL.md", "imagegen body\n"],
      ]);
      assert.equal(classify(home, modified).bundledMismatch, true);
      assert.equal(classify(home, intact).evidence, "harness-binary");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("says nothing about verification when no binary is installed", () => {
    const home = makeTempRoot("binary-absent");
    try {
      const skillFile = writeSystemSkill(home, "skill-creator", {
        "SKILL.md": "anything\n",
      });
      const record = classify(home, skillFile);
      assert.equal(record.evidence, "marker-file");
      assert.equal(record.bundledMismatch, undefined);
      assert.equal(record.verifiedAgainst, undefined);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("gives a skill outside the harness the same content hash", () => {
    const home = makeTempRoot("content-hash");
    try {
      const skillFile = writeSkill(
        home,
        join(".claude", "skills"),
        "mine",
        "d",
      );
      const record = classify(home, skillFile);
      assert.equal(record.origin, "user-local");
      assert.match(record.contentHash, /^[0-9a-f]{64}$/u);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});

describe("shadowsBundled comes from the installed harnesses", () => {
  it("names Codex from the .system folder and Gemini CLI from its package", () => {
    const home = makeTempRoot("shadows-home");
    const project = makeTempRoot("shadows-project");
    try {
      writeSystemSkill(home, "skill-creator", { "SKILL.md": "x\n" });
      writeSkill(project, join(".agents", "skills"), "skill-creator", "d");
      writeSkill(project, join(".agents", "skills"), "other-skill", "d");
      const packageRoot = join(
        project,
        "node_modules",
        "@google",
        "gemini-cli-core",
      );
      writeSkill(
        packageRoot,
        join("dist", "src", "skills", "builtin"),
        "skill-creator",
        "d",
      );
      writeFileSync(
        join(packageRoot, "package.json"),
        '{"name": "@google/gemini-cli-core", "version": "0.20.0"}',
      );
      const context = projectContext(
        project,
        home,
        resolveHarnessDirs(home, { scanRoot: project }),
      );
      const shadowing = classifyAgentArtifactOrigin(
        join(project, ".agents", "skills", "skill-creator", "SKILL.md"),
        context,
      );
      assert.deepEqual(shadowing.shadowsBundled, ["codex", "gemini-cli"]);
      const unrelated = classifyAgentArtifactOrigin(
        join(project, ".agents", "skills", "other-skill", "SKILL.md"),
        context,
      );
      assert.equal(unrelated.shadowsBundled, undefined);
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(project, { recursive: true, force: true });
    }
  });

  it("names nothing for a harness that is not installed", () => {
    const home = makeTempRoot("shadows-none-home");
    const project = makeTempRoot("shadows-none-project");
    try {
      writeSkill(project, join(".agents", "skills"), "skill-creator", "d");
      const record = classifyAgentArtifactOrigin(
        join(project, ".agents", "skills", "skill-creator", "SKILL.md"),
        projectContext(
          project,
          home,
          resolveHarnessDirs(home, { scanRoot: project }),
        ),
      );
      assert.equal(record.shadowsBundled, undefined);
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(project, { recursive: true, force: true });
    }
  });
});
