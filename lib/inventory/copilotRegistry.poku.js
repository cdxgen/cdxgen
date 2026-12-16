import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import {
  classifyAgentArtifactOrigin,
  resolveHarnessDirs,
} from "./agentOrigin.js";
import { readVscodePluginMarketplaces } from "./copilotRegistry.js";

describe("readVscodePluginMarketplaces()", () => {
  it("reduces each configured marketplace to host and repository", () => {
    const home = mkdtempSync(join(tmpdir(), "cdxgen-vscode-mkt-"));
    try {
      const settingsDir = join(
        home,
        "Library",
        "Application Support",
        "Code",
        "User",
      );
      mkdirSync(settingsDir, { recursive: true });
      writeFileSync(
        join(settingsDir, "settings.json"),
        `// VS Code settings tolerate comments.
{
  "chat.plugins.marketplaces": [
    "anthropics/claude-code",
    "https://github.com/example-org/plugins.git",
    "git@github.com:acme-example/agent-tools.git",
    "file:///work/local-marketplace",
    "acme-tools#v1.2.3"
  ],
  "editor.fontSize": 12
}
`,
      );
      const marketplaces = readVscodePluginMarketplaces(home, {
        vscodeUserSettingsPath: join(settingsDir, "settings.json"),
      });
      // "acme-tools#v1.2.3" names no repository, so it is left out rather
      // than given a host.
      assert.deepEqual(marketplaces, [
        "git:github.com/acme-example/agent-tools",
        "git:github.com/example-org/plugins",
        "github:anthropics/claude-code",
        "local",
      ]);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("stays empty without the setting or the file", () => {
    const home = mkdtempSync(join(tmpdir(), "cdxgen-vscode-none-"));
    try {
      assert.deepEqual(readVscodePluginMarketplaces(home), []);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});

describe("project-scan marketplace listings", () => {
  it("classifies .agents/plugins and .cursor-plugin listings as project files", () => {
    const home = mkdtempSync(join(tmpdir(), "cdxgen-listing-home-"));
    const repo = mkdtempSync(join(tmpdir(), "cdxgen-listing-repo-"));
    try {
      const dirs = resolveHarnessDirs(home);
      const agentsListing = classifyAgentArtifactOrigin(
        join(repo, ".agents", "plugins", "marketplace.json"),
        {
          scanKind: "project",
          scanRoot: repo,
          homeDir: home,
          harnessDirs: dirs,
        },
      );
      assert.equal(agentsListing.origin, "project");
      assert.equal(agentsListing.installScope, "repo");
      assert.ok(agentsListing.harness.includes("codex"));
      const cursorListing = classifyAgentArtifactOrigin(
        join(repo, ".cursor-plugin", "marketplace.json"),
        {
          scanKind: "project",
          scanRoot: repo,
          homeDir: home,
          harnessDirs: dirs,
        },
      );
      assert.equal(cursorListing.origin, "project");
      assert.deepEqual(cursorListing.harness, ["cursor"]);
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(repo, { recursive: true, force: true });
    }
  });
});
