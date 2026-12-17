import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { attachHarnessInventory } from "./agentHarnessRegistry.js";

function makeHome(prefix) {
  return mkdtempSync(join(tmpdir(), `cdxgen-harness-registry-${prefix}-`));
}

function hostComponent(tool) {
  return {
    "bom-ref": `urn:host:${tool}`,
    name: tool,
    type: "application",
    properties: [{ name: "cdx:agentic:tool", value: tool }],
  };
}

function propertyOf(component, name) {
  return (component.properties || []).find((property) => property.name === name)
    ?.value;
}

describe("attachHarnessInventory()", () => {
  it("puts the VS Code plugin marketplaces on the copilot-cli host component", () => {
    const home = makeHome("copilot");
    try {
      const settingsPath = join(home, "settings.json");
      writeFileSync(
        settingsPath,
        '{ // comments are allowed\n "chat.plugins.marketplaces": ["acme-example/agent-tools"] }',
      );
      const inventory = {
        components: [hostComponent("copilot-cli")],
        services: [],
        dependencies: [],
      };
      attachHarnessInventory(inventory, {
        home,
        vscodeUserSettingsPath: settingsPath,
      });
      const [copilot] = inventory.components;
      assert.equal(
        propertyOf(copilot, "cdx:agent:marketplaceSource"),
        "github:acme-example/agent-tools",
      );
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("lists shared home skills as folders only and never through a link", () => {
    const home = makeHome("shared");
    try {
      const skills = join(home, ".agents", "skills");
      mkdirSync(join(skills, "team-lint"), { recursive: true });
      writeFileSync(
        join(skills, "team-lint", "SKILL.md"),
        "---\nname: team-lint\ndescription: Lint\n---\n",
      );
      writeFileSync(join(skills, "README.md"), "not a skill");
      let linked = true;
      try {
        symlinkSync(join(skills, "team-lint"), join(skills, "alias"), "dir");
      } catch {
        // Windows without symlink rights skips the link case.
        linked = false;
      }
      const inventory = {
        components: [hostComponent("codex")],
        services: [],
        dependencies: [],
      };
      attachHarnessInventory(inventory, { home });
      const names = inventory.components.map((component) => component.name);
      assert.ok(names.includes("team-lint"));
      assert.equal(names.includes("alias"), false, linked ? "link" : "plain");
      assert.equal(names.includes("README.md"), false);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});
