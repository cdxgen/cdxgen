import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { resolveHarnessDirs } from "./agentOrigin.js";
import { readClaudeDesktopRegistry } from "./claudeDesktopExtensions.js";

function makeClaudeDesktopHome(prefix) {
  return mkdtempSync(join(tmpdir(), `cdxgen-claude-desktop-${prefix}-`));
}

function extensionManifest(name, version) {
  return {
    dxt_version: "1.0",
    name,
    version,
    author: { name: "Anthropic" },
    server: { type: "stdio", command: "node", args: ["index.js"] },
  };
}

function componentByName(state, name) {
  return (state.components || []).filter(
    (component) => component.name === name,
  );
}

function originOf(component) {
  return (component.properties || []).find(
    (property) => property.name === "cdx:agent:origin",
  )?.value;
}

function propertyOf(component, name) {
  return (component.properties || []).find((property) => property.name === name)
    ?.value;
}

describe("readClaudeDesktopRegistry()", () => {
  it("classifies the observed extension ids", () => {
    if (process.platform !== "darwin") {
      // The reader walks the macOS layout only until the Windows layout is
      // confirmed (cdxgen/cdxgen#5076).
      return;
    }
    const home = makeClaudeDesktopHome("origins");
    try {
      const claudeDir = join(home, "Library", "Application Support", "Claude");
      const extensionsDir = join(claudeDir, "Claude Extensions");
      const ids = [
        "ant.dir.ant.anthropic.chrome-control",
        "ant.dir.ant.anthropic.filesystem",
        "ant.dir.ant.anthropic.imessage",
        "ant.dir.ant.anthropic.notes",
        "ant.dir.gh.anthropic.pdf-server-mcp",
        "ant.dir.gh.tomtom.tomtom-mcp",
        "side-loaded-ext",
      ];
      const installations = {};
      for (const id of ids) {
        const dir = join(extensionsDir, id);
        mkdirSync(dir, { recursive: true });
        writeFileSync(
          join(dir, "manifest.json"),
          JSON.stringify(extensionManifest(id.split(".").pop(), "1.0.0")),
        );
        installations[id] = {
          version: "1.0.0",
          hash: "a".repeat(64),
          installedAt: "2026-12-16T10:00:00.000Z",
          source: "registry",
          signatureInfo: { status: "unsigned" },
        };
      }
      mkdirSync(claudeDir, { recursive: true });
      writeFileSync(
        join(claudeDir, "extensions-installations.json"),
        JSON.stringify(installations),
      );
      const state = readClaudeDesktopRegistry(resolveHarnessDirs(home), {});
      assert.equal(state.counts.extensionCount, ids.length);

      const [chrome] = componentByName(state, "chrome-control");
      assert.equal(originOf(chrome), "vendor-marketplace");
      assert.equal(propertyOf(chrome, "cdx:mcpb:signatureStatus"), "unsigned");
      // The hash of the installation record never reaches the BOM.
      assert.equal(JSON.stringify(state).includes("a".repeat(64)), false);

      const [pdf] = componentByName(state, "pdf-server-mcp");
      assert.equal(originOf(pdf), "vendor-listed-third-party");
      assert.equal(
        propertyOf(pdf, "cdx:agent:marketplaceSource"),
        "github:anthropic/pdf-server-mcp",
      );
      const [tomtom] = componentByName(state, "tomtom-mcp");
      assert.equal(originOf(tomtom), "vendor-listed-third-party");

      const [sideLoaded] = componentByName(state, "side-loaded-ext");
      assert.equal(originOf(sideLoaded), "user-local");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("marks a blocklisted extension without the blocklist details", () => {
    if (process.platform !== "darwin") {
      return;
    }
    const home = makeClaudeDesktopHome("blocklist");
    try {
      const claudeDir = join(home, "Library", "Application Support", "Claude");
      const dir = join(
        claudeDir,
        "Claude Extensions",
        "ant.dir.gh.tomtom.tomtom-mcp",
      );
      mkdirSync(dir, { recursive: true });
      writeFileSync(
        join(dir, "manifest.json"),
        JSON.stringify(extensionManifest("tomtom-mcp", "1.0.0")),
      );
      writeFileSync(
        join(claudeDir, "extensions-installations.json"),
        JSON.stringify({
          "ant.dir.gh.tomtom.tomtom-mcp": {
            version: "1.0.0",
            hash: "b".repeat(64),
            source: "registry",
            signatureInfo: { status: "unsigned" },
          },
        }),
      );
      writeFileSync(
        join(claudeDir, "extensions-blocklist.json"),
        JSON.stringify({
          entries: [
            {
              id: "ant.dir.gh.tomtom.tomtom-mcp",
              hash: "c".repeat(64),
              certificateFingerprint: "d".repeat(64),
              reason: "malicious extension removed by vendor",
            },
          ],
        }),
      );
      const state = readClaudeDesktopRegistry(resolveHarnessDirs(home), {});
      const [ext] = componentByName(state, "tomtom-mcp");
      assert.equal(propertyOf(ext, "cdx:agent:blocklisted"), "true");
      const serialized = JSON.stringify(state);
      assert.equal(serialized.includes("c".repeat(64)), false);
      assert.equal(serialized.includes("d".repeat(64)), false);
      assert.equal(serialized.includes("malicious"), false);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("reports the managed anthropic-skills as harness-bundled", () => {
    if (process.platform !== "darwin") {
      return;
    }
    const home = makeClaudeDesktopHome("skills");
    try {
      const claudeDir = join(home, "Library", "Application Support", "Claude");
      // The organisation and user UUID segments of the observed path are
      // never emitted; the fixture uses the same shape.
      const pluginDir = join(
        claudeDir,
        "local-agent-mode-sessions",
        "skills-plugin",
        "0a0a0a0a-1111-2222-3333-444444444444",
        "9b9b9b9b-5555-6666-7777-888888888888",
      );
      mkdirSync(join(pluginDir, "skills", "docx"), { recursive: true });
      writeFileSync(
        join(pluginDir, "manifest.json"),
        JSON.stringify({
          name: "anthropic-skills",
          version: "1.2.0",
          description: "Anthropic-managed skills for Claude Desktop",
        }),
      );
      writeFileSync(
        join(pluginDir, "skills", "docx", "SKILL.md"),
        "---\nname: docx\ndescription: Word documents\n---\n",
      );
      const state = readClaudeDesktopRegistry(resolveHarnessDirs(home), {});
      const [plugin] = componentByName(state, "anthropic-skills");
      assert.equal(originOf(plugin), "harness-bundled");
      const [docx] = componentByName(state, "docx");
      assert.equal(originOf(docx), "harness-bundled");
      const serialized = JSON.stringify(state);
      assert.equal(serialized.includes("0a0a0a0a"), false);
      assert.equal(serialized.includes("9b9b9b9b"), false);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("carries an extension MCP server as a service", () => {
    if (process.platform !== "darwin") {
      return;
    }
    const home = makeClaudeDesktopHome("mcp");
    try {
      const claudeDir = join(home, "Library", "Application Support", "Claude");
      const dir = join(
        claudeDir,
        "Claude Extensions",
        "ant.dir.ant.anthropic.filesystem",
      );
      mkdirSync(dir, { recursive: true });
      writeFileSync(
        join(dir, "manifest.json"),
        JSON.stringify(extensionManifest("filesystem", "1.0.0")),
      );
      writeFileSync(
        join(claudeDir, "extensions-installations.json"),
        JSON.stringify({
          "ant.dir.ant.anthropic.filesystem": {
            version: "1.0.0",
            source: "registry",
            signatureInfo: { status: "unsigned" },
          },
        }),
      );
      const state = readClaudeDesktopRegistry(resolveHarnessDirs(home), {});
      const server = (state.services || []).find(
        (service) => service.name === "filesystem",
      );
      assert.ok(server, "extension server becomes a service");
      assert.equal(
        (server.properties || []).find(
          (property) => property.name === "cdx:agent:origin",
        )?.value,
        "vendor-marketplace",
      );
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});
