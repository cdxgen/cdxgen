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

import { resolveHarnessDirs } from "./agentOrigin.js";
import { readGeminiRegistry } from "./geminiExtensions.js";

function makeGeminiHome(prefix) {
  return mkdtempSync(join(tmpdir(), `cdxgen-gemini-${prefix}-`));
}

function writeExtension(home, name, manifest, install) {
  const dir = join(home, ".gemini", "extensions", name);
  mkdirSync(dir, { recursive: true });
  if (manifest) {
    writeFileSync(join(dir, "gemini-extension.json"), JSON.stringify(manifest));
  }
  if (install) {
    writeFileSync(
      join(dir, ".gemini-extension-install.json"),
      JSON.stringify(install),
    );
  }
  return dir;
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

describe("readGeminiRegistry()", () => {
  it("classifies a git extension and a linked extension", () => {
    const home = makeGeminiHome("origins");
    try {
      writeExtension(
        home,
        "git-ext",
        { name: "git-ext", version: "1.0.0" },
        { source: "https://github.com/example-org/gemini-ext", type: "git" },
      );
      writeExtension(
        home,
        "linked-ext",
        { name: "linked-ext", version: "1.0.0" },
        { source: "/work/linked-ext", type: "link" },
      );
      const state = readGeminiRegistry(resolveHarnessDirs(home), {});
      const [gitExt] = componentByName(state, "git-ext");
      assert.equal(originOf(gitExt), "third-party-marketplace");
      assert.equal(propertyOf(gitExt, "cdx:agent:installScope"), "git");
      assert.equal(
        propertyOf(gitExt, "cdx:agent:marketplaceSource"),
        "git:github.com/example-org/gemini-ext",
      );
      const [linked] = componentByName(state, "linked-ext");
      assert.equal(originOf(linked), "user-local");
      assert.equal(propertyOf(linked, "cdx:agent:installScope"), "link");
      assert.equal(state.counts.extensionCount, 2);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("uses the release tag of a github-release install as the version", () => {
    const home = makeGeminiHome("release");
    try {
      writeExtension(
        home,
        "rel-ext",
        { name: "rel-ext" },
        {
          source: "https://github.com/example-org/gemini-ext",
          type: "github-release",
          releaseTag: "v3.1.4",
        },
      );
      const state = readGeminiRegistry(resolveHarnessDirs(home), {});
      const [rel] = componentByName(state, "rel-ext");
      assert.equal(rel.version, "v3.1.4");
      assert.equal(originOf(rel), "third-party-marketplace");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("reduces a source URL with credentials to host and repository", () => {
    const home = makeGeminiHome("secrets");
    try {
      writeExtension(
        home,
        "token-ext",
        { name: "token-ext", version: "1.0.0" },
        {
          source: "https://user:token123@github.com/example-org/gemini-ext",
          type: "git",
        },
      );
      const state = readGeminiRegistry(resolveHarnessDirs(home), {});
      const serialized = JSON.stringify(state);
      assert.equal(serialized.includes("token123"), false);
      assert.equal(serialized.includes("user:"), false);
      const [ext] = componentByName(state, "token-ext");
      assert.equal(
        propertyOf(ext, "cdx:agent:marketplaceSource"),
        "git:github.com/example-org/gemini-ext",
      );
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("reports an extension MCP server with the extension's origin", () => {
    const home = makeGeminiHome("mcp");
    try {
      const dir = writeExtension(
        home,
        "mcp-ext",
        {
          name: "mcp-ext",
          version: "1.0.0",
          mcpServers: {
            "mcp-ext-server": { command: "npx", args: ["-y", "mcp-ext@1.0.0"] },
          },
        },
        { source: "https://github.com/example-org/gemini-ext", type: "git" },
      );
      writeFileSync(
        join(dir, "gemini-extension.json"),
        JSON.stringify({
          name: "mcp-ext",
          version: "1.0.0",
          mcpServers: {
            "mcp-ext-server": { command: "npx", args: ["-y", "mcp-ext@1.0.0"] },
          },
        }),
      );
      const state = readGeminiRegistry(resolveHarnessDirs(home), {});
      const server = (state.services || []).find(
        (service) => service.name === "mcp-ext-server",
      );
      assert.ok(server, "extension MCP server is a service");
      assert.equal(
        (server.properties || []).find(
          (property) => property.name === "cdx:agent:origin",
        )?.value,
        "third-party-marketplace",
      );
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("marks integrity tracking without emitting the hash", () => {
    const home = makeGeminiHome("integrity");
    try {
      writeExtension(
        home,
        "tracked-ext",
        { name: "tracked-ext", version: "1.0.0" },
        { source: "/work/tracked", type: "local" },
      );
      mkdirSync(join(home, ".gemini"), { recursive: true });
      writeFileSync(
        join(home, ".gemini", "extension_integrity.json"),
        JSON.stringify({
          "tracked-ext": { hash: "a".repeat(64), mac: "b".repeat(64) },
        }),
      );
      const state = readGeminiRegistry(resolveHarnessDirs(home), {});
      const [ext] = componentByName(state, "tracked-ext");
      assert.equal(propertyOf(ext, "cdx:agent:integrityTracked"), "true");
      const serialized = JSON.stringify(state);
      assert.equal(serialized.includes("a".repeat(64)), false);
      assert.equal(serialized.includes("b".repeat(64)), false);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("reads the managed policy as booleans and counts", () => {
    const home = makeGeminiHome("policy");
    const managedDir = mkdtempSync(join(tmpdir(), "cdxgen-gemini-managed-"));
    try {
      mkdirSync(managedDir, { recursive: true });
      writeFileSync(
        join(managedDir, "settings.json"),
        JSON.stringify({
          admin: { extensions: { enabled: true } },
          security: {
            blockGitExtensions: true,
            allowedExtensions: ["ext-one", "ext-two"],
          },
        }),
      );
      const state = readGeminiRegistry(resolveHarnessDirs(home), {
        geminiManagedDirs: [managedDir],
      });
      assert.equal(state.policy["cdx:agent:blockGitExtensions"], "true");
      assert.equal(state.policy["cdx:agent:allowedExtensionCount"], "2");
      assert.equal(state.policy["cdx:agent:adminExtensionsEnabled"], "true");
      const serialized = JSON.stringify(state.policy);
      assert.equal(serialized.includes("ext-one"), false);
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(managedDir, { recursive: true, force: true });
    }
  });

  it("survives an unreadable install metadata file", () => {
    const home = makeGeminiHome("broken");
    try {
      const dir = writeExtension(
        home,
        "odd-ext",
        { name: "odd-ext" },
        undefined,
      );
      writeFileSync(join(dir, ".gemini-extension-install.json"), "{ broken");
      const state = readGeminiRegistry(resolveHarnessDirs(home), {});
      const [ext] = componentByName(state, "odd-ext");
      // Without install metadata the extension is user-local by location.
      assert.equal(originOf(ext), "user-local");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("counts only extension folders and keeps same-named extensions apart", () => {
    const home = makeGeminiHome("folders");
    try {
      const install = { source: "/work/ext", type: "local" };
      writeExtension(home, "first", { name: "shared-name" }, install);
      writeExtension(home, "second", { name: "shared-name" }, install);
      // Files that live beside the extension folders.
      const extensionsDir = join(home, ".gemini", "extensions");
      writeFileSync(
        join(extensionsDir, "extension-enablement.json"),
        JSON.stringify({ "shared-name": { overrides: [] } }),
      );
      writeFileSync(join(extensionsDir, "notes.txt"), "not an extension");
      let linked = true;
      try {
        symlinkSync(
          join(extensionsDir, "first"),
          join(extensionsDir, "alias"),
          "dir",
        );
      } catch {
        // Windows without symlink rights skips the link case.
        linked = false;
      }
      const state = readGeminiRegistry(resolveHarnessDirs(home), {});
      assert.equal(state.counts.extensionCount, 2);
      const extensions = componentByName(state, "shared-name");
      assert.equal(extensions.length, 2);
      const refs = state.components.map((component) => component["bom-ref"]);
      assert.equal(new Set(refs).size, refs.length, "bom-refs are unique");
      assert.equal(
        state.components.some((component) =>
          ["extension-enablement", "notes.txt", "alias"].includes(
            component.name,
          ),
        ),
        false,
        linked ? "files and links are skipped" : "files are skipped",
      );
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});
