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
import { readOpencodeRegistry } from "./opencodeRegistry.js";

function makeOpencodeHome(prefix) {
  return mkdtempSync(join(tmpdir(), `cdxgen-opencode-${prefix}-`));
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

describe("readOpencodeRegistry()", () => {
  it("reports an npm plugin and a local plugin of the config folder", () => {
    const home = makeOpencodeHome("origins");
    try {
      const configDir = join(home, ".config", "opencode");
      mkdirSync(join(configDir, "plugins"), { recursive: true });
      writeFileSync(
        join(configDir, "opencode.json"),
        JSON.stringify({
          $schema: "https://opencode.ai/config.json",
          plugin: ["opencode-example-plugin@0.3.1"],
        }),
      );
      writeFileSync(
        join(configDir, "package.json"),
        JSON.stringify({
          dependencies: {
            "@opencode-ai/plugin": "1.14.29",
            "opencode-example-plugin": "0.3.1",
          },
        }),
      );
      writeFileSync(
        join(configDir, "plugins", "local-notify.ts"),
        "export const Local = async () => ({})\n",
      );
      const state = readOpencodeRegistry(resolveHarnessDirs(home), {});
      const [npmPlugin] = componentByName(state, "opencode-example-plugin");
      assert.equal(originOf(npmPlugin), "package-registry");
      assert.equal(propertyOf(npmPlugin, "cdx:agent:installScope"), "package");
      assert.equal(npmPlugin.type, "library");
      assert.equal(npmPlugin.purl, "pkg:npm/opencode-example-plugin@0.3.1");
      const [localPlugin] = componentByName(state, "local-notify");
      assert.equal(originOf(localPlugin), "user-local");
      assert.equal(propertyOf(localPlugin, "cdx:agent:installScope"), "local");
      // The SDK pin is reported separately, as code the local plugins load.
      const sdk = componentByName(state, "plugin").find(
        (component) => component.group === "@opencode-ai",
      );
      assert.ok(sdk, "SDK pin is a component");
      assert.equal(sdk.purl, "pkg:npm/%40opencode-ai/plugin@1.14.29");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("prefers the installed copy's version over the spec", () => {
    const home = makeOpencodeHome("lockfile");
    try {
      const configDir = join(home, ".config", "opencode");
      mkdirSync(join(configDir, "node_modules", "opencode-example-plugin"), {
        recursive: true,
      });
      writeFileSync(
        join(configDir, "opencode.json"),
        JSON.stringify({ plugin: ["opencode-example-plugin@^0.3.0"] }),
      );
      writeFileSync(
        join(
          configDir,
          "node_modules",
          "opencode-example-plugin",
          "package.json",
        ),
        JSON.stringify({ name: "opencode-example-plugin", version: "0.3.4" }),
      );
      const state = readOpencodeRegistry(resolveHarnessDirs(home), {});
      const [npmPlugin] = componentByName(state, "opencode-example-plugin");
      assert.equal(npmPlugin.version, "0.3.4");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("reports managed-directory plugins as admin-managed", () => {
    const home = makeOpencodeHome("managed");
    const managedDir = mkdtempSync(join(tmpdir(), "cdxgen-opencode-managed-"));
    try {
      mkdirSync(join(managedDir, "plugins"), { recursive: true });
      writeFileSync(join(managedDir, "plugins", "locked.ts"), "export {}\n");
      const state = readOpencodeRegistry(resolveHarnessDirs(home), {
        opencodeManagedDirs: [managedDir],
      });
      const [locked] = componentByName(state, "locked");
      assert.equal(originOf(locked), "admin-managed");
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(managedDir, { recursive: true, force: true });
    }
  });

  it("reports user agents but not the built-in ones", () => {
    const home = makeOpencodeHome("agents");
    try {
      const configDir = join(home, ".config", "opencode");
      mkdirSync(join(configDir, "agents"), { recursive: true });
      writeFileSync(
        join(configDir, "agents", "reviewer.md"),
        "---\nname: reviewer\ndescription: Reviews changes\n---\n",
      );
      const state = readOpencodeRegistry(resolveHarnessDirs(home), {});
      const [reviewer] = componentByName(state, "reviewer");
      assert.equal(originOf(reviewer), "user-local");
      const names = (state.components || []).map((component) => component.name);
      assert.equal(names.includes("build"), false);
      assert.equal(names.includes("plan"), false);
      assert.equal(names.includes("explore"), false);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});

describe("readOpencodeBinaryVersion()", () => {
  it("reads the version from a Homebrew-style Cellar link", async () => {
    const { readOpencodeBinaryVersion } = await import(
      "../helpers/agenticToolutils.js"
    );
    const home = makeOpencodeHome("cellar");
    try {
      // bin/opencode -> ../Cellar/opencode-v2/2.5.1/bin/opencode, as the
      // Homebrew link on the host the bug was found on.
      const cellarBin = join(home, "Cellar", "opencode-v2", "2.5.1", "bin");
      mkdirSync(cellarBin, { recursive: true });
      writeFileSync(join(cellarBin, "opencode"), "#!/bin/sh\n");
      const binDir = join(home, "bin");
      mkdirSync(binDir, { recursive: true });
      symlinkSync(join(cellarBin, "opencode"), join(binDir, "opencode"));
      const version = readOpencodeBinaryVersion(
        home,
        join(home, ".config", "opencode"),
        [join(binDir, "opencode")],
      );
      assert.equal(version, "2.5.1");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("stays empty without a binary or a global package", async () => {
    const { readOpencodeBinaryVersion } = await import(
      "../helpers/agenticToolutils.js"
    );
    const home = makeOpencodeHome("noversion");
    try {
      const configDir = join(home, ".config", "opencode");
      mkdirSync(configDir, { recursive: true });
      writeFileSync(
        join(configDir, "package.json"),
        JSON.stringify({
          dependencies: { "@opencode-ai/plugin": "1.14.29" },
        }),
      );
      const version = readOpencodeBinaryVersion(home, configDir, [
        join(home, "bin", "opencode"),
      ]);
      // The SDK pin of the config folder is not a version source.
      assert.equal(version, undefined);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});
