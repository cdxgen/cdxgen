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
import { parsePluginSpec, readOpencodeRegistry } from "./opencodeRegistry.js";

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

describe("parsePluginSpec()", () => {
  it("accepts npm names and reads only exact versions", () => {
    assert.deepEqual(parsePluginSpec("opencode-example-plugin@0.3.1"), {
      kind: "npm",
      name: "opencode-example-plugin",
      version: "0.3.1",
    });
    assert.deepEqual(parsePluginSpec("@scope/pkg@1.0.0-beta.1"), {
      kind: "npm",
      name: "@scope/pkg",
      version: "1.0.0-beta.1",
    });
    for (const spec of ["pkg@latest", "pkg@next", "pkg@^1.2.0", "pkg"]) {
      assert.equal(parsePluginSpec(spec).version, undefined, spec);
    }
    assert.equal(parsePluginSpec("@scope/pkg").name, "@scope/pkg");
  });

  it("reads a tuple entry by its spec", () => {
    assert.deepEqual(parsePluginSpec(["opencode-tuple@2.0.0", { mode: "x" }]), {
      kind: "npm",
      name: "opencode-tuple",
      version: "2.0.0",
    });
    assert.equal(parsePluginSpec([{ spec: "x" }, {}]), undefined);
  });

  it("treats path specs as local and refuses schemes and bad names", () => {
    for (const spec of [
      "./plugins/local.ts",
      "../shared/plugin.js",
      "/opt/plugins/plugin.ts",
      "~/plugins/plugin.ts",
      "file:///opt/plugins/plugin.ts",
      "C:\\plugins\\plugin.ts",
    ]) {
      assert.equal(parsePluginSpec(spec)?.kind, "path", spec);
    }
    assert.equal(parsePluginSpec("./plugins/local.ts").label, "local");
    for (const spec of [
      "https://example.com/plugin.tgz",
      "git+https://example.com/p.git",
      "github:owner/repo",
      "foo/bar",
      "pkg/../../x",
      "Upper-Case",
      "@scope",
      "@scope/a/b",
      "",
      "..",
      42,
      null,
    ]) {
      assert.equal(parsePluginSpec(spec), undefined, `${spec}`);
    }
  });
});

describe("readOpencodeRegistry() plugin specs", () => {
  it("reads plugins from opencode.jsonc with comments, and handles tuples and paths", () => {
    const home = makeOpencodeHome("jsonc");
    try {
      const configDir = join(home, ".config", "opencode");
      mkdirSync(configDir, { recursive: true });
      writeFileSync(
        join(configDir, "opencode.jsonc"),
        `// plugins
{
  "plugin": [
    "opencode-example-plugin@latest", // a dist-tag
    ["opencode-tuple@2.0.0", { "mode": "strict" }],
    "./plugins/local-spec.ts",
    "https://example.com/evil.tgz",
  ],
}
`,
      );
      const state = readOpencodeRegistry(resolveHarnessDirs(home), {});
      const [tag] = componentByName(state, "opencode-example-plugin");
      assert.equal(tag.version, undefined);
      assert.equal(tag.purl, "pkg:npm/opencode-example-plugin");
      const [tuple] = componentByName(state, "opencode-tuple");
      assert.equal(tuple.version, "2.0.0");
      const [local] = componentByName(state, "local-spec");
      assert.equal(originOf(local), "user-local");
      assert.equal(JSON.stringify(state).includes("evil.tgz"), false);
      assert.equal(JSON.stringify(state).includes("./plugins"), false);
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
