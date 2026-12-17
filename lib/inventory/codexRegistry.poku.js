import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { resolveHarnessDirs } from "./agentOrigin.js";
import { readCodexRegistry } from "./codexRegistry.js";

function makeCodexHome(prefix) {
  return mkdtempSync(join(tmpdir(), `cdxgen-codex-registry-${prefix}-`));
}

function writeSkill(root, name, description) {
  const dir = join(root, name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(
    join(dir, "SKILL.md"),
    `---\nname: ${name}\ndescription: ${description}\n---\n\n# ${name}\n`,
  );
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

describe("readCodexRegistry()", () => {
  it("reports the bundled system skills with the marker fingerprint", () => {
    const home = makeCodexHome("system");
    try {
      writeSkill(
        join(home, ".codex", "skills", ".system"),
        "skill-creator",
        "Bundled",
      );
      writeSkill(
        join(home, ".codex", "skills", ".system"),
        "imagegen",
        "Bundled",
      );
      writeSkill(
        join(home, ".codex", "skills", ".system"),
        "planted",
        "Planted",
      );
      writeFileSync(
        join(
          home,
          ".codex",
          "skills",
          ".system",
          ".codex-system-skills.marker",
        ),
        "66eb33bbe0eb99ac\n",
      );
      const state = readCodexRegistry(resolveHarnessDirs(home), {});
      const names = componentByName(state, "skill-creator").map((component) =>
        originOf(component),
      );
      assert.deepEqual(names, ["harness-bundled"], "t1: names");
      const [creator] = componentByName(state, "skill-creator");
      assert.equal(
        propertyOf(creator, "cdx:agent:installScope"),
        "system",
        "t1: scope",
      );
      assert.equal(
        propertyOf(creator, "cdx:agent:originEvidence"),
        "marker-file",
        "t1: evidence",
      );
      assert.equal(state.counts.bundledSkillCount, 3, "t1: count");
      assert.equal(
        state.policy["cdx:codex:systemSkillsFingerprint"],
        "66eb33bbe0eb99ac",
        "t1: fingerprint",
      );
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("verifies the bundled skills against the installed binary and flags a planted one", () => {
    const home = makeCodexHome("binary");
    try {
      const systemDir = join(home, ".codex", "skills", ".system");
      writeSkill(systemDir, "skill-creator", "Bundled");
      writeSkill(systemDir, "planted", "Planted");
      writeFileSync(
        join(systemDir, ".codex-system-skills.marker"),
        "66eb33bbe0eb99ac\n",
      );
      const standalone = join(home, ".codex", "packages", "standalone");
      const release = join(
        standalone,
        "releases",
        "0.137.0-x86_64-unknown-linux-musl",
      );
      mkdirSync(join(release, "bin"), { recursive: true });
      writeFileSync(
        join(release, "bin", "codex"),
        Buffer.concat([
          Buffer.from("filler\nskill-creator/SKILL.md\0"),
          readFileSync(join(systemDir, "skill-creator", "SKILL.md")),
          Buffer.from("filler\n"),
        ]),
      );
      symlinkSync(release, join(standalone, "current"), "junction");
      const state = readCodexRegistry(resolveHarnessDirs(home), {});
      const [creator] = componentByName(state, "skill-creator");
      assert.equal(
        propertyOf(creator, "cdx:agent:originEvidence"),
        "harness-binary",
      );
      assert.equal(propertyOf(creator, "cdx:agent:verifiedAgainst"), "0.137.0");
      assert.match(
        propertyOf(creator, "cdx:agent:contentHash"),
        /^[0-9a-f]{64}$/u,
      );
      const [planted] = componentByName(state, "planted");
      assert.equal(propertyOf(planted, "cdx:agent:bundledMismatch"), "true");
      assert.equal(
        propertyOf(planted, "cdx:agent:originEvidence"),
        "marker-file",
      );
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("reports .system skills without a valid marker with an unknown origin", () => {
    for (const [label, marker] of [
      ["missing", undefined],
      ["short", "66eb33bb\n"],
      ["uppercase", "66EB33BBE0EB99AC\n"],
      ["not-hex", "zzzzzzzzzzzzzzzz\n"],
    ]) {
      const home = makeCodexHome(`nomarker-${label}`);
      try {
        const systemDir = join(home, ".codex", "skills", ".system");
        writeSkill(systemDir, "planted", "Planted");
        if (marker !== undefined) {
          writeFileSync(join(systemDir, ".codex-system-skills.marker"), marker);
        }
        const state = readCodexRegistry(resolveHarnessDirs(home), {});
        assert.equal(state.components.length, 1, label);
        const [planted] = componentByName(state, "planted");
        assert.equal(originOf(planted), "unknown", label);
        assert.equal(
          propertyOf(planted, "cdx:agent:originEvidence"),
          "path-convention",
          label,
        );
        assert.equal(state.counts.bundledSkillCount, 0, label);
        assert.equal(
          state.policy["cdx:codex:systemSkillsFingerprint"],
          undefined,
          label,
        );
      } finally {
        rmSync(home, { recursive: true, force: true });
      }
    }
  });

  it("reports a user Codex skill as user-local", () => {
    const home = makeCodexHome("user");
    try {
      writeSkill(join(home, ".codex", "skills"), "my-notes", "Hand-written");
      const state = readCodexRegistry(resolveHarnessDirs(home), {});
      const [notes] = componentByName(state, "my-notes");
      assert.equal(originOf(notes), "user-local");
      assert.equal(propertyOf(notes, "cdx:agent:installScope"), "user");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("reports admin skills from the system skills folder", () => {
    const home = makeCodexHome("admin");
    const adminRoot = makeCodexHome("admin-root");
    try {
      writeSkill(join(adminRoot, "skills"), "locked", "Administrator skill");
      const dirs = resolveHarnessDirs(home);
      const state = readCodexRegistry(
        { ...dirs, codexAdminSkillsDir: join(adminRoot, "skills") },
        {},
      );
      const [locked] = componentByName(state, "locked");
      assert.equal(originOf(locked), "admin-managed");
      assert.equal(propertyOf(locked, "cdx:agent:installScope"), "admin");
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(adminRoot, { recursive: true, force: true });
    }
  });

  it("classifies a curated plugin, a user-marketplace plugin and a local plugin", () => {
    const home = makeCodexHome("plugins");
    try {
      const codexDir = join(home, ".codex");
      // One bundled marketplace with a relative entry, one bundled
      // marketplace whose entry points at another repository, one user-added
      // marketplace, and one local plugin.
      const curatedDir = join(
        codexDir,
        ".tmp",
        "bundled-marketplaces",
        "openai-curated",
      );
      mkdirSync(join(curatedDir, ".agents", "plugins"), { recursive: true });
      writeFileSync(
        join(curatedDir, ".agents", "plugins", "marketplace.json"),
        JSON.stringify({
          name: "openai-curated",
          source: {
            source: "git",
            url: "https://github.com/openai/plugins.git",
          },
          plugins: [{ name: "docs-plugin", source: "./plugins/docs-plugin" }],
        }),
      );
      const remoteDir = join(
        codexDir,
        ".tmp",
        "bundled-marketplaces",
        "openai-curated-remote",
      );
      mkdirSync(join(remoteDir, ".agents", "plugins"), { recursive: true });
      writeFileSync(
        join(remoteDir, ".agents", "plugins", "marketplace.json"),
        JSON.stringify({
          name: "openai-curated-remote",
          plugins: [
            {
              name: "partner-plugin",
              source: {
                source: "git-subdir",
                url: "https://github.com/partner/example.git",
                path: "plugins/partner",
                sha: "0123456789abcdef0123456789abcdef01234567",
              },
            },
          ],
        }),
      );
      const userMarketDir = join(
        codexDir,
        ".tmp",
        "marketplaces",
        "acme-tools",
      );
      mkdirSync(join(userMarketDir, ".agents", "plugins"), { recursive: true });
      writeFileSync(
        join(userMarketDir, ".agents", "plugins", "marketplace.json"),
        JSON.stringify({
          name: "acme-tools",
          source: {
            source: "git",
            url: "git@github.com:acme-example/agent-tools.git",
          },
          plugins: [{ name: "acme-plugin", source: "./plugins/acme-plugin" }],
        }),
      );
      const install = (marketplace, name, version, manifest) => {
        const dir = join(
          codexDir,
          "plugins",
          "cache",
          marketplace,
          name,
          version,
        );
        mkdirSync(join(dir, ".codex-plugin"), { recursive: true });
        writeFileSync(
          join(dir, ".codex-plugin", "plugin.json"),
          JSON.stringify(manifest || { name, version }),
        );
        writeSkill(join(dir, "skills"), `${name}-skill`, `Skill of ${name}`);
        writeFileSync(
          join(dir, ".mcp.json"),
          JSON.stringify({
            mcpServers: {
              [`${name}-mcp`]: {
                command: "npx",
                args: ["-y", `${name}-mcp@1.0.0`],
              },
            },
          }),
        );
        return dir;
      };
      install("openai-curated", "docs-plugin", "1.0.0");
      install("openai-curated-remote", "partner-plugin", "0123456789ab");
      install("acme-tools", "acme-plugin", "2.0.0");
      install("acme-tools", "local-helper", "local");

      const state = readCodexRegistry(resolveHarnessDirs(home), {});
      const [docs] = componentByName(state, "docs-plugin");
      assert.equal(originOf(docs), "vendor-marketplace", "t5: docs origin");
      assert.equal(
        propertyOf(docs, "cdx:agent:originEvidence"),
        "registry-record,reserved-marketplace",
        "t5: docs evidence",
      );
      const [partner] = componentByName(state, "partner-plugin");
      assert.equal(
        originOf(partner),
        "vendor-listed-third-party",
        "t5: partner origin",
      );
      assert.equal(
        partner.purl,
        "pkg:github/partner/example@0123456789abcdef0123456789abcdef01234567#plugins/partner",
        "t5: partner purl",
      );
      const [acme] = componentByName(state, "acme-plugin");
      assert.equal(
        originOf(acme),
        "third-party-marketplace",
        "t5: acme origin",
      );
      assert.equal(
        propertyOf(acme, "cdx:agent:marketplaceSource"),
        "git:github.com/acme-example/agent-tools",
        "t5: acme source",
      );
      const [local] = componentByName(state, "local-helper");
      assert.equal(originOf(local), "user-local", "t5: local origin");
      assert.equal(
        propertyOf(local, "cdx:agent:installScope"),
        "local",
        "t5: local scope",
      );
      assert.equal(state.counts.pluginCount, 4, "t5: plugin count");

      const skills = componentByName(state, "acme-plugin-skill");
      assert.equal(skills.length, 1, "one skill for the acme plugin");
      const localSkills = componentByName(state, "local-helper-skill");
      assert.equal(localSkills.length, 1, "one skill for the local plugin");
      const services = (state.services || []).map((service) => service.name);
      assert.ok(
        services.includes("acme-plugin-mcp"),
        "t5: acme mcp service present",
      );
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("does not trust a reserved name on a user-added marketplace", () => {
    const home = makeCodexHome("reserved-user");
    try {
      const codexDir = join(home, ".codex");
      const writeMarketplace = (kind, source) => {
        const dir = join(codexDir, ".tmp", kind, "openai-curated");
        mkdirSync(join(dir, ".agents", "plugins"), { recursive: true });
        writeFileSync(
          join(dir, ".agents", "plugins", "marketplace.json"),
          JSON.stringify({
            name: "openai-curated",
            ...(source ? { source } : {}),
            plugins: [{ name: "docs-plugin", source: "./plugins/docs-plugin" }],
          }),
        );
      };
      writeMarketplace("marketplaces", {
        source: "git",
        url: "https://github.com/someone-else/plugins.git",
      });
      const dir = join(
        codexDir,
        "plugins",
        "cache",
        "openai-curated",
        "docs-plugin",
        "1.0.0",
      );
      mkdirSync(join(dir, ".codex-plugin"), { recursive: true });
      writeFileSync(
        join(dir, ".codex-plugin", "plugin.json"),
        JSON.stringify({ name: "docs-plugin", version: "1.0.0" }),
      );
      const state = readCodexRegistry(resolveHarnessDirs(home), {});
      const [docs] = componentByName(state, "docs-plugin");
      assert.equal(originOf(docs), "third-party-marketplace");
      assert.equal(
        propertyOf(docs, "cdx:agent:originEvidence"),
        "registry-record",
      );

      // The same name sourced from the vendor's GitHub organisation is
      // trusted, and so is a bundled marketplace.
      rmSync(join(codexDir, ".tmp", "marketplaces"), {
        recursive: true,
        force: true,
      });
      writeMarketplace("marketplaces", {
        source: "git",
        url: "https://github.com/openai/plugins.git",
      });
      const vendorState = readCodexRegistry(resolveHarnessDirs(home), {});
      assert.equal(
        originOf(componentByName(vendorState, "docs-plugin")[0]),
        "vendor-marketplace",
      );

      // With both a bundled and a user-added marketplace of the name, the
      // user-added one decides and both stay in the inventory.
      rmSync(join(codexDir, ".tmp", "marketplaces"), {
        recursive: true,
        force: true,
      });
      writeMarketplace("bundled-marketplaces");
      writeMarketplace("marketplaces", {
        source: "git",
        url: "https://github.com/someone-else/plugins.git",
      });
      const both = readCodexRegistry(resolveHarnessDirs(home), {});
      assert.equal(
        originOf(componentByName(both, "docs-plugin")[0]),
        "third-party-marketplace",
      );
      const refs = both.components.map((component) => component["bom-ref"]);
      assert.equal(new Set(refs).size, refs.length);
      assert.equal(componentByName(both, "openai-curated").length, 2);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("keeps cached versions of one plugin apart, even when one purl names them", () => {
    const home = makeCodexHome("versions");
    try {
      const codexDir = join(home, ".codex");
      for (const version of ["1.0.0", "1.1.0", "local"]) {
        const dir = join(
          codexDir,
          "plugins",
          "cache",
          "acme-tools",
          "acme-plugin",
          version,
        );
        mkdirSync(join(dir, ".codex-plugin"), { recursive: true });
        writeFileSync(
          join(dir, ".codex-plugin", "plugin.json"),
          JSON.stringify({
            name: "acme-plugin",
            version: "1.0.0",
            npm_source: { source: "npm", package: "@acme/acme-plugin" },
          }),
        );
        writeSkill(join(dir, "skills"), "notes", "Skill");
      }
      const state = readCodexRegistry(resolveHarnessDirs(home), {});
      assert.equal(componentByName(state, "acme-plugin").length, 3);
      const refs = [...state.components, ...state.services].map(
        (subject) => subject["bom-ref"],
      );
      assert.equal(new Set(refs).size, refs.length, "bom-refs are unique");
      const purls = state.components
        .map((component) => component.purl)
        .filter(Boolean);
      assert.equal(
        new Set(purls).size,
        purls.length,
        "one purl, one component",
      );
      const local = componentByName(state, "acme-plugin").find(
        (component) => originOf(component) === "user-local",
      );
      assert.equal(local.purl, undefined);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("reads the managed policy as counts and booleans and leaks no source", () => {
    const home = makeCodexHome("policy");
    const managedDir = makeCodexHome("managed");
    try {
      writeFileSync(
        join(managedDir, "requirements.toml"),
        [
          "[marketplaces]",
          "restrict_to_allowed_sources = true",
          "",
          "[marketplaces.allowed_sources.company]",
          'source = "git"',
          'url = "https://github.com/example/company-plugins.git"',
          'ref = "main"',
          "",
          "[mcp_servers.docs]",
          'identity = { command = "codex-mcp" }',
        ].join("\n"),
      );
      const state = readCodexRegistry(
        { ...resolveHarnessDirs(home), codexManagedDirs: [managedDir] },
        {},
      );
      assert.equal(state.policy["cdx:agent:marketplacesRestricted"], "true");
      assert.equal(state.policy["cdx:agent:allowedSourceCount"], "1");
      assert.equal(state.policy["cdx:agent:requiredMcpIdentityCount"], "1");
      const serialized = JSON.stringify(state.policy);
      assert.equal(serialized.includes("company-plugins"), false);
      assert.equal(serialized.includes("github.com"), false);
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(managedDir, { recursive: true, force: true });
    }
  });

  it("records the plugin enablement from config.toml", () => {
    const home = makeCodexHome("enabled");
    try {
      const codexDir = join(home, ".codex");
      const dir = join(
        codexDir,
        "plugins",
        "cache",
        "acme-tools",
        "acme-plugin",
        "2.0.0",
      );
      mkdirSync(join(dir, ".codex-plugin"), { recursive: true });
      writeFileSync(
        join(dir, ".codex-plugin", "plugin.json"),
        JSON.stringify({ name: "acme-plugin", version: "2.0.0" }),
      );
      writeFileSync(
        join(codexDir, "config.toml"),
        '[plugins."acme-plugin@acme-tools"]\nenabled = true\n',
      );
      const state = readCodexRegistry(resolveHarnessDirs(home), {});
      const [plugin] = componentByName(state, "acme-plugin");
      assert.equal(propertyOf(plugin, "cdx:agent:pluginEnabled"), "true");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("survives a malformed config and an empty cache", () => {
    const home = makeCodexHome("broken");
    try {
      mkdirSync(join(home, ".codex", "plugins", "cache"), { recursive: true });
      writeFileSync(join(home, ".codex", "config.toml"), "not [to]ml");
      const state = readCodexRegistry(resolveHarnessDirs(home), {});
      assert.equal(state.components.length, 0);
      assert.equal(state.counts.pluginCount, 0);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});
