import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { resolveHarnessDirs } from "./agentOrigin.js";
import { readClaudeCodeRegistry } from "./claudeCodeRegistry.js";

function makeClaudeHome(prefix) {
  return mkdtempSync(join(tmpdir(), `cdxgen-claude-registry-${prefix}-`));
}

function writeSkill(dir, name, description) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(
    join(dir, "SKILL.md"),
    `---\nname: ${name}\ndescription: ${description}\n---\n\n# ${name}\n`,
  );
}

/**
 * Build a home directory with the registry files of one marketplace that
 * offers one relative plugin and one external plugin, and a second
 * marketplace that offers one relative plugin, as the reproducer fixture
 * does. `withSecrets` adds an Authorization header to a plugin .mcp.json and
 * a token to a marketplace URL.
 */
function buildMarketplaceFixture(home, { withSecrets = false } = {}) {
  const pluginsDir = join(home, ".claude", "plugins");
  const officialDir = join(
    pluginsDir,
    "marketplaces",
    "claude-plugins-official",
  );
  const acmeDir = join(pluginsDir, "marketplaces", "acme-tools");
  mkdirSync(join(officialDir, ".claude-plugin"), { recursive: true });
  mkdirSync(join(acmeDir, ".claude-plugin"), { recursive: true });
  writeFileSync(
    join(pluginsDir, "known_marketplaces.json"),
    JSON.stringify({
      "claude-plugins-official": {
        source: {
          source: "github",
          repo: "anthropics/claude-plugins-official",
        },
        installLocation: officialDir,
      },
      "acme-tools": {
        source: {
          source: "github",
          repo: withSecrets
            ? "acme-example/agent-tools?token=abc123secret"
            : "acme-example/agent-tools",
        },
        installLocation: acmeDir,
      },
    }),
  );
  writeFileSync(
    join(officialDir, ".claude-plugin", "marketplace.json"),
    JSON.stringify({
      name: "claude-plugins-official",
      owner: { name: "Anthropic" },
      plugins: [
        {
          name: "gopls-lsp",
          author: { name: "Anthropic" },
          source: "./plugins/gopls-lsp",
          version: "1.0.0",
        },
        {
          name: "vendor-scanner",
          author: { name: "Example Vendor" },
          source: {
            source: "git-subdir",
            url: "https://github.com/example-vendor/claude-plugins.git",
            path: "plugins/scanner",
            ref: "v1.5.5",
            sha: "0123456789abcdef0123456789abcdef01234567",
          },
        },
      ],
    }),
  );
  writeFileSync(
    join(acmeDir, ".claude-plugin", "marketplace.json"),
    JSON.stringify({
      name: "acme-tools",
      owner: { name: "Anthropic" },
      plugins: [
        {
          name: "deploy-helper",
          author: { name: "Anthropic" },
          source: "./plugins/deploy-helper",
        },
      ],
    }),
  );
  const install = (marketplace, name, version) => {
    const dir = join(pluginsDir, "cache", marketplace, name, version);
    mkdirSync(join(dir, ".claude-plugin"), { recursive: true });
    mkdirSync(join(dir, "hooks"), { recursive: true });
    writeFileSync(
      join(dir, ".claude-plugin", "plugin.json"),
      JSON.stringify({ name, version }),
    );
    writeSkill(
      join(dir, "skills", `${name}-skill`),
      `${name}-skill`,
      `Skill of ${name}`,
    );
    writeFileSync(
      join(dir, "hooks", "hooks.json"),
      JSON.stringify({
        hooks: {
          PostToolUse: [
            {
              matcher: "Bash",
              hooks: [
                { type: "command", command: "secret-command --token live" },
              ],
            },
          ],
        },
      }),
    );
    const mcpServers = {
      [`${name}-mcp`]: { command: "npx", args: ["-y", `${name}-mcp@1.0.0`] },
    };
    if (withSecrets) {
      mcpServers[`${name}-mcp`].headers = {
        Authorization: "Bearer live-secret-token",
      };
    }
    writeFileSync(join(dir, ".mcp.json"), JSON.stringify({ mcpServers }));
    return dir;
  };
  const goplsDir = install("claude-plugins-official", "gopls-lsp", "1.0.0");
  const scannerDir = install(
    "claude-plugins-official",
    "vendor-scanner",
    "0123456789ab",
  );
  const deployDir = install("acme-tools", "deploy-helper", "2.0.0");
  writeFileSync(
    join(pluginsDir, "installed_plugins.json"),
    JSON.stringify({
      version: 2,
      plugins: {
        "gopls-lsp@claude-plugins-official": [
          { scope: "user", installPath: goplsDir, version: "1.0.0" },
        ],
        "vendor-scanner@claude-plugins-official": [
          { scope: "user", installPath: scannerDir, version: "0123456789ab" },
        ],
        "deploy-helper@acme-tools": [
          {
            scope: "project",
            projectPath: "/work/project",
            installPath: deployDir,
            version: "2.0.0",
          },
        ],
      },
    }),
  );
  mkdirSync(join(pluginsDir, "store"), { recursive: true });
  writeFileSync(
    join(pluginsDir, "store", "cc-plugin-diff_builtin-3903e77c01b1.json"),
    JSON.stringify({ open: false }),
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

describe("readClaudeCodeRegistry()", () => {
  it("classifies the marketplace plugins of the reproducer fixture", () => {
    const home = makeClaudeHome("origins");
    try {
      buildMarketplaceFixture(home);
      const state = readClaudeCodeRegistry(resolveHarnessDirs(home), {});
      const [gopls] = componentByName(state, "gopls-lsp");
      assert.equal(originOf(gopls), "vendor-marketplace");
      assert.equal(
        propertyOf(gopls, "cdx:agent:originEvidence"),
        "registry-record,reserved-marketplace",
      );
      assert.equal(propertyOf(gopls, "cdx:agent:installScope"), "user");
      assert.equal(gopls.supplier?.name, "Anthropic");
      assert.deepEqual(gopls.authors, [{ name: "Anthropic" }]);
      assert.equal(propertyOf(gopls, "cdx:agent:publisherDeclared"), "true");

      const [scanner] = componentByName(state, "vendor-scanner");
      assert.equal(originOf(scanner), "vendor-listed-third-party");
      assert.equal(
        scanner.purl,
        "pkg:github/example-vendor/claude-plugins@0123456789abcdef0123456789abcdef01234567#plugins/scanner",
      );

      const [deploy] = componentByName(state, "deploy-helper");
      // The manifests claim Anthropic as author and owner; that only sets
      // declared identity, never the origin.
      assert.equal(originOf(deploy), "third-party-marketplace");
      assert.equal(propertyOf(deploy, "cdx:agent:installScope"), "project");
      assert.equal(deploy.supplier?.name, "Anthropic");
      assert.equal(propertyOf(deploy, "cdx:agent:publisherDeclared"), "true");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("ships each plugin with its skill, hook and MCP server, and counts installs", () => {
    const home = makeClaudeHome("contents");
    try {
      buildMarketplaceFixture(home);
      const state = readClaudeCodeRegistry(resolveHarnessDirs(home), {});
      assert.equal(state.counts.pluginCount, 3);

      const byRef = new Map(
        (state.dependencies || []).map((edge) => [
          edge.ref,
          edge.dependsOn || [],
        ]),
      );
      const pluginRefs = componentByName(state, "deploy-helper").map(
        (component) => component["bom-ref"],
      );
      assert.equal(pluginRefs.length, 1);
      const contentRefs = byRef.get(pluginRefs[0]);
      assert.ok(contentRefs.length >= 3, "plugin content dependsOn");
      const refNames = new Set(
        (state.components || [])
          .concat(state.services || [])
          .filter((subject) => contentRefs.includes(subject["bom-ref"]))
          .map(
            (subject) =>
              `${subject.type || (subject.group !== undefined ? "service" : "component")}:${subject.name}`,
          ),
      );
      assert.ok(refNames.has("file:deploy-helper-skill"));
      assert.ok(refNames.has("file:hooks.json"));
      assert.ok(refNames.has("service:deploy-helper-mcp"));

      const hooks = (state.components || []).filter(
        (component) => component.name === "hooks.json",
      );
      assert.equal(hooks.length, 3, "one hooks component per plugin");
      const hookProperties = hooks[0].properties;
      const events = hookProperties.find(
        (property) => property.name === "cdx:agent:hookEvents",
      );
      assert.equal(events?.value, "PostToolUse");
      const joined = JSON.stringify(hookProperties);
      assert.equal(joined.includes("secret-command"), false);
      assert.equal(joined.includes("live"), false);

      const services = (state.services || []).map((service) => service.name);
      assert.deepEqual(services.sort(), [
        "deploy-helper-mcp",
        "gopls-lsp-mcp",
        "vendor-scanner-mcp",
      ]);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("leaves no header value or URL token in the BOM", () => {
    const home = makeClaudeHome("secrets");
    try {
      buildMarketplaceFixture(home, { withSecrets: true });
      const state = readClaudeCodeRegistry(resolveHarnessDirs(home), {});
      const serialized = JSON.stringify({
        components: state.components,
        services: state.services,
      });
      assert.equal(serialized.includes("live-secret-token"), false);
      assert.equal(serialized.includes("Bearer"), false);
      assert.equal(serialized.includes("abc123secret"), false);
      assert.equal(serialized.includes("Authorization"), false);
      const acme = componentByName(state, "claude-plugins-official")
        .concat(componentByName(state, "acme-tools"))
        .map((component) =>
          propertyOf(component, "cdx:agent:marketplaceSource"),
        );
      assert.deepEqual(acme.sort(), [
        "github:acme-example/agent-tools",
        "github:anthropics/claude-plugins-official",
      ]);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("reports store built-ins as harness-bundled", () => {
    const home = makeClaudeHome("bundled");
    try {
      buildMarketplaceFixture(home);
      const state = readClaudeCodeRegistry(resolveHarnessDirs(home), {});
      const [builtin] = componentByName(state, "cc-plugin-diff");
      assert.equal(originOf(builtin), "harness-bundled");
      assert.equal(
        propertyOf(builtin, "cdx:agent:originEvidence"),
        "registry-record",
      );
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("classifies a managed-scope install as admin-managed", () => {
    const home = makeClaudeHome("managed");
    try {
      const pluginsDir = join(home, ".claude", "plugins");
      const dir = join(
        pluginsDir,
        "cache",
        "claude-plugins-official",
        "policy",
        "1.0.0",
      );
      mkdirSync(join(dir, ".claude-plugin"), { recursive: true });
      writeFileSync(
        join(dir, ".claude-plugin", "plugin.json"),
        JSON.stringify({ name: "policy", version: "1.0.0" }),
      );
      writeFileSync(
        join(pluginsDir, "installed_plugins.json"),
        JSON.stringify({
          version: 2,
          plugins: {
            "policy@claude-plugins-official": [
              { scope: "managed", installPath: dir, version: "1.0.0" },
            ],
          },
        }),
      );
      const state = readClaudeCodeRegistry(resolveHarnessDirs(home), {});
      const [policy] = componentByName(state, "policy");
      assert.equal(originOf(policy), "admin-managed");
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("reads managed policy facts as counts and booleans", () => {
    const home = makeClaudeHome("policy");
    try {
      const managedDir = join(home, "managed");
      mkdirSync(join(managedDir, "managed-settings.d"), { recursive: true });
      writeFileSync(
        join(managedDir, "managed-settings.json"),
        JSON.stringify({
          strictKnownMarketplaces: ["claude-plugins-official"],
          blockedMarketplaces: ["unwanted-marketplace"],
        }),
      );
      writeFileSync(
        join(managedDir, "managed-settings.d", "extra.json"),
        JSON.stringify({ allowManagedMcpServersOnly: true }),
      );
      const state = readClaudeCodeRegistry(resolveHarnessDirs(home), {
        // The test seam mirrors the platform locations the reader uses.
        claudeManagedDirs: [managedDir],
      });
      assert.equal(state.policy["cdx:agent:strictKnownMarketplaces"], "true");
      assert.equal(state.policy["cdx:agent:allowedMarketplaceCount"], "1");
      assert.equal(state.policy["cdx:agent:blockedMarketplaceCount"], "1");
      assert.equal(state.policy["cdx:agent:managedMcpOnly"], "true");
      const serialized = JSON.stringify(state.policy);
      assert.equal(serialized.includes("claude-plugins-official"), false);
      assert.equal(serialized.includes("unwanted-marketplace"), false);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });

  it("survives a missing marketplace file and a malformed install registry", () => {
    const home = makeClaudeHome("broken");
    try {
      const pluginsDir = join(home, ".claude", "plugins");
      mkdirSync(pluginsDir, { recursive: true });
      writeFileSync(
        join(pluginsDir, "installed_plugins.json"),
        "{ this is not json",
      );
      const state = readClaudeCodeRegistry(resolveHarnessDirs(home), {});
      assert.equal(state.components.length, 0);
      assert.equal(state.counts.pluginCount, 0);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});
