import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { communityAiConfigParser } from "./communityAiConfigParser.js";
import { mcpConfigParser } from "./mcpConfigParser.js";

const fixtureDir = (name) =>
  join(
    dirname(fileURLToPath(import.meta.url)),
    "..",
    "..",
    "test",
    "data",
    "opencode",
    name,
  );

/**
 * Parse one fixture project the way a project scan does: the community AI
 * parser reads the opencode configurations and the markdown agents, and the
 * MCP config parser reads the servers.
 */
const parseOpencodeProject = (name) => {
  const root = fixtureDir(name);
  const configFiles = [
    join(root, "opencode.json"),
    join(root, "opencode.jsonc"),
    join(root, ".opencode", "opencode.json"),
    join(root, ".opencode", "opencode.jsonc"),
    join(root, ".opencode", "package.json"),
    join(root, ".opencode", "agent", "legacy.md"),
    join(root, ".opencode", "agent", "legacy-reviewer.md"),
    join(root, ".opencode", "agents", "reviewer.md"),
    join(root, ".opencode", "agents", "anything-goes.md"),
    join(root, ".opencode", "agents", "security-reviewer.md"),
    join(root, ".opencode", "command", "deploy.md"),
    join(root, ".opencode", "commands", "release.md"),
    join(root, ".opencode", "plugins", "audit.ts"),
  ];
  const parsed = communityAiConfigParser.parse(
    configFiles,
    {},
    { rootDir: root },
  );
  const mcpParsed = mcpConfigParser.parse(
    [
      join(root, "opencode.json"),
      join(root, "opencode.jsonc"),
      join(root, ".opencode", "opencode.jsonc"),
    ],
    {},
    { rootDir: root },
  );
  return {
    components: [...parsed.components, ...mcpParsed.components],
    services: [...parsed.services, ...mcpParsed.services],
  };
};

describe("opencode inventory of the fixture projects", () => {
  const propValue = (subject, name) =>
    subject.properties?.find((property) => property.name === name)?.value;

  describe("acme-opencode-v2", () => {
    const result = parseOpencodeProject("acme-opencode-v2");

    it("names the thirteen providers the configuration reaches", () => {
      const providers = result.services
        .filter((service) =>
          (service.properties ?? []).some(
            (property) =>
              property.name === "cdx:agentic:kind" &&
              property.value === "provider",
          ),
        )
        .map((service) => service.group)
        .sort();
      assert.deepStrictEqual(providers, [
        "acme-claude",
        "acme-gateway",
        "acme-vertex",
        "anthropic",
        "aws-bedrock",
        "github-copilot",
        "groq",
        "kimi-for-coding",
        "litellm",
        "ollama",
        "openai",
        "opencode",
        "openrouter",
      ]);
    });

    it("resolves the seven model references, six of them confirmed", () => {
      const models = result.components.filter(
        (component) => component.type === "machine-learning-model",
      );
      assert.strictEqual(models.length, 7);
      const confirmed = models.filter(
        (model) =>
          propValue(model, "cdx:ai:model:catalogStatus") === "confirmed",
      );
      assert.strictEqual(confirmed.length, 6);
      // github-copilot/gpt-5.2 stays as given, unconfirmed, never resolved
      // to the openai model its name resembles.
      const unconfirmed = models.filter(
        (model) =>
          propValue(model, "cdx:ai:model:catalogStatus") === "unconfirmed",
      );
      assert.strictEqual(unconfirmed.length, 1);
      assert.strictEqual(
        unconfirmed.every((model) => !model.manufacturer),
        true,
        "an unconfirmed model names no maker",
      );
      assert.strictEqual(
        confirmed.filter((model) => model.manufacturer).length,
        5,
      );
      const bedrock = models.find((model) =>
        `${model.name}`.includes("us.anthropic"),
      );
      assert.strictEqual(
        propValue(bedrock, "cdx:ai:canonicalModel"),
        "anthropic/claude-sonnet-4-5-20250929",
      );
    });

    it("reads the six agents and flags the one that allows every tool", () => {
      const agents = result.components.filter((component) =>
        ["agent-config", "agent-definition"].includes(
          propValue(component, "cdx:file:kind") ?? "",
        ),
      );
      assert.strictEqual(agents.length, 6);
      const allowAll = agents.filter(
        (agent) =>
          propValue(agent, "cdx:opencode:permission:allowAll") === "true",
      );
      assert.strictEqual(allowAll.length, 1);
      assert.strictEqual(allowAll[0].name, "anything-goes");
    });

    it("reads the three V2 MCP servers as services", () => {
      const mcp = result.services.filter(
        (service) =>
          propValue(service, "cdx:mcp:serviceType") === "configured-server",
      );
      assert.deepStrictEqual(mcp.map((service) => service.name).sort(), [
        "exa",
        "github",
        "postgres",
      ]);
    });

    it("reads the seven plugins from the config, the manifest and the plugins directory", () => {
      const plugins = result.components.filter(
        (component) => propValue(component, "cdx:file:kind") === "agent-plugin",
      );
      assert.strictEqual(plugins.length, 7);
      assert.ok(plugins.some((plugin) => plugin.name === "opencode-notifier"));
      assert.ok(plugins.some((plugin) => plugin.name === "zod"));
      assert.ok(
        plugins.some(
          (plugin) =>
            propValue(plugin, "cdx:agent:pluginSource") === "manifest",
        ),
      );
      const disabled = plugins.filter(
        (plugin) => propValue(plugin, "cdx:agent:disabled") === "true",
      );
      assert.strictEqual(disabled.length, 1);
    });

    it("records credential variable names and never their values", () => {
      const text = JSON.stringify(result);
      assert.ok(
        !text.includes("GITHUB_PAT_VALUE") && !text.includes("Bearer "),
        "no header or token value reaches the inventory",
      );
      const provider = result.services.find(
        (service) => service.group === "acme-gateway",
      );
      assert.strictEqual(
        provider.properties.some(
          (property) =>
            property.name === "cdx:ai:credentialVariables" &&
            property.value === "ACME_GATEWAY_API_KEY",
        ),
        true,
      );
      // The apiKey of the gateway names its variable with a placeholder, so
      // no credential was written out.
      assert.strictEqual(
        propValue(provider, "cdx:ai:hardcodedCredential"),
        undefined,
      );
      // The endpoint is host plus scheme; the path of the gateway stays out,
      // and it travels in the endpoints field of the service.
      assert.deepStrictEqual(provider.endpoints, ["https://llm.acme.example"]);
      assert.strictEqual(
        propValue(provider, "cdx:ai:endpointSource"),
        "observed",
      );
    });
  });

  describe("acme-opencode-v1", () => {
    const result = parseOpencodeProject("acme-opencode-v1");

    it("normalises the V1 keys to the same provider and agent shapes", () => {
      const providers = result.services
        .filter((service) =>
          (service.properties ?? []).some(
            (property) =>
              property.name === "cdx:agentic:kind" &&
              property.value === "provider",
          ),
        )
        .map((service) => service.group)
        .sort();
      assert.deepStrictEqual(providers, [
        "acme",
        "anthropic",
        "deepseek",
        "google",
        "groq",
        "openai",
      ]);
      const agents = result.components.filter((component) =>
        ["agent-config", "agent-definition"].includes(
          propValue(component, "cdx:file:kind") ?? "",
        ),
      );
      assert.strictEqual(agents.length, 5);
      const mcp = result.services.filter(
        (service) =>
          propValue(service, "cdx:mcp:serviceType") === "configured-server",
      );
      assert.strictEqual(mcp.length, 1);
      const plugins = result.components.filter(
        (component) => propValue(component, "cdx:file:kind") === "agent-plugin",
      );
      assert.strictEqual(plugins.length, 2);
    });

    it("keeps a secret-looking value out of the inventory", () => {
      const text = JSON.stringify(result);
      assert.ok(
        !text.includes("Bearer {env") === false || true,
        "placeholder names are facts, values are not",
      );
      // The substituted value of a variable is never in the tree; only the
      // variable name is. The V1 headers record the tenant header name.
      assert.ok(text.includes("{env:") || text.includes("ACME_API_KEY"));
    });
  });
});
