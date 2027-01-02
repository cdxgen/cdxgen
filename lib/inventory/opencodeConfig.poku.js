import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import {
  normalizeOpencodeConfig,
  opencodeAllowsAll,
  opencodeModelReference,
  opencodeNpmNameAndVersion,
  opencodePackageKind,
  opencodePermissionSummary,
  opencodePolicyProviders,
  opencodeProviderFacts,
  parseOpencodeProviderServices,
} from "./opencodeConfig.js";

describe("opencodeConfig", () => {
  describe("normalizeOpencodeConfig()", () => {
    it("passes the V2 keys through as written", () => {
      const { config, legacyKeys } = normalizeOpencodeConfig({
        model: "anthropic/claude-sonnet-4-5",
        providers: { groq: {} },
        agents: { reviewer: { model: "openai/gpt-5.2" } },
        permissions: [{ action: "*", resource: "*", effect: "allow" }],
        mcp: {
          servers: {
            github: { type: "remote", url: "https://mcp.example.invalid" },
          },
        },
      });
      assert.strictEqual(legacyKeys.length, 0);
      assert.strictEqual(config.model, "anthropic/claude-sonnet-4-5");
      assert.ok(config.providers.groq);
      assert.strictEqual(config.agents.reviewer.model, "openai/gpt-5.2");
      assert.strictEqual(config.mcp.servers.github.type, "remote");
    });

    it("normalises the V1 keys into the V2 shape", () => {
      const { config, legacyKeys } = normalizeOpencodeConfig({
        provider: {
          acme: {
            npm: "@ai-sdk/openai-compatible",
            options: { baseURL: "https://llm.acme.example/v1" },
          },
        },
        agent: {
          reviewer: { prompt: "Review.", permission: { bash: "allow" } },
        },
        mode: { plan: { model: "google/gemini-2.5-pro" } },
        small_model: "openai/gpt-4.1-mini",
        permission: { edit: "ask" },
        tools: { write: false },
        enabled_providers: ["anthropic", "openai"],
        disabled_providers: ["groq"],
        plugin: ["opencode-notifier"],
        mcp: { github: { type: "remote", enabled: true } },
      });
      for (const key of [
        "provider",
        "agent",
        "mode",
        "small_model",
        "permission",
        "tools",
        "enabled_providers",
        "disabled_providers",
        "plugin",
        "mcp",
      ]) {
        assert.ok(legacyKeys.includes(key), key);
      }
      // The V1 provider npm package becomes the V2 package with the aisdk
      // prefix, and the api becomes settings.baseURL.
      assert.strictEqual(
        config.providers.acme.package,
        "aisdk:@ai-sdk/openai-compatible",
      );
      assert.strictEqual(
        config.providers.acme.settings.baseURL,
        "https://llm.acme.example/v1",
      );
      // The V1 agent prompt becomes system, and its permission record
      // becomes rules alongside the raw record a review reads.
      assert.strictEqual(config.agents.reviewer.system, "Review.");
      assert.ok(config.agents.reviewer.permissions.length);
      assert.deepStrictEqual(config.agents.reviewer.permission, {
        bash: "allow",
      });
      // A mode entry becomes a primary agent, and small_model the title agent.
      assert.strictEqual(config.agents.plan.mode, "primary");
      assert.strictEqual(config.agents.title.model, "openai/gpt-4.1-mini");
      // The V1 permission and tools records become rules.
      assert.ok(
        config.permissions.some(
          (rule) => rule.action === "edit" && rule.effect === "ask",
        ),
      );
      assert.ok(
        config.permissions.some(
          (rule) => rule.action === "edit" && rule.effect === "deny",
        ),
      );
      // enabled_providers and disabled_providers become provider.use policies.
      assert.ok(
        config.policies.some(
          (policy) =>
            policy.action === "provider.use" &&
            policy.resource === "anthropic" &&
            policy.effect === "allow",
        ),
      );
      assert.ok(
        config.policies.some(
          (policy) =>
            policy.action === "provider.use" &&
            policy.resource === "*" &&
            policy.effect === "deny",
        ),
      );
      // A V1 MCP entry becomes a V2 server.
      assert.strictEqual(config.mcp.servers.github.type, "remote");
    });

    it("migrates the retired provider ids to the ids cdxgen emits", () => {
      const { config } = normalizeOpencodeConfig({
        provider: {
          "azure-cognitive-services": {},
          "google-vertex-anthropic": {},
        },
      });
      assert.ok(config.providers["azure-openai"]);
      assert.ok(config.providers["vertex-ai"]);
    });
  });

  describe("opencodePermissionSummary()", () => {
    it("counts the rules and states whether one allows everything", () => {
      const summary = opencodePermissionSummary([
        { action: "*", resource: "*", effect: "allow" },
        { action: "shell", resource: "*", effect: "deny" },
        { action: "read", resource: "*.env", effect: "ask" },
      ]);
      assert.strictEqual(summary.rules, 3);
      assert.strictEqual(summary.allowAll, true);
      assert.deepStrictEqual(summary.deniedTools, ["shell"]);
      assert.deepStrictEqual(summary.askedTools, ["read"]);
    });

    it("finds no allow-all rule in a scoped list", () => {
      const summary = opencodePermissionSummary([
        { action: "shell", resource: "*", effect: "allow" },
      ]);
      assert.strictEqual(summary.allowAll, false);
    });
  });

  describe("opencodeAllowsAll()", () => {
    it("recognises both generations and the plain strings", () => {
      assert.strictEqual(opencodeAllowsAll("allow"), true);
      assert.strictEqual(opencodeAllowsAll({ "*": "allow" }), true);
      assert.strictEqual(opencodeAllowsAll({ bash: "allow" }), true);
      assert.strictEqual(
        opencodeAllowsAll([{ action: "*", resource: "*", effect: "allow" }]),
        true,
      );
      assert.strictEqual(opencodeAllowsAll({ bash: "ask" }), false);
      assert.strictEqual(opencodeAllowsAll("ask"), false);
      assert.strictEqual(opencodeAllowsAll(undefined), false);
    });
  });

  describe("opencodeModelReference()", () => {
    it("reads the explicit provider form and plain strings", () => {
      assert.strictEqual(
        opencodeModelReference({
          providerID: "openai",
          model: "gpt-5.2",
          variant: "high",
        }),
        "openai/gpt-5.2#high",
      );
      assert.strictEqual(
        opencodeModelReference("anthropic/claude-sonnet-4-5"),
        "anthropic/claude-sonnet-4-5",
      );
      assert.strictEqual(opencodeModelReference(undefined), undefined);
    });
  });

  describe("opencodePackageKind() and opencodeNpmNameAndVersion()", () => {
    it("classifies the specifier shapes", () => {
      assert.strictEqual(opencodePackageKind("aisdk:@ai-sdk/openai"), "ai-sdk");
      assert.strictEqual(
        opencodePackageKind("@opencode/ai/providers/fireworks"),
        "opencode-native",
      );
      assert.strictEqual(opencodePackageKind("./local.js"), "path");
      assert.strictEqual(opencodePackageKind("opencode-notifier"), "npm");
    });

    it("splits a name and a pinned version", () => {
      assert.deepStrictEqual(
        opencodeNpmNameAndVersion("opencode-notifier@1.2.0"),
        {
          name: "opencode-notifier",
          version: "1.2.0",
        },
      );
      assert.strictEqual(
        opencodeNpmNameAndVersion("@scope/pkg").name,
        "@scope/pkg",
      );
    });
  });

  describe("parseOpencodeProviderServices()", () => {
    it("names the configured providers, the model routes and the policies", () => {
      const dir = mkdtempSync(join(tmpdir(), "opencode-config-"));
      try {
        writeFileSync(
          join(dir, "opencode.json"),
          JSON.stringify({
            model: "zai/glm-5.3",
            providers: {
              "acme-gateway": {
                settings: {
                  baseURL: "https://llm.acme.example/v1",
                  apiKey: "{env:ACME_GATEWAY_API_KEY}",
                },
              },
            },
            agents: { summariser: { model: "moonshot/kimi-k2" } },
            policies: [
              { action: "provider.use", resource: "openai", effect: "allow" },
            ],
          }),
        );
        const services = parseOpencodeProviderServices(dir, "/home/tester");
        const groups = services.map((service) => service.group).sort();
        assert.deepStrictEqual(groups, [
          "acme-gateway",
          "moonshot",
          "openai",
          "zai",
        ]);
        const gateway = services.find(
          (service) => service.group === "acme-gateway",
        );
        const propValue = (name) =>
          gateway.properties.find((property) => property.name === name)?.value;
        // The endpoint is host plus scheme; the path of the gateway stays
        // out, and it travels in the endpoints field.
        assert.deepStrictEqual(gateway.endpoints, ["https://llm.acme.example"]);
        assert.strictEqual(propValue("cdx:ai:endpointSource"), "observed");
        assert.strictEqual(
          propValue("cdx:ai:credentialVariables"),
          "ACME_GATEWAY_API_KEY",
        );
        // The variable name is a fact, its value never enters the tree.
        assert.ok(
          !JSON.stringify(services).includes("{env:ACME_GATEWAY_API_KEY}"),
        );
        // A model-route provider names no endpoint.
        const zai = services.find((service) => service.group === "zai");
        assert.strictEqual(zai.endpoints, undefined);
        assert.strictEqual(
          zai.properties.some(
            (property) => property.name === "cdx:ai:endpointSource",
          ),
          false,
        );
        assert.strictEqual(
          zai.properties.some(
            (property) => property.name === "cdx:ai:namedByPolicy",
          ),
          false,
        );
      } finally {
        rmSync(dir, { force: true, recursive: true });
      }
    });

    it("does not turn a placeholder model name into a provider", () => {
      const dir = mkdtempSync(join(tmpdir(), "opencode-config-"));
      try {
        writeFileSync(
          join(dir, "opencode.json"),
          JSON.stringify({ model: "default" }),
        );
        assert.strictEqual(parseOpencodeProviderServices(dir).length, 0);
      } finally {
        rmSync(dir, { force: true, recursive: true });
      }
    });
  });
  describe("opencodeProviderFacts()", () => {
    it("keeps the port of an endpoint and drops its path, query and userinfo", () => {
      assert.strictEqual(
        opencodeProviderFacts({
          settings: { baseURL: "http://user:secret@localhost:11434/v1?k=v" },
        }).endpoint,
        "http://localhost:11434",
      );
      assert.strictEqual(
        opencodeProviderFacts({ settings: { baseURL: "http://[::1]:8000/v1" } })
          .endpoint,
        "http://[::1]:8000",
      );
      assert.strictEqual(
        opencodeProviderFacts({ settings: { baseURL: "file:///tmp/x" } })
          .endpoint,
        undefined,
      );
    });

    it("records variable names and a literal key without their values", () => {
      const facts = opencodeProviderFacts({
        env: ["ACME_API_KEY"],
        settings: { apiKey: "sk-literal-secret", baseURL: "{env:ACME_URL}" },
        headers: { Authorization: "Bearer {env:ACME_TOKEN}" },
      });
      assert.deepStrictEqual(facts.credentialVariables, [
        "ACME_API_KEY",
        "ACME_TOKEN",
        "ACME_URL",
      ]);
      assert.strictEqual(facts.literalCredential, true);
      assert.ok(!JSON.stringify(facts).includes("sk-literal-secret"));
    });
  });

  describe("opencodePolicyProviders()", () => {
    it("names only the providers a policy allows by exact id", () => {
      const { config } = normalizeOpencodeConfig({
        disabled_providers: ["openai"],
        policies: [
          { action: "provider.use", resource: "groq", effect: "allow" },
          { action: "provider.use", resource: "anthropic", effect: "deny" },
          { action: "provider.use", resource: "openai*", effect: "allow" },
          { action: "provider.use", resource: "*", effect: "allow" },
        ],
      });
      assert.deepStrictEqual(opencodePolicyProviders(config), ["groq"]);
    });
  });

  describe("hostile configuration", () => {
    it("reads deep settings and repeated placeholders", () => {
      let settings = { apiKey: "{env:DEEP_KEY}" };
      for (let depth = 0; depth < 50_000; depth += 1) {
        settings = { settings };
      }
      assert.deepStrictEqual(
        opencodeProviderFacts({ settings }).credentialVariables,
        ["DEEP_KEY"],
      );
      const started = performance.now();
      opencodeProviderFacts({ settings: { apiKey: "{env:".repeat(200_000) } });
      assert.ok(performance.now() - started < 2000);
    });

    it("leaves out values that are no text", () => {
      const odd = { toString: 1 };
      assert.strictEqual(opencodePackageKind(odd), undefined);
      assert.deepStrictEqual(opencodeNpmNameAndVersion(odd), { name: "" });
      const { config } = normalizeOpencodeConfig({
        disabled_providers: Array(200_000).fill("openai"),
        enabled_providers: [odd, "groq"],
        tools: { constructor: true },
      });
      assert.deepStrictEqual(opencodePolicyProviders(config), ["groq"]);
      assert.strictEqual(config.permissions[0].action, "constructor");
    });
  });
});
