import { assert, describe, it } from "poku";

import {
  baseProvidersNamed,
  CATALOG_DIGEST,
  catalogMakerDisplayName,
  catalogMakerId,
  catalogProviderByName,
  isPlaceholderModelName,
  parseModelReference,
  providersByEnvironmentVariable,
  providersByHost,
  providersByNpmPackage,
  resolveCatalogModel,
} from "./aiCatalog.js";

describe("aiCatalog", () => {
  describe("parseModelReference()", () => {
    it("keeps only the first segment as the provider", () => {
      // A model id may itself carry slashes: openrouter routes the models of
      // the Anthropic catalogue, so the provider is openrouter and the model
      // is anthropic/claude-haiku-4-5.
      assert.deepStrictEqual(
        parseModelReference("openrouter/anthropic/claude-haiku-4-5"),
        {
          provider: "openrouter",
          model: "anthropic/claude-haiku-4-5",
          variant: undefined,
        },
      );
      assert.deepStrictEqual(
        parseModelReference("anthropic/claude-sonnet-4-5"),
        {
          provider: "anthropic",
          model: "claude-sonnet-4-5",
          variant: undefined,
        },
      );
    });

    it("splits a variant after the hash", () => {
      assert.deepStrictEqual(
        parseModelReference("anthropic/claude-sonnet-4-5#high"),
        {
          provider: "anthropic",
          model: "claude-sonnet-4-5",
          variant: "high",
        },
      );
      assert.deepStrictEqual(parseModelReference("bare-model"), {
        model: "bare-model",
        variant: undefined,
      });
      assert.deepStrictEqual(parseModelReference("  "), { model: "" });
    });
  });

  describe("resolveCatalogModel()", () => {
    it("resolves a provider-specific id through its alias", () => {
      // A Bedrock id points at the canonical Anthropic model.
      const resolved = resolveCatalogModel(
        "aws-bedrock/us.anthropic.claude-sonnet-4-5-20250929-v1:0",
      );
      assert.strictEqual(resolved.known, true);
      assert.strictEqual(
        resolved.canonicalId,
        "anthropic/claude-sonnet-4-5-20250929",
      );
      assert.strictEqual(resolved.entry.maker, "anthropic");
      assert.ok(resolved.entry.context > 100000);
    });

    it("resolves a routed reference to the canonical model", () => {
      const resolved = resolveCatalogModel(
        "openrouter/anthropic/claude-haiku-4-5",
      );
      assert.strictEqual(resolved.known, true);
      assert.strictEqual(resolved.canonicalId, "anthropic/claude-haiku-4-5");
    });

    it("resolves a service-tier suffix to the model it is a tier of", () => {
      const resolved = resolveCatalogModel("opencode/big-pickle-free");
      assert.strictEqual(resolved.known, true);
      assert.strictEqual(resolved.indexedAs, "opencode/big-pickle");
      assert.strictEqual(resolved.serviceTier, "free");
    });

    it("keeps a reference the catalogue does not know, and names the entry it resembles", () => {
      const resolved = resolveCatalogModel("github-copilot/gpt-5.2");
      assert.strictEqual(resolved.known, false);
      assert.strictEqual(resolved.provider, "github-copilot");
      // github-copilot serves an OpenAI model of this name, but the
      // catalogue knows nothing of the pairing, so the name is never
      // resolved to it and at most records the resemblance.
      assert.strictEqual(resolved.nameMatch, "openai/gpt-5.2");
    });

    it("maps an aliased maker namespace to the creator cdxgen names", () => {
      const resolved = resolveCatalogModel("mistral/zai-glm-5-3");
      assert.strictEqual(resolved.known, true);
      // The mistral route serves a Zhipu model; the catalogue wins over a
      // prefix rule that would have credited Mistral.
      assert.strictEqual(catalogMakerId(resolved.entry.maker), "zhipu");
    });
  });

  describe("providersByEnvironmentVariable()", () => {
    it("names the provider a catalogue key variable belongs to", () => {
      assert.deepStrictEqual(
        providersByEnvironmentVariable("NANO_GPT_API_KEY"),
        ["nano-gpt"],
      );
      assert.deepStrictEqual(providersByEnvironmentVariable("VENICE_API_KEY"), [
        "venice",
      ]);
    });

    it("names nothing for an unknown variable", () => {
      assert.deepStrictEqual(providersByEnvironmentVariable("NOT_A_KEY"), []);
    });
  });

  describe("baseProvidersNamed()", () => {
    it("drops the plan variants when the service itself is named", () => {
      // MINIMAX_API_KEY is the key of the MiniMax service and of its coding
      // plans; the service is the provider the evidence names.
      const named = baseProvidersNamed([
        "minimax-cn-coding-plan",
        "minimax-cn",
        "minimax-coding-plan",
        "minimax",
      ]);
      assert.ok(named.includes("minimax"));
      assert.ok(!named.includes("minimax-coding-plan"));
    });
  });

  describe("providersByNpmPackage()", () => {
    it("names the provider a native entrypoint belongs to", () => {
      assert.deepStrictEqual(
        providersByNpmPackage("@opencode/ai/providers/fireworks"),
        ["fireworks"],
      );
    });

    it("lists the providers a shared AI SDK package can reach", () => {
      // @ai-sdk/openai-compatible is the package of every OpenAI-compatible
      // endpoint, so an import of it names no provider at all.
      assert.ok(providersByNpmPackage("@ai-sdk/openai-compatible").length > 1);
    });
  });

  describe("providersByHost()", () => {
    it("names the providers behind a shared host", () => {
      assert.ok(providersByHost("api.minimax.io").includes("minimax"));
      assert.ok(providersByHost("api.cohere.com").includes("cohere"));
      assert.deepStrictEqual(providersByHost("not-a-cdn.example.invalid"), []);
    });
  });

  describe("catalogProviderByName()", () => {
    it("resolves a catalogue id or display name", () => {
      assert.strictEqual(catalogProviderByName("minimax"), "minimax");
      assert.strictEqual(catalogProviderByName("MiniMax"), "minimax");
      assert.strictEqual(catalogProviderByName("zhipuai"), "zhipu");
    });

    it("resolves nothing for a name no provider carries", () => {
      assert.strictEqual(catalogProviderByName("acme-gateway"), undefined);
      assert.strictEqual(catalogProviderByName(""), undefined);
    });
  });

  describe("isPlaceholderModelName()", () => {
    it("recognises the reviewed placeholders and nothing else", () => {
      for (const name of [
        "kind",
        "default",
        "chat",
        "second",
        "invalid",
        "model",
      ]) {
        assert.ok(isPlaceholderModelName(name), name);
      }
      for (const name of ["gpt-5.2", "claude-sonnet-4-5", "acme-coder"]) {
        assert.ok(!isPlaceholderModelName(name), name);
      }
    });
  });

  describe("catalogMakerDisplayName()", () => {
    it("names the makers without a catalogue of their own", () => {
      assert.strictEqual(
        catalogMakerDisplayName("black-forest-labs"),
        "Black Forest Labs",
      );
      assert.strictEqual(catalogMakerDisplayName("zhipu"), "Zhipu AI");
      assert.strictEqual(catalogMakerDisplayName("openai"), "OpenAI");
      assert.strictEqual(catalogMakerDisplayName(undefined), undefined);
    });
  });

  it("does not take what every object inherits for an entry", () => {
    for (const name of ["constructor", "toString", "valueOf", "__proto__"]) {
      assert.strictEqual(catalogProviderByName(name), undefined, name);
      assert.strictEqual(
        resolveCatalogModel(name, { provider: "openai" }).known,
        false,
        name,
      );
      assert.strictEqual(resolveCatalogModel(`${name}/x`).known, false, name);
    }
  });

  it("carries the catalogue digest to the emitted properties", () => {
    assert.match(CATALOG_DIGEST, /^[0-9a-f]{12}$/u);
  });
});
