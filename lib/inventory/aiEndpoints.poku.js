import { readFileSync } from "node:fs";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { dirNameStr } from "../core/paths.js";
import {
  AI_PROVIDER_ALIASES,
  AI_PROVIDER_PROFILES,
  catalogProviderId,
  HOST_PROVIDER_MAP,
  HOST_PROVIDER_PATTERNS,
  HOSTED_PROVIDER_IDS,
  LOCAL_INFERENCE_PORTS,
  LOCAL_RUNTIMES_BY_PORT,
  providerDisplayName,
} from "./aiEndpoints.js";

const table = JSON.parse(
  readFileSync(join(dirNameStr, "data", "ai-providers.json"), "utf-8"),
);

describe("aiEndpoints", () => {
  it("loads every provider row with a source and a review date", () => {
    assert.match(table.lastUpdated, /^\d{4}-\d{2}-\d{2}$/u);
    assert.match(table.source.sha256, /^[0-9a-f]{64}$/u);
    assert.match(table.source.fetchedAt, /^\d{4}-\d{2}-\d{2}$/u);
    for (const [provider, row] of Object.entries(table.providers)) {
      assert.match(row.sourceUrl, /^https:\/\//u, `${provider} sourceUrl`);
      assert.match(row.lastUpdated, /^\d{4}-\d{2}-\d{2}$/u, provider);
      // A row names hosts (possibly only tenant-shaped ones), serves the
      // local machine, names its hosts only through an environment
      // placeholder, or states that its endpoint depends on one, never none
      // of these.
      assert.ok(
        row.hostPattern ||
          row.local ||
          row.tenantHosts ||
          row.unresolvedHostTemplates ||
          row.tenantScoped,
        `${provider} names hosts or is local`,
      );
      assert.ok(
        row.defaultEndpoint ? !row.tenantScoped : true,
        `${provider} cannot be tenant scoped and have a default endpoint`,
      );
    }
    for (const [runtime, row] of Object.entries(table.localRuntimes)) {
      assert.match(row.sourceUrl, /^https:\/\//u, `${runtime} sourceUrl`);
      assert.match(row.lastUpdated, /^\d{4}-\d{2}-\d{2}$/u, runtime);
    }
  });

  it("keeps the provider ids cdxgen emits stable", () => {
    for (const provider of [
      "openai",
      "anthropic",
      "azure-openai",
      "aws-bedrock",
      "vertex-ai",
      "fireworks",
      "together",
      "moonshot",
      "zhipu",
      "dashscope",
      "nvidia-nim",
      "novita",
      "ollama",
      "replicate",
    ]) {
      assert.ok(table.providers[provider], `expected a row for ${provider}`);
    }
    // The catalogue ids that differ map onto the cdxgen ids.
    assert.strictEqual(catalogProviderId("azure"), "azure-openai");
    assert.strictEqual(catalogProviderId("fireworks-ai"), "fireworks");
    assert.strictEqual(catalogProviderId("amazon-bedrock"), "aws-bedrock");
    assert.strictEqual(catalogProviderId("zhipuai"), "zhipu");
    // The retired opencode ids route to the cdxgen ids too.
    assert.strictEqual(
      catalogProviderId("azure-cognitive-services"),
      "azure-openai",
    );
    assert.strictEqual(
      catalogProviderId("google-vertex-anthropic"),
      "vertex-ai",
    );
    assert.strictEqual(AI_PROVIDER_ALIASES.get("google-vertex"), "vertex-ai");
  });

  it("knows the current Cohere and Together hosts", () => {
    assert.strictEqual(
      AI_PROVIDER_PROFILES.get("cohere").endpoint,
      table.providers.cohere.defaultEndpoint,
    );
    const hostOf = (host) =>
      HOST_PROVIDER_PATTERNS.find(([, pattern]) => pattern.test(host))?.[0];
    assert.strictEqual(hostOf("api.cohere.com"), "cohere");
    assert.strictEqual(hostOf("api.cohere.ai"), "cohere");
    assert.strictEqual(hostOf("api.together.ai"), "together");
    assert.strictEqual(hostOf("api.together.xyz"), "together");
  });

  it("treats a provider the catalogue hosts as hosted", () => {
    for (const provider of ["deepinfra", "huggingface", "sambanova"]) {
      assert.ok(HOSTED_PROVIDER_IDS.has(provider));
    }
    // The local runtimes are not hosted services. The ollama id is the
    // cloud service's row and stays hosted.
    for (const runtime of ["jan", "vllm", "gpt4all", "lm-studio"]) {
      assert.ok(!HOSTED_PROVIDER_IDS.has(runtime));
    }
  });

  it("never names a runtime from a port two runtimes share", () => {
    // One runtime per port keeps the port a name; the shared ports must not
    // resolve at all, because a lookup that names a runtime from the port
    // alone guesses.
    assert.strictEqual(LOCAL_INFERENCE_PORTS.get("1234"), "lm-studio");
    assert.strictEqual(LOCAL_INFERENCE_PORTS.get("8000"), "vllm");
    assert.strictEqual(LOCAL_INFERENCE_PORTS.get("4891"), "gpt4all");
    assert.strictEqual(LOCAL_INFERENCE_PORTS.get("8081"), "lynkr");
    for (const shared of ["1337", "8080", "11434"]) {
      assert.strictEqual(
        LOCAL_INFERENCE_PORTS.get(shared),
        undefined,
        `port ${shared} is shared, so it names no runtime`,
      );
      assert.ok(
        LOCAL_RUNTIMES_BY_PORT.get(shared)?.length >= 2,
        `port ${shared} records the runtimes that share it`,
      );
    }
    for (const runtime of ["jan", "llamafile", "ollama", "qvac"]) {
      assert.ok(
        table.localRuntimes[runtime].portSharedWith?.length,
        `${runtime} records the runtime it shares a port with`,
      );
    }
  });

  it("records which providers a host, a variable or a package names", () => {
    const cohereHosts = HOST_PROVIDER_MAP.get("api.cohere.com");
    assert.strictEqual(cohereHosts?.providers[0], "cohere");
    const minimaxHosts = HOST_PROVIDER_MAP.get("api.minimax.io");
    assert.ok(minimaxHosts.providers.includes("minimax"));
    // A plan variant of one service shares its host.
    assert.ok(
      minimaxHosts.providers.includes("minimax-coding-plan"),
      "expected the minimax plan host to list both providers",
    );
    assert.ok(
      table.envMap.NANO_GPT_API_KEY.providers.includes("nano-gpt"),
      "expected the catalogue environment variable to name its provider",
    );
    assert.ok(
      table.npmPackageMap["@ai-sdk/cohere"].providers.includes("cohere"),
    );
    assert.ok(
      table.npmPackageMap[
        "@opencode/ai/providers/fireworks"
      ].providers.includes("fireworks"),
    );
    // The zhipu variables name the provider under the id cdxgen emits.
    assert.ok(table.envMap.ZHIPU_API_KEY.providers.includes("zhipu"));
    assert.strictEqual(providerDisplayName("openai"), "OpenAI");
  });
});
