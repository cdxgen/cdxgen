import { assert, describe, it } from "poku";

import {
  AI_PROVIDER_PROFILES,
  HOST_PROVIDER_PATTERNS,
  HOSTED_PROVIDER_IDS,
  LOCAL_INFERENCE_PORTS,
} from "./aiEndpoints.js";

describe("aiEndpoints", () => {
  it("loads every provider row with a source and a review date", async () => {
    const { readFileSync } = await import("node:fs");
    const { join } = await import("node:path");
    const { dirNameStr } = await import("../core/paths.js");
    const table = JSON.parse(
      readFileSync(join(dirNameStr, "data", "ai-providers.json"), "utf-8"),
    );
    assert.match(table.lastUpdated, /^\d{4}-\d{2}-\d{2}$/u);
    for (const [provider, row] of Object.entries(table.providers)) {
      assert.match(row.sourceUrl, /^https:\/\//u, `${provider} sourceUrl`);
      assert.match(row.lastUpdated, /^\d{4}-\d{2}-\d{2}$/u, provider);
      assert.ok(row.hostPattern, `${provider} hostPattern`);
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

  it("knows the current Cohere and Together hosts", () => {
    assert.strictEqual(
      AI_PROVIDER_PROFILES.get("cohere").endpoint,
      "https://api.cohere.com",
    );
    const hostOf = (host) =>
      HOST_PROVIDER_PATTERNS.find(([, pattern]) => pattern.test(host))?.[0];
    assert.strictEqual(hostOf("api.cohere.com"), "cohere");
    assert.strictEqual(hostOf("api.cohere.ai"), "cohere");
    assert.strictEqual(hostOf("api.together.ai"), "together");
    assert.strictEqual(hostOf("api.together.xyz"), "together");
  });

  it("treats a hosted provider without a profile as hosted", () => {
    for (const provider of ["deepinfra", "huggingface", "sambanova"]) {
      assert.ok(HOSTED_PROVIDER_IDS.has(provider));
      assert.ok(!AI_PROVIDER_PROFILES.has(provider));
    }
    assert.strictEqual(LOCAL_INFERENCE_PORTS.get("11434"), "ollama");
  });
});
