import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { postProcess } from "../stages/postgen/postgen.js";
import { createBom } from "./index.js";

const fixtureDir = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "test",
  "data",
  "aibom-defects",
);

const bomCache = new Map();

async function generateBom(projectType) {
  const cacheKey = projectType.join(",");
  if (!bomCache.has(cacheKey)) {
    const options = {
      failOnError: true,
      installDeps: false,
      multiProject: false,
      projectType,
      specVersion: 1.7,
    };
    const bomNSData = await createBom(fixtureDir, options);
    const processed = await postProcess(bomNSData, options, fixtureDir);
    bomCache.set(cacheKey, processed?.bomJson || {});
  }
  return bomCache.get(cacheKey);
}

function modelIdentities(bomJson) {
  return (bomJson.components || [])
    .filter((component) => component.type === "machine-learning-model")
    .map((component) => ({
      name: component.name,
      purl: component.purl,
      ref: component["bom-ref"],
    }))
    .sort((a, b) => String(a.ref).localeCompare(String(b.ref)));
}

const typeCombinations = [
  ["ai"],
  ["ai", "mcp"],
  ["ai", "ai-skill"],
  ["ai", "mcp", "ai-skill"],
  ["ai", "python"],
  ["ai", "js"],
];

describe("aibomDefects fixture scans", () => {
  it("keeps the same model identities in every type combination", async () => {
    const baseline = modelIdentities(await generateBom(["ai"]));
    assert.ok(baseline.length > 0, "expected models in the ai-only scan");
    const baselineRefs = baseline.map((model) => model.ref);
    assert.strictEqual(
      new Set(baselineRefs).size,
      baselineRefs.length,
      "model bom-refs must be unique in the ai-only scan",
    );
    for (const model of baseline) {
      assert.ok(
        !(model.purl || "").startsWith("pkg:npm/"),
        `model ${model.ref} must not carry an npm purl: ${model.purl}`,
      );
    }
    for (const projectType of typeCombinations.slice(1)) {
      const identities = modelIdentities(await generateBom(projectType));
      assert.deepStrictEqual(
        identities,
        baseline,
        `models differ for -t ${projectType.join(" -t ")}`,
      );
    }
  });
});
