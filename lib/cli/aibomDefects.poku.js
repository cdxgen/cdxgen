import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { postProcess } from "../stages/postgen/postgen.js";
import { evaluateRule, loadRules } from "../stages/postgen/ruleEngine.js";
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

function propValues(entry, name) {
  return [
    ...new Set(
      (entry.properties || [])
        .filter((property) => property.name === name)
        .map((property) => property.value),
    ),
  ];
}

function repeatedCommaEntries(value) {
  if (typeof value !== "string" || !value.includes(",")) {
    return [];
  }
  const entries = value.split(",").map((entry) => entry.trim());
  return entries.filter(
    (entry, index) => entry && entries.indexOf(entry) !== index,
  );
}

function walkProperties(node, found = []) {
  if (Array.isArray(node)) {
    for (const entry of node) {
      walkProperties(entry, found);
    }
  } else if (node && typeof node === "object") {
    if (typeof node.name === "string" && typeof node.value === "string") {
      found.push(node);
    }
    for (const entry of Object.values(node)) {
      walkProperties(entry, found);
    }
  }
  return found;
}

function modelByPurl(bomJson, purl) {
  return (bomJson.components || []).find(
    (component) =>
      component.type === "machine-learning-model" && component.purl === purl,
  );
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

  it("attributes provider and runtime from the call that names each model", async () => {
    const bomJson = await generateBom(["ai"]);
    const expectations = [
      ["pkg:generic/openai/gpt-4o-mini", ["openai"], []],
      [
        "pkg:huggingface/mistralai/Mistral-7B-Instruct-v0.2",
        ["huggingface"],
        ["transformers"],
      ],
      [
        "pkg:huggingface/distilbert/distilbert-base-uncased-finetuned-sst-2-english",
        ["huggingface"],
        ["transformers"],
      ],
      [
        "pkg:huggingface/google-bert/bert-base-uncased",
        ["huggingface"],
        ["transformers"],
      ],
      [
        "pkg:huggingface/Xenova/distilbert-base-uncased-finetuned-sst-2-english",
        ["huggingface"],
        ["transformers.js"],
      ],
      ["pkg:generic/ollama/llama3.2:3b", ["ollama"], ["ollama"]],
      ["pkg:generic/local/tiny-llama-q4_k_m", ["local"], ["llama.cpp"]],
    ];
    for (const [purl, providers, runtimes] of expectations) {
      const model = modelByPurl(bomJson, purl);
      assert.ok(model, `expected a model component for ${purl}`);
      assert.deepStrictEqual(
        propValues(model, "cdx:ai:provider"),
        providers,
        `provider for ${purl}`,
      );
      assert.deepStrictEqual(
        propValues(model, "cdx:ai:runtime"),
        runtimes,
        `runtime for ${purl}`,
      );
    }
    const openAiService = (bomJson.services || []).find(
      (service) => service.group === "openai",
    );
    assert.ok(openAiService, "expected the OpenAI service");
    assert.deepStrictEqual(
      propValues(openAiService, "cdx:ai:modelId"),
      ["gpt-4o-mini"],
      "the OpenAI service must list only the model its calls name",
    );
    assert.deepStrictEqual(propValues(openAiService, "cdx:ai:modelCount"), [
      "1",
    ]);
    const gptModel = modelByPurl(bomJson, "pkg:generic/openai/gpt-4o-mini");
    const openAiDependency = (bomJson.dependencies || []).find(
      (dependency) => dependency.ref === openAiService["bom-ref"],
    );
    assert.ok(openAiDependency, "expected OpenAI service dependencies");
    assert.deepStrictEqual([...(openAiDependency.dependsOn || [])].sort(), [
      gptModel["bom-ref"],
    ]);
    assert.ok(
      !(bomJson.services || []).some((service) => service.group === "ai"),
      "runtime-only models must not mint a generic ai service",
    );
  });

  it("gives each file one component and no repeated property values", async () => {
    for (const projectType of typeCombinations) {
      const bomJson = await generateBom(projectType);
      const label = `-t ${projectType.join(" -t ")}`;
      const files = (bomJson.components || []).filter(
        (component) => component.type === "file",
      );
      const occurrencePaths = files.map(
        (component) =>
          component.evidence?.occurrences?.[0]?.location?.split("#")[0] ||
          propValues(component, "internal:SrcFile")[0] ||
          String(component["bom-ref"] || "").replace(/^file:/u, ""),
      );
      assert.strictEqual(
        new Set(occurrencePaths).size,
        occurrencePaths.length,
        `a file appears twice in ${label}: ${occurrencePaths.join(", ")}`,
      );
      const agentsFiles = files.filter(
        (component) => component.name === "AGENTS.md",
      );
      assert.strictEqual(
        agentsFiles.length,
        1,
        `AGENTS.md must appear once in ${label}`,
      );
      const repeated = walkProperties(bomJson).flatMap((property) =>
        repeatedCommaEntries(property.value).map(
          (entry) => `${property.name}=${property.value} (repeated: ${entry})`,
        ),
      );
      assert.deepStrictEqual(
        repeated,
        [],
        `repeated comma-separated property values in ${label}`,
      );
    }
  });

  it("labels an AI scan as an AI-BOM and a services scan as a SaaSBOM", async () => {
    const annotationText = (bomJson) =>
      (bomJson.annotations || []).map((entry) => entry.text || "").join("\n");
    const aiBom = await generateBom(["ai"]);
    assert.ok(
      annotationText(aiBom).includes("AI Bill-of-Materials (AI-BOM)"),
      "the ai scan must read as an AI-BOM",
    );
    assert.ok(
      !annotationText(aiBom).includes("Software-as-a-Service BOM (SaaSBOM)"),
      "the ai scan must not read as a SaaSBOM",
    );
    const mcpBom = await generateBom(["mcp"]);
    assert.ok(
      (mcpBom.services || []).length > 0,
      "expected services in the mcp-only scan",
    );
    assert.ok(
      annotationText(mcpBom).includes("Software-as-a-Service BOM (SaaSBOM)"),
      "a services-only scan must still read as a SaaSBOM",
    );
  });

  it("records endpoint and trust facts for hosted AI services only", async () => {
    const bomJson = await generateBom(["ai"]);
    const serviceByGroup = (group) =>
      (bomJson.services || []).find((service) => service.group === group);
    const openAiService = serviceByGroup("openai");
    assert.ok(openAiService, "expected the OpenAI service");
    assert.deepStrictEqual(openAiService.endpoints, [
      "https://api.openai.com/v1",
    ]);
    // The provider url is the documentation link the catalogue carries for
    // the provider, not its API endpoint.
    assert.deepStrictEqual(openAiService.provider?.url, [
      "https://platform.openai.com/docs/models",
    ]);
    assert.strictEqual(openAiService["x-trust-boundary"], true);
    assert.strictEqual(openAiService.trustZone, "external");
    assert.strictEqual(
      openAiService.authenticated,
      true,
      "both fixture clients pass an API key read from the environment",
    );
    const ollamaService = serviceByGroup("ollama");
    assert.ok(ollamaService, "expected the ollama service");
    assert.notStrictEqual(ollamaService["x-trust-boundary"], true);
    assert.ok(
      (ollamaService.endpoints || []).every((endpoint) =>
        /localhost|127\.0\.0\.1/u.test(endpoint),
      ),
      "the ollama service must stay local",
    );
    const huggingFaceService = serviceByGroup("huggingface");
    if (huggingFaceService) {
      assert.notStrictEqual(
        huggingFaceService["x-trust-boundary"],
        true,
        "a transformers pipeline call makes no remote service",
      );
      assert.ok(
        (huggingFaceService.endpoints || []).every(
          (endpoint) => !endpoint.startsWith("https://"),
        ),
        "the Hugging Face pipeline service has no remote endpoint",
      );
    }
  });

  it("flags pickle artifacts and unsafe loads in source", async () => {
    const bomJson = await generateBom(["ai"]);
    const components = bomJson.components || [];
    const flagged = components.filter((component) =>
      propValues(component, "cdx:ai:unsafeDeserialization").includes("true"),
    );
    const weightsFile = components.find(
      (component) =>
        component.type === "file" && component.name === "weights.pkl",
    );
    assert.ok(weightsFile, "expected the weights.pkl file component");
    assert.deepStrictEqual(
      propValues(weightsFile, "cdx:ai:unsafeDeserialization"),
      ["true"],
    );
    assert.deepStrictEqual(propValues(weightsFile, "cdx:ai:artifactFormat"), [
      "python-pickle",
    ]);
    const appLines = readFileSync(join(fixtureDir, "app.py"), "utf8").split(
      "\n",
    );
    const lineOf = (needle) =>
      appLines.findIndex((lineText) => lineText.includes(needle)) + 1;
    const appFile = components.find(
      (component) =>
        component.type === "file" &&
        (component.evidence?.occurrences || []).some((occurrence) =>
          occurrence.location?.startsWith("app.py#"),
        ),
    );
    assert.ok(appFile, "expected app.py flagged for its unsafe loads");
    assert.deepStrictEqual(
      propValues(appFile, "cdx:ai:unsafeDeserialization"),
      ["true"],
    );
    const appOccurrences = (appFile.evidence?.occurrences || []).map(
      (occurrence) => occurrence.location,
    );
    assert.ok(
      appOccurrences.includes(`app.py#L${lineOf("pickle.load")}`),
      "the pickle.load line must be recorded",
    );
    assert.ok(
      appOccurrences.includes(`app.py#L${lineOf('torch.load("weights.bin")')}`),
      "the torch.load line must be recorded",
    );
    assert.ok(
      !appOccurrences.includes(`app.py#L${lineOf("weights_only=True")}`),
      "the weights_only=True load must not be flagged",
    );
    const rules = await loadRules(
      join(fixtureDir, "..", "..", "..", "data", "rules"),
    );
    const ais003 = rules.find((rule) => rule.id === "AIS-003");
    assert.ok(ais003, "expected AIS-003 to load");
    const findings = await evaluateRule(ais003, bomJson);
    const findingRefs = findings.map((finding) => finding.location?.bomRef);
    assert.strictEqual(
      new Set(findingRefs).size,
      findingRefs.length,
      "AIS-003 must report each component once",
    );
    // One finding per artifact: the file that carries the path stands for
    // the model made from it, and the model is not reported as well.
    const flaggedFiles = flagged.filter(
      (component) => component.type === "file",
    );
    const flaggedModels = flagged.filter(
      (component) => component.type === "machine-learning-model",
    );
    assert.ok(
      flaggedModels.length > 0,
      "expected a model made from weights.pkl",
    );
    for (const file of flaggedFiles) {
      assert.ok(
        findingRefs.includes(file["bom-ref"]),
        `AIS-003 must fire on flagged file ${file["bom-ref"]}`,
      );
    }
    for (const model of flaggedModels) {
      assert.ok(
        !findingRefs.includes(model["bom-ref"]),
        `AIS-003 must not repeat the finding on model ${model["bom-ref"]}`,
      );
    }
    assert.strictEqual(
      findings.length,
      flaggedFiles.length,
      "one AIS-003 finding per flagged artifact",
    );
  });
});
