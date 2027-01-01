import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { auditBom } from "../stages/postgen/auditBom.js";
import { postProcess } from "../stages/postgen/postgen.js";
import { createBom } from "./index.js";

const fixtureRoot = fileURLToPath(
  new URL("../../test/data/aibom-model-references", import.meta.url),
);

// Generate an AI BOM of a fixture the way the command line does.
const generateBom = async (name) => {
  const directory = join(fixtureRoot, name);
  const options = {
    failOnError: true,
    installDeps: false,
    multiProject: false,
    projectType: ["ai"],
    specVersion: 1.7,
  };
  const bomNSData = await createBom(directory, options);
  const processed = await postProcess(bomNSData, options, directory);
  return processed?.bomJson || {};
};

const values = (entry, name) =>
  (entry?.properties || [])
    .filter((property) => property.name === name)
    .map((property) => property.value);

const modelsOf = (bomJson) =>
  (bomJson.components || []).filter(
    (component) => component.type === "machine-learning-model",
  );

const namesOf = (bomJson) =>
  modelsOf(bomJson)
    .map((model) => model.name)
    .sort();

const placesOf = (component) =>
  (component.evidence?.occurrences || [])
    .map((occurrence) =>
      `${occurrence.location}${occurrence.line ? `#L${occurrence.line}` : ""}`.replaceAll(
        "\\",
        "/",
      ),
    )
    .sort();

// The projects of https://github.com/cdxgen/cdxgen/issues/5323.
const REPRODUCERS = [
  ["01-literal", "gpt-4o-mini", []],
  ["02-lowercase-variable", "gpt-4o-mini", ["constant"]],
  ["03-uppercase-constant", "gpt-4o-mini", ["constant"]],
  ["04-prefixed-name", "gpt-4o-mini", ["constant"]],
  ["05-getenv-default", "gpt-4o-mini", ["environment-default"]],
  ["06-js-constant", "gpt-4o-mini", ["constant"]],
  ["07-js-env-default", "gpt-4o-mini", ["environment-default"]],
  ["08-from-pretrained-literal", "blip2-opt-2.7b", []],
  ["09-from-pretrained-constant", "blip2-opt-2.7b", ["constant"]],
  ["10-sentence-transformer", "all-MiniLM-L6-v2", []],
  ["11-constant-inline-client", "gpt-4o-mini", ["constant"]],
];

describe("models that source code names through something else", () => {
  for (const [name, model, reference] of REPRODUCERS) {
    it(`lists the model of ${name}`, async () => {
      const bomJson = await generateBom(name);
      assert.deepStrictEqual(namesOf(bomJson), [model]);
      assert.deepStrictEqual(
        values(modelsOf(bomJson)[0], "cdx:ai:modelReference"),
        reference,
      );
      if (model === "gpt-4o-mini") {
        assert.deepStrictEqual(
          bomJson.services.map((service) => service.name),
          ["OpenAI API"],
        );
        const [service] = bomJson.services;
        assert.deepStrictEqual(values(service, "cdx:ai:modelCount"), ["1"]);
        assert.deepStrictEqual(values(service, "cdx:ai:modelSelection"), [
          "explicit",
        ]);
      }
    });
  }

  it("gives short sentence-transformers names their owner", async () => {
    const models = modelsOf(await generateBom("sentence-transformer-short"));
    assert.deepStrictEqual(
      models.map((model) => `${model.group}/${model.name}`).sort(),
      ["ai/bert-base-uncased", "sentence-transformers/all-MiniLM-L6-v2"],
    );
    assert.ok(
      models.some(
        (model) =>
          model.purl ===
          "pkg:huggingface/sentence-transformers/all-MiniLM-L6-v2",
      ),
    );
  });

  it("follows a name into another file and gives both places", async () => {
    const python = await generateBom("other-file-python");
    assert.deepStrictEqual(namesOf(python), [
      "gpt-4o-mini",
      "text-embedding-3-small",
    ]);
    const chat = modelsOf(python).find((model) => model.name === "gpt-4o-mini");
    assert.deepStrictEqual(placesOf(chat), [
      "app/config.py#L3",
      "app/main.py#L6",
    ]);
    assert.deepStrictEqual(values(chat, "cdx:ai:modelReference"), [
      "environment-default",
    ]);
    assert.deepStrictEqual(namesOf(await generateBom("other-file-js")), [
      "gpt-4o",
    ]);
  });

  it("reads the model from the body of a request", async () => {
    const bomJson = await generateBom("request-body");
    const [model] = modelsOf(bomJson);
    assert.strictEqual(model.name, "google/gemini-3-pro-preview");
    assert.ok(!model.purl?.startsWith("pkg:huggingface/"));
    assert.deepStrictEqual(
      values(bomJson.services[0], "cdx:ai:modelSelection"),
      ["explicit"],
    );
  });

  it("names the model of a Bedrock inference profile", async () => {
    const bomJson = await generateBom("bedrock");
    assert.deepStrictEqual(namesOf(bomJson), [
      "us.anthropic.claude-3-5-haiku-20241022-v1:0",
    ]);
    assert.deepStrictEqual(
      bomJson.services.map((service) => service.name),
      ["AWS Bedrock"],
    );
  });

  it("lists no model and no service for unrelated code", async () => {
    const bomJson = await generateBom("unrelated");
    assert.deepStrictEqual(namesOf(bomJson), []);
    assert.deepStrictEqual(bomJson.services ?? [], []);
  });

  it("raises AIG-002 only when no model is named", async () => {
    const findings = async (name) =>
      (
        await auditBom(await generateBom(name), {
          bomAuditCategories: "ai-governance",
        })
      ).filter((finding) => finding.ruleId === "AIG-002").length;
    assert.strictEqual(await findings("05-getenv-default"), 0);
    assert.strictEqual(await findings("environment-only"), 1);
  });
});
