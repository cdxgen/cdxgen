import { cpSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import {
  collectHuggingFaceRepoAiInventory,
  collectJsAiInventory,
  collectNotebookAiInventory,
  collectPromptConfigAiInventory,
} from "./aiCollector.js";

const fixtures = fileURLToPath(
  new URL("../../test/data/aibom-embedded", import.meta.url),
);

// Scan a copy, so the location of the checkout has no part in the result.
const scan = (collect, directory) => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-ai-embedded-"));
  try {
    cpSync(join(fixtures, directory), root, { recursive: true });
    return collect(root, {});
  } finally {
    rmSync(root, { force: true, recursive: true });
  }
};

// A location has the path separator of the platform.
const locationsOf = (subject) =>
  (subject.evidence?.occurrences || []).map((entry) =>
    entry.location.replaceAll("\\", "/"),
  );

const modelsOf = (inventory) =>
  inventory.components
    .filter((component) => component.type === "machine-learning-model")
    .flatMap((component) =>
      locationsOf(component).map((location) => `${component.name} ${location}`),
    )
    .sort();

const serviceGroups = (inventory) =>
  inventory.services.map((service) => service.group).sort();

describe("AI inventory of code inside other files", () => {
  it("reads the code cells of notebooks at their lines", () => {
    const inventory = scan(collectNotebookAiInventory, "notebooks");
    assert.deepStrictEqual(modelsOf(inventory), [
      "claude-haiku-4-5 chat.ipynb#L101",
      "claude-sonnet-4-5 one-line.ipynb#L1",
      "gpt-4.1-nano deno.ipynb#L13",
      "gpt-4o-mini chat.ipynb#L47",
      "llama-3.3-70b-versatile format3.ipynb#L16",
      "text-embedding-3-small chat.ipynb#L77",
    ]);
  });

  it("keeps the services, credentials and unsafe loads of notebook code", () => {
    const inventory = scan(collectNotebookAiInventory, "notebooks");
    // Mistral comes from a `!curl` line and Together from a `%%bash` cell.
    // Cohere is only printed and the Groq URL is only in a Markdown cell.
    assert.deepStrictEqual(serviceGroups(inventory), [
      "anthropic",
      "groq",
      "mistral",
      "openai",
      "together",
    ]);
    const openai = inventory.services.find((entry) => entry.group === "openai");
    assert.strictEqual(openai.authenticated, true);
    const groq = inventory.services.find((entry) => entry.group === "groq");
    assert.ok(
      JSON.stringify(groq).includes("format3.ipynb#L15"),
      "the client is found at its line",
    );
    assert.ok(!JSON.stringify(groq).includes("chat.ipynb"));
    const notebook = inventory.components.find(
      (component) =>
        component.type === "file" && component.name.endsWith("chat.ipynb"),
    );
    assert.ok(
      notebook.properties.some(
        (property) =>
          property.name === "cdx:ai:unsafeDeserializationUse" &&
          property.value === "torch.load",
      ),
    );
    assert.deepStrictEqual(locationsOf(notebook), [
      "chat.ipynb",
      "chat.ipynb#L58",
    ]);
    const dependsOn = inventory.dependencies.find(
      (entry) => entry.ref === notebook["bom-ref"],
    ).dependsOn;
    for (const name of ["gpt-4o-mini", "claude-haiku-4-5"]) {
      const model = inventory.components.find((entry) => entry.name === name);
      assert.ok(
        dependsOn.includes(model["bom-ref"]),
        `${name} of any cell language belongs to the notebook`,
      );
    }
  });

  it("reads the scripts of Vue and Svelte components", () => {
    const inventory = scan(collectJsAiInventory, "components");
    assert.deepStrictEqual(modelsOf(inventory), [
      "claude-haiku-4-5 Chat.svelte#L8",
      "gpt-4.1-mini Chat.svelte#L14",
      "gpt-4o-mini Chat.vue#L11",
    ]);
    assert.deepStrictEqual(serviceGroups(inventory), [
      "anthropic",
      "mistral",
      "openai",
    ]);
    const openai = inventory.services.find((entry) => entry.group === "openai");
    assert.strictEqual(openai.authenticated, true);
  });

  it("tells declared models from types and prose in configuration", () => {
    const inventory = scan(collectPromptConfigAiInventory, ".");
    assert.deepStrictEqual(modelsOf(inventory), [
      "Llama-3.1-8B prompts/agents/reviewer.md#L11",
      "claude-haiku-4-5 prompts/schema.yaml#L11",
      "claude-sonnet-4-5 prompts/agents/reviewer.md#L3",
      "gpt-4o-mini prompts/schema.yaml#L10",
      "mistral-large-latest prompts/run.sh#L4",
    ]);
  });
});

describe("AI inventory of addresses in code", () => {
  it("tells inference servers from other servers and pages", () => {
    const inventory = scan(collectJsAiInventory, "addresses");
    assert.deepStrictEqual(
      inventory.services
        .flatMap((service) =>
          service.endpoints.map((endpoint) => `${service.group} ${endpoint}`),
        )
        .sort(),
      [
        "llamafile http://localhost:8080/",
        "lm-studio http://localhost:1234/v1",
        "mistral https://api.mistral.ai/v1/ocr",
        "ollama http://localhost:11434/",
        "vllm http://localhost:8000/v1/chat/completions",
      ],
    );
  });
});

describe("AI inventory of a file that cannot be scanned", () => {
  it("names the file and keeps the others", async () => {
    const manifest = await import("../parsers/huggingfaceManifest.js");
    const { collectHuggingFaceRepoAiInventory } = await esmock(
      "./aiCollector.js",
      {
        "../parsers/huggingfaceManifest.js": {
          ...manifest,
          parseHuggingFaceReadmeFrontmatter: (raw) => {
            const card = manifest.parseHuggingFaceReadmeFrontmatter(raw);
            if (card?.tags === 5) {
              throw new Error("unreadable card");
            }
            return card;
          },
        },
      },
    );
    const warnings = [];
    const originalWarn = console.warn;
    console.warn = (message) => warnings.push(String(message));
    let inventory;
    try {
      inventory = scan(collectHuggingFaceRepoAiInventory, "model-cards");
    } finally {
      console.warn = originalWarn;
    }
    assert.ok(
      inventory.components.some((component) => component.name === "good"),
    );
    assert.strictEqual(warnings.length, 1);
    assert.ok(warnings[0].includes(join("bad", "README.md")), warnings[0]);
  });

  it("keeps a model card whose tags are a number", () => {
    const inventory = scan(collectHuggingFaceRepoAiInventory, "model-cards");
    assert.ok(
      inventory.components.some((component) => component.name === "bad"),
    );
  });
});
