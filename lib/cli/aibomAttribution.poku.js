import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import { collectPythonAiInventory } from "../inventory/aiCollector.js";
import { postProcess } from "../stages/postgen/postgen.js";
import { createBom } from "./index.js";

const fixtureRoot = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "test",
  "data",
  "aibom-attribution",
);

const bomCache = new Map();

/**
 * Generate an AI BOM of a directory the way the command line does.
 *
 * @param {string} directory Directory to scan
 * @returns {Promise<Object>} BOM
 */
async function generateBom(directory) {
  if (!bomCache.has(directory)) {
    const options = {
      failOnError: true,
      installDeps: false,
      multiProject: false,
      projectType: ["ai"],
      specVersion: 1.7,
    };
    const bomNSData = await createBom(directory, options);
    const processed = await postProcess(bomNSData, options, directory);
    bomCache.set(directory, processed?.bomJson || {});
  }
  return bomCache.get(directory);
}

const generateFixtureBom = (name) => generateBom(join(fixtureRoot, name));

function propValues(entry, name) {
  return [
    ...new Set(
      (entry.properties || [])
        .filter((property) => property.name === name)
        .map((property) => property.value),
    ),
  ];
}

const modelsOf = (bomJson) =>
  (bomJson.components || []).filter(
    (component) => component.type === "machine-learning-model",
  );

const modelNames = (bomJson) =>
  modelsOf(bomJson)
    .map((component) => component.name)
    .sort();

const withTempDir = async (callback) => {
  const directory = mkdtempSync(join(tmpdir(), "cdxgen-aibom-attr-"));
  try {
    return await callback(directory);
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
};

const flaggedSourceFiles = (bomJson) =>
  (bomJson.components || []).filter(
    (component) =>
      component.type === "file" &&
      propValues(component, "cdx:ai:unsafeDeserialization").includes("true"),
  );

describe("masked source scans", () => {
  it("reads unsafe loads from code only, with string-aware arguments", async () => {
    const bomJson = await generateFixtureBom("unsafe-loads");
    const flagged = flaggedSourceFiles(bomJson);
    const app = flagged.find((component) =>
      (component.evidence?.occurrences || []).some((occurrence) =>
        occurrence.location.startsWith("src/app.py#"),
      ),
    );
    assert.ok(app, "expected src/app.py to be flagged");
    const lines = (app.evidence.occurrences || [])
      .map((occurrence) => occurrence.location)
      .filter((location) => location.startsWith("src/app.py#"))
      .map((location) => Number(location.split("#L")[1]))
      .sort((a, b) => a - b);
    // 15: torch.load without weights_only (the mention in the trailing
    // comment does not count); 16: weights_only=True only in a comment;
    // 20: pickle.loads; 22: np.load(allow_pickle=True); 24: joblib.load;
    // 26: weights_only=False. Lines 4, 6 and 8 are a comment, a docstring
    // and a string; 25 holds a ")" inside a string before weights_only=True.
    assert.deepStrictEqual(lines, [15, 16, 20, 22, 24, 26]);
  });

  it("matches a module root only when the file imports that module", async () => {
    const bomJson = await generateFixtureBom("unsafe-loads");
    const locations = flaggedSourceFiles(bomJson).flatMap((component) =>
      (component.evidence?.occurrences || []).map(
        (occurrence) => occurrence.location,
      ),
    );
    assert.ok(
      !locations.some((location) => location.startsWith("src/noimport.py")),
      "pickle, np and torch objects that were never imported are not loaders",
    );
  });

  it("does not read models from comments, docstrings or strings", async () => {
    const bomJson = await generateFixtureBom("comments");
    assert.deepStrictEqual(modelNames(bomJson), [
      "claude-3-5-sonnet-latest",
      "gpt-4o",
    ]);
  });

  it("skips vendored trees, virtual environments under any name and build output", async () => {
    await withTempDir((directory) => {
      const loader = 'import pickle\npickle.load(open("x", "rb"))\n';
      const write = (relativePath, text = loader) => {
        const target = join(directory, relativePath);
        mkdirSync(dirname(target), { recursive: true });
        writeFileSync(target, text);
      };
      write("src/app.py");
      write("env/pyvenv.cfg", "home = /usr/bin\n");
      write("env/lib/loader.py");
      write("tools/py311/pyvenv.cfg", "home = /usr/bin\n");
      write("tools/py311/lib/loader.py");
      write("lib/python3.12/site-packages/y/loader.py");
      write("site-packages/z/loader.py");
      write("third_party/t/loader.py");
      write("build/lib/loader.py");
      write("vendor/v/loader.py");
      write("node_modules/n/loader.py");
      const inventory = collectPythonAiInventory(directory, {});
      const locations = inventory.components
        .flatMap((component) => component.evidence?.occurrences || [])
        .map((occurrence) => occurrence.location.split("#")[0])
        .sort();
      assert.deepStrictEqual([...new Set(locations)], ["src/app.py"]);
    });
  });

  it("scans a project that itself lives under a build directory", async () => {
    await withTempDir((directory) => {
      const project = join(directory, "build", "site-packages", "app");
      mkdirSync(project, { recursive: true });
      writeFileSync(
        join(project, "app.py"),
        'import pickle\npickle.load(open("x", "rb"))\n',
      );
      const inventory = collectPythonAiInventory(project, {});
      assert.ok(
        inventory.components.some(
          (component) =>
            propValues(component, "cdx:ai:unsafeDeserialization").length > 0,
        ),
        "the scan root is never judged by the directories above it",
      );
    });
  });

  it("scans a 200 KB identifier-like line without quadratic backtracking", async () => {
    await withTempDir((directory) => {
      writeFileSync(
        join(directory, "a.py"),
        `from openai import OpenAI\n${"a".repeat(200_000)}\n${"a.".repeat(50_000)}\n`,
      );
      const started = Date.now();
      collectPythonAiInventory(directory, {});
      const elapsed = Date.now() - started;
      assert.ok(elapsed < 20_000, `a 200 KB identifier run took ${elapsed} ms`);
    });
  });
});

/**
 * Provider and attribution recorded on the model of a given name.
 *
 * @param {Object} bomJson BOM
 * @param {string} name Model name as the code wrote it
 * @returns {{provider: string[], attribution: string[]}|undefined} Facts
 */
function modelFacts(bomJson, name) {
  const component = modelsOf(bomJson).find((entry) => entry.name === name);
  return component
    ? {
        attribution: propValues(component, "cdx:ai:providerAttribution"),
        provider: propValues(component, "cdx:ai:provider"),
      }
    : undefined;
}

describe("client bindings", () => {
  it("attributes calls on clients imported under an alias", async () => {
    const bomJson = await generateFixtureBom("alias-import");
    assert.deepStrictEqual(modelFacts(bomJson, "claude-3-5-sonnet-latest"), {
      attribution: ["call-site"],
      provider: ["anthropic"],
    });
    assert.deepStrictEqual(modelFacts(bomJson, "gpt-4o"), {
      attribution: ["call-site"],
      provider: ["openai"],
    });
    assert.deepStrictEqual(modelFacts(bomJson, "claude-3-haiku-20240307"), {
      attribution: ["call-site"],
      provider: ["anthropic"],
    });
    assert.deepStrictEqual(modelFacts(bomJson, "phi-2")?.provider, [
      "huggingface",
    ]);
  });

  it("attributes calls on CommonJS require bindings", async () => {
    const bomJson = await generateFixtureBom("cjs-require");
    assert.deepStrictEqual(modelFacts(bomJson, "gpt-4o"), {
      attribution: ["call-site"],
      provider: ["openrouter"],
    });
    assert.deepStrictEqual(modelFacts(bomJson, "qwen2.5"), {
      attribution: ["call-site"],
      provider: ["ollama"],
    });
  });

  it("resolves clients kept on self or this", async () => {
    const bomJson = await generateFixtureBom("self-attrs");
    assert.deepStrictEqual(modelFacts(bomJson, "claude-3-5-sonnet-latest"), {
      attribution: ["call-site"],
      provider: ["anthropic"],
    });
    assert.deepStrictEqual(modelFacts(bomJson, "gpt-4o"), {
      attribution: ["call-site"],
      provider: ["openai"],
    });
  });
});
