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

// Occurrence locations use the platform's path separator, as elsewhere in
// cdxgen, so compare them in POSIX form.
const posixLocation = (occurrence) =>
  String(occurrence.location).replaceAll("\\", "/");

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
        posixLocation(occurrence).startsWith("src/app.py#"),
      ),
    );
    assert.ok(app, "expected src/app.py to be flagged");
    const lines = (app.evidence.occurrences || [])
      .map(posixLocation)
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
      (component.evidence?.occurrences || []).map(posixLocation),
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
        .map((occurrence) => posixLocation(occurrence).split("#")[0])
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
      const inventory = collectPythonAiInventory(directory, {});
      assert.ok(inventory !== undefined);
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
    // The base URL's port is shared by two local runtimes (Ollama and QVAC
    // both bind 11434), so a port alone names no runtime and the generic
    // local-inference label applies.
    assert.deepStrictEqual(modelFacts(bomJson, "qwen2.5"), {
      attribution: ["call-site"],
      provider: ["local-inference"],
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

const servicesOf = (bomJson) => bomJson.services || [];
const serviceByGroup = (bomJson, group) =>
  servicesOf(bomJson).filter((service) => service.group === group);

/**
 * Trust facts of a service as the BOM states them.
 *
 * @param {Object} service Service
 * @returns {Object} Facts, with absent fields left undefined
 */
function trustFacts(service) {
  return {
    authenticated: service.authenticated,
    boundary: service["x-trust-boundary"],
    direction: propValues(service, "cdx:service:direction")[0],
    endpointSource: propValues(service, "cdx:ai:endpointSource")[0],
    zone: service.trustZone,
  };
}

describe("provider attribution without a call-level clue", () => {
  it("does not pick the first provider of a file with several", async () => {
    const bomJson = await generateFixtureBom("self-attrs");
    const facts = modelFacts(bomJson, "gpt-4o-mini");
    assert.ok(facts, "expected the model of the helper function");
    assert.notDeepStrictEqual(facts.attribution, ["file-import"]);
    assert.ok(
      !servicesOf(bomJson).some((service) =>
        propValues(service, "cdx:ai:modelId").includes("gpt-4o-mini"),
      ),
      "a model with no call-site clue is attached to no service",
    );
  });

  it("never makes a localhost URL the provider of a hosted model name", async () => {
    await withTempDir(async (directory) => {
      writeFileSync(
        join(directory, "a.py"),
        [
          "from openai import OpenAI",
          "from anthropic import Anthropic",
          'LOCAL = "http://localhost:11434/v1"',
          "def helper(client):",
          '    return client.chat.completions.create(model="gpt-4o")',
          "",
        ].join("\n"),
      );
      const bomJson = await generateBom(directory);
      assert.deepStrictEqual(
        modelFacts(bomJson, "gpt-4o")?.provider,
        ["openai"],
        "the name, not the URL, decides the identity",
      );
      assert.deepStrictEqual(modelFacts(bomJson, "gpt-4o")?.attribution, [
        "model-name",
      ]);
      assert.ok(
        !serviceByGroup(bomJson, "ollama").some((service) =>
          propValues(service, "cdx:ai:modelId").includes("gpt-4o"),
        ),
      );
    });
  });

  it("keeps the single-provider fallback and marks it inferred", async () => {
    const bomJson = await generateFixtureBom("single-provider");
    assert.deepStrictEqual(modelFacts(bomJson, "claude-3-5-haiku-latest"), {
      attribution: ["file-singleton"],
      provider: ["anthropic"],
    });
    assert.strictEqual(serviceByGroup(bomJson, "anthropic").length, 1);
  });
});

describe("services follow the clients that are constructed", () => {
  it("makes no OpenAI service for an SDK pointed at a local server", async () => {
    const bomJson = await generateFixtureBom("local-openai-sdk");
    assert.strictEqual(serviceByGroup(bomJson, "openai").length, 0);
    // The SDK points at port 11434, which two local runtimes share, so the
    // service is the generic local-inference one and never OpenAI's.
    const [local, ...rest] = serviceByGroup(bomJson, "local-inference");
    assert.ok(
      local && rest.length === 0,
      "expected the local inference service",
    );
    assert.deepStrictEqual(trustFacts(local), {
      authenticated: undefined,
      boundary: false,
      direction: undefined,
      endpointSource: "observed",
      zone: "local",
    });
    assert.deepStrictEqual(modelFacts(bomJson, "llama3.2")?.provider, [
      "local-inference",
    ]);
  });

  it("splits one file into a hosted OpenAI service and local servers", async () => {
    const bomJson = await generateFixtureBom("mixed-local-hosted");
    const [openai] = serviceByGroup(bomJson, "openai");
    assert.deepStrictEqual(trustFacts(openai), {
      authenticated: true,
      boundary: true,
      direction: "outbound",
      endpointSource: "provider-default",
      zone: "external",
    });
    assert.deepStrictEqual(propValues(openai, "cdx:ai:modelId"), ["gpt-4o"]);
    // The Ollama server in this fixture binds 11434, a port two local
    // runtimes share, so its service carries the generic local-inference
    // label; vLLM keeps its own.
    for (const group of ["local-inference", "vllm"]) {
      const [service] = serviceByGroup(bomJson, group);
      assert.ok(service, `expected the ${group} service`);
      assert.strictEqual(service["x-trust-boundary"], false);
      assert.strictEqual(
        service.authenticated,
        undefined,
        `${group} is called with a placeholder key`,
      );
      assert.strictEqual(trustFacts(service).direction, undefined);
    }
  });

  it("makes no OpenAI service for OpenRouter-only code", async () => {
    const bomJson = await generateFixtureBom("openrouter-only");
    assert.strictEqual(serviceByGroup(bomJson, "openai").length, 0);
    assert.deepStrictEqual(modelFacts(bomJson, "gpt-4o")?.provider, [
      "openrouter",
    ]);
    const [openrouter] = serviceByGroup(bomJson, "openrouter");
    assert.deepStrictEqual(trustFacts(openrouter), {
      authenticated: true,
      boundary: true,
      direction: "outbound",
      endpointSource: "observed",
      zone: "external",
    });
  });

  it("makes services from constructed clients only, not from imports", async () => {
    const bomJson = await generateFixtureBom("credentials-matrix");
    const groups = servicesOf(bomJson)
      .map((service) => service.group)
      .sort();
    assert.ok(!groups.includes("openai"), `phantom OpenAI in ${groups}`);
    assert.ok(groups.includes("azure-openai"));
    const [azure] = serviceByGroup(bomJson, "azure-openai");
    assert.deepStrictEqual(azure.endpoints, ["https://foo.openai.azure.com/"]);
    assert.strictEqual(trustFacts(azure).boundary, true);
  });
});

describe("unresolved endpoints", () => {
  for (const [name, model] of [
    ["unresolved-env", "llama3.2"],
    ["unresolved-private", "llama3.2"],
  ]) {
    it(`invents no api.openai.com endpoint for ${name}`, async () => {
      const bomJson = await generateFixtureBom(name);
      assert.strictEqual(serviceByGroup(bomJson, "openai").length, 0);
      const [service] = serviceByGroup(bomJson, "openai-compatible");
      assert.ok(service, "expected an unresolved OpenAI-compatible service");
      assert.deepStrictEqual(service.endpoints, []);
      // Both fixtures pass a real key, so that fact stands; the endpoint and
      // the boundary stay unknown.
      assert.deepStrictEqual(trustFacts(service), {
        authenticated: true,
        boundary: undefined,
        direction: undefined,
        endpointSource: "unresolved",
        zone: undefined,
      });
      assert.deepStrictEqual(propValues(service, "cdx:ai:modelId"), [model]);
      assert.deepStrictEqual(modelFacts(bomJson, model)?.provider, []);
    });
  }

  it("follows a base URL held in a constant to the local server", async () => {
    const bomJson = await generateFixtureBom("const-base-url");
    assert.strictEqual(serviceByGroup(bomJson, "openai").length, 0);
    const [vllm] = serviceByGroup(bomJson, "vllm");
    assert.ok(vllm, "expected the vLLM service");
    assert.deepStrictEqual(
      propValues(vllm, "cdx:ai:modelId"),
      ["Qwen2.5-7B-Instruct"],
      "the Hub-shaped model id belongs to the vLLM client",
    );
    assert.strictEqual(vllm.authenticated, undefined);
  });
});

describe("trust facts per client and endpoint", () => {
  it("treats ollama.com as hosted", async () => {
    const bomJson = await generateFixtureBom("ollama-cloud");
    const [service] = serviceByGroup(bomJson, "ollama");
    assert.deepStrictEqual(service.endpoints, ["https://ollama.com/"]);
    assert.deepStrictEqual(trustFacts(service), {
      authenticated: true,
      boundary: true,
      direction: "outbound",
      endpointSource: "observed",
      zone: "external",
    });
  });

  it("keeps a hosted Hugging Face client apart from a local pipeline", async () => {
    const bomJson = await generateFixtureBom("hf-mixed");
    const services = serviceByGroup(bomJson, "huggingface");
    assert.strictEqual(services.length, 2);
    const hosted = services.find(
      (service) => service["x-trust-boundary"] === true,
    );
    const local = services.find(
      (service) => service["x-trust-boundary"] === false,
    );
    assert.ok(hosted && local, "expected one hosted and one local service");
    assert.strictEqual(hosted.authenticated, true);
    assert.deepStrictEqual(trustFacts(hosted).direction, "outbound");
    assert.deepStrictEqual(propValues(hosted, "cdx:ai:modelId"), [
      "Llama-3.1-8B-Instruct",
    ]);
    assert.deepStrictEqual(propValues(local, "cdx:ai:modelId"), ["phi-2"]);
    assert.strictEqual(trustFacts(local).direction, undefined);
  });

  it("makes no OpenAI service for a local gpt2 pipeline", async () => {
    const bomJson = await generateFixtureBom("local-transformers");
    assert.strictEqual(serviceByGroup(bomJson, "openai").length, 0);
    const local = servicesOf(bomJson).filter((service) =>
      service.name.endsWith("runtime (local)"),
    );
    assert.ok(local.length > 0, "expected a local runtime service");
    for (const service of local) {
      assert.strictEqual(service["x-trust-boundary"], false, service.name);
      assert.strictEqual(trustFacts(service).direction, undefined);
    }
    const hosted = servicesOf(bomJson).filter(
      (service) => service["x-trust-boundary"] === true,
    );
    assert.deepStrictEqual(
      hosted.map((service) => service.name),
      ["Hugging Face Inference API"],
      "only the InferenceClient with a token is a hosted service",
    );
  });

  it("gives a hosted provider without a profile the facts of a profiled one", async () => {
    const bomJson = await generateFixtureBom("hosted-no-profile");
    for (const group of ["deepinfra", "together"]) {
      const [service] = serviceByGroup(bomJson, group);
      assert.ok(service, `expected the ${group} service`);
      assert.strictEqual(service["x-trust-boundary"], true, group);
      assert.strictEqual(service.trustZone, "external", group);
      assert.strictEqual(trustFacts(service).direction, "outbound", group);
    }
  });
});

describe("authenticated needs a credential passed to the client", () => {
  it("ignores environment reads that no client receives", async () => {
    const bomJson = await generateFixtureBom("env-read-only");
    const [anthropic] = serviceByGroup(bomJson, "anthropic");
    assert.strictEqual(anthropic.authenticated, undefined);
  });

  it("counts a literal or environment credential and never stores it", async () => {
    const bomJson = await generateFixtureBom("credentials-matrix");
    const authenticated = (group) =>
      serviceByGroup(bomJson, group)[0]?.authenticated;
    assert.strictEqual(authenticated("azure-openai"), true);
    assert.strictEqual(authenticated("anthropic"), undefined, "implicit key");
    assert.strictEqual(authenticated("groq"), undefined, "api_key=None");
    assert.strictEqual(authenticated("mistral"), undefined, "unknown value");
    assert.ok(!JSON.stringify(bomJson).includes("SECRETLITERAL"));
  });
});

describe("framework constructors and factories", () => {
  it("attributes LangChain chat models from their constructor", async () => {
    const bomJson = await generateFixtureBom("langchain");
    assert.deepStrictEqual(modelFacts(bomJson, "gpt-4o"), {
      attribution: ["call-site"],
      provider: ["openai"],
    });
    assert.deepStrictEqual(modelFacts(bomJson, "claude-3-5-sonnet-latest"), {
      attribution: ["call-site"],
      provider: ["anthropic"],
    });
    assert.deepStrictEqual(modelFacts(bomJson, "llama3.1"), {
      attribution: ["call-site"],
      provider: ["ollama"],
    });
    const [ollama] = serviceByGroup(bomJson, "ollama");
    assert.strictEqual(ollama["x-trust-boundary"], false);
    assert.ok(!servicesOf(bomJson).some((service) => service.group === "meta"));
  });

  it("names the model of a Vercel AI SDK provider factory", async () => {
    const bomJson = await generateFixtureBom("vercel-ai");
    const names = modelNames(bomJson);
    assert.ok(!names.includes("oai"), `junk model in ${names}`);
    assert.ok(!names.includes("anthropic"), `junk model in ${names}`);
    assert.deepStrictEqual(modelFacts(bomJson, "gpt-4o-mini"), {
      attribution: ["call-site"],
      provider: ["openai"],
    });
    assert.deepStrictEqual(
      modelFacts(bomJson, "claude-3-haiku-20240307")?.provider,
      ["anthropic"],
    );
    assert.deepStrictEqual(modelFacts(bomJson, "llama3.2")?.provider, [
      "local-inference",
    ]);
    assert.ok(
      !names.includes("gpt-3.5-turbo"),
      "a model in a comment is not a model",
    );
  });

  it("classifies Google generative AI clients and their credentials", async () => {
    const bomJson = await generateFixtureBom("google-genai");
    for (const model of ["gemini-1.5-pro", "gemini-2.0-flash"]) {
      assert.deepStrictEqual(modelFacts(bomJson, model), {
        attribution: ["call-site"],
        provider: ["google"],
      });
    }
    const [google] = serviceByGroup(bomJson, "google");
    assert.strictEqual(google.authenticated, true);
    assert.strictEqual(google["x-trust-boundary"], true);
  });
});

describe("one provider per model", () => {
  it("keeps cdx:ai:provider and cdx:ai:providerAttribution single-valued", async () => {
    for (const name of [
      "mixed-local-hosted",
      "const-base-url",
      "hosted-no-profile",
      "openrouter-only",
      "hf-mixed",
      "local-transformers",
    ]) {
      const bomJson = await generateFixtureBom(name);
      for (const model of modelsOf(bomJson)) {
        for (const property of [
          "cdx:ai:provider",
          "cdx:ai:providerAttribution",
        ]) {
          assert.ok(
            propValues(model, property).length <= 1,
            `${name}: ${model.name} has ${propValues(model, property)} for ${property}`,
          );
        }
      }
    }
  });

  it("leaves a model on a non-Hugging-Face client out of the Hugging Face service", async () => {
    const bomJson = await generateFixtureBom("const-base-url");
    assert.strictEqual(serviceByGroup(bomJson, "huggingface").length, 0);
    assert.deepStrictEqual(modelFacts(bomJson, "Qwen2.5-7B-Instruct"), {
      attribution: ["call-site"],
      provider: ["vllm"],
    });
  });
});
