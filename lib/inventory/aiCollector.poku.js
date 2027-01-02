import { createHash } from "node:crypto";
import {
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import { basename, dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { assert, describe, it } from "poku";

import {
  pbMetadataProp,
  validOnnxFields,
  writeOnnxFile,
  writeRawSafetensors,
  writeSafetensorsFile,
} from "../../test/helpers/modelFixtures.js";
import {
  collectHuggingFaceRepoAiInventory,
  collectJsAiInventory,
  collectNotebookAiInventory,
  collectPromptConfigAiInventory,
  collectPythonAiInventory,
} from "./aiCollector.js";

const createTempDir = () =>
  mkdtempSync(join(os.tmpdir(), "cdxgen-ai-collector-"));

const getProp = (subject, name) =>
  subject?.properties?.find((property) => property.name === name)?.value;

const GGUF_METADATA_TYPES = {
  ARRAY: 9,
  STRING: 8,
  UINT32: 4,
  UINT64: 10,
};

const writeMetadataValue = (chunks, entry, writers) => {
  if (entry.type === GGUF_METADATA_TYPES.ARRAY) {
    writers.pushU32(entry.itemType);
    writers.pushU64(entry.value.length);
    for (const item of entry.value) {
      writeMetadataValue(
        chunks,
        {
          type: entry.itemType,
          value: item,
        },
        writers,
      );
    }
    return;
  }
  switch (entry.type) {
    case GGUF_METADATA_TYPES.STRING:
      writers.pushString(entry.value);
      return;
    case GGUF_METADATA_TYPES.UINT32:
      writers.pushU32(entry.value);
      return;
    case GGUF_METADATA_TYPES.UINT64:
      writers.pushU64(entry.value);
      return;
    default:
      throw new Error(`Unsupported GGUF test metadata type ${entry.type}`);
  }
};

const writeGgufFixture = (filePath, metadataEntries = []) => {
  const chunks = [];
  const pushU32 = (value) => {
    const buffer = Buffer.alloc(4);
    buffer.writeUInt32LE(value);
    chunks.push(buffer);
  };
  const pushU64 = (value) => {
    const buffer = Buffer.alloc(8);
    buffer.writeBigUInt64LE(BigInt(value));
    chunks.push(buffer);
  };
  const pushString = (value) => {
    const buffer = Buffer.from(value, "utf-8");
    pushU64(buffer.length);
    chunks.push(buffer);
  };
  const pushKeyValue = (key, type, writer) => {
    pushString(key);
    pushU32(type);
    writer();
  };
  const writers = {
    pushString,
    pushU32,
    pushU64,
  };

  chunks.push(Buffer.from("GGUF"));
  pushU32(3);
  pushU64(0);
  pushU64(metadataEntries.length);
  for (const entry of metadataEntries) {
    pushKeyValue(entry.key, entry.type, () =>
      writeMetadataValue(chunks, entry, writers),
    );
  }
  writeFileSync(filePath, Buffer.concat(chunks));
};

describe("aiCollector", () => {
  const findModel = (inventory, modelId) =>
    inventory.components.find(
      (component) =>
        component.type === "machine-learning-model" &&
        (component.name === modelId ||
          `${component.group}/${component.name}` === modelId),
    );

  const META = { name: "Meta" };
  const OPENAI = { name: "OpenAI" };
  const ANTHROPIC = { name: "Anthropic" };
  const GOOGLE = { name: "Google" };
  const MISTRAL = { name: "Mistral AI" };

  it("reads import lines in time proportional to their size", () => {
    // Each shape makes an import pattern that is tried at every position of a
    // line, or at every blank of a run, do work that grows with the square of
    // the line length.
    const shapes = {
      "spaces-after-import": `import os${" ".repeat(160000)}x\n`,
      "import-then-spaces": `import${" ".repeat(160000)}\n`,
      "repeated-imports": `${"import a ".repeat(40000)}\n`,
      "blank-lines": `${"\n".repeat(160000)}from openai import OpenAI\n`,
    };
    for (const source of Object.values(shapes)) {
      const tmpDir = createTempDir();
      try {
        writeFileSync(join(tmpDir, "app.py"), source);
        writeFileSync(join(tmpDir, "app.js"), source);
        collectPythonAiInventory(tmpDir, {});
        collectJsAiInventory(tmpDir, {});
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    }
  });

  it("finds imports at the start of a line only", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(
        join(tmpDir, "app.js"),
        [
          "  import   OpenAI   from 'openai';",
          "const client = new OpenAI();",
          "const note = \"import Anthropic from '@anthropic-ai/sdk'\";",
        ].join("\n"),
      );
      const inventory = collectJsAiInventory(tmpDir, {});
      const text = JSON.stringify(inventory);
      assert.ok(text.includes("openai"));
      assert.ok(!text.toLowerCase().includes("anthropic"));
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("records the model creator as manufacturer and never the hosting provider", () => {
    const cases = [
      ['import OpenAI from "openai";', "gpt-4o-mini", OPENAI],
      [
        'import Anthropic from "@anthropic-ai/sdk";',
        "claude-3-5-sonnet-20241022",
        ANTHROPIC,
      ],
      // A hosted catalogue keeps the creator the model id names; a local
      // runtime tag names nobody.
      ['import Groq from "groq-sdk";', "llama-3.1-70b-versatile", META],
      ['import Groq from "groq-sdk";', "mixtral-8x7b-32768", MISTRAL],
      ['import { Ollama } from "ollama";', "llama3.2", undefined],
    ];
    for (const [importLine, modelName, expectedManufacturer] of cases) {
      const tmpDir = createTempDir();
      try {
        writeFileSync(
          join(tmpDir, "index.js"),
          `${importLine}\nconst model = "${modelName}";\n`,
        );
        const model = findModel(collectJsAiInventory(tmpDir, {}), modelName);
        assert.ok(model, `expected a ${modelName} model component`);
        assert.deepStrictEqual(
          model.manufacturer,
          expectedManufacturer,
          modelName,
        );
        // Neither the SDK nor the host supplied a Hub artifact.
        assert.strictEqual(model.supplier, undefined, modelName);
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    }
  });

  it("credits a model creator only when the code agrees with the model name", () => {
    const cases = [
      [
        "mixed-imports",
        [
          "import openai",
          "import anthropic",
          "a = anthropic.Anthropic()",
          'a.messages.create(model="claude-3-5-sonnet-latest", messages=[])',
          "o = openai.OpenAI()",
          'o.chat.completions.create(model="gpt-4o", messages=[])',
        ],
        { "claude-3-5-sonnet-latest": ANTHROPIC, "gpt-4o": OPENAI },
      ],
      [
        "openai-compatible-env-base-url",
        [
          "import os",
          "from openai import OpenAI",
          'client = OpenAI(base_url=os.environ["LLM_BASE_URL"])',
          'client.chat.completions.create(model="meta-llama-3.1-8b-instruct", messages=[])',
          'client.chat.completions.create(model="deepseek-chat", messages=[])',
          'client.chat.completions.create(model="claude-3-5-sonnet-latest", messages=[])',
          'client.chat.completions.create(model="qwen2.5-72b-instruct", messages=[])',
          'client.chat.completions.create(model="openhermes-2.5-mistral-7b", messages=[])',
        ],
        {
          "meta-llama-3.1-8b-instruct": undefined,
          "deepseek-chat": undefined,
          "claude-3-5-sonnet-latest": undefined,
          "qwen2.5-72b-instruct": undefined,
          "openhermes-2.5-mistral-7b": undefined,
        },
      ],
      [
        "literal-ollama-base-url",
        [
          "from openai import OpenAI",
          'client = OpenAI(base_url="http://localhost:11434/v1", api_key="x")',
          'client.chat.completions.create(model="llama3.1:8b", messages=[])',
        ],
        { "llama3.1:8b": undefined },
      ],
      [
        "literal-vllm-base-url",
        [
          "from openai import OpenAI",
          'client = OpenAI(base_url="http://localhost:8000/v1")',
          'client.chat.completions.create(model="llama-3.1-8b-instruct")',
        ],
        { "llama-3.1-8b-instruct": undefined },
      ],
      [
        "literal-lm-studio-base-url",
        [
          "from openai import OpenAI",
          'client = OpenAI(base_url="http://localhost:1234/v1")',
          'client.chat.completions.create(model="mistral-7b-instruct-v0.3")',
        ],
        { "mistral-7b-instruct-v0.3": undefined },
      ],
      [
        "literal-together-base-url",
        [
          "from openai import OpenAI",
          'client = OpenAI(base_url="https://api.together.xyz/v1")',
          'client.chat.completions.create(model="mistral-large", messages=[])',
        ],
        { "mistral-large": MISTRAL },
      ],
      [
        "no-recognised-import",
        [
          'cfg = dict(model="openhermes-2.5-mistral-7b")',
          'cfg2 = dict(model="tinyllama-1.1b-chat")',
          'cfg3 = dict(model="claude-3-5-sonnet-latest")',
        ],
        {
          "openhermes-2.5-mistral-7b": undefined,
          "tinyllama-1.1b-chat": undefined,
          "claude-3-5-sonnet-latest": ANTHROPIC,
        },
      ],
      [
        "litellm-and-langchain-community",
        [
          "import litellm",
          "from langchain_community.llms import VLLM",
          'litellm.completion(model="dolphin-2.6-mistral-7b")',
        ],
        { "dolphin-2.6-mistral-7b": undefined },
      ],
      [
        "gpt-named-open-weight-families",
        [
          "from transformers import AutoModelForCausalLM",
          'a = AutoModelForCausalLM.from_pretrained("gpt-neox-20b")',
          'b = AutoModelForCausalLM.from_pretrained("gpt-j-6b")',
          'c = AutoModelForCausalLM.from_pretrained("gpt4all-j")',
          'd = AutoModelForCausalLM.from_pretrained("gpt2")',
          'e = dict(model="gpt-4o-mini")',
        ],
        {
          "gpt-neox-20b": undefined,
          "gpt-j-6b": undefined,
          "gpt4all-j": undefined,
          gpt2: OPENAI,
          "gpt-4o-mini": OPENAI,
        },
      ],
      [
        // A name no creator owns is credited only to an API that serves
        // nothing but its own models. An OpenAI embedding model called next
        // to the anthropic SDK is not Anthropic's.
        "single-catalogue-fallback",
        [
          "import anthropic",
          "import cohere",
          'a = dict(model="text-embedding-3-small")',
          'b = dict(model="internal-ranker-v2")',
        ],
        {
          "text-embedding-3-small": undefined,
          "internal-ranker-v2": { name: "Anthropic" },
        },
      ],
      [
        "dashscope-hosts-other-creators",
        [
          "import dashscope",
          'a = dict(model="baichuan2-7b-chat-v1")',
          'b = dict(model="qwen-max")',
        ],
        {
          "baichuan2-7b-chat-v1": undefined,
          "qwen-max": { name: "Alibaba Cloud" },
        },
      ],
      [
        "unambiguous-name-prefixes",
        [
          'a = dict(model="o4-mini")',
          'b = dict(model="gemma-2-9b-it")',
          'c = dict(model="codestral-latest")',
          'd = dict(model="command-r-plus")',
          'e = dict(model="grok-2")',
          'f = dict(model="qwen2.5-72b-instruct")',
          'g = dict(model="glm-4")',
        ],
        {
          "o4-mini": OPENAI,
          "gemma-2-9b-it": GOOGLE,
          "codestral-latest": MISTRAL,
          "command-r-plus": { name: "Cohere" },
          "grok-2": { name: "xAI" },
          "qwen2.5-72b-instruct": { name: "Alibaba Cloud" },
          "glm-4": { name: "Zhipu AI" },
        },
      ],
    ];
    for (const [label, lines, expectedManufacturers] of cases) {
      const tmpDir = createTempDir();
      try {
        writeFileSync(join(tmpDir, "app.py"), `${lines.join("\n")}\n`);
        const inventory = collectPythonAiInventory(tmpDir, {});
        for (const [modelName, expectedManufacturer] of Object.entries(
          expectedManufacturers,
        )) {
          const model = findModel(inventory, modelName);
          assert.ok(model, `${label}: expected a ${modelName} model component`);
          assert.deepStrictEqual(
            model.manufacturer,
            expectedManufacturer,
            `${label}: ${modelName}`,
          );
          assert.strictEqual(
            model.supplier,
            undefined,
            `${label}: ${modelName}`,
          );
        }
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    }
  });

  it("does not treat Google API hosts other than Gemini as a creator", () => {
    const cases = [
      [
        'URL = "https://storage.googleapis.com/my-bucket/weights.bin"',
        "my-classifier",
        undefined,
        undefined,
      ],
      [
        'URL = "https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/l/endpoints/e:predict"',
        "my-classifier",
        "vertex-ai",
        undefined,
      ],
      [
        'URL = "https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/l/endpoints/e:predict"',
        "gemini-1.5-pro",
        "vertex-ai",
        GOOGLE,
      ],
    ];
    for (const [urlLine, modelName, expectedProvider, expected] of cases) {
      const tmpDir = createTempDir();
      try {
        writeFileSync(
          join(tmpDir, "app.py"),
          `${urlLine}\ncfg = dict(model="${modelName}")\n`,
        );
        const model = findModel(
          collectPythonAiInventory(tmpDir, {}),
          modelName,
        );
        assert.ok(model, `expected a ${modelName} model component`);
        assert.strictEqual(getProp(model, "cdx:ai:provider"), expectedProvider);
        assert.deepStrictEqual(model.manufacturer, expected, urlLine);
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    }
  });

  it("does not read litellm routes or Google resource names as Hub repositories", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(
        join(tmpDir, "app.py"),
        [
          "import litellm",
          'litellm.completion(model="groq/llama3-8b-8192")',
          'litellm.completion(model="ollama/llama3")',
          'litellm.completion(model="bedrock/anthropic.claude-v2")',
          'litellm.completion(model="azure/my-deployment")',
          'litellm.completion(model="gemini/gemini-1.5-pro")',
          'a = dict(model="models/gemini-1.5-flash")',
          'b = dict(model_name="tunedModels/my-tuned")',
          'c = dict(model="projects/p/locations/us-central1/publishers/google/models/gemini-1.5-pro")',
          "",
        ].join("\n"),
      );
      const inventory = collectPythonAiInventory(tmpDir, {});
      const expected = {
        "groq/llama3-8b-8192": [META, "groq"],
        "ollama/llama3": [undefined, "ollama"],
        "bedrock/anthropic.claude-v2": [undefined, "aws-bedrock"],
        "azure/my-deployment": [undefined, "azure-openai"],
        "gemini/gemini-1.5-pro": [GOOGLE, "gemini"],
        "models/gemini-1.5-flash": [GOOGLE, "google"],
        "tunedModels/my-tuned": [undefined, undefined],
        "projects/p/locations/us-central1/publishers/google/models/gemini-1.5-pro":
          [GOOGLE, "google"],
      };
      for (const [modelId, [manufacturer, provider]] of Object.entries(
        expected,
      )) {
        const model = inventory.components.find(
          (component) =>
            component.type === "machine-learning-model" &&
            component.name === modelId,
        );
        assert.ok(model, `expected a ${modelId} model component`);
        assert.deepStrictEqual(model.manufacturer, manufacturer, modelId);
        assert.strictEqual(
          getProp(model, "cdx:ai:provider"),
          provider,
          modelId,
        );
        assert.strictEqual(model.supplier, undefined, modelId);
        assert.strictEqual(model.purl, undefined, modelId);
      }
      assert.ok(
        !inventory.components.some((component) =>
          component.purl?.startsWith("pkg:huggingface/"),
        ),
        "no route or resource name becomes a Hugging Face purl",
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("credits a Hub namespace as manufacturer only when it is the creator's own organisation", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(
        join(tmpDir, "app.py"),
        [
          "from transformers import AutoModelForCausalLM",
          'a = AutoModelForCausalLM.from_pretrained("meta-llama/Llama-3.1-8B")',
          'b = AutoModelForCausalLM.from_pretrained("mistralai/Mistral-7B-v0.1")',
          'c = AutoModelForCausalLM.from_pretrained("Qwen/Qwen2.5-7B-Instruct")',
          'd = AutoModelForCausalLM.from_pretrained("TheBloke/Llama-2-7B-Chat-GGUF")',
          'e = AutoModelForCausalLM.from_pretrained("unsloth/Meta-Llama-3.1-8B-bnb-4bit")',
          'f = AutoModelForCausalLM.from_pretrained("mlx-community/Mistral-7B-Instruct-v0.3-4bit")',
          "",
        ].join("\n"),
      );
      const inventory = collectPythonAiInventory(tmpDir, {});
      const expected = {
        "meta-llama/Llama-3.1-8B": META,
        "mistralai/Mistral-7B-v0.1": MISTRAL,
        "Qwen/Qwen2.5-7B-Instruct": { name: "Alibaba Cloud" },
        // Re-packagers supply the artifact but did not create the model.
        "TheBloke/Llama-2-7B-Chat-GGUF": undefined,
        "unsloth/Meta-Llama-3.1-8B-bnb-4bit": undefined,
        "mlx-community/Mistral-7B-Instruct-v0.3-4bit": undefined,
      };
      for (const [repoId, manufacturer] of Object.entries(expected)) {
        const model = findModel(inventory, repoId);
        assert.ok(model, `expected a ${repoId} model component`);
        assert.deepStrictEqual(model.manufacturer, manufacturer, repoId);
        assert.strictEqual(model.supplier?.name, repoId.split("/")[0], repoId);
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("fills a missing manufacturer from a later file that names the creator", () => {
    for (const [openaiOnlyFile, bothSdksFile] of [
      ["a.py", "b.py"],
      ["b.py", "a.py"],
    ]) {
      const tmpDir = createTempDir();
      try {
        writeFileSync(
          join(tmpDir, openaiOnlyFile),
          'import openai\nimport cohere\nx = dict(model="claude-3-5-sonnet-latest")\n',
        );
        writeFileSync(
          join(tmpDir, bothSdksFile),
          'import openai\nimport anthropic\nx = dict(model="claude-3-5-sonnet-latest")\n',
        );
        const model = findModel(
          collectPythonAiInventory(tmpDir, {}),
          "claude-3-5-sonnet-latest",
        );
        assert.ok(model, "expected the claude model component");
        assert.deepStrictEqual(
          model.manufacturer,
          ANTHROPIC,
          `openai-only file ${openaiOnlyFile}`,
        );
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    }
  });

  it("records the creator a GGUF file declares as the model manufacturer", () => {
    const inventory = collectJsAiInventory("./test/data/gguf-ai-repotest", {});
    const model = inventory.components.find(
      (component) =>
        component.type === "machine-learning-model" &&
        component.name === "Mixtral-8x7B-Instruct",
    );
    assert.ok(model, "expected the GGUF fixture model component");
    // general.organization is mistralai, written with the full name.
    assert.deepStrictEqual(model.manufacturer, MISTRAL);
    assert.strictEqual(model.supplier, undefined);
  });

  it("trims a declared GGUF creator, keeps an unknown one and drops an oversized one", () => {
    const cases = [
      ["  mistralai  ", MISTRAL],
      ["Meta Llama", META],
      ["Example Labs", { name: "Example Labs" }],
      ["x".repeat(129), undefined],
    ];
    for (const [organization, expectedManufacturer] of cases) {
      const tmpDir = createTempDir();
      try {
        writeGgufFixture(join(tmpDir, "tiny-model-Q4_0.gguf"), [
          {
            key: "general.name",
            type: GGUF_METADATA_TYPES.STRING,
            value: "tiny-model",
          },
          {
            key: "general.organization",
            type: GGUF_METADATA_TYPES.STRING,
            value: organization,
          },
        ]);
        const inventory = collectJsAiInventory(tmpDir, {});
        const model = inventory.components.find(
          (component) =>
            component.type === "machine-learning-model" &&
            component.name === "tiny-model",
        );
        assert.ok(model, "expected the GGUF model component");
        assert.deepStrictEqual(model.manufacturer, expectedManufacturer);
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    }
  });

  it("leaves the Hub url off the supplier of a model routed through another provider", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(
        join(tmpDir, "index.js"),
        'import Together from "together-ai";\nconst model = "meta-llama/Llama-3-70b";\n',
      );
      const inventory = collectJsAiInventory(tmpDir, {});
      const model = inventory.components.find(
        (component) =>
          component.type === "machine-learning-model" &&
          component.group === "meta-llama" &&
          getProp(component, "cdx:ai:provider") === "together",
      );
      assert.ok(model, "expected the routed model component");
      assert.deepStrictEqual(model.supplier, { name: "meta-llama" });
      assert.deepStrictEqual(model.manufacturer, META);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("collects JavaScript AI services, model references, Modelfiles, and GGUF assets", () => {
    const tmpDir = createTempDir();
    try {
      mkdirSync(join(tmpDir, "src"), { recursive: true });
      writeFileSync(
        join(tmpDir, "src", "index.ts"),
        [
          'import OpenAI from "openai";',
          'import { InferenceClient } from "@huggingface/inference";',
          'import { pipeline } from "@huggingface/transformers";',
          'import "langchain";',
          "const openai = new OpenAI();",
          'await openai.chat.completions.create({ model: "gpt-4o-mini" });',
          'const repo_id = "openai/whisper-small";',
          'const client = new InferenceClient("sentence-transformers/all-MiniLM-L6-v2");',
          'await fetch("https://api.openai.com/v1/responses");',
          'await fetch("https://huggingface.co/datasets/argilla/databricks-dolly-15k");',
          'pipeline("text-generation", "openai/whisper-small");',
          'const mixtralArtifact = "https://huggingface.co/mistralai/Mixtral-8x7B-Instruct-v0.1/resolve/main/Mixtral-8x7B-Instruct-v0.1-Q5_K_M.gguf";',
        ].join("\n"),
      );
      writeFileSync(
        join(tmpDir, "Modelfile"),
        "FROM llama3.2\nPARAMETER temperature 0.1\nLICENSE Apache-2.0\n",
      );
      const ggufPath = join(
        tmpDir,
        "Mixtral-8x7B-Instruct-v0.1-Q5_K_M-00001-of-00002.gguf",
      );
      writeGgufFixture(ggufPath, [
        {
          key: "general.name",
          type: GGUF_METADATA_TYPES.STRING,
          value: "Mixtral-8x7B-Instruct",
        },
        {
          key: "general.license",
          type: GGUF_METADATA_TYPES.STRING,
          value: "Apache-2.0",
        },
        {
          key: "general.architecture",
          type: GGUF_METADATA_TYPES.STRING,
          value: "llama",
        },
        {
          key: "general.basename",
          type: GGUF_METADATA_TYPES.STRING,
          value: "Mixtral",
        },
        {
          key: "general.size_label",
          type: GGUF_METADATA_TYPES.STRING,
          value: "8x7B",
        },
        {
          key: "general.finetune",
          type: GGUF_METADATA_TYPES.STRING,
          value: "Instruct",
        },
        {
          key: "general.version",
          type: GGUF_METADATA_TYPES.STRING,
          value: "v0.1",
        },
        {
          key: "general.organization",
          type: GGUF_METADATA_TYPES.STRING,
          value: "mistralai",
        },
        {
          key: "general.repo_url",
          type: GGUF_METADATA_TYPES.STRING,
          value: "https://huggingface.co/mistralai/Mixtral-8x7B-Instruct-v0.1",
        },
        {
          key: "general.base_model.count",
          type: GGUF_METADATA_TYPES.UINT32,
          value: 1,
        },
        {
          key: "general.base_model.0.repo_url",
          type: GGUF_METADATA_TYPES.STRING,
          value: "https://huggingface.co/mistralai/Mistral-7B-Instruct-v0.2",
        },
        {
          key: "general.base_model.0.name",
          type: GGUF_METADATA_TYPES.STRING,
          value: "Mistral-7B-Instruct-v0.2",
        },
        {
          key: "general.base_model.0.organization",
          type: GGUF_METADATA_TYPES.STRING,
          value: "mistralai",
        },
        {
          key: "general.base_model.0.version",
          type: GGUF_METADATA_TYPES.STRING,
          value: "v0.2",
        },
        {
          key: "general.quantization_version",
          type: GGUF_METADATA_TYPES.UINT32,
          value: 2,
        },
        {
          key: "general.alignment",
          type: GGUF_METADATA_TYPES.UINT32,
          value: 64,
        },
        {
          key: "general.tags",
          type: GGUF_METADATA_TYPES.ARRAY,
          itemType: GGUF_METADATA_TYPES.STRING,
          value: ["mixture-of-experts", "gguf", "text-generation"],
        },
        {
          key: "general.languages",
          type: GGUF_METADATA_TYPES.ARRAY,
          itemType: GGUF_METADATA_TYPES.STRING,
          value: ["en", "fr"],
        },
        {
          key: "general.datasets",
          type: GGUF_METADATA_TYPES.ARRAY,
          itemType: GGUF_METADATA_TYPES.STRING,
          value: [
            "https://huggingface.co/datasets/mistralai/mixtral-pretrain",
            "internal-curated-corpus",
          ],
        },
        {
          key: "tokenizer.ggml.model",
          type: GGUF_METADATA_TYPES.STRING,
          value: "llama",
        },
        {
          key: "tokenizer.ggml.tokens",
          type: GGUF_METADATA_TYPES.ARRAY,
          itemType: GGUF_METADATA_TYPES.STRING,
          value: ["<s>", "</s>", "hello", "world"],
        },
        {
          key: "tokenizer.ggml.scores",
          type: GGUF_METADATA_TYPES.ARRAY,
          itemType: GGUF_METADATA_TYPES.UINT32,
          value: [1, 2, 3, 4],
        },
        {
          key: "tokenizer.ggml.token_type",
          type: GGUF_METADATA_TYPES.ARRAY,
          itemType: GGUF_METADATA_TYPES.UINT32,
          value: [3, 3, 1, 1],
        },
        {
          key: "tokenizer.ggml.merges",
          type: GGUF_METADATA_TYPES.ARRAY,
          itemType: GGUF_METADATA_TYPES.STRING,
          value: ["h e", "he llo"],
        },
        {
          key: "tokenizer.ggml.added_tokens",
          type: GGUF_METADATA_TYPES.ARRAY,
          itemType: GGUF_METADATA_TYPES.STRING,
          value: ["<tool_call>"],
        },
        {
          key: "tokenizer.ggml.bos_token_id",
          type: GGUF_METADATA_TYPES.UINT32,
          value: 1,
        },
        {
          key: "tokenizer.ggml.eos_token_id",
          type: GGUF_METADATA_TYPES.UINT32,
          value: 2,
        },
        {
          key: "tokenizer.ggml.padding_token_id",
          type: GGUF_METADATA_TYPES.UINT32,
          value: 0,
        },
        {
          key: "tokenizer.chat_template",
          type: GGUF_METADATA_TYPES.STRING,
          value:
            "{% for message in messages %}{{ message['content'] }}{% endfor %}",
        },
        {
          key: "tokenizer.huggingface.json",
          type: GGUF_METADATA_TYPES.STRING,
          value: '{"version":"1.0"}',
        },
        {
          key: "llama.context_length",
          type: GGUF_METADATA_TYPES.UINT64,
          value: 32768,
        },
        {
          key: "general.file_type",
          type: GGUF_METADATA_TYPES.UINT32,
          value: 17,
        },
      ]);

      const inventory = collectJsAiInventory(tmpDir, {});
      const openAiService = inventory.services.find(
        (service) => service.group === "openai",
      );
      const gptModel = inventory.components.find(
        (component) => component.name === "gpt-4o-mini",
      );
      const hfDataset = inventory.components.find(
        (component) =>
          component.group === "argilla" &&
          component.name === "databricks-dolly-15k",
      );
      const modelfileModel = inventory.components.find((component) =>
        component.properties?.some(
          (property) =>
            property.name === "cdx:ai:artifactFormat" &&
            property.value === "modelfile",
        ),
      );
      const ggufModel = inventory.components.find(
        (component) =>
          component.name === "Mixtral-8x7B-Instruct" &&
          component.properties?.some(
            (property) =>
              property.name === "cdx:ai:artifactFormat" &&
              property.value === "gguf",
          ),
      );
      const ggufFile = inventory.components.find(
        (component) =>
          component.type === "file" && component.name === basename(ggufPath),
      );
      const remoteGgufModel = inventory.components.find(
        (component) =>
          component.purl ===
          "pkg:huggingface/mistralai/Mixtral-8x7B-Instruct-v0.1",
      );

      assert.ok(openAiService, "expected OpenAI service");
      assert.ok(gptModel, "expected OpenAI model component");
      assert.ok(hfDataset, "expected Hugging Face dataset component");
      assert.ok(modelfileModel, "expected Modelfile-derived model component");
      assert.ok(ggufModel, "expected GGUF-derived model component");
      assert.ok(ggufFile, "expected GGUF file component");
      assert.ok(
        remoteGgufModel,
        "expected Hugging Face model component from standard GGUF artifact URL",
      );
      assert.ok(
        openAiService.properties.some(
          (property) =>
            property.name === "cdx:ai:modelId" &&
            property.value === "gpt-4o-mini",
        ),
      );
      assert.ok(Number(getProp(openAiService, "cdx:ai:modelCount")) >= 1);
      assert.strictEqual(
        getProp(openAiService, "cdx:ai:modelSelection"),
        "explicit",
      );
      assert.strictEqual(getProp(openAiService, "cdx:ai:deployment"), "remote");
      assert.strictEqual(
        getProp(openAiService, "cdx:ai:transportSecurity"),
        "https",
      );
      assert.ok(
        inventory.dependencies.some(
          (dependency) =>
            dependency.ref === openAiService["bom-ref"] &&
            dependency.dependsOn?.includes(gptModel["bom-ref"]),
        ),
      );
      assert.ok(
        hfDataset.externalReferences?.some((reference) =>
          reference.url.includes(
            "huggingface.co/datasets/argilla/databricks-dolly-15k",
          ),
        ),
      );
      assert.ok(
        ggufModel.properties.some(
          (property) =>
            property.name === "cdx:ai:contextWindow" &&
            property.value === "32768",
        ),
      );
      assert.strictEqual(getProp(ggufModel, "cdx:ai:quantization"), "Q5_K_M");
      assert.strictEqual(getProp(ggufModel, "cdx:gguf:sizeLabel"), "8x7B");
      assert.strictEqual(
        getProp(ggufModel, "cdx:gguf:tokenizerModel"),
        "llama",
      );
      assert.strictEqual(
        getProp(ggufModel, "cdx:gguf:tokenizerTokenCount"),
        "4",
      );
      assert.strictEqual(
        getProp(ggufModel, "cdx:gguf:tokenizerMergeCount"),
        "2",
      );
      assert.strictEqual(
        getProp(ggufModel, "cdx:gguf:tokenizerAddedTokenCount"),
        "1",
      );
      assert.strictEqual(
        getProp(ggufModel, "cdx:gguf:chatTemplateDetected"),
        "true",
      );
      assert.strictEqual(
        getProp(ggufModel, "cdx:gguf:huggingFaceTokenizer"),
        "true",
      );
      assert.strictEqual(getProp(ggufModel, "cdx:gguf:bosTokenId"), "1");
      assert.strictEqual(getProp(ggufModel, "cdx:gguf:paddingTokenId"), "0");
      assert.strictEqual(ggufModel.version, "v0.1");
      assert.strictEqual(
        ggufModel.modelCard.modelParameters.architectureFamily,
        "llama",
      );
      assert.strictEqual(
        ggufModel.modelCard.modelParameters.task,
        "text-generation",
      );
      assert.strictEqual(
        ggufModel.modelCard.modelParameters.datasets[0].contents.url,
        "https://huggingface.co/datasets/mistralai/mixtral-pretrain",
      );
      assert.strictEqual(
        ggufModel.modelCard.modelParameters.datasets[1].name,
        "internal-curated-corpus",
      );
      assert.strictEqual(
        ggufModel.modelCard.modelParameters.inputs[0].format,
        "text",
      );
      assert.strictEqual(
        ggufModel.modelCard.modelParameters.outputs[0].format,
        "text",
      );
      assert.strictEqual(
        ggufModel.pedigree.ancestors[0].purl,
        "pkg:huggingface/mistralai/Mistral-7B-Instruct-v0.2",
      );
      assert.ok(
        ggufModel.externalReferences.some(
          (reference) =>
            reference.type === "vcs" &&
            reference.url ===
              "https://huggingface.co/mistralai/Mixtral-8x7B-Instruct-v0.1",
        ),
      );
      assert.strictEqual(getProp(ggufFile, "cdx:gguf:shard"), "00001-of-00002");
      assert.strictEqual(getProp(ggufFile, "cdx:gguf:alignment"), "64");
      assert.strictEqual(
        getProp(ggufFile, "cdx:gguf:chatTemplateDetected"),
        "true",
      );
      assert.strictEqual(
        getProp(remoteGgufModel, "cdx:ai:quantization"),
        "Q5_K_M",
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("does not emit out-of-range GGUF alignment values", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(join(tmpDir, "index.js"), "console.log('ok');\n");
      const ggufPath = join(tmpDir, "test-model.Q5_K_M.gguf");
      writeGgufFixture(ggufPath, [
        {
          key: "general.name",
          type: GGUF_METADATA_TYPES.STRING,
          value: "test-model",
        },
        {
          key: "general.alignment",
          type: GGUF_METADATA_TYPES.UINT64,
          value: 1048577,
        },
      ]);

      const inventory = collectJsAiInventory(tmpDir, {});
      const ggufFile = inventory.components.find(
        (component) =>
          component.type === "file" && component.name === basename(ggufPath),
      );

      assert.ok(ggufFile);
      assert.strictEqual(getProp(ggufFile, "cdx:gguf:alignment"), undefined);
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("does not emit malformed string GGUF alignment values", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(join(tmpDir, "index.js"), "console.log('ok');\n");
      const ggufPath = join(tmpDir, "test-model.Q5_K_M.gguf");
      writeGgufFixture(ggufPath, [
        {
          key: "general.name",
          type: GGUF_METADATA_TYPES.STRING,
          value: "test-model",
        },
        {
          key: "general.alignment",
          type: GGUF_METADATA_TYPES.STRING,
          value: "64evil",
        },
      ]);

      const inventory = collectJsAiInventory(tmpDir, {});
      const ggufFile = inventory.components.find(
        (component) =>
          component.type === "file" && component.name === basename(ggufPath),
      );

      assert.ok(ggufFile);
      assert.strictEqual(getProp(ggufFile, "cdx:gguf:alignment"), undefined);
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("derives GGUF base models from the keys present, not the declared count", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(join(tmpDir, "index.js"), "console.log('ok');\n");
      writeGgufFixture(join(tmpDir, "test-model.Q5_K_M.gguf"), [
        {
          key: "general.name",
          type: GGUF_METADATA_TYPES.STRING,
          value: "test-model",
        },
        {
          key: "general.base_model.count",
          type: GGUF_METADATA_TYPES.UINT32,
          value: 4294967295,
        },
        {
          key: "general.base_model.3.name",
          type: GGUF_METADATA_TYPES.STRING,
          value: "base-model",
        },
      ]);

      const inventory = collectJsAiInventory(tmpDir, {});
      const ggufModel = inventory.components.find(
        (component) =>
          component.type === "machine-learning-model" &&
          component.name === "test-model",
      );

      assert.ok(ggufModel);
      assert.deepStrictEqual(
        ggufModel.pedigree.ancestors.map((ancestor) => ancestor.name),
        ["base-model"],
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("scans app.config.ts and skips tool configs of every module extension", () => {
    const tmpDir = createTempDir();
    try {
      // An Angular app registers its root providers in src/app/app.config.ts,
      // including configuration values such as an AI endpoint.
      mkdirSync(join(tmpDir, "src", "app"), { recursive: true });
      writeFileSync(
        join(tmpDir, "src", "app", "app.config.ts"),
        [
          "import { ApplicationConfig, InjectionToken } from '@angular/core';",
          "export const AI_API_URL = new InjectionToken<string>('AI_API_URL');",
          "export const appConfig: ApplicationConfig = {",
          "  providers: [{ provide: AI_API_URL, useValue: 'https://api.openai.com/v1' }],",
          "};",
        ].join("\n"),
      );
      // A test-runner config is tooling, whichever extension it has.
      writeFileSync(
        join(tmpDir, "vitest.config.mts"),
        [
          "import { defineConfig } from 'vitest/config';",
          "export default defineConfig({ test: { env: { ANTHROPIC_BASE_URL: 'https://api.anthropic.com' } } });",
        ].join("\n"),
      );

      const inventory = collectJsAiInventory(tmpDir, {});
      const serviceNames = inventory.services.map((service) => service.name);

      assert.deepStrictEqual(serviceNames, ["OpenAI API"]);
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("ignores string literals that only look like AI SDK imports", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(
        join(tmpDir, "index.js"),
        'const msg = "import { OpenAI } from \'openai\'";\nconst note = "from openai import OpenAI";\n',
      );

      const inventory = collectJsAiInventory(tmpDir, {});

      assert.strictEqual(inventory.components.length, 0);
      assert.strictEqual(inventory.services.length, 0);
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("collects GitHub-derived sample app fixtures with Hugging Face artifact details", () => {
    const localpilotInventory = collectPythonAiInventory(
      "./test/data/ai-huggingface/github-apps/localpilot",
      {},
    );
    const heavenBanBotInventory = collectPythonAiInventory(
      "./test/data/ai-huggingface/github-apps/heaven-ban-bot",
      {},
    );
    const lobeVidolInventory = collectJsAiInventory(
      "./test/data/ai-huggingface/github-apps/lobe-vidol",
      {},
    );

    const localpilotModel = localpilotInventory.components.find(
      (component) => component.group === "TheBloke",
    );
    const heavenBanBotModel = heavenBanBotInventory.components.find(
      (component) => component.group === "meta-llama",
    );

    assert.ok(localpilotModel, "expected model from localpilot fixture");
    assert.strictEqual(
      getProp(localpilotModel, "cdx:ai:artifactFormat"),
      "gguf",
    );
    assert.strictEqual(
      getProp(localpilotModel, "cdx:ai:quantization"),
      "Q5_K_S",
    );
    assert.ok(heavenBanBotModel, "expected model from heaven-ban-bot fixture");
    assert.strictEqual(heavenBanBotModel.name, "Llama-2-7b-chat-hf");
    assert.ok(
      !lobeVidolInventory.services.some(
        (service) => service.group === "huggingface",
      ),
      "an import of the SDK without a constructed client makes no service",
    );
  });

  it("collects local Hugging Face repository metadata into pedigree and model cards", () => {
    const inventory = collectHuggingFaceRepoAiInventory(
      "./test/data/ai-huggingface/repos",
      {},
    );
    const model = inventory.components.find(
      (component) =>
        component.type === "machine-learning-model" &&
        component.group === "HuggingFaceH4",
    );
    const dataset = inventory.components.find(
      (component) =>
        component.type === "data" &&
        component.group === "HuggingFaceH4" &&
        component.name === "ultrachat_200k",
    );

    assert.ok(model, "expected local Hugging Face repo model");
    assert.strictEqual(model.name, "zephyr-7b-beta");
    assert.strictEqual(model.pedigree.ancestors[0].group, "mistralai");
    assert.strictEqual(model.modelCard.modelParameters.task, "text-generation");
    assert.strictEqual(
      model.modelCard.modelParameters.datasets[0].ref,
      "pkg:huggingface/HuggingFaceH4/ultrachat_200k?repository_url=https:%2F%2Fhuggingface.co%2Fdatasets",
    );
    assert.strictEqual(
      model.modelCard.modelParameters.inputs[0].format,
      "text",
    );
    assert.strictEqual(
      model.modelCard.modelParameters.outputs[0].format,
      "text",
    );
    assert.ok(dataset, "expected referenced dataset component");
    assert.strictEqual(
      dataset.purl,
      "pkg:huggingface/HuggingFaceH4/ultrachat_200k?repository_url=https:%2F%2Fhuggingface.co%2Fdatasets",
    );
    assert.deepStrictEqual(
      model.supplier,
      { name: "HuggingFaceH4", url: ["https://huggingface.co/HuggingFaceH4"] },
      "the scanned model carries its namespace as the supplier",
    );
    assert.deepStrictEqual(
      dataset.supplier,
      { name: "HuggingFaceH4", url: ["https://huggingface.co/HuggingFaceH4"] },
      "the dataset carries its namespace as the supplier",
    );
    // HuggingFaceH4 is the Hugging Face team, not a model creator in the
    // creator table, so the namespace supplies the model without being its
    // manufacturer.
    assert.strictEqual(model.manufacturer, undefined);
    assert.strictEqual(
      model.modelCard.quantitativeAnalysis.performanceMetrics[0].type,
      "MT-Bench",
    );
    assert.strictEqual(getProp(model, "cdx:ai:quantization"), "bnb 4-bit");
    assert.match(model.pedigree.notes, /adapter/u);
    assert.match(model.pedigree.notes, /quantized/u);
    assert.ok(
      model.modelCard.properties.some(
        (property) =>
          property.name === "cdx:huggingface:language" &&
          property.value === "en",
      ),
    );
    assert.ok(
      inventory.dependencies.some(
        (dependency) =>
          dependency.ref === model["bom-ref"] &&
          dependency.dependsOn?.includes(dataset["bom-ref"]),
      ),
    );
  });

  it("reads no source, model card or config that links out of the scan root", () => {
    if (process.platform === "win32") {
      // Creating symbolic links needs extra privileges on Windows.
      return;
    }
    const tmpDir = createTempDir();
    try {
      const outside = join(tmpDir, "outside");
      const repo = join(tmpDir, "repo");
      mkdirSync(join(outside, "acme--secret"), { recursive: true });
      mkdirSync(join(repo, "src"), { recursive: true });
      writeFileSync(
        join(outside, "acme--secret", "README.md"),
        "---\nmodelId: acme/secret-model\nlibrary_name: transformers\n---\n",
      );
      writeFileSync(
        join(outside, "acme--secret", "config.json"),
        JSON.stringify({ model_type: "llama", _name_or_path: "acme/secret" }),
      );
      writeFileSync(
        join(outside, "app.js"),
        "import OpenAI from 'openai';\nconst c = new OpenAI();\n",
      );
      writeFileSync(
        join(repo, "src", "real.js"),
        "import Anthropic from '@anthropic-ai/sdk';\nconst c = new Anthropic();\n",
      );
      mkdirSync(join(repo, "acme--secret"));
      for (const name of ["README.md", "config.json"]) {
        symlinkSync(
          join(outside, "acme--secret", name),
          join(repo, "acme--secret", name),
        );
      }
      symlinkSync(join(outside, "app.js"), join(repo, "app.js"));
      symlinkSync(join("src", "real.js"), join(repo, "inside.js"));
      const hf = JSON.stringify(collectHuggingFaceRepoAiInventory(repo, {}));
      assert.ok(!hf.includes("secret"), hf);
      const js = JSON.stringify(collectJsAiInventory(repo, {})).toLowerCase();
      assert.ok(!js.includes("openai"), js);
      assert.ok(js.includes("anthropic"), js);
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("sanitizes local Hugging Face model-card dataset URLs before emitting BOM data", () => {
    const tmpDir = createTempDir();
    try {
      const repoDir = join(tmpDir, "team--model");
      mkdirSync(repoDir, { recursive: true });
      writeFileSync(
        join(repoDir, "README.md"),
        [
          "---",
          "modelId: team/model",
          "library_name: transformers",
          "datasets:",
          "  - name: team/dataset",
          "    url: https://huggingface.co/datasets/team/dataset?download=1#fragment",
          "---",
          "",
          "# team/model",
        ].join("\n"),
      );
      writeFileSync(
        join(repoDir, "config.json"),
        JSON.stringify({
          model_type: "llama",
          architectures: ["LlamaForCausalLM"],
        }),
      );

      const inventory = collectHuggingFaceRepoAiInventory(tmpDir, {});
      const model = inventory.components.find(
        (component) => component.group === "team" && component.name === "model",
      );

      assert.ok(model, "expected sanitized local Hugging Face model");
      const dataset = inventory.components.find(
        (component) =>
          component.type === "data" &&
          component.group === "team" &&
          component.name === "dataset",
      );
      assert.ok(dataset, "expected referenced dataset component");
      assert.strictEqual(
        model.modelCard.modelParameters.datasets[0].ref,
        "pkg:huggingface/team/dataset?repository_url=https:%2F%2Fhuggingface.co%2Fdatasets",
      );
      assert.strictEqual(
        dataset.externalReferences[0].url,
        "https://huggingface.co/datasets/team/dataset",
      );
      assert.strictEqual(
        dataset.purl,
        "pkg:huggingface/team/dataset?repository_url=https:%2F%2Fhuggingface.co%2Fdatasets",
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("collects Python, notebook, and prompt-config AI signals with file relationships", () => {
    const tmpDir = createTempDir();
    try {
      mkdirSync(join(tmpDir, "prompts"), { recursive: true });
      writeFileSync(
        join(tmpDir, "app.py"),
        [
          "from openai import OpenAI",
          "from langchain_openai import ChatOpenAI",
          "client = OpenAI()",
          'model_name = "gpt-4.1-mini"',
          'endpoint = "https://api.openai.com/v1/responses"',
        ].join("\n"),
      );
      writeFileSync(
        join(tmpDir, "analysis.ipynb"),
        JSON.stringify({
          cells: [
            {
              cell_type: "code",
              source: [
                "import anthropic\n",
                'model = "claude-3-7-sonnet"\n',
                'url = "https://api.anthropic.com/v1/messages"\n',
              ],
            },
          ],
        }),
      );
      writeFileSync(
        join(tmpDir, "prompts", "system-prompt.yaml"),
        [
          "provider: openai",
          "model: gpt-4o-mini",
          "endpoint: https://api.openai.com/v1/chat/completions",
        ].join("\n"),
      );

      const pythonInventory = collectPythonAiInventory(tmpDir, {});
      const notebookInventory = collectNotebookAiInventory(tmpDir, {});
      const promptInventory = collectPromptConfigAiInventory(tmpDir, {});

      assert.ok(
        pythonInventory.components.some(
          (component) => component.name === "gpt-4.1-mini",
        ),
      );
      assert.ok(
        notebookInventory.components.some((component) =>
          component.properties?.some(
            (property) =>
              property.name === "cdx:file:kind" &&
              property.value === "notebook-file",
          ),
        ),
      );
      const promptFile = promptInventory.components.find((component) =>
        component.properties?.some(
          (property) =>
            property.name === "cdx:file:kind" &&
            property.value === "prompt-config-file",
        ),
      );
      const promptModel = promptInventory.components.find(
        (component) => component.name === "gpt-4o-mini",
      );
      assert.ok(promptFile, "expected prompt config file component");
      assert.ok(promptModel, "expected prompt config model component");
      assert.ok(
        promptInventory.dependencies.some(
          (dependency) =>
            dependency.ref === promptFile["bom-ref"] &&
            dependency.dependsOn?.includes(promptModel["bom-ref"]),
        ),
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("does not invent a model from prose around an inline model label", () => {
    const tmpDir = createTempDir();
    try {
      mkdirSync(join(tmpDir, "agents"), { recursive: true });
      // The aws-samples/sample-kiro-cli-multiagent-development prose that made
      // master record a machine-learning-model named "field. Run". The quoted
      // frontmatter id in the same file must still be found.
      writeFileSync(
        join(tmpDir, "agents", "technical-lead.md"),
        [
          "---",
          "description: Technical lead agent",
          "model: claude-opus-4.8",
          "---",
          "",
          "> **Model portability note**: `claude-opus-4.8` reflects the author's environment. Substitute a model",
          "> available to you by editing the `model:` field. Run `kiro-cli chat --list-models` for what your",
          "> account offers.",
          "",
          "Set `model:` like owner/repo, or use `https://huggingface.co/meta-llama/Llama-3-8B`.",
          "",
        ].join("\n"),
      );

      const inventory = collectPromptConfigAiInventory(tmpDir, {});
      const modelNames = inventory.components
        .filter((component) => component.type === "machine-learning-model")
        .map((component) => component.name);

      assert.ok(
        modelNames.includes("claude-opus-4.8"),
        `expected the frontmatter model, got ${modelNames.join(", ")}`,
      );
      assert.ok(
        modelNames.every((name) => !name.includes(" ")),
        `expected no whitespace-bearing model name, got ${modelNames.join(", ")}`,
      );
      assert.ok(
        !inventory.components.some(
          (component) => component.name === "field. Run",
        ),
        "the prose after the inline `model:` label must not become a model",
      );
      assert.ok(
        modelNames.includes("Llama-3-8B") ||
          inventory.components.some(
            (component) =>
              component.type === "machine-learning-model" &&
              `${component.group}/${component.name}` ===
                "meta-llama/Llama-3-8B",
          ),
        "expected the Hugging Face URL reference to survive",
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("keeps scoped model ids such as Cloudflare Workers AI models", () => {
    const tmpDir = createTempDir();
    try {
      mkdirSync(join(tmpDir, "prompts"), { recursive: true });
      writeFileSync(
        join(tmpDir, "prompts", "routing.yaml"),
        'model: "@cf/meta/llama-3.1-8b-instruct"\n',
      );
      const inventory = collectPromptConfigAiInventory(tmpDir, {});
      const modelNames = inventory.components
        .filter((component) => component.type === "machine-learning-model")
        .map((component) => `${component.group || ""}/${component.name}`);
      assert.ok(
        modelNames.some((name) => name.includes("llama-3.1-8b-instruct")),
        `expected the scoped model id, got ${modelNames.join(", ")}`,
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("classifies provider-linked agent SDK imports into services", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(
        join(tmpDir, "agent.py"),
        [
          "from claude_agent_sdk import query",
          'model = "claude-sonnet-4-5"',
        ].join("\n"),
      );
      writeFileSync(
        join(tmpDir, "hf_agent.py"),
        [
          "from smolagents import CodeAgent",
          'model = "Qwen/Qwen2.5-Coder-32B-Instruct"',
        ].join("\n"),
      );
      const inventory = collectPythonAiInventory(tmpDir, {});
      const anthropicService = inventory.services.find(
        (service) => service.group === "anthropic",
      );
      assert.ok(
        anthropicService,
        "expected an Anthropic service from claude-agent-sdk import",
      );
      assert.ok(
        anthropicService.tags.includes("claude-agent-sdk"),
        "expected claude-agent-sdk framework tag on the Anthropic service",
      );
      const huggingFaceService = inventory.services.find(
        (service) => service.group === "huggingface",
      );
      assert.ok(
        huggingFaceService,
        "expected a Hugging Face service from smolagents import",
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("attaches framework-only agent SDKs to co-located provider services", () => {
    const tmpDir = createTempDir();
    try {
      mkdirSync(join(tmpDir, "src"), { recursive: true });
      writeFileSync(
        join(tmpDir, "src", "graph.py"),
        [
          "import openai",
          "from pydantic_ai import Agent",
          "import langgraph",
          "import agno",
          "import dspy",
          'model = "gpt-4o"',
        ].join("\n"),
      );
      const inventory = collectPythonAiInventory(tmpDir, {});
      const openaiService = inventory.services.find(
        (service) => service.group === "openai",
      );
      assert.ok(openaiService, "expected an OpenAI service");
      for (const framework of ["pydantic-ai", "langgraph", "agno", "dspy"]) {
        assert.ok(
          openaiService.tags.includes(framework),
          `expected ${framework} framework tag on the OpenAI service`,
        );
      }
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("does not merge consecutive import statements into a single token", () => {
    const tmpDir = createTempDir();
    try {
      // Each import is on its own line; a greedy scanner could otherwise merge
      // them into one unmatchable token and miss every provider after the first.
      writeFileSync(
        join(tmpDir, "multi.py"),
        [
          "import openai",
          "import anthropic",
          "import cohere",
          "a = openai.OpenAI()",
          "b = anthropic.Anthropic()",
          "c = cohere.Client()",
        ].join("\n"),
      );
      const inventory = collectPythonAiInventory(tmpDir, {});
      const groups = inventory.services.map((service) => service.group).sort();
      assert.ok(groups.includes("openai"), "expected OpenAI service");
      assert.ok(groups.includes("anthropic"), "expected Anthropic service");
      assert.ok(groups.includes("cohere"), "expected Cohere service");
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("detects newly supported inference-provider endpoints from source URLs", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(
        join(tmpDir, "providers.py"),
        [
          'a = "https://api.x.ai/v1/chat/completions"',
          'b = "https://openrouter.ai/api/v1/chat/completions"',
          'c = "https://api.cerebras.ai/v1/chat/completions"',
          'd = "https://dashscope.aliyuncs.com/compatible-mode/v1"',
          'e = "https://integrate.api.nvidia.com/v1"',
          'f = "https://bedrock-runtime.us-east-1.amazonaws.com/model/x/invoke"',
        ].join("\n"),
      );
      const inventory = collectPythonAiInventory(tmpDir, {});
      const groups = inventory.services.map((service) => service.group).sort();
      for (const provider of [
        "xai",
        "openrouter",
        "cerebras",
        "dashscope",
        "nvidia-nim",
        "aws-bedrock",
      ]) {
        assert.ok(
          groups.includes(provider),
          `expected a ${provider} inference service`,
        );
      }
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("folds the variants of every sighting into one pedigree note", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(
        join(tmpDir, "models.js"),
        [
          'const url = "https://huggingface.co/a/lora/resolve/main/model.gguf";',
          `const refs = ${'repoid="a/lora" '.repeat(5)}`,
        ].join("\n"),
      );
      const inventory = collectJsAiInventory(tmpDir, {});
      const model = findModel(inventory, "a/lora");
      assert.strictEqual(
        model.pedigree.notes,
        "Detected variants: quantized, adapter",
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("handles a model named many times in time proportional to the text", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(
        join(tmpDir, "models.js"),
        [
          'const url = "https://huggingface.co/a/lora/resolve/main/model.gguf";',
          `const refs = ${'repoid="a/lora" '.repeat(20000)}`,
          ...Array.from({ length: 2000 }, () => 'const ref = repoid="a/lora"'),
        ].join("\n"),
      );
      const inventory = collectJsAiInventory(tmpDir, {});
      const model = findModel(inventory, "a/lora");
      assert.strictEqual(
        model.pedigree.notes,
        "Detected variants: quantized, adapter",
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("scans unterminated slash-heavy model assignments in linear time", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(
        join(tmpDir, "slashes.py"),
        [
          `model="${"/".repeat(75000)}`,
          `repo_id='${"a/".repeat(37500)}`,
          'model = "datasets/acme/demo/revision/main"',
          'repo_id = "acme/demo-model"',
        ].join("\n"),
      );
      const inventory = collectPythonAiInventory(tmpDir, {});
      const purls = inventory.components.map((component) => component.purl);
      assert.ok(
        purls.includes("pkg:huggingface/acme/demo-model"),
        "expected the owner/name reference",
      );
      assert.ok(
        purls.some((purl) =>
          purl?.startsWith("pkg:huggingface/acme/demo@main"),
        ),
        "expected the reference with more than one slash",
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("sanitizes every source URL of a list on its own", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(
        join(tmpDir, "providers.py"),
        'BASES = "https://api.openai.com/v1,https://user:pass@api.anthropic.com/v1"',
      );
      const inventory = collectPythonAiInventory(tmpDir, {});
      assert.deepStrictEqual(
        inventory.services.flatMap((service) => service.endpoints).sort(),
        ["https://api.anthropic.com/v1", "https://api.openai.com/v1"],
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("disambiguates local inference endpoints by port instead of guessing Ollama", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(
        join(tmpDir, "local.py"),
        [
          'a = "http://localhost:1234/v1/chat/completions"',
          'b = "http://127.0.0.1:8000/v1/completions"',
          'c = "http://localhost:9999/v1/chat/completions"',
        ].join("\n"),
      );
      const inventory = collectPythonAiInventory(tmpDir, {});
      const groups = inventory.services.map((service) => service.group).sort();
      assert.ok(groups.includes("lm-studio"), "expected LM Studio on :1234");
      assert.ok(groups.includes("vllm"), "expected vLLM on :8000");
      assert.ok(
        groups.includes("local-inference"),
        "expected a generic local-inference label for the unknown port",
      );
      assert.ok(
        !groups.includes("ollama"),
        "must not guess Ollama for arbitrary local endpoints",
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("inventories safetensors, onnx, and pickle model artifacts", () => {
    const tmpDir = createTempDir();
    try {
      writeSafetensorsFile(
        join(tmpDir, "model.safetensors"),
        { "w.0": { dtype: "F16", shape: [2, 3] } },
        { metadata: { quant_method: "awq" } },
      );
      writeOnnxFile(join(tmpDir, "graph.onnx"), validOnnxFields());
      // A real-looking pickle checkpoint: model-like name and above the size
      // floor so it is not mistaken for a shim.
      writeFileSync(join(tmpDir, "pytorch_model.bin"), Buffer.alloc(8192, 1));

      const inventory = collectJsAiInventory(tmpDir, {});
      const getComp = (fmt) =>
        inventory.components.find(
          (component) =>
            component.type === "machine-learning-model" &&
            component.properties?.some(
              (property) =>
                property.name === "cdx:ai:artifactFormat" &&
                property.value === fmt,
            ),
        );

      const safetensors = getComp("safetensors");
      assert.ok(safetensors, "expected a safetensors model component");
      assert.strictEqual(
        getProp(safetensors, "cdx:ai:quantizationMethod"),
        "awq",
      );

      assert.ok(getComp("onnx"), "expected an onnx model component");

      const pickle = getComp("pytorch-pickle");
      assert.ok(pickle, "expected a pytorch pickle model component");
      assert.strictEqual(
        getProp(pickle, "cdx:ai:unsafeDeserialization"),
        "true",
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("does not treat .pth path-config files or venv shims as models", () => {
    const tmpDir = createTempDir();
    try {
      // A Python path-configuration file: must never be a model artifact.
      writeFileSync(
        join(tmpDir, "distutils-precedence.pth"),
        "import sys; sys.path...",
      );
      // A model-like .bin but inside site-packages: dependency payload, skip.
      const sitePackages = join(tmpDir, ".venv", "site-packages", "torch");
      mkdirSync(sitePackages, { recursive: true });
      writeFileSync(join(sitePackages, "model.bin"), Buffer.alloc(8192, 1));
      // A model-like .bin but tiny: a shim, not a checkpoint.
      writeFileSync(join(tmpDir, "model_stub.bin"), Buffer.from("tiny"));

      const inventory = collectJsAiInventory(tmpDir, {});
      const pickleComponents = inventory.components.filter((component) =>
        component.properties?.some(
          (property) =>
            property.name === "cdx:ai:artifactFormat" &&
            property.value === "pytorch-pickle",
        ),
      );
      assert.strictEqual(
        pickleComponents.length,
        0,
        "expected no pickle model components from .pth/venv/shim files",
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("groups sharded safetensors into a single model component", () => {
    const tmpDir = createTempDir();
    try {
      const makeShard = (name) =>
        writeSafetensorsFile(join(tmpDir, name), {
          "w.0": { dtype: "F16", shape: [32, 32] },
        });
      makeShard("model-00001-of-00003.safetensors");
      makeShard("model-00002-of-00003.safetensors");
      makeShard("model-00003-of-00003.safetensors");
      writeFileSync(
        join(tmpDir, "config.json"),
        JSON.stringify({ _name_or_path: "meta-llama/Llama-3-8B" }),
      );

      const inventory = collectJsAiInventory(tmpDir, {});
      const models = inventory.components.filter(
        (component) => component.type === "machine-learning-model",
      );
      assert.strictEqual(models.length, 1, "expected exactly one model");
      const model = models[0];
      assert.strictEqual(model.name, "Llama-3-8B");
      // Parameters summed across the three shards (3 * 32 * 32).
      assert.strictEqual(
        getProp(model, "cdx:ai:parameterCount"),
        String(3 * 32 * 32),
      );
      // The model depends on all three shard file components.
      const edge = inventory.dependencies.find(
        (dependency) => dependency.ref === model["bom-ref"],
      );
      assert.ok(edge, "expected a dependency edge from the model");
      assert.strictEqual(edge.dependsOn.length, 3);
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("reads a model artifact reachable through several links once", () => {
    const tmpDir = createTempDir();
    try {
      const header = {
        "w.0": { dtype: "F16", shape: [2, 3], data_offsets: [0, 12] },
      };
      const headerJson = Buffer.from(JSON.stringify(header), "utf-8");
      const lengthBuffer = Buffer.alloc(8);
      lengthBuffer.writeBigUInt64LE(BigInt(headerJson.length));
      const artifact = Buffer.concat([
        lengthBuffer,
        headerJson,
        Buffer.alloc(12),
      ]);
      writeFileSync(join(tmpDir, "model.safetensors"), artifact);
      // A pickle checkpoint whose second name the loop would skip on its own
      // must still be listed under the name the loop keeps.
      writeFileSync(join(tmpDir, "pytorch_model.bin"), Buffer.alloc(8192));
      mkdirSync(join(tmpDir, "vendor"));
      mkdirSync(join(tmpDir, "blobs"));
      mkdirSync(join(tmpDir, "snapshots", "rev"), { recursive: true });
      writeFileSync(join(tmpDir, "blobs", "0123abcd"), artifact);
      try {
        linkSync(
          join(tmpDir, "model.safetensors"),
          join(tmpDir, "weights.safetensors"),
        );
        linkSync(
          join(tmpDir, "model.safetensors"),
          join(tmpDir, "vendor", "a.safetensors"),
        );
        linkSync(join(tmpDir, "pytorch_model.bin"), join(tmpDir, "backup.bin"));
        for (let index = 0; index < 5; index++) {
          symlinkSync(
            "model.safetensors",
            join(tmpDir, `m${index}.safetensors`),
          );
        }
        symlinkSync("missing", join(tmpDir, "dangling.safetensors"));
        // Hugging Face cache layout: only the snapshot link has the
        // extension.
        symlinkSync(
          join("..", "..", "blobs", "0123abcd"),
          join(tmpDir, "snapshots", "rev", "model.safetensors"),
        );
      } catch (err) {
        // Windows needs a privilege to create symbolic links.
        if (err.code === "EPERM") {
          return;
        }
        throw err;
      }

      const inventory = collectJsAiInventory(tmpDir, {});
      const artifactFiles = inventory.components
        .filter(
          (component) =>
            getProp(component, "cdx:file:kind") === "model-artifact-file",
        )
        .map((component) =>
          component.evidence.occurrences[0].location.replaceAll("\\", "/"),
        )
        .sort();
      assert.deepStrictEqual(artifactFiles, [
        "model.safetensors",
        "pytorch_model.bin",
        "snapshots/rev/model.safetensors",
      ]);
      const safetensorsModels = inventory.components.filter(
        (component) =>
          component.type === "machine-learning-model" &&
          getProp(component, "cdx:ai:artifactFormat") === "safetensors",
      );
      // The snapshot file sits in another directory and no config.json ties
      // it to the first model, so it is a model of its own.
      assert.strictEqual(safetensorsModels.length, 2);
      for (const model of safetensorsModels) {
        const edge = inventory.dependencies.find(
          (dependency) => dependency.ref === model["bom-ref"],
        );
        assert.strictEqual(edge.dependsOn.length, 1);
      }
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("ignores an implausibly long sibling config identity", () => {
    const tmpDir = createTempDir();
    try {
      const headerJson = Buffer.from("{}", "utf-8");
      const lengthBuffer = Buffer.alloc(8);
      lengthBuffer.writeBigUInt64LE(BigInt(headerJson.length));
      for (const stem of ["alpha", "beta"]) {
        writeFileSync(
          join(tmpDir, `${stem}-00001-of-00001.safetensors`),
          Buffer.concat([lengthBuffer, headerJson]),
        );
      }
      const modelNames = () =>
        collectJsAiInventory(tmpDir, {})
          .components.filter(
            (component) => component.type === "machine-learning-model",
          )
          .map((component) => component.name)
          .sort();

      // At the limit both sharded groups attach to the one declared identity.
      const longestIdentity = "a".repeat(1024);
      writeFileSync(
        join(tmpDir, "config.json"),
        JSON.stringify({ _name_or_path: longestIdentity }),
      );
      assert.deepStrictEqual(modelNames(), [longestIdentity]);

      // Past it each group falls back to its own stem.
      writeFileSync(
        join(tmpDir, "config.json"),
        JSON.stringify({ _name_or_path: "a".repeat(1025) }),
      );
      assert.deepStrictEqual(modelNames(), ["alpha", "beta"]);
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("does not take a local checkpoint path as the sibling config identity", () => {
    const headerJson = Buffer.from("{}", "utf-8");
    const lengthBuffer = Buffer.alloc(8);
    lengthBuffer.writeBigUInt64LE(BigInt(headerJson.length));
    for (const nameOrPath of [
      "/home/jdoe/clients/initech/llama-ft/checkpoint-1200",
      "C:\\Users\\jdoe\\llama-ft\\checkpoint-1200",
      "file:///home/jdoe/llama-ft/checkpoint-1200",
      "~/jdoe-runs/checkpoint-1200",
      "../jdoe-runs/llama-ft/checkpoint-1200",
    ]) {
      const tmpDir = createTempDir();
      try {
        writeFileSync(
          join(tmpDir, "model.safetensors"),
          Buffer.concat([lengthBuffer, headerJson]),
        );
        writeFileSync(
          join(tmpDir, "config.json"),
          JSON.stringify({ _name_or_path: nameOrPath }),
        );

        const inventory = collectJsAiInventory(tmpDir, {});
        const models = inventory.components.filter(
          (component) => component.type === "machine-learning-model",
        );
        // The weights keep their file stem, as they do without a config.json.
        assert.deepStrictEqual(
          models.map((component) => component.name),
          ["model"],
          nameOrPath,
        );
        assert.strictEqual(models[0].group, "local", nameOrPath);
        assert.ok(!JSON.stringify(inventory).includes("jdoe"), nameOrPath);
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    }
  });

  it("names a Modelfile model after the last segment of an absolute FROM path", () => {
    for (const [from, expectedName] of [
      ["/home/jdoe/clients/initech/models/llama-ft.gguf", "llama-ft"],
      ["C:\\Users\\jdoe\\models\\llama-ft.gguf", "llama-ft"],
      ["~/jdoe-models/Llama-3.1-8B/", "Llama-3.1-8B"],
      ["llama3.2:1b", "llama3.2:1b"],
    ]) {
      const tmpDir = createTempDir();
      try {
        writeFileSync(join(tmpDir, "Modelfile"), `FROM ${from}\n`);

        const inventory = collectJsAiInventory(tmpDir, {});
        const models = inventory.components.filter(
          (component) => component.type === "machine-learning-model",
        );
        assert.deepStrictEqual(
          models.map((component) => component.name),
          [expectedName],
          from,
        );
        assert.strictEqual(models[0].group, "ollama", from);
        assert.ok(!JSON.stringify(inventory).includes("jdoe"), from);
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    }
  });

  it("reads model metadata labels only when they are scalars", () => {
    const tmpDir = createTempDir();
    try {
      const nested = Array.from({ length: 2000 }).reduce(
        (value) => [value, 0],
        "a".repeat(100000),
      );
      const writeModel = (directory, quantMethod) => {
        mkdirSync(join(tmpDir, directory));
        writeRawSafetensors(
          join(tmpDir, directory, `${directory}-weights.safetensors`),
          {
            __metadata__: { quant_method: quantMethod },
            "w.0": { dtype: "F16", shape: [2, 3], data_offsets: [0, 12] },
          },
          12,
        );
      };
      writeModel("nested", nested);
      writeModel("broken", { toString: 1 });
      writeModel("plain", "awq");
      const inventory = collectJsAiInventory(tmpDir, {});
      const methods = inventory.components
        .filter((component) => component.type === "machine-learning-model")
        .map(
          (component) =>
            component.modelCard?.modelParameters?.quantization?.method ||
            component.properties?.find(
              (property) => property.name === "cdx:ai:quantization",
            )?.value,
        );
      assert.strictEqual(
        inventory.components.filter(
          (component) => component.type === "machine-learning-model",
        ).length,
        3,
      );
      assert.ok(
        methods.includes("awq") || JSON.stringify(inventory).includes("awq"),
      );
    } finally {
      rmSync(tmpDir, { force: true, recursive: true });
    }
  });

  it("sets authenticated on a hosted service only when code passes a credential", () => {
    const tmpDir = createTempDir();
    try {
      writeFileSync(
        join(tmpDir, "app.py"),
        [
          "import anthropic",
          "client = anthropic.Anthropic()",
          'client.messages.create(model="claude-3-5-sonnet-latest", messages=[])',
          "",
        ].join("\n"),
      );
      const inventory = collectPythonAiInventory(tmpDir, {});
      const service = inventory.services.find(
        (candidate) => candidate.group === "anthropic",
      );
      assert.ok(service, "expected the Anthropic service");
      assert.deepStrictEqual(service.endpoints, [
        "https://api.anthropic.com/v1",
      ]);
      assert.strictEqual(service["x-trust-boundary"], true);
      assert.strictEqual(service.trustZone, "external");
      assert.strictEqual(
        service.authenticated,
        undefined,
        "an SDK import without a credential argument or environment read is not authenticated evidence",
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  describe("provider and model catalogue", () => {
    const withDir = (callback) => {
      const tmpDir = createTempDir();
      try {
        callback(tmpDir);
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    };
    const servicesOf = (inventory) => inventory.services || [];
    const modelsOf = (inventory) =>
      (inventory.components || []).filter(
        (component) => component.type === "machine-learning-model",
      );
    const propValue = (subject, name) =>
      (subject.properties || []).find((property) => property.name === name)
        ?.value;

    it("names a provider from the environment variable its key is read through", () => {
      withDir((tmpDir) => {
        writeFileSync(
          join(tmpDir, "client.js"),
          [
            'import { createOpenAICompatible } from "@ai-sdk/openai-compatible";',
            "const client = createOpenAICompatible({",
            '  name: "nano-gpt",',
            '  baseURL: "https://nano-gpt.example.invalid/api",',
            "  apiKey: process.env.NANO_GPT_API_KEY,",
            "});",
          ].join("\n"),
        );
        const inventory = collectJsAiInventory(tmpDir, {});
        const groups = servicesOf(inventory).map((service) => service.group);
        assert.ok(
          groups.includes("nano-gpt"),
          "expected the catalogue variable to name its provider",
        );
        const service = servicesOf(inventory).find(
          (candidate) => candidate.group === "nano-gpt",
        );
        // The variable name is recorded, never the value it holds.
        assert.strictEqual(
          (service.properties || []).some(
            (property) =>
              property.name === "cdx:ai:credentialVariables" &&
              property.value === "NANO_GPT_API_KEY",
          ),
          true,
        );
        assert.ok(
          !JSON.stringify(inventory).includes("sk-"),
          "expected no credential value in the inventory",
        );
      });
    });

    it("resolves an OpenAI-compatible client from its base URL host, else leaves the provider unknown", () => {
      withDir((tmpDir) => {
        writeFileSync(
          join(tmpDir, "clients.js"),
          [
            'import { createOpenAICompatible } from "@ai-sdk/openai-compatible";',
            'const venice = createOpenAICompatible({ name: "venice", baseURL: "https://api.venice.ai/api/v1", apiKey: process.env.VENICE_API_KEY });',
            'const gateway = createOpenAICompatible({ name: "acme-gateway", baseURL: "https://gateway.acme.example/v1", apiKey: "x" });',
            'export const a = () => venice("openai-gpt-oss-120b");',
            'export const b = () => gateway("acme-coder");',
          ].join("\n"),
        );
        const inventory = collectJsAiInventory(tmpDir, {});
        const groups = servicesOf(inventory).map((service) => service.group);
        assert.ok(
          groups.includes("venice"),
          "expected the base URL host to name the provider",
        );
        assert.ok(
          !groups.includes("openai") && !groups.includes("anthropic"),
          "expected no attribution of a compatible client to a first-party provider",
        );
        const veniceModel = modelsOf(inventory).find(
          (model) => model.name === "openai-gpt-oss-120b",
        );
        assert.strictEqual(veniceModel?.group, "venice");
        assert.strictEqual(
          propValue(veniceModel, "cdx:ai:model:catalogStatus"),
          "confirmed",
        );
        assert.strictEqual(
          propValue(veniceModel, "cdx:ai:canonicalModel"),
          "openai/gpt-oss-120b",
        );
        // A base URL the table does not know leaves the provider unknown,
        // and the model keeps its name with an unconfirmed status.
        const unknownModel = modelsOf(inventory).find(
          (model) => model.name === "acme-coder",
        );
        assert.ok(
          unknownModel,
          "expected the unknown model to stay in the BOM",
        );
        assert.strictEqual(
          propValue(unknownModel, "cdx:ai:model:catalogStatus"),
          "unconfirmed",
        );
      });
    });

    it("fills the maker and the model card of a confirmed model", () => {
      withDir((tmpDir) => {
        writeFileSync(
          join(tmpDir, "model.js"),
          [
            'import { createOpenAICompatible } from "@ai-sdk/openai-compatible";',
            'const client = createOpenAICompatible({ name: "minimax", baseURL: "https://api.minimax.io/v1", apiKey: process.env.MINIMAX_API_KEY });',
            'export const run = () => client("MiniMax-M2");',
          ].join("\n"),
        );
        const inventory = collectJsAiInventory(tmpDir, {});
        const model = modelsOf(inventory).find(
          (candidate) => candidate.name === "MiniMax-M2",
        );
        assert.ok(model, "expected the model to be inventoried");
        assert.ok(
          model.manufacturer?.name,
          "expected a maker from the catalogue",
        );
        assert.strictEqual(
          model.modelCard?.modelParameters?.modelArchitecture,
          "minimax-m",
        );
        assert.ok(model.modelCard?.modelParameters?.task);
        assert.ok(model.modelCard?.modelParameters?.modelArchitecture);
        // The modalities other than text, when the catalogue lists them.
        const inputs = model.modelCard?.modelParameters?.inputs;
        if (inputs?.length) {
          assert.ok(inputs.every((input) => typeof input.format === "string"));
        }
        assert.strictEqual(
          propValue(model, "cdx:ai:catalogDigest").length,
          12,
          "expected the catalogue digest on the model",
        );
      });
    });

    it("never emits a bare placeholder name as a model", () => {
      withDir((tmpDir) => {
        writeFileSync(
          join(tmpDir, "strings.js"),
          [
            'import { createOpenAI } from "@ai-sdk/openai";',
            "const openai = createOpenAI({ apiKey: process.env.OPENAI_API_KEY });",
            "// A configuration sample the code carries: the names below are",
            "// placeholders, not models anybody serves.",
            'const kinds = ["kind", "default", "chat", "second", "invalid"];',
            'export const real = () => openai.chat.completions.create({ model: "gpt-5.2", messages: [] });',
          ].join("\n"),
        );
        const inventory = collectJsAiInventory(tmpDir, {});
        const names = modelsOf(inventory).map((model) => model.name);
        for (const placeholder of [
          "kind",
          "default",
          "chat",
          "second",
          "invalid",
        ]) {
          assert.ok(
            !names.includes(placeholder),
            `expected the placeholder ${placeholder} not to be emitted as a model`,
          );
        }
        assert.ok(
          names.includes("gpt-5.2"),
          "expected the real model to stay in the BOM",
        );
      });
    });

    it("keeps a secret-looking value out of the catalogue properties", () => {
      withDir((tmpDir) => {
        const token = "sk-secret-value-NANO_GPT_KEY_1234567890";
        writeFileSync(
          join(tmpDir, "client.js"),
          [
            'import { createOpenAICompatible } from "@ai-sdk/openai-compatible";',
            `const client = createOpenAICompatible({ name: "nano-gpt", baseURL: "https://nano-gpt.example.invalid/api", apiKey: "${token}" });`,
          ].join("\n"),
        );
        const inventory = collectJsAiInventory(tmpDir, {});
        assert.ok(
          !JSON.stringify(inventory).includes(token),
          "expected the literal key to stay out of the inventory",
        );
        const service = servicesOf(inventory).find(
          (candidate) => candidate.group === "nano-gpt",
        );
        assert.ok(
          !(service.properties || []).some(
            (property) => property.name === "cdx:ai:credentialVariables",
          ),
          "expected no credential variable property for a literal key",
        );
      });
    });
  });

  describe("ONNX and safetensors artifacts", () => {
    const withDir = (callback) => {
      const tmpDir = createTempDir();
      try {
        callback(tmpDir);
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    };
    const models = (inventory) =>
      inventory.components.filter(
        (component) => component.type === "machine-learning-model",
      );
    const fileFor = (inventory, location) =>
      inventory.components.find(
        (component) =>
          component.type === "file" &&
          component.evidence?.occurrences?.[0]?.location.replaceAll(
            "\\",
            "/",
          ) === location,
      );
    const edgeOf = (inventory, ref) =>
      inventory.dependencies.find((dependency) => dependency.ref === ref)
        ?.dependsOn || [];
    const propValues = (subject, name) =>
      (subject.properties || [])
        .filter((property) => property.name === name)
        .map((property) => property.value);
    const weights = { w: { dtype: "F16", shape: [2, 3] } };

    it("keeps artifact facts on the file of each format", () => {
      withDir((tmpDir) => {
        writeSafetensorsFile(join(tmpDir, "model.safetensors"), weights);
        writeOnnxFile(join(tmpDir, "onnx", "model.onnx"), validOnnxFields());
        const inventory = collectJsAiInventory(tmpDir, {});
        // No config.json ties the two files together, so they are two models.
        assert.strictEqual(models(inventory).length, 2);
        for (const model of models(inventory)) {
          assert.strictEqual(
            propValues(model, "cdx:ai:artifactFormat").length,
            1,
          );
          assert.strictEqual(propValues(model, "cdx:ai:confidence").length, 1);
          assert.ok(
            !model.properties.some(
              (property) =>
                property.name.startsWith("cdx:onnx:") ||
                property.name.startsWith("cdx:safetensors:dtypes") ||
                property.name.startsWith("cdx:safetensors:tensorCount"),
            ),
            "artifact properties belong to the file",
          );
        }
        const onnx = fileFor(inventory, "onnx/model.onnx");
        assert.strictEqual(getProp(onnx, "cdx:onnx:irVersion"), "9");
        assert.strictEqual(getProp(onnx, "cdx:onnx:producer"), "pytorch");
        assert.strictEqual(getProp(onnx, "cdx:onnx:opsets"), "ai.onnx:17");
        assert.strictEqual(getProp(onnx, "cdx:ai:artifactFormat"), "onnx");
        const safetensors = fileFor(inventory, "model.safetensors");
        assert.strictEqual(
          getProp(safetensors, "cdx:safetensors:dtypes"),
          "F16",
        );
        assert.strictEqual(
          getProp(safetensors, "cdx:safetensors:parameterCount"),
          "6",
        );
        assert.ok(!getProp(onnx, "cdx:safetensors:dtypes"));
      });
    });

    it("keeps same-named models of different directories apart", () => {
      withDir((tmpDir) => {
        writeSafetensorsFile(join(tmpDir, "a", "model.safetensors"), {
          w: { dtype: "F16", shape: [2] },
        });
        writeSafetensorsFile(join(tmpDir, "b", "model.safetensors"), {
          w: { dtype: "F32", shape: [2, 2] },
        });
        writeOnnxFile(join(tmpDir, "c", "model.onnx"), validOnnxFields());
        const found = models(collectJsAiInventory(tmpDir, {}));
        assert.strictEqual(found.length, 3);
        assert.strictEqual(
          new Set(found.map((model) => model["bom-ref"])).size,
          3,
        );
        // The downstream purl is built from group and name, so the group
        // carries the directory and the name stays the file stem.
        assert.deepStrictEqual(
          found.map((model) => `${model.group}|${model.name}`).sort(),
          ["local/a|model", "local/b|model", "local/c|model"],
        );
        for (const model of found) {
          assert.strictEqual(
            propValues(model, "cdx:ai:parameterCount").length <= 1,
            true,
          );
          assert.ok(!model["bom-ref"].includes("\\"));
        }
        const again = models(collectJsAiInventory(tmpDir, {}));
        assert.deepStrictEqual(
          again.map((model) => model["bom-ref"]).sort(),
          found.map((model) => model["bom-ref"]).sort(),
        );
      });
    });

    it("attaches every export of a Hub repository to one model", () => {
      withDir((tmpDir) => {
        writeFileSync(
          join(tmpDir, "config.json"),
          JSON.stringify({ _name_or_path: "acme/tiny-bert" }),
        );
        writeSafetensorsFile(join(tmpDir, "model.safetensors"), weights);
        for (const name of [
          "model",
          "model_quantized",
          "model_fp16",
          "decoder_model_merged_q4f16",
        ]) {
          writeOnnxFile(
            join(tmpDir, "onnx", `${name}.onnx`),
            validOnnxFields(),
          );
        }
        const inventory = collectJsAiInventory(tmpDir, {});
        const found = models(inventory);
        assert.strictEqual(found.length, 1);
        const [model] = found;
        assert.strictEqual(model.purl, "pkg:huggingface/acme/tiny-bert");
        assert.deepStrictEqual(
          propValues(model, "cdx:ai:artifactFormat").sort(),
          ["onnx", "safetensors"],
        );
        assert.strictEqual(propValues(model, "cdx:ai:confidence").length, 1);
        assert.strictEqual(getProp(model, "cdx:ai:confidence"), "high");
        assert.strictEqual(edgeOf(inventory, model["bom-ref"]).length, 5);
        const variants = [
          "model",
          "model_quantized",
          "model_fp16",
          "decoder_model_merged_q4f16",
        ].map((name) =>
          getProp(
            fileFor(inventory, `onnx/${name}.onnx`),
            "cdx:ai:artifactVariant",
          ),
        );
        assert.deepStrictEqual(variants, [
          undefined,
          "quantized",
          "fp16",
          "q4f16",
        ]);
      });
    });

    it("does not read a config.json above the scan root", () => {
      withDir((tmpDir) => {
        writeFileSync(
          join(tmpDir, "config.json"),
          JSON.stringify({ _name_or_path: "acme/outside" }),
        );
        const root = join(tmpDir, "repo");
        writeOnnxFile(join(root, "onnx", "model.onnx"), validOnnxFields());
        const found = models(collectJsAiInventory(root, {}));
        assert.strictEqual(found.length, 1);
        assert.strictEqual(found[0].group, "local/onnx");
        assert.strictEqual(found[0].purl, undefined);
      });
    });

    it("keeps one value of each scalar property after a merge", () => {
      withDir((tmpDir) => {
        for (const [directory, shape] of [
          ["a", [2]],
          ["b", [4]],
        ]) {
          mkdirSync(join(tmpDir, directory), { recursive: true });
          writeFileSync(
            join(tmpDir, directory, "config.json"),
            JSON.stringify({ _name_or_path: "acme/shared" }),
          );
          writeSafetensorsFile(join(tmpDir, directory, "model.safetensors"), {
            w: { dtype: "F16", shape },
          });
        }
        const inventory = collectJsAiInventory(tmpDir, {});
        const [model] = models(inventory);
        assert.strictEqual(models(inventory).length, 1);
        // The two files disagree, so the model keeps no count and each file
        // keeps its own.
        assert.strictEqual(
          propValues(model, "cdx:ai:parameterCount").length,
          0,
        );
        assert.strictEqual(propValues(model, "cdx:ai:confidence").length, 1);
        assert.strictEqual(
          getProp(
            fileFor(inventory, "a/model.safetensors"),
            "cdx:safetensors:parameterCount",
          ),
          "2",
        );
      });
    });

    it("lists a file that does not validate without a model", () => {
      withDir((tmpDir) => {
        writeFileSync(join(tmpDir, "text.onnx"), "hello world");
        writeFileSync(join(tmpDir, "tiny.onnx"), Buffer.from([0x08, 0x01]));
        writeRawSafetensors(
          join(tmpDir, "holey.safetensors"),
          {
            a: { dtype: "U8", shape: [2], data_offsets: [0, 2] },
            b: { dtype: "U8", shape: [2], data_offsets: [4, 6] },
          },
          6,
        );
        const inventory = collectJsAiInventory(tmpDir, {});
        assert.strictEqual(models(inventory).length, 0);
        for (const name of ["text.onnx", "tiny.onnx", "holey.safetensors"]) {
          const file = fileFor(inventory, name);
          assert.ok(file, name);
          assert.strictEqual(getProp(file, "cdx:ai:confidence"), "low", name);
          assert.ok(file.tags.includes("unparsed"), name);
          assert.ok(!getProp(file, "cdx:onnx:irVersion"), name);
        }
      });
    });

    it("uses the same dependency direction for every local format", () => {
      withDir((tmpDir) => {
        mkdirSync(join(tmpDir, "pk"));
        writeFileSync(
          join(tmpDir, "pk", "pytorch_model.bin"),
          Buffer.alloc(8192, 1),
        );
        writeSafetensorsFile(join(tmpDir, "st", "model.safetensors"), weights);
        writeOnnxFile(join(tmpDir, "ox", "model.onnx"), validOnnxFields());
        mkdirSync(join(tmpDir, "gg"));
        writeGgufFixture(join(tmpDir, "gg", "tiny-model-Q4_0.gguf"), [
          {
            key: "general.name",
            type: GGUF_METADATA_TYPES.STRING,
            value: "tiny-model",
          },
        ]);
        const inventory = collectJsAiInventory(tmpDir, {});
        const found = models(inventory);
        assert.strictEqual(found.length, 4);
        for (const model of found) {
          const targets = edgeOf(inventory, model["bom-ref"]);
          assert.strictEqual(targets.length, 1, model.name);
          const file = inventory.components.find(
            (component) => component["bom-ref"] === targets[0],
          );
          assert.strictEqual(file.type, "file");
          // No file depends on a model.
          assert.deepStrictEqual(edgeOf(inventory, file["bom-ref"]), []);
        }
      });
    });

    it("records a SHA-256 of each parsed artifact", () => {
      withDir((tmpDir) => {
        writeSafetensorsFile(join(tmpDir, "model.safetensors"), weights);
        writeOnnxFile(join(tmpDir, "model.onnx"), validOnnxFields());
        const inventory = collectJsAiInventory(tmpDir, {});
        for (const name of ["model.safetensors", "model.onnx"]) {
          const file = fileFor(inventory, name);
          assert.strictEqual(file.hashes.length, 1);
          assert.strictEqual(file.hashes[0].alg, "SHA-256");
          assert.strictEqual(
            file.hashes[0].content,
            createHash("sha256")
              .update(readFileSync(join(tmpDir, name)))
              .digest("hex"),
          );
        }
      });
    });

    it("models ONNX external data files as dependencies of the file", () => {
      withDir((tmpDir) => {
        writeOnnxFile(join(tmpDir, "model.onnx"), validOnnxFields());
        writeFileSync(join(tmpDir, "model.onnx_data"), "weights");
        writeFileSync(join(tmpDir, "model.onnx.data_1"), "more");
        writeFileSync(join(tmpDir, "other.onnx_data"), "unrelated");
        const inventory = collectJsAiInventory(tmpDir, {});
        const onnx = fileFor(inventory, "model.onnx");
        assert.strictEqual(getProp(onnx, "cdx:onnx:externalData"), "true");
        assert.strictEqual(
          getProp(onnx, "cdx:onnx:externalDataFileCount"),
          "2",
        );
        const targets = edgeOf(inventory, onnx["bom-ref"]);
        assert.strictEqual(targets.length, 2);
        const sidecar = fileFor(inventory, "model.onnx_data");
        assert.ok(targets.includes(sidecar["bom-ref"]));
        assert.strictEqual(sidecar.hashes.length, 1);
        assert.ok(!fileFor(inventory, "other.onnx_data"));
      });
    });

    it("reports shards that a checkpoint index names but are absent", () => {
      withDir((tmpDir) => {
        const shard = (name) =>
          writeSafetensorsFile(join(tmpDir, name), {
            w: { dtype: "F16", shape: [4] },
          });
        shard("model-1-of-3.safetensors");
        shard("model-2-of-3.safetensors");
        shard("model-3-of-3.safetensors");
        shard("model-extra.safetensors");
        writeFileSync(
          join(tmpDir, "model.safetensors.index.json"),
          JSON.stringify({
            metadata: { total_size: 24 },
            weight_map: {
              a: "model-1-of-3.safetensors",
              b: "model-2-of-3.safetensors",
              c: "model-4-of-4.safetensors",
              d: "../escape.safetensors",
            },
          }),
        );
        const inventory = collectJsAiInventory(tmpDir, {});
        const found = models(inventory);
        const sharded = found.find((model) => model.name === "model");
        assert.ok(sharded);
        assert.strictEqual(
          getProp(sharded, "cdx:safetensors:missingShardCount"),
          "1",
        );
        // model-3-of-3 is present but not in the index; model-extra is a
        // different checkpoint.
        assert.strictEqual(
          getProp(sharded, "cdx:safetensors:unexpectedShardCount"),
          "1",
        );
        assert.ok(!JSON.stringify(inventory).includes("escape"));
      });
    });

    it("cross-checks the index total size against the shards", () => {
      withDir((tmpDir) => {
        for (const name of [
          "model-001-of-002.safetensors",
          "model-002-of-002.safetensors",
        ]) {
          writeSafetensorsFile(join(tmpDir, name), {
            w: { dtype: "F16", shape: [4] },
          });
        }
        const writeIndex = (totalSize) =>
          writeFileSync(
            join(tmpDir, "model.safetensors.index.json"),
            JSON.stringify({
              metadata: { total_size: totalSize },
              weight_map: {
                a: "model-001-of-002.safetensors",
                b: "model-002-of-002.safetensors",
              },
            }),
          );
        writeIndex(16);
        let [model] = models(collectJsAiInventory(tmpDir, {}));
        assert.strictEqual(
          getProp(model, "cdx:safetensors:missingShardCount"),
          "0",
        );
        assert.ok(!getProp(model, "cdx:safetensors:indexSizeMismatch"));
        writeIndex(99);
        [model] = models(collectJsAiInventory(tmpDir, {}));
        assert.strictEqual(
          getProp(model, "cdx:safetensors:indexSizeMismatch"),
          "true",
        );
      });
    });

    it("never copies free-text metadata values into the BOM", () => {
      withDir((tmpDir) => {
        const token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        writeOnnxFile(
          join(tmpDir, "model.onnx"),
          validOnnxFields([
            pbMetadataProp("api_token", token),
            pbMetadataProp("converted_from", token),
          ]),
        );
        writeRawSafetensors(
          join(tmpDir, "model.safetensors"),
          {
            __metadata__: { format: "pt", note: token, other: token },
            w: { dtype: "U8", shape: [1], data_offsets: [0, 1] },
          },
          1,
        );
        const inventory = collectJsAiInventory(tmpDir, {});
        assert.ok(!JSON.stringify(inventory).includes(token));
        const onnx = fileFor(inventory, "model.onnx");
        assert.strictEqual(getProp(onnx, "cdx:onnx:metadataPropsCount"), "2");
        assert.strictEqual(
          getProp(onnx, "cdx:onnx:metadataKeys"),
          "converted_from",
        );
        const safetensors = fileFor(inventory, "model.safetensors");
        assert.strictEqual(
          getProp(safetensors, "cdx:safetensors:format"),
          "pt",
        );
        assert.strictEqual(
          getProp(safetensors, "cdx:safetensors:metadataKeyCount"),
          "3",
        );
      });
    });
  });

  describe("skip-by-directory-name warning", () => {
    const withDir = (callback) => {
      const tmpDir = createTempDir();
      try {
        callback(tmpDir);
      } finally {
        rmSync(tmpDir, { force: true, recursive: true });
      }
    };
    const SDK_SOURCE = [
      'import { createOpenAI } from "@ai-sdk/openai";',
      "export const client = createOpenAI({ apiKey: process.env.OPENAI_API_KEY });",
    ].join("\n");
    const writeSource = (dir) => {
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, "client.js"), SDK_SOURCE);
    };
    const collectWithWarnings = (dir) => {
      const warnings = [];
      const originalWarn = console.warn;
      console.warn = (message) => warnings.push(String(message));
      try {
        collectJsAiInventory(dir, {});
      } finally {
        console.warn = originalWarn;
      }
      return warnings;
    };

    it("warns when the scan root sits under a skipped directory name", () => {
      withDir((tmpDir) => {
        const root = join(tmpDir, "fixtures", "acme");
        writeSource(root);
        const warnings = collectWithWarnings(root);
        const warning = warnings.find((message) =>
          message.includes("fixtures"),
        );
        assert.ok(warning, "expected a warning naming the skipped directory");
        assert.ok(
          warning.includes("scan root"),
          "expected the warning to name the scan root",
        );
        // What the collectors skip stays the same: the inventory is empty.
        const inventory = collectJsAiInventory(root, {});
        assert.deepStrictEqual(inventory.components, []);
      });
    });

    it("warns when the only AI configuration sits under a skipped name", () => {
      withDir((tmpDir) => {
        writeSource(join(tmpDir, "examples", "setup"));
        const warnings = collectWithWarnings(tmpDir);
        const warning = warnings.find((message) =>
          message.includes("examples"),
        );
        assert.ok(warning, "expected a warning naming the skipped directory");
        assert.ok(
          warning.includes(tmpDir),
          "expected the warning to name the scan root",
        );
      });
    });

    it("stays silent when matching files exist outside the skipped trees", () => {
      withDir((tmpDir) => {
        writeSource(join(tmpDir, "src"));
        writeSource(join(tmpDir, "examples", "setup"));
        const warnings = collectWithWarnings(tmpDir);
        assert.ok(
          !warnings.some((message) => message.includes("AI source collectors")),
          "expected no skip warning when unskipped matches exist",
        );
        const inventory = collectJsAiInventory(tmpDir, {});
        assert.ok(
          inventory.components.length + inventory.services.length,
          "expected the unskipped source to produce inventory",
        );
      });
    });

    it("stays silent for a project without skipped directories", () => {
      withDir((tmpDir) => {
        writeSource(tmpDir);
        const warnings = collectWithWarnings(tmpDir);
        assert.strictEqual(warnings.length, 0);
      });
    });
  });

  it("reports every provider an OpenAI-compatible client names, by its host or its name", () => {
    const fixtureDir = join(
      dirname(fileURLToPath(import.meta.url)),
      "..",
      "..",
      "test",
      "data",
      "opencode",
      "acme-sdk-usage",
    );
    const inventory = collectJsAiInventory(fixtureDir, {});
    const groups = new Set(inventory.services.map((service) => service.group));
    for (const group of [
      "anthropic",
      "cerebras",
      "groq",
      "minimax",
      "moonshot",
      "openai",
      "venice",
      "zai",
    ]) {
      assert.ok(groups.has(group), `expected a ${group} service`);
    }
    const models = inventory.components.filter(
      (component) => component.type === "machine-learning-model",
    );
    assert.strictEqual(models.length, 8);
    assert.strictEqual(
      models.filter((model) => model.manufacturer).length,
      8,
      "every model reference names a maker",
    );
    // The base URL the source writes travels as an endpoint; the API keys
    // are environment reads and their names or values never enter the
    // inventory.
    const text = JSON.stringify(inventory);
    assert.ok(!text.includes("Bearer ") && !text.includes("sk-"));
    const minimax = inventory.services.find(
      (service) => service.group === "minimax",
    );
    assert.deepStrictEqual(minimax.endpoints, ["https://api.minimax.io/v1"]);
  });
});

describe("aiCollector on crafted files", () => {
  const collect = (files, collector = collectPythonAiInventory) => {
    const directory = createTempDir();
    try {
      for (const [name, source] of Object.entries(files)) {
        mkdirSync(dirname(join(directory, name)), { recursive: true });
        writeFileSync(join(directory, name), source);
      }
      return collector(directory, {});
    } finally {
      rmSync(directory, { force: true, recursive: true });
    }
  };
  const lines = (count, line) =>
    Array.from({ length: count }, (_, index) => line(index)).join("\n");
  const openAi = "from openai import OpenAI\nclient = OpenAI()\n";
  const call = (model) => `client.chat.completions.create(model=${model})`;

  // The expected number of components shows that the file was read to its end,
  // because one that fails is left out. Work that grows with the square of the
  // input needs well over the bound for each of these. Processor time is measured,
  // because other tests run beside this one.
  const shapes = {
    "aliases of one module": [
      `import ${Array.from({ length: 80000 }, (_, i) => `pickle as p${i}`).join(", ")}\n${"p1.load(f)\n".repeat(40000)}`,
      1,
    ],
    "blanks inside an import": [
      `import a${" ".repeat(400000)}b from "openai"\nmodel = "gpt-4o"\n`,
      1,
      collectJsAiInventory,
    ],
    "braces that never close": [
      `import ${"{".repeat(400000)} from "openai"\nmodel = "gpt-4o"\n`,
      1,
      collectJsAiInventory,
    ],
    "continued import lines": [
      `${"from a import b, \\\n".repeat(200000)}\nmodel = "gpt-4o"\n`,
      1,
    ],
    "models in one call": [
      `f(${'model="xy",'.repeat(20000)} repo_id="a/b")`,
      1,
    ],
    "repositories in one call": [`f(${'repo_id="a/b",'.repeat(20000)})`, 1],
    "clients inside clients": [
      `${"c=OpenAI(api_key=".repeat(40000)}\nmodel = "gpt-4o"\n`,
      1,
    ],
    "a long module name": [
      `import ${"a.".repeat(100000)}b as c\n${'c.y(model="gpt-4o")\n'.repeat(20000)}`,
      1,
    ],
    "a long base URL": [
      `U="https://api.openai.com/${"x".repeat(200000)}"\nmodel = "gpt-4o"\n${"c=OpenAI(base_url=U)\n".repeat(10000)}`,
      1,
    ],
    "files of one repository": [
      lines(
        12000,
        (i) =>
          `"https://huggingface.co/a/b/resolve/main/x.q${i}.gguf" repo_id="a/b"`,
      ),
      1,
    ],
    "a chain of names": [`${"a.".repeat(3000000)}b\nmodel = "gpt-4o"\n`, 1],
  };
  for (const [name, [source, expected, collector]] of Object.entries(shapes)) {
    it(`reads ${name} in time proportional to the size`, () => {
      const started = process.cpuUsage();
      const { components } = collect(
        { [collector ? "a.js" : "a.py"]: source },
        collector,
      );
      assert.ok(process.cpuUsage(started).user < 8_000_000, name);
      assert.strictEqual(components.length, expected);
    });
  }

  it("keeps all models of a mapping file with very many of them", () => {
    const { components } = collect(
      { "prompts/a.yaml": lines(130000, () => "- model: m-x") },
      collectPromptConfigAiInventory,
    );
    assert.ok(components.some(({ name }) => name === "m-x"));
  });

  it("joins the sightings of many models and keeps their files", () => {
    const { components, dependencies, services } = collect(
      {
        "a.ipynb": JSON.stringify({
          cells: [{ cell_type: "code", source: 'model="zz1-x"\n' }],
        }),
        "b.ipynb": JSON.stringify({
          cells: [
            { cell_type: "code", source: `${openAi}${call('"zz1-x"')}\n` },
            { cell_type: "code", source: `${openAi}${call('"zz2-x"')}\n` },
          ],
        }),
      },
      collectNotebookAiInventory,
    );
    const ref = components.find(({ name }) => name === "zz1-x")["bom-ref"];
    assert.strictEqual(
      components.filter(({ name }) => name === "zz1-x").length,
      1,
    );
    const dependsOn = (file) =>
      dependencies.find((dependency) => dependency.ref === `file:${file}`)
        .dependsOn;
    assert.deepStrictEqual(dependsOn("a.ipynb"), [ref]);
    assert.strictEqual(dependsOn("b.ipynb").length, 3);
    assert.ok(dependsOn("b.ipynb").includes(services[0]["bom-ref"]));
  });

  it("gives the line of a name in each file that defines one", () => {
    const { components } = collect({
      "a.py": `import m\nimport n\n${openAi}${call("m.A")}\n${call("n.B")}\n${call("m.C")}\n`,
      "m.py": '\n\nA = "gpt-4o"\n\nC = "gpt-4o-mini"\n',
      "n.py": '\nB = "gpt-4.1"\n',
    });
    const locations = components.flatMap(({ evidence }) =>
      evidence.occurrences.map(({ location }) => location),
    );
    for (const location of ["m.py#L3", "m.py#L5", "n.py#L2"]) {
      assert.ok(locations.includes(location), location);
    }
  });

  it("reads the names of imports that span lines", () => {
    const sources = {
      "from torch import (\n    from_numpy,\n    load as tl,\n)\ntl(f)\n": true,
      "from torch import nn, \\\n  \\\n  load as tl\ntl(f)\n": true,
      "from torch import nn \\\n\n  , load as tl\ntl(f)\n": true,
      "from torch import (nn,\nimport os\nload as tl)\ntl(f)\n": false,
      "from torch import load as tl\ntl(f, weights_only=True)\n": false,
      "import torch as t, numpy as np\nself.t.load(f)\n": true,
      "import numpy as np\nnp.load(f)\n": false,
      "import numpy as np\nnp . load (f, allow_pickle=True)\n": true,
      "import joblib as j\nj.loads(f)\n": false,
      "import pickle as p\np.loads(f)\n": true,
      "import pickle as p\nload(f)\np.load\n": false,
    };
    for (const [source, unsafe] of Object.entries(sources)) {
      assert.strictEqual(
        JSON.stringify(collect({ "a.py": source })).includes(
          "unsafeDeserializationUse",
        ),
        unsafe,
        source,
      );
    }
  });

  it("finds the credential and the endpoint among nested arguments", () => {
    const sources = {
      "OpenAI(a=f(1, [2, 3]), api_key='k', base_url='https://api.groq.com/v1')":
        ["groq", true],
      "OpenAI(http=Client(token='x, y'), b=1)": ["openai", true],
      "OpenAI(api_key='dummy', http=Client(a='(', token='none'))": [
        "openai",
        undefined,
      ],
      "OpenAI(api_key=os.environ['K'])": ["openai", true],
    };
    for (const [source, expected] of Object.entries(sources)) {
      const [service] = collect({
        "a.py": `import os\nfrom openai import OpenAI\nc = ${source}\n`,
      }).services;
      assert.deepStrictEqual(
        [service.group, service.authenticated],
        expected,
        source,
      );
    }
  });

  it("looks up names that every object has like any other name", () => {
    const inventory = collect(
      {
        "a.js":
          'import a from "constructor";\nimport b from "toString";\nmodel = "constructor-x"\n',
      },
      collectJsAiInventory,
    );
    assert.strictEqual(inventory.components.length, 1);
    const [model] = collect({
      "a.py": `${openAi}${call('"constructor"')}\n`,
    }).components;
    assert.strictEqual(
      getProp(model, "cdx:ai:model:catalogStatus"),
      "unconfirmed",
    );
  });

  it("reads the card of a model whatever its tags hold", () => {
    for (const [tags, expected] of [
      ["nlp", ["nlp"]],
      ["\n  a: b", []],
      ["5", [5]],
      ["\n  - a\n  - b", ["a", "b"]],
    ]) {
      const [model] = collect(
        {
          "README.md": `---\nlicense: mit\nmodel_id: a/b\ntags: ${tags}\n---\n`,
        },
        collectHuggingFaceRepoAiInventory,
      ).components;
      assert.deepStrictEqual(model.tags, [
        "ai",
        "huggingface",
        "model-repo",
        ...expected,
      ]);
    }
  });

  it("reads the card of a model whatever its license holds", () => {
    for (const [license, expected] of [
      ["mit", ["MIT"]],
      ["5", []],
      ["{}", []],
      ["[null, {name: 5}]", []],
      ["[{name: Own}]", ["Own"]],
    ]) {
      const [model] = collect(
        {
          "README.md": `---\nmodel_id: a/b\nlibrary_name: x\nlicense: ${license}\n---\n`,
        },
        collectHuggingFaceRepoAiInventory,
      ).components;
      assert.deepStrictEqual(
        (model.licenses ?? []).map(({ license: { id, name } }) => id ?? name),
        expected,
        license,
      );
    }
  });
});
