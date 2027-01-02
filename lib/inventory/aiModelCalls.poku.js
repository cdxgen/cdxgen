import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import {
  collectJsAiInventory,
  collectPythonAiInventory,
} from "./aiCollector.js";
import { isFileReference, modelOfResourceName } from "./aiModelCalls.js";

// The models of a small project, as sorted `group/name` entries.
const modelsOf = (files) => {
  const directory = mkdtempSync(join(tmpdir(), "cdxgen-model-calls-"));
  try {
    for (const [name, source] of Object.entries(files)) {
      const path = join(directory, name);
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, source);
    }
    return [
      ...collectPythonAiInventory(directory, {}).components,
      ...collectJsAiInventory(directory, {}).components,
    ]
      .filter((component) => component.type === "machine-learning-model")
      .map(({ group, name }) =>
        name.startsWith(`${group}/`) ? name : `${group}/${name}`,
      )
      .sort();
  } finally {
    rmSync(directory, { force: true, recursive: true });
  }
};
const python = (source) => modelsOf({ "a.py": source });
const js = (source) => modelsOf({ "a.js": source });

describe("model loaders", () => {
  const loaders = [
    [
      'from faster_whisper import WhisperModel\nM = "large-v3"\nWhisperModel(M)\n',
      ["openai/large-v3", "ai/large-v3", "huggingface/large-v3"],
    ],
    ['from vllm import LLM\nM = "org/m"\nLLM(M)\n', ["org/m"]],
    [
      'import torch\nM = "silero_vad"\ntorch.hub.load("snakers4/silero-vad", M)\n',
      ["ai/silero_vad"],
    ],
    [
      'from langchain.chat_models import init_chat_model\nM = "openai:gpt-4o"\ninit_chat_model(M)\n',
      ["openai/gpt-4o"],
    ],
    [
      'from agents import Agent\nM = "gpt-4o"\nAgent[Context](name="a", model=M)\n',
      ["openai/gpt-4o"],
    ],
    [
      'import litellm\nM = "groq/llama3-8b-8192"\nlitellm.completion(M, [])\n',
      ["groq/llama3-8b-8192"],
    ],
    [
      'from peft import PeftModel\nM = "org/lora"\nPeftModel.from_pretrained(base, M)\n',
      ["org/lora"],
    ],
  ];
  for (const [source, expected] of loaders) {
    it(`reads ${source.split("\n")[2]}`, () => {
      const found = python(source);
      assert.strictEqual(found.length, 1);
      assert.ok(expected.includes(found[0]), found[0]);
    });
  }

  it("does not take a module of the project for a library", () => {
    assert.deepStrictEqual(
      modelsOf({
        "a.py": 'from agents import Agent\nM = "lead"\nAgent(model=M)\n',
        "agents.py": "class Agent:\n    pass\n",
      }),
      [],
    );
  });

  it("leaves out the aliases of a litellm router", () => {
    assert.deepStrictEqual(
      python(
        'from litellm import Router\nr = Router(model_list=[{"model_name": "fast", "litellm_params": {"model": "openai/gpt-4o-mini"}}])\nr.completion(model="fast", messages=[])\n',
      ),
      ["openai/gpt-4o-mini"],
    );
  });
});

describe("values that are no model", () => {
  const openai =
    "from openai import OpenAI\nclient = OpenAI()\nclient.chat.completions.create(model=MODEL, messages=[])\n";
  const sources = {
    "a path": `MODEL = "./models/x"\n${openai}`,
    "a drive path": `MODEL = "C:/models/x"\n${openai}`,
    "a bucket": `MODEL = "s3://bucket/x"\n${openai}`,
    "a saved model":
      'from transformers import AutoModel\nOUT = "out/step-5"\ntrainer.save_model(OUT)\nAutoModel.from_pretrained(OUT)\n',
    "a quoted annotation": 'def f(model: "AsyncModel"):\n    pass\n',
    "a Django model":
      'from django.db import migrations\nmigrations.AddField(model_name="finding", name="x", field=f(settings.AUTH_USER_MODEL))\n',
  };
  for (const [name, source] of Object.entries(sources)) {
    it(`skips ${name}`, () => {
      assert.deepStrictEqual(python(source), []);
    });
  }

  it("skips types, product data and test doubles in JavaScript", () => {
    assert.deepStrictEqual(
      modelsOf({
        "a.ts": 'type P = { model: "gpt-4o" | "gpt-4o-mini" };\n',
        "b.tsx":
          'export const A = () => <Car make="Toyota" model="Corolla" />;\n',
        "c.js": 'export const lamp = { name: "Lamp", model: "lamp.gltf" };\n',
        "d.js": 'export const m = new MockModel({ modelId: "mock-model" });\n',
      }),
      [],
    );
  });

  it("keeps the models of wrappers and of configuration objects", () => {
    assert.deepStrictEqual(python('ask(model="in-house-7", prompt=p)\n'), [
      "ai/in-house-7",
    ]);
    assert.deepStrictEqual(js('export const config = { model: "gpt-4o" };\n'), [
      "openai/gpt-4o",
    ]);
  });

  it("recognises file references and resource names", () => {
    assert.ok(isFileReference("gs://bucket/model"));
    assert.ok(!isFileReference("org/model"));
    assert.strictEqual(
      modelOfResourceName(
        "arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-lite-v1:0",
      ),
      "amazon.nova-lite-v1:0",
    );
    assert.strictEqual(
      modelOfResourceName(
        "arn:aws:bedrock:us-east-1:1:application-inference-profile/abc",
      ),
      undefined,
    );
  });
});

describe("one model in several files", () => {
  it("joins a sighting without a provider to the one that has it", () => {
    assert.deepStrictEqual(
      modelsOf({
        "a.py":
          'from openai import OpenAI\nclient = OpenAI()\nclient.chat.completions.create(model="my-chat", messages=[])\n',
        "b.py": 'def run(model="my-chat"):\n    pass\n',
      }),
      ["openai/my-chat"],
    );
  });

  it("follows imports for two files and never outside the project", () => {
    const use =
      "from openai import OpenAI\nclient = OpenAI()\nclient.chat.completions.create(model=M, messages=[])\n";
    assert.deepStrictEqual(
      modelsOf({
        "pkg/a.py": `from .b import M\n${use}`,
        "pkg/b.py": "from .c import M\n",
        "pkg/c.py": 'M = "gpt-4o"\n',
      }),
      ["openai/gpt-4o"],
    );
    assert.deepStrictEqual(
      modelsOf({
        "a.py": `from .b import M\n${use}`,
        "b.py": "from .a import M\n",
        "c.py": `from ...outside import M\n${use}`,
      }),
      [],
    );
  });
});

describe("crafted sources", () => {
  const openAi = "from openai import OpenAI\nclient = OpenAI()\n";

  it("reads many entries of one dictionary in time proportional to the size", () => {
    const started = process.cpuUsage();
    const source = `x = {${'"litellm_params": 1, '.repeat(40000)}}\n${openAi}client.chat.completions.create(model="gpt-4o")\n`;
    assert.deepStrictEqual(python(source), ["openai/gpt-4o"]);
    assert.ok(process.cpuUsage(started).user < 8_000_000);
  });

  it("keeps the alias of each group of a router apart from its models", () => {
    assert.deepStrictEqual(
      python(
        'from litellm import Router\nr = Router(model_list=[{"model_name": "fast", "litellm_params": {"model": "groq/llama3-8b-8192"}}, {"model_name": "big", "litellm_params": {"model": "openai/gpt-4o"}}])\nr.completion(model="fast", messages=[])\nr.completion(model="big", messages=[])\n',
      ),
      ["groq/llama3-8b-8192", "openai/gpt-4o"],
    );
  });

  it("finds the provider of a request with a very long URL", () => {
    assert.deepStrictEqual(
      python(
        `import requests\nU = "https://api.openai.com/v1/${"x".repeat(5000)}"\nrequests.post(U, json={"model": "gpt-4o"})\n`,
      ),
      ["openai/gpt-4o"],
    );
  });
});
