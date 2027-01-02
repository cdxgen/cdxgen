// Finds the calls of a Python or JavaScript/TypeScript source that are given
// a model, and the names those calls pass. A name counts only as the argument
// of a call that is recognised: a loader of the table below, by the module it
// was imported from, or a client whose SDK the collector knows.

const MODEL_ARGUMENTS = [
  "model",
  "model_name",
  "model_id",
  "modelName",
  "modelId",
];

// Methods only an inference API has, so that a client injected as a parameter
// or imported from another file of the project is recognised too.
const INFERENCE_METHOD =
  /(?:^|\.)(?:chat\.completions\.(?:create|parse|stream)|embeddings\.create)$/u;

// Names sentence-transformers loads from the Hub root. It gives every other
// name without an owner its own organisation (`basic_transformer_models` in
// SentenceTransformer.py).
const HUB_ROOT_MODEL =
  /^(?:albert-|bert-|camembert-base$|ctrl$|distilbert-|distilgpt2$|distilroberta-base$|gpt2(?:$|-)|openai-gpt$|roberta-|t5-|transfo-xl-|xlm-clm-|xlm-mlm-|xlm-roberta-|xlnet-)/u;
const WHISPER_SIZE = /^(?:tiny|base|small|medium|large|turbo)(?:$|[.-])/u;

// A file of weights rather than the name of a model.
const MODEL_FILE = /\.(?:bin|ckpt|gguf|h5|onnx|pth?|safetensors)$/iu;

// Provider ids of LangChain (`_SUPPORTED_PROVIDERS` in chat_models/base.py)
// that differ from the ids used here.
const LANGCHAIN_PROVIDERS = new Map([
  ["azure_openai", "azure-openai"],
  ["bedrock", "aws-bedrock"],
  ["bedrock_converse", "aws-bedrock"],
  ["google_genai", "google"],
  // pydantic_ai spells these with a dash (`infer_model` in models/__init__.py).
  ["google-gla", "google"],
  ["google-vertex", "vertex-ai"],
  ["openai-chat", "openai"],
  ["openai-responses", "openai"],
  ["google_vertexai", "vertex-ai"],
  ["mistralai", "mistral"],
  ["ollama", "ollama"],
]);

const transformersRuntime = { runtime: "transformers" };
const browserTransformers = {
  provider: "huggingface",
  runtime: "transformers.js",
};

/**
 * The calls that take a model from a library, by the module they are imported
 * from. `position` is the offset of the model among the positional arguments,
 * `names` are its keywords, and `hub` marks an argument that is a Hugging Face
 * repository id. `classification` replaces what the collector knows about the
 * module. The signatures were read in the source of each library.
 */
const MODEL_LOADERS = [
  {
    calls: ["SentenceTransformer", "SparseEncoder"],
    classification: transformersRuntime,
    hub: true,
    impliedOwner: "sentence-transformers",
    modules: ["sentence_transformers"],
    names: ["model_name_or_path"],
    position: 0,
  },
  {
    calls: ["CrossEncoder"],
    classification: transformersRuntime,
    hub: true,
    modules: ["sentence_transformers"],
    names: ["model_name_or_path", "model_name"],
    position: 0,
  },
  {
    calls: ["HuggingFaceEmbeddings"],
    classification: { ...transformersRuntime, framework: "langchain" },
    hub: true,
    impliedOwner: "sentence-transformers",
    modules: [
      "langchain_huggingface",
      "langchain_community.embeddings",
      "langchain.embeddings",
    ],
    names: ["model_name", "model"],
  },
  {
    calls: ["WhisperModel"],
    classification: {},
    hub: true,
    modules: ["faster_whisper"],
    names: ["model_size_or_path"],
    position: 0,
    whisper: true,
  },
  {
    calls: ["load_model"],
    classification: {},
    hub: true,
    modules: ["whisper"],
    names: ["name"],
    position: 0,
    whisper: true,
  },
  {
    calls: ["LLM"],
    classification: { runtime: "vllm" },
    hub: true,
    modules: ["vllm"],
    names: ["model"],
    position: 0,
  },
  {
    calls: ["hf_hub_download", "snapshot_download"],
    classification: {},
    hub: true,
    modules: ["huggingface_hub"],
    names: ["repo_id"],
    position: 0,
  },
  {
    // `PeftModel.from_pretrained(model, model_id)` takes the base model first.
    calls: ["from_pretrained"],
    classification: transformersRuntime,
    hub: true,
    modules: ["peft"],
    names: ["model_id"],
    position: 1,
    receiver: /^PeftModel/u,
  },
  {
    calls: ["pipeline"],
    classification: transformersRuntime,
    hub: true,
    modules: ["transformers"],
    names: ["model"],
    position: 1,
  },
  {
    calls: ["pipeline"],
    classification: browserTransformers,
    hub: true,
    modules: ["@huggingface/transformers", "@xenova/transformers"],
    names: [],
    position: 1,
  },
  {
    // `torch.hub.load(repo_or_dir, model)` runs an entry point of a repository.
    calls: ["load"],
    classification: {},
    modules: ["torch.hub"],
    names: ["model"],
    position: 1,
  },
  {
    calls: ["init_chat_model"],
    modules: ["langchain.chat_models"],
    names: ["model"],
    position: 0,
    providerArgument: "model_provider",
  },
  {
    calls: ["init_embeddings"],
    modules: ["langchain.embeddings"],
    names: ["model"],
    position: 0,
    providerArgument: "provider",
  },
  {
    calls: ["initChatModel"],
    modules: ["langchain", "langchain/chat_models/universal"],
    names: [],
    position: 0,
    providerArgument: "modelProvider",
  },
  {
    calls: ["Agent"],
    classification: { framework: "pydantic-ai" },
    modules: ["pydantic_ai"],
    names: ["model"],
    position: 0,
    providerArgument: "provider",
  },
  {
    // The OpenAI Agents SDK, which sends a plain name to OpenAI.
    calls: ["Agent", "RealtimeAgent"],
    classification: { framework: "openai-agents", provider: "openai" },
    modules: ["agents", "@openai/agents"],
    names: ["model"],
  },
  {
    calls: ["LM"],
    classification: { framework: "dspy" },
    modules: ["dspy"],
    names: ["model"],
    position: 0,
  },
  {
    calls: [
      "acompletion",
      "aembedding",
      "aimage_generation",
      "aspeech",
      "atranscription",
      "completion",
      "embedding",
      "speech",
      "transcription",
    ],
    modules: ["litellm"],
    names: ["model"],
    position: 0,
  },
  {
    calls: ["GenerativeModel"],
    modules: ["google.generativeai"],
    names: ["model_name"],
    position: 0,
  },
  {
    calls: ["GenerativeModel"],
    classification: { provider: "vertex-ai" },
    modules: ["vertexai.generative_models", "vertexai.preview"],
    names: ["model_name"],
    position: 0,
  },
];

// `from_pretrained` of any other class follows the Hugging Face convention.
const FROM_PRETRAINED = {
  hub: true,
  names: [
    "pretrained_model_name_or_path",
    "pretrained_model_name",
    "model_name_or_path",
    "model_name",
    "model_id",
    "repo_id",
  ],
  position: 0,
};

// The methods of a Vercel AI SDK provider that take a model id first
// (ProviderV3 in @ai-sdk/provider and OpenAIProvider in @ai-sdk/openai).
const PROVIDER_FACTORY = { names: [], position: 0 };
const PROVIDER_FACTORY_METHODS = new Set([
  "chat",
  "completion",
  "embedding",
  "embeddingModel",
  "image",
  "imageModel",
  "languageModel",
  "messages",
  "reranking",
  "rerankingModel",
  "responses",
  "speech",
  "speechModel",
  "textEmbedding",
  "textEmbeddingModel",
  "transcription",
  "transcriptionModel",
]);

const CLIENT_CALL = { names: MODEL_ARGUMENTS };

// Calls that run the function they are given with the arguments after it.
const RUNS_ARGUMENT = new Set(["partial", "submit", "to_thread"]);

// Calls that send an HTTP request, and the path of a request to a model.
const REQUEST_CALL = /^(?:fetch|post|request|stream)$/u;
const MODEL_ENDPOINT =
  /\/v\d+(?:beta\d*)?\/(?:audio\/\w+|chat\/completions|completions|embeddings|images\/\w+|messages|rerank|responses)\b|\/api\/(?:chat|embed|embeddings|generate)\b/u;
// Entries next to `model` that only the body of such a request has.
const BODY_KEYS = ["messages"];
const ENDPOINT_BODY_KEYS = ["input", "prompt"];

// Skip the type arguments of `Agent[Context](` and `new Agent<Context>(`.
const beforeTypeArguments = (
  { language, masked, partnerOf, previousCode },
  index,
) => {
  const { skeleton } = masked;
  if (language === "python") {
    return skeleton[index] === "]" && partnerOf(index) >= 0
      ? previousCode(partnerOf(index) - 1)
      : index;
  }
  const typed =
    skeleton[index] === ">"
      ? skeleton
          .slice(Math.max(0, index - 200), index + 1)
          .match(/<[^<>()=;]*>$/u)
      : undefined;
  return typed ? previousCode(index - typed[0].length) : index;
};

/**
 * Read the callee in front of an opening parenthesis: its dotted names, and
 * the call it continues, as in `OpenAI().chat.completions.create(`.
 *
 * @param {Object} structure Index from createSourceStructure
 * @param {number} open Offset of the parenthesis
 * @returns {{ inner?: number, segments: string[], start: number }|undefined}
 *   Callee, with the parenthesis of the call it continues as `inner`
 */
export const calleeBefore = (structure, open) => {
  const { masked, partnerOf, previousCode, wordEndingAt } = structure;
  const { skeleton } = masked;
  const segments = [];
  let index = beforeTypeArguments(structure, previousCode(open - 1));
  let start = open;
  while (segments.length < 12) {
    const { start: wordStart, word } = wordEndingAt(index);
    if (!word || /^\d/u.test(word)) {
      return undefined;
    }
    segments.unshift(word);
    start = wordStart;
    index = previousCode(wordStart - 1);
    if (skeleton[index] !== ".") {
      return { segments, start };
    }
    index = previousCode(index - 1);
    if (skeleton[index] === "?" || skeleton[index] === "!") {
      index = previousCode(index - 1);
    }
    if (skeleton[index] === ")") {
      let inner = partnerOf(index);
      // `(new OpenAI()).chat` wraps the call in a pair of its own.
      const wrapped = previousCode(index - 1);
      if (
        skeleton[wrapped] === ")" &&
        !/[\w$]/u.test(skeleton[previousCode(inner - 1)] || "")
      ) {
        inner = partnerOf(wrapped);
      }
      return inner >= 0 ? { inner, segments, start } : undefined;
    }
  }
  return undefined;
};

// The full name of an imported callee, such as
// `google.generativeai.GenerativeModel`.
const qualifiedName = (segments, bindings) => {
  const binding = bindings.get(segments[0]);
  if (!binding?.module) {
    return undefined;
  }
  let rest = segments.slice(1);
  if (binding.imported && !["*", "default"].includes(binding.imported)) {
    rest.unshift(binding.imported);
  } else if (!binding.imported && binding.module.includes(".")) {
    // `import google.generativeai` binds `google` and is used in full.
    const parts = binding.module.split(".");
    if (
      binding.local === parts[0] &&
      parts.every((part, position) => segments[position] === part)
    ) {
      rest = segments.slice(parts.length);
    }
  }
  return { module: binding.module, path: rest };
};

const loaderFor = (segments, context) => {
  const { bindings } = context;
  const qualified = qualifiedName(segments, bindings);
  if (!qualified?.path.length) {
    return undefined;
  }
  const { module, path } = qualified;
  const full = [module, ...path].join(".");
  const found = MODEL_LOADERS.find(
    (loader) =>
      loader.calls.includes(path.at(-1)) &&
      loader.modules.some((name) => full.startsWith(`${name}.`)) &&
      (!loader.receiver || loader.receiver.test(path.at(-2) ?? "")),
  );
  // A module of the project can have the name of a library, such as `agents`.
  return found && !context.isProjectModule?.(bindings.get(segments[0]))
    ? found
    : undefined;
};

// Whether a callee is a provider of the Vercel AI SDK, or one of its methods.
const isProviderFactory = (segments, context) => {
  const [root, method, ...rest] = segments;
  if (rest.length || (method && !PROVIDER_FACTORY_METHODS.has(method))) {
    return false;
  }
  if (context.factoryNames.has(root)) {
    return true;
  }
  const binding = context.bindings.get(root);
  return Boolean(
    binding?.module?.startsWith("@ai-sdk/") &&
      !/^(?:create|use)?[A-Z]/u.test(binding.imported ?? "") &&
      context.classify(segments, 0)?.provider,
  );
};

// What a call is, and where it takes its model: undefined for any call that
// is not known to use one.
const recognise = (callee, context, open) => {
  const { inner, segments, start } = callee;
  if (open !== undefined && RUNS_ARGUMENT.has(segments.at(-1))) {
    return recogniseArgument(open, context);
  }
  if (inner === undefined) {
    const loader = loaderFor(segments, context);
    if (loader) {
      return {
        ...loader,
        classification:
          loader.classification ?? context.classify(segments, start) ?? {},
      };
    }
    if (isProviderFactory(segments, context)) {
      return {
        ...PROVIDER_FACTORY,
        classification: context.classify(segments, start),
      };
    }
    if (segments.at(-1) === "from_pretrained" && segments.length > 1) {
      return {
        ...FROM_PRETRAINED,
        classification: context.classifyReceiver(segments.slice(0, -1), start),
      };
    }
  }
  const classification =
    inner === undefined
      ? context.classify(segments, start)
      : classifyInnerCall(inner, context);
  return classification || INFERENCE_METHOD.test(segments.join("."))
    ? { ...CLIENT_CALL, classification }
    : undefined;
};

// What `functools.partial(client.chat.completions.create, model=M)` calls.
const recogniseArgument = (open, context) => {
  const first = context.resolver.items(open)[0];
  const text = first
    ? context.structure.masked.skeleton.slice(first.start, first.end)
    : "";
  if (first?.name || !/^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*){0,8}$/u.test(text)) {
    return undefined;
  }
  const call = recognise(
    { segments: text.split("."), start: first.start },
    context,
  );
  return call ? { ...call, position: undefined } : undefined;
};

// The client an inline call makes, such as `OpenAI()` or
// `client.with_options(timeout=5)`.
const classifyInnerCall = (open, context) => {
  let inner = open;
  for (let depth = 0; inner !== undefined && depth < 8; depth += 1) {
    const callee = calleeBefore(context.structure, inner);
    if (!callee) {
      return undefined;
    }
    if (callee.inner === undefined) {
      return context.classify(callee.segments, callee.start);
    }
    inner = callee.inner;
  }
  return undefined;
};

// The expressions a call passes as its model.
const modelArguments = (open, call, context) => {
  const { resolver, structure } = context;
  const args = resolver.items(open);
  const python = structure.language === "python";
  const found = [];
  const add = (item, strings, at) => {
    found.push(...strings.map((string) => ({ ...string, at: at ?? item.at })));
  };
  const named = args.find((item) => call.names.includes(item.name));
  if (named) {
    add(
      named,
      resolver.stringsOf(named.start, named.end),
      structure.previousCode(named.start - 1),
    );
    return found;
  }
  const positional = args.findIndex((item) => item.spread || item.name);
  const plain = positional === -1 ? args : args.slice(0, positional);
  if (call.position !== undefined && plain[call.position]) {
    const item = plain[call.position];
    add(item, resolver.stringsOf(item.start, item.end), item.start);
    return found;
  }
  // `**options` in Python, and the options object in JavaScript.
  const objects = python
    ? args.filter((item) => item.spread)
    : args.slice(0, 2).filter((item) => !item.spread);
  for (const item of objects) {
    for (const name of call.names) {
      const strings = resolver.stringsOfMember(item.start, item.end, name);
      if (strings.length) {
        add(item, strings, memberOffset(item, name, context));
        break;
      }
    }
  }
  return found;
};

// Where an options object names the model, when it is written in the call.
const memberOffset = (item, name, { resolver, structure }) => {
  const entry =
    structure.masked.skeleton[item.start] === "{"
      ? resolver.items(item.start).find((candidate) => candidate.name === name)
      : undefined;
  return entry?.start ?? item.start;
};

/**
 * The model an Amazon Resource Name names, or the value itself when it is no
 * resource name.
 *
 * @param {string} value Value of a model argument
 * @returns {string|undefined} Model id; undefined for a resource, such as an
 *   application inference profile, that hides which model it runs
 */
export const modelOfResourceName = (value) =>
  value.startsWith("arn:")
    ? value.match(/:(?:foundation-model|inference-profile)\/([^/]+)$/u)?.[1]
    : value;

/**
 * Whether a value is a path or an address of a file and no model name.
 *
 * @param {string} value Value of a model argument
 * @returns {boolean} true for `C:/models/x`, `s3://bucket/x` or `lamp.gltf`
 */
export const isFileReference = (value) =>
  /^[A-Za-z]:[\\/]/u.test(value) ||
  /^(?:abfss?|dbfs|file|gs|s3a?):\/\//iu.test(value) ||
  /\.(?:3ds|dae|fbx|glb|gltf|obj|stl|usdz?)$/iu.test(value);

// How much of a value is looked at. Many calls can share one constant, and no
// name or resource name of a model comes near this length.
const MAX_VALUE_LENGTH = 2048;

const isModelName = (value, hub) =>
  value &&
  value.length <= MAX_VALUE_LENGTH &&
  !value.includes("://") &&
  !isFileReference(value) &&
  !(hub && (MODEL_FILE.test(value) || value.split("/").length > 2));

// The provider that `init_chat_model("openai:gpt-4o")` or its
// `model_provider` argument names.
const withProviderPrefix = (sighting, open, call, context) => {
  const named = context.resolver
    .items(open)
    .find((item) => item.name === call.providerArgument);
  const colon = named ? -1 : sighting.value.indexOf(":");
  const name = named
    ? context.resolver.unquoted(named.start, named.end)
    : sighting.value.slice(0, Math.max(colon, 0));
  const provider =
    name && (LANGCHAIN_PROVIDERS.get(name) ?? context.providerByName(name));
  return provider
    ? {
        ...sighting,
        classification: { ...sighting.classification, provider },
        value: sighting.value.slice(colon + 1),
      }
    : sighting;
};

const describeSighting = (string, open, call, context) => {
  let sighting = {
    classification: call.classification,
    index: string.at,
    kind: "call",
    origin: string.origin,
    source: string.source,
    value: modelOfResourceName(string.value) ?? "",
    valueIndex: string.valueIndex,
  };
  if (call.providerArgument) {
    sighting = withProviderPrefix(sighting, open, call, context);
  }
  const bare = !sighting.value.includes("/");
  if (
    call.impliedOwner &&
    bare &&
    !HUB_ROOT_MODEL.test(sighting.value.toLowerCase())
  ) {
    sighting.value = `${call.impliedOwner}/${sighting.value}`;
  }
  if (call.whisper && bare && WHISPER_SIZE.test(sighting.value)) {
    sighting.modelCreator = "openai";
    sighting.modelFamily = "whisper";
  }
  const type = call.names.includes("repo_id")
    ? context.resolver.items(open).find((item) => item.name === "repo_type")
    : undefined;
  const assetType = type && context.resolver.unquoted(type.start, type.end);
  if (assetType === "dataset" || assetType === "space") {
    sighting.assetType = assetType;
  }
  return sighting;
};

// Words in front of a parenthesis that is no call of a function.
const DECLARATION = /(?:^|[^\w$.])(?:class|def|function)\s+$/u;

// The range of an expression without the call that turns it into text, as in
// `JSON.stringify(body)` and `json.dumps(body)`.
const withoutSerializer = (item, { resolver, structure }) => {
  const { skeleton } = structure.masked;
  const call = skeleton
    .slice(item.start, Math.min(item.end, item.start + 60))
    .match(/^(?:JSON\s*\.\s*stringify|json\s*\.\s*dumps)\s*\(/u);
  return call ? resolver.items(item.start + call[0].length - 1)[0] : item;
};

// The URL and the body of a call that sends an HTTP request.
const requestParts = (open, context) => {
  const { resolver, structure } = context;
  const args = resolver.items(open);
  const named = (names) => args.find((item) => names.includes(item.name));
  const plain = args.filter((item) => !item.name && !item.spread);
  if (structure.language === "python") {
    return {
      body: named(["json", "data", "content"]),
      urls: [named(["url"]), ...plain.slice(0, 2)].filter(Boolean),
    };
  }
  const options = plain[1];
  const body =
    options && structure.masked.skeleton[options.start] === "{"
      ? resolver.items(options.start).find((item) => item.name === "body")
      : undefined;
  return { body: body ?? options, urls: plain.slice(0, 1) };
};

// The models that an HTTP request to the endpoint of a model names in its
// body. The endpoint is a host the collector knows, or a path that inference
// servers share.
const requestModels = (open, context) => {
  const { resolver, structure } = context;
  const { body, urls } = requestParts(open, context);
  const range = body && withoutSerializer(body, context);
  if (!range || !urls.length) {
    return [];
  }
  const endpoints = urls.flatMap((url) => [
    structure.masked.code.slice(url.start, Math.min(url.end, url.start + 400)),
    ...resolver
      .stringsOf(url.start, url.end)
      .map((string) => string.value.slice(0, MAX_VALUE_LENGTH)),
  ]);
  const classification = endpoints
    .map((endpoint) => context.classifyEndpoint(endpoint))
    .find(Boolean);
  if (!classification && !endpoints.some((url) => MODEL_ENDPOINT.test(url))) {
    return [];
  }
  const at = memberOffset(range, "model", context);
  return resolver
    .stringsOfMember(range.start, range.end, "model")
    .filter((string) => isModelName(string.value))
    .map((string) =>
      describeSighting(
        { ...string, at },
        open,
        { ...CLIENT_CALL, classification },
        context,
      ),
    );
};

// Objects that hold the parameters of a model call although no call that is
// recognised takes them: a request body kept in a variable, a line of a batch
// file, an entry of the model list of a litellm router.
const parameterObjects = (context) => {
  const { resolver, structure } = context;
  const { code, skeleton } = structure.masked;
  const objects = [];
  const keys = MODEL_ENDPOINT.test(code)
    ? [...BODY_KEYS, ...ENDPOINT_BODY_KEYS]
    : BODY_KEYS;
  const seen = new Set();
  for (const match of code.matchAll(/(?<![\w$.])model["']?\s*[:=,}]/gu)) {
    const open = structure.enclosingOpen(match.index);
    if (open < 0 || seen.has(open)) {
      continue;
    }
    seen.add(open);
    const dict =
      skeleton[open] === "(" &&
      structure.language === "python" &&
      structure.wordEndingAt(open - 1).word === "dict";
    if (skeleton[open] !== "{" && !dict) {
      continue;
    }
    const entries = resolver.items(open);
    const model = entries.find((entry) => entry.name === "model");
    const routed = /litellm_params["']\s*:\s*$/u.test(
      code.slice(Math.max(0, open - 24), open),
    );
    if (
      model &&
      (routed || entries.some((entry) => keys.includes(entry.name)))
    ) {
      objects.push({ model, open });
    }
  }
  return objects;
};

const objectModels = (context, reported) =>
  parameterObjects(context).flatMap(({ model, open }) =>
    context.resolver
      .stringsOf(model.start, model.end)
      .filter(
        (string) =>
          isModelName(string.value) &&
          !reported.has(string.valueIndex ?? string.value),
      )
      .map((string) =>
        describeSighting(
          { ...string, at: model.start },
          open,
          CLIENT_CALL,
          context,
        ),
      ),
  );

// The names a litellm router gives to groups of models, which its callers
// pass as `model` although they are not models.
const routerAliases = ({ resolver, structure }) => {
  const { code } = structure.masked;
  const aliases = new Set();
  const entries = new Set();
  for (const match of code.matchAll(/["']litellm_params["']\s*:/gu)) {
    entries.add(structure.enclosingOpen(match.index));
  }
  for (const open of entries) {
    const alias = (open < 0 ? [] : resolver.items(open)).find(
      (item) => item.name === "model_name",
    );
    const name = alias && resolver.unquoted(alias.start, alias.end);
    if (name) {
      aliases.add(name);
    }
  }
  return aliases;
};

// Paths this file writes a model to, which are not names of published models.
const savedPaths = (open, context) => {
  const { resolver } = context;
  const args = resolver.items(open);
  const target =
    args.find((item) => ["output_dir", "save_directory"].includes(item.name)) ??
    (args[0]?.name || args[0]?.spread ? undefined : args[0]);
  return target
    ? resolver.stringsOf(target.start, target.end).map((string) => string.value)
    : [];
};

/**
 * Find the models that the recognised calls of a source name.
 *
 * @param {Object} options Options
 * @param {Object} options.structure Index from createSourceStructure
 * @param {Object} options.resolver Resolver of the same source, from
 *   createModelReferenceResolver
 * @param {Map<string, Object>} options.bindings Names the file imports
 * @param {Set<string>} options.factoryNames Variables that hold a Vercel AI
 *   SDK provider
 * @param {(segments: string[], index: number) => Object|undefined} options.classify
 *   What the collector knows about a callee
 * @param {(segments: string[], index: number) => Object|undefined} options.classifyReceiver
 *   The same for the receiver of `from_pretrained`
 * @param {(url: string) => Object|undefined} options.classifyEndpoint The same
 *   for the URL of an HTTP request
 * @param {(binding: Object) => boolean} [options.isProjectModule] Whether an
 *   import comes from a file of the project and not from a library
 * @param {(name: string) => string|undefined} options.providerByName Provider
 *   id of a name that LangChain uses
 * @returns {{ aliases: Set<string>, sightings: { classification?: Object, index: number, kind: string, source: string, value: string, valueIndex?: number, assetType?: string, modelCreator?: string, modelFamily?: string }[] }}
 *   One sighting for each call and model, and the names that stand for a
 *   group of models
 */
export const scanModelCalls = (options) => {
  const { structure } = options;
  const { skeleton } = structure.masked;
  const context = options;
  const aliases = routerAliases(context);
  const saved = new Set();
  const sightings = [];
  const add = (sighting) => {
    if (sighting.value && !aliases.has(sighting.value)) {
      sightings.push(sighting);
    }
  };
  for (const open of structure.opens) {
    if (skeleton[open] !== "(" || structure.partnerOf(open) < 0) {
      continue;
    }
    const callee = calleeBefore(structure, open);
    if (
      !callee ||
      DECLARATION.test(
        skeleton.slice(Math.max(0, callee.start - 12), callee.start),
      )
    ) {
      continue;
    }
    const last = callee.segments.at(-1);
    if (/^(?:save_model|save_pretrained|TrainingArguments)$/u.test(last)) {
      for (const path of savedPaths(open, context)) {
        saved.add(path);
      }
      continue;
    }
    const call = recognise(callee, context, open);
    if (call) {
      for (const string of modelArguments(open, call, context)) {
        if (isModelName(string.value, call.hub)) {
          add({
            ...describeSighting(string, open, call, context),
            hub: call.hub,
          });
        }
      }
    }
    if (REQUEST_CALL.test(last)) {
      requestModels(open, context).forEach(add);
    }
  }
  const reported = new Set(
    sightings.map((sighting) => sighting.valueIndex ?? sighting.value),
  );
  objectModels(context, reported).forEach(add);
  return {
    aliases,
    sightings: sightings.filter(
      (sighting) => !(sighting.hub && saved.has(sighting.value)),
    ),
  };
};
