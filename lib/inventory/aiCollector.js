import { createHash } from "node:crypto";
import {
  closeSync,
  existsSync,
  lstatSync,
  readdirSync,
  readSync,
  realpathSync,
  statSync,
} from "node:fs";
import { basename, dirname, extname, join, relative, win32 } from "node:path";

import {
  hashRegularFile,
  openRegularFile,
  readRegularTextFile,
  readScanFileText,
  realPathWithin,
} from "../core/boundedFile.js";
import { getAllFiles } from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import {
  sanitizeBomEndpointUrl,
  sanitizeBomPropertyValue,
  sanitizeBomUrl,
  sanitizeStructuredValueForBom,
} from "../core/propertySanitizer.js";
import { scalarText } from "../core/scalar.js";
import {
  ggufFileTypeName,
  parseGgufFilename,
  readGgufMetadata,
} from "../parsers/gguf.js";
import {
  createHuggingFaceDatasetReference,
  createHuggingFaceModelCard,
  createHuggingFacePedigree,
  HUGGING_FACE_ADAPTER_PATTERNS,
  HUGGING_FACE_CONFIG_PATTERNS,
  HUGGING_FACE_MODEL_CARD_PATTERNS,
  hasHuggingFaceCardSignals,
  parseHuggingFaceReadmeFrontmatter,
  repoIdFromFixtureDirectory,
} from "../parsers/huggingfaceManifest.js";
import {
  normalizeHuggingFaceReference,
  quantizationValueFromConfig,
  repositoryUrlForHuggingFaceAssetType,
  toHuggingFaceAssetUrl,
  toHuggingFacePurl,
  toHuggingFaceSupplier,
} from "../parsers/huggingfaceUtils.js";
import { parseOllamaModelfile } from "../parsers/ollama.js";
import { readOnnxHeader } from "../parsers/onnx.js";
import { inspectSafetensors } from "../parsers/safetensors.js";
import {
  detectAiModelVariants,
  normalizeDetectedVariants,
} from "./aiModelVariants.js";
import {
  modelCreatorEntity,
  modelCreatorFromOrganization,
  resolveModelCreator,
  splitModelReference,
} from "./aiProviders.js";
import { isCodeAt, maskLanguageForPath, maskSource } from "./aiSourceMask.js";
import { getLicenses } from "./spdx.js";

// -----------------------------------------------------------------------------
// Section: source patterns, provider fingerprints, and low-level constants
// -----------------------------------------------------------------------------

const JS_SOURCE_PATTERNS = ["**/*.{js,jsx,cjs,mjs,ts,tsx,mts,cts,vue,svelte}"];
const PYTHON_SOURCE_PATTERNS = ["**/*.{py,pyw}"];
const NOTEBOOK_SOURCE_PATTERNS = ["**/*.ipynb"];
const SHELL_WRAPPER_PATTERNS = ["**/*.{sh,bash,zsh,command}"];
const PROMPT_CONFIG_PATTERNS = [
  "**/*.{prompt,prompt.txt,prompt.md}",
  "**/{prompt,prompts,agents,ai,assistant,instructions}/**/*.{md,txt,json,jsonc,yaml,yml,toml}",
  "**/*{prompt,prompts,instruction,instructions,assistant,system,persona,agent,model}*.{md,txt,json,jsonc,yaml,yml,toml}",
];
const MODEFILE_PATTERNS = ["Modelfile", "**/Modelfile", "**/Modelfile.*"];
const GGUF_PATTERNS = ["**/*.gguf"];
const SAFETENSORS_PATTERNS = ["**/*.safetensors"];
const ONNX_PATTERNS = ["**/*.onnx"];
// Pickle-based artifacts. Loading these executes arbitrary code, so they
// are inventoried and flagged rather than parsed. The extensions `.pkl`,
// `.pickle`, `.joblib`, `.pt` and `.ckpt` denote pickle containers by
// convention and are flagged by extension alone: the former gate requiring
// a model-like basename and at least MIN_PICKLE_MODEL_BYTES bytes dropped
// small legitimate checkpoints and adapters, and a path-configuration shim
// never uses these extensions. Two extensions stay corroborated: `.pth` is
// shared with Python path-configuration shims, so it needs pickle or zip
// magic bytes, and `.bin` is a generic extension, so it keeps the
// model-like name and size gate documented at its use site.
const PICKLE_MODEL_PATTERNS = ["**/*.{pkl,pickle,joblib,pth,pt,ckpt,bin}"];
const PICKLE_BY_EXTENSION = new Set([
  ".ckpt",
  ".joblib",
  ".pkl",
  ".pickle",
  ".pt",
]);
const PYTORCH_PICKLE_EXTENSIONS = new Set([".bin", ".ckpt", ".pt", ".pth"]);
// Directories whose contents are never real model artifacts. Filtering these
// keeps the expensive `**/*.bin` walk from surfacing dependency payloads.
const MODEL_ARTIFACT_IGNORE_DIRS = [
  "site-packages",
  "node_modules",
  "vendor",
  "dist-packages",
  ".venv",
  "venv",
];
// A real checkpoint is not a few bytes. Anything smaller is a shim or stub.
const MIN_PICKLE_MODEL_BYTES = 4096;

/**
 * Whether a discovered artifact path sits inside a dependency payload
 * directory. Weights vendored under a dependency tree belong to that
 * dependency, not to the project being scanned.
 *
 * @param {string} filePath Discovered file path
 * @returns {boolean} true when the path should be skipped
 */
const isVendoredArtifactPath = (filePath) => {
  const normalized = String(filePath).replaceAll("\\", "/");
  return MODEL_ARTIFACT_IGNORE_DIRS.some((segment) =>
    normalized.includes(`/${segment}/`),
  );
};
// Trees a source scan skips below the scan root: the dependency payload
// directories above plus build output and vendored third-party code.
const SOURCE_VENDORED_DIRS = new Set([
  ...MODEL_ARTIFACT_IGNORE_DIRS,
  ".nox",
  ".tox",
  "__pypackages__",
  "bower_components",
  "build",
  "third_party",
]);
const virtualEnvironmentCache = new Map();

// A directory holding pyvenv.cfg is a Python virtual environment and one
// holding conda-meta is a conda environment, whatever it is called.
const isVirtualEnvironmentDirectory = (directoryPath) => {
  if (!virtualEnvironmentCache.has(directoryPath)) {
    virtualEnvironmentCache.set(
      directoryPath,
      existsSync(join(directoryPath, "pyvenv.cfg")) ||
        existsSync(join(directoryPath, "conda-meta")),
    );
  }
  return virtualEnvironmentCache.get(directoryPath);
};

/**
 * Whether a source file sits inside a dependency or build tree below the
 * scan root: a vendored directory, a virtual environment under any name, or
 * site-packages at any depth. The scan root itself and the directories above
 * it never count, so scanning a project that lives under a path such as
 * `/home/u/build/app` still reads it.
 *
 * @param {string} filePath Source file
 * @param {string} discoveryPath Scan root
 * @returns {boolean} true when the file belongs to a dependency or a build
 */
const isVendoredSourcePath = (filePath, discoveryPath) => {
  const relativePath = relative(discoveryPath, filePath).replaceAll("\\", "/");
  if (!relativePath || relativePath.startsWith("..")) {
    return false;
  }
  const segments = relativePath.split("/").slice(0, -1);
  let directoryPath = discoveryPath;
  for (const segment of segments) {
    if (SOURCE_VENDORED_DIRS.has(segment)) {
      return true;
    }
    directoryPath = join(directoryPath, segment);
    if (isVirtualEnvironmentDirectory(directoryPath)) {
      return true;
    }
  }
  return false;
};
const GGUF_MIN_ALIGNMENT = 4;
const GGUF_MAX_ALIGNMENT = 1024 * 1024;
// Tested against full paths. The config exceptions follow IGNORE_FILE_PATTERN
// in analyzer.js, with the app exception anchored to a path separator instead
// of the start of a file name.
const IGNORE_SOURCE_FILE_PATTERN =
  /(^|\/|\\)(__tests__|fixtures?|examples?|samples?)($|\/|\\)|(^|\/|\\)(test|spec|mock|setup-jest|conftest|sitecustomize)\.([cm]?[jt]sx?|py)$|(?<!vite\.|vue\.|svelte\.|astro\.|(?:^|\/|\\)app\.)(conf|config)\.[cm]?[jt]sx?$/iu;
const HOST_PROVIDER_PATTERNS = [
  ["openai", /(?:^|\.)openai\.com$/iu],
  ["anthropic", /(?:^|\.)anthropic\.com$/iu],
  // Only the Gemini API host. Other googleapis.com hosts serve Cloud Storage,
  // Vertex AI (matched below) and unrelated Google APIs.
  ["google", /(?:^|\.)generativelanguage\.googleapis\.com$/iu],
  ["azure-openai", /(?:^|\.)openai\.azure\.com$/iu],
  ["huggingface", /(?:^|\.)huggingface\.co$/iu],
  ["mistral", /(?:^|\.)mistral\.ai$/iu],
  ["cohere", /(?:^|\.)cohere\.ai$/iu],
  ["deepseek", /(?:^|\.)deepseek\.com$/iu],
  ["groq", /(?:^|\.)groq\.com$/iu],
  ["fireworks", /(?:^|\.)fireworks\.ai$/iu],
  ["together", /(?:^|\.)together\.xyz$/iu],
  ["replicate", /(?:^|\.)replicate\.com$/iu],
  ["perplexity", /(?:^|\.)perplexity\.ai$/iu],
  // Regional Vertex AI endpoints join the region with a hyphen, as in
  // us-central1-aiplatform.googleapis.com.
  ["vertex-ai", /(?:^|[.-])aiplatform\.googleapis\.com$/iu],
  ["xai", /(?:^|\.)x\.ai$/iu],
  [
    "aws-bedrock",
    /(?:^|\.)bedrock(?:-runtime)?(?:\.[a-z0-9-]+)?\.amazonaws\.com$/iu,
  ],
  ["openrouter", /(?:^|\.)openrouter\.ai$/iu],
  ["cerebras", /(?:^|\.)cerebras\.ai$/iu],
  ["sambanova", /(?:^|\.)sambanova\.ai$/iu],
  ["moonshot", /(?:^|\.)moonshot\.(?:cn|ai)$/iu],
  ["zhipu", /(?:^|\.)bigmodel\.cn$/iu],
  ["dashscope", /(?:^|\.)dashscope(?:-intl)?\.aliyuncs\.com$/iu],
  ["nvidia-nim", /(?:^|\.)api\.nvidia\.com$/iu],
  ["baseten", /(?:^|\.)baseten\.co$/iu],
  ["novita", /(?:^|\.)novita\.ai$/iu],
  ["deepinfra", /(?:^|\.)deepinfra\.com$/iu],
  ["ollama", /(?:^|\.)ollama\.com$/iu],
];
// Local inference servers are distinguished by their conventional loopback
// port rather than by hostname, since they all bind to localhost. When the
// port is unknown, the endpoint is labeled `local-inference` and marked for
// review instead of being guessed as any single tool.
const LOCAL_INFERENCE_PORTS = new Map([
  ["1234", "lm-studio"],
  ["8000", "vllm"],
  ["8080", "llamafile"],
  ["1337", "jan"],
  ["4891", "gpt4all"],
  ["11434", "ollama"],
]);
// Hosted providers and the canonical API base each one serves. The table is
// deliberately limited to bases that are stable across tenants and regions:
// a provider whose endpoint depends on a tenant or region (Azure OpenAI,
// Bedrock, Vertex AI) carries its product page as the provider URL and no
// endpoint, rather than an invented host. Local runtimes are absent here by
// design, so they never gain a remote endpoint or trust-boundary flag.
// Hugging Face is also absent: its hosted endpoint is per model, and a
// transformers pipeline runs the model locally under the same provider id.
const AI_PROVIDER_PROFILES = new Map([
  [
    "anthropic",
    {
      endpoint: "https://api.anthropic.com/v1",
      url: "https://api.anthropic.com/v1",
    },
  ],
  ["aws-bedrock", { url: "https://aws.amazon.com/bedrock/" }],
  [
    "azure-openai",
    { url: "https://azure.microsoft.com/products/ai-services/openai-service" },
  ],
  [
    "cerebras",
    {
      endpoint: "https://api.cerebras.ai/v1",
      url: "https://api.cerebras.ai/v1",
    },
  ],
  [
    "cohere",
    { endpoint: "https://api.cohere.ai", url: "https://api.cohere.ai" },
  ],
  [
    "deepseek",
    { endpoint: "https://api.deepseek.com", url: "https://api.deepseek.com" },
  ],
  [
    "fireworks",
    {
      endpoint: "https://api.fireworks.ai/inference/v1",
      url: "https://api.fireworks.ai/inference/v1",
    },
  ],
  [
    "google",
    {
      endpoint: "https://generativelanguage.googleapis.com/v1beta",
      url: "https://generativelanguage.googleapis.com/v1beta",
    },
  ],
  [
    "groq",
    {
      endpoint: "https://api.groq.com/openai/v1",
      url: "https://api.groq.com/openai/v1",
    },
  ],
  [
    "mistral",
    { endpoint: "https://api.mistral.ai/v1", url: "https://api.mistral.ai/v1" },
  ],
  [
    "nvidia-nim",
    {
      endpoint: "https://integrate.api.nvidia.com/v1",
      url: "https://integrate.api.nvidia.com/v1",
    },
  ],
  [
    "openai",
    { endpoint: "https://api.openai.com/v1", url: "https://api.openai.com/v1" },
  ],
  [
    "openrouter",
    {
      endpoint: "https://openrouter.ai/api/v1",
      url: "https://openrouter.ai/api/v1",
    },
  ],
  [
    "perplexity",
    { endpoint: "https://api.perplexity.ai", url: "https://api.perplexity.ai" },
  ],
  [
    "replicate",
    {
      endpoint: "https://api.replicate.com/v1",
      url: "https://api.replicate.com/v1",
    },
  ],
  [
    "together",
    {
      endpoint: "https://api.together.xyz/v1",
      url: "https://api.together.xyz/v1",
    },
  ],
  ["vertex-ai", { url: "https://cloud.google.com/vertex-ai" }],
  ["xai", { endpoint: "https://api.x.ai/v1", url: "https://api.x.ai/v1" }],
]);
const LOCAL_AI_PROVIDERS = new Set([
  "gpt4all",
  "jan",
  "llamafile",
  "lm-studio",
  "local",
  "local-inference",
  "ollama",
  "vllm",
]);
const LOCAL_AI_RUNTIMES = new Set([
  "gpt4all",
  "jan",
  "llama.cpp",
  "llamafile",
  "lm-studio",
  "mlc",
  "ollama",
  "transformers",
  "transformers.js",
  "vllm",
]);
// Environment variables whose read in source code counts as passing that
// provider's credential. The variable name is matched only inside an
// environment read (environ, getenv or process.env), never as a bare word.
const AI_PROVIDER_ENVIRONMENT_VARIABLES = new Map([
  ["ANTHROPIC_API_KEY", "anthropic"],
  ["AZURE_OPENAI_API_KEY", "azure-openai"],
  ["CEREBRAS_API_KEY", "cerebras"],
  ["COHERE_API_KEY", "cohere"],
  ["DASHSCOPE_API_KEY", "dashscope"],
  ["DEEPSEEK_API_KEY", "deepseek"],
  ["FIREWORKS_API_KEY", "fireworks"],
  ["GEMINI_API_KEY", "google"],
  ["GOOGLE_API_KEY", "google"],
  ["GROQ_API_KEY", "groq"],
  ["HF_TOKEN", "huggingface"],
  ["HUGGING_FACE_HUB_TOKEN", "huggingface"],
  ["MISTRAL_API_KEY", "mistral"],
  ["OPENAI_API_KEY", "openai"],
  ["OPENROUTER_API_KEY", "openrouter"],
  ["PERPLEXITY_API_KEY", "perplexity"],
  ["REPLICATE_API_TOKEN", "replicate"],
  ["TOGETHER_API_KEY", "together"],
  ["XAI_API_KEY", "xai"],
]);
const environmentReadPatternFor = (name) =>
  new RegExp(
    `(?:environ(?:\\.get)?\\s*(?:\\(\\s*|\\[\\s*)["'\`]${name}["'\`]|getenv\\(\\s*["'\`]${name}["'\`]|process\\.env\\.${name}\\b|process\\.env\\[\\s*["'\`]${name}["'\`]|import\\.meta\\.env\\.${name}\\b)`,
    "u",
  );
const AI_PROVIDER_ENVIRONMENT_READS = [
  ...AI_PROVIDER_ENVIRONMENT_VARIABLES,
].map(([name, provider]) => ({
  name,
  pattern: environmentReadPatternFor(name),
  provider,
}));
const AI_PACKAGE_REGISTRY = [
  { pattern: /^openai$/u, provider: "openai", serviceName: "OpenAI API" },
  {
    pattern: /^@anthropic-ai\/sdk$/u,
    provider: "anthropic",
    serviceName: "Anthropic API",
  },
  {
    pattern: /^@google\/genai$/u,
    provider: "google",
    serviceName: "Google Generative AI API",
  },
  {
    pattern: /^@google-ai\/generativelanguage$/u,
    provider: "google",
    serviceName: "Google Generative AI API",
  },
  {
    pattern: /^@azure\/openai$/u,
    provider: "azure-openai",
    serviceName: "Azure OpenAI API",
  },
  {
    pattern: /^@huggingface\/inference$/u,
    provider: "huggingface",
    serviceName: "Hugging Face Inference API",
  },
  {
    pattern: /^@huggingface\/transformers$/u,
    provider: "huggingface",
    runtime: "transformers.js",
  },
  { pattern: /^langchain$/u, framework: "langchain" },
  { pattern: /^@langchain\//u, framework: "langchain" },
  { pattern: /^langgraph$/u, framework: "langgraph" },
  { pattern: /^@langchain\/langgraph$/u, framework: "langgraph" },
  { pattern: /^ai$/u, framework: "vercel-ai-sdk" },
  { pattern: /^@ai-sdk\//u, framework: "vercel-ai-sdk" },
  {
    pattern: /^@openai\/agents(?:-core)?$/u,
    framework: "openai-agents",
    provider: "openai",
    serviceName: "OpenAI API",
  },
  { pattern: /^mastra$/u, framework: "mastra" },
  { pattern: /^ollama$/u, provider: "ollama", runtime: "ollama" },
  { pattern: /^node-llama-cpp$/u, runtime: "llama.cpp" },
  { pattern: /^@mlc-ai\//u, runtime: "mlc" },
  { pattern: /^groq-sdk$|^groq$/u, provider: "groq", serviceName: "Groq API" },
  {
    pattern: /^cohere-ai$|^cohere$/u,
    provider: "cohere",
    serviceName: "Cohere API",
  },
  {
    pattern: /^@mistralai\/mistralai$/u,
    provider: "mistral",
    serviceName: "Mistral API",
  },
  {
    pattern: /^@deepseek\/openai$/u,
    provider: "deepseek",
    serviceName: "DeepSeek API",
  },
  {
    pattern: /^google-generativeai$|^google-genai$/u,
    provider: "google",
    serviceName: "Google Generative AI API",
  },
  {
    pattern: /^anthropic$/u,
    provider: "anthropic",
    serviceName: "Anthropic API",
  },
  {
    pattern: /^transformers$|^sentence-transformers$/u,
    runtime: "transformers",
  },
  { pattern: /^langchain_/u, framework: "langchain" },
  { pattern: /^llama-index(?:-|$)/u, framework: "llama-index" },
  { pattern: /^litellm$/u, framework: "litellm" },
  { pattern: /^autogen(?:-agentchat)?$/u, framework: "autogen" },
  { pattern: /^vllm$/u, runtime: "vllm" },
  {
    pattern: /^together$|^together-ai$/u,
    provider: "together",
    serviceName: "Together API",
  },
  {
    pattern: /^fireworks-ai$/u,
    provider: "fireworks",
    serviceName: "Fireworks AI API",
  },
  {
    pattern: /^replicate$/u,
    provider: "replicate",
    serviceName: "Replicate API",
  },
  {
    pattern: /^perplexity(?:ai)?$/u,
    provider: "perplexity",
    serviceName: "Perplexity API",
  },
  // Agent frameworks and SDKs from the 2025-2026 wave. These identify the
  // orchestration layer a project builds on, which is often more meaningful for
  // an AI-BOM than the underlying provider SDK alone. Patterns accept both the
  // registry package name (hyphenated) and the imported module name
  // (underscored) because Python import statements normalize hyphens to
  // underscores.
  {
    pattern:
      /^claude[-_]agent[-_]sdk$|^@anthropic-ai\/claude-agent-sdk$|^claude[-_]code[-_]sdk$/u,
    framework: "claude-agent-sdk",
    provider: "anthropic",
    serviceName: "Anthropic API",
  },
  { pattern: /^google[-_]adk$|^@google\/adk$/u, framework: "google-adk" },
  {
    pattern: /^pydantic[-_]ai(?:[-_]slim)?$|^pydantic[-_]graph$/u,
    framework: "pydantic-ai",
  },
  {
    pattern: /^strands[-_]agents(?:[-_]tools|[-_]builder)?$/u,
    framework: "strands-agents",
  },
  { pattern: /^agno$|^phidata$/u, framework: "agno" },
  {
    pattern:
      /^agent[-_]framework(?:[-_]core|[-_]azure[-_]ai|[-_]copilotstudio)?$/u,
    framework: "microsoft-agent-framework",
  },
  { pattern: /^semantic[-_]kernel$/u, framework: "semantic-kernel" },
  { pattern: /^deepagents$/u, framework: "deepagents" },
  {
    pattern: /^smolagents$/u,
    framework: "smolagents",
    provider: "huggingface",
  },
  { pattern: /^dspy(?:[-_]ai)?$/u, framework: "dspy" },
  { pattern: /^haystack[-_]ai$|^farm[-_]haystack$/u, framework: "haystack" },
  { pattern: /^instructor$/u, framework: "instructor" },
  { pattern: /^browser[-_]use$/u, framework: "browser-use" },
  {
    pattern: /^openai[-_]agents$/u,
    framework: "openai-agents",
    provider: "openai",
    serviceName: "OpenAI API",
  },
  { pattern: /^crewai(?:[-_]tools)?$/u, framework: "crewai" },
  // Note: OpenAI Swarm is intentionally not matched by a bare `swarm` name.
  // On npm/PyPI `swarm` refers to unrelated projects (Ethereum Swarm, Docker
  // Swarm tooling); OpenAI Swarm is installed from Git, not under that name.
  // Provider SDKs and OpenAI-compatible gateway clients for the wider set of
  // inference providers now in common use.
  {
    pattern: /^@ai-sdk\/xai$|^langchain[-_]xai$|^xai[-_]sdk$/u,
    provider: "xai",
    serviceName: "xAI Grok API",
  },
  {
    pattern:
      /^@aws-sdk\/client-bedrock-runtime$|^langchain[-_]aws$|^@langchain\/aws$/u,
    provider: "aws-bedrock",
    serviceName: "AWS Bedrock",
  },
  {
    pattern: /^openrouter$|^@openrouter\/ai-sdk-provider$/u,
    provider: "openrouter",
    serviceName: "OpenRouter API",
  },
  {
    pattern:
      /^@cerebras\/cerebras[_-]cloud[_-]sdk$|^cerebras[-_]cloud[-_]sdk$/u,
    provider: "cerebras",
    serviceName: "Cerebras API",
  },
  {
    pattern: /^dashscope$/u,
    provider: "dashscope",
    serviceName: "Alibaba DashScope API",
  },
  { pattern: /^zhipuai$/u, provider: "zhipu", serviceName: "Zhipu GLM API" },
];
const serializeAiService = (service) => {
  const serialized = {
    "bom-ref": service["bom-ref"],
    group: service.group,
    name: service.name,
    provider: service.provider,
    version: service.version,
    endpoints: Array.from(service.endpoints)
      .map((endpoint) => sanitizeBomEndpointUrl(endpoint))
      .filter(Boolean)
      .sort(),
    properties: service.properties,
    tags: Array.from(service.tags).sort(),
    evidence: service.occurrences.length
      ? { occurrences: service.occurrences }
      : undefined,
  };
  // Trust facts stay unset unless the classification or the code stated
  // them, so an absent field never reads as a negative finding.
  if (service.authenticated !== undefined) {
    serialized.authenticated = service.authenticated;
  }
  if (service.xTrustBoundary !== undefined) {
    serialized["x-trust-boundary"] = service.xTrustBoundary;
  }
  if (service.trustZone !== undefined) {
    serialized.trustZone = service.trustZone;
  }
  return serialized;
};
const TEXT_AI_INVENTORY_CONFIGS = {
  javascript: { patterns: JS_SOURCE_PATTERNS },
  notebook: {
    fileKind: "notebook-file",
    patterns: NOTEBOOK_SOURCE_PATTERNS,
    tags: ["notebook"],
  },
  promptConfig: {
    fileKind: "prompt-config-file",
    patterns: [...SHELL_WRAPPER_PATTERNS, ...PROMPT_CONFIG_PATTERNS],
    tags: ["prompt-config"],
  },
  python: { patterns: PYTHON_SOURCE_PATTERNS },
};

// -----------------------------------------------------------------------------
// Section: generic component, service, and text-scanning helpers
// -----------------------------------------------------------------------------

const addUniqueProperty = (properties, name, value) => {
  const sanitizedValue = sanitizeBomPropertyValue(name, value);
  if (
    sanitizedValue === undefined ||
    sanitizedValue === null ||
    sanitizedValue === ""
  ) {
    return;
  }
  const normalizedValue = String(sanitizedValue);
  if (
    properties.some(
      (property) =>
        property?.name === name && property?.value === normalizedValue,
    )
  ) {
    return;
  }
  properties.push({ name, value: normalizedValue });
};

/**
 * Set a property that may hold only one value, replacing any earlier value.
 *
 * @param {Object[]} properties Property list of a component
 * @param {string} name Property name
 * @param {unknown} value New value
 */
const setScalarProperty = (properties, name, value) => {
  const sanitizedValue = sanitizeBomPropertyValue(name, value);
  if (
    sanitizedValue === undefined ||
    sanitizedValue === null ||
    sanitizedValue === ""
  ) {
    return;
  }
  for (let index = properties.length - 1; index >= 0; index -= 1) {
    if (properties[index]?.name === name) {
      properties.splice(index, 1);
    }
  }
  properties.push({ name, value: String(sanitizedValue) });
};

const CONFIDENCE_RANK = new Map([
  ["low", 1],
  ["medium", 2],
  ["high", 3],
]);

/**
 * Record a confidence level, keeping the highest one seen for the component.
 *
 * @param {Object[]} properties Property list of a component
 * @param {string} confidence New level
 */
const raiseConfidence = (properties, confidence) => {
  const current = properties.find(
    (property) => property?.name === "cdx:ai:confidence",
  );
  if (
    current &&
    (CONFIDENCE_RANK.get(current.value) || 0) >=
      (CONFIDENCE_RANK.get(confidence) || 0)
  ) {
    return;
  }
  setScalarProperty(properties, "cdx:ai:confidence", confidence);
};

// Models whose artifacts disagree on the parameter count. The count is then
// kept on the artifact files only.
const conflictedParameterCounts = new WeakSet();

/**
 * Record the parameter count of a model. When two artifacts of one model give
 * different counts, the model keeps none.
 *
 * @param {Object} component Model component
 * @param {unknown} value Parameter count
 */
const setParameterCount = (component, value) => {
  if (conflictedParameterCounts.has(component)) {
    return;
  }
  const name = "cdx:ai:parameterCount";
  const sanitizedValue = sanitizeBomPropertyValue(name, value);
  if (
    sanitizedValue === undefined ||
    sanitizedValue === null ||
    sanitizedValue === ""
  ) {
    return;
  }
  const current = component.properties.find(
    (property) => property?.name === name,
  );
  if (!current) {
    component.properties.push({ name, value: String(sanitizedValue) });
  } else if (current.value !== String(sanitizedValue)) {
    component.properties = component.properties.filter(
      (property) => property?.name !== name,
    );
    conflictedParameterCounts.add(component);
  }
};

// `import x from "y"`, `import "y"` and `require("y")`. The specifier list
// must start with a non-blank character and is followed by one blank before
// `from`, so a run of blanks is not tried once per position.
const QUOTED_IMPORT_PATTERN =
  /(?:import\s+(?:[^\s"'`].*?\sfrom\s+)?|require\(\s*)["'`]([^"'`]+)["'`]/uy;
// `from x import y` and `import x, y as z`.
const MODULE_IMPORT_PATTERN =
  /from\s+([A-Za-z0-9_.-]+)\s+import\b|import[ \t]+([A-Za-z0-9_.,\- \t]+)/uy;
// Blanks at the start of a line, without crossing into the next one.
const LINE_INDENT_PATTERN = /[^\S\n]*/uy;
// `const OpenAI = require("openai")` and destructured equivalents. The clause
// is returned so the local names can be tied to the module they came from.
const REQUIRE_ASSIGNMENT_PATTERN =
  /(?:const|let|var)\s+(\{[^}\n]{1,200}\}|[A-Za-z_$][\w$]*(?:\s*,\s*[A-Za-z_$][\w$]*)?|\*\s+as\s+[A-Za-z_$][\w$]*)\s*=\s*require\(\s*["'`]([^"'`]+)["'`]/uy;
const IDENTIFIER_PATTERN = /^[A-Za-z_$][\w$]*$/u;

// Parse the binding clause of a JavaScript import or destructure, such as
// `OpenAI`, `{ pipeline as hfPipeline }` or `Default, * as ns`. Each entry
// names the local binding and the exported name it was bound from.
const parseJsBindingClause = (clause) => {
  const bindings = [];
  const text = String(clause || "").trim();
  if (!text) {
    return bindings;
  }
  const braceMatch = text.match(/\{([^}]*)\}/u);
  if (braceMatch) {
    for (const entry of braceMatch[1].split(",")) {
      const parts = entry
        .trim()
        .split(/\s+as\s+/u)
        .map((part) => part.trim());
      if (parts[0] && IDENTIFIER_PATTERN.test(parts[0])) {
        bindings.push({
          imported: parts[0],
          local:
            parts[1] && IDENTIFIER_PATTERN.test(parts[1]) ? parts[1] : parts[0],
        });
      }
    }
  }
  const namespaceMatch = text.match(/\*\s+as\s+([A-Za-z_$][\w$]*)/u);
  const remainder = text
    .replace(/\{[^}]*\}/u, " ")
    .replace(/\*\s+as\s+[A-Za-z_$][\w$]*/u, " ")
    .replaceAll(",", " ");
  for (const token of remainder.split(/\s+/u).filter(Boolean)) {
    if (IDENTIFIER_PATTERN.test(token)) {
      bindings.push({ imported: "default", local: token });
    }
  }
  if (
    namespaceMatch &&
    !bindings.some((binding) => binding.local === namespaceMatch[1])
  ) {
    bindings.push({ imported: "*", local: namespaceMatch[1] });
  }
  return bindings;
};

// The names a `from x import ...` statement binds, read from the end of the
// `import` keyword: the rest of the line, or up to the closing parenthesis
// of a parenthesised list, or across backslash continuations. A statement is
// read to at most 2000 characters.
const pythonImportClause = (raw, start) => {
  const limit = Math.min(raw.length, start + 2000);
  let end = raw.indexOf("\n", start);
  end = end === -1 || end > limit ? limit : end;
  let clause = raw.slice(start, end);
  if (/^\s*\(/u.test(clause) && !clause.includes(")")) {
    const close = raw.indexOf(")", end);
    end = close === -1 || close > limit ? limit : close + 1;
    clause = raw.slice(start, end);
  } else {
    while (/\\\s*$/u.test(clause) && end < limit) {
      const next = raw.indexOf("\n", end + 1);
      end = next === -1 || next > limit ? limit : next;
      clause = raw.slice(start, end);
    }
  }
  return clause;
};

/**
 * Find import statements that start a line, JavaScript and Python alike.
 * Each pattern is tried once, at the first non-blank character of each line,
 * so the work is linear in the size of the source. Alongside each module
 * name the local bindings are returned, so a later call can be tied to the
 * import it came from instead of to any other import in the file.
 *
 * @param {string} raw Source text
 * @returns {{index: number, names: string[], bindings: {local: string, imported?: string, module: string}[]}[]}
 *   Imported modules with their offset and local bindings, quoted first
 */
const extractImportNames = (raw) => {
  const quotedImports = [];
  const moduleImports = [];
  let lineStart = 0;
  while (lineStart < raw.length) {
    const newline = raw.indexOf("\n", lineStart);
    const lineEnd = newline === -1 ? raw.length : newline;
    LINE_INDENT_PATTERN.lastIndex = lineStart;
    LINE_INDENT_PATTERN.exec(raw);
    const statementStart = LINE_INDENT_PATTERN.lastIndex;
    if (
      raw.startsWith("import", statementStart) ||
      raw.startsWith("require(", statementStart)
    ) {
      QUOTED_IMPORT_PATTERN.lastIndex = statementStart;
      const match = QUOTED_IMPORT_PATTERN.exec(raw);
      if (match) {
        const clause = match[0]
          .replace(/^import\s+/u, "")
          .replace(/\s+from\s+["'`][^"'`]*["'`].*$/su, "")
          .replace(/^require\(\s*["'`][^"'`]*["'`]\s*\)/u, "");
        quotedImports.push({
          bindings: parseJsBindingClause(clause).map((binding) => ({
            ...binding,
            module: match[1],
          })),
          index: statementStart,
          names: [match[1]],
        });
      }
    }
    if (
      raw.startsWith("const", statementStart) ||
      raw.startsWith("let", statementStart) ||
      raw.startsWith("var", statementStart)
    ) {
      REQUIRE_ASSIGNMENT_PATTERN.lastIndex = statementStart;
      const match = REQUIRE_ASSIGNMENT_PATTERN.exec(raw);
      if (match) {
        quotedImports.push({
          bindings: parseJsBindingClause(match[1]).map((binding) => ({
            ...binding,
            module: match[2],
          })),
          index: statementStart,
          names: [match[2]],
        });
      }
    }
    if (
      raw.startsWith("import", statementStart) ||
      raw.startsWith("from", statementStart)
    ) {
      MODULE_IMPORT_PATTERN.lastIndex = statementStart;
      const match = MODULE_IMPORT_PATTERN.exec(raw);
      const modules = !match
        ? []
        : match[1]
          ? [match[1]]
          : String(match[2] || "")
              .split(",")
              .map((entry) => entry.trim().split(/\sas\s/u)[0])
              .filter(Boolean);
      const bindings = [];
      if (match?.[1]) {
        const importedClause = pythonImportClause(
          raw,
          statementStart + match[0].length,
        );
        for (const entry of importedClause
          .replaceAll(/[\s()\\]/gu, " ")
          .split(",")
          .map((part) => part.trim())
          .filter(Boolean)) {
          const parts = entry.split(/\s+as\s+/u).map((part) => part.trim());
          const importedName = parts[0]?.split(".")[0];
          if (importedName && IDENTIFIER_PATTERN.test(importedName)) {
            bindings.push({
              imported: importedName,
              local:
                parts[1] && IDENTIFIER_PATTERN.test(parts[1])
                  ? parts[1]
                  : importedName,
              module: match[1],
            });
          }
        }
      } else if (match?.[2]) {
        for (const entry of String(match[2]).split(",")) {
          const parts = entry
            .trim()
            .split(/\s+as\s+/u)
            .map((part) => part.trim())
            .filter(Boolean);
          if (!parts[0]) {
            continue;
          }
          const localName =
            parts[1] && IDENTIFIER_PATTERN.test(parts[1])
              ? parts[1]
              : parts[0].split(".")[0];
          if (localName && IDENTIFIER_PATTERN.test(localName)) {
            bindings.push({ local: localName, module: parts[0] });
          }
        }
      }
      if (modules.length) {
        moduleImports.push({ bindings, index: statementStart, names: modules });
      }
    }
    lineStart = lineEnd + 1;
  }
  return quotedImports.concat(moduleImports);
};

const createFileSignals = () => ({
  fileRef: undefined,
  frameworks: new Set(),
  modelRefs: new Set(),
  providers: new Set(),
  runtimes: new Set(),
  serviceRefs: new Set(),
});

const relativeOccurrenceLocation = (discoveryPath, filePath, lineNumber) => {
  const relativePath = relative(discoveryPath, filePath) || basename(filePath);
  return lineNumber ? `${relativePath}#L${lineNumber}` : relativePath;
};

// Locations already recorded on each occurrence target, so a target named
// many times is checked in constant time per mention. The index is rebuilt
// when the list was changed without it.
const occurrenceLocations = new WeakMap();

const appendOccurrenceEntry = (target, occurrence) => {
  target.occurrences = target.occurrences || [];
  let index = occurrenceLocations.get(target);
  if (!index || index.count !== target.occurrences.length) {
    index = {
      count: target.occurrences.length,
      locations: new Set(target.occurrences.map((entry) => entry.location)),
    };
    occurrenceLocations.set(target, index);
  }
  if (!index.locations.has(occurrence.location)) {
    index.locations.add(occurrence.location);
    target.occurrences.push(occurrence);
    index.count += 1;
  }
};

const appendOccurrence = (target, location) =>
  appendOccurrenceEntry(target, { location });

const DETECTED_VARIANTS_NOTE_PREFIX = "Detected variants: ";

const mergePedigreeVariants = (pedigree, variants = []) => {
  const normalizedVariants = normalizeDetectedVariants(variants);
  if (!pedigree && !normalizedVariants.length) {
    return pedigree;
  }
  const nextPedigree = pedigree ? { ...pedigree } : {};
  // Notes hold "; "-separated entries. The variants of every sighting are
  // folded into the one "Detected variants" entry, so the notes stay the same
  // size however often a model is mentioned.
  const notes = nextPedigree.notes
    ? String(nextPedigree.notes).split("; ")
    : [];
  const variantNoteIndex = notes.findIndex((note) =>
    note.startsWith(DETECTED_VARIANTS_NOTE_PREFIX),
  );
  const mergedVariants = normalizeDetectedVariants([
    ...(variantNoteIndex === -1
      ? []
      : notes[variantNoteIndex]
          .slice(DETECTED_VARIANTS_NOTE_PREFIX.length)
          .split(", ")),
    ...normalizedVariants,
  ]);
  if (mergedVariants.length) {
    const variantNote = `${DETECTED_VARIANTS_NOTE_PREFIX}${mergedVariants.join(", ")}`;
    if (variantNoteIndex === -1) {
      notes.push(variantNote);
    } else {
      notes[variantNoteIndex] = variantNote;
    }
  }
  if (notes.length) {
    nextPedigree.notes = [...new Set(notes)].join("; ");
  }
  return Object.keys(nextPedigree).length ? nextPedigree : undefined;
};

// Line starts of the text last numbered. Callers number many matches of one
// file in a row, so the table is built once per file and each lookup is a
// binary search.
let lineStartsText;
let lineStarts = [0];

const lineNumberForIndex = (text, index) => {
  if (text !== lineStartsText) {
    lineStartsText = text;
    lineStarts = [0];
    let newline = text.indexOf("\n");
    while (newline !== -1) {
      lineStarts.push(newline + 1);
      newline = text.indexOf("\n", newline + 1);
    }
  }
  let low = 0;
  let high = lineStarts.length - 1;
  while (low < high) {
    const middle = (low + high + 1) >> 1;
    if (lineStarts[middle] <= index) {
      low = middle;
    } else {
      high = middle - 1;
    }
  }
  return low + 1;
};

const isLocalAiHostname = (hostname) => {
  const normalized = String(hostname || "").toLowerCase();
  return (
    normalized === "localhost" ||
    normalized === "127.0.0.1" ||
    normalized === "::1" ||
    normalized.endsWith(".localhost")
  );
};

const hostProviderFromValue = (urlValue) => {
  try {
    const parsed = new URL(urlValue);
    const hostMatch = HOST_PROVIDER_PATTERNS.find(([, pattern]) =>
      pattern.test(parsed.hostname),
    )?.[0];
    if (hostMatch) {
      return hostMatch;
    }
    // Local inference servers all bind to loopback, so disambiguate by the
    // conventional port. An unknown local port is labeled generically rather
    // than guessed as Ollama.
    if (isLocalAiHostname(parsed.hostname)) {
      return LOCAL_INFERENCE_PORTS.get(parsed.port) || "local-inference";
    }
    return undefined;
  } catch {
    return undefined;
  }
};

const modelFamilyFromName = (modelName) => {
  const normalized = String(modelName || "").toLowerCase();
  if (!normalized) {
    return undefined;
  }
  if (normalized.includes("claude")) {
    return "claude";
  }
  if (normalized.includes("gpt") || /^o[13](?:$|[-:])/u.test(normalized)) {
    return "gpt";
  }
  if (normalized.includes("gemini")) {
    return "gemini";
  }
  if (normalized.includes("llama")) {
    return "llama";
  }
  if (normalized.includes("mistral")) {
    return "mistral";
  }
  if (normalized.includes("command")) {
    return "command";
  }
  if (normalized.includes("deepseek")) {
    return "deepseek";
  }
  if (normalized.includes("qwen")) {
    return "qwen";
  }
  return normalized.split(/[/:,\-]/u)[0] || undefined;
};

const providerFromModelName = (modelName) => {
  const normalized = String(modelName || "").toLowerCase();
  if (normalized.includes("claude")) {
    return "anthropic";
  }
  if (normalized.includes("gpt") || /^o[13](?:$|[-:])/u.test(normalized)) {
    return "openai";
  }
  if (normalized.includes("gemini")) {
    return "google";
  }
  if (normalized.includes("mistral")) {
    return "mistral";
  }
  if (normalized.includes("deepseek")) {
    return "deepseek";
  }
  if (normalized.includes("llama")) {
    return "meta";
  }
  return undefined;
};

// The largest source, model card, Modelfile or JSON configuration read.
const MAX_AI_TEXT_FILE_BYTES = 8 * 1024 * 1024;

/**
 * Read a text file the AI inventory matched. It must resolve inside the scan
 * root, links included, be a regular file and be no larger than
 * MAX_AI_TEXT_FILE_BYTES. A file given as the scan path itself has no root
 * and is read wherever its own links lead.
 *
 * @param {string} filePath Matched path
 * @param {string} [rootDir] Scan root; undefined for a file scanned directly
 * @returns {string|undefined} The text, or undefined
 */
const readAiTextFile = (filePath, rootDir) => {
  if (rootDir) {
    return readScanFileText(filePath, MAX_AI_TEXT_FILE_BYTES, rootDir);
  }
  try {
    return readRegularTextFile(realpathSync(filePath), MAX_AI_TEXT_FILE_BYTES);
  } catch {
    return undefined;
  }
};

/**
 * The root the reads of one scan stay inside: the scanned directory, or none
 * when a single file was given.
 *
 * @param {string} discoveryPath Scan path
 * @returns {string|undefined} The root
 */
const scanRootOf = (discoveryPath) =>
  isDirectDiscoveryFile(discoveryPath) ? undefined : discoveryPath;

/**
 * Whether a file found under the scan root resolves inside it. A link that
 * stays inside is kept, such as a Hugging Face snapshot file that links to
 * ../../blobs in a scanned cache or model directory; one that leads out is
 * not, so neither its text nor its model header is read.
 *
 * @param {string} filePath Matched path
 * @param {string} discoveryPath Scan root
 * @returns {boolean} True when the file stays inside
 */
const keepInsideScan = (filePath, discoveryPath) =>
  Boolean(realPathWithin(filePath, discoveryPath));

const parseJsonObject = (filePath, rootDir) => {
  const text = readAiTextFile(filePath, rootDir);
  if (text === undefined) {
    return undefined;
  }
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
};

const stableAiBomRef = (assetType, provider, identifier) =>
  `cdxgen:ai:${assetType}:${provider}:${String(identifier || "").replaceAll(/[^a-zA-Z0-9._:-]+/gu, "-")}`;

// -----------------------------------------------------------------------------
// Section: Hugging Face pedigree, dataset, and model-card helpers
// -----------------------------------------------------------------------------

const providerEntityForName = (providerName) => {
  if (!providerName) {
    return undefined;
  }
  const profile = AI_PROVIDER_PROFILES.get(String(providerName));
  return profile?.url
    ? { name: String(providerName), url: [sanitizeBomUrl(profile.url)] }
    : { name: String(providerName) };
};

const legacyQuantizationValueFromFilename = (fileName) => {
  const normalizedFileName = String(fileName || "").trim();
  if (!normalizedFileName.toLowerCase().endsWith(".gguf")) {
    return undefined;
  }
  const segments = basename(normalizedFileName, ".gguf").split(".");
  return segments.length > 1 ? segments.at(-1) : undefined;
};

const quantizationValueFromFilename = (fileName) => {
  const parsedFileName = parseGgufFilename(fileName);
  if (parsedFileName?.encoding) {
    return parsedFileName.encoding;
  }
  return legacyQuantizationValueFromFilename(fileName);
};

// Quantization methods that are distinct from the container format. These often
// appear in a model or file name and are useful for hardware-fit review.
const QUANTIZATION_METHOD_PATTERNS = [
  ["gptq", /\bgptq\b/iu],
  ["awq", /\bawq\b/iu],
  ["exl2", /\bexl2\b/iu],
  ["exl3", /\bexl3\b/iu],
  ["aqlm", /\baqlm\b/iu],
  // Marlin is a GPTQ/AWQ kernel that appears as a suffix (gptq-marlin) or a
  // quant_method value, so require that shape rather than the bare word, which
  // is also an ordinary name.
  ["marlin", /(?:gptq|awq)[-_]?marlin|[-_]marlin\b|^marlin$/iu],
  ["bitsandbytes", /\bbnb\b|bitsandbytes/iu],
];

/**
 * Detect a non-GGUF quantization method from a model name, file name, or an
 * explicit `quantization_config.quant_method` value.
 *
 * @param {string} candidate Model name, file name, or quant method string
 * @returns {string|undefined} Normalized quantization method label
 */
const quantizationMethodFromText = (candidate) => {
  const normalized = scalarText(candidate);
  if (!normalized) {
    return undefined;
  }
  for (const [method, pattern] of QUANTIZATION_METHOD_PATTERNS) {
    if (pattern.test(normalized)) {
      return method;
    }
  }
  return undefined;
};

// Matches the Hugging Face sharded-weights suffix, e.g.
// `model-00001-of-00003.safetensors`. Grouping by the de-sharded stem lets a
// multi-file checkpoint be modeled as one component instead of one per shard.
// The digit width is whatever the checkpoint's index names; Hugging Face writes
// five digits, other tools write fewer.
const SAFETENSORS_SHARD_PATTERN = /-\d{1,9}-of-\d{1,9}$/u;

/**
 * Compute the de-sharded model stem for a safetensors file name.
 *
 * @param {string} fileName safetensors base name (without extension)
 * @returns {{ stem: string, isShard: boolean }} de-sharded stem and shard flag
 */
const deshardedStem = (fileName) => {
  const isShard = SAFETENSORS_SHARD_PATTERN.test(fileName);
  return {
    stem: fileName.replace(SAFETENSORS_SHARD_PATTERN, ""),
    isShard,
  };
};

// Longest model identity accepted from a sibling config.json. Hub ids are far
// shorter; the headroom is for local checkpoint paths.
const MAX_SIBLING_CONFIG_IDENTITY_LENGTH = 1024;

/**
 * Read the model identity a sibling `config.json` declares, when present, so a
 * safetensors artifact attaches to the repository model rather than a filename.
 * The value is file-controlled free text, so an implausibly long one is ignored.
 *
 * @param {string} directoryPath Directory containing the safetensors file
 * @param {string} [rootDir] Scan root the config must resolve inside
 * @returns {string|undefined} Model identity from `_name_or_path`
 */
const modelIdentityFromSiblingConfig = (directoryPath, rootDir) => {
  const config = parseJsonObject(join(directoryPath, "config.json"), rootDir);
  const nameOrPath = config?._name_or_path;
  if (
    typeof nameOrPath === "string" &&
    nameOrPath.length <= MAX_SIBLING_CONFIG_IDENTITY_LENGTH &&
    nameOrPath.trim()
  ) {
    const identity = nameOrPath.trim();
    // The value is the Hub id or the directory the model was loaded from. A
    // directory is a place on the machine that saved the config, not an
    // identity, so a value with a path separator must resolve as a Hub
    // reference.
    if (/[\\/]/u.test(identity) && !normalizeHuggingFaceReference(identity)) {
      return undefined;
    }
    return identity;
  }
  return undefined;
};

/**
 * Resolve which model a local artifact belongs to.
 *
 * Two artifacts are one model only when there is evidence for it: a Hub
 * identity declared by a `config.json` beside the file (or, for a file in an
 * `onnx/` directory, beside that directory), or the same directory and
 * de-sharded stem. Everything else stays a separate model keyed by its
 * relative directory.
 *
 * @param {string} discoveryPath Scan path
 * @param {string|undefined} scanRoot Root the config reads must stay inside
 * @returns {{
 *   hubIdentity: (filePath: string) => string|undefined,
 *   resolve: (filePath: string, stem: string, useHubIdentity?: boolean) => {
 *     modelId: string,
 *     identityKey: string|undefined,
 *     provider: string,
 *     hasHubIdentity: boolean,
 *   },
 * }} Resolver
 */
const createLocalModelResolver = (discoveryPath, scanRoot) => {
  const identitiesByDirectory = new Map();
  const identityOf = (directoryPath) => {
    if (!identitiesByDirectory.has(directoryPath)) {
      identitiesByDirectory.set(
        directoryPath,
        modelIdentityFromSiblingConfig(directoryPath, scanRoot),
      );
    }
    return identitiesByDirectory.get(directoryPath);
  };
  const hubIdentity = (filePath) => {
    const directoryPath = dirname(filePath);
    const own = identityOf(directoryPath);
    if (own || !scanRoot || basename(directoryPath).toLowerCase() !== "onnx") {
      return own;
    }
    // transformers.js and Optimum keep the exports in onnx/ and the
    // repository's config.json one level up. The parent must stay inside
    // the scan root.
    const parentPath = dirname(directoryPath);
    const relativeParent = relative(scanRoot, parentPath);
    if (relativeParent.startsWith("..") || win32.isAbsolute(relativeParent)) {
      return undefined;
    }
    return identityOf(parentPath);
  };
  return {
    hubIdentity,
    resolve: (filePath, stem, useHubIdentity = true) => {
      const hub = useHubIdentity ? hubIdentity(filePath) : undefined;
      if (hub) {
        return {
          hasHubIdentity: true,
          identityKey: undefined,
          modelId: hub,
          provider: hub.includes("/") ? "huggingface" : "local",
        };
      }
      const base = scanRoot || dirname(discoveryPath);
      const relativeDirectory = posixPath(relative(base, dirname(filePath)));
      return {
        hasHubIdentity: false,
        identityKey: relativeDirectory
          ? `${relativeDirectory}/${stem}`
          : undefined,
        modelId: stem,
        provider: "local",
      };
    },
  };
};

// Model weights above this size are listed without a digest: hashing a file
// of several gigabytes would dominate the run time of a scan.
const MAX_MODEL_HASH_BYTES = 4 * 1024 * 1024 * 1024;

/**
 * Add a SHA-256 digest, computed in chunks, to a model artifact file component.
 *
 * @param {Object} fileComponent File component
 * @param {string} filePath Artifact path
 * @param {string|undefined} scanRoot Scan root the file must resolve inside
 */
const addArtifactHash = (fileComponent, filePath, scanRoot) => {
  let resolved;
  try {
    resolved = scanRoot
      ? realPathWithin(filePath, scanRoot)
      : realpathSync(filePath);
  } catch {
    resolved = undefined;
  }
  const digest = resolved
    ? hashRegularFile(resolved, MAX_MODEL_HASH_BYTES)
    : undefined;
  if (digest) {
    fileComponent.hashes = [{ alg: "SHA-256", content: digest }];
  } else {
    thoughtLog(`No SHA-256 recorded for ${filePath}: unreadable or too large.`);
  }
};

// Whether the first bytes of a file are a pickle stream (protocol marker
// 0x80) or a zip archive (torch.save containers), which separates a real
// `.pth` checkpoint from a text path-configuration shim.
const hasPickleMagic = (filePath, scanRoot) => {
  const opened = openRegularFile(filePath, scanRoot);
  if (!opened) {
    return false;
  }
  try {
    const header = Buffer.alloc(4);
    const read = readSync(opened.fd, header, 0, 4, 0);
    return (
      read >= 1 &&
      (header[0] === 0x80 ||
        (read >= 2 && header[0] === 0x50 && header[1] === 0x4b))
    );
  } catch {
    return false;
  } finally {
    closeSync(opened.fd);
  }
};

/**
 * Mark a model artifact file whose header did not validate. The file stays
 * visible but names no model.
 *
 * @param {Object} fileComponent File component
 */
const markUnparsedArtifact = (fileComponent) => {
  setScalarProperty(fileComponent.properties, "cdx:ai:confidence", "low");
  if (!fileComponent.tags.includes("unparsed")) {
    fileComponent.tags.push("unparsed");
  }
};

/**
 * Make a model depend on its artifact files. Every local model format uses
 * this direction, so a root that depends on nothing else reaches the model and
 * not its files.
 *
 * @param {Map<string, Set<string>>} dependencyMap Dependency edges
 * @param {string} modelRef bom-ref of the model
 * @param {string[]} fileRefs bom-refs of its artifact files
 */
const linkModelToArtifacts = (dependencyMap, modelRef, fileRefs) => {
  const refs = dependencyMap.get(modelRef) || new Set();
  for (const fileRef of fileRefs) {
    refs.add(fileRef);
  }
  dependencyMap.set(modelRef, refs);
};

// Longest ONNX producer, version or domain text copied into a property.
const MAX_ONNX_TEXT_PROPERTY_CHARS = 128;
// Largest number of external data files read as sidecars of one model.
const MAX_ONNX_SIDECARS = 64;

// File-name suffixes that transformers.js and Optimum give the exports of one
// model in each data type, for example `model_quantized.onnx` or
// `decoder_model_merged_q4f16.onnx`.
const ONNX_VARIANT_SUFFIXES = [
  "quantized",
  "q4f16",
  "bnb4",
  "uint8",
  "int8",
  "fp16",
  "q4",
];

/**
 * Name the variant of an ONNX export from its file name, so `model.onnx`,
 * `model_quantized.onnx` and `model_fp16.onnx` stay distinguishable.
 *
 * @param {string} stem File name without the extension
 * @returns {string|undefined} Variant label
 */
const onnxArtifactVariant = (stem) => {
  const lower = stem.toLowerCase();
  return ONNX_VARIANT_SUFFIXES.find(
    (suffix) => lower.endsWith(`_${suffix}`) || lower.endsWith(`-${suffix}`),
  );
};

/**
 * Find the external data files beside an ONNX model, by name:
 * `<name>.onnx_data`, `<name>.onnx.data` and numbered `<name>.onnx.data_N`
 * parts. The graph is not walked, so no tensor payload is loaded.
 *
 * @param {string} filePath Path of the `.onnx` file
 * @param {Map<string, string[]>} listings Directory listings cache
 * @returns {string[]} Paths of the sidecar files
 */
const findOnnxExternalDataFiles = (filePath, listings) => {
  const directoryPath = dirname(filePath);
  if (!listings.has(directoryPath)) {
    try {
      listings.set(directoryPath, readdirSync(directoryPath).sort());
    } catch {
      listings.set(directoryPath, []);
    }
  }
  const name = basename(filePath);
  const found = [];
  for (const candidate of listings.get(directoryPath)) {
    if (
      candidate === `${name}_data` ||
      candidate === `${name}.data` ||
      candidate.startsWith(`${name}.data_`) ||
      candidate.startsWith(`${name}_data_`)
    ) {
      const candidatePath = join(directoryPath, candidate);
      try {
        if (statSync(candidatePath).isFile()) {
          found.push(candidatePath);
        }
      } catch {
        // an unreadable candidate is not a sidecar
      }
    }
    if (found.length >= MAX_ONNX_SIDECARS) {
      break;
    }
  }
  return found;
};

/**
 * Read a `<stem>.safetensors.index.json` and compare its shard list with the
 * shards found beside it.
 *
 * @param {string} indexPath Path of the index
 * @param {string|undefined} scanRoot Scan root the read stays inside
 * @param {Set<string>} presentNames Shard file names found for the model
 * @returns {{missing: number, unexpected: number, totalSize: number|undefined}|undefined}
 *   Comparison, or undefined when there is no usable index
 */
const compareSafetensorsIndex = (indexPath, scanRoot, presentNames) => {
  const index = parseJsonObject(indexPath, scanRoot);
  const weightMap = index?.weight_map;
  if (!weightMap || typeof weightMap !== "object" || Array.isArray(weightMap)) {
    return undefined;
  }
  const expected = new Set();
  for (const key of Object.keys(weightMap)) {
    const shard = weightMap[key];
    // A shard is named by a bare file name, never a path.
    if (
      typeof shard === "string" &&
      shard.length <= 255 &&
      !/[\\/]/u.test(shard) &&
      shard.endsWith(".safetensors")
    ) {
      expected.add(shard);
    }
  }
  let missing = 0;
  for (const shard of expected) {
    if (!presentNames.has(shard)) {
      missing += 1;
    }
  }
  let unexpected = 0;
  for (const present of presentNames) {
    if (!expected.has(present)) {
      unexpected += 1;
    }
  }
  const totalSize = index.metadata?.total_size;
  return {
    missing,
    unexpected,
    totalSize: Number.isSafeInteger(totalSize) ? totalSize : undefined,
  };
};

const createExternalReference = (type, url, comment) => {
  const sanitizedUrl = sanitizeBomUrl(url);
  if (!sanitizedUrl) {
    return undefined;
  }
  const externalReference = {
    type,
    url: sanitizedUrl,
  };
  if (comment) {
    externalReference.comment = comment;
  }
  return externalReference;
};

const uniqueExternalReferences = (references) => [
  ...new Map(
    references.filter(Boolean).map((ref) => [`${ref.type}:${ref.url}`, ref]),
  ).values(),
];

const createGgufExternalReferences = (metadata = {}) =>
  uniqueExternalReferences([
    createExternalReference("website", metadata["general.url"]),
    createExternalReference("vcs", metadata["general.repo_url"]),
    createExternalReference(
      "website",
      metadata["general.source.url"],
      "GGUF source metadata",
    ),
    createExternalReference(
      "vcs",
      metadata["general.source.repo_url"],
      "GGUF source repository",
    ),
    createExternalReference("license", metadata["general.license.link"]),
    createExternalReference(
      "citation",
      metadata["general.doi"]
        ? `https://doi.org/${metadata["general.doi"]}`
        : undefined,
    ),
    createExternalReference(
      "citation",
      metadata["general.source.doi"]
        ? `https://doi.org/${metadata["general.source.doi"]}`
        : undefined,
      "GGUF source DOI",
    ),
  ]);

const createGgufBaseModelReference = (metadata, index) => {
  const baseKey = `general.base_model.${index}`;
  const repoUrl = metadata[`${baseKey}.repo_url`];
  const name = metadata[`${baseKey}.name`];
  const organization = metadata[`${baseKey}.organization`];
  const version = metadata[`${baseKey}.version`];
  const referenceUrl = metadata[`${baseKey}.url`];
  const huggingFaceReference = normalizeHuggingFaceReference(repoUrl);
  const externalReferences = uniqueExternalReferences([
    createExternalReference("website", referenceUrl),
    createExternalReference("vcs", repoUrl),
    createExternalReference(
      "citation",
      metadata[`${baseKey}.doi`]
        ? `https://doi.org/${metadata[`${baseKey}.doi`]}`
        : undefined,
    ),
  ]);
  if (huggingFaceReference?.assetType === "model") {
    return {
      "bom-ref": toHuggingFacePurl(huggingFaceReference.repoId),
      type: "machine-learning-model",
      group: huggingFaceReference.repoId.split("/")[0],
      name: huggingFaceReference.repoId.split("/")[1],
      purl: toHuggingFacePurl(huggingFaceReference.repoId),
      version,
      externalReferences,
    };
  }
  if (!name && !repoUrl) {
    return undefined;
  }
  const referenceName = name || repoUrl || `gguf-base-model-${index}`;
  return {
    "bom-ref": stableAiBomRef(
      "model",
      organization || "gguf-base-model",
      referenceName,
    ),
    type: "machine-learning-model",
    group: organization,
    name: referenceName,
    version,
    externalReferences,
  };
};

const createGgufPedigree = (metadata = {}) => {
  // general.base_model.count is a declaration read from the file; only indexes
  // with general.base_model.<index>.* keys can yield a reference.
  const baseModelIndexes = new Set();
  for (const key of Object.keys(metadata)) {
    const match = /^general\.base_model\.(\d+)\./u.exec(key);
    if (match) {
      baseModelIndexes.add(Number.parseInt(match[1], 10));
    }
  }
  const ancestors = Array.from(baseModelIndexes)
    .sort((left, right) => left - right)
    .map((index) => createGgufBaseModelReference(metadata, index))
    .filter(Boolean);
  if (!ancestors.length) {
    return undefined;
  }
  return { ancestors };
};

const ggufStringArray = (value) =>
  Array.isArray(value)
    ? value.map((entry) => scalarText(entry).trim()).filter(Boolean)
    : [];

const normalizeGgufAlignment = (value) => {
  const numericValue =
    typeof value === "string"
      ? (() => {
          const normalizedValue = value.trim();
          if (!/^\d+$/.test(normalizedValue)) {
            return Number.NaN;
          }
          return Number(normalizedValue);
        })()
      : Number(value);
  if (!Number.isInteger(numericValue)) {
    return undefined;
  }
  if (numericValue < GGUF_MIN_ALIGNMENT || numericValue > GGUF_MAX_ALIGNMENT) {
    return undefined;
  }
  return numericValue;
};

const ggufTokenizerSignals = (metadata = {}) => ({
  addedTokenCount: ggufStringArray(metadata["tokenizer.ggml.added_tokens"])
    .length,
  bosTokenId: metadata["tokenizer.ggml.bos_token_id"],
  chatTemplateDetected:
    typeof metadata["tokenizer.chat_template"] === "string" &&
    metadata["tokenizer.chat_template"].trim().length > 0,
  chatTemplateLength:
    typeof metadata["tokenizer.chat_template"] === "string"
      ? metadata["tokenizer.chat_template"].length
      : undefined,
  eosTokenId: metadata["tokenizer.ggml.eos_token_id"],
  huggingFaceTokenizer:
    typeof metadata["tokenizer.huggingface.json"] === "string" &&
    metadata["tokenizer.huggingface.json"].trim().length > 0,
  mergeCount: ggufStringArray(metadata["tokenizer.ggml.merges"]).length,
  paddingTokenId: metadata["tokenizer.ggml.padding_token_id"],
  scoreCount: Array.isArray(metadata["tokenizer.ggml.scores"])
    ? metadata["tokenizer.ggml.scores"].length
    : undefined,
  separatorTokenId: metadata["tokenizer.ggml.separator_token_id"],
  tokenCount: ggufStringArray(metadata["tokenizer.ggml.tokens"]).length,
  tokenizerModel: metadata["tokenizer.ggml.model"],
  tokenTypeCount: Array.isArray(metadata["tokenizer.ggml.token_type"])
    ? metadata["tokenizer.ggml.token_type"].length
    : undefined,
  unknownTokenId: metadata["tokenizer.ggml.unknown_token_id"],
});

const inferGgufModelTask = (metadata, parsedFileName) => {
  const tags = ggufStringArray(metadata["general.tags"]).map((tag) =>
    tag.toLowerCase(),
  );
  const fineTune = scalarText(metadata["general.finetune"]).toLowerCase();
  if (
    tags.includes("text-generation") ||
    fineTune.includes("chat") ||
    fineTune.includes("instruct") ||
    fineTune.includes("coding") ||
    fineTune.includes("code") ||
    ggufTokenizerSignals(metadata).chatTemplateDetected
  ) {
    return "text-generation";
  }
  if (
    tags.includes("embedding") ||
    tags.includes("embeddings") ||
    String(parsedFileName?.baseName || "")
      .toLowerCase()
      .includes("embed")
  ) {
    return "feature-extraction";
  }
  return undefined;
};

const createInlineDatasetReference = (datasetValue) => {
  const normalizedDatasetValue = String(datasetValue || "").trim();
  if (!normalizedDatasetValue) {
    return undefined;
  }
  const sanitizedUrl = sanitizeBomUrl(normalizedDatasetValue);
  if (sanitizedUrl) {
    const huggingFaceReference = normalizeHuggingFaceReference(sanitizedUrl);
    return {
      type: "dataset",
      name: huggingFaceReference?.repoId || sanitizedUrl,
      contents: {
        url: sanitizedUrl,
      },
    };
  }
  return {
    type: "dataset",
    name: normalizedDatasetValue,
  };
};

const dedupeModelCardDatasets = (datasets) => [
  ...new Map(
    datasets
      .filter(Boolean)
      .map((dataset) => [dataset.contents?.url || dataset.name, dataset]),
  ).values(),
];

const createGgufModelCard = (metadata, parsedFileName) => {
  const architectureFamily = metadata["general.architecture"];
  const modelArchitecture = metadata["general.basename"];
  const datasets = dedupeModelCardDatasets(
    ggufStringArray(metadata["general.datasets"]).map(
      createInlineDatasetReference,
    ),
  );
  const task = inferGgufModelTask(metadata, parsedFileName);
  const tokenizerSignals = ggufTokenizerSignals(metadata);
  const modelCard = {
    modelParameters: {},
  };
  if (architectureFamily) {
    modelCard.modelParameters.architectureFamily = architectureFamily;
  }
  if (modelArchitecture) {
    modelCard.modelParameters.modelArchitecture = modelArchitecture;
  }
  if (task) {
    modelCard.modelParameters.task = task;
  }
  if (datasets.length) {
    modelCard.modelParameters.datasets = datasets;
  }
  if (
    tokenizerSignals.tokenizerModel ||
    tokenizerSignals.chatTemplateDetected
  ) {
    modelCard.modelParameters.inputs = [{ format: "text" }];
    modelCard.modelParameters.outputs = [{ format: "text" }];
  }
  return Object.values(modelCard.modelParameters).some(Boolean)
    ? sanitizeStructuredValueForBom(modelCard)
    : undefined;
};

const contextWindowFromGgufMetadata = (metadata = {}) => {
  const architecture = scalarText(metadata["general.architecture"]).trim();
  if (
    architecture &&
    metadata[`${architecture}.context_length`] !== undefined
  ) {
    return metadata[`${architecture}.context_length`];
  }
  if (metadata["general.context_length"] !== undefined) {
    return metadata["general.context_length"];
  }
  for (const [key, value] of Object.entries(metadata)) {
    if (key.endsWith(".context_length")) {
      return value;
    }
  }
  return undefined;
};

const ggufModelIdFromFilename = (parsedFileName, filePath) => {
  const segments = [];
  if (parsedFileName?.sidecar) {
    segments.push(parsedFileName.sidecar);
  }
  if (parsedFileName?.baseName) {
    segments.push(parsedFileName.baseName);
  }
  if (parsedFileName?.sizeLabel) {
    segments.push(parsedFileName.sizeLabel);
  }
  if (parsedFileName?.fineTune) {
    segments.push(parsedFileName.fineTune);
  }
  if (parsedFileName?.type) {
    segments.push(parsedFileName.type);
  }
  if (segments.length) {
    return segments.join("-");
  }
  return basename(filePath, extname(filePath));
};

const applyGgufProperties = (
  subject,
  metadata,
  parsedFileName,
  includeArtifactDetails,
) => {
  const tokenizerSignals = ggufTokenizerSignals(metadata);
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:basename",
    metadata["general.basename"] || parsedFileName?.baseName,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:sizeLabel",
    metadata["general.size_label"] || parsedFileName?.sizeLabel,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:finetune",
    metadata["general.finetune"] || parsedFileName?.fineTune,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:quantizationVersion",
    metadata["general.quantization_version"],
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:quantizedBy",
    metadata["general.quantized_by"],
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:sidecar",
    parsedFileName?.sidecar,
  );
  addUniqueProperty(subject.properties, "cdx:gguf:type", parsedFileName?.type);
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:tokenizerModel",
    tokenizerSignals.tokenizerModel,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:tokenizerTokenCount",
    tokenizerSignals.tokenCount,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:tokenizerScoreCount",
    tokenizerSignals.scoreCount,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:tokenizerTokenTypeCount",
    tokenizerSignals.tokenTypeCount,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:tokenizerMergeCount",
    tokenizerSignals.mergeCount,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:tokenizerAddedTokenCount",
    tokenizerSignals.addedTokenCount,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:huggingFaceTokenizer",
    tokenizerSignals.huggingFaceTokenizer ? "true" : undefined,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:chatTemplateDetected",
    tokenizerSignals.chatTemplateDetected ? "true" : undefined,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:chatTemplateLength",
    tokenizerSignals.chatTemplateLength,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:bosTokenId",
    tokenizerSignals.bosTokenId,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:eosTokenId",
    tokenizerSignals.eosTokenId,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:unknownTokenId",
    tokenizerSignals.unknownTokenId,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:separatorTokenId",
    tokenizerSignals.separatorTokenId,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:paddingTokenId",
    tokenizerSignals.paddingTokenId,
  );
  for (const language of ggufStringArray(metadata["general.languages"])) {
    addUniqueProperty(subject.properties, "cdx:gguf:language", language);
  }
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:datasetCount",
    ggufStringArray(metadata["general.datasets"]).length || undefined,
  );
  if (!includeArtifactDetails) {
    return;
  }
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:formatVersion",
    metadata["gguf.version"],
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:tensorCount",
    metadata["gguf.tensorCount"],
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:metadataCount",
    metadata["gguf.metadataCount"],
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:alignment",
    normalizeGgufAlignment(metadata["general.alignment"]),
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:shard",
    parsedFileName?.shard,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:shardIndex",
    parsedFileName?.shardIndex,
  );
  addUniqueProperty(
    subject.properties,
    "cdx:gguf:shardCount",
    parsedFileName?.shardCount,
  );
};

const extractHuggingFaceArtifactDetails = (sourceUrl) => {
  if (!sourceUrl) {
    return {};
  }
  try {
    const parsed = new URL(sourceUrl);
    const fileName = basename(parsed.pathname);
    const artifactFormat = fileName.toLowerCase().endsWith(".gguf")
      ? "gguf"
      : undefined;
    const parsedGgufFileName = parseGgufFilename(fileName);
    return {
      artifactFormat,
      quantization:
        parsedGgufFileName?.encoding || quantizationValueFromFilename(fileName),
      sourceUrl,
    };
  } catch {
    return {};
  }
};

const dependencyListFromMap = (dependencyMap) =>
  Array.from(dependencyMap.entries()).map(([ref, dependsOn]) => ({
    ref,
    dependsOn: Array.from(dependsOn).sort(),
  }));

const buildAiInventoryResult = (
  componentsByKey,
  servicesByKey,
  dependencyMap,
) => {
  const components = Array.from(componentsByKey.values()).map((component) => {
    applyOccurrenceEvidence(component, component?.evidence?.occurrences || []);
    return component;
  });
  const services = Array.from(servicesByKey.values()).map((service) => {
    syncServiceProperties(service);
    return serializeAiService(service);
  });
  const dependencies = dependencyListFromMap(dependencyMap);
  for (const service of services) {
    const source = servicesByKey.get(`${service.group}:${service.name}`);
    const dependsOn = new Set([
      ...Array.from(source?.modelRefs || []),
      ...Array.from(source?.fileRefs || []),
    ]);
    if (dependsOn.size) {
      dependencies.push({
        ref: service["bom-ref"],
        dependsOn: Array.from(dependsOn).sort(),
      });
    }
  }
  return { components, dependencies, services };
};

const classifyImport = (importName) =>
  AI_PACKAGE_REGISTRY.find((entry) => entry.pattern.test(importName));

const getSourceFiles = (discoveryPath, patterns, options) => {
  virtualEnvironmentCache.clear();
  const files = new Set();
  const directFileMatches = getDirectDiscoveryFileMatches(
    discoveryPath,
    patterns,
  );
  for (const filePath of directFileMatches) {
    const normalizedFilePath = String(filePath || "");
    if (
      normalizedFilePath.includes("/node_modules/") ||
      normalizedFilePath.includes("\\node_modules\\") ||
      IGNORE_SOURCE_FILE_PATTERN.test(normalizedFilePath)
    ) {
      continue;
    }
    files.add(filePath);
  }
  if (isDirectDiscoveryFile(discoveryPath)) {
    return Array.from(files).sort();
  }
  for (const pattern of patterns) {
    for (const filePath of getAllFiles(discoveryPath, pattern, options) || []) {
      const normalizedFilePath = String(filePath || "");
      if (
        normalizedFilePath.includes("/node_modules/") ||
        normalizedFilePath.includes("\\node_modules\\") ||
        IGNORE_SOURCE_FILE_PATTERN.test(normalizedFilePath) ||
        isVendoredSourcePath(filePath, discoveryPath) ||
        !keepInsideScan(filePath, discoveryPath)
      ) {
        continue;
      }
      files.add(filePath);
    }
  }
  return Array.from(files).sort();
};

const getMatchingFiles = (discoveryPath, patterns, options) => {
  const files = new Set();
  for (const filePath of getDirectDiscoveryFileMatches(
    discoveryPath,
    patterns,
  )) {
    files.add(filePath);
  }
  if (isDirectDiscoveryFile(discoveryPath)) {
    return Array.from(files).sort();
  }
  for (const pattern of patterns) {
    for (const filePath of getAllFiles(discoveryPath, pattern, options) || []) {
      if (keepInsideScan(filePath, discoveryPath)) {
        files.add(filePath);
      }
    }
  }
  return Array.from(files).sort();
};

/**
 * Keep one path per model artifact file. Symbolic and hard links to a file
 * name the same bytes, and reading and reporting each of them would multiply
 * the work and the BOM by the number of links. A path that is not a symbolic
 * link is kept over a link to the same file; otherwise the first path in
 * order is kept. A path that cannot be stat'ed, such as a dangling link, is
 * dropped, and a file system that reports no inode keeps every path. Call it
 * after a loop's own filters, so a second name the loop would skip never
 * hides the one it keeps.
 *
 * @param {string[]} filePaths Matched paths that passed the loop's filters
 * @returns {string[]} Paths with one entry per file, sorted
 */
const uniqueArtifactFiles = (filePaths) => {
  const chosenByFile = new Map();
  for (const filePath of filePaths) {
    let key;
    let isLink;
    try {
      const stats = statSync(filePath, { bigint: true });
      key = stats.ino ? `${stats.dev}:${stats.ino}` : `path:${filePath}`;
      isLink = lstatSync(filePath).isSymbolicLink();
    } catch {
      continue;
    }
    const chosen = chosenByFile.get(key);
    if (!chosen || (chosen.isLink && !isLink)) {
      chosenByFile.set(key, { filePath, isLink });
    }
  }
  return Array.from(chosenByFile.values(), (entry) => entry.filePath).sort();
};

const isDirectDiscoveryFile = (discoveryPath) => {
  try {
    return statSync(discoveryPath).isFile();
  } catch {
    return false;
  }
};

const getDirectDiscoveryFileMatches = (discoveryPath, patterns) => {
  if (!isDirectDiscoveryFile(discoveryPath)) {
    return [];
  }
  const normalizedPath = String(discoveryPath || "");
  const filename = basename(normalizedPath);
  const extension = extname(normalizedPath).toLowerCase();
  if (
    patterns.includes("Modelfile") &&
    (filename === "Modelfile" || filename.startsWith("Modelfile."))
  ) {
    return [normalizedPath];
  }
  if (patterns.includes("**/*.gguf") && extension === ".gguf") {
    return [normalizedPath];
  }
  if (
    patterns.some((pattern) =>
      pattern.includes("*.{js,jsx,cjs,mjs,ts,tsx,mts,cts,vue,svelte}"),
    ) &&
    [
      ".js",
      ".jsx",
      ".cjs",
      ".mjs",
      ".ts",
      ".tsx",
      ".mts",
      ".cts",
      ".vue",
      ".svelte",
    ].includes(extension)
  ) {
    return [normalizedPath];
  }
  if (
    patterns.some((pattern) => pattern.includes("*.{py,pyw}")) &&
    [".py", ".pyw"].includes(extension)
  ) {
    return [normalizedPath];
  }
  if (patterns.includes("**/*.ipynb") && extension === ".ipynb") {
    return [normalizedPath];
  }
  return [];
};

const defaultServiceNameForProvider = (provider) =>
  AI_PACKAGE_REGISTRY.find(
    (entry) => entry.provider === provider && entry.serviceName,
  )?.serviceName || `${provider || "ai"}-service`;

// Relative locations use `/` on every platform, so a reference does not depend
// on the host the scan ran on.
const posixPath = (value) => String(value).replaceAll("\\", "/");

// File components share the `file:<relative path>` bom-ref scheme of every
// other producer, so the same file seen by two collectors merges into one
// component instead of surviving under a second ref. A path whose
// characters had to be replaced carries a short digest of the exact path,
// so `a/b` and `a-b` stay apart.
const fileBomRef = (discoveryPath, filePath) => {
  const relativePath = posixPath(
    relative(discoveryPath, filePath) || basename(filePath),
  );
  const token = relativePath.replaceAll(/[^a-zA-Z0-9._:/-]+/gu, "-");
  return `file:${token === relativePath ? token : `${token}-${createHash("sha256").update(relativePath).digest("hex").slice(0, 8)}`}`;
};

const createAiFileComponent = (
  componentsByKey,
  discoveryPath,
  filePath,
  kind,
  tags = [],
) => {
  const key = `file:${posixPath(relative(discoveryPath, filePath) || basename(filePath))}`;
  if (!componentsByKey.has(key)) {
    const location = relativeOccurrenceLocation(discoveryPath, filePath);
    componentsByKey.set(key, {
      "bom-ref": fileBomRef(discoveryPath, filePath),
      type: "file",
      name: basename(filePath),
      evidence: { occurrences: [{ location }] },
      properties: [
        { name: "cdx:file:kind", value: kind },
        { name: "cdx:ai:kind", value: kind },
        { name: "cdx:ai:source", value: "source-code-analysis" },
      ],
      tags: ["ai", kind, ...tags],
    });
  }
  return componentsByKey.get(key);
};

// Longest producer name a model file may declare about itself.
const MAX_DECLARED_PRODUCER_LENGTH = 128;

/**
 * Trim and bound a producer name a model file declares about itself, such as
 * the GGUF general.organization field. The value is file-controlled free text.
 *
 * @param {unknown} value Declared producer
 * @returns {string|undefined} Usable producer name
 */
const declaredProducerName = (value) => {
  if (typeof value !== "string") {
    return undefined;
  }
  const name = value.trim();
  if (!name || name.length > MAX_DECLARED_PRODUCER_LENGTH) {
    return undefined;
  }
  return name;
};

/**
 * Build the manufacturer of a model, the organisation that created it.
 *
 * A producer the model file declares about itself wins, written with the
 * creator's full name when it is a known creator and as declared otherwise.
 * A Hub repository credits its namespace only when the namespace is the
 * creator's own organisation (meta-llama, mistralai, Qwen), because
 * re-packagers such as TheBloke, unsloth or mlx-community publish models
 * other organisations made. A model that source code calls by name uses the
 * creator id the caller resolved.
 *
 * @param {{ hubNamespace?: string, modelCreator?: string, producer?: unknown }} sources
 *   Creator evidence for the model
 * @returns {{ name: string }|undefined} Manufacturer entity
 */
const modelManufacturer = ({ hubNamespace, modelCreator, producer }) => {
  const declared = declaredProducerName(producer);
  if (declared) {
    return (
      modelCreatorEntity(modelCreatorFromOrganization(declared)) || {
        name: declared,
      }
    );
  }
  if (hubNamespace) {
    return modelCreatorEntity(modelCreatorFromOrganization(hubNamespace));
  }
  return modelCreatorEntity(modelCreator);
};

/**
 * Build the part of a bom-ref that names a local artifact by its place in the
 * scanned tree. A path whose characters had to be replaced carries a short
 * digest of the exact path, so `a/b` and `a-b` stay apart.
 *
 * @param {string} identityKey Relative path of the model
 * @returns {string} Token for the bom-ref
 */
const localIdentityToken = (identityKey) => {
  const token = identityKey.replaceAll(/[^a-zA-Z0-9._:-]+/gu, "-");
  return token === identityKey
    ? token
    : `${token}-${createHash("sha256").update(identityKey).digest("hex").slice(0, 8)}`;
};

const normalizeComponentIdentity = ({
  assetType,
  identityKey,
  modelCreator,
  modelId,
  producer,
  provider,
  version,
}) => {
  const normalizedAssetType = ["dataset", "space"].includes(assetType)
    ? assetType
    : "model";
  const normalizedModelId = String(modelId || "").trim();
  const normalizedProvider = String(provider || "ai").trim();
  const typedModelId =
    normalizedAssetType === "dataset"
      ? `datasets/${normalizedModelId.replace(/^datasets\//u, "")}`
      : normalizedAssetType === "space"
        ? `spaces/${normalizedModelId.replace(/^spaces\//u, "")}`
        : normalizedModelId;
  // A litellm route such as groq/llama3-8b or a Google resource name such as
  // models/gemini-1.5-flash has the shape of a Hub repository id but is not
  // one, so its first segment is never taken as a Hub namespace.
  const repoId =
    normalizedAssetType === "model" &&
    splitModelReference(normalizedModelId).nonHub
      ? undefined
      : normalizeHuggingFaceReference(typedModelId);
  if (
    repoId?.assetType === normalizedAssetType &&
    repoId?.repoId?.includes("/")
  ) {
    const [group, name] = repoId.repoId.split("/");
    const purl = toHuggingFacePurl(
      repoId.repoId,
      repoId.version || version,
      repositoryUrlForHuggingFaceAssetType(normalizedAssetType),
    );
    // The Hub namespace is the account that published the repository, so it
    // is the supplier. Its Hub page is the supplier url only when the model
    // came from the Hub; a routed id such as meta-llama/Llama-3-70b on
    // together keeps the name.
    const hubSupplier = toHuggingFaceSupplier(group);
    return {
      bomRef: purl,
      group,
      manufacturer:
        normalizedAssetType === "model"
          ? modelManufacturer({ hubNamespace: group, producer })
          : undefined,
      name,
      purl,
      supplier:
        hubSupplier && normalizedProvider.toLowerCase() !== "huggingface"
          ? { name: hubSupplier.name }
          : hubSupplier,
    };
  }
  return {
    bomRef: stableAiBomRef(
      normalizedAssetType,
      normalizedProvider,
      identityKey ? localIdentityToken(identityKey) : normalizedModelId,
    ),
    // Hosting, routing and local providers stay in group and
    // cdx:ai:provider. A local artifact keyed by its directory adds that
    // directory to the group, so two models called `model` do not share a
    // group and name, and with them a purl.
    group: identityKey
      ? `${normalizedProvider}/${identityKey.slice(0, identityKey.lastIndexOf("/"))}`
      : normalizedProvider,
    // Only the creator is the manufacturer.
    manufacturer:
      normalizedAssetType === "model"
        ? modelManufacturer({ modelCreator, producer })
        : undefined,
    name: normalizedModelId,
  };
};

const ensureModelComponent = (componentsByKey, key, seed) => {
  if (!componentsByKey.has(key)) {
    const identity = normalizeComponentIdentity(seed);
    const type =
      seed.assetType === "dataset"
        ? "data"
        : seed.assetType === "space"
          ? "application"
          : "machine-learning-model";
    componentsByKey.set(key, {
      "bom-ref": identity.bomRef,
      type,
      group: identity.group,
      name: identity.name,
      purl: identity.purl,
      description: seed.description,
      version: seed.version,
      licenses: seed.licenses,
      // The organisation that created the model is the manufacturer. The
      // Hugging Face namespace that published the repository is the
      // supplier.
      manufacturer: identity.manufacturer,
      supplier: identity.supplier,
      externalReferences: seed.externalReferences || [],
      evidence: { occurrences: [] },
      modelCard: seed.modelCard
        ? sanitizeStructuredValueForBom(seed.modelCard)
        : undefined,
      pedigree: seed.pedigree,
      properties: [],
      tags: ["ai"],
    });
  }
  return componentsByKey.get(key);
};

const ensureService = (servicesByKey, provider, serviceName) => {
  const normalizedProvider = provider || "ai";
  const resolvedServiceName =
    serviceName || defaultServiceNameForProvider(normalizedProvider);
  const key = `${normalizedProvider}:${resolvedServiceName}`;
  if (!servicesByKey.has(key)) {
    servicesByKey.set(key, {
      "bom-ref": `urn:service:ai:${normalizedProvider}:${String(
        serviceName || `${normalizedProvider}-service`,
      ).replaceAll(/[^a-zA-Z0-9._:-]+/gu, "-")}`,
      group: normalizedProvider,
      name: resolvedServiceName,
      provider: providerEntityForName(normalizedProvider),
      version: "observed",
      authenticated: undefined,
      xTrustBoundary: undefined,
      trustZone: undefined,
      endpoints: new Set(),
      modelRefs: new Set(),
      modelIds: new Set(),
      modelFamilies: new Set(),
      frameworks: new Set(),
      runtimes: new Set(),
      sdkImports: new Set(),
      fileRefs: new Set(),
      occurrences: [],
      properties: [],
      tags: new Set(["ai"]),
    });
  }
  return servicesByKey.get(key);
};

const syncComponentProperties = (component, data = {}) => {
  if (data.provider) {
    addUniqueProperty(component.properties, "cdx:ai:provider", data.provider);
  }
  if (data.providerAttribution) {
    addUniqueProperty(
      component.properties,
      "cdx:ai:providerAttribution",
      data.providerAttribution,
    );
  }
  if (data.kind) {
    addUniqueProperty(component.properties, "cdx:ai:kind", data.kind);
  }
  if (data.modelFamily) {
    addUniqueProperty(
      component.properties,
      "cdx:ai:modelFamily",
      data.modelFamily,
    );
  }
  if (data.artifactFormat) {
    addUniqueProperty(
      component.properties,
      "cdx:ai:artifactFormat",
      data.artifactFormat,
    );
  }
  if (data.runtime) {
    addUniqueProperty(component.properties, "cdx:ai:runtime", data.runtime);
  }
  if (data.quantization) {
    addUniqueProperty(
      component.properties,
      "cdx:ai:quantization",
      data.quantization,
    );
  }
  if (data.quantizationMethod) {
    addUniqueProperty(
      component.properties,
      "cdx:ai:quantizationMethod",
      data.quantizationMethod,
    );
  }
  if (data.unsafeDeserialization) {
    addUniqueProperty(
      component.properties,
      "cdx:ai:unsafeDeserialization",
      "true",
    );
  }
  for (const variant of data.variants || []) {
    addUniqueProperty(component.properties, "cdx:ai:variant", variant);
  }
  if (data.parameterCount !== undefined) {
    setParameterCount(component, data.parameterCount);
  }
  if (data.contextWindow !== undefined) {
    addUniqueProperty(
      component.properties,
      "cdx:ai:contextWindow",
      data.contextWindow,
    );
  }
  if (data.modality) {
    addUniqueProperty(component.properties, "cdx:ai:modality", data.modality);
  }
  if (data.source) {
    addUniqueProperty(component.properties, "cdx:ai:source", data.source);
  }
  if (data.confidence) {
    raiseConfidence(component.properties, data.confidence);
  }
  if (data.reviewNeeded) {
    addUniqueProperty(component.properties, "cdx:ai:reviewNeeded", "true");
  }
};

const aiModelVariantsFromSeed = (seed = {}) =>
  detectAiModelVariants({
    description: seed.description,
    metadata: [
      seed.artifactFormat,
      seed.modelFamily,
      seed.runtime,
      seed.source,
      seed.modelCard?.modelParameters?.task,
      ...(seed.modelCard?.modelParameters?.datasets || []).map(
        (dataset) => dataset?.name || dataset?.ref,
      ),
    ],
    modelName: [seed.modelId, seed.name],
    notes: [seed.pedigree?.notes],
    quantization: seed.quantization,
    relation:
      String(seed.pedigree?.notes || "")
        .match(/Hugging Face relation:\s*([^;]+)/u)?.[1]
        ?.trim() || seed.relation,
    tags: seed.tags,
  });

const syncServiceProperties = (service) => {
  service.properties = [];
  addUniqueProperty(service.properties, "cdx:ai:kind", "inference-service");
  addUniqueProperty(
    service.properties,
    "cdx:ai:source",
    "source-code-analysis",
  );
  const sortedFamilies = Array.from(service.modelFamilies).sort();
  const sortedModelIds = Array.from(service.modelIds).sort();
  const endpoints = Array.from(service.endpoints);
  const remoteEndpoints = [];
  const localEndpoints = [];
  for (const endpoint of endpoints) {
    try {
      const parsed = new URL(endpoint);
      if (isLocalAiHostname(parsed.hostname)) {
        localEndpoints.push(endpoint);
      } else {
        remoteEndpoints.push(endpoint);
      }
    } catch {
      // Ignore malformed endpoints captured from source strings.
    }
  }
  // Trust facts follow the deployment the evidence describes. A hosted
  // provider gains its canonical endpoint when none was written in the
  // source, and crosses a trust boundary. A local provider or a service
  // whose models all run under local runtimes stays local, even under a
  // provider id that also serves hosted models.
  const profile = AI_PROVIDER_PROFILES.get(service.group);
  const localRuntimeOnly =
    service.runtimes.size > 0 &&
    [...service.runtimes].every((runtime) => LOCAL_AI_RUNTIMES.has(runtime));
  const localProvider = LOCAL_AI_PROVIDERS.has(service.group);
  const hosted = Boolean(profile) && !localRuntimeOnly && !localProvider;
  let endpointSource =
    remoteEndpoints.length || localEndpoints.length ? "observed" : undefined;
  if (hosted) {
    service.xTrustBoundary = true;
    service.trustZone = "external";
    if (!remoteEndpoints.length && !localEndpoints.length) {
      if (profile.endpoint) {
        service.endpoints.add(profile.endpoint);
        remoteEndpoints.push(profile.endpoint);
        endpointSource = "provider-default";
      } else {
        endpointSource = "unresolved";
      }
    }
  } else if (localProvider || localRuntimeOnly) {
    service.xTrustBoundary = false;
    service.trustZone = "local";
  }
  if (endpointSource) {
    addUniqueProperty(
      service.properties,
      "cdx:ai:endpointSource",
      endpointSource,
    );
  }
  for (const modelId of sortedModelIds) {
    addUniqueProperty(service.properties, "cdx:ai:modelId", modelId);
  }
  for (const modelFamily of sortedFamilies) {
    addUniqueProperty(service.properties, "cdx:ai:modelFamily", modelFamily);
  }
  addUniqueProperty(
    service.properties,
    "cdx:ai:modelCount",
    String(sortedModelIds.length),
  );
  addUniqueProperty(
    service.properties,
    "cdx:ai:modelSelection",
    sortedModelIds.length ? "explicit" : "implicit",
  );
  addUniqueProperty(
    service.properties,
    "cdx:ai:deployment",
    hosted
      ? remoteEndpoints.length
        ? "remote"
        : "implicit"
      : localProvider || localRuntimeOnly
        ? "local"
        : remoteEndpoints.length
          ? "remote"
          : localEndpoints.length
            ? "local"
            : "implicit",
  );
  addUniqueProperty(
    service.properties,
    "cdx:ai:transportSecurity",
    localProvider || localRuntimeOnly
      ? "local-only"
      : remoteEndpoints.some((endpoint) => endpoint.startsWith("http://"))
        ? "insecure-http"
        : remoteEndpoints.length
          ? "https"
          : localEndpoints.length
            ? "local-only"
            : "unknown",
  );
  if (service.runtimes.size) {
    addUniqueProperty(
      service.properties,
      "cdx:ai:runtime",
      Array.from(service.runtimes).sort().join(","),
    );
  }
  addUniqueProperty(
    service.properties,
    "cdx:ai:confidence",
    sortedModelIds.length || service.endpoints.size ? "high" : "medium",
  );
  if (
    service.group === "ollama" ||
    Array.from(service.endpoints).some((endpoint) =>
      endpoint.includes("localhost"),
    )
  ) {
    addUniqueProperty(service.properties, "cdx:ai:reviewNeeded", "true");
  }
};

const appendImportSignals = (
  importName,
  occurrence,
  fileSignals,
  servicesByKey,
) => {
  const classification = classifyImport(importName);
  if (!classification) {
    return;
  }
  if (classification.framework) {
    fileSignals.frameworks.add(classification.framework);
  }
  if (classification.provider) {
    fileSignals.providers.add(classification.provider);
    const service = ensureService(
      servicesByKey,
      classification.provider,
      classification.serviceName,
    );
    service.sdkImports.add(importName);
    service.tags.add(classification.provider);
    appendOccurrence(
      service,
      occurrence.fileName
        ? `${occurrence.fileName}${occurrence.lineNumber ? `#L${occurrence.lineNumber}` : ""}`
        : importName,
    );
    fileSignals.serviceRefs.add(service["bom-ref"]);
    if (fileSignals.fileRef) {
      service.fileRefs.add(fileSignals.fileRef);
    }
  }
  if (classification.runtime) {
    fileSignals.runtimes.add(classification.runtime);
  }
};

const scanUrlMatches = (
  raw,
  filePath,
  discoveryPath,
  fileSignals,
  servicesByKey,
) => {
  // Ahead of its query or fragment, a URL ends where the next URL of a list
  // starts, so each of them is sanitized on its own.
  for (const match of raw.matchAll(
    /https?:\/\/(?:(?![,;|]?https?:\/\/)[^\s"'`)<?#])*(?:[?#][^\s"'`)<]*)?/giu,
  )) {
    const urlValue = sanitizeBomUrl(match[0]);
    if (!urlValue) {
      continue;
    }
    const provider = hostProviderFromValue(urlValue);
    if (!provider) {
      continue;
    }
    fileSignals.providers.add(provider);
    const service = ensureService(servicesByKey, provider, undefined);
    service.endpoints.add(urlValue);
    if (fileSignals.fileRef) {
      service.fileRefs.add(fileSignals.fileRef);
    }
    fileSignals.serviceRefs.add(service["bom-ref"]);
    appendOccurrence(
      service,
      relativeOccurrenceLocation(
        discoveryPath,
        filePath,
        lineNumberForIndex(raw, match.index),
      ),
    );
  }
};

// A plausible model id: 2-160 characters with no whitespace, starting with an
// alphanumeric (or the `@` of a scoped id such as Cloudflare's `@cf/...`) and
// otherwise limited to name, scope, version, and registry punctuation.
// Markdown prose around an inline `` `model:` `` label fails these checks, so
// documentation such as "editing the `model:` field. Run `kiro-cli chat
// --list-models`" does not become a model.
const MODEL_ID_CHARS_PATTERN = /^@?[A-Za-z0-9][A-Za-z0-9._:/@+-]*$/u;
const MODEL_ID_MIN_LENGTH = 2;
const MODEL_ID_MAX_LENGTH = 160;

const isPlausibleModelId = (value) => {
  const normalized = String(value || "").trim();
  return (
    normalized.length >= MODEL_ID_MIN_LENGTH &&
    normalized.length <= MODEL_ID_MAX_LENGTH &&
    MODEL_ID_CHARS_PATTERN.test(normalized)
  );
};

// Constructor names whose SDK is known even when the import binding was not
// captured, such as a client injected as a parameter. A generic name such as
// `Client` is never guessed without a binding.
const CONSTRUCTOR_PROVIDERS = new Map([
  ["AsyncAnthropic", "anthropic"],
  ["AsyncOpenAI", "openai"],
  ["Anthropic", "anthropic"],
  ["AzureOpenAI", "azure-openai"],
  ["Cohere", "cohere"],
  ["CohereClient", "cohere"],
  ["Groq", "groq"],
  ["HfInference", "huggingface"],
  ["InferenceClient", "huggingface"],
  ["Mistral", "mistral"],
  ["OpenAI", "openai"],
]);

const CALL_KEYWORD_HEADS = new Set([
  "await",
  "catch",
  "do",
  "else",
  "for",
  "function",
  "if",
  "return",
  "switch",
  "typeof",
  "while",
]);

const classificationFromModule = (moduleName) => {
  const entry = classifyImport(moduleName);
  return entry
    ? {
        framework: entry.framework,
        provider: entry.provider,
        runtime: entry.runtime,
        serviceName: entry.serviceName,
      }
    : undefined;
};

// The transformers library runs models itself: in Python it is a runtime with
// no hosting provider, in JavaScript the Hugging Face package both hosts and
// runs them.
const transformersClassificationForFile = (filePath) => {
  const extension = String(filePath || "").toLowerCase();
  return extension.endsWith(".py") ||
    extension.endsWith(".pyw") ||
    extension.endsWith(".ipynb")
    ? { runtime: "transformers" }
    : { provider: "huggingface", runtime: "transformers.js" };
};

const latestClientAssignment = (assignments, name, beforeIndex) => {
  for (let index = assignments.length - 1; index >= 0; index -= 1) {
    const assignment = assignments[index];
    if (assignment.name === name && assignment.index < beforeIndex) {
      return assignment;
    }
  }
  return undefined;
};

const latestSelfAssignment = (assignments, name, beforeIndex) => {
  // A class field such as `private client = new OpenAI()` is read through
  // `this.client` too, so assignments without the prefix are the fallback.
  const named = assignments.filter((assignment) => assignment.name === name);
  const onInstance = named.filter((assignment) => assignment.viaSelf);
  const candidates = onInstance.length ? onInstance : named;
  return latestClientAssignment(candidates, name, beforeIndex) || candidates[0];
};

// Resolve a dotted expression such as `client`, `openai.OpenAI` or
// `tf.pipeline` to the classification of what it was bound to: an earlier
// client assignment first, then an import binding, then a known constructor
// or helper name.
const classificationForExpression = (expression, index, context) => {
  const segments = String(expression || "")
    .split(".")
    .filter(Boolean);
  if (!segments.length || CALL_KEYWORD_HEADS.has(segments[0])) {
    return undefined;
  }
  // A client kept on the instance is read as `self.client` or `this.client`
  // and may be assigned in a method that sits below the one using it.
  const viaSelf =
    (segments[0] === "self" || segments[0] === "this") && segments.length > 1;
  const root = viaSelf ? segments[1] : segments[0];
  const last = segments.at(-1);
  const assignment = viaSelf
    ? latestSelfAssignment(context.assignments || [], root, index)
    : latestClientAssignment(context.assignments || [], root, index);
  if (assignment) {
    return assignment.classification;
  }
  const rootBinding = context.bindings?.get(root);
  if (rootBinding) {
    const classification = classificationFromModule(rootBinding.module);
    if (classification) {
      return classification;
    }
  }
  if (segments.length > 1) {
    const lastBinding = context.bindings?.get(last);
    if (lastBinding) {
      const classification = classificationFromModule(lastBinding.module);
      if (classification) {
        return classification;
      }
    }
  }
  const constructorProvider = CONSTRUCTOR_PROVIDERS.get(last);
  if (constructorProvider) {
    return { provider: constructorProvider };
  }
  if (last === "pipeline") {
    return transformersClassificationForFile(context.filePath);
  }
  return undefined;
};

// Resolve the receiver of a `from_pretrained` call, such as a transformers
// class bound under an alias.
const classificationForReceiver = (receiver, index, context) => {
  if (!receiver) {
    return undefined;
  }
  const classification = classificationForExpression(receiver, index, context);
  if (classification) {
    return classification;
  }
  const last = String(receiver).split(".").filter(Boolean).at(-1);
  if (last && /^Auto[A-Z]/u.test(last)) {
    return transformersClassificationForFile(context.filePath);
  }
  return undefined;
};

// The argument text of the call whose opening parenthesis follows the
// match, bounded so a long argument list is read once. Nesting is tracked
// on the skeleton, where string contents and comments are blanked, so a
// parenthesis inside a string or a comment does not end the search. The
// text is cut from `view` of the masked source: the skeleton by default, or
// the code view when the string literals of the arguments are needed.
const callArgumentsText = (masked, matchIndex, view = "skeleton") => {
  const { skeleton } = masked;
  const open = skeleton.indexOf("(", matchIndex);
  if (open === -1) {
    return "";
  }
  const limit = Math.min(skeleton.length, open + 1024);
  let depth = 0;
  for (let index = open; index < limit; index += 1) {
    if (skeleton[index] === "(") {
      depth += 1;
    } else if (skeleton[index] === ")") {
      depth -= 1;
      if (depth === 0) {
        return masked[view].slice(open, index + 1);
      }
    }
  }
  return masked[view].slice(open, limit);
};

// Whether constructor arguments pass a credential: an API key or token
// argument with a value, or an Authorization header. Only the presence is
// recorded, never the value.
const argumentsPassCredential = (argsText) => {
  if (/\bAuthorization\b\s*[:=]/u.test(argsText)) {
    return true;
  }
  const match = argsText.match(
    /\b(?:api[_-]?key|apiKey|access[_-]?token|auth[_-]?token|token)\b\s*[:=]\s*([^\s,)\]}]+)/iu,
  );
  if (!match) {
    return false;
  }
  const value = match[1].replace(/^["'`]|["'`]$/gu, "");
  return !["", "false", "None", "null", "undefined"].includes(value);
};

// Record which classification each client variable was assigned from, in
// source order, so a later call on the variable resolves to its constructor.
// A constructor that names its own base URL through another provider's
// literal host, such as an OpenAI client pointed at a compatible endpoint,
// resolves to that host's provider.
const scanClientAssignments = (masked, context) => {
  const assignments = [];
  const assignmentContext = { ...context, assignments };
  for (const match of masked.skeleton.matchAll(
    /(?<![\w$.])((?:(?:self|this)\.)?[A-Za-z_$][\w$]*)\s*=\s*(?:new\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(/gu,
  )) {
    // `const OpenAI = require("openai")` binds a module, which the import
    // scan records; it is not a client and must not shadow the binding.
    if (match[2] === "require") {
      continue;
    }
    let classification = classificationForExpression(
      match[2],
      match.index,
      assignmentContext,
    );
    const lastSegment = match[2].split(".").filter(Boolean).at(-1);
    let credential = false;
    if (
      classification &&
      lastSegment &&
      (/^[A-Z]/u.test(lastSegment) || CONSTRUCTOR_PROVIDERS.has(lastSegment))
    ) {
      const argsText = callArgumentsText(masked, match.index, "code");
      credential = argumentsPassCredential(argsText);
      const baseUrlMatch = argsText.match(
        /\bbase_?url\s*[:=]\s*["'`](https?:\/\/[^"'`]+)["'`]/iu,
      );
      const baseUrlProvider = baseUrlMatch
        ? hostProviderFromValue(sanitizeBomUrl(baseUrlMatch[1]))
        : undefined;
      if (baseUrlProvider) {
        classification = { ...classification, provider: baseUrlProvider };
      }
    }
    assignments.push({
      classification,
      credential,
      index: match.index,
      name: match[1].replace(/^(?:self|this)\./u, ""),
      viaSelf: /^(?:self|this)\./u.test(match[1]),
    });
  }
  return assignments;
};

// Find the call enclosing a bare model assignment by looking back over a
// bounded window for the innermost open call. A call from an earlier
// statement is skipped because a closing parenthesis or a semicolon lies
// between it and the model value.
const enclosingCallClassification = (masked, valueIndex, context) => {
  const windowStart = Math.max(0, valueIndex - 1024);
  const slice = masked.skeleton.slice(windowStart, valueIndex);
  const calls = [
    ...slice.matchAll(/([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(/gu),
  ];
  for (let callIndex = calls.length - 1; callIndex >= 0; callIndex -= 1) {
    const match = calls[callIndex];
    const afterCall = slice.slice(match.index + match[0].length);
    if (afterCall.includes(")") || afterCall.includes(";")) {
      continue;
    }
    const classification = classificationForExpression(
      match[1],
      windowStart + match.index,
      context,
    );
    if (classification) {
      return classification;
    }
  }
  return undefined;
};

// Decide the provider and runtime of one model sighting. Evidence from the
// call itself wins, then a provider the model route names, then a single
// provider the file imports when the call gave no clue, then the model
// identity and name. The tier is recorded on the component so a reader can
// tell a call-site fact from an inference. A call classification without a
// runtime is decisive: the file runtime is never backfilled onto it.
const resolveModelAttribution = (match, modelId, context) => {
  let callClassification;
  if (match.kind === "from_pretrained" || match.kind === "auto_model") {
    callClassification = classificationForReceiver(
      match.receiver,
      match.index,
      context,
    );
  } else if (match.kind === "pipeline" || match.kind === "inference_client") {
    callClassification = classificationForExpression(
      match.callee,
      match.index,
      context,
    );
  } else {
    callClassification = enclosingCallClassification(
      context.masked,
      match.valueIndex,
      context,
    );
  }
  const routeProvider = splitModelReference(modelId).routeProvider;
  let attribution;
  let provider = callClassification?.provider;
  if (provider) {
    attribution = "call-site";
  } else if (routeProvider) {
    provider = routeProvider;
    attribution = "model-route";
  } else if (!callClassification && context.fileSignals.providers.size >= 1) {
    // No call clue: fall back to the first provider the file declares, in
    // the order its hosts and imports appear. Using the same first provider
    // in every file keeps a bare assignment keyed the same way across files.
    provider = [...context.fileSignals.providers][0];
    attribution =
      context.fileSignals.providers.size === 1
        ? "file-singleton"
        : "file-import";
  } else if (modelId.includes("/") && !splitModelReference(modelId).nonHub) {
    provider = "huggingface";
    attribution = "huggingface-reference";
  } else if (providerFromModelName(modelId)) {
    provider = providerFromModelName(modelId);
    attribution = "model-name";
  } else {
    attribution = "ambiguous";
  }
  let runtime = callClassification?.runtime;
  if (
    !runtime &&
    !callClassification &&
    attribution === "file-singleton" &&
    context.fileSignals.runtimes.size === 1
  ) {
    runtime = [...context.fileSignals.runtimes][0];
  }
  const frameworks = callClassification?.framework
    ? [callClassification.framework]
    : attribution === "model-name" ||
        attribution === "file-singleton" ||
        attribution === "file-import" ||
        attribution === "ambiguous"
      ? [...context.fileSignals.frameworks]
      : [];
  return { attribution, frameworks, provider, runtime };
};

// Source languages write a model as a quoted literal; a bare `model: name`
// is a type annotation or a variable there and names no model. Prompt and
// configuration files keep the unquoted form.
const extractModelAssignments = (masked, language) => {
  const raw = masked.code;
  const byValueIndex = new Map();
  const addMatch = (match, kind, value, extra = {}) => {
    const valueIndex = match.index + match[0].lastIndexOf(value);
    // The quote that opens the value must be a real delimiter. A match
    // inside a longer string, such as a prompt that quotes an example call,
    // has its quote blanked and is data, not code. A JSON-style quoted key
    // is fine, since only the value's quote is checked.
    if (!isCodeAt(masked, valueIndex - 1)) {
      return;
    }
    if (!byValueIndex.has(valueIndex)) {
      byValueIndex.set(valueIndex, {
        ...extra,
        index: match.index,
        kind,
        value,
        valueIndex,
      });
    }
  };
  // Each pattern starts at the beginning of an identifier, so a long run of
  // identifier characters is read once and not once per position.
  for (const match of raw.matchAll(
    /(?<![\w$.])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\.\s*from_pretrained\s*\(\s*["'`]([^"'`\n]{2,160})["'`]/gu,
  )) {
    addMatch(match, "from_pretrained", match[2], { receiver: match[1] });
  }
  for (const match of raw.matchAll(
    /(?<![\w$])(?:([A-Za-z_$][\w$]*)\.)?pipeline\s*\(\s*["'`][^"'`]+["'`]\s*,\s*["'`]([^"'`\n]{2,160})["'`]/gu,
  )) {
    addMatch(match, "pipeline", match[2], {
      callee: match[1] ? `${match[1]}.pipeline` : "pipeline",
    });
  }
  if (raw.includes("InferenceClient") || raw.includes("HfInference")) {
    for (const match of raw.matchAll(
      /(?<![\w$.])(?:new\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(\s*["'`]([^"'`\n]{2,160})["'`]/gu,
    )) {
      const last = match[1].split(".").filter(Boolean).at(-1);
      if (last === "InferenceClient" || last === "HfInference") {
        addMatch(match, "inference_client", match[2], { callee: match[1] });
      }
    }
  }
  for (const match of raw.matchAll(
    /\b(AutoModel(?:For\w+)?)\s*\(\s*["'`]([^"'`\n]{2,160})["'`]/gu,
  )) {
    addMatch(match, "auto_model", match[2], { receiver: match[1] });
  }
  for (const match of raw.matchAll(
    /\bfrom_pretrained\s*\(\s*["'`]([^"'`\n]{2,160})["'`]/gu,
  )) {
    addMatch(match, "from_pretrained", match[1], {});
  }
  const assignmentPatterns = [
    /\bmodel(?:Id|Name)?\s*[:=]\s*["'`]([^"'`\n]{2,160})["'`]/gu,
    /\b(?:model|model_name|model_id)\s*=\s*["'`]([^"'`\n]{2,160})["'`]/gu,
  ];
  if (!language) {
    assignmentPatterns.push(
      /\b(?:model|model_name|model_id)\s*:\s*([A-Za-z0-9._:/-]{2,160})\b/gu,
    );
  }
  for (const pattern of assignmentPatterns) {
    for (const match of raw.matchAll(pattern)) {
      addMatch(match, "assignment", match[1]);
    }
  }
  return [...byValueIndex.values()].filter((entry) => {
    const normalized = String(entry.value || "").trim();
    if (!normalized || normalized.startsWith("http") || normalized === "auto") {
      return false;
    }
    return isPlausibleModelId(normalized);
  });
};

const extractHuggingFaceReferences = (masked) => {
  const raw = masked.code;
  const refs = [];
  const patterns = [
    /https?:\/\/huggingface\.co\/(datasets\/|spaces\/)?([^/"'`?#\s]+\/[^/"'`?#\s]+)(?:\/resolve\/[^"'`?#\s]+\/([^"'`?#\s]+))?/gu,
    // The owner part must not contain a slash: otherwise an unterminated
    // value with many slashes is retried from every one of them.
    /(?<![\w$])(?:repo_?id|model)\s*[:=]\s*["'`]([^/"'`\n]{1,160}\/[^"'`\n]{1,160})["'`]/gu,
  ];
  for (const pattern of patterns) {
    for (const match of raw.matchAll(pattern)) {
      const isUrl = match[0]?.startsWith("http");
      // A quoted `repo_id` or `model` value is read only where its opening
      // quote is code; a URL is read wherever it is, comments excepted.
      if (
        !isUrl &&
        !isCodeAt(masked, match.index + match[0].indexOf(match[1]) - 1)
      ) {
        continue;
      }
      refs.push({
        index: match.index,
        artifact: match[3],
        sourceUrl: match[0]?.startsWith("http") ? match[0] : undefined,
        value:
          match[2] !== undefined ? `${match[1] || ""}${match[2]}` : match[1],
      });
    }
  }
  return refs
    .filter(
      (entry) =>
        // URL-derived references are already anchored to a real host, while
        // quoted `repo_id`/`model` captures suffer the same backtick-as-quote
        // ambiguity as model assignments, so they must look like an id too.
        entry.sourceUrl ||
        (isPlausibleModelId(entry.value) &&
          !splitModelReference(entry.value).nonHub),
    )
    .map((entry) => {
      const reference = normalizeHuggingFaceReference(entry.value);
      return {
        artifact: entry.artifact,
        index: entry.index,
        reference,
        sourceUrl: entry.sourceUrl,
      };
    })
    .filter((entry) => entry.reference?.repoId);
};

// Unsafe deserialization calls in source text. A sighting records the call
// kind and its offset; the caller attaches the file and line. torch.load is
// safe only with a literal weights_only=True argument, and numpy.load only
// counts with allow_pickle=True. Module roots and directly imported load
// functions follow the file's own import bindings and aliases.
const unsafeLoadSightings = (masked, bindings) => {
  // A name counts as a module only when the file imports that module, so an
  // object that happens to be called `np` or `pickle` is never matched.
  const moduleRoots = {
    joblib: new Set(),
    numpy: new Set(),
    pickle: new Set(),
    torch: new Set(),
  };
  const directLoads = {
    joblib: new Set(),
    numpy: new Set(),
    pickle: new Set(),
    torch: new Set(),
  };
  for (const binding of bindings.values()) {
    const moduleRoot = String(binding.module || "").split(".")[0];
    const roots = moduleRoots[moduleRoot];
    const directs = directLoads[moduleRoot];
    if (!roots || !directs) {
      continue;
    }
    if (
      binding.imported === "load" ||
      (moduleRoot === "pickle" && binding.imported === "loads")
    ) {
      if (binding.local !== binding.imported) {
        directs.add(binding.local);
      }
    } else if (
      (!binding.imported ||
        binding.imported === "*" ||
        binding.imported === "default") &&
      (binding.module === moduleRoot || binding.local === moduleRoot)
    ) {
      roots.add(binding.local);
    }
  }
  const sightings = [];
  const seen = new Set();
  const escapeIdentifier = (name) => String(name).replaceAll("$", "\\$");
  const addSightings = (pattern, kindFor, keep) => {
    for (const match of masked.skeleton.matchAll(pattern)) {
      const argsText = callArgumentsText(masked, match.index);
      if (!keep(argsText)) {
        continue;
      }
      const kind = kindFor(match);
      const key = `${match.index}:${kind}`;
      if (!seen.has(key)) {
        seen.add(key);
        sightings.push({ index: match.index, kind });
      }
    }
  };
  for (const root of moduleRoots.pickle) {
    addSightings(
      new RegExp(
        `\\b${escapeIdentifier(root)}\\s*\\.\\s*(load|loads)\\s*\\(`,
        "gu",
      ),
      (match) => `pickle.${match[1]}`,
      () => true,
    );
  }
  for (const name of directLoads.pickle) {
    addSightings(
      new RegExp(`\\b${escapeIdentifier(name)}\\s*\\(`, "gu"),
      () => "pickle.load",
      () => true,
    );
  }
  for (const root of moduleRoots.joblib) {
    addSightings(
      new RegExp(`\\b${escapeIdentifier(root)}\\s*\\.\\s*load\\s*\\(`, "gu"),
      () => "joblib.load",
      () => true,
    );
  }
  for (const name of directLoads.joblib) {
    addSightings(
      new RegExp(`\\b${escapeIdentifier(name)}\\s*\\(`, "gu"),
      () => "joblib.load",
      () => true,
    );
  }
  const torchIsUnsafe = (argsText) =>
    !/\bweights_only\s*[:=]\s*(?:True|true)\b/u.test(argsText);
  for (const root of moduleRoots.torch) {
    addSightings(
      new RegExp(`\\b${escapeIdentifier(root)}\\s*\\.\\s*load\\s*\\(`, "gu"),
      () => "torch.load",
      torchIsUnsafe,
    );
  }
  for (const name of directLoads.torch) {
    addSightings(
      new RegExp(`\\b${escapeIdentifier(name)}\\s*\\(`, "gu"),
      () => "torch.load",
      torchIsUnsafe,
    );
  }
  const numpyIsUnsafe = (argsText) =>
    /\ballow_pickle\s*[:=]\s*(?:True|true)\b/u.test(argsText);
  for (const root of moduleRoots.numpy) {
    addSightings(
      new RegExp(`\\b${escapeIdentifier(root)}\\s*\\.\\s*load\\s*\\(`, "gu"),
      () => "numpy.load(allow_pickle=True)",
      numpyIsUnsafe,
    );
  }
  for (const name of directLoads.numpy) {
    addSightings(
      new RegExp(`\\b${escapeIdentifier(name)}\\s*\\(`, "gu"),
      () => "numpy.load(allow_pickle=True)",
      numpyIsUnsafe,
    );
  }
  return sightings.sort((a, b) => a.index - b.index);
};

const applyOccurrenceEvidence = (subject, occurrences) => {
  if (!occurrences?.length) {
    return;
  }
  subject.evidence = subject.evidence || {};
  for (const occurrence of occurrences) {
    appendOccurrenceEntry(subject.evidence, occurrence);
  }
};

const createModelComponent = (componentsByKey, seed, occurrenceLocation) => {
  const variants = normalizeDetectedVariants([
    ...(seed.variants || []),
    ...aiModelVariantsFromSeed(seed),
  ]);
  const normalizedAssetType = ["dataset", "space"].includes(seed.assetType)
    ? seed.assetType
    : "model";
  // A local artifact with no evidence of a shared identity is keyed by its
  // place in the tree, so same-named files in different directories stay
  // separate models.
  const key = `${normalizedAssetType}:${seed.provider || "ai"}:${seed.identityKey || seed.modelId}`;
  const isKnownComponent = componentsByKey.has(key);
  const component = ensureModelComponent(componentsByKey, key, seed);
  // The same model can be seen first in a file that names no creator and
  // later in one that does, so a later seed fills a missing manufacturer.
  if (isKnownComponent && !component.manufacturer) {
    const { manufacturer } = normalizeComponentIdentity(seed);
    if (manufacturer) {
      component.manufacturer = manufacturer;
    }
  }
  syncComponentProperties(component, {
    artifactFormat: seed.artifactFormat,
    confidence: seed.confidence,
    contextWindow: seed.contextWindow,
    kind: normalizedAssetType,
    modality: seed.modality,
    modelFamily: seed.modelFamily,
    parameterCount: seed.parameterCount,
    provider: seed.provider,
    providerAttribution: seed.providerAttribution,
    quantization: seed.quantization,
    quantizationMethod: seed.quantizationMethod,
    reviewNeeded: seed.reviewNeeded,
    runtime: seed.runtime,
    source: seed.source,
    unsafeDeserialization: seed.unsafeDeserialization,
  });
  if (occurrenceLocation) {
    appendOccurrence(component.evidence, occurrenceLocation);
  }
  if (seed.tags?.length) {
    component.tags = [
      ...new Set([...(component.tags || []), ...seed.tags, ...variants]),
    ];
  }
  if (seed.externalReferences?.length) {
    component.externalReferences = [
      ...new Map(
        [
          ...(component.externalReferences || []),
          ...seed.externalReferences,
        ].map((reference) => [`${reference.type}:${reference.url}`, reference]),
      ).values(),
    ];
  }
  if (seed.licenses?.length && !component.licenses?.length) {
    component.licenses = seed.licenses;
  }
  if (!component.modelCard && seed.modelCard) {
    component.modelCard = sanitizeStructuredValueForBom(seed.modelCard);
  }
  const mergedPedigree = mergePedigreeVariants(
    component.pedigree || seed.pedigree,
    variants,
  );
  if (mergedPedigree) {
    component.pedigree = mergedPedigree;
  }
  if (!component.description && seed.description) {
    component.description = seed.description;
  }
  if (!component.version && seed.version) {
    component.version = seed.version;
  }
  return component;
};

// -----------------------------------------------------------------------------
// Section: artifact collectors (Modelfile and GGUF)
// -----------------------------------------------------------------------------

// Attach a model to the one service its attribution names, with only the
// frameworks and runtime attributed to that model. A model with no provider
// is attached to no service.
const attachModelToServices = (
  servicesByKey,
  modelComponent,
  attribution,
  fileSignals,
) => {
  if (!attribution?.provider) {
    return;
  }
  const service = ensureService(
    servicesByKey,
    attribution.provider,
    attribution.serviceName,
  );
  service.modelRefs.add(modelComponent["bom-ref"]);
  service.modelIds.add(modelComponent.name);
  const family = modelFamilyFromName(modelComponent.name);
  if (family) {
    service.modelFamilies.add(family);
  }
  for (const framework of attribution.frameworks || []) {
    service.frameworks.add(framework);
    service.tags.add(framework);
  }
  if (attribution.runtime) {
    service.runtimes.add(attribution.runtime);
  }
  if (fileSignals?.fileRef) {
    service.fileRefs.add(fileSignals.fileRef);
  }
  if (fileSignals) {
    fileSignals.serviceRefs.add(service["bom-ref"]);
  }
};

const collectTextAiInventory = (discoveryPath, options = {}, config = {}) => {
  const scanRoot = scanRootOf(discoveryPath);
  const componentsByKey = new Map();
  const servicesByKey = new Map();
  const dependencyMap = new Map();
  const sourceFiles = getSourceFiles(
    discoveryPath,
    config.patterns || [],
    options,
  );
  for (const filePath of sourceFiles) {
    const raw = readAiTextFile(filePath, scanRoot);
    if (raw === undefined) {
      continue;
    }
    const fileKey = relative(discoveryPath, filePath) || basename(filePath);
    const fileSignals = createFileSignals();
    if (config.fileKind) {
      fileSignals.fileRef = createAiFileComponent(
        componentsByKey,
        discoveryPath,
        filePath,
        config.fileKind,
        config.tags,
      )["bom-ref"];
    }
    const language = maskLanguageForPath(filePath);
    const masked = maskSource(raw, language);
    scanUrlMatches(
      masked.code,
      filePath,
      discoveryPath,
      fileSignals,
      servicesByKey,
    );
    const importMatches = extractImportNames(masked.code);
    const bindings = new Map();
    for (const match of importMatches) {
      for (const binding of match.bindings) {
        bindings.set(binding.local, binding);
      }
    }
    const attributionContext = {
      bindings,
      filePath,
      fileSignals,
      masked,
    };
    attributionContext.assignments = scanClientAssignments(
      masked,
      attributionContext,
    );
    for (const match of importMatches) {
      for (const importName of match.names) {
        appendImportSignals(
          importName,
          {
            fileName: fileKey,
            lineNumber: lineNumberForIndex(raw, match.index),
          },
          fileSignals,
          servicesByKey,
        );
      }
    }
    for (const match of extractModelAssignments(masked, language)) {
      const modelId = String(match.value || "").trim();
      const { attribution, frameworks, provider, runtime } =
        resolveModelAttribution(match, modelId, attributionContext);
      // The creator lookup keeps its file-wide context: the first provider
      // any host or import in the file declares, every declared provider,
      // and every runtime. A compatible endpoint named in the file is the
      // hosting evidence the creator rules already read, even when the
      // client class itself belongs to another SDK.
      const component = createModelComponent(
        componentsByKey,
        {
          assetType: "model",
          confidence: "medium",
          kind: "model",
          modelCreator: resolveModelCreator(modelId, {
            fileProviders: fileSignals.providers,
            provider: Array.from(fileSignals.providers)[0],
            runtimes: fileSignals.runtimes,
          }),
          modelFamily: modelFamilyFromName(modelId),
          modelId,
          provider,
          providerAttribution: attribution,
          reviewNeeded: provider === "ollama" || attribution === "ambiguous",
          runtime,
          source: "source-code-analysis",
          tags: frameworks,
        },
        relativeOccurrenceLocation(
          discoveryPath,
          filePath,
          lineNumberForIndex(raw, match.index),
        ),
      );
      fileSignals.modelRefs.add(component["bom-ref"]);
      attachModelToServices(
        servicesByKey,
        component,
        { frameworks, provider, runtime },
        fileSignals,
      );
    }
    for (const match of extractHuggingFaceReferences(masked)) {
      const occurrenceLocation = relativeOccurrenceLocation(
        discoveryPath,
        filePath,
        lineNumberForIndex(raw, match.index),
      );
      const assetType = match.reference.assetType;
      const [group, name] = match.reference.repoId.split("/");
      const artifactDetails = extractHuggingFaceArtifactDetails(
        match.sourceUrl,
      );
      const component = createModelComponent(
        componentsByKey,
        {
          assetType,
          artifactFormat: artifactDetails.artifactFormat,
          confidence: "high",
          externalReferences: [
            {
              type: "distribution",
              url:
                artifactDetails.sourceUrl ||
                toHuggingFaceAssetUrl(assetType, match.reference.repoId),
            },
          ],
          modelFamily:
            assetType === "model" ? modelFamilyFromName(name) : undefined,
          modelId: match.reference.repoId,
          provider: "huggingface",
          providerAttribution: "huggingface-reference",
          quantization: artifactDetails.quantization,
          source: "source-code-analysis",
          tags: ["huggingface", assetType],
          version: match.reference.version,
        },
        occurrenceLocation,
      );
      component.group = group;
      component.name = name;
      fileSignals.modelRefs.add(component["bom-ref"]);
      attachModelToServices(
        servicesByKey,
        component,
        { frameworks: [], provider: "huggingface" },
        fileSignals,
      );
    }
    // Unsafe loads in this source flag the source file itself, with the
    // file and line of each load recorded as an occurrence.
    let unsafeSourceFileRef;
    for (const sighting of unsafeLoadSightings(masked, bindings)) {
      const loadFileComponent = createAiFileComponent(
        componentsByKey,
        discoveryPath,
        filePath,
        "source-file",
        ["unsafe-deserialization"],
      );
      unsafeSourceFileRef = loadFileComponent["bom-ref"];
      addUniqueProperty(
        loadFileComponent.properties,
        "cdx:ai:unsafeDeserialization",
        "true",
      );
      addUniqueProperty(
        loadFileComponent.properties,
        "cdx:ai:unsafeDeserializationUse",
        sighting.kind,
      );
      appendOccurrenceEntry(loadFileComponent.evidence, {
        location: relativeOccurrenceLocation(
          discoveryPath,
          filePath,
          lineNumberForIndex(raw, sighting.index),
        ),
      });
    }
    // A service is authenticated only when this file's code passes a
    // credential to its client constructor or reads the provider's known
    // environment variable. An import or a name alone never sets it.
    const credentialedProviders = new Set();
    for (const assignment of attributionContext.assignments) {
      if (assignment.credential && assignment.classification?.provider) {
        credentialedProviders.add(assignment.classification.provider);
      }
    }
    for (const { pattern, provider } of AI_PROVIDER_ENVIRONMENT_READS) {
      if (fileSignals.providers.has(provider) && pattern.test(masked.code)) {
        credentialedProviders.add(provider);
      }
    }
    for (const service of servicesByKey.values()) {
      if (credentialedProviders.has(service.group)) {
        service.authenticated = true;
      }
    }
    if (fileSignals.fileRef) {
      const fileDeps = new Set([
        ...fileSignals.modelRefs,
        ...fileSignals.serviceRefs,
      ]);
      if (fileDeps.size) {
        dependencyMap.set(fileSignals.fileRef, fileDeps);
      }
    }
    if (unsafeSourceFileRef && unsafeSourceFileRef !== fileSignals.fileRef) {
      const loadDeps = new Set([
        ...fileSignals.modelRefs,
        ...fileSignals.serviceRefs,
      ]);
      if (loadDeps.size) {
        dependencyMap.set(unsafeSourceFileRef, loadDeps);
      }
    }
  }
  return { componentsByKey, dependencyMap, servicesByKey };
};

const collectConfiguredTextAiInventory = (discoveryPath, options, config) => {
  const { componentsByKey, dependencyMap, servicesByKey } =
    collectTextAiInventory(discoveryPath, options, config);
  return buildAiInventoryResult(componentsByKey, servicesByKey, dependencyMap);
};

// -----------------------------------------------------------------------------
// Section: inventory collectors
// -----------------------------------------------------------------------------

/**
 * Collect AI-related inventory from JavaScript and TypeScript sources.
 *
 * @param {string} discoveryPath directory or file being analyzed
 * @param {Object} [options={}] collection options
 * @returns {{ components: Object[], dependencies: Object[], services: Object[] }} AI inventory
 */
export function collectJsAiInventory(discoveryPath, options = {}) {
  const scanRoot = scanRootOf(discoveryPath);
  const { componentsByKey, dependencyMap, servicesByKey } =
    collectTextAiInventory(
      discoveryPath,
      options,
      TEXT_AI_INVENTORY_CONFIGS.javascript,
    );
  for (const filePath of getMatchingFiles(
    discoveryPath,
    MODEFILE_PATTERNS,
    options,
  )) {
    const raw = readAiTextFile(filePath, scanRoot);
    if (raw === undefined) {
      continue;
    }
    const parsed = parseOllamaModelfile(raw);
    if (!parsed.from) {
      continue;
    }
    const fromValue = parsed.from.replace(/^FROM\s+/iu, "").trim();
    // FROM takes a model name or the path of a GGUF file or model directory.
    // An absolute or home path is a place on the author's machine, so only its
    // last segment names the model.
    const modelId =
      win32.isAbsolute(fromValue) || fromValue.startsWith("~")
        ? win32.basename(fromValue, ".gguf")
        : fromValue;
    if (!modelId) {
      continue;
    }
    const fileComponent = createAiFileComponent(
      componentsByKey,
      discoveryPath,
      filePath,
      "model-config-file",
      ["ollama", "modelfile"],
    );
    const component = createModelComponent(
      componentsByKey,
      {
        artifactFormat: "modelfile",
        confidence: "high",
        licenses: getLicenses({ license: parsed.license }),
        modelFamily: modelFamilyFromName(modelId),
        modelId,
        provider: normalizeHuggingFaceReference(modelId)
          ? "huggingface"
          : "ollama",
        reviewNeeded: true,
        runtime: "ollama",
        source: "local-config",
        tags: ["ollama", "modelfile"],
      },
      relativeOccurrenceLocation(discoveryPath, filePath),
    );
    dependencyMap.set(
      fileComponent["bom-ref"],
      new Set([component["bom-ref"]]),
    );
    attachModelToServices(
      servicesByKey,
      component,
      { frameworks: [], provider: "ollama", runtime: "ollama" },
      { fileRef: fileComponent["bom-ref"], serviceRefs: new Set() },
    );
  }
  for (const filePath of uniqueArtifactFiles(
    getMatchingFiles(discoveryPath, GGUF_PATTERNS, options),
  )) {
    let metadata;
    try {
      metadata = readGgufMetadata(filePath);
    } catch {
      continue;
    }
    const fileComponent = createAiFileComponent(
      componentsByKey,
      discoveryPath,
      filePath,
      "model-artifact-file",
      ["gguf"],
    );
    const parsedFileName = parseGgufFilename(filePath);
    const contextWindow = contextWindowFromGgufMetadata(metadata);
    const quantization =
      ggufFileTypeName(metadata["general.file_type"]) ||
      parsedFileName?.encoding ||
      quantizationValueFromFilename(filePath);
    applyGgufProperties(fileComponent, metadata, parsedFileName, true);
    const component = createModelComponent(
      componentsByKey,
      {
        artifactFormat: "gguf",
        confidence: "high",
        contextWindow,
        description: metadata["general.description"],
        externalReferences: createGgufExternalReferences(metadata),
        licenses: getLicenses({ license: metadata["general.license"] }),
        modelCard: createGgufModelCard(metadata, parsedFileName),
        modelFamily: modelFamilyFromName(
          metadata["general.name"] ||
            metadata["general.basename"] ||
            ggufModelIdFromFilename(parsedFileName, filePath),
        ),
        modelId:
          metadata["general.name"] ||
          ggufModelIdFromFilename(parsedFileName, filePath),
        parameterCount: metadata["general.parameter_count"],
        pedigree: createGgufPedigree(metadata),
        // general.organization is the creator the file declares, so it is
        // the manufacturer even when it is not a known creator.
        producer: metadata["general.organization"],
        provider: metadata["general.organization"] || "local",
        quantization,
        reviewNeeded: true,
        runtime: "llama.cpp",
        source: "local-artifact",
        tags: [
          "gguf",
          "local-model",
          ...(Array.isArray(metadata["general.tags"])
            ? metadata["general.tags"]
            : []
          ).filter(Boolean),
          parsedFileName?.sidecar,
          parsedFileName?.type,
        ].filter(Boolean),
        variants:
          parsedFileName?.type === "LoRA"
            ? ["adapter"]
            : parsedFileName?.sidecar
              ? [parsedFileName.sidecar]
              : undefined,
        version: metadata["general.version"] || parsedFileName?.version,
      },
      relativeOccurrenceLocation(discoveryPath, filePath),
    );
    applyGgufProperties(component, metadata, parsedFileName, false);
    linkModelToArtifacts(dependencyMap, component["bom-ref"], [
      fileComponent["bom-ref"],
    ]);
  }

  const modelResolver = createLocalModelResolver(discoveryPath, scanRoot);
  const safetensorsGroups = new Map();
  // Names of every safetensors file found in a directory, parsed or not, so a
  // shard index is compared with what is on disk.
  const safetensorsNamesByDirectory = new Map();
  for (const filePath of uniqueArtifactFiles(
    getMatchingFiles(discoveryPath, SAFETENSORS_PATTERNS, options).filter(
      (filePath) => !isVendoredArtifactPath(filePath),
    ),
  )) {
    const directoryPath = dirname(filePath);
    const directoryNames =
      safetensorsNamesByDirectory.get(directoryPath) || new Set();
    directoryNames.add(basename(filePath));
    safetensorsNamesByDirectory.set(directoryPath, directoryNames);
    const inspected = inspectSafetensors(filePath);
    const fileComponent = createAiFileComponent(
      componentsByKey,
      discoveryPath,
      filePath,
      "model-artifact-file",
      ["safetensors"],
    );
    if (!inspected.ok) {
      markUnparsedArtifact(fileComponent);
      continue;
    }
    const header = inspected.header;
    addUniqueProperty(
      fileComponent.properties,
      "cdx:ai:artifactFormat",
      "safetensors",
    );
    addUniqueProperty(
      fileComponent.properties,
      "cdx:safetensors:tensorCount",
      header.tensorCount || undefined,
    );
    addUniqueProperty(
      fileComponent.properties,
      "cdx:safetensors:parameterCount",
      header.totalParameters || undefined,
    );
    if (header.dtypes.length) {
      addUniqueProperty(
        fileComponent.properties,
        "cdx:safetensors:dtypes",
        header.dtypes.join(","),
      );
    }
    // The format token names the framework that wrote the file. The other
    // metadata entries are free text and only their number is recorded.
    addUniqueProperty(
      fileComponent.properties,
      "cdx:safetensors:format",
      header.format,
    );
    addUniqueProperty(
      fileComponent.properties,
      "cdx:safetensors:metadataKeyCount",
      header.metadataKeyCount || undefined,
    );
    addArtifactHash(fileComponent, filePath, scanRoot);
    const { stem, isShard } = deshardedStem(basename(filePath, ".safetensors"));
    // Group shards of the same checkpoint (and co-located single files) so a
    // multi-file model is one component.
    const groupKey = `${directoryPath}::${stem}`;
    let group = safetensorsGroups.get(groupKey);
    if (!group) {
      group = {
        directoryPath,
        stem,
        isShard,
        // The first matching file on the sorted discovery list. Occurrence
        // evidence must point at a path that exists, so a sharded group cites
        // its first shard rather than a synthesized `<stem>.safetensors`.
        firstFilePath: filePath,
        fileRefs: [],
        totalParameters: 0,
        dataBytes: 0,
        parsedNames: new Set(),
        quantMethod: undefined,
      };
      safetensorsGroups.set(groupKey, group);
    }
    group.isShard = group.isShard || isShard;
    group.fileRefs.push(fileComponent["bom-ref"]);
    group.parsedNames.add(basename(filePath));
    group.totalParameters += header.totalParameters || 0;
    group.dataBytes += header.dataBytes || 0;
    group.quantMethod =
      group.quantMethod ||
      quantizationMethodFromText(header.metadata?.quant_method) ||
      quantizationMethodFromText(basename(filePath));
  }
  // A directory can hold several distinct checkpoints (for example
  // `model.safetensors` alongside `adapter_model.safetensors`). They share one
  // sibling config.json, so resolve the config identity only for the group that
  // carries the primary weights and let the others keep their own stem.
  const groupsByDirectory = new Map();
  for (const group of safetensorsGroups.values()) {
    const peers = groupsByDirectory.get(group.directoryPath) || [];
    peers.push(group);
    groupsByDirectory.set(group.directoryPath, peers);
  }
  for (const group of safetensorsGroups.values()) {
    const peers = groupsByDirectory.get(group.directoryPath) || [];
    const isPrimaryGroup =
      peers.length === 1 ||
      group.stem === "model" ||
      group.stem === "pytorch_model" ||
      group.isShard;
    const identity = modelResolver.resolve(
      group.firstFilePath,
      group.stem,
      isPrimaryGroup,
    );
    const component = createModelComponent(
      componentsByKey,
      {
        artifactFormat: "safetensors",
        confidence: identity.hasHubIdentity ? "high" : "medium",
        identityKey: identity.identityKey,
        modelFamily: modelFamilyFromName(identity.modelId),
        modelId: identity.modelId,
        parameterCount: group.totalParameters || undefined,
        provider: identity.provider,
        quantizationMethod: group.quantMethod,
        reviewNeeded: true,
        source: "local-artifact",
        tags: ["safetensors", "local-model"],
        variants: group.isShard ? ["sharded"] : undefined,
      },
      relativeOccurrenceLocation(discoveryPath, group.firstFilePath),
    );
    // A shard index lists every shard of the checkpoint, so a shard that is
    // absent, or one the index does not name, is reported on the model.
    const allNames =
      safetensorsNamesByDirectory.get(group.directoryPath) || new Set();
    const groupNames = new Set(
      Array.from(allNames).filter(
        (name) =>
          deshardedStem(name.slice(0, -".safetensors".length)).stem ===
          group.stem,
      ),
    );
    const comparison = compareSafetensorsIndex(
      join(group.directoryPath, `${group.stem}.safetensors.index.json`),
      scanRoot,
      groupNames,
    );
    if (comparison) {
      setScalarProperty(
        component.properties,
        "cdx:safetensors:missingShardCount",
        String(comparison.missing),
      );
      setScalarProperty(
        component.properties,
        "cdx:safetensors:unexpectedShardCount",
        String(comparison.unexpected),
      );
      // The index total is the sum of the tensor bytes of all shards, so it
      // is compared only when every shard is present and valid.
      if (
        comparison.totalSize !== undefined &&
        !comparison.missing &&
        groupNames.size === group.parsedNames.size &&
        comparison.totalSize !== group.dataBytes
      ) {
        setScalarProperty(
          component.properties,
          "cdx:safetensors:indexSizeMismatch",
          "true",
        );
      }
    }
    // Two groups can still resolve to the same model component (for example a
    // repository whose config identity matches its stem), so merge the
    // artifact edges instead of replacing them.
    linkModelToArtifacts(dependencyMap, component["bom-ref"], group.fileRefs);
  }

  const onnxDirectoryListings = new Map();
  for (const filePath of uniqueArtifactFiles(
    getMatchingFiles(discoveryPath, ONNX_PATTERNS, options).filter(
      (filePath) => !isVendoredArtifactPath(filePath),
    ),
  )) {
    const fileComponent = createAiFileComponent(
      componentsByKey,
      discoveryPath,
      filePath,
      "model-artifact-file",
      ["onnx"],
    );
    // The protobuf header is read by offset without loading the graph, so
    // producer and opset provenance is cheap even for large models.
    const onnxHeader = readOnnxHeader(filePath);
    if (!onnxHeader) {
      markUnparsedArtifact(fileComponent);
      continue;
    }
    addUniqueProperty(
      fileComponent.properties,
      "cdx:ai:artifactFormat",
      "onnx",
    );
    addUniqueProperty(
      fileComponent.properties,
      "cdx:onnx:irVersion",
      String(onnxHeader.irVersion),
    );
    // Producer names are tool identifiers such as "pytorch"; they name the
    // exporter rather than any user or environment detail. They are file
    // text, so they are bounded and sanitized.
    for (const [name, value] of [
      ["cdx:onnx:producer", onnxHeader.producerName],
      ["cdx:onnx:producerVersion", onnxHeader.producerVersion],
      ["cdx:onnx:domain", onnxHeader.domain],
    ]) {
      if (value) {
        addUniqueProperty(
          fileComponent.properties,
          name,
          value.slice(0, MAX_ONNX_TEXT_PROPERTY_CHARS),
        );
      }
    }
    if (onnxHeader.opsets.length) {
      addUniqueProperty(
        fileComponent.properties,
        "cdx:onnx:opsets",
        onnxHeader.opsets
          .map((opset) => `${opset.domain}:${opset.version}`)
          .join(","),
      );
    }
    // metadata_props values are free text. Only their number and the names of
    // a few keys known to be harmless are recorded.
    addUniqueProperty(
      fileComponent.properties,
      "cdx:onnx:metadataPropsCount",
      onnxHeader.metadataPropsCount || undefined,
    );
    if (onnxHeader.metadataKeys.length) {
      addUniqueProperty(
        fileComponent.properties,
        "cdx:onnx:metadataKeys",
        onnxHeader.metadataKeys.join(","),
      );
    }
    const stem = basename(filePath, extname(filePath));
    addUniqueProperty(
      fileComponent.properties,
      "cdx:ai:artifactVariant",
      onnxArtifactVariant(stem),
    );
    addArtifactHash(fileComponent, filePath, scanRoot);
    const sidecarRefs = [];
    for (const sidecarPath of findOnnxExternalDataFiles(
      filePath,
      onnxDirectoryListings,
    )) {
      const sidecar = createAiFileComponent(
        componentsByKey,
        discoveryPath,
        sidecarPath,
        "model-external-data-file",
        ["onnx", "external-data"],
      );
      addArtifactHash(sidecar, sidecarPath, scanRoot);
      sidecarRefs.push(sidecar["bom-ref"]);
    }
    if (sidecarRefs.length) {
      addUniqueProperty(
        fileComponent.properties,
        "cdx:onnx:externalData",
        "true",
      );
      addUniqueProperty(
        fileComponent.properties,
        "cdx:onnx:externalDataFileCount",
        String(sidecarRefs.length),
      );
      linkModelToArtifacts(
        dependencyMap,
        fileComponent["bom-ref"],
        sidecarRefs,
      );
    }
    const identity = modelResolver.resolve(filePath, stem);
    const component = createModelComponent(
      componentsByKey,
      {
        artifactFormat: "onnx",
        confidence: "high",
        identityKey: identity.identityKey,
        modelFamily: modelFamilyFromName(identity.modelId),
        modelId: identity.modelId,
        provider: identity.provider,
        reviewNeeded: true,
        source: "local-artifact",
        tags: ["onnx", "local-model"],
      },
      relativeOccurrenceLocation(discoveryPath, filePath),
    );
    linkModelToArtifacts(dependencyMap, component["bom-ref"], [
      fileComponent["bom-ref"],
    ]);
  }

  // Clear pickle extensions are flagged by extension alone (see the note
  // at PICKLE_MODEL_PATTERNS). A `.pth` file needs pickle or zip magic,
  // since path-configuration shims share the extension. The generic `.bin`
  // extension keeps the name and size corroboration: a model-like basename
  // and at least MIN_PICKLE_MODEL_BYTES bytes, because firmware and raw
  // data files also use `.bin`. Dependency payload directories are skipped
  // entirely, whatever the extension.
  const pickleArtifactFormatFor = (filePath) => {
    if (isVendoredArtifactPath(filePath)) {
      return undefined;
    }
    const extension = extname(filePath).toLowerCase();
    if (PICKLE_BY_EXTENSION.has(extension)) {
      return PYTORCH_PICKLE_EXTENSIONS.has(extension)
        ? "pytorch-pickle"
        : "python-pickle";
    }
    if (extension === ".pth") {
      return hasPickleMagic(filePath, scanRoot) ? "pytorch-pickle" : undefined;
    }
    if (extension === ".bin") {
      if (
        !/(model|weights|pytorch|checkpoint|ckpt|adapter|lora|diffusion|embed)/u.test(
          basename(filePath).toLowerCase(),
        )
      ) {
        return undefined;
      }
      try {
        return statSync(filePath).size >= MIN_PICKLE_MODEL_BYTES
          ? "pytorch-pickle"
          : undefined;
      } catch {
        return undefined;
      }
    }
    return undefined;
  };
  // Format classification runs before the hardlink dedupe, so a second
  // name for one checkpoint that fails the `.bin` gate cannot hide the
  // name that passes it.
  const pickleFormats = new Map(
    getMatchingFiles(discoveryPath, PICKLE_MODEL_PATTERNS, options).map(
      (filePath) => [filePath, pickleArtifactFormatFor(filePath)],
    ),
  );
  for (const filePath of uniqueArtifactFiles(
    [...pickleFormats].flatMap(([filePath, format]) =>
      format ? [filePath] : [],
    ),
  )) {
    const artifactFormat = pickleFormats.get(filePath);
    const lowerName = basename(filePath).toLowerCase();
    const fileComponent = createAiFileComponent(
      componentsByKey,
      discoveryPath,
      filePath,
      "model-artifact-file",
      [artifactFormat],
    );
    // Loading a pickle artifact can execute arbitrary code; surface this
    // on both the model and its file so security audit rules can flag
    // untrusted artifacts either way they are referenced.
    addUniqueProperty(
      fileComponent.properties,
      "cdx:ai:artifactFormat",
      artifactFormat,
    );
    addUniqueProperty(
      fileComponent.properties,
      "cdx:ai:unsafeDeserialization",
      "true",
    );
    addArtifactHash(fileComponent, filePath, scanRoot);
    const modelId = basename(filePath).replace(/\.[^.]+$/u, "");
    const pickleIdentity = modelResolver.resolve(filePath, modelId, false);
    const component = createModelComponent(
      componentsByKey,
      {
        artifactFormat,
        confidence: "medium",
        identityKey: pickleIdentity.identityKey,
        modelFamily: modelFamilyFromName(modelId),
        modelId,
        provider: "local",
        quantizationMethod: quantizationMethodFromText(lowerName),
        reviewNeeded: true,
        source: "local-artifact",
        tags:
          artifactFormat === "python-pickle"
            ? ["pickle", "local-model"]
            : ["pytorch", "pickle", "local-model"],
        unsafeDeserialization: true,
      },
      relativeOccurrenceLocation(discoveryPath, filePath),
    );
    linkModelToArtifacts(dependencyMap, component["bom-ref"], [
      fileComponent["bom-ref"],
    ]);
  }

  return buildAiInventoryResult(componentsByKey, servicesByKey, dependencyMap);
}

/**
 * Collect AI inventory from local Hugging Face repository metadata files.
 *
 * @param {string} discoveryPath directory or file being analyzed
 * @param {Object} [options={}] collection options
 * @returns {{ components: Object[], dependencies: Object[], services: Object[] }} AI inventory
 */
export function collectHuggingFaceRepoAiInventory(discoveryPath, options = {}) {
  const scanRoot = scanRootOf(discoveryPath);
  const componentsByKey = new Map();
  const dependencyMap = new Map();
  const repoMetadata = new Map();
  const rememberRepoEntry = (filePath) => {
    const directoryPath = dirname(filePath);
    if (!repoMetadata.has(directoryPath)) {
      repoMetadata.set(directoryPath, {
        adapterConfig: undefined,
        cardData: undefined,
        config: undefined,
        files: new Set(),
      });
    }
    repoMetadata.get(directoryPath).files.add(filePath);
    return repoMetadata.get(directoryPath);
  };

  for (const filePath of getMatchingFiles(
    discoveryPath,
    HUGGING_FACE_MODEL_CARD_PATTERNS,
    options,
  )) {
    const raw = readAiTextFile(filePath, scanRoot);
    if (raw === undefined) {
      continue;
    }
    const cardData = parseHuggingFaceReadmeFrontmatter(raw);
    if (!hasHuggingFaceCardSignals(cardData)) {
      continue;
    }
    rememberRepoEntry(filePath).cardData = cardData;
  }

  for (const filePath of getMatchingFiles(
    discoveryPath,
    HUGGING_FACE_CONFIG_PATTERNS,
    options,
  )) {
    const config = parseJsonObject(filePath, scanRoot);
    if (
      !config?.model_type &&
      !config?.architectures &&
      !config?.quantization_config &&
      !config?.max_position_embeddings
    ) {
      continue;
    }
    rememberRepoEntry(filePath).config = config;
  }

  for (const filePath of getMatchingFiles(
    discoveryPath,
    HUGGING_FACE_ADAPTER_PATTERNS,
    options,
  )) {
    const adapterConfig = parseJsonObject(filePath, scanRoot);
    if (!adapterConfig?.base_model_name_or_path && !adapterConfig?.peft_type) {
      continue;
    }
    rememberRepoEntry(filePath).adapterConfig = adapterConfig;
  }

  for (const [directoryPath, metadata] of repoMetadata.entries()) {
    const repoId =
      normalizeHuggingFaceReference(metadata.cardData?.modelId)?.repoId ||
      normalizeHuggingFaceReference(metadata.cardData?.model_id)?.repoId ||
      normalizeHuggingFaceReference(metadata.cardData?.id)?.repoId ||
      normalizeHuggingFaceReference(metadata.config?._name_or_path)?.repoId ||
      repoIdFromFixtureDirectory(Array.from(metadata.files)[0]);
    const modelId = repoId || basename(directoryPath);
    const quantization =
      quantizationValueFromConfig(metadata.config?.quantization_config) ||
      metadata.cardData?.quantization ||
      metadata.cardData?.quantization_config;
    const modelOccurrenceLocation = relativeOccurrenceLocation(
      discoveryPath,
      Array.from(metadata.files)[0],
    );
    const modelCard = createHuggingFaceModelCard(
      metadata.cardData,
      metadata.config,
      (dataset) => {
        const datasetReference = createHuggingFaceDatasetReference(dataset, {
          componentSource: "local-huggingface-metadata",
          componentTags: ["ai", "dataset", "huggingface"],
          urlSanitizer: sanitizeBomUrl,
        });
        if (!datasetReference) {
          return undefined;
        }
        const datasetComponent = ensureModelComponent(
          componentsByKey,
          `dataset:${datasetReference.modelId}`,
          {
            assetType: "dataset",
            description: datasetReference.description,
            externalReferences: datasetReference.externalReferences,
            modelId: datasetReference.modelId,
            provider: datasetReference.provider,
          },
        );
        datasetComponent.group = datasetReference.group;
        datasetComponent.name = datasetReference.name;
        datasetComponent.purl = datasetReference.purl;
        datasetComponent.data = datasetReference.component.data;
        datasetComponent.tags = [
          ...new Set([
            ...(datasetComponent.tags || []),
            "ai",
            "dataset",
            "huggingface",
          ]),
        ];
        datasetComponent.properties =
          datasetReference.component.properties || [];
        applyOccurrenceEvidence(datasetComponent, [
          { location: modelOccurrenceLocation },
        ]);
        if (!dependencyMap.has(modelId)) {
          dependencyMap.set(modelId, new Set());
        }
        dependencyMap.get(modelId).add(datasetComponent["bom-ref"]);
        return datasetReference.ref;
      },
      { urlSanitizer: sanitizeBomUrl },
    );
    const pedigree = createHuggingFacePedigree(
      metadata.cardData,
      metadata.adapterConfig,
      quantization,
    );
    const variants = detectAiModelVariants({
      description:
        metadata.cardData?.model_description || metadata.cardData?.description,
      metadata: [
        metadata.adapterConfig?.peft_type,
        metadata.cardData?.library_name,
      ],
      modelName: modelId,
      notes: [pedigree?.notes],
      quantization,
      relation:
        metadata.cardData?.base_model_relation ||
        metadata.adapterConfig?.base_model_relation ||
        (metadata.adapterConfig?.base_model_name_or_path
          ? "adapter"
          : undefined),
      tags: metadata.cardData?.tags,
    });
    const component = createModelComponent(
      componentsByKey,
      {
        assetType: "model",
        confidence: "high",
        contextWindow: metadata.config?.max_position_embeddings,
        description:
          metadata.cardData?.model_description ||
          metadata.cardData?.description,
        externalReferences: repoId
          ? [{ type: "distribution", url: `https://huggingface.co/${repoId}` }]
          : [],
        licenses: getLicenses({ license: metadata.cardData?.license }),
        modelCard,
        modelFamily: modelFamilyFromName(modelId),
        modelId,
        pedigree,
        provider: "huggingface",
        quantization,
        variants,
        runtime: metadata.cardData?.library_name,
        source: "local-huggingface-metadata",
        tags: ["huggingface", "model-repo", ...(metadata.cardData?.tags || [])],
      },
      modelOccurrenceLocation,
    );
    if (dependencyMap.has(modelId)) {
      dependencyMap.set(component["bom-ref"], dependencyMap.get(modelId));
      dependencyMap.delete(modelId);
    }
    for (const filePath of metadata.files) {
      appendOccurrence(
        component.evidence,
        relativeOccurrenceLocation(discoveryPath, filePath),
      );
    }
  }

  return buildAiInventoryResult(componentsByKey, new Map(), dependencyMap);
}

/**
 * Collect AI-related inventory from Python sources.
 *
 * @param {string} discoveryPath directory or file being analyzed
 * @param {Object} [options={}] collection options
 * @returns {{ components: Object[], dependencies: Object[], services: Object[] }} AI inventory
 */
export function collectPythonAiInventory(discoveryPath, options = {}) {
  return collectConfiguredTextAiInventory(
    discoveryPath,
    options,
    TEXT_AI_INVENTORY_CONFIGS.python,
  );
}

/**
 * Collect AI-related inventory from notebook sources.
 *
 * @param {string} discoveryPath directory or file being analyzed
 * @param {Object} [options={}] collection options
 * @returns {{ components: Object[], dependencies: Object[], services: Object[] }} AI inventory
 */
export function collectNotebookAiInventory(discoveryPath, options = {}) {
  return collectConfiguredTextAiInventory(
    discoveryPath,
    options,
    TEXT_AI_INVENTORY_CONFIGS.notebook,
  );
}

/**
 * Collect AI-related inventory from prompt and agent configuration files.
 *
 * @param {string} discoveryPath directory or file being analyzed
 * @param {Object} [options={}] collection options
 * @returns {{ components: Object[], dependencies: Object[], services: Object[] }} AI inventory
 */
export function collectPromptConfigAiInventory(discoveryPath, options = {}) {
  return collectConfiguredTextAiInventory(
    discoveryPath,
    options,
    TEXT_AI_INVENTORY_CONFIGS.promptConfig,
  );
}
