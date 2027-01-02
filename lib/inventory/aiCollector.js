import "../core/directoryOrder.js";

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

import { DEBUG_MODE } from "../core/activity.js";
import {
  hashRegularFile,
  openRegularFile,
  readRegularTextFile,
  readScanFileText,
  realPathWithin,
} from "../core/boundedFile.js";
import { getAllFiles } from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { reportMessage } from "../core/messages.js";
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
  baseProvidersNamed,
  CATALOG_DIGEST,
  catalogMakerDisplayName,
  catalogMakerId,
  catalogProviderByName,
  isPlaceholderModelName,
  providersByEnvironmentVariable,
  providersByNpmPackage,
  resolveCatalogModel,
} from "./aiCatalog.js";
import {
  isDeclaredInConfig,
  modelsInMappings,
  textSourcesOf,
} from "./aiEmbeddedSource.js";
import {
  AI_PROVIDER_PROFILES,
  catalogProviderId,
  HOST_PROVIDER_PATTERNS,
  HOSTED_PROVIDER_IDS,
  isLocalInferenceUrl,
  isProviderEndpointUrl,
  LOCAL_INFERENCE_PORTS,
  providerDisplayName,
  TENANT_SCOPED_PROVIDERS,
} from "./aiEndpoints.js";
import {
  calleeBefore,
  isFileReference,
  modelOfResourceName,
  scanModelCalls,
} from "./aiModelCalls.js";
import { createModelReferenceResolver } from "./aiModelReferences.js";
import {
  detectAiModelVariants,
  normalizeDetectedVariants,
} from "./aiModelVariants.js";
import { createProjectImports } from "./aiProjectImports.js";
import {
  modelCreatorEntity,
  modelCreatorFromOrganization,
  resolveModelCreator,
  splitModelReference,
} from "./aiProviders.js";
import { isCodeAt, maskLanguageForPath, maskSource } from "./aiSourceMask.js";
import { createSourceStructure } from "./aiSourceStructure.js";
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
// `.pickle`, `.joblib`, `.pt`, `.ckpt` and `.pth` need pickle or zip magic
// bytes (and `.joblib` also joblib's compression signatures), so an empty
// file, a text file or a Python path-configuration shim is not taken for a
// model. Size and name are not checked for them: small legitimate
// checkpoints and adapters exist. `.bin` is a generic extension, so it keeps
// the model-like name and size gate documented at its use site.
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
 * Whether a file sits inside one of the named trees below the scan root, or
 * inside a virtual environment under any name, or site-packages at any depth
 * (site-packages is in both lists). The scan root itself and the directories
 * above it never count, so scanning a project that lives under a path such as
 * `/home/u/build/app` still reads it.
 *
 * @param {string} filePath File found by the scan
 * @param {string} discoveryPath Scan root
 * @param {Set<string>} directoryNames Directory names that mark the tree
 * @returns {boolean} true when the file belongs to such a tree
 */
const isBelowSkippedTree = (filePath, discoveryPath, directoryNames) => {
  const relativePath = relative(discoveryPath, filePath).replaceAll("\\", "/");
  if (!relativePath || relativePath.startsWith("..")) {
    return false;
  }
  const segments = relativePath.split("/").slice(0, -1);
  let directoryPath = discoveryPath;
  for (const segment of segments) {
    if (directoryNames.has(segment)) {
      return true;
    }
    directoryPath = join(directoryPath, segment);
    if (isVirtualEnvironmentDirectory(directoryPath)) {
      return true;
    }
  }
  return false;
};
const ARTIFACT_VENDORED_DIRS = new Set(MODEL_ARTIFACT_IGNORE_DIRS);

/**
 * Whether a discovered model artifact sits inside a dependency payload
 * directory or a virtual environment. Weights vendored under a dependency
 * tree belong to that dependency, not to the project being scanned. Build
 * output is not skipped here, because a project's own exported models often
 * live there.
 *
 * @param {string} filePath Discovered file path
 * @param {string} discoveryPath Scan root
 * @returns {boolean} true when the path should be skipped
 */
const isVendoredArtifactPath = (filePath, discoveryPath) =>
  isBelowSkippedTree(filePath, discoveryPath, ARTIFACT_VENDORED_DIRS);

/**
 * Whether a source file sits inside a dependency or build tree below the
 * scan root: a vendored or build directory, or a virtual environment.
 *
 * @param {string} filePath Source file
 * @param {string} discoveryPath Scan root
 * @returns {boolean} true when the file belongs to a dependency or a build
 */
const isVendoredSourcePath = (filePath, discoveryPath) =>
  isBelowSkippedTree(filePath, discoveryPath, SOURCE_VENDORED_DIRS);
const GGUF_MIN_ALIGNMENT = 4;
const GGUF_MAX_ALIGNMENT = 1024 * 1024;
// Tested against full paths. The config exceptions follow IGNORE_FILE_PATTERN
// in analyzer.js, with the app exception anchored to a path separator instead
// of the start of a file name.
const IGNORE_SOURCE_FILE_PATTERN =
  /(^|\/|\\)(__tests__|fixtures?|examples?|samples?)($|\/|\\)|(^|\/|\\)(test|spec|mock|setup-jest|conftest|sitecustomize)\.([cm]?[jt]sx?|py)$|(?<!vite\.|vue\.|svelte\.|astro\.|(?:^|\/|\\)app\.)(conf|config)\.[cm]?[jt]sx?$/iu;
// The directory names the pattern above skips a tree by, so a scan that
// found nothing but skipped trees can say which directory was skipped.
const IGNORED_SOURCE_DIR_PATTERN =
  /(^|\/|\\)(__tests__|fixtures?|examples?|samples?)($|\/|\\)/iu;
// Scan roots the skip warning already fired for, once per process.
const warnedScanRoots = new Set();

/**
 * The first directory segment of a path whose name the source collectors
 * skip, a directory called fixture(s), example(s), sample(s) or __tests__.
 *
 * @param {string} filePath File or directory path
 * @returns {string|undefined} The skipped directory name
 */
const skippedDirNameOf = (filePath) => {
  for (const segment of String(filePath || "").split(/[/\\]/)) {
    if (IGNORED_SOURCE_DIR_PATTERN.test(`${segment}/`)) {
      return segment;
    }
  }
  return undefined;
};

/**
 * Warn when a directory name the source collectors skip hid the AI
 * inventory: the scan root itself sits under such a name, or every file that
 * matched the collector patterns does. What the collectors skip stays the
 * same; this only says so, once per scan root. Per-file detail waits for
 * DEBUG_MODE or the thought log.
 *
 * @param {string} discoveryPath Scan root
 * @param {number} keptCount Matching files kept
 * @param {string[]} skippedByName Matching files skipped by a directory name
 */
const warnSkippedSourceFiles = (discoveryPath, keptCount, skippedByName) => {
  const rootDirName = skippedDirNameOf(discoveryPath);
  const skippedDirNames = [
    ...new Set(skippedByName.map(skippedDirNameOf).filter(Boolean)),
  ];
  if (
    !rootDirName &&
    (!skippedDirNames.length || keptCount > 0 || !skippedByName.length)
  ) {
    return;
  }
  const warnKey = `${discoveryPath}`;
  if (warnedScanRoots.has(warnKey)) {
    return;
  }
  warnedScanRoots.add(warnKey);
  if (rootDirName) {
    console.warn(
      `The AI source collectors skipped the scan root ${discoveryPath}: a directory in the path is named "${rootDirName}", which stands for test or sample content, so no AI inventory is collected from it. Rename the directory to scan it.`,
    );
  } else {
    console.warn(
      `The AI source collectors skipped ${skippedByName.length} matching file(s) under a directory named "${skippedDirNames.join('", "')}" in ${discoveryPath}, which stands for test or sample content, and kept no matching file outside such directories. Rename the directory to inventory its content.`,
    );
  }
  if (DEBUG_MODE) {
    console.log(
      `AI source collectors skipped these paths by name: ${skippedByName.slice(0, 20).join(", ")}${skippedByName.length > 20 ? ", ..." : ""}`,
    );
  } else {
    thoughtLog(
      `The AI source collectors skipped ${skippedByName.length} file(s) under the directory name(s) ${skippedDirNames.join(", ") || rootDirName} in ${discoveryPath}.`,
    );
  }
};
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
    pattern: /^@google-ai\/generativelanguage$|^@google\/generative-ai$/u,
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
    pattern: /^@(?:huggingface|xenova)\/transformers$/u,
    provider: "huggingface",
    runtime: "transformers.js",
  },
  { pattern: /^langchain$/u, framework: "langchain" },
  { pattern: /^@langchain\//u, framework: "langchain" },
  { pattern: /^langgraph$/u, framework: "langgraph" },
  { pattern: /^@langchain\/langgraph$/u, framework: "langgraph" },
  { pattern: /^ai$/u, framework: "vercel-ai-sdk" },
  // The Vercel AI SDK provider packages. Each one is a factory such as
  // `openai("gpt-4o")` whose package names the provider.
  ...[
    ["openai", "openai", "OpenAI API"],
    ["anthropic", "anthropic", "Anthropic API"],
    ["google", "google", "Google Generative AI API"],
    ["mistral", "mistral", "Mistral API"],
    ["groq", "groq", "Groq API"],
    ["cohere", "cohere", "Cohere API"],
    ["deepseek", "deepseek", "DeepSeek API"],
    ["cerebras", "cerebras", "Cerebras API"],
    ["fireworks", "fireworks", "Fireworks AI API"],
    ["perplexity", "perplexity", "Perplexity API"],
    ["togetherai", "together", "Together API"],
    ["azure", "azure-openai", "Azure OpenAI API"],
    ["amazon-bedrock", "aws-bedrock", "AWS Bedrock"],
    ["xai", "xai", "xAI Grok API"],
  ].map(([suffix, provider, serviceName]) => ({
    framework: "vercel-ai-sdk",
    pattern: new RegExp(`^@ai-sdk/${suffix}$`, "u"),
    provider,
    serviceName,
  })),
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
    pattern: /^google[-_.]generativeai$|^google[-_.]genai$/u,
    provider: "google",
    serviceName: "Google Generative AI API",
  },
  {
    pattern: /^anthropic$/u,
    provider: "anthropic",
    serviceName: "Anthropic API",
  },
  {
    pattern: /^transformers$|^sentence[-_]transformers$/u,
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

// The entries of a property list that has grown long, so that adding to it does
// not read all of it again. The index takes in what was added to the list since
// the last question, and is dropped when an entry is taken out.
const INDEXED_PROPERTY_COUNT = 32;
const propertyIndexes = new WeakMap();

const hasProperty = (properties, name, value) => {
  if (properties.length < INDEXED_PROPERTY_COUNT) {
    return properties.some(
      (property) => property?.name === name && property?.value === value,
    );
  }
  let index = propertyIndexes.get(properties);
  if (!index) {
    index = { count: 0, keys: new Set() };
    propertyIndexes.set(properties, index);
  }
  for (; index.count < properties.length; index.count += 1) {
    const property = properties[index.count];
    index.keys.add(`${property?.name}\n${property?.value}`);
  }
  return index.keys.has(`${name}\n${value}`);
};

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
  if (hasProperty(properties, name, normalizedValue)) {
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
  propertyIndexes.delete(properties);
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
// `from`, so a run of blanks is not tried once per position. The list is the
// first group.
const QUOTED_IMPORT_PATTERN =
  /(?:import\s+(?:([^\s"'`].*?)\sfrom\s+)?|require\(\s*)["'`]([^"'`]+)["'`]/uy;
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
  const open = text.indexOf("{");
  const close = open === -1 ? -1 : text.indexOf("}", open);
  if (close !== -1) {
    for (const entry of text.slice(open + 1, close).split(",")) {
      const parts = entry
        .trim()
        .split(/\sas\s/u)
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
  const remainder = (
    close === -1 ? text : `${text.slice(0, open)} ${text.slice(close + 1)}`
  )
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
// read to at most 2000 characters, and never into the next line that starts an
// import, so no part of a file is read for more than one statement.
const pythonImportClause = (raw, start) => {
  const rest = raw.slice(start, start + 2000);
  const next = rest.search(/\n[^\S\n]*(?:from|import)\s/u);
  const text = next === -1 ? rest : rest.slice(0, next);
  let end = text.indexOf("\n");
  if (end === -1) {
    return text;
  }
  const firstLine = text.slice(0, end);
  if (/^\s*\(/u.test(firstLine) && !firstLine.includes(")")) {
    const close = text.indexOf(")", end);
    return close === -1 ? text : text.slice(0, close + 1);
  }
  let lineStart = 0;
  let continued = false;
  while (end !== -1) {
    // A blank line leaves a continuation open.
    const line = text.slice(lineStart, end).trimEnd();
    continued = line ? line.endsWith("\\") : continued;
    if (!continued) {
      return text.slice(0, end);
    }
    lineStart = end + 1;
    end = text.indexOf("\n", lineStart);
  }
  return text;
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
          const parts = entry.split(/\sas\s/u).map((part) => part.trim());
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
            .split(/\sas\s/u)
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

const lineStartsOf = (text) => {
  const starts = [0];
  let newline = text.indexOf("\n");
  while (newline !== -1) {
    starts.push(newline + 1);
    newline = text.indexOf("\n", newline + 1);
  }
  return starts;
};

const lineNumberAt = (starts, index) => {
  let low = 0;
  let high = starts.length - 1;
  while (low < high) {
    const middle = (low + high + 1) >> 1;
    if (starts[middle] <= index) {
      low = middle;
    } else {
      high = middle - 1;
    }
  }
  return low + 1;
};

// Line starts of the text last numbered. Callers number many matches of one
// file in a row, so the table is built once per file and each lookup is a
// binary search.
let lineStartsText;
let lineStarts = [0];

const lineNumberForIndex = (text, index) => {
  if (text !== lineStartsText) {
    lineStartsText = text;
    lineStarts = lineStartsOf(text);
  }
  return lineNumberAt(lineStarts, index);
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
// A notebook keeps the images and tables its cells printed next to a few
// kilobytes of code, so a larger file is read.
const MAX_NOTEBOOK_BYTES = 64 * 1024 * 1024;

/**
 * Read a text file the AI inventory matched. It must resolve inside the scan
 * root, links included, be a regular file and be no larger than the limit. A
 * file given as the scan path itself has no root and is read wherever its own
 * links lead.
 *
 * @param {string} filePath Matched path
 * @param {string} [rootDir] Scan root; undefined for a file scanned directly
 * @param {number} [maxBytes] Largest size read
 * @returns {string|undefined} The text, or undefined
 */
const readAiTextFile = (
  filePath,
  rootDir,
  maxBytes = MAX_AI_TEXT_FILE_BYTES,
) => {
  if (rootDir) {
    return readScanFileText(filePath, maxBytes, rootDir);
  }
  try {
    return readRegularTextFile(realpathSync(filePath), maxBytes);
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
  // A local runtime shares its id with the hosted service of the same
  // vendor (ollama), whose URL says nothing about a local server.
  const profile = LOCAL_AI_PROVIDERS.has(String(providerName))
    ? undefined
    : AI_PROVIDER_PROFILES.get(String(providerName));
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
// 0x80) or a zip archive (torch.save containers). This separates a real
// checkpoint from an empty file, a text file or a Python path-configuration
// shim that has the same extension. A `.joblib` file may also be compressed
// by joblib, so the zlib, gzip, bzip2 and xz signatures count for it.
const hasPickleMagic = (filePath, scanRoot, allowCompressed = false) => {
  const opened = openRegularFile(filePath, scanRoot);
  if (!opened) {
    return false;
  }
  try {
    const header = Buffer.alloc(6);
    const read = readSync(opened.fd, header, 0, 6, 0);
    if (read < 1) {
      return false;
    }
    if (header[0] === 0x80) {
      return true;
    }
    if (read >= 2 && header[0] === 0x50 && header[1] === 0x4b) {
      return true;
    }
    if (!allowCompressed) {
      return false;
    }
    return (
      (read >= 2 &&
        header[0] === 0x78 &&
        [0x01, 0x5e, 0x9c, 0xda].includes(header[1])) ||
      (read >= 2 && header[0] === 0x1f && header[1] === 0x8b) ||
      (read >= 3 && header.toString("latin1", 0, 3) === "BZh") ||
      (read >= 6 &&
        header.equals(Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])))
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
  const listing = listings.get(directoryPath);
  // The listing is sorted, so the names that start with this one are
  // neighbours.
  let first = 0;
  let last = listing.length;
  while (first < last) {
    const middle = (first + last) >> 1;
    if (listing[middle] < name) {
      first = middle + 1;
    } else {
      last = middle;
    }
  }
  const found = [];
  for (let position = first; position < listing.length; position += 1) {
    const candidate = listing[position];
    if (!candidate.startsWith(name)) {
      break;
    }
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

const classifyImport = (importName) => {
  const entry = AI_PACKAGE_REGISTRY.find((candidate) =>
    candidate.pattern.test(importName),
  );
  // A package the catalogue names for exactly one provider is the provider,
  // the way a native @opencode/ai/providers entrypoint or an AI SDK package
  // only one provider lists is. A package several providers list stays with
  // whatever the hand registry said, because the import alone does not say
  // which of them the file talks to.
  if (!entry || (entry.framework && !entry.provider)) {
    const providers = providersByNpmPackage(importName);
    if (providers.length === 1) {
      return {
        ...(entry?.framework ? { framework: entry.framework } : {}),
        provider: providers[0],
        serviceName:
          providerDisplayName(providers[0]) ??
          entry?.serviceName ??
          providers[0],
      };
    }
  }
  return entry;
};

const getSourceFiles = (discoveryPath, patterns, options) => {
  virtualEnvironmentCache.clear();
  const files = new Set();
  // Matching files skipped only because a directory in their path is named
  // fixture(s), example(s), sample(s) or __tests__, for the one warning
  // below.
  const skippedByName = [];
  const directFileMatches = getDirectDiscoveryFileMatches(
    discoveryPath,
    patterns,
  );
  for (const filePath of directFileMatches) {
    const normalizedFilePath = String(filePath || "");
    if (
      normalizedFilePath.includes("/node_modules/") ||
      normalizedFilePath.includes("\\node_modules\\")
    ) {
      continue;
    }
    if (IGNORE_SOURCE_FILE_PATTERN.test(normalizedFilePath)) {
      if (IGNORED_SOURCE_DIR_PATTERN.test(normalizedFilePath)) {
        skippedByName.push(filePath);
      }
      continue;
    }
    files.add(filePath);
  }
  if (isDirectDiscoveryFile(discoveryPath)) {
    warnSkippedSourceFiles(discoveryPath, files.size, skippedByName);
    return Array.from(files).sort();
  }
  for (const pattern of patterns) {
    for (const filePath of getAllFiles(discoveryPath, pattern, options) || []) {
      const normalizedFilePath = String(filePath || "");
      const insideScan = keepInsideScan(filePath, discoveryPath);
      const vendored = isVendoredSourcePath(filePath, discoveryPath);
      if (
        normalizedFilePath.includes("/node_modules/") ||
        normalizedFilePath.includes("\\node_modules\\") ||
        IGNORE_SOURCE_FILE_PATTERN.test(normalizedFilePath) ||
        vendored ||
        !insideScan
      ) {
        // Record only the files the directory name alone skips: a path
        // node_modules skips anyway, or one outside the scan, never had
        // inventory to lose.
        if (
          insideScan &&
          !vendored &&
          IGNORED_SOURCE_DIR_PATTERN.test(normalizedFilePath)
        ) {
          skippedByName.push(filePath);
        }
        continue;
      }
      files.add(filePath);
    }
  }
  warnSkippedSourceFiles(discoveryPath, files.size, skippedByName);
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

export const defaultServiceNameForProvider = (provider) =>
  AI_PACKAGE_REGISTRY.find(
    (entry) => entry.provider === provider && entry.serviceName,
  )?.serviceName || `${provider || "ai"}-service`;

/**
 * The bom-ref the source collectors give the service of a provider, so a
 * service a configuration parser names and one the source collectors find
 * share one identity instead of splitting in two.
 *
 * @param {string} provider Provider id as some source named it
 * @returns {string} The service bom-ref
 */
export const inferenceServiceRef = (provider) => {
  const catalogId = catalogProviderId(String(provider ?? "").trim());
  const name = defaultServiceNameForProvider(catalogId);
  return `urn:service:ai:${catalogId}:${name.replaceAll(
    /[^a-zA-Z0-9._:-]+/gu,
    "-",
  )}`;
};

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

// Services that route to the models of others under ids of their own, such as
// `meta-llama/llama-3-70b-instruct`, which are no Hub repository ids.
const MODEL_ROUTERS = new Set(["openrouter"]);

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
    (MODEL_ROUTERS.has(normalizedProvider) ||
      splitModelReference(normalizedModelId).nonHub)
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

// Get or create the service of a target (see serviceTargetFor). The name is
// part of the key and of the bom-ref, so a local runtime and a hosted service
// of one provider id stay apart and the ref does not depend on which
// sighting came first.
const ensureService = (servicesByKey, target) => {
  const group = target.group || "ai";
  const name = target.name || defaultServiceNameForProvider(group);
  const key = `${group}:${name}`;
  if (!servicesByKey.has(key)) {
    servicesByKey.set(key, {
      "bom-ref": `urn:service:ai:${group}:${name.replaceAll(/[^a-zA-Z0-9._:-]+/gu, "-")}`,
      group,
      name,
      provider: providerEntityForName(group),
      version: "observed",
      authenticated: undefined,
      xTrustBoundary: undefined,
      trustZone: undefined,
      deployment: target.deployment,
      endpoints: new Set(),
      modelRefs: new Set(),
      modelIds: new Set(),
      modelFamilies: new Set(),
      frameworks: new Set(),
      runtimes: new Set(),
      credentialVariables: new Set(),
      fileRefs: new Set(),
      occurrences: [],
      properties: [],
      tags: new Set(["ai"]),
    });
  }
  const service = servicesByKey.get(key);
  if (!service.deployment) {
    service.deployment = target.deployment;
  }
  return service;
};

// Evidence tiers of cdx:ai:providerAttribution, strongest first.
const ATTRIBUTION_RANK = new Map(
  [
    "call-site",
    "model-route",
    "file-singleton",
    "huggingface-reference",
    "model-name",
    "ambiguous",
  ].map((tier, index, tiers) => [tier, tiers.length - index]),
);

// A model has one provider and one attribution tier. A later sighting with
// stronger evidence replaces both; a weaker or equal one leaves them alone.
const setProviderAttribution = (component, provider, attribution) => {
  const rank = ATTRIBUTION_RANK.get(attribution) || 0;
  const currentProvider = component.properties.find(
    (property) => property?.name === "cdx:ai:provider",
  );
  const currentAttribution = component.properties.find(
    (property) => property?.name === "cdx:ai:providerAttribution",
  );
  const currentRank = ATTRIBUTION_RANK.get(currentAttribution?.value) || 0;
  const replace = (currentProvider || currentAttribution) && rank > currentRank;
  if (provider && (!currentProvider || replace)) {
    setScalarProperty(component.properties, "cdx:ai:provider", provider);
  }
  if (attribution && (!currentAttribution || replace)) {
    setScalarProperty(
      component.properties,
      "cdx:ai:providerAttribution",
      attribution,
    );
  }
};

const syncComponentProperties = (component, data = {}) => {
  if (data.provider || data.providerAttribution) {
    setProviderAttribution(component, data.provider, data.providerAttribution);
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
  // Trust facts follow the deployment the code describes, one service at a
  // time. A hosted service crosses a trust boundary and gains its canonical
  // endpoint when the source names none. A local service stays local. A
  // service whose endpoint the code does not resolve, or whose provider the
  // table does not know, states nothing: an absent fact is never a negative.
  const profile = AI_PROVIDER_PROFILES.get(service.group);
  const hosted = service.deployment === "hosted";
  const local = service.deployment === "local";
  let endpointSource =
    remoteEndpoints.length || localEndpoints.length ? "observed" : undefined;
  if (hosted) {
    service.xTrustBoundary = true;
    service.trustZone = "external";
    if (!remoteEndpoints.length && !localEndpoints.length) {
      if (profile?.endpoint) {
        service.endpoints.add(profile.endpoint);
        remoteEndpoints.push(profile.endpoint);
        endpointSource = "provider-default";
      } else {
        endpointSource = "unresolved";
      }
    }
    // A hosted AI provider is a service the application calls out to.
    addUniqueProperty(service.properties, "cdx:service:direction", "outbound");
  } else if (local) {
    service.xTrustBoundary = false;
    service.trustZone = "local";
  } else if (service.deployment === "unresolved" && !endpointSource) {
    endpointSource = "unresolved";
  }
  if (endpointSource) {
    addUniqueProperty(
      service.properties,
      "cdx:ai:endpointSource",
      endpointSource,
    );
  }
  // The environment variable names the source reads for this provider's
  // key. Only the names: a value here would carry the credential itself.
  for (const name of Array.from(service.credentialVariables ?? []).sort()) {
    addUniqueProperty(service.properties, "cdx:ai:credentialVariables", name);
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
    local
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
    local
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

// An import names the SDKs, frameworks and runtimes a file uses. It is a
// signal for attributing the file's models, never a service of its own: a
// service exists once a client is constructed or a model is called.
const appendImportSignals = (importName, fileSignals) => {
  const classification = classifyImport(importName);
  if (!classification) {
    return;
  }
  if (classification.framework) {
    fileSignals.frameworks.add(classification.framework);
  }
  if (classification.provider) {
    fileSignals.providers.add(classification.provider);
  }
  if (classification.runtime) {
    fileSignals.runtimes.add(classification.runtime);
  }
};

// The end of the text between the start of the line and an offset.
const lineTextBefore = (text, index) => {
  const before = text.slice(Math.max(0, index - 80), index);
  return before.slice(before.lastIndexOf("\n") + 1);
};

// Whether a URL that stands somewhere in a file is one the program calls for
// inference. The endpoint a client is constructed with is not asked about:
// its constructor says what it is.
const isEndpointUrl = (provider, urlValue, evidence) => {
  const url = new URL(urlValue);
  return isLocalAiHostname(url.hostname)
    ? isLocalInferenceUrl(url, evidence)
    : isProviderEndpointUrl(provider, url);
};

const scanUrlMatches = (
  raw,
  filePath,
  discoveryPath,
  fileSignals,
  servicesByKey,
  lineAt,
  hasAiImport,
) => {
  // Ahead of its query or fragment, a URL ends where the next URL of a list
  // starts, so each of them is sanitized on its own. A backslash starts an
  // escape sequence such as a line break, which is not part of the URL.
  for (const match of raw.matchAll(
    /https?:\/\/(?:(?![,;|]?https?:\/\/)[^\s"'`)<?#\\])*(?:[?#][^\s"'`)<\\]*)?/giu,
  )) {
    const urlValue = sanitizeBomUrl(match[0]);
    if (!urlValue) {
      continue;
    }
    const provider = hostProviderFromValue(urlValue);
    if (
      !provider ||
      !isEndpointUrl(provider, urlValue, {
        before: lineTextBefore(raw, match.index),
        hasAiImport,
      })
    ) {
      continue;
    }
    fileSignals.providers.add(provider);
    const service = ensureService(
      servicesByKey,
      serviceTargetFor({ endpointUrl: urlValue, provider }),
    );
    service.endpoints.add(urlValue);
    if (fileSignals.fileRef) {
      service.fileRefs.add(fileSignals.fileRef);
    }
    fileSignals.serviceRefs.add(service["bom-ref"]);
    appendOccurrence(
      service,
      relativeOccurrenceLocation(discoveryPath, filePath, lineAt(match.index)),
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
  // LangChain chat models name their provider only through the class.
  ["AzureChatOpenAI", "azure-openai"],
  ["ChatAnthropic", "anthropic"],
  ["ChatBedrock", "aws-bedrock"],
  ["ChatBedrockConverse", "aws-bedrock"],
  ["ChatCohere", "cohere"],
  ["ChatDeepSeek", "deepseek"],
  ["ChatFireworks", "fireworks"],
  ["ChatGoogleGenerativeAI", "google"],
  ["ChatGroq", "groq"],
  ["ChatMistralAI", "mistral"],
  ["ChatOllama", "ollama"],
  ["ChatOpenAI", "openai"],
  ["ChatPerplexity", "perplexity"],
  ["ChatVertexAI", "vertex-ai"],
  ["ChatXAI", "xai"],
  // Vercel AI SDK provider factories.
  ["createAnthropic", "anthropic"],
  ["createAzure", "azure-openai"],
  ["createCerebras", "cerebras"],
  ["createCohere", "cohere"],
  ["createDeepSeek", "deepseek"],
  ["createFireworks", "fireworks"],
  ["createGoogleGenerativeAI", "google"],
  ["createGroq", "groq"],
  ["createMistral", "mistral"],
  ["createOllama", "ollama"],
  ["createOpenAI", "openai"],
  ["createOpenRouter", "openrouter"],
  ["createPerplexity", "perplexity"],
  ["createTogetherAI", "together"],
  ["createXai", "xai"],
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

// Client constructors that name no provider of their own: an
// OpenAI-compatible client or an AI gateway talks to whichever provider its
// arguments name, so the provider is resolved from the base URL host when
// there is one, else from the name the client was given, and stays unknown
// otherwise. The value is the family the unresolved service is labelled
// with, never a provider attribution.
const COMPATIBLE_CLIENT_CONSTRUCTORS = new Map([
  ["createOpenAICompatible", "openai"],
  ["createGateway", "gateway"],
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

// The client assignments of a file by variable name and by the offset of
// their constructor. The list grows while it is being read, so the index
// takes in what was added since the last question.
const assignmentIndexes = new WeakMap();
const assignmentIndex = (assignments) => {
  let index = assignmentIndexes.get(assignments);
  if (!index) {
    index = { byConstructor: new Map(), byName: new Map(), count: 0 };
    assignmentIndexes.set(assignments, index);
  }
  for (; index.count < assignments.length; index.count += 1) {
    const assignment = assignments[index.count];
    if (!index.byConstructor.has(assignment.ctorIndex)) {
      index.byConstructor.set(assignment.ctorIndex, assignment);
    }
    if (!index.byName.has(assignment.name)) {
      index.byName.set(assignment.name, { all: [], onInstance: [] });
    }
    const named = index.byName.get(assignment.name);
    named.all.push(assignment);
    if (assignment.viaSelf) {
      named.onInstance.push(assignment);
    }
  }
  return index;
};

// The last of the assignments of one name that starts before an offset.
const lastAssignmentBefore = (named, beforeIndex) => {
  let low = 0;
  let high = named.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (named[middle].index < beforeIndex) {
      low = middle + 1;
    } else {
      high = middle;
    }
  }
  return named[low - 1];
};

const latestClientAssignment = (assignments, name, beforeIndex) =>
  lastAssignmentBefore(
    assignmentIndex(assignments).byName.get(name)?.all ?? [],
    beforeIndex,
  );

const latestSelfAssignment = (assignments, name, beforeIndex) => {
  // A class field such as `private client = new OpenAI()` is read through
  // `this.client` too, so assignments without the prefix are the fallback.
  const named = assignmentIndex(assignments).byName.get(name);
  const candidates = named?.onInstance.length
    ? named.onInstance
    : (named?.all ?? []);
  return lastAssignmentBefore(candidates, beforeIndex) || candidates[0];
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
  const fromBinding = (binding) => {
    // `from google import genai` binds the module google.genai.
    const qualified = binding.imported
      ? classificationFromModule(`${binding.module}.${binding.imported}`)
      : undefined;
    const classification =
      qualified?.provider || qualified?.runtime
        ? qualified
        : classificationFromModule(binding.module) || qualified;
    // A framework package such as langchain_openai names its provider only
    // through the class the code constructs.
    if (classification && !classification.provider && !classification.runtime) {
      const constructorProvider = CONSTRUCTOR_PROVIDERS.get(last);
      if (constructorProvider) {
        return { ...classification, provider: constructorProvider };
      }
    }
    return classification;
  };
  const rootBinding = context.bindings?.get(root);
  if (rootBinding) {
    const classification = fromBinding(rootBinding);
    if (classification) {
      return classification;
    }
  }
  if (segments.length > 1) {
    const lastBinding = context.bindings?.get(last);
    if (lastBinding) {
      const classification = fromBinding(lastBinding);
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
const callArgumentsText = (masked, matchIndex, view = "skeleton") =>
  masked[view].slice(...callArgumentsRange(masked.skeleton, matchIndex));

const callArgumentsRange = (skeleton, matchIndex) => {
  const open = skeleton.indexOf("(", matchIndex);
  if (open === -1) {
    return [0, 0];
  }
  const limit = Math.min(skeleton.length, open + 1024);
  let depth = 0;
  for (let index = open; index < limit; index += 1) {
    if (skeleton[index] === "(") {
      depth += 1;
    } else if (skeleton[index] === ")") {
      depth -= 1;
      if (depth === 0) {
        return [open, index + 1];
      }
    }
  }
  return [open, limit];
};

// The text of one argument value, from `start` to the comma or closing
// bracket that ends it, with nested brackets and quoted strings skipped.
const readArgumentValue = (text, start) => {
  let depth = 0;
  let quote;
  for (let index = start; index < text.length; index += 1) {
    const char = text[index];
    if (quote) {
      if (char === "\\") {
        index += 1;
      } else if (char === quote) {
        quote = undefined;
      }
    } else if (char === '"' || char === "'" || char === "`") {
      quote = char;
    } else if (char === "(" || char === "[" || char === "{") {
      depth += 1;
    } else if (char === ")" || char === "]" || char === "}") {
      if (depth === 0) {
        return text.slice(start, index).trim();
      }
      depth -= 1;
    } else if (char === "," && depth === 0) {
      return text.slice(start, index).trim();
    }
  }
  return text.slice(start).trim();
};

// The offset at which the value that starts at each of some offsets ends, as
// readArgumentValue ends it. Nested calls put many values in one argument
// list, so the list is read once for all of them.
const argumentValueEnds = (argsSkeleton, starts) => {
  const ends = new Map();
  // The values still open at each bracket depth.
  const open = [[]];
  let next = 0;
  let quote;
  const endInnermost = (index) => {
    for (const start of open.at(-1).splice(0)) {
      ends.set(start, index);
    }
  };
  for (let index = 0; index < argsSkeleton.length; index += 1) {
    if (starts[next] === index) {
      open.at(-1).push(index);
      next += 1;
    }
    const char = argsSkeleton[index];
    if (quote) {
      quote = char === quote ? undefined : quote;
    } else if (char === '"' || char === "'" || char === "`") {
      quote = char;
    } else if (char === "(" || char === "[" || char === "{") {
      open.push([]);
    } else if (char === ")" || char === "]" || char === "}") {
      endInnermost(index);
      if (open.length > 1) {
        open.pop();
      }
    } else if (char === ",") {
      endInnermost(index);
    }
  }
  return ends;
};

// The keyword arguments and object properties of a call, as the name
// lowercased without underscores and hyphens, and the text of the value.
// A name inside a string is not an argument: the skeleton, where string
// contents are blanked, must keep the name's first character.
const namedArguments = (argsCode, argsSkeleton) => {
  const named = [];
  for (const match of argsCode.matchAll(
    /(?<![\w$.])(["']?)([A-Za-z_][\w-]*)\1\s*[:=](?![=>])\s*/gu,
  )) {
    if (argsSkeleton[match.index] !== argsCode[match.index]) {
      continue;
    }
    named.push({
      name: match[2].toLowerCase().replaceAll(/[_-]/gu, ""),
      start: match.index + match[0].length,
    });
  }
  const ends = argumentValueEnds(
    argsSkeleton,
    named.map(({ start }) => start),
  );
  return named.map(({ name, start }) => ({
    name,
    value: argsCode.slice(start, ends.get(start)).trim(),
  }));
};

const ENVIRONMENT_READ_PATTERN =
  /\benviron\b|\bgetenv\s*\(|\bprocess\s*\.\s*env\b|\bimport\s*\.\s*meta\s*\.\s*env\b|\bDeno\s*\.\s*env\b/u;
// Placeholder keys that local OpenAI-compatible servers ask for and ignore.
const DUMMY_API_KEYS = new Set([
  "",
  "dummy",
  "empty",
  "lm-studio",
  "na",
  "no-key",
  "none",
  "not-needed",
  "not-required",
  "null",
  "ollama",
  "sk-no-key-required",
]);
const CREDENTIAL_ARGUMENT_NAMES = new Set([
  "accesstoken",
  "apikey",
  "authtoken",
  "authorization",
  "token",
]);
const ENDPOINT_ARGUMENT_NAMES = new Set([
  "apibase",
  "azureendpoint",
  "baseurl",
  "endpoint",
  "host",
]);
const STRING_LITERAL_PATTERN = /^[A-Za-z]{0,2}(["'`])([\s\S]*)\1$/u;

// Whether one argument value is a credential: a literal that is not a
// placeholder, an expression that reads the environment, or a variable the
// file assigned from either. Only the fact is recorded, never the value.
// `mayReadEnvironment` is false when the text around the value is known to hold
// no such expression.
const valuePassesCredential = (
  valueText,
  context,
  mayReadEnvironment = true,
) => {
  const value = String(valueText || "").trim();
  if (!value || /^(?:None|null|undefined|false|False)$/u.test(value)) {
    return false;
  }
  const literal = value.match(STRING_LITERAL_PATTERN);
  if (literal) {
    const prefixed = /^[A-Za-z]/u.test(value);
    return prefixed && ENVIRONMENT_READ_PATTERN.test(literal[2])
      ? true
      : !DUMMY_API_KEYS.has(literal[2].trim().toLowerCase());
  }
  if (mayReadEnvironment && ENVIRONMENT_READ_PATTERN.test(value)) {
    return true;
  }
  // A read through a binding the file assigned the environment to
  // (`const env = process.env` then `apiKey: env.OPENAI_API_KEY`) is a read
  // of the environment itself.
  if (
    context.environmentAliases?.size &&
    /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_][A-Za-z0-9_]*|\[["'][A-Za-z_][A-Za-z0-9_]*["']\])$/u.test(
      value,
    ) &&
    context.environmentAliases.has(value.split(/[.[]/u)[0])
  ) {
    return true;
  }
  return (
    IDENTIFIER_PATTERN.test(value) &&
    context.credentialVariables?.get(value) === true
  );
};

// Whether the arguments of a client constructor pass a credential. A first
// positional argument counts for the SDKs that take the key there.
const argumentsPassCredential = (argsCode, named, context, options) => {
  const readsEnvironment = ENVIRONMENT_READ_PATTERN.test(argsCode);
  if (
    named.some(
      (argument) =>
        CREDENTIAL_ARGUMENT_NAMES.has(argument.name) &&
        valuePassesCredential(argument.value, context, readsEnvironment),
    )
  ) {
    return true;
  }
  if (options?.positionalCredential) {
    const first = readArgumentValue(argsCode, 1);
    return !/^[A-Za-z_][\w-]*\s*=/u.test(first)
      ? valuePassesCredential(first, context)
      : false;
  }
  return false;
};

// The endpoint a client constructor names: nothing, a URL, or an expression
// that is not a literal URL. A name holding a URL that the file assigned
// once is followed.
const endpointFromArguments = (named, context) => {
  for (const argument of named) {
    if (!ENDPOINT_ARGUMENT_NAMES.has(argument.name)) {
      continue;
    }
    const value = argument.value;
    if (!value || /^(?:None|null|undefined)$/u.test(value)) {
      continue;
    }
    let candidate;
    const literal = value.match(STRING_LITERAL_PATTERN);
    if (literal && !/^[A-Za-z]/u.test(value) && !literal[2].includes("${")) {
      candidate = literal[2];
    } else if (IDENTIFIER_PATTERN.test(value)) {
      candidate = context.urlConstants?.get(value);
    }
    if (candidate && !/^https?:\/\//iu.test(candidate)) {
      candidate = /^[\w.-]+(?::\d+)?$/u.test(candidate)
        ? `http://${candidate}`
        : undefined;
    }
    return candidate
      ? { state: "url", url: sanitizeBomUrl(candidate) }
      : { state: "unresolved" };
  }
  return { state: "absent" };
};

// The URLs a file assigns once to a plain name, so a base URL held in a
// constant is followed. A name assigned two different URLs is dropped. Every
// client of a file can name the same constant, so a text far longer than any
// base URL is not followed.
const MAX_URL_LENGTH = 2048;
const scanUrlConstants = (masked) => {
  const constants = new Map();
  for (const match of masked.code.matchAll(
    /(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*(["'`])(https?:\/\/[^"'`\s]+)\2/gu,
  )) {
    if (match[3].length > MAX_URL_LENGTH || !isCodeAt(masked, match.index)) {
      continue;
    }
    if (constants.has(match[1]) && constants.get(match[1]) !== match[3]) {
      constants.set(match[1], undefined);
    } else if (!constants.has(match[1])) {
      constants.set(match[1], match[3]);
    }
  }
  return constants;
};

// Variables the file assigns from the environment or from a literal key, so
// a client given `api_key=key` is known to pass a credential. The names of
// the variables bound to the environment are kept apart, because a read
// through such a binding is a read of the environment itself.
const scanCredentialVariables = (masked) => {
  const variables = new Map();
  const environmentAliases = new Set();
  for (const match of masked.code.matchAll(
    /(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?!=)\s*([^\n;]{1,300})/gu,
  )) {
    if (!isCodeAt(masked, match.index)) {
      continue;
    }
    const value = readArgumentValue(match[2], 0);
    const literal = value.match(STRING_LITERAL_PATTERN);
    const fromEnvironment = !literal && ENVIRONMENT_READ_PATTERN.test(value);
    const passes = literal
      ? !DUMMY_API_KEYS.has(literal[2].trim().toLowerCase())
      : fromEnvironment;
    if (passes) {
      variables.set(match[1], true);
      if (fromEnvironment) {
        environmentAliases.add(match[1]);
      }
    }
  }
  return { variables, environmentAliases };
};

// The environment variable names a file reads, as names and nothing more:
// `process.env.NAME`, `import.meta.env.NAME`, `os.environ["NAME"]`,
// `os.environ.get("NAME")`, `getenv("NAME")`, `Deno.env.get("NAME")`, and
// the same member reads through a binding the file assigned the environment
// to. Only the names travel; the values never do.
const scanEnvironmentVariableReads = (masked, environmentAliases) => {
  const names = new Set();
  const directReads = [
    /\bprocess\s*\.\s*env\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)/gu,
    /\bimport\s*\.\s*meta\s*\.\s*env\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)/gu,
    /\bos\s*\.\s*environ\s*\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]/gu,
    /\bos\s*\.\s*environ\s*\.\s*get\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\)/gu,
    /\bgetenv\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\)/gu,
    /\bDeno\s*\.\s*env\s*\.\s*get\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\)/gu,
  ];
  for (const pattern of directReads) {
    for (const match of masked.code.matchAll(pattern)) {
      names.add(match[1]);
    }
  }
  if (!environmentAliases.size) {
    return names;
  }
  // One pass over every member read, whatever the number of bindings.
  for (const match of masked.code.matchAll(
    /(?<![\w$.])([A-Za-z_$][\w$]*)(?:\s*\.\s*([A-Za-z_]\w*)|\[\s*["']([A-Za-z_]\w*)["']\s*\])/gu,
  )) {
    const name = match[2] ?? match[3];
    // A member of the process object itself, such as `env.argv`, is not a
    // variable name unless it is shaped like one.
    if (environmentAliases.has(match[1]) && /^[A-Z][A-Z0-9_]*$/u.test(name)) {
      names.add(name);
    }
  }
  return names;
};

const OPTIONAL_POSITIONAL_CREDENTIAL = new Set([
  "Cohere",
  "CohereClient",
  "CohereClientV2",
  "HfInference",
]);

// Redirect a client classification by the endpoint its constructor names. A
// host the table knows decides the provider, a loopback host decides the
// local server, and any other host or expression leaves the provider
// unresolved, so the SDK's own default endpoint is never assumed.
const redirectByEndpoint = (classification, endpoint) => {
  if (endpoint.state === "absent") {
    return classification;
  }
  const provider =
    endpoint.state === "url" ? hostProviderFromValue(endpoint.url) : undefined;
  if (!provider) {
    // Azure, Bedrock and Vertex endpoints are per tenant: an endpoint the
    // code does not spell out is still that provider's hosted service.
    if (TENANT_SCOPED_PROVIDERS.has(classification.provider)) {
      return classification;
    }
    return {
      framework: classification.framework,
      unresolvedFrom: classification.provider,
    };
  }
  const remote = !isLocalAiHostname(new URL(endpoint.url).hostname);
  return {
    ...classification,
    endpointUrl: endpoint.url,
    provider,
    // A runtime names where a model runs; a remote host serves it elsewhere.
    runtime: remote ? undefined : classification.runtime,
  };
};

// The AWS SDK for Python names the service of a client in its first argument:
// `boto3.client("bedrock-runtime")`.
const isBedrockClient = (lastSegment, argsCode) =>
  lastSegment === "client" &&
  /^\(\s*(?:service_name\s*=\s*)?["']bedrock(?:-agent)?-runtime["']/u.test(
    argsCode,
  );

// Values an SDK exports next to its client, such as `types.Content(...)` or
// `GenerateContentConfig(...)`: building one talks to no service.
const isSdkValue = (callee, bindings) => {
  const segments = callee.split(".");
  const binding = bindings?.get(segments[0]);
  return (
    segments.slice(0, -1).includes("types") ||
    binding?.imported === "types" ||
    /[./]types(?:$|[./])/u.test(binding?.module ?? "") ||
    /(?:Config|Content|Error|Exception|Message|Options|Param|Params|Part|Schema|Settings|Tool)$/u.test(
      segments.at(-1),
    )
  );
};

// What the constructor call of a client states: its provider, the endpoint
// it talks to and whether it passes a credential. A client pointed at another
// provider's host, or at a loopback server, belongs to that one.
const describeConstructor = (masked, callee, calleeIndex, context) => {
  let classification = classificationForExpression(
    callee,
    calleeIndex,
    context,
  );
  const lastSegment = callee.split(".").filter(Boolean).at(-1);
  const compatibleFamily = COMPATIBLE_CLIENT_CONSTRUCTORS.get(lastSegment);
  const recognizedConstructor =
    CONSTRUCTOR_PROVIDERS.has(lastSegment) || compatibleFamily;
  let credential = false;
  let isClient = false;
  if (
    !classification &&
    isBedrockClient(lastSegment, callArgumentsText(masked, calleeIndex, "code"))
  ) {
    isClient = true;
    classification = { provider: "aws-bedrock" };
  } else if (
    classification &&
    lastSegment &&
    (/^[A-Z]/u.test(lastSegment) || recognizedConstructor)
  ) {
    isClient = Boolean(
      recognizedConstructor ||
        (classification.provider && !isSdkValue(callee, context.bindings)),
    );
    const range = callArgumentsRange(masked.skeleton, calleeIndex);
    const argsCode = masked.code.slice(...range);
    const named = namedArguments(argsCode, masked.skeleton.slice(...range));
    credential = argumentsPassCredential(argsCode, named, context, {
      positionalCredential: OPTIONAL_POSITIONAL_CREDENTIAL.has(lastSegment),
    });
    classification = redirectByEndpoint(
      // A compatible client carries its family so an endpoint the table
      // cannot resolve still labels the service it belongs to.
      compatibleFamily
        ? {
            ...classification,
            provider: classification.provider ?? compatibleFamily,
          }
        : classification,
      endpointFromArguments(named, context),
    );
    if (
      compatibleFamily &&
      !classification.provider &&
      classification.unresolvedFrom
    ) {
      // The base URL names no provider the table knows. The name the
      // client was given may still name one (`name: "minimax"`); anything
      // else leaves the provider unknown.
      const name = named.find((argument) => argument.name === "name");
      const nameValue = name?.value?.match(STRING_LITERAL_PATTERN)?.[2];
      const namedProvider = catalogProviderByName(nameValue);
      classification = namedProvider
        ? { ...classification, provider: namedProvider }
        : classification;
    }
  }
  return {
    classification,
    credential,
    ctorIndex: calleeIndex,
    isClient,
    isFactory: isClient && /^create[A-Z]/u.test(lastSegment),
  };
};

// The dotted names that the patterns below read are at most 50 names long: the
// regular expression engine keeps one entry for each name it may give back, and
// a file that is one long chain of them makes it run out of stack.

// Record which classification each client variable was assigned from, in
// source order, so a later call on the variable resolves to its constructor.
const scanClientAssignments = (masked, context) => {
  const assignments = [];
  const assignmentContext = { ...context, assignments };
  for (const match of masked.skeleton.matchAll(
    /(?<![\w$.])((?:(?:self|this)\.)?[A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$.]*))?\s*=\s*(?:[A-Za-z_$][\w$]{0,80}\s*(?:\bor\b|\|\||\?\?)\s*)?(?:new\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,50})\s*\(/dgu,
  )) {
    // `const OpenAI = require("openai")` binds a module, which the import
    // scan records; it is not a client and must not shadow the binding.
    if (match[3] === "require") {
      continue;
    }
    const client = describeConstructor(
      masked,
      match[3],
      match.indices[3][0],
      assignmentContext,
    );
    const names = [match[1]];
    // The word after a colon is a type in `client: OpenAI = OpenAI()` and the
    // variable in `else: client = OpenAI()`.
    if (match[2]) {
      names.push(match[2]);
    }
    for (const name of names) {
      assignments.push({
        ...client,
        index: match.index,
        name: name.replace(/^(?:self|this)\./u, ""),
        viaSelf: /^(?:self|this)\./u.test(name),
      });
    }
  }
  return assignments;
};

// Clients that are used where they are made, as in
// `OpenAI().chat.completions.create(...)`, or bound by a `with` statement.
const scanInlineClients = (structure, context) => {
  const { masked, partnerOf, skipBlanks } = structure;
  const { skeleton } = masked;
  const { byConstructor } = assignmentIndex(context.assignments);
  const clients = [];
  for (const match of skeleton.matchAll(
    /(?<![\w$.])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,50})\s*\(/gu,
  )) {
    const last = match[1].split(".").at(-1);
    if (
      byConstructor.has(match.index) ||
      !(CONSTRUCTOR_PROVIDERS.has(last) || /^(?:Async)?[Cc]lient$/u.test(last))
    ) {
      continue;
    }
    const close = partnerOf(match.index + match[0].length - 1);
    let after = skipBlanks(close + 1);
    if (skeleton[after] === ")") {
      after = skipBlanks(after + 1);
    }
    const bound = skeleton
      .slice(after, after + 120)
      .match(/^as\s+([A-Za-z_]\w*)/u)?.[1];
    if (close < 0 || (skeleton[after] !== "." && !bound)) {
      continue;
    }
    const client = describeConstructor(masked, match[1], match.index, context);
    if (client.isClient) {
      clients.push({ ...client, index: match.index, name: bound });
    }
  }
  return clients;
};

// The client whose constructor call starts at an offset.
const clientConstructedAt = (context, calleeIndex) =>
  assignmentIndex(context.assignments || []).byConstructor.get(calleeIndex);

// The calls of a file in source order: the callee, its offset, the offset of
// the parenthesis, and the first closing parenthesis or semicolon after that.
const openCallsOf = (skeleton) => {
  const calls = [];
  let pending = 0;
  for (const match of skeleton.matchAll(/[);]|(?<![\w$.])([\w$.]+)\s*\(/gu)) {
    if (!match[1]) {
      for (; pending < calls.length; pending += 1) {
        calls[pending].end = match.index;
      }
      continue;
    }
    const segments = match[1].split(".");
    let first = segments.length;
    while (first > 0 && IDENTIFIER_PATTERN.test(segments[first - 1])) {
      first -= 1;
    }
    const callee = segments.slice(first).join(".");
    if (callee) {
      calls.push({
        callee,
        end: skeleton.length,
        index: match.index + match[1].length - callee.length,
        open: match.index + match[0].length - 1,
      });
    }
  }
  return calls;
};

const openCalls = new WeakMap();

// Find the call enclosing a bare model assignment by looking back over a
// bounded window for the innermost open call. A call from an earlier
// statement is skipped because a closing parenthesis or a semicolon lies
// between it and the model value. A constructor call that is itself a client
// assignment resolves to that client, endpoint included.
const enclosingCallClassification = (valueIndex, context) => {
  let calls = openCalls.get(context);
  if (!calls) {
    calls = openCallsOf(context.masked.skeleton);
    openCalls.set(context, calls);
  }
  let low = 0;
  let high = calls.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (calls[middle].open < valueIndex) {
      low = middle + 1;
    } else {
      high = middle;
    }
  }
  for (let position = low - 1; position >= 0; position -= 1) {
    const call = calls[position];
    if (call.end < valueIndex || call.index < valueIndex - 1024) {
      return undefined;
    }
    if (!("classification" in call)) {
      call.classification =
        clientConstructedAt(context, call.index)?.classification ??
        classificationForExpression(call.callee, call.index, context);
    }
    if (call.classification) {
      return call.classification;
    }
  }
  return undefined;
};

const serviceDisplayName = (provider) =>
  providerDisplayName(provider) || provider;

/**
 * The service a provider is reached through, and whether that is a hosted
 * service, a local runtime or an endpoint nobody could resolve.
 *
 * A model run by a local runtime (transformers, llama.cpp) is a local
 * service of its own, never the hosted service of the same provider id. A
 * local server group (ollama, vllm) is local unless the code names a remote
 * host. A hosted provider the table knows is hosted. A provider the table
 * does not know gets a service without trust facts.
 *
 * @param {Object} fact What the code states
 * @param {string} [fact.provider] Provider id
 * @param {string} [fact.runtime] Runtime that runs the model
 * @param {string} [fact.endpointUrl] Endpoint URL the code names
 * @param {string} [fact.unresolvedFrom] SDK provider whose endpoint is unknown
 * @returns {{group: string, name: string, deployment: string|undefined}|undefined} Target
 */
const serviceTargetFor = ({
  endpointUrl,
  provider: namedProvider,
  runtime,
  unresolvedFrom,
}) => {
  // One provider id everywhere: a source that names an alias and one that
  // names the canonical id of the same provider must reach one service.
  const provider = catalogProviderId(namedProvider);
  if (!provider) {
    return unresolvedFrom
      ? {
          deployment: "unresolved",
          group: `${unresolvedFrom}-compatible`,
          name: `${serviceDisplayName(unresolvedFrom)}-compatible endpoint`,
        }
      : undefined;
  }
  const localGroup = LOCAL_AI_PROVIDERS.has(provider);
  if (runtime && LOCAL_AI_RUNTIMES.has(runtime) && !localGroup) {
    return {
      deployment: "local",
      group: provider,
      name: `${serviceDisplayName(provider)} ${runtime} runtime (local)`,
    };
  }
  let remoteHost = false;
  if (endpointUrl) {
    try {
      remoteHost = !isLocalAiHostname(new URL(endpointUrl).hostname);
    } catch {
      // A malformed endpoint says nothing about where the service is.
    }
  }
  if (localGroup) {
    return remoteHost
      ? {
          deployment: "hosted",
          group: provider,
          name: `${serviceDisplayName(provider)} API`,
        }
      : {
          deployment: "local",
          group: provider,
          name: defaultServiceNameForProvider(provider),
        };
  }
  return {
    deployment: HOSTED_PROVIDER_IDS.has(provider) ? "hosted" : undefined,
    group: provider,
    name: defaultServiceNameForProvider(provider),
  };
};

// Decide the provider and runtime of one model sighting, and the service it
// belongs to. Evidence from the call itself wins, then a provider the model
// route names, then the one provider a file declares when the call gave no
// clue. With two or more providers and no clue the provider is not guessed.
// A hub-shaped id is a Hugging Face reference, and a bare model name names
// its usual creator for the identity of the model, but neither makes a
// service on its own: only a call, a route or a lone provider reaches one.
// The tier is recorded on the component so a reader can tell a call-site
// fact from an inference.
const resolveModelAttribution = (match, modelId, context) => {
  let callClassification;
  if (match.kind === "call" || match.classification) {
    callClassification = match.classification;
  } else if (match.kind === "from_pretrained" || match.kind === "auto_model") {
    callClassification = classificationForReceiver(
      match.receiver,
      match.index,
      context,
    );
  } else if (match.kind === "pipeline") {
    callClassification = classificationForExpression(
      match.callee,
      match.index,
      context,
    );
  } else if (match.kind === "inference_client" || match.kind === "factory") {
    callClassification =
      clientConstructedAt(context, match.calleeIndex)?.classification ||
      classificationForExpression(match.callee, match.index, context);
  } else {
    callClassification = enclosingCallClassification(match.valueIndex, context);
  }
  const routeProvider = splitModelReference(modelId).routeProvider;
  let attribution;
  let provider = callClassification?.provider;
  let target;
  const { fileSignals } = context;
  if (provider) {
    attribution = "call-site";
    target = serviceTargetFor({
      endpointUrl: callClassification.endpointUrl,
      provider,
      runtime: callClassification.runtime,
    });
  } else if (callClassification?.unresolvedFrom) {
    attribution = "ambiguous";
    target = serviceTargetFor({
      unresolvedFrom: callClassification.unresolvedFrom,
    });
  } else if (routeProvider) {
    provider = routeProvider;
    attribution = "model-route";
    target = serviceTargetFor({ provider });
  } else if (!callClassification && fileSignals.providers.size === 1) {
    provider = [...fileSignals.providers][0];
    attribution = "file-singleton";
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
    fileSignals.runtimes.size === 1
  ) {
    runtime = [...fileSignals.runtimes][0];
  }
  if (attribution === "file-singleton") {
    target = serviceTargetFor({ provider, runtime });
  } else if (
    attribution === "huggingface-reference" &&
    runtime &&
    LOCAL_AI_RUNTIMES.has(runtime)
  ) {
    // The model runs locally, from weights the Hub hosts.
    target = serviceTargetFor({ provider, runtime });
  }
  const frameworks = callClassification?.framework
    ? [callClassification.framework]
    : attribution === "model-name" ||
        attribution === "file-singleton" ||
        attribution === "ambiguous"
      ? [...fileSignals.frameworks]
      : [];
  return { attribution, frameworks, provider, runtime, target };
};

// Whether a literal goes on after its closing quote, as in `"gpt-" + size`,
// `"a b".lower()` or `"gpt-" "4o"`, so that it is not the value by itself.
const isPartOfExpression = (masked, closingQuote) =>
  /^["'`][^\S\n]{0,20}(?:\+|%|["'`]|\.\s*[A-Za-z_])/u.test(
    masked.skeleton.slice(closingQuote, closingQuote + 24),
  );

// Source languages write a model as a quoted literal; a bare `model: name`
// is a type annotation or a variable there and names no model. Prompt and
// configuration files keep the unquoted form.
const extractModelAssignments = (masked, language, factoryNames = []) => {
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
    if (language && isPartOfExpression(masked, valueIndex + value.length)) {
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
    /(?<![\w$.])([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,50})\s*\.\s*from_pretrained\s*\(\s*["'`]([^"'`\n]{2,160})["'`]/gu,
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
      /(?<![\w$.])(?:new\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,50})\s*\(\s*["'`]([^"'`\n]{2,160})["'`]/dgu,
    )) {
      const last = match[1].split(".").filter(Boolean).at(-1);
      if (last === "InferenceClient" || last === "HfInference") {
        addMatch(match, "inference_client", match[2], {
          callee: match[1],
          calleeIndex: match.indices[1][0],
        });
      }
    }
  }
  // A provider factory takes the model as its first argument: the Vercel AI
  // SDK `openai("gpt-4o")` and the Gemini `GenerativeModel("gemini-1.5-pro")`.
  const addFactory = (match) =>
    addMatch(match, "factory", match[2], {
      callee: match[1],
      calleeIndex: match.index,
    });
  for (const match of raw.matchAll(
    /(?<![\w$.])((?:[A-Za-z_$][\w$]*\.){0,50}GenerativeModel)\s*\(\s*["'`]([^"'`\n]{2,160})["'`]/gu,
  )) {
    addFactory(match);
  }
  if (factoryNames.length) {
    const names = new Set(factoryNames);
    const call = /([\w$]+)\s*\(\s*["'`]([^"'`\n]{2,160})["'`]/uy;
    for (const { 0: name, index } of raw.matchAll(
      /(?<![\w$.])[A-Za-z_$][\w$]*(?=\s*\()/gu,
    )) {
      call.lastIndex = index;
      const match = names.has(name) ? call.exec(raw) : undefined;
      if (match) {
        addFactory(match);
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

// First path segments of huggingface.co that are parts of the site, such as
// `/docs/transformers`, and not owners of a repository.
const HUB_SITE_ROUTES = new Set([
  "api",
  "blog",
  "collections",
  "course",
  "datasets",
  "docs",
  "front",
  "join",
  "learn",
  "models",
  "papers",
  "search",
  "settings",
  "spaces",
  "tasks",
]);

// Words that a wrapper around a model, or a configuration object, uses for
// itself or for its arguments.
const AI_VOCABULARY =
  /(?:^|[^a-z])(?:agents?|ai|ask|assistant|bot|cfg|chat|complet\w*|config\w*|dict|embed\w*|engine|generat\w*|gpt|infer\w*|instructions|llms?|max_?tokens|messages?|model|prompts?|providers?|rerank\w*|temperature|tokens?|tools|transcri\w*|vision|vllm)(?![a-z])/iu;

// Whether nothing about a name says which model or whose model it is.
const isUnknownModelName = (modelId) =>
  !/[/:]/u.test(modelId) &&
  !providerFromModelName(modelId) &&
  !resolveModelCreator(modelId) &&
  !resolveCatalogModel(modelId)?.known;

// The names around a value: of the keys next to it in each object or call
// that holds it, and of the function that is called with it.
const MAX_ENCLOSING_BRACKETS = 4;
const startOfItem = ({ end, start }, text) =>
  end - start <= 200
    ? text.slice(start, end)
    : text.slice(start, start + 200).replace(/[\w$]+$/u, "");

const surroundingNames = (innermost, structure) => {
  const { skeleton } = structure.masked;
  const names = [];
  let open = innermost;
  for (let depth = 0; depth < MAX_ENCLOSING_BRACKETS; depth += 1) {
    if (open < 0 || !/[({[]/u.test(skeleton[open])) {
      break;
    }
    const callee =
      skeleton[open] === "(" ? calleeBefore(structure, open) : undefined;
    if (callee && isDeclarationParameter(skeleton, callee.start)) {
      return undefined;
    }
    if (skeleton[open] !== "[") {
      names.push(
        ...structure
          .splitItems(open)
          .slice(0, 64)
          .map((item) => startOfItem(item, structure.masked.code)),
      );
    }
    if (callee) {
      names.push(callee.segments.join("."));
      break;
    }
    open = structure.enclosingOpen(open);
  }
  return names;
};

// The attributes of the JSX tag that holds a value, with the name of the tag.
const jsxTagAround = (match, structure) => {
  if (structure.language !== "javascript") {
    return undefined;
  }
  const { skeleton } = structure.masked;
  const from = Math.max(0, match.index - 400);
  const before = skeleton.slice(from, match.index);
  const tag = before.match(/<([A-Za-z][\w.]*)(\s[^<>;]*)?$/u);
  if (!tag || skeleton[structure.previousCode(match.valueIndex - 2)] !== "=") {
    return undefined;
  }
  return [
    tag[1],
    tag[2] ?? "",
    skeleton.slice(match.valueIndex, match.valueIndex + 200).split(">")[0],
  ];
};

// What the names around a value say: that it is no model, that it can be one
// because they belong to an AI call or there are none, or nothing.
const evidenceOfNames = (names) => {
  if (!names?.length) {
    return "model";
  }
  // `migrations.AddField(model_name="finding", ...)` names a Django model.
  if (/(?:^|\.)migrations\.[A-Z]\w*$/u.test(names.at(-1))) {
    return "unrelated";
  }
  const described = names
    .join(",")
    .replaceAll(/(?<![\w$])["']?model(?:_?(?:id|name))?["']?\s*[=:]/giu, "")
    // The user table of Django is a model of another kind.
    .replaceAll("AUTH_USER_MODEL", "")
    .replaceAll(/(["'`])[^"'`\n]*\1(?!\s*:)/gu, "")
    .replaceAll(/([a-z])([A-Z])/gu, "$1_$2");
  return AI_VOCABULARY.test(described) ? "model" : undefined;
};

// A question about the bracket around a value, answered once for each bracket
// of a source, because thousands of values can share one.
const oncePerBracket = (answer) => {
  const answers = new WeakMap();
  return (open, structure) => {
    let known = answers.get(structure);
    if (!known) {
      known = new Map();
      answers.set(structure, known);
    }
    if (!known.has(open)) {
      known.set(open, answer(open, structure));
    }
    return known.get(open);
  };
};

const evidenceAround = oncePerBracket((open, structure) =>
  evidenceOfNames(surroundingNames(open, structure)),
);

/**
 * Whether a quoted `model` stands among names that show no sign of a language
 * model, as in `Car(model="Tesla-Y")`, `{ make: "BMW", model: "X5" }` or the
 * field of an ORM. The name of the model, the call and the other keys are all
 * looked at, so a wrapper of the project keeps the models it is given.
 *
 * @param {Object} match Entry of extractModelAssignments
 * @param {Object} structure Index from createSourceStructure
 * @param {Object} context Attribution context of the file
 * @returns {boolean} true when nothing says that the value is a model
 */
const isUnrelatedValue = (match, structure, context) => {
  const modelId = String(match.value).trim();
  if (
    match.kind !== "assignment" ||
    match.classification ||
    !isUnknownModelName(modelId)
  ) {
    return false;
  }
  // In a file that uses an AI library only a plain word is doubted.
  const { frameworks, providers, runtimes } = context.fileSignals;
  if (
    providers.size + frameworks.size + runtimes.size > 0 &&
    !/^[A-Za-z_]+$/u.test(modelId)
  ) {
    return false;
  }
  const attributes = jsxTagAround(match, structure);
  const evidence = attributes
    ? evidenceOfNames(attributes)
    : evidenceAround(structure.enclosingOpen(match.valueIndex), structure);
  return (
    evidence === "unrelated" ||
    (!evidence && !enclosingCallClassification(match.valueIndex, context))
  );
};

// Whether a literal is a type, as in `model: "gpt-4o" | "gpt-4o-mini"` and the
// quoted annotation `model: "AsyncModel"`, or the name of a mocked model.
const isTypeOrTestDouble = (match, structure) => {
  if (match.kind !== "assignment") {
    return false;
  }
  if (/^(?:dummy|fake|mock)-/iu.test(match.value)) {
    return true;
  }
  const { code, skeleton } = structure.masked;
  const separator = skeleton[structure.previousCode(match.valueIndex - 2)];
  if (structure.language === "python") {
    return separator === ":";
  }
  const open = structure.enclosingOpen(match.valueIndex);
  if (open < 0) {
    return false;
  }
  if (
    /^["'`]\s*\|(?!\|)/u.test(
      skeleton.slice(match.valueIndex + match.value.length),
    )
  ) {
    return true;
  }
  const header = code.slice(Math.max(0, open - 200), open);
  return (
    /(?:^|[;{}\n])\s*(?:export\s+)?(?:declare\s+)?(?:interface\s+\w[^;{}=()]*|type\s+\w[^;{}()]*=\s*)$/u.test(
      header,
    ) || /\bnew\s+Mock\w*\s*\(\s*$/u.test(header)
  );
};

const isDeclarationParameter = (skeleton, start) =>
  /(?:^|\W)(?:class|def|function)\s+$/u.test(
    skeleton.slice(Math.max(0, start - 12), start),
  );

// The kind of repository that a `repo_id` names, when its call says that it
// is a dataset or a space: by `repo_type`, or by a function for datasets.
const repositoryTypeOfCall = oncePerBracket((open, structure) => {
  if (open < 0 || structure.masked.skeleton[open] !== "(") {
    return undefined;
  }
  const type = structure
    .splitItems(open)
    .map((item) =>
      structure.masked.code
        .slice(item.start, Math.min(item.end, item.start + 60))
        .match(/^repo_type\s*=\s*["'](dataset|space)["']/u),
    )
    .find(Boolean)?.[1];
  return (
    type ??
    (/dataset/iu.test(calleeBefore(structure, open)?.segments.at(-1) ?? "")
      ? "dataset"
      : undefined)
  );
});

const extractHuggingFaceReferences = (masked, structure) => {
  const raw = masked.code;
  const refs = [];
  const patterns = [
    /https?:\/\/huggingface\.co\/(datasets\/|spaces\/)?([\w.-]+\/[\w.-]*\w)(?:\/resolve\/[^"'`?#\s]+\/([^"'`?#\s]+))?/gu,
    // The owner part must not contain a slash: otherwise an unterminated
    // value with many slashes is retried from every one of them.
    /(?<![\w$])(?:repo_?id|model)\s*[:=]\s*["'`]([^/"'`\n]{1,160}\/[^"'`\n]{1,160})["'`]/gu,
  ];
  for (const pattern of patterns) {
    for (const match of raw.matchAll(pattern)) {
      const isUrl = match[0]?.startsWith("http");
      if (isUrl && HUB_SITE_ROUTES.has(match[2].split("/")[0])) {
        continue;
      }
      // A quoted `repo_id` or `model` value is read only where its opening
      // quote is code; a URL is read wherever it is, comments excepted.
      if (
        !isUrl &&
        !isCodeAt(masked, match.index + match[0].indexOf(match[1]) - 1)
      ) {
        continue;
      }
      refs.push({
        assetType:
          isUrl || !structure
            ? undefined
            : repositoryTypeOfCall(
                structure.enclosingOpen(match.index),
                structure,
              ),
        valueIndex: isUrl
          ? undefined
          : match.index + match[0].indexOf(match[1]),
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
        reference:
          reference && entry.assetType
            ? { ...reference, assetType: entry.assetType }
            : reference,
        sourceUrl: entry.sourceUrl,
        valueIndex: entry.valueIndex,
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
  const moduleRoots = new Map();
  const directLoads = new Map();
  for (const binding of bindings.values()) {
    const moduleRoot = String(binding.module || "").split(".")[0];
    if (!["joblib", "numpy", "pickle", "torch"].includes(moduleRoot)) {
      continue;
    }
    if (
      binding.imported === "load" ||
      (moduleRoot === "pickle" && binding.imported === "loads")
    ) {
      if (binding.local !== binding.imported) {
        directLoads.set(binding.local, moduleRoot);
      }
    } else if (
      (!binding.imported ||
        binding.imported === "*" ||
        binding.imported === "default") &&
      (binding.module === moduleRoot || binding.local === moduleRoot)
    ) {
      moduleRoots.set(binding.local, moduleRoot);
    }
  }
  const sightings = [];
  if (!moduleRoots.size && !directLoads.size) {
    return sightings;
  }
  // Each name in front of a call is read once, whatever the number of imports.
  for (const match of masked.skeleton.matchAll(
    /(?<![\w$])([A-Za-z_$][\w$]*)(?=\s*(?:\.\s*(loads?)\s*)?\()/gu,
  )) {
    const [, name, method] = match;
    const library = (method ? moduleRoots : directLoads).get(name);
    if (!library || (method === "loads" && library !== "pickle")) {
      continue;
    }
    if (library === "pickle") {
      sightings.push({
        index: match.index,
        kind: `pickle.${method ?? "load"}`,
      });
      continue;
    }
    const argsText = callArgumentsText(masked, match.index);
    if (library === "numpy") {
      if (/\ballow_pickle\s*[:=]\s*(?:True|true)\b/u.test(argsText)) {
        sightings.push({
          index: match.index,
          kind: "numpy.load(allow_pickle=True)",
        });
      }
    } else if (
      library !== "torch" ||
      !/\bweights_only\s*[:=]\s*(?:True|true)\b/u.test(argsText)
    ) {
      sightings.push({ index: match.index, kind: `${library}.load` });
    }
  }
  return sightings;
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

// Artifact formats that carry their own measured metadata: a local binary's
// headers, not a named reference, decide its facts, so the catalogue is
// never consulted for them.
const LOCAL_ARTIFACT_FORMATS = new Set([
  "gguf",
  "onnx",
  "safetensors",
  "pickle",
]);

// The catalogue's model type, in the vocabulary CycloneDX names for a
// model's task.
const CATALOG_TASK_BY_TYPE = new Map([
  ["chat", "text-generation"],
  ["embedding", "text-embedding"],
  ["image", "text-to-image"],
  ["video", "text-to-video"],
  ["transcription", "speech-to-text-transcription"],
  ["speech", "text-to-speech"],
  ["decision", "decision"],
  ["realtime", "realtime"],
]);

// The data format of a model input or output, the way CycloneDX asks for it.
const catalogModalityFormat = (kind) => ({
  format: kind === "pdf" ? "application/pdf" : `${kind}/*`,
});

/**
 * Fill a named model's facts from the catalogue and state whether the
 * catalogue confirmed it.
 *
 * A reference that resolves is a model with a maker, a context limit and a
 * release date, so the component carries them, and
 * `cdx:ai:model:catalogStatus=confirmed`. A provider-scoped name that does
 * not resolve keeps its other facts and is marked unconfirmed, with, at
 * most, a property naming the one catalogue entry its bare name resembles;
 * it is never resolved to that entry. A component seen several times holds
 * one status, and a confirmation from any sighting wins. Local artifacts are skipped: a GGUF or
 * safetensors header measures its own facts, and a local runtime serves
 * whatever tag the user chose.
 *
 * @param {object} component Model component
 * @param {object} seed The seed the component was built from
 */
const applyCatalogModelFacts = (component, seed) => {
  if (
    !seed.modelId ||
    (seed.assetType && seed.assetType !== "model") ||
    LOCAL_ARTIFACT_FORMATS.has(seed.artifactFormat) ||
    LOCAL_AI_PROVIDERS.has(String(seed.provider ?? ""))
  ) {
    return;
  }
  const resolution = resolveCatalogModel(seed.modelId, {
    provider: seed.provider,
  });
  if (!resolution) {
    return;
  }
  if (resolution.known && resolution.entry) {
    const entry = resolution.entry;
    if (entry.maker && !component.manufacturer) {
      const makerName = catalogMakerDisplayName(catalogMakerId(entry.maker));
      if (makerName) {
        component.manufacturer = { name: makerName };
      }
    }
    component.properties ??= [];
    if (
      hasProperty(
        component.properties,
        "cdx:ai:model:catalogStatus",
        "unconfirmed",
      )
    ) {
      component.properties = component.properties.filter(
        (property) =>
          !(
            property.name === "cdx:ai:model:catalogStatus" &&
            property.value === "unconfirmed"
          ),
      );
    }
    addUniqueProperty(
      component.properties,
      "cdx:ai:model:catalogStatus",
      "confirmed",
    );
    if (resolution.canonicalId) {
      addUniqueProperty(
        component.properties,
        "cdx:ai:canonicalModel",
        resolution.canonicalId,
      );
    }
    if (entry.context && !seed.contextWindow) {
      addUniqueProperty(
        component.properties,
        "cdx:ai:contextWindow",
        String(entry.context),
      );
    }
    if (entry.outputLimit) {
      addUniqueProperty(
        component.properties,
        "cdx:ai:outputLimit",
        String(entry.outputLimit),
      );
    }
    if (entry.releaseDate) {
      addUniqueProperty(
        component.properties,
        "cdx:ai:releaseDate",
        entry.releaseDate,
      );
    }
    if (entry.knowledge) {
      addUniqueProperty(
        component.properties,
        "cdx:ai:knowledgeCutoff",
        entry.knowledge,
      );
    }
    if (entry.openWeights !== undefined) {
      addUniqueProperty(
        component.properties,
        "cdx:ai:openWeights",
        entry.openWeights ? "true" : "false",
      );
    }
    if (entry.tools) {
      addUniqueProperty(component.properties, "cdx:ai:toolCalling", "true");
    }
    if (entry.status) {
      addUniqueProperty(
        component.properties,
        "cdx:ai:modelStatus",
        entry.status,
      );
    }
    addUniqueProperty(component.properties, "cdx:ai:catalog", "models.dev");
    addUniqueProperty(
      component.properties,
      "cdx:ai:catalogDigest",
      CATALOG_DIGEST,
    );
    if (!component.modelCard) {
      const inputs = (entry.input ?? []).map(catalogModalityFormat);
      const outputs = (entry.output ?? []).map(catalogModalityFormat);
      const cardProperties = [];
      if (entry.reasoning) {
        addUniqueProperty(cardProperties, "cdx:ai:reasoning", "true");
      }
      component.modelCard = sanitizeStructuredValueForBom({
        ...(entry.type || entry.family || inputs.length || outputs.length
          ? {
              modelParameters: {
                ...(entry.type
                  ? { task: CATALOG_TASK_BY_TYPE.get(entry.type) ?? entry.type }
                  : {}),
                ...(entry.family ? { modelArchitecture: entry.family } : {}),
                ...(inputs.length ? { inputs } : {}),
                ...(outputs.length ? { outputs } : {}),
              },
            }
          : {}),
        ...(cardProperties.length ? { properties: cardProperties } : {}),
      });
    }
    return;
  }
  // The catalogue does not know the reference. A name a provider scopes, or
  // one a call site attributed to a client, is marked unconfirmed unless
  // another sighting confirmed it; a name the catalogue knows elsewhere is
  // recorded as the entry it resembles, never resolved to it.
  const confirmed = hasProperty(
    component.properties || [],
    "cdx:ai:model:catalogStatus",
    "confirmed",
  );
  if (
    !confirmed &&
    (resolution.provider || resolution.nameMatch || seed.providerAttribution)
  ) {
    addUniqueProperty(
      component.properties,
      "cdx:ai:model:catalogStatus",
      "unconfirmed",
    );
    if (resolution.nameMatch) {
      addUniqueProperty(
        component.properties,
        "cdx:ai:similarCatalogModel",
        resolution.nameMatch,
      );
    }
  }
};

// The position of each external reference in the list of its component, so that
// adding one does not read the list again. A reference that is there already
// is replaced in its place.
const referencePositions = new WeakMap();
const addExternalReferences = (component, references) => {
  let positions = referencePositions.get(component);
  const known = component.externalReferences || [];
  if (positions?.size !== known.length) {
    positions = new Map();
    component.externalReferences = [];
    referencePositions.set(component, positions);
  }
  const add = (reference) => {
    const key = `${reference.type}:${reference.url}`;
    const position = positions.get(key) ?? positions.size;
    positions.set(key, position);
    component.externalReferences[position] = reference;
  };
  if (!positions.size) {
    known.forEach(add);
  }
  references.forEach(add);
};

/**
 * Create or extend the model component a seed names, and fill the facts the
 * catalogue states about the reference.
 *
 * @param {Map<string, object>} componentsByKey Shared component index
 * @param {object} seed Model seed (modelId, provider, modelCreator, ...)
 * @param {string} [occurrenceLocation] Source location of the sighting
 * @returns {object} The model component
 */
export const createModelComponent = (
  componentsByKey,
  seed,
  occurrenceLocation,
) => {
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
    addExternalReferences(component, seed.externalReferences);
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
  applyCatalogModelFacts(component, seed);
  return component;
};

// -----------------------------------------------------------------------------
// Section: artifact collectors (Modelfile and GGUF)
// -----------------------------------------------------------------------------

// Attach a model to the one service its attribution names, with only the
// frameworks and runtime attributed to that model. A model whose attribution
// has no service target is attached to no service.
const attachModelToServices = (
  servicesByKey,
  modelComponent,
  attribution,
  fileSignals,
) => {
  if (!attribution?.target) {
    return;
  }
  const service = ensureService(servicesByKey, attribution.target);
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

// Record the service of a client the code constructs: its endpoint, the
// file that uses it and whether its constructor passes a credential. The
// service is the one the client's endpoint names, so an OpenAI client pointed
// at a local server is that local server's service and never OpenAI's.
const registerClientService = (
  servicesByKey,
  client,
  occurrenceLocation,
  fileSignals,
) => {
  const classification = client.classification || {};
  const target = serviceTargetFor({
    endpointUrl: classification.endpointUrl,
    provider: classification.provider,
    runtime: classification.runtime,
    unresolvedFrom: classification.unresolvedFrom,
  });
  if (!target) {
    return;
  }
  const service = ensureService(servicesByKey, target);
  service.tags.add(target.group);
  if (classification.endpointUrl) {
    service.endpoints.add(classification.endpointUrl);
  }
  if (classification.framework) {
    service.frameworks.add(classification.framework);
    service.tags.add(classification.framework);
  }
  if (client.credential) {
    service.authenticated = true;
  }
  appendOccurrence(service, occurrenceLocation);
  fileSignals.serviceRefs.add(service["bom-ref"]);
  if (fileSignals.fileRef) {
    service.fileRefs.add(fileSignals.fileRef);
  }
};

// Module-level configuration such as `genai.configure(api_key=...)` passes a
// credential to the provider SDK without constructing a client.
const registerConfiguredClients = (
  servicesByKey,
  masked,
  context,
  locationFor,
  fileSignals,
) => {
  for (const match of masked.skeleton.matchAll(
    /(?<![\w$.])([A-Za-z_$][\w$]*)\s*\.\s*configure\s*\(/gu,
  )) {
    const classification = classificationForExpression(
      match[1],
      match.index,
      context,
    );
    if (!classification?.provider) {
      continue;
    }
    const argsCode = callArgumentsText(masked, match.index, "code");
    const named = namedArguments(
      argsCode,
      callArgumentsText(masked, match.index),
    );
    if (argumentsPassCredential(argsCode, named, context)) {
      registerClientService(
        servicesByKey,
        { classification, credential: true },
        locationFor(match.index),
        fileSignals,
      );
    }
  }
};

const hasConstructorName = (skeleton) =>
  [...CONSTRUCTOR_PROVIDERS.keys()].some((name) => skeleton.includes(name));

// Whether a source can hold a call that scanModelCalls recognises: it imports
// something, or calls what needs no import to be known.
const mayCallModels = (skeleton, context) =>
  context.bindings.size > 0 ||
  context.assignments.some((assignment) => assignment.classification) ||
  /\bfrom_pretrained\b|\bcompletions\b|\bembeddings\b|\bfetch\b|\bmessages\b/u.test(
    skeleton,
  ) ||
  hasConstructorName(skeleton);

// What the collector knows about the callee of a call. `pipeline` is a common
// method name, so it counts only when the file imports it.
const classifyCallee = (segments, index, context) => {
  const constructed = clientConstructedAt(context, index);
  if (constructed?.classification) {
    return constructed.classification;
  }
  const known =
    segments.at(-1) !== "pipeline" || context.bindings.has(segments[0]);
  return known
    ? classificationForExpression(segments.join("."), index, context)
    : undefined;
};

/**
 * Collect the models a text names: the arguments of recognised calls, and the
 * literals that follow a name such as `model`. A literal that a call was
 * followed to is reported once, at the call.
 *
 * @param {Object} masked Views from maskSource
 * @param {string|undefined} language Language of the text
 * @param {string[]} factoryNames Names of Vercel AI SDK providers
 * @param {Object|undefined} structure Index from createSourceStructure
 * @param {Object} context Attribution context of the file
 * @returns {Object[]} Sightings, as resolveModelAttribution takes them
 */
const modelSightings = (masked, language, factoryNames, structure, context) => {
  const literals = extractModelAssignments(masked, language, factoryNames);
  if (!structure) {
    return literals;
  }
  const { importedFile } = context;
  const { aliases, sightings: calls } = mayCallModels(masked.skeleton, context)
    ? scanModelCalls({
        bindings: context.bindings,
        classify: (segments, index) => classifyCallee(segments, index, context),
        classifyEndpoint: (url) => {
          const provider = hostProviderFromValue(url);
          return provider ? { endpointUrl: url, provider } : undefined;
        },
        classifyReceiver: (segments, index) =>
          classificationForReceiver(segments.join("."), index, context),
        factoryNames: new Set(
          context.assignments
            .filter((client) => client.isFactory)
            .map((client) => client.name),
        ),
        isProjectModule: importedFile.isProjectModule,
        providerByName: catalogProviderByName,
        resolver: createModelReferenceResolver(
          structure,
          context.bindings,
          importedFile,
        ),
        structure,
      })
    : { aliases: new Set(), sightings: [] };
  const plausible = calls.filter((call) => isPlausibleModelName(call.value));
  const followed = new Set(plausible.map((call) => call.valueIndex));
  const kept = literals
    .filter(
      (literal) =>
        !followed.has(literal.valueIndex) &&
        !aliases.has(literal.value) &&
        !isFileReference(literal.value) &&
        !isTypeOrTestDouble(literal, structure) &&
        !isUnrelatedValue(literal, structure, context),
    )
    .map((literal) => ({
      ...literal,
      value: modelOfResourceName(literal.value),
    }))
    .filter((literal) => literal.value);
  return [...plausible, ...kept];
};

const isPlausibleModelName = (value) =>
  value !== "auto" && !value.startsWith("http") && isPlausibleModelId(value);

// Remember how a source named a model: as a literal, or through something
// that stands for it.
const noteModelReference = (references, component, source = "literal") => {
  if (!references.has(component)) {
    references.set(component, new Set());
  }
  references.get(component).add(source);
};

// A model that one file uses through a client and another only names is one
// model. The sighting without a provider joins the other one, when exactly
// one provider has a model of that name.
const mergeUnattributedModels = (
  componentsByKey,
  servicesByKey,
  dependencyMap,
  references,
) => {
  const byName = new Map();
  for (const [key, component] of componentsByKey) {
    if (component.type === "machine-learning-model" && !component.purl) {
      if (!byName.has(component.name)) {
        byName.set(component.name, []);
      }
      byName.get(component.name).push({ component, key });
    }
  }
  // The services and files that hold a reference to each model.
  let holders;
  const holdersOf = (ref) => {
    if (!holders) {
      holders = new Map();
      const linked = [
        ...[...servicesByKey.values()].map((service) => service.modelRefs),
        ...dependencyMap.values(),
      ];
      for (const refs of linked) {
        for (const held of refs) {
          if (!holders.has(held)) {
            holders.set(held, []);
          }
          holders.get(held).push(refs);
        }
      }
    }
    return holders.get(ref) ?? [];
  };
  for (const entries of byName.values()) {
    const plain = entries.find(({ component }) => component.group === "ai");
    if (!plain || entries.length !== 2) {
      continue;
    }
    const { component } = entries.find((entry) => entry !== plain);
    for (const occurrence of plain.component.evidence.occurrences) {
      appendOccurrenceEntry(component.evidence, occurrence);
    }
    for (const source of references.get(plain.component) ?? []) {
      noteModelReference(references, component, source);
    }
    references.delete(plain.component);
    componentsByKey.delete(plain.key);
    const from = plain.component["bom-ref"];
    for (const refs of holdersOf(from)) {
      if (refs.delete(from)) {
        refs.add(component["bom-ref"]);
      }
    }
  }
};

/**
 * Scan files one by one. A file whose scan fails is left out with a warning
 * that names it, and the others are still read.
 *
 * @param {string} discoveryPath Scan path
 * @param {Iterable<string>} filePaths Files to scan
 * @param {(filePath: string) => void} scanFile Scan of one file
 */
const scanEachFile = (discoveryPath, filePaths, scanFile) => {
  for (const filePath of filePaths) {
    try {
      scanFile(filePath);
    } catch (err) {
      reportMessage(
        "CDX1920",
        {
          path: relativeOccurrenceLocation(discoveryPath, filePath),
          reason: err?.message || String(err),
        },
        { ecosystem: "generic", subject: filePath },
      );
    }
  }
};

// State how a model was named, when a literal was not the only way.
const addModelReferenceProperties = (references) => {
  for (const [component, sources] of references) {
    if (sources.size === 1 && sources.has("literal")) {
      continue;
    }
    for (const source of [...sources].sort()) {
      addUniqueProperty(component.properties, "cdx:ai:modelReference", source);
    }
  }
};

// Where another file of the project keeps the name of a model. The line starts
// stay with that file, because one file can name the models of many others.
const importedLineStarts = new WeakMap();
const originLocation = (discoveryPath, { index, source }) => {
  let starts = importedLineStarts.get(source);
  if (!starts) {
    starts = lineStartsOf(source.structure.masked.raw);
    importedLineStarts.set(source, starts);
  }
  return relativeOccurrenceLocation(
    discoveryPath,
    source.filePath,
    lineNumberAt(starts, index),
  );
};

// What each name a file imports is bound to. The module is looked at for every
// use of the name, so a text far longer than any module name, such as a
// `data:` URL, is left out.
const MAX_MODULE_NAME_LENGTH = 500;
const bindingsOfImports = (importMatches) =>
  new Map(
    importMatches.flatMap((match) =>
      match.bindings
        .filter(({ module }) => module.length <= MAX_MODULE_NAME_LENGTH)
        .map((binding) => [binding.local, binding]),
    ),
  );

// Read a source that another one imports a name from.
const loadImportedSource = (filePath, scanRoot) => {
  const raw = readAiTextFile(filePath, scanRoot);
  const language = maskLanguageForPath(filePath);
  if (raw === undefined || !["javascript", "python"].includes(language)) {
    return undefined;
  }
  const masked = maskSource(raw, language);
  return {
    bindings: bindingsOfImports(extractImportNames(masked.code)),
    filePath,
    structure: createSourceStructure(masked, language),
  };
};

// The texts of a file, each with a function that gives the line of the file
// for an offset.
const readTextSources = (filePath, scanRoot) => {
  const raw = readAiTextFile(
    filePath,
    scanRoot,
    extname(filePath).toLowerCase() === ".ipynb"
      ? MAX_NOTEBOOK_BYTES
      : undefined,
  );
  return raw === undefined
    ? []
    : textSourcesOf(filePath, raw).map((source) => ({
        lineAt: (index) => lineNumberForIndex(raw, index),
        ...source,
      }));
};

// Record what a file depends on, next to what another of its texts added.
const addFileDependencies = (dependencyMap, fileRef, refs) => {
  if (refs.size && !dependencyMap.has(fileRef)) {
    dependencyMap.set(fileRef, new Set());
  }
  for (const ref of refs) {
    dependencyMap.get(fileRef).add(ref);
  }
};

const collectTextAiInventory = (discoveryPath, options = {}, config = {}) => {
  const scanRoot = scanRootOf(discoveryPath);
  const componentsByKey = new Map();
  const servicesByKey = new Map();
  const dependencyMap = new Map();
  const modelReferences = new Map();
  const sourceFiles = getSourceFiles(
    discoveryPath,
    config.patterns || [],
    options,
  );
  const projectImports = createProjectImports(sourceFiles, (filePath) =>
    loadImportedSource(filePath, scanRoot),
  );
  const scanSource = (filePath, { language, lineAt, masked }) => {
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
    const importMatches = extractImportNames(masked.code);
    scanUrlMatches(
      masked.code,
      filePath,
      discoveryPath,
      fileSignals,
      servicesByKey,
      lineAt,
      importMatches.some((match) => match.names.some(classifyImport)),
    );
    const bindings = bindingsOfImports(importMatches);
    const credentialScan = scanCredentialVariables(masked);
    // The environment variable names the file reads that the catalogue
    // holds for exactly one provider: a file that reads NANO_GPT_API_KEY
    // names that provider as clearly as an SDK import does. Variables the
    // catalogue gives to a service and its plan variants name the service,
    // and a variable two services share names neither one.
    const providerEnvironmentVariables = [];
    const environmentVariablesByProvider = new Map();
    for (const name of scanEnvironmentVariableReads(
      masked,
      credentialScan.environmentAliases,
    )) {
      const providers = baseProvidersNamed(
        providersByEnvironmentVariable(name),
      );
      if (!providers.length) {
        continue;
      }
      providerEnvironmentVariables.push(name);
      for (const provider of providers) {
        if (!environmentVariablesByProvider.has(provider)) {
          environmentVariablesByProvider.set(provider, new Set());
        }
        environmentVariablesByProvider.get(provider).add(name);
      }
      if (providers.length === 1) {
        fileSignals.providers.add(providers[0]);
      }
    }
    const attributionContext = {
      bindings,
      credentialVariables: credentialScan.variables,
      environmentAliases: credentialScan.environmentAliases,
      filePath,
      fileSignals,
      importedFile: projectImports.importerOf(filePath, language),
      masked,
      urlConstants: scanUrlConstants(masked),
    };
    attributionContext.assignments = scanClientAssignments(
      masked,
      attributionContext,
    );
    const structure =
      language === "python" || language === "javascript"
        ? createSourceStructure(masked, language)
        : undefined;
    if (structure) {
      attributionContext.assignments = [
        ...attributionContext.assignments,
        ...scanInlineClients(structure, attributionContext),
      ].sort((a, b) => a.index - b.index);
    }
    for (const match of importMatches) {
      for (const importName of match.names) {
        appendImportSignals(importName, fileSignals);
      }
    }
    // A client constructed in the code is a service the file talks to, with
    // the endpoint and credential its own constructor states.
    for (const client of attributionContext.assignments) {
      if (client.isClient) {
        registerClientService(
          servicesByKey,
          client,
          relativeOccurrenceLocation(
            discoveryPath,
            filePath,
            lineAt(client.index),
          ),
          fileSignals,
        );
      }
    }
    // A service the file credentials through an environment variable the
    // catalogue knows records the variable names, never their values.
    for (const service of servicesByKey.values()) {
      const names = environmentVariablesByProvider.get(service.group);
      if (names?.size) {
        for (const name of names) {
          service.credentialVariables.add(name);
        }
      }
    }
    registerConfiguredClients(
      servicesByKey,
      masked,
      attributionContext,
      (index) =>
        relativeOccurrenceLocation(discoveryPath, filePath, lineAt(index)),
      fileSignals,
    );
    const factoryNames = [
      ...new Set([
        ...[...bindings.values()]
          .filter((binding) => binding.module?.startsWith("@ai-sdk/"))
          .map((binding) => binding.local),
        ...attributionContext.assignments
          .filter((client) => client.isFactory)
          .map((client) => client.name),
      ]),
    ];
    const attributedOffsets = new Map();
    const modelMatches = modelSightings(
      masked,
      language,
      factoryNames,
      structure,
      attributionContext,
    );
    if (!language) {
      for (const match of modelsInMappings(filePath, masked.code)) {
        modelMatches.push(match);
      }
    }
    for (const match of modelMatches) {
      if (!language && !isDeclaredInConfig(filePath, masked.code, match)) {
        continue;
      }
      const modelId = String(match.value || "").trim();
      // A bare name on the placeholder stoplist is a variable name or a test
      // double, not a model anybody serves, so it is not emitted as one.
      // Provider-scoped references and Hub ids keep their treatment.
      if (
        !modelId.includes("/") &&
        !splitModelReference(modelId).routeProvider &&
        isPlaceholderModelName(modelId)
      ) {
        continue;
      }
      const assetType = match.assetType ?? "model";
      const { attribution, frameworks, provider, runtime, target } =
        resolveModelAttribution(match, modelId, attributionContext);
      attributedOffsets.set(match.valueIndex, provider);
      // The creator lookup keeps its file-wide context: the first provider
      // any host or import in the file declares, every declared provider,
      // and every runtime. A compatible endpoint named in the file is the
      // hosting evidence the creator rules already read, even when the
      // client class itself belongs to another SDK.
      const component = createModelComponent(
        componentsByKey,
        {
          assetType,
          confidence: "medium",
          kind: assetType,
          modelCreator:
            match.modelCreator ??
            resolveModelCreator(modelId, {
              fileProviders: fileSignals.providers,
              provider: Array.from(fileSignals.providers)[0],
              runtimes: fileSignals.runtimes,
            }),
          modelFamily:
            assetType === "model"
              ? (match.modelFamily ?? modelFamilyFromName(modelId))
              : undefined,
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
          lineAt(match.index),
        ),
      );
      if (match.origin) {
        appendOccurrence(
          component.evidence,
          originLocation(discoveryPath, match.origin),
        );
      }
      noteModelReference(modelReferences, component, match.source);
      fileSignals.modelRefs.add(component["bom-ref"]);
      if (assetType === "model") {
        attachModelToServices(
          servicesByKey,
          component,
          { frameworks, runtime, target },
          fileSignals,
        );
      }
    }
    for (const match of extractHuggingFaceReferences(masked, structure)) {
      // A `model="org/name"` that the call-site scan already gave to another
      // provider's client is that provider's model, not a Hub reference.
      if (
        match.valueIndex !== undefined &&
        attributedOffsets.has(match.valueIndex) &&
        attributedOffsets.get(match.valueIndex) !== "huggingface"
      ) {
        continue;
      }
      const occurrenceLocation = relativeOccurrenceLocation(
        discoveryPath,
        filePath,
        lineAt(match.index),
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
      const localRuntimes = [...fileSignals.runtimes].filter((runtime) =>
        LOCAL_AI_RUNTIMES.has(runtime),
      );
      const hubRuntime =
        localRuntimes.length === 1 ? localRuntimes[0] : undefined;
      fileSignals.modelRefs.add(component["bom-ref"]);
      attachModelToServices(
        servicesByKey,
        component,
        {
          frameworks: [],
          runtime: hubRuntime,
          // A reference to a Hub repository names weights, not a service:
          // only a local runtime in the same file makes it a local service.
          target: hubRuntime
            ? serviceTargetFor({ provider: "huggingface", runtime: hubRuntime })
            : undefined,
        },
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
          lineAt(sighting.index),
        ),
      });
    }
    if (fileSignals.fileRef) {
      addFileDependencies(
        dependencyMap,
        fileSignals.fileRef,
        new Set([...fileSignals.modelRefs, ...fileSignals.serviceRefs]),
      );
    }
    if (unsafeSourceFileRef && unsafeSourceFileRef !== fileSignals.fileRef) {
      addFileDependencies(
        dependencyMap,
        unsafeSourceFileRef,
        new Set([...fileSignals.modelRefs, ...fileSignals.serviceRefs]),
      );
    }
  };
  scanEachFile(discoveryPath, sourceFiles, (filePath) => {
    for (const source of readTextSources(filePath, scanRoot)) {
      scanSource(filePath, source);
    }
  });
  mergeUnattributedModels(
    componentsByKey,
    servicesByKey,
    dependencyMap,
    modelReferences,
  );
  addModelReferenceProperties(modelReferences);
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
  const modefileFiles = getMatchingFiles(
    discoveryPath,
    MODEFILE_PATTERNS,
    options,
  );
  scanEachFile(discoveryPath, modefileFiles, (filePath) => {
    const raw = readAiTextFile(filePath, scanRoot);
    if (raw === undefined) {
      return;
    }
    const parsed = parseOllamaModelfile(raw);
    if (!parsed.from) {
      return;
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
      return;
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
      {
        frameworks: [],
        runtime: "ollama",
        target: serviceTargetFor({ provider: "ollama", runtime: "ollama" }),
      },
      { fileRef: fileComponent["bom-ref"], serviceRefs: new Set() },
    );
  });
  const ggufFiles = uniqueArtifactFiles(
    getMatchingFiles(discoveryPath, GGUF_PATTERNS, options),
  );
  scanEachFile(discoveryPath, ggufFiles, (filePath) => {
    let metadata;
    try {
      metadata = readGgufMetadata(filePath);
    } catch {
      return;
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
  });

  const modelResolver = createLocalModelResolver(discoveryPath, scanRoot);
  const safetensorsGroups = new Map();
  // Names of every safetensors file of a checkpoint, parsed or not, so a shard
  // index is compared with what is on disk.
  const safetensorsNames = new Map();
  const safetensorsFiles = uniqueArtifactFiles(
    getMatchingFiles(discoveryPath, SAFETENSORS_PATTERNS, options).filter(
      (filePath) => !isVendoredArtifactPath(filePath, discoveryPath),
    ),
  );
  scanEachFile(discoveryPath, safetensorsFiles, (filePath) => {
    const directoryPath = dirname(filePath);
    const fileName = basename(filePath);
    const namesKey = `${directoryPath}::${deshardedStem(fileName.slice(0, -".safetensors".length)).stem}`;
    if (!safetensorsNames.has(namesKey)) {
      safetensorsNames.set(namesKey, new Set());
    }
    safetensorsNames.get(namesKey).add(fileName);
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
      return;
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
  });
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
  const groupsByFile = new Map(
    Array.from(safetensorsGroups.values(), (group) => [
      group.firstFilePath,
      group,
    ]),
  );
  scanEachFile(discoveryPath, groupsByFile.keys(), (filePath) => {
    const group = groupsByFile.get(filePath);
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
    const groupNames =
      safetensorsNames.get(`${group.directoryPath}::${group.stem}`) ||
      new Set();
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
  });

  const onnxDirectoryListings = new Map();
  const onnxFiles = uniqueArtifactFiles(
    getMatchingFiles(discoveryPath, ONNX_PATTERNS, options).filter(
      (filePath) => !isVendoredArtifactPath(filePath, discoveryPath),
    ),
  );
  scanEachFile(discoveryPath, onnxFiles, (filePath) => {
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
      return;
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
  });

  // Pickle extensions (and `.pth`, which path-configuration shims share)
  // are flagged only when the file starts with pickle or zip magic (see the
  // note at PICKLE_MODEL_PATTERNS). The generic `.bin`
  // extension keeps the name and size corroboration: a model-like basename
  // and at least MIN_PICKLE_MODEL_BYTES bytes, because firmware and raw
  // data files also use `.bin`. Dependency payload directories and virtual
  // environments below the scan root are skipped, whatever the extension.
  const pickleArtifactFormatFor = (filePath) => {
    if (isVendoredArtifactPath(filePath, discoveryPath)) {
      return undefined;
    }
    const extension = extname(filePath).toLowerCase();
    if (PICKLE_BY_EXTENSION.has(extension)) {
      // An empty file or a text file with a pickle extension is a cache or a
      // fixture, not a model artifact.
      if (!hasPickleMagic(filePath, scanRoot, extension === ".joblib")) {
        return undefined;
      }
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
  const pickleFiles = uniqueArtifactFiles(
    [...pickleFormats].flatMap(([filePath, format]) =>
      format ? [filePath] : [],
    ),
  );
  scanEachFile(discoveryPath, pickleFiles, (filePath) => {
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
  });

  return buildAiInventoryResult(componentsByKey, servicesByKey, dependencyMap);
}

// The tags of a model card. A card can hold one tag without a list, or a value
// that is no tag at all.
const cardTags = (tags) =>
  [tags].flat().filter((tag) => tag && typeof tag !== "object");

// The license of a model card, without the entries that name none, such as a
// number or an object that holds another.
const cardLicense = (license) => {
  const entries = [license]
    .flat()
    .filter((entry) =>
      entry && typeof entry === "object"
        ? Object.keys(entry).length &&
          Object.values(entry).every((value) => typeof value === "string")
        : typeof entry === "string",
    );
  return Array.isArray(license) ? entries : entries[0];
};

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

  const huggingFaceModelCardFiles = getMatchingFiles(
    discoveryPath,
    HUGGING_FACE_MODEL_CARD_PATTERNS,
    options,
  );
  scanEachFile(discoveryPath, huggingFaceModelCardFiles, (filePath) => {
    const raw = readAiTextFile(filePath, scanRoot);
    if (raw === undefined) {
      return;
    }
    const cardData = parseHuggingFaceReadmeFrontmatter(raw);
    if (!hasHuggingFaceCardSignals(cardData)) {
      return;
    }
    rememberRepoEntry(filePath).cardData = cardData;
  });

  const huggingFaceConfigFiles = getMatchingFiles(
    discoveryPath,
    HUGGING_FACE_CONFIG_PATTERNS,
    options,
  );
  scanEachFile(discoveryPath, huggingFaceConfigFiles, (filePath) => {
    const config = parseJsonObject(filePath, scanRoot);
    if (
      !config?.model_type &&
      !config?.architectures &&
      !config?.quantization_config &&
      !config?.max_position_embeddings
    ) {
      return;
    }
    rememberRepoEntry(filePath).config = config;
  });

  const huggingFaceAdapterFiles = getMatchingFiles(
    discoveryPath,
    HUGGING_FACE_ADAPTER_PATTERNS,
    options,
  );
  scanEachFile(discoveryPath, huggingFaceAdapterFiles, (filePath) => {
    const adapterConfig = parseJsonObject(filePath, scanRoot);
    if (!adapterConfig?.base_model_name_or_path && !adapterConfig?.peft_type) {
      return;
    }
    rememberRepoEntry(filePath).adapterConfig = adapterConfig;
  });

  const repositoriesByFile = new Map(
    Array.from(repoMetadata, (entry) => [Array.from(entry[1].files)[0], entry]),
  );
  scanEachFile(discoveryPath, repositoriesByFile.keys(), (filePath) => {
    const [directoryPath, metadata] = repositoriesByFile.get(filePath);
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
        licenses: getLicenses({
          license: cardLicense(metadata.cardData?.license),
        }),
        modelCard,
        modelFamily: modelFamilyFromName(modelId),
        modelId,
        pedigree,
        provider: "huggingface",
        quantization,
        variants,
        runtime: metadata.cardData?.library_name,
        source: "local-huggingface-metadata",
        tags: [
          "huggingface",
          "model-repo",
          ...cardTags(metadata.cardData?.tags),
        ],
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
  });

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
