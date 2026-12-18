#!/usr/bin/env node
// Generate cdxgen's AI provider table and model index from a models.dev
// catalog.
//
// cdxgen ships two generated data files derived from the catalog that
// opencode (https://github.com/anomalyco/opencode) loads every few minutes:
//
//   data/ai-providers.json  one row per hosted provider in the shape
//     lib/inventory/aiEndpoints.js reads, plus the host map, the
//     environment-variable map and the npm-package map that name providers,
//     and the alias table that maps the catalog's provider ids onto the ids
//     cdxgen emits.
//   data/ai-models.json.gz  a gzip-compressed model index keyed by canonical id
//     (`anthropic/claude-sonnet-4-5`), with the aliases that map a
//     provider-specific id onto its canonical id and the routes that record
//     which providers serve a canonical id under exactly that id.
//
// The script reads a pinned catalog file and never touches the network, so a
// re-run on the same file writes byte-identical output. Both files carry a
// $comment with the catalog URL, its sha256, the day it was fetched and the
// licences. models.dev and opencode are both MIT licensed.
//
// The provider ids cdxgen emits are kept stable: the twelve catalog ids that
// differ from an id cdxgen already uses (azure against azure-openai,
// fireworks-ai against fireworks and so on) are mapped through ALIASES, and
// the replicate row the catalog no longer lists is pinned from the previous
// table. A provider the catalog adds beyond those uses its catalog id.
//
// Usage:
//   node contrib/generate-ai-catalog.mjs <catalog.json> \
//     --source-url <catalog-url> --fetched-at YYYY-MM-DD [--date YYYY-MM-DD] \
//     [--cdxgen-repo <repo-root>]
//
// Example:
//   node contrib/generate-ai-catalog.mjs /path/to/opencode-models-v2.json \
//     --source-url "https://models.opencode.ai/experimental/v2.0/api.json?type=chat,decision,image,video,realtime,embedding,transcription,speech&include=openai-codex,openai-chatgpt" \
//     --fetched-at 2026-12-17

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { dirname, join, resolve } from "node:path";

// ---------------------------------------------------------------------------
// The pinned pieces: ids cdxgen keeps, and the facts its hand table knew.
// ---------------------------------------------------------------------------

// The catalog's provider ids that differ from the id cdxgen emits, mapped to
// the cdxgen id. The retired opencode ids route through the same table so a
// configuration that still names them resolves to the cdxgen id too. lmstudio
// is the catalog's id for the runtime cdxgen has always called lm-studio.
const ALIASES = {
  azure: "azure-openai",
  "azure-cognitive-services": "azure-openai",
  "fireworks-ai": "fireworks",
  togetherai: "together",
  "google-vertex": "vertex-ai",
  "google-vertex-anthropic": "vertex-ai",
  "amazon-bedrock": "aws-bedrock",
  moonshotai: "moonshot",
  zhipuai: "zhipu",
  alibaba: "dashscope",
  // The catalogue splits DashScope into an international and a China row
  // behind one service; cdxgen has always named the service dashscope.
  "alibaba-cn": "dashscope",
  nvidia: "nvidia-nim",
  "novita-ai": "novita",
  "ollama-cloud": "ollama",
  lmstudio: "lm-studio",
};

// The display names of the providers two catalogue rows merge into, where
// the catalogue names differ from the name cdxgen's hand table reviewed.
const MERGED_DISPLAY_NAMES = {
  dashscope: "Alibaba DashScope",
};

// API hosts the hand table reviewed and the catalog does not list. Each entry
// names the cdxgen provider id and the extra hosts to fold into its row.
const EXTRA_HOSTS = {
  together: ["api.together.ai"],
  huggingface: ["huggingface.co"],
  dashscope: ["dashscope.aliyuncs.com"],
  baseten: ["baseten.co"],
};

// The host patterns of the hand-reviewed table the generated one replaced.
// They match every subdomain of a provider's domain, where the catalog names
// only the API hosts its models use, so each is kept as an alternative of the
// provider's pattern and a host the hand table recognised is still recognised.
// Each pattern anchors itself at the end and at a label boundary.
const HAND_HOST_PATTERNS = {
  openai: "(?:^|\\.)openai\\.com$",
  anthropic: "(?:^|\\.)anthropic\\.com$",
  google: "(?:^|\\.)generativelanguage\\.googleapis\\.com$",
  "azure-openai": "(?:^|\\.)openai\\.azure\\.com$",
  huggingface: "(?:^|\\.)huggingface\\.co$",
  mistral: "(?:^|\\.)mistral\\.ai$",
  cohere: "(?:^|\\.)cohere\\.(?:com|ai)$",
  deepseek: "(?:^|\\.)deepseek\\.com$",
  groq: "(?:^|\\.)groq\\.com$",
  fireworks: "(?:^|\\.)fireworks\\.ai$",
  together: "(?:^|\\.)together\\.(?:ai|xyz)$",
  replicate: "(?:^|\\.)replicate\\.com$",
  perplexity: "(?:^|\\.)perplexity\\.ai$",
  "vertex-ai": "(?:^|[.-])aiplatform\\.googleapis\\.com$",
  xai: "(?:^|\\.)x\\.ai$",
  "aws-bedrock":
    "(?:^|\\.)bedrock(?:-runtime)?(?:\\.[a-z0-9-]+)?\\.amazonaws\\.com$",
  openrouter: "(?:^|\\.)openrouter\\.ai$",
  cerebras: "(?:^|\\.)cerebras\\.ai$",
  sambanova: "(?:^|\\.)sambanova\\.ai$",
  moonshot: "(?:^|\\.)moonshot\\.(?:cn|ai)$",
  zhipu: "(?:^|\\.)bigmodel\\.cn$",
  dashscope: "(?:^|\\.)dashscope(?:-intl)?\\.aliyuncs\\.com$",
  "nvidia-nim": "(?:^|\\.)api\\.nvidia\\.com$",
  baseten: "(?:^|\\.)baseten\\.co$",
  novita: "(?:^|\\.)novita\\.ai$",
  deepinfra: "(?:^|\\.)deepinfra\\.com$",
  ollama: "(?:^|\\.)ollama\\.com$",
};

// The local runtimes of the hand-reviewed table. On a port that a runtime
// the catalog adds also binds, the runtime cdxgen has always named keeps the
// port, so code that calls localhost:11434 still names ollama.
const HAND_LOCAL_RUNTIMES = new Set([
  "gpt4all",
  "jan",
  "llamafile",
  "lm-studio",
  "ollama",
  "vllm",
]);

// Environment variables the catalog lists for a provider that belong to a
// whole cloud platform or developer service rather than to its inference
// API. A program reads AWS_REGION or GITLAB_TOKEN for many reasons, so these
// are marked platform and never name a provider from a source read alone.
const PLATFORM_VARIABLES = new Set([
  "AWS_ACCESS_KEY_ID",
  "AWS_REGION",
  "AWS_SECRET_ACCESS_KEY",
  "AZURE_API_KEY",
  "AZURE_RESOURCE_NAME",
  "CLOUDFLARE_ACCOUNT_ID",
  "CLOUDFLARE_API_KEY",
  "CLOUDFLARE_API_TOKEN",
  "DATABRICKS_HOST",
  "DATABRICKS_TOKEN",
  "DIGITALOCEAN_ACCESS_TOKEN",
  "GITLAB_TOKEN",
  "GOOGLE_API_KEY",
  "GOOGLE_APPLICATION_CREDENTIALS",
  "SNOWFLAKE_ACCOUNT",
]);

// The row for replicate, which the catalog dropped but source code still
// names. Facts from the hand table of 2026-12-14, kept verbatim.
const PINNED_PROVIDERS = {
  replicate: {
    displayName: "Replicate",
    hostPattern: "(?:^|\\.)replicate\\.com$",
    hostPatterns: ["(?:^|\\.)replicate\\.com$"],
    hosts: ["api.replicate.com", "replicate.com"],
    defaultEndpoint: "https://api.replicate.com/v1",
    providerUrl: "https://api.replicate.com/v1",
    sourceUrl: "https://replicate.com/docs/reference/http",
    env: ["REPLICATE_API_TOKEN"],
    npm: ["@ai-sdk/replicate"],
    protocols: ["chat-completions"],
  },
};

// The runtime cdxgen's hand table already listed on the port a catalog
// runtime binds to, so the generated row keeps the hand row's facts.
const PINNED_LOCAL_RUNTIMES = {
  "lm-studio": {
    port: "1234",
    sourceUrl: "https://lmstudio.ai/docs/app/api/endpoints/openai",
  },
};

// The catalog model types that gate the local-runtime rows: a provider whose
// only hosts are loopback serves the local machine.
const LOOPBACK_HOST_PATTERN = /^(127\.0\.0\.1|localhost|\[::1\]|0\.0\.0\.0)$/u;

// ---------------------------------------------------------------------------
// Catalog reading. The v2 catalog gives every model a list of APIs, each with
// its own base URL and SDK entrypoints. The v1 catalog
// (https://models.dev/api.json) gives one package per provider and one API
// per model, so it is converted to the same shape first.
// ---------------------------------------------------------------------------

const asObject = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value)
    ? value
    : undefined;
const string = (value) => (typeof value === "string" ? value : undefined);
const finite = (value) =>
  typeof value === "number" && Number.isFinite(value) ? value : undefined;
const stringList = (value) =>
  Array.isArray(value) ? value.filter((item) => typeof item === "string") : undefined;

function modalityKind(value) {
  if (value === "application/pdf") return "pdf";
  const kind = String(value).split("/")[0];
  return ["text", "image", "audio", "video"].includes(kind) ? kind : value;
}

function normalizeModalities(value) {
  const input = stringList(value?.input) ?? ["text"];
  const output = stringList(value?.output) ?? ["text"];
  return {
    input: [...new Set(input.map(modalityKind))],
    output: [...new Set(output.map(modalityKind))],
  };
}

function normalizeCost(model) {
  const cost = asObject(model.cost);
  if (!cost) return undefined;
  const result = cost.text
    ? {
        input: finite(cost.text.input?.price),
        output: finite(cost.text.output?.price),
        cacheRead: finite(cost.text.input?.cache?.read),
        cacheWrite: finite(cost.text.input?.cache?.write),
      }
    : {
        input: finite(cost.input),
        output: finite(cost.output),
        cacheRead: finite(cost.cache_read),
        cacheWrite: finite(cost.cache_write),
      };
  return Object.values(result).every((value) => value === undefined)
    ? undefined
    : result;
}

function normalizeModel(providerId, key, model) {
  const apis = Object.entries(asObject(model.api) ?? {}).map(
    ([protocol, entry]) => {
      const api = asObject(entry) ?? {};
      const sdk = asObject(api.sdk) ?? {};
      return {
        protocol,
        baseUrl: string(api.base_url),
        npm: string(sdk.aisdk),
        opencodeai: string(sdk.opencodeai),
      };
    },
  );
  const capabilities = asObject(model.capabilities) ?? {};
  const reasoning = asObject(capabilities.reasoning);
  const limit = asObject(model.limit) ?? {};
  return {
    provider: providerId,
    id: string(model.id) ?? key,
    type: string(model.type) ?? "chat",
    name: string(model.name) ?? key,
    family: string(model.family),
    status: string(model.status) ?? "active",
    releaseDate: string(model.release_date),
    knowledge: string(model.knowledge),
    openWeights:
      typeof model.open_weights === "boolean" ? model.open_weights : undefined,
    canonicalId: string(model.canonical_id),
    modalities: normalizeModalities(model.modalities),
    tools: capabilities.tools?.supported === true,
    reasoningSupported: reasoning ? reasoning.supported === true : undefined,
    temperature:
      typeof capabilities.temperature === "boolean"
        ? capabilities.temperature
        : undefined,
    limit: {
      context: finite(limit.context) ?? 0,
      output: finite(limit.output) ?? 0,
    },
    cost: normalizeCost(model),
    apis,
    recommendedApi: string(model.recommended_api),
  };
}

// The v1 packages that call the Responses API unless told otherwise.
const RESPONSES_BY_DEFAULT = new Set([
  "@ai-sdk/openai",
  "@ai-sdk/azure",
  "@ai-sdk/xai",
]);

function normalizeModelV1(providerId, key, model, provider) {
  const npm = string(model.provider?.npm) ?? string(provider.npm);
  const shape = string(model.provider?.shape);
  const protocol =
    shape === "responses" || (shape === undefined && RESPONSES_BY_DEFAULT.has(npm))
      ? "responses"
      : "chat-completions";
  const normalized = normalizeModel(providerId, key, model);
  normalized.apis = [
    {
      protocol,
      baseUrl: string(model.provider?.api) ?? string(provider.api) ?? "",
      npm,
      opencodeai: undefined,
    },
  ];
  normalized.recommendedApi = protocol;
  return normalized;
}

function loadCatalog(file) {
  const raw = JSON.parse(readFileSync(file, "utf8"));
  // A v1 provider always names an AI SDK package; a v2 provider never does.
  const format = Object.values(raw).some(
    (provider) => typeof provider?.npm === "string",
  )
    ? "v1"
    : "v2";
  const providers = [];
  const models = [];
  for (const [key, value] of Object.entries(raw)) {
    const source = asObject(value);
    if (!source) continue;
    const provider = {
      id: string(source.id) ?? key,
      name: string(source.name) ?? key,
      doc: string(source.doc),
      env: stringList(source.env) ?? [],
    };
    const normalize =
      format === "v1"
        ? (modelKey, model) => normalizeModelV1(provider.id, modelKey, asObject(model) ?? {}, source)
        : (modelKey, model) => normalizeModel(provider.id, modelKey, asObject(model) ?? {});
    provider.models = Object.entries(asObject(source.models) ?? {}).map(
      ([modelKey, model]) => normalize(modelKey, model),
    );
    providers.push(provider);
    models.push(...provider.models);
  }
  return { format, providerCount: providers.length, modelCount: models.length, providers, models };
}

// ---------------------------------------------------------------------------
// Host helpers, in the style of the hand table's patterns.
// ---------------------------------------------------------------------------

const PLACEHOLDER = /\$\{[^}]*\}|\{[^}]*\}/u;
const PLACEHOLDER_ONLY = /^(?:\$\{[^}]*\}|\{[^}]*\})$/u;
const escapeRegex = (value) => value.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");

const templateHost = (url) => {
  const match = /^(?:https?|wss?):\/\/([^/?#]+)/iu.exec(String(url ?? "").trim());
  return match ? match[1].toLowerCase().replace(/:\d+$/u, "") : undefined;
};
const isTemplateHost = (host) => /\{[^}]*\}/u.test(host ?? "");
const isLoopbackHost = (host) => LOOPBACK_HOST_PATTERN.test(host ?? "");
// A host the catalog gives with a region or tenant placeholder still names
// its fixed labels, so a pattern for it recognises every tenant of it
// (bedrock-runtime.${aws_region}.amazonaws.com). A host that is wholly one
// placeholder (${DATABRICKS_HOST}) names nothing.
const isPlaceholderOnlyHost = (host) => PLACEHOLDER_ONLY.test(String(host ?? "").trim());
const isPatternableTemplateHost = (host) =>
  isTemplateHost(host) && !isPlaceholderOnlyHost(host);
const isTemplateUrl = (url) =>
  PLACEHOLDER_ONLY.test(String(url ?? "").trim()) ||
  isPlaceholderOnlyHost(templateHost(url) ?? "");
// A URL whose host carries a tenant placeholder: kept out of the candidates
// for a default endpoint, but still patterned for recognition.
const isTemplatedUrl = (url) => {
  const host = templateHost(url);
  return Boolean(host && isTemplateHost(host));
};
const hasPlaceholder = (url) => PLACEHOLDER.test(String(url ?? ""));
const portOf = (url) => {
  const match = /^https?:\/\/[^/?#:]+(?::(\d+))?/iu.exec(String(url ?? ""));
  if (!match) return undefined;
  return match[1] ?? (/^https:/iu.test(url) ? "443" : "80");
};

/**
 * A regular expression source that matches a host from the catalog. A label
 * that is only a placeholder matches any one label, or none at all when it is
 * the first label, so `${resourceName}.openai.azure.com` also matches the
 * bare openai.azure.com. Anchored at both ends, compiled with the i and u
 * flags.
 */
function hostPatternFor(host) {
  const labels = String(host ?? "").split(".");
  const parts = labels.map((label) => {
    if (!PLACEHOLDER.test(label)) return escapeRegex(label);
    const pieces = label.split(PLACEHOLDER);
    if (pieces.every((piece) => piece === "")) return "[a-z0-9-]+";
    return pieces
      .map((piece) => (piece === "" ? "[a-z0-9-]+" : escapeRegex(piece)))
      .join("");
  });
  const leadingOptional =
    labels.length > 1 && PLACEHOLDER_ONLY.test(labels[0]);
  return leadingOptional
    ? `^(?:[a-z0-9-]+\\.)?${parts.slice(1).join("\\.")}$`
    : `^${parts.join("\\.")}$`;
}

const countBy = (values) => {
  const counts = new Map();
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
  return Object.fromEntries(
    [...counts].sort(
      (a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])),
    ),
  );
};

// ---------------------------------------------------------------------------
// CLI arguments.
// ---------------------------------------------------------------------------

const args = process.argv.slice(2);
const option = (name, fallback) => {
  const index = args.indexOf(name);
  return index === -1 ? fallback : args[index + 1];
};
const flag = (name) => args.includes(name);
if (
  !args[0] ||
  args[0].startsWith("--") ||
  !option("--source-url") ||
  !option("--fetched-at")
) {
  console.error(
    "Usage: generate-ai-catalog.mjs <catalog.json> --source-url <url> --fetched-at YYYY-MM-DD [--date YYYY-MM-DD] [--cdxgen-repo <dir>]",
  );
  process.exit(2);
}
const catalogFile = resolve(args[0]);
const sourceUrl = option("--source-url");
const fetchedAt = option("--fetched-at");
const reviewDate = option("--date", fetchedAt);
const repoRoot = option("--cdxgen-repo")
  ? resolve(option("--cdxgen-repo"))
  : resolve(dirname(new URL(import.meta.url).pathname), "..");
const dataDir = join(repoRoot, "data");
if (!existsSync(dataDir)) {
  console.error(`No data directory at ${dataDir}`);
  process.exit(2);
}

const catalogBytes = readFileSync(catalogFile);
const sha256 = createHash("sha256").update(catalogBytes).digest("hex");
const catalog = loadCatalog(catalogFile);

// ---------------------------------------------------------------------------
// Provider table.
// ---------------------------------------------------------------------------

const providers = {};
const localRuntimes = {};
const hostMap = {};
const envMap = {};
const npmMap = {};
const protocolMap = {};

const mostCommon = (values) =>
  Object.entries(countBy(values)).sort(
    (a, b) => b[1] - a[1] || a[0].localeCompare(b[0]),
  )?.[0]?.[0];

const cdxgenId = (id) => ALIASES[id] ?? id;

// The catalogue rows two ids of one cdxgen service name are merged before
// the table is built, so the ids cdxgen emits stay one row per service.
const catalogProvidersById = new Map();
for (const provider of catalog.providers) {
  const id = cdxgenId(provider.id);
  const merged = catalogProvidersById.get(id);
  if (!merged) {
    catalogProvidersById.set(id, { ...provider, id, models: [...provider.models] });
  } else {
    merged.models.push(...provider.models);
    merged.env = [...new Set([...merged.env, ...provider.env])];
    merged.doc ??= provider.doc;
  }
}

for (const provider of catalogProvidersById.values()) {
  const id = provider.id;
  const models = provider.models;
  const chat = models.filter((model) => model.type === "chat");
  const apis = models.flatMap((model) =>
    model.apis.map((api) => ({ model, api })),
  );
  const urls = apis
    .map(({ api }) => api.baseUrl)
    .filter((url) => typeof url === "string" && url);
  const templateOnly = [...new Set(urls.filter(isTemplateUrl))];
  const hosts = [
    ...new Set(
      urls.filter((url) => !isTemplateUrl(url)).map(templateHost).filter(Boolean),
    ),
  ];
  for (const extra of EXTRA_HOSTS[id] ?? []) {
    if (!hosts.includes(extra)) hosts.push(extra);
  }
  const loopbackHosts = hosts.filter(isLoopbackHost);
  const remoteHosts = hosts.filter((host) => !isLoopbackHost(host));
  // A tenant placeholder host still names its fixed labels, so it joins the
  // host pattern; only the concrete hosts are listed as hosts.
  const templatedUrls = urls.filter(isTemplatedUrl);
  const templatedHosts = [
    ...new Set(templatedUrls.map(templateHost).filter(Boolean)),
  ].filter((host) => !isLoopbackHost(host));
  const patternHosts = [
    ...new Set([
      ...remoteHosts,
      ...templatedHosts.filter(isPatternableTemplateHost),
    ]),
  ];
  // A host the hand pattern already matches adds nothing to the pattern.
  const handPattern = HAND_HOST_PATTERNS[id];
  const handRegex = handPattern ? new RegExp(handPattern, "iu") : undefined;
  const hostAlternatives = [
    ...(handPattern ? [handPattern] : []),
    ...patternHosts
      .filter((host) => !handRegex?.test(host.replace(PLACEHOLDER, "x")))
      .map(hostPatternFor),
  ];

  // The canonical base: the most common placeholder-free base URL of the
  // chat-completions API, else of the recommended API, else of any API. A
  // URL with a placeholder belongs to one account, so it is never a default.
  const placeholderFree = (list) =>
    list.filter((url) => /^https?:\/\//u.test(url) && !hasPlaceholder(url));
  const byProtocol = (protocol) =>
    placeholderFree(
      apis
        .filter(({ api }) => api.protocol === protocol)
        .map(({ api }) => api.baseUrl),
    );
  const candidates = [
    ...byProtocol("chat-completions"),
    ...placeholderFree(
      chat
        .map(
          (model) =>
            model.apis.find((api) => api.protocol === model.recommendedApi)
              ?.baseUrl,
        )
        .filter(Boolean),
    ),
    ...placeholderFree(urls),
  ];
  const tenantScoped =
    (urls.length > 0 && candidates.length === 0) ||
    templateOnly.length > 0 ||
    templatedHosts.length > 0;
  const defaultEndpoint = tenantScoped ? undefined : mostCommon(candidates);

  const npm = [
    ...new Set(models.flatMap((model) => model.apis.map((api) => api.npm)).filter(
      (name) => typeof name === "string" && name,
    )),
  ].sort();
  const opencodeai = [
    ...new Set(
      models
        .flatMap((model) => model.apis.map((api) => api.opencodeai))
        .filter((name) => typeof name === "string" && name),
    ),
  ].sort();
  const protocols = [
    ...new Set(models.flatMap((model) => model.apis.map((api) => api.protocol))),
  ];

  const row = {
    displayName: MERGED_DISPLAY_NAMES[id] ?? provider.name,
    // Every alternative anchors itself, so they join at the top level.
    hostPattern: hostAlternatives.length
      ? hostAlternatives.join("|")
      : undefined,
    hostPatterns: hostAlternatives.length ? hostAlternatives : undefined,
    hosts: remoteHosts.length ? remoteHosts : undefined,
    tenantHosts: templatedHosts.length ? templatedHosts : undefined,
    unresolvedHostTemplates: templateOnly.length ? templateOnly : undefined,
    defaultEndpoint,
    // The provider entity's URL is its API base, as in the hand-reviewed
    // table; the documentation link is the row's sourceUrl.
    providerUrl: defaultEndpoint,
    sourceUrl: provider.doc ?? sourceUrl,
    lastUpdated: reviewDate,
    tenantScoped: tenantScoped || undefined,
    local: loopbackHosts.length > 0 && remoteHosts.length === 0 ? true : undefined,
    env: provider.env.length ? provider.env : undefined,
    npm: npm.length ? npm : undefined,
    opencodeai: opencodeai.length ? opencodeai : undefined,
    protocols: protocols.length ? protocols : undefined,
    modelCount: models.length,
    chatModelCount: chat.length,
    types: Object.keys(countBy(models.map((model) => model.type))),
    canonicalModelCount: new Set(
      models.map((model) => model.canonicalId).filter(Boolean),
    ).size,
    sampleChatModels: chat.slice(0, 5).map((model) => model.id),
  };
  for (const key of Object.keys(row)) {
    if (row[key] === undefined) delete row[key];
  }

  // A provider served from the local machine is a runtime, not a hosted
  // service. cdxgen tells local servers apart by port, so the port is kept
  // and no host pattern is.
  if (row.local) {
    const ports = [
      ...new Set(
        urls.map(portOf).filter((port) => port && port !== "80" && port !== "443"),
      ),
    ];
    const pinned = PINNED_LOCAL_RUNTIMES[id];
    localRuntimes[id] = {
      port: pinned?.port ?? ports[0],
      ports: ports.length ? ports : undefined,
      displayName: provider.name,
      sourceUrl: pinned?.sourceUrl ?? provider.doc ?? sourceUrl,
      lastUpdated: pinned ? reviewDate : reviewDate,
    };
    if (pinned) delete localRuntimes[id].ports;
    for (const key of Object.keys(localRuntimes[id])) {
      if (localRuntimes[id][key] === undefined) delete localRuntimes[id][key];
    }
    // A runtime the catalog serves no models for keeps no model counts.
    delete row.modelCount;
    delete row.chatModelCount;
    delete row.types;
    delete row.canonicalModelCount;
    delete row.sampleChatModels;
    delete row.protocols;
  }
  providers[id] = row;

  const byModelCount = { id, models: models.length };
  for (const host of [...hosts, ...templatedHosts]) {
    const entry = (hostMap[host] ??= {
      pattern: hostPatternFor(host),
      template: isTemplateHost(host) || undefined,
      loopback: isLoopbackHost(host) || undefined,
      providers: [],
    });
    if (!entry.providers.some((item) => item.id === id)) {
      entry.providers.push(byModelCount);
    }
  }
  for (const name of provider.env) {
    (envMap[name] ??= {
      platform: PLATFORM_VARIABLES.has(name) || undefined,
      providers: [],
    }).providers.push(id);
  }
  for (const name of npm) {
    (npmMap[name] ??= { kind: "ai-sdk", providers: [] }).providers.push(id);
  }
  for (const name of opencodeai) {
    (npmMap[name] ??= { kind: "opencode-ai", providers: [] }).providers.push(id);
  }
  for (const name of protocols) {
    protocolMap[name] = (protocolMap[name] ?? 0) + 1;
  }
}

// The pinned rows the catalog dropped, and the runtime rows the catalog adds
// to the ones cdxgen already shipped.
for (const [id, row] of Object.entries(PINNED_PROVIDERS)) {
  if (!providers[id]) {
    providers[id] = { ...row, lastUpdated: reviewDate };
  }
}
const EXTRA_LOCAL_RUNTIMES = {
  vllm: {
    port: "8000",
    displayName: "vLLM",
    sourceUrl: "https://docs.vllm.ai/en/latest/serving/openai_compatible_server.html",
  },
  llamafile: {
    port: "8080",
    displayName: "Llamafile",
    sourceUrl: "https://github.com/Mozilla-Ocho/llamafile#readme",
  },
  jan: {
    port: "1337",
    displayName: "Jan",
    sourceUrl: "https://jan.ai/docs/desktop/api-server",
  },
  gpt4all: {
    port: "4891",
    displayName: "GPT4All",
    sourceUrl: "https://docs.gpt4all.io/gpt4all_api_server/home.html",
  },
  ollama: {
    port: "11434",
    displayName: "Ollama",
    sourceUrl: "https://docs.ollama.com/api",
  },
  lynkr: {
    port: "8081",
    displayName: "Lynkr",
    sourceUrl: "https://github.com/Fast-Editor/Lynkr",
  },
  "privatemode-ai": {
    port: "8080",
    displayName: "Privatemode",
    sourceUrl: "https://docs.privatemode.ai/models/overview/",
  },
  qvac: {
    port: "11434",
    displayName: "QVAC",
    sourceUrl: "https://www.npmjs.com/package/@qvac/ai-sdk-provider",
  },
  "atomic-chat": {
    port: "1337",
    displayName: "Atomic Chat",
    sourceUrl: "https://atomic.chat",
  },
};
for (const [id, row] of Object.entries(EXTRA_LOCAL_RUNTIMES)) {
  localRuntimes[id] ??= { ...row, lastUpdated: reviewDate };
}

// Ports two runtimes share: jan and atomic-chat both bind 1337, llamafile and
// privatemode-ai both bind 8080, and ollama and qvac both bind 11434. The
// runtime of the hand-reviewed table keeps the port (portDefault).
const runtimesByPort = new Map();
for (const [id, row] of Object.entries(localRuntimes)) {
  if (!runtimesByPort.has(row.port)) runtimesByPort.set(row.port, []);
  runtimesByPort.get(row.port).push(id);
}
for (const [port, ids] of runtimesByPort) {
  if (ids.length < 2) continue;
  for (const id of ids) {
    localRuntimes[id].portSharedWith = ids.filter((other) => other !== id).sort();
    if (HAND_LOCAL_RUNTIMES.has(id)) localRuntimes[id].portDefault = true;
  }
}

// Providers that answer on the same host: a plan or region variant of one
// service (minimax and minimax-coding-plan) or a sign-in tier of it (openai
// and openai-chatgpt). The base provider is the one whose id the others
// extend; when no id extends another, two different services share one API
// host and the host alone cannot tell them apart.
const hostOwners = new Map();
const hostVariants = new Map();
for (const [, entry] of Object.entries(hostMap)) {
  if (entry.loopback || entry.template) continue;
  const ids = entry.providers.map((item) => item.id);
  if (ids.length < 2) continue;
  const prefixBase = ids.find((id) =>
    ids.some((other) => other !== id && other.startsWith(id)),
  );
  if (prefixBase) {
    for (const id of ids) {
      if (id === prefixBase) continue;
      if (!hostVariants.has(id)) hostVariants.set(id, new Set());
      hostVariants.get(id).add(prefixBase);
    }
  }
  const base =
    prefixBase ??
    [...entry.providers].sort(
      (a, b) => b.models - a.models || a.id.localeCompare(b.id),
    )[0].id;
  for (const id of ids) {
    if (!hostOwners.has(id)) hostOwners.set(id, new Set());
    hostOwners.get(id).add(base);
  }
}
for (const [id, bases] of hostOwners) {
  const others = [...bases].filter((base) => base !== id).sort();
  if (others.length && providers[id]) providers[id].sameHostAs = others;
}
for (const [id, bases] of hostVariants) {
  if (bases.size === 1 && providers[id]) {
    providers[id].variantOf = [...bases][0];
  }
}

const comment = [
  "Generated from the models.dev catalog that opencode loads (https://github.com/anomalyco/opencode and https://models.dev, both MIT licensed) by contrib/generate-ai-catalog.mjs; do not edit by hand.",
  `Catalog source ${sourceUrl}, sha256 ${sha256}, fetched ${fetchedAt}, rows reviewed ${reviewDate}.`,
  "Each providers row follows the shape lib/inventory/aiEndpoints.js reads: hostPattern is tested against the host of a URL found in code and is an alternation of self-anchored patterns, defaultEndpoint is the most common placeholder-free base URL and is omitted for a provider whose endpoint depends on a tenant, an account or a region (tenantScoped).",
  "chatModelCount orders host patterns that overlap, biggest catalogue first.",
  "The catalog ids that differ from the id cdxgen emits map through aliases, and replicate is pinned because the catalog no longer lists it. A provider served from the loopback interface is listed under localRuntimes with its port and gets no host pattern; ports 1337, 8080 and 11434 are each shared by two runtimes (jan and atomic-chat, llamafile and privatemode-ai, ollama and qvac); portSharedWith lists the others, and portDefault marks the runtime a call to the port is attributed to, the one cdxgen named before the catalog added the second.",
  "sameHostAs names the providers that answer on the same host, which are plan, region or sign-in variants of one service or, where no id extends another, different services behind one API host. variantOf names the provider whose id a variant extends.",
  "hosts, envMap and npmPackageMap map a host, an environment variable name or an npm package name to the cdxgen provider ids it names; an envMap entry marked platform belongs to a whole cloud platform or developer service and names no provider from a source read alone. A host that two different services share cannot separate them by itself, so such an entry lists every provider behind the host.",
].join(" ");

const providersTable = {
  $comment: comment,
  lastUpdated: reviewDate,
  source: {
    url: sourceUrl,
    sha256,
    fetchedAt,
    licence: "MIT (models.dev and opencode)",
    generator: "contrib/generate-ai-catalog.mjs",
  },
  providerCount: Object.keys(providers).length,
  providers,
  aliases: Object.fromEntries(
    Object.entries(ALIASES).filter(([id]) => id !== "lmstudio"),
  ),
  localRuntimes,
  hostMap,
  envMap,
  npmPackageMap: npmMap,
};

// ---------------------------------------------------------------------------
// Model index.
// ---------------------------------------------------------------------------

const providerIds = new Set(Object.keys(providers));
// The namespaces other rows name as canonical makers: a non-canonical row
// names its maker only when its namespace is one of these, never when it is
// merely a hosting provider's id.
const makerProviders = new Set(
  catalog.models
    .map((model) => model.canonicalId?.split("/")[0])
    .filter(Boolean)
    .filter((namespace) => providerIds.has(namespace)),
);
const providerChatModels = new Map(
  [...catalogProvidersById.values()].map((provider) => [
    provider.id,
    provider.models.filter((model) => model.type === "chat").length,
  ]),
);

const REFERENCE_PROVIDERS = [
  "openrouter",
  "aws-bedrock",
  "vertex-ai",
  "azure-openai",
  "groq",
  "together",
  "fireworks",
  "deepinfra",
  "cerebras",
  "sambanova",
  "perplexity",
  "openai",
  "anthropic",
  "google",
  "mistral",
  "xai",
  "cohere",
  "deepseek",
];

const clean = (value) => {
  for (const key of Object.keys(value)) {
    if (value[key] === undefined || value[key] === null) delete value[key];
    else if (Array.isArray(value[key]) && value[key].length === 0)
      delete value[key];
  }
  return value;
};

const entry = (model, canonicalId) =>
  clean({
    maker: canonicalId?.split("/")[0],
    name: model.name,
    family: model.family,
    type: model.type,
    status: model.status === "active" ? undefined : model.status,
    releaseDate: model.releaseDate,
    knowledge: model.knowledge,
    openWeights: model.openWeights,
    context: model.limit.context || undefined,
    outputLimit: model.limit.output || undefined,
    tools: model.tools || undefined,
    reasoning: model.reasoningSupported || undefined,
    input: model.modalities.input.filter((kind) => kind !== "text"),
    output: model.modalities.output.filter((kind) => kind !== "text"),
  });

// The row that describes a canonical model best: the maker's own catalog
// when it has one, else a first-party host's, else the catalog that serves
// the most chat models.
const canonicalRows = new Map();
for (const model of catalog.models) {
  if (!model.canonicalId) continue;
  if (!canonicalRows.has(model.canonicalId)) canonicalRows.set(model.canonicalId, []);
  canonicalRows.get(model.canonicalId).push(model);
}
const bestRow = (rows) => {
  const own = rows.find(
    (model) => cdxgenId(model.provider) === model.canonicalId?.split("/")[0],
  );
  if (own) return own;
  const rank = (model) => {
    const index = REFERENCE_PROVIDERS.indexOf(cdxgenId(model.provider));
    return index === -1 ? REFERENCE_PROVIDERS.length : index;
  };
  return [...rows].sort(
    (a, b) =>
      rank(a) - rank(b) ||
      (providerChatModels.get(cdxgenId(b.provider)) ?? 0) -
        (providerChatModels.get(cdxgenId(a.provider)) ?? 0) ||
      cdxgenId(a.provider).localeCompare(cdxgenId(b.provider)),
  )[0];
};

const models = {};
const aliases = {};
const routes = {};
let unresolvedCount = 0;
// Two passes: a row with a canonical id must not be pre-empted by a row of
// the same id that lacks one, which catalog order would otherwise allow.
for (const model of catalog.models) {
  if (!model.canonicalId) continue;
  const reference = `${cdxgenId(model.provider)}/${model.id}`;
  const canonicalId = model.canonicalId;
  if (!models[canonicalId]) {
    const rows = canonicalRows.get(canonicalId);
    const best = bestRow(rows);
    models[canonicalId] = entry(best, canonicalId);
  }
  // The canonical model part, after the slash.
  const canonicalModel = canonicalId.split("/").slice(1).join("/");
  if (model.id === canonicalId) {
    // A gateway id that is the canonical id itself (openrouter serving
    // anthropic/claude-haiku-4-5) is found through the canonical key.
  } else if (model.id !== canonicalModel) {
    // An id that differs from the canonical one cannot be found through the
    // canonical key.
    aliases[reference] = canonicalId;
  } else {
    // An id equal to the canonical one is found by name; the route records
    // which providers serve it under exactly that id, so a lookup by
    // provider and id stays exact.
    (routes[canonicalId] ??= []).push(cdxgenId(model.provider));
  }
}
for (const providerList of Object.values(routes)) providerList.sort();
for (const model of catalog.models) {
  if (model.canonicalId) continue;
  const reference = `${cdxgenId(model.provider)}/${model.id}`;
  if (models[reference]) continue;
  // No canonical id: the row is indexed under its own reference. It names
  // its maker only when the namespace it sits under is one other rows name
  // as a canonical maker, never when it is merely a hosting provider's id.
  const namespace = model.id.includes("/") ? model.id.split("/")[0] : cdxgenId(model.provider);
  const canonicalId = makerProviders.has(namespace)
    ? model.id.includes("/")
      ? model.id
      : reference
    : undefined;
  models[reference] = entry(model, canonicalId);
  unresolvedCount++;
}

const makers = {};
for (const value of Object.values(models)) {
  if (!value.maker) continue;
  (makers[value.maker] ??= { models: 0, ownCatalog: providerIds.has(value.maker) }).models++;
}

const modelComment = [
  "Generated from the models.dev catalog that opencode loads (https://github.com/anomalyco/opencode and https://models.dev, both MIT licensed) by contrib/generate-ai-catalog.mjs; do not edit by hand.",
  `Catalog source ${sourceUrl}, sha256 ${sha256}, fetched ${fetchedAt}, rows reviewed ${reviewDate}.`,
  "models is keyed by canonical id, `<maker>/<model>`, the same form as the pkg:generic/<provider>/<name> purl cdxgen gives a model that is not on Hugging Face. A row without a canonical id is keyed by `<provider>/<model>` and counted in counts.unresolved.",
  "aliases maps a provider-specific model id, `<provider>/<id>`, to its canonical id, for ids that differ from the canonical model part (region and version-prefixed ids on aws-bedrock, ids with a vendor segment on routing gateways). routes maps a canonical id to the providers that serve it under exactly the canonical model part, so a lookup by provider and id is exact in both cases.",
  "A gateway id that equals a canonical id needs no alias. context and outputLimit are token limits, and the facts of a canonical model come from the maker's own catalog when it has one. status is omitted while the model is active. The file is stored gzip-compressed as data/ai-models.json.gz.",
].join(" ");

const modelIndex = {
  $comment: modelComment,
  lastUpdated: reviewDate,
  source: {
    url: sourceUrl,
    sha256,
    fetchedAt,
    licence: "MIT (models.dev and opencode)",
    generator: "contrib/generate-ai-catalog.mjs",
  },
  counts: {
    catalogProviders: catalog.providerCount,
    catalogModels: catalog.modelCount,
    canonicalModels: Object.keys(models).length - unresolvedCount,
    entries: Object.keys(models).length,
    aliases: Object.keys(aliases).length,
    routes: Object.keys(routes).length,
    unresolved: unresolvedCount,
    makers: Object.keys(makers).length,
  },
  models,
  aliases,
  routes,
};

// ---------------------------------------------------------------------------
// Writing. Keys insert in a fixed order and JSON.stringify is stable, so a
// second run on the same catalog writes byte-identical files.
// ---------------------------------------------------------------------------

mkdirSync(dataDir, { recursive: true });
const providersFile = join(dataDir, "ai-providers.json");
const modelsFile = join(dataDir, "ai-models.json.gz");
// The shipped table keeps the fields lib/inventory/aiEndpoints.js and
// aiCatalog.js read; the catalogue's per-provider env, npm and host lists
// live in the envMap, npmPackageMap and hostMap.
const RUNTIME_PROVIDER_FIELDS = [
  "displayName",
  "hostPattern",
  "defaultEndpoint",
  "providerUrl",
  "sourceUrl",
  "lastUpdated",
  "tenantScoped",
  "local",
  "chatModelCount",
  "sameHostAs",
  "variantOf",
];
const shippedProviders = {
  ...providersTable,
  providers: Object.fromEntries(
    Object.entries(providersTable.providers).map(([id, row]) => [
      id,
      Object.fromEntries(
        RUNTIME_PROVIDER_FIELDS.filter((key) => row[key] !== undefined).map(
          (key) => [key, row[key]],
        ),
      ),
    ]),
  ),
};
writeFileSync(providersFile, `${JSON.stringify(shippedProviders, null, 2)}\n`);
// gzip writes no file name and a zero mtime; the OS byte of the header is
// fixed to Unix so the bytes match on every platform.
const modelsGzip = gzipSync(Buffer.from(`${JSON.stringify(modelIndex)}\n`), {
  level: 9,
});
modelsGzip[9] = 3;
writeFileSync(modelsFile, modelsGzip);

const rows = Object.values(providers);
console.log(
  `${rows.length} provider rows (${rows.filter((row) => row.hostPattern).length} with a host pattern, ${rows.filter((row) => !row.hostPattern).length} without hosts), ${Object.keys(hostMap).length} hosts, ${Object.keys(envMap).length} environment variables, ${Object.keys(npmMap).length} npm packages, ${Object.keys(providersTable.aliases).length} aliases`,
);
console.log(
  `local runtimes: ${Object.keys(localRuntimes).join(", ")}`,
);
console.log(
  `model index: ${modelIndex.counts.entries} entries (${modelIndex.counts.canonicalModels} canonical, ${modelIndex.counts.unresolved} without a canonical id), ${modelIndex.counts.aliases} aliases, ${modelIndex.counts.makers} makers`,
);
console.log(`wrote ${providersFile} and ${modelsFile}`);
