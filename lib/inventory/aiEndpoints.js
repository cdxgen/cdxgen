import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";

// The hosted providers and local inference servers that source code can name,
// generated from the models.dev catalog by contrib/generate-ai-catalog.mjs.
// Each row carries the source of its facts and the date it was reviewed.
export const AI_PROVIDERS_TABLE = JSON.parse(
  readFileSync(join(dirNameStr, "data", "ai-providers.json"), "utf-8"),
);

/**
 * The catalog's provider ids that name a provider cdxgen emits under
 * another id, mapped to the cdxgen id (azure to azure-openai, fireworks-ai
 * to fireworks), together with the opencode configuration ids that were
 * retired.
 *
 * @type {Map<string, string>}
 */
export const AI_PROVIDER_ALIASES = new Map(
  Object.entries(AI_PROVIDERS_TABLE.aliases ?? {}),
);

/**
 * The id cdxgen emits for a provider id from any source: a catalog id, an
 * opencode configuration id, or a cdxgen id itself.
 *
 * @param {string} provider Provider id as some source named it
 * @returns {string} The cdxgen provider id
 */
export const catalogProviderId = (provider) =>
  AI_PROVIDER_ALIASES.get(String(provider ?? "").trim()) ??
  String(provider ?? "").trim();

/**
 * Host patterns of the hosted providers, biggest catalogue first, so a host
 * that several providers share resolves the same way on every run.
 *
 * @type {Array<[string, RegExp]>}
 */
export const HOST_PROVIDER_PATTERNS = Object.entries(
  AI_PROVIDERS_TABLE.providers,
)
  .filter(([, row]) => row.hostPattern)
  .sort(
    ([idA, rowA], [idB, rowB]) =>
      (rowB.chatModelCount ?? 0) - (rowA.chatModelCount ?? 0) ||
      String(idA).localeCompare(String(idB)),
  )
  .map(([provider, row]) => [provider, new RegExp(row.hostPattern, "iu")]);

/**
 * The hosts the table knows, mapped to the providers that answer on them.
 * A host two different services share lists every provider behind it, so a
 * host alone cannot tell them apart.
 *
 * @type {Map<string, { pattern: RegExp, providers: string[] }>}
 */
export const HOST_PROVIDER_MAP = new Map(
  Object.entries(AI_PROVIDERS_TABLE.hostMap ?? {}).map(([host, entry]) => [
    host,
    {
      pattern: new RegExp(entry.pattern, "iu"),
      providers: entry.providers.map((item) => item.id),
    },
  ]),
);

/**
 * Environment variable names that hold a provider key, mapped to the
 * providers they name. Variables of a whole cloud platform or developer
 * service (AWS_REGION, GITLAB_TOKEN), marked platform in the table, are left
 * out, because a program reads them for many reasons besides inference.
 *
 * @type {Map<string, string[]>}
 */
export const PROVIDER_ENVIRONMENT_VARIABLES = new Map(
  Object.entries(AI_PROVIDERS_TABLE.envMap ?? {})
    .filter(([, entry]) => !entry.platform)
    .map(([name, entry]) => [name, entry.providers]),
);

/**
 * npm packages that name a provider, either an AI SDK package of it or a
 * native @opencode/ai/providers entrypoint, mapped to the providers they
 * name.
 *
 * @type {Map<string, string[]>}
 */
export const PROVIDER_NPM_PACKAGES = new Map(
  Object.entries(AI_PROVIDERS_TABLE.npmPackageMap ?? {}).map(
    ([name, entry]) => [name, entry.providers],
  ),
);

/**
 * Canonical endpoint and provider url of each hosted provider with a known
 * base, and the url alone for a tenant-scoped provider. A provider with
 * neither has no entry.
 *
 * @type {Map<string, {endpoint?: string, url?: string}>}
 */
export const AI_PROVIDER_PROFILES = new Map(
  Object.entries(AI_PROVIDERS_TABLE.providers)
    .filter(([, row]) => row.defaultEndpoint || row.providerUrl)
    .map(([provider, row]) => [
      provider,
      { endpoint: row.defaultEndpoint, url: row.providerUrl },
    ]),
);

/**
 * Hosted providers by id, whether or not they have a profile.
 *
 * @type {Set<string>}
 */
export const HOSTED_PROVIDER_IDS = new Set(
  Object.keys(AI_PROVIDERS_TABLE.providers).filter(
    (provider) => !AI_PROVIDERS_TABLE.providers[provider].local,
  ),
);

/**
 * Hosted providers whose endpoint depends on the tenant or the region.
 *
 * @type {Set<string>}
 */
export const TENANT_SCOPED_PROVIDERS = new Set(
  Object.entries(AI_PROVIDERS_TABLE.providers)
    .filter(([, row]) => row.tenantScoped)
    .map(([provider]) => provider),
);

/**
 * Conventional loopback port of each local inference server. On a port two
 * runtimes share (jan and atomic-chat on 1337, llamafile and privatemode-ai
 * on 8080, ollama and qvac on 11434) the runtime marked portDefault keeps the
 * port; LOCAL_RUNTIMES_BY_PORT lists every runtime behind it.
 *
 * @type {Map<string, string>}
 */
export const LOCAL_INFERENCE_PORTS = new Map(
  Object.entries(AI_PROVIDERS_TABLE.localRuntimes)
    .filter(([, row]) => !row.portSharedWith?.length || row.portDefault)
    .map(([runtime, row]) => [row.port, runtime]),
);

/**
 * Local inference runtimes by every port they are known to bind, shared or
 * not.
 *
 * @type {Map<string, string[]>}
 */
export const LOCAL_RUNTIMES_BY_PORT = (() => {
  const byPort = new Map();
  for (const [runtime, row] of Object.entries(
    AI_PROVIDERS_TABLE.localRuntimes,
  )) {
    for (const port of [row.port, ...(row.ports ?? [])]) {
      if (!byPort.has(port)) byPort.set(port, []);
      if (!byPort.get(port).includes(runtime)) byPort.get(port).push(runtime);
    }
  }
  return byPort;
})();

/**
 * Display name of a provider, when the table has one.
 *
 * @param {string} provider Provider id
 * @returns {string|undefined} Display name
 */
export const providerDisplayName = (provider) =>
  AI_PROVIDERS_TABLE.providers[provider]?.displayName;
