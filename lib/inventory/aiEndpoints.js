import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";

// The hosted providers and local inference servers that source code can name,
// read from data/ai-providers.json. Each row there carries the source of its
// facts and the date it was reviewed.
const table = JSON.parse(
  readFileSync(join(dirNameStr, "data", "ai-providers.json"), "utf-8"),
);

/**
 * Host patterns of the hosted providers, in table order.
 *
 * @type {Array<[string, RegExp]>}
 */
export const HOST_PROVIDER_PATTERNS = Object.entries(table.providers).map(
  ([provider, row]) => [provider, new RegExp(row.hostPattern, "iu")],
);

/**
 * Canonical endpoint and provider url of each hosted provider with a known
 * base, and the url alone for a tenant-scoped provider. A provider with
 * neither has no entry.
 *
 * @type {Map<string, {endpoint?: string, url?: string}>}
 */
export const AI_PROVIDER_PROFILES = new Map(
  Object.entries(table.providers)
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
export const HOSTED_PROVIDER_IDS = new Set(Object.keys(table.providers));

/**
 * Hosted providers whose endpoint depends on the tenant or the region.
 *
 * @type {Set<string>}
 */
export const TENANT_SCOPED_PROVIDERS = new Set(
  Object.entries(table.providers)
    .filter(([, row]) => row.tenantScoped)
    .map(([provider]) => provider),
);

/**
 * Conventional loopback port of each local inference server.
 *
 * @type {Map<string, string>}
 */
export const LOCAL_INFERENCE_PORTS = new Map(
  Object.entries(table.localRuntimes).map(([runtime, row]) => [
    row.port,
    runtime,
  ]),
);

/**
 * Display name of a provider, when the table has one.
 *
 * @param {string} provider Provider id
 * @returns {string|undefined} Display name
 */
export const providerDisplayName = (provider) =>
  table.providers[provider]?.displayName;
