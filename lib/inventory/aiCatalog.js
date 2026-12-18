import { readFileSync } from "node:fs";
import { join } from "node:path";

import { dirNameStr } from "../core/paths.js";
import {
  AI_PROVIDER_PROFILES,
  AI_PROVIDERS_TABLE,
  catalogProviderId,
  HOST_PROVIDER_MAP,
  PROVIDER_ENVIRONMENT_VARIABLES,
  PROVIDER_NPM_PACKAGES,
  providerDisplayName,
} from "./aiEndpoints.js";

// The model index contrib/generate-ai-catalog.mjs derives from the models.dev
// catalog: models keyed by canonical id, the provider-specific ids aliased to
// them, and the routes that record which providers serve a canonical id
// under exactly that id.
const MODEL_INDEX = JSON.parse(
  readFileSync(join(dirNameStr, "data", "ai-models.json"), "utf-8"),
);

// Display names of the makers the catalog names in a canonical id but gives
// no provider catalogue of their own.
const MAKER_DISPLAY_NAMES = JSON.parse(
  readFileSync(join(dirNameStr, "data", "ai-model-makers.json"), "utf-8"),
).makers;

/**
 * The catalogue entry a maker namespace carries, for providers the catalogue
 * itself describes.
 *
 * @param {string} maker Maker namespace of a canonical id
 * @returns {object|undefined} The catalogue provider row
 */
export const catalogMakerProviderRow = (maker) =>
  AI_PROVIDERS_TABLE.providers[maker];

/**
 * The id cdxgen names a maker by. A catalogue maker namespace that differs
 * from the id cdxgen's creator vocabulary uses maps here; every other
 * namespace stays as the catalogue spells it.
 */
const MAKER_ALIASES = new Map([
  ["moonshotai", "moonshot"],
  ["zhipuai", "zhipu"],
]);

export const catalogMakerId = (maker) =>
  MAKER_ALIASES.get(String(maker ?? "").trim()) ?? String(maker ?? "").trim();

/**
 * Display name of a maker: the hand table, else the catalogue's own display
 * name when the maker has a catalogue, else the namespace as given.
 *
 * @param {string} maker Maker id
 * @returns {string|undefined} Display name
 */
export const catalogMakerDisplayName = (maker) =>
  MAKER_DISPLAY_NAMES[maker] ??
  providerDisplayName(maker) ??
  (String(maker ?? "").trim() ? String(maker).trim() : undefined);

/**
 * The first twelve characters of the catalogue digest, recorded on a model
 * the catalogue confirmed.
 *
 * @type {string}
 */
export const CATALOG_DIGEST = String(
  AI_PROVIDERS_TABLE.source?.sha256 ?? "",
).slice(0, 12);

/**
 * The providers an environment variable name names. A source file that reads
 * `NANO_GPT_API_KEY` uses the provider the catalogue holds that key for.
 *
 * @param {string} name Environment variable name
 * @returns {string[]} The cdxgen provider ids, biggest catalogue first
 */
export const providersByEnvironmentVariable = (name) =>
  PROVIDER_ENVIRONMENT_VARIABLES.get(String(name ?? "").trim()) ?? [];

/**
 * The providers a piece of evidence names, with the plan and region variants
 * dropped when the provider they extend is named too: an environment
 * variable a catalogue gives to a service and its coding plan names the
 * service.
 *
 * @param {string[]} ids Provider ids the evidence names
 * @returns {string[]} The ids that are no variant of another named id
 */
export const baseProvidersNamed = (ids) => {
  const named = new Set(ids);
  return ids.filter((id) => {
    const row = AI_PROVIDERS_TABLE.providers[id];
    if (row?.variantOf && named.has(row.variantOf)) {
      return false;
    }
    if (row?.sameHostAs?.some((base) => named.has(base))) {
      return false;
    }
    return true;
  });
};

/**
 * The providers an npm package name names: an AI SDK package of the provider
 * or a native `@opencode/ai/providers/*` entrypoint.
 *
 * @param {string} name Package name
 * @returns {string[]} The cdxgen provider ids, biggest catalogue first
 */
export const providersByNpmPackage = (name) =>
  PROVIDER_NPM_PACKAGES.get(String(name ?? "").trim()) ?? [];

/**
 * The providers that answer on a host. A host that a plan or sign-in variant
 * shares with its base provider names every provider behind it, because a
 * host alone cannot separate them; the caller decides with the rest of the
 * evidence.
 *
 * @param {string} host Host name
 * @returns {string[]} The cdxgen provider ids, biggest catalogue first
 */
export const providersByHost = (host) =>
  HOST_PROVIDER_MAP.get(
    String(host ?? "")
      .trim()
      .toLowerCase(),
  )?.providers ?? [];

/**
 * The provider a name names: a catalogue provider id or a display name, when
 * exactly one provider carries it. An OpenAI-compatible client that names
 * itself `name: "minimax"` names its provider this way.
 *
 * @param {string} name Provider id or display name
 * @returns {string|undefined} The cdxgen provider id
 */
export const catalogProviderByName = (name) => {
  const value = String(name ?? "")
    .trim()
    .toLowerCase();
  if (!value || PLACEHOLDER_MODEL_NAMES.has(value)) {
    return undefined;
  }
  const direct = catalogProviderId(value);
  if (
    AI_PROVIDERS_TABLE.providers[direct] &&
    !AI_PROVIDERS_TABLE.providers[direct].local
  ) {
    return direct;
  }
  const byDisplayName = Object.entries(AI_PROVIDERS_TABLE.providers).find(
    ([, row]) => row.displayName?.toLowerCase() === value && !row.local,
  );
  return byDisplayName?.[0];
};

/**
 * Whether a provider is known to the catalogue: a providers row of its own,
 * a row that shares a host with it, or a conventional endpoint.
 *
 * @param {string} provider Provider id as some source named it
 * @returns {boolean} true when the catalogue knows the provider
 */
export const isCatalogProvider = (provider) => {
  const id = catalogProviderId(provider);
  return Boolean(
    AI_PROVIDERS_TABLE.providers[id] || AI_PROVIDER_PROFILES.has(id),
  );
};

/**
 * The canonical endpoint of a provider, when the catalogue names one.
 *
 * @param {string} provider Provider id as some source named it
 * @returns {string|undefined} Endpoint URL
 */
export const catalogProviderEndpoint = (provider) =>
  AI_PROVIDER_PROFILES.get(catalogProviderId(provider))?.endpoint;

/**
 * Parse a model reference written as `provider/model#variant`. Only the
 * first segment is the provider, because a model id may itself carry
 * slashes (`openrouter/anthropic/claude-haiku-4-5` names the provider
 * openrouter and the model anthropic/claude-haiku-4-5). A bare name names
 * no provider.
 *
 * @param {string} reference Model reference as written in a configuration or
 *   in source
 * @returns {{ provider?: string, model: string, variant?: string }} The
 *   provider, the model id and the variant
 */
export function parseModelReference(reference) {
  const value = String(reference ?? "").trim();
  if (!value) {
    return { model: "" };
  }
  const hash = value.indexOf("#");
  const base = hash === -1 ? value : value.slice(0, hash);
  const variant = hash === -1 ? undefined : value.slice(hash + 1) || undefined;
  const slash = base.indexOf("/");
  if (slash <= 0 || slash === base.length - 1) {
    return { model: base, variant };
  }
  return {
    provider: base.slice(0, slash),
    model: base.slice(slash + 1),
    variant,
  };
}

// Service tiers and modes become model ids of their own
// (`gpt-5.5-fast`, the free tier `big-pickle-free`), so an id that is not
// listed itself may still be a tier of a model that is.
const SERVICE_TIER_SUFFIXES = [
  "standby",
  "flex",
  "priority",
  "fast",
  "ultrafast",
  "free",
];

const tierBaseOf = (modelId) => {
  const value = String(modelId ?? "");
  for (const suffix of SERVICE_TIER_SUFFIXES) {
    if (value.toLowerCase().endsWith(`-${suffix}`)) {
      return { base: value.slice(0, -suffix.length - 1), tier: suffix };
    }
  }
  return undefined;
};

// Canonical models by the part after the slash, for a reference whose
// provider does not serve it. Only a part that belongs to one model is a
// usable hint; a name two models carry matches nothing.
const CANONICAL_BY_MODEL_PART = new Map();
for (const [canonicalId, entry] of Object.entries(MODEL_INDEX.models)) {
  if (!entry.maker) continue;
  const part = canonicalId.split("/").slice(1).join("/").toLowerCase();
  if (!CANONICAL_BY_MODEL_PART.has(part)) {
    CANONICAL_BY_MODEL_PART.set(part, new Set());
  }
  CANONICAL_BY_MODEL_PART.get(part).add(canonicalId);
}

const entryAt = (id) => MODEL_INDEX.models[id];

/** The canonical model whose part equals the id and which a provider serves under it. */
const routedByName = (modelId, providerId) =>
  [
    ...(CANONICAL_BY_MODEL_PART.get(String(modelId ?? "").toLowerCase()) ?? []),
  ].find((canonicalId) =>
    MODEL_INDEX.routes?.[canonicalId]?.includes(providerId),
  );

const uniqueByName = (modelId) => {
  const hits = CANONICAL_BY_MODEL_PART.get(String(modelId ?? "").toLowerCase());
  return hits?.size === 1 ? [...hits][0] : undefined;
};

/**
 * Resolve a model reference against the catalogue.
 *
 * The lookup is by provider and id, because the same id means different
 * things on different providers (`openai/gpt-5.2` is a model on a routing
 * gateway and a Hugging Face organisation and repository everywhere else).
 * The order the prototype validated is: the provider-specific alias, the
 * reference as an index key, the model part as a bare canonical id, the
 * canonical model the provider serves under exactly that part, then the same
 * for the id without its service-tier suffix. A reference that resolves
 * carries the catalogue entry; one that does not names, at most, the one
 * canonical model its bare name resembles, which is never emitted as a
 * fact of its own.
 *
 * @param {string} reference Model reference, `provider/model#variant` or a bare id
 * @param {{ provider?: string }} [context] The provider the code names, when
 *   the reference itself does not
 * @returns {{
 *   provider?: string, modelId: string, variant?: string, serviceTier?: string,
 *   known: boolean, indexedAs?: string, canonicalId?: string,
 *   entry?: object, nameMatch?: string,
 * }|undefined} The resolution, or undefined for an empty reference
 */
export function resolveCatalogModel(reference, context = {}) {
  const parsed = parseModelReference(reference);
  if (!parsed.model) {
    return undefined;
  }
  const provider = catalogProviderId(parsed.provider || context.provider);
  const result = {
    modelId: parsed.model,
    variant: parsed.variant,
    known: false,
  };
  if (parsed.provider || context.provider) {
    result.provider = provider;
  }
  const key = provider ? `${provider}/${parsed.model}` : undefined;
  const tier = tierBaseOf(parsed.model);
  const tierKey =
    provider && tier
      ? `${provider}/${tier.base}`
      : tier
        ? tier.base
        : undefined;
  // The first of these that is indexed wins.
  const indexedAs = [
    key ? MODEL_INDEX.aliases[key] : undefined,
    key && entryAt(key) ? key : undefined,
    entryAt(parsed.model) ? parsed.model : undefined,
    provider ? routedByName(parsed.model, provider) : undefined,
    tierKey
      ? (MODEL_INDEX.aliases[tierKey] ??
        (entryAt(tierKey) ? tierKey : undefined) ??
        (provider ? routedByName(tier.base, provider) : undefined))
      : undefined,
  ].find(Boolean);
  const entry = indexedAs ? entryAt(indexedAs) : undefined;
  if (entry) {
    return {
      ...result,
      known: true,
      indexedAs,
      // The canonical id when the entry has a maker; a row of one provider
      // has none.
      canonicalId: entry.maker ? indexedAs : undefined,
      serviceTier:
        tier && indexedAs && !indexedAs.endsWith(`/${parsed.model}`)
          ? tier.tier
          : undefined,
      entry,
    };
  }
  // Not served under this provider today. The name may still belong to one
  // known model served elsewhere, which names its maker but says nothing
  // about the provider, so it is reported and never guessed.
  const nameMatch = uniqueByName(parsed.model);
  return nameMatch
    ? {
        ...result,
        nameMatch,
        entry: entryAt(nameMatch),
      }
    : result;
}

/**
 * The bare model names that are placeholders in code and configurations, not
 * models anybody serves: variable names, test doubles and descriptive
 * strings a scan meets in ordinary source. A bare name on this list is never
 * emitted as a model; provider-scoped references keep their treatment, and
 * the list is explicit strings, never a heuristic.
 */
const PLACEHOLDER_MODEL_NAMES = new Set([
  "api-model",
  "auth",
  "chat",
  "cloudflareworkersaiextractionmodel",
  "coding.model",
  "corrupt",
  "default",
  "deployment",
  "example-chat",
  "example-model",
  "fictional-chat",
  "fixture",
  "future-image-model",
  "future-model",
  "gpt-sim-model",
  "image",
  "image-alias",
  "invalid",
  "kind",
  "missing-model",
  "model",
  "ordinary-model",
  "overlaid",
  "overlaid-model",
  "painter",
  "provider.model",
  "removed-model",
  "second",
  "test",
  "test-model",
  "text-only",
  "y",
]);

/**
 * Whether a bare model name is a placeholder no catalogue lists, so it
 * should not be emitted as a model at all.
 *
 * @param {string} modelName Bare model name, no provider segment
 * @returns {boolean} true when the name is a placeholder
 */
export const isPlaceholderModelName = (modelName) =>
  PLACEHOLDER_MODEL_NAMES.has(
    String(modelName ?? "")
      .trim()
      .toLowerCase(),
  );

/**
 * The model id a reference resolves to, for a component name: the canonical
 * id when the catalogue confirmed the reference, else the id as written.
 *
 * @param {string} reference Model reference
 * @returns {string} The model id
 */
export const catalogModelId = (reference) => {
  const resolved = resolveCatalogModel(reference);
  return resolved?.canonicalId ?? String(reference ?? "").trim();
};
