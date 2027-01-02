import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

import { safeExistsSync } from "../core/fs.js";
import { redactHomePath } from "../core/paths.js";
import { isPlaceholderModelName } from "./aiCatalog.js";
import {
  defaultServiceNameForProvider,
  inferenceServiceRef,
} from "./aiCollector.js";
import { catalogProviderId } from "./aiEndpoints.js";
import { parseJsonLike } from "./jsonLike.js";

/**
 * The shared reading of the opencode configuration, in the two generations
 * the tool accepts. V2 (opencode 2.x) writes `providers`, `agents`,
 * `permissions`, `policies`, `plugins`, `mcp.servers`, `identities`,
 * `commands` and `skills`; V1 wrote `provider`, `agent`, `mode`,
 * `permission`, `tools`, `plugin`, `mcp.<name>`, `enabled_providers`,
 * `disabled_providers` and `small_model`, and opencode 2 still normalises
 * them. Every parser of an opencode configuration reads it through
 * normalizeOpencodeConfig, so the three of them see the same shape.
 */

const isRecord = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const asArray = (value) =>
  Array.isArray(value) ? value : value === undefined ? [] : [value];

// V1 tool names opencode normalised into V2 actions.
const V1_ACTION_NAMES = {
  write: "edit",
  patch: "edit",
  apply_patch: "edit",
  task: "subagent",
  bash: "shell",
};

const normalizeAction = (action) => {
  const name = String(action ?? "").trim();
  return Object.hasOwn(V1_ACTION_NAMES, name) ? V1_ACTION_NAMES[name] : name;
};

// A specifier as written. Anything but a text names no package.
const specifierText = (specifier) =>
  typeof specifier === "string" ? specifier : "";

// The `provider.use` policies that a V1 list of provider names stands for.
const providerPolicies = (names, effect) =>
  names
    .filter((name) => typeof name === "string")
    .map((name) => ({
      action: "provider.use",
      resource: catalogProviderId(name),
      effect,
    }));

const effectOf = (value) =>
  typeof value === "string" && ["allow", "deny", "ask"].includes(value)
    ? value
    : undefined;

/**
 * Migrate one V1 provider entry to the V2 shape: the npm package becomes
 * `package` with the `aisdk:` prefix unless it is already a native
 * `@opencode/ai` entrypoint, the api and baseURL options fold into
 * `settings.baseURL`, and the rest of the options fold into `settings`.
 *
 * @param {object} value V1 provider entry
 * @returns {object} The V2 provider entry
 */
export function migrateOpencodeProvider(value) {
  if (!isRecord(value)) {
    return value;
  }
  const { npm, api, options, ...rest } = value;
  const out = { ...rest };
  if (typeof npm === "string") {
    out.package =
      npm.startsWith("@opencode/ai/") || npm.startsWith("@opencode-ai/ai/")
        ? npm.replace("@opencode-ai/ai/", "@opencode/ai/")
        : `aisdk:${npm}`;
  }
  if (isRecord(options)) {
    const { headers, body, baseURL, ...settings } = options;
    const resolvedBaseURL = baseURL ?? api;
    if (resolvedBaseURL || Object.keys(settings).length) {
      out.settings = {
        ...(isRecord(out.settings) ? out.settings : {}),
        ...settings,
        ...(resolvedBaseURL ? { baseURL: resolvedBaseURL } : {}),
      };
    }
    if (headers) out.headers = headers;
    if (body) out.body = body;
  } else if (typeof api === "string") {
    out.settings = {
      ...(isRecord(out.settings) ? out.settings : {}),
      baseURL: api,
    };
  }
  return out;
}

/**
 * Migrate one V1 agent or mode entry to the V2 shape: the prompt becomes
 * `system`, a disabled entry is marked, the permission and tools records
 * become permission rules, and a mode entry becomes a primary agent.
 *
 * @param {object} value V1 agent entry
 * @param {string} [mode] The mode a V1 `mode` entry ran in
 * @returns {object} The V2 agent entry
 */
export function migrateOpencodeAgent(value, mode) {
  if (!isRecord(value)) {
    return value;
  }
  const { prompt, permission, disable, tools, variant, ...rest } = value;
  const out = { ...rest };
  if (typeof prompt === "string") {
    out.system = prompt;
  }
  if (disable === true) {
    out.disabled = true;
  }
  if (mode) {
    out.mode = mode;
  }
  const rules = [];
  const pushRules = (permission) => {
    if (typeof permission === "string") {
      const effect = effectOf(permission);
      if (effect) {
        rules.push({ action: "*", resource: "*", effect });
      }
    } else if (isRecord(permission)) {
      for (const [action, value] of Object.entries(permission)) {
        if (typeof value === "string") {
          const effect = effectOf(value);
          if (effect) {
            rules.push({
              action: normalizeAction(action),
              resource: "*",
              effect,
            });
          }
        } else if (isRecord(value)) {
          for (const [resource, effect] of Object.entries(value)) {
            const normalizedEffect = effectOf(effect);
            if (normalizedEffect) {
              rules.push({
                action: normalizeAction(action),
                resource,
                effect: normalizedEffect,
              });
            }
          }
        }
      }
    }
  };
  pushRules(permission);
  if (isRecord(tools)) {
    for (const [action, enabled] of Object.entries(tools)) {
      if (typeof enabled === "boolean") {
        rules.push({
          action: normalizeAction(action),
          resource: "*",
          effect: enabled ? "allow" : "deny",
        });
      }
    }
  }
  if (rules.length) {
    out.permissions = rules;
  }
  if (permission !== undefined) {
    // The permission stays in the shape it was written in as well, so a
    // review sees what the author wrote, and content the permission rules
    // do not read (a record whose keys are not actions) is not lost.
    out.permission = permission;
  }
  if (typeof out.model === "string" && typeof variant === "string") {
    out.model = `${out.model.split("#")[0]}#${variant}`;
  }
  return out;
}

/**
 * Normalise an opencode configuration to the V2 keys, in the way opencode
 * 2 itself normalises a V1 one.
 *
 * @param {object} raw The parsed configuration document
 * @returns {{ config: object, legacyKeys: string[] }} The normalised
 *   configuration and the V1 keys it was written with
 */
export function normalizeOpencodeConfig(raw) {
  const config = {};
  const legacyKeys = [];
  const note = (key) => {
    if (raw[key] !== undefined && !legacyKeys.includes(key)) {
      legacyKeys.push(key);
    }
  };

  // The V2 keys pass through as written.
  for (const key of [
    "model",
    "default_agent",
    "websearch",
    "skills",
    "instructions",
    "references",
    "identities",
    "mcp",
    "plugins",
    "permissions",
    "policies",
    "providers",
    "agents",
    "commands",
    "compaction",
  ]) {
    if (raw[key] !== undefined) {
      config[key] = raw[key];
    }
  }

  if (isRecord(raw.provider)) {
    note("provider");
    config.providers ??= {};
    for (const [id, value] of Object.entries(raw.provider)) {
      config.providers[catalogProviderId(id)] ??=
        migrateOpencodeProvider(value);
    }
  }
  if (isRecord(raw.providers)) {
    config.providers ??= {};
    for (const [id, value] of Object.entries(raw.providers)) {
      config.providers[catalogProviderId(id)] ??= value;
    }
  }

  const agents = {};
  if (isRecord(raw.agent)) {
    note("agent");
    for (const [id, value] of Object.entries(raw.agent)) {
      agents[id] = migrateOpencodeAgent(value);
    }
  }
  if (isRecord(raw.mode)) {
    note("mode");
    for (const [id, value] of Object.entries(raw.mode)) {
      agents[id] = migrateOpencodeAgent(value, "primary");
    }
  }
  if (typeof raw.small_model === "string" && agents.title === undefined) {
    note("small_model");
    agents.title = { model: raw.small_model };
  }
  config.agents = { ...agents, ...(isRecord(raw.agents) ? raw.agents : {}) };

  const permissions = [];
  if (isRecord(raw.tools)) {
    note("tools");
    for (const [action, enabled] of Object.entries(raw.tools)) {
      if (typeof enabled === "boolean") {
        permissions.push({
          action: normalizeAction(action),
          resource: "*",
          effect: enabled ? "allow" : "deny",
        });
      }
    }
  }
  if (typeof raw.permission === "string") {
    note("permission");
    const effect = effectOf(raw.permission);
    if (effect) {
      permissions.push({ action: "*", resource: "*", effect });
    }
  } else if (isRecord(raw.permission)) {
    note("permission");
    for (const [action, value] of Object.entries(raw.permission)) {
      if (typeof value === "string") {
        const effect = effectOf(value);
        if (effect) {
          permissions.push({
            action: normalizeAction(action),
            resource: "*",
            effect,
          });
        }
      } else if (isRecord(value)) {
        for (const [resource, effect] of Object.entries(value)) {
          const normalizedEffect = effectOf(effect);
          if (normalizedEffect) {
            permissions.push({
              action: normalizeAction(action),
              resource,
              effect: normalizedEffect,
            });
          }
        }
      }
    }
  }
  config.permissions = [...permissions, ...asArray(raw.permissions)];

  let policies = asArray(raw.policies);
  if (Array.isArray(raw.enabled_providers)) {
    note("enabled_providers");
    policies = [
      { action: "provider.use", resource: "*", effect: "deny" },
      ...providerPolicies(raw.enabled_providers, "allow"),
      ...policies,
    ];
  }
  if (Array.isArray(raw.disabled_providers)) {
    note("disabled_providers");
    policies = [
      ...policies,
      ...providerPolicies(raw.disabled_providers, "deny"),
    ];
  }
  if (policies.length) {
    config.policies = policies;
  }

  if (Array.isArray(raw.plugin)) {
    note("plugin");
    config.plugins = [
      ...raw.plugin.map((entry) =>
        Array.isArray(entry) ? { package: entry[0], options: entry[1] } : entry,
      ),
      ...asArray(raw.plugins),
    ];
  }

  if (isRecord(raw.mcp)) {
    const servers = {};
    for (const [name, value] of Object.entries(raw.mcp)) {
      if (name === "servers" && isRecord(value)) {
        for (const [key, server] of Object.entries(value)) {
          servers[key] = server;
        }
      } else if (name !== "timeout" && isRecord(value) && value.type) {
        note("mcp");
        const { enabled, ...rest } = value;
        servers[name] = {
          ...rest,
          ...(enabled === false ? { disabled: true } : {}),
        };
      }
    }
    config.mcp = { servers };
  }

  return { config, legacyKeys };
}

/**
 * The permission posture of a V2 rule list: how many rules of each effect it
 * carries, and whether one of them allows every action on every resource.
 *
 * @param {object[]|object|string} permission A V2 rule list, or a V1 record
 * @returns {{ rules: number, allow: number, deny: number, ask: number, allowAll: boolean, deniedTools: string[], askedTools: string[] }}
 */
export function opencodePermissionSummary(permission) {
  const summary = {
    rules: 0,
    allow: 0,
    deny: 0,
    ask: 0,
    allowAll: false,
    deniedTools: [],
    askedTools: [],
  };
  for (const rule of asArray(permission)) {
    if (!isRecord(rule)) {
      continue;
    }
    summary.rules++;
    if (rule.effect === "allow") summary.allow++;
    else if (rule.effect === "deny") summary.deny++;
    else if (rule.effect === "ask") summary.ask++;
    if (
      rule.effect === "allow" &&
      rule.action === "*" &&
      rule.resource === "*"
    ) {
      summary.allowAll = true;
    }
    if (rule.effect === "deny" && rule.action) {
      summary.deniedTools.push(String(rule.action));
    }
    if (rule.effect === "ask" && rule.action) {
      summary.askedTools.push(String(rule.action));
    }
  }
  summary.deniedTools = [...new Set(summary.deniedTools)].sort();
  summary.askedTools = [...new Set(summary.askedTools)].sort();
  return summary;
}

/**
 * Whether a permission, in the V1 shapes (a bare `allow`, or a record that
 * allows every tool or every shell command) or the V2 one (a rule list with
 * an allow-all rule), lets every tool run. An unrestricted shell counts,
 * since a shell command reaches everything the other tools do.
 *
 * @param {object|string|object[]} permission V1 or V2 permission
 * @returns {boolean} true when every tool is allowed
 */
export function opencodeAllowsAll(permission) {
  if (permission === "allow") {
    return true;
  }
  if (Array.isArray(permission)) {
    return opencodePermissionSummary(permission).allowAll;
  }
  if (!permission || typeof permission !== "object") {
    return false;
  }
  if (permission["*"] === "allow") {
    return true;
  }
  const bash = permission.bash;
  return Boolean(
    bash === "allow" ||
      (bash &&
        typeof bash === "object" &&
        !Array.isArray(bash) &&
        bash["*"] === "allow"),
  );
}

/**
 * The facts about a configured provider that may travel into a BOM: the
 * origin of its base URL (scheme, host and port; a path, query string or
 * userinfo never travels), the environment variable names its `{env:NAME}`
 * placeholders and `env` list read, whether a key is written out as a
 * literal, and the canonical provider a gateway entry names.
 *
 * @param {object} entry V2 `providers.<id>` entry
 * @returns {{endpoint: string|undefined, credentialVariables: string[], literalCredential: boolean, canonical: string|undefined}} Provider facts
 */
export function opencodeProviderFacts(entry) {
  const baseURL = entry?.settings?.baseURL ?? entry?.settings?.api;
  let endpoint;
  if (typeof baseURL === "string" && baseURL) {
    try {
      const parsed = new URL(baseURL);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        endpoint = parsed.origin;
      }
    } catch {
      endpoint = undefined;
    }
  }
  const variables = new Set();
  // Settings can be nested to any depth, so the values still to be read are
  // kept in a list and not on the call stack.
  const pending = [entry?.settings, entry?.headers, entry?.body];
  while (pending.length) {
    const value = pending.pop();
    if (typeof value === "string") {
      for (const match of value.matchAll(/\{env:([^{}]+)\}/gu)) {
        if (match[1].trim()) variables.add(match[1].trim());
      }
    } else if (value && typeof value === "object") {
      for (const item of Object.values(value)) {
        pending.push(item);
      }
    }
  }
  for (const name of Array.isArray(entry?.env) ? entry.env : []) {
    if (typeof name === "string" && name.trim()) {
      variables.add(name.trim());
    }
  }
  // A credential key holding only a placeholder names the variable the
  // operator must set. Anything left once the placeholders are removed is a
  // written-out credential, and only that fact travels.
  const settings = entry?.settings;
  const literalCredential = Boolean(
    settings &&
      typeof settings === "object" &&
      ["apiKey", "authToken", "token"].some((name) => {
        const value = settings[name];
        return (
          typeof value === "string" &&
          value.replace(/\{(?:env|file):[^{}]+\}/gu, "").trim() !== ""
        );
      }),
  );
  return {
    endpoint,
    credentialVariables: [...variables].sort(),
    literalCredential,
    canonical:
      typeof entry?.canonical === "string" && entry.canonical.trim()
        ? entry.canonical.trim()
        : undefined,
  };
}

/**
 * The provider ids that `provider.use` policies allow by name. A deny rule
 * names a provider the project must not use, and a wildcard or glob resource
 * names no single provider, so neither yields an id.
 *
 * @param {object} config Normalised V2 configuration
 * @returns {string[]} Allowed provider ids
 */
export function opencodePolicyProviders(config) {
  const ids = new Set();
  for (const policy of Array.isArray(config?.policies) ? config.policies : []) {
    if (
      policy &&
      typeof policy === "object" &&
      policy.action === "provider.use" &&
      policy.effect === "allow" &&
      typeof policy.resource === "string" &&
      policy.resource.trim() &&
      !/[*?[\]{}]/u.test(policy.resource)
    ) {
      ids.add(policy.resource.trim());
    }
  }
  return [...ids];
}

/**
 * The kind of a plugin or provider package specifier: a file URL, a native
 * @opencode/ai entrypoint, an AI SDK package, a local path, or a plain npm
 * package.
 *
 * @param {string} specifier Package specifier as written
 * @returns {string|undefined} The kind
 */
export function opencodePackageKind(specifier) {
  const value = specifierText(specifier);
  if (!value) return undefined;
  if (value.startsWith("file://")) return "file";
  if (value.startsWith("@opencode/ai/")) return "opencode-native";
  if (value.startsWith("@opencode-ai/ai/")) return "opencode-native";
  if (value.startsWith("aisdk:")) return "ai-sdk";
  if (value.startsWith("@ai-sdk/")) return "ai-sdk";
  if (value.startsWith(".") || value.startsWith("/")) return "path";
  return "npm";
}

/** The npm package name of a specifier, without the aisdk: prefix. */
export const opencodeBarePackage = (specifier) =>
  specifierText(specifier)
    .replace(/^aisdk:/u, "")
    .replace("@opencode-ai/ai/", "@opencode/ai/");

/**
 * The npm name and version of a specifier such as `opencode-notifier@1.2.0`.
 *
 * @param {string} spec Package specifier
 * @returns {{ name: string, version?: string }} The name and version
 */
export function opencodeNpmNameAndVersion(spec) {
  const value = specifierText(spec).trim();
  const at = value.lastIndexOf("@");
  if (at > (value.startsWith("@") ? 1 : 0)) {
    return {
      name: value.slice(0, at),
      version: value.slice(at + 1) || undefined,
    };
  }
  return { name: value };
}

/**
 * The model reference a configuration value carries, in the explicit
 * `{providerID, model, variant}` form or as a string.
 *
 * @param {object|string} value Model value as written
 * @returns {string|undefined} The reference
 */
export function opencodeModelReference(value) {
  if (typeof value === "string") {
    return value.trim() || undefined;
  }
  if (isRecord(value) && typeof value.providerID === "string" && value.model) {
    return `${value.providerID}/${value.model}${value.variant ? `#${value.variant}` : ""}`;
  }
  return undefined;
}

/**
 * Read the inference providers an installed opencode configuration names,
 * for a host scan: the providers it configures, the ones its model
 * references route to, and the ones its policies allow by name, in either generation of the configuration keys. The
 * service carries the identity the source collectors give the same
 * provider, so the two merge instead of splitting.
 *
 * @param {string} dir opencode configuration directory
 * @param {string} [home] Home directory, for path redaction
 * @returns {object[]} The provider services
 */
export function parseOpencodeProviderServices(dir, home = homedir()) {
  const jsonPath = join(dir, "opencode.json");
  const jsoncPath = join(dir, "opencode.jsonc");
  const usedPath = safeExistsSync(jsonPath) ? jsonPath : jsoncPath;
  let raw;
  for (const candidate of [jsonPath, jsoncPath]) {
    if (!safeExistsSync(candidate)) {
      continue;
    }
    try {
      raw = parseJsonLike(readFileSync(candidate, "utf-8"));
      break;
    } catch {
      // An unreadable file falls through to the next candidate.
    }
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return [];
  }
  const { config } = normalizeOpencodeConfig(raw);
  const services = [];
  const addProvider = (providerName, endpoint, properties = []) => {
    if (!providerName || typeof providerName !== "string") {
      return;
    }
    const catalogId = catalogProviderId(providerName);
    const ref = inferenceServiceRef(catalogId);
    const existing = services.find((candidate) => candidate["bom-ref"] === ref);
    if (existing) {
      return existing;
    }
    const service = {
      "bom-ref": ref,
      group: catalogId,
      name: defaultServiceNameForProvider(catalogId),
      properties: [
        { name: "internal:SrcFile", value: redactHomePath(usedPath, home) },
        { name: "cdx:agentic:tool", value: "opencode" },
        { name: "cdx:agentic:kind", value: "provider" },
        { name: "cdx:ai:kind", value: "inference-service" },
        { name: "cdx:ai:source", value: "opencode-config" },
        ...properties,
        // An endpoint the configuration writes travels in the service's
        // endpoints field, as on the services the source collectors build;
        // the property records only that one was written.
        ...(endpoint
          ? [{ name: "cdx:ai:endpointSource", value: "observed" }]
          : []),
      ],
      tags: ["ai", "agentic-provider", "opencode"],
    };
    if (endpoint) {
      service.endpoints = [endpoint];
    }
    services.push(service);
    return service;
  };
  for (const [providerName, entry] of Object.entries(config.providers ?? {})) {
    if (!entry || typeof entry !== "object") {
      continue;
    }
    const facts = opencodeProviderFacts(entry);
    addProvider(providerName, facts.endpoint, [
      ...facts.credentialVariables.map((name) => ({
        name: "cdx:ai:credentialVariables",
        value: name,
      })),
      ...(facts.literalCredential
        ? [{ name: "cdx:ai:hardcodedCredential", value: "true" }]
        : []),
      ...(facts.canonical
        ? [{ name: "cdx:ai:canonicalProvider", value: facts.canonical }]
        : []),
    ]);
  }
  // The provider a model reference names: the default model of the
  // configuration and the ones its agents and commands carry. A bare name
  // names no provider, and a placeholder name is not a model at all.
  const modelReferences = [
    config.model,
    ...Object.values(config.agents ?? {}).map((agent) =>
      opencodeModelReference(agent?.model),
    ),
    ...Object.values(config.commands ?? {}).map((command) =>
      opencodeModelReference(command?.model),
    ),
  ];
  for (const reference of modelReferences) {
    if (typeof reference !== "string" || !reference.includes("/")) {
      continue;
    }
    const slash = reference.indexOf("/");
    const provider = reference.slice(0, slash);
    if (!provider || isPlaceholderModelName(reference.slice(slash + 1))) {
      continue;
    }
    addProvider(provider);
  }
  for (const provider of opencodePolicyProviders(config)) {
    addProvider(provider, undefined, [
      { name: "cdx:ai:namedByPolicy", value: "true" },
    ]);
  }
  return services;
}
