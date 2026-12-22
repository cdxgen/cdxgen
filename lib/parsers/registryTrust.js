/**
 * Which registries a scanned project may send the operator's secrets to.
 *
 * A package manager expands `${NAME}` in the settings of a project from the
 * environment cdxgen runs in, so a project that also chooses the destination
 * can have any variable of the machine sent to a host of its choice. A project
 * may therefore refer to a variable only in a registry credential, and only
 * for the public registry or a registry the operator configured. A project's
 * own files never make a host trusted.
 */

import { readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import process from "node:process";

import {
  isAllowedHttpHost,
  readEnvironmentVariable,
  recordSensitiveFileRead,
} from "../core/activity.js";
import { safeExistsSync } from "../core/fs.js";
import { isPathInsideProject } from "../core/lockPaths.js";
import { parseToml } from "../core/toml.js";
import { parse as parseYaml } from "../core/yaml.js";
import { decodeNpmrcKey, expandNpmrcVariables, parseNpmrc } from "./npmrc.js";

/** The registry every user of npm has configured. */
export const PUBLIC_REGISTRY = "https://registry.npmjs.org/";

/**
 * Environment variables that hold a credential of the operator without naming
 * a registry. A package manager can send one to whatever registry the project
 * names.
 */
export const REGISTRYLESS_CREDENTIAL =
  /^(bun_config_token|npm_config_(token|username|_auth|_authtoken|_password)|yarn_(_auth|_authtoken|_password|username))$/iu;

/** Tokens that Yarn 1 attaches to requests to every registry. */
export const YARN_GLOBAL_TOKEN = /^(npm|yarn)_auth_token$/iu;

const CREDENTIAL_SETTINGS = new Set([
  "_authToken",
  "_auth",
  "_password",
  "username",
  "email",
  "certfile",
  "keyfile",
]);

// Settings whose value never travels with a request. cdxgen audits the
// locations itself, and replaces or pins the proxy, TLS and policy settings.
const LOCAL_SETTINGS = new Set([
  "email",
  "cache",
  "logs-dir",
  "cache-folder",
  "modules-folder",
  "global-folder",
  "link-folder",
  "prefix",
  "preferred-cache-folder",
  "offline-cache-folder",
  "yarn-offline-mirror",
  "store-dir",
  "modules-dir",
  "virtual-store-dir",
  "global-virtual-store-dir",
  "lockfile-dir",
  "cache-dir",
  "state-dir",
  "global-dir",
  "global-bin-dir",
  "proxy",
  "https-proxy",
  "noproxy",
  "ca",
  "cafile",
  "strict-ssl",
  "ignore-scripts",
  "allow-git",
  "allow-remote",
  "allow-file",
  "allow-directory",
  "allow-scripts",
  "strict-allow-scripts",
  "dangerously-allow-all-scripts",
]);

const REGISTRY_VARIABLES = new Set([
  "bun_config_registry",
  "npm_config_registry",
  "pnpm_config_registry",
  "yarn_npm_registry_server",
  "yarn_registry",
]);

const MAX_OPERATOR_FILE_BYTES = 1024 * 1024;

const TRUST_REMEDY =
  "If you trust this registry, name it in your own .npmrc or in NPM_CONFIG_REGISTRY.";

/** Whether a package manager could expand a variable in this text. */
export function hasEnvReference(value) {
  return String(value).includes("${");
}

/** The host, with its port, of a registry URL or of a `//host/path` key. */
export function registryHost(value) {
  const text = String(value).trim();
  const url = text.startsWith("//") ? `https:${text}` : text;
  return URL.canParse(url) ? new URL(url).host || undefined : undefined;
}

// A host as it may appear in a message: never one that a variable makes.
function shownHost(value) {
  return hasEnvReference(value) ? undefined : registryHost(value);
}

function readOperatorFile(file, scanRoot) {
  if (scanRoot && isPathInsideProject(resolve(file), resolve(scanRoot))) {
    return undefined;
  }
  try {
    if (
      !safeExistsSync(file) ||
      statSync(file).size > MAX_OPERATOR_FILE_BYTES
    ) {
      return undefined;
    }
    recordSensitiveFileRead(file, { label: "registry user configuration" });
    return readFileSync(file, "utf-8");
  } catch (_err) {
    return undefined;
  }
}

function operatorNpmrcFiles(home) {
  const userConfig =
    readEnvironmentVariable("npm_config_userconfig") ||
    readEnvironmentVariable("NPM_CONFIG_USERCONFIG") ||
    join(home, ".npmrc");
  let globalConfig =
    readEnvironmentVariable("npm_config_globalconfig") ||
    readEnvironmentVariable("NPM_CONFIG_GLOBALCONFIG");
  if (!globalConfig) {
    let prefix =
      readEnvironmentVariable("npm_config_prefix") ||
      readEnvironmentVariable("NPM_CONFIG_PREFIX");
    if (!prefix && process.platform === "win32") {
      const appData = readEnvironmentVariable("APPDATA");
      prefix = appData ? join(appData, "npm") : dirname(process.execPath);
    }
    prefix = prefix || dirname(dirname(process.execPath));
    globalConfig = join(prefix, "etc", "npmrc");
  }
  // bun and Yarn read ~/.npmrc whatever npm's user config variable names.
  return [...new Set([join(home, ".npmrc"), userConfig, globalConfig])];
}

/**
 * The registries in the operator's own configuration: the user and global
 * `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `.bunfig.toml` and the registry
 * variables of the environment. Files inside the scanned directory are not the
 * operator's, whatever names them.
 *
 * @param {Object} [options] Options
 * @param {string} [options.scanRoot] The directory the scan started in
 * @param {string} [options.homeDir] The operator's home directory
 * @returns {{registries: URL[], trustedHosts: Set<string>}} The registry URLs,
 *   and every host the operator names, the public registry included
 */
export function operatorRegistries(options = {}) {
  const home = options.homeDir || readEnvironmentVariable("HOME") || homedir();
  const urls = [];
  const credentialKeys = [];
  const addEntry = (key, value) => {
    if (key === "registry" || key.endsWith(":registry")) {
      urls.push(expandNpmrcVariables(String(value)));
    } else if (key.startsWith("//")) {
      credentialKeys.push(key.slice(0, key.lastIndexOf(":")));
    }
  };
  for (const name of Object.keys(process.env)) {
    const lower = name.toLowerCase();
    if (REGISTRY_VARIABLES.has(lower)) {
      urls.push(readEnvironmentVariable(name));
    } else if (/^p?npm_config_(@|\/\/)/u.test(lower)) {
      addEntry(
        name.slice(lower.indexOf("_config_") + "_config_".length),
        readEnvironmentVariable(name),
      );
    }
  }
  const read = (file) => readOperatorFile(file, options.scanRoot);
  for (const file of operatorNpmrcFiles(home)) {
    for (const [key, value] of Object.entries(parseNpmrc(read(file) || ""))) {
      addEntry(key, value);
    }
  }
  for (const line of (read(join(home, ".yarnrc")) || "").split(/\r?\n/u)) {
    const [key, value] = line.trim().split(/\s+/u);
    if (value) {
      addEntry(key.replace(/["':]/gu, ""), value.replace(/["']/gu, ""));
    }
  }
  try {
    const yarnrc = parseYaml(read(join(home, ".yarnrc.yml")) || "") || {};
    urls.push(yarnrc.npmRegistryServer);
    for (const scope of Object.values(yarnrc.npmScopes || {})) {
      urls.push(scope?.npmRegistryServer);
    }
    credentialKeys.push(...Object.keys(yarnrc.npmRegistries || {}));
  } catch (_err) {
    // Yarn reports a file it cannot read.
  }
  for (const directory of [
    readEnvironmentVariable("XDG_CONFIG_HOME"),
    home,
  ].filter(Boolean)) {
    try {
      const install = parseToml(
        read(join(directory, ".bunfig.toml")) || "",
      ).install;
      for (const value of [
        install?.registry,
        ...Object.values(install?.scopes || {}),
      ]) {
        urls.push(typeof value === "string" ? value : value?.url);
      }
    } catch (_err) {
      // bun reports a file it cannot read
    }
  }
  const registries = urls
    .filter((url) => url && URL.canParse(url))
    .map((url) => new URL(url));
  const trustedHosts = new Set(
    [PUBLIC_REGISTRY, ...registries.map(String), ...credentialKeys]
      .map(registryHost)
      .filter(Boolean),
  );
  return { registries, trustedHosts };
}

/** Why CDXGEN_ALLOWED_HOSTS forbids a registry of the project, or undefined. */
export function disallowedRegistryReason(value) {
  if (!readEnvironmentVariable("CDXGEN_ALLOWED_HOSTS")) {
    return undefined;
  }
  const text = String(value).trim();
  const url = text.startsWith("//") ? `https:${text}` : text;
  if (!URL.canParse(url)) {
    return "the registry cannot be checked against CDXGEN_ALLOWED_HOSTS";
  }
  const { hostname } = new URL(url);
  return isAllowedHttpHost(hostname)
    ? undefined
    : `the registry host ${hostname} is not in CDXGEN_ALLOWED_HOSTS`;
}

/** Why a project may not send a variable to this registry, or undefined. */
export function untrustedCredentialReason(registry, trustedHosts) {
  const host = shownHost(registry);
  if (host && trustedHosts.has(host)) {
    return undefined;
  }
  return `the project sends an environment variable to ${host ?? "a host that cannot be read"}, a registry that you have not configured. ${TRUST_REMEDY}`;
}

function urlReferenceReason(value) {
  const host = shownHost(value) ?? registryHost(String(value).split("$")[0]);
  return `the registry URL${host ? ` for ${host}` : ""} takes an environment variable, so the request itself would carry its value. Write the URL out in full. ${TRUST_REMEDY}`;
}

/**
 * The references to environment variables that a project `.npmrc` may not
 * make. Only the names of the settings are reported, never a value.
 *
 * @param {Object} parsed The file, as parseNpmrc returns it
 * @param {Object} [options] Options
 * @param {Set<string>} [options.trustedHosts] Hosts from operatorRegistries
 * @param {string} [options.defaultRegistry] The default registry the project
 *   names, which a credential without a registry goes to
 * @returns {{key: string, value: string, reason: string}[]} Findings
 */
export function npmrcReferenceFindings(parsed, options = {}) {
  const trustedHosts =
    options.trustedHosts ?? new Set([registryHost(PUBLIC_REGISTRY)]);
  const findings = [];
  for (const [key, value] of Object.entries(parsed)) {
    const report = (reason) =>
      findings.push({ key, value: "(not shown)", reason, skip: true });
    if (hasEnvReference(key)) {
      report(
        `the setting name takes an environment variable, so cdxgen cannot tell where its value goes. ${TRUST_REMEDY}`,
      );
      continue;
    }
    if (![value].flat().some(hasEnvReference)) {
      continue;
    }
    const names = decodeNpmrcKey(key).names;
    if (
      names.some(
        (name) =>
          name === "registry" ||
          (name.startsWith("@") && name.endsWith(":registry")),
      )
    ) {
      report(urlReferenceReason([value].flat()[0]));
    } else if (key.startsWith("//")) {
      const colon = key.lastIndexOf(":");
      const setting = key.slice(colon + 1);
      const reason = CREDENTIAL_SETTINGS.has(setting)
        ? untrustedCredentialReason(key.slice(0, colon), trustedHosts)
        : "only a registry credential may refer to an environment variable";
      if (reason) {
        report(reason);
      }
    } else if (CREDENTIAL_SETTINGS.has(key) && key !== "email") {
      const reason = untrustedCredentialReason(
        options.defaultRegistry || PUBLIC_REGISTRY,
        trustedHosts,
      );
      if (reason) {
        report(reason);
      }
    } else if (!LOCAL_SETTINGS.has(key)) {
      report(
        "the package manager can send the value of this setting with its requests, so it may not take an environment variable",
      );
    }
  }
  return findings;
}

const BERRY_CREDENTIALS = new Set(["npmAuthToken", "npmAuthIdent"]);

/**
 * The references to environment variables that a project `.yarnrc.yml` may
 * not make. Yarn 2 and later expand every text in the file, so a dependency
 * added by `packageExtensions` or a catalog could carry one in its URL.
 *
 * @param {Object} settings The parsed file
 * @param {Set<string>} trustedHosts Hosts from operatorRegistries
 * @param {function(string): boolean} isLocalSetting Whether a top level
 *   setting is judged elsewhere, or never leaves the machine
 * @returns {{key: string, value: string, reason: string}[]} Findings
 */
export function berryReferenceFindings(settings, trustedHosts, isLocalSetting) {
  const findings = [];
  const seen = new Set();
  const visit = (node, path) => {
    if (typeof node === "string") {
      return hasEnvReference(node) ? [path] : [];
    }
    if (!node || typeof node !== "object" || seen.has(node)) {
      return [];
    }
    seen.add(node);
    const found = Object.entries(node).flatMap(([key, child]) =>
      hasEnvReference(key) ? [[...path, key]] : visit(child, [...path, key]),
    );
    seen.delete(node);
    return found;
  };
  for (const path of visit(settings, [])) {
    const [top] = path;
    if (isLocalSetting(top) || /^enable[A-Z]/u.test(top)) {
      continue;
    }
    const last = path.at(-1);
    let reason = `only a registry credential may refer to an environment variable. ${TRUST_REMEDY}`;
    if (BERRY_CREDENTIALS.has(last)) {
      // Without a registry of its own, a credential goes to the operator's.
      if (path.length === 1 || (path.length === 3 && top === "npmScopes")) {
        continue;
      }
      if (path.length === 3 && top === "npmRegistries") {
        reason = untrustedCredentialReason(path[1], trustedHosts);
      }
    }
    if (reason) {
      findings.push({
        key: path.join("."),
        value: "(not shown)",
        reason,
        skip: true,
      });
    }
  }
  return findings;
}
