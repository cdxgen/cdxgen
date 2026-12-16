import { join } from "node:path";

import { safeExistsSync } from "../core/fs.js";
import { isMac, isWin } from "../core/paths.js";
import {
  frontmatterName,
  listNames,
  originPropertyList,
  readBoundedText,
  urnRef,
} from "./agentHarnessUtils.js";
import {
  AGENT_ORIGIN_EVIDENCE,
  AGENT_ORIGINS,
  readBoundedJson,
} from "./agentOrigin.js";
import { tryBuildPurl } from "./purl.js";

/**
 * The state OpenCode keeps about its plugins, read from OPENCODE_CONFIG_DIR
 * (default the config folder, ~/.config/opencode) and the managed
 * directories.
 *
 * npm plugins are listed in the `plugin` array of opencode.json and
 * installed into the config folder's node_modules; local plugins are the
 * scripts in the config folder's plugins/ directory (OpenCode plugin
 * documentation, pinned in cdxgen/cdxgen#5075). A malformed file is
 * reported through thoughtLog and skipped, never fatal, and nothing is
 * fetched.
 */

// Managed directories load plugins for every user (OpenCode configuration
// documentation, pinned in cdxgen/cdxgen#5075).
const OPENCODE_MANAGED_DIRS = isWin
  ? ["C:\\ProgramData\\opencode"]
  : isMac
    ? ["/Library/Application Support/opencode"]
    : ["/etc/opencode"];

const PLUGIN_SCRIPT_EXTENSIONS = [".ts", ".js", ".mjs", ".cjs"];

/**
 * Split an npm spec such as `opencode-example-plugin@0.3.1` or
 * `@scope/pkg@1.0.0` into name and version. The version is anything after
 * the last `@`.
 */
function splitNpmSpec(spec) {
  const text = `${spec ?? ""}`.trim();
  if (!text) {
    return { name: undefined, version: undefined };
  }
  const at = text.lastIndexOf("@");
  if (at <= 0) {
    return { name: text, version: undefined };
  }
  return { name: text.slice(0, at), version: text.slice(at + 1) };
}

function npmPurl(name, version) {
  if (!name) {
    return undefined;
  }
  const slash = name.indexOf("/");
  const namespace =
    name.startsWith("@") && slash > 0 ? name.slice(0, slash) : undefined;
  const plainName = namespace !== undefined ? name.slice(slash + 1) : name;
  return (
    tryBuildPurl({
      type: "npm",
      namespace,
      name: plainName,
      version: version || undefined,
    }) || undefined
  );
}

/**
 * The installed version of an npm plugin: its node_modules manifest in the
 * config folder, else the version pinned by the spec.
 */
function installedPluginVersion(configDir, name, specVersion) {
  const installed = readBoundedJson(
    join(configDir, "node_modules", ...name.split("/"), "package.json"),
    512 * 1024,
  );
  const version = `${installed?.version ?? ""}`.trim();
  if (version) {
    return { version, evidence: AGENT_ORIGIN_EVIDENCE.REGISTRY_RECORD };
  }
  return {
    version: specVersion,
    evidence: AGENT_ORIGIN_EVIDENCE.REGISTRY_RECORD,
  };
}

function pluginComponent(name, version, record) {
  const purl = npmPurl(name, version);
  const component = {
    "bom-ref": purl || urnRef("plugin", "opencode", name, version || ""),
    name,
    properties: [
      ...originPropertyList(record),
      { name: "cdx:file:kind", value: "agent-plugin" },
    ],
    type: "library",
    version,
  };
  if (purl) {
    component.purl = purl;
  }
  return component;
}

/**
 * Read the OpenCode plugin state into the shared harness registry shape:
 * the npm plugins of the config folder's opencode.json, the local plugin
 * scripts, the user agents, the plugin SDK pin, and the managed-directory
 * plugins.
 *
 * @param {Object} harnessDirs Resolved harness directories
 * @param {Object} [options] Scan options
 * @returns {Object} The registry state of the harness
 */
export function readOpencodeRegistry(harnessDirs, options = {}) {
  const configDir = harnessDirs.opencodeConfigDir;
  const records = [];
  const components = [];
  const services = [];
  const dependencies = [];
  const policy = {};
  const emittedRefs = new Set();

  const readManaged = (managedDirs) => {
    for (const managedDir of managedDirs) {
      const pluginsDir = join(managedDir, "plugins");
      for (const fileName of listNames(pluginsDir)) {
        if (!PLUGIN_SCRIPT_EXTENSIONS.some((ext) => fileName.endsWith(ext))) {
          continue;
        }
        const scriptPath = join(pluginsDir, fileName);
        const record = {
          harness: ["opencode"],
          origin: AGENT_ORIGINS.ADMIN,
          installScope: "local",
          evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
        };
        const ref = urnRef("managed-plugin", "opencode", fileName);
        components.push({
          "bom-ref": ref,
          name: fileName.replace(/\.[a-z]+$/u, ""),
          properties: [
            { name: "cdx:file:kind", value: "agent-plugin" },
            ...originPropertyList(record),
          ],
          type: "application",
          version: undefined,
        });
        records.push({ pathPrefix: scriptPath, record });
      }
    }
  };
  readManaged(
    Array.isArray(options.opencodeManagedDirs)
      ? options.opencodeManagedDirs
      : Array.isArray(harnessDirs.opencodeManagedDirs)
        ? harnessDirs.opencodeManagedDirs
        : OPENCODE_MANAGED_DIRS,
  );

  if (!safeExistsSync(configDir)) {
    return {
      harness: "opencode",
      records,
      components,
      services,
      dependencies,
      policy,
      counts: {},
    };
  }

  // npm plugins named in opencode.json (or opencode.jsonc).
  const config =
    readBoundedJson(join(configDir, "opencode.json"), 2 * 1024 * 1024) ??
    readBoundedJson(join(configDir, "opencode.jsonc"), 2 * 1024 * 1024);
  const pluginSpecs = Array.isArray(config?.plugin) ? config.plugin : [];
  for (const spec of pluginSpecs) {
    const { name, version: specVersion } = splitNpmSpec(spec);
    if (!name) {
      continue;
    }
    const { version } = installedPluginVersion(configDir, name, specVersion);
    const record = {
      harness: ["opencode"],
      pluginName: name,
      origin: AGENT_ORIGINS.PACKAGE_REGISTRY,
      installScope: "package",
      evidence: AGENT_ORIGIN_EVIDENCE.REGISTRY_RECORD,
    };
    const component = pluginComponent(name, version, record);
    if (!emittedRefs.has(component["bom-ref"])) {
      emittedRefs.add(component["bom-ref"]);
      components.push(component);
      records.push({
        pathPrefix: join(configDir, "node_modules", ...name.split("/")),
        record,
      });
    }
  }

  // Local plugin scripts of the config folder.
  const pluginsDir = join(configDir, "plugins");
  for (const fileName of listNames(pluginsDir)) {
    if (!PLUGIN_SCRIPT_EXTENSIONS.some((ext) => fileName.endsWith(ext))) {
      continue;
    }
    const scriptPath = join(pluginsDir, fileName);
    const record = {
      harness: ["opencode"],
      origin: AGENT_ORIGINS.USER_LOCAL,
      installScope: "local",
      evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
    };
    const ref = urnRef("local-plugin", "opencode", fileName);
    components.push({
      "bom-ref": ref,
      name: fileName.replace(/\.[a-z]+$/u, ""),
      properties: [
        { name: "cdx:file:kind", value: "agent-plugin" },
        ...originPropertyList(record),
      ],
      type: "application",
      version: undefined,
    });
    records.push({ pathPrefix: scriptPath, record });
  }

  // User agents of the config folder. The built-in agents (build, plan,
  // general, explore and the hidden compaction, title, summary) are not
  // emitted: they ship with the harness itself.
  const agentsDir = join(configDir, "agents");
  for (const fileName of listNames(agentsDir)) {
    if (!fileName.endsWith(".md")) {
      continue;
    }
    const agentPath = join(agentsDir, fileName);
    const raw = readBoundedText(agentPath, 512 * 1024);
    if (raw === undefined) {
      continue;
    }
    const record = {
      harness: ["opencode"],
      origin: AGENT_ORIGINS.USER_LOCAL,
      installScope: "local",
      evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
    };
    const ref = urnRef("agent", "opencode", fileName);
    components.push({
      "bom-ref": ref,
      name: frontmatterName(raw) || fileName.replace(/\.md$/u, ""),
      properties: [
        { name: "cdx:file:kind", value: "agent-definition" },
        ...originPropertyList(record),
      ],
      type: "file",
      version: undefined,
    });
    records.push({ pathPrefix: agentPath, record });
  }

  // The plugin SDK pin is a dependency of the harness in its own right: it
  // is the code every local plugin loads.
  const configPackage = readBoundedJson(
    join(configDir, "package.json"),
    512 * 1024,
  );
  const sdkPin =
    `${configPackage?.dependencies?.["@opencode-ai/plugin"] ?? ""}`.trim();
  if (sdkPin) {
    const version = installedPluginVersion(
      configDir,
      "@opencode-ai/plugin",
      sdkPin,
    ).version;
    const purl = npmPurl("@opencode-ai/plugin", version);
    const component = {
      "bom-ref": purl || urnRef("sdk", "opencode", "plugin", version || ""),
      name: "plugin",
      group: "@opencode-ai",
      properties: [
        { name: "cdx:agent:harness", value: "opencode" },
        { name: "cdx:file:kind", value: "plugin-sdk" },
      ],
      type: "library",
      version,
    };
    if (purl) {
      component.purl = purl;
    }
    if (!emittedRefs.has(component["bom-ref"])) {
      emittedRefs.add(component["bom-ref"]);
      components.push(component);
    }
  }

  return {
    harness: "opencode",
    records,
    components,
    services,
    dependencies,
    policy,
    counts: {},
  };
}
