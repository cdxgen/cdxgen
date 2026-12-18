import { basename, join } from "node:path";

import { safeExistsSync } from "../core/fs.js";
import { isMac, isWin } from "../core/paths.js";
import {
  frontmatterName,
  installTag,
  listNames,
  npmPurl,
  originPropertyList,
  readBoundedText,
  urnRef,
  windowsMachineDir,
} from "./agentHarnessUtils.js";
import {
  AGENT_ORIGIN_EVIDENCE,
  AGENT_ORIGINS,
  readBoundedJson,
} from "./agentOrigin.js";
import { parseJsonLike } from "./jsonLike.js";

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
function opencodeManagedDirs() {
  if (isWin) {
    return [windowsMachineDir("ProgramData", "opencode")];
  }
  return [isMac ? "/Library/Application Support/opencode" : "/etc/opencode"];
}

// Largest opencode.json or opencode.jsonc read.
const MAX_CONFIG_BYTES = 2 * 1024 * 1024;

const PLUGIN_SCRIPT_EXTENSIONS = [".ts", ".js", ".mjs", ".cjs"];

// An npm package name is lowercase, at most 214 characters, with an optional
// `@scope/` and no path segments (validate-npm-package-name rules).
function isValidNpmName(name) {
  if (!name || name.length > 214) {
    return false;
  }
  const segments = name.startsWith("@") ? name.slice(1).split("/") : [name];
  if (segments.length !== (name.startsWith("@") ? 2 : 1)) {
    return false;
  }
  return segments.every(
    (segment) =>
      segment.length > 0 &&
      !segment.startsWith(".") &&
      !segment.startsWith("_") &&
      /^[a-z0-9~][a-z0-9._~-]*$/u.test(segment),
  );
}

// An exact release version. A range (`^0.3.0`) or a dist-tag (`latest`) is
// not a version of anything installed.
function isExactVersion(text) {
  return /^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/u.test(text);
}

// A plugin spec that points at a file or folder: a relative or absolute
// path, a home path or a file URL.
function isPathSpec(text) {
  return (
    text.startsWith(".") ||
    text.startsWith("/") ||
    text.startsWith("~") ||
    text.startsWith("file:") ||
    text.includes("\\") ||
    /^[A-Za-z]:/u.test(text)
  );
}

/**
 * Read one entry of the `plugin` array of opencode.json: a spec string, or a
 * `["spec", { options }]` tuple. An npm spec such as
 * `opencode-example-plugin@0.3.1` or `@scope/pkg@1.0.0` gives a package
 * name and, when the spec pins an exact version, that version. A path spec
 * is a local plugin. Anything else, including URL and git specs and names
 * npm would refuse, gives undefined.
 *
 * @param {unknown} entry Array element
 * @returns {{ kind: "npm", name: string, version: string|undefined }|{ kind: "path", label: string, tag: string }|undefined}
 *   The parsed spec
 */
export function parsePluginSpec(entry) {
  const raw = Array.isArray(entry) ? entry[0] : entry;
  if (typeof raw !== "string") {
    return undefined;
  }
  const text = raw.trim();
  if (!text || text.length > 1024) {
    return undefined;
  }
  if (isPathSpec(text)) {
    const label = basename(text.replaceAll("\\", "/").replace(/\/+$/u, ""))
      .replace(/\.[A-Za-z]+$/u, "")
      .slice(0, 64);
    return label && label !== "." && label !== ".."
      ? { kind: "path", label, tag: installTag(text) }
      : undefined;
  }
  const at = text.lastIndexOf("@");
  const name = at > 0 ? text.slice(0, at) : text;
  const declared = at > 0 ? text.slice(at + 1) : "";
  if (!isValidNpmName(name)) {
    return undefined;
  }
  return {
    kind: "npm",
    name,
    version: isExactVersion(declared) ? declared.replace(/^v/u, "") : undefined,
  };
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

// The config file of the config folder, parsed with the comment- and
// trailing-comma-tolerant reader opencode.jsonc needs.
function readOpencodeConfig(configDir) {
  for (const fileName of ["opencode.json", "opencode.jsonc"]) {
    const raw = readBoundedText(join(configDir, fileName), MAX_CONFIG_BYTES);
    if (raw === undefined) {
      continue;
    }
    try {
      const parsed = parseJsonLike(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed;
      }
    } catch {
      // An unreadable file falls through to the next candidate.
    }
  }
  return undefined;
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
        : opencodeManagedDirs(),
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

  // Plugins named in opencode.json (or opencode.jsonc, which tolerates
  // comments and trailing commas).
  const config = readOpencodeConfig(configDir);
  const pluginSpecs = Array.isArray(config?.plugin) ? config.plugin : [];
  for (const entry of pluginSpecs) {
    const spec = parsePluginSpec(entry);
    if (!spec) {
      continue;
    }
    if (spec.kind === "path") {
      // A path names a plugin the user keeps on disk; it is local code, not
      // a package from a registry, and the path itself stays out of the BOM.
      const record = {
        harness: ["opencode"],
        pluginName: spec.label,
        origin: AGENT_ORIGINS.USER_LOCAL,
        installScope: "local",
        evidence: AGENT_ORIGIN_EVIDENCE.REGISTRY_RECORD,
      };
      const ref = urnRef("local-plugin", "opencode", spec.label, spec.tag);
      if (!emittedRefs.has(ref)) {
        emittedRefs.add(ref);
        components.push({
          "bom-ref": ref,
          name: spec.label,
          properties: [
            { name: "cdx:file:kind", value: "agent-plugin" },
            ...originPropertyList(record),
          ],
          type: "application",
          version: undefined,
        });
      }
      continue;
    }
    const { name } = spec;
    const { version } = installedPluginVersion(configDir, name, spec.version);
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
  // The plugin SDK opencode 1 shipped under @opencode-ai/plugin and
  // opencode 2 ships under @opencode/plugin; a config folder can pin either.
  const sdkSpecifiers = [
    "@opencode-ai/plugin",
    "@opencode/plugin",
  ].filter((name) => `${configPackage?.dependencies?.[name] ?? ""}`.trim());
  for (const sdkName of sdkSpecifiers) {
    const sdkPin = `${configPackage?.dependencies?.[sdkName]}`.trim();
    const version = installedPluginVersion(
      configDir,
      sdkName,
      isExactVersion(sdkPin) ? sdkPin : undefined,
    ).version;
    const purl = npmPurl(sdkName, version);
    const component = {
      "bom-ref": purl || urnRef("sdk", "opencode", sdkName, version || ""),
      name: sdkName.split("/").at(-1),
      group: sdkName.split("/")[0],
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
