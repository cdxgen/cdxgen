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
  pluginRefFor,
  readBoundedJson,
  reduceMarketplaceSource,
} from "./agentOrigin.js";
import { mcpConfigParser } from "./mcpConfigParser.js";

/**
 * The state Gemini CLI keeps about its installed extensions, read from
 * GEMINI_CLI_HOME (default the user's home) under .gemini/extensions, plus
 * the managed settings files.
 *
 * Each extension folder holds a gemini-extension.json manifest and a
 * .gemini-extension-install.json install metadata whose `type` is `git`,
 * `local`, `link` or `github-release` (ExtensionInstallMetadata,
 * packages/core/src/config/config.ts L450-L457, pinned in
 * cdxgen/cdxgen#5074). A malformed file is reported through thoughtLog and
 * skipped, never fatal, and no network request is made: a source URL is
 * recorded reduced to host and repository, never fetched.
 */

// Managed settings live in one directory per platform (Gemini CLI
// configuration documentation, pinned in cdxgen/cdxgen#5074). Only the
// running platform's directory is read.
const GEMINI_MANAGED_DIRS = isWin
  ? ["C:\\ProgramData\\gemini-cli"]
  : isMac
    ? ["/Library/Application Support/GeminiCli"]
    : ["/etc/gemini-cli"];

function readExtensionManifest(extensionDir, name) {
  const manifestPath = join(extensionDir, "gemini-extension.json");
  const manifest = readBoundedJson(manifestPath, 512 * 1024);
  if (!manifest && safeExistsSync(manifestPath)) {
    // A manifest that exists but does not parse still counts as an
    // extension; its name falls back to the folder.
    return { name, manifestPath, manifest: undefined, unreadable: true };
  }
  return {
    name: `${manifest?.name ?? ""}`.trim() || name,
    manifestPath,
    manifest,
    unreadable: false,
  };
}

function readInstallMetadata(extensionDir) {
  const installPath = join(extensionDir, ".gemini-extension-install.json");
  const install = readBoundedJson(installPath, 512 * 1024);
  if (!install) {
    return undefined;
  }
  const type = `${install.type ?? ""}`.toLowerCase();
  if (!["git", "local", "link", "github-release"].includes(type)) {
    return undefined;
  }
  return {
    installPath,
    source: `${install.source ?? ""}`.trim(),
    type,
    releaseTag: `${install.releaseTag ?? ""}`.trim() || undefined,
    ref: `${install.ref ?? ""}`.trim() || undefined,
  };
}

/**
 * Read the managed policy facts of one platform location, as booleans and
 * counts. The allowed extension names stay out of the BOM.
 */
function readGeminiManagedPolicy(managedDirs, policy) {
  for (const managedDir of managedDirs) {
    for (const fileName of ["settings.json", "system-defaults.json"]) {
      const settings = readBoundedJson(join(managedDir, fileName));
      if (!settings) {
        continue;
      }
      const security = settings.security;
      if (
        security &&
        typeof security === "object" &&
        security.blockGitExtensions === true
      ) {
        policy["cdx:agent:blockGitExtensions"] = "true";
      }
      if (
        Array.isArray(security?.allowedExtensions) &&
        security.allowedExtensions.length
      ) {
        policy["cdx:agent:allowedExtensionCount"] = String(
          security.allowedExtensions.length,
        );
      }
      const admin = settings.admin;
      if (
        admin &&
        typeof admin === "object" &&
        admin.extensions?.enabled === true
      ) {
        policy["cdx:agent:adminExtensionsEnabled"] = "true";
      }
    }
  }
}

/**
 * Read the Gemini CLI extension state into the shared harness registry
 * shape.
 *
 * @param {Object} harnessDirs Resolved harness directories
 * @param {Object} [options] Scan options
 * @returns {Object} The registry state of the harness
 */
export function readGeminiRegistry(harnessDirs, options = {}) {
  const geminiDir = harnessDirs.geminiDir;
  const extensionsDir = join(geminiDir, "extensions");
  const records = [];
  const components = [];
  const services = [];
  const dependencies = [];
  const policy = {};
  const integrity = readBoundedJson(
    join(geminiDir, "extension_integrity.json"),
  );
  let extensionCount = 0;

  readGeminiManagedPolicy(
    Array.isArray(options.geminiManagedDirs)
      ? options.geminiManagedDirs
      : Array.isArray(harnessDirs.geminiManagedDirs)
        ? harnessDirs.geminiManagedDirs
        : GEMINI_MANAGED_DIRS,
    policy,
  );

  if (!safeExistsSync(extensionsDir)) {
    return {
      harness: "gemini-cli",
      records,
      components,
      services,
      dependencies,
      policy,
      counts: {},
    };
  }

  for (const dirName of listNames(extensionsDir)) {
    const extensionDir = join(extensionsDir, dirName);
    if (!safeExistsSync(extensionDir)) {
      continue;
    }
    const { name, manifest } = readExtensionManifest(extensionDir, dirName);
    extensionCount += 1;
    const install = readInstallMetadata(extensionDir);
    const record = {
      harness: ["gemini-cli"],
      pluginName: name,
      origin: AGENT_ORIGINS.USER_LOCAL,
      installScope: install?.type || "local",
      evidence: AGENT_ORIGIN_EVIDENCE.REGISTRY_RECORD,
      pluginRef: pluginRefFor(name, "gemini-extension"),
    };
    if (
      install &&
      (install.type === "git" || install.type === "github-release")
    ) {
      // An extension installed from a repository or a release is
      // marketplace content; the source reduces to host and repository, so
      // a token in the URL never reaches the BOM.
      record.origin = AGENT_ORIGINS.THIRD_PARTY_MARKETPLACE;
      record.marketplaceSource = reduceMarketplaceSource(install.source);
    }
    if (integrity && Object.hasOwn(integrity, dirName)) {
      // The integrity file detects local edits of the install metadata; it
      // says nothing about the publisher, and its hash and signature stay
      // out of the BOM.
      record.integrityTracked = true;
    }
    records.push({ pathPrefix: extensionDir, record });

    const version =
      `${manifest?.version ?? ""}`.trim() ||
      install?.releaseTag ||
      install?.ref ||
      undefined;
    const properties = [
      ...originPropertyList(record),
      { name: "cdx:file:kind", value: "extension" },
    ];
    if (record.integrityTracked) {
      properties.push({ name: "cdx:agent:integrityTracked", value: "true" });
    }
    const component = {
      "bom-ref": urnRef("extension", "gemini-cli", name),
      group: "gemini-extension",
      name,
      properties,
      type: "application",
      version,
    };
    const contentRefs = [];

    // MCP servers of the extension go through the same parser as a project
    // .gemini settings file, so the existing redaction applies.
    const manifestPath = join(extensionDir, "gemini-extension.json");
    if (manifest && safeExistsSync(manifestPath)) {
      let parsed;
      try {
        parsed = mcpConfigParser.parse([manifestPath], options, {
          rootDir: extensionDir,
        });
      } catch {
        parsed = undefined;
      }
      for (const service of parsed?.services || []) {
        const serviceProperties = [
          ...(service.properties || []).filter(
            (property) => !property.name.startsWith("cdx:agent:origin"),
          ),
          ...originPropertyList(record),
        ];
        services.push({ ...service, properties: serviceProperties });
        contentRefs.push(service["bom-ref"]);
      }
    }

    // Commands and skills the extension ships.
    for (const [subDir, kind, extension] of [
      ["commands", "custom-command", ".md"],
      ["commands", "custom-command", ".toml"],
    ]) {
      const dirPath = join(extensionDir, subDir);
      for (const fileName of listNames(dirPath)) {
        if (extension && !fileName.endsWith(extension)) {
          continue;
        }
        const ref = urnRef(kind, "gemini-cli", name, fileName);
        components.push({
          "bom-ref": ref,
          name: fileName.replace(/\.(md|toml)$/u, ""),
          properties: [
            { name: "cdx:file:kind", value: kind },
            ...originPropertyList(record),
          ],
          type: "file",
          version: undefined,
        });
        contentRefs.push(ref);
      }
    }
    const skillsDir = join(extensionDir, "skills");
    for (const skillName of listNames(skillsDir)) {
      const raw = readBoundedText(
        join(skillsDir, skillName, "SKILL.md"),
        512 * 1024,
      );
      if (raw === undefined) {
        continue;
      }
      const ref = urnRef("skill", "gemini-cli", name, skillName);
      components.push({
        "bom-ref": ref,
        name: frontmatterName(raw) || skillName,
        properties: [
          { name: "cdx:file:kind", value: "skill-file" },
          ...originPropertyList(record),
        ],
        type: "file",
        version: undefined,
      });
      contentRefs.push(ref);
    }

    components.push(component);
    if (contentRefs.length) {
      dependencies.push({
        ref: component["bom-ref"],
        dependsOn: contentRefs.sort(),
      });
    }
  }

  return {
    harness: "gemini-cli",
    records,
    components,
    services,
    dependencies,
    policy,
    counts: { extensionCount },
  };
}
