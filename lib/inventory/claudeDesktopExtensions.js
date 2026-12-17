import { join } from "node:path";

import { safeExistsSync } from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { isMac } from "../core/paths.js";
import {
  applyDeclaredIdentity,
  declaredAuthorName,
  frontmatterName,
  installTag,
  listNames,
  originPropertyList,
  readBoundedText,
  readMcpServices,
  urnRef,
} from "./agentHarnessUtils.js";
import {
  AGENT_ORIGIN_EVIDENCE,
  AGENT_ORIGINS,
  readBoundedJson,
  skillContentHashProperties,
} from "./agentOrigin.js";

/**
 * The state Claude Desktop keeps about its installed extensions, read from
 * the application support directory (~/Library/Application Support/Claude on
 * macOS).
 *
 * The layouts were observed on a macOS host and are not documented by
 * Anthropic; they are described in cdxgen/cdxgen#5076. The Windows
 * location (%APPDATA%\Claude) is documented for claude_desktop_config.json
 * but the extensions layout has not been confirmed on a Windows host, so
 * this reader walks the macOS location only; when the Windows layout is
 * confirmed the gate below is the one to lift. A malformed file is reported
 * through thoughtLog and skipped, never fatal, and nothing is fetched.
 */

// Largest extensions-installations.json read. It holds one entry per
// extension including its manifest, so it grows with the extension count.
const MAX_INSTALLATIONS_BYTES = 16 * 1024 * 1024;

// The id prefixes of the directory extensions, observed on the macOS host:
// ant.dir.ant.anthropic.<name> for the extensions Anthropic builds, and
// ant.dir.gh.<owner>.<name> for extensions sourced from GitHub. The meaning
// is inferred from the ids alone, so the origin decision rests on
// path-convention evidence until Anthropic documents it.
// The statuses the installation record may report, kept as an allowlist so
// the property never carries text from the file.
const SIGNATURE_STATUSES = new Set(["signed", "unsigned", "unknown"]);
const ANTHROPIC_ID_PREFIX = "ant.dir.ant.anthropic.";
const GITHUB_ID_PREFIX = "ant.dir.gh.";

/**
 * Read the extension ids of the blocklist, so an installed extension whose
 * id appears there is marked. The hash and certificate fingerprint of an
 * entry stay out of the BOM.
 */
function readBlocklistIds(claudeDesktopDir) {
  const blocklist = readBoundedJson(
    join(claudeDesktopDir, "extensions-blocklist.json"),
  );
  const ids = new Set();
  if (Array.isArray(blocklist?.entries)) {
    for (const entry of blocklist.entries) {
      const id = `${entry?.id ?? ""}`.trim();
      if (id) {
        ids.add(id);
      }
    }
  }
  return ids;
}

/**
 * Read one installed extension: its manifest, its MCP server as a service
 * through the same MCP parser the project scan uses, and its origin record.
 */
function readInstalledExtension(
  claudeDesktopDir,
  id,
  installation,
  blocklistIds,
  options,
) {
  const extensionDir = join(claudeDesktopDir, "Claude Extensions", id);
  const manifestPath = join(extensionDir, "manifest.json");
  const manifest = readBoundedJson(manifestPath, 1024 * 1024);
  const name =
    `${manifest?.name ?? ""}`.trim() ||
    (id.startsWith(ANTHROPIC_ID_PREFIX)
      ? id.slice(ANTHROPIC_ID_PREFIX.length)
      : id.startsWith(GITHUB_ID_PREFIX)
        ? id.slice(GITHUB_ID_PREFIX.length).split(".").pop() || id
        : id);

  let origin;
  let marketplaceSource;
  if (id.startsWith(ANTHROPIC_ID_PREFIX)) {
    // Directory entries built by Anthropic and installed from its registry
    // (source: "registry" in extensions-installations.json). The id prefix
    // rule is observed, not documented, so the evidence stays
    // path-convention until Anthropic documents it.
    origin =
      `${installation?.source ?? ""}`.toLowerCase() === "registry"
        ? AGENT_ORIGINS.VENDOR_MARKETPLACE
        : AGENT_ORIGINS.USER_LOCAL;
  } else if (id.startsWith(GITHUB_ID_PREFIX)) {
    // Directory entries sourced from GitHub: ant.dir.gh.<owner>.<name>.
    // Anthropic's own and third-party ones are listed by the vendor client
    // alike, so both are vendor-listed-third-party.
    const segments = id.slice(GITHUB_ID_PREFIX.length).split(".");
    const owner = segments.slice(0, -1).join(".");
    origin = AGENT_ORIGINS.VENDOR_LISTED_THIRD_PARTY;
    if (owner) {
      marketplaceSource = `github:${owner}/${segments[segments.length - 1]}`;
    }
  } else {
    // An id without the ant.dir. prefix is presumably a side-loaded .mcpb.
    origin = AGENT_ORIGINS.USER_LOCAL;
  }

  const record = {
    harness: ["claude-desktop"],
    pluginName: name,
    origin,
    installScope: "user",
    evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
    marketplaceSource,
  };
  const properties = [...originPropertyList(record)];

  // The signature status of the installed copy, as the installation record
  // reports it. Never the hash or the certificate fingerprint.
  const reportedStatus = `${installation?.signatureInfo?.status ?? ""}`
    .trim()
    .toLowerCase();
  if (reportedStatus) {
    properties.push({
      name: "cdx:mcpb:signatureStatus",
      value: SIGNATURE_STATUSES.has(reportedStatus)
        ? reportedStatus
        : "unknown",
    });
  }
  if (blocklistIds.has(id)) {
    properties.push({ name: "cdx:agent:blocklisted", value: "true" });
  }

  const component = {
    "bom-ref": urnRef("extension", "claude-desktop", name, installTag(id)),
    name,
    properties,
    type: "application",
    version:
      `${installation?.version ?? ""}`.trim() ||
      `${manifest?.version ?? ""}`.trim() ||
      undefined,
  };
  // The path-convention evidence does not establish who published the
  // extension, so the manifest's author stays a declared name.
  applyDeclaredIdentity(component, record, {
    authorName: declaredAuthorName(manifest?.author),
  });

  const services = [];
  const contentRefs = [];
  if (manifest) {
    const mcp = readMcpServices(
      manifestPath,
      extensionDir,
      record,
      options,
      installTag(id),
    );
    services.push(...mcp.services);
    contentRefs.push(...mcp.refs);
  }

  return {
    component,
    services,
    record,
    extensionDir,
    contentRefs,
  };
}

/**
 * Read the Anthropic-managed skills plugin under
 * local-agent-mode-sessions/skills-plugin/. The organisation and user UUID
 * segments of the path are never emitted; the walk reads only the fixed
 * plugin name and the skill folders under it.
 */
function readManagedSkills(claudeDesktopDir) {
  const sessionsDir = join(
    claudeDesktopDir,
    "local-agent-mode-sessions",
    "skills-plugin",
  );
  const components = [];
  for (const orgDir of listNames(sessionsDir, { dirsOnly: true })) {
    const orgPath = join(sessionsDir, orgDir);
    for (const userDir of listNames(orgPath, { dirsOnly: true })) {
      const pluginPath = join(orgPath, userDir);
      const manifest = readBoundedJson(
        join(pluginPath, "manifest.json"),
        512 * 1024,
      );
      // The plugin is Anthropic's only when its manifest says so; a folder
      // without a manifest, or with another name, is not reported as bundled.
      const pluginName = `${manifest?.name ?? ""}`.trim();
      if (pluginName !== "anthropic-skills") {
        continue;
      }
      const tag = installTag(pluginPath);
      const record = {
        harness: ["claude-desktop"],
        pluginName,
        origin: AGENT_ORIGINS.BUNDLED,
        evidence: AGENT_ORIGIN_EVIDENCE.PATH_CONVENTION,
      };
      const refs = [];
      for (const skillName of listNames(join(pluginPath, "skills"), {
        dirsOnly: true,
      })) {
        const skillFile = join(pluginPath, "skills", skillName, "SKILL.md");
        const raw = readBoundedText(skillFile, 512 * 1024);
        if (raw === undefined) {
          continue;
        }
        const ref = urnRef("bundled-skill", "claude-desktop", tag, skillName);
        components.push({
          "bom-ref": ref,
          name: frontmatterName(raw) || skillName,
          properties: [
            { name: "cdx:file:kind", value: "skill-file" },
            ...originPropertyList(record),
            ...skillContentHashProperties(skillFile),
          ],
          type: "file",
          version: undefined,
        });
        refs.push(ref);
      }
      if (refs.length) {
        components.push({
          "bom-ref": urnRef(
            "bundled-plugin",
            "claude-desktop",
            pluginName,
            tag,
          ),
          name: pluginName,
          properties: [
            { name: "cdx:file:kind", value: "agent-plugin" },
            ...originPropertyList(record),
          ],
          type: "application",
          version: `${manifest?.version ?? ""}`.trim() || undefined,
        });
      }
    }
  }
  return components;
}

/**
 * Read the Claude Desktop extension state into the shared harness registry
 * shape.
 *
 * @param {Object} harnessDirs Resolved harness directories
 * @param {Object} [options] Scan options
 * @returns {Object} The registry state of the harness
 */
export function readClaudeDesktopRegistry(harnessDirs, options = {}) {
  const claudeDesktopDir = harnessDirs.claudeDesktopDir;
  const records = [];
  const components = [];
  const services = [];
  const dependencies = [];
  const policy = {};
  let extensionCount = 0;

  // The extensions layout has been confirmed on macOS only (the Windows
  // location is documented for the config file but not observed for the
  // extensions folder); until it is, the reader walks the macOS location.
  const darwin = options.platform ? options.platform === "darwin" : isMac;
  if (!darwin) {
    return {
      harness: "claude-desktop",
      records,
      components,
      services,
      dependencies,
      policy,
      counts: {},
    };
  }
  if (!safeExistsSync(claudeDesktopDir)) {
    return {
      harness: "claude-desktop",
      records,
      components,
      services,
      dependencies,
      policy,
      counts: {},
    };
  }

  const blocklistIds = readBlocklistIds(claudeDesktopDir);
  const installations = readBoundedJson(
    join(claudeDesktopDir, "extensions-installations.json"),
    MAX_INSTALLATIONS_BYTES,
  );
  const installationFor = (id) =>
    installations && typeof installations === "object"
      ? installations[id]
      : undefined;

  const extensionsDir = join(claudeDesktopDir, "Claude Extensions");
  for (const id of listNames(extensionsDir, { dirsOnly: true })) {
    const extensionDir = join(extensionsDir, id);
    extensionCount += 1;
    const installation = installationFor(id);
    if (
      installation === undefined &&
      safeExistsSync(join(claudeDesktopDir, "extensions-installations.json"))
    ) {
      // An extension folder without an installation record: the manifest on
      // disk still describes it, so it is read with no installation facts.
      thoughtLog(`Reading extension ${id} without an installation record.`);
    }
    const {
      component,
      services: extensionServices,
      record,
      contentRefs,
    } = readInstalledExtension(
      claudeDesktopDir,
      id,
      installation,
      blocklistIds,
      options,
    );
    records.push({ pathPrefix: extensionDir, record });
    components.push(component);
    services.push(...extensionServices);
    if (contentRefs.length) {
      dependencies.push({
        ref: component["bom-ref"],
        dependsOn: contentRefs.sort(),
      });
    }
  }
  if (
    installations === undefined &&
    safeExistsSync(join(claudeDesktopDir, "extensions-installations.json"))
  ) {
    thoughtLog(
      "Skipping a malformed Claude Desktop extensions-installations.json.",
    );
  }

  components.push(...readManagedSkills(claudeDesktopDir));

  return {
    harness: "claude-desktop",
    records,
    components,
    services,
    dependencies,
    policy,
    counts: { extensionCount },
  };
}
