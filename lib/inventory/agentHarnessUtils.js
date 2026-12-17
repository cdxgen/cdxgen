import { createHash } from "node:crypto";
import { opendirSync, realpathSync } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";

import { readEnvironmentVariable } from "../core/activity.js";
import { readUserFileText } from "../core/boundedFile.js";
import { thoughtLog } from "../core/logger.js";
import { sanitizeBomPropertyValue } from "../core/propertySanitizer.js";
import { parse as loadYaml } from "../core/yaml.js";
import {
  AGENT_ORIGIN_PROPERTY_NAMES,
  AGENT_ORIGINS,
  agentOriginProperties,
  readBoundedJson,
  skillContentHashProperties,
} from "./agentOrigin.js";
import { mcpConfigParser } from "./mcpConfigParser.js";
import { sanitizeMcpRefToken } from "./mcpDiscovery.js";
import { tryBuildPurl } from "./purl.js";

/**
 * Helpers shared by the harness registry readers: bounded reads, the bom-ref
 * and child-component shapes of a plugin's contents, and the hook manifest
 * reading that keeps command strings out of the BOM.
 */

// Largest registry or content file read. Registry files grow with the number
// of plugins only, so a few megabytes are generous.
export const MAX_REGISTRY_JSON_BYTES = 8 * 1024 * 1024;

/**
 * Read a text file of bounded size, or undefined.
 *
 * @param {string} filePath Absolute path
 * @param {number} [maxBytes] Size limit
 * @returns {string|undefined} File text
 */
export function readBoundedText(filePath, maxBytes = MAX_REGISTRY_JSON_BYTES) {
  try {
    const raw = readUserFileText(filePath, maxBytes);
    return typeof raw === "string" ? raw : undefined;
  } catch {
    return undefined;
  }
}

// Most entries of one directory listing. A plugin cache or extension folder
// holds a few dozen entries; the cap only bounds a hostile or runaway folder.
export const MAX_LISTED_ENTRIES = 4096;

/**
 * List the entries of a directory, or an empty list when it is missing or
 * unreadable. The listing is capped at MAX_LISTED_ENTRIES and leaves out
 * symbolic links, so a plugin folder cannot point a walk at another place.
 *
 * @param {string} dirPath Directory to list
 * @param {Object} [listOptions] Listing options
 * @param {boolean} [listOptions.dirsOnly] Keep directories only
 * @returns {string[]} Entry names, sorted
 */
export function listNames(dirPath, listOptions = {}) {
  const names = [];
  let dir;
  try {
    dir = opendirSync(dirPath);
    let entry = dir.readSync();
    while (entry && names.length < MAX_LISTED_ENTRIES) {
      if (
        !entry.isSymbolicLink() &&
        (!listOptions.dirsOnly || entry.isDirectory())
      ) {
        names.push(entry.name);
      }
      entry = dir.readSync();
    }
  } catch {
    // A missing or unreadable folder lists as empty.
  } finally {
    try {
      dir?.closeSync();
    } catch {
      // already closed
    }
  }
  return names.sort();
}

/**
 * A folder under one of the Windows machine-wide roots, resolved from the
 * environment like Codex's %ProgramData% location rather than a hard-coded
 * drive.
 *
 * @param {"ProgramData"|"ProgramFiles"} variable Root variable
 * @param {...string} segments Path under the root
 * @returns {string} The folder
 */
export function windowsMachineDir(variable, ...segments) {
  const fallback =
    variable === "ProgramFiles" ? "C:\\Program Files" : "C:\\ProgramData";
  return join(readEnvironmentVariable(variable) || fallback, ...segments);
}

/**
 * A short, stable tag of an install location and scope, for bom-refs: two
 * installs of one plugin (two scopes, two versions, two projects) get
 * different refs.
 *
 * @param {...string} parts Values that tell the installs apart
 * @returns {string} Eight hex characters
 */
export function installTag(...parts) {
  return createHash("sha256")
    .update(parts.map((part) => `${part ?? ""}`).join("\u0000"))
    .digest("hex")
    .slice(0, 8);
}

// The real location of a path, or of its deepest existing ancestor with the
// rest appended, so a path that is not on disk yet still compares correctly.
function canonicalPath(target) {
  let existing = resolve(target);
  const rest = [];
  for (;;) {
    try {
      return join(realpathSync(existing), ...rest.reverse());
    } catch {
      const parent = dirname(existing);
      if (parent === existing) {
        return resolve(target);
      }
      rest.push(basename(existing));
      existing = parent;
    }
  }
}

/**
 * Whether a path lies strictly inside a directory, after symbolic links are
 * resolved. A record that names a location outside the harness's own folders
 * is not trusted.
 *
 * @param {string} candidate Path to check
 * @param {string} rootDir Directory it must lie inside
 * @returns {boolean} True when the path is inside the directory
 */
export function isPathInside(candidate, rootDir) {
  if (typeof candidate !== "string" || !candidate || !rootDir) {
    return false;
  }
  const rel = relative(canonicalPath(rootDir), canonicalPath(candidate));
  return (
    rel !== "" &&
    rel !== ".." &&
    !rel.startsWith(`..${sep}`) &&
    !rel.startsWith("/") &&
    !/^[A-Za-z]:/u.test(rel)
  );
}

// Names of the origin vocabulary a child component is stamped with again,
// so a property from an earlier stamp never survives next to the new one.
const ORIGIN_VOCABULARY_NAMES = new Set([
  ...Object.values(AGENT_ORIGIN_PROPERTY_NAMES),
  "cdx:agent:publisherDeclared",
  "cdx:agent:installed",
  "cdx:agent:bundledMismatch",
  "cdx:agent:verifiedAgainst",
  "cdx:agent:contentHash",
  "cdx:skill:shadowsBundled",
]);

/**
 * Remove the origin vocabulary from a property list.
 *
 * @param {Object[]} properties Property list
 * @returns {Object[]} The properties that are not origin vocabulary
 */
export function withoutOriginProperties(properties) {
  return (properties || []).filter(
    (property) => !ORIGIN_VOCABULARY_NAMES.has(property?.name),
  );
}

/**
 * Read a JSON object file of bounded size. The reader of the shared
 * classifier does the work, so every harness reader applies one limit.
 *
 * @param {string} filePath Path to read
 * @param {number} [maxBytes] Size limit
 * @returns {Object|undefined} Parsed object
 */
export function readJsonObject(filePath, maxBytes = MAX_REGISTRY_JSON_BYTES) {
  return readBoundedJson(filePath, maxBytes);
}

/**
 * Read the listing of a marketplace directory from the first of the given
 * relative locations that parses.
 *
 * @param {string} marketplacePath Marketplace directory
 * @param {string} name Marketplace name, for the log line
 * @param {string[][]} listingLocations Path segments of the candidate
 *   listing files, tried in order
 * @returns {{ name: string, listingPath: string|undefined, listing: Object|undefined }}
 *   The marketplace record
 */
export function readMarketplaceListing(
  marketplacePath,
  name,
  listingLocations,
) {
  for (const segments of listingLocations) {
    const listingPath = join(marketplacePath, ...segments);
    const raw = readBoundedText(listingPath, 4 * 1024 * 1024);
    if (raw === undefined) {
      continue;
    }
    try {
      const listing = JSON.parse(raw);
      if (listing && typeof listing === "object" && !Array.isArray(listing)) {
        return { name, listingPath, listing };
      }
    } catch {
      thoughtLog(`Skipping an unreadable marketplace listing for ${name}.`);
    }
  }
  return { name, listingPath: undefined, listing: undefined };
}

/**
 * Split an npm name into the scope namespace and the plain name, as cdx-purl
 * expects them: "@scope/pkg" becomes ["@scope", "pkg"].
 *
 * @param {string} name npm package name
 * @returns {[string|undefined, string]} Namespace and name
 */
export function splitNpmName(name) {
  const slash = name.indexOf("/");
  if (name.startsWith("@") && slash > 0) {
    return [name.slice(0, slash), name.slice(slash + 1)];
  }
  return [undefined, name];
}

/**
 * The npm purl of a package.
 *
 * @param {string} name npm package name
 * @param {string} [version] Package version
 * @returns {string|undefined} The purl, or undefined when the name cannot
 *   form one
 */
export function npmPurl(name, version) {
  if (!name) {
    return undefined;
  }
  const [namespace, plainName] = splitNpmName(name);
  return (
    tryBuildPurl({
      type: "npm",
      namespace,
      name: plainName,
      version: version || undefined,
    }) || undefined
  );
}

// The owner and repository of a GitHub URL, read by splitting it.
function githubOwnerAndRepo(url) {
  let parsed;
  try {
    parsed = new URL(`${url ?? ""}`);
  } catch {
    return undefined;
  }
  if (
    !["http:", "https:"].includes(parsed.protocol) ||
    parsed.hostname.toLowerCase() !== "github.com"
  ) {
    return undefined;
  }
  const [owner, repository] = parsed.pathname.split("/").filter(Boolean);
  if (!owner || !repository) {
    return undefined;
  }
  const name = repository.endsWith(".git")
    ? repository.slice(0, -".git".length)
    : repository;
  return name ? { owner, name } : undefined;
}

/**
 * Whether a reduced marketplace source (`github:owner/repo` or
 * `git:github.com/owner/repo`) names a repository of the given GitHub
 * organisation.
 *
 * @param {string|undefined} reducedSource Source from
 *   reduceMarketplaceSource()
 * @param {string} org GitHub organisation name
 * @returns {boolean} True when the source is under the organisation
 */
export function isGithubOrgSource(reducedSource, org) {
  const text = `${reducedSource ?? ""}`.toLowerCase();
  const wanted = org.toLowerCase();
  return (
    text.startsWith(`github:${wanted}/`) ||
    text.startsWith(`git:github.com/${wanted}/`)
  );
}

/**
 * A purl for a git-sourced plugin entry that pins a 40-hex commit. Other
 * sources have no pinned coordinate and get no purl.
 *
 * @param {Object} source Entry source object
 * @returns {string|undefined} The purl, or undefined
 */
export function purlForGitSource(source) {
  if (!source || typeof source !== "object") {
    return undefined;
  }
  const sha = `${source.sha ?? ""}`.toLowerCase();
  if (!/^[0-9a-f]{40}$/u.test(sha)) {
    return undefined;
  }
  const repository = githubOwnerAndRepo(source.url);
  if (!repository) {
    return undefined;
  }
  return (
    tryBuildPurl({
      type: "github",
      namespace: repository.owner,
      name: repository.name,
      version: sha,
      subpath: source.path || undefined,
    }) || undefined
  );
}

/**
 * A purl for a plugin whose marketplace entry names an npm package, or pins
 * a 40-hex commit of a GitHub repository.
 *
 * @param {Object} source Entry source object
 * @param {string} [version] Version to use for an npm source that names none
 * @returns {string|undefined} The purl, or undefined
 */
export function purlForSource(source, version) {
  if (!source || typeof source !== "object") {
    return undefined;
  }
  const kind = `${source.source ?? source.type ?? ""}`.toLowerCase();
  if (kind === "npm") {
    const name = `${source.package ?? source.name ?? ""}`.trim();
    return name
      ? npmPurl(name, `${source.version ?? version ?? ""}`.trim() || undefined)
      : undefined;
  }
  return purlForGitSource(source);
}

/**
 * A declared identity from a manifest: a plain string name, cut and passed
 * through the BOM sanitizer. An object, an array or an empty string gives
 * undefined, so a malformed manifest never reaches a component as a
 * non-string name.
 *
 * @param {unknown} value A declared name
 * @returns {string|undefined} The name, or undefined
 */
export function declaredName(value) {
  if (typeof value !== "string") {
    return undefined;
  }
  // Control characters make a name a vehicle for hidden text.
  let text = "";
  for (const character of value.trim().slice(0, 128)) {
    const code = character.codePointAt(0);
    text += code < 0x20 || (code >= 0x7f && code < 0xa0) ? " " : character;
  }
  text = text.trim();
  if (!text) {
    return undefined;
  }
  const sanitized = sanitizeBomPropertyValue(
    "cdx:agent:publisherDeclared",
    text,
  );
  return typeof sanitized === "string" && sanitized ? sanitized : undefined;
}

/**
 * The name of an `author` field, which a manifest writes as a string or as
 * an object with a `name`.
 *
 * @param {unknown} author The author value
 * @returns {string|undefined} The declared name, or undefined
 */
export function declaredAuthorName(author) {
  return declaredName(typeof author === "string" ? author : author?.name);
}

/**
 * Put a publisher's declared identity on a component. The `supplier` and
 * `authors` fields carry it only for a vendor marketplace whose origin
 * rests on more than a path convention, such as a registry record that
 * names the vendor's own source; for every other origin the name a manifest declares is not evidence of who
 * published the plugin, so it goes into `cdx:agent:publisherDeclared`
 * instead and no supplier is set.
 *
 * @param {Object} component Component, modified in place
 * @param {Object} record The origin record of the component
 * @param {Object} declared Declared identity
 * @param {string} [declared.ownerName] Marketplace owner name
 * @param {string} [declared.authorName] Plugin or extension author name
 */
export function applyDeclaredIdentity(component, record, declared = {}) {
  const { ownerName, authorName } = declared;
  const name = authorName || ownerName;
  if (!name) {
    return;
  }
  // Evidence that rests on a path alone does not establish the vendor.
  const evidence = `${record?.evidence ?? ""}`
    .split(",")
    .filter((item) => item && item !== "path-convention");
  if (record?.origin === AGENT_ORIGINS.VENDOR_MARKETPLACE && evidence.length) {
    if (ownerName) {
      component.supplier = { name: ownerName };
    }
    if (authorName) {
      component.authors = [{ name: authorName }];
    }
  }
  component.properties = component.properties || [];
  component.properties.push({
    name: "cdx:agent:publisherDeclared",
    value: name,
  });
}

/**
 * Read the MCP servers of one config file through the project scan's
 * parser, so the argument and credential redaction applies, and stamp each
 * service with the origin record of the artifact that ships it.
 *
 * @param {string} configPath Config or manifest file
 * @param {string} rootDir Root the file must stay inside
 * @param {Object} record Origin record of the shipping artifact
 * @param {Object} options Scan options
 * @param {string} [tag] Install tag appended to each service ref, so the
 *   same server shipped by two installs stays two services
 * @returns {{ services: Object[], refs: string[] }} The services and their
 *   bom-refs
 */
export function readMcpServices(configPath, rootDir, record, options, tag) {
  let parsed;
  try {
    parsed = mcpConfigParser.parse([configPath], options, { rootDir });
  } catch (err) {
    thoughtLog(
      `Skipping an unreadable MCP config of an agent plugin: ${err?.message || err}`,
    );
    return { services: [], refs: [] };
  }
  const services = [];
  const refs = [];
  for (const service of parsed?.services || []) {
    const ref = tag ? `${service["bom-ref"]}:${tag}` : service["bom-ref"];
    services.push({
      ...service,
      "bom-ref": ref,
      properties: [
        ...withoutOriginProperties(service.properties),
        ...originPropertyList(record),
      ],
    });
    refs.push(ref);
  }
  return { services, refs };
}

/**
 * A urn bom-ref with every part reduced to a safe token.
 *
 * @param {...string} parts Reference parts
 * @returns {string} The bom-ref
 */
export function urnRef(...parts) {
  return `urn:agent:${parts
    .map((part) => sanitizeMcpRefToken(String(part)))
    .join(":")}`;
}

/**
 * The `name` of a SKILL.md or agent markdown frontmatter.
 *
 * @param {string} raw File text
 * @returns {string|undefined} The name, or undefined
 */
export function frontmatterName(raw) {
  const text = `${raw || ""}`.trim();
  const match = text.match(/^---[ \t]*\r?\n([\s\S]*?)\n---/u);
  if (!match) {
    return undefined;
  }
  try {
    const metadata = loadYaml(match[1]);
    const name = `${metadata?.name ?? ""}`.trim();
    return name || undefined;
  } catch {
    return undefined;
  }
}

/**
 * The cdx:agent:* property list of an origin record.
 *
 * @param {Object} record Origin record
 * @returns {Object[]} Properties
 */
export function originPropertyList(record) {
  return agentOriginProperties(record);
}

// Hook event names of the Claude Code and Codex hook schema, kept as an
// allowlist so a crafted hooks.json cannot smuggle text into the BOM through
// an event name. Codex shares the Claude Code hook events; an unknown event
// is counted, not copied.
const HOOK_EVENTS = new Set([
  "PreToolUse",
  "PostToolUse",
  "UserPromptSubmit",
  "Notification",
  "Stop",
  "SubagentStop",
  "PreCompact",
  "SessionStart",
  "SessionEnd",
]);

// Hook types and the matcher characters a plain tool selector uses. Anything
// else stays a count.
const HOOK_TYPES = new Set(["command", "prompt", "agent"]);
const MATCHER_SAFE = /^[A-Za-z0-9_.:,|*-]{1,64}$/u;

/**
 * Summarize a hooks.json manifest into the properties a hook file component
 * carries: counts, allowlisted event names, plain tool-name matchers and
 * allowlisted hook types. The command strings are never read into a
 * property.
 *
 * @param {string} raw hooks.json text
 * @returns {Object[]} Property list without the origin properties
 */
export function hookSummaryProperties(raw) {
  let manifest;
  try {
    manifest = JSON.parse(raw);
  } catch {
    return [
      { name: "cdx:file:kind", value: "hook-file" },
      { name: "cdx:agent:hookCount", value: "0" },
    ];
  }
  const hookMap =
    manifest?.hooks && typeof manifest.hooks === "object"
      ? manifest.hooks
      : manifest && typeof manifest === "object"
        ? manifest
        : undefined;
  const events = [];
  const matchers = [];
  const types = new Set();
  let hookCount = 0;
  if (hookMap && typeof hookMap === "object") {
    for (const [eventName, entries] of Object.entries(hookMap)) {
      if (!Array.isArray(entries)) {
        continue;
      }
      if (HOOK_EVENTS.has(eventName)) {
        events.push(eventName);
      }
      for (const entry of entries) {
        if (!entry || typeof entry !== "object") {
          continue;
        }
        hookCount += 1;
        const matcher = `${entry.matcher ?? ""}`.trim();
        if (matcher && MATCHER_SAFE.test(matcher)) {
          matchers.push(matcher);
        }
        for (const hook of Array.isArray(entry.hooks) ? entry.hooks : []) {
          const hookType = `${hook?.type ?? ""}`.toLowerCase();
          if (HOOK_TYPES.has(hookType)) {
            types.add(hookType);
          }
        }
      }
    }
  }
  const properties = [
    { name: "cdx:file:kind", value: "hook-file" },
    { name: "cdx:agent:hookCount", value: String(hookCount) },
  ];
  if (events.length) {
    properties.push({
      name: "cdx:agent:hookEvents",
      value: [...new Set(events)].sort().join(","),
    });
  }
  if (matchers.length) {
    properties.push({
      name: "cdx:agent:hookMatchers",
      value: [...new Set(matchers)].sort().join(","),
    });
  }
  if (types.size) {
    properties.push({
      name: "cdx:agent:hookActionTypes",
      value: [...types].sort().join(","),
    });
  }
  return properties;
}

/**
 * Read one installed plugin copy: the skills, agents, commands, hooks, MCP
 * servers and apps it ships, each as a child component of the plugin, and
 * the refs that hang them from it. MCP servers go through the same parser as
 * a project .mcp.json, so the argument and credential redaction of the
 * project scan applies.
 *
 * @param {string} installPath Installed copy of the plugin
 * @param {Object} record The plugin's origin record, carried onto every
 *   child
 * @param {Object} options Scan options, passed to the MCP parser
 * @param {Object} [shapes] What this harness's plugins can ship
 * @param {Object} [shapes.lspServers] LSP server map from the plugin
 *   manifest, counted without their commands
 * @param {boolean} [shapes.apps] Whether to read `.app.json` app manifests
 * @returns {{ components: Object[], services: Object[], contentRefs: string[] }}
 *   The plugin's children
 */
export function readPluginContents(installPath, record, options, shapes = {}) {
  const components = [];
  const services = [];
  const contentRefs = [];
  // Two installs of one plugin (versions, scopes, projects) ship the same
  // file names, so every ref carries the tag of its install.
  const tag = installTag(installPath, record.installScope);

  // Skills.
  const skillsDir = join(installPath, "skills");
  for (const name of listNames(skillsDir, { dirsOnly: true })) {
    const skillFile = join(skillsDir, name, "SKILL.md");
    const raw = readBoundedText(skillFile, 512 * 1024);
    if (raw === undefined) {
      continue;
    }
    const ref = urnRef(
      "skill",
      record.marketplace || "",
      record.pluginName || "",
      tag,
      name,
    );
    components.push({
      "bom-ref": ref,
      name: frontmatterName(raw) || name,
      properties: [
        { name: "cdx:file:kind", value: "skill-file" },
        ...originPropertyList(record),
        ...skillContentHashProperties(skillFile),
      ],
      type: "file",
      version: undefined,
    });
    contentRefs.push(ref);
  }

  // Subagents and commands.
  for (const [dirName, kind] of [
    ["agents", "agent-definition"],
    ["commands", "custom-command"],
  ]) {
    const dirPath = join(installPath, dirName);
    for (const name of listNames(dirPath)) {
      if (!name.endsWith(".md")) {
        continue;
      }
      const raw = readBoundedText(join(dirPath, name), 512 * 1024);
      if (raw === undefined) {
        continue;
      }
      const ref = urnRef(
        kind,
        record.marketplace || "",
        record.pluginName || "",
        tag,
        name,
      );
      components.push({
        "bom-ref": ref,
        name: frontmatterName(raw) || basename(name, ".md"),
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

  // Hooks.
  const hooksPath = join(installPath, "hooks", "hooks.json");
  const hooksRaw = readBoundedText(hooksPath, 512 * 1024);
  if (hooksRaw !== undefined) {
    const ref = urnRef(
      "hooks",
      record.marketplace || "",
      record.pluginName || "",
      tag,
      "hooks.json",
    );
    components.push({
      "bom-ref": ref,
      name: "hooks.json",
      properties: [
        ...hookSummaryProperties(hooksRaw),
        ...originPropertyList(record),
      ],
      type: "file",
      version: undefined,
    });
    contentRefs.push(ref);
  }

  // MCP servers.
  const mcp = readMcpServices(
    join(installPath, ".mcp.json"),
    installPath,
    record,
    options,
    tag,
  );
  services.push(...mcp.services);
  contentRefs.push(...mcp.refs);

  // Apps, where the harness ships them (Codex `.app.json`).
  if (shapes.apps) {
    const appPath = join(installPath, ".app.json");
    const appRaw = readBoundedText(appPath, 512 * 1024);
    if (appRaw !== undefined) {
      let app;
      try {
        app = JSON.parse(appRaw);
      } catch {
        app = undefined;
      }
      const appName = `${app?.name ?? ""}`.trim() || record.pluginName || "app";
      const ref = urnRef(
        "app",
        record.marketplace || "",
        record.pluginName || "",
        tag,
        appName,
      );
      components.push({
        "bom-ref": ref,
        name: appName,
        properties: [
          { name: "cdx:file:kind", value: "app" },
          ...originPropertyList(record),
        ],
        type: "application",
        version: `${app?.version ?? ""}`.trim() || undefined,
      });
      contentRefs.push(ref);
    }
  }

  // LSP servers are counted; their commands stay out of the BOM.
  const lspServers = shapes.lspServers;
  if (
    lspServers &&
    typeof lspServers === "object" &&
    !Array.isArray(lspServers)
  ) {
    for (const name of Object.keys(lspServers)) {
      const ref = urnRef(
        "lsp",
        record.marketplace || "",
        record.pluginName || "",
        tag,
        name,
      );
      components.push({
        "bom-ref": ref,
        name,
        properties: [
          { name: "cdx:file:kind", value: "lsp-server" },
          ...originPropertyList(record),
        ],
        type: "application",
        version: undefined,
      });
      contentRefs.push(ref);
    }
  }

  return { components, services, contentRefs };
}
