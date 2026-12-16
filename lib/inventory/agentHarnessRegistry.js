import { readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

import { thoughtLog } from "../core/logger.js";
import { readBoundedText } from "./agentHarnessUtils.js";
import {
  addAgentOriginProperties,
  classifyAgentArtifactOrigin,
  resolveHarnessDirs,
} from "./agentOrigin.js";
import { readClaudeCodeRegistry } from "./claudeCodeRegistry.js";
import { readClaudeDesktopRegistry } from "./claudeDesktopExtensions.js";
import { readCodexRegistry } from "./codexRegistry.js";
import { readCopilotRegistry } from "./copilotRegistry.js";
import { readGeminiRegistry } from "./geminiExtensions.js";
import { readOpencodeRegistry } from "./opencodeRegistry.js";

/**
 * The parsed state of the harness registries, built once per scan.
 *
 * Each harness reader reports install records keyed by the install path they
 * cover, so a file found under a plugin's install directory is matched to
 * that plugin's origin record by path prefix, plus the components, services
 * and dependency edges that describe the plugins and their contents. A
 * reader that fails reports through thoughtLog and is skipped; a registry
 * problem is never fatal to the scan.
 *
 * @param {string} [homeDir] Home directory the registries are read from
 * @param {Object} [options] Scan options
 * @returns {{ harnessDirs: Object, records: Object[], inventories: Object }}
 *   The shared registry state
 */
export function loadHarnessRegistries(homeDir, options = {}) {
  const harnessDirs = resolveHarnessDirs(homeDir || options?.home, options);
  const registry = { harnessDirs, records: [], inventories: {} };
  const readers = [
    readClaudeCodeRegistry,
    readClaudeDesktopRegistry,
    readCodexRegistry,
    readGeminiRegistry,
    readOpencodeRegistry,
    readCopilotRegistry,
    // The Copilot CLI installed-plugins folder, the Cursor plugin cache and
    // the Kiro powers install path are not read: none of the three layouts
    // has been confirmed on an installed copy, and until it is, nothing is
    // emitted rather than guessed (cdxgen/cdxgen#5080).
  ];
  for (const reader of readers) {
    let result;
    try {
      result = reader(harnessDirs, options);
    } catch (err) {
      thoughtLog(
        `Unable to read the ${reader.name || "harness"} registry: ${err?.message || err}`,
      );
      continue;
    }
    if (!result) {
      continue;
    }
    if (Array.isArray(result.records)) {
      registry.records.push(...result.records);
    }
    registry.inventories[result.harness] = result;
  }
  return registry;
}

// The home skill folders more than one harness reads. A skill found there is
// one component named by every harness whose loader would pick it up, and it
// hangs from each of those harness components. The per-harness readers cover
// the folders only one harness reads.
const SHARED_HOME_SKILL_ROOTS = [[".agents", "skills"]];

// A harness key of the origin vocabulary is not always the host scan's tool
// key, so the attachment maps the few that differ.
const HARNESS_TOOL_KEYS = new Map([["copilot", "copilot-cli"]]);

function sharedHomeSkillComponents(harnessDirs, context) {
  const components = [];
  for (const parts of SHARED_HOME_SKILL_ROOTS) {
    const root = join(harnessDirs.home, ...parts);
    let names = [];
    try {
      names = readdirSync(root, { withFileTypes: true })
        .filter((entry) => entry.isDirectory())
        .map((entry) => entry.name);
    } catch {
      continue;
    }
    for (const name of names) {
      const skillFile = join(root, name, "SKILL.md");
      const raw = readBoundedText(skillFile, 512 * 1024);
      if (raw === undefined) {
        continue;
      }
      const record = classifyAgentArtifactOrigin(skillFile, context);
      const properties = [{ name: "cdx:file:kind", value: "skill-file" }];
      addAgentOriginProperties(properties, skillFile, context);
      components.push({
        "bom-ref": `urn:agent:user-skill:shared:${name}`,
        name,
        properties,
        type: "file",
        version: undefined,
        // The harnesses whose loader would read the skill, for attachment.
        _harnesses: record.harness,
      });
    }
  }
  return components;
}

function harnessRefForTool(components, tool) {
  for (const component of components || []) {
    const toolProperty = (component.properties || []).find(
      (property) => property.name === "cdx:agentic:tool",
    );
    if (toolProperty?.value === tool) {
      return component["bom-ref"];
    }
  }
  return undefined;
}

function mergeDependencyEdges(edges, newEdges) {
  const byRef = new Map();
  for (const edge of [...(edges || []), ...(newEdges || [])]) {
    if (!edge?.ref) {
      continue;
    }
    const existing = byRef.get(edge.ref);
    if (!existing) {
      byRef.set(edge.ref, new Set(edge.dependsOn || []));
      continue;
    }
    for (const ref of edge.dependsOn || []) {
      existing.add(ref);
    }
  }
  return [...byRef.entries()].map(([ref, dependsOn]) => ({
    ref,
    ...(dependsOn.size ? { dependsOn: [...dependsOn].sort() } : {}),
  }));
}

function setOrReplaceProperty(properties, name, value) {
  const existing = properties.find((property) => property.name === name);
  if (existing) {
    existing.value = String(value);
    return;
  }
  properties.push({ name, value: String(value) });
}

/**
 * Attach the harness registries' inventory to a host-scan result: the
 * plugins and their contents become components and services depending from
 * the harness component the host scan already emitted, the managed policy
 * facts land on that component, and the structural counts are replaced by
 * what the registries record.
 *
 * The classifiers and readers live in lib/inventory, and lib/helpers cannot
 * import them at the same layer, so the host scan calls this after
 * collectAgenticTools() instead of the discovery helpers calling down.
 *
 * @param {{ components: Object[], services: Object[], dependencies: Object[] }} inventory
 *   Host-scan inventory, modified in place
 * @param {Object} [options] Scan options
 * @returns {Object} The registry state that was applied
 */
export function attachHarnessInventory(inventory, options = {}) {
  const home = options?.home || homedir();
  // The version each harness component carries dates the bundled content:
  // a mismatch is only flagged when the catalog covers this version, so a
  // release newer than the catalog stays unflagged. The versions are read
  // before the registries so the readers classify bundled content with
  // them, not after the fact.
  const harnessVersions = {};
  for (const component of inventory?.components || []) {
    const toolProperty = (component.properties || []).find(
      (property) => property.name === "cdx:agentic:tool",
    )?.value;
    if (toolProperty && component.version) {
      harnessVersions[toolProperty] = component.version;
    }
  }
  const registry = loadHarnessRegistries(home, {
    ...options,
    harnessVersions,
  });
  registry.harnessVersions = harnessVersions;
  if (!inventory || !Array.isArray(inventory.components)) {
    return registry;
  }
  const newDependencies = [];
  // Skills of the shared home folders, one component per skill, attached to
  // every harness component whose loader reads them.
  const sharedSkills = sharedHomeSkillComponents(registry.harnessDirs, {
    scanKind: "host",
    homeDir: home,
    harnessDirs: registry.harnessDirs,
  });
  for (const skill of sharedSkills) {
    const harnesses = skill._harnesses || [];
    delete skill._harnesses;
    inventory.components.push(skill);
    for (const harness of harnesses) {
      const toolKey = HARNESS_TOOL_KEYS.get(harness) || harness;
      const parentRef = harnessRefForTool(inventory.components, toolKey);
      if (parentRef) {
        newDependencies.push({
          ref: parentRef,
          dependsOn: [skill["bom-ref"]],
        });
      }
    }
  }
  for (const [harness, state] of Object.entries(registry.inventories)) {
    const parentRef = harnessRefForTool(inventory.components, harness);
    const topRefs = [];
    // Components the reader did not group under a marketplace, such as
    // bundled store plugins, depend from the harness directly.
    const groupedRefs = new Set();
    for (const edge of state.dependencies || []) {
      groupedRefs.add(edge.ref);
    }
    for (const component of state.components || []) {
      inventory.components.push(component);
      if (!groupedRefs.has(component["bom-ref"])) {
        topRefs.push(component["bom-ref"]);
      }
    }
    for (const service of state.services || []) {
      if (!inventory.services) {
        inventory.services = [];
      }
      inventory.services.push(service);
      topRefs.push(service["bom-ref"]);
    }
    if (parentRef) {
      const parentComponent = inventory.components.find(
        (component) => component["bom-ref"] === parentRef,
      );
      if (parentComponent && Array.isArray(parentComponent.properties)) {
        for (const [name, value] of Object.entries(state.policy || {})) {
          setOrReplaceProperty(parentComponent.properties, name, value);
        }
        if (state.counts) {
          for (const [name, value] of Object.entries(state.counts)) {
            if (value !== undefined) {
              setOrReplaceProperty(
                parentComponent.properties,
                `cdx:agentic:${name}`,
                value,
              );
            }
          }
        }
      }
      newDependencies.push({ ref: parentRef, dependsOn: topRefs.sort() });
    }
    if (state.dependencies?.length) {
      newDependencies.push(...state.dependencies);
    }
  }
  inventory.dependencies = mergeDependencyEdges(
    inventory.dependencies,
    newDependencies,
  );
  return registry;
}
