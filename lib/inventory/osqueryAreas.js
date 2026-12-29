/**
 * The areas of a machine that the osquery packs read, progress for each query,
 * and the counts by area of a finished OBOM.
 */

import process from "node:process";

import { readDataJson } from "../core/dataFiles.js";
import { emitProgress } from "../core/progress.js";
import { registerRunReset } from "../core/runState.js";
import { ui } from "../core/ui.js";

const PACK_FILES = {
  win32: "queries-win.json",
  darwin: "queries-darwin.json",
};

const OTHER_AREA = { id: "other", name: "Other" };

// The first area whose pattern matches a category name holds it.
const AREAS = [
  ["containers", "Containers", /^docker_/],
  [
    "extensions",
    "Browser and editor extensions",
    /extensions?$|addons$|search_engines$|agent_skills$/,
    /^system_extensions$/,
  ],
  ["languages", "Language packages", /^(python|npm)_packages$/],
  [
    "packages",
    "Operating system packages",
    /_packages$|_sources$|^windows_(programs|patches)$|^apps$|^package_/,
  ],
  [
    "services",
    "Services and startup items",
    /services|^systemd_|^startup_|^launchd_|crontab|scheduled_tasks|run_keys|^wmi_|^anacron/,
    /^etc_services$/,
  ],
  [
    "drivers",
    "Drivers and hardware",
    /^kernel_modules$|drivers|^system_extensions$|^gpu_|logical_drives/,
  ],
  [
    "network",
    "Network",
    /^etc_|ports$|^interface_|sockets$|^routes$|firewall|^alf|shared_resources/,
  ],
  [
    "processes",
    "Processes",
    /process|^running_apps$|reverse_shell|^ld_preload$|^pipes_|^sandboxes$/,
  ],
  ["users", "Users and access", /users|logon|history|authorized_keys|sudoers/],
  [
    "security",
    "Security settings",
    /hardening|certificates|gpg|gatekeeper|xprotect|security|bitlocker/,
  ],
  [
    "system",
    "Operating system",
    /_version$|^kernel_info$|^system_info|windows_update|optional_features|shims/,
  ],
];

let queryCategories;
let planned = false;
const announced = new Set();

registerRunReset("inventory:osquery-areas", () => {
  planned = false;
  announced.clear();
});

/**
 * The area a query pack category belongs to.
 *
 * @param {string} category Category name, such as `deb_packages`
 * @returns {{id: string, name: string}} Area
 */
export function areaOfCategory(category) {
  const area = AREAS.find(
    ([, , include, exclude]) =>
      include.test(category) && !exclude?.test(category),
  );
  return area ? { id: area[0], name: area[1] } : OTHER_AREA;
}

const normalizeQuery = (query) => `${query}`.trim().replace(/;+$/, "");

function packCategories() {
  if (!queryCategories) {
    const file = PACK_FILES[process.platform] || "queries.json";
    let pack = {};
    try {
      pack = readDataJson(file);
    } catch {
      // Without the pack the queries run without progress.
    }
    queryCategories = new Map(
      Object.entries(pack).map(([category, entry]) => [
        normalizeQuery(entry?.query),
        category,
      ]),
    );
  }
  return queryCategories;
}

/**
 * The name a reader knows a query by: its category in the pack.
 *
 * @param {string} query SQL
 * @returns {string} Category name, or `custom query`
 */
export function osQueryName(query) {
  return packCategories().get(normalizeQuery(query)) || "custom query";
}

/**
 * Report one query of the pack as a step of its area. A query that is not part
 * of the pack, such as a probe for a language runtime, is not reported.
 *
 * @param {string} query SQL about to run
 * @returns {((outcome: "ok"|"empty"|"failed", rows: number) => void)|undefined}
 *   Called once when the query has answered
 */
export function startOsQueryStep(query) {
  const categories = packCategories();
  const category = categories.get(normalizeQuery(query));
  if (!category) {
    return undefined;
  }
  const area = areaOfCategory(category);
  const id = `os-${area.id}`;
  if (!planned) {
    planned = true;
    const steps = new Map();
    for (const name of categories.values()) {
      const each = areaOfCategory(name);
      steps.set(`os-${each.id}`, each.name);
    }
    emitProgress({
      type: "scan.planned",
      title: "Reading this machine",
      total: steps.size,
      steps: [...steps].map(([stepId, name]) => ({ id: stepId, name })),
    });
  }
  emitProgress({
    type: "step.started",
    id,
    name: area.name,
    tool: category,
  });
  let phase;
  if (ui.format !== "json") {
    // A terminal redraws one row; a plain run prints a line for each area.
    if (ui.interactive) {
      phase = ui.phase(`Reading ${area.name.toLowerCase()} (${category})`, {
        hidden: true,
        elapsed: true,
      });
    } else if (ui.plain && !announced.has(id)) {
      announced.add(id);
      ui.log.info(`Reading ${area.name.toLowerCase()}`);
    }
  }
  const startedAt = Date.now();
  return (outcome, rows) => {
    phase?.dismiss();
    emitProgress({
      type: "step.finished",
      id,
      name: area.name,
      outcome,
      components: rows,
      elapsedMs: Date.now() - startedAt,
    });
  };
}

// Collectors other than osquery set no category on what they add.
function categoryOfKind(component) {
  if (component?.type === "cryptographic-asset") {
    return "certificates";
  }
  const agent = component?.properties?.some((property) =>
    property?.name?.startsWith("cdx:agent:"),
  );
  return agent ? "ai_agent_skills" : "";
}

/**
 * Count the components of an OBOM by area, and say what could not be read.
 *
 * @param {Object} bomJson CycloneDX document
 * @returns {{areas: {id: string, name: string, components: number}[], total: number, gaps: string[]}}
 *   Areas with at least one component, largest first; the number of components;
 *   and sentences about what needs more rights
 */
export function summarizeOsInventory(bomJson) {
  const counts = new Map();
  const components = bomJson?.components || [];
  for (const component of components) {
    const category = component?.properties?.find(
      (property) => property?.name === "cdx:osquery:category",
    )?.value;
    const area = areaOfCategory(category ?? categoryOfKind(component));
    const entry = counts.get(area.id) || { ...area, components: 0 };
    entry.components += 1;
    counts.set(area.id, entry);
  }
  const gaps = [];
  if (typeof process.getuid === "function" && process.getuid() !== 0) {
    gaps.push(
      "Directories that the current user cannot read were skipped. Run with sudo to include them.",
    );
  }
  return {
    areas: [...counts.values()].sort((a, b) => b.components - a.components),
    total: components.length,
    gaps,
  };
}
