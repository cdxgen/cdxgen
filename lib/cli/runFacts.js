/**
 * The facts of one cdxgen run, as the closing summary reports them. The figures
 * follow the kind of BOM that was asked for, so that `cdxgen -t ai` and `aibom`
 * count the same things.
 */

import process from "node:process";

import { displayPath } from "../core/displayPath.js";
import { PROJECT_TYPE_ALIASES } from "../core/env.js";
import { containerImage } from "../core/messages.js";
import { inventoryTypesForSubject } from "../inventory/aiInventory.js";
import { flattenComponents } from "../inventory/componentTree.js";
import { summarizeOsInventory } from "../inventory/osqueryAreas.js";
import { STEP_NAMES, stepForType } from "./scanProgress.js";

const AI_TYPES = ["ai", "mcp", "ai-skill"];

// The images that hold the build tools of a step, where it needs its own.
const IMAGE_VARIANTS = {
  csharp: "debian-dotnet9",
  java: "temurin-java21",
  js: "node",
  py: "python313",
  ruby: "debian-ruby34",
};

// Ecosystem ids of notes that differ from the step they belong to.
const ECOSYSTEM_STEPS = {
  cargo: "rust",
  cocoapods: "cocoa",
  composer: "php",
  maven: "java",
  nuget: "csharp",
  pnpm: "js",
  yarn: "js",
};

const MAX_SEARCHED = 8;

/**
 * Follow the progress events of a run and keep what the summary needs.
 *
 * @returns {{listen: (event: Object) => void, planned: Map<string, string>, failed: Map<string, {name: string, reason: string, count: number}>, found: Set<string>}}
 */
export function createRunCollector() {
  const planned = new Map();
  const failed = new Map();
  const found = new Set();
  return {
    planned,
    failed,
    found,
    listen(event) {
      if (event.type === "scan.planned") {
        for (const step of event.steps) {
          planned.set(step.id, step.name);
        }
      } else if (event.type === "step.finished") {
        if (event.components > 0 && !["cbom", "os"].includes(event.id)) {
          found.add(event.id);
        }
        if (event.outcome === "failed") {
          const previous = failed.get(event.id);
          failed.set(event.id, {
            name: event.name || event.id,
            reason: previous?.reason || event.reason,
            count: (previous?.count || 0) + 1,
          });
        }
      }
    },
  };
}

function propertyValue(subject, name) {
  return subject?.properties?.find((property) => property.name === name)?.value;
}

function hasPropertyPrefix(subject, prefix) {
  return !!subject?.properties?.some((property) =>
    property.name?.startsWith(prefix),
  );
}

function namedTypes(projectType) {
  return [projectType]
    .flat()
    .filter(Boolean)
    .flatMap((type) => `${type}`.split(","));
}

/**
 * The kind of BOM a run was asked for.
 *
 * @param {Object} facts
 * @param {Object} facts.options CLI options
 * @param {string} facts.command Invoked command name
 * @param {Set<string>} facts.formats Output formats
 * @param {Object} [facts.bomJson] Generated BOM
 * @returns {"spdx"|"obom"|"ai"|"cbom"|"saas"|"packages"} Kind
 */
export function bomKind({ options, command, formats, bomJson }) {
  const types = namedTypes(options.projectType);
  if (formats?.has("spdx") && !formats.has("cyclonedx")) {
    return "spdx";
  }
  if (types.some((type) => PROJECT_TYPE_ALIASES.os.includes(type))) {
    return "obom";
  }
  if (
    types.length &&
    types.every((type) =>
      AI_TYPES.some(
        (group) =>
          group === type || PROJECT_TYPE_ALIASES[group]?.includes(type),
      ),
    )
  ) {
    return "ai";
  }
  if (options.includeCrypto) {
    return "cbom";
  }
  if (
    command.includes("saasbom") ||
    (options.evidence && bomJson?.services?.length)
  ) {
    return "saas";
  }
  return "packages";
}

function tally(values) {
  const counts = new Map();
  for (const value of values) {
    counts.set(value, (counts.get(value) || 0) + 1);
  }
  return [...counts].map(([label, value]) => ({ label, value }));
}

function packageFigures(components) {
  return tally(
    components.map((component) => {
      const purlType = `${component.purl || ""}`.split("/")[0].slice(4);
      return purlType || component.type || "component";
    }),
  );
}

function cryptoFigures(components) {
  const assets = components.filter(
    (component) => component.type === "cryptographic-asset",
  );
  const labels = {
    algorithm: "algorithms",
    protocol: "protocols",
    certificate: "certificates",
    "related-crypto-material": "keys",
  };
  return tally(
    assets.map(
      (asset) => labels[asset.cryptoProperties?.assetType] || "other assets",
    ),
  );
}

function aiFigures(components, services) {
  const counts = [];
  for (const component of components) {
    const kind = propertyValue(component, "cdx:file:kind");
    if (component.type === "machine-learning-model") {
      counts.push("models");
    } else if (component.type === "data") {
      counts.push("datasets");
    } else if (kind === "agent-definition") {
      counts.push("agents");
    } else if (
      kind === "agent-plugin" ||
      hasPropertyPrefix(component, "cdx:tool:")
    ) {
      counts.push("tools");
    } else if (inventoryTypesForSubject(component).includes("ai-skill")) {
      counts.push("instruction files");
    }
  }
  for (const service of services) {
    if (inventoryTypesForSubject(service).includes("mcp")) {
      counts.push("MCP servers");
    } else if (inventoryTypesForSubject(service).includes("ai")) {
      counts.push("AI services");
    }
  }
  return tally(counts);
}

function serviceFigures(services) {
  const figures = [
    { label: "services", value: services.length },
    {
      label: "endpoints",
      value: services.reduce(
        (sum, service) => sum + (service.endpoints?.length || 0),
        0,
      ),
    },
    {
      label: "data flows",
      value: services.reduce(
        (sum, service) => sum + (service.data?.length || 0),
        0,
      ),
    },
  ];
  return figures.filter((figure) => figure.value > 0);
}

function spdxFigures(spdxJson) {
  const graph = spdxJson?.["@graph"] || [];
  const counts = { packages: 0, files: 0, relationships: 0 };
  for (const element of graph) {
    const type = `${element.type || element["@type"] || ""}`;
    if (type.endsWith("Package")) {
      counts.packages += 1;
    } else if (type === "software_File") {
      counts.files += 1;
    } else if (type === "Relationship" || type.endsWith("Relationship")) {
      counts.relationships += 1;
    }
  }
  return Object.entries(counts)
    .filter(([, value]) => value > 0)
    .map(([label, value]) => ({ label, value }));
}

function sum(figures) {
  return figures.reduce((total, figure) => total + figure.value, 0);
}

function kindFigures(kind, bomJson, spdxJson) {
  const components = bomJson?.components || [];
  const services = bomJson?.services || [];
  switch (kind) {
    case "spdx": {
      const figures = spdxFigures(spdxJson);
      const packages = figures.find((figure) => figure.label === "packages");
      return { figures, total: packages?.value || 0, unit: "packages" };
    }
    case "cbom": {
      const figures = cryptoFigures(components);
      return { figures, total: sum(figures), unit: "cryptographic assets" };
    }
    case "ai": {
      const figures = aiFigures(components, services);
      return { figures, total: sum(figures), unit: "AI items" };
    }
    case "saas": {
      const figures = serviceFigures(services);
      return { figures, total: services.length, unit: "services" };
    }
    case "obom": {
      const inventory = summarizeOsInventory(bomJson);
      return {
        figures: inventory.areas.map((area) => ({
          label: area.name,
          value: area.components,
        })),
        total: inventory.total,
        unit: "components",
        gaps: inventory.gaps,
      };
    }
    default: {
      // The parts of a firmware image are nested, and its BOM is about them.
      const counted = components.some((component) =>
        component["bom-ref"]?.startsWith("firmware:"),
      )
        ? flattenComponents(components)
        : components;
      return {
        figures: packageFigures(counted),
        total: counted.length,
        unit: "components",
      };
    }
  }
}

function searchedText(path, collector, kind) {
  const names = [...collector.planned.values()];
  const shown = names.slice(0, MAX_SEARCHED).join(", ");
  const rest =
    names.length > MAX_SEARCHED
      ? ` and ${names.length - MAX_SEARCHED} more`
      : "";
  const what = {
    ai: "model files, agent settings and MCP servers",
    cbom: "source, certificate and key files",
    saas: "source code for service endpoints",
  }[kind];
  const forWhat = what || (names.length ? `${shown}${rest}` : "packages");
  return `${path} for ${forWhat}`;
}

function gapsFor(kind, options, incomplete) {
  const gaps = [];
  if (kind === "cbom" && !options.deep) {
    gaps.push("Algorithms used in source code: --deep adds them.");
  }
  if (kind === "ai" && !options.includeFormulation) {
    gaps.push("How models are built and run: --include-formulation adds it.");
  }
  if (kind === "saas" && !options.evidence) {
    gaps.push("Endpoints and data flows: --evidence adds them.");
  }
  if (kind === "packages" && incomplete && !options.installDeps) {
    gaps.push("Packages that no lock file lists: --install-deps adds them.");
  }
  return gaps;
}

function quote(value) {
  return /^[\w@%+=:,./\\-]+$/.test(value)
    ? value
    : `'${value.replaceAll("'", "'\\''")}'`;
}

/**
 * The one command suggested after a run.
 *
 * @param {Object} facts
 * @param {string} facts.command Invoked command name
 * @param {string} facts.path Scanned path as given
 * @param {Object} facts.options CLI options
 * @param {string[]} facts.failedSteps Ids of the failed steps
 * @param {string} [facts.bomFile] CycloneDX file written
 * @returns {string|undefined} Command line
 */
export function nextCommand({ command, path, options, failedSteps, bomFile }) {
  const [step] = failedSteps.filter((id) => !["cbom", "os"].includes(id));
  if (step) {
    if (!options.installDeps) {
      return `${command} -t ${step} --install-deps ${quote(path)}`;
    }
    return `docker run --rm -v "$PWD:/app" ${containerImage(IMAGE_VARIANTS[step])} -t ${step} -r /app -o /app/bom.json`;
  }
  return bomFile
    ? `cdx-validate -i ${quote(displayPath(bomFile, process.cwd()))}`
    : undefined;
}

function ecosystemStep(ecosystem) {
  const id = `${ecosystem}`.toLowerCase();
  const step = ECOSYSTEM_STEPS[id];
  return step ? { id: step, name: STEP_NAMES[step] } : stepForType(id);
}

// Failed steps that no error note explains are listed with their own reason.
function failureNotes(collector, noteGroups) {
  const explained = new Set(
    noteGroups
      .filter((group) => group.severity === "error" && group.ecosystem)
      .map((group) => ecosystemStep(group.ecosystem)?.id),
  );
  return [...collector.failed]
    .filter(([id]) => !explained.has(id))
    .map(([id, step]) => ({
      kind: "scan.step-failed",
      severity: "error",
      ecosystem: step.name || STEP_NAMES[id] || id,
      message: step.reason || "the build failed",
      count: step.count,
      subjects: [],
    }));
}

/**
 * Build the facts of the closing summary.
 *
 * @param {Object} run
 * @param {string} run.command Invoked command name
 * @param {string} run.path Scanned path as given
 * @param {Object} run.options CLI options
 * @param {Object} [run.bomJson] CycloneDX BOM
 * @param {Object} [run.spdxJson] SPDX document
 * @param {Set<string>} run.formats Output formats
 * @param {ReturnType<typeof createRunCollector>} run.collector Events of the run
 * @param {Object[]} run.noteGroups Notes from `getNoteGroups`
 * @param {{label: string, path?: string, detail?: string}[]} run.outputs Outputs written
 * @param {string} [run.bomFile] CycloneDX file written
 * @param {number} run.elapsedMs Time taken
 * @param {number} run.exitStatus Exit status of the process
 * @returns {Object} Facts for `reportRun`
 */
export function buildRunFacts(run) {
  const { command, path, options, collector, noteGroups, exitStatus } = run;
  const kind = bomKind(run);
  const {
    figures,
    total,
    unit,
    gaps = [],
  } = kindFigures(kind, run.bomJson, run.spdxJson);
  const notes = [...failureNotes(collector, noteGroups), ...noteGroups].map(
    (note) => ({
      ...note,
      ecosystemName: note.ecosystem && ecosystemStep(note.ecosystem)?.name,
    }),
  );
  const incomplete =
    collector.failed.size > 0 ||
    notes.some((note) => note.severity === "error");
  let outcome = total === 0 ? "empty" : "ok";
  if (incomplete) {
    outcome = "partial";
  }
  if (exitStatus !== 0) {
    outcome = "failed";
  }
  return {
    command,
    outcome,
    headline:
      outcome === "failed"
        ? `Run failed with exit status ${exitStatus} after writing the BOM`
        : undefined,
    figures,
    total,
    unit,
    ecosystems:
      kind === "packages" ? collector.found.size || figures.length : undefined,
    elapsedMs: run.elapsedMs,
    notes,
    gaps: [...gaps, ...gapsFor(kind, options, incomplete || total === 0)],
    searched: total === 0 ? searchedText(path, collector, kind) : undefined,
    outputs: run.outputs,
    next: nextCommand({
      command,
      path,
      options,
      failedSteps: [...collector.failed.keys()],
      // There is nothing to validate in an empty BOM.
      bomFile: total > 0 ? run.bomFile : undefined,
    }),
  };
}
