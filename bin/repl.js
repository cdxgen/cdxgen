#!/usr/bin/env node

import "../lib/core/directoryOrder.js";

import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import repl from "node:repl";

import jsonata from "jsonata";

import { applyOperatorToolingChoice } from "../lib/cli/cliOptions.js";
import { startEnvironmentRun } from "../lib/cli/egressReport.js";
import { createBom } from "../lib/cli/index.js";
import { exitOnReplArguments } from "../lib/cli/replArguments.js";
import { readEnvironmentVariable } from "../lib/core/activity.js";
import { createBoardModel, reduceBoard } from "../lib/core/board.js";
import { withPackagePolicy } from "../lib/core/packagePolicy.js";
import { onProgress } from "../lib/core/progress.js";
import { isSecureModeActive } from "../lib/core/projectTooling.js";
import { stripAnsi } from "../lib/core/text.js";
import { renderBar } from "../lib/core/theme.js";
import {
  detectCapabilities,
  installConsoleShim,
  restoreConsole,
  ui,
} from "../lib/core/ui.js";
import {
  getTmpDir,
  isDryRun,
  safeExistsSync,
  safeMkdirSync,
  safeMkdtempSync,
  safeWriteSync,
} from "../lib/ecosystems/utils.js";
import { detectBomFormat, isSpdxJsonLd } from "../lib/inventory/bomUtils.js";
import { flattenComponents } from "../lib/inventory/componentTree.js";
import {
  formatReadLossNotice,
  loadBomForAnalysis,
  renderCycloneDx20,
  thoughtLogReadLosses,
} from "../lib/inventory/cyclonedx20.js";
import {
  printAgentOrigins,
  printAiBomDatasets,
  printAiBomInsights,
  printAiBomPedigree,
  printAiBomVariants,
  printCallStack,
  printCertificateChain,
  printCertificatesTable,
  printDependencyTree,
  printFormulation,
  printOccurrences,
  printOSTable,
  printPqcMigrationTable,
  printServices,
  printSummary,
  printTable,
  printVulnerabilities,
} from "../lib/inventory/display.js";
import {
  firmwareEmbeddedSboms,
  firmwareKeys,
  firmwareModules,
  firmwareTreeLines,
  isFirmwareBom,
} from "../lib/inventory/firmwareView.js";
import {
  formatHbomHardwareClassSummary,
  getHbomSummary,
  isHbomLikeBom,
} from "../lib/inventory/hbomAnalysis.js";
import {
  getPropertyValue,
  getSourceDerivedCryptoComponents,
  getUnpackagedExecutableComponents,
  getUnpackagedSharedLibraryComponents,
} from "../lib/inventory/inventoryStats.js";
import {
  cbomCsv,
  classifyBomForPqcView,
  diffCboms,
  PQC_MIGRATION_ACTIONS,
  pqcMigrationGroups,
} from "../lib/inventory/pqcView.js";
import {
  importProtobomModule,
  isProtoBomPath,
} from "../lib/inventory/protobomLoader.js";
import {
  getProvenanceComponents,
  getTrustedComponents,
} from "../lib/inventory/provenanceUtils.js";
import { toCycloneDxLikeBom } from "../lib/inventory/spdxUtils.js";
import { setTableStream, table } from "../lib/inventory/table.js";
import { addImageScanTarget } from "../lib/managers/docker.js";
import { getBomWithOras } from "../lib/managers/oci.js";
import { validateBom } from "../lib/validator/bomValidator.js";

// The session writes to standard output, so that stream decides about colour
// and width. The progress of a scan goes to the diagnostic stream and is drawn
// only while the scan runs.
const view = detectCapabilities({ stream: process.stdout });
ui.configure({ color: view.color, noProgress: true });
setTableStream(process.stdout);

// A line that starts with the shared symbol of its state.
const marked = (meaning, symbol) => (text) =>
  console.log(`${ui.theme[meaning](ui.theme.symbols[symbol])} ${text}`);
const ok = marked("success", "success");
const warn = marked("warning", "warning");
const fail = marked("failure", "failure");
const info = marked("accent", "note");
const hint = marked("muted", "note");

/**
 * Run a scan with the shared progress on the diagnostic stream, then put the
 * console and the terminal back as the prompt needs them.
 *
 * @param {string} label What is scanned
 * @param {() => Promise<object>} scan The scan
 * @returns {Promise<object>} Result of the scan
 */
const withProgress = async (label, scan) => {
  ui.configure({ color: view.color, noProgress: false });
  installConsoleShim(ui);
  let board = createBoardModel();
  const unsubscribe = onProgress((event) => {
    board = reduceBoard(board, event);
    if (event.type.startsWith("step.")) {
      ui.setBoard(board);
    }
  });
  const phase = ui.phase(label);
  try {
    const result = await scan();
    if (result?.bomJson) {
      phase.succeed();
    } else {
      phase.fail();
    }
    return result;
  } catch (error) {
    phase.fail();
    throw error;
  } finally {
    unsubscribe();
    ui.setBoard(null);
    ui.configure({ color: view.color, noProgress: true });
    restoreConsole();
  }
};

const options = {
  useColors: view.color,
  breakEvalOnSigint: true,
  preview: true,
  prompt: view.unicode ? "cdx ↝ " : "cdx> ",
  ignoreUndefined: true,
  useGlobal: true,
};

// Use canonical terminal settings to support custom readlines
process.env.NODE_NO_READLINE = 1;

const cdxArt = `
 ██████╗██████╗ ██╗  ██╗
██╔════╝██╔══██╗╚██╗██╔╝
██║     ██║  ██║ ╚███╔╝
██║     ██║  ██║ ██╔██╗
╚██████╗██████╔╝██╔╝ ██╗
 ╚═════╝╚═════╝ ╚═╝  ╚═╝
`;

exitOnReplArguments(process.argv.slice(2));

console.log(cdxArt);

if (readEnvironmentVariable("CDXGEN_NODE_OPTIONS")) {
  process.env.NODE_OPTIONS = `${process.env.NODE_OPTIONS || ""} ${process.env.CDXGEN_NODE_OPTIONS}`;
}

// The current sbom is stored here
let sbom;
// For an imported CycloneDX 2.0 document, `sbom` holds the 1.x-shaped model
// the pivots read. `sbomIs20` says the BOM is a 2.0 one, so .validate and
// .save work with 2.0 documents; `importedBom20` keeps the document as read
// until .update changes the model.
let sbomIs20 = false;
let importedBom20;

/** The current BOM as a document: the 2.0 one for a 2.0 import. */
const getBomDocument = () => {
  if (!sbomIs20) {
    return sbom;
  }
  return importedBom20 ?? renderCycloneDx20(sbom);
};
const getInteractiveBom = () => toCycloneDxLikeBom(sbom);

/**
 * Read a BOM document into the shape the pivots use: a CycloneDX 2.0 document
 * becomes the 1.x-shaped model, any other document is kept as it is.
 *
 * @param {object} document Parsed BOM document, or undefined
 * @returns {{document: object, model: object, is20: boolean, losses: Array<object>}}
 */
const readBomDocument = (document) => {
  const { internalBom, losses, specVersion } = loadBomForAnalysis(document);
  return {
    document,
    model: internalBom,
    is20: specVersion === "2.0" && internalBom !== document,
    losses,
  };
};

/** Parse a JSON BOM file. */
const readJsonBomFile = (filePath) =>
  JSON.parse(readFileSync(filePath, "utf-8"));

/**
 * Parse a protobuf BOM file. Only this format is awaited: a JSON file is read
 * without yielding, so a command typed after it sees the result.
 *
 * @param {string} filePath Path of the file
 * @returns {Promise<object>} The parsed document
 */
const readProtoBomFile = async (filePath) => {
  const { readBinary } = await importProtobomModule(
    "cdxi",
    "protobuf BOM input",
  );
  const document = readBinary(filePath, true);
  if (!document) {
    throw new Error("the file does not exist");
  }
  return document;
};

/** Print the notice for a 2.0 document that was not read completely. */
const noteReadLosses = (losses, filePath) => {
  if (!losses.length) {
    return;
  }
  const subject = filePath ? `${filePath}: ` : "";
  info(`${subject}${formatReadLossNotice(losses)}`);
  thoughtLogReadLosses("cdxi", losses);
};

/** Make a BOM document the current BOM of the session. */
const setCurrentBom = (document) => {
  const { model, is20, losses } = readBomDocument(document);
  sbom = model;
  sbomIs20 = is20;
  importedBom20 = is20 ? document : undefined;
  noteReadLosses(losses);
};

function getContainerRegistryHost(reference) {
  const trimmedReference = `${reference || ""}`.trim().toLowerCase();
  if (!trimmedReference) {
    return undefined;
  }
  const slashIndex = trimmedReference.indexOf("/");
  if (slashIndex <= 0) {
    return undefined;
  }
  return trimmedReference.slice(0, slashIndex).replace(/:\d+$/, "");
}

function isSupportedSbomRegistryReference(reference) {
  const registryHost = getContainerRegistryHost(reference);
  return registryHost === "ghcr.io" || registryHost === "docker.io";
}

function unescapeAnnotationText(value) {
  return String(value || "")
    .replace(/<br>/g, "\n")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/\\([\\`*_{}\[\]()#+!|])/g, "$1")
    .trim();
}

function parseAnnotationProperties(text) {
  const properties = {};
  const lines = String(text || "").split(/\r?\n/);
  let foundHeader = false;
  for (const line of lines) {
    if (!line.startsWith("|")) {
      continue;
    }
    const cells = line
      .split("|")
      .slice(1, -1)
      .map((cell) => cell.trim());
    if (cells.length < 2) {
      continue;
    }
    if (cells[0] === "Property" && cells[1] === "Value") {
      foundHeader = true;
      continue;
    }
    if (
      foundHeader &&
      /^-+$/.test(cells[0].replace(/\s/g, "")) &&
      /^-+$/.test(cells[1].replace(/\s/g, ""))
    ) {
      continue;
    }
    if (!foundHeader) {
      continue;
    }
    properties[unescapeAnnotationText(cells[0])] = unescapeAnnotationText(
      cells[1],
    );
  }
  return properties;
}

function getAuditAnnotations() {
  return (sbom?.annotations || [])
    .map((annotation) => {
      const properties = parseAnnotationProperties(annotation?.text);
      return {
        firstLine: unescapeAnnotationText(
          String(annotation?.text || "").split(/\r?\n/, 1)[0],
        ),
        properties,
        raw: annotation,
      };
    })
    .filter(
      (annotation) =>
        Object.keys(annotation.properties).some((key) =>
          key.startsWith("cdx:audit:"),
        ) || annotation.firstLine.includes("cdx:audit:"),
    );
}

function printAuditTable(title, rows) {
  if (rows.length <= 1) {
    return;
  }
  console.log(
    table(rows, {
      header: {
        alignment: "center",
        content: title,
      },
    }),
  );
}

function printKeyValueTable(title, entries) {
  const rows = [["Field", "Value"]];
  entries.forEach(([field, value]) => {
    if (value === undefined || value === null || value === "") {
      return;
    }
    rows.push([field, `${value}`]);
  });
  printAuditTable(title, rows);
}

function isLikelyObom(bom) {
  return Boolean(
    bom?.components?.some((comp) =>
      comp?.properties?.some((prop) => prop?.name === "cdx:osquery:category"),
    ),
  );
}

function isLikelyHbom(bom) {
  return isHbomLikeBom(bom);
}

function isLikelyCargoBom(bom) {
  const formulation = Array.isArray(bom?.formulation)
    ? bom.formulation
    : bom?.formulation
      ? [bom.formulation]
      : [];
  return Boolean(
    bom?.components?.some((component) =>
      component?.purl?.startsWith("pkg:cargo/"),
    ) ||
      formulation.some((entry) =>
        entry?.components?.some(
          (component) =>
            getPropertyValue(component, "cdx:rust:buildTool") === "cargo",
        ),
      ),
  );
}

function isLikelyActionsLockBom(bom) {
  return Boolean(
    bom?.components?.some(
      (component) =>
        Boolean(getPropertyValue(component, "cdx:github:lock:commit")) ||
        Boolean(getPropertyValue(component, "cdx:github:action:isLocked")),
    ),
  );
}

function hasGolemProperties(component) {
  return Boolean(
    component?.properties?.some((property) =>
      property?.name?.startsWith("cdx:golem:"),
    ),
  );
}

// The property prefix each memory-safety analyzer puts its finding evidence
// under, so the unsafe-hotspot view reads a BOM any of the three tools
// enriched.
const MEMORY_SAFETY_PROPERTY_PREFIXES = [
  "cdx:rusi:memorySafety:",
  "cdx:golem:memorySafety:",
  "cdx:kosi:memorySafety:",
];

function hasMemorySafetyProperties(component) {
  return Boolean(
    component?.properties?.some((property) =>
      MEMORY_SAFETY_PROPERTY_PREFIXES.some((prefix) =>
        property?.name?.startsWith(prefix),
      ),
    ),
  );
}

function getMemorySafetyComponents(bom) {
  const candidates = [bom?.metadata?.component, ...(bom?.components || [])];
  const seen = new Set();
  const out = [];
  for (const component of candidates) {
    if (!hasMemorySafetyProperties(component)) {
      continue;
    }
    const key =
      component["bom-ref"] ||
      component.purl ||
      `${component.name || ""}@${component.version || ""}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    out.push(component);
  }
  return out;
}

// The crypto/tls GODEBUG settings the program states, which decide whether
// its TLS stack negotiates a hybrid group by default (audit rules CBS-007
// and PQC-003 read golem TLS sites beside them): the comma-joined
// cdx:go:godebug summary the Go binary and go.mod writers put on the root
// component, or the per-setting values a golem report adds beside it.
function goTlsGodebugSettings(component) {
  const summary = getPropertyValue(component, "cdx:go:godebug");
  if (summary) {
    return summary;
  }
  const settings = (component?.properties || [])
    .filter(
      (property) =>
        property?.name?.startsWith("cdx:go:godebug:") &&
        !property.name.endsWith(":sources"),
    )
    .map(
      (property) =>
        `${property.name.slice("cdx:go:godebug:".length)}=${property.value}`,
    );
  return settings.length ? settings.join(",") : undefined;
}

function isLikelyGolemBom(bom) {
  return Boolean(
    hasGolemProperties(bom?.metadata?.component) ||
      bom?.components?.some((component) => hasGolemProperties(component)),
  );
}

function getGolemComponents(bom) {
  return (bom?.components || []).filter((component) =>
    hasGolemProperties(component),
  );
}

function getGolemHotspotComponents(bom) {
  return getGolemComponents(bom).filter((component) => {
    const cgoRiskCategories = getPropertyValue(
      component,
      "cdx:golem:cgo:riskCategories",
    );
    return (
      Boolean(
        getPropertyValue(component, "cdx:golem:securitySignalSeverity"),
      ) ||
      getPropertyValue(component, "cdx:golem:localReplacement") === "true" ||
      getPropertyValue(component, "cdx:golem:privateModuleCandidate") ===
        "true" ||
      getPropertyValue(component, "cdx:golem:vendored") === "true" ||
      // A cgo risk category beyond the informational module-path one means
      // the component's build inputs are refused, escape the package, sit in
      // hand-written compiler directives, or are not valid objects.
      (Boolean(cgoRiskCategories) && cgoRiskCategories !== "module-path")
    );
  });
}

function getGolemCoverageComponents(bom) {
  return getGolemComponents(bom).filter(
    (component) =>
      Boolean(getPropertyValue(component, "cdx:golem:usageScopes")) ||
      Boolean(
        getPropertyValue(component, "cdx:golem:occurrenceEvidenceKinds"),
      ) ||
      component?.evidence?.occurrences?.length ||
      component?.evidence?.callstack?.frames?.length,
  );
}

function getCargoHotspotComponents(bom) {
  return (bom?.components || []).filter(
    (component) =>
      component?.purl?.startsWith("pkg:cargo/") &&
      (getPropertyValue(component, "cdx:cargo:yanked") === "true" ||
        Boolean(getPropertyValue(component, "cdx:cargo:git")) ||
        Boolean(getPropertyValue(component, "cdx:cargo:path")) ||
        getPropertyValue(component, "cdx:cargo:dependencyKind") === "build" ||
        getPropertyValue(component, "cdx:cargo:workspaceDependencyResolved") ===
          "true" ||
        Boolean(getPropertyValue(component, "cdx:cargo:target"))),
  );
}

function getCargoWorkflowComponents(bom) {
  return (bom?.components || []).filter(
    (component) =>
      getPropertyValue(component, "cdx:github:action:ecosystem") === "cargo" ||
      getPropertyValue(component, "cdx:github:step:usesCargo") === "true",
  );
}

function getCargoFormulationEntries(bom) {
  const formulation = Array.isArray(bom?.formulation)
    ? bom.formulation
    : bom?.formulation
      ? [bom.formulation]
      : [];
  const matchingEntries = [];
  for (const formulationEntry of formulation) {
    const cargoComponents = (formulationEntry?.components || []).filter(
      (component) =>
        getPropertyValue(component, "cdx:rust:buildTool") === "cargo",
    );
    if (cargoComponents.length) {
      matchingEntries.push({
        ...formulationEntry,
        components: cargoComponents,
      });
    }
  }
  return matchingEntries;
}

function getWorkflowFilesForComponent(component) {
  const workflowFiles = (component?.properties || [])
    .filter(
      (property) =>
        property?.name === "cdx:github:workflow:file" && property?.value,
    )
    .map((property) => property.value);
  // A component enriched from a composite's transitive closure inherits the
  // calling workflow's context, so the property is expected; the fallback
  // keeps the pivot working on BOMs trimmed by other tooling.
  return workflowFiles.length ? workflowFiles : ["(unknown workflow)"];
}

function getActionsLockComponents(bom) {
  const locked = [];
  const unlocked = [];
  const transitive = [];
  for (const component of bom?.components || []) {
    if (
      !getPropertyValue(component, "cdx:github:lock:commit") &&
      !getPropertyValue(component, "cdx:github:action:isLocked") &&
      getPropertyValue(component, "cdx:github:action:isTransitive") !== "true"
    ) {
      continue;
    }
    if (
      getPropertyValue(component, "cdx:github:action:isTransitive") === "true"
    ) {
      transitive.push(component);
    } else if (
      getPropertyValue(component, "cdx:github:action:isLocked") === "true"
    ) {
      locked.push(component);
    } else {
      unlocked.push(component);
    }
  }
  return { locked, unlocked, transitive };
}

const HBOM_FIRMWARE_PROPERTIES = Object.freeze([
  "cdx:hbom:protocol",
  "cdx:hbom:flags",
  "cdx:hbom:guids",
  "cdx:hbom:instanceIds",
  "cdx:hbom:createdEpoch",
  "cdx:hbom:firmwareDate",
]);

const HBOM_BUS_SECURITY_PROPERTIES = Object.freeze([
  "cdx:hbom:securityLevel",
  "cdx:hbom:iommuProtection",
  "cdx:hbom:policy",
  "cdx:hbom:authorized",
  "cdx:hbom:usbVersion",
  "cdx:hbom:usbClassName",
  "cdx:hbom:usbInterfaceClasses",
  "cdx:hbom:pciClass",
  "cdx:hbom:pciClassCode",
  "cdx:hbom:displayConnectorType",
  "cdx:hbom:contentProtection",
  "cdx:hbom:drmNode",
]);

const HBOM_POWER_PROPERTIES = Object.freeze([
  "cdx:hbom:designCapacityPercent",
  "cdx:hbom:energyNow",
  "cdx:hbom:energyFull",
  "cdx:hbom:energyFullDesign",
  "cdx:hbom:chargeNow",
  "cdx:hbom:chargeFull",
  "cdx:hbom:chargeFullDesign",
  "cdx:hbom:powerNow",
  "cdx:hbom:voltageNow",
  "cdx:hbom:currentNow",
  "cdx:hbom:warningLevel",
]);

function getInteractiveHbomOrWarn(replContext) {
  const interactiveBom = getInteractiveBom();
  if (!interactiveBom) {
    warn("No BOM is loaded. Use .import command to import an existing BOM");
    replContext.displayPrompt();
    return undefined;
  }
  if (!isLikelyHbom(interactiveBom)) {
    console.log(
      "This BOM does not look like an HBOM. Import an HBOM generated with 'cdxgen -t hbom' to use this view.",
    );
    replContext.displayPrompt();
    return undefined;
  }
  return interactiveBom;
}

function getInteractiveFirmwareBomOrWarn(replContext) {
  const interactiveBom = getInteractiveBom();
  if (!interactiveBom) {
    warn("No BOM is loaded. Use .import command to import an existing BOM");
    replContext.displayPrompt();
    return undefined;
  }
  if (!isFirmwareBom(interactiveBom)) {
    console.log(
      "This BOM does not describe firmware. Import a BOM generated with 'cdxgen -t firmware' to use this view.",
    );
    replContext.displayPrompt();
    return undefined;
  }
  return interactiveBom;
}

function filterHbomComponentsByProperties(
  bom,
  propertyNames,
  hardwareClasses = [],
) {
  return (bom?.components || []).filter((component) => {
    const hardwareClass = getPropertyValue(component, "cdx:hbom:hardwareClass");
    if (hardwareClasses.includes(hardwareClass)) {
      return true;
    }
    return propertyNames.some((propertyName) =>
      Boolean(getPropertyValue(component, propertyName)),
    );
  });
}

function getDiagnosticDisplayDetail(diagnostic) {
  return (
    diagnostic.installHint ||
    diagnostic.privilegeHint ||
    diagnostic.message ||
    diagnostic.code ||
    "-"
  );
}

let historyFile;
const historyConfigDir = join(homedir(), ".config", ".cdxgen");
if (
  !readEnvironmentVariable("CDXGEN_REPL_HISTORY") &&
  !safeExistsSync(historyConfigDir)
) {
  try {
    safeMkdirSync(historyConfigDir, { recursive: true });
    historyFile = join(historyConfigDir, ".repl_history");
  } catch (_e) {
    // ignore
  }
} else {
  historyFile = join(historyConfigDir, ".repl_history");
}

export const importSbom = async (sbomOrPath) => {
  const importTarget = String(sbomOrPath || "").trim();
  if (!importTarget) {
    warn("An SBOM path or image reference is required.");
    return;
  }
  if (importTarget.endsWith(".json") && safeExistsSync(importTarget)) {
    try {
      const document = readJsonBomFile(importTarget);
      if (detectBomFormat(document) === "unknown") {
        warn(
          `${importTarget} is not a CycloneDX or SPDX BOM, so it was not imported.`,
        );
        return;
      }
      setCurrentBom(document);
      let bomType = "SBOM";
      if (isSpdxJsonLd(sbom)) {
        bomType = "SPDX";
      }
      if (sbom?.vulnerabilities && Array.isArray(sbom.vulnerabilities)) {
        bomType = "VDR";
      }
      ok(`${bomType} imported successfully from ${importTarget}`);
      printSummary(sbom);
      if (isLikelyHbom(sbom)) {
        hint(
          "HBOM detected. Try .hbomsummary, .hbomevidence, .hbomdiagnostics, or .hbomtips",
        );
      }
      if (isFirmwareBom(sbom)) {
        hint(
          "Firmware BOM detected. Try .firmware, .firmwaremodules, .firmwaresboms, or .firmwarekeys",
        );
      }
      if (isLikelyObom(sbom)) {
        hint(
          "OBOM detected. Try .osinfocategories, .obomtips, .processes, or .services_snapshot",
        );
      }
      if (isLikelyCargoBom(sbom)) {
        hint("Cargo signals detected. Try .cargohotspots or .cargoworkflows.");
      }
      if (isLikelyActionsLockBom(sbom)) {
        hint("GitHub Actions lockfile signals detected. Try .actionslock.");
      }
      if (isLikelyGolemBom(sbom)) {
        hint(
          "Go Evinse/Golem signals detected. Try .golemsummary, .golemhotspots, .golemcoverage, or .golemtips.",
        );
      }
      if (getAuditAnnotations().length) {
        hint(
          "Audit annotations detected. Try .auditfindings, .auditactions, or .dispatchedges.",
        );
      }
    } catch (e) {
      warn(`Unable to import the BOM from ${importTarget} due to ${e}`);
    }
  } else if (isProtoBomPath(importTarget) && safeExistsSync(importTarget)) {
    try {
      setCurrentBom(await readProtoBomFile(importTarget));
      printSummary(sbom);
    } catch (e) {
      warn(`Unable to import the BOM from ${importTarget} due to ${e}`);
    }
  } else if (isSupportedSbomRegistryReference(importTarget)) {
    try {
      addImageScanTarget(importTarget);
      setCurrentBom(await getBomWithOras(importTarget));
      if (sbom) {
        printSummary(sbom);
      } else {
        console.log(
          `cyclonedx sbom attachment was not found within ${importTarget}`,
        );
      }
    } catch (e) {
      warn(`Unable to import the BOM from ${importTarget} due to ${e}`);
    }
  } else {
    warn(`${importTarget} is invalid.`);
  }
};
// Load any sbom passed from the command line
if (process.argv.length > 2) {
  await importSbom(process.argv[process.argv.length - 1]);
  hint("Type .print to view the BOM as a table");
  hint("Type .trusted to list components with trusted publishing.");
  hint(
    "Type .provenance to list components with registry provenance evidence.",
  );
  if (isLikelyHbom(sbom)) {
    hint(
      "Type .hbomsummary to review the host profile, evidence coverage, hardware-class mix, and collector diagnostics.",
    );
  }
  if (getAuditAnnotations().length) {
    hint("Type .auditfindings to review cdx-audit and bom-audit annotations.");
  }
  if (isLikelyGolemBom(sbom)) {
    hint(
      "Type .golemsummary to review Go Evinse/Golem metadata and evidence coverage.",
    );
  }
} else if (safeExistsSync("bom.json")) {
  // If the current directory has a bom.json load it
  await importSbom("bom.json");
} else {
  hint("Use .create <path> to create an SBOM for the given path.");
  hint("Use .import <json> to import an existing BOM.");
  hint("For OBOM investigations, try .obomtips after importing an OBOM.");
  hint("For HBOM investigations, try .hbomtips after importing an HBOM.");
  hint("Type .exit or press ctrl+d to close.");
}

// The session has one policy, built from the CDXGEN_INTERNAL_* variables.
const packagePolicy = startEnvironmentRun("cdxi");

const cdxgenRepl = repl.start(options);
// A command that takes a while, such as .create, can end after the input has
// closed, for example when the commands were piped in. Node.js ignores a prompt
// on a closed interface and Deno throws, so the prompt is shown only while the
// interface is open.
const displayReplPrompt = cdxgenRepl.displayPrompt;
cdxgenRepl.displayPrompt = function (...promptArgs) {
  if (this.closed) {
    return;
  }
  return displayReplPrompt.apply(this, promptArgs);
};
// An error in a command is printed and the session goes on: the BOM a user has
// loaded, or a long .create, must not be lost to a mistyped expression.
const defineReplCommand = cdxgenRepl.defineCommand;
cdxgenRepl.defineCommand = function (keyword, command) {
  const failed = (replServer, error) => {
    warn(`.${keyword} failed: ${error?.message || error}`);
    replServer.displayPrompt();
  };
  return defineReplCommand.call(this, keyword, {
    ...command,
    action(...args) {
      try {
        const result = command.action.apply(this, args);
        return typeof result?.catch === "function"
          ? result.catch((error) => failed(this, error))
          : result;
      } catch (error) {
        failed(this, error);
      }
    },
  });
};
if (historyFile) {
  cdxgenRepl.setupHistory(
    readEnvironmentVariable("CDXGEN_REPL_HISTORY") || historyFile,
    (err) => {
      if (err) {
        warn(
          "REPL history would not be persisted for this session. Set the environment variable CDXGEN_REPL_HISTORY to specify a custom history file",
        );
      }
    },
  );
}
cdxgenRepl.defineCommand("create", {
  help: "create an SBOM for the given path",
  async action(sbomOrPath) {
    this.clearBufferedCommand();
    const tempDir = safeMkdtempSync(join(getTmpDir(), "cdxgen-repl-"));
    const bomFile = join(tempDir, "bom.json");
    const createOptions = {
      multiProject: true,
      installDeps: !isDryRun,
      output: bomFile,
    };
    // Installs follow the same rule as the cdxgen command: off in secure mode
    // unless CDXGEN_INSTALL_DEPS=true, and off with CDXGEN_INSTALL_DEPS=false.
    // cdxi has no options of its own, so only the environment is read.
    applyOperatorToolingChoice(createOptions, {
      argv: [],
      isSecureMode: isSecureModeActive(),
    });
    const bomNSData = await withProgress("Creating the BOM", () =>
      withPackagePolicy(packagePolicy, () =>
        createBom(sbomOrPath, createOptions),
      ),
    );
    if (bomNSData?.bomJson) {
      setCurrentBom(bomNSData.bomJson);
      ok("BOM imported successfully.");
      hint("Type .print to view the BOM as a table");
      hint("Type .trusted to list components with trusted publishing.");
      hint(
        "Type .provenance to list components with registry provenance evidence.",
      );
      if (
        sbom?.components?.some(
          (component) =>
            component?.type === "machine-learning-model" ||
            component?.modelCard ||
            component?.pedigree,
        )
      ) {
        hint(
          "Type .aibom, .aipedigree, .aivariants, or .aidatasets for focused AI-BOM views.",
        );
      }
      if (isLikelyHbom(sbom)) {
        hint(
          "Type .hbomsummary or .hbomdiagnostics for focused hardware inventory and collector-diagnostic summaries.",
        );
      }
      if (getAuditAnnotations().length) {
        hint(
          "Type .auditfindings to review cdx-audit and bom-audit annotations.",
        );
      }
      if (isLikelyCargoBom(sbom)) {
        hint(
          "Type .cargohotspots or .cargoworkflows for Cargo-specific pivots.",
        );
      }
      if (isLikelyActionsLockBom(sbom)) {
        hint("Type .actionslock for the GitHub Actions lockfile pivot.");
      }
      if (isLikelyGolemBom(sbom)) {
        hint(
          "Type .golemsummary, .golemhotspots, or .golemcoverage for Go Evinse/Golem pivots.",
        );
      }
      if (getMemorySafetyComponents(sbom).length) {
        console.log(
          "Type .unsafehotspots for the components that carry memory-safety findings.",
        );
      }
    } else {
      console.log(
        `BOM was not generated successfully: ${bomNSData?.exportFailure || "no BOM was produced"}. The BOM already loaded is unchanged.`,
      );
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("import", {
  help: "import an existing BOM",
  async action(sbomOrPath) {
    this.clearBufferedCommand();
    await importSbom(sbomOrPath);
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("summary", {
  help: "summarize an existing BOM",
  action() {
    if (sbom) {
      printSummary(sbom);
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("aibom", {
  help: "show an operator-friendly AI-BOM summary with pedigree and quantization context",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom) {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
      this.displayPrompt();
      return;
    }
    printAiBomInsights(interactiveBom);
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("agentorigins", {
  help: "group agent skills, plugins and MCP servers by harness, origin and marketplace",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom) {
      console.log(
        "\u26a0 No BOM is loaded. Use .import command to import an existing BOM",
      );
      this.displayPrompt();
      return;
    }
    printAgentOrigins(interactiveBom);
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("aipedigree", {
  help: "show AI model ancestry, pedigree notes, and related variants",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom) {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
      this.displayPrompt();
      return;
    }
    printAiBomPedigree(interactiveBom);
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("aivariants", {
  help: "show detected fine-tuned, distilled, quantized, unlocked, and abliterated models",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom) {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
      this.displayPrompt();
      return;
    }
    printAiBomVariants(interactiveBom);
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("aidatasets", {
  help: "show model card dataset usage for AI models",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom) {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
      this.displayPrompt();
      return;
    }
    printAiBomDatasets(interactiveBom);
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("hbomsummary", {
  help: "summarize HBOM host metadata, evidence coverage, and hardware-class mix",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom) {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
      this.displayPrompt();
      return;
    }
    if (!isLikelyHbom(interactiveBom)) {
      console.log(
        "This BOM does not look like an HBOM. Import an HBOM generated with 'cdxgen -t hbom' to use this view.",
      );
      this.displayPrompt();
      return;
    }
    const hbomSummary = getHbomSummary(interactiveBom);
    printKeyValueTable("HBOM summary", [
      ["Host", hbomSummary.metadataName],
      ["Component type", hbomSummary.metadataType],
      ["Manufacturer", hbomSummary.manufacturer],
      ["Platform", hbomSummary.platform],
      ["Architecture", hbomSummary.architecture],
      ["Collector profile", hbomSummary.collectorProfile],
      ["Identifier policy", hbomSummary.identifierPolicy],
      ["Component count", hbomSummary.componentCount],
      ["Hardware class count", hbomSummary.hardwareClassCount],
      [
        "Top hardware classes",
        formatHbomHardwareClassSummary(hbomSummary.hardwareClassCounts),
      ],
      ["Command evidence count", hbomSummary.evidenceCommandCount],
      ["Observed file count", hbomSummary.evidenceFileCount],
    ]);
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("hbomclasses", {
  help: "show HBOM component counts by hardware class",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom) {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
      this.displayPrompt();
      return;
    }
    if (!isLikelyHbom(interactiveBom)) {
      console.log(
        "This BOM does not look like an HBOM. Import an HBOM generated with 'cdxgen -t hbom' to use this view.",
      );
      this.displayPrompt();
      return;
    }
    const hbomSummary = getHbomSummary(interactiveBom);
    if (!hbomSummary.hardwareClassCounts.length) {
      console.log(
        "No HBOM hardware classes were found on the loaded BOM. Check whether the document includes cdx:hbom:hardwareClass properties.",
      );
      this.displayPrompt();
      return;
    }
    printAuditTable("HBOM hardware classes", [
      ["Hardware class", "Count"],
      ...hbomSummary.hardwareClassCounts.map(({ hardwareClass, count }) => [
        hardwareClass,
        `${count}`,
      ]),
    ]);
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("hbomevidence", {
  help: "show HBOM collector profile plus command and observed-file evidence",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom) {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
      this.displayPrompt();
      return;
    }
    if (!isLikelyHbom(interactiveBom)) {
      console.log(
        "This BOM does not look like an HBOM. Import an HBOM generated with 'cdxgen -t hbom' to use this view.",
      );
      this.displayPrompt();
      return;
    }
    const hbomSummary = getHbomSummary(interactiveBom);
    printKeyValueTable("HBOM evidence overview", [
      ["Collector profile", hbomSummary.collectorProfile],
      ["Command evidence count", hbomSummary.evidenceCommandCount],
      ["Observed file count", hbomSummary.evidenceFileCount],
    ]);
    if (hbomSummary.evidenceCommands.length) {
      printAuditTable("HBOM command evidence", [
        ["Command #", "Evidence"],
        ...hbomSummary.evidenceCommands.map((command, index) => [
          `${index + 1}`,
          command,
        ]),
      ]);
    }
    if (hbomSummary.evidenceFiles.length) {
      printAuditTable("HBOM observed files", [
        ["File #", "Path"],
        ...hbomSummary.evidenceFiles.map((filePath, index) => [
          `${index + 1}`,
          filePath,
        ]),
      ]);
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("instrumented", {
  help: "show dynamically instrumented libraries and verification evidence",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom) {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
      this.displayPrompt();
      return;
    }
    const instrumentedList = (interactiveBom.components || []).filter((c) =>
      c.evidence?.identity?.some((id) =>
        id.methods?.some((m) => m.technique === "instrumentation"),
      ),
    );
    if (!instrumentedList.length) {
      console.log(
        "No dynamically instrumented components found in the loaded BOM.",
      );
      this.displayPrompt();
      return;
    }
    const rows = [["Name", "Version", "Path", "Confidence"]];
    for (const comp of instrumentedList) {
      const pathProp =
        comp.properties?.find((p) => p.name === "cdx:file_path")?.value || "";
      const confidence = comp.evidence?.identity?.[0]?.confidence || "";
      rows.push([
        comp.name,
        comp.version || "unknown",
        pathProp,
        String(confidence),
      ]);
    }
    console.log(
      table(rows, {
        header: {
          alignment: "center",
          content: "Dynamically Instrumented Components",
        },
      }),
    );
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("hbomdiagnostics", {
  help: "show parsed HBOM command diagnostics, issue counts, and install or privilege guidance",
  action() {
    const interactiveBom = getInteractiveHbomOrWarn(this);
    if (!interactiveBom) {
      return;
    }
    const hbomSummary = getHbomSummary(interactiveBom);
    if (!hbomSummary.commandDiagnosticCount) {
      console.log(
        "No HBOM command diagnostics were found. This usually means the collector completed without recording missing-command or permission-denied enrichments.",
      );
      this.displayPrompt();
      return;
    }
    printKeyValueTable("HBOM diagnostic overview", [
      ["Diagnostic count", hbomSummary.commandDiagnosticCount],
      ["Actionable diagnostics", hbomSummary.actionableDiagnosticCount],
      ["Missing commands", hbomSummary.missingCommandCount],
      ["Permission denied", hbomSummary.permissionDeniedCount],
      ["Partial support", hbomSummary.partialSupportCount],
      ["Timeouts", hbomSummary.timeoutCount],
      ["Other command errors", hbomSummary.commandErrorCount],
      ["Diagnostic issues", hbomSummary.diagnosticIssues.join(", ")],
      ["Missing command IDs", hbomSummary.missingCommandIds.join(", ")],
      ["Permission-denied IDs", hbomSummary.permissionDeniedIds.join(", ")],
      ["Install hint count", hbomSummary.installHintCount],
      ["Privilege hint count", hbomSummary.privilegeHintCount],
      [
        "Requires privileged rerun",
        hbomSummary.requiresPrivilegedEnrichment ? "yes" : "no",
      ],
    ]);
    printAuditTable("HBOM command diagnostics", [
      ["Issue", "Diagnostic ID", "Command", "Hint / Message"],
      ...hbomSummary.commandDiagnostics.map((diagnostic) => [
        diagnostic.issue || "unknown",
        diagnostic.id || "-",
        diagnostic.command || "-",
        getDiagnosticDisplayDetail(diagnostic),
      ]),
    ]);
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("hbomfirmware", {
  help: "show firmware, board, TPM, and update-managed HBOM components plus host firmware provenance",
  action() {
    const interactiveBom = getInteractiveHbomOrWarn(this);
    if (!interactiveBom) {
      return;
    }
    const metadataComponent = interactiveBom.metadata?.component;
    const firmwareComponents = filterHbomComponentsByProperties(
      interactiveBom,
      HBOM_FIRMWARE_PROPERTIES,
      ["firmware", "board", "tpm"],
    );
    const metadataEntries = [
      [
        "Board vendor",
        getPropertyValue(metadataComponent, "cdx:hbom:boardVendor"),
      ],
      ["Board name", getPropertyValue(metadataComponent, "cdx:hbom:boardName")],
      [
        "BIOS vendor",
        getPropertyValue(metadataComponent, "cdx:hbom:biosVendor"),
      ],
      [
        "BIOS version",
        getPropertyValue(metadataComponent, "cdx:hbom:biosVersion"),
      ],
      [
        "Firmware date",
        getPropertyValue(metadataComponent, "cdx:hbom:firmwareDate"),
      ],
      [
        "Device-tree revision",
        getPropertyValue(metadataComponent, "cdx:hbom:deviceTreeRevision"),
      ],
    ];
    const hasMetadataProvenance = metadataEntries.some(([, value]) =>
      Boolean(value),
    );
    if (!firmwareComponents.length && !hasMetadataProvenance) {
      console.log(
        "No focused firmware or board provenance pivots were found. Import an HBOM from a host that exposes board, TPM, or firmware-management metadata to use this view.",
      );
      this.displayPrompt();
      return;
    }
    if (hasMetadataProvenance) {
      printKeyValueTable("HBOM host firmware provenance", metadataEntries);
    }
    if (firmwareComponents.length) {
      printTable(
        { components: firmwareComponents, dependencies: [] },
        undefined,
        undefined,
        `Found ${firmwareComponents.length} firmware, board, TPM, or update-managed component(s).`,
      );
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("hbombuses", {
  help: "show bus, connector, USB, PCI, and external-expansion HBOM components with security or topology metadata",
  action() {
    const interactiveBom = getInteractiveHbomOrWarn(this);
    if (!interactiveBom) {
      return;
    }
    const busComponents = filterHbomComponentsByProperties(
      interactiveBom,
      HBOM_BUS_SECURITY_PROPERTIES,
      [
        "bus",
        "usb-device",
        "pci-device",
        "display-adapter",
        "display-connector",
      ],
    );
    if (!busComponents.length) {
      console.log(
        "No bus or connector components with focused security or topology metadata were found.",
      );
      this.displayPrompt();
      return;
    }
    printTable(
      { components: busComponents, dependencies: [] },
      undefined,
      undefined,
      `Found ${busComponents.length} bus, USB, PCI, or display-link component(s) with bus-security or topology pivots.`,
    );
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("hbompower", {
  help: "show HBOM power and battery components with detailed design-capacity and runtime telemetry",
  action() {
    const interactiveBom = getInteractiveHbomOrWarn(this);
    if (!interactiveBom) {
      return;
    }
    const powerComponents = filterHbomComponentsByProperties(
      interactiveBom,
      HBOM_POWER_PROPERTIES,
      ["power"],
    );
    if (!powerComponents.length) {
      console.log(
        "No focused power or battery telemetry components were found on the loaded HBOM.",
      );
      this.displayPrompt();
      return;
    }
    printTable(
      { components: powerComponents, dependencies: [] },
      undefined,
      undefined,
      `Found ${powerComponents.length} power or battery component(s) with detailed runtime telemetry.`,
    );
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("firmware", {
  help: "show what a firmware image contains as a tree, with sizes, compression, identity, and the parts that were not read",
  action() {
    const interactiveBom = getInteractiveFirmwareBomOrWarn(this);
    if (!interactiveBom) {
      return;
    }
    for (const line of firmwareTreeLines(interactiveBom, {
      unicode: view.unicode,
    })) {
      console.log(line);
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("firmwaremodules", {
  help: "list the executable modules of a firmware image (.firmwaremodules [part of a name or GUID])",
  action(filter) {
    const interactiveBom = getInteractiveFirmwareBomOrWarn(this);
    if (!interactiveBom) {
      return;
    }
    const { rows, total, complete } = firmwareModules(interactiveBom, filter);
    const found = rows.length - 1;
    printAuditTable("Firmware modules", rows);
    console.log(`${found} of ${total} module(s) listed.`);
    if (!complete) {
      warn(
        "Part of the image was not read, so a module that is not listed can still be in it. Type .firmware to see which part.",
      );
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("firmwaresboms", {
  help: "show the SBOM documents and tags inside a firmware image and the parts they describe",
  action() {
    const interactiveBom = getInteractiveFirmwareBomOrWarn(this);
    if (!interactiveBom) {
      return;
    }
    const { rows, documents } = firmwareEmbeddedSboms(interactiveBom);
    printAuditTable("Embedded SBOMs", rows);
    console.log(
      `${documents} embedded SBOM document(s) or tag(s), ${rows.length - 1} component(s) described by them.`,
    );
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("firmwarekeys", {
  help: "show the Secure Boot variables of a firmware image and the certificates in them",
  action() {
    const interactiveBom = getInteractiveFirmwareBomOrWarn(this);
    if (!interactiveBom) {
      return;
    }
    const { variables, certificates } = firmwareKeys(interactiveBom);
    if (variables.length === 1 && certificates.length === 1) {
      console.log("No Secure Boot variables were found in the image.");
      this.displayPrompt();
      return;
    }
    printAuditTable("Secure Boot variables", variables);
    printAuditTable("Secure Boot certificates", certificates);
    hint(
      "Type .certs or .cryptos for the same certificates in the CBOM views.",
    );
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("exit", {
  help: "exit",
  action() {
    this.close();
  },
});
cdxgenRepl.defineCommand("sbom", {
  help: "show the current sbom",
  action() {
    if (sbom) {
      console.log(sbom);
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("search", {
  help: "search the current bom. performs case insensitive search on various attributes.",
  async action(searchStr) {
    if (sbom) {
      if (searchStr) {
        try {
          let fixedSearchStr = searchStr.replaceAll("/", "\\/");
          let dependenciesSearchStr = fixedSearchStr;
          if (!fixedSearchStr.includes("~>")) {
            dependenciesSearchStr = `dependencies[ref ~> /${fixedSearchStr}/i or dependsOn ~> /${fixedSearchStr}/i or provides ~> /${fixedSearchStr}/i]`;
            fixedSearchStr = `components[group ~> /${fixedSearchStr}/i or name ~> /${fixedSearchStr}/i or description ~> /${fixedSearchStr}/i or publisher ~> /${fixedSearchStr}/i or purl ~> /${fixedSearchStr}/i or tags ~> /${fixedSearchStr}/i]`;
          }
          const expression = jsonata(fixedSearchStr);
          const bomForSearch = searchStr.includes("~>")
            ? sbom
            : getInteractiveBom();
          let components = await expression.evaluate(bomForSearch);
          const dexpression = jsonata(dependenciesSearchStr);
          let dependencies = await dexpression.evaluate(bomForSearch);
          if (components && !Array.isArray(components)) {
            components = [components];
          }
          if (dependencies && !Array.isArray(dependencies)) {
            dependencies = [dependencies];
          }
          if (!components) {
            console.log("No results found!");
          } else {
            printTable({ components, dependencies }, undefined, searchStr);
            if (dependencies?.length) {
              printDependencyTree(
                { components, dependencies },
                "dependsOn",
                searchStr,
              );
            }
          }
        } catch (e) {
          console.log(e);
        }
      } else {
        warn('Specify the search string. Eg: .search "search string"');
      }
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("sort", {
  help: "sort the current bom based on the attribute",
  async action(sortStr) {
    if (sbom) {
      if (sortStr) {
        try {
          if (!sortStr.includes("^")) {
            sortStr = `components^(${sortStr})`;
          }
          const expression = jsonata(sortStr);
          const components = await expression.evaluate(sbom);
          if (!components) {
            console.log("No results found!");
          } else {
            printTable({ components, dependencies: [] });
            // Store the sorted list in memory
            if (components.length === sbom.components.length) {
              sbom.components = components;
            }
          }
        } catch (e) {
          console.log(e);
        }
      } else {
        warn("Specify the attribute to sort by. Eg: .sort name");
      }
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("query", {
  help: "query the current bom using jsonata expression",
  async action(querySpec) {
    if (sbom) {
      if (querySpec) {
        try {
          const expression = jsonata(querySpec);
          console.log(await expression.evaluate(sbom));
        } catch (e) {
          console.log(e);
        }
      } else {
        warn(
          "Specify the search specification in jsonata format. Eg: .query metadata.component",
        );
      }
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("print", {
  help: "print the current bom as a table",
  action() {
    const interactiveBom = getInteractiveBom();
    if (interactiveBom) {
      printTable(interactiveBom);
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("trusted", {
  help: "print components with trusted publishing",
  action() {
    const interactiveBom = getInteractiveBom();
    if (interactiveBom?.components) {
      const trustedComponents = getTrustedComponents(interactiveBom.components);
      if (!trustedComponents.length) {
        console.log(
          "No trusted-publishing components found. Look for components enriched with cdx:npm:trustedPublishing or cdx:pypi:trustedPublishing.",
        );
      } else {
        printTable(
          { components: trustedComponents, dependencies: [] },
          undefined,
          undefined,
          `Found ${trustedComponents.length} trusted component(s) backed by trusted publishing metadata.`,
        );
      }
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("provenance", {
  help: "print components with direct registry provenance evidence",
  action() {
    const interactiveBom = getInteractiveBom();
    if (interactiveBom?.components) {
      const provenanceComponents = getProvenanceComponents(
        interactiveBom.components,
      );
      if (!provenanceComponents.length) {
        console.log(
          "No provenance-backed components found. Look for registry URLs, digests, signatures, or key IDs captured as component properties.",
        );
      } else {
        printTable(
          { components: provenanceComponents, dependencies: [] },
          undefined,
          undefined,
          `Found ${provenanceComponents.length} component(s) with direct registry provenance evidence.`,
        );
      }
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("cryptos", {
  help: "print the components of type cryptographic-asset as a table",
  action() {
    if (sbom) {
      printTable({ ...sbom, components: flattenComponents(sbom.components) }, [
        "cryptographic-asset",
      ]);
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("certs", {
  help: "print the certificate components with role, issuer, expiry and SPKI prefix",
  action() {
    if (sbom) {
      printCertificatesTable(sbom);
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("pqc", {
  help: `print the post-quantum migration view: the advisory actions, then class, CNSA status, replacement and agility per algorithm. .pqc <action> lists every item of one action (${PQC_MIGRATION_ACTIONS.map((action) => action.id).join(", ")})`,
  action(actionId) {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom) {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
      this.displayPrompt();
      return;
    }
    // A BOM another tool wrote carries no classification: classify a copy
    // on read, as a direct cdx-audit does.
    const classifiedBom = classifyBomForPqcView(interactiveBom);
    const wanted = `${actionId || ""}`.trim().toLowerCase();
    if (!wanted) {
      printPqcMigrationTable(classifiedBom);
      this.displayPrompt();
      return;
    }
    const group = pqcMigrationGroups(classifiedBom).find(
      (entry) => entry.id === wanted,
    );
    if (!group) {
      console.log(
        `Unknown action '${wanted}'. Use one of: ${PQC_MIGRATION_ACTIONS.map((action) => action.id).join(", ")}`,
      );
      this.displayPrompt();
      return;
    }
    console.log(`${group.title}: ${group.items.length} item(s)`);
    console.log(`  ${group.detail}`);
    for (const entry of group.items) {
      console.log(
        `  - ${entry.name || entry.ref} (${entry.note}) - ${entry.step}`,
      );
    }
    if (group.notAssessed) {
      console.log(`  not assessed: ${group.notAssessed}`);
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("pqcdiff", {
  help: "compare the loaded CBOM with another CBOM file (.pqcdiff <old-bom.json>): crypto assets added, removed or changed since",
  async action(otherPath) {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom || !otherPath) {
      console.log(
        "Usage: .pqcdiff <old-bom.json> (with a CBOM loaded via .import)",
      );
      this.displayPrompt();
      return;
    }
    try {
      const otherDocument = isProtoBomPath(otherPath)
        ? await readProtoBomFile(otherPath)
        : readJsonBomFile(otherPath);
      // Anything else holds no crypto assets, and comparing with it would
      // report every asset of the loaded BOM as added.
      if (detectBomFormat(otherDocument) === "unknown") {
        warn(
          `${otherPath} is not a CycloneDX or SPDX BOM, so nothing was compared.`,
        );
        this.displayPrompt();
        return;
      }
      const { model, losses } = readBomDocument(otherDocument);
      noteReadLosses(losses, otherPath);
      const otherBom = toCycloneDxLikeBom(model);
      // SPDX itself has no crypto assets. Only an export of cdxgen carries
      // them, in its extension data.
      if (
        otherBom !== model &&
        !otherBom.components.some((component) => component.cryptoProperties)
      ) {
        warn(
          `${otherPath} is an SPDX document without crypto properties, so nothing was compared.`,
        );
        this.displayPrompt();
        return;
      }
      // Both sides are classified on read, so a foreign BOM that carries
      // no classification does not show every asset as changed.
      const diff = diffCboms(
        classifyBomForPqcView(otherBom),
        classifyBomForPqcView(interactiveBom),
      );
      console.log(
        `Added: ${diff.added.length}, removed: ${diff.removed.length}, changed: ${diff.changed.length}`,
      );
      for (const asset of diff.added) {
        console.log(`  + ${asset.name || asset["bom-ref"]}`);
      }
      for (const asset of diff.removed) {
        console.log(`  - ${asset.name || asset["bom-ref"]}`);
      }
      for (const entry of diff.changed) {
        const facts = entry.changes
          .map(
            (change) =>
              `${change.fact} ${change.before ?? "(none)"} -> ${change.after ?? "(none)"}`,
          )
          .join("; ");
        console.log(`  ~ ${entry.name || entry.ref}: ${facts}`);
      }
    } catch (error) {
      console.log(`Could not read ${otherPath}: ${error.message}`);
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("cryptocsv", {
  help: "print the crypto inventory as CSV (one row per algorithm use) for the loaded BOM",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom) {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
      this.displayPrompt();
      return;
    }
    console.log(cbomCsv(interactiveBom));
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("certchain", {
  help: "show the issuer chain above a certificate and the certificates issued under it (.certchain <bom-ref|spki-prefix|cert-prefix>)",
  action(selector) {
    if (sbom) {
      printCertificateChain(sbom, selector);
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("sourcecryptos", {
  help: "show source-derived cryptographic assets detected from JS AST analysis",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom?.components) {
      warn("No BOM is loaded. Use .import command to import an SBOM");
      this.displayPrompt();
      return;
    }
    const sourceCryptoComponents = getSourceDerivedCryptoComponents(
      interactiveBom.components,
    );
    if (!sourceCryptoComponents.length) {
      console.log(
        "No source-derived crypto assets found. Generate a CBOM or SBOM with source crypto analysis to use this view.",
      );
      this.displayPrompt();
      return;
    }
    printTable(
      { components: sourceCryptoComponents, dependencies: [] },
      ["cryptographic-asset"],
      undefined,
      `Found ${sourceCryptoComponents.length} source-derived cryptographic asset component(s).`,
    );
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("unpackagedbins", {
  help: "show executable file components that were not matched to OS package ownership",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom?.components) {
      warn("No BOM is loaded. Use .import command to import an SBOM");
      this.displayPrompt();
      return;
    }
    const unpackagedExecutables = getUnpackagedExecutableComponents(
      interactiveBom.components,
      interactiveBom.dependencies,
    );
    if (!unpackagedExecutables.length) {
      console.log(
        "No unpackaged executable file components found. Import a container or rootfs BOM with native file inventory to use this view.",
      );
      this.displayPrompt();
      return;
    }
    printTable(
      { components: unpackagedExecutables, dependencies: [] },
      ["file"],
      undefined,
      `Found ${unpackagedExecutables.length} executable file component(s) that were not traced to OS package ownership.`,
    );
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("unpackagedlibs", {
  help: "show shared library file components that were not matched to OS package ownership",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom?.components) {
      warn("No BOM is loaded. Use .import command to import an SBOM");
      this.displayPrompt();
      return;
    }
    const unpackagedSharedLibraries = getUnpackagedSharedLibraryComponents(
      interactiveBom.components,
      interactiveBom.dependencies,
    );
    if (!unpackagedSharedLibraries.length) {
      console.log(
        "No unpackaged shared library file components found. Import a container or rootfs BOM with native file inventory to use this view.",
      );
      this.displayPrompt();
      return;
    }
    printTable(
      { components: unpackagedSharedLibraries, dependencies: [] },
      ["file"],
      undefined,
      `Found ${unpackagedSharedLibraries.length} shared library file component(s) that were not traced to OS package ownership.`,
    );
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("frameworks", {
  help: "print the components of type framework as a table",
  action() {
    if (sbom) {
      printTable(sbom, ["framework"]);
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("tree", {
  help: "display the dependency tree",
  action() {
    const interactiveBom = getInteractiveBom();
    if (interactiveBom) {
      printDependencyTree(interactiveBom);
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("provides", {
  help: "display the provides tree",
  action() {
    const interactiveBom = getInteractiveBom();
    if (interactiveBom) {
      printDependencyTree(interactiveBom, "provides");
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("validate", {
  help: "validate the bom using jsonschema",
  action() {
    if (sbom) {
      // A 2.0 import is validated as the 2.0 document, not as the model.
      validateBom(getBomDocument()).then((result) => {
        if (result) {
          console.log("BOM is valid!");
        }
      });
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("save", {
  help: "save the bom to a new file",
  action(saveToFile) {
    if (sbom) {
      if (!saveToFile) {
        saveToFile = "bom.json";
      }
      if (isDryRun) {
        warn(
          `Dry run mode blocks saving the BOM to ${saveToFile}. Disable --dry-run or CDXGEN_DRY_RUN to persist it.`,
        );
        this.displayPrompt();
        return;
      }
      // A 2.0 import is saved as a 2.0 document rendered from the model.
      const document = sbomIs20 ? renderCycloneDx20(sbom) : sbom;
      safeWriteSync(saveToFile, JSON.stringify(document, null, 2));
      console.log(`BOM saved successfully to ${saveToFile}`);
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("update", {
  help: "update the bom components based on the given query",
  async action(updateSpec) {
    if (sbom) {
      if (!updateSpec) {
        console.log(
          "Usage: .update <location>|<update>, such as .update components[name = 'a']|{'scope': 'required'}",
        );
        this.displayPrompt();
        return;
      }
      if (!updateSpec.startsWith("|")) {
        updateSpec = `|${updateSpec}`;
      }
      if (!updateSpec.endsWith("|")) {
        updateSpec = `${updateSpec}|`;
      }
      updateSpec = `$ ~> ${updateSpec}`;
      const expression = jsonata(updateSpec);
      const newSbom = await expression.evaluate(sbom);
      if (
        newSbom &&
        (newSbom.components?.length || 0) <= (sbom.components?.length || 0)
      ) {
        sbom = newSbom;
        // The model changed, so a 2.0 import is rendered again on use.
        importedBom20 = undefined;
        console.log("BOM updated successfully.");
      } else {
        warn("The BOM was not updated: .update cannot add components.");
      }
    } else {
      warn("No BOM is loaded. Use .import command to import an existing BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("occurrences", {
  help: "view components with evidence.occurrences",
  async action() {
    if (sbom) {
      try {
        const expression = jsonata(
          "components[$count(evidence.occurrences) > 0]",
        );
        let components = await expression.evaluate(sbom);
        if (!components) {
          console.log(
            "No results found. Use evinse command to generate an BOM with evidence.",
          );
        } else {
          if (!Array.isArray(components)) {
            components = [components];
          }
          printOccurrences({ components });
        }
      } catch (e) {
        console.log(e);
      }
    } else {
      warn("No BOM is loaded. Use .import command to import an evinse BOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("callstack", {
  help: "view components with evidence.callstack",
  async action() {
    if (sbom) {
      try {
        const expression = jsonata(
          "components[$count(evidence.callstack.frames) > 0]",
        );
        let components = await expression.evaluate(sbom);
        if (!components) {
          console.log(
            "callstack evidence was not found. Use evinse command to generate an SBOM with evidence.",
          );
        } else {
          if (!Array.isArray(components)) {
            components = [components];
          }
          printCallStack({ components });
        }
      } catch (e) {
        console.log(e);
      }
    } else {
      warn("No SBOM is loaded. Use .import command to import an evinse SBOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("services", {
  help: "view services",
  async action() {
    if (sbom) {
      try {
        const expression = jsonata("services");
        let services = await expression.evaluate(sbom);
        if (!services) {
          console.log(
            "No services found. Use evinse command to generate a SaaSBOM with evidence.",
          );
        } else {
          if (!Array.isArray(services)) {
            services = [services];
          }
          printServices({ services });
        }
      } catch (e) {
        console.log(e);
      }
    } else {
      warn("No SaaSBOM is loaded. Use .import command to import a SaaSBOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("vulnerabilities", {
  help: "view vulnerabilities",
  async action() {
    if (sbom) {
      try {
        const expression = jsonata("vulnerabilities");
        let vulnerabilities = await expression.evaluate(sbom);
        if (!vulnerabilities) {
          console.log(
            "No vulnerabilities found. Use depscan to generate a VDR file with vulnerabilities.",
          );
        } else {
          if (!Array.isArray(vulnerabilities)) {
            vulnerabilities = [vulnerabilities];
          }
          printVulnerabilities(vulnerabilities);
        }
      } catch (e) {
        console.log(e);
      }
    } else {
      warn("No BOM is loaded. Use .import command to import a VDR");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("formulation", {
  help: "view formulation",
  async action() {
    if (sbom) {
      try {
        const expression = jsonata("formulation");
        let formulation = await expression.evaluate(sbom);
        if (!formulation) {
          console.log(
            "No formulation found. Pass the argument --include-formulation to generate SBOM with formulation details.",
          );
        } else {
          if (!Array.isArray(formulation)) {
            formulation = [formulation];
          }
          printFormulation({ formulation });
        }
      } catch (e) {
        console.log(e);
      }
    } else {
      warn("No SBOM is loaded. Use .import command to import an SBOM");
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("cargohotspots", {
  help: "show Cargo package components with high-signal source, workspace, or build metadata",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom?.components) {
      warn("No BOM is loaded. Use .import command to import an SBOM");
      this.displayPrompt();
      return;
    }
    const cargoComponents = getCargoHotspotComponents(interactiveBom);
    if (!cargoComponents.length) {
      console.log(
        "No Cargo hotspot components found. Look for Cargo BOMs enriched with manifest, registry, or workspace metadata.",
      );
      this.displayPrompt();
      return;
    }
    printTable(
      { components: cargoComponents, dependencies: [] },
      undefined,
      undefined,
      `Found ${cargoComponents.length} Cargo component(s) with high-signal source, workspace, or build metadata.`,
    );
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("cargoworkflows", {
  help: "show Cargo-native build formulation plus Cargo-related workflow actions and run steps",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom) {
      warn("No BOM is loaded. Use .import command to import an SBOM");
      this.displayPrompt();
      return;
    }
    const cargoWorkflowComponents = getCargoWorkflowComponents(interactiveBom);
    const cargoFormulation = getCargoFormulationEntries(interactiveBom);
    if (!cargoWorkflowComponents.length && !cargoFormulation.length) {
      console.log(
        "No Cargo workflow or formulation pivots found. Import an SBOM generated with --include-formulation for Cargo projects.",
      );
      this.displayPrompt();
      return;
    }
    if (cargoWorkflowComponents.length) {
      printTable(
        { components: cargoWorkflowComponents, dependencies: [] },
        undefined,
        undefined,
        `Found ${cargoWorkflowComponents.length} Cargo-related workflow component(s).`,
      );
    }
    if (cargoFormulation.length) {
      printFormulation({ formulation: cargoFormulation });
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("actionslock", {
  help: "show actions a GitHub Actions lockfile locks, leaves unlocked, or adds as transitive, per workflow",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom) {
      warn("No BOM is loaded. Use .import command to import an SBOM");
      this.displayPrompt();
      return;
    }
    const { locked, unlocked, transitive } =
      getActionsLockComponents(interactiveBom);
    const lockEntries = [
      ...locked.map((component) => ({ component, state: "locked" })),
      ...unlocked.map((component) => ({ component, state: "unlocked" })),
      ...transitive.map((component) => ({ component, state: "transitive" })),
    ];
    if (!lockEntries.length) {
      console.log(
        "No GitHub Actions lockfile components found. Import an SBOM generated with --include-formulation for a repository that commits .github/workflows/actions.lock, or scan one with -t github.",
      );
      this.displayPrompt();
      return;
    }
    const entriesByWorkflow = new Map();
    for (const entry of lockEntries) {
      for (const workflowFile of getWorkflowFilesForComponent(
        entry.component,
      )) {
        const workflowEntries = entriesByWorkflow.get(workflowFile) || [];
        workflowEntries.push(entry);
        entriesByWorkflow.set(workflowFile, workflowEntries);
      }
    }
    for (const [workflowFile, workflowEntries] of entriesByWorkflow) {
      console.log(`${workflowFile}:`);
      for (const { component, state } of workflowEntries) {
        console.log(`  ${state}: ${component.purl || component.name}`);
      }
    }
    printTable(
      {
        components: lockEntries.map((entry) => entry.component),
        dependencies: [],
      },
      undefined,
      undefined,
      `Found ${locked.length} locked, ${unlocked.length} unlocked, and ${transitive.length} transitive action component(s).`,
    );
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("golemsummary", {
  help: "summarize Go Evinse/Golem metadata and evidence coverage",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom) {
      warn("No BOM is loaded. Use .import command to import an SBOM");
      this.displayPrompt();
      return;
    }
    if (!isLikelyGolemBom(interactiveBom)) {
      console.log(
        "No Golem properties found. Generate an evidence BOM with evinse -l go to use this view.",
      );
      this.displayPrompt();
      return;
    }
    const rootComponent = interactiveBom.metadata?.component || {};
    const golemComponents = getGolemComponents(interactiveBom);
    const hotspotComponents = getGolemHotspotComponents(interactiveBom);
    const coverageComponents = getGolemCoverageComponents(interactiveBom);
    printKeyValueTable("Go Evinse / Golem summary", [
      [
        "Tool version",
        getPropertyValue(rootComponent, "cdx:golem:toolVersion"),
      ],
      [
        "Call graph mode",
        getPropertyValue(rootComponent, "cdx:golem:callGraphMode"),
      ],
      ["Packages", getPropertyValue(rootComponent, "cdx:golem:packageCount")],
      ["Modules", getPropertyValue(rootComponent, "cdx:golem:moduleCount")],
      ["Files", getPropertyValue(rootComponent, "cdx:golem:fileCount")],
      [
        "Generated files",
        getPropertyValue(rootComponent, "cdx:golem:generatedFileCount"),
      ],
      ["Imports", getPropertyValue(rootComponent, "cdx:golem:importCount")],
      ["Usages", getPropertyValue(rootComponent, "cdx:golem:usageCount")],
      [
        "Runtime usages",
        getPropertyValue(rootComponent, "cdx:golem:runtimeUsageCount"),
      ],
      [
        "Test usages",
        getPropertyValue(rootComponent, "cdx:golem:testUsageCount"),
      ],
      [
        "Build directives",
        getPropertyValue(rootComponent, "cdx:golem:buildDirectiveKinds"),
      ],
      [
        "Native artifact kinds",
        getPropertyValue(rootComponent, "cdx:golem:nativeArtifactKinds"),
      ],
      [
        "Security signal categories",
        getPropertyValue(rootComponent, "cdx:golem:securitySignalCategories"),
      ],
      [
        "Go directive",
        getPropertyValue(rootComponent, "cdx:golem:goDirectiveVersion"),
      ],
      [
        "Toolchain directive",
        getPropertyValue(rootComponent, "cdx:golem:toolchainDirective"),
      ],
      ["TLS GODEBUG settings", goTlsGodebugSettings(rootComponent)],
      [
        "TLS configuration sites",
        (interactiveBom.components || []).filter((component) =>
          getPropertyValue(component, "cdx:crypto:tls:configSource"),
        ).length || undefined,
      ],
      ["Components with Golem properties", golemComponents.length],
      ["Components with evidence coverage", coverageComponents.length],
      ["Hotspot components", hotspotComponents.length],
    ]);
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("golemhotspots", {
  help: "show Go components with Golem security, replacement, private, or vendored signals",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom?.components) {
      warn("No BOM is loaded. Use .import command to import an SBOM");
      this.displayPrompt();
      return;
    }
    const hotspotComponents = getGolemHotspotComponents(interactiveBom);
    if (!hotspotComponents.length) {
      console.log(
        "No Golem hotspot components found. Look for cdx:golem security signals, local replacements, private modules, or vendored modules.",
      );
      this.displayPrompt();
      return;
    }
    printTable(
      { components: hotspotComponents, dependencies: [] },
      undefined,
      undefined,
      `Found ${hotspotComponents.length} Go component(s) with Golem hotspot properties.`,
    );
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("golemcoverage", {
  help: "show Go components with Golem occurrence, scope, or call-stack evidence",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom?.components) {
      warn("No BOM is loaded. Use .import command to import an SBOM");
      this.displayPrompt();
      return;
    }
    const coverageComponents = getGolemCoverageComponents(interactiveBom);
    if (!coverageComponents.length) {
      console.log(
        "No Golem coverage components found. Generate an evidence BOM with evinse -l go and import the enriched output.",
      );
      this.displayPrompt();
      return;
    }
    printTable(
      { components: coverageComponents, dependencies: [] },
      undefined,
      undefined,
      `Found ${coverageComponents.length} Go component(s) with Golem evidence coverage.`,
    );
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("unsafehotspots", {
  help: "show components carrying rusi, golem, or kosi memory-safety findings",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom?.components && !interactiveBom?.metadata?.component) {
      console.log("No BOM is loaded. Use .import command to import an SBOM");
      this.displayPrompt();
      return;
    }
    const unsafeComponents = getMemorySafetyComponents(interactiveBom);
    if (!unsafeComponents.length) {
      console.log(
        "No memory-safety findings found. Generate an evidence BOM with evinse --rusi-memory-safety -l rust, evinse --golem-memory-safety -l go, or evinse -l kotlin, and import the enriched output.",
      );
      this.displayPrompt();
      return;
    }
    printTable(
      { components: unsafeComponents, dependencies: [] },
      undefined,
      undefined,
      `Found ${unsafeComponents.length} component(s) with memory-safety findings. The cdx:<tool>:memorySafety:ruleIds, :cwes, :findingCount and :maxConfidence properties say what fired and how sure the analyzer was; the messages live in the tool's own report and in the SARIF file a --memory-safety-sarif run writes.`,
    );
    this.displayPrompt();
  },
});
function hasScalasemProperties(component) {
  return Boolean(
    component?.properties?.some((property) =>
      property?.name?.startsWith("cdx:scalasem:"),
    ),
  );
}

cdxgenRepl.defineCommand("scalasemsummary", {
  help: "summarize Scala Evinse/scalasem metadata and evidence coverage",
  action() {
    const interactiveBom = getInteractiveBom();
    if (!interactiveBom) {
      warn("No BOM is loaded. Use .import command to import an SBOM");
      this.displayPrompt();
      return;
    }
    if (!hasScalasemProperties(interactiveBom.metadata?.component)) {
      console.log(
        "No scalasem properties found. Generate an evidence BOM with evinse -l scala or cdxgen --evidence to use this view.",
      );
      this.displayPrompt();
      return;
    }
    const rootComponent = interactiveBom.metadata?.component || {};
    const components = interactiveBom.components || [];
    const occurrences = components.reduce(
      (total, component) =>
        total + (component?.evidence?.occurrences?.length || 0),
      0,
    );
    const occurrencesWithLine = components.reduce(
      (total, component) =>
        total +
        (component?.evidence?.occurrences || []).filter(
          (occurrence) => occurrence?.line,
        ).length,
      0,
    );
    const callstacks = components.filter(
      (component) => component?.evidence?.callstack?.frames?.length,
    ).length;
    const cryptoAssets = components.filter(
      (component) => component?.type === "cryptographic-asset",
    ).length;
    printKeyValueTable("Scala Evinse / scalasem summary", [
      [
        "Schema version",
        getPropertyValue(rootComponent, "cdx:scalasem:schemaVersion"),
      ],
      [
        "Facts source",
        getPropertyValue(rootComponent, "cdx:scalasem:factsSource"),
      ],
      [
        "Scala versions",
        getPropertyValue(rootComponent, "cdx:scalasem:scalaVersions"),
      ],
      ["Platforms", getPropertyValue(rootComponent, "cdx:scalasem:platforms")],
      [
        "Files analyzed",
        getPropertyValue(rootComponent, "cdx:scalasem:filesAnalyzed"),
      ],
      ["Degraded", getPropertyValue(rootComponent, "cdx:scalasem:degraded")],
      ...(rootComponent.properties || [])
        .filter((property) =>
          property?.name?.startsWith("cdx:scalasem:diagnostic:"),
        )
        .map((property) => [
          `Diagnostic ${property.name.slice("cdx:scalasem:diagnostic:".length)}`,
          property.value,
        ]),
      [
        "Components with occurrences",
        components.filter((c) => c?.evidence?.occurrences?.length).length,
      ],
      ["Occurrences", occurrences],
      ["Occurrences with line", occurrencesWithLine],
      ["Components with call stacks", callstacks],
      ["Crypto assets", cryptoAssets],
      ["Services", (interactiveBom.services || []).length],
    ]);
    this.displayPrompt();
  },
});

cdxgenRepl.defineCommand("auditfindings", {
  help: "summarize cdx-audit and bom-audit annotations from the loaded BOM",
  action() {
    if (!sbom) {
      warn("No BOM is loaded. Use .import command to import an SBOM");
      this.displayPrompt();
      return;
    }
    const auditAnnotations = getAuditAnnotations();
    if (!auditAnnotations.length) {
      console.log(
        "No audit annotations found. Generate an SBOM with --bom-audit or import a BOM enriched by cdx-audit.",
      );
      this.displayPrompt();
      return;
    }
    const rows = [
      ["Engine", "Severity", "Rule", "Target / Edge", "Next action"],
    ];
    auditAnnotations.forEach((annotation) => {
      const props = annotation.properties;
      rows.push([
        props["cdx:audit:engine"] || "bom-audit",
        props["cdx:audit:severity"] || "unknown",
        props["cdx:audit:topFinding:ruleId"] ||
          props["cdx:audit:ruleId"] ||
          "-",
        props["cdx:audit:dispatch:edge"] ||
          props["cdx:audit:target:purl"] ||
          props["cdx:audit:location:file"] ||
          annotation.firstLine,
        props["cdx:audit:nextAction"] ||
          props["cdx:audit:upstreamGuidance"] ||
          props["cdx:audit:mitigation"] ||
          "-",
      ]);
    });
    printAuditTable("Audit findings", rows);
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("auditactions", {
  help: "list next actions from predictive audit annotations",
  action() {
    if (!sbom) {
      warn("No BOM is loaded. Use .import command to import an SBOM");
      this.displayPrompt();
      return;
    }
    const auditAnnotations = getAuditAnnotations().filter(
      (annotation) => annotation.properties["cdx:audit:nextAction"],
    );
    if (!auditAnnotations.length) {
      console.log(
        "No predictive next actions found. Import a BOM annotated by cdx-audit to review remediation guidance.",
      );
      this.displayPrompt();
      return;
    }
    const rows = [["Severity", "Target", "Next action", "Upstream guidance"]];
    auditAnnotations.forEach((annotation) => {
      const props = annotation.properties;
      rows.push([
        props["cdx:audit:severity"] || "unknown",
        props["cdx:audit:dispatch:edge"] ||
          props["cdx:audit:target:purl"] ||
          annotation.firstLine,
        props["cdx:audit:nextAction"] || "-",
        props["cdx:audit:upstreamGuidance"] || "-",
      ]);
    });
    printAuditTable("Predictive audit actions", rows);
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("dispatchedges", {
  help: "show local sender to receiver workflow edges captured by predictive audit",
  action() {
    if (!sbom) {
      warn("No BOM is loaded. Use .import command to import an SBOM");
      this.displayPrompt();
      return;
    }
    const auditAnnotations = getAuditAnnotations().filter(
      (annotation) => annotation.properties["cdx:audit:dispatch:edge"],
    );
    if (!auditAnnotations.length) {
      console.log(
        "No local dispatch edges found. Import a BOM annotated by cdx-audit with correlated workflow dispatch findings.",
      );
      this.displayPrompt();
      return;
    }
    const rows = [["Severity", "Rule", "Sender -> Receiver", "Receiver files"]];
    auditAnnotations.forEach((annotation) => {
      const props = annotation.properties;
      rows.push([
        props["cdx:audit:severity"] || "unknown",
        props["cdx:audit:topFinding:ruleId"] || "-",
        props["cdx:audit:dispatch:edge"] || annotation.firstLine,
        props["cdx:audit:dispatch:receiverFiles"] || "-",
      ]);
    });
    printAuditTable("Predictive workflow dispatch edges", rows);
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("osinfocategories", {
  help: "view the category names for the OS info from the obom",
  async action() {
    if (sbom) {
      try {
        const expression = jsonata(
          '$distinct(components.properties[name="cdx:osquery:category"].value)',
        );
        const catgories = await expression.evaluate(sbom);
        if (!catgories) {
          console.log(
            "Unable to retrieve the os info categories. Only OBOMs generated by cdxgen are supported by this tool.",
          );
        } else {
          console.log(catgories.join("\n"));
        }
      } catch (e) {
        console.log(e);
      }
    } else {
      warn("No OBOM is loaded. Use .import command to import an OBOM");
    }
    this.displayPrompt();
  },
});
// OBOM-specific analyst helper tips for SOC/IR and compliance workflows.
cdxgenRepl.defineCommand("obomtips", {
  help: "show analyst tips and useful commands for OBOM investigations",
  action() {
    console.log("OBOM analyst quick guide:");
    console.log("1. .osinfocategories");
    console.log(
      "2. Run an OS-query category command from .help (examples below)",
    );
    console.log("   .processes");
    console.log("   .services_snapshot");
    console.log("   .scheduled_tasks");
    console.log("   .startup_items");
    console.log("3. .inspect <name>");
    console.log("4. .services / .print / .summary for quick pivots");
    console.log(
      "Tip: Generate with --bom-audit --bom-audit-categories obom-runtime for prioritized findings.",
    );
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("hbomtips", {
  help: "show analyst tips and useful commands for HBOM investigations",
  action() {
    console.log("HBOM analyst quick guide:");
    console.log("1. .hbomsummary");
    console.log("2. .hbomclasses");
    console.log("3. .hbomevidence");
    console.log("4. .hbomdiagnostics");
    console.log("5. .hbomfirmware / .hbombuses / .hbompower");
    console.log(
      "6. .auditfindings to review hbom-security, hbom-performance, and hbom-compliance findings",
    );
    console.log("7. .search <hardwareClass or device name>");
    console.log(
      'Tip: .query components[properties[name="cdx:hbom:hardwareClass" and value="storage"]] filters directly by hardware class.',
    );
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("golemtips", {
  help: "show analyst tips and useful commands for Go Evinse/Golem investigations",
  action() {
    console.log("Go Evinse/Golem analyst quick guide:");
    console.log("1. .golemsummary");
    console.log("2. .golemhotspots");
    console.log("3. .golemcoverage");
    console.log("4. .occurrences / .callstack for evidence details");
    console.log("5. .auditfindings after running --bom-audit or cdx-audit");
    console.log("6. .inspect <component name or purl fragment>");
    console.log(
      "Tip: use --bom-audit-categories golem for focused Golem findings.",
    );
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("licenses", {
  help: "visualize license distribution",
  async action() {
    if (!sbom?.components) {
      warn("No SBOM loaded.");
      this.displayPrompt();
      return;
    }
    const licenseCounts = {};
    let unknown = 0;
    sbom.components.forEach((c) => {
      if (c.licenses && c.licenses.length > 0) {
        c.licenses.forEach((l) => {
          const name = l.license?.id || l.license?.name || "Unknown";
          licenseCounts[name] = (licenseCounts[name] || 0) + 1;
        });
      } else {
        unknown++;
      }
    });
    if (unknown > 0) licenseCounts["None/Unknown"] = unknown;
    const sorted = Object.entries(licenseCounts).sort((a, b) => b[1] - a[1]);
    if (!sorted.length) {
      warn("The SBOM has no components.");
      this.displayPrompt();
      return;
    }
    const maxVal = sorted[0][1];
    const columns = process.stdout.isTTY ? view.columns() : 114;
    const barWidth = Math.max(10, Math.min(40, columns - 40));
    const nameWidth = Math.max(16, Math.min(60, columns - barWidth - 14));
    const theme = ui.theme;
    console.log("\nLicense Distribution:\n");
    sorted.forEach(([license, count]) => {
      let icon = theme.success(theme.symbols.success);
      if (["GPL", "AGPL"].some((r) => license.includes(r))) {
        icon = theme.warning(theme.symbols.warning);
      }
      if (license === "None/Unknown") {
        icon = theme.muted(theme.symbols.note);
      }
      const bar = renderBar(theme, count, maxVal, barWidth);
      console.log(
        `${icon} ${license.padEnd(nameWidth)} ${theme.muted("|")} ${theme.accent(bar)} (${count})`,
      );
    });
    console.log("");
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("inspect", {
  help: "view full JSON details of a component: .inspect <name_search_string>",
  async action(nameStr) {
    if (!nameStr) {
      warn("Specify a component name or purl fragment. Eg: .inspect lodash");
      this.displayPrompt();
      return;
    }
    if (sbom?.components) {
      const found = sbom.components.find(
        (c) =>
          c.name.toLowerCase().includes(nameStr.toLowerCase()) ||
          c.purl?.includes(nameStr),
      );
      if (found) {
        console.log(JSON.stringify(found, null, 2));
      } else {
        fail("Component not found.");
      }
    }
    this.displayPrompt();
  },
});
cdxgenRepl.defineCommand("tagcloud", {
  help: "generate a text/tag cloud based on component descriptions and tags",
  action() {
    if (!sbom?.components) {
      warn("No SBOM loaded.");
      this.displayPrompt();
      return;
    }
    const stopWords = new Set([
      "the",
      "and",
      "for",
      "with",
      "that",
      "this",
      "from",
      "are",
      "can",
      "use",
      "library",
      "framework",
      "package",
      "component",
      "module",
      "application",
      "software",
      "tool",
      "version",
      "implementation",
      "support",
      "based",
      "provided",
      "provides",
      "using",
      "api",
      "interface",
      "data",
      "system",
      "http",
      "https",
      "com",
      "org",
      "net",
      "git",
      "source",
      "code",
      "file",
      "project",
      "open",
      "free",
      "web",
      "runtime",
      "client",
      "server",
      "utils",
    ]);
    const wordCounts = new Map();
    const addWord = (w) => {
      if (!w) return;
      const clean = w.toLowerCase().replace(/[^a-z0-9-]/g, "");
      if (clean.length > 2 && !stopWords.has(clean) && Number.isNaN(clean)) {
        wordCounts.set(clean, (wordCounts.get(clean) || 0) + 1);
      }
    };
    sbom.components.forEach((c) => {
      if (c.tags) {
        c.tags.forEach((t) => {
          addWord(t);
          addWord(t);
        });
      }
      if (c.description) {
        c.description.split(/\s+/).forEach(addWord);
      }
      if (c.group) {
        addWord(c.group);
      }
    });
    if (wordCounts.size === 0) {
      warn("Not enough text data found in Description or Tags.");
      this.displayPrompt();
      return;
    }
    let sortedWords = Array.from(wordCounts.entries()).sort(
      (a, b) => b[1] - a[1],
    );
    sortedWords = sortedWords.slice(0, 100);
    const maxCount = sortedWords[0][1];
    const minCount = sortedWords[sortedWords.length - 1][1];
    const theme = ui.theme;
    const styles = {
      tier1: (str) => theme.strong(theme.accent(str.toUpperCase())),
      tier2: (str) => theme.accent(str),
      tier3: (str) => theme.success(str),
      tier4: (str) => theme.muted(str),
    };
    const cloudNodes = sortedWords.map(([word, count]) => {
      const score = (count - minCount) / (maxCount - minCount || 1);
      let styledWord = "";
      if (score > 0.7) styledWord = styles.tier1(word);
      else if (score > 0.4) styledWord = styles.tier2(word);
      else if (score > 0.1) styledWord = styles.tier3(word);
      else styledWord = styles.tier4(word);
      return styledWord;
    });
    for (let i = cloudNodes.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [cloudNodes[i], cloudNodes[j]] = [cloudNodes[j], cloudNodes[i]];
    }
    console.log("\nWord Cloud\n");
    const terminalWidth = process.stdout.columns || 80;
    let currentLine = "";
    cloudNodes.forEach((node) => {
      const visualLength = stripAnsi(node).length + 1;
      if (currentLine.length + visualLength > terminalWidth) {
        console.log(currentLine);
        currentLine = "";
      }
      currentLine += `${node} `;
    });
    console.log(currentLine);
    console.log("\n");
    this.displayPrompt();
  },
});
// Let's dynamically define more commands from the queries
[
  "apk_packages",
  "apt_sources",
  "behavioral_reverse_shell",
  "certificates",
  "chrome_extensions",
  "crontab_snapshot",
  "deb_packages",
  "docker_container_ports",
  "docker_containers",
  "docker_networks",
  "docker_volumes",
  "etc_hosts",
  "firefox_addons",
  "gatekeeper",
  "vscode_extensions",
  "homebrew_packages",
  "installed_applications",
  "interface_addresses",
  "kernel_info",
  "kernel_integrity",
  "kernel_modules",
  "ld_preload",
  "elevated_processes",
  "listening_ports",
  "os_version",
  "pipes",
  "pipes_snapshot",
  "portage_packages",
  "processes",
  "secureboot_certificates",
  "privileged_listening_ports",
  "npm_packages",
  "python_packages",
  "rpm_packages",
  "scheduled_tasks",
  "services_snapshot",
  "startup_items",
  "system_info_snapshot",
  "windows_drivers",
  "windows_patches",
  "windows_programs",
  "windows_shared_resources",
  "yum_sources",
  "appcompat_shims",
  "browser_plugins",
  "certificates",
  "chocolatey_packages",
  "chrome_extensions",
  "etc_hosts",
  "firefox_addons",
  "ie_extensions",
  "kernel_info",
  "npm_packages",
  "opera_extensions",
  "pipes_snapshot",
  "process_open_handles_snapshot",
  "process_open_sockets",
  "safari_extensions",
  "scheduled_tasks",
  "services_snapshot",
  "startup_items",
  "routes",
  "system_info_snapshot",
  "win_version",
  "windows_firewall_rules",
  "windows_optional_features",
  "windows_programs",
  "windows_shared_resources",
  "windows_update_history",
  "wmi_cli_event_consumers",
  "wmi_cli_event_consumers_snapshot",
  "wmi_event_filters",
  "wmi_filter_consumer_binding",
].forEach((c) => {
  cdxgenRepl.defineCommand(c, {
    help: `query the ${c} category from the OS info`,
    async action() {
      if (sbom) {
        try {
          const expression = jsonata(
            `components[properties[name="cdx:osquery:category" and value="${c}"]]`,
          );
          let components = await expression.evaluate(sbom);
          if (!components) {
            console.log("No results found.");
          } else {
            if (!Array.isArray(components)) {
              components = [components];
            }
            printOSTable({ components });
          }
        } catch (e) {
          console.log(e);
        }
      } else {
        warn("No OBOM is loaded. Use .import command to import an OBOM");
      }
      this.displayPrompt();
    },
  });
});
