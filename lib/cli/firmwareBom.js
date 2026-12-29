/**
 * BOMs of firmware images. The model is described in docs/FIRMWARE.md.
 */

import { statSync } from "node:fs";
import { basename, join } from "node:path";

import { deferFailOnError } from "../core/deferredExit.js";
import {
  checksumFile,
  getTmpDir,
  safeMkdtempSync,
  safeRmSync,
} from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { reportMessage } from "../core/messages.js";
import { romiExtract, romiScan } from "../ecosystems/romi.js";
import { mergeDependencies } from "../inventory/depsUtils.js";
import { recordFirmwareNetworkStack } from "../inventory/firmwareFacts.js";
import { importFirmwareKeys } from "../inventory/firmwareKeys.js";
import {
  addFirmwareProperty,
  firmwareProperty,
} from "../inventory/firmwareModel.js";
import {
  addFirmwareDiagnostic,
  createFirmwareImage,
  firmwareComponentsFromReport,
  markFirmwareIncomplete,
} from "../inventory/firmwareReport.js";
import { importFirmwareSboms } from "../inventory/firmwareSboms.js";
import { getPluginToolComponents } from "../managers/binary.js";
import { buildBomNSData, createDefaultParentComponent } from "./bomAssembly.js";
import { collectFirmwareInputs } from "./firmwareInputs.js";
import { addFilesystemPackages } from "./firmwarePackages.js";

/** Failures that are the state of the installation, not of the image. */
const INSTALLATION_FAILURES = new Set([
  "helper-missing",
  "helper-not-run",
  "helper-version",
]);

/** The romi tool component, with the databases that its names come from. */
function romiTool({ version, databases }) {
  const [bundled] = getPluginToolComponents(["romi"]);
  const tool = bundled ?? { type: "application", name: "romi" };
  tool.version = version;
  for (const [name, edition] of Object.entries(databases)) {
    addFirmwareProperty(tool, `database:${name}`, edition);
  }
  return tool;
}

/**
 * Add tools that are not in a list yet. Every image and filesystem reports the
 * tools it was read with.
 *
 * @param {Object[]} tools Tool components, changed in place
 * @param {Object[]} found Tool components to add
 * @returns {void}
 */
export function addTools(tools, found) {
  for (const tool of found) {
    if (
      !tools.some(
        (known) => known.name === tool.name && known.version === tool.version,
      )
    ) {
      tools.push(tool);
    }
  }
}

/**
 * The tools of a scan with those of its firmware images.
 *
 * @param {Object[]|{components: Object[]}|undefined} known Tools so far
 * @param {Object[]} found Tools of the images
 * @returns {Object[]|{components: Object[]}|undefined} All tools
 */
export function withScanTools(known, found) {
  if (!found.length) {
    return known;
  }
  const tools = [...(Array.isArray(known) ? known : known?.components || [])];
  addTools(tools, found);
  return tools;
}

async function unopenedImage({ file, name, format }, failure, options) {
  const image = createFirmwareImage({
    name,
    sha256: await checksumFile("sha256", file),
    size: statSync(file).size,
    format,
  });
  addFirmwareDiagnostic(image, failure.code, failure.message);
  markFirmwareIncomplete(image);
  if (failure.code !== "helper-not-run") {
    reportMessage(
      "CDX1909",
      { tool: "romi", path: file, reason: failure.message },
      { ecosystem: "firmware", subject: file },
    );
  }
  if (!INSTALLATION_FAILURES.has(failure.code)) {
    deferFailOnError(options, {
      ecosystem: "firmware",
      tool: "romi",
      detail: `the analysis of ${name} failed: ${failure.message}`,
    });
  }
  return { image, components: [], dependencies: [], tools: [] };
}

/**
 * Describe one image.
 *
 * @param {{file: string, name: string, format?: string}} input Image file
 * @param {Object} options CLI options
 * @param {string|undefined} extractedDir Directory for the filesystems of the
 *   image, or undefined to leave them out
 * @returns {Promise<{image: Object, components: Object[],
 *   dependencies: Object[], tools: Object[]}>} The image, what is in it, the
 *   dependencies between those components and the tools that were used
 */
export async function describeFirmware(input, options, extractedDir) {
  let result;
  let extractFailure;
  if (extractedDir) {
    result = romiExtract(input.file, extractedDir, options);
    // A full disk or an unwritable tree still leaves the rest to be described.
    if (result.failure?.code === "helper-failed") {
      extractFailure = result.failure;
      result = undefined;
    }
  }
  result ??= romiScan(input.file, options);
  if (result.failure) {
    return await unopenedImage(input, result.failure, options);
  }
  const { report } = result;
  const { image, components, dependencies, byPath } =
    firmwareComponentsFromReport(report, { name: input.name });
  const context = {
    imageSha256: report.input.sha256,
    byPath,
    specVersion: options.specVersion,
    extractedDir: extractFailure ? undefined : extractedDir,
  };
  const sboms = importFirmwareSboms(report, context);
  const keys = importFirmwareKeys(report, context);
  addFirmwareProperty(image, "embeddedSbomCount", sboms.sbomCount);
  dependencies.push(...sboms.dependencies, ...keys.dependencies);
  const tools = [romiTool(report.romi)];
  if (extractFailure) {
    addFirmwareDiagnostic(
      image,
      "extract-failed",
      `the filesystems of the image were not read: ${extractFailure.message}`,
    );
    markFirmwareIncomplete(image);
  } else if (extractedDir) {
    const packages = await addFilesystemPackages(report, {
      byPath,
      extractedDir,
      options,
    });
    dependencies.push(...packages.dependencies);
    addTools(tools, packages.tools);
  }
  // SBOM data that lies directly in the image is a part of it like the others.
  components.push(...(image.components || []));
  delete image.components;
  recordFirmwareNetworkStack(image, components);
  return { image, components, dependencies, tools };
}

function addOccurrence(component, location) {
  component.evidence ??= {};
  component.evidence.occurrences ??= [];
  component.evidence.occurrences.push({ location });
}

/** The component that stands for a directory or an archive of images. */
async function describeInputSet(path, options, notes) {
  let subject;
  if (statSync(path).isDirectory()) {
    subject = createDefaultParentComponent(path, "generic", options);
  } else {
    const sha256 = await checksumFile("sha256", path);
    subject = {
      type: "file",
      name: basename(path),
      "bom-ref": `file:${sha256}`,
      hashes: [{ alg: "SHA-256", content: sha256 }],
    };
  }
  for (const { code, message } of notes) {
    addFirmwareDiagnostic(subject, code, message);
  }
  return subject;
}

/**
 * Create the BOM of a firmware image, or of the images in a directory.
 *
 * @param {string} path Image file, ZIP archive of images, or directory
 * @param {Object} options CLI options
 * @returns {Promise<Object>} BOM data
 */
export async function createFirmwareBom(path, options) {
  const workDir = safeMkdtempSync(join(getTmpDir(), "cdxgen-firmware-"));
  const images = new Map();
  const dependencies = [];
  const tools = [];
  let inputs;
  try {
    inputs = await collectFirmwareInputs(path, options, workDir);
    for (const [index, input] of inputs.images.entries()) {
      const extractedDir = join(workDir, `image-${index}`);
      let found;
      try {
        found = await describeFirmware(
          {
            file: input.file,
            name: basename(input.location),
            format: input.format,
          },
          options,
          extractedDir,
        );
      } finally {
        safeRmSync(extractedDir, { recursive: true, force: true });
      }
      if (input.note) {
        addFirmwareDiagnostic(found.image, input.note.code, input.note.message);
        markFirmwareIncomplete(found.image);
      }
      addTools(tools, found.tools);
      const ref = found.image["bom-ref"];
      if (!images.has(ref)) {
        images.set(ref, found);
        dependencies.push(...found.dependencies);
      }
      if (!inputs.single) {
        // Copies of one image are one component with several locations.
        addOccurrence(images.get(ref).image, input.location);
      }
    }
  } finally {
    safeRmSync(workDir, { recursive: true, force: true });
  }
  options.tools = withScanTools(options.tools, tools);
  thoughtLog(
    `I found ${images.size} firmware image(s) in ${basename(path)}. Let's see what is in them.`,
  );
  const found = [...images.values()];
  const subject = inputs.single
    ? found[0].image
    : await describeInputSet(path, options, inputs.notes);
  const metadataProperties = options.isPathBom
    ? inputs.notes.map(({ code, message }) =>
        firmwareProperty("diagnostic", `${code}: ${message}`),
      )
    : [
        {
          name: "cdx:bom:componentSrcFiles",
          value: inputs.images.map(({ location }) => location).join("\\n"),
        },
      ];
  const bomData = buildBomNSData(options, [], "firmware", {
    src: path,
    filename: path,
    // In a scan of several types the subject is the project around the image.
    parentComponent: options.isPathBom ? undefined : subject,
    metadataProperties,
  });
  bomData.bomJson ??= {};
  if (options.isPathBom) {
    bomData.needsSubject = true;
    bomData.metadataProperties = metadataProperties;
  }
  // A name given with --project-name replaces the subject. The image is then a
  // component of that project, so that its facts and its reference remain.
  const isSubject =
    inputs.single &&
    bomData.bomJson.metadata?.component?.["bom-ref"] === subject["bom-ref"];
  bomData.bomJson.components = isSubject
    ? found[0].components
    : found.map(({ image, components }) => ({
        ...image,
        ...(components.length ? { components } : {}),
      }));
  // The dependencies of a package and the files it provides come separately.
  bomData.dependencies = mergeDependencies(dependencies, []);
  bomData.bomJson.dependencies = bomData.dependencies;
  return bomData;
}
