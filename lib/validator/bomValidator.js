import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";

import { Purl } from "@cdxgen/cdx-purl";

import { DEBUG_MODE, readEnvironmentVariable } from "../core/activity.js";
import { thoughtLog } from "../core/logger.js";
import { dirNameStr } from "../core/paths.js";
import { SPDX_JSONLD_CONTEXT, SPDX_SPEC_VERSION } from "../core/spdx.js";
import { escapeControlCharacters } from "../core/text.js";
import {
  isCycloneDxSpecVersionAtLeast,
  toCycloneDxSpecVersionString,
} from "../inventory/bomUtils.js";
import { collectDeclaredRefIds } from "../inventory/cyclonedx20Common.js";
import { isPartialTree } from "../inventory/depsUtils.js";
import {
  hasExcessiveSlashRun,
  isValidPurl,
  parsePurlLoose,
} from "../inventory/purl.js";
import { isValidIdnEmail } from "../parsers/email.js";
import { isValidDate, isValidDateTime, isValidUri } from "./formats.js";
import { canonicalize, withCanonicalKeys } from "./uniqueItems.js";

const dirName = dirNameStr;
// The v13 floor is spec 1.6. 1.4 and 1.5 were dropped here so that the JS and
// Rust (`cdxrs validate`) validators agree on what they accept: cdxrs supports
// 1.6/1.7 only, and while the two sets differed, whether a 1.5 BOM passed
// validation depended on whether a cdxrs binary happened to be installed.
const SUPPORTED_CYCLONEDX_SCHEMA_VERSIONS = new Set(["1.6", "1.7", "2.0"]);
const PLACEHOLDER_COMPONENT_NAMES = new Set(["app", "application", "project"]);
const SPDX_EXPORT_TYPES = new Set([
  "CreationInfo",
  "Relationship",
  "SpdxDocument",
  "software_File",
  "software_Package",
]);
const NPM_NATIVE_ADDON_EVIDENCE_PROPERTIES = new Set([
  "cdx:npm:native_addon",
  "cdx:npm:has_binary",
  "cdx:npm:os",
  "cdx:npm:cpu",
]);
let spdxExportSchemaValidator;
const cycloneDxSchemaValidators = new Map();

/**
 * Load ajv for the runtime compilation fallback. ajv is a development
 * dependency, because the validators are pre-compiled, so a production install
 * does not have it and the fallback has to say so.
 *
 * @returns {Promise<{Ajv: Function, Ajv2020: Function}>} The ajv classes
 */
const loadAjv = async () => {
  try {
    const [{ default: Ajv }, { default: Ajv2020 }] = await Promise.all([
      import("ajv"),
      import("ajv/dist/2020.js"),
    ]);
    return { Ajv, Ajv2020 };
  } catch (err) {
    throw new Error(
      `The pre-compiled CycloneDX validators are unavailable and ajv, which compiles them at runtime, is not installed (${err.message}). Reinstall cdxgen, or run "pnpm run gen:validators" in a source checkout.`,
      { cause: err },
    );
  }
};

/**
 * Compile a schema validator at runtime.
 *
 * This is the fallback used when the pre-compiled module from
 * `contrib/gen-validators.mjs` is not available (e.g. during development
 * before `pnpm run gen:validators` has been run). It pays the full ~114 ms
 * compilation cost on the first call per spec version per process, and needs
 * ajv, which a production install does not include.
 *
 * @param {string} specVersion CycloneDX spec version ("1.6", "1.7", "2.0")
 * @returns {Promise<Function>} Validator function
 */
const compileSchemaValidator = async (specVersion) => {
  const { Ajv, Ajv2020 } = await loadAjv();
  let validate;
  if (isCycloneDxSpecVersionAtLeast(specVersion, "2.0")) {
    const ajv = new Ajv2020(AJV_OPTIONS);
    useLinearUniqueItems(ajv);
    addCycloneDxFormats(ajv);
    // The 2.0 draft pins its own cryptography definitions; the 1.7 schema
    // keeps reading data/cryptography-defs.schema.json below.
    addDraft2020BundledSchema(
      ajv,
      readJsonSchema("cyclonedx-2.0-cryptography-defs.schema.json"),
      "https://cyclonedx.org/schema/cryptography-defs.schema.json",
    );
    addDraft2020BundledSchema(
      ajv,
      readJsonSchema("behavior-taxonomy.schema.json"),
      "https://cyclonedx.org/schema/behavior-taxonomy.schema.json",
    );
    addDraft2020BundledSchema(
      ajv,
      readJsonSchema("jsf-0.82.schema.json"),
      "https://cyclonedx.org/schema/jsf-0.82.schema.json",
    );
    addDraft2020BundledSchema(
      ajv,
      readJsonSchema("spdx.schema.json"),
      "https://cyclonedx.org/schema/spdx.schema.json",
    );
    validate = ajv.compile(readJsonSchema("cyclonedx-2.0-bundled.schema.json"));
  } else {
    const schemas = [
      readJsonSchema(`bom-${specVersion}.schema.json`),
      readJsonSchema("jsf-0.82.schema.json"),
      readJsonSchema("spdx.schema.json"),
    ];
    if (isCycloneDxSpecVersionAtLeast(specVersion, "1.7")) {
      schemas.push(readJsonSchema("cryptography-defs.schema.json"));
    }
    const ajv = new Ajv({
      ...AJV_OPTIONS,
      schemas,
    });
    useLinearUniqueItems(ajv);
    addCycloneDxFormats(ajv);
    validate = ajv.getSchema(
      `http://cyclonedx.org/schema/bom-${specVersion}.schema.json`,
    );
  }
  return validate;
};

/**
 * Return the schema validator for a CycloneDX spec version.
 *
 * Prefers the pre-compiled module generated by `contrib/gen-validators.mjs`
 * (skips ~114 ms of ajv compilation per process). Falls back to runtime
 * compilation if the generated file is missing. Set
 * `CDXGEN_PRECOMPILED_VALIDATORS=0` to always compile, which is how the two
 * paths are compared for equivalence.
 *
 * Returns a Promise that resolves to the validator function, so callers must
 * `await` the result. The promise is cached so repeated calls for the same
 * version resolve instantly.
 *
 * @param {string} specVersion CycloneDX spec version ("1.6", "1.7", "2.0")
 * @returns {Promise<Function>} Validator function (call with data to validate)
 */
const getCycloneDxSchemaValidator = (specVersion) => {
  if (cycloneDxSchemaValidators.has(specVersion)) {
    return cycloneDxSchemaValidators.get(specVersion);
  }
  const precompiledDisabled = ["0", "false"].includes(
    (readEnvironmentVariable("CDXGEN_PRECOMPILED_VALIDATORS") || "")
      .trim()
      .toLowerCase(),
  );
  const promise = precompiledDisabled
    ? compileSchemaValidator(specVersion)
    : import(`./generated/validate-${specVersion}.mjs`)
        .then((mod) => mod.default || mod.validate)
        .catch((err) => {
          // The two validators are equivalent, so falling back only costs the
          // compilation time. Saying so keeps a missing or unreadable generated
          // module from looking like a validation result.
          thoughtLog(
            `Pre-compiled validator for CycloneDX ${specVersion} is unavailable (${err.message}); compiling the schema instead.`,
          );
          return compileSchemaValidator(specVersion);
        });
  cycloneDxSchemaValidators.set(specVersion, promise);
  return promise;
};

const SPDX_EXPORT_AJV_OPTIONS = {
  strict: false,
  validateSchema: false,
  logger: false,
  verbose: true,
  code: {
    source: true,
    lines: true,
    optimize: true,
  },
};

const AJV_OPTIONS = {
  strict: false,
  logger: false,
  verbose: true,
  code: {
    source: true,
    lines: true,
    optimize: true,
  },
};

/**
 * Replace Ajv's `uniqueItems` implementation with one that runs in linear time.
 *
 * Ajv compares every pair of items with a deep equality check, which is
 * quadratic in the length of the array. The CycloneDX schema sets the keyword
 * on 46 arrays, `components` among them, so a BOM describing a container image
 * spends the bulk of its validation there. Comparing canonical serialisations
 * through a set decides the same question in one pass.
 *
 * @param {object} ajv Ajv instance whose validators are about to be compiled
 */
const useLinearUniqueItems = (ajv) => {
  ajv.removeKeyword("uniqueItems");
  ajv.addKeyword({
    keyword: "uniqueItems",
    type: "array",
    schemaType: "boolean",
    errors: false,
    error: {
      message: "must NOT have duplicate items",
    },
    validate: (schema, data) => {
      if (schema === false || !Array.isArray(data) || data.length < 2) {
        return true;
      }
      const seen = new Set();
      for (const item of data) {
        const key = canonicalize(item);
        if (seen.has(key)) {
          return false;
        }
        seen.add(key);
      }
      return true;
    },
  });
};

/**
 * Register the formats the CycloneDX schemas assert: `date`, `date-time`,
 * `uri` and `idn-email`. Without a registration `strict: false` accepts any
 * string for a format, and `cdxrs validate` checks them, so a malformed
 * contact address would pass here and fail there.
 * `contrib/gen-validators.mjs` registers the same set for the pre-compiled
 * validators.
 *
 * @param {object} ajv Ajv instance whose validators are about to be compiled
 */
const addCycloneDxFormats = (ajv) => {
  ajv.addFormat("date", isValidDate);
  ajv.addFormat("date-time", isValidDateTime);
  ajv.addFormat("uri", isValidUri);
  ajv.addFormat("idn-email", isValidIdnEmail);
};

const readJsonSchema = (fileName) =>
  JSON.parse(readFileSync(join(dirName, "data", fileName), "utf-8"));

const addDraft2020BundledSchema = (ajv, schema, schemaId) => {
  const bundledSchema = { ...schema };
  delete bundledSchema.$schema;
  bundledSchema.$id = schemaId;
  ajv.addSchema(bundledSchema);
};

const getSpdxElementId = (element) => element?.spdxId || element?.["@id"];

/**
 * Return the validator for the SPDX export subset, or null when it cannot be
 * loaded.
 *
 * `validateSpdx()` is synchronous, so the pre-compiled module is loaded with
 * `require()`, which reads an ES module that has no top-level await. When
 * that is not possible (a runtime without `require()` of ES modules, or a
 * missing generated file) the schema is compiled with ajv if it is installed.
 */
const getSpdxExportSchemaValidator = () => {
  if (spdxExportSchemaValidator !== undefined) {
    return spdxExportSchemaValidator;
  }
  const localRequire = createRequire(import.meta.url);
  try {
    const mod = localRequire("./generated/validate-spdx-export.mjs");
    spdxExportSchemaValidator = mod.default || mod.validate || null;
    if (spdxExportSchemaValidator) {
      return spdxExportSchemaValidator;
    }
  } catch (err) {
    thoughtLog(
      `Pre-compiled SPDX export validator is unavailable (${err.message}); compiling the schema instead.`,
    );
  }
  try {
    const Ajv2020 = localRequire("ajv/dist/2020.js");
    const spdxExportSchema = JSON.parse(
      readFileSync(join(dirName, "data", "spdx-export.schema.json"), "utf-8"),
    );
    const ajv = new Ajv2020(SPDX_EXPORT_AJV_OPTIONS);
    spdxExportSchemaValidator = ajv.compile(spdxExportSchema);
  } catch (_error) {
    spdxExportSchemaValidator = null;
  }
  return spdxExportSchemaValidator;
};

/**
 * Ajv errors in a form that can be printed. The validators are compiled with
 * `verbose`, so each error carries the offending value from the document in
 * `data`. That value comes from the scanned content and may hold a secret,
 * such as a CI script line with a token, so it is left out. The path, the
 * keyword, its parameters and the schema still say what is wrong and where.
 *
 * @param {object[]} errors Errors reported by an Ajv validator
 * @returns {object[]} The errors without the document values
 */
const printableSchemaErrors = (errors) =>
  (errors || []).map(({ data, ...error }) => error);

/**
 * Validate the generated bom using jsonschema
 *
 * @param {object} bomJson content
 * @param {object} [options] Validation options
 * @param {boolean} [options.deep] Run the deep validators after the schema check. Defaults to true.
 *
 * @returns {Promise<Boolean>} true if the BOM is valid. false otherwise.
 */
export const validateBom = async (bomJson, options = {}) => {
  if (!bomJson) {
    return true;
  }
  const specVersion = toCycloneDxSpecVersionString(bomJson.specVersion);
  if (!SUPPORTED_CYCLONEDX_SCHEMA_VERSIONS.has(specVersion)) {
    console.log(
      `Unsupported CycloneDX specVersion '${escapeControlCharacters(bomJson.specVersion)}'. Supported versions are ${[
        ...SUPPORTED_CYCLONEDX_SCHEMA_VERSIONS,
      ].join(", ")}.`,
    );
    return false;
  }
  const validate = await getCycloneDxSchemaValidator(specVersion);
  // The document does not change during this call, so the uniqueItems checks
  // may share their work on values that sit inside several nested arrays.
  const isValid = withCanonicalKeys(() => validate(bomJson));
  if (!isValid) {
    if (bomJson.metadata?.component?.name) {
      console.log(
        `Schema validation failed for ${escapeControlCharacters(bomJson.metadata.component.name)}`,
      );
    } else {
      console.log("Schema validation failed");
    }
    console.log(printableSchemaErrors(validate.errors));
    return false;
  }
  if (options.deep === false) {
    return true;
  }
  // Deep validation tests
  return (
    validateMetadata(bomJson) &&
    validatePurls(bomJson) &&
    validateRefs(bomJson) &&
    validateCryptoRefIntegrity(bomJson) &&
    validateProps(bomJson)
  );
};

/**
 * Validate the generated SPDX export.
 *
 * @param {object|string} spdxJson SPDX json object
 * @returns {boolean} true if the SPDX export is valid
 */
export const validateSpdx = (spdxJson) => {
  if (!spdxJson) {
    return true;
  }
  if (typeof spdxJson === "string" || spdxJson instanceof String) {
    spdxJson = JSON.parse(spdxJson);
  }
  const spdxDocument = (spdxJson?.["@graph"] || []).find(
    (element) => element?.type === "SpdxDocument",
  );
  const validateSchema = getSpdxExportSchemaValidator();
  if (!validateSchema) {
    console.log("The bundled SPDX export schema is empty or malformed.");
    return false;
  }
  if (!validateSchema(spdxJson)) {
    console.log(
      `SPDX 3.0.1 schema validation failed${spdxDocument?.name ? ` for ${escapeControlCharacters(spdxDocument.name)}` : ""}`,
    );
    console.log(printableSchemaErrors(validateSchema.errors));
    return false;
  }
  const errorList = [];
  if (spdxJson?.["@context"] !== SPDX_JSONLD_CONTEXT) {
    errorList.push(`@context must be '${SPDX_JSONLD_CONTEXT}'.`);
  }
  if (!Array.isArray(spdxJson?.["@graph"]) || !spdxJson["@graph"].length) {
    errorList.push("@graph must be a non-empty array.");
  }
  const ids = new Set();
  const knownRefs = new Set();
  let creationInfoCount = 0;
  let documentCount = 0;
  let usesExtensionProfile = false;
  for (const element of spdxJson?.["@graph"] || []) {
    if (!SPDX_EXPORT_TYPES.has(element?.type)) {
      errorList.push(`Unsupported SPDX export type '${element?.type}'.`);
    }
    const elementId = getSpdxElementId(element);
    if (!elementId || typeof elementId !== "string") {
      errorList.push(
        `Missing SPDX identifier for type '${element?.type || "unknown"}'.`,
      );
      continue;
    }
    if (ids.has(elementId)) {
      errorList.push(`Duplicate SPDX identifier '${elementId}'.`);
    }
    ids.add(elementId);
    knownRefs.add(elementId);
    if (Array.isArray(element?.extension) && element.extension.length) {
      usesExtensionProfile = true;
    }
    switch (element.type) {
      case "CreationInfo":
        creationInfoCount += 1;
        if (element.specVersion !== SPDX_SPEC_VERSION) {
          errorList.push(
            `CreationInfo '${elementId}' has unexpected specVersion '${element.specVersion}'.`,
          );
        }
        if (!Array.isArray(element.createdBy) || !element.createdBy.length) {
          errorList.push(`CreationInfo '${elementId}' must include createdBy.`);
        }
        if (!element.created) {
          errorList.push(`CreationInfo '${elementId}' must include created.`);
        }
        break;
      case "SpdxDocument":
        documentCount += 1;
        if (!element.creationInfo) {
          errorList.push(
            `SpdxDocument '${elementId}' must include creationInfo.`,
          );
        }
        // An empty element list is valid: the SPDX 3.0.1 model puts no
        // minimum on ElementCollection.element, and the export of a scan
        // that found no components legitimately has none.
        if (element.element !== undefined && !Array.isArray(element.element)) {
          errorList.push(
            `SpdxDocument '${elementId}' element must be an array when present.`,
          );
        }
        if (
          element.rootElement &&
          (!Array.isArray(element.rootElement) || !element.rootElement.length)
        ) {
          errorList.push(
            `SpdxDocument '${elementId}' rootElement must be a non-empty array when present.`,
          );
        }
        break;
      case "Relationship":
        if (
          !element.creationInfo ||
          !element.from ||
          typeof element.from !== "string"
        ) {
          errorList.push(
            `Relationship '${elementId}' must include creationInfo and from.`,
          );
        }
        if (!element.to || !Array.isArray(element.to) || !element.to.length) {
          errorList.push(`Relationship '${elementId}' must include to refs.`);
        }
        if (element.relationshipType !== "dependsOn") {
          errorList.push(
            `Relationship '${elementId}' has unsupported relationshipType '${element.relationshipType}'.`,
          );
        }
        break;
      case "software_File":
      case "software_Package":
        if (!element.creationInfo || !element.name) {
          errorList.push(
            `${element.type} '${elementId}' must include creationInfo and name.`,
          );
        }
        break;
      default:
        break;
    }
  }
  if (creationInfoCount !== 1) {
    errorList.push(
      `Expected exactly one CreationInfo, found ${creationInfoCount}.`,
    );
  }
  if (documentCount !== 1) {
    errorList.push(
      `Expected exactly one SpdxDocument, found ${documentCount}.`,
    );
  }
  for (const element of spdxJson?.["@graph"] || []) {
    const elementId = getSpdxElementId(element);
    if (element.creationInfo && !knownRefs.has(element.creationInfo)) {
      errorList.push(
        `Element '${elementId || "unknown"}' references unknown creationInfo '${element.creationInfo}'.`,
      );
    }
    if (Array.isArray(element.element)) {
      for (const ref of element.element) {
        if (!knownRefs.has(ref)) {
          errorList.push(
            `SpdxDocument '${elementId || "unknown"}' references unknown element '${ref}'.`,
          );
        }
      }
    }
    if (Array.isArray(element.rootElement)) {
      for (const ref of element.rootElement) {
        if (!knownRefs.has(ref)) {
          errorList.push(
            `SpdxDocument '${elementId || "unknown"}' references unknown rootElement '${ref}'.`,
          );
        }
      }
    }
    if (typeof element.from === "string" && !knownRefs.has(element.from)) {
      errorList.push(
        `Relationship '${elementId || "unknown"}' references unknown from '${element.from}'.`,
      );
    }
    if (Array.isArray(element.to)) {
      for (const ref of element.to) {
        if (!knownRefs.has(ref)) {
          errorList.push(
            `Relationship '${elementId || "unknown"}' references unknown to '${ref}'.`,
          );
        }
      }
    }
  }
  if (usesExtensionProfile) {
    if (!spdxDocument?.profileConformance?.includes("extension")) {
      errorList.push(
        `SpdxDocument '${spdxDocument?.spdxId || "unknown"}' must declare the extension profile when extension data is present.`,
      );
    }
  }
  if (errorList.length > 0) {
    console.log("SPDX 3.0.1 validation failed");
    console.log(errorList);
    return false;
  }
  return true;
};

/**
 * Validate the metadata object
 *
 * @param {object} bomJson Bom json object
 */
export const validateMetadata = (bomJson) => {
  const errorList = [];
  const warningsList = [];
  if (bomJson?.metadata) {
    if (
      !bomJson.metadata.component ||
      !Object.keys(bomJson.metadata.component).length
    ) {
      warningsList.push(
        "metadata.component is missing. Run cdxgen with both --project-name and --project-version argument.",
      );
    }
    if (bomJson.metadata.component) {
      // Do we have a purl and bom-ref for metadata.component
      if (!bomJson.metadata.component.purl) {
        warningsList.push("purl is missing for metadata.component");
      }
      if (!bomJson.metadata.component["bom-ref"]) {
        warningsList.push("bom-ref is missing for metadata.component");
      }
      // Do we have a version for metadata.component
      if (!bomJson.metadata.component.version) {
        warningsList.push(
          "Version is missing for metadata.component. Pass the version using --project-version argument.",
        );
      }
      const metadataName = bomJson.metadata.component.name
        ?.trim()
        .toLowerCase();
      if (metadataName && PLACEHOLDER_COMPONENT_NAMES.has(metadataName)) {
        warningsList.push(
          `metadata.component.name appears to be a placeholder ('${bomJson.metadata.component.name}'). Pass --project-name to set the correct parent component name.`,
        );
      }
      // Is the same component getting repeated inside the components block
      if (bomJson.metadata.component.components?.length) {
        for (const comp of bomJson.metadata.component.components) {
          if (comp["bom-ref"] === bomJson.metadata.component["bom-ref"]) {
            warningsList.push(
              `Found parent component with ref ${comp["bom-ref"]} in metadata.component.components`,
            );
          } else if (
            (!comp["bom-ref"] || !bomJson.metadata.component["bom-ref"]) &&
            comp["name"] === bomJson.metadata.component["name"]
          ) {
            warningsList.push(
              `Found parent component with name ${comp["name"]} in metadata.component.components`,
            );
          }
        }
      }
    }
  }
  if (DEBUG_MODE && warningsList.length !== 0) {
    console.log("===== WARNINGS =====");
    console.log(warningsList);
    thoughtLog(
      "**VALIDATION**: There are some warnings regarding the BOM Metadata.",
    );
  }
  if (errorList.length !== 0) {
    console.log(errorList);
    return false;
  }
  return true;
};

/**
 * Yield `{ purl, where }` for every purl outside the top-level `components`
 * array, which `validatePurls` walks separately for its richer per-type rules.
 *
 * Covers `metadata.component` (and its nested components),
 * `metadata.tools.components`, `services`, and components nested inside
 * top-level components.
 *
 * @param {object} bomJson Bom json object
 */
function* eachExtraPurl(bomJson) {
  function* walk(node, where) {
    if (!node || typeof node !== "object") {
      return;
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        yield* walk(node[i], `${where}[${i}]`);
      }
      return;
    }
    if (typeof node.purl === "string" && node.purl.length) {
      yield { purl: node.purl, where: `${where}.purl` };
    }
    yield* walk(node.components, `${where}.components`);
  }
  yield* walk(bomJson?.metadata?.component, "metadata.component");
  yield* walk(
    bomJson?.metadata?.tools?.components,
    "metadata.tools.components",
  );
  yield* walk(bomJson?.services, "services");
  // Nested components only — the top-level entries themselves are covered by
  // the main loop, which also applies the crypto-asset and qualifier rules.
  for (let i = 0; i < (bomJson?.components?.length || 0); i++) {
    yield* walk(
      bomJson.components[i].components,
      `components[${i}].components`,
    );
  }
}

/**
 * Validate the format of all purls
 *
 * A cryptographic asset needs neither `cryptoProperties.oid` nor
 * `cryptoProperties.algorithmProperties`: the specification requires only
 * `assetType`, and its own examples declare an algorithm by family and a
 * certificate without them. Both are warnings here, since cdxgen's output
 * always sets them.
 *
 * @param {object} bomJson Bom json object
 * @param {{ warnings?: string[] }} [options] `warnings`, when given, receives
 *   the cryptographic-asset warnings, so a caller can report them without the
 *   debug log.
 */
export const validatePurls = (bomJson, { warnings } = {}) => {
  const errorList = [];
  const warningsList = [];
  const warn = (message) => {
    warningsList.push(message);
    if (warnings) {
      warnings.push(message);
    }
  };
  let frameworksCount = 0;
  if (bomJson?.components) {
    for (const comp of bomJson.components) {
      if (comp.type === "framework") {
        frameworksCount += 1;
      }
      if (comp.type === "cryptographic-asset") {
        // A cryptographic asset carries no purl, so it is named by its
        // bom-ref and name.
        const asset = [comp["bom-ref"], comp.name].filter(Boolean).join(" ");
        if (comp.purl?.length) {
          errorList.push(
            `purl should not be defined for cryptographic-asset ${comp.purl}`,
          );
        }
        if (!comp.cryptoProperties) {
          errorList.push(
            `cryptoProperties is missing for cryptographic-asset ${asset}`,
          );
        } else if (
          comp.cryptoProperties.assetType === "algorithm" &&
          !comp.cryptoProperties.oid
        ) {
          warn(
            `cryptoProperties.oid is missing for cryptographic-asset of type algorithm ${asset}`,
          );
        } else if (
          comp.cryptoProperties.assetType === "certificate" &&
          !comp.cryptoProperties.algorithmProperties
        ) {
          warn(
            `cryptoProperties.algorithmProperties is missing for cryptographic-asset of type certificate ${asset}`,
          );
        }
      } else {
        try {
          if (comp.purl) {
            if (hasExcessiveSlashRun(comp.purl)) {
              throw new Error("purl has an excessive run of slashes");
            }
            const purlObj = Purl.parse(comp.purl);
            if (purlObj.type && purlObj.type !== purlObj.type.toLowerCase()) {
              warningsList.push(
                `purl type is not normalized to lower case ${comp.purl}`,
              );
            }
            if (
              ["npm", "golang"].includes(purlObj.type) &&
              purlObj.name.includes("%2F") &&
              !purlObj.namespace
            ) {
              errorList.push(
                `purl does not include namespace but includes encoded slash in name for npm type. ${comp.purl}`,
              );
            }
            // Catch the trivy version hack that removes the epoch from version
            const qualifiers = purlObj.qualifiers || {};
            if (
              Object.keys(qualifiers).length &&
              [
                "cargo",
                "cocoapods",
                "composer",
                "cran",
                "github",
                "golang",
                "hackage",
                "nuget",
                "opam",
                "pub",
                "qpkg",
                "swift",
              ].includes(purlObj.type)
            ) {
              warningsList.push(
                `SPEC VIOLATION: Qualifiers are not expected for ${purlObj.type} type. Purl: ${comp.purl}, Qualifier(s): ${Object.keys(qualifiers).join(", ")}.`,
              );
            }
            if (
              qualifiers.epoch &&
              !comp.version.startsWith(`${qualifiers.epoch}:`)
            ) {
              errorList.push(
                `'${comp.name}' version '${comp.version}' doesn't include epoch '${qualifiers.epoch}'.`,
              );
            }
          }
        } catch (_ex) {
          errorList.push(`Invalid purl ${comp.purl}`);
        }
      }
    }
  }
  // Syntax check every *other* place a purl can appear. The loop above only
  // walks top-level `components`, which is how `"purl": "swift-smoke"` reached
  // a committed golden through `metadata.component` unnoticed. Nested
  // components and `metadata.tools.components` had the same blind spot.
  for (const { purl, where } of eachExtraPurl(bomJson)) {
    if (!isValidPurl(purl)) {
      errorList.push(`Invalid purl ${purl} at ${where}`);
    }
  }
  // A flat cap of 20 was a proxy for "the framework heuristic has over-fired", but it
  // scales with the size of the dependency tree rather than with any defect: a modern
  // Python or JavaScript application legitimately depends on dozens of components that
  // `data/frameworks-list.json` and the PyPI `Framework ::` classifiers correctly
  // identify as frameworks. Comparing against a share of the tree keeps the check
  // meaningful for small BOMs, where a high framework count really is suspicious, and
  // stops it firing on large ones purely for being large.
  const componentsCount = bomJson?.components?.length || 0;
  const frameworksLimit = Math.max(20, Math.ceil(componentsCount * 0.25));
  if (frameworksCount > frameworksLimit) {
    warningsList.push(
      `BOM likely has too many framework components. Count: ${frameworksCount} of ${componentsCount} components.`,
    );
  }
  if (DEBUG_MODE && warningsList.length !== 0) {
    console.log("===== WARNINGS =====");
    console.log(warningsList);
    thoughtLog(
      "**VALIDATION**: There are some warnings regarding the purls in our SBOM. These could be bugs.",
    );
  }
  if (errorList.length !== 0) {
    console.log(errorList);
    return false;
  }
  return true;
};

const buildRefs = (bomJson) => {
  const refMap = {};
  if (bomJson) {
    if (bomJson.metadata) {
      if (bomJson.metadata.component) {
        refMap[bomJson.metadata.component["bom-ref"]] = true;
        if (bomJson.metadata.component.components) {
          for (const comp of bomJson.metadata.component.components) {
            refMap[comp["bom-ref"]] = true;
          }
        }
      }
    }
    if (bomJson.components) {
      for (const comp of bomJson.components) {
        refMap[comp["bom-ref"]] = true;
      }
    }
    // A 2.0 document has none of the 1.x members above: it declares its
    // identities as refIds, on the inventory subject and its members, or in
    // the definitions registry when there is no subject. Dependency rows and
    // the crypto references name those refIds, so they resolve only through
    // this walk.
    for (const refId of collectDeclaredRefIds([
      bomJson.inventories,
      bomJson.definitions,
    ])) {
      refMap[refId] = true;
    }
    if (bomJson?.formulation) {
      for (const aformulation of bomJson.formulation) {
        if (aformulation?.components?.length) {
          for (const formComp of aformulation.components) {
            refMap[formComp["bom-ref"]] = true;
          }
        }
        if (aformulation?.workflows?.length) {
          for (const formWf of aformulation.workflows) {
            refMap[formWf["bom-ref"]] = true;
            if (formWf?.tasks?.length) {
              for (const atask of formWf.tasks) {
                refMap[atask["bom-ref"]] = true;
              }
            }
          }
        }
      }
    }
  }
  return refMap;
};

/**
 * Validate the refs in dependencies block
 *
 * @param {object} bomJson Bom json object
 */
export const validateRefs = (bomJson) => {
  const errorList = [];
  const warningsList = [];
  const refMap = buildRefs(bomJson);
  const parentComponentRef = bomJson?.metadata?.component?.["bom-ref"];
  if (bomJson?.dependencies) {
    if (isPartialTree(bomJson.dependencies, bomJson?.components?.length)) {
      warningsList.push(
        "Dependency tree has multiple empty dependsOn attributes.",
      );
    }
    for (const dep of bomJson.dependencies) {
      // A ref made from a purl is its decoded form. The ref of a cryptographic
      // asset encodes the path or name it is keyed by on purpose, such as a
      // keystore's `crypto/related-crypto-material/keystore/%2Fetc%2F...`, and
      // is a dependency when it holds certificates.
      if (
        !dep.ref.startsWith("crypto/") &&
        (dep.ref.includes("%40") ||
          dep.ref.includes("%3A") ||
          dep.ref.includes("%2F"))
      ) {
        errorList.push(`Invalid encoded ref in dependencies ${dep.ref}`);
      }
      if (!refMap[dep.ref]) {
        warningsList.push(`Invalid ref in dependencies ${dep.ref}`);
      }
      // A ref is the decoded form of a purl, so a version with `+` does not
      // parse strictly; the type is all that is needed here.
      const parentPurlType = parsePurlLoose(dep.ref)?.type;
      if (
        parentComponentRef &&
        dep.ref === parentComponentRef &&
        !dep.dependsOn?.length &&
        bomJson.dependencies.length > 1
      ) {
        warningsList.push(
          `Parent component ${parentComponentRef} doesn't have any children. The dependency tree must contain dangling nodes, which are unsupported by tools such as Dependency-Track.`,
        );
      }
      if (dep.dependsOn) {
        for (const don of dep.dependsOn) {
          if (!refMap[don]) {
            warningsList.push(
              `Invalid ref in dependencies.dependsOn ${don}. Parent: ${dep.ref}`,
            );
          }
          const childPurlType = parsePurlLoose(don)?.type;
          if (
            parentPurlType &&
            childPurlType &&
            parentPurlType !== childPurlType &&
            !["oci", "generic", "container"].includes(parentPurlType)
          ) {
            warningsList.push(
              `The parent package '${dep.ref}' (type ${parentPurlType}) depends on the child package '${don}' (type ${childPurlType}). This is a bug in cdxgen if this project is not a monorepo.`,
            );
          }
        }
      }
      if (dep.provides) {
        for (const don of dep.provides) {
          if (!refMap[don]) {
            warningsList.push(`Invalid ref in dependencies.provides ${don}`);
          }
        }
      }
    }
  }
  if (DEBUG_MODE && warningsList.length !== 0) {
    console.log("===== WARNINGS =====");
    console.log(warningsList);
    thoughtLog(
      "**VALIDATION**: There are some warnings regarding the dependency tree in our BOM.",
    );
  }
  if (errorList.length !== 0) {
    console.log(errorList);
    return false;
  }
  return true;
};

// The fields inside cryptoProperties that hold another component's bom-ref,
// and the fields that hold lists of them. Every `crypto/`-prefixed value
// must resolve to a component of the same BOM: a CBOM whose key entries
// point at an algorithm that is not there is broken, not lenient (issue
// 4930).
const CRYPTO_REF_FIELDS_BY_PARENT = {
  relatedCryptoMaterialProperties: [
    "algorithmRef",
    "signatureAlgorithmRef",
    "subjectPublicKeyRef",
    "publicKeyRef",
    "privateKeyRef",
  ],
  certificateProperties: [
    "algorithmRef",
    "signatureAlgorithmRef",
    "subjectPublicKeyRef",
  ],
  keyExchangeProperties: ["algorithmRef"],
};

// Every `crypto/`-prefixed reference a component holds, with the JSON path of
// the field that holds it.
const cryptoRefsOfComponent = (comp, base) => {
  const refs = [];
  const cryptoProperties = comp?.cryptoProperties;
  if (!cryptoProperties || typeof cryptoProperties !== "object") {
    return refs;
  }
  const add = (path, ref) => {
    if (typeof ref === "string" && ref.startsWith("crypto/")) {
      refs.push({ path: `${base}.cryptoProperties.${path}`, ref });
    }
  };
  for (const [parentName, fields] of Object.entries(
    CRYPTO_REF_FIELDS_BY_PARENT,
  )) {
    const parent = cryptoProperties[parentName];
    if (!parent) {
      continue;
    }
    for (const field of fields) {
      add(`${parentName}.${field}`, parent[field]);
    }
  }
  for (const holder of [
    "relatedCryptoMaterialProperties",
    "certificateProperties",
  ]) {
    const related = cryptoProperties[holder]?.relatedCryptographicAssets;
    if (Array.isArray(related)) {
      related.forEach((asset, index) => {
        add(`${holder}.relatedCryptographicAssets[${index}].ref`, asset?.ref);
      });
      break;
    }
  }
  const cipherSuites = cryptoProperties.protocolProperties?.cipherSuites;
  (Array.isArray(cipherSuites) ? cipherSuites : []).forEach((suite, i) => {
    (Array.isArray(suite?.algorithms) ? suite.algorithms : []).forEach(
      (ref, j) => {
        add(`protocolProperties.cipherSuites[${i}].algorithms[${j}]`, ref);
      },
    );
  });
  const transforms = cryptoProperties.protocolProperties?.ikev2TransformTypes;
  if (transforms && typeof transforms === "object") {
    for (const [kind, list] of Object.entries(transforms)) {
      (Array.isArray(list) ? list : []).forEach((ref, index) => {
        add(`protocolProperties.ikev2TransformTypes.${kind}[${index}]`, ref);
      });
    }
  }
  return refs;
};

/**
 * Find every cryptographic reference that does not resolve inside the same
 * BOM: the crypto fields of a component, the `crypto/`-prefixed dependency
 * refs and the dependency edges of crypto components.
 *
 * @param {object} bomJson Bom json object
 * @returns {{path: string, ref: string}[]} each unresolved reference with
 *   the JSON path of the field that holds it
 */
export const findUnresolvedCryptoRefs = (bomJson) => {
  const unresolved = [];
  const refMap = buildRefs(bomJson);
  (bomJson?.components || []).forEach((comp, index) => {
    if (comp?.type !== "cryptographic-asset") {
      return;
    }
    // A component without a bom-ref cannot reference anything; a document
    // from another tool may legitimately carry one (a 2.0 inventory
    // component with no refId), so only the references are checked here.
    for (const { path, ref } of cryptoRefsOfComponent(
      comp,
      `components[${index}]`,
    )) {
      if (!refMap[ref]) {
        unresolved.push({ path, ref });
      }
    }
  });
  (bomJson?.dependencies || []).forEach((dep, index) => {
    const base = `dependencies[${index}]`;
    if (
      typeof dep?.ref === "string" &&
      dep.ref.startsWith("crypto/") &&
      !refMap[dep.ref]
    ) {
      unresolved.push({ path: `${base}.ref`, ref: dep.ref });
    }
    for (const field of ["dependsOn", "provides"]) {
      (Array.isArray(dep?.[field]) ? dep[field] : []).forEach((ref, i) => {
        if (
          typeof ref === "string" &&
          ref.startsWith("crypto/") &&
          !refMap[ref]
        ) {
          unresolved.push({ path: `${base}.${field}[${i}]`, ref });
        }
      });
    }
  });
  return unresolved;
};

/**
 * Validate that every cryptographic reference resolves inside the same BOM.
 * A crypto asset without a bom-ref cannot be referenced at all; the invariant
 * checker (contrib/check-cbom-invariants.mjs) rejects a generated one.
 *
 * @param {object} bomJson Bom json object
 * @returns {boolean} true when every reference resolves
 */
export const validateCryptoRefIntegrity = (bomJson) => {
  const unresolved = findUnresolvedCryptoRefs(bomJson);
  if (unresolved.length) {
    if (DEBUG_MODE) {
      console.log("===== CRYPTO REF ERRORS =====");
      console.log(unresolved);
    }
    return false;
  }
  return true;
};

/**
 * Validate the component properties
 *
 * @param {object} bomJson Bom json object
 */
export function validateProps(bomJson) {
  const errorList = [];
  const warningsList = [];
  let isWorkspaceMode = false;
  let lacksProperties = false;
  let lacksEvidence = false;
  let lacksRelativePath = false;
  let npmComponentsWithoutTarball = 0;
  let npmComponentsWithTarball = 0;
  if (
    !["application", "framework", "library"].includes(
      bomJson?.metadata?.component?.type,
    )
  ) {
    return true;
  }
  if (bomJson?.components) {
    const npmPkgs =
      bomJson.components?.filter((c) => c.purl?.startsWith("pkg:npm")) || [];
    const nativeByName = new Set(
      npmPkgs
        .filter((c) =>
          c.properties?.some(
            (p) => p.name === "cdx:npm:native_addon" && p.value === "true",
          ),
        )
        .map((c) => c.name),
    );
    const suspicious = npmPkgs.filter(
      (c) =>
        c.scope !== "optional" &&
        (c.name.includes("native") || c.name.includes("bindings")) &&
        !nativeByName.has(c.name) &&
        !c.properties?.some((p) =>
          NPM_NATIVE_ADDON_EVIDENCE_PROPERTIES.has(p.name),
        ),
    );
    if (suspicious.length > 0 && DEBUG_MODE) {
      warningsList.push(
        `Found ${suspicious.length} packages with native-sounding names but no native_addon flag: ${suspicious.map((c) => c.name).join(", ")}. May need deeper inspection.`,
      );
    }
    for (const comp of bomJson.components) {
      if (!["library", "framework"].includes(comp.type)) {
        continue;
      }
      // Limit to only npm and pypi for now
      if (
        !comp.purl?.startsWith("pkg:npm") &&
        !comp.purl?.startsWith("pkg:pypi")
      ) {
        continue;
      }
      if (comp.purl?.startsWith("pkg:npm")) {
        const hasDistributionRef = comp.externalReferences?.some(
          (ref) => ref.type === "distribution" && ref.url,
        );
        if (hasDistributionRef) {
          npmComponentsWithTarball++;
        } else {
          npmComponentsWithoutTarball++;
        }
      }
      if (!comp.properties) {
        if (!lacksProperties) {
          warningsList.push(`${comp["bom-ref"]} lacks properties.`);
          lacksProperties = true;
        }
      } else {
        let srcFilePropFound = false;
        let workspacePropFound = false;
        for (const p of comp.properties) {
          if (p.name === "internal:SrcFile") {
            srcFilePropFound = true;
            // Quick linux/unix only check for relative paths.
            if (!lacksRelativePath && p.value?.startsWith("/")) {
              lacksRelativePath = true;
            }
          }
          if (p.name === "internal:workspaceRef") {
            isWorkspaceMode = true;
            workspacePropFound = true;
          }
        }
        if (
          isWorkspaceMode &&
          !workspacePropFound &&
          !srcFilePropFound &&
          comp?.scope !== "optional"
        ) {
          warningsList.push(
            `${comp["bom-ref"]} lacks workspace-related properties.`,
          );
        }
        if (!srcFilePropFound && !lacksProperties) {
          warningsList.push(`${comp["bom-ref"]} lacks SrcFile property.`);
          lacksProperties = true;
        }
      }
      if (!comp.evidence && !lacksEvidence) {
        lacksEvidence = true;
        warningsList.push(`${comp["bom-ref"]} lacks evidence.`);
      }
    }
  }
  if (npmComponentsWithoutTarball > 0 && npmComponentsWithTarball > 0) {
    warningsList.push(
      `Found ${npmComponentsWithoutTarball} pkg:npm components without externalReferences.distribution. Please file a bug, if your package-lock.json or pnpm-lock.yaml includes the tarball url.`,
    );
  }
  if (lacksRelativePath) {
    warningsList.push(
      "BOM includes absolute paths for properties like SrcFile.",
    );
    thoughtLog(
      "BOM still includes absolute paths for properties like SrcFile. My postgen optimizations didn't work completely.",
    );
  }
  if (DEBUG_MODE && warningsList.length !== 0) {
    console.log("===== WARNINGS =====");
    console.log(warningsList);
    thoughtLog(
      "**VALIDATION**: There are some warnings regarding the evidence attribute in our BOM, which can be safely ignored.",
    );
  }
  if (errorList.length !== 0) {
    console.log(errorList);
    return false;
  }
  return true;
}
