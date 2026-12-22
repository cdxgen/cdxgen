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
  "Organization",
  "Person",
  "Relationship",
  "SoftwareAgent",
  "SpdxDocument",
  "Tool",
  "simplelicensing_LicenseExpression",
  "simplelicensing_SimpleLicensingText",
  "software_File",
  "software_Package",
]);
const SPDX_EXPORT_RELATIONSHIP_TYPES = new Set([
  "contains",
  "dependsOn",
  "hasConcludedLicense",
  "hasDeclaredLicense",
]);
const SPDX_LICENSE_RELATIONSHIP_TYPES = new Set([
  "hasConcludedLicense",
  "hasDeclaredLicense",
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

// One literal import() per version, so that a bundler can follow each of them.
const PRECOMPILED_CYCLONEDX_VALIDATORS = {
  1.6: () => import("./generated/validate-1.6.mjs"),
  1.7: () => import("./generated/validate-1.7.mjs"),
  "2.0": () => import("./generated/validate-2.0.mjs"),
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
    : PRECOMPILED_CYCLONEDX_VALIDATORS[specVersion]()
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
    // Bun's bundler only follows a literal call of its own `require`, which
    // Node.js does not have in an ES module. Either way the module stays
    // unloaded until the call runs.
    const mod = globalThis.Bun
      ? require("./generated/validate-spdx-export.mjs")
      : localRequire("./generated/validate-spdx-export.mjs");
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
  let usesSimpleLicensingProfile = false;
  const licenseElementIds = new Set();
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
        if (!SPDX_EXPORT_RELATIONSHIP_TYPES.has(element.relationshipType)) {
          errorList.push(
            `Relationship '${elementId}' has unsupported relationshipType '${element.relationshipType}'.`,
          );
        }
        break;
      case "simplelicensing_LicenseExpression":
        usesSimpleLicensingProfile = true;
        licenseElementIds.add(elementId);
        if (
          typeof element.simplelicensing_licenseExpression !== "string" ||
          !element.simplelicensing_licenseExpression
        ) {
          errorList.push(
            `LicenseExpression '${elementId}' must include simplelicensing_licenseExpression.`,
          );
        }
        break;
      case "simplelicensing_SimpleLicensingText":
        usesSimpleLicensingProfile = true;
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
        } else if (
          SPDX_LICENSE_RELATIONSHIP_TYPES.has(element.relationshipType) &&
          !licenseElementIds.has(ref)
        ) {
          errorList.push(
            `Relationship '${elementId || "unknown"}' of type '${element.relationshipType}' must point to a license, not '${ref}'.`,
          );
        }
      }
    }
  }
  if (
    usesSimpleLicensingProfile &&
    !spdxDocument?.profileConformance?.includes("simpleLicensing")
  ) {
    errorList.push(
      `SpdxDocument '${spdxDocument?.spdxId || "unknown"}' must declare the simpleLicensing profile when license elements are present.`,
    );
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
    yield* walk(node.pedigree?.ancestors, `${where}.pedigree.ancestors`);
    yield* walk(node.pedigree?.descendants, `${where}.pedigree.descendants`);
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
    yield* walk(
      bomJson.components[i].pedigree?.ancestors,
      `components[${i}].pedigree.ancestors`,
    );
    yield* walk(
      bomJson.components[i].pedigree?.descendants,
      `components[${i}].pedigree.descendants`,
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

// Every bom-ref that declares an entity in the sections the deep checks
// resolve references against, with the JSON path that declares it. The
// scope is deliberate and narrower than a walk over every object in the
// document: a same-entity inline copy is not a collision. That covers the
// bom-ref of an annotator component that repeats a tools component, the
// supplier and manufacturer entities that repeat across the metadata and
// the component list, a license object and an evidence occurrence, which
// all legitimately carry a bom-ref that another section already declared.
// So the walk follows the component tree of metadata.component and of
// components (including the pedigree ancestors and descendants of those
// components, which are nested components in their own right), the service
// tree of services, and the formulation
// components, workflows and tasks, and it takes only the bom-ref itself
// from vulnerabilities, top-level annotations and compositions. The
// metadata tools, the inline supplier, manufacturer, annotator and author
// entities, license refs, evidence occurrences and the declarations
// section are not declarations for this purpose. References are never
// declarations either: a dependency ref, a dependsOn entry and a
// composition assembly that matches a component ref is a reference to
// that component, as the issue repro itself shows. A missing or empty
// bom-ref is optional in the schema, so two entities without one are not
// duplicates; only a non-empty string is recorded.
//
// Copies inside the scoped sections are recognised by findDuplicateBomRefs,
// because cdxgen itself emits them and the full test suite shows them in
// generated output: the root package listed both as metadata.component and
// in components, a workspace member (or a shared product of a converted
// 2.0 document) listed in the nested components of a grouping parent and
// in components, a component in a pedigree ancestor or descendant tree, and
// a component repeated in a formulation section, whose components list
// mirrors components entries for the workflow graph. A copy is recognised
// when every identity field both declarations carry agrees -- type (case-
// insensitively), group, name, version and purl, with an empty string
// counting as missing -- and their hash sets agree when both carry hashes.
// A field only one copy carries is not a difference, so an imperfect copy
// (one producer pass dropped the purl) is still the same entity. A
// pair with one copy in the metadata tree and one top-level copy is
// the one exception on type, because generated output lists the root
// package as an application in the metadata tree and as a library in
// components. A composition whose bom-ref is the metadata
// component's ref is the root aggregate and is not recorded as a
// declaration at all. Two different packages sharing a ref disagree on a
// field both carry and are still reported, wherever they are declared.
const hashEntriesOf = (node) => {
  if (!Array.isArray(node?.hashes) || !node.hashes.length) {
    return null;
  }
  const entries = [];
  for (const hash of node.hashes) {
    if (typeof hash?.alg === "string" && typeof hash?.content === "string") {
      entries.push(`${hash.alg}\0${hash.content}`);
    }
  }
  return entries.length ? entries.sort() : null;
};
// An empty string counts as a missing identity field: several producers
// write "" where another writes nothing for the same absent value.
const presentIdentityValue = (value) =>
  value === undefined || value === null || value === "" ? null : value;
// Two declarations are copies of the same entity when every identity field
// both copies carry agrees (type compared case-insensitively). A field only
// one copy carries -- a purl dropped by one producer pass, say -- is not a
// difference: hard-failing such imperfect-identity duplicates aborts scans
// whose duplicate is one package listed twice, while two different packages
// sharing a ref still disagree on the fields both of them carry.
const sameBomRefCopy = (first, second, { ignoreType = false } = {}) => {
  for (const field of ["name", "version", "group", "purl"]) {
    const firstValue = presentIdentityValue(first[field]);
    const secondValue = presentIdentityValue(second[field]);
    if (
      firstValue !== null &&
      secondValue !== null &&
      firstValue !== secondValue
    ) {
      return false;
    }
  }
  if (!ignoreType) {
    const firstType = presentIdentityValue(first.type);
    const secondType = presentIdentityValue(second.type);
    if (
      firstType !== null &&
      secondType !== null &&
      String(firstType).toLowerCase() !== String(secondType).toLowerCase()
    ) {
      return false;
    }
  }
  if (first.hashes && second.hashes) {
    if (first.hashes.length !== second.hashes.length) {
      return false;
    }
    return first.hashes.every((entry, index) => entry === second.hashes[index]);
  }
  return true;
};
const bomRefDeclarations = (bomJson) => {
  const declarations = [];
  const record = (node, path, kind = "component", nested = false) => {
    const ref = node?.["bom-ref"];
    if (typeof ref === "string" && ref) {
      declarations.push({
        ref,
        path,
        kind,
        nested,
        name: node?.name ?? null,
        version: node?.version ?? null,
        purl: typeof node?.purl === "string" && node.purl ? node.purl : null,
        type: typeof node?.type === "string" && node.type ? node.type : null,
        group: node?.group || null,
        hashes: hashEntriesOf(node),
      });
    }
  };
  // An explicit stack keeps a deeply nested document from exhausting the
  // call stack. Children are pushed in reverse order so declarations come
  // out in the same pre-order the recursive walk produced: a node first,
  // then nested services, then nested components, each subtree complete
  // before the next sibling.
  const collectTree = (rootNode, rootPath, rootKind) => {
    const stack = [
      { node: rootNode, path: rootPath, kind: rootKind, nested: false },
    ];
    while (stack.length) {
      const { node, path, kind, nested } = stack.pop();
      record(node, path, kind, nested);
      const children = [];
      if (kind === "service" && Array.isArray(node?.services)) {
        node.services.forEach((child, index) => {
          children.push({
            node: child,
            path: `${path}.services[${index}]`,
            kind: "service",
            nested: true,
          });
        });
      }
      if (Array.isArray(node?.components)) {
        node.components.forEach((child, index) => {
          children.push({
            node: child,
            path: `${path}.components[${index}]`,
            kind: "component",
            nested: true,
          });
        });
      }
      if (kind === "component" && Array.isArray(node?.pedigree?.ancestors)) {
        node.pedigree.ancestors.forEach((child, index) => {
          children.push({
            node: child,
            path: `${path}.pedigree.ancestors[${index}]`,
            kind: "component",
            nested: true,
          });
        });
      }
      if (kind === "component" && Array.isArray(node?.pedigree?.descendants)) {
        node.pedigree.descendants.forEach((child, index) => {
          children.push({
            node: child,
            path: `${path}.pedigree.descendants[${index}]`,
            kind: "component",
            nested: true,
          });
        });
      }
      for (let index = children.length - 1; index >= 0; index--) {
        stack.push(children[index]);
      }
    }
  };
  const collectComponentTree = (node, path) => {
    collectTree(node, path, "component");
  };
  const collectServiceTree = (node, path) => {
    collectTree(node, path, "service");
  };
  const collectList = (list, path, collect) => {
    if (!Array.isArray(list)) {
      return;
    }
    list.forEach((node, index) => {
      collect(node, `${path}[${index}]`);
    });
  };
  if (!bomJson || typeof bomJson !== "object") {
    return declarations;
  }
  collectComponentTree(bomJson.metadata?.component, "metadata.component");
  collectList(bomJson.components, "components", collectComponentTree);
  collectList(bomJson.services, "services", collectServiceTree);
  collectList(bomJson.vulnerabilities, "vulnerabilities", (node, path) =>
    record(node, path, "vulnerability"),
  );
  collectList(bomJson.annotations, "annotations", (node, path) =>
    record(node, path, "annotation"),
  );
  // A composition whose bom-ref is the metadata component's ref is the
  // root aggregate by construction, not a second declaration: generated
  // BOMs carry compositions[0] for the root component itself. Any other
  // composition ref is a declaration like the vulnerabilities above.
  const metadataRef = bomJson.metadata?.component?.["bom-ref"];
  collectList(bomJson.compositions, "compositions", (node, path) => {
    const ref = node?.["bom-ref"];
    if (typeof ref === "string" && ref && ref === metadataRef) {
      return;
    }
    record(node, path, "composition");
  });
  if (Array.isArray(bomJson.formulation)) {
    bomJson.formulation.forEach((formulation, index) => {
      const base = `formulation[${index}]`;
      collectList(
        formulation?.components,
        `${base}.components`,
        collectComponentTree,
      );
      if (Array.isArray(formulation?.workflows)) {
        formulation.workflows.forEach((workflow, workflowIndex) => {
          const workflowPath = `${base}.workflows[${workflowIndex}]`;
          record(workflow, workflowPath, "workflow");
          if (Array.isArray(workflow?.tasks)) {
            workflow.tasks.forEach((task, taskIndex) => {
              record(task, `${workflowPath}.tasks[${taskIndex}]`, "task", true);
            });
          }
        });
      }
    });
  }
  return declarations;
};

// The set of refs a dependency or a crypto reference may resolve against:
// the scoped declarations above, plus the refIds of a 2.0 document. A 2.0
// document has none of the 1.x members above: it declares its identities
// as refIds, on the inventory subject and its members, or in the
// definitions registry when there is no subject. Dependency rows and the
// crypto references name those refIds, so they resolve only through that
// walk. A Set, not a plain object, so a ref named __proto__ or constructor
// is an ordinary entry rather than a prototype lookup.
const buildRefs = (bomJson) => {
  const refs = new Set();
  for (const { ref } of bomRefDeclarations(bomJson)) {
    refs.add(ref);
  }
  if (bomJson && typeof bomJson === "object") {
    for (const refId of collectDeclaredRefIds([
      bomJson.inventories,
      bomJson.definitions,
    ])) {
      if (typeof refId === "string" && refId) {
        refs.add(refId);
      }
    }
  }
  return refs;
};

/**
 * Find every bom-ref declared more than once in the scoped sections of a
 * BOM by different entities. One entry per duplicated ref, with every
 * JSON path that declares it, so a pathological document that repeats
 * one ref many times still yields one entry. The scan is a single pass
 * through a Map, and a missing, empty or non-string bom-ref is never
 * counted.
 *
 * Two component declarations of the same entity are not a collision,
 * because cdxgen emits that shape itself: the root package as both
 * metadata.component and a top-level component, a workspace member
 * or shared product in the nested components of a grouping parent as
 * well as in components, a component in a pedigree tree, and a component
 * repeated in a formulation section. A copy counts as the same entity
 * when every identity field both declarations carry agrees: type
 * (case-insensitively), group, name, version and purl, with an empty
 * string counting as missing. A field only one copy carries is not a
 * difference, so a copy missing its purl is still the same entity,
 * wherever the pair is declared.
 * A pair with one copy in the metadata tree and one top-level copy
 * does not compare type, because generated output lists the root
 * package as an application in the metadata tree and as a library in
 * components. When both declarations carry hashes,
 * their hash sets must also match. Two different packages sharing a ref
 * disagree on a field both carry and are still reported. A ref shared
 * across declaration kinds, such as a component and a service, is always
 * a collision.
 *
 * @param {object} bomJson Bom json object
 * @returns {{ ref: string, count: number, paths: string[] }[]} one entry
 *   per duplicated bom-ref, in first-seen order
 */
export const findDuplicateBomRefs = (bomJson) => {
  const byRef = new Map();
  for (const declaration of bomRefDeclarations(bomJson)) {
    const group = byRef.get(declaration.ref);
    if (group) {
      group.push(declaration);
    } else {
      byRef.set(declaration.ref, [declaration]);
    }
  }
  const duplicates = [];
  for (const [ref, declarations] of byRef) {
    if (declarations.length < 2) {
      continue;
    }
    const kinds = new Set(declarations.map((declaration) => declaration.kind));
    let duplicated;
    if (kinds.size > 1 || declarations[0].kind !== "component") {
      duplicated = true;
    } else {
      // Group the declarations into entities. Two declarations are the
      // same entity when they agree on identity (sameBomRefCopy), which
      // tolerates a field only one copy carries, wherever the pair sits:
      // metadata against top level, nested or pedigree copies against
      // top level, formulation mirrors, or two top-level listings of one
      // package. Byte-identical top-level listings are still caught by
      // the schema's uniqueItems check; differing both-carried fields
      // are still a collision.
      const sameEntityPair = (first, second) => {
        const inMetadataTree = (declaration) =>
          declaration.path === "metadata.component" ||
          declaration.path.startsWith("metadata.component.");
        const firstInMetadata = inMetadataTree(first);
        const secondInMetadata = inMetadataTree(second);
        // The type exemption covers the root package listed again at
        // top level, whether the metadata copy is the root component
        // itself or one of its nested components: generated output
        // lists the root package as an application in the metadata
        // tree and as a library in components. A copy nested under a
        // top-level grouping parent that differs in type is a
        // different entity and stays reported.
        const outsideNested = firstInMetadata ? second.nested : first.nested;
        const ignoreType =
          firstInMetadata !== secondInMetadata && !outsideNested;
        return sameBomRefCopy(first, second, { ignoreType });
      };
      const entities = [];
      for (const declaration of declarations) {
        const entity = entities.find((members) =>
          members.some((member) => sameEntityPair(member, declaration)),
        );
        if (entity) {
          entity.push(declaration);
        } else {
          entities.push([declaration]);
        }
      }
      duplicated = entities.length > 1;
    }
    if (duplicated) {
      duplicates.push({
        ref,
        count: declarations.length,
        paths: declarations.map((declaration) => declaration.path),
      });
    }
  }
  return duplicates;
};

const formatDuplicateBomRef = ({ ref, count, paths }) => {
  const where =
    paths.length === 2 ? `${paths[0]} and ${paths[1]}` : paths.join(", ");
  return `Duplicate bom-ref '${ref}' at ${where} (${count} occurrences)`;
};

/**
 * Whether the type, namespace or name of a purl holds an encoded percent sign,
 * which means a name was encoded twice. A percent sign in a version or in a
 * qualifier is legitimate, as in the Nix `a%40b` ref.
 *
 * @param {string} purl Package URL
 * @returns {boolean} true when the part before the version has `%25`
 */
function hasEncodedPercent(purl) {
  const withoutExtras = purl.split(/[?#]/)[0];
  const at = withoutExtras.lastIndexOf("@");
  const head =
    at > withoutExtras.lastIndexOf("/")
      ? withoutExtras.slice(0, at)
      : withoutExtras;
  return head.includes("%25");
}

/**
 * Validate the refs in dependencies block
 *
 * @param {object} bomJson Bom json object
 */
export const validateRefs = (bomJson) => {
  const errorList = [];
  const warningsList = [];
  const refSet = buildRefs(bomJson);
  // A ref that is the decoded form of the purl of the component that declares
  // it is what it should be, even when its text holds `%40`: a version or a
  // ref of a repository can contain that text, and the purl then encodes the
  // percent sign again.
  const decodedPurlRefs = new Set();
  for (const { ref, purl } of bomRefDeclarations(bomJson)) {
    try {
      if (
        purl &&
        decodeURIComponent(purl) === ref &&
        !hasEncodedPercent(purl)
      ) {
        decodedPurlRefs.add(ref);
      }
    } catch {
      // not a decodable purl, so not a decoded form of one
    }
  }
  for (const duplicate of findDuplicateBomRefs(bomJson)) {
    errorList.push(formatDuplicateBomRef(duplicate));
  }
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
        !decodedPurlRefs.has(dep.ref) &&
        (dep.ref.includes("%40") ||
          dep.ref.includes("%3A") ||
          dep.ref.includes("%2F"))
      ) {
        errorList.push(`Invalid encoded ref in dependencies ${dep.ref}`);
      }
      if (!refSet.has(dep.ref)) {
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
          if (!refSet.has(don)) {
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
          if (!refSet.has(don)) {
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
  const refSet = buildRefs(bomJson);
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
      if (!refSet.has(ref)) {
        unresolved.push({ path, ref });
      }
    }
  });
  (bomJson?.dependencies || []).forEach((dep, index) => {
    const base = `dependencies[${index}]`;
    if (
      typeof dep?.ref === "string" &&
      dep.ref.startsWith("crypto/") &&
      !refSet.has(dep.ref)
    ) {
      unresolved.push({ path: `${base}.ref`, ref: dep.ref });
    }
    for (const field of ["dependsOn", "provides"]) {
      (Array.isArray(dep?.[field]) ? dep[field] : []).forEach((ref, i) => {
        if (
          typeof ref === "string" &&
          ref.startsWith("crypto/") &&
          !refSet.has(ref)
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
