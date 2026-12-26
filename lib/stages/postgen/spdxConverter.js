import { createHash } from "node:crypto";

import { CDXGEN_SPDX_CREATED_BY } from "../../core/env.js";
import { getTimestamp } from "../../core/fs.js";
import { sanitizeBomReferenceUrl } from "../../core/propertySanitizer.js";
import { SPDX_JSONLD_CONTEXT, SPDX_SPEC_VERSION } from "../../core/spdx.js";
import { CDXGEN_DEFAULT_AUTHOR, CDXGEN_VERSION } from "../../core/state.js";
import { createSpdxLicenseMapper } from "./spdxLicensing.js";

export { SPDX_JSONLD_CONTEXT, SPDX_SPEC_VERSION };

// The namespace is repeated in the id of every element and element reference,
// so a longer serial number or root component name is replaced by its digest.
const SPDX_NAMESPACE_FRAGMENT_MAX_LENGTH = 128;
const SPDX_DOCUMENT_PROFILES = ["core", "software"];
const SPDX_RELATIONSHIP_DEPENDS_ON = "dependsOn";
const SPDX_RELATIONSHIP_CONTAINS = "contains";
const SPDX_SIMPLE_LICENSING_PROFILE = "simpleLicensing";
const SPDX_EXTENSION_KEY = "extension";
const SPDX_CDX_PROPERTIES_EXTENSION_TYPE = "extension_CdxPropertiesExtension";
const SPDX_CDX_PROPERTY_ENTRY_TYPE = "extension_CdxPropertyEntry";
const SPDX_CDX_PROPERTY_KEY = "extension_cdxProperty";
const SPDX_CDX_PROPERTY_NAME_KEY = "extension_cdxPropName";
const SPDX_CDX_PROPERTY_VALUE_KEY = "extension_cdxPropValue";
const SPDX_EXTERNAL_REF_TYPE_MAP = Object.freeze({
  website: "altWebPage",
  documentation: "documentation",
  distribution: "altDownloadLocation",
  download: "altDownloadLocation",
  "issue-tracker": "issueTracker",
  "mailing-list": "mailingList",
  vcs: "vcs",
  "build-meta": "buildMeta",
  "build-system": "buildSystem",
  "release-notes": "releaseNotes",
  chat: "chat",
  social: "socialMedia",
  "social-media": "socialMedia",
  support: "support",
  license: "license",
  cwe: "cwe",
});
// The HashAlgorithm vocabulary of SPDX 3.0.1.
const SPDX_HASH_ALGORITHMS = new Set([
  "adler32",
  "blake2b256",
  "blake2b384",
  "blake2b512",
  "blake3",
  "md2",
  "md4",
  "md5",
  "md6",
  "sha1",
  "sha224",
  "sha256",
  "sha384",
  "sha512",
  "sha3_224",
  "sha3_256",
  "sha3_384",
  "sha3_512",
]);
// CycloneDX hash algorithm names whose SPDX 3.0.1 spelling is not found by
// dropping the hyphens. Streebog has no entry in the SPDX 3.0.1 vocabulary, so
// it is recorded as "other" with the CycloneDX name in the hash comment.
const SPDX_HASH_ALGORITHM_BY_CDX_NAME = new Map([
  ["sha3-256", "sha3_256"],
  ["sha3-384", "sha3_384"],
  ["sha3-512", "sha3_512"],
  ["streebog-256", "other"],
  ["streebog-512", "other"],
]);

/**
 * Cache normalized SPDX hash algorithm names across conversions.
 *
 * This module-level cache intentionally lives for the process lifetime so
 * repeated convertCycloneDxToSpdx() calls avoid repeated normalization work.
 */
const normalizedHashAlgorithmCache = new Map();

const toArray = (value) => {
  if (Array.isArray(value)) {
    return value;
  }
  if (value) {
    return [value];
  }
  return [];
};

const normalizeHashAlgorithm = (algorithm) => {
  const cacheKey = `${algorithm || ""}`;
  if (normalizedHashAlgorithmCache.has(cacheKey)) {
    return normalizedHashAlgorithmCache.get(cacheKey);
  }
  const name = `${algorithm || ""}`.trim().toLowerCase();
  const normalized = name.replace(/-/gu, "").replace(/\//gu, "_");
  const normalizedAlgorithm =
    SPDX_HASH_ALGORITHM_BY_CDX_NAME.get(name) ||
    (SPDX_HASH_ALGORITHMS.has(normalized) ? normalized : undefined);
  normalizedHashAlgorithmCache.set(cacheKey, normalizedAlgorithm);
  return normalizedAlgorithm;
};

const toSerializableValue = (value) => {
  if (value === undefined) {
    return undefined;
  }
  if (value === null) {
    return null;
  }
  if (
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  ) {
    return value;
  }
  if (Array.isArray(value)) {
    const output = [];
    for (const item of value) {
      const mappedValue = toSerializableValue(item);
      if (mappedValue !== undefined) {
        output.push(mappedValue);
      }
    }
    return output;
  }
  if (typeof value === "object") {
    const output = {};
    for (const [key, item] of Object.entries(value)) {
      const mappedValue = toSerializableValue(item);
      if (mappedValue !== undefined) {
        output[key] = mappedValue;
      }
    }
    return output;
  }
  return `${value}`;
};

const addIfDefined = (obj, key, value) => {
  if (value !== undefined && value !== null) {
    obj[key] = value;
  }
};

const hasEntries = (value) => {
  if (!value) {
    return false;
  }
  if (Array.isArray(value)) {
    return value.length > 0;
  }
  if (typeof value === "object") {
    return Object.keys(value).length > 0;
  }
  return true;
};

const isSimpleValue = (value) =>
  value === null ||
  typeof value === "string" ||
  typeof value === "number" ||
  typeof value === "boolean";

const stringifyExtensionPropertyValue = (value) =>
  typeof value === "string"
    ? value
    : JSON.stringify(toSerializableValue(value));

const encodeSpdxFragment = (value) =>
  `${value || "unknown"}`
    .replace(/[^A-Za-z0-9._-]+/gu, "-")
    .replace(/^-+/u, "")
    .replace(/-+$/u, "") || "unknown";

const encodeSpdxNamespaceFragment = (value) => {
  const fragment = encodeSpdxFragment(value);
  return fragment.length > SPDX_NAMESPACE_FRAGMENT_MAX_LENGTH
    ? createHash("sha256").update(value).digest("hex")
    : fragment;
};

const createNamespace = (bomJson) => {
  const serial = `${bomJson?.serialNumber || ""}`.replace(/^urn:uuid:/u, "");
  const componentName = `${bomJson?.metadata?.component?.name || ""}`.trim();
  const serialFragment = serial ? encodeSpdxNamespaceFragment(serial) : "";
  const componentNameFragment = componentName
    ? encodeSpdxNamespaceFragment(componentName)
    : "";
  const base = serialFragment || componentNameFragment || `${Date.now()}`;
  return `urn:cdxgen:spdx:${base}#`;
};

const buildElementKey = (component) =>
  component?.["bom-ref"] ||
  component?.purl ||
  `${component?.name || "component"}@${component?.version || "0"}`;

const buildSpdxId = (namespace, prefix, value) =>
  `${namespace}${prefix}-${encodeSpdxFragment(value)}`;

const selectRootComponent = (bomJson) => {
  if (bomJson?.metadata?.component) {
    return bomJson.metadata.component;
  }
  return bomJson?.components?.[0];
};

const toSpdxHashes = (hashInput) => {
  const hashes = [];
  const originalHashes = [];
  for (const hash of toArray(hashInput)) {
    if (!hash?.content) {
      continue;
    }
    const algorithm = normalizeHashAlgorithm(hash?.alg);
    const originalHash = {
      algorithm: hash?.alg || "unknown",
      hashValue: hash.content,
    };
    if (algorithm) {
      originalHash.normalizedAlgorithm = algorithm;
    }
    originalHashes.push(originalHash);
    if (!algorithm) {
      continue;
    }
    const spdxHash = {
      type: "Hash",
      algorithm,
      hashValue: hash.content,
    };
    if (algorithm === "other") {
      spdxHash.comment = `${hash.alg}`;
    }
    hashes.push(spdxHash);
  }
  return { hashes, originalHashes };
};

const toPropertyList = (propertyInput) => {
  const properties = [];
  for (const property of toArray(propertyInput)) {
    if (!property?.name) {
      continue;
    }
    properties.push({
      name: `${property.name}`,
      value: `${property.value ?? ""}`,
    });
  }
  return properties;
};

const toReferenceList = (referenceInput) => {
  const references = [];
  for (const reference of toArray(referenceInput)) {
    if (!reference?.url) {
      continue;
    }
    const serializedReference = {
      type: `${reference?.type || "other"}`,
      url: reference.url,
    };
    const refHashes = toSpdxHashes(reference?.hashes);
    if (reference?.comment) {
      serializedReference.comment = reference.comment;
    }
    if (refHashes.hashes.length) {
      serializedReference.verifiedUsing = refHashes.hashes;
    }
    if (refHashes.originalHashes.length) {
      serializedReference.originalHashes = refHashes.originalHashes;
    }
    references.push(serializedReference);
  }
  return references;
};

const toSpdxExternalRefList = (referenceInput) => {
  const references = [];
  for (const reference of toArray(referenceInput)) {
    if (!reference?.url) {
      continue;
    }
    const spdxReference = {
      type: "ExternalRef",
      externalRefType: SPDX_EXTERNAL_REF_TYPE_MAP[reference?.type] || "other",
      locator: [reference.url],
    };
    if (reference?.comment) {
      spdxReference.comment = reference.comment;
    }
    references.push(spdxReference);
  }
  return references;
};

const toSpdxExternalReferences = (component) => {
  const references = toSpdxExternalRefList(component?.externalReferences);
  // Only a CycloneDX "website" reference is a home page. Download, release
  // notes and documentation links stay in externalRef.
  const homepageReference = references.find(
    (reference) => reference?.externalRefType === "altWebPage",
  );
  const downloadReference = references.find(
    (reference) => reference?.externalRefType === "altDownloadLocation",
  );
  return {
    references,
    homepageReference,
    downloadReference,
  };
};

const buildCycloneDxExtensionData = (component, additionalData = {}) => {
  const extensionData = {};
  const properties = toPropertyList(component?.properties);
  const externalReferences = toReferenceList(component?.externalReferences);
  const hashMappings = toSpdxHashes(component?.hashes);

  addIfDefined(extensionData, "bomRef", component?.["bom-ref"]);
  addIfDefined(extensionData, "group", component?.group);
  addIfDefined(extensionData, "scope", component?.scope);
  // The CycloneDX component type has no SPDX element for every value
  // (cryptographic-asset has no purpose at all), so it travels in the
  // extension even when a purpose was derived from it.
  addIfDefined(extensionData, "componentType", component?.type);
  addIfDefined(
    extensionData,
    "cryptoProperties",
    toSerializableValue(component?.cryptoProperties),
  );
  if (properties.length) {
    extensionData.properties = properties;
  }
  if (externalReferences.length) {
    extensionData.externalReferences = externalReferences;
  }
  if (hashMappings.originalHashes.length) {
    extensionData.hashes = hashMappings.originalHashes;
  }
  addIfDefined(
    extensionData,
    "licenses",
    toSerializableValue(component?.licenses),
  );
  addIfDefined(
    extensionData,
    "supplier",
    toSerializableValue(component?.supplier),
  );
  addIfDefined(
    extensionData,
    "manufacturer",
    toSerializableValue(component?.manufacturer),
  );
  addIfDefined(extensionData, "author", toSerializableValue(component?.author));
  addIfDefined(
    extensionData,
    "authors",
    toSerializableValue(component?.authors),
  );
  addIfDefined(
    extensionData,
    "publisher",
    toSerializableValue(component?.publisher),
  );
  addIfDefined(
    extensionData,
    "maintainer",
    toSerializableValue(component?.maintainer),
  );
  addIfDefined(
    extensionData,
    "maintainers",
    toSerializableValue(component?.maintainers),
  );
  addIfDefined(extensionData, "tags", toSerializableValue(component?.tags));
  addIfDefined(
    extensionData,
    "releaseNotes",
    toSerializableValue(component?.releaseNotes),
  );
  addIfDefined(
    extensionData,
    "evidence",
    toSerializableValue(component?.evidence),
  );
  addIfDefined(
    extensionData,
    "pedigree",
    toSerializableValue(component?.pedigree),
  );
  addIfDefined(extensionData, "cpe", toSerializableValue(component?.cpe));
  addIfDefined(extensionData, "swid", toSerializableValue(component?.swid));
  addIfDefined(
    extensionData,
    "omniborId",
    toSerializableValue(component?.omniborId),
  );
  addIfDefined(extensionData, "swhid", toSerializableValue(component?.swhid));
  for (const [key, value] of Object.entries(additionalData)) {
    addIfDefined(extensionData, key, toSerializableValue(value));
  }
  return hasEntries(extensionData) ? extensionData : undefined;
};

const maybeAppendExtensionPropertyEntries = (propertyEntries, key, value) => {
  if (value === undefined || value === null) {
    return;
  }
  if (
    Array.isArray(value) &&
    value.every((entry) => entry?.name && isSimpleValue(entry?.value))
  ) {
    for (const entry of value) {
      propertyEntries.push({
        type: SPDX_CDX_PROPERTY_ENTRY_TYPE,
        [SPDX_CDX_PROPERTY_NAME_KEY]: `${key}.${entry.name}`,
        [SPDX_CDX_PROPERTY_VALUE_KEY]: `${entry.value}`,
      });
    }
    return;
  }
  propertyEntries.push({
    type: SPDX_CDX_PROPERTY_ENTRY_TYPE,
    [SPDX_CDX_PROPERTY_NAME_KEY]: key,
    [SPDX_CDX_PROPERTY_VALUE_KEY]: stringifyExtensionPropertyValue(value),
  });
};

const toSpdxExtensions = (extensionData) => {
  if (!hasEntries(extensionData)) {
    return undefined;
  }
  const propertyEntries = [];
  for (const [key, value] of Object.entries(extensionData)) {
    maybeAppendExtensionPropertyEntries(propertyEntries, key, value);
  }
  if (!propertyEntries.length) {
    return undefined;
  }
  return [
    {
      type: SPDX_CDX_PROPERTIES_EXTENSION_TYPE,
      [SPDX_CDX_PROPERTY_KEY]: propertyEntries,
    },
  ];
};

const createSyntheticElement = (
  namespace,
  source,
  entryType,
  index,
  formulationIndex,
  componentType = "library",
) => {
  const name =
    source?.name || source?.["bom-ref"] || `${entryType}-${index + 1}`;
  const bomRef =
    source?.["bom-ref"] ||
    `urn:cdxgen:${entryType}:${formulationIndex ?? "root"}:${index}`;
  const synthetic = {
    type: componentType,
    name,
    version: source?.version,
    description: source?.description,
    "bom-ref": bomRef,
    properties: source?.properties,
    externalReferences: source?.externalReferences,
    hashes: source?.hashes,
    cdxgenSyntheticSource: {
      entryType,
      source: toSerializableValue(source),
    },
  };
  const syntheticKey = buildElementKey(synthetic);
  const syntheticSpdxId = buildSpdxId(
    namespace,
    "SPDXRef",
    `${entryType}-${syntheticKey}`,
  );
  return { synthetic, syntheticSpdxId };
};

const collectSyntheticComponents = (bomJson, namespace) => {
  const syntheticComponents = [];
  const syntheticRefs = [];
  // A CycloneDX service has no SPDX element class of its own, so it becomes
  // a synthetic component of type `service`, whose purpose exports as
  // `other`. Nested services become elements of their own, related to their
  // parent with `contains`.
  const nestedServicePairs = [];
  const collectNestedServices = (parentEntry) => {
    for (const [childIndex, child] of toArray(
      parentEntry.source?.services,
    ).entries()) {
      if (!child || typeof child !== "object") {
        continue;
      }
      const childEntry = createSyntheticElement(
        namespace,
        child,
        "nested-service",
        childIndex,
        parentEntry.synthetic["bom-ref"],
        "service",
      );
      nestedServicePairs.push({
        parentKey: buildElementKey(parentEntry.synthetic),
        synthetic: childEntry.synthetic,
      });
      collectNestedServices({
        source: child,
        synthetic: childEntry.synthetic,
      });
    }
  };
  for (const [index, service] of toArray(bomJson?.services).entries()) {
    const syntheticEntry = createSyntheticElement(
      namespace,
      service,
      "service",
      index,
      undefined,
      "service",
    );
    syntheticComponents.push(syntheticEntry.synthetic);
    syntheticRefs.push(syntheticEntry.syntheticSpdxId);
    collectNestedServices({
      source: service,
      synthetic: syntheticEntry.synthetic,
    });
  }
  for (const [formulationIndex, formulation] of toArray(
    bomJson?.formulation,
  ).entries()) {
    for (const [serviceIndex, service] of toArray(
      formulation?.services,
    ).entries()) {
      const syntheticEntry = createSyntheticElement(
        namespace,
        service,
        "formulation-service",
        serviceIndex,
        formulationIndex,
        "service",
      );
      syntheticComponents.push(syntheticEntry.synthetic);
      syntheticRefs.push(syntheticEntry.syntheticSpdxId);
      collectNestedServices({
        source: service,
        synthetic: syntheticEntry.synthetic,
      });
    }
    for (const [workflowIndex, workflow] of toArray(
      formulation?.workflows,
    ).entries()) {
      const workflowEntry = createSyntheticElement(
        namespace,
        workflow,
        "workflow",
        workflowIndex,
        formulationIndex,
      );
      syntheticComponents.push(workflowEntry.synthetic);
      syntheticRefs.push(workflowEntry.syntheticSpdxId);
      for (const [taskIndex, task] of toArray(workflow?.tasks).entries()) {
        const taskEntry = createSyntheticElement(
          namespace,
          task,
          "task",
          taskIndex,
          `${formulationIndex}-${workflowIndex}`,
        );
        syntheticComponents.push(taskEntry.synthetic);
        syntheticRefs.push(taskEntry.syntheticSpdxId);
      }
    }
    for (const [componentIndex, component] of toArray(
      formulation?.components,
    ).entries()) {
      const syntheticEntry = createSyntheticElement(
        namespace,
        component,
        "formulation-component",
        componentIndex,
        formulationIndex,
      );
      syntheticComponents.push(syntheticEntry.synthetic);
      syntheticRefs.push(syntheticEntry.syntheticSpdxId);
    }
  }
  // Nested services come last, so the ids of the top-level ones stay as they
  // were.
  for (const pair of nestedServicePairs) {
    syntheticComponents.push(pair.synthetic);
  }
  return { syntheticComponents, syntheticRefs, nestedServicePairs };
};

/**
 * Collect the children nested under the given objects, at any depth, through
 * the named list property. A CycloneDX `components` list inside a component
 * names the parts that the component is assembled from, and a `services`
 * list inside a service names the services it is deployed with; SPDX 3.0.1
 * records both with the `contains` relationship.
 *
 * @param {object[]} parents Objects whose nested children are collected
 * @param {string} childKey Name of the nested list property
 * @returns {{parent: object, child: object}[]} Parent and nested child pairs
 */
const collectNestedChildren = (parents, childKey) => {
  const pairs = [];
  const visited = new Set();
  const pending = [...parents];
  for (let index = 0; index < pending.length; index += 1) {
    const parent = pending[index];
    if (!parent || visited.has(parent)) {
      continue;
    }
    visited.add(parent);
    for (const child of toArray(parent[childKey])) {
      if (child && typeof child === "object") {
        pairs.push({ parent, child });
        pending.push(child);
      }
    }
  }
  return pairs;
};

const buildDocumentExtensionData = (bomJson) => {
  const documentExtension = {};
  const metadataProperties = toPropertyList(bomJson?.metadata?.properties);
  const bomProperties = toPropertyList(bomJson?.properties);
  if (metadataProperties.length) {
    documentExtension.metadataProperties = metadataProperties;
  }
  if (bomProperties.length) {
    documentExtension.bomProperties = bomProperties;
  }
  addIfDefined(
    documentExtension,
    "metadataTools",
    toSerializableValue(bomJson?.metadata?.tools),
  );
  addIfDefined(
    documentExtension,
    "metadataAuthors",
    toSerializableValue(bomJson?.metadata?.authors),
  );
  addIfDefined(
    documentExtension,
    "metadataAuthor",
    toSerializableValue(bomJson?.metadata?.author),
  );
  addIfDefined(
    documentExtension,
    "metadataPublisher",
    toSerializableValue(bomJson?.metadata?.publisher),
  );
  addIfDefined(
    documentExtension,
    "metadataMaintainer",
    toSerializableValue(bomJson?.metadata?.maintainer),
  );
  addIfDefined(
    documentExtension,
    "metadataMaintainers",
    toSerializableValue(bomJson?.metadata?.maintainers),
  );
  addIfDefined(
    documentExtension,
    "metadataTags",
    toSerializableValue(bomJson?.metadata?.tags),
  );
  addIfDefined(
    documentExtension,
    "metadataSupplier",
    toSerializableValue(bomJson?.metadata?.supplier),
  );
  addIfDefined(
    documentExtension,
    "metadataManufacturer",
    toSerializableValue(bomJson?.metadata?.manufacturer),
  );
  addIfDefined(
    documentExtension,
    "metadataLicenses",
    toSerializableValue(bomJson?.metadata?.licenses),
  );
  addIfDefined(
    documentExtension,
    "services",
    toSerializableValue(bomJson?.services),
  );
  addIfDefined(
    documentExtension,
    "formulation",
    toSerializableValue(bomJson?.formulation),
  );
  return hasEntries(documentExtension) ? documentExtension : undefined;
};

// The CycloneDX component types that map onto a `software_primaryPurpose`
// value of the SPDX 3.0.1 software profile. The enum uses lower camel case,
// so the kebab-case CycloneDX spellings fold mechanically; the types left
// out (cryptographic-asset) have no purpose value and travel in the
// CycloneDX extension instead. A service is not software and has no purpose
// of its own in CycloneDX, so the synthetic component of a service carries
// the value `other` rather than the library default.
const SPDX_PURPOSE_BY_COMPONENT_TYPE = new Map([
  ["application", "application"],
  ["framework", "framework"],
  ["library", "library"],
  ["container", "container"],
  ["platform", "platform"],
  ["operating-system", "operatingSystem"],
  ["device", "device"],
  ["device-driver", "deviceDriver"],
  ["firmware", "firmware"],
  ["file", "file"],
  ["machine-learning-model", "model"],
  ["data", "data"],
  ["service", "other"],
]);

// A CPE 2.3 formatted string starts with "cpe:2.3:"; a CPE 2.2 URI with
// "cpe:/". SPDX 3.0.1 has an ExternalIdentifierType for each.
const toSpdxCpeIdentifier = (cpe) => {
  if (typeof cpe !== "string") {
    return undefined;
  }
  let externalIdentifierType;
  if (cpe.startsWith("cpe:2.3:")) {
    externalIdentifierType = "cpe23";
  } else if (cpe.startsWith("cpe:/")) {
    externalIdentifierType = "cpe22";
  } else {
    return undefined;
  }
  return {
    type: "ExternalIdentifier",
    externalIdentifierType,
    identifier: cpe,
  };
};

/**
 * Return a function that gives the spdxId of the Organization element for a
 * CycloneDX organizational entity, creating one element per distinct name.
 *
 * @param {string} creationInfoId Id of the document's CreationInfo
 * @param {Function} allocateSpdxId Returns a unique spdxId for a prefix and a key
 * @param {object[]} organizationElements Receives the new Organization elements
 * @returns {Function} (entity) => spdxId, or undefined when the entity has no name
 */
const createOrganizationMapper = (
  creationInfoId,
  allocateSpdxId,
  organizationElements,
) => {
  const organizationIds = new Map();
  // The organization URL is written without userinfo, query string or a
  // token-like fragment, which can carry credentials.
  const urlsOf = (entity) =>
    toArray(entity?.url)
      .filter((url) => typeof url === "string" && url)
      .map((url) => sanitizeBomReferenceUrl(url))
      .filter(Boolean);
  return (entity) => {
    const name = typeof entity?.name === "string" ? entity.name.trim() : "";
    if (!name) {
      return undefined;
    }
    const knownId = organizationIds.get(name);
    if (knownId) {
      // Two entities that share a name are the same organization, so URLs
      // the first entity did not carry are added to its element.
      const organization = organizationElements.find(
        (element) => element.spdxId === knownId,
      );
      const knownUrls = new Set(
        (organization.externalRef || []).flatMap(
          (reference) => reference.locator,
        ),
      );
      const urls = urlsOf(entity).filter((url) => !knownUrls.has(url));
      if (urls.length) {
        organization.externalRef = [
          ...(organization.externalRef || []),
          ...urls.map((url) => ({
            type: "ExternalRef",
            externalRefType: "altWebPage",
            locator: [url],
          })),
        ];
      }
      return knownId;
    }
    const organization = {
      type: "Organization",
      spdxId: allocateSpdxId("Organization", name),
      creationInfo: creationInfoId,
      name,
    };
    const urls = [...new Set(urlsOf(entity))];
    if (urls.length) {
      organization.externalRef = urls.map((url) => ({
        type: "ExternalRef",
        externalRefType: "altWebPage",
        locator: [url],
      }));
    }
    organizationElements.push(organization);
    organizationIds.set(name, organization.spdxId);
    return organization.spdxId;
  };
};

/**
 * Return a function that gives the spdxId of the Person element for a
 * CycloneDX organizational contact, creating one element per distinct name.
 * Only the name is written; the email address and phone number of a contact
 * have no SPDX element and can carry secrets.
 *
 * @param {string} creationInfoId Id of the document's CreationInfo
 * @param {Function} allocateSpdxId Returns a unique spdxId for a prefix and a key
 * @param {object[]} personElements Receives the new Person elements
 * @returns {Function} (entity) => spdxId, or undefined when the entity has no name
 */
const createPersonMapper = (creationInfoId, allocateSpdxId, personElements) => {
  const personIds = new Map();
  return (entity) => {
    // A contact is an object with a name, but a plain string is accepted so
    // that a producer that writes `authors: ["Name"]` is named too.
    const name = contactNameOf(
      typeof entity === "string" ? entity : entity?.name,
    );
    if (!name) {
      return undefined;
    }
    if (personIds.has(name)) {
      return personIds.get(name);
    }
    const person = {
      type: "Person",
      spdxId: allocateSpdxId("Person", name),
      creationInfo: creationInfoId,
      name,
    };
    personElements.push(person);
    personIds.set(name, person.spdxId);
    return person.spdxId;
  };
};

/**
 * Return the name part of a contact string, or an empty string when there is
 * none. The npm parsers write a package.json author object as
 * `Name <email> (url)`, and the legacy CycloneDX `author` field is free text,
 * so the text from the first `<` or `(` on is dropped. A value that still
 * holds an `@` or a URL scheme is a contact detail rather than a name.
 *
 * @param {*} value Contact string
 * @returns {string} The name, or ""
 */
const contactNameOf = (value) => {
  if (typeof value !== "string") {
    return "";
  }
  let end = value.length;
  for (const delimiter of ["<", "("]) {
    const index = value.indexOf(delimiter);
    if (index !== -1 && index < end) {
      end = index;
    }
  }
  const name = value.slice(0, end).trim();
  return name.includes("@") || name.includes("://") ? "" : name;
};

const toSpdxPackage = (component, creationInfoId, spdxId) => {
  const spdxPackage = {
    type: component?.type === "file" ? "software_File" : "software_Package",
    spdxId,
    creationInfo: creationInfoId,
    name: component?.name || "unnamed-component",
  };
  if (component?.description) {
    spdxPackage.description = component.description;
  }
  const primaryPurpose = SPDX_PURPOSE_BY_COMPONENT_TYPE.get(component?.type);
  if (primaryPurpose) {
    spdxPackage.software_primaryPurpose = primaryPurpose;
  }
  if (component?.version && component?.type !== "file") {
    spdxPackage.software_packageVersion = component.version;
  }
  if (component?.purl && component?.type !== "file") {
    spdxPackage.software_packageUrl = component.purl;
  }
  const hashMappings = toSpdxHashes(component?.hashes);
  if (hashMappings.hashes.length) {
    spdxPackage.verifiedUsing = hashMappings.hashes;
  }
  const externalReferenceData = toSpdxExternalReferences(component);
  if (
    externalReferenceData.homepageReference?.locator?.[0] &&
    component?.type !== "file"
  ) {
    spdxPackage.software_homePage =
      externalReferenceData.homepageReference.locator[0];
  }
  if (
    externalReferenceData.downloadReference?.locator?.[0] &&
    component?.type !== "file"
  ) {
    spdxPackage.software_downloadLocation =
      externalReferenceData.downloadReference.locator[0];
  }
  if (externalReferenceData.references.length) {
    spdxPackage.externalRef = externalReferenceData.references;
  }
  const cpeIdentifier = toSpdxCpeIdentifier(component?.cpe);
  if (cpeIdentifier) {
    spdxPackage.externalIdentifier = [cpeIdentifier];
  }
  const additionalExtensionData = {};
  if (component?.cdxgenSyntheticSource) {
    additionalExtensionData.syntheticSource = component.cdxgenSyntheticSource;
  }
  const extensionData = buildCycloneDxExtensionData(
    component,
    additionalExtensionData,
  );
  const extensions = toSpdxExtensions(extensionData);
  if (extensions) {
    spdxPackage[SPDX_EXTENSION_KEY] = extensions;
  }
  return spdxPackage;
};

const buildRelationship = (
  creationInfoId,
  from,
  to,
  relationshipId,
  relationshipType,
) => ({
  type: "Relationship",
  spdxId: relationshipId,
  creationInfo: creationInfoId,
  from,
  to,
  relationshipType,
});

/**
 * Return a function that builds the spdxId of an element from a prefix and a
 * key, and keeps the ids of one document unique. encodeSpdxFragment() folds
 * every character outside [A-Za-z0-9._-] into "-", so two keys such as
 * "1.0.0+build.1" and "1.0.0-build.1" encode alike; the second one gets a
 * digest of its key appended.
 *
 * @param {string} namespace Document namespace
 * @returns {Function} (prefix, key) => spdxId
 */
const createSpdxIdAllocator = (namespace) => {
  const usedIds = new Set();
  return (prefix, key) => {
    const spdxId = buildSpdxId(namespace, prefix, key);
    let candidate = spdxId;
    let attempt = 0;
    while (usedIds.has(candidate)) {
      attempt += 1;
      const digest = createHash("sha256")
        .update(`${key}${attempt > 1 ? `#${attempt}` : ""}`)
        .digest("hex")
        .slice(0, 12);
      candidate = `${spdxId}-${digest}`;
    }
    usedIds.add(candidate);
    return candidate;
  };
};

/**
 * Return true when the time part of an ISO 8601 date-time names its offset
 * from UTC ("Z", "+hh:mm" or "-hh:mm"), or when there is no time part.
 *
 * @param {string} timestamp ISO 8601 date or date-time
 * @returns {boolean} true when the value is not local time
 */
const hasUtcOffset = (timestamp) => {
  const timeStart = timestamp.indexOf("T");
  if (timeStart === -1) {
    return true;
  }
  const time = timestamp.slice(timeStart + 1);
  return (
    time.endsWith("Z") ||
    time.endsWith("z") ||
    time.includes("+") ||
    time.includes("-")
  );
};

/**
 * Convert a CycloneDX timestamp into the SPDX 3.0.1 DateTime format, which is
 * UTC with a resolution of seconds (YYYY-MM-DDThh:mm:ssZ). A date-time without
 * an offset is read as UTC, so the result does not depend on the time zone of
 * the machine that runs the conversion.
 *
 * @param {string} timestamp CycloneDX timestamp
 * @returns {string|undefined} SPDX DateTime, or undefined when it cannot be read
 */
const toSpdxDateTime = (timestamp) => {
  if (!timestamp || typeof timestamp !== "string") {
    return undefined;
  }
  const text = timestamp.trim();
  const date = new Date(hasUtcOffset(text) ? text : `${text}Z`);
  if (Number.isNaN(date.getTime())) {
    return undefined;
  }
  const dateTime = `${date.toISOString().split(".")[0]}Z`;
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/u.test(dateTime)
    ? dateTime
    : undefined;
};

/**
 * Return true when a CDXGEN_SPDX_CREATED_BY value is an IRI or a blank node,
 * which CreationInfo.createdBy accepts as a reference, and false when it is a
 * plain name that needs an Organization element of its own. A reference must
 * carry a scheme or a blank-node prefix and no white space; "Example Corp"
 * has neither.
 *
 * @param {string} value CDXGEN_SPDX_CREATED_BY value
 * @returns {boolean} true when the value can be written as a reference
 */
const isCreatedByReference = (value) =>
  /^_:/u.test(value) ||
  (!/\s/u.test(value) && /^[A-Za-z][A-Za-z0-9+.-]*:/u.test(value));

/**
 * Convert a CycloneDX BOM JSON document into an SPDX 3.0.1 JSON-LD document.
 *
 * @param {object|string} bomJson CycloneDX BOM JSON
 * @param {object} [options] CLI options
 * @returns {object|undefined} SPDX 3.0.1 JSON-LD document
 */
export function convertCycloneDxToSpdx(bomJson, options = {}) {
  if (!bomJson) {
    return undefined;
  }
  if (typeof bomJson === "string" || bomJson instanceof String) {
    bomJson = JSON.parse(bomJson);
  }
  const namespace = createNamespace(bomJson);
  const allocateSpdxId = createSpdxIdAllocator(namespace);
  const creationInfoId = buildSpdxId(namespace, "CreationInfo", "main");
  const documentId = allocateSpdxId("SPDXRef", "DOCUMENT");
  const organizationElements = [];
  const organizationIdFor = createOrganizationMapper(
    creationInfoId,
    allocateSpdxId,
    organizationElements,
  );
  const personElements = [];
  const personIdFor = createPersonMapper(
    creationInfoId,
    allocateSpdxId,
    personElements,
  );
  // createdUsing names the tooling that was used during the creation of the
  // document. The SPDX 3.0.1 model gives Tool no version property, so the
  // version travels in the element comment.
  const toolElement = {
    type: "Tool",
    spdxId: allocateSpdxId("Tool", "cdxgen"),
    creationInfo: creationInfoId,
    name: "cdxgen",
  };
  if (CDXGEN_VERSION) {
    toolElement.comment = `Version ${CDXGEN_VERSION}`;
  }
  // createdBy names the Agent that created the document. The BOM's metadata
  // authors and manufacturer name who that is; a SoftwareAgent for cdxgen is
  // defined only when the BOM names nobody. CDXGEN_SPDX_CREATED_BY overrides
  // both, with an IRI written as a reference and a plain name defining an
  // Organization element.
  const agentElements = [];
  const createdBy = [];
  if (CDXGEN_SPDX_CREATED_BY) {
    const createdByValue = `${CDXGEN_SPDX_CREATED_BY}`.trim();
    if (isCreatedByReference(createdByValue)) {
      createdBy.push(createdByValue);
    } else {
      const creatorId = organizationIdFor({ name: createdByValue });
      if (creatorId) {
        createdBy.push(creatorId);
      }
    }
  }
  if (!createdBy.length) {
    // cdxgen writes its maintainer as the author when --author is not given,
    // which names no one who created this BOM.
    for (const author of toArray(bomJson?.metadata?.authors)) {
      if (contactNameOf(author?.name ?? author) === CDXGEN_DEFAULT_AUTHOR) {
        continue;
      }
      const authorId = personIdFor(author);
      if (authorId && !createdBy.includes(authorId)) {
        createdBy.push(authorId);
      }
    }
    const legacyAuthorId = personIdFor({ name: bomJson?.metadata?.author });
    if (legacyAuthorId && !createdBy.includes(legacyAuthorId)) {
      createdBy.push(legacyAuthorId);
    }
    const manufacturerId = organizationIdFor(bomJson?.metadata?.manufacturer);
    if (manufacturerId && !createdBy.includes(manufacturerId)) {
      createdBy.push(manufacturerId);
    }
  }
  if (!createdBy.length) {
    agentElements.push({
      type: "SoftwareAgent",
      spdxId: allocateSpdxId("SoftwareAgent", "cdxgen"),
      creationInfo: creationInfoId,
      name: "cdxgen",
      externalRef: [
        {
          type: "ExternalRef",
          externalRefType: "altWebPage",
          locator: ["https://github.com/cdxgen/cdxgen"],
        },
      ],
    });
    createdBy.push(agentElements[0].spdxId);
  }
  const creationInfo = {
    type: "CreationInfo",
    "@id": creationInfoId,
    specVersion: SPDX_SPEC_VERSION,
    created: toSpdxDateTime(bomJson?.metadata?.timestamp) || getTimestamp(),
    createdBy,
    createdUsing: [toolElement.spdxId],
  };
  const rootComponent = selectRootComponent(bomJson);
  const syntheticComponentData = collectSyntheticComponents(bomJson, namespace);
  const allComponents = [];
  if (rootComponent) {
    allComponents.push(rootComponent);
  }
  for (const component of toArray(bomJson?.components)) {
    allComponents.push(component);
  }
  for (const syntheticComponent of syntheticComponentData.syntheticComponents) {
    allComponents.push(syntheticComponent);
  }
  // Nested components come last, so the ids of the top-level ones stay as
  // they were.
  const nestedComponents = collectNestedChildren(
    [rootComponent, ...toArray(bomJson?.components)],
    "components",
  );
  for (const { child } of nestedComponents) {
    allComponents.push(child);
  }
  const licenseMapper = createSpdxLicenseMapper(creationInfoId, allocateSpdxId);
  licenseMapper.reserveLicenseRefs(allComponents);
  const dedupedComponents = new Map();
  const refToSpdxId = new Map();
  const graphElements = [];
  const relationshipElements = [];
  for (const component of allComponents) {
    const elementKey = buildElementKey(component);
    if (dedupedComponents.has(elementKey)) {
      continue;
    }
    const spdxId = allocateSpdxId("SPDXRef", elementKey);
    dedupedComponents.set(elementKey, component);
    refToSpdxId.set(elementKey, spdxId);
    const spdxPackage = toSpdxPackage(component, creationInfoId, spdxId);
    // The CycloneDX supplier is the organization that supplied the component,
    // which SPDX 3.0.1 records as suppliedBy.
    const supplierId = organizationIdFor(component?.supplier);
    if (supplierId) {
      spdxPackage.suppliedBy = supplierId;
    }
    // The manufacturer and authors are where the component originally came
    // from, which SPDX 3.0.1 records as originatedBy. Only a name reaches
    // these elements: an email address or phone number has no SPDX property
    // and can carry secrets.
    const originatedBy = [];
    const manufacturerId = organizationIdFor(component?.manufacturer);
    if (manufacturerId && !originatedBy.includes(manufacturerId)) {
      originatedBy.push(manufacturerId);
    }
    for (const author of toArray(component?.authors)) {
      const authorId = personIdFor(author);
      if (authorId && !originatedBy.includes(authorId)) {
        originatedBy.push(authorId);
      }
    }
    const legacyAuthorId = personIdFor({ name: component?.author });
    if (legacyAuthorId && !originatedBy.includes(legacyAuthorId)) {
      originatedBy.push(legacyAuthorId);
    }
    if (originatedBy.length) {
      spdxPackage.originatedBy = originatedBy;
    }
    graphElements.push(spdxPackage);
    for (const [relationshipType, licenseIds] of licenseMapper.mapLicenses(
      component,
    )) {
      relationshipElements.push(
        buildRelationship(
          creationInfoId,
          spdxId,
          licenseIds,
          allocateSpdxId("Relationship", `${elementKey}-${relationshipType}`),
          relationshipType,
        ),
      );
    }
  }
  let relationshipIndex = 0;
  for (const dependency of toArray(bomJson?.dependencies)) {
    const sourceSpdxId = refToSpdxId.get(dependency?.ref);
    if (
      !sourceSpdxId ||
      !Array.isArray(dependency?.dependsOn) ||
      !dependency.dependsOn.length
    ) {
      continue;
    }
    const toIds = dependency.dependsOn
      .map((dependsOn) => refToSpdxId.get(dependsOn))
      .filter(Boolean);
    if (!toIds.length) {
      continue;
    }
    relationshipIndex += 1;
    relationshipElements.push(
      buildRelationship(
        creationInfoId,
        sourceSpdxId,
        toIds,
        allocateSpdxId(
          "Relationship",
          `${dependency.ref}-${relationshipIndex}`,
        ),
        SPDX_RELATIONSHIP_DEPENDS_ON,
      ),
    );
  }
  const containedIdsByParent = new Map();
  const addContainedId = (parentKey, childId) => {
    const parentId = refToSpdxId.get(parentKey);
    if (!parentId || !childId || parentId === childId) {
      return;
    }
    const containedIds = containedIdsByParent.get(parentKey) || [];
    if (!containedIds.includes(childId)) {
      containedIds.push(childId);
    }
    containedIdsByParent.set(parentKey, containedIds);
  };
  for (const { parent, child } of nestedComponents) {
    addContainedId(
      buildElementKey(parent),
      refToSpdxId.get(buildElementKey(child)),
    );
  }
  // A nested service names the parent service it is deployed under, which
  // the parent's contains relationship records like a nested component.
  for (const {
    parentKey,
    synthetic,
  } of syntheticComponentData.nestedServicePairs) {
    addContainedId(parentKey, refToSpdxId.get(buildElementKey(synthetic)));
  }
  for (const [parentKey, containedIds] of containedIdsByParent) {
    relationshipElements.push(
      buildRelationship(
        creationInfoId,
        refToSpdxId.get(parentKey),
        containedIds,
        allocateSpdxId("Relationship", `${parentKey}-contains`),
        SPDX_RELATIONSHIP_CONTAINS,
      ),
    );
  }
  const rootElementId = rootComponent
    ? refToSpdxId.get(buildElementKey(rootComponent))
    : undefined;
  const spdxDocument = {
    type: "SpdxDocument",
    spdxId: documentId,
    creationInfo: creationInfoId,
    name:
      options?.projectName ||
      bomJson?.metadata?.component?.name ||
      bomJson?.metadata?.component?.["bom-ref"] ||
      "cdxgen SPDX export",
    profileConformance: [...SPDX_DOCUMENT_PROFILES],
    // The agent describes how the document was made, not what it is about,
    // so it is not one of the document's elements.
    element: [
      ...graphElements.map((element) => element.spdxId),
      ...organizationElements.map((element) => element.spdxId),
      ...personElements.map((element) => element.spdxId),
      ...licenseMapper.elements.map((element) => element.spdxId),
      ...relationshipElements.map((element) => element.spdxId),
    ],
  };
  if (rootElementId) {
    spdxDocument.rootElement = [rootElementId];
  }
  if (bomJson?.metadata?.component?.description) {
    spdxDocument.description = bomJson.metadata.component.description;
  }
  const documentExtensionData = buildDocumentExtensionData(bomJson);
  const documentExtensions = toSpdxExtensions(documentExtensionData);
  if (documentExtensions) {
    spdxDocument[SPDX_EXTENSION_KEY] = documentExtensions;
  }
  if (licenseMapper.elements.length) {
    spdxDocument.profileConformance.push(SPDX_SIMPLE_LICENSING_PROFILE);
  }
  // The extension profile is not listed in profileConformance even though
  // the export carries extension data. Under the official SPDX 3.0.1 JSON-LD
  // context, the short value "extension" expands to the IRI of the
  // `extension` property rather than the ProfileIdentifierType entry, which
  // the SPDX SHACL model rejects (spdx/spdx-3-model#1477), and the full IRI is
  // rejected by the SPDX JSON schema. Declaring the profile is optional, so
  // leaving it out keeps the document valid under both.
  return {
    "@context": SPDX_JSONLD_CONTEXT,
    "@graph": [
      creationInfo,
      spdxDocument,
      ...agentElements,
      toolElement,
      ...graphElements,
      ...organizationElements,
      ...personElements,
      ...licenseMapper.elements,
      ...relationshipElements,
    ],
  };
}
