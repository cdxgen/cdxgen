// Parsing of third-party SBOM documents that cdxgen did not produce.
//
// Two features parse documents from outside the build here: PEP 770 SBOMs
// embedded under `<dist>.dist-info/sboms/`, and BOM artifacts retrieved from a
// Transparency Exchange API server. Both receive untrusted input over a channel
// cdxgen does not control, so both need the same handling: bound the size,
// refuse to parse anything that is not a recognised SBOM shape, and skip a bad
// document with a warning instead of failing the run. The reader of SBOMs
// embedded in jars (embeddedSbom.js) has its own size bound and shares the
// cleaning step, cleanSbomDocument().
//
// CycloneDX 1.x documents pass through structurally unchanged, and a 2.0
// document is read into the 1.x shape first. SPDX 3.x JSON-LD is
// converted by the shared converter; SPDX 2.x JSON is read directly from
// `packages[]` so an embedded 2.3 document is not silently dropped.
//
// The build tooling that wrote such a document may have put credentials in
// its URLs, so every URL in it loses its userinfo, query and fragment, as any
// other URL in the BOM does. Identifiers (`bom-ref`, dependency refs, the root
// ref) lose only userinfo and credential query parameters, so references that
// differ only in a fragment, such as SPDX element ids, stay distinct.

import { build, Purl } from "@cdxgen/cdx-purl";

import { reportMessage } from "../core/messages.js";
import { isReservedMetadataPropertyName } from "../core/metadataProperties.js";
import { isSpdxJsonLd } from "./bomUtils.js";
import { fitComponentsToSchema } from "./componentSchema.js";
import { flattenComponents } from "./componentTree.js";
import { loadBomForAnalysis } from "./cyclonedx20.js";
import { isValidPurl, splitPurlLoose } from "./purl.js";
import { toCycloneDxLikeBom } from "./spdxUtils.js";

// A document larger than this is not a plausible SBOM for a single
// distribution or artifact. The bound keeps a malicious or malformed archive
// from driving parsing into an out-of-memory failure.
/**
 * Maximum size in bytes (5 MiB) of a third-party SBOM document accepted for parsing.
 *
 * @type {number}
 */
export const MAX_SBOM_DOCUMENT_BYTES = 5 * 1024 * 1024;

// The format label is copied onto every component of the document, so the
// version it names, which the document itself supplies, is cut to a length no
// real spec version reaches.
const MAX_FORMAT_VERSION_LENGTH = 32;

function formatLabel(family, version) {
  return `${family}-${String(version).slice(0, MAX_FORMAT_VERSION_LENGTH)}`;
}

// Query parameters that carry a credential or a request signature.
const CREDENTIAL_QUERY_PARAMS = new Set([
  "access_token",
  "api_key",
  "apikey",
  "client_secret",
  "id_token",
  "password",
  "private_token",
  "secret",
  "sig",
  "signature",
  "token",
  "x-amz-credential",
  "x-amz-security-token",
  "x-amz-signature",
  "x-goog-credential",
  "x-goog-signature",
]);
// Characters that end a URL inside free text.
const URL_TERMINATORS = new Set([..." \t\r\n<>\"'`),]}"]);
const MAX_SCHEME_LENGTH = 32;
// Keys whose string value, or list of strings, names another object.
const IDENTIFIER_KEYS = new Set(["bom-ref", "ref"]);
const IDENTIFIER_LIST_KEYS = new Set(["dependsOn", "provides"]);

function isSchemeCharacter(character) {
  return /^[A-Za-z0-9+.-]$/.test(character);
}

/**
 * Remove the userinfo of a URL and, when `full` is set, its query and
 * fragment; otherwise only the query parameters that carry a credential. A
 * value that is not a URL, or holds nothing to remove, is returned as it is.
 *
 * @param {string} value URL
 * @param {boolean} full Whether the query and fragment go as well
 * @returns {string}
 */
function cleanUrl(value, full) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return value;
  }
  let changed = Boolean(parsed.username || parsed.password);
  parsed.username = "";
  parsed.password = "";
  if (full) {
    changed = changed || Boolean(parsed.search || parsed.hash);
    parsed.search = "";
    parsed.hash = "";
  } else {
    for (const name of [...new Set(parsed.searchParams.keys())]) {
      if (CREDENTIAL_QUERY_PARAMS.has(name.toLowerCase())) {
        parsed.searchParams.delete(name);
        changed = true;
      }
    }
  }
  return changed ? parsed.toString() : value;
}

/**
 * Clean every URL written inside a string. A URL is found by its `://` and
 * ends at whitespace, a quote or a closing bracket, so the scan is linear in
 * the length of the text.
 *
 * @param {string} text Text that may hold URLs
 * @param {boolean} full Passed to {@link cleanUrl}
 * @returns {string}
 */
function cleanUrlsInText(text, full) {
  let separator = text.indexOf("://");
  if (separator === -1) {
    return text;
  }
  let cleaned = "";
  let copiedUpTo = 0;
  while (separator !== -1) {
    let start = separator;
    while (
      start > copiedUpTo &&
      separator - start < MAX_SCHEME_LENGTH &&
      isSchemeCharacter(text[start - 1])
    ) {
      start -= 1;
    }
    while (start < separator && !/^[A-Za-z]$/.test(text[start])) {
      start += 1;
    }
    let end = separator + 3;
    while (end < text.length && !URL_TERMINATORS.has(text[end])) {
      end += 1;
    }
    if (start < separator) {
      cleaned += text.slice(copiedUpTo, start);
      cleaned += cleanUrl(text.slice(start, end), full);
      copiedUpTo = end;
    }
    separator = text.indexOf("://", end);
  }
  return cleaned + text.slice(copiedUpTo);
}

/**
 * Clean the qualifiers of a purl that does not parse. A raw URL in it is found
 * by its `://`. Otherwise each qualifier value is decoded, cleaned when it
 * holds a URL, and encoded again.
 *
 * @param {string} purl Purl-like string
 * @param {boolean} full Passed to {@link cleanUrl}
 * @returns {string}
 */
function cleanLoosePurl(purl, full) {
  const queryStart = purl.indexOf("?");
  if (purl.includes("://") || queryStart === -1) {
    return cleanUrlsInText(purl, full);
  }
  const pairs = purl
    .slice(queryStart + 1)
    .split("&")
    .map((pair) => {
      const equals = pair.indexOf("=");
      if (equals === -1) {
        return pair;
      }
      let value;
      try {
        value = decodeURIComponent(pair.slice(equals + 1));
      } catch {
        return pair;
      }
      const cleaned = cleanUrlsInText(value, full);
      return cleaned === value
        ? pair
        : `${pair.slice(0, equals)}=${encodeURIComponent(cleaned)}`;
    });
  return `${purl.slice(0, queryStart)}?${pairs.join("&")}`;
}

/**
 * Clean the URL-valued qualifiers of a purl, such as `download_url`.
 *
 * @param {string} purl Purl
 * @param {boolean} full Passed to {@link cleanUrl}
 * @returns {string}
 */
function cleanPurl(purl, full) {
  let parts;
  try {
    parts = Purl.parse(purl);
  } catch {
    return cleanLoosePurl(purl, full);
  }
  const qualifiers = { ...(parts.qualifiers || {}) };
  let changed = false;
  for (const [key, value] of Object.entries(qualifiers)) {
    if (typeof value !== "string" || !value.includes("://")) {
      continue;
    }
    const cleaned = cleanUrlsInText(value, full);
    if (cleaned !== value) {
      qualifiers[key] = cleaned;
      changed = true;
    }
  }
  if (!changed) {
    return purl;
  }
  try {
    return build({
      type: parts.type,
      namespace: parts.namespace || null,
      name: parts.name,
      version: parts.version || null,
      qualifiers,
      subpath: parts.subpath || null,
    }).toString();
  } catch {
    return cleanLoosePurl(purl, full);
  }
}

/**
 * Clean an identifier: only its credentials go, so two identifiers that were
 * distinct stay distinct and every reference to one is rewritten the same way.
 *
 * @param {string} value bom-ref or dependency ref
 * @returns {string}
 */
function cleanIdentifier(value) {
  if (!value.includes("://") && !value.startsWith("pkg:")) {
    return value;
  }
  return value.startsWith("pkg:")
    ? cleanPurl(value, false)
    : cleanUrlsInText(value, false);
}

function setOwnValue(node, key, value) {
  if (key === "__proto__") {
    Object.defineProperty(node, key, {
      configurable: true,
      enumerable: true,
      value,
      writable: true,
    });
  } else {
    node[key] = value;
  }
}

/**
 * Remove URL credentials from every string of a parsed document, in place.
 * The walk is iterative so a deeply nested document cannot exhaust the stack.
 *
 * @param {Object} parsed Contents of the document, see {@link cleanSbomDocument}
 */
function cleanDocumentStrings(parsed) {
  if (typeof parsed.rootRef === "string") {
    parsed.rootRef = cleanIdentifier(parsed.rootRef);
  }
  const pending = [parsed.components, parsed.dependencies];
  const seen = new Set();
  while (pending.length) {
    const node = pending.pop();
    if (!node || typeof node !== "object" || seen.has(node)) {
      continue;
    }
    seen.add(node);
    for (const key of Object.keys(node)) {
      const value = node[key];
      if (typeof value === "string") {
        let cleaned;
        if (IDENTIFIER_KEYS.has(key)) {
          cleaned = cleanIdentifier(value);
        } else if (key === "purl") {
          // Nested components get the same repair as top-level ones, which
          // also makes a percent-encoded download_url readable.
          repairPurl(node);
          cleaned = cleanPurl(node.purl, true);
        } else {
          cleaned = cleanUrlsInText(value, true);
        }
        if (cleaned !== node[key]) {
          setOwnValue(node, key, cleaned);
        }
      } else if (IDENTIFIER_LIST_KEYS.has(key) && Array.isArray(value)) {
        setOwnValue(
          node,
          key,
          value.map((entry) =>
            typeof entry === "string" ? cleanIdentifier(entry) : entry,
          ),
        );
      } else if (value && typeof value === "object") {
        pending.push(value);
      }
    }
  }
}

function purlOfSpdxPackage(pkg) {
  return pkg?.externalRefs?.find((ref) => ref?.referenceType === "purl")
    ?.referenceLocator;
}

function componentsFromSpdx2(doc) {
  return doc.packages
    .filter((pkg) => pkg && (pkg.name || pkg.SPDXID))
    .map((pkg) => {
      const purl = purlOfSpdxPackage(pkg);
      return {
        type: "library",
        name: pkg.name || pkg.SPDXID,
        version: pkg.versionInfo,
        purl,
        "bom-ref": purl || pkg.SPDXID,
      };
    });
}

/**
 * Drop the properties a third-party component carries in the namespaces cdxgen
 * reserves for the facts it establishes itself.
 *
 * The audit rules and the predictive audit read `cdx:` and `internal:`
 * properties as cdxgen's own observations, and the merge unions the properties
 * of a third-party component with those of the component cdxgen found under
 * the same purl. A reserved name arriving in an external document would
 * therefore stand in for what cdxgen read from the project, for any package
 * the document cares to list.
 *
 * @param {object} component Component cleaned in place, sub-components included
 */
function dropReservedProperties(component) {
  // A stack rather than recursion: the nesting depth is the document's choice.
  const pending = [component];
  while (pending.length) {
    const current = pending.pop();
    if (!current || typeof current !== "object") {
      continue;
    }
    if (Array.isArray(current.properties)) {
      current.properties = current.properties.filter(
        (property) => !isReservedMetadataPropertyName(property?.name),
      );
    }
    if (Array.isArray(current.components)) {
      for (const subComponent of current.components) {
        pending.push(subComponent);
      }
    }
  }
}

const isRecord = (value) =>
  !!value && typeof value === "object" && !Array.isArray(value);
const isRef = (value) => typeof value === "string" && value !== "";

/**
 * Clean what a third-party document states before it is merged into the BOM.
 *
 * What does not fit the CycloneDX schema is left out, because one wrong value
 * would end the scan or make the finished BOM invalid. The purls are repaired, the `cdx:` and `internal:` properties are dropped
 * and every URL loses its credentials. Every reader of such a document runs
 * this on its result, whatever container the document came in.
 *
 * @param {{components: Object[], dependencies: Object[], rootRef?: string}} parsed Contents of the document in the CycloneDX 1.x shape, cleaned in place
 * @returns {Object} The same object
 */
export function cleanSbomDocument(parsed) {
  for (const component of flattenComponents(parsed.components)) {
    repairPurl(component);
    if (component.purl !== undefined && !isValidPurl(component.purl)) {
      delete component.purl;
    }
  }
  parsed.components = fitComponentsToSchema(parsed.components);
  parsed.dependencies = parsed.dependencies.filter(
    (dependency) => isRecord(dependency) && isRef(dependency.ref),
  );
  for (const dependency of parsed.dependencies) {
    for (const field of ["dependsOn", "provides"]) {
      if (dependency[field] !== undefined) {
        dependency[field] = Array.isArray(dependency[field])
          ? dependency[field].filter(isRef)
          : [];
      }
    }
  }
  for (const component of parsed.components) {
    dropReservedProperties(component);
  }
  cleanDocumentStrings(parsed);
  return parsed;
}

/**
 * Parse a third-party SBOM document into components and dependencies.
 *
 * Properties in the `cdx:` and `internal:` namespaces are removed from the
 * components: those names are cdxgen's to assert, not the document's.
 *
 * Returns null — never throws — when the document is too large, is not JSON, is
 * not a recognised SBOM shape, or carries nothing worth merging. Every rejection
 * is reported once, naming the source, so a skipped document is visible rather
 * than silent. An SPDX 3.x document is also refused when its relationships
 * resolve to more than four times as much reference text as the document holds.
 *
 * @param {string} text Raw document text
 * @param {Object} [input] Parse inputs
 * @param {string} [input.source] Provenance label used in warnings (path, entry name or URL)
 * @param {number} [input.maxBytes] Size bound. Defaults to `MAX_SBOM_DOCUMENT_BYTES`
 * @returns {{components: Object[], dependencies: Object[], format: string, rootRef: (string|undefined)}|null}
 */
export function parseSbomDocument(
  text,
  { source = "unknown", maxBytes = MAX_SBOM_DOCUMENT_BYTES } = {},
) {
  const content = typeof text === "string" ? text : "";
  if (!content.length) {
    return null;
  }
  if (Buffer.byteLength(content) > maxBytes) {
    reportMessage("CDX1806", { name: source }, { subject: source });
    return null;
  }
  let doc;
  try {
    doc = JSON.parse(content);
  } catch (_err) {
    reportMessage("CDX1112", { file: source }, { subject: source });
    return null;
  }
  if (!doc || typeof doc !== "object") {
    return null;
  }
  let parsed;
  if (doc.bomFormat === "CycloneDX" || doc.specFormat === "CycloneDX") {
    if (!doc.specVersion) {
      reportMessage(
        "CDX1112",
        { file: source },
        { subject: `${source} (no specVersion)` },
      );
      return null;
    }
    let bom;
    try {
      bom = loadBomForAnalysis(doc).internalBom;
    } catch (err) {
      reportMessage(
        "CDX1112",
        { file: source },
        { subject: `${source} (${err.message})` },
      );
      return null;
    }
    parsed = {
      components: Array.isArray(bom.components) ? bom.components : [],
      dependencies: Array.isArray(bom.dependencies) ? bom.dependencies : [],
      format: formatLabel("cyclonedx", doc.specVersion),
      rootRef: bom.metadata?.component?.["bom-ref"],
    };
  } else if (isSpdxJsonLd(doc)) {
    // A relationship names a package by its spdxId and the conversion writes
    // the purl in its place, so a purl stated once can come out many times.
    // The references may not add up to more than a small multiple of the
    // document's own length, which keeps the result in proportion to the
    // bounded input.
    let like;
    try {
      like = toCycloneDxLikeBom(doc, {
        maxResolvedRefLength: content.length * 4,
      });
    } catch (err) {
      reportMessage(
        "CDX1112",
        { file: source },
        { subject: `${source} (${err.message})` },
      );
      return null;
    }
    parsed = {
      components: Array.isArray(like.components) ? like.components : [],
      dependencies: Array.isArray(like.dependencies) ? like.dependencies : [],
      format: doc.specVersion ? formatLabel("spdx", doc.specVersion) : "spdx-3",
      rootRef: undefined,
    };
  } else if (Array.isArray(doc.packages)) {
    parsed = {
      components: componentsFromSpdx2(doc),
      dependencies: [],
      format: doc.spdxVersion ? formatLabel("spdx", doc.spdxVersion) : "spdx-2",
      rootRef: undefined,
    };
  } else {
    reportMessage(
      "CDX1112",
      { file: source },
      { subject: `${source} (not a recognised SBOM format)` },
    );
    return null;
  }
  if (!parsed.components.length && !parsed.dependencies.length) {
    return null;
  }
  return cleanSbomDocument(parsed);
}

/**
 * Percent-encode semver build metadata in a purl version.
 *
 * Cargo versions carry it (`1.1.3+spec-1.1.0`), and `+` is not a character a
 * purl version may hold unescaped.
 *
 * @param {string} purl Purl to rewrite
 * @returns {string} The purl with an escaped version
 */
function encodeVersionBuildMetadata(purl) {
  // Only the part before the qualifiers holds the version, and a qualifier
  // value may itself contain an `@`.
  const cut = purl.indexOf("?");
  const head = cut === -1 ? purl : purl.slice(0, cut);
  const tail = cut === -1 ? "" : purl.slice(cut);
  const at = head.lastIndexOf("@");
  if (at === -1 || !head.slice(at + 1).includes("+")) {
    return purl;
  }
  return `${head.slice(0, at + 1)}${head.slice(at + 1).replaceAll("+", "%2B")}${tail}`;
}

/**
 * Repair the purl of a component read from a third-party document.
 *
 * Producers write a `download_url` as a bare URL, but a purl qualifier value is
 * percent-encoded, so an unescaped `://` makes the whole purl unparseable. A
 * `file:` URL is dropped instead of escaped: it names a path on the machine
 * that built the document, so it identifies nothing for a reader of the BOM.
 * Versions are escaped for build metadata in either case.
 *
 * A purl that is still unparseable afterwards is split on its separators and
 * rebuilt, which escapes any remaining reserved character wherever it sits —
 * a shared-library name such as `libstdc++.so.6`, for instance.
 *
 * @param {object} component Component whose purl is rewritten in place
 */
export function repairPurl(component) {
  const purl = component?.purl;
  if (typeof purl !== "string" || !purl.startsWith("pkg:")) {
    return;
  }
  repairDownloadUrl(component, purl);
  const repaired = component.purl;
  try {
    Purl.parse(repaired);
    return;
  } catch {
    // Fall through to the structural rebuild below.
  }
  const parts = splitPurlLoose(repaired);
  if (!parts) {
    return;
  }
  try {
    component.purl = build(parts).toString();
  } catch {
    // Nothing more can be recovered; the caller reports the invalid purl.
  }
}

/**
 * Rewrite the `download_url` qualifier of a purl, in place on the component.
 *
 * @param {object} component Component whose purl is rewritten in place
 * @param {string} purl The component's current purl
 */
function repairDownloadUrl(component, purl) {
  if (!purl.includes("download_url=")) {
    component.purl = encodeVersionBuildMetadata(purl);
    return;
  }
  const [base, query] = purl.split("?");
  const kept = [];
  let downloadUrl;
  for (const pair of query.split("&")) {
    if (!pair.startsWith("download_url=")) {
      kept.push(pair);
      continue;
    }
    const raw = pair.slice("download_url=".length);
    let value;
    try {
      value = decodeURIComponent(raw);
    } catch {
      value = raw;
    }
    if (!/^file:/i.test(value)) {
      downloadUrl = value;
    }
  }
  const stripped = kept.length ? `${base}?${kept.join("&")}` : base;
  if (!downloadUrl) {
    component.purl = encodeVersionBuildMetadata(stripped);
    return;
  }
  // Rebuilt rather than re-encoded by hand: a purl escapes the separators in a
  // qualifier value but not the scheme colon, and only `build` knows the rule.
  try {
    const parts = Purl.parse(stripped);
    component.purl = build({
      type: parts.type,
      namespace: parts.namespace || null,
      name: parts.name,
      version: parts.version || null,
      qualifiers: { ...(parts.qualifiers || {}), download_url: downloadUrl },
      subpath: parts.subpath || null,
    }).toString();
  } catch {
    component.purl = stripped;
  }
}

// Components read out of a third-party document. A WeakSet rather than a field
// or a property: the document cannot forge membership, nothing is written into
// the BOM, and a component that is nested as it is, without passing through
// the assembly step, carries no extra key.
const documentComponents = new WeakSet();

/**
 * Record that components were stated by a third-party SBOM document.
 *
 * Such a component is a package of whatever ecosystem the document says it is
 * in, not of the ecosystem being scanned. The assembly step derives a purl
 * from the scanned ecosystem for a component that has none, so without this
 * record a C library listed by a wheel's SBOM without a purl came out as
 * `pkg:pypi/zlib`, a PyPI project that is not that library. Sub-components are
 * recorded as well.
 *
 * @param {Object[]} components Components from a third-party document
 * @returns {Object[]} The same array
 */
export function markSbomDocumentComponents(components) {
  const pending = Array.isArray(components) ? [...components] : [];
  while (pending.length) {
    const current = pending.pop();
    if (
      !current ||
      typeof current !== "object" ||
      documentComponents.has(current)
    ) {
      continue;
    }
    documentComponents.add(current);
    // One by one: spreading a long list into push() overflows the call stack.
    for (const subComponent of Array.isArray(current.components)
      ? current.components
      : []) {
      pending.push(subComponent);
    }
  }
  return components;
}

/**
 * Tell whether a component was stated by a third-party SBOM document.
 *
 * @param {Object} component Component or package-list entry
 * @returns {boolean} True when the document that listed it is not cdxgen's own scan
 */
export function isSbomDocumentComponent(component) {
  return (
    !!component &&
    typeof component === "object" &&
    documentComponents.has(component)
  );
}

/**
 * Attach provenance properties to every component of a parsed document. The
 * caller owns the property names so each provenance channel stays
 * distinguishable in the merged BOM.
 *
 * @param {Object[]} components Components from `parseSbomDocument`
 * @param {Array<{name: string, value: string}>} properties Properties to add
 * @returns {Object[]} The same array, with properties attached
 */
export function tagSbomComponents(components, properties) {
  for (const component of components || []) {
    if (!component || typeof component !== "object") {
      continue;
    }
    component.properties = Array.isArray(component.properties)
      ? component.properties
      : [];
    for (const property of properties) {
      if (property?.name && property?.value) {
        component.properties.push({
          name: property.name,
          value: String(property.value),
        });
      }
    }
  }
  return components;
}

// Components and dependencies kept from the embedded SBOMs of one package (a
// wheel, an installed distribution or a jar), and from all the packages read
// together. A package may carry any number of documents, and a repetitive
// document deflates to a few kilobytes, so the size bound on one document does
// not bound their sum. The share per package keeps one package from using up
// what is accepted from the others. A real package lists far fewer.
export const MAX_EMBEDDED_ELEMENTS_PER_PACKAGE = 20000;
export const MAX_EMBEDDED_ELEMENTS = 100000;

/**
 * Create a bound on the components and dependencies a caller keeps from
 * third-party SBOM documents. One document is bounded by its size, but
 * nothing bounds how many documents a wheel, a directory of installed
 * distributions or a TEA Collection supplies, and every component kept stays
 * in memory until the BOM is written.
 *
 * @param {number} max Most components and dependencies to accept
 * @param {string} scope What the bound covers, for the warning
 * @returns {{max: number, used: number, scope: string}} The budget
 */
export function createSbomElementBudget(max, scope) {
  return { max, used: 0, scope };
}

/**
 * Charge the components and dependencies of a parsed document to budgets
 * made by {@link createSbomElementBudget}. The document is charged to all of
 * them, or, when it would take any of them past its bound, to none, and the
 * caller skips it. Nested components count like the ones that hold them.
 *
 * @param {{components: Object[], dependencies: Object[]}} parsed Document from `parseSbomDocument`
 * @param {Array<{max: number, used: number, scope: string}>} budgets Budgets to charge
 * @param {string} source Provenance label used in the warning
 * @returns {boolean} true when the document fits every budget
 */
export function chargeSbomElementBudgets(parsed, budgets, source) {
  const count =
    flattenComponents(parsed?.components).length +
    (parsed?.dependencies?.length || 0);
  const exceeded = (budgets || []).find(
    (budget) => budget.used + count > budget.max,
  );
  if (exceeded) {
    reportMessage(
      "CDX1806",
      { name: source },
      {
        subject: `${source} (more than ${exceeded.max} components and dependencies ${exceeded.scope})`,
      },
    );
    return false;
  }
  for (const budget of budgets || []) {
    budget.used += count;
  }
  return true;
}
