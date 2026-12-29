// Reads one CoSWID tag (RFC 9393), in the JSON form that romi gives it, into
// the fields of a CycloneDX component.
//
// A tag is a claim of whoever built the image and is hostile input: every text
// is bounded and cleaned, every URL is checked, and lists are cut.

import { isValidUri } from "../core/formats.js";
import { sanitizeBomText, sanitizeBomUrl } from "../core/propertySanitizer.js";
import { urlHostMatches } from "../core/urls.js";
import { firmwareText } from "./firmwareModel.js";
import { tryBuildPurl } from "./purl.js";
import { getKnownLicense } from "./spdx.js";
import { getSpdxListedLicenseId } from "./spdxExpression.js";

export const MAX_NAME_LENGTH = 256;
const MAX_DESCRIPTION_LENGTH = 1024;
const MAX_URL_LENGTH = 2048;
const MAX_ENTITIES = 32;
const MAX_LINKS = 128;
const MAX_PAYLOAD_FILES = 1024;
const MAX_PAYLOAD_DEPTH = 8;

const EMAIL_PATTERN =
  /<?[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}>?/g;
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DOMAIN_PATTERN =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]{2,24}$/i;
const SWID_URI_PATTERN = /^swid:([A-Za-z0-9._:-]{1,200})$/;
const RELATION_PATTERN = /^[a-z][a-z-]{0,39}$/;
const FORGE_HOSTS = [
  "github.com",
  "gitlab.com",
  "codeberg.org",
  "bitbucket.org",
];

const listOf = (value, limit) =>
  Array.isArray(value)
    ? value
        .slice(0, limit)
        .filter(
          (item) => item && typeof item === "object" && !Array.isArray(item),
        )
    : [];

/**
 * Clean a text that an embedded SBOM states: known token shapes and URL
 * credentials are removed, control characters are replaced and the length is
 * bounded.
 *
 * @param {*} value Text or number from an embedded SBOM
 * @param {number} [maxLength] Longest text to keep
 * @returns {string} Clean text, empty when the value is not text or a number
 */
export function claimedText(value, maxLength = MAX_NAME_LENGTH) {
  if (typeof value !== "string" && typeof value !== "number") {
    return "";
  }
  const text = String(value).slice(0, maxLength * 2);
  return firmwareText(sanitizeBomText(text), maxLength);
}

/**
 * Clean a text that people write for people, such as the name of a party or a
 * description. Email addresses are left out as well.
 *
 * @param {*} value Text from an embedded SBOM
 * @param {number} [maxLength] Longest text to keep
 * @returns {string} Clean text, possibly empty
 */
export function claimedProse(value, maxLength = MAX_DESCRIPTION_LENGTH) {
  return claimedText(value, maxLength)
    .replace(EMAIL_PATTERN, "")
    .replace(/ {2,}/g, " ")
    .trim();
}

/**
 * Check a web address that an embedded SBOM states.
 *
 * @param {*} value Address
 * @returns {string|undefined} The address without credentials, query and
 *   fragment, or undefined when it is not an http or https URL
 */
export function claimedUrl(value) {
  if (typeof value !== "string" || value.length > MAX_URL_LENGTH) {
    return undefined;
  }
  let parsed;
  try {
    parsed = new URL(value.trim());
  } catch {
    return undefined;
  }
  if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) {
    return undefined;
  }
  const url = sanitizeBomUrl(parsed.href);
  return isValidUri(url) ? url : undefined;
}

/**
 * The address of a party. A registration id is a domain name or a URI
 * (RFC 9393 section 2.6).
 *
 * @param {*} regId Registration id
 * @returns {{host: string, url: string}|undefined}
 */
function registration(regId) {
  if (typeof regId !== "string") {
    return undefined;
  }
  const url = DOMAIN_PATTERN.test(regId)
    ? `https://${regId.toLowerCase()}`
    : claimedUrl(regId);
  return url ? { host: new URL(url).hostname, url } : undefined;
}

function readEntities(document) {
  const byRole = new Map();
  for (const entity of listOf(document.entity, MAX_ENTITIES)) {
    const name = claimedProse(entity.entityName, MAX_NAME_LENGTH);
    if (!name) {
      continue;
    }
    const registered = registration(entity.regId);
    const party = { name, ...registered };
    for (const role of [entity.role].flat().slice(0, 16)) {
      const parties = byRole.get(role) ?? [];
      if (!parties.some((known) => known.name === name)) {
        parties.push(party);
      }
      byRole.set(role, parties);
    }
  }
  return byRole;
}

const organization = ({ name, url }) => ({ name, ...(url && { url: [url] }) });

/** The SPDX identifier that a license link names, when it names a listed one. */
function licenseId(href, url) {
  const listed = getSpdxListedLicenseId(href);
  if (listed || !url) {
    return listed;
  }
  if (urlHostMatches(url, "spdx.org")) {
    const page = new URL(url).pathname.split("/").filter(Boolean);
    return page.length === 2 && page[0] === "licenses"
      ? getSpdxListedLicenseId(page[1].replace(/\.(?:html|json|txt)$/, ""))
      : null;
  }
  return getSpdxListedLicenseId(getKnownLicense(url, {})?.id);
}

function readLinks(document, licensor) {
  const licenses = [];
  const externalReferences = [];
  const links = [];
  const seen = new Set();
  const refer = (type, url, comment) => {
    const key = `${type} ${url} ${comment ?? ""}`;
    if (!seen.has(key)) {
      seen.add(key);
      externalReferences.push({ type, url, ...(comment && { comment }) });
    }
  };
  for (const link of listOf(document.link, MAX_LINKS)) {
    const stated = link.uswidRel ?? link.rel;
    const relation = RELATION_PATTERN.test(stated) ? String(stated) : "link";
    const href = typeof link.href === "string" ? link.href.trim() : "";
    const tag = SWID_URI_PATTERN.exec(href);
    if (tag) {
      links.push({ relation, tagId: tag[1].toLowerCase(), href });
      continue;
    }
    const url = claimedUrl(href);
    if (relation === "license") {
      const id = licenseId(href, url);
      if (id && !licenses.some(({ license }) => license.id === id)) {
        licenses.push({
          license: {
            id,
            ...(url && { url }),
            ...(licensor && {
              licensing: { licensor: { organization: organization(licensor) } },
            }),
          },
        });
      } else if (!id && url) {
        refer("license", url);
      }
    } else if (url) {
      const forge = FORGE_HOSTS.some((host) => urlHostMatches(url, host));
      if (relation === "see-also") {
        refer(forge ? "vcs" : "website", url);
      } else {
        refer("other", url, relation);
      }
    }
  }
  return { licenses, externalReferences, links };
}

/** The files that the tag describes, those in directories included. */
function readPayloadFiles(document) {
  const files = [];
  const pending = [{ node: document.payload, depth: 0 }];
  while (pending.length && files.length < MAX_PAYLOAD_FILES) {
    const { node, depth } = pending.shift();
    if (!node || typeof node !== "object") {
      continue;
    }
    for (const file of listOf(node.file, MAX_PAYLOAD_FILES - files.length)) {
      const digest = file.hash;
      const sha256 =
        digest?.algorithm === "sha-256" && /^[0-9a-f]{64}$/i.test(digest.value)
          ? digest.value.toLowerCase()
          : undefined;
      files.push({ name: claimedText(file.fsName), sha256 });
    }
    if (depth < MAX_PAYLOAD_DEPTH) {
      for (const directory of listOf(node.directory, MAX_PAYLOAD_FILES)) {
        pending.push({ node: directory, depth: depth + 1 });
        pending.push({ node: directory.pathElements, depth: depth + 1 });
      }
    }
  }
  return files;
}

/** The namespace of a `pkg:swid` purl: the software creator and its domain. */
function purlNamespace(creator) {
  if (!creator || creator.name.includes("/")) {
    return null;
  }
  return creator.host ? `${creator.name}/${creator.host}` : creator.name;
}

/**
 * Read a CoSWID tag.
 *
 * @param {Object} document The `document` of a `coswid` entry of a romi report
 * @returns {{fields: Object, tagId: string, tagCreator: string|undefined,
 *   versionScheme: string,
 *   links: {relation: string, tagId: string, href: string}[],
 *   files: {name: string, sha256: (string|undefined)}[]}|undefined} `fields`
 *   are fields of a CycloneDX component; undefined when the tag has no id or
 *   no software name
 */
export function readCoswidTag(document) {
  const name = claimedText(document?.softwareName);
  const stated = claimedText(document?.tagId);
  if (!name || !stated) {
    return undefined;
  }
  const tagId = UUID_PATTERN.test(stated) ? stated.toLowerCase() : stated;
  const version = claimedText(document.softwareVersion);
  const tagVersion = Number.isSafeInteger(document.tagVersion)
    ? document.tagVersion
    : undefined;
  const patch = document.patch === true;
  const meta = listOf(document.softwareMeta, MAX_ENTITIES);
  const metaText = (key, read) =>
    meta.map((entry) => read(entry[key])).find(Boolean);

  const entities = readEntities(document);
  const [creator] = entities.get("software-creator") ?? [];
  const [distributor] = entities.get("distributor") ?? [];
  const maintainers = entities.get("maintainer") ?? [];
  const [licensor] = entities.get("licensor") ?? [];
  const { licenses, externalReferences, links } = readLinks(document, licensor);
  const group = metaText("persistentId", claimedText);
  const description = metaText("summary", claimedProse);
  const purl = tryBuildPurl({
    type: "swid",
    namespace: purlNamespace(creator),
    name,
    version: version || null,
    qualifiers: {
      tag_id: tagId,
      ...(tagVersion ? { tag_version: String(tagVersion) } : {}),
      ...(patch ? { patch: "true" } : {}),
    },
  })?.toString();
  return {
    tagId,
    versionScheme: claimedText(document.versionScheme, 64),
    tagCreator: entities.get("tag-creator")?.[0]?.name,
    links,
    files: readPayloadFiles(document),
    fields: {
      name,
      ...(version && { version }),
      ...(group && { group }),
      ...(description && { description }),
      ...(creator && { supplier: organization(creator) }),
      ...(maintainers.length && {
        authors: maintainers.map(({ name }) => ({ name })),
      }),
      ...(distributor && { publisher: distributor.name }),
      ...(licenses.length && { licenses }),
      ...(purl && { purl }),
      swid: {
        tagId,
        name,
        ...(version && { version }),
        ...(tagVersion !== undefined && { tagVersion }),
        ...(patch && { patch }),
      },
      ...(externalReferences.length && { externalReferences }),
    },
  };
}
