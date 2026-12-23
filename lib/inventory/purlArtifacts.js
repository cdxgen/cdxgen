/**
 * Download, verify and extract the artifact a registry publishes for a purl.
 *
 * A purl source scanned in artifact mode (`--purl-source artifact`, the
 * default) fetches the release the registry publishes for the named version,
 * or for its latest stable version when the purl names none, instead of
 * cloning the repository the registry points at. The downloaded bytes are
 * digested locally and compared with the hash the registry document carries.
 * A mismatch, or a digest field that is present but unreadable, aborts the
 * scan, so the BOM is never produced from a tampered artifact. A registry
 * that publishes no hash leaves the bytes unverified, and the run says so.
 *
 * The download is bounded while it streams, so a server that declares no
 * length cannot make the scan hold more than `CDXGEN_PURL_ARTIFACT_MAX_BYTES`.
 * Unless `CDXGEN_ALLOWED_HOSTS` names the hosts to trust, the download must
 * come from the registry host or from the content host documented for the
 * purl type. The download file name is composed and sanitized per plan before
 * anything is written. The verified archive is extracted into a fresh
 * temporary directory with the extraction helpers the rest of cdxgen uses, so
 * dry-run blocks and records both the download and the extraction. A tar
 * archive keeps only regular files and directories, and is held to an entry
 * count and to the unzip byte budget.
 *
 * Purl types that already are source references (`github`, `bitbucket`,
 * `generic`) keep the repository behavior of `--purl-source repo` in both
 * modes: {@link resolvePurlArtifact} answers undefined for them and the
 * callers fall back to their repository resolution.
 */

import "../core/directoryOrder.js";

import { createHash } from "node:crypto";
import { lstatSync, readdirSync } from "node:fs";
import { basename, join } from "node:path";
import process from "node:process";

import { x as tarExtract } from "tar";

import { readEnvironmentVariable, recordActivity } from "../core/activity.js";
import {
  createUnzipBudget,
  extractZipWithinBudget,
  getTmpDir,
  safeExistsSync,
  safeExtractArchive,
  safeMkdirSync,
  safeMkdtempSync,
  safeRmSync,
  safeUnlinkSync,
  safeWriteSync,
} from "../core/fs.js";
import { MAX_DECODED_BODY_BYTES } from "../core/httpClient.js";
import { parseIntegrity } from "../core/integrity.js";
import { thoughtLog } from "../core/logger.js";
import { registerRunReset } from "../core/runState.js";
import { closeZip, openZip } from "../core/streamZip.js";
import { gatedGet } from "./fetchBatch.js";
import { mavenCentralFetchUrl } from "./mavenCentralMirror.js";
import { remoteSourceSubjectPurl } from "./purl.js";
import {
  isMavenRegistryCoordinate,
  isPlainPathSegment,
} from "./registrySegments.js";
import {
  fetchRegistryDocument,
  parsePurlSourceInput,
  registryLookupForPurl,
  SUPPORTED_PURL_SOURCE_TYPES,
  sanitizeRemoteUrlForLogs,
  validatePurlSource,
  xmlTagText,
} from "./source.js";

/** Raised when a purl cannot be scanned as an artifact. */
class PurlArtifactError extends Error {}

/** Hint the errors carry, pointing at the repository mode that still works. */
const REPO_MODE_HINT =
  "Use --purl-source repo to scan the repository the registry points at instead.";

/**
 * @param {string} text What the registry or the purl got wrong
 * @returns {PurlArtifactError} The refusal, with the repository mode hint
 */
function refusal(text) {
  return new PurlArtifactError(`${text} ${REPO_MODE_HINT}`);
}

/** Purl types that are already source references and keep repository behavior. */
const REPOSITORY_ONLY_PURL_TYPES = new Set(["github", "bitbucket", "generic"]);

/**
 * The error a purl of an unsupported type is refused with. When repository
 * mode can resolve the type, the error points there; when neither mode can,
 * it says so plainly instead of naming a mode that would fail the same way.
 *
 * @param {Object} purlObj Parsed purl
 * @param {string} messagePurl The purl as supplied, sanitized
 * @returns {string} The refusal message
 */
function unsupportedPurlTypeMessage(purlObj, messagePurl) {
  if (SUPPORTED_PURL_SOURCE_TYPES.includes(purlObj.type)) {
    return `Artifact mode does not support the purl type '${purlObj.type}' of '${messagePurl}'. ${REPO_MODE_HINT}`;
  }
  return `Neither artifact mode nor repository mode supports the purl type '${purlObj.type}' of '${messagePurl}'.`;
}

/** Digest algorithms the registries publish, and the hex length of each. */
const DIGEST_HEX_LENGTHS = {
  sha1: 40,
  sha256: 64,
  sha384: 96,
  sha512: 128,
};

/** Most tar entries an artifact may hold. */
const MAX_TAR_ENTRIES = 100000;

/** The tar entry types that are extracted; links, devices and FIFOs are dropped. */
const EXTRACTED_TAR_ENTRY_TYPES = new Set(["File", "OldFile", "Directory"]);

/**
 * Most bytes one download may hold, from `CDXGEN_PURL_ARTIFACT_MAX_BYTES`.
 *
 * @returns {number} The cap in bytes
 */
function maxArtifactBytes() {
  const configured = Number.parseInt(
    readEnvironmentVariable("CDXGEN_PURL_ARTIFACT_MAX_BYTES"),
    10,
  );
  return configured > 0 ? configured : MAX_DECODED_BODY_BYTES;
}

/**
 * The hosts an artifact of each purl type may be downloaded from besides the
 * registry host itself, which is always allowed. The registry documents name
 * the download URL, so a document that points elsewhere is refused unless
 * `CDXGEN_ALLOWED_HOSTS` is set, in which case the shared client enforces that
 * list on every request instead.
 */
const CONTENT_HOSTS = {
  npm: ["registry.npmjs.org"],
  pypi: ["files.pythonhosted.org"],
  maven: ["repo1.maven.org", "repo.maven.apache.org"],
  cargo: ["static.crates.io"],
  gem: ["rubygems.org"],
  composer: ["api.github.com", "codeload.github.com"],
  pub: ["pub.dev", "storage.googleapis.com"],
};

/** The characters a downloaded artifact's local file name may carry. */
const ARTIFACT_FILE_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

/**
 * Reduce a registry- or purl-supplied artifact file name to a safe local
 * basename, after percent-decoding. Registry documents name the artifact
 * fields a scan writes to disk, and purl fields carry the same strings, so a
 * hostile answer that spells a traversal path must never reach the download
 * path. A name with path separators, percent characters, dot-dot runs or
 * leading dots, or one outside the conservative character set, or one that
 * does not name an archive of the planned kind, is refused rather than
 * rewritten: the scan fails cleanly before any file is written.
 *
 * @param {string|undefined} rawName Name the registry document or the purl fields compose
 * @param {string[]} expectedExtensions Extensions the plan's archive kind extracts
 * @param {string} messagePurl The purl as supplied, sanitized, for the error
 * @returns {string} The sanitized local file name
 * @throws {PurlArtifactError} When the name cannot be sanitized faithfully
 */
function sanitizedArtifactFileName(rawName, expectedExtensions, messagePurl) {
  let decoded = `${rawName ?? ""}`;
  try {
    decoded = decodeURIComponent(decoded);
  } catch {
    throw refusal(
      `The artifact file name '${rawName}' of '${messagePurl}' does not percent-decode.`,
    );
  }
  if (
    decoded.includes("..") ||
    decoded.startsWith(".") ||
    !ARTIFACT_FILE_NAME_PATTERN.test(decoded)
  ) {
    throw refusal(
      `The artifact file name '${rawName}' of '${messagePurl}' carries a path separator, a traversal or an encoding, or is outside the character set a downloaded artifact may use, and was refused, so nothing was written.`,
    );
  }
  const matchedExtension = expectedExtensions.find(
    (extension) =>
      decoded.endsWith(extension) && decoded.length > extension.length,
  );
  if (!matchedExtension) {
    throw refusal(
      `The artifact file name '${rawName}' of '${messagePurl}' does not name a ${expectedExtensions.join(" or ")} archive and was refused, so nothing was written.`,
    );
  }
  return decoded;
}

/**
 * Temporary directories of the artifact resolutions that are still open,
 * mapped to the download file each one holds. The map is shared by every
 * instance of this module, and the process-exit listener that empties it is
 * registered once, when the map is created. `cleanup()` empties one entry; the
 * run reset and the exit listener empty the rest, so a server request that
 * fails midway or a CLI process that exits early never leaves extracted files
 * behind.
 *
 * @returns {Map<string, string>} Open temporary directory to download file
 */
function openArtifactTempDirs() {
  const key = Symbol.for("cdxgen.purlArtifacts.openTempDirs");
  if (!globalThis[key]) {
    globalThis[key] = new Map();
    process.once("exit", () => {
      for (const tempDir of [...globalThis[key].keys()]) {
        removeArtifactTempDir(tempDir);
      }
    });
  }
  return globalThis[key];
}

function removeArtifactTempDir(tempDir) {
  const open = openArtifactTempDirs();
  if (!tempDir || !open.has(tempDir)) {
    return;
  }
  const downloadFile = open.get(tempDir);
  open.delete(tempDir);
  // The download sits inside the temporary directory, which the removal
  // covers; the file is unlinked first, so a name that somehow reached
  // outside it cannot survive the directory cleanup either.
  if (downloadFile && safeExistsSync(downloadFile)) {
    safeUnlinkSync(downloadFile);
  }
  if (safeExistsSync(tempDir)) {
    safeRmSync(tempDir, { recursive: true, force: true });
  }
}

registerRunReset("inventory:purlArtifacts", () => {
  for (const tempDir of [...openArtifactTempDirs().keys()]) {
    removeArtifactTempDir(tempDir);
  }
});

/**
 * Read a digest from the text of a sibling checksum file, such as the
 * `<artifact>.sha1` Maven repositories publish. The file holds the hex digest
 * followed by the file name; anything that does not read as a digest of the
 * expected length is refused.
 *
 * @param {string|Buffer|undefined} text Content of the checksum file
 * @param {string} algorithm Algorithm the sibling file names
 * @returns {string|undefined} Hex digest, or undefined when unusable
 */
export function readChecksumFileDigest(text, algorithm) {
  if (typeof text !== "string" && !Buffer.isBuffer(text)) {
    return undefined;
  }
  const hexLength = DIGEST_HEX_LENGTHS[algorithm];
  if (!hexLength) {
    return undefined;
  }
  const token = `${text}`.trim().split(/\s+/)[0]?.toLowerCase();
  if (token && token.length === hexLength && /^[0-9a-f]+$/.test(token)) {
    return token;
  }
  return undefined;
}

/**
 * Compute the digests of the given bytes with every algorithm the registries
 * publish, so the caller can compare them against whatever the registry
 * documented.
 *
 * @param {Buffer} content Artifact bytes
 * @returns {Object<string, string>} Map from algorithm name to hex digest
 */
function computeArtifactDigests(content) {
  const digests = {};
  for (const algorithm of Object.keys(DIGEST_HEX_LENGTHS)) {
    digests[algorithm] = createHash(algorithm).update(content).digest("hex");
  }
  return digests;
}

/**
 * Compare the digests computed from the downloaded bytes with the ones the
 * registry published. Every published digest must match; one mismatch aborts
 * the scan.
 *
 * @param {Object<string, string>} computed Computed hex digests by algorithm
 * @param {Object<string, string>} expected Published hex digests by algorithm
 * @returns {{verified: boolean, matchedAlgs: string[], mismatch?: {algorithm: string, expected: string, actual: string}}} Verification result
 */
export function compareArtifactDigests(computed, expected) {
  const matchedAlgs = [];
  for (const [algorithm, expectedDigest] of Object.entries(expected)) {
    const actualDigest = computed[algorithm];
    if (!actualDigest) {
      continue;
    }
    if (actualDigest.toLowerCase() === expectedDigest.toLowerCase()) {
      matchedAlgs.push(algorithm);
    } else {
      return {
        verified: false,
        matchedAlgs,
        mismatch: {
          algorithm,
          expected: expectedDigest.toLowerCase(),
          actual: actualDigest.toLowerCase(),
        },
      };
    }
  }
  return { verified: matchedAlgs.length > 0, matchedAlgs };
}

/**
 * Add a hex digest a registry document publishes. A field that is absent adds
 * nothing, and the artifact is then unverified for that algorithm. A field that
 * is present but is not a digest of the algorithm's length, or that disagrees
 * with a digest already collected, refuses the artifact: a registry that
 * answers with a broken hash must not be read as one that publishes none.
 *
 * @param {Object<string, string>} digests Digests collected so far, by algorithm
 * @param {string} algorithm Algorithm the field names
 * @param {*} value The field's value
 * @param {string} field Name of the field, for the error
 * @param {string} messagePurl The purl as supplied, sanitized, for errors
 * @returns {void}
 * @throws {PurlArtifactError} When the field is present and unusable
 */
function addHexDigest(digests, algorithm, value, field, messagePurl) {
  if (value === undefined || value === null || value === "") {
    return;
  }
  const hex = typeof value === "string" ? value.trim().toLowerCase() : "";
  if (
    hex.length !== DIGEST_HEX_LENGTHS[algorithm] ||
    !/^[0-9a-f]+$/.test(hex)
  ) {
    throw refusal(
      `The ${field} the registry publishes for '${messagePurl}' is not a ${algorithm} digest.`,
    );
  }
  if (digests[algorithm] && digests[algorithm] !== hex) {
    throw refusal(
      `The registry publishes two different ${algorithm} digests for '${messagePurl}'.`,
    );
  }
  digests[algorithm] = hex;
}

/**
 * Add the digests of an ssri integrity string, such as the `dist.integrity` of
 * an npm version document.
 *
 * @param {Object<string, string>} digests Digests collected so far, by algorithm
 * @param {*} integrity The field's value
 * @param {string} field Name of the field, for the error
 * @param {string} messagePurl The purl as supplied, sanitized, for errors
 * @returns {void}
 * @throws {PurlArtifactError} When the field is present and holds no usable digest
 */
function addIntegrityDigests(digests, integrity, field, messagePurl) {
  if (integrity === undefined || integrity === null || integrity === "") {
    return;
  }
  const parsed = parseIntegrity(integrity);
  if (!parsed.length) {
    throw refusal(
      `The ${field} the registry publishes for '${messagePurl}' is not an integrity string.`,
    );
  }
  for (const { algorithm, digest } of parsed) {
    addHexDigest(
      digests,
      algorithm,
      Buffer.from(digest, "base64").toString("hex"),
      field,
      messagePurl,
    );
  }
}

/**
 * The last path segment of a URL, for download file names the registry names
 * through the URL itself. A URL the shared URL reader cannot parse leaves the
 * name undefined, which the sanitization refuses.
 *
 * @param {string} downloadUrl URL the registry answered with
 * @returns {string|undefined} The URL path's basename, or undefined
 */
function urlPathBasename(downloadUrl) {
  try {
    return basename(new URL(downloadUrl).pathname);
  } catch {
    return undefined;
  }
}

/**
 * The registry reader a planner of one purl type uses, bound to its purl.
 * `read()` fetches the document through the lookup the repository resolution
 * uses; `read(versionUrl)` fetches the version document the lookup's URL
 * leads to when that is a different URL.
 *
 * @param {Object} purlObj Parsed purl
 * @param {string} registryName Registry name, for the error
 * @param {string} messagePurl The purl as supplied, sanitized, for errors
 * @returns {(versionUrl?: (lookup: Object) => string) => Promise<{lookup: Object, body: Object}>} The reader
 */
function registryReader(purlObj, registryName, messagePurl) {
  return async (versionUrl) => {
    const lookup = registryLookupForPurl(purlObj);
    if (!lookup) {
      throw refusal(
        `Unable to resolve the ${registryName} registry for '${messagePurl}'.`,
      );
    }
    const res = await fetchRegistryDocument(
      versionUrl ? { ...lookup, url: versionUrl(lookup) } : lookup,
      {
        type: purlObj.type,
        namespace: purlObj.namespace || "",
        name: purlObj.name,
      },
    );
    return { lookup, body: res.body };
  };
}

/**
 * Whether an error is the answer of a repository that does not have the file.
 *
 * @param {Error} err Error of a request
 * @returns {boolean} true for a 404 or 410
 */
function isNotFound(err) {
  const status = err?.response?.statusCode ?? err?.statusCode;
  return status === 404 || status === 410;
}

/**
 * The repository base URL maven artifacts are read from, with a trailing slash.
 *
 * @returns {string} Repository base URL
 */
function mavenRegistryUrl() {
  const base =
    mavenCentralFetchUrl() ||
    readEnvironmentVariable("MAVEN_CENTRAL_URL") ||
    "https://repo1.maven.org/maven2/";
  return base.endsWith("/") ? base : `${base}/`;
}

/**
 * Fetch the sibling checksum files of a maven file. A repository that does
 * not publish a sibling answers 404, which leaves that digest unset. A
 * sibling that is present but unreadable refuses the artifact, and any other
 * failure propagates, so an error cannot stand in for a missing checksum.
 *
 * @param {string} fileUrl URL of the jar
 * @param {string} messagePurl The purl as supplied, sanitized, for errors
 * @returns {Promise<Object<string, string>>} Hex digests by algorithm
 */
async function fetchMavenDigests(fileUrl, messagePurl) {
  const digests = {};
  for (const algorithm of ["sha256", "sha1"]) {
    let res;
    try {
      res = await gatedGet(`${fileUrl}.${algorithm}`, { responseType: "text" });
    } catch (err) {
      if (isNotFound(err)) {
        continue;
      }
      throw err;
    }
    const digest = readChecksumFileDigest(res.body, algorithm);
    if (!digest) {
      throw refusal(
        `The ${algorithm} checksum published beside '${sanitizeRemoteUrlForLogs(fileUrl)}' is not a digest, for '${messagePurl}'.`,
      );
    }
    digests[algorithm] = digest;
  }
  return digests;
}

/**
 * Describers of what each purl type publishes, keyed by purl type. `registry`
 * names the registry for errors. `latest` answers the version a purl without
 * one stands for, from the registry document the type reads, and `plan`
 * describes the artifact of a purl that names its version: the URL to
 * download, the digests the registry documents, and the archive kind to
 * extract. Both receive `{ purlObj, messagePurl, read }` where `read` is the
 * registry reader of {@link registryReader}. The URLs a plan carries were
 * answered by a registry, so every one that leaves this module is sanitized
 * with {@link sanitizeRemoteUrlForLogs} before it reaches a log or a BOM
 * property.
 *
 * @type {Object<string, {registry: string, latest: Function, plan: Function}>}
 */
const ECOSYSTEMS = {
  npm: {
    registry: "npm",
    async latest({ read }) {
      return (await read()).body?.["dist-tags"]?.latest;
    },
    async plan({ purlObj, messagePurl, read }) {
      const { lookup, body } = await read(
        (found) => `${found.url}/${encodeURIComponent(purlObj.version)}`,
      );
      const dist = body?.dist;
      if (!dist?.tarball) {
        throw refusal(
          `The npm registry does not publish a tarball for '${messagePurl}'.`,
        );
      }
      const digests = {};
      addIntegrityDigests(
        digests,
        dist.integrity,
        "dist.integrity",
        messagePurl,
      );
      addHexDigest(digests, "sha1", dist.shasum, "dist.shasum", messagePurl);
      return {
        registryUrl: lookup.registry,
        downloadUrl: dist.tarball,
        fileName: sanitizedArtifactFileName(
          urlPathBasename(dist.tarball),
          [".tgz"],
          messagePurl,
        ),
        digests,
        archiveKind: "tar",
      };
    },
  },
  pypi: {
    registry: "PyPI",
    async latest({ read }) {
      return (await read()).body?.info?.version;
    },
    async plan({ messagePurl, read }) {
      const { lookup, body } = await read();
      const releaseFiles = Array.isArray(body?.urls) ? body.urls : [];
      // The sdist carries the released sources, so it is preferred; a wheel
      // stands in when the project publishes none.
      const releaseFile =
        releaseFiles.find((f) => f?.packagetype === "sdist") ||
        releaseFiles.find((f) => f?.packagetype === "bdist_wheel");
      if (!releaseFile?.url) {
        throw refusal(
          `PyPI does not publish a source distribution or wheel for '${messagePurl}'.`,
        );
      }
      const fileName = sanitizedArtifactFileName(
        releaseFile.filename || urlPathBasename(releaseFile.url),
        releaseFile.packagetype === "bdist_wheel"
          ? [".whl"]
          : [".tar.gz", ".zip"],
        messagePurl,
      );
      const digests = {};
      addHexDigest(
        digests,
        "sha256",
        releaseFile.digests?.sha256,
        "digests.sha256",
        messagePurl,
      );
      return {
        registryUrl: lookup.registry,
        downloadUrl: releaseFile.url,
        fileName,
        digests,
        archiveKind: fileName.endsWith(".tar.gz") ? "tar" : "unzip",
      };
    },
  },
  maven: {
    registry: "maven",
    async latest({ purlObj }) {
      const groupPath = purlObj.namespace.split(".").join("/");
      const url = `${mavenRegistryUrl()}${groupPath}/${purlObj.name}/maven-metadata.xml`;
      try {
        const text = `${(await gatedGet(url, { responseType: "text" })).body}`;
        return xmlTagText(text, "release") || xmlTagText(text, "latest");
      } catch (err) {
        if (isNotFound(err)) {
          return undefined;
        }
        throw err;
      }
    },
    // The repository layout is the registry: the jar lives at
    // `<group path>/<artifact>/<version>/<artifact>-<version>.jar` under the
    // resolved repository base URL, the same base the POM lookups use. Its
    // checksum siblings are fetched before the jar, so the bytes can be
    // verified immediately after the download.
    async plan({ purlObj, messagePurl }) {
      const registryUrl = mavenRegistryUrl();
      const jarName = sanitizedArtifactFileName(
        `${purlObj.name}-${purlObj.version}.jar`,
        [".jar"],
        messagePurl,
      );
      const groupPath = purlObj.namespace.split(".").join("/");
      const versionDir = `${registryUrl}${groupPath}/${purlObj.name}/${purlObj.version}/`;
      return {
        registryUrl,
        downloadUrl: `${versionDir}${jarName}`,
        fileName: jarName,
        digests: await fetchMavenDigests(
          `${versionDir}${jarName}`,
          messagePurl,
        ),
        archiveKind: "unzip",
        sourcesUrl: `${versionDir}${purlObj.name}-${purlObj.version}-sources.jar`,
      };
    },
  },
  cargo: {
    registry: "crates.io",
    async latest({ read }) {
      const crate = (await read()).body?.crate;
      return crate?.max_stable_version || crate?.max_version;
    },
    async plan({ purlObj, messagePurl, read }) {
      // The version document is one request and names the checksum directly.
      const { lookup, body } = await read(
        (found) => `${found.url}/${purlObj.version}`,
      );
      const checksum = body?.version?.checksum || body?.version?.cksum;
      if (!checksum) {
        throw refusal(
          `crates.io does not publish a checksum for '${messagePurl}'.`,
        );
      }
      const digests = {};
      addHexDigest(digests, "sha256", checksum, "checksum", messagePurl);
      return {
        registryUrl: lookup.registry,
        downloadUrl: `${lookup.registry}${purlObj.name}/${purlObj.version}/download`,
        fileName: sanitizedArtifactFileName(
          `${purlObj.name}-${purlObj.version}.crate`,
          [".crate"],
          messagePurl,
        ),
        digests,
        archiveKind: "tar",
      };
    },
  },
  gem: {
    registry: "RubyGems",
    async latest({ read }) {
      const { body } = await read();
      return (Array.isArray(body) ? body[0] : body)?.version;
    },
    async plan({ purlObj, messagePurl, read }) {
      const { lookup, body } = await read();
      const sha256 = body?.sha256 || body?.sha;
      if (!sha256) {
        throw refusal(
          `RubyGems does not publish a sha256 for '${messagePurl}'.`,
        );
      }
      const digests = {};
      addHexDigest(digests, "sha256", sha256, "sha256", messagePurl);
      return {
        registryUrl: lookup.registry,
        downloadUrl:
          body?.gem_uri ||
          `https://rubygems.org/downloads/${purlObj.name}-${purlObj.version}.gem`,
        fileName: sanitizedArtifactFileName(
          `${purlObj.name}-${purlObj.version}.gem`,
          [".gem"],
          messagePurl,
        ),
        digests,
        archiveKind: "gem",
      };
    },
  },
  composer: {
    registry: "Packagist",
    // Packagist lists the versions of a package newest first, and a stable
    // one has a normalized version of digits and dots (`1.2.3.0`, not
    // `1.2.3.0-beta1` or `dev-main`).
    async latest({ purlObj, read }) {
      return composerVersions((await read()).body, purlObj).find((v) =>
        /^[0-9.]+$/.test(`${v?.version_normalized}`),
      )?.version;
    },
    async plan({ purlObj, messagePurl, read }) {
      const { lookup, body } = await read();
      const selected = composerVersions(body, purlObj).find(
        (v) =>
          v?.version === purlObj.version ||
          v?.version_normalized === purlObj.version,
      );
      if (!selected?.dist?.url) {
        throw refusal(
          `Packagist does not publish a dist archive for '${messagePurl}'.`,
        );
      }
      const digests = {};
      addHexDigest(
        digests,
        "sha256",
        selected.dist.sha256,
        "dist.sha256",
        messagePurl,
      );
      addHexDigest(
        digests,
        "sha1",
        selected.dist.shasum,
        "dist.shasum",
        messagePurl,
      );
      // The dist URL often names no file at all (a GitHub zipball carries a
      // commit hash as its last segment), so the local name is composed from
      // the purl and the dist's declared format instead of the URL. A format
      // outside the set the extractors read is refused rather than guessed.
      const distFormats = {
        zip: { extension: ".zip", archiveKind: "unzip" },
        tar: { extension: ".tar", archiveKind: "tar" },
        "tar.gz": { extension: ".tar.gz", archiveKind: "tar" },
      };
      const distFormat = distFormats[`${selected.dist.type}`.toLowerCase()];
      if (!distFormat) {
        throw refusal(
          `Packagist names a dist format '${selected.dist.type}' for '${messagePurl}' that cdxgen does not extract.`,
        );
      }
      return {
        registryUrl: lookup.registry,
        downloadUrl: selected.dist.url,
        fileName: sanitizedArtifactFileName(
          `${purlObj.name}-${purlObj.version}${distFormat.extension}`,
          [distFormat.extension],
          messagePurl,
        ),
        digests,
        archiveKind: distFormat.archiveKind,
      };
    },
  },
  pub: {
    registry: "pub.dev",
    async latest({ read }) {
      return (await read()).body?.latest?.version;
    },
    async plan({ messagePurl, read }) {
      const { lookup, body } = await read();
      if (!body?.archive_url) {
        throw refusal(
          `pub.dev does not publish an archive for '${messagePurl}'.`,
        );
      }
      const digests = {};
      addHexDigest(
        digests,
        "sha256",
        body.archive_sha256,
        "archive_sha256",
        messagePurl,
      );
      return {
        registryUrl: lookup.registry,
        downloadUrl: body.archive_url,
        fileName: sanitizedArtifactFileName(
          urlPathBasename(body.archive_url),
          [".tar.gz"],
          messagePurl,
        ),
        digests,
        archiveKind: "tar",
      };
    },
  },
};

/** Purl types whose registry publishes a downloadable artifact. */
const ARTIFACT_PURL_TYPES = new Set(Object.keys(ECOSYSTEMS));

/**
 * The version entries a Packagist p2 document lists for the package of a purl.
 *
 * @param {Object} body Registry document
 * @param {Object} purlObj Parsed purl
 * @returns {Object[]} Version entries, newest first
 */
function composerVersions(body, purlObj) {
  const packageName = purlObj.namespace
    ? `${purlObj.namespace}/${purlObj.name}`
    : purlObj.name;
  const versions = body?.packages?.[packageName];
  return Array.isArray(versions) ? versions : [];
}

/**
 * Refuse coordinates that are not plain path segments, and maven qualifiers
 * that name a different file than the main jar. Both would otherwise reach a
 * registry URL or be dropped without a word.
 *
 * @param {Object} purlObj Parsed purl; its version may still be unset
 * @param {string} messagePurl The purl as supplied, sanitized, for errors
 * @returns {void}
 * @throws {PurlArtifactError} When the purl cannot be read as an artifact
 */
function assertArtifactCoordinates(purlObj, messagePurl) {
  const { type, namespace, name, version } = purlObj;
  const plain =
    type === "maven"
      ? isMavenRegistryCoordinate(namespace, name, version ?? "latest")
      : version === undefined || isPlainPathSegment(version);
  if (!plain) {
    throw refusal(
      `The coordinates of '${messagePurl}' are not plain path segments.`,
    );
  }
  const qualifiers = purlObj.qualifiers || {};
  if (
    type === "maven" &&
    (qualifiers.classifier ||
      qualifiers.repository_url ||
      (qualifiers.type && qualifiers.type !== "jar"))
  ) {
    throw refusal(
      `Artifact mode reads the main jar of the repository, and '${messagePurl}' names another file or repository through its type, classifier or repository_url qualifier.`,
    );
  }
}

/**
 * Refuse a download from a host the registry document should not name. With
 * `CDXGEN_ALLOWED_HOSTS` set the shared client enforces that list instead.
 *
 * @param {Object} plan Plan of the artifact
 * @param {string} type Purl type
 * @param {string} messagePurl The purl as supplied, sanitized, for errors
 * @param {string|URL} [downloadUrl] The URL to check, the planned download
 *   URL unless a redirect names another
 * @returns {void}
 * @throws {PurlArtifactError} When the download host is not allowed
 */
function assertDownloadHostAllowed(
  plan,
  type,
  messagePurl,
  downloadUrl = plan.downloadUrl,
) {
  if (readEnvironmentVariable("CDXGEN_ALLOWED_HOSTS")) {
    return;
  }
  let download;
  let registry;
  try {
    download = new URL(downloadUrl);
    registry = new URL(plan.registryUrl);
  } catch {
    throw refusal(
      `The registry names a download URL for '${messagePurl}' that is not a URL.`,
    );
  }
  const sameOrigin = download.origin === registry.origin;
  const contentHost =
    download.protocol === "https:" &&
    (download.hostname === registry.hostname ||
      CONTENT_HOSTS[type].includes(download.hostname));
  if (!sameOrigin && !contentHost) {
    throw refusal(
      `The registry names the download host '${download.hostname}' for '${messagePurl}', which is neither the registry host nor a content host cdxgen knows for ${type}. Set CDXGEN_ALLOWED_HOSTS to the hosts you trust to allow it.`,
    );
  }
}

/**
 * Download the bytes of an artifact. The shared client stops reading once the
 * body passes the cap, with or without a declared length. Every hop of the
 * request, redirects included, passes `checkHost` before it is made.
 *
 * @param {string} downloadUrl URL of the artifact
 * @param {string} messagePurl The purl as supplied, sanitized, for errors
 * @param {(a: string) => void} checkHost Throws when a URL may not be
 *   requested
 * @returns {Promise<Buffer>} The artifact bytes
 * @throws {PurlArtifactError} When a hop names a host that is not allowed,
 *   the body passes the cap or is not bytes
 */
async function downloadArtifactBytes(downloadUrl, messagePurl, checkHost) {
  const maxBytes = maxArtifactBytes();
  let res;
  let hostRefusal;
  try {
    res = await gatedGet(downloadUrl, {
      responseType: "buffer",
      // The bytes are written to a file and digested immediately; no other
      // reader needs them, so they are kept out of the response cache.
      cache: false,
      maxBytes,
      hooks: {
        beforeRequest: [
          (hop) => {
            try {
              checkHost(`${hop.url}`);
            } catch (err) {
              hostRefusal = err;
              throw err;
            }
          },
        ],
      },
    });
  } catch (err) {
    if (hostRefusal) {
      throw hostRefusal;
    }
    if (err?.code === "ERR_RESPONSE_BODY_TOO_LARGE") {
      throw refusal(
        `The artifact '${sanitizeRemoteUrlForLogs(downloadUrl)}' of '${messagePurl}' is larger than the ${maxBytes} bytes a download may hold. Set CDXGEN_PURL_ARTIFACT_MAX_BYTES to raise the limit.`,
      );
    }
    throw err;
  }
  if (!Buffer.isBuffer(res.body)) {
    throw new PurlArtifactError(
      `The download of '${sanitizeRemoteUrlForLogs(downloadUrl)}' did not return the artifact bytes.`,
    );
  }
  return res.body;
}

/**
 * Whether a tar entry name would leave the extraction directory. An archive
 * that carries such an entry is refused outright instead of relying on the
 * extractor to skip it.
 *
 * @param {string} entryPath Entry name from the archive
 * @returns {boolean} true when the entry would escape
 */
function tarEntryEscapesTarget(entryPath) {
  const normalized = `${entryPath}`.replaceAll("\\", "/");
  if (normalized.startsWith("/")) {
    return true;
  }
  const parts = normalized.split("/");
  return parts.includes("..") || /^[a-z]:/i.test(parts[0] || "");
}

/**
 * The directory the contents of an extraction start in. Registries publish
 * release archives with one wrapping directory (`package/` for npm,
 * `<name>-<version>/` for cargo), and scanning the extraction directory
 * itself would describe that wrapper as a project of its own.
 *
 * @param {string} extractionDir Directory the archive was extracted into
 * @returns {string} The one directory it holds, or the directory itself
 */
function contentRoot(extractionDir) {
  const names = readdirSync(extractionDir);
  if (names.length !== 1) {
    return extractionDir;
  }
  const only = join(extractionDir, names[0]);
  return lstatSync(only).isDirectory() ? only : extractionDir;
}

/**
 * Extract a tar archive, plain or gzip-compressed, into the target directory.
 *
 * Only regular files and directories are written: symbolic links, hard
 * links, devices and FIFOs are dropped, and files get neither the owner nor
 * the permission bits the archive names. An entry whose name would leave the target directory refuses
 * the archive. The entry count and the bytes the entries declare are held to
 * a limit as the entries arrive, the bytes to the same budget the zip path
 * applies.
 *
 * @param {string} archiveFile Path to the archive
 * @param {string} targetDir Directory to extract into
 * @param {string} [kind="tar"] Archive kind label for the activity record
 * @returns {Promise<string>} The directory the contents start in: the single
 *   wrapping directory of the archive when it has one, else `targetDir`
 */
export async function extractTarArtifact(archiveFile, targetDir, kind = "tar") {
  const budget = createUnzipBudget(archiveFile);
  let entryCount = 0;
  let declaredBytes = 0;
  // node-tar extracts into an existing working directory; the zip path creates
  // its own directories, so the target exists for both.
  safeMkdirSync(targetDir, { recursive: true });
  const extracted = await safeExtractArchive(
    archiveFile,
    targetDir,
    async () => {
      await tarExtract({
        file: archiveFile,
        cwd: targetDir,
        preserveOwner: false,
        filter: (entryPath, entry) => {
          if (tarEntryEscapesTarget(entryPath)) {
            throw new Error(
              `The archive ${basename(archiveFile)} contains an entry '${entryPath}' that would leave the extraction directory.`,
            );
          }
          entryCount += 1;
          declaredBytes += entry.size || 0;
          if (entryCount > MAX_TAR_ENTRIES) {
            throw new Error(
              `${archiveFile} holds more than ${MAX_TAR_ENTRIES} entries.`,
            );
          }
          if (declaredBytes > budget.remainingBytes) {
            throw new Error(
              `${archiveFile} unpacks to more than the ${budget.remainingBytes} bytes allowed. Set CDXGEN_UNZIP_MAX_RATIO or CDXGEN_UNZIP_MAX_BYTES to raise the limit.`,
            );
          }
          // The scan only reads the files, and a locked directory would stop
          // it, and the cleanup after it, from reaching what is inside.
          entry.mode = entry.type === "Directory" ? 0o755 : 0o644;
          return EXTRACTED_TAR_ENTRY_TYPES.has(entry.type);
        },
      });
    },
    kind,
  );
  if (!extracted) {
    // Dry-run mode recorded the extraction as blocked; there is no scan
    // directory to hand back.
    throw new Error(
      `Dry run mode blocked the ${kind} extraction of ${basename(archiveFile)}.`,
    );
  }
  return contentRoot(targetDir);
}

/**
 * Extract a zip archive, such as a maven jar or a PyPI wheel, into the target
 * directory with the budgeted extractor the rest of cdxgen uses. node-stream-zip
 * refuses archives whose entry names carry traversal before any byte is
 * written, and the budget bounds the inflated size.
 *
 * @param {string} archiveFile Path to the archive
 * @param {string} targetDir Directory to extract into
 * @returns {Promise<void>}
 */
async function extractZipArtifact(archiveFile, targetDir) {
  // The budgeted extractor creates the entry directories itself, but the
  // target directory is the caller's to provide.
  safeMkdirSync(targetDir, { recursive: true });
  let zip;
  try {
    zip = await openZip(archiveFile);
    const extracted = await safeExtractArchive(
      archiveFile,
      targetDir,
      async () => {
        await extractZipWithinBudget(zip, archiveFile, targetDir);
      },
      "unzip",
    );
    if (!extracted) {
      // Dry-run mode recorded the extraction as blocked; there is no scan
      // directory to hand back.
      throw new Error(
        `Dry run mode blocked the unzip extraction of ${basename(archiveFile)}.`,
      );
    }
  } finally {
    await closeZip(zip);
  }
}

/**
 * Extract a downloaded artifact according to its plan. A rubygem is a plain
 * tar holding the real contents in an inner `data.tar.gz`, which is extracted
 * alongside the outer files when it is present.
 *
 * @param {string} archiveFile Path to the downloaded artifact
 * @param {Object} plan Plan of the artifact
 * @param {string} targetDir Directory to extract into
 * @returns {Promise<string>} The directory to scan
 */
async function extractPlannedArtifact(archiveFile, plan, targetDir) {
  if (plan.archiveKind === "unzip") {
    await extractZipArtifact(archiveFile, targetDir);
    return targetDir;
  }
  if (plan.archiveKind !== "gem") {
    return await extractTarArtifact(archiveFile, targetDir, "tar");
  }
  await extractTarArtifact(archiveFile, targetDir, "tar");
  // The outer layer of a gem holds only metadata; the sources live in the
  // inner data archive. Extract it beside the outer files when it is there.
  const innerArchive = join(targetDir, "data.tar.gz");
  if (safeExistsSync(innerArchive)) {
    await extractTarArtifact(innerArchive, targetDir, "tar");
  }
  return targetDir;
}

/**
 * Download and extract the `-sources` jar of a maven artifact beside its
 * classes, so the crypto analysis sees the released sources when the project
 * publishes them. The jar is extracted only when the repository publishes a
 * checksum for it and the download matches; anything else skips it, and the
 * reason is logged.
 *
 * @param {Object} plan Plan of the maven artifact
 * @param {string} tempDir Temporary directory holding the scan
 * @param {string} scanDir Directory the classes were extracted into
 * @param {string} messagePurl The purl as supplied, sanitized, for logs
 * @returns {Promise<void>}
 */
async function extractMavenSourcesJar(plan, tempDir, scanDir, messagePurl) {
  const sourcesDir = join(scanDir, "sources");
  try {
    const digests = await fetchMavenDigests(plan.sourcesUrl, messagePurl);
    if (!Object.keys(digests).length) {
      thoughtLog(
        "Skipped the sources jar: the repository publishes no checksum for it.",
        { messagePurl },
      );
      return;
    }
    const bytes = await downloadArtifactBytes(
      plan.sourcesUrl,
      messagePurl,
      (url) => assertDownloadHostAllowed(plan, "maven", messagePurl, url),
    );
    const comparison = compareArtifactDigests(
      computeArtifactDigests(bytes),
      digests,
    );
    if (!comparison.verified) {
      thoughtLog(
        "Skipped the sources jar: its digest does not match the checksum.",
        { messagePurl },
      );
      return;
    }
    // The jar is written beside the scan, never inside it.
    const sourcesFile = join(tempDir, "sources.jar");
    safeWriteSync(sourcesFile, bytes);
    await extractZipArtifact(sourcesFile, sourcesDir);
  } catch (err) {
    safeRmSync(sourcesDir, { recursive: true, force: true });
    thoughtLog("Skipped the sources jar.", {
      messagePurl,
      reason: err?.message,
    });
  }
}

/**
 * Build the metadata.component identity a purl artifact scan describes.
 *
 * The identity comes from the purl, never from the manifests the artifact
 * happens to carry or from the name of the temporary directory it was
 * extracted into: a scan of an artifact must keep describing the package the
 * user named, at the version it resolved to. The properties and the hashes of
 * the verified download travel on the same component, so consumers can pin the
 * exact bytes the BOM was built from.
 *
 * @param {Object} purlObj The purl the artifact was resolved for, with its version
 * @param {Object} artifact Artifact description as {@link resolvePurlArtifact} returns it
 * @returns {Object} Component for `options.parentComponent`
 */
function buildPurlArtifactParentComponent(purlObj, artifact) {
  // Rebuilt from the coordinates, like the repository-mode subject, so a
  // local locator in a vcs_url qualifier of the input cannot reach the BOM.
  const subjectPurl = remoteSourceSubjectPurl(purlObj);
  const component = {
    type: "application",
    group: purlObj?.namespace || "",
    name: purlObj?.name,
    version: purlObj?.version,
    ...(subjectPurl
      ? { purl: subjectPurl, "bom-ref": decodeURIComponent(subjectPurl) }
      : {}),
  };
  if (artifact?.hashes?.length) {
    component.hashes = artifact.hashes;
  }
  if (artifact?.properties?.length) {
    component.properties = artifact.properties;
  }
  return component;
}

/**
 * Download, verify and extract the artifact a registry publishes for a purl.
 *
 * Registry documents are read through the same lookup and fetch helpers the
 * repository resolution uses, and the artifact itself is downloaded through
 * the shared HTTP client, so dry-run blocks and records the requests and the
 * host allow-list applies. A purl without a version stands for the latest
 * stable version its registry names, and the component describes that
 * version. The download file name is sanitized to a basename of the planned
 * archive kind before anything is written, so a registry answer or a purl
 * field that spells a traversal path fails the scan without a single write.
 * The bytes are digested locally and compared with the registry hashes before
 * anything is extracted; a mismatch, an unreadable digest field, or an
 * archive whose entries would leave the temporary directory aborts the scan.
 *
 * For a purl whose type is already a source reference (`github`, `bitbucket`,
 * `generic`) the function answers undefined, and the caller keeps the
 * repository behavior both modes share.
 *
 * The caller scans the returned `dirPath` and calls `cleanup()` in its
 * cleanup paths afterwards; the temporary directory and the download are
 * also removed on run reset and process exit, so a failure cannot leave
 * extracted files behind.
 *
 * @param {string} purlString Package URL string
 * @returns {Promise<Object|undefined>} `{ dirPath, artifact, parentComponent, cleanup }`,
 *   or undefined when the purl keeps repository behavior
 * @throws {PurlArtifactError} When the purl type or version cannot be scanned
 *   as an artifact, the registry publishes none, the download name, host or
 *   size is refused, or a digest mismatches
 * @throws {Error} When the download fails or the archive cannot be extracted
 */
export async function resolvePurlArtifact(purlString) {
  if (typeof purlString !== "string" || !purlString.startsWith("pkg:")) {
    return undefined;
  }
  const messagePurl = sanitizeRemoteUrlForLogs(purlString) || purlString;
  const parsed = parsePurlSourceInput(purlString);
  if (!parsed?.type || !parsed?.name) {
    throw new PurlArtifactError(
      `The provided package URL is malformed: ${messagePurl}`,
    );
  }
  // The mode checks come first, so a purl that cannot be an artifact is told
  // about the repository alternative rather than only the generic validation
  // error.
  if (REPOSITORY_ONLY_PURL_TYPES.has(parsed.type)) {
    return undefined;
  }
  if (!ARTIFACT_PURL_TYPES.has(parsed.type)) {
    throw new PurlArtifactError(
      unsupportedPurlTypeMessage(parsed, messagePurl),
    );
  }
  const validationError = validatePurlSource(purlString, {
    allowMissingVersion: true,
  });
  if (validationError) {
    throw new PurlArtifactError(
      `${validationError.error}: ${validationError.details}`,
    );
  }
  const ecosystem = ECOSYSTEMS[parsed.type];
  const coordinates = {
    type: parsed.type,
    namespace: parsed.namespace || undefined,
    name: parsed.name,
    version: parsed.version || undefined,
    qualifiers: parsed.qualifiers,
  };
  assertArtifactCoordinates(coordinates, messagePurl);
  const planningContext = () => ({
    purlObj: coordinates,
    messagePurl,
    read: registryReader(coordinates, ecosystem.registry, messagePurl),
  });
  if (!coordinates.version) {
    coordinates.version = await ecosystem.latest(planningContext());
    if (!coordinates.version || typeof coordinates.version !== "string") {
      throw refusal(
        `The purl '${messagePurl}' names no version, and its registry names no latest stable version.`,
      );
    }
    assertArtifactCoordinates(coordinates, messagePurl);
  }
  const plan = await ecosystem.plan(planningContext());
  assertDownloadHostAllowed(plan, parsed.type, messagePurl);
  const tempDir = safeMkdtempSync(join(getTmpDir(), "cdxgen-purl-artifact-"));
  try {
    const artifactFile = join(tempDir, plan.fileName);
    openArtifactTempDirs().set(tempDir, artifactFile);
    const bytes = await downloadArtifactBytes(
      plan.downloadUrl,
      messagePurl,
      (url) => assertDownloadHostAllowed(plan, parsed.type, messagePurl, url),
    );
    safeWriteSync(artifactFile, bytes);
    const computedDigests = computeArtifactDigests(bytes);
    const comparison = compareArtifactDigests(computedDigests, plan.digests);
    if (comparison.mismatch) {
      throw new PurlArtifactError(
        `The artifact downloaded for '${messagePurl}' does not match the ${comparison.mismatch.algorithm} digest the registry publishes (expected ${comparison.mismatch.expected}, got ${comparison.mismatch.actual}). Refusing to produce a BOM from a tampered artifact.`,
      );
    }
    const verified = comparison.verified;
    if (!verified) {
      // A registry that publishes no hash for the artifact leaves the bytes
      // unverified. The scan proceeds with the digests computed here, and the
      // component does not claim a registry-verified download.
      console.warn(
        `The registry publishes no integrity hash for '${messagePurl}'. The artifact is scanned unverified; its computed digests are recorded on the component.`,
      );
    }
    recordActivity({
      kind: "download",
      status: "completed",
      target: sanitizeRemoteUrlForLogs(plan.downloadUrl),
      reason: verified
        ? `Downloaded the artifact for '${messagePurl}' and verified its ${comparison.matchedAlgs.join(", ")} digest.`
        : `Downloaded the artifact for '${messagePurl}' without a registry hash to verify it against.`,
    });
    const scanDir = await extractPlannedArtifact(
      artifactFile,
      plan,
      join(tempDir, "scan"),
    );
    if (plan.sourcesUrl) {
      await extractMavenSourcesJar(plan, tempDir, scanDir, messagePurl);
    }
    // The verified digests are the ones the registry published and the
    // download matched. The computed SHA-256 of the scanned bytes completes
    // the set, so consumers can always pin the exact artifact the BOM was
    // built from, whether or not the registry published a hash.
    const artifactDigests = {
      ...Object.fromEntries(
        (verified ? comparison.matchedAlgs : [])
          .filter((algorithm) => algorithm !== "sha256")
          .map((algorithm) => [algorithm, computedDigests[algorithm]]),
      ),
      sha256: computedDigests.sha256,
    };
    const registryUrl = sanitizeRemoteUrlForLogs(plan.registryUrl);
    const artifact = {
      type: parsed.type,
      registryUrl,
      downloadUrl: sanitizeRemoteUrlForLogs(plan.downloadUrl),
      fileName: plan.fileName,
      digests: artifactDigests,
      verified,
      archiveKind: plan.archiveKind,
      hashes: Object.entries(artifactDigests).map(([algorithm, content]) => ({
        alg: `SHA-${algorithm.slice(3)}`,
        content,
      })),
      properties: [
        { name: "cdx:purl:registry", value: registryUrl },
        { name: "cdx:purl:artifactFile", value: plan.fileName },
        { name: "cdx:purl:artifactSha256", value: artifactDigests.sha256 },
      ],
    };
    thoughtLog("Resolved a purl to an artifact.", {
      purlString: messagePurl,
      fileName: plan.fileName,
      verified,
    });
    return {
      dirPath: scanDir,
      artifact,
      parentComponent: buildPurlArtifactParentComponent(coordinates, artifact),
      cleanup() {
        removeArtifactTempDir(tempDir);
      },
    };
  } catch (err) {
    removeArtifactTempDir(tempDir);
    throw err;
  }
}

/**
 * Resolve a purl source in artifact mode for a scan, and set the options the
 * scan of an extracted release needs. The CLI and the server both call this
 * before the repository resolution, and fall back to it when it answers
 * undefined.
 *
 * The BOM describes the package the purl names, whatever manifests the
 * artifact carries. A release is not a working tree: its declared
 * dependencies are read from the manifests it carries, and an install would
 * run its own build scripts for nothing and leave builders without manifests
 * claiming an empty dependency list for a project named after the temporary
 * directory. The scan directory is a temporary extraction the run removes, so
 * downstream phases keep their own artefacts out of it.
 *
 * @param {string} sourcePath Source the caller was given
 * @param {Object} options Scan options; `parentComponent`, `installDeps` and
 *   `scanPathIsTemporary` are set when an artifact was resolved
 * @returns {Promise<Object|undefined>} The result of {@link resolvePurlArtifact},
 *   or undefined when `options.purlSource` is `repo` or the purl keeps repository behavior
 * @throws {PurlArtifactError} As {@link resolvePurlArtifact} does
 */
export async function prepareArtifactScan(sourcePath, options) {
  if (options.purlSource === "repo") {
    return undefined;
  }
  const resolved = await resolvePurlArtifact(sourcePath);
  if (!resolved) {
    return undefined;
  }
  options.parentComponent = resolved.parentComponent;
  options.installDeps = false;
  options.scanPathIsTemporary = true;
  thoughtLog(
    `${resolved.artifact.verified ? "Downloaded and verified" : "Downloaded"} the artifact '${resolved.artifact.fileName}' of purl '${sanitizeRemoteUrlForLogs(sourcePath)}' from registry ${resolved.artifact.registryUrl}.`,
  );
  return resolved;
}
