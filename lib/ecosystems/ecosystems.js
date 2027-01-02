import { Buffer } from "node:buffer";
import { constants, lstatSync, readFileSync, statSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import {
  delimiter as _delimiter,
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
} from "node:path";
import { setTimeout as setTimeoutPromise } from "node:timers/promises";

import { build } from "@cdxgen/cdx-purl";
import { clean, coerce, compare, maxSatisfying, parse, Range } from "semver";

import {
  cdxgenAgent,
  DEBUG_MODE,
  isDryRun,
  isSecureMode,
  readEnvironmentVariable,
} from "../core/activity.js";
import { compareCodeUnits } from "../core/compare.js";
import { truncateDetached } from "../core/detachedString.js";
import {
  SEARCH_MAVEN_ORG,
  shouldFetchLicense,
  shouldFetchPackageMetadata,
  shouldFetchRegistryProvenance,
  shouldFetchVCS,
} from "../core/env.js";
import {
  checksumFile,
  createUnzipBudget,
  extractZipWithinBudget,
  getAllFiles,
  getTmpDir,
  isScanFile,
  multiChecksumFile,
  readScanFile,
  safeCopyFileSync,
  safeExistsSync,
  safeExtractArchive,
  safeMkdtempSync,
  safeRmSync,
} from "../core/fs.js";
import { matchesGoPrivateGlob } from "../core/goGlobs.js";
import { createExternalReferenceAdder } from "../core/integrity.js";
import { thoughtLog } from "../core/logger.js";
import { currentPackagePolicy } from "../core/packagePolicy.js";
import { mapWithConcurrency } from "../core/parallel.js";
import { isWin } from "../core/paths.js";
import { findInternalRequest } from "../core/registryUrlDecoders.js";
import { registerRunReset } from "../core/runState.js";
import { closeZip, openZip } from "../core/streamZip.js";
import { isGitHubUrl, modulePathHost, parseUrl } from "../core/urls.js";
import {
  addClassPackage,
  getEmbeddedMavenDescriptors,
  getJarClasses,
  getPomPropertiesFromMavenDir,
  isApplicationLibraryEntry,
  isDocumentationJar,
  parseJarManifest,
  parseManifestLicenseList,
  parsePomXml,
  readDeepMavenDescriptors,
  readEmbeddedMavenDescriptor,
} from "../inventory/deps.js";
import {
  decorateEmbeddedSbomComponents,
  findEmbeddedSbomFiles,
  readEmbeddedSbomFile,
} from "../inventory/embeddedSbom.js";
import {
  gatedGet,
  hostPauseMs,
  isHostCircuitOpen,
  openHostCircuit,
  parseRetryAfter,
  prefetchEnabled,
  prefetchedResponse,
  prefetchJson,
  withHostRateLimit,
} from "../inventory/fetchBatch.js";
import {
  findLocalMavenArtifact,
  findMavenCoordinatesBySha1,
  inferMavenCoordinatesFromPath,
  splitArtifactFileName,
} from "../inventory/jvmLocalRepos.js";
import { mavenCentralFetchUrl } from "../inventory/mavenCentralMirror.js";
import {
  applyPurl,
  genericPurl,
  nugetPurl,
  pypiPurl,
} from "../inventory/purl.js";
import {
  isCrateName,
  isMavenRegistryCoordinate,
  isNpmRegistryKey,
  isPlainPathSegment,
  isPubPackageName,
  isPypiProjectName,
  isPypiReleaseVersion,
} from "../inventory/registrySegments.js";
import {
  chargeSbomElementBudgets,
  createSbomElementBudget,
  isSbomDocumentComponent,
  MAX_EMBEDDED_ELEMENTS,
  MAX_EMBEDDED_ELEMENTS_PER_PACKAGE,
} from "../inventory/sbomDocument.js";
import {
  publishedArtifactId,
  scalaCoordinateOfPurl,
} from "../inventory/scalaCoords.js";
import {
  findLicenseId,
  guessLicenseId,
  isSpdxLicenseIdLike,
  spdxLicenses,
  toLicenseChoice,
} from "../inventory/spdx.js";
import { parseSpdxExpression } from "../inventory/spdxExpression.js";
import { extractLicenseText, extractRepoUrl } from "../parsers/htmlExtract.js";
import { xml2js } from "../parsers/xml.js";
import {
  localCargoMetadataEnabled,
  readCargoCacheMetadata,
} from "./cargoCache.js";
import {
  inferJarGroup,
  jarCoordinatesFromLayout,
  publishersOf,
} from "./jarGroup.js";
import { normalizeNpmRegistryUrl, resolveNpmLicense } from "./npmutils.js";
import { parseNuspecData } from "./parsers-dotnet.js";
import { isDefaultPypiRegistry } from "./pylockutils.js";
import {
  applyPypiClassifierMetadata,
  applyPypiModuleNames,
} from "./pypiClassifiers.js";
import {
  collectCargoRegistryProvenanceProperties,
  collectNpmRegistryProvenanceProperties,
  collectPypiRegistryProvenanceProperties,
  pypiReleaseKey,
} from "./registryProvenance.js";

/**
 * No longer used. Registry answers are kept per ecosystem and for one run; this
 * object stays exported for callers that imported it.
 *
 * @deprecated
 */
export const metadata_cache = {};

// Registry answers kept for the rest of a run, one map per ecosystem, so that a
// package several lockfiles name is asked about once and one ecosystem's parser
// cannot empty another's. They are emptied when the run ends.
/** npm packument URL to the packument. */
const npmDocuments = new Map();
/** pkg.go.dev page URL to the licences or the repository URL read from it. */
const goPkgAnswers = new Map();
/** GitHub licence endpoint URL to the licence read from it, or undefined. */
const repoLicenseAnswers = new Map();
/**
 * Longest licence text read from the GitHub licence API that is searched for a
 * licence name, the same limit the offline Terraform reader applies to a
 * licence file. The search reads the text once per known licence.
 */
const MAX_GUESSED_REPO_LICENSE_LENGTH = 256 * 1024;
/** `name|version` to the NuGet catalog leaf, or `{error}` for a failed lookup. */
const nugetEntries = new Map();
/** SHA-1 and file name of a jar to the coordinates Maven Central gave for it. */
const mavenSearchAnswers = new Map();

registerRunReset("ecosystems:registry-answers", () => {
  npmDocuments.clear();
  goPkgAnswers.clear();
  repoLicenseAnswers.clear();
  nugetEntries.clear();
  mavenSearchAnswers.clear();
  repoLicensePrefetch = new Map();
  goPkgPrefetch = new Map();
});

// Speed up lookup namespaces for a given jar

// Maven Central's search API, used to identify a jar by its SHA-1.
const MAVEN_SEARCH_HOST = "central.sonatype.com";
/** Knows the files of Maven Central by their SHA-1 as well. https://docs.deps.dev/api/v3/ */
const DEPS_DEV_HOST = "api.deps.dev";

// circuit breaker for get repo license. After five failures of the API in a row
// the lookups pause for fifteen minutes, so a long-running server recovers once
// the API does.
let get_repo_license_errors = 0;
let get_repo_license_paused_until = 0;
const MAX_GET_REPO_LICENSE_ERRORS = 5;
const GET_REPO_LICENSE_PAUSE_MS = 15 * 60 * 1000;

/**
 * Whether repository licence lookups are currently paused.
 *
 * @returns {boolean}
 */
function repoLicenseLookupsPaused() {
  if (get_repo_license_errors < MAX_GET_REPO_LICENSE_ERRORS) {
    return false;
  }
  if (!get_repo_license_paused_until) {
    get_repo_license_paused_until = Date.now() + GET_REPO_LICENSE_PAUSE_MS;
    return true;
  }
  if (Date.now() < get_repo_license_paused_until) {
    return true;
  }
  get_repo_license_errors = 0;
  get_repo_license_paused_until = 0;
  return false;
}

/**
 * A component as the package policy asks about it: its coordinates in purl
 * form, with its purl and properties.
 *
 * @param {string} type purl type
 * @param {string|undefined} namespace Namespace or group
 * @param {string} name Name
 * @param {Object} [component] The component the coordinates come from
 * @returns {Object}
 */
function packageIdentifier(type, namespace, name, component) {
  return {
    type,
    namespace: namespace || "",
    name,
    purl: component?.purl,
    properties: component?.properties,
  };
}

/**
 * Whether a package is internal and a host may not be told its name. Unlike
 * `mayLookup` this records nothing, for a batch whose loop records the lookup.
 *
 * @param {Object} identifier Package identifier
 * @param {string} url Registry or request URL
 * @returns {boolean}
 */
function isWithheld(identifier, url) {
  const policy = currentPackagePolicy();
  return !!policy.isInternal(identifier) && !policy.isTrustedHost(url);
}

/**
 * The GitHub repository a licence API URL asks about.
 *
 * @param {string} apiUrl `<api>/repos/<owner>/<name>`
 * @returns {{type: string, namespace: string, name: string}}
 */
function repositoryIdentifier(apiUrl) {
  const [namespace, name] = apiUrl.split("/").slice(-2);
  return { type: "github", namespace, name };
}

/**
 * The licence of a package's repository. The repository of an internal package
 * is asked about only when the GitHub API host is trusted.
 *
 * @param {Object} identifier The package
 * @param {string} repoUrl Its repository URL
 * @returns {Promise<Object|undefined>} As {@link getRepoLicense}
 */
async function getPackageRepoLicense(identifier, repoUrl) {
  const apiUrl = repoUrl ? toGitHubApiUrl(repoUrl, undefined) : undefined;
  if (apiUrl && !currentPackagePolicy().mayLookup(identifier, apiUrl)) {
    return undefined;
  }
  return await getRepoLicense(repoUrl, undefined);
}

/**
 * Whether a package's repository may not be asked about, for the licence
 * batch. Records nothing.
 *
 * @param {Object} identifier The package
 * @param {string} repoUrl Its repository URL
 * @returns {boolean}
 */
function isRepoWithheld(identifier, repoUrl) {
  const apiUrl = repoUrl ? toGitHubApiUrl(repoUrl, undefined) : undefined;
  return !!apiUrl && isWithheld(identifier, apiUrl);
}

/**
 * Fetches license information for a list of Swift packages by querying the
 * GitHub repository license API for packages hosted on github.com.
 *
 * @param {Object[]} pkgList List of Swift package objects with optional repository.url fields
 * @returns {Promise<Object[]>} Resolved list of package objects, each augmented with a license field where available
 */
export async function getSwiftPackageMetadata(pkgList) {
  const cdepList = [];
  // Swift resolves licences purely through repository lookups, so its whole
  // network cost is one batched round.
  const identifierOf = (p) => packageIdentifier("swift", p.group, p.name, p);
  await prefetchRepoLicenses(
    pkgList
      .filter(
        (p) =>
          isGitHubUrl(p.repository?.url) &&
          !isRepoWithheld(identifierOf(p), p.repository.url),
      )
      .map((p) => p.repository.url),
  );
  for (const p of pkgList) {
    if (p.repository?.url) {
      if (isGitHubUrl(p.repository.url)) {
        try {
          const apiUrl = toGitHubApiUrl(p.repository.url, undefined);
          if (
            !apiUrl ||
            currentPackagePolicy().mayLookup(identifierOf(p), apiUrl)
          ) {
            p.license = await getRepoLicense(p.repository.url, undefined);
          }
        } catch (_e) {
          console.error("error fetching repo license from", p.repository.url);
        }
      } else {
        if (DEBUG_MODE) {
          console.log(
            p.repository.url,
            "is currently not supported to fetch for licenses",
          );
        }
      }
    } else {
      if (DEBUG_MODE) {
        console.warn("no repository url found for", p.name);
      }
    }
    cdepList.push(p);
  }
  return cdepList;
}

/** Accept header pub.dev requires for its v2 API. */
const PUB_ACCEPT = "application/vnd.pub.v2+json";

/**
 * The registry path segment for a package: the name, scoped by its group when
 * it has one.
 *
 * Extracted so the batch prefetch and the request inside the loop cannot drift
 * apart — a prefetch that computed the URL even slightly differently would
 * silently fetch documents nobody reads and leave the loop making its own
 * serial requests.
 *
 * The name and the scope are manifest or lockfile text, and the key is
 * appended to a registry URL that may carry the operator's credential. A key
 * that is not `name` or `@scope/name` gets no key, and the package is not
 * looked up.
 *
 * @param {Object} p Package object with `name` and optional `group`.
 * @returns {string|undefined} Registry key, e.g. `@babel/core` or `left-pad`,
 *   or undefined when the name cannot be a registry package name.
 */
function npmRegistryKey(p) {
  let key = p.name;
  if (p.group && p.group !== "") {
    const group = p.group.startsWith("@") ? p.group : `@${p.group}`;
    key = `${group}/${p.name}`;
  }
  return isNpmRegistryKey(key) ? key : undefined;
}

// The hosts of the public npm registry. A lockfile `resolved` URL on any other
// host was served by a mirror or a private registry.
const DEFAULT_NPM_REGISTRY_HOSTS = new Set([
  "registry.npmjs.org",
  "registry.npmjs.com",
  "registry.yarnpkg.com",
]);

/**
 * Whether a URL points at the public npm registry or at the registry the
 * caller resolves against.
 *
 * @param {string} url Registry or tarball URL.
 * @param {string} defaultRegistryUrl The registry the caller resolves against.
 * @returns {boolean}
 */
function isDefaultNpmRegistry(url, defaultRegistryUrl) {
  const host = parseUrl(url)?.host;
  return (
    !!host &&
    (DEFAULT_NPM_REGISTRY_HOSTS.has(host) ||
      host === parseUrl(defaultRegistryUrl)?.host)
  );
}

/**
 * The registry that served a tarball. Registries lay tarballs out as
 * `<registry>/<name>/-/<file>`, so the registry is everything before the name.
 *
 * @param {string} tarballUrl Lockfile `resolved` URL.
 * @param {string} fullName Package name, with its scope.
 * @returns {string|undefined} Registry base URL, or undefined when the URL has
 *   another layout.
 */
function npmTarballRegistry(tarballUrl, fullName) {
  if (!tarballUrl.startsWith("https://") && !tarballUrl.startsWith("http://")) {
    return undefined;
  }
  const index = tarballUrl.indexOf(`/${fullName}/-/`);
  if (index <= 0) {
    return undefined;
  }
  const registry = tarballUrl.slice(0, index);
  // A query or fragment before the package path would end up in front of
  // the package name in the lookup URL.
  return isPlainNpmRegistryPrefix(registry) ? registry : undefined;
}

/**
 * Whether a registry base URL can have a package name appended to it: it
 * holds no query string and no fragment.
 *
 * @param {string} registry Registry base URL
 * @returns {boolean}
 */
function isPlainNpmRegistryPrefix(registry) {
  return !registry.includes("?") && !registry.includes("#");
}

/**
 * Whether a registry document describes the package it was asked for. A
 * registry that answers with another package's document, by mistake or by
 * a redirect, must not lend that package's licence or repository.
 *
 * @param {unknown} body Registry document (packument)
 * @param {Object} p Package object
 * @returns {boolean}
 */
function npmDocumentMatches(body, p) {
  return !!body && typeof body === "object" && body.name === npmRegistryKey(p);
}

/**
 * Whether a lockfile `resolved` URL names a git source rather than a tarball.
 *
 * @param {string} url Resolved URL.
 * @returns {boolean}
 */
function isNpmGitSource(url) {
  return (
    url.startsWith("git+") ||
    url.startsWith("git://") ||
    url.startsWith("git@") ||
    url.startsWith("ssh://")
  );
}

/**
 * The registry to look an npm package up at, or undefined when no registry
 * lookup may be made for it.
 *
 * A public registry cannot hold the project itself, a workspace or link
 * member, a file or git source, a package another registry serves, or a
 * component that is not an npm package at all, such as the pkg:generic module
 * a deno lockfile's https import becomes. Sending those names out leaks them
 * and imports a look-alike's metadata, so the component keeps whatever the
 * lockfile and the manifests already say.
 *
 * A scope that .npmrc maps to another registry, or whose tarball another
 * registry served, is looked up at that registry. In secure mode cdxgen does
 * not contact a host the scanned project names, so such a package is not
 * looked up at all.
 *
 * @param {Object} p Package object carrying the properties the npm parsers record.
 * @param {string} defaultRegistryUrl The registry the caller resolves against.
 * @param {Object} [npmrcConfig] Merged .npmrc configuration, for scope mappings.
 * @param {boolean} [secureMode] Whether secure mode is on.
 * @returns {string|undefined} Registry base URL, or undefined to skip.
 */
function npmLookupRegistry(p, defaultRegistryUrl, npmrcConfig, secureMode) {
  if (p.type === "application") {
    return undefined;
  }
  // Only an npm purl names something an npm registry can answer for. A
  // pkg:generic component is named after a file or a download, and a registry
  // package that happens to share that name is a stranger.
  if (p.purl && !p.purl.startsWith("pkg:npm/")) {
    return undefined;
  }
  const props = {};
  for (const prop of p.properties || []) {
    props[prop.name] = prop.value;
  }
  if (
    props["cdx:npm:isWorkspace"] === "true" ||
    props["cdx:npm:isLink"] === "true" ||
    props["cdx:npm:isRegistryDependency"] === "false" ||
    props["cdx:npm:resolvedPath"]
  ) {
    return undefined;
  }
  const manifestSourceType = props["cdx:npm:manifestSourceType"];
  if (manifestSourceType && manifestSourceType !== "registry") {
    return undefined;
  }
  const resolvedUrl =
    props["internal:ResolvedUrl"] ||
    p.externalReferences?.find((ref) => ref.type === "distribution")?.url;
  if (resolvedUrl && isNpmGitSource(resolvedUrl)) {
    return undefined;
  }
  const scope = p.group
    ? p.group.startsWith("@")
      ? p.group
      : `@${p.group}`
    : undefined;
  let registry;
  if (scope) {
    const scopeRegistry = normalizeNpmRegistryUrl(
      npmrcConfig?.[`${scope}:registry`],
    );
    if (scopeRegistry && !isPlainNpmRegistryPrefix(scopeRegistry)) {
      // Not looked up at the default registry either: the scope is private.
      return undefined;
    }
    registry = scopeRegistry;
  }
  // The tarball a lockfile resolved names the registry that served the
  // package, scoped or not. A private registry's fork of a public name is
  // that registry's package, and the public registry knows nothing of it.
  if (!registry && resolvedUrl) {
    registry = isDefaultNpmRegistry(resolvedUrl, defaultRegistryUrl)
      ? defaultRegistryUrl
      : npmTarballRegistry(resolvedUrl, scope ? `${scope}/${p.name}` : p.name);
  }
  if (registry && !isDefaultNpmRegistry(registry, defaultRegistryUrl)) {
    if (!secureMode) {
      return registry;
    }
    // Secure mode never asks a host the project names. A scoped package is
    // then not looked up at all, because its scope may be private. An
    // unscoped name served by the registry the project's .npmrc sets for
    // every package is asked of the operator's registry, as it always was:
    // such a project-wide registry is most often a mirror of the public one.
    // An unscoped name that one other registry served is that registry's
    // package, so it is not looked up.
    const projectRegistry = normalizeNpmRegistryUrl(npmrcConfig?.registry);
    if (
      !scope &&
      projectRegistry &&
      isDefaultNpmRegistry(registry, projectRegistry)
    ) {
      return defaultRegistryUrl;
    }
    return undefined;
  }
  if (resolvedUrl && !registry) {
    // Served by another registry, but not in a layout that names it.
    return undefined;
  }
  return defaultRegistryUrl;
}

/**
 * Whether every field the registry is asked for is already on the component.
 *
 * A lockfile or an installed package.json that already states the licence, the
 * description and the repository has answered the question a packument would be
 * asked, so the package is not looked up at all. A licence the project gave is
 * never replaced by the registry's view even when a lookup happens for the
 * other fields.
 *
 * @param {Object} p Package object
 * @returns {boolean}
 */
function npmMetadataComplete(p) {
  // A lockfile records the repository as a vcs external reference rather than
  // the repository field the registry path sets, so both count.
  const hasRepository =
    p.repository?.url ||
    (typeof p.repository === "string" && p.repository) ||
    (p.externalReferences || []).some((ref) => ref.type === "vcs" && ref.url);
  return Boolean(p.license && p.description && hasRepository);
}

// One packument answers for every locked version of a package, so a
// package-level field read from it is repeated on each of those components.
// A field longer than this is left out rather than copied.
const MAX_NPM_PACKAGE_FIELD_LENGTH = 4096;

/**
 * A string field of an npm registry document, or undefined when it is not a
 * string or is too long to copy onto every version of the package.
 *
 * @param {unknown} value Field of the packument or of one of its versions.
 * @returns {string|undefined}
 */
function npmRegistryField(value) {
  return typeof value === "string" &&
    value.length <= MAX_NPM_PACKAGE_FIELD_LENGTH
    ? value
    : undefined;
}

/**
 * The name of the author an npm registry document gives for a version, or for
 * the package when the version names none. Only the name is used: authors
 * publish their email address and website for other purposes than a BOM.
 *
 * @param {Object} body Registry document (packument).
 * @param {string} version Version of the package.
 * @returns {string|undefined}
 */
function npmRegistryAuthor(body, version) {
  for (const author of [body?.versions?.[version]?.author, body?.author]) {
    const text = npmRegistryField(
      typeof author === "string" ? author : author?.name,
    );
    // `Name <email> (url)` can be in the name as well.
    const name = text
      ?.split(/[<(]/, 1)[0]
      .split(/\s+/)
      .filter((word) => !/[^@]@[^@]/.test(word))
      .join(" ")
      .trim();
    if (name) {
      return name;
    }
  }
  return undefined;
}

/** Packument to its bounded document-level licence. */
const npmDocumentLicenses = new WeakMap();

/**
 * The license an npm registry document declares for a version, read like the
 * manifest it came from: the registry still serves the legacy `licenses` array
 * of packages such as fuzzy 0.1.3 (issue 4466). The version's own manifest
 * wins over the document-level field.
 *
 * @param {Object} body Registry document (packument).
 * @param {string} version Version of the package.
 * @returns {string|Object|Array|undefined} The declared license, if any.
 */
function npmRegistryLicense(body, version) {
  const versionLicense = boundedNpmLicense(
    resolveNpmLicense(body?.versions?.[version]),
  );
  if (versionLicense || !body || typeof body !== "object") {
    return versionLicense;
  }
  // The document-level licence answers for every locked version that has
  // none of its own, so it is resolved and measured once per document.
  if (!npmDocumentLicenses.has(body)) {
    npmDocumentLicenses.set(body, boundedNpmLicense(resolveNpmLicense(body)));
  }
  return npmDocumentLicenses.get(body);
}

/**
 * A licence read from an npm registry document, or undefined when its text is
 * longer than {@link MAX_NPM_PACKAGE_FIELD_LENGTH}. The licence can be a
 * string, an object or a legacy `licenses` array, so an object is measured by
 * its JSON text.
 *
 * @param {string|Object|Array|undefined} license Resolved licence.
 * @returns {string|Object|Array|undefined}
 */
function boundedNpmLicense(license) {
  if (license === undefined || license === null) {
    return license;
  }
  let length;
  try {
    length =
      typeof license === "string"
        ? license.length
        : (JSON.stringify(license)?.length ?? 0);
  } catch {
    return undefined;
  }
  return length <= MAX_NPM_PACKAGE_FIELD_LENGTH ? license : undefined;
}

/**
 * Whether an npm component was read from a project's own package.json rather
 * than from a lockfile or an installed package. An image scan sends the
 * application manifests it finds to the registry lookup together with the
 * installed packages; a public package that shares an application's name
 * says nothing about whether the application's version exists.
 *
 * @param {Object} p Package component
 * @returns {boolean} true for a manifest outside any node_modules directory
 */
function isProjectManifestComponent(p) {
  const srcFile = p?.properties?.find(
    (property) => property?.name === "internal:SrcFile",
  )?.value;
  return (
    typeof srcFile === "string" &&
    /(^|[\\/])package\.json$/.test(srcFile) &&
    !srcFile.split(/[\\/]/).includes("node_modules")
  );
}

/**
 * An npm package as the package policy asks about it, under its own name and
 * under every alias it is installed as.
 *
 * @param {Object} p Package object
 * @returns {Object[]} Identifiers, the package's own name first
 */
function npmIdentifiers(p) {
  const group = p.group && !p.group.startsWith("@") ? `@${p.group}` : p.group;
  const identifiers = [packageIdentifier("npm", group, p.name, p)];
  const aliases = p.properties?.find(
    (property) => property?.name === "cdx:pnpm:alias",
  )?.value;
  for (const alias of aliases?.split(",") || []) {
    const separator = alias.startsWith("@") ? alias.indexOf("/") : -1;
    identifiers.push({
      type: "npm",
      namespace: separator > 0 ? alias.slice(0, separator) : "",
      name: alias.slice(separator + 1),
    });
  }
  return identifiers;
}

/**
 * Method to retrieve metadata for npm packages by querying npmjs
 *
 * Packages a public registry cannot hold are skipped: the project itself,
 * workspace and link members, file and git sources, and scopes served by
 * another registry. See {@link npmLookupRegistry}. A registry document whose
 * `name` is not the package asked for is ignored. A package whose licence,
 * description and repository the project or lockfile already supplied is left
 * alone as well: the registry answers only what is still missing, and never
 * overwrites a licence that is already set. The registry's licence is read
 * with its legacy `licenses` field, and only a package for which neither the
 * package nor the registry names one falls back to its repository's licence.
 *
 * @param {Array} pkgList Package list
 * @param {string} [registryUrl] Registry to query instead of NPM_URL
 * @param {Object} [options] Options
 * @param {Object} [options.npmrcConfig] Merged .npmrc configuration, used to
 *   resolve a scope's own registry
 * @param {boolean} [options.secureMode] Whether secure mode is on. Defaults to
 *   the process-wide setting.
 */
export async function getNpmMetadata(pkgList, registryUrl, options = {}) {
  const NPM_URL =
    registryUrl ||
    readEnvironmentVariable("NPM_URL") ||
    "https://registry.npmjs.org/";
  const secureMode = options.secureMode ?? isSecureMode;
  const cdepList = [];
  // The registry for every package is decided up front, so the batch and the
  // loop below cannot disagree about who is skipped and who is asked where.
  const lookupUrls = new Map();
  const policy = currentPackagePolicy();
  // Provenance is never held locally, so when it is wanted every package is
  // still asked about; the local fields survive the round either way.
  const wantsProvenance = shouldFetchRegistryProvenance();
  for (const p of pkgList) {
    if (!wantsProvenance && npmMetadataComplete(p)) {
      continue;
    }
    const registry = npmLookupRegistry(
      p,
      NPM_URL,
      options.npmrcConfig,
      secureMode,
    );
    const registryKey = registry ? npmRegistryKey(p) : undefined;
    if (registryKey) {
      const base = registry.endsWith("/") ? registry : `${registry}/`;
      // An internal package, under any of its names, is asked about only at
      // a trusted registry.
      if (npmIdentifiers(p).every((id) => policy.mayLookup(id, base))) {
        lookupUrls.set(p, base + registryKey);
      }
    }
  }
  // Every URL this loop needs is known up front, so they are fetched
  // concurrently before the loop rather than one at a time inside it. The
  // derivation below is unchanged and still reads `body`; only where `body`
  // comes from differs. A packument this run already holds, from another
  // lockfile or an earlier pass, is not fetched again.
  const prefetched = await prefetchJson(
    prefetchEnabled()
      ? [...lookupUrls]
          .filter(([_p, url]) => !npmDocuments.has(url))
          .map(([p, url]) => ({ url, identifier: npmIdentifiers(p)[0] }))
      : [],
  );
  // The licence fallback calls getRepoLicense with a URL that only exists once
  // the registry document has arrived, so it needs a second batched round. The
  // documents are already in hand here, which is why this can be done without a
  // second pass over the network for the registry itself.
  if (prefetched.size || npmDocuments.size) {
    const repoUrls = [];
    for (const p of pkgList) {
      const url = lookupUrls.get(p);
      const entry = url ? prefetched.get(url) : undefined;
      const body = entry?.ok ? entry.body : npmDocuments.get(url);
      if (!npmDocumentMatches(body, p)) {
        continue;
      }
      const repositoryUrl = npmRegistryField(body?.repository?.url);
      if (
        !p.license &&
        !npmRegistryLicense(body, p.version) &&
        repositoryUrl &&
        !isRepoWithheld(npmIdentifiers(p)[0], repositoryUrl)
      ) {
        repoUrls.push(repositoryUrl);
      }
    }
    await prefetchRepoLicenses(repoUrls);
  }
  for (const p of pkgList) {
    const url = lookupUrls.get(p);
    if (!url) {
      cdepList.push(p);
      continue;
    }
    try {
      // Namespace the cache by registry so packages resolved from a
      // non-default registry (e.g. jsr's npm mirror at npm.jsr.io) do not
      // collide with identically-named packages on the default registry.
      let body = npmDocuments.get(url);
      if (!body) {
        const res =
          prefetchedResponse(prefetched, url) ||
          (await gatedGet(url, {
            responseType: "json",
            identifier: npmIdentifiers(p)[0],
          }));
        body = res.body;
        npmDocuments.set(url, body);
      }
      if (!npmDocumentMatches(body, p)) {
        cdepList.push(p);
        if (DEBUG_MODE) {
          console.log(
            `Ignoring the registry document at ${url}: it names another package.`,
          );
        }
        continue;
      }
      // The registry fills only what the project, the lockfile or an
      // installed manifest left open, so a local answer survives.
      p.description =
        p.description ||
        npmRegistryField(body.versions?.[p.version]?.description) ||
        npmRegistryField(body.description);
      const repositoryUrl = npmRegistryField(body.repository?.url);
      p.license =
        p.license ||
        npmRegistryLicense(body, p.version) ||
        (await getPackageRepoLicense(npmIdentifiers(p)[0], repositoryUrl));
      if (repositoryUrl && !p.repository) {
        p.repository = { url: repositoryUrl };
      }
      const homepage = npmRegistryField(body.homepage);
      if (homepage && !p.homepage) {
        p.homepage = { url: homepage };
      }
      if (!p.author && !p.authors?.length) {
        const authorName = npmRegistryAuthor(body, p.version);
        if (authorName) {
          // Not the `author` string, which is split at every comma and would
          // turn "Acme, Inc." into two authors.
          p.authors = [{ name: authorName }];
        }
      }
      // Capture the resolved tarball as a distribution external reference when
      // the component does not already carry one. This is the reliable source
      // of a download URL for registries (such as jsr's npm mirror) whose
      // tarball path is not deterministically constructible.
      const distTarball = body.versions?.[p.version]?.dist?.tarball;
      if (distTarball) {
        p.externalReferences = p.externalReferences || [];
        if (
          !p.externalReferences.some(
            (ref) => ref.type === "distribution" && ref.url === distTarball,
          )
        ) {
          p.externalReferences.push({
            type: "distribution",
            url: distTarball,
          });
        }
      }
      p.properties = p.properties || [];
      // The lockfile parsers write some of the same names (a deprecation
      // notice, os and cpu), and the component's own answer stands.
      const ownPropertyNames = new Set(
        p.properties.map((property) => property?.name),
      );
      p.properties.push(
        ...collectNpmRegistryProvenanceProperties(body, p.version, {
          versionPresenceEvidence: !isProjectManifestComponent(p),
        }).filter((property) => !ownPropertyNames.has(property.name)),
      );
      cdepList.push(p);
    } catch (_err) {
      cdepList.push(p);
      if (DEBUG_MODE) {
        console.error(p, "was not found on npm");
      }
    }
  }
  return cdepList;
}

/**
 * Method to locate local Gradle, Maven, or Coursier cache files for a given maven coordinate.
 *
 * @param {string} group Maven groupId
 * @param {string} name Maven artifactId
 * @param {string} version Package version
 * @returns {Object|null} Object containing jarPath, sha1, and pomPath, or null
 */
export function findLocalMvnArtifact(group, name, version) {
  const found = findLocalMavenArtifact(group, name, version);
  if (!found) {
    return null;
  }
  return {
    jarPath: found.jarPath || null,
    sha1: found.sha1 || null,
    pomPath: found.pomPath || null,
  };
}

// Options for reading a POM with xml2js, shared by every POM reader here.
const POM_XML_OPTIONS = {
  compact: true,
  spaces: 4,
  textKey: "_",
  attributesKey: "$",
  commentKey: "value",
};

// A POM chain is walked at most this deep. Real hierarchies stop well short.
const MAX_POM_PARENT_DEPTH = 8;

// Groups published to Google's Maven repository rather than Maven Central.
const GOOGLE_MAVEN_GROUP_PREFIXES = [
  "android.arch.",
  "androidx.",
  "com.android.",
  "com.google.ads.mediation",
  "com.google.android.",
  "com.google.ar",
  "com.google.firebase",
  "com.google.gms",
  "com.google.mlkit",
  "com.google.testing.platform",
];

/**
 * A repository base URL with exactly one trailing slash, ready for
 * {@link composePomXmlUrl} or for a package name to be appended.
 *
 * Package names come from the scanned project. Appended to a host-only
 * override written without its final slash, a name such as `@other.example/x`
 * would become the host of the request, and receive any credentials the
 * override carries. After the slash a name can only be part of the path.
 *
 * @param {string} url Repository URL.
 * @returns {string} Normalised URL.
 */
function withTrailingSlash(url) {
  return url.endsWith("/") ? url : `${url}/`;
}

/**
 * A Maven component as the package policy asks about it, under the name its
 * artifact is published as.
 *
 * @param {Object} p Package.
 * @returns {Object}
 */
function mavenIdentifier(p) {
  return packageIdentifier("maven", p.group, publishedArtifactId(p), p);
}

/**
 * Whether the POM at some coordinates may be asked for at a repository. A
 * refusal is recorded.
 *
 * @param {string} urlPrefix Repository base URL.
 * @param {{group: string, name: string}} coordinates
 * @returns {boolean}
 */
function mayFetchPom(urlPrefix, { group, name }) {
  return currentPackagePolicy().mayLookup(
    { type: "maven", namespace: group, name },
    urlPrefix,
  );
}

/**
 * The repository a package's POM should be fetched from, or undefined when no
 * public repository can hold it: snapshots never reach Maven Central, the
 * project's own modules are not published, and a file:// repository is local.
 *
 * @param {Object} p Package.
 * @param {{MAVEN_CENTRAL_URL: string, ANDROID_MAVEN_URL: string}} repos Repository base URLs.
 * @param {{skipPurls?: Set<string>}} context Packages the caller knows are its own.
 * @returns {string|undefined} Repository base URL.
 */
function mavenRepositoryFor(p, repos, context) {
  const group = p.group || "";
  if (!group || !p.name || !p.version || p.version.endsWith("-SNAPSHOT")) {
    return undefined;
  }
  if (
    context?.skipPurls?.has(p.purl) ||
    context?.skipPurls?.has(p["bom-ref"])
  ) {
    return undefined;
  }
  let repositoryUrl;
  const query = p.purl?.includes("?") ? p.purl.split("?")[1] : "";
  if (query) {
    repositoryUrl = new URLSearchParams(query.split("#")[0]).get(
      "repository_url",
    );
  }
  if (repositoryUrl?.startsWith("file:")) {
    return undefined;
  }
  // An internal package from a trusted repository is asked for there.
  if (
    repositoryUrl?.startsWith("http") &&
    currentPackagePolicy().isInternal(mavenIdentifier(p)) &&
    currentPackagePolicy().isTrustedHost(repositoryUrl)
  ) {
    return withTrailingSlash(repositoryUrl);
  }
  let repositoryHost;
  try {
    repositoryHost = repositoryUrl ? new URL(repositoryUrl).hostname : "";
  } catch (_err) {
    repositoryHost = "";
  }
  if (
    ["maven.google.com", "dl.google.com"].includes(repositoryHost) ||
    group.includes("android") ||
    GOOGLE_MAVEN_GROUP_PREFIXES.some(
      (prefix) => group === prefix || group.startsWith(prefix),
    )
  ) {
    return repos.ANDROID_MAVEN_URL;
  }
  return repos.MAVEN_CENTRAL_URL;
}

/**
 * Whether a package already carries licence information, in either the
 * `license` field cdxgen fills or the CycloneDX `licenses` array that the
 * cyclonedx-maven-plugin and Quarkus emit.
 *
 * @param {Object} p Package.
 * @returns {boolean}
 */
function hasMavenLicense(p) {
  if (Array.isArray(p.license)) {
    return p.license.some(Boolean);
  }
  return Boolean(p.license) || Boolean(p.licenses?.length);
}

/**
 * Set the licences a jar manifest's Bundle-License names on a package: one
 * value as is, several as a list.
 *
 * @param {Object} p Package.
 * @param {string[]|undefined} licenses Values from parseManifestLicenseList.
 */
function applyManifestLicenses(p, licenses) {
  if (licenses?.length === 1) {
    p.license = licenses[0];
  } else if (licenses?.length > 1) {
    p.license = licenses;
  }
}

/**
 * Collapse the whitespace a POM description carries over from XML indentation.
 *
 * @param {string} description Raw description.
 * @returns {string} Tidied description.
 */
function tidyPomDescription(description) {
  return description
    .replace(/[ \t]+/g, " ")
    .replace(/^[ \t]+|[ \t]+$/gm, "")
    .replace(/\n\s*\n/g, "\n")
    .trim();
}

/**
 * The licence a POM names in a comment ahead of its project element, as some
 * projects do instead of declaring `<licenses>`.
 *
 * @param {string} pomXml POM text.
 * @returns {string|undefined} Licence id.
 */
function licenseFromPomComment(pomXml) {
  // Only the first comment can start a match: the lazy group spans any later
  // ones, so if it finds no `-->` ahead of `<project` neither would they.
  // Letting the regex retry from every comment was quadratic on a POM that
  // carries many of them (a 1 MiB embedded pom.xml cost minutes of CPU).
  const text = pomXml || "";
  const start = text.indexOf("<!--");
  if (start < 0) {
    return undefined;
  }
  const match = /^<!--([\s\S]*?)-->\s*<project/.exec(text.slice(start));
  return match?.[1] ? findLicenseId(match[1].trim()) : undefined;
}

/**
 * Fill publisher, description, repository and licence from a merged POM,
 * keeping any value the package already has.
 *
 * @param {Object} p Package.
 * @param {Object} pomJson Merged POM (xml2js compact form).
 * @param {string} [ownPomXml] The package's own POM text, for a licence comment.
 * @returns {void}
 */
function applyPomMetadata(p, pomJson, ownPomXml) {
  if (!pomJson) {
    return;
  }
  if (!p.publisher && pomJson.organization?.name?._) {
    p.publisher = pomJson.organization.name._;
  }
  if (!p.description && pomJson.description?._) {
    p.description = tidyPomDescription(pomJson.description._);
  }
  if (!p.repository && pomJson.scm?.url?._) {
    p.repository = { url: pomJson.scm.url._ };
  }
  if (!hasMavenLicense(p)) {
    // A POM's <licenses> list is a choice between them.
    const license =
      toLicenseChoice(
        parseLicenseEntryOrArrayFromPomXml(pomJson.licenses?.license),
      ) || licenseFromPomComment(ownPomXml);
    if (license) {
      p.license = license;
    }
  }
}

/**
 * Read a POM from the local Maven, Gradle or Coursier cache.
 *
 * @param {string} group groupId.
 * @param {string} name artifactId.
 * @param {string} version Version.
 * @returns {string|undefined} POM text.
 */
function readLocalPom(group, name, version) {
  const pomPath = findLocalMavenArtifact(group, name, version)?.pomPath;
  if (!pomPath) {
    return undefined;
  }
  try {
    return readFileSync(pomPath, "utf-8");
  } catch (_err) {
    return undefined;
  }
}

/**
 * Load a POM and its parents and merge them child over parent.
 *
 * Every level is read from the local caches first; a build has always
 * downloaded the parents it needed. A level missing locally is fetched only
 * when `remote` is set, and at most `remoteParents` parent levels are fetched,
 * so a cache miss costs no more requests than it always did. The walk stops
 * once licence, organization and scm are all known. A missing parent ends the
 * walk without discarding what the child and nearer parents declared.
 *
 * @param {{urlPrefix?: string, group: string, name: string, version: string}} coordinates
 * @param {{remote?: boolean, remoteParents?: number}} [opts]
 * @returns {Promise<{merged: Object, ownXml: string}|undefined>}
 */
async function loadPomChain(
  coordinates,
  { remote = false, remoteParents = 1 } = {},
) {
  const chain = [];
  let current = coordinates;
  let remoteParentAttempts = 0;
  for (let depth = 0; current && depth < MAX_POM_PARENT_DEPTH; depth++) {
    let xml = readLocalPom(current.group, current.name, current.version);
    if (
      !xml &&
      remote &&
      coordinates.urlPrefix &&
      (depth === 0 || remoteParentAttempts < remoteParents)
    ) {
      // Nothing public is merged into an internal artifact, and an internal
      // parent is judged by its own coordinates.
      if (
        !mayFetchPom(coordinates.urlPrefix, coordinates) ||
        (depth > 0 && !mayFetchPom(coordinates.urlPrefix, current))
      ) {
        break;
      }
      if (depth > 0) {
        remoteParentAttempts++;
      }
      xml = await fetchRemotePomXml({
        urlPrefix: coordinates.urlPrefix,
        group: current.group,
        name: current.name,
        version: current.version,
      });
    }
    if (!xml) {
      break;
    }
    let json;
    try {
      json = xml2js(xml, POM_XML_OPTIONS).project;
    } catch (_err) {
      json = undefined;
    }
    if (!json) {
      break;
    }
    chain.push({ json, xml });
    const merged = mergePomChain(chain);
    if (
      parseLicenseEntryOrArrayFromPomXml(merged.licenses?.license) &&
      merged.organization?.name?._ &&
      merged.scm?.url?._
    ) {
      break;
    }
    const parent = json.parent;
    current =
      parent?.groupId?._ && parent?.artifactId?._ && parent?.version?._
        ? {
            group: parent.groupId._,
            name: parent.artifactId._,
            version: parent.version._,
          }
        : undefined;
  }
  if (!chain.length) {
    return undefined;
  }
  return { merged: mergePomChain(chain), ownXml: chain[0].xml };
}

/**
 * Merge POM levels so that nearer levels win, as Maven inheritance does for
 * the elements cdxgen reads.
 *
 * @param {Array<{json: Object}>} chain Levels, child first.
 * @returns {Object} Merged POM.
 */
function mergePomChain(chain) {
  let merged = {};
  for (let i = chain.length - 1; i >= 0; i--) {
    merged = { ...merged, ...chain[i].json };
  }
  return merged;
}

/**
 * A lookup of the jar namespace entry for a package. The jar data is keyed by the
 * POM coordinates of the jar, while sbt (and the Mill and scala-cli paths)
 * emit components with the Scala binary suffix stripped and a repository_url
 * qualifier. Both spellings resolve to the same qualifier-free coordinate
 * key, with the exact purl still winning when it matches. A cache can hold
 * the same library for several Scala versions (`foo_2.13` and `foo_3`); the
 * jar whose binary version matches the component's cdx:scala:compilerVersion
 * speaks for it, and when that cannot be told only the namespaces, which the
 * cross builds share, are taken. A jar found through the key speaks for the
 * first purl that asks and for no other.
 *
 * @param {Object} jarNSMapping Namespace and hash data from jar analysis.
 * @returns {(p: Object) => {entry?: Object, exact?: Boolean}} Entry lookup.
 */
function scalaJarEntryLookup(jarNSMapping) {
  const coordinateIndex = new Map();
  for (const apurl of Object.keys(jarNSMapping || {})) {
    const coordinate = scalaCoordinateOfPurl(apurl);
    if (!coordinate) {
      continue;
    }
    if (!coordinateIndex.has(coordinate.key)) {
      coordinateIndex.set(coordinate.key, new Map());
    }
    const byBinaryVersion = coordinateIndex.get(coordinate.key);
    const binaryVersion = coordinate.binaryVersion || "";
    if (!byBinaryVersion.has(binaryVersion)) {
      byBinaryVersion.set(binaryVersion, apurl);
    }
  }
  // The key ignores what the scanned project spells at will: the qualifiers
  // (a `classifier` or `type` in a pom.xml) and a binary suffix on the name
  // (`foo_2.0`, `foo_2.1`, ...). A jar reached through the key speaks for one
  // purl only; its class list is not copied to every such spelling.
  const spokenFor = new Map();
  const throughKey = (apurl, pkg, exact) => {
    if (!spokenFor.has(apurl)) {
      spokenFor.set(apurl, pkg.purl);
    }
    return spokenFor.get(apurl) === pkg.purl
      ? { entry: jarNSMapping[apurl], exact }
      : undefined;
  };
  return (pkg) => {
    if (!pkg.purl) {
      return undefined;
    }
    if (jarNSMapping[pkg.purl]) {
      return { entry: jarNSMapping[pkg.purl], exact: true };
    }
    const byBinaryVersion = coordinateIndex.get(
      scalaCoordinateOfPurl(pkg.purl)?.key,
    );
    if (!byBinaryVersion) {
      return undefined;
    }
    const wanted = pkg.properties?.find(
      (prop) => prop.name === "cdx:scala:compilerVersion",
    )?.value;
    if (wanted && byBinaryVersion.has(wanted)) {
      return throughKey(byBinaryVersion.get(wanted), pkg, true);
    }
    const candidates = [...byBinaryVersion.values()];
    return throughKey(candidates[0], pkg, candidates.length === 1);
  };
}

// What a local cache file says is worked out once a run. The coordinates come
// from the scanned project, which may name one artifact any number of times,
// and the artifact in the cache may be far larger than whatever names it.
/** Path of a cached jar to the promise of its digests. */
const localJarDigests = new Map();
/** Path of a cached POM to the promise of what its chain declares. */
const localPomChains = new Map();

registerRunReset("ecosystems:local-maven-artifacts", () => {
  localJarDigests.clear();
  localPomChains.clear();
});

/**
 * Digests of a jar in a local cache, computed once a run.
 *
 * @param {string} jarPath Jar file.
 * @returns {Promise<Object>} Digests by algorithm. Rejects, every time it is
 *   asked, when the file could not be read.
 */
function localJarDigestsOf(jarPath) {
  if (!localJarDigests.has(jarPath)) {
    localJarDigests.set(
      jarPath,
      multiChecksumFile(["md5", "sha1", "sha256", "sha512"], jarPath),
    );
  }
  return localJarDigests.get(jarPath);
}

/**
 * The local POM chain of a cached artifact, read and parsed once a run.
 *
 * Of the merged POM only the elements {@link applyPomMetadata} reads are
 * kept, so that the parsed POMs of every dependency are not held until the
 * run ends.
 *
 * @param {string} pomPath The artifact's own POM in the cache.
 * @param {{group: string, name: string, version: string}} coordinates
 * @returns {Promise<{merged: Object, ownXml: string}|undefined>}
 */
function localPomChainOf(pomPath, coordinates) {
  if (!localPomChains.has(pomPath)) {
    localPomChains.set(
      pomPath,
      loadPomChain(coordinates, { remote: false }).then((chain) => {
        if (!chain) {
          return undefined;
        }
        const { organization, description, scm, licenses } = chain.merged;
        return {
          merged: { organization, description, scm, licenses },
          ownXml: chain.ownXml,
        };
      }),
    );
  }
  return localPomChains.get(pomPath);
}

/**
 * Enrich one package from data already on disk: the jar namespace map, the
 * POM that jar analysis parsed, the local jar's hashes and the local POM
 * chain. No request is made.
 *
 * @param {Object} p Package.
 * @param {Function} jarNSEntryFor Jar namespace entry lookup for a package.
 * @returns {Promise<void>}
 */
async function enrichMvnPackageLocally(p, jarNSEntryFor) {
  const { entry: nsEntry, exact } = jarNSEntryFor(p) || {};
  if (nsEntry) {
    // A jar copied into a temporary directory, as Maven --deep copies the
    // dependencies, is deleted with the scan, and its path would make the BOM
    // differ between two runs. The identity the dependency tree gave the
    // package stands.
    if (nsEntry.jarFile && exact && !isInsideTmpDir(nsEntry.jarFile)) {
      p.evidence = {
        identity: {
          field: "purl",
          confidence: 0.8,
          methods: [
            {
              technique: "binary-analysis",
              confidence: 0.8,
              value: nsEntry.jarFile,
            },
          ],
        },
      };
    }
    if (nsEntry.hashes && exact && !p?.hashes?.length) {
      p.hashes = nsEntry.hashes;
    }
    if (nsEntry.namespaces?.length) {
      if (!p.properties) {
        p.properties = [];
      }
      p.properties.push({
        name: "internal:Namespaces",
        value: nsEntry.namespaces.join("\n"),
      });
    }
    // The POM jar analysis already parsed.
    const nsPom = nsEntry.pom;
    if (nsPom) {
      if (!p.publisher && nsPom.organization?.name?._) {
        p.publisher = nsPom.organization.name._;
      }
      if (!p.description && nsPom.description) {
        p.description = tidyPomDescription(nsPom.description);
      }
      if (!p.repository && nsPom.scm) {
        p.repository = { url: nsPom.scm };
      }
      if (!hasMavenLicense(p)) {
        // A POM's <licenses> list is a choice between them.
        const license = toLicenseChoice(
          parseLicenseEntryOrArrayFromPomXml(nsPom.licenses),
        );
        if (license) {
          p.license = license;
        }
      }
    }
    // The jar's manifest names its licences even when no POM was parsed. A
    // licence the package already has always wins.
    if (!hasMavenLicense(p)) {
      applyManifestLicenses(p, nsEntry.manifestLicenses);
    }
  }
  // Scala components are named without their Scala binary suffix, while the
  // published artifact carries it. The published name is looked up first and
  // the component name is the local fallback; a disk read costs nothing.
  const publishedName = publishedArtifactId(p);
  const primaryArtifact = findLocalMvnArtifact(
    p.group,
    publishedName,
    p.version,
  );
  const localArtifact =
    primaryArtifact ||
    (publishedName !== p.name
      ? findLocalMvnArtifact(p.group, p.name, p.version)
      : null);
  const pomChainName = primaryArtifact ? publishedName : p.name;
  if (localArtifact?.jarPath && (!p.hashes || p.hashes.length === 0)) {
    try {
      const hashValues = await localJarDigestsOf(localArtifact.jarPath);
      p.hashes = [
        { alg: "MD5", content: hashValues["md5"] },
        { alg: "SHA-1", content: hashValues["sha1"] },
        { alg: "SHA-256", content: hashValues["sha256"] },
        { alg: "SHA-512", content: hashValues["sha512"] },
      ];
    } catch (_err) {
      if (localArtifact.sha1) {
        p.hashes = [{ alg: "SHA-1", content: localArtifact.sha1 }];
      }
    }
  }
  if (localArtifact?.pomPath) {
    const chain = await localPomChainOf(localArtifact.pomPath, {
      group: p.group,
      name: pomChainName,
      version: p.version,
    });
    applyPomMetadata(p, chain?.merged, chain?.ownXml);
  }
}

/**
 * Method to retrieve metadata for maven packages, from the local caches first
 * and from Maven Central only for what remains.
 *
 * Every package is first enriched from data on disk. Only when license
 * fetching is enabled (FETCH_LICENSE) or `force` is set are the packages
 * still without a licence looked up remotely, and then only those a public
 * repository can hold.
 *
 * @param {Array} pkgList Package list
 * @param {Object} jarNSMapping Jar Namespace mapping object
 * @param {Boolean} force Force fetching of license
 * @param {{skipPurls?: Set<string>}} [context] Purls or bom-refs of the
 *   project's own modules, which are never looked up remotely.
 *
 * @returns {Array} Updated package list
 */
export async function getMvnMetadata(
  pkgList,
  jarNSMapping = {},
  force = false,
  context = {},
) {
  if (!pkgList?.length) {
    return pkgList;
  }
  const repos = {
    MAVEN_CENTRAL_URL: withTrailingSlash(
      mavenCentralFetchUrl() ||
        readEnvironmentVariable("MAVEN_CENTRAL_URL") ||
        "https://repo1.maven.org/maven2/",
    ),
    ANDROID_MAVEN_URL: withTrailingSlash(
      readEnvironmentVariable("ANDROID_MAVEN_URL") ||
        "https://maven.google.com/",
    ),
  };
  const jarNSEntryFor = scalaJarEntryLookup(jarNSMapping);
  for (const p of pkgList) {
    await enrichMvnPackageLocally(p, jarNSEntryFor);
  }
  if (!shouldFetchLicense() && !force) {
    return pkgList;
  }
  const remoteItems = [];
  for (const p of pkgList) {
    if (hasMavenLicense(p)) {
      continue;
    }
    const urlPrefix = mavenRepositoryFor(p, repos, context);
    if (
      urlPrefix &&
      currentPackagePolicy().mayLookup(mavenIdentifier(p), urlPrefix)
    ) {
      // The remote round asks only for the published name: the component
      // name has no POM where the artifact is suffixed.
      remoteItems.push({
        p,
        coordinates: {
          urlPrefix,
          group: p.group,
          name: publishedArtifactId(p),
          version: p.version,
        },
      });
    }
  }
  if (!remoteItems.length) {
    return pkgList;
  }
  if (DEBUG_MODE) {
    console.log(
      `About to query maven for ${remoteItems.length} of ${pkgList.length} packages`,
    );
  }
  // The direct POMs not on disk are fetched in one batched round. Parent URLs
  // depend on the direct POM's content, so parents are read in the loop below.
  const batchUrls = [];
  const seenPomUrls = new Set();
  for (const { p, coordinates } of remoteItems) {
    const pomUrl = composePomXmlUrl(coordinates);
    if (
      !pomUrl ||
      seenPomUrls.has(pomUrl) ||
      readLocalPom(coordinates.group, coordinates.name, coordinates.version)
    ) {
      continue;
    }
    seenPomUrls.add(pomUrl);
    batchUrls.push({
      url: pomUrl,
      responseType: "text",
      identifier: mavenIdentifier(p),
    });
  }
  const ownPomUrls = [];
  if (batchUrls.length) {
    for (const [key, value] of await prefetchJson(batchUrls)) {
      prefetchedPoms.set(key, value);
      ownPomUrls.push(key);
    }
  }
  try {
    const needRepoLicense = [];
    for (const item of remoteItems) {
      try {
        const chain = await loadPomChain(item.coordinates, {
          remote: true,
          remoteParents: 1,
        });
        applyPomMetadata(item.p, chain?.merged, chain?.ownXml);
      } catch (err) {
        if (DEBUG_MODE) {
          console.log(
            `An error occurred when trying to fetch metadata for ${item.p.group}/${item.p.name}@${item.p.version}`,
            err,
          );
        }
      }
      if (!hasMavenLicense(item.p) && item.p.repository?.url) {
        needRepoLicense.push(item.p);
      }
    }
    // The repository licence is the last resort, asked for only once the POM
    // and all of its parents have been read, and batched.
    if (needRepoLicense.length) {
      await prefetchRepoLicenses(
        needRepoLicense
          .filter((p) => !isRepoWithheld(mavenIdentifier(p), p.repository.url))
          .map((p) => p.repository.url),
      );
      for (const p of needRepoLicense) {
        const license = await getPackageRepoLicense(
          mavenIdentifier(p),
          p.repository.url,
        );
        if (license) {
          p.license = license;
        }
      }
    }
  } finally {
    // Each body is read once, by the loop above. Holding them past that only
    // grows the process, which matters in server mode where one process serves
    // many scans. Only the documents this call fetched are dropped, so a scan
    // running alongside this one keeps its own.
    for (const pomUrl of ownPomUrls) {
      prefetchedPoms.delete(pomUrl);
    }
  }
  return pkgList;
}

/**
 * Method to compose URL of pom.xml
 *
 * @param {String} urlPrefix
 * @param {String} group
 * @param {String} name
 * @param {String} version
 *
 * @return {String|undefined} fullUrl, or undefined when a coordinate is not a
 *   single path segment
 */
export function composePomXmlUrl({ urlPrefix, group, name, version }) {
  // The coordinates are project text, or come from the POM of a dependency.
  if (!isMavenRegistryCoordinate(group, name, version)) {
    return undefined;
  }
  const groupPart = group.replace(/\./g, "/");
  return `${urlPrefix + groupPart}/${name}/${version}/${name}-${version}.pom`;
}

/**
 * Method to fetch pom.xml data and parse it to JSON, merged with its parents.
 *
 * Each level is read from the local caches first. When a parent cannot be
 * found, the child and any nearer parents are still returned.
 *
 * @param {String} urlPrefix
 * @param {String} group
 * @param {String} name
 * @param {String} version
 *
 * @return {Object|undefined}
 */
export async function fetchPomXmlAsJson({ urlPrefix, group, name, version }) {
  const chain = await loadPomChain(
    {
      urlPrefix: urlPrefix ? withTrailingSlash(urlPrefix) : undefined,
      group,
      name,
      version,
    },
    { remote: Boolean(urlPrefix), remoteParents: 1 },
  );
  return chain?.merged;
}

/**
 * Fetch one document through the batch pool, so that it shares the pool's rate
 * gate, failure memo and disk cache, and make a gated request of its own only
 * when the pool could not reach the host.
 *
 * @param {string} url Document URL.
 * @param {"json"|"text"} responseType How to decode the body.
 * @param {Object} [identifier] The package the URL asks about.
 * @returns {Promise<{body: *}>} The response.
 * @throws {Error} When the server answered with an error status.
 */
async function pooledDocument(url, responseType, identifier) {
  if (prefetchEnabled()) {
    const res = prefetchedResponse(
      await prefetchJson([{ url, responseType, identifier }]),
      url,
    );
    if (res) {
      return res;
    }
  }
  return await gatedGet(url, { responseType, identifier });
}

/**
 * Prefetched POM documents, populated by `getMvnMetadata` before its loop and
 * read by `fetchRemotePomXml`. Module state rather than a parameter because
 * the POM readers are reached from several exported entry points.
 *
 * Only the *direct* POMs — the ones whose URLs are known before the loop — are
 * prefetched. Parent URLs depend on the direct POM's content, so they are not
 * known up front and are read serially.
 */
const prefetchedPoms = new Map();

/**
 * Fetch a POM from a remote repository, using a prefetched copy when there is
 * one. A POM that answered 404 or 410 is not asked for again this run, so
 * packages sharing a missing parent ask once.
 *
 * @param {{urlPrefix: string, group: string, name: string, version: string}} coordinates
 * @returns {Promise<string|undefined>} POM text.
 */
async function fetchRemotePomXml({ urlPrefix, group, name, version }) {
  if (!urlPrefix || !group || !name || !version) {
    return undefined;
  }
  const fullUrl = composePomXmlUrl({ urlPrefix, group, name, version });
  if (!fullUrl) {
    return undefined;
  }
  // Parent POMs, whose URLs are known only once the child is read, are
  // fetched one at a time but still through the pool: they count against
  // Maven Central's budget, and a release POM never changes, so the pool's
  // disk cache keeps it for every later run.
  try {
    const res =
      prefetchedResponse(prefetchedPoms, fullUrl) ||
      (await pooledDocument(fullUrl, "text", {
        type: "maven",
        namespace: group,
        name,
      }));
    return res.body;
  } catch (_err) {
    return undefined;
  }
}

/**
 * Method to fetch pom.xml data, from the local caches when present.
 *
 * @param {String} urlPrefix
 * @param {String} group
 * @param {String} name
 * @param {String} version
 *
 * @return {Promise<String>}
 */
export async function fetchPomXml({ urlPrefix, group, name, version }) {
  const local = readLocalPom(group, name, version);
  if (local) {
    return local;
  }
  if (urlPrefix && !mayFetchPom(urlPrefix, { group, name })) {
    return undefined;
  }
  return await fetchRemotePomXml({
    urlPrefix: urlPrefix ? withTrailingSlash(urlPrefix) : undefined,
    group,
    name,
    version,
  });
}

/**
 * Method extract single or multiple license entries that might appear in pom.xml
 *
 * @param {Object|Array} license
 */
export function parseLicenseEntryOrArrayFromPomXml(license) {
  if (!license) return;
  if (Array.isArray(license)) {
    return license.map((l) => {
      return findLicenseId(l.name?._);
    });
  }
  if (Object.keys(license).length) {
    return [findLicenseId(license.name?._)];
  }
}

/**
 * Method to parse pom.xml in search of a comment containing license text
 *
 * @param {String} urlPrefix
 * @param {String} group
 * @param {String} name
 * @param {String} version
 *
 * @return {Promise<String>} License ID
 */
export async function extractLicenseCommentFromPomXml({
  urlPrefix,
  group,
  name,
  version,
}) {
  return licenseFromPomComment(
    await fetchPomXml({ urlPrefix, group, name, version }),
  );
}

// Every clause of a specifier is tested against every release the registry
// lists. Genuine specifiers are a few dozen characters; the cap keeps a crafted
// one from turning a single requirement into minutes of CPU.
const MAX_PYPI_VERSION_SPECIFIERS_LENGTH = 1024;

/**
 * Method to mimic pip version solver using node-semver
 *
 * @param {Array} versionsList List of version numbers available
 * @param {*} versionSpecifiers pip version specifier
 */
export function guessPypiMatchingVersion(versionsList, versionSpecifiers) {
  versionSpecifiers = versionSpecifiers.replace(/,/g, " ").split(";")[0];
  if (versionSpecifiers.length > MAX_PYPI_VERSION_SPECIFIERS_LENGTH) {
    thoughtLog(
      `Skipping a PyPI version specifier of ${versionSpecifiers.length} characters.`,
    );
    return null;
  }
  // Parse the specifiers once rather than once per release
  let range;
  try {
    range = new Range(versionSpecifiers, { loose: true });
  } catch {
    // Not a range node-semver understands
  }
  const comparator = (a, b) => {
    if (!a && !b) {
      return 0;
    }
    if (!a || !coerce(a, { loose: true })) {
      return -1;
    }
    let c = coerce(a, { loose: true }).compare(coerce(b, { loose: true }));
    // if coerced versions are "equal", compare them as strings
    if (c === 0) {
      c = a < b ? -1 : 1;
    }
    return -c;
  };
  // Iterate in the "reverse" order
  for (const rv of versionsList.sort(comparator)) {
    if (range?.test(coerce(rv, { loose: true }))) {
      return rv;
    }
  }
  // Let's try to clean and have another go
  return maxSatisfying(versionsList, clean(versionSpecifiers, { loose: true }));
}

/**
 * Whether PyPI, or the index PYPI_URL points at, can hold the package.
 *
 * The Python parsers record where each package came from. A virtual workspace
 * root, an editable install, and a git, URL or path source are not index
 * releases; Poetry records a private index the same way, as the package's
 * source URL. A package from another index is asked only when PYPI_URL points
 * at that index's server. Asking PyPI about any of them leaks the name and
 * attaches a look-alike's licence.
 *
 * @param {Object} p Package object with the properties the Python parsers record.
 * @param {string} pypiUrl The JSON API base cdxgen asks.
 * @returns {boolean}
 */
function canPypiServe(p, pypiUrl) {
  // A component from another package repository, such as a conda channel, is
  // not a PyPI release: its purl records the repository it came from, and
  // asking PyPI about its name would attach a look-alike's metadata.
  if (p.purl && !p.purl.startsWith("pkg:pypi/")) {
    return false;
  }
  // A component a third-party SBOM document listed without a purl, such as a C
  // library bundled in a wheel, is not known to be a PyPI project. Asking PyPI
  // would send its name there and, answer or not, give it a `pkg:pypi` purl.
  if (!p.purl && isSbomDocumentComponent(p)) {
    return false;
  }
  const props = {};
  for (const prop of p.properties || []) {
    props[prop.name] = prop.value;
  }
  if (props["internal:virtual_path"]) {
    return false;
  }
  const sourceType = props["cdx:pypi:manifestSourceType"];
  if (
    sourceType &&
    !(
      sourceType === "url" &&
      isDefaultPypiRegistry(props["cdx:pypi:manifestSource"])
    )
  ) {
    return false;
  }
  if ((p.externalReferences || []).some((ref) => ref.type === "vcs")) {
    return false;
  }
  // The registry property is recorded only for a non-default index.
  const registry = props["cdx:pypi:registry"];
  if (registry && !isDefaultPypiRegistry(registry)) {
    const host = parseUrl(registry)?.host;
    return !!host && host === parseUrl(pypiUrl)?.host;
  }
  return true;
}

/**
 * Whether a package already carries what a PyPI lookup would be asked for: a
 * licence and a version from the lockfile or an installed distribution. When
 * registry provenance is wanted it is still asked, since nothing local holds
 * that.
 *
 * @param {Object} p Package object.
 * @returns {boolean}
 */
function pypiAnsweredLocally(p) {
  return !!(p.license && p.version) && !shouldFetchRegistryProvenance();
}

/**
 * The PyPI path for a package, or `undefined` when the package will not be
 * queried at all.
 *
 * Shared by the batch prefetch and the request inside the loop so the two
 * cannot construct different URLs. It deliberately reproduces the loop's skip
 * conditions — a URL built for a package the loop skips would be a request the
 * JS path never makes, which is both wasted work and a divergence.
 *
 * @param {Object} p Package object.
 * @param {string} pypiUrl The JSON API base cdxgen asks.
 * @returns {string|undefined} Path to append to PYPI_URL.
 */
function pyUrlAddition(p, pypiUrl) {
  if (!p?.name) {
    return undefined;
  }
  // A package PyPI cannot hold is not queried.
  if (!canPypiServe(p, pypiUrl)) {
    return undefined;
  }
  // A URL as a name, or a package that already has both fields, is not queried.
  if (p.name.includes("https") || pypiAnsweredLocally(p)) {
    return undefined;
  }
  // Extras (`requests[security]`) are not part of the PyPI path.
  const name = p.name.includes("[") ? p.name.split("[")[0] : p.name;
  return pypiJsonPath(name, p.version);
}

/**
 * The path of a project's JSON document below the PyPI URL.
 *
 * @param {string} name Project name
 * @param {string} [version] Release version
 * @returns {string|undefined} The path, or undefined when no index can hold
 *   the name or the version
 */
function pypiJsonPath(name, version) {
  const release = version?.trim();
  if (!isPypiProjectName(name) || (release && !isPypiReleaseVersion(release))) {
    return undefined;
  }
  return release ? `${name}/${release}/json` : `${name}/json`;
}

/**
 * Whether a failed PyPI request means the project or version does not exist,
 * as opposed to a rate limit, a timeout or a server error, which say nothing
 * about the name.
 *
 * @param {Error} err Error from the agent or the batch prefetch.
 * @returns {boolean} True for 404 and 410.
 */
function isPypiNotFound(err) {
  const status = err?.statusCode ?? err?.response?.statusCode;
  return status === 404 || status === 410;
}

/**
 * Fetch a PyPI JSON document, from the batch prefetch when it holds one.
 * getPyMetadata runs more than once over the same packages, and a URL that
 * answered 404 or 410 fails at once on every later pass of the run.
 *
 * @param {string} url PyPI JSON API URL.
 * @param {Map} [prefetched] Results of the batch prefetch.
 * @returns {Promise<Object>} Response with `body`.
 */
async function getPypiDocument(url, prefetched, identifier) {
  return (
    prefetchedResponse(prefetched, url) ||
    (await gatedGet(url, { responseType: "json", identifier }))
  );
}

/** What a project document may say about a version it does not hold: that
 * it is missing, and the package-level age, recency and release count. */
const PYPI_VERSION_ABSENT_PROPERTIES = new Set([
  "cdx:pypi:versionMissing",
  "cdx:pypi:versionCount",
  "cdx:pypi:packageCreatedTime",
  "cdx:pypi:latestPublishTime",
]);

/**
 * Fetch a PyPI project document (`/pypi/<name>/json`) once per name for the
 * run of one getPyMetadata call. A failure is remembered as undefined.
 *
 * @param {string} pypiUrl PyPI JSON API base URL with a trailing slash
 * @param {string} name project name
 * @param {Map} cache documents fetched so far, by URL
 * @param {Map} [prefetched] Results of the batch prefetch
 * @returns {Promise<Object | undefined>} the project document
 */
async function getPypiProjectDocument(pypiUrl, name, cache, prefetched) {
  const path = pypiJsonPath(name, undefined);
  if (!path) {
    return undefined;
  }
  const url = pypiUrl + path;
  const identifier = { type: "pypi", name };
  if (!cache.has(url)) {
    // The name may be the one the registry answered with.
    if (!currentPackagePolicy().mayLookup(identifier, pypiUrl)) {
      return undefined;
    }
    try {
      const res = await getPypiDocument(url, prefetched, identifier);
      cache.set(
        url,
        res?.body?.releases && typeof res.body.releases === "object"
          ? res.body
          : undefined,
      );
    } catch {
      cache.set(url, undefined);
    }
  }
  return cache.get(url);
}

/**
 * A Python package as the package policy asks about it, without its extras.
 *
 * @param {Object} p Package object.
 * @returns {Object}
 */
function pypiIdentifier(p) {
  return packageIdentifier("pypi", "", p.name.split("[")[0], p);
}

/**
 * Method to retrieve metadata for python packages by querying pypi
 *
 * A pinned package is looked up at its version document
 * (`/pypi/<name>/<version>/json`), which says whether the release was yanked.
 * When that document is not found, the project document is read to tell a
 * version the index does not hold (`cdx:pypi:versionMissing`) from a name it
 * does not hold, which is left unmarked. With `fetchReleaseHistory`, the
 * project document is read for every package as well, once per name, for the
 * package's age and newest release.
 *
 * @param {Array} pkgList Package list
 * @param {Boolean} fetchDepsInfo Fetch dependencies info from pypi
 * @param {Object} [options] Options
 * @param {boolean} [options.fetchReleaseHistory=false] Also read each
 *   project's release history
 */
export async function getPyMetadata(pkgList, fetchDepsInfo, options = {}) {
  if (!shouldFetchPackageMetadata() && !fetchDepsInfo) {
    return pkgList;
  }
  const PYPI_URL = withTrailingSlash(
    readEnvironmentVariable("PYPI_URL") || "https://pypi.org/pypi/",
  );
  const cdepList = [];
  const projectDocuments = new Map();
  const fetchReleaseHistory = options.fetchReleaseHistory === true;
  // One batched round for the primary lookups. The `django-` retry below is not
  // prefetched: it only fires when the primary 404s, so batching it would issue
  // a request the serial path never makes for every package that resolves.
  const policy = currentPackagePolicy();
  const prefetchRequests = new Map();
  const addPrefetch = (p, path) => {
    const identifier = pypiIdentifier(p);
    if (!isWithheld(identifier, PYPI_URL)) {
      prefetchRequests.set(PYPI_URL + path, identifier);
    }
  };
  if (prefetchEnabled()) {
    for (const p of pkgList) {
      const addition = pyUrlAddition(p, PYPI_URL);
      if (addition) {
        addPrefetch(p, addition);
      }
    }
  }
  if (prefetchEnabled() && fetchReleaseHistory) {
    for (const p of pkgList) {
      const path = p?.name
        ? pypiJsonPath(p.name.split("[")[0], undefined)
        : undefined;
      if (path) {
        addPrefetch(p, path);
      }
    }
  }
  const prefetched = await prefetchJson(
    [...prefetchRequests].map(([url, identifier]) => ({ url, identifier })),
  );
  for (const p of pkgList) {
    if (!p?.name) {
      continue;
    }
    try {
      // Module names are derived from the distribution name and the curated alias
      // map, so they are available without a registry round trip and are attached
      // before the skip below rather than after it.
      applyPypiModuleNames(p);
      // A package PyPI cannot hold keeps the answers the lockfile gave it.
      if (!canPypiServe(p, PYPI_URL)) {
        cdepList.push(p);
        continue;
      }
      // If the package name has a url or already includes license and version skip it
      if (p.name.includes("https") || pypiAnsweredLocally(p)) {
        cdepList.push(p);
        continue;
      }
      const identifier = pypiIdentifier(p);
      // An internal package keeps what was found locally. A name that was
      // only imported or listed still gets a purl, as one PyPI does not know.
      if (!policy.mayLookup(identifier, PYPI_URL)) {
        if (!p.purl) {
          p.purl = build({
            type: "pypi",
            name: identifier.name.toLowerCase(),
            version: p.version || null,
          });
          p["bom-ref"] = decodeURIComponent(p.purl);
        }
        cdepList.push(p);
        continue;
      }
      const origName = p.name;
      // Some packages support extra modules
      if (p.name.includes("[")) {
        p.name = p.name.split("[")[0];
      }
      let res;
      const url_addition = pypiJsonPath(p.name, p.version);
      if (!url_addition) {
        cdepList.push(p);
        continue;
      }
      try {
        res = await getPypiDocument(
          PYPI_URL + url_addition,
          prefetched,
          identifier,
        );
      } catch (err) {
        // Only a missing project means the name may be the Django plugin's.
        // A rate limit, a timeout or a server error says nothing about the
        // name, and renaming the package then would give it another
        // project's identity.
        if (!isPypiNotFound(err)) {
          throw err;
        }
        try {
          const djangoId = { type: "pypi", name: `django-${p.name}` };
          if (!policy.mayLookup(djangoId, PYPI_URL)) {
            throw err;
          }
          res = await getPypiDocument(
            `${PYPI_URL}django-${url_addition}`,
            undefined,
            djangoId,
          );
          p.name = `django-${p.name}`;
        } catch (djangoErr) {
          // Telling a missing version from a missing name takes the project
          // document, one more request, which only a caller that asked for
          // the release history makes.
          if (
            !fetchReleaseHistory ||
            !p.version?.trim() ||
            !isPypiNotFound(djangoErr)
          ) {
            throw djangoErr;
          }
          // Neither name holds the version. When the project itself exists,
          // the release is one the index never had or no longer has; a
          // spelling of the version PyPI keys differently (1.0 for 1.0.0) is
          // asked for once more under the index's own key. A name the index
          // does not hold at all is a private or mistyped package and stays
          // unmarked.
          const projectBody = await getPypiProjectDocument(
            PYPI_URL,
            p.name,
            projectDocuments,
            prefetched,
          );
          if (!projectBody) {
            throw djangoErr;
          }
          const releaseKey = pypiReleaseKey(projectBody.releases, p.version);
          const keyPath =
            releaseKey && releaseKey !== p.version
              ? pypiJsonPath(p.name, releaseKey)
              : undefined;
          if (keyPath) {
            res = await getPypiDocument(PYPI_URL + keyPath, undefined, {
              type: "pypi",
              name: p.name,
            });
          } else {
            p.properties = p.properties || [];
            const ownPropertyNames = new Set(
              p.properties.map((property) => property?.name),
            );
            p.properties.push(
              ...collectPypiRegistryProvenanceProperties(
                projectBody,
                p.version,
                { projectBody, versionNotFound: !releaseKey },
              ).filter(
                (property) =>
                  PYPI_VERSION_ABSENT_PROPERTIES.has(property.name) &&
                  !ownPropertyNames.has(property.name),
              ),
            );
            const purlString = build({
              type: "pypi",
              namespace: null,
              name: p.name.toLowerCase(),
              version: p.version || null,
            });
            p.purl = purlString;
            p["bom-ref"] = decodeURIComponent(purlString);
            cdepList.push(p);
            continue;
          }
        }
      }
      const body = res.body;
      const projectBody = fetchReleaseHistory
        ? await getPypiProjectDocument(
            PYPI_URL,
            body?.info?.name || p.name,
            projectDocuments,
            prefetched,
          )
        : undefined;
      // The registry fills only what the lockfile and the installed
      // distribution left open, so a local answer survives the round.
      let registryAuthor;
      if (body.info.author && body.info.author.trim() !== "") {
        if (body.info.author_email && body.info.author_email.trim() !== "") {
          registryAuthor = `${body.info.author.trim()} <${body.info.author_email.trim()}>`;
        } else {
          registryAuthor = body.info.author.trim();
        }
      } else if (
        body.info.author_email &&
        body.info.author_email.trim() !== ""
      ) {
        registryAuthor = body.info.author_email.trim();
      }
      if (registryAuthor && !p.author) {
        p.author = registryAuthor;
      }
      if (
        p.name !== body.info?.name &&
        p.name.toLowerCase() === body.info?.name.toLowerCase()
      ) {
        p.name = body.info.name;
      }
      if (!p.description) {
        p.description = body.info.summary;
      }
      const registryLicenses = [];
      if (body.info.classifiers) {
        for (const c of body.info.classifiers) {
          if (c.startsWith("License :: ")) {
            const licenseName = c.split("::").slice(-1)[0].trim();
            const licenseId = findLicenseId(licenseName);
            if (licenseId && !registryLicenses.includes(licenseId)) {
              registryLicenses.push(licenseId);
            }
          }
        }
        applyPypiClassifierMetadata(p, body.info.classifiers);
      }
      for (const declared of [
        body.info.license,
        body.info.license_expression,
      ]) {
        const licenseId = declared ? findLicenseId(declared) : undefined;
        if (licenseId && !registryLicenses.includes(licenseId)) {
          registryLicenses.push(licenseId);
        }
      }
      if (!(Array.isArray(p.license) ? p.license.length : p.license)) {
        p.license = registryLicenses;
      }
      if (body.info.home_page) {
        if (body.info.home_page.includes("git")) {
          if (!p.repository) {
            p.repository = { url: body.info.home_page };
          }
        } else if (!p.homepage) {
          p.homepage = { url: body.info.home_page };
        }
      }
      // Use the latest version if none specified
      if (!p.version?.trim().length) {
        let versionSpecifiers;
        if (p.properties?.length) {
          for (const pprop of p.properties) {
            if (pprop.name === "cdx:pypi:versionSpecifiers") {
              versionSpecifiers = pprop.value;
              break;
            }
          }
        } else if (
          p.version &&
          (p.version.includes("*") ||
            p.version.includes("<") ||
            p.version.includes(">") ||
            p.version.includes("!"))
        ) {
          versionSpecifiers = p.version;
        }
        if (versionSpecifiers) {
          p.version = guessPypiMatchingVersion(
            Object.keys(body.releases || {}),
            versionSpecifiers,
          );
          // Indicate the confidence with our guess
          p.evidence = {
            identity: {
              field: "version",
              confidence: 0.6,
              methods: [
                {
                  technique: "manifest-analysis",
                  confidence: 0.6,
                  value: `Version specifiers: ${versionSpecifiers}`,
                },
              ],
            },
          };
        }
        // If we have reached here, it means we have not solved the version
        // So assume latest
        if (!p.version) {
          p.version = body.info.version;
          // Indicate the low confidence
          p.evidence = {
            identity: {
              field: "version",
              confidence: 0.5,
              methods: [
                {
                  technique: "source-code-analysis",
                  confidence: 0.5,
                  value: `PyPI package: ${p.name}`,
                },
              ],
            },
          };
        }
      } else if (p.version !== body.info.version) {
        if (!p.properties) {
          p.properties = [];
        }
        p.properties.push({
          name: "cdx:pypi:latest_version",
          value: body.info.version,
        });
        p.properties.push({
          name: "cdx:pypi:resolved_from",
          value: origName,
        });
      }
      const releaseEntries = body.releases?.[p.version]?.length
        ? body.releases[p.version]
        : Array.isArray(body.urls)
          ? body.urls
          : [];
      mergeExternalReferences(
        p,
        collectPypiReleaseExternalReferences(releaseEntries),
      );
      if (releaseEntries.length) {
        const digest = releaseEntries[0].digests;
        if (digest["sha256"]) {
          p._integrity = `sha256-${digest["sha256"]}`;
        } else if (digest["md5"]) {
          p._integrity = `md5-${digest["md5"]}`;
        }
      }
      const purlString = build({
        type: "pypi",
        namespace: "" || null,
        name: p.name.toLowerCase(),
        version: p.version || null,
      });
      p.properties = p.properties || [];
      const ownPropertyNames = new Set(
        p.properties.map((property) => property?.name),
      );
      p.properties.push(
        ...collectPypiRegistryProvenanceProperties(body, p.version, {
          projectBody,
        }).filter((property) => !ownPropertyNames.has(property.name)),
      );
      p.purl = purlString;
      p["bom-ref"] = decodeURIComponent(purlString);
      cdepList.push(p);
    } catch (_err) {
      if (DEBUG_MODE) {
        console.error(p.name, "is not found on PyPI.");
        console.log(
          "If this package is available from PyPI or a registry, its name might be different from the module name. Raise a ticket at https://github.com/cdxgen/cdxgen/issues so that this can be added to the mapping file pypi-pkg-aliases.json",
        );
        console.log(
          "Alternatively, if this is a package that gets installed directly in your environment and offers a python binding, then track such packages manually.",
        );
      }
      if (!p.version) {
        if (DEBUG_MODE) {
          console.log(
            `Assuming the version as latest for the package ${p.name}`,
          );
        }
        p.version = "latest";
        // Indicate the low confidence
        p.evidence = {
          identity: {
            field: "version",
            confidence: 0,
            methods: [
              {
                technique: "source-code-analysis",
                confidence: 0,
                value: `Module ${p.name}`,
              },
            ],
          },
        };
      }
      const purlString = build({
        type: "pypi",
        namespace: "" || null,
        name: p.name.toLowerCase(),
        version: p.version || null,
      });
      p.purl = purlString;
      p["bom-ref"] = decodeURIComponent(purlString);
      cdepList.push(p);
    }
  }
  return cdepList;
}

// Longest header value of a wheel's METADATA that is kept. Names, versions,
// URLs and license expressions are far shorter.
const MAX_METADATA_VALUE_LENGTH = 8192;
// The `License` header of a wheel built before PEP 639 often holds the whole
// licence text, so it and `License-Expression` may be longer. A longer value
// is cut at this length.
const MAX_METADATA_LICENSE_LENGTH = 65536;

/**
 * The license entry for the free-text `License` header of a wheel. A long
 * value is the licence text itself, so it is matched against the known
 * licences on its full length and becomes the id it names; text that names no
 * licence is kept as the name, cut at MAX_METADATA_VALUE_LENGTH.
 *
 * @param {string} licenseName Value of the `License` header
 * @returns {Object} CycloneDX license choice
 */
function bdistLicenseEntry(licenseName) {
  if (licenseName.length > 100 || licenseName.includes("\n")) {
    const id = findLicenseId(licenseName);
    if (id && id !== licenseName) {
      return /\s/.test(id) ? { expression: id } : { license: { id } };
    }
  }
  return {
    license: {
      name: truncateDetached(licenseName, MAX_METADATA_VALUE_LENGTH),
    },
  };
}

/**
 * Method to parse bdist_wheel metadata (dist-info/METADATA)
 *
 * @param {string} mDataFile bdist_wheel metadata file
 * @param {string} rawMetadata Raw metadata
 * @param {string[]} [requires] Receives the Requires-Dist values
 */
export function parseBdistMetadata(
  mDataFile,
  rawMetadata = undefined,
  requires = undefined,
) {
  const mData = rawMetadata || readFileSync(mDataFile, { encoding: "utf-8" });
  const pkg = {
    name: "",
    version: "",
    description: "",
    author: "",
    licenses: [],
    externalReferences: [],
    properties: [],
  };
  if (mDataFile) {
    pkg.properties.push({ name: "internal:SrcFile", value: mDataFile });
  }
  const lines = mData.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  let isBody = false;
  // PEP 639 (metadata 2.4) `License-Expression` is a validated SPDX expression
  // that wins over the free-text `License` field whichever header comes first.
  let licenseExpression;
  let licenseName;
  for (const line of lines) {
    // An indented line continues the header above it. Licence texts hold such
    // lines of white space only, which do not end the headers.
    if (!isBody && /^[ \t]/.test(line)) {
      continue;
    }
    if (line.trim() === "") {
      isBody = true;
      continue;
    }
    if (isBody) break;
    const firstColon = line.indexOf(":");
    if (firstColon === -1) continue;
    const key = line.substring(0, firstColon).trim().toLowerCase();
    // The value stays on the component, so it is copied: a view into the
    // METADATA text would keep all of it, long description included, in memory.
    const rawValue = line.substring(firstColon + 1).trim();
    const isLicenseHeader = key === "license" || key === "license-expression";
    const maxLength = isLicenseHeader
      ? MAX_METADATA_LICENSE_LENGTH
      : MAX_METADATA_VALUE_LENGTH;
    if (rawValue.length > maxLength) {
      thoughtLog(
        `The ${key} header of ${pkg.name || mDataFile} has ${rawValue.length} characters. ${
          isLicenseHeader
            ? `Only the first ${maxLength} are kept.`
            : "It is ignored."
        }`,
      );
      if (!isLicenseHeader) {
        continue;
      }
    }
    const value = truncateDetached(rawValue, maxLength);
    switch (key) {
      case "name":
        pkg.name = value;
        break;
      case "version":
        pkg.version = value;
        break;
      case "summary":
        pkg.description = value;
        break;
      case "author":
      case "maintainer":
        pkg.publisher = value;
        pkg.author = value;
        break;
      case "license-expression":
        licenseExpression = value;
        break;
      case "license":
        if (value !== "UNKNOWN" && licenseName === undefined) {
          licenseName = value;
        }
        break;
      case "home-page":
        pkg.homepage = {
          url: value,
        };
        pkg.externalReferences.push({
          type: "website",
          url: value,
        });
        break;
      case "project-url": {
        const commaIndex = value.indexOf(",");
        if (commaIndex > -1) {
          const label = value.substring(0, commaIndex).trim();
          const url = value.substring(commaIndex + 1).trim();
          const lowerLabel = label.toLowerCase();
          let type = "website";
          if (
            ["source", "source code", "repository", "git"].includes(lowerLabel)
          ) {
            type = "vcs";
            pkg.repository = {
              url: url,
            };
          } else if (
            ["tracker", "bug tracker", "issue tracker", "issues"].includes(
              lowerLabel,
            )
          ) {
            type = "issue-tracker";
          } else if (["changelog", "changes", "history"].includes(lowerLabel)) {
            type = "release-notes";
          } else if (["documentation", "docs"].includes(lowerLabel)) {
            type = "documentation";
          } else if (["funding", "sponsor", "donation"].includes(lowerLabel)) {
            type = "other";
          }
          pkg.externalReferences.push({
            type: type,
            url: url,
            comment: label,
          });
        }
        break;
      }
      case "keywords":
        if (value) {
          pkg.keywords = value.split(",").map((k) => k.trim());
        }
        break;
      case "requires-dist":
        requires?.push(value);
        break;
      case "requires-python":
        pkg.properties.push({
          name: "cdx:python:requires_python",
          value: value,
        });
        break;
    }
  }
  if (licenseExpression && parseSpdxExpression(licenseExpression).valid) {
    // PEP 639 guarantees a valid SPDX expression here, including `LicenseRef-`
    // document references, which travel as an expression and never as an id.
    pkg.licenses = [{ expression: licenseExpression }];
  } else {
    if (licenseExpression && DEBUG_MODE) {
      console.log(
        `License-Expression "${licenseExpression}" of ${pkg.name} is not a valid SPDX expression, so the older license fields are used`,
      );
    }
    if (licenseName) {
      pkg.licenses = [bdistLicenseEntry(licenseName)];
    }
  }
  if (mDataFile) {
    pkg.evidence = {
      identity: {
        field: "purl",
        confidence: 0.5,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.5,
            value: mDataFile,
          },
        ],
      },
    };
  }
  applyPurl(pkg, pypiPurl(pkg.name, pkg.version));
  return [pkg];
}

/**
 * Build a stable dedupe key for an external reference from its type/url/comment.
 *
 * @param {{type: string, url: string, comment?: string}} reference External reference.
 * @returns {string} JSON-stringified dedupe key.
 */
export function createExternalReferenceKey(reference) {
  return JSON.stringify([
    reference.type,
    reference.url,
    reference.comment || "",
  ]);
}

/**
 * Merge external references onto a component. A duplicate by type, url and
 * comment adds its hashes to the listed reference, or is listed as well when
 * its digests conflict with those.
 *
 * @param {object} component Component to enrich with external references.
 * @param {Array<{type: string, url: string, comment?: string, hashes?: Object[]}>} references References to merge.
 * @returns {void}
 */
export function mergeExternalReferences(component, references) {
  if (!references?.length) {
    return;
  }
  const existingReferences = component.externalReferences || [];
  const addReference = createExternalReferenceAdder(
    existingReferences,
    createExternalReferenceKey,
  );
  for (const reference of references) {
    addReference(reference);
  }
  component.externalReferences = existingReferences;
}

function collectPypiReleaseExternalReferences(releaseEntries) {
  const externalReferences = [];
  for (const releaseEntry of releaseEntries || []) {
    if (typeof releaseEntry?.url !== "string" || !releaseEntry.url.trim()) {
      continue;
    }
    externalReferences.push({
      type: "distribution",
      url: releaseEntry.url.trim(),
      comment: releaseEntry.filename || releaseEntry.packagetype,
    });
  }
  return externalReferences;
}

// An owner or repository name is one path segment of git-safe characters and
// never "." or "..", the rule forgeEnricher.js applies to a git remote. The
// names here come from registry metadata and manifests, and anything else
// (a "..", a backslash, a "?" or "#") would steer the GITHUB_TOKEN-bearing
// licence request to another API path.
const GITHUB_NAME_SEGMENT = /^[A-Za-z0-9._-]+$/;
function isGitHubNameSegment(segment) {
  return (
    typeof segment === "string" &&
    segment !== "." &&
    segment !== ".." &&
    GITHUB_NAME_SEGMENT.test(segment)
  );
}

/**
 * Method to construct a GitHub API url for the given repo metadata
 * @param {Object} repoMetadata Repo metadata with group and name
 * @return {String|undefined} github api url (or undefined - if not enough data,
 *   or if the group or name is not a plain GitHub owner or repository name)
 */
export function repoMetadataToGitHubApiUrl(repoMetadata) {
  if (repoMetadata) {
    const group = repoMetadata.group;
    const name = repoMetadata.name;
    // GITHUB_API_URL is what GitHub Actions itself sets, and it is what a
    // GitHub Enterprise user needs. It also makes this path testable without
    // reaching the real api.github.com, which is why the licence lookups had no
    // offline coverage before.
    const apiBase = (
      readEnvironmentVariable("GITHUB_API_URL") || "https://api.github.com"
    ).replace(/\/$/, "");
    let ghUrl = `${apiBase}/repos`;
    if (group && group !== "." && group !== "") {
      const owner = group.replace("github.com/", "");
      if (!isGitHubNameSegment(owner)) {
        return undefined;
      }
      ghUrl = `${ghUrl}/${owner}`;
    }
    if (!isGitHubNameSegment(name)) {
      return undefined;
    }
    ghUrl = `${ghUrl}/${name}`;
    return ghUrl;
  }
  return undefined;
}

/**
 * Method to split GitHub url into its parts
 * @param {String} repoUrl Repository url
 * @return {[String]} parts from url
 */
export function getGithubUrlParts(repoUrl) {
  // A query or fragment (`#readme`, `?ref=main`) is not part of the repository
  // name.
  repoUrl = repoUrl.split(/[?#]/, 1)[0];
  if (repoUrl.toLowerCase().endsWith(".git")) {
    repoUrl = repoUrl.slice(0, -4);
  }
  repoUrl.replace(/\/$/, "");
  return repoUrl.split("/");
}

/**
 * Method to construct GitHub api url from repo metadata or one of multiple formats of repo URLs
 * @param {String} repoUrl Repository url
 * @param {Object} repoMetadata Object containing group and package name strings
 * @return {String|undefined} github api url (or undefined - if not a GitHub repo)
 */
export function toGitHubApiUrl(repoUrl, repoMetadata) {
  if (repoMetadata) {
    return repoMetadataToGitHubApiUrl(repoMetadata);
  }
  const parts = getGithubUrlParts(repoUrl);
  if (parts.length < 5 || parts[2] !== "github.com" || !parts[3] || !parts[4]) {
    return undefined; // Not a valid GitHub repo URL
  }
  return repoMetadataToGitHubApiUrl({
    group: parts[3],
    name: parts[4],
  });
}

/**
 * Method to retrieve repo license by querying github api
 *
 * @param {String} repoUrl Repository url
 * @param {Object} repoMetadata Object containing group and package name strings
 * @return {Promise<String>} SPDX license id
 */
/**
 * URLs for repository licence lookups, prefetched by {@link prefetchRepoLicenses}.
 *
 * Module state rather than a parameter because `getRepoLicense` is called from
 * eight places, several of them deep inside other metadata functions, and
 * threading a map through all of them would be a wide change for no gain. A
 * miss simply means the lookup issues its own request.
 */
let repoLicensePrefetch = new Map();

/**
 * Prefetch the GitHub licence endpoint for a list of repository URLs.
 *
 * The single biggest remaining serialisation: `getRepoLicense` is called once
 * per component from npm, Maven, Swift and Go, each call a full round trip to
 * api.github.com. Batching them also makes the authenticated concurrency
 * allowance worth having — with `GITHUB_TOKEN` set, cdxrs runs eight of these at
 * a time instead of one.
 *
 * @param {Array<string|undefined>} repoUrls Repository URLs (duplicates and
 *   empties are fine).
 * @returns {Promise<void>}
 */
export async function prefetchRepoLicenses(repoUrls) {
  // While the lookups are paused, getRepoLicense asks nothing, so neither
  // does the batch.
  if (
    !prefetchEnabled() ||
    !Array.isArray(repoUrls) ||
    repoLicenseLookupsPaused()
  ) {
    return;
  }
  const requests = [];
  const seen = new Set();
  for (const repoUrl of repoUrls) {
    if (!repoUrl) {
      continue;
    }
    const apiUrl = toGitHubApiUrl(repoUrl, undefined);
    if (!apiUrl) {
      continue;
    }
    const licenseUrl = `${apiUrl}/license`;
    const identifier = repositoryIdentifier(apiUrl);
    // Left to getRepoLicense, which records the lookup it does not make.
    if (findInternalRequest(currentPackagePolicy(), licenseUrl, identifier)) {
      continue;
    }
    // A licence this run already has an answer for, a licence, a 404 or a
    // body refused for its size, is read from the earlier round. A lookup
    // that failed, for instance on a spent quota, is asked again.
    const known = repoLicensePrefetch.get(licenseUrl);
    if (
      seen.has(licenseUrl) ||
      known?.ok ||
      known?.refused ||
      known?.status === 404 ||
      known?.status === 410
    ) {
      continue;
    }
    seen.add(licenseUrl);
    requests.push({
      url: licenseUrl,
      identifier,
      // Composed here from the GitHub API base, so it may carry GITHUB_TOKEN.
      ambientGitHubAuth: true,
      // The realm keys the cache per repository, never on the token itself, so
      // an authenticated response cannot be served to an anonymous lookup.
      authRealm: readEnvironmentVariable("GITHUB_TOKEN")
        ? `github-auth:${apiUrl}`
        : undefined,
    });
  }
  if (!requests.length) {
    return;
  }
  const fetched = await prefetchJson(requests);
  for (const [key, value] of fetched) {
    repoLicensePrefetch.set(key, value);
  }
}

/**
 * Discard prefetched repository licences. Tests only.
 */
export function resetRepoLicensePrefetch() {
  repoLicensePrefetch = new Map();
  repoLicenseAnswers.clear();
}

/**
 * Fetch the license for a repository, primarily via the GitHub license API.
 *
 * Resolves the GitHub API license endpoint for the repository URL, deriving an
 * SPDX id from the response (or by scanning the license file content when the
 * API reports `NOASSERTION`). Honours any prefetched response.
 *
 * @param {string} repoUrl Repository URL.
 * @param {object} [repoMetadata] Optional repository metadata.
 * @returns {Promise<{url: string, id?: string, name?: string}|undefined>}
 *   Resolved license object, or undefined when no license can be determined.
 */
export async function getRepoLicense(repoUrl, repoMetadata) {
  if (!repoUrl) {
    return undefined;
  }
  const apiUrl = toGitHubApiUrl(repoUrl, repoMetadata);
  // Perform github lookups
  if (apiUrl && !repoLicenseLookupsPaused()) {
    const licenseUrl = `${apiUrl}/license`;
    // Many components can name one repository, and reading a licence file the
    // API could not classify costs a pass over the whole text per known
    // licence, so each answer is derived once per run.
    if (repoLicenseAnswers.has(licenseUrl)) {
      const known = repoLicenseAnswers.get(licenseUrl);
      return known ? { ...known } : undefined;
    }
    const policy = currentPackagePolicy();
    const identifier = repositoryIdentifier(apiUrl);
    const withheld = findInternalRequest(policy, licenseUrl, identifier);
    if (withheld) {
      policy.recordSuppressed(withheld.ecosystem, "internal-name");
      return undefined;
    }
    const headers = {};
    if (readEnvironmentVariable("GITHUB_TOKEN")) {
      headers["Authorization"] =
        `Bearer ${readEnvironmentVariable("GITHUB_TOKEN")}`;
    }
    try {
      const res =
        prefetchedResponse(repoLicensePrefetch, licenseUrl) ||
        (await gatedGet(licenseUrl, {
          responseType: "json",
          headers,
          identifier,
        }));
      if (res?.body) {
        // The API answered, so earlier failures were not an outage.
        get_repo_license_errors = 0;
        get_repo_license_paused_until = 0;
        const license = res.body.license;
        if (!license) {
          repoLicenseAnswers.set(licenseUrl, undefined);
          return undefined;
        }
        // `spdx_id` is an SPDX id or NOASSERTION. Every component of the
        // repository gets this answer, so nothing else is taken for an id.
        let licenseId = isSpdxLicenseIdLike(license.spdx_id)
          ? license.spdx_id
          : undefined;
        const licObj = {
          url: res.body.html_url,
        };
        if (license.spdx_id === "NOASSERTION") {
          if (res.body.content && typeof res.body.content === "string") {
            const content = Buffer.from(res.body.content, "base64").toString(
              "ascii",
            );
            licenseId =
              content.length <= MAX_GUESSED_REPO_LICENSE_LENGTH
                ? guessLicenseId(content)
                : undefined;
          }
          // If content match fails attempt to find by name
          if (!licenseId && license.name.toLowerCase() !== "other") {
            licenseId = findLicenseId(license.name);
            licObj["name"] = license.name;
          }
        }
        licObj["id"] = licenseId;
        const answer = licObj["id"] || licObj["name"] ? licObj : undefined;
        repoLicenseAnswers.set(licenseUrl, answer);
        if (answer) {
          return { ...answer };
        }
      }
    } catch (err) {
      // Only a failure of the API itself counts towards pausing these
      // lookups: no answer, a server error, or a rejected credential. Any
      // other 4xx is the answer for this one repository (404 for no licence
      // file, 403 or 451 for a blocked repository). The scanned project names
      // the repository, so such an answer must not pause the lookups for other
      // repositories or, in a server, for other scans. A spent quota is a 429,
      // or a 403 with nothing remaining; the request layer pauses
      // api.github.com until the quota resets and says so once, with the
      // GITHUB_TOKEN advice.
      const status = err?.response?.statusCode ?? err?.statusCode;
      if (err?.name === "RequestError" || status === 401 || status >= 500) {
        get_repo_license_errors++;
      }
    }
  }
  return undefined;
}

/**
 * Documents from pkg.go.dev, prefetched by {@link prefetchGoPkgMetadata}.
 *
 * Module state for the same reason as {@link prefetchRepoLicenses}: the two
 * readers are called once per module from six Go parsers, and threading a map
 * through all of them would be a wide change for no gain. A miss means the
 * lookup issues its own request, exactly as before.
 */
let goPkgPrefetch = new Map();

/**
 * Prefetch the pkg.go.dev pages for a list of Go modules.
 *
 * Go was the last ecosystem making one round trip per module with the URL known
 * up front: `getGoPkgLicense` and `getGoPkgVCSUrl` are both called from inside
 * the parsers' loops, so a module list of any size was fetched strictly one at a
 * time. Both pages are HTML, which is why these requests carry
 * `responseType: "text"` and so run on the JS pool rather than through cdxrs.
 *
 * Callers must pass exactly the modules their loop will look up. A superset
 * issues requests the serial path never made; a subset only loses some of the
 * batching.
 *
 * @param {Array<{group?: string, name?: string}>} modules Modules about to be
 *   resolved. Duplicates and entries without a name are fine.
 * @returns {Promise<void>}
 */
export async function prefetchGoPkgMetadata(modules) {
  if (!prefetchEnabled() || !Array.isArray(modules)) {
    return;
  }
  const requests = [];
  const seen = new Set();
  for (const module of modules) {
    if (!module?.name) {
      continue;
    }
    const fullName =
      module.fullName || getGoPkgFullName(module.group, module.name);
    const pkgUrl = getGoPkgUrl(module);
    // A private or internal module is never requested. getGoPkgLicense and
    // getGoPkgVCSUrl apply the same test.
    const identifier = goIdentifier(fullName);
    if (isPrivateGoModule(fullName) || isWithheld(identifier, pkgUrl)) {
      continue;
    }
    // The licence tab and the module page are distinct documents, read by
    // getGoPkgLicense and getGoPkgVCSUrl respectively. Both are requested only
    // when the corresponding flag is on, so the batch mirrors that.
    const wanted = [];
    // A licence notice read on this machine answers the licence tab.
    if (shouldFetchLicense() && !module.licenseKnown) {
      wanted.push(`${pkgUrl}?tab=licenses`);
    }
    // getGoPkgVCSUrl derives github.com and gitlab.com URLs without asking
    // pkg.go.dev, so those modules must not be requested here either.
    if (shouldFetchVCS() && !isDirectlyResolvableGoVCS(module)) {
      wanted.push(pkgUrl);
    }
    for (const url of wanted) {
      if (seen.has(url) || goPkgAnswers.has(url)) {
        continue;
      }
      seen.add(url);
      requests.push({ url, responseType: "text", identifier });
    }
  }
  if (!requests.length) {
    return;
  }
  const fetched = await prefetchJson(requests);
  for (const [key, value] of fetched) {
    goPkgPrefetch.set(key, value);
  }
}

/**
 * Discard prefetched pkg.go.dev documents. Tests only.
 */
export function resetGoPkgPrefetch() {
  goPkgPrefetch = new Map();
}

/**
 * Method to get go pkg license from go.dev site.
 *
 * @param {Object} repoMetadata Repo metadata
 */
export async function getGoPkgLicense(repoMetadata) {
  const group = repoMetadata.group;
  // A private or internal module is never sent to the public site.
  const fullName =
    repoMetadata.fullName ||
    getGoPkgFullName(repoMetadata.group, repoMetadata.name);
  const pkgUrl = `${getGoPkgUrl(repoMetadata)}?tab=licenses`;
  if (!mayAskGoPkg(fullName, pkgUrl)) {
    return undefined;
  }
  const identifier = goIdentifier(fullName);
  if (goPkgAnswers.has(pkgUrl)) {
    return goPkgAnswers.get(pkgUrl);
  }
  try {
    const res =
      prefetchedResponse(goPkgPrefetch, pkgUrl) ||
      (await gatedGet(pkgUrl, { responseType: "text", identifier }));
    if (res?.body) {
      const licenses = extractLicenseText(res.body);
      const licenseIds = licenses.split(", ");
      const licList = [];
      for (const id of licenseIds) {
        if (id.trim().length) {
          const alicense = {};
          if (id.includes(" ")) {
            // go.dev separates a package's licences by newline. The first break
            // ends the licence name, every later one joins another licence.
            let breakCount = 0;
            alicense.name = id
              .trim()
              .replaceAll(/ {2}/g, "")
              .replaceAll("\n", () => (breakCount++ === 0 ? " " : " OR "));
          } else {
            alicense.id = id.trim();
          }
          alicense["url"] = pkgUrl;
          licList.push(alicense);
        }
      }
      goPkgAnswers.set(pkgUrl, licList);
      return licList;
    }
  } catch (_err) {
    return undefined;
  }
  if (modulePathHost(group, "github.com")) {
    return await getRepoLicense(undefined, repoMetadata);
  }
  return undefined;
}

/**
 * Method to get go pkg vcs url from go.dev site.
 *
 * @param {String} group Package group
 * @param {String} name Package name
 * @param {String} [version] Package version, part of the page URL
 */
export async function getGoPkgVCSUrl(group, name, version) {
  const fullName = getGoPkgFullName(group, name);
  if (isDirectlyResolvableGoVCS({ group, name })) {
    return `https://${fullName}`;
  }
  // The versioned page matches the URL the prefetch requested, so a prefetched
  // document is found in the cache.
  const pkgUrl = getGoPkgUrl({ fullName, version });
  // The repository URL of a private module follows from a github.com or
  // gitlab.com path without a request, but pkg.go.dev is never asked.
  if (!mayAskGoPkg(fullName, pkgUrl)) {
    return undefined;
  }
  const identifier = goIdentifier(fullName);
  if (goPkgAnswers.has(pkgUrl)) {
    return goPkgAnswers.get(pkgUrl);
  }
  try {
    const res =
      prefetchedResponse(goPkgPrefetch, pkgUrl) ||
      (await gatedGet(pkgUrl, { responseType: "text", identifier }));
    if (res?.body) {
      const vcs = extractRepoUrl(res.body);
      goPkgAnswers.set(pkgUrl, vcs);
      return vcs;
    }
  } catch (_err) {
    return undefined;
  }
  return undefined;
}

/**
 * Whether a module's repository URL follows from its path alone, needing no
 * pkg.go.dev lookup.
 *
 * @param {Object} pkgMetadata pkg metadata with `group` and/or `name`
 * @returns {boolean} True for github.com and gitlab.com hosted modules
 */
function isDirectlyResolvableGoVCS(pkgMetadata) {
  const fullName =
    pkgMetadata.fullName ||
    getGoPkgFullName(pkgMetadata.group, pkgMetadata.name);
  return (
    modulePathHost(fullName, "github.com") ||
    modulePathHost(fullName, "gitlab.com")
  );
}

/**
 * Method to get go pkg url (go.dev site).
 *
 * The version is part of the URL whenever it is known, so pkg.go.dev answers
 * for the release the project pinned rather than for the latest one.
 *
 * @param {Object} pkgMetadata pkg metadata
 */
function getGoPkgUrl(pkgMetadata) {
  const pkgUrlPrefix = withTrailingSlash(
    readEnvironmentVariable("GO_PKG_URL") || "https://pkg.go.dev/",
  );
  const fullName =
    pkgMetadata.fullName ||
    getGoPkgFullName(pkgMetadata.group, pkgMetadata.name);
  const version = pkgMetadata.version ? `@${pkgMetadata.version}` : "";
  return pkgUrlPrefix + fullName + version;
}

/**
 * A Go module as the package policy asks about it.
 *
 * @param {string} modulePath Full module path
 * @returns {{type: string, namespace: string, name: string}}
 */
function goIdentifier(modulePath = "") {
  const separator = modulePath.lastIndexOf("/");
  return {
    type: "golang",
    namespace: modulePath.slice(0, Math.max(separator, 0)),
    name: modulePath.slice(separator + 1),
  };
}

/**
 * Whether a module is private and must not be sent to pkg.go.dev.
 *
 * `GOPRIVATE`, and `GONOPROXY`/`GONOSUMDB` when they are set, hold
 * comma-separated globs. Like Go's `module.MatchPrefixPatterns`, a glob with N
 * path elements is matched against the first N elements of the module path,
 * so `example.com/org` matches `example.com/org/tool`. Sending a private
 * module to a public site leaks its path, and the site cannot hold it anyway.
 *
 * @param {string} modulePath Full module path
 * @returns {boolean}
 */
function isPrivateGoModule(modulePath) {
  if (!modulePath) {
    return false;
  }
  return ["GOPRIVATE", "GONOPROXY", "GONOSUMDB"].some((name) =>
    (readEnvironmentVariable(name) || "")
      .split(",")
      .some((glob) => matchesGoPrivateGlob(glob, modulePath)),
  );
}

/**
 * Whether a module may be asked about at the pkg.go.dev site cdxgen is
 * configured for. A module GOPRIVATE or one of its siblings names is never
 * asked about, and an internal module only at a trusted site. A refusal by the
 * package policy is recorded.
 *
 * @param {string} modulePath Full module path
 * @param {string} pkgUrl Page URL
 * @returns {boolean}
 */
function mayAskGoPkg(modulePath, pkgUrl) {
  const allowed = currentPackagePolicy().mayLookup(
    goIdentifier(modulePath),
    pkgUrl,
  );
  return allowed && !isPrivateGoModule(modulePath);
}

/**
 * Method to get go pkg full name.
 *
 * @param {String} group Package group
 * @param {String} name Package name
 */
function getGoPkgFullName(group, name) {
  return group && group !== "." && group !== name ? `${group}/${name}` : name;
}

/**
 * Whether crates.io can hold the crate.
 *
 * The Cargo.lock parser records a `cdx:cargo:sourceKind` for every crate whose
 * source is not plain crates.io: the workspace and path crates, the project
 * itself, git crates, and crates an alternate registry serves. Asking crates.io
 * about those attaches a same-named crate's metadata to them, so only a crate
 * crates.io actually serves is looked up.
 *
 * @param {Object} p Package object with the parser's source properties.
 * @returns {boolean}
 */
/**
 * Whether a crate positively came from crates.io: Cargo.lock records a
 * checksum for every registry download, and a recorded `registry` source
 * that is not an alternate registry says so outright. A crate with neither
 * (a Cargo.toml requirement, or a crate without a lockfile) may be one
 * crates.io can serve, but its version cannot be held against crates.io.
 *
 * @param {Object} p Package component
 * @returns {boolean} true with registry evidence
 */
function hasCratesIoEvidence(p) {
  if (p._integrity || (Array.isArray(p.hashes) && p.hashes.length)) {
    return true;
  }
  const props = p.properties || [];
  return (
    props.some(
      (prop) =>
        prop.name === "cdx:cargo:sourceKind" && prop.value === "registry",
    ) &&
    !props.some(
      (prop) =>
        prop.name === "cdx:cargo:alternateRegistry" && prop.value === "true",
    )
  );
}

function canCratesIoServe(p) {
  // The name becomes a path segment of the registry URL.
  if (!isCrateName(p.name)) {
    return false;
  }
  let sourceKind;
  let alternateRegistry = false;
  for (const prop of p.properties || []) {
    if (prop.name === "cdx:cargo:sourceKind") {
      sourceKind = prop.value;
    } else if (prop.name === "cdx:cargo:alternateRegistry") {
      alternateRegistry = prop.value === "true";
    }
  }
  if (!sourceKind) {
    // The public registry is the norm and goes unrecorded.
    return true;
  }
  return sourceKind === "registry" && !alternateRegistry;
}

/**
 * A crate as the package policy asks about it.
 *
 * @param {Object} p Package object.
 * @returns {Object}
 */
function cargoIdentifier(p) {
  return packageIdentifier("cargo", "", p.name, p);
}

/**
 * Method to retrieve metadata for rust packages by querying crates
 *
 * The local Cargo registry is consulted first, because crates.io's crawler
 * policy allows one request per second and a populated `~/.cargo` already
 * holds the license, description, repository, checksum and yanked flag for
 * every crate the build compiled.
 *
 * What it does not hold is publisher identity, so a caller that needs the
 * publisher-drift and release-cadence signals — the predictive audit does —
 * passes `preferLocalCache: false` and takes the slower registry path. That is
 * also the only caller that needs the crate's owners, so the `/owners` request
 * is made for it alone; a caller that takes the registry path for the
 * metadata alone passes `fetchOwners: false` and halves its crates.io
 * requests.
 *
 * Crates a public registry cannot hold are skipped: the project itself, path
 * and git crates, and crates from an alternate registry. See
 * {@link canCratesIoServe}.
 *
 * @param {Array} pkgList Package list
 * @param {Object} [options] Options
 * @param {boolean} [options.preferLocalCache=true] Answer from the local Cargo
 *   registry where it can, and query crates.io only for the rest.
 * @param {boolean} [options.fetchOwners=true] On the registry path, also fetch
 *   the crate's owners listing, a second request per crate.
 */
export async function getCratesMetadata(pkgList, options = {}) {
  const CRATES_URL = withTrailingSlash(
    readEnvironmentVariable("RUST_CRATES_URL") ||
      "https://crates.io/api/v1/crates/",
  );
  const cdepList = [];
  // The local Cargo registry answers first. crates.io allows one request per
  // second, so a populated ~/.cargo turns minutes of waiting into a few file
  // reads; only the crates it cannot account for reach the network.
  const servedLocally = new Set();
  const preferLocalCache = options.preferLocalCache !== false;
  // The owners listing carries no licence, so only a caller that wants the
  // publisher identity behind it pays for the second request.
  const wantsOwners = !preferLocalCache && options.fetchOwners !== false;
  if (preferLocalCache && localCargoMetadataEnabled()) {
    for (const p of pkgList) {
      if (!p?.name || !p?.version || p.version === "workspace") {
        continue;
      }
      // A crate crates.io does not hold, an internal one included, must not
      // take a same-named crate's place in the local registry cache either.
      if (!canCratesIoServe(p)) {
        continue;
      }
      // A crate a caller already filled from its own local source, such as a
      // .crate archive the scan itself read, has nothing left to ask for.
      if (p.license && p.description) {
        servedLocally.add(p);
        continue;
      }
      if (currentPackagePolicy().isInternal(cargoIdentifier(p))) {
        continue;
      }
      if (await applyCargoCacheMetadata(p)) {
        servedLocally.add(p);
      }
    }
    if (DEBUG_MODE && servedLocally.size) {
      console.log(
        `Resolved ${servedLocally.size} of ${pkgList.length} crate(s) from the local Cargo registry.`,
      );
    }
  }
  const needsRegistry = pkgList.filter(
    (p) =>
      p?.name &&
      p?.version &&
      p.version !== "workspace" &&
      canCratesIoServe(p) &&
      !servedLocally.has(p) &&
      currentPackagePolicy().mayLookup(cargoIdentifier(p), CRATES_URL),
  );
  const askable = new Set(needsRegistry);
  // Two URLs per crate — the crate document and, for the caller that wants
  // publisher identity, its owners — fetched for the whole list at once. The
  // `workspace` and source guards below are mirrored here so the batch does
  // not request anything the loop would have skipped.
  const prefetched = await prefetchJson(
    prefetchEnabled()
      ? needsRegistry.flatMap((p) => {
          const crateUrl = CRATES_URL + p.name;
          const identifier = cargoIdentifier(p);
          const crate = { url: crateUrl, identifier };
          return wantsOwners
            ? [crate, { url: `${crateUrl}/owners`, identifier }]
            : [crate];
        })
      : [],
  );
  for (const p of pkgList) {
    try {
      if (!p?.name || !p?.version || p.version === "workspace") {
        cdepList.push(p);
        continue;
      }
      if (!canCratesIoServe(p)) {
        cdepList.push(p);
        continue;
      }
      if (servedLocally.has(p) || !askable.has(p)) {
        cdepList.push(p);
        continue;
      }
      if (DEBUG_MODE) {
        console.log(`Querying crates.io for ${p.name}@${p.version}`);
      }
      const crateUrl = CRATES_URL + p.name;
      // A prefetch miss falls back to a direct request, which must queue
      // behind the same crates.io gate the batch pool uses: the registry
      // allows one request per second and does not care which code path in
      // this process issued it.
      const identifier = cargoIdentifier(p);
      const res =
        prefetchedResponse(prefetched, crateUrl) ||
        (await gatedGet(crateUrl, { responseType: "json", identifier }));
      let ownersRes;
      if (wantsOwners) {
        try {
          const ownersUrl = `${crateUrl}/owners`;
          ownersRes =
            prefetchedResponse(prefetched, ownersUrl) ||
            (await gatedGet(ownersUrl, { responseType: "json", identifier }));
        } catch (_err) {
          ownersRes = undefined;
        }
      }
      // A crate whose version crates.io does not list was not published
      // there: a path or git crate, or one from another registry, that
      // shares a crates.io name. Nothing in that document describes it.
      const versionToUse = res?.body?.versions?.find(
        (aversion) => aversion.num === p.version,
      );
      if (!versionToUse) {
        if (DEBUG_MODE) {
          console.log(
            `crates.io has no version ${p.version} of ${p.name}; leaving it unchanged.`,
          );
        }
        // The crate came from crates.io (a lockfile checksum or a recorded
        // registry source), the document loaded, and the version is not in
        // it: it was never published or was removed. A Cargo.toml version is
        // a requirement, not a release, and says nothing either way. Nothing
        // else is taken from a document that describes other versions.
        if (Array.isArray(res?.body?.versions) && hasCratesIoEvidence(p)) {
          p.properties = p.properties || [];
          p.properties.push(
            { name: "cdx:cargo:versionMissing", value: "true" },
            {
              name: "cdx:cargo:versionCount",
              value: String(res.body.versions.length),
            },
          );
        }
        cdepList.push(p);
        continue;
      }
      const body = res.body.crate;
      p.description = body.description;
      if (versionToUse?.license) {
        p.license = versionToUse.license;
      }
      if (body.repository) {
        p.repository = { url: body.repository };
      }
      if (body.homepage && body.homepage !== body.repository) {
        p.homepage = { url: body.homepage };
      }
      if (!p._integrity && versionToUse.checksum) {
        p._integrity = normalizeCargoIntegrity(versionToUse.checksum);
      }
      if (!p.properties) {
        p.properties = [];
      }
      p.properties.push({
        name: "cdx:cargo:crate_id",
        value: `${versionToUse.id}`,
      });
      if (versionToUse.rust_version) {
        p.properties.push({
          name: "cdx:cargo:rust_version",
          value: `${versionToUse.rust_version}`,
        });
      }
      p.properties.push({
        name: "cdx:cargo:latest_version",
        value: body.newest_version,
      });
      p.distribution = { url: `https://crates.io${versionToUse.dl_path}` };
      if (versionToUse.features && Object.keys(versionToUse.features).length) {
        p.properties.push({
          name: "cdx:cargo:features",
          value: JSON.stringify(versionToUse.features),
        });
      }
      p.properties = p.properties.concat(
        collectCargoRegistryProvenanceProperties(
          res?.body,
          versionToUse?.num || p.version,
          ownersRes?.body,
        ),
      );
      cdepList.push(p);
    } catch (_err) {
      cdepList.push(p);
    }
  }
  return cdepList;
}

/**
 * Apply the local Cargo registry's view of a crate to its component.
 *
 * Returns whether the component is complete enough to skip crates.io. The bar
 * is the license: `getCratesMetadata` runs only under `FETCH_LICENSE`, so a
 * crate whose license the local registry cannot name has not answered the
 * question that was asked and still needs the network. That happens when the
 * index knows a version but Cargo never extracted its sources — a crate the
 * lockfile pins but the build never compiled.
 *
 * Publisher identity has no local equivalent, so a component served from here
 * carries the publish time and yanked flag but none of the publisher-drift
 * properties; `cdx:cargo:metadataSource` records which it was.
 *
 * @param {Object} p Package component to enrich in place.
 * @returns {boolean} true when crates.io can be skipped for this crate.
 */
async function applyCargoCacheMetadata(p) {
  const local = await readCargoCacheMetadata(p.name, p.version);
  if (!local?.license && !local?.licenses) {
    return false;
  }
  if (local.license) {
    p.license = local.license;
  }
  if (local.licenses && !p.licenses) {
    p.licenses = structuredClone(local.licenses);
  }
  if (local.description) {
    p.description = local.description;
  }
  if (local.repository) {
    p.repository = { url: local.repository };
  }
  if (local.homepage && local.homepage !== local.repository) {
    p.homepage = { url: local.homepage };
  }
  if (!p._integrity && local.checksum) {
    p._integrity = normalizeCargoIntegrity(local.checksum);
  }
  if (!p.properties) {
    p.properties = [];
  }
  p.properties.push({
    name: "cdx:cargo:metadataSource",
    value: "local-registry",
  });
  if (local.rustVersion) {
    p.properties.push({
      name: "cdx:cargo:rust_version",
      value: local.rustVersion,
    });
  }
  if (local.latestVersion) {
    p.properties.push({
      name: "cdx:cargo:latest_version",
      value: local.latestVersion,
    });
  }
  if (typeof local.yanked === "boolean") {
    p.properties.push({
      name: "cdx:cargo:yanked",
      value: String(local.yanked),
    });
  }
  if (local.publishTime) {
    p.properties.push({
      name: "cdx:cargo:publishTime",
      value: local.publishTime,
    });
  }
  if (local.features && Object.keys(local.features).length) {
    p.properties.push({
      name: "cdx:cargo:features",
      value: JSON.stringify(local.features),
    });
  }
  // The download path is a documented, stable URL shape rather than something
  // the API had to tell us, so it costs no request to state it. It is not
  // stated for an internal crate, since opening it would name it to crates.io.
  if (!currentPackagePolicy().isInternal(cargoIdentifier(p))) {
    p.distribution = {
      url: `https://crates.io/api/v1/crates/${p.name}/${p.version}/download`,
    };
  }
  return true;
}

// pub.dev also answers under its old name, which lockfiles written before
// Dart 2.19 record for every hosted package.
const PUB_DEV_HOSTS = new Set(["pub.dev", "pub.dartlang.org"]);

/**
 * The registry a hosted Dart package records, or undefined when that is
 * pub.dev or the registry cdxgen is configured to ask.
 *
 * @param {Object} p Package object with the pubspec.lock properties.
 * @param {string} pubDevUrl The registry cdxgen asks by default.
 * @returns {string|undefined}
 */
function pubHostedRegistry(p, pubDevUrl) {
  const registry = p.properties?.find(
    (prop) => prop.name === "cdx:pub:registry" && prop.value,
  )?.value;
  const host = parseUrl(registry)?.host;
  if (!host || PUB_DEV_HOSTS.has(host) || host === parseUrl(pubDevUrl)?.host) {
    return undefined;
  }
  return registry;
}

/**
 * Method to retrieve metadata for dart packages by querying pub.dev
 *
 * A hosted package whose lockfile names another registry is looked up there;
 * the score endpoint that carries the licence tag is pub.dev's, so a private
 * registry is asked only for the package document. In secure mode cdxgen does
 * not contact a registry the scanned project names, so such a package is not
 * looked up at all.
 *
 * @param {Array} pkgList Package list
 * @param {Object} [options] Options
 * @param {boolean} [options.secureMode] Whether secure mode is on. Defaults to
 *   the process-wide setting.
 */
export async function getDartMetadata(pkgList, options = {}) {
  const PUB_DEV_URL =
    readEnvironmentVariable("PUB_DEV_URL") || "https://pub.dev";
  const secureMode = options.secureMode ?? isSecureMode;
  const PUB_LICENSE_REGEX = /^license:/i;
  const OPTIONS = {
    responseType: "json",
    headers: {
      Accept: PUB_ACCEPT,
    },
  };
  const apiBase = (url) => (url.endsWith("/") ? url.slice(0, -1) : url);

  const cdepList = [];
  // Where each package is asked, decided once so the batch and the loop agree.
  // pub.dev needs the package document and its score document; both carry the
  // vendor Accept header, which is part of the cache key on the Rust side. A
  // package hosted elsewhere is asked only for its package document.
  const lookups = new Map();
  for (const p of pkgList) {
    const registry = pubHostedRegistry(p, PUB_DEV_URL);
    if (registry && secureMode) {
      continue;
    }
    // The name and version are lockfile text, and the URL is theirs to extend.
    if (!isPubPackageName(p.name) || !isPlainPathSegment(p.version)) {
      continue;
    }
    const identifier = packageIdentifier("pub", "", p.name, p);
    if (
      !currentPackagePolicy().mayLookup(identifier, registry || PUB_DEV_URL)
    ) {
      continue;
    }
    lookups.set(p, {
      registry,
      identifier,
      url: `${apiBase(registry || PUB_DEV_URL)}/api/packages/${p.name}/versions/${p.version}`,
    });
  }
  const prefetched = await prefetchJson(
    prefetchEnabled()
      ? [...lookups.values()].flatMap(({ registry, identifier, url }) => {
          const document = { url, accept: PUB_ACCEPT, identifier };
          return registry
            ? [document]
            : [document, { ...document, url: `${url}/score` }];
        })
      : [],
  );
  for (const p of pkgList) {
    const lookup = lookups.get(p);
    if (!lookup) {
      cdepList.push(p);
      continue;
    }
    try {
      const { registry, identifier, url: PUB_PACKAGE_URL } = lookup;
      if (DEBUG_MODE) {
        console.log(`Querying ${registry || PUB_DEV_URL} for ${p.name}`);
      }
      const res =
        prefetchedResponse(prefetched, PUB_PACKAGE_URL) ||
        (await gatedGet(PUB_PACKAGE_URL, { ...OPTIONS, identifier }));
      if (res?.body) {
        const pubspec = res.body.pubspec;
        p.description = pubspec.description;
        if (pubspec.repository) {
          p.repository = { url: pubspec.repository };
        }
        if (pubspec.homepage) {
          p.homepage = { url: pubspec.homepage };
        }
        if (!registry) {
          const PUB_PACKAGE_SCORE_URL = `${PUB_PACKAGE_URL}/score`;
          const score =
            prefetchedResponse(prefetched, PUB_PACKAGE_SCORE_URL) ||
            (await gatedGet(PUB_PACKAGE_SCORE_URL, {
              ...OPTIONS,
              identifier,
            }));
          if (score?.body) {
            const tags = score.body.tags;
            const license = tags.find((tag) => PUB_LICENSE_REGEX.test(tag));
            if (license) {
              p.license = spdxLicenses.find(
                (spdxLicense) =>
                  spdxLicense.toLowerCase() ===
                  license.replace(PUB_LICENSE_REGEX, "").toLowerCase(),
              );
            }
          }
        }
        cdepList.push(p);
      }
    } catch (_err) {
      cdepList.push(p);
    }
  }
  return cdepList;
}

/**
 * Normalize a Cargo checksum/integrity string into canonical hex-prefixed form.
 *
 * Accepts an existing `sha256-`/`sha384-` prefixed digest (validating the hex
 * length) or a bare hex digest, returning `<algo>-<digest>`. Returns undefined
 * for non-string or unrecognized inputs.
 *
 * @param {string} integrity Raw checksum string from a Cargo.lock or registry.
 * @returns {string|undefined} Canonical `algo-digest` integrity, or undefined.
 */
export function normalizeCargoIntegrity(integrity) {
  if (typeof integrity !== "string") {
    return undefined;
  }
  const normalizedIntegrity = integrity.trim().toLowerCase();
  const prefixedMatch = /^(sha256|sha384)-(?<digest>[a-f0-9]+)$/i.exec(
    normalizedIntegrity,
  );
  if (prefixedMatch?.groups?.digest) {
    const algorithm = prefixedMatch[1].toLowerCase();
    const digest = prefixedMatch.groups.digest;
    const expectedDigestLength = algorithm === "sha384" ? 96 : 64;
    if (digest.length === expectedDigestLength) {
      return `${algorithm}-${digest}`;
    }
    return undefined;
  }
  if (!/^[a-f0-9]+$/i.test(normalizedIntegrity)) {
    return undefined;
  }
  if (normalizedIntegrity.length === 64) {
    return `sha256-${normalizedIntegrity}`;
  }
  if (normalizedIntegrity.length === 96) {
    return `sha384-${normalizedIntegrity}`;
  }
  return undefined;
}

/** Largest POM read from beside a jar. */
const MAX_SIBLING_POM_BYTES = 16 * 1024 * 1024;

/**
 * The POM stored next to a jar, as in the Maven repository layout.
 *
 * @param {string} jarPath Path to a jar.
 * @param {string} [scanRoot] Directory the POM must resolve inside; the
 *   directory of the jar when not given.
 * @returns {string|undefined} Path to `<name>.pom` when it may be read.
 */
function siblingPomFile(jarPath, scanRoot) {
  if (!jarPath?.endsWith(".jar")) {
    return undefined;
  }
  const pomPath = `${jarPath.slice(0, -".jar".length)}.pom`;
  return isScanFile(pomPath, scanRoot) ? pomPath : undefined;
}

/**
 * Read the groupId, artifactId and version a POM declares, inheriting the
 * groupId and version from its parent element when they are omitted.
 *
 * @param {string} pomPath Path to a POM.
 * @param {string} [scanRoot] Directory the POM must resolve inside.
 * @returns {{groupId: string, artifactId: string, version: string}|undefined}
 */
function readPomCoordinates(pomPath, scanRoot) {
  try {
    const pomData = parsePomXml(
      readScanFile(pomPath, MAX_SIBLING_POM_BYTES, scanRoot)?.toString("utf-8"),
    );
    if (pomData?.groupId && pomData.artifactId && pomData.version) {
      return {
        groupId: pomData.groupId,
        artifactId: pomData.artifactId,
        version: pomData.version,
      };
    }
  } catch (_err) {
    // An unreadable POM contributes nothing.
  }
  return undefined;
}

/**
 * Whether a directory lies inside cdxgen's temp directory or the OS temp
 * directory. Cleanup in {@link extractJarArchive} is limited to such paths.
 *
 * @param {string} dir Directory to check.
 * @returns {boolean}
 */
function isInsideTmpDir(dir) {
  if (!dir) {
    return false;
  }
  return [getTmpDir(), tmpdir()].some((root) => {
    const rel = relative(resolve(root), resolve(dir));
    return !!rel && !rel.startsWith("..") && !isAbsolute(rel);
  });
}

// The first part of a Maven version, and the qualifiers that can follow it after
// a hyphen, as in `1.0-beta-2` and `1.0-20240102.030405-6`.
const VERSION_START = /^\d[\w.+]*$/;
const VERSION_QUALIFIER =
  /^(?:alpha|beta|milestone|m|rc|cr|pre|ea|b|snapshot|final|release|ga|sp|jre|android|incubating|redhat|jdk)(?:\.?\d+(?:\.\d+)*)?$/i;
const QUALIFIER_NUMBER = /^\d+(?:\.\d+)*$/;
const SNAPSHOT_TIME = /^\d{8}\.\d{6}$/;

/**
 * Whether the parts of a file name after the first part of a version are all
 * qualifiers of that version.
 *
 * @param {string[]} parts Parts between the hyphens
 * @returns {boolean}
 */
function areVersionQualifiers(parts) {
  let numberAllowed = false;
  for (let i = 0; i < parts.length; i++) {
    if (VERSION_QUALIFIER.test(parts[i])) {
      numberAllowed = true;
    } else if (numberAllowed && QUALIFIER_NUMBER.test(parts[i])) {
      // The number of the qualifier before it
    } else if (
      SNAPSHOT_TIME.test(parts[i]) &&
      /^\d+$/.test(parts[i + 1] ?? "")
    ) {
      i++;
    } else {
      return false;
    }
  }
  return true;
}

/**
 * Find the Maven version at the end of a file name, with its qualifiers.
 *
 * @param {string} stem File name without the extension
 * @returns {string|undefined}
 */
export function versionOfFileName(stem) {
  const parts = stem.split("-");
  const start = parts.findIndex(
    (part, i) =>
      i > 0 &&
      VERSION_START.test(part) &&
      areVersionQualifiers(parts.slice(i + 1)),
  );
  return start > 0 ? parts.slice(start).join("-") : undefined;
}

/**
 * Split the file name of an archive into the artifact, version and classifier.
 *
 * @param {string} jarname File name of the archive
 * @param {Object} jarMetadata Parsed manifest, whose version shows where the
 *   classifier of a file name such as `a-1.0-linux-x86_64.jar` starts
 * @returns {{id: string, version: string, classifier?: string}|undefined}
 *   undefined when the name ends in no version
 */
function splitJarName(jarname, jarMetadata) {
  const stem = jarname.replace(/\.[a-z]+$/i, "");
  const versions = [
    jarMetadata["Implementation-Version"],
    jarMetadata["Bundle-Version"],
  ];
  const version =
    versions.find((each) => each && stem.endsWith(`-${each}`)) ||
    versionOfFileName(stem);
  if (version && version.length + 1 < stem.length) {
    return { id: stem.slice(0, -version.length - 1), version };
  }
  for (const version of versions) {
    const at = version ? stem.indexOf(`-${version}-`) : -1;
    if (at > 0) {
      return {
        id: stem.slice(0, at),
        version,
        classifier: stem.slice(at + version.length + 2),
      };
    }
  }
  return undefined;
}

/**
 * The artifact that a manifest title `<group>#<project>;<version>` belongs to.
 * The project is the name inside the Gradle build, which can differ from the
 * published one: `org.elasticsearch#server` is the jar of
 * `org.elasticsearch:elasticsearch`. The file has the published name, unless
 * somebody renamed it, and a Quarkus application puts the group before it.
 *
 * @param {string} group
 * @param {string} project
 * @param {string|undefined} fileId Name of the file, when it has the version
 *   of the title
 * @param {string} stem Name of the file without the extension
 * @returns {string|undefined} undefined when the name is not sure
 */
function nameOfTitledJar(group, project, fileId, stem) {
  const isPublished = (name) => publishersOf(name).includes(group);
  if (fileId === project || stem === project || isPublished(project)) {
    return fileId && isPublished(fileId) ? fileId : project;
  }
  return fileId?.startsWith(`${group}.`)
    ? fileId.slice(group.length + 1)
    : fileId;
}

/**
 * The Maven coordinates that an archive states without a Maven descriptor: in
 * the manifest title the Nebula plugins for Gradle write, or in the file name
 * of a library in a Quarkus application, `<groupId>.<artifactId>-<version>.jar`.
 * The same file name elsewhere can belong to an artifact with dots in its name.
 *
 * @param {Object} jarMetadata Parsed manifest
 * @param {string} jarFile Path of the archive in the scanned tree
 * @returns {{group: string, name: string, version: string, classifier?: string, technique: string}|undefined}
 */
export function statedJarCoordinates(jarMetadata, jarFile) {
  const file = splitJarName(basename(jarFile), jarMetadata);
  const title = /^([\w.-]+)#([\w.-]+);([\w.+-]+)$/.exec(
    jarMetadata["Implementation-Title"] || "",
  );
  const titledName =
    title &&
    (!file || file.version === title[3]) &&
    nameOfTitledJar(
      title[1],
      title[2],
      file?.id,
      basename(jarFile).replace(/\.[a-z]+$/i, ""),
    );
  if (titledName) {
    return {
      group: title[1],
      name: titledName,
      version: title[3],
      classifier: file?.classifier,
      technique: "manifest-analysis",
    };
  }
  const dir = dirname(jarFile);
  if (
    !file ||
    // The rest of a version with an unknown qualifier, as in `-1.5.4.Final-x-1`
    /-\d+\.\d+\.\w/.test(file.id) ||
    !["main", "boot"].includes(basename(dir)) ||
    !safeExistsSync(join(dir, "../../quarkus/quarkus-application.dat"))
  ) {
    return undefined;
  }
  // The artifacts `org.osgi.util.function` and `osgi.annotation` repeat the start
  // or the end of their group, `org.osgi`.
  // No artifact name starts with a digit, as the 13 of `kafka_2.13` would.
  const { id, ...rest } = file;
  const dots = [...id.matchAll(/\./g)].map((dot) => dot.index);
  const at =
    dots.findLast((dot) => id.startsWith(`${id.split(".")[0]}.`, dot + 1)) ??
    dots.find((dot) => {
      const last = id.slice(id.lastIndexOf(".", dot - 1) + 1, dot);
      return id.startsWith(`${last}.`, dot + 1);
    }) ??
    dots.findLast((dot) => /[a-z_]/i.test(id[dot + 1]));
  return at > 0
    ? {
        group: id.slice(0, at),
        name: id.slice(at + 1),
        ...rest,
        technique: "filename",
      }
    : undefined;
}

/**
 * Work out the Maven coordinates of a jar without a Maven descriptor from its
 * manifest, its classes and its file name.
 *
 * @param {Object} jarMetadata Main attributes of the manifest
 * @param {string} jarname File name of the jar
 * @param {{group?: string, name?: string, version?: string, technique?: string}} [known]
 *   Coordinates known so far, which are kept, and how they were found
 * @param {Iterable<string>} [packages] Java packages of the classes in the jar
 * @returns {{group: string|undefined, name: string|undefined, version: string|undefined, classifier: string|undefined, technique: string|undefined, listed: string[], stated: string[]}}
 *   No group when the evidence does not settle it. `listed` and `stated` are the
 *   groups of inferJarGroup that a repository can be asked about
 */
export function inferJarCoordinates(
  jarMetadata,
  jarname,
  known = {},
  packages = [],
) {
  let { version, technique } = known;
  version =
    version ||
    jarMetadata["Bundle-Version"] ||
    jarMetadata["Implementation-Version"] ||
    jarMetadata["Specification-Version"];
  if (version?.includes(" ")) {
    version = version.split(" ")[0];
  }
  // Prefer jar filename to construct name and version
  const file = splitJarName(jarname, jarMetadata);
  let fileId = file?.id;
  const sameParts = fileId?.split(".");
  if (sameParts?.length === 2 && sameParts[0] === sameParts[1]) {
    fileId = sameParts[1];
  }
  // A manifest often adds a build number to the version, writes another
  // separator, or leaves out the last part. When it has another version
  // altogether, as the file `ecj-4.41.jar` of version 3.46.100 does, neither is
  // sure, and only a repository can tell.
  const plain = (text) => `${text.replace(/[-_]/g, ".").toLowerCase()}.`;
  let isVersionSure = true;
  if (file) {
    const own = known.version
      ? known.version
      : jarMetadata["Bundle-Version"] || jarMetadata["Implementation-Version"];
    isVersionSure =
      !/^\d/.test(own || "") ||
      plain(version).startsWith(plain(file.version).slice(0, -1)) ||
      plain(file.version).startsWith(plain(version));
    version = file.version;
    technique = "filename";
  }
  // A file without a version can be called anything. It can have the name of
  // the artifact in its manifest, leave out the name of the product, as the
  // `catalina-ant.jar` of Apache Tomcat does, or be called like the artifact.
  // The name with the product goes first, since it says more, unless the file
  // is named after the product already, as `opentelemetry-javaagent.jar` is.
  const stem = jarname.replace(/\.[a-z]+$/i, "");
  const title = jarMetadata["Implementation-Title"] || "";
  const product = title.slice(title.lastIndexOf(" ") + 1).toLowerCase();
  const names = known.name
    ? [known.name]
    : fileId
      ? [fileId]
      : [
          jarMetadata["Bundle-Name"],
          title,
          ...(stem.toLowerCase().split("-").includes(product)
            ? []
            : [`${product}-${stem}`]),
          stem,
        ].filter((each) => /^[\w.-]+$/.test(each || ""));
  const answers = names.map((name) => ({
    name,
    ...inferJarGroup(name, jarMetadata, packages),
  }));
  const answer =
    answers.find((each) => each.group) ??
    answers.find((each) => each.listed.length) ??
    answers[0];
  let group = known.group || (isVersionSure ? answer?.group : undefined);
  // Groovy moved to the group of Apache with version 4.
  if (/^org\.(?:apache|codehaus)\.groovy$/.test(group)) {
    group =
      Number.parseInt(version, 10) < 4
        ? "org.codehaus.groovy"
        : "org.apache.groovy";
  }
  return {
    group,
    name: answer?.name,
    version,
    classifier: file?.classifier,
    technique: technique ?? "manifest-analysis",
    listed: answer?.listed ?? [],
    stated: answer?.stated ?? [],
  };
}

/**
 * Add the Java packages of the class files in an open archive. Only the entry
 * names are read.
 *
 * @param {object} zip Archive opened with openZip.
 * @param {Set<string>} packages Set the packages are added to.
 */
async function addClassPackages(zip, packages) {
  for (const entry of Object.keys(await zip.entries())) {
    if (entry.endsWith(".class")) {
      addClassPackage(entry, packages);
    }
  }
}

/**
 * Choose the coordinates of a jar from the answers Maven Central gives for its
 * hash. The same file is sometimes published again under other coordinates, so
 * an answer has to agree with the file name in the version or in the name of
 * the artifact. `ecj-4.41.jar` holds `org.eclipse.jdt:ecj:3.46.100`. The answer
 * that agrees best is used, and none when two agree equally well.
 *
 * @param {{numFound: number, docs: Object[]}|undefined} found Search response
 * @param {string} jarname File name of the jar
 * @param {Object} jarMetadata Parsed manifest
 * @returns {{g: string, a: string, v: string}|undefined}
 */
function chooseSearchAnswer(found, jarname, jarMetadata) {
  const docs = found?.docs?.filter((doc) => doc?.g && doc.a && doc.v) ?? [];
  // With more answers than were sent, a better one may be among the rest.
  if (!docs.length || found.numFound > found.docs.length) {
    return undefined;
  }
  const file = splitJarName(jarname, jarMetadata);
  if (!file && docs.length === 1) {
    return docs[0];
  }
  const agreement = (doc) =>
    Math.max(
      (doc.v === file?.version ? 2 : 0) + (doc.a === file?.id ? 1 : 0),
      // The file name can have a classifier after the version.
      splitArtifactFileName(jarname, doc.a, doc.v) ? 2 : 0,
    );
  const best = Math.max(...docs.map(agreement));
  const chosen = docs.filter((doc) => agreement(doc) === best);
  return best > 0 && chosen.length === 1 ? chosen[0] : undefined;
}

/**
 * Add the packages of the jars an unpacked archive carries. The code of an
 * `.aar` is in `classes.jar` and `libs/`, and that of an `.hpi` in
 * `WEB-INF/lib/`.
 *
 * @param {string} workDir Directory the archive was unpacked to.
 * @param {Set<string>} packages Set the packages are added to.
 */
async function addNestedClassPackages(workDir, packages) {
  const nested = [
    join(workDir, "classes.jar"),
    ...getAllFiles(join(workDir, "libs"), "**/*.jar"),
    ...getAllFiles(join(workDir, "WEB-INF", "lib"), "**/*.jar"),
  ];
  for (const jar of nested.filter((each) => safeExistsSync(each))) {
    let zip;
    try {
      zip = await openZip(jar);
      await addClassPackages(zip, packages);
    } catch (_err) {
      if (DEBUG_MODE) {
        console.log(`Unable to list the classes of ${jar}`);
      }
    } finally {
      await closeZip(zip);
    }
  }
}

/**
 * Whether the SHA-1 of an unidentified jar may be sent to Maven Central's
 * search, whose answer would name the jar. Not under the `strict` policy, and
 * not when the jar's file name, its manifest, the packages of its classes or
 * the coordinates read so far name an internal package and the search host is
 * not trusted.
 *
 * @param {string} jarname File name of the jar.
 * @param {string} manifestFile Path its manifest was extracted to.
 * @param {string} [group] groupId known so far.
 * @param {string} [name] artifactId known so far.
 * @param {Set<string>} [packages] Java packages of the classes in the jar.
 * @param {string} [host] Host that would be asked.
 * @returns {boolean}
 */
function mayIdentifyJarBySearch(
  jarname,
  manifestFile,
  group,
  name,
  packages = [],
  host = MAVEN_SEARCH_HOST,
) {
  const policy = currentPackagePolicy();
  if (!policy.active) {
    return true;
  }
  if (policy.level === "strict") {
    policy.recordSuppressed("maven", "strict");
    return false;
  }
  let manifest = {};
  if (safeExistsSync(manifestFile)) {
    manifest = parseJarManifest(
      readFileSync(manifestFile, { encoding: "utf-8" }),
    );
  }
  const stem = jarname.replace(/\.[a-z]ar$/i, "");
  const version = stem.search(/-\d/);
  const fileName = version > 0 ? stem.slice(0, version) : stem;
  const artifact = name || fileName;
  const namespaces = [
    group,
    manifest["Implementation-Vendor-Id"],
    manifest["Bundle-SymbolicName"]?.split(";")[0].trim(),
    manifest["Automatic-Module-Name"],
    fileName,
    ...packages,
  ].filter(Boolean);
  const candidates = [
    { type: "maven", name: fileName },
    { type: "maven", name: artifact },
    ...namespaces.map((namespace) => ({
      type: "maven",
      namespace,
      name: artifact,
    })),
  ];
  const internal = candidates.find((each) => policy.isInternal(each));
  return !internal || policy.mayLookup(internal, `https://${host}/`);
}

/** Longest pause of the search that a scan waits for, to ask once again. */
const MAX_SEARCH_PAUSE_MS = 10 * 1000;
/** Most time that asking again adds to a run. */
const MAX_SEARCH_RETRY_MS = 20 * 1000;
/** Jars the search gave no answer for, by SHA-1 and file name. */
const unansweredJars = new Map();
// Jars that the searches do not know, with what is published under their name
const unknownJars = new Map();
let searchRetryUntil;
let searchFailures = 0;
registerRunReset("ecosystems:maven-search", () => {
  unansweredJars.clear();
  unknownJars.clear();
  searchRetryUntil = undefined;
  searchFailures = 0;
});

/**
 * Find the coordinates of a jar on the network, with few requests to the search
 * of Maven Central, which soon throttles. The repository itself publishes the
 * SHA-1 of each file, so a likely name is checked there first.
 *
 * @param {Object} jar
 * @param {string} jar.sha SHA-1
 * @param {string} jar.jarname File name
 * @param {Object} jar.jarMetadata Main attributes of the manifest
 * @param {Object} [jar.guess] Result of inferJarCoordinates
 * @param {string} jar.archive Path of the archive being read
 * @param {() => boolean} jar.mayAskDepsDev Whether its SHA-1 may be sent there
 * @returns {Promise<{group: string, name: string, version: string, classifier?: string, technique: string, isRebuilt?: boolean}|undefined>}
 */
async function identifyJarOnline({
  sha,
  jarname,
  jarMetadata,
  guess,
  archive,
  mayAskDepsDev,
}) {
  // The same file is often in many archives, and is asked about once.
  const key = `${sha} ${jarname}`;
  const open = unansweredJars.get(key);
  if (open && !open.isAskedAgain) {
    open.archives.add(archive);
    return open.stated;
  }
  const unknownKey = `${key} ${Boolean(guess)}`;
  if (unknownJars.has(unknownKey)) {
    return unknownJars.get(unknownKey);
  }
  const published = await findInRepository(sha, guess, guess?.listed);
  if (published && !published.isRebuilt) {
    rememberJarAnswer(sha, jarname, published);
    return published;
  }
  const answer = await withVersionOfFile(
    sha,
    jarname,
    jarMetadata,
    await searchJar(sha, jarname, jarMetadata),
  );
  if (answer) {
    rememberJarAnswer(sha, jarname, answer);
    return answer;
  }
  if (published) {
    return published;
  }
  // A name that only the jar suggests can be the name of a private package. It
  // is sent only when the metadata of the components is fetched by name anyway.
  const stated = shouldFetchPackageMetadata()
    ? await findInRepository(sha, guess, guess?.stated)
    : undefined;
  if (answer === null && !stated && !isDryRun) {
    unansweredJars.set(`${sha} ${jarname}`, {
      sha,
      jarname,
      jarMetadata,
      archives: new Set(open?.archives).add(archive),
      stated,
      mayAskDepsDev: mayAskDepsDev(),
      isNamed: Boolean(guess?.group && guess.version),
    });
  } else if (stated && !stated.isRebuilt) {
    // Answers kept for the run count as confirmed by the checksum.
    rememberJarAnswer(sha, jarname, stated);
  } else {
    unknownJars.set(unknownKey, stated);
  }
  return stated;
}

// The same file can be published under two versions, of which the search knows
// one. The repository tells whether the version in the file name is the other.
async function withVersionOfFile(sha, jarname, jarMetadata, answer) {
  const file = answer && splitJarName(jarname, jarMetadata);
  if (!file || file.id !== answer.name || file.version === answer.version) {
    return answer;
  }
  const named = await findInRepository(
    sha,
    { name: file.id, version: file.version, classifier: file.classifier },
    [answer.group],
  );
  return named && !named.isRebuilt ? named : answer;
}

function rememberJarAnswer(sha, jarname, answer) {
  unansweredJars.delete(`${sha} ${jarname}`);
  mavenSearchAnswers.set(`${sha} ${jarname}`, answer);
}

/**
 * Look for a jar under each of its possible groups in the Maven repository.
 *
 * @param {string} sha SHA-1 of the jar
 * @param {Object} [guess] Result of inferJarCoordinates
 * @param {string[]} [groups] Groups to ask for
 * @returns {Promise<Object|undefined>} The coordinates whose file has this
 *   SHA-1, or else the only ones that exist there, marked `isRebuilt`
 */
async function findInRepository(sha, guess, groups = []) {
  const { name, version, classifier } = guess ?? {};
  // The parts come from the scanned files and become the path of a URL.
  const isPlain = (part) => /^\w[\w.+-]*$/.test(part) && !part.includes("..");
  if (!isPlain(name || "") || !isPlain(version || "")) {
    return undefined;
  }
  const base = withTrailingSlash(
    mavenCentralFetchUrl() ||
      readEnvironmentVariable("MAVEN_CENTRAL_URL") ||
      "https://repo1.maven.org/maven2/",
  );
  const host = new URL(base).hostname;
  const file = [name, version, classifier].filter(Boolean).join("-");
  const existing = [];
  for (const group of groups) {
    if (
      !isPlain(group) ||
      (classifier && !isPlain(classifier)) ||
      isHostCircuitOpen(host) ||
      isWithheld({ type: "maven", namespace: group, name }, base)
    ) {
      continue;
    }
    const url = `${base}${group.replaceAll(".", "/")}/${name}/${version}/${file}.jar.sha1`;
    try {
      const res = await withHostRateLimit(
        url,
        (gate) =>
          cdxgenAgent.get(url, {
            ...gate,
            responseType: "text",
            retry: { limit: 0 },
            timeout: { request: 5000 },
          }),
        { deferGate: true },
      );
      const found = {
        group,
        name,
        version,
        classifier,
        technique: "hash-comparison",
      };
      const digest = `${res?.body ?? ""}`.trim().slice(0, 40).toLowerCase();
      if (digest === sha) {
        return found;
      }
      if (/^[0-9a-f]{40}$/.test(digest)) {
        existing.push({ ...found, technique: "filename", isRebuilt: true });
      }
    } catch (err) {
      // Most of the names are not there. Any other failure would only repeat.
      if (err?.response?.statusCode !== 404) {
        break;
      }
    }
  }
  return existing.length === 1 ? existing[0] : undefined;
}

/**
 * @param {{g: string, a: string, v: string}|undefined} answer Chosen answer
 * @param {string} jarname File name of the jar
 * @param {string} url Address that gave the answer
 * @returns {Object|undefined} Its coordinates. A public answer that names an
 *   internal package is not applied
 */
function coordinatesOfAnswer(answer, jarname, url) {
  if (
    !answer ||
    isWithheld({ type: "maven", namespace: answer.g, name: answer.a }, url)
  ) {
    return undefined;
  }
  return {
    group: answer.g,
    name: answer.a,
    version: answer.v,
    classifier: splitArtifactFileName(jarname, answer.a, answer.v)?.classifier,
    technique: "hash-comparison",
  };
}

/** Longest that one request to deps.dev may take, with its retries. */
const DEPS_DEV_DEADLINE_MS = 15 * 1000;
/** Longest that one run of cdxrs may take for the requests to deps.dev. */
const DEPS_DEV_BATCH_MS = 2 * 60 * 1000;

/**
 * Ask deps.dev about the jars that the search of Maven Central gave no answer
 * for. All of them go through the batch fetcher, which uses cdxrs or else the
 * pool in JavaScript, and has the limits, the retries and the caches.
 *
 * @param {Object[]} jars Entries of unansweredJars
 * @returns {Promise<Map<Object, Object>>} The coordinates of those it knows
 */
async function askDepsDev(jars) {
  const found = new Map();
  const requests = jars.map(({ sha }) => ({
    url: `https://${DEPS_DEV_HOST}/v3/query?hash.type=SHA1&hash.value=${encodeURIComponent(Buffer.from(sha, "hex").toString("base64"))}`,
    deadlineMs: DEPS_DEV_DEADLINE_MS,
  }));
  const ask = (batch) => prefetchJson(batch, { timeoutMs: DEPS_DEV_BATCH_MS });
  // Where deps.dev cannot be reached, one request is enough to know it.
  const answers = await ask(requests.slice(0, 1));
  const first = answers.get(requests[0]?.url);
  if (!first?.ok && first?.status !== 404) {
    return found;
  }
  for (const [url, entry] of await ask(requests.slice(1))) {
    answers.set(url, entry);
  }
  jars.forEach((jar, n) => {
    const { url } = requests[n];
    const results = answers.get(url)?.body?.results;
    const docs = (Array.isArray(results) ? results : [])
      .map((result) => result?.version?.versionKey)
      .filter(
        (key) =>
          key?.system === "MAVEN" &&
          typeof key.version === "string" &&
          typeof key.name === "string" &&
          /^[^:]+:[^:]+$/.test(key.name),
      )
      .map(({ name, version }) => {
        const [g, a] = name.split(":");
        return { g, a, v: version };
      });
    const answer = coordinatesOfAnswer(
      chooseSearchAnswer(
        { numFound: docs.length, docs },
        jar.jarname,
        jar.jarMetadata,
      ),
      jar.jarname,
      url,
    );
    if (answer) {
      found.set(jar, answer);
    }
  });
  return found;
}

/**
 * Ask the search of Maven Central for the SHA-1 of a jar.
 *
 * @param {string} sha SHA-1 of the jar
 * @param {string} jarname File name of the jar
 * @param {Object} jarMetadata Main attributes of the manifest
 * @returns {Promise<Object|undefined|null>} The coordinates, undefined when it
 *   knows none, and null when it did not answer
 */
async function searchJar(sha, jarname, jarMetadata) {
  if (isHostCircuitOpen(MAVEN_SEARCH_HOST)) {
    return null;
  }
  const searchurl = `https://${MAVEN_SEARCH_HOST}/solrsearch/select?q=1:%22${sha}%22&rows=20&wt=json`;
  try {
    // The search runs on Central's origin rather than its CDN, so it goes
    // through the per-host gate (500 ms, serial). The response cache answers a
    // repeated hash without waiting for that gate.
    const res = await withHostRateLimit(
      searchurl,
      (gate) =>
        cdxgenAgent.get(searchurl, {
          ...gate,
          responseType: "json",
          timeout: {
            lookup: 1000,
            connect: 5000,
            secureConnect: 5000,
            socket: 1000,
            send: 10000,
            response: 1000,
          },
        }),
      { deferGate: true },
    );
    const answer = chooseSearchAnswer(
      res?.body?.response,
      jarname,
      jarMetadata,
    );
    return coordinatesOfAnswer(answer, jarname, searchurl);
  } catch (err) {
    // Classification goes by the response the client attached, not the message:
    // central.sonatype.com answers a throttled client with 404 and a
    // Retry-After header, and a message check would read that as not found.
    const status = err?.response?.statusCode;
    const headers = err?.response?.headers || {};
    // parseRetryAfter also reads rate-limit reset headers, which a host may
    // send with every answer; only Retry-After turns a 404 into a throttle.
    const hasRetryAfter =
      headers["retry-after"] !== undefined ||
      headers["Retry-After"] !== undefined;
    const retryAfterMs = parseRetryAfter(err?.response);
    if (status === 404 && !(hasRetryAfter && retryAfterMs !== null)) {
      return undefined;
    }
    const rateLimited = status === 429 || err?.message?.includes("429");
    if (rateLimited || status === 404) {
      openHostCircuit(MAVEN_SEARCH_HOST, {
        delayMs: retryAfterMs ?? undefined,
        // A short pause that the host asks for is kept as it is.
        minimumMs:
          retryAfterMs > 0 && retryAfterMs <= MAX_SEARCH_PAUSE_MS
            ? retryAfterMs
            : undefined,
        cause: rateLimited
          ? "answered HTTP 429 (rate limited)"
          : "answered HTTP 404 with Retry-After (throttled)",
      });
      return null;
    }
    const unanswered =
      ["RequestError", "TimeoutError"].includes(err?.name) &&
      !err.options?.context?.activityBlocked;
    // One slow answer is no reason to give up, so the first pause is short.
    const isFirst = unanswered && searchFailures++ === 0;
    openHostCircuit(MAVEN_SEARCH_HOST, {
      cause: "did not answer",
      quiet: isFirst || !unanswered,
      ...(isFirst ? { delayMs: 5000, minimumMs: 5000 } : {}),
    });
    return null;
  }
}

/**
 * Ask again about the jars that the search gave no answer for: deps.dev first,
 * and then the search itself, when its pause is short enough to wait for.
 *
 * @returns {Promise<Set<string>>} Archives that hold a jar with a new answer,
 *   which have to be read again
 */
export async function searchUnansweredJars() {
  const answered = new Set();
  const open = [...unansweredJars.values()].filter((jar) => jar.mayAskDepsDev);
  for (const [jar, answer] of open.length ? await askDepsDev(open) : []) {
    rememberJarAnswer(jar.sha, jar.jarname, answer);
    for (const archive of jar.archives) {
      answered.add(archive);
    }
  }
  const pause = hostPauseMs(MAVEN_SEARCH_HOST);
  if (!unansweredJars.size || pause > MAX_SEARCH_PAUSE_MS) {
    return answered;
  }
  searchRetryUntil ??= Date.now() + MAX_SEARCH_RETRY_MS;
  if (Date.now() + pause >= searchRetryUntil) {
    return answered;
  }
  await setTimeoutPromise(pause);
  for (const jar of [...unansweredJars.values()].filter(
    (each) => !each.isAskedAgain,
  )) {
    if (Date.now() >= searchRetryUntil) {
      break;
    }
    jar.isAskedAgain = true;
    const answer = await searchJar(jar.sha, jar.jarname, jar.jarMetadata);
    if (answer === null) {
      break;
    }
    unansweredJars.delete(`${jar.sha} ${jar.jarname}`);
    if (answer) {
      rememberJarAnswer(jar.sha, jar.jarname, answer);
      for (const archive of jar.archives) {
        answered.add(archive);
      }
    }
  }
  return answered;
}

/**
 * Tell once how many jars Maven Central could not be asked about.
 *
 * @returns {void}
 */
export function reportUnconfirmedJars() {
  const jars = [...unansweredJars.values()];
  if (!jars.length) {
    return;
  }
  const named = jars.filter((jar) => jar.isNamed).length;
  console.warn(
    `The search of Maven Central did not answer for ${jars.length} archives: ${named} have a likely name, and ${jars.length - named} are listed as files. Scan again later to have them confirmed by their checksum.`,
  );
  unansweredJars.clear();
  unknownJars.clear();
}

/** Archives of Java code that other archives carry. */
const NESTED_ARCHIVE = /\.(?:ear|hpi|jar|jpi|kar|nar|war)$/i;
/**
 * Applications and bundles of Java servers: enterprise and web applications, the
 * bundles of Apache NiFi and those of Apache Karaf. Each is a zip with jars.
 */
const APPLICATION_ARCHIVE = /\.(ear|kar|nar|war)$/i;
/**
 * What is read from an unpacked archive: its metadata, the archives in it with
 * the POMs beside them, the scripts of a Jenkins plugin, and the file that marks
 * a Quarkus application. Classes are listed from the archive itself. Writing
 * all of them takes minutes for a server with thousands of jars.
 */
const WANTED_ENTRY =
  /^META-INF\/|\.(?:ear|hpi|jar|jpi|kar|nar|pom|war)$|(?:^|\/)quarkus\/quarkus-application\.dat$/i;
const isWantedEntry = (name) => WANTED_ENTRY.test(name);
const isWantedPluginEntry = (name) =>
  isWantedEntry(name) || /\.js$/i.test(name);

/** An ear holds wars, a war holds jars, and a few of those hold jars again. */
const MAX_ARCHIVE_DEPTH = 3;
/** Most archives read out of one archive, at all depths together. */
const MAX_NESTED_ARCHIVES = 5000;

/**
 * List the archives in an open archive that was extracted. node-stream-zip has
 * refused names that lead out of the archive, and the same names were used to
 * extract it.
 *
 * @param {object} zip Archive opened with openZip.
 * @param {string} dir Directory it was extracted to.
 * @param {{location: string, depth: number}} parent The open archive.
 * @returns {Promise<Object[]>} Archives to read, in the order of their names.
 */
async function nestedArchives(zip, dir, parent) {
  return Object.values(await zip.entries())
    .filter((entry) => !entry.isDirectory && NESTED_ARCHIVE.test(entry.name))
    .map(({ name }) => ({
      file: join(dir, name),
      location: `${parent.location}!/${name}`,
      depth: parent.depth + 1,
      isLibrary: isApplicationLibraryEntry(name),
      nested: [],
    }))
    .sort((a, b) => compareCodeUnits(a.location, b.location));
}

/**
 * The Maven coordinates that the manifest of a NiFi bundle states.
 *
 * @param {string} manifestFile Path its manifest was extracted to
 * @returns {{group: (string|undefined), name: (string|undefined), version: (string|undefined)}}
 */
function narCoordinates(manifestFile) {
  const manifest = safeExistsSync(manifestFile)
    ? parseJarManifest(readFileSync(manifestFile, { encoding: "utf-8" }))
    : {};
  return {
    group: manifest["Nar-Group"],
    name: manifest["Nar-Id"],
    version: manifest["Nar-Version"],
  };
}

/**
 * Method to extract a war or ear file, and to list the packages of the
 * archives inside it at any place, such as `executable/winstone.jar` in the
 * war of Jenkins.
 *
 * @param {string} jarFile Path to jar file
 * @param {string} tempDir Temporary directory to use for extraction
 * @param {object} jarNSMapping Jar class names mapping object
 * @param {object[]|null} [embeddedSboms] Collects the graphs of embedded SBOMs
 * @param {string} [scanRoot] Directory being scanned, which a POM beside the
 *   archive must resolve inside; the directory of the archive when not given
 *
 * @return pkgList Package list
 */
export async function extractJarArchive(
  jarFile,
  tempDir,
  jarNSMapping = {},
  embeddedSboms = null,
  scanRoot = undefined,
) {
  const pkgList = [];
  // Maven purls already emitted by this run, so the libraries a shaded
  // archive bundles are not reported once per copy of the archive.
  const emittedMavenPurls = new Set();
  // Archives to read. The list grows while it is read, by the archives found in
  // those before.
  const archives = [];
  // Archives whose Maven coordinates could not be determined. They are still
  // reported, as file components with zero-confidence identity evidence.
  const unresolvedJars = [];
  const fname = basename(jarFile);
  // A POM next to the archive, as in the Maven repository layout, names its
  // coordinates. It is read where it is. The archive itself is always copied
  // into tempDir and extracted there, so nothing is ever written to or removed
  // from the directory being scanned.
  const siblingPom = siblingPomFile(jarFile, scanRoot);
  if (
    !safeExistsSync(join(tempDir, fname)) &&
    safeExistsSync(jarFile) &&
    lstatSync(jarFile).isFile()
  ) {
    // Only copy if the file doesn't exist
    safeCopyFileSync(jarFile, join(tempDir, fname), constants.COPYFILE_FICLONE);
  }
  const outerCopy = join(tempDir, fname);
  const outer = { file: outerCopy, location: jarFile, depth: 0, nested: [] };
  let outerExtracted = false;
  const judgesClasses = currentPackagePolicy().active;
  const outerPackages = new Set();
  // The jars nested in the archive are extracted against its budget too.
  const unzipBudget = createUnzipBudget(outerCopy);
  // So are the SBOMs those jars embed: the size of a document is bounded, the
  // number of jars that carry one is not.
  const archiveBudget = createSbomElementBudget(
    MAX_EMBEDDED_ELEMENTS,
    "from one archive",
  );
  const env = {
    ...process.env,
  };
  // jar command usually would not be available in the PATH for windows
  if (isWin && env.JAVA_HOME) {
    env.PATH = `${env.PATH || env.Path}${_delimiter}${join(
      env.JAVA_HOME,
      "bin",
    )}`;
  }
  if (NESTED_ARCHIVE.test(jarFile)) {
    if (safeExistsSync(outerCopy)) {
      let zip;
      try {
        zip = await openZip(outerCopy);
        const extracted = await safeExtractArchive(
          outerCopy,
          tempDir,
          async () => {
            await extractZipWithinBudget(
              zip,
              outerCopy,
              tempDir,
              unzipBudget,
              /\.[hj]pi$/i.test(jarFile) ? isWantedPluginEntry : isWantedEntry,
            );
          },
        );
        if (!extracted) {
          return pkgList;
        }
        outerExtracted = true;
        await addClassPackages(zip, outerPackages);
        outer.deepDescriptors = await readDeepMavenDescriptors(zip);
        outer.nested = (await nestedArchives(zip, tempDir, outer)).slice(
          0,
          MAX_NESTED_ARCHIVES,
        );
        archives.push(...outer.nested);
      } catch (e) {
        console.log("Unable to extract %s. Skipping.", join(tempDir, fname), e);
        return pkgList;
      } finally {
        await closeZip(zip);
      }
    }
  }
  archives.push(outer);
  if (safeExistsSync(outerCopy)) {
    for (const archive of archives) {
      const { file: jf, location: srcFile } = archive;
      // If the jar file doesn't exist at the point of use, skip it
      if (!safeExistsSync(jf)) {
        if (DEBUG_MODE) {
          console.log("%s %s is not a readable file.", jf, jarFile);
        }
        continue;
      }
      const jarname = basename(jf);
      // Ignore test, sources and javadoc jars: none of them is a runtime
      // component, and identifying them only costs lookups.
      if (
        jarname.endsWith("-tests.jar") ||
        jarname.endsWith("-test-sources.jar") ||
        isDocumentationJar(jarname)
      ) {
        if (DEBUG_MODE) {
          console.log(`Skipping tests jar ${jarname}`);
        }
        continue;
      }
      const isOuterArchive = archive === outer;
      // The outer archive is already extracted into tempDir. Every nested
      // archive gets a directory of its own, so the META-INF of the war or of
      // a previously read jar can never be mistaken for this jar's.
      const reuseOuter = isOuterArchive && outerExtracted;
      const workDir = reuseOuter
        ? tempDir
        : safeMkdtempSync(join(tempDir, "nested-"));
      const manifestDir = join(workDir, "META-INF");
      const manifestFile = join(manifestDir, "MANIFEST.MF");
      const mavenDir = join(manifestDir, "maven");
      let jarResult = {
        status: 1,
      };
      const packages = reuseOuter ? outerPackages : new Set();
      if (reuseOuter) {
        jarResult = { status: 0 };
      } else if (workDir) {
        // Unzip natively
        let zip;
        try {
          zip = await openZip(jf);
          const extracted = await safeExtractArchive(jf, workDir, async () => {
            await extractZipWithinBudget(
              zip,
              jf,
              workDir,
              unzipBudget,
              isWantedEntry,
            );
          });
          jarResult = { status: extracted ? 0 : 1 };
          if (extracted) {
            await addClassPackages(zip, packages);
            archive.deepDescriptors = await readDeepMavenDescriptors(zip);
          }
          // The code of an aar is in a jar without a name of its own.
          if (
            extracted &&
            archive.depth < MAX_ARCHIVE_DEPTH &&
            !jarname.endsWith(".aar")
          ) {
            archive.nested = (
              await nestedArchives(zip, workDir, archive)
            ).slice(0, Math.max(0, MAX_NESTED_ARCHIVES - archives.length));
            archives.push(...archive.nested);
          }
        } catch (e) {
          if (DEBUG_MODE) {
            console.log("Unable to extract %s. Skipping.", jf, e.message);
          }
          jarResult = { status: 1 };
        } finally {
          await closeZip(zip);
        }
      }
      if (jarResult.status === 0) {
        // A jar that embeds a dependency SBOM under META-INF/sbom (Quarkus
        // with quarkus.cyclonedx.embedded.enabled) describes its own
        // dependencies: merge them in, the way a Maven plugin BOM is merged.
        // The document's metadata is never taken over; only its components
        // and its dependency graph are. A caller that passed a collector array
        // also receives the graph, so the BOM can link it.
        let jarBudget;
        // An application is named by its descriptor only. The manifest and the
        // file name of a war seldom tell its Maven coordinates.
        const isApplication =
          APPLICATION_ARCHIVE.test(jarname) ||
          (jarname.endsWith(".jar") &&
            archive.nested.some((each) => each.isLibrary));
        for (const sbomFile of isApplication
          ? []
          : findEmbeddedSbomFiles(workDir)) {
          const embedded = readEmbeddedSbomFile(sbomFile);
          if (!embedded) {
            if (DEBUG_MODE) {
              console.log(
                "%s carries %s, which is not a CycloneDX JSON object. Skipping.",
                jarname,
                sbomFile,
              );
            }
            continue;
          }
          if (
            !chargeSbomElementBudgets(
              embedded,
              [
                archiveBudget,
                (jarBudget ??= createSbomElementBudget(
                  MAX_EMBEDDED_ELEMENTS_PER_PACKAGE,
                  "from one jar",
                )),
              ],
              `${jarname}!${basename(sbomFile)}`,
            )
          ) {
            continue;
          }
          if (DEBUG_MODE) {
            console.log(
              "Reading %d components from the SBOM embedded in %s.",
              embedded.components.length,
              jarname,
            );
          }
          // Appended one by one: spreading a long list into push() overflows
          // the call stack.
          for (const component of decorateEmbeddedSbomComponents(
            embedded.components,
            srcFile,
            sbomFile,
            jarname,
          )) {
            pkgList.push(component);
          }
          if (embeddedSboms) {
            embeddedSboms.push({
              jarFile: jf,
              dependencies: embedded.dependencies,
            });
          }
        }
        // When maven descriptor is available take group, name and version from pom.properties
        // META-INF/maven/${groupId}/${artifactId}/pom.properties
        // see https://maven.apache.org/shared/maven-archiver/index.html
        const pomProperties = getPomPropertiesFromMavenDir(mavenDir, jarname);
        let group = pomProperties["groupId"];
        let name = pomProperties["artifactId"];
        let version = pomProperties["version"];
        // The jars of one release for several Java versions can share a
        // descriptor: that in `mssql-jdbc-13.6.2.jre11.jar` has 13.6.2, which
        // is not published.
        const javaBuild = /\.jre\d{1,2}(?=\.jar$)/.exec(jarname)?.[0];
        if (javaBuild && jarname === `${name}-${version}${javaBuild}.jar`) {
          version += javaBuild;
        }
        let confidence = 0.5;
        let technique = "manifest-analysis";
        let classifier;
        // A POM stored next to the archive names the same coordinates.
        const identityPom = isOuterArchive ? siblingPom : siblingPomFile(jf);
        if ((!group || !name || !version) && identityPom) {
          const pomData = readPomCoordinates(
            identityPom,
            isOuterArchive ? scanRoot : undefined,
          );
          if (pomData) {
            group = pomData.groupId;
            name = pomData.artifactId;
            version = pomData.version;
          }
        }
        // A jar inside a local Maven repository or Gradle cache is named by
        // where it sits.
        if ((!group || !name || !version) && isOuterArchive) {
          const coordinates = inferMavenCoordinatesFromPath(jarFile);
          if (coordinates?.extension === "jar") {
            group = coordinates.group;
            name = coordinates.name;
            version = coordinates.version;
            classifier = coordinates.classifier;
            technique = "filename";
          }
        }
        if (/\.nar$/i.test(jarname) && (!group || !name || !version)) {
          ({ group, name, version } = narCoordinates(manifestFile));
        }
        if (isApplication && (!group || !name || !version)) {
          removeExtracted(workDir, tempDir, archive.nested.length > 0);
          continue;
        }
        if (judgesClasses && /\.(?:aar|hpi|jpi)$/i.test(jarname)) {
          await addNestedClassPackages(workDir, packages);
        }
        let jarMetadata = {};
        if ((!group || !name || !version) && safeExistsSync(manifestFile)) {
          jarMetadata = parseJarManifest(
            readFileSync(manifestFile, { encoding: "utf-8" }),
          );
        }
        // What the archive states needs no lookup, so the answer is the same
        // with and without a network.
        if (!group || !name || !version) {
          const stated =
            statedJarCoordinates(jarMetadata, isOuterArchive ? jarFile : jf) ??
            (isOuterArchive
              ? jarCoordinatesFromLayout(jarFile, jarMetadata, packages)
              : undefined);
          if (stated) {
            ({ group, name, version, classifier, technique } = stated);
          }
        }
        // A jar that was copied out of a local cache is known by its SHA-1,
        // which answers what the Maven Central search would be asked.
        let sha;
        if (!group || !name || !version) {
          sha = await checksumFile("sha1", jf);
          // The paths of an image overlap, and a jar keeps its name there even
          // when Maven Central stops answering in between.
          let indexed = mavenSearchAnswers.get(`${sha} ${jarname}`);
          if (!indexed) {
            indexed = findMavenCoordinatesBySha1(sha);
            if (
              indexed &&
              SEARCH_MAVEN_ORG &&
              mayIdentifyJarBySearch(
                jarname,
                manifestFile,
                indexed.group,
                indexed.name,
                packages,
              )
            ) {
              indexed = await withVersionOfFile(
                sha,
                jarname,
                jarMetadata,
                indexed,
              );
              rememberJarAnswer(sha, jarname, indexed);
            }
          }
          if (indexed) {
            group = indexed.group;
            name = indexed.name;
            version = indexed.version;
            classifier = indexed.classifier;
            technique = "hash-comparison";
          }
        }
        // The name of any other file in an archive, such as a resource of a
        // test, tells nothing unless it has a version.
        const mayGuess =
          isOuterArchive ||
          archive.isLibrary ||
          splitJarName(jarname, jarMetadata);
        if (!group || !name || !version) {
          const guess = mayGuess
            ? inferJarCoordinates(
                jarMetadata,
                jarname,
                { group, name, version, technique },
                packages,
              )
            : undefined;
          const confirmed =
            SEARCH_MAVEN_ORG &&
            mayIdentifyJarBySearch(jarname, manifestFile, group, name, packages)
              ? await identifyJarOnline({
                  sha,
                  jarname,
                  jarMetadata,
                  guess,
                  archive: jarFile,
                  // Who trusts the search with an internal package has not
                  // named deps.dev.
                  mayAskDepsDev: () =>
                    mayIdentifyJarBySearch(
                      jarname,
                      manifestFile,
                      group,
                      name,
                      packages,
                      DEPS_DEV_HOST,
                    ),
                })
              : undefined;
          if (confirmed) {
            ({ group, name, version, classifier, technique } = confirmed);
            // The version is published, but this file was built again.
            confidence = confirmed.isRebuilt ? 0.3 : confidence;
          } else if (guess?.group && guess.name && guess.version) {
            confidence = 0.3;
            ({ group, name, version, technique } = guess);
          }
        }
        // A name without a group would be read as the name of another artifact.
        if (group && name && version) {
          const properties = [
            {
              name: "internal:SrcFile",
              value: srcFile,
            },
          ];
          const qualifiers = {
            type: APPLICATION_ARCHIVE.exec(jarname)?.[1].toLowerCase() ?? "jar",
          };
          if (classifier) {
            qualifiers.classifier = classifier;
          }
          const purl = build({
            type: "maven",
            namespace: group || null,
            name: name,
            version: version || null,
            qualifiers,
          });
          let namespaceValues;
          let namespaceList;
          if (jarNSMapping?.[purl]?.namespaces) {
            namespaceList = jarNSMapping[purl].namespaces;
            namespaceValues = namespaceList.join("\n");
            properties.push({
              name: "internal:Namespaces",
              value: namespaceValues,
            });
          } else if (/\.jar$/i.test(jf)) {
            // Only the class names are wanted. collectJarNS would also search
            // the extraction directory for a POM, once for every nested jar.
            const jarClasses = await getJarClasses(jf);
            if (jarClasses.length) {
              namespaceList = jarClasses;
              namespaceValues = namespaceList.join("\n");
              properties.push({
                name: "internal:Namespaces",
                value: namespaceValues,
              });
            }
          }
          // Are there any shaded classes
          if (
            namespaceValues?.includes(".shaded.") ||
            namespaceValues?.includes(".thirdparty.com.")
          ) {
            properties.push({
              name: "cdx:maven:shaded",
              value: "true",
            });
            confidence = 0;
            const unshadedNS = new Set();
            for (const ans of namespaceList) {
              let tmpns;
              if (ans.includes(".shaded.")) {
                tmpns = ans.split(".shaded.").pop();
              } else if (ans.includes(".thirdparty.")) {
                tmpns = ans.split(".thirdparty.").pop();
              }
              if (tmpns?.search("[.]") > 3) {
                unshadedNS.add(tmpns.split("$")[0]);
              }
            }
            if (unshadedNS.size) {
              properties.push({
                name: "cdx:maven:unshadedNamespaces",
                value: Array.from(unshadedNS).join("\n"),
              });
            }
          }
          const apkg = {
            group: group || "",
            name: name || "",
            version,
            purl,
            evidence: {
              identity: {
                field: "purl",
                confidence: confidence,
                methods: [
                  {
                    technique: technique,
                    confidence: confidence,
                    value: jarname,
                  },
                ],
              },
            },
            properties,
          };
          // The jar carries its own Maven descriptor, which holds the
          // description and licence no remote lookup is needed for, and a
          // manifest licence for the jars whose POM declares none.
          const descriptor = readEmbeddedMavenDescriptor(mavenDir, jarname);
          if (descriptor?.pomXml) {
            try {
              applyPomMetadata(
                apkg,
                xml2js(descriptor.pomXml, POM_XML_OPTIONS).project,
                descriptor.pomXml,
              );
            } catch (_err) {
              // An unparseable embedded POM contributes nothing.
            }
          }
          if (!hasMavenLicense(apkg)) {
            let manifestText;
            try {
              manifestText =
                safeExistsSync(manifestFile) &&
                statSync(manifestFile).size <= 256 * 1024
                  ? readFileSync(manifestFile, { encoding: "utf-8" })
                  : undefined;
            } catch (_err) {
              manifestText = undefined;
            }
            applyManifestLicenses(
              apkg,
              parseManifestLicenseList(
                parseJarManifest(manifestText)["Bundle-License"],
              ),
            );
          }
          pkgList.push(apkg);
          emittedMavenPurls.add(purl);
        } else {
          unresolvedJars.push(archive);
          if (DEBUG_MODE) {
            console.log("No coordinates found for %s", srcFile);
          }
        }
        // maven-shade-plugin keeps the pom.properties of every library folded
        // into the archive. Report each embedded library that is not the jar
        // itself, so an uber-JAR does not hide its dependencies.
        const embeddedDescriptors = [
          ...getEmbeddedMavenDescriptors(mavenDir, jarname),
          ...(archive.deepDescriptors ?? []),
        ];
        for (const descriptor of embeddedDescriptors) {
          const {
            groupId,
            artifactId,
            version: shadedVersion,
          } = descriptor.properties;
          const shadedPurl = build({
            type: "maven",
            namespace: groupId,
            name: artifactId,
            version: shadedVersion,
            qualifiers: { type: "jar" },
          });
          if (!shadedPurl || emittedMavenPurls.has(shadedPurl)) {
            continue;
          }
          emittedMavenPurls.add(shadedPurl);
          pkgList.push({
            group: groupId,
            name: artifactId,
            version: shadedVersion,
            purl: shadedPurl,
            evidence: {
              identity: {
                field: "purl",
                confidence: 0.5,
                methods: [
                  {
                    technique: "manifest-analysis",
                    confidence: 0.5,
                    value: jarname,
                  },
                ],
              },
            },
            properties: [
              {
                name: "internal:SrcFile",
                value: srcFile,
              },
              {
                // cdx:maven:shaded marks a jar that contains relocated
                // classes. This library is the one folded in, so it names
                // the archive that carries it instead.
                name: "cdx:maven:shadedInto",
                value: jarname,
              },
            ],
          });
        }
      }
      removeExtracted(workDir, tempDir, archive.nested.length > 0);
    } // for
  } // if
  if (unresolvedJars.length) {
    // An archive without readable Maven coordinates is still a real file in the
    // artifact. Reporting it as a file component keeps it in the inventory,
    // while zero-confidence identity evidence records that only its name and
    // hashes are known — the same treatment unpackaged executables and shared
    // libraries get.
    pkgList.push(...(await unresolvedJarComponents(unresolvedJars)));
    thoughtLog(
      `I couldn't read Maven coordinates for ${unresolvedJars.length} archive(s) under ${basename(jarFile)}, so I recorded them as files with their hashes instead of dropping them.`,
    );
  }
  return pkgList;
}

/**
 * Remove what was extracted from one archive. Only directories made for the
 * extraction are removed. A caller's tempDir is never the scanned directory,
 * but the check keeps it that way should a caller ever pass one.
 *
 * @param {string} workDir Directory the archive was extracted to
 * @param {string} tempDir Directory of the caller, which removes it
 * @param {boolean} isNeeded Whether archives in it are still to be read. They
 *   are removed together with tempDir
 */
function removeExtracted(workDir, tempDir, isNeeded) {
  const target = workDir === tempDir ? join(tempDir, "META-INF") : workDir;
  try {
    if (!isNeeded && isInsideTmpDir(workDir) && safeExistsSync(target)) {
      safeRmSync(target, { recursive: true, force: true });
    }
  } catch (_err) {
    // ignore cleanup errors
  }
}

/**
 * Build file components for archives whose Maven coordinates could not be
 * determined.
 *
 * @param {{file: string, location: string}[]} unresolvedJars The archives on
 *   disk and where they are in the scanned tree
 * @returns {Promise<object[]>} File components with zero-confidence identity
 */
async function unresolvedJarComponents(unresolvedJars) {
  const hashResults = await mapWithConcurrency(unresolvedJars, ({ file }) =>
    multiChecksumFile(["md5", "sha1", "sha256"], file)
      .then((hashValues) => [
        { alg: "MD5", content: hashValues.md5 },
        { alg: "SHA-1", content: hashValues.sha1 },
        { alg: "SHA-256", content: hashValues.sha256 },
      ])
      .catch(() => undefined),
  );
  const components = [];
  for (let i = 0; i < unresolvedJars.length; i++) {
    const { file, location: srcFile } = unresolvedJars[i];
    const name = basename(file);
    // The purl carries the name only. The archive is reached through a
    // temporary extraction directory whose name changes every run, and postgen
    // rewrites `internal:SrcFile` and `concludedValue` to scan-relative paths
    // but never a purl, since purls are join keys. Putting the location in the
    // purl would make it differ between two runs over the same input.
    const purl = genericPurl(name);
    components.push({
      name,
      type: "file",
      ...(purl ? { purl, "bom-ref": purl } : {}),
      hashes: hashResults[i],
      properties: [
        { name: "internal:SrcFile", value: srcFile },
        { name: "internal:is_file", value: "true" },
      ],
      evidence: {
        identity: [
          {
            field: "purl",
            confidence: 0,
            methods: [
              {
                technique: "filename",
                confidence: 0,
                value: srcFile,
              },
            ],
            concludedValue: srcFile,
          },
        ],
      },
    });
  }
  return components;
}

/**
 * Property recording the NuGet release a versionless component's metadata was
 * read from, so the description and licence in the output can be traced.
 */
const METADATA_VERSION_PROP = "cdx:nuget:metadata_version";

/**
 * Fetch one JSON document through the batch pool, so it shares the rate gate
 * and the disk cache with every other registry request. A direct request is
 * made only when batched fetching is off, which is the cassette replay the
 * golden corpus runs under.
 *
 * @param {string} url Document URL
 * @param {Object} [identifier] The package the URL asks about
 * @returns {Promise<{body: Object}|undefined>} The response, or undefined when
 *   the batch answered definitely that the document is not available
 */
async function batchedJsonDocument(url, identifier) {
  if (prefetchEnabled()) {
    const fetched = await prefetchJson([
      { url, responseType: "json", identifier },
    ]);
    const entry = fetched.get(url);
    return entry?.ok ? { body: entry.body } : undefined;
  }
  return await gatedGet(url, { responseType: "json", identifier });
}

async function getNugetUrl() {
  const req = "https://api.nuget.org/v3/index.json";
  const fallbackUrl = "https://api.nuget.org/v3/registration3/";
  let res;
  try {
    res = await batchedJsonDocument(req);
  } catch (err) {
    // Package lookups already degrade to unenriched components on error. An
    // unreachable service index used to reject here instead and abort the
    // whole BOM, so fall back to the well-known registration base.
    thoughtLog(
      `Unable to read the NuGet service index (${err.code || err.message}). Using ${fallbackUrl}.`,
    );
    return fallbackUrl;
  }
  if (!res) {
    thoughtLog(`Unable to read the NuGet service index. Using ${fallbackUrl}.`);
    return fallbackUrl;
  }
  const urls = res?.body?.resources || [];
  for (const resource of urls) {
    if (resource["@type"] === "RegistrationsBaseUrl/3.6.0") {
      return resource["@id"];
    }
  }
  return fallbackUrl;
}

/**
 * Prefetched NuGet registration index documents, populated by
 * `getNugetMetadata`'s batch round. The index is the first request
 * `queryNuget` makes for each package; batching it removes the serial round
 * trip per package. The follow-up request to a specific registration page
 * (when the index does not inline items) depends on the index response and
 * stays serial.
 */
const prefetchedNugetIndex = new Map();

/**
 * A NuGet package as the package policy asks about it.
 *
 * @param {Object} p Component
 * @returns {Object}
 */
function nugetIdentifier(p) {
  return packageIdentifier("nuget", "", p.name, p);
}

async function queryNuget(p, NUGET_URL) {
  function setLatestVersion(upper) {
    // Handle special case for versions with more than 3 parts
    if (upper.split(".").length > 3) {
      const tmpVersionArray = upper.split("-")[0].split(".");
      // Compromise for versions such as 1.2.3.0-alpha
      // How to find latest proper release version?
      if (
        upper.split("-").length > 1 &&
        Number(tmpVersionArray.slice(-1)) === 0
      ) {
        return upper;
      }
      if (upper.split("-").length > 1) {
        tmpVersionArray[tmpVersionArray.length - 1] = (
          Number(tmpVersionArray.slice(-1)) - 1
        ).toString();
      }
      return tmpVersionArray.join(".");
    }
    const tmpVersion = parse(upper);
    let version = `${tmpVersion.major}.${tmpVersion.minor}.${tmpVersion.patch}`;
    if (compare(version, upper) === 1) {
      if (tmpVersion.patch > 0) {
        version = `${tmpVersion.major}.${tmpVersion.minor}.${(tmpVersion.patch - 1).toString()}`;
      }
    }
    return version;
  }

  // Coerce only when missing patch/minor version
  function coerceUp(version) {
    return version.split(".").length < 3
      ? coerce(version, { loose: true }).version
      : version;
  }

  if (DEBUG_MODE) {
    console.log(`Querying nuget for ${p.name}`);
  }
  const np = JSON.parse(JSON.stringify(p));
  const body = [];
  const newBody = [];
  // The id is project text and becomes a path segment of the service URL.
  if (!isPlainPathSegment(np.name)) {
    return [np, newBody, body];
  }
  const indexUrl = `${NUGET_URL + np.name.toLowerCase()}/index.json`;
  let res;
  try {
    res =
      prefetchedResponse(prefetchedNugetIndex, indexUrl) ||
      (await batchedJsonDocument(indexUrl, nugetIdentifier(p)));
  } catch {
    res = undefined;
  }
  const items = res?.body?.items;
  if (!items?.[0]) {
    return [np, newBody, body];
  }
  // A component that states no version at all is not the same as one carrying a
  // `latest` or `0.0.0` placeholder. The placeholder asks to be replaced, so the
  // registry's newest release becomes the component's version. A missing version
  // means the manifest never said which release is in use - a `<Reference>` to an
  // assembly is the usual source - and the newest release is then only a key for
  // looking metadata up, never a version to write back. See #4359.
  const versionStated = p.version && !["0.0.0", "latest"].includes(p.version);
  let lookupVersion = p.version;
  if (!versionStated) {
    lookupVersion = setLatestVersion(items[items.length - 1].upper);
    np.version = p.version ? lookupVersion : undefined;
    np.metadataVersion = lookupVersion;
  }
  if (lookupVersion) {
    for (const item of items) {
      const lower = compare(
        coerce(item.lower, { loose: true }),
        coerce(lookupVersion, { loose: true }),
      );
      const upper = compare(
        coerce(item.upper, { loose: true }),
        coerce(lookupVersion, { loose: true }),
      );
      if (lower === 1 || upper === -1) {
        continue;
      }
      // The registration index either inlines the leaves of each page or points
      // at a page that must be fetched.
      let leaves = item.items;
      if (!leaves) {
        // The page URL is only known once the index answered, but it still
        // goes through the batch pool, its rate gate and its disk cache.
        const page = await batchedJsonDocument(item["@id"], nugetIdentifier(p));
        if (!page) {
          return [np, newBody, body];
        }
        leaves = page.body.items;
      }
      for (const i of leaves.reverse()) {
        if (
          i.catalogEntry &&
          i.catalogEntry.version === coerceUp(lookupVersion)
        ) {
          newBody.push(i);
          return [np, newBody];
        }
      }
    }
  }
  return [np, newBody];
}

/**
 * The global NuGet packages folder of this machine.
 *
 * @returns {string} `$NUGET_PACKAGES`, or the default `~/.nuget/packages`.
 */
function nugetPackagesRoot() {
  return resolve(
    readEnvironmentVariable("NUGET_PACKAGES") ||
      join(homedir(), ".nuget", "packages"),
  );
}

/**
 * Read the nuspec of a package version installed in the global packages
 * folder, without asking the NuGet service.
 *
 * The folder and the nuspec inside it are named by the lower-cased package id,
 * under a folder named by the lower-cased version.
 *
 * @param {Object} p Component with `name` and an exact `version`
 * @returns {{license: string|undefined, description: string|undefined,
 *   author: string|undefined, repository: {url: string}|undefined,
 *   source: string}|undefined} The nuspec's fields, or undefined when the
 *   package is not installed here or states no exact version
 */
function readLocalNugetNuspec(p) {
  if (
    !p?.name ||
    !p.version ||
    ["0.0.0", "latest"].includes(p.version) ||
    p.version === "workspace"
  ) {
    return undefined;
  }
  // The folder holds the lower-cased id and version. A name or version that is
  // not a single path segment cannot be a package there.
  const id = p.name.toLowerCase();
  const version = p.version.trim().toLowerCase();
  if (
    [id, version].some(
      (segment) =>
        segment.includes("/") ||
        segment.includes("\\") ||
        segment === "." ||
        segment === "..",
    )
  ) {
    return undefined;
  }
  const nuspecFile = join(nugetPackagesRoot(), id, version, `${id}.nuspec`);
  if (!safeExistsSync(nuspecFile)) {
    return undefined;
  }
  let nuspec;
  try {
    nuspec = parseNuspecData(nuspecFile, readFileSync(nuspecFile, "utf-8"));
  } catch {
    return undefined;
  }
  const pkg = nuspec?.pkgList?.[0];
  if (!pkg?.name) {
    return undefined;
  }
  return {
    license: pkg.license,
    description: pkg.description,
    author: pkg.author,
    repository: pkg.repository,
    source: nuspecFile,
  };
}

/**
 * Apply the installed nuspec of a package to its component, and say whether it
 * answered everything the registry round would have been asked for.
 *
 * @param {Object} p Component, enriched in place
 * @returns {boolean} true when the registry can be skipped for this package
 */
function applyLocalNugetNuspec(p) {
  const local = readLocalNugetNuspec(p);
  if (!local) {
    return false;
  }
  if (!p.license && local.license) {
    p.license = local.license;
  }
  if (!p.description && local.description) {
    p.description = local.description;
  }
  if (!p.author && local.author) {
    p.author = local.author;
  }
  if (!p.repository && local.repository) {
    p.repository = local.repository;
  }
  if (!p.license || !p.description) {
    return false;
  }
  p.properties = p.properties || [];
  if (!p.properties.some((prop) => prop.name === "cdx:nuget:metadataSource")) {
    p.properties.push({
      name: "cdx:nuget:metadataSource",
      value: "local-nuspec",
    });
  }
  return true;
}

/**
 * Whether a licence is still the URL a package named rather than an id.
 *
 * @param {*} license Licence value.
 * @returns {boolean}
 */
function isUnresolvedLicenseUrl(license) {
  return typeof license === "string" && license.includes("://");
}

/**
 * Fill a component from the NuGet catalog entry of its release, keeping every
 * value the project already gave it.
 *
 * When the entry names no licence id, only a GitHub licence URL or project URL,
 * the repository's licence is the remaining source. Those lookups are returned
 * rather than made here, so the caller can batch them for every package.
 *
 * @param {Object} p Component, enriched in place
 * @param {{leaf: Object, metadataVersion?: string}} entry The registration leaf
 *   the service returned, and the release it describes when the component
 *   states no version
 * @returns {string[]} GitHub URLs to ask for the licence, in order of preference
 */
function applyNugetCatalogEntry(p, { leaf, metadataVersion }) {
  const repoLicenseUrls = [];
  const catalogEntry = leaf.catalogEntry || {};
  // The component states no version, so the description and licence below
  // were read from whichever release the lookup fell back to. That release is
  // recorded rather than adopted as the version: a version cdxgen chose is not
  // a version the project declared.
  if (!p.version && metadataVersion) {
    p.properties = p.properties || [];
    if (!p.properties.some((prop) => prop.name === METADATA_VERSION_PROP)) {
      p.properties.push({
        name: METADATA_VERSION_PROP,
        value: metadataVersion,
      });
    }
  }
  if (catalogEntry.description && !p.description) {
    p.description = catalogEntry.description;
  }
  if (catalogEntry.authors && !p.author) {
    p.author = catalogEntry.authors.trim();
  }
  if (
    !p.license &&
    catalogEntry.licenseExpression &&
    catalogEntry.licenseExpression !== ""
  ) {
    p.license = findLicenseId(catalogEntry.licenseExpression);
  } else if (!p.license && catalogEntry.licenseUrl) {
    p.license = findLicenseId(catalogEntry.licenseUrl);
    if (isUnresolvedLicenseUrl(p.license) && isGitHubUrl(p.license)) {
      repoLicenseUrls.push(p.license);
    }
  }
  // Capture the tags
  if (catalogEntry.tags?.length && Array.isArray(catalogEntry.tags)) {
    p.tags = catalogEntry.tags.map((t) => t.toLowerCase().replaceAll(" ", "-"));
  }
  if (catalogEntry.projectUrl && !p.repository) {
    p.repository = { url: catalogEntry.projectUrl };
    // A versionless component gets the package's landing page. Pasting an
    // undefined version into the path produced a 404 link.
    p.homepage = {
      url: p.version
        ? `https://www.nuget.org/packages/${p.name}/${p.version}/`
        : `https://www.nuget.org/packages/${p.name}/`,
    };
    // Only a licence that is missing or still a URL is looked for in the
    // repository. An id the package declared is its own answer, and asking
    // GitHub about every package would spend its small anonymous quota.
    if (
      (!p.license || isUnresolvedLicenseUrl(p.license)) &&
      typeof p.repository.url === "string" &&
      isGitHubUrl(p.repository.url)
    ) {
      repoLicenseUrls.push(p.repository.url);
    }
  }
  return repoLicenseUrls;
}

/**
 * Method to retrieve metadata for nuget packages
 *
 * @param {Array} pkgList Package list
 * @param {Array} dependencies Dependencies
 */
export async function getNugetMetadata(pkgList, dependencies = undefined) {
  const nugetUrlOverride = readEnvironmentVariable("NUGET_URL");
  // Internal packages the configured feed may not be told about. Neither the
  // feed nor an answer remembered for a same-named package applies to them.
  const feedUrl = nugetUrlOverride || "https://api.nuget.org/v3/index.json";
  const withheld = new Set(
    pkgList.filter((p) => isWithheld(nugetIdentifier(p), feedUrl)),
  );
  // The service index names no package, but is not needed when every package
  // is withheld.
  let NUGET_URL;
  if (nugetUrlOverride) {
    NUGET_URL = withTrailingSlash(nugetUrlOverride);
  } else if (!pkgList.length || withheld.size < pkgList.length) {
    NUGET_URL = await getNugetUrl();
  }
  const cdepList = [];
  const depRepList = {};
  // Batch the per-package registration index requests. queryNuget's first
  // request for each package is the index; the follow-up to a specific
  // registration page depends on the index response and stays serial. Only
  // packages that would actually be queried (no remembered answer or error) are
  // prefetched, matching the loop's skip conditions.
  const batchUrls = [];
  const seenNugetUrls = new Set();
  // Packages the installed nuspec answered, so neither the batch nor the loop
  // asks the service about them.
  const servedLocally = new Set();
  for (const p of pkgList) {
    if (withheld.has(p)) {
      // Records the lookup the installed nuspec does not answer.
      if (!applyLocalNugetNuspec(p)) {
        currentPackagePolicy().mayLookup(nugetIdentifier(p), feedUrl);
      }
      continue;
    }
    // A cached entry — a body or a recorded error — means the loop will not
    // reach the network for this package, so the batch must not either.
    if (nugetEntries.has(`${p.name}|${p.version}`)) {
      continue;
    }
    if (applyLocalNugetNuspec(p)) {
      servedLocally.add(p);
      continue;
    }
    if (!isPlainPathSegment(p.name)) {
      continue;
    }
    const indexUrl = `${NUGET_URL + p.name.toLowerCase()}/index.json`;
    if (!seenNugetUrls.has(indexUrl)) {
      seenNugetUrls.add(indexUrl);
      batchUrls.push({ url: indexUrl, identifier: nugetIdentifier(p) });
    }
  }
  const ownIndexUrls = [];
  if (batchUrls.length) {
    const fetched = await prefetchJson(batchUrls);
    for (const [key, value] of fetched) {
      prefetchedNugetIndex.set(key, value);
      ownIndexUrls.push(key);
    }
  }
  // Packages whose licence can only come from their GitHub repository, with
  // the URLs to try, so those lookups are batched once the loop is done.
  const repoLicenseLookups = [];
  try {
    for (const p of pkgList) {
      // If there is a version, we can safely use the cache to retrieve the license
      // See: https://github.com/cdxgen/cdxgen/issues/352
      const cacheKey = `${p.name}|${p.version}`;
      if (withheld.has(p)) {
        cdepList.push(p);
        continue;
      }
      try {
        let entry = nugetEntries.get(cacheKey);
        if (entry?.error) {
          cdepList.push(p);
          continue;
        }
        if (!entry) {
          if (servedLocally.has(p)) {
            cdepList.push(p);
            continue;
          }
          const [np, leaves] = await queryNuget(p, NUGET_URL);
          entry = {
            leaf: leaves?.[0],
            version: np.version,
            metadataVersion: np.metadataVersion,
          };
          if (entry.leaf) {
            nugetEntries.set(cacheKey, entry);
          }
        }
        if (p.version !== entry.version) {
          const oldRef = p["bom-ref"];
          // The purl is rebuilt alongside the bom-ref. Leaving it behind let a
          // component state one version in `version` and another - or none - in
          // its purl, which is what a scanner range matches on. See #4359.
          p.version = entry.version;
          applyPurl(p, nugetPurl(p.name, entry.version));
          if (oldRef && p["bom-ref"] !== oldRef) {
            depRepList[oldRef] = p["bom-ref"];
          }
        }
        // A package the service does not know, such as a private one, stays in
        // the BOM as the project described it.
        if (entry.leaf) {
          const repoLicenseUrls = applyNugetCatalogEntry(p, entry);
          if (repoLicenseUrls.length) {
            repoLicenseLookups.push({ p, repoLicenseUrls });
          }
        }
        cdepList.push(p);
      } catch (err) {
        nugetEntries.set(cacheKey, { error: err.code });
        cdepList.push(p);
      }
    }
  } finally {
    // Each index document is read once, by the loop above. Holding them past
    // that only grows the process, which matters in server mode where one
    // process serves many scans. Only the documents this call fetched are
    // dropped, so a scan running alongside this one keeps its own.
    for (const indexUrl of ownIndexUrls) {
      prefetchedNugetIndex.delete(indexUrl);
    }
  }
  // The first URL of each package is batched. A second is asked only when the
  // first gave no licence, as it was before.
  await prefetchRepoLicenses(
    repoLicenseLookups
      .filter(
        ({ p, repoLicenseUrls }) =>
          !isRepoWithheld(nugetIdentifier(p), repoLicenseUrls[0]),
      )
      .map(({ repoLicenseUrls }) => repoLicenseUrls[0]),
  );
  for (const { p, repoLicenseUrls } of repoLicenseLookups) {
    for (const repoUrl of repoLicenseUrls) {
      const license = await getPackageRepoLicense(nugetIdentifier(p), repoUrl);
      if (license) {
        p.license = license;
        break;
      }
    }
  }
  const newDependencies = [].concat(dependencies);
  if (depRepList && newDependencies.length) {
    const changed = Object.keys(depRepList);
    // if (!parentComponent.version || parentComponent.version === "latest" || parentComponent.version === "0.0.0"){
    //   if (changed.includes(parentComponent["bom-ref"])) {
    //     parentComponent["bom-ref"] = depRepList[parentComponent["bom-ref"]["ref"]];
    //   }
    // }
    for (const d of newDependencies) {
      if (changed.length > 0 && changed.includes(d["ref"])) {
        d["ref"] = depRepList[d["ref"]];
      }
      for (const dd in d["dependsOn"]) {
        if (changed.includes(d["dependsOn"][dd])) {
          const replace = d["dependsOn"][dd];
          d["dependsOn"][dd] = depRepList[replace];
        }
      }
    }
  }
  return {
    pkgList: cdepList,
    dependencies: newDependencies,
  };
}
