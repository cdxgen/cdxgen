import { readFileSync, realpathSync } from "node:fs";
import { homedir, platform } from "node:os";
import { basename, dirname, join, resolve } from "node:path";

import { build } from "@cdxgen/cdx-purl";

// utils.js does not import denoutils.js, so importing from it here is safe and
// does not introduce a cyclic dependency.
import {
  DEBUG_MODE,
  isSecureMode,
  readEnvironmentVariable,
} from "../core/activity.js";
import { shouldFetchPackageMetadata } from "../core/env.js";
import { printErrorDetail } from "../core/failedToolOutput.js";
import { isScanFile, safeExistsSync } from "../core/fs.js";
import {
  isPathInsideProject,
  isRealPathInsideProject,
} from "../core/lockPaths.js";
import { reportMessage } from "../core/messages.js";
import { registerRunReset } from "../core/runState.js";
import {
  gatedGet,
  prefetchEnabled,
  prefetchedResponse,
  prefetchJson,
} from "../inventory/fetchBatch.js";
import { mayRequest } from "../inventory/lookupGate.js";
import { isJsrSegment } from "../inventory/registrySegments.js";
import { getNpmMetadata } from "./ecosystems.js";
import {
  buildNpmRegistryTarballUrl,
  loadNpmrcConfig,
  normalizeNpmRegistryUrl,
  resolveNpmLicense,
} from "./npmutils.js";

const DEFAULT_NPM_REGISTRY = "https://registry.npmjs.org/";

// jsr's metadata API. Version endpoints expose the SPDX license and package
// endpoints expose the description + GitHub repository.
// Overridable for the same reason NPM_URL is: without it the jsr lookups cannot
// be covered offline, and a private jsr mirror cannot be pointed at.
const JSR_API_URL =
  readEnvironmentVariable("JSR_API_URL") || "https://api.jsr.io/";

// Small in-module response cache so repeated packages (or multiple lockfiles)
// don't re-fetch the same jsr metadata.
const jsrMetadataCache = new Map();
registerRunReset("jsr:documents", () => jsrMetadataCache.clear());

/**
 * purl decision for `jsr:` dependencies.
 *
 * JSR (https://jsr.io) does not have a ratified PackageURL type yet. JSR
 * publishes every package to a real npm scope, `@jsr/<owner>__<package>`, on
 * its npm mirror (npm.jsr.io), so a `jsr:@std/assert@1.0.19` import resolves
 * to the installable npm package `@jsr/std__assert@1.0.19`.
 *
 * We therefore map jsr deps to `pkg:npm/@jsr/<owner>__<name>@<version>`. This
 * keeps cdxgen aligned with the AppThreat vulnerability-DB / dep-scan lookups,
 * which index npm advisories, so jsr packages get vulnerability matching for
 * free without needing a dedicated VDB integration. The original jsr identity
 * is preserved in the `cdx:deno:jsrKey` property for traceability.
 */
const JSR_NPM_SCOPE = "@jsr";

// jsr publishes an npm-compatible mirror at npm.jsr.io. jsr packages are NOT
// available on registry.npmjs.org, so license/metadata lookups for the
// `@jsr/<owner>__<name>` components must target this registry instead.
const JSR_NPM_REGISTRY = "https://npm.jsr.io/";
const JSR_NPM_REGISTRY_HOST = "npm.jsr.io";

/**
 * Remove JSONC (JSON-with-comments) noise from a source string so it can be
 * parsed with `JSON.parse`. Handles `//` line comments, `/* block *​/`
 * comments and trailing commas, while leaving string literals untouched.
 *
 * Implemented as a small single-pass scanner rather than a regex, per the
 * cdxgen convention of avoiding hard-to-review/exponential regexes for
 * untrusted input.
 *
 * @param {string} text Raw JSONC source.
 * @returns {string} Plain JSON text.
 */
export function stripJsonc(text) {
  if (!text) {
    return text;
  }
  // Text between comments is copied as whole slices. Appending one character
  // at a time keeps a V8 cons-string node per character until the result is
  // flattened, which costs tens of bytes of heap for every input byte.
  const parts = [];
  let runStart = 0;
  let i = 0;
  const len = text.length;
  while (i < len) {
    const ch = text[i];
    const next = text[i + 1];
    // String literal (including escaped quotes) — copy verbatim.
    if (ch === '"') {
      i++;
      while (i < len) {
        const c = text[i];
        if (c === "\\" && i + 1 < len) {
          i += 2;
          continue;
        }
        if (c === '"') {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    // Line comment `// ...`
    if (ch === "/" && next === "/") {
      parts.push(text.slice(runStart, i));
      i += 2;
      while (i < len && text[i] !== "\n") {
        i++;
      }
      runStart = i;
      continue;
    }
    // Block comment `/* ... */`
    if (ch === "/" && next === "*") {
      parts.push(text.slice(runStart, i));
      i += 2;
      while (i < len && !(text[i] === "*" && text[i + 1] === "/")) {
        i++;
      }
      i += 2;
      runStart = i;
      continue;
    }
    i++;
  }
  parts.push(text.slice(runStart));
  // Strip trailing commas that JSONC allows before `}` or `]`. Safe because
  // `,}` / `,]` never appear inside string literals after comment stripping.
  return parts.join("").replace(/,(\s*[}\]])/g, "$1");
}

/**
 * Parse a JSON or JSONC file (deno.json or deno.jsonc) into a plain object.
 *
 * @param {string} jsonFile Path to the deno.json(c) file.
 * @param {string} [scanRoot] When set, the file is read only when it is a
 *   regular file that resolves inside this directory.
 * @returns {Object|undefined} Parsed config, or undefined on failure.
 */
export function parseDenoJsonFile(jsonFile, scanRoot = undefined) {
  if (!(scanRoot ? isScanFile(jsonFile, scanRoot) : safeExistsSync(jsonFile))) {
    return undefined;
  }
  let rawData;
  try {
    rawData = readFileSync(jsonFile, "utf8");
  } catch (err) {
    reportMessage(
      "CDX1112",
      { file: jsonFile },
      { ecosystem: "js", subject: jsonFile },
    );
    printErrorDetail(err);
    return undefined;
  }
  try {
    return JSON.parse(stripJsonc(rawData));
  } catch (err) {
    reportMessage(
      "CDX1112",
      { file: jsonFile },
      { ecosystem: "js", subject: jsonFile },
    );
    printErrorDetail(err);
    return undefined;
  }
}

/**
 * Locate the deno.json or deno.jsonc manifest for a given directory.
 *
 * @param {string} dir Directory to search.
 * @param {string} [scanRoot] When set, only a regular file that resolves inside
 *   this directory counts.
 * @returns {string|undefined} Path to the manifest, if present.
 */
export function findDenoJson(dir, scanRoot = undefined) {
  const readable = (file) =>
    scanRoot ? isScanFile(file, scanRoot) : safeExistsSync(file);
  const jsonPath = join(dir, "deno.json");
  if (readable(jsonPath)) {
    return jsonPath;
  }
  const jsoncPath = join(dir, "deno.jsonc");
  if (readable(jsoncPath)) {
    return jsoncPath;
  }
  return undefined;
}

/**
 * Split a `@scope/name@version` descriptor into its group, name and version.
 * Handles scoped names that themselves begin with `@`.
 *
 * @param {string} descriptor The `[@scope/]name[@version]` descriptor.
 * @returns {{group: string, name: string, version: string}} Parsed pieces.
 */
function parseScopedDescriptor(descriptor) {
  const atIndex = descriptor.indexOf("@", 1);
  let fullName = descriptor;
  let version = "";
  if (atIndex > 0) {
    fullName = descriptor.substring(0, atIndex);
    version = descriptor.substring(atIndex + 1);
  }
  let group = "";
  let name = fullName;
  if (fullName.startsWith("@")) {
    const slashIndex = fullName.indexOf("/");
    if (slashIndex > 0) {
      group = fullName.substring(0, slashIndex);
      name = fullName.substring(slashIndex + 1);
    }
  }
  return { group, name, version };
}

/**
 * Split an npm package id, as deno writes it in lockfile keys, specifier
 * values and dependency lists, into its group, name and version.
 *
 * Deno appends the peer dependencies it resolved to the version, one
 * underscore per level of nesting, and writes the slash of a scoped peer name
 * as "+": `14.2.1_react@18.2.0_@emotion+react@11.11.4__react@18.2.0`. A
 * version cannot contain an underscore, so it ends at the first one. A package
 * name can, so the name is separated before the version is cut.
 *
 * @param {string} id Id such as `[@scope/]name@version[_peer@version...]`.
 * @returns {{group: string, name: string, version: string}} Parsed pieces.
 */
function parseDenoNpmId(id) {
  const { group, name, version } = parseScopedDescriptor(id);
  return { group, name, version: stripPeerSuffix(version) };
}

/**
 * The version without the resolved peers deno appends after "_".
 *
 * @param {string} version Version as written in deno.lock.
 * @returns {string} The package version.
 */
function stripPeerSuffix(version) {
  const underscore = version.indexOf("_");
  return underscore < 0 ? version : version.substring(0, underscore);
}

/**
 * Build the `[@scope/]name@version` key of a package.
 *
 * @param {string} group Scope, or an empty string.
 * @param {string} name Package name.
 * @param {string} version Version.
 * @returns {string} The key.
 */
function packageKey(group, name, version) {
  return `${group ? `${group}/` : ""}${name}@${version}`;
}

/**
 * Build the JSR npm-compat name (`<owner>__<name>`) for a jsr group/name pair.
 * The returned value is the npm *package name* that lives under the `@jsr`
 * scope on npm.jsr.io, e.g. `jsr:@std/assert` -> npm `@jsr/std__assert`. The
 * `@jsr` scope itself is applied separately as the purl namespace/group so the
 * resulting purl is a valid two-segment npm purl
 * (`pkg:npm/%40jsr/std__assert@1.0.19`).
 *
 * @param {string} group Original jsr scope, e.g. `@std`.
 * @param {string} name Original jsr name, e.g. `assert`.
 * @returns {string} npm package name, e.g. `std__assert`.
 */
function jsrNpmName(group, name) {
  const owner = group ? group.replace(/^@/, "") : "";
  if (!owner) {
    return name;
  }
  return `${owner}__${name}`;
}

/**
 * Parse an npm integrity string into a canonical `_integrity` value. npm
 * lockfiles already use the SRI form (`sha512-base64==`); deno's npm entries
 * reuse the same form, so this is mostly a passthrough that discards blanks.
 *
 * @param {string} integrity Raw integrity from the lockfile.
 * @returns {string|undefined} Normalised integrity, or undefined.
 */
function toNpmIntegrity(integrity) {
  if (!integrity || typeof integrity !== "string") {
    return undefined;
  }
  const trimmed = integrity.trim();
  if (!trimmed) {
    return undefined;
  }
  return trimmed;
}

/**
 * Normalise a jsr integrity hash (raw sha256 hex, as emitted by deno) into an
 * `_integrity`-shaped value. We prefix `sha256-` but keep the hex payload
 * verbatim rather than base64-encoding, and store the raw value in a property
 * so consumers can distinguish it from a canonical SRI digest.
 *
 * @param {string} integrity Raw sha256 hex string.
 * @returns {string|undefined} Prefixed integrity, or undefined.
 */
function toJsrIntegrity(integrity) {
  if (!integrity || typeof integrity !== "string") {
    return undefined;
  }
  const trimmed = integrity.trim();
  if (!trimmed) {
    return undefined;
  }
  return trimmed.startsWith("sha256-") ? trimmed : `sha256-${trimmed}`;
}

/**
 * Read and JSON-parse a package.json, tolerating any IO/parse failure.
 *
 * @param {string} pkgJsonFile Path to a package.json.
 * @returns {Object|undefined} Parsed manifest, or undefined.
 */
function readPackageJsonSafe(pkgJsonFile) {
  if (!safeExistsSync(pkgJsonFile)) {
    return undefined;
  }
  try {
    return JSON.parse(readFileSync(pkgJsonFile, "utf8"));
  } catch {
    return undefined;
  }
}

/**
 * Add a `vcs` external reference to a component, de-duplicating by URL.
 *
 * @param {Object} component The component to enrich.
 * @param {string} url The repository URL.
 */
function addVcsReference(component, url) {
  if (!url) {
    return;
  }
  component.externalReferences = component.externalReferences || [];
  if (
    !component.externalReferences.some(
      (ref) => ref.type === "vcs" && ref.url === url,
    )
  ) {
    component.externalReferences.push({ type: "vcs", url });
  }
}

/**
 * Copy license/description/repository from a package.json manifest onto a
 * component, without overwriting values already resolved. The repository is
 * emitted as a `vcs` external reference (deno components are added directly to
 * the BOM and never pass through the npm `listComponents` normalisation that
 * would otherwise convert a `repository` field).
 *
 * @param {Object} component The component to enrich.
 * @param {Object} pj Parsed package.json manifest.
 */
// One installed manifest can describe any number of locked components, so the
// values copied from it onto each component are bounded.
const MAX_MANIFEST_VALUE_LENGTH = 4096;
const MAX_MANIFEST_LICENSE_ENTRIES = 8;

function boundedManifestLicense(license) {
  if (typeof license === "string") {
    return license.length <= MAX_MANIFEST_VALUE_LENGTH ? license : undefined;
  }
  if (!license || typeof license !== "object") {
    return undefined;
  }
  const bounded = Array.isArray(license)
    ? license.slice(0, MAX_MANIFEST_LICENSE_ENTRIES)
    : license;
  let serialized;
  try {
    serialized = JSON.stringify(bounded);
  } catch (_e) {
    return undefined;
  }
  if (!serialized || serialized.length > MAX_MANIFEST_VALUE_LENGTH) {
    return undefined;
  }
  // The parsed manifest is shared between components
  return JSON.parse(serialized);
}

function applyPackageJsonMetadata(component, pj) {
  if (!pj) {
    return;
  }
  if (
    !component.description &&
    typeof pj.description === "string" &&
    pj.description
  ) {
    component.description = pj.description.slice(0, MAX_MANIFEST_VALUE_LENGTH);
  }
  if (!component.license) {
    const license = boundedManifestLicense(resolveNpmLicense(pj));
    if (license) {
      component.license = license;
    }
  }
  if (pj.repository) {
    const url =
      typeof pj.repository === "string" ? pj.repository : pj.repository.url;
    if (typeof url === "string" && url.length <= MAX_MANIFEST_VALUE_LENGTH) {
      addVcsReference(component, url);
    }
  }
}

/**
 * Resolve the Deno cache directory ($DENO_DIR or the per-OS default) used to
 * store the npm compatibility layer at `<denoDir>/npm/<registry-host>/...`.
 *
 * @returns {string|undefined} The Deno cache directory, if resolvable.
 */
function resolveDenoCacheDir() {
  if (readEnvironmentVariable("DENO_DIR")) {
    return readEnvironmentVariable("DENO_DIR");
  }
  const home = homedir();
  if (!home) {
    return undefined;
  }
  switch (platform()) {
    case "darwin":
      return join(home, "Library", "Caches", "deno");
    case "win32":
      return join(
        readEnvironmentVariable("LOCALAPPDATA") ||
          join(home, "AppData", "Local"),
        "deno",
      );
    default:
      return join(
        readEnvironmentVariable("XDG_CACHE_HOME") || join(home, ".cache"),
        "deno",
      );
  }
}

/**
 * Locate an installed package.json for a component by checking, in order:
 *  1. the project-local `node_modules` (deno `nodeModulesDir`),
 *  2. deno's flattened `.deno` node_modules layout, and
 *  3. deno's global npm cache under `<denoDir>/npm/<registry-host>/`.
 *
 * jsr components resolve under the `@jsr` scope (their npm-compat name), which
 * is only present when a project materialises jsr packages into node_modules.
 *
 * A manifest is used only when it declares the locked version. Each candidate
 * file is read once per call of mineInstalledMetadata(), because every locked
 * version of a name, and every name linked to one directory, finds the same
 * node_modules entry.
 *
 * @param {Object} component The component to resolve.
 * @param {string} projectRoot The directory containing deno.lock.
 * @param {string[]} registryHosts npm registry hosts to probe in the cache.
 * @param {Map<string, Object|undefined>} manifestsByPath Manifests read so far
 * @returns {Object|undefined} Parsed package.json, if found.
 */
function findInstalledManifest(
  component,
  projectRoot,
  registryHosts,
  manifestsByPath,
) {
  const { group, name, version } = component;
  const scopedName = group ? `${group}/${name}` : name;
  // The name and version come from deno.lock keys, so a path built from them
  // must stay below the directory it is joined onto.
  const isBelow = (candidate, dir) =>
    resolve(dirname(candidate)) !== resolve(dir) &&
    isPathInsideProject(resolve(candidate), dir);
  const candidates = [];
  if (projectRoot) {
    const nmDir = join(projectRoot, "node_modules");
    // 1. Hoisted/symlinked layout: node_modules/<scope>/<name>/package.json
    // 2. Deno's flattened layout: node_modules/.deno/<@scope+name>@<version>/node_modules/<scope>/<name>/package.json
    const denoKey = `${group ? `${group}+` : ""}${name}@${version}`;
    for (const candidate of [
      join(nmDir, scopedName, "package.json"),
      join(nmDir, ".deno", denoKey, "node_modules", scopedName, "package.json"),
    ]) {
      // A symbolic link shipped with the scanned tree may also lead out of it
      if (
        isBelow(candidate, nmDir) &&
        (!safeExistsSync(candidate) ||
          isRealPathInsideProject(candidate, projectRoot))
      ) {
        candidates.push(candidate);
      }
    }
  }
  // 3. Deno global npm cache: <denoDir>/npm/<host>/<scope>/<name>/<version>/package.json
  const denoCacheDir = resolveDenoCacheDir();
  if (denoCacheDir && version) {
    for (const host of registryHosts) {
      const hostDir = join(denoCacheDir, "npm", host);
      const candidate = join(hostDir, scopedName, version, "package.json");
      if (isBelow(candidate, hostDir)) {
        candidates.push(candidate);
      }
    }
  }
  for (const candidate of candidates) {
    let key = candidate;
    try {
      key = realpathSync(candidate);
    } catch {
      // A missing candidate is remembered under its own path
    }
    if (!manifestsByPath.has(key)) {
      manifestsByPath.set(key, readPackageJsonSafe(candidate));
    }
    const pj = manifestsByPath.get(key);
    if (pj && version && pj.version === version) {
      return pj;
    }
  }
  return undefined;
}

/**
 * Enrich components with license/description/repository metadata mined offline
 * from a project's `node_modules` and the global deno npm cache. Runs before
 * any network lookup so air-gapped scans still capture available metadata.
 *
 * @param {Array} pkgList Components to enrich (mutated in place).
 * @param {string} projectRoot Directory containing deno.lock.
 * @param {string} jsrNpmRegistryHost Host of jsr's npm mirror.
 */
function mineInstalledMetadata(pkgList, projectRoot, jsrNpmRegistryHost) {
  const manifestsByPath = new Map();
  for (const component of pkgList) {
    if (component.description && component.license) {
      continue;
    }
    // jsr components are cached under jsr's npm-mirror host; npm components
    // under the default registry host.
    const registryHosts =
      component.group === JSR_NPM_SCOPE
        ? [jsrNpmRegistryHost, "registry.npmjs.org"]
        : ["registry.npmjs.org"];
    const pj = findInstalledManifest(
      component,
      projectRoot,
      registryHosts,
      manifestsByPath,
    );
    if (pj) {
      applyPackageJsonMetadata(component, pj);
    }
  }
}

/**
 * Fetch license, description and repository metadata for jsr components from
 * jsr's metadata API (api.jsr.io). jsr's npm mirror does not expose license
 * data, so this is the authoritative source for it.
 *
 * @param {Array} pkgList jsr components (identified by `cdx:deno:jsrKey`).
 * @returns {Promise<Array>} The same component list.
 */
/**
 * The two jsr.io API URLs a component needs, or undefined when it has no
 * `cdx:deno:jsrKey` property to derive them from, or the key does not name a
 * jsr package.
 *
 * Shared by the batch prefetch and the loop so neither can drift from the
 * other.
 *
 * @param {Object} component CycloneDX component with cdxgen properties.
 * @returns {{versionUrl: string, packageUrl: string}|undefined}
 */
function jsrUrlsFor(component) {
  const jsrKey = (component.properties || []).find(
    (p) => p.name === "cdx:deno:jsrKey",
  )?.value;
  if (!jsrKey) {
    return undefined;
  }
  const atIndex = jsrKey.lastIndexOf("@");
  const idPart = atIndex > 0 ? jsrKey.substring(0, atIndex) : jsrKey;
  const version =
    atIndex > 0 ? jsrKey.substring(atIndex + 1) : component.version;
  const match = idPart.match(/^@([^/]+)\/(.+)$/);
  if (!match) {
    return undefined;
  }
  const [, scope, pkgName] = match;
  // The key is lockfile text. Each piece has to stay one path segment of the
  // API URL, or the lockfile chooses which path on that host is requested.
  if (![scope, pkgName, version].every(isJsrSegment)) {
    return undefined;
  }
  return {
    versionUrl: `${JSR_API_URL}scopes/${scope}/packages/${pkgName}/versions/${version}`,
    packageUrl: `${JSR_API_URL}scopes/${scope}/packages/${pkgName}`,
  };
}

/**
 * The names a jsr component goes by, under the jsr and the npm spelling.
 *
 * @param {Object} component Component with a `cdx:deno:jsrKey` property.
 * @returns {Object[]}
 */
function jsrIdentifiers(component) {
  const jsrKey = (component.properties || []).find(
    (p) => p.name === "cdx:deno:jsrKey",
  )?.value;
  const match = `${jsrKey}`.match(/^@([^/]+)\/([^@]+)/);
  if (!match) {
    return [];
  }
  const namespace = `@${match[1]}`;
  return [
    {
      type: "npm",
      namespace,
      name: match[2],
      purl: component.purl,
      properties: component.properties,
    },
    { type: "jsr", namespace, name: match[2] },
  ];
}

/**
 * Whether a component already names its source repository, so the jsr
 * package document, which supplies the GitHub link, has nothing left to add.
 *
 * @param {Object} component CycloneDX component with cdxgen properties.
 * @returns {boolean}
 */
function hasVcsReference(component) {
  return Boolean(
    component.repository?.url ||
      (component.externalReferences || []).some(
        (ref) => ref.type === "vcs" && ref.url,
      ),
  );
}

/**
 * Fetch JSR registry metadata for deno/jsr package components.
 *
 * For each component carrying a `cdx:deno:jsrKey` property, fetches the
 * version and package endpoints from the JSR API and fills in license,
 * description, and the GitHub source link. A document is requested only for
 * a component that still misses a field that document supplies: the version
 * document carries the license, the package document the description and the
 * repository link, so whatever the lockfile and the installed-manifest
 * mining filled is never asked for again. Neither document carries
 * provenance, so a provenance fetch, as under --bom-audit, asks for nothing
 * more.
 *
 * @param {Array<object>} pkgList Package components potentially enriched with `cdx:deno:jsrKey`.
 * @returns {Promise<Array<object>>} The enriched package list (same reference as pkgList).
 */
export async function getJsrMetadata(pkgList) {
  // The documents each component still needs, decided before the batched
  // round so a fetch the loop would never make is not issued either.
  const documentsByComponent = new Map();
  const identifierByUrl = new Map();
  for (const component of pkgList) {
    const urls = jsrUrlsFor(component);
    if (!urls) {
      continue;
    }
    const documents = [];
    if (!component.license) {
      documents.push(urls.versionUrl);
    }
    if (!component.description || !hasVcsReference(component)) {
      documents.push(urls.packageUrl);
    }
    const identifiers = jsrIdentifiers(component);
    if (documents.length && !mayRequest(documents, identifiers)) {
      continue;
    }
    for (const url of documents) {
      identifierByUrl.set(url, identifiers[0]);
    }
    documentsByComponent.set(component, documents);
  }
  const prefetched = await prefetchJson(
    prefetchEnabled()
      ? [...new Set([...documentsByComponent.values()].flat())]
          .filter((url) => !jsrMetadataCache.has(url))
          .map((url) => ({ url, identifier: identifierByUrl.get(url) }))
      : [],
  );
  for (const component of pkgList) {
    try {
      const urls = jsrUrlsFor(component);
      if (!urls) {
        continue;
      }
      const documents = documentsByComponent.get(component) || [];

      if (documents.includes(urls.versionUrl)) {
        let versionBody = jsrMetadataCache.get(urls.versionUrl);
        if (!versionBody) {
          const res =
            prefetchedResponse(prefetched, urls.versionUrl) ||
            (await gatedGet(urls.versionUrl, {
              responseType: "json",
              identifier: identifierByUrl.get(urls.versionUrl),
            }));
          versionBody = res.body;
          jsrMetadataCache.set(urls.versionUrl, versionBody);
        }
        if (versionBody?.license && !component.license) {
          component.license = versionBody.license;
        }
      }

      if (documents.includes(urls.packageUrl)) {
        let packageBody = jsrMetadataCache.get(urls.packageUrl);
        if (!packageBody) {
          const res =
            prefetchedResponse(prefetched, urls.packageUrl) ||
            (await gatedGet(urls.packageUrl, {
              responseType: "json",
              identifier: identifierByUrl.get(urls.packageUrl),
            }));
          packageBody = res.body;
          jsrMetadataCache.set(urls.packageUrl, packageBody);
        }
        if (packageBody?.description && !component.description) {
          component.description = packageBody.description;
        }
        const ghRepo = packageBody?.githubRepository;
        if (ghRepo?.owner && ghRepo?.name) {
          addVcsReference(
            component,
            `https://github.com/${ghRepo.owner}/${ghRepo.name}`,
          );
        }
      }
    } catch (_err) {
      if (DEBUG_MODE) {
        console.log(`${component.name} was not found on jsr`);
      }
    }
  }
  return pkgList;
}

/**
 * Parse a deno.lock file (versions 2 through 5) and return the package list
 * and dependency graph in the same shape as the other lockfile parsers.
 *
 * Lock version summary:
 *  - v4 and v5 (Deno 2): flat top-level `specifiers`, `jsr` and `npm` maps. A
 *    specifier value is the resolved version. An npm entry lists its
 *    dependencies as `name` (when the lockfile holds one entry of that name),
 *    `name@version[_peers]` or `alias@npm:name@version[_peers]`, and v5 adds
 *    `optionalDependencies` in the same form. `optionalPeers` repeats entries
 *    of those two lists and is not read.
 *  - v3: the same three maps below `packages`. A specifier value is
 *    `npm:name@version[_peers]` and the dependencies are a map of name to id.
 *  - v2: `npm.specifiers` and `npm.packages`, with the same dependency maps.
 *
 * purl mapping:
 *  - `jsr:@scope/name@ver` -> `pkg:npm/@jsr/scope__name@ver` (see
 *    `JSR_NPM_SCOPE` doc comment for the rationale).
 *  - `npm:name@ver` -> `pkg:npm/name@ver` with the sha512 integrity as
 *    `_integrity`. Entries that differ only in the peers deno resolved are one
 *    package and become one component with the dependencies of all of them.
 *  - `https://...` remote imports -> `pkg:generic/<basename>` with a
 *    `download_url` external reference.
 *
 * @param {string} lockFile Path to the deno.lock file.
 * @param {Object} [options] Parsing options (`parentComponent`, `projectRoot`).
 * @returns {Promise<{pkgList: Array, dependenciesList: Array}>} Parsed
 *   packages and dependency graph.
 */
export async function parseDenoLock(lockFile, options = {}) {
  let pkgList = [];
  const dependenciesList = [];
  if (!safeExistsSync(lockFile)) {
    return { pkgList, dependenciesList };
  }
  let lockData;
  try {
    lockData = JSON.parse(readFileSync(lockFile, "utf8"));
  } catch (err) {
    reportMessage(
      "CDX1306",
      { file: lockFile },
      { ecosystem: "js", subject: lockFile },
    );
    printErrorDetail(err);
    return { pkgList, dependenciesList };
  }
  if (!lockData || typeof lockData !== "object") {
    return { pkgList, dependenciesList };
  }
  const version = `${lockData.version ?? ""}`;
  if (DEBUG_MODE) {
    console.log(`Parsing deno.lock (${lockFile}) version ${version || "?"}`);
  }

  const npmrcConfig = loadNpmrcConfig(
    options.projectRoot || dirname(lockFile),
    options.scanRoot,
  );
  const defaultRegistry =
    normalizeNpmRegistryUrl(npmrcConfig.registry) || DEFAULT_NPM_REGISTRY;

  // Map of concrete package key -> bom-ref for dependency resolution.
  // Keys are the canonical `@scope/name@version` (jsr) or `name@version` (npm).
  const keyToBomRef = new Map();
  // Map of version-less jsr name (`@scope/name`) -> bom-ref of the first entry
  // with that name, so a requirement that is not pinned in `specifiers`
  // resolves with one lookup instead of a walk over every known key.
  const jsrNameToBomRef = new Map();
  // Map of bom-ref -> dependency bom-refs (collected during the first pass so
  // we can emit the graph without ordering constraints).
  const edgesByBomRef = new Map();
  // Direct dependencies of the parent/application component (the roots of the
  // graph). Populated from the workspace block or the specifiers maps below.
  const rootRefs = new Set();
  const pkgObjectsByKey = new Map();

  const rememberEdge = (fromRef, toRef) => {
    if (!fromRef || !toRef || fromRef === toRef) {
      return;
    }
    const set = edgesByBomRef.get(fromRef);
    if (set) {
      set.add(toRef);
    } else {
      edgesByBomRef.set(fromRef, new Set([toRef]));
    }
  };

  // Versions 2 and 3 nest the npm packages one level deeper than 4 and 5.
  const packages = lockData.packages || lockData;
  const specifiers =
    packages.specifiers || lockData.npm?.specifiers || Object.create(null);
  const jsrMap = packages.jsr || {};
  const npmSection = Array.isArray(packages.npm) ? {} : packages.npm || {};
  const npmEntries = npmSection.packages || npmSection;

  // Map of version-less npm name -> bom-ref, or null when the lockfile holds
  // more than one version of the name.
  const npmNameToBomRef = new Map();
  // Map of `jsr:`/`npm:` prefixed name -> the value of its first specifier,
  // for requirements deno wrote without a version.
  const specifierByName = new Map();
  for (const [req, value] of Object.entries(specifiers)) {
    const at = req.indexOf("@", "npm:@".length);
    const reqName = at < 0 ? req : req.substring(0, at);
    if (!specifierByName.has(reqName)) {
      specifierByName.set(reqName, value);
    }
  }

  // Resolve an npm package id to the bom-ref of its component. The id with
  // its peers is tried first, then the package and version alone.
  const resolveNpmId = (id) => {
    const exact = keyToBomRef.get(id);
    if (exact) {
      return exact;
    }
    const { group, name, version } = parseDenoNpmId(id);
    return version
      ? keyToBomRef.get(packageKey(group, name, version))
      : npmNameToBomRef.get(id);
  };

  // Resolve an entry of an npm dependency list.
  const resolveNpmDependency = (dependency) => {
    if (typeof dependency !== "string") {
      return undefined;
    }
    const alias = dependency.indexOf("@npm:", 1);
    return resolveNpmId(
      alias < 0 ? dependency : dependency.substring(alias + "@npm:".length),
    );
  };

  // Resolve a requirement such as `npm:chalk@^5` or `jsr:@std/assert@1`
  // through the specifiers, which hold either the resolved version or, before
  // version 4, the whole prefixed id.
  const resolveRequirement = (requirement) => {
    const scheme = requirement.startsWith("jsr:") ? "jsr:" : "npm:";
    if (!requirement.startsWith(scheme)) {
      return undefined;
    }
    const { group, name, version } = parseScopedDescriptor(
      requirement.substring(scheme.length),
    );
    const pinned =
      specifiers[requirement] ??
      (version ? undefined : specifierByName.get(requirement));
    if (typeof pinned !== "string") {
      return undefined;
    }
    const id = pinned.startsWith(scheme)
      ? pinned.substring(scheme.length)
      : packageKey(group, name, pinned);
    return scheme === "jsr:" ? keyToBomRef.get(id) : resolveNpmId(id);
  };

  // Resolve a jsr dependency reference (e.g. `jsr:@std/internal@^1.0.12`) to
  // the bom-ref of the concrete installed package.
  const resolveJsrRef = (jsrRef) => {
    if (!jsrRef) {
      return undefined;
    }
    const req = jsrRef.startsWith("jsr:") ? jsrRef.slice(4) : jsrRef;
    const pinned = resolveRequirement(`jsr:${req}`);
    if (pinned) {
      return pinned;
    }
    // Fall back to any concrete key matching this group/name. Picks the first
    // known version — deno does not allow two versions of the same jsr package
    // in a single resolve, so this is unambiguous in practice.
    const { group, name } = parseScopedDescriptor(req);
    return jsrNameToBomRef.get(`${group ? `${group}/` : ""}${name}`);
  };

  // ---- jsr packages -----------------------------------------------------
  for (const [entryKey, entry] of Object.entries(jsrMap)) {
    const { group, name, version } = parseScopedDescriptor(entryKey);
    if (!name || !version) {
      continue;
    }
    const npmName = jsrNpmName(group, name);
    const purlString = build({
      type: "npm",
      namespace: JSR_NPM_SCOPE || null,
      name: npmName,
      version: version || null,
    });
    const bomRef = decodeURIComponent(purlString);
    keyToBomRef.set(entryKey, bomRef);
    const jsrName = `${group ? `${group}/` : ""}${name}`;
    if (!jsrNameToBomRef.has(jsrName)) {
      jsrNameToBomRef.set(jsrName, bomRef);
    }
    const integrity = toJsrIntegrity(entry?.integrity);
    const properties = [
      { name: "internal:SrcFile", value: lockFile },
      { name: "cdx:deno:source", value: "jsr" },
      // Preserve the original jsr identity for traceability, since the purl is
      // rewritten to the npm-compat form (`@jsr/<owner>__<name>`).
      { name: "cdx:deno:jsrKey", value: entryKey },
    ];
    if (integrity) {
      properties.push({
        name: "cdx:deno:integrity",
        value: entry?.integrity,
      });
    }
    // Deterministic canonical jsr page for the original specifier, e.g.
    // `https://jsr.io/@std/assert@1.0.19`. The npm-mirror tarball URL is only
    // available after a registry lookup, so this gives every jsr component a
    // stable reference even when FETCH_LICENSE is not set.
    const jsrHomepage = `https://jsr.io/${group ? `${group}/` : ""}${name}@${version}`;
    const pkgObj = {
      group: JSR_NPM_SCOPE,
      name: npmName,
      version,
      purl: purlString,
      "bom-ref": bomRef,
      properties,
      externalReferences: [{ type: "website", url: jsrHomepage }],
      evidence: {
        identity: {
          field: "purl",
          confidence: 1,
          methods: [
            {
              technique: "manifest-analysis",
              confidence: 1,
              value: lockFile,
            },
          ],
        },
      },
    };
    if (integrity) {
      pkgObj._integrity = integrity;
    }
    pkgObjectsByKey.set(entryKey, pkgObj);
    // Always seed an edge set so leaf jsr packages (no dependencies array)
    // still appear in the CycloneDX dependency graph with an empty dependsOn,
    // matching how the npm loop below treats every entry.
    if (!edgesByBomRef.has(bomRef)) {
      edgesByBomRef.set(bomRef, new Set());
    }
  }
  // ---- npm packages -----------------------------------------------------
  for (const [entryKey, entry] of Object.entries(npmEntries)) {
    if (entryKey === "specifiers") {
      continue;
    }
    const { group, name, version } = parseDenoNpmId(entryKey);
    if (!name || !version) {
      continue;
    }
    const purlString = build({
      type: "npm",
      namespace: group || null,
      name: name,
      version: version || null,
    });
    const bomRef = decodeURIComponent(purlString);
    const baseKey = packageKey(group, name, version);
    keyToBomRef.set(entryKey, bomRef);
    keyToBomRef.set(baseKey, bomRef);
    const fullName = group ? `${group}/${name}` : name;
    const sameName = npmNameToBomRef.get(fullName);
    npmNameToBomRef.set(
      fullName,
      sameName === undefined || sameName === bomRef ? bomRef : null,
    );
    if (!edgesByBomRef.has(bomRef)) {
      edgesByBomRef.set(bomRef, new Set());
    }
    const integrity = toNpmIntegrity(
      entry && typeof entry === "object" ? entry.integrity : entry,
    );
    // Another entry of this package that differs only in its peers
    const known = pkgObjectsByKey.get(baseKey);
    if (known) {
      if (integrity && !known._integrity) {
        known._integrity = integrity;
      }
      continue;
    }
    const resolvedUrl = buildNpmRegistryTarballUrl(
      defaultRegistry,
      group,
      name,
      version,
    );
    const properties = [
      { name: "internal:SrcFile", value: lockFile },
      { name: "cdx:deno:source", value: "npm" },
    ];
    const externalReferences = [];
    if (resolvedUrl) {
      properties.push({ name: "internal:ResolvedUrl", value: resolvedUrl });
      externalReferences.push({ type: "distribution", url: resolvedUrl });
    }
    const pkgObj = {
      group: group || "",
      name,
      version,
      purl: purlString,
      "bom-ref": bomRef,
      properties,
      evidence: {
        identity: {
          field: "purl",
          confidence: 1,
          methods: [
            {
              technique: "manifest-analysis",
              confidence: 1,
              value: lockFile,
            },
          ],
        },
      },
    };
    if (integrity) {
      pkgObj._integrity = integrity;
    }
    if (externalReferences.length) {
      pkgObj.externalReferences = externalReferences;
    }
    pkgObjectsByKey.set(baseKey, pkgObj);
  }

  // ---- edges ------------------------------------------------------------
  // Wired once every jsr and npm bom-ref is known. A jsr package may depend on
  // npm packages too.
  for (const [entryKey, entry] of Object.entries(jsrMap)) {
    const fromRef = keyToBomRef.get(entryKey);
    if (!fromRef || !Array.isArray(entry?.dependencies)) {
      continue;
    }
    for (const depRef of entry.dependencies) {
      rememberEdge(
        fromRef,
        `${depRef}`.startsWith("npm:")
          ? resolveRequirement(depRef)
          : resolveJsrRef(depRef),
      );
    }
  }
  for (const [entryKey, entry] of Object.entries(npmEntries)) {
    const fromRef = keyToBomRef.get(entryKey);
    if (!fromRef) {
      continue;
    }
    for (const list of [entry?.dependencies, entry?.optionalDependencies]) {
      if (!list || typeof list !== "object") {
        continue;
      }
      // A list in versions 4 and 5, a map of name to id before that
      for (const dependency of Object.values(list)) {
        rememberEdge(fromRef, resolveNpmDependency(dependency));
      }
    }
  }

  // ---- remote (https://) imports ---------------------------------------
  // Keyed by full URL; value is an integrity hash. Represented as
  // `pkg:generic` with a download_url external reference.
  const remoteMap = lockData.remote || {};
  for (const [url, integrity] of Object.entries(remoteMap)) {
    if (!url) {
      continue;
    }
    let remoteName;
    try {
      remoteName = basename(new URL(url).pathname) || "remote";
    } catch {
      remoteName = "remote";
    }
    // Strip any query fragment from the stored name; the URL itself is kept
    // whole only in the external reference (no userinfo is expected here).
    const cleanName = remoteName.split("?")[0].split("#")[0] || "remote";
    const integritySafe =
      typeof integrity === "string" ? integrity : `${integrity}`;
    const shortHash = integritySafe.slice(0, 12);
    const qualifiers = { download_url: url };
    const purlString = build({
      type: "generic",
      name: cleanName,
      version: shortHash || null,
      qualifiers: qualifiers || null,
    });
    const bomRef = decodeURIComponent(purlString);
    // Only add each remote URL once (a bom-ref collision means we already did).
    if (keyToBomRef.has(`remote:${url}`)) {
      continue;
    }
    keyToBomRef.set(`remote:${url}`, bomRef);
    const properties = [
      { name: "internal:SrcFile", value: lockFile },
      { name: "cdx:deno:source", value: "https" },
    ];
    const pkgObj = {
      name: cleanName,
      version: shortHash,
      purl: purlString,
      "bom-ref": bomRef,
      externalReferences: [{ type: "distribution", url }],
      properties,
      evidence: {
        identity: {
          field: "purl",
          confidence: 0.7,
          methods: [
            {
              technique: "manifest-analysis",
              confidence: 0.7,
              value: lockFile,
            },
          ],
        },
      },
    };
    pkgObjectsByKey.set(`remote:${url}`, pkgObj);
    if (!edgesByBomRef.has(bomRef)) {
      edgesByBomRef.set(bomRef, new Set());
    }
  }

  // ---- root dependencies (workspace) -----------------------------------
  // The workspace block lists what the root and each member require, from
  // deno.json and from package.json. Link the parent component to these so the
  // root of the dependency graph is meaningful.
  const workspace = lockData.workspace || {};
  const requirements = [
    workspace,
    ...Object.values(workspace.members || {}),
  ].flatMap((member) =>
    [member?.dependencies, member?.packageJson?.dependencies].flatMap((deps) =>
      Array.isArray(deps) ? deps : [],
    ),
  );
  for (const requirement of requirements) {
    const ref = resolveRequirement(`${requirement}`);
    if (ref) {
      rootRefs.add(ref);
    }
  }
  // A specifier no package depends on was required by the project itself, for
  // example by an import that names it in a source file. When the workspace
  // block names nothing that resolves, every specifier is a root. Version 2
  // keys them by `name@range`, with the package key as the value.
  const everySpecifier = !rootRefs.size;
  const dependedOn = new Set(
    [...edgesByBomRef.values()].flatMap((refs) => [...refs]),
  );
  for (const [req, resolved] of Object.entries(specifiers)) {
    const ref =
      req.startsWith("jsr:") || req.startsWith("npm:")
        ? resolveRequirement(req)
        : resolveNpmId(`${resolved}`);
    if (ref && (everySpecifier || !dependedOn.has(ref))) {
      rootRefs.add(ref);
    }
  }
  // ---- emit -------------------------------------------------------------
  pkgList = [...pkgObjectsByKey.values()];
  for (const [ref, deps] of edgesByBomRef) {
    dependenciesList.push({ ref, dependsOn: [...deps].sort() });
  }

  // Parent component -> direct dependencies. Mirror the bun emitter by
  // appending an entry for the parent so the application root is wired into
  // the dependency graph.
  const parentRef = options.parentComponent?.["bom-ref"];
  if (parentRef) {
    dependenciesList.push({
      ref: parentRef,
      dependsOn: [...rootRefs].sort(),
    });
  }

  // Offline enrichment first: mine license/description/repository from a
  // project's node_modules and the global deno npm cache. This needs no
  // network and runs even when FETCH_LICENSE is not set.
  mineInstalledMetadata(
    pkgList,
    options.projectRoot || dirname(lockFile),
    JSR_NPM_REGISTRY_HOST,
  );

  // The shared metadata gate: FETCH_LICENSE and the provenance fetch that
  // --bom-audit turns on both reach the registries from here.
  if (shouldFetchPackageMetadata()) {
    if (DEBUG_MODE) {
      console.log(
        `About to fetch registry metadata for ${pkgList.length} packages in parseDenoLock`,
      );
    }
    // getNpmMetadata mutates each component in place, so the split lists share
    // the same objects as pkgList. jsr packages live on jsr's npm mirror
    // (npm.jsr.io), NOT registry.npmjs.org, so they must be resolved against a
    // different registry or every lookup 404s.
    const jsrPkgs = pkgList.filter((p) => p.group === JSR_NPM_SCOPE);
    const npmPkgs = pkgList.filter((p) => p.group !== JSR_NPM_SCOPE);
    if (npmPkgs.length) {
      // The registry .npmrc sets is the project's word, so it replaces NPM_URL
      // outside secure mode only: there cdxgen does not contact a host the
      // scanned project names. The scope mappings follow the same rule inside
      // getNpmMetadata.
      await getNpmMetadata(
        npmPkgs,
        isSecureMode
          ? undefined
          : normalizeNpmRegistryUrl(npmrcConfig.registry),
        { npmrcConfig },
      );
    }
    if (jsrPkgs.length) {
      // The npm mirror provides the description + resolved tarball
      // (distribution externalReference) but no license; jsr's own API is the
      // authoritative source for the license, so query it afterwards.
      await getNpmMetadata(jsrPkgs, JSR_NPM_REGISTRY);
      await getJsrMetadata(jsrPkgs);
    }
  }
  return { pkgList, dependenciesList };
}
