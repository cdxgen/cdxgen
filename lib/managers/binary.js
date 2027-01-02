import "../core/directoryOrder.js";

import { createHash } from "node:crypto";
import {
  closeSync,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  statSync,
  symlinkSync,
} from "node:fs";
import { platform as _platform, homedir } from "node:os";
import {
  basename,
  dirname,
  extname,
  isAbsolute,
  join,
  posix,
  relative,
  resolve,
  sep,
} from "node:path";
import process from "node:process";

import { build, Purl } from "@cdxgen/cdx-purl";

import {
  DEBUG_MODE,
  hasDangerousUnicode,
  isDryRun,
  readEnvironmentVariable,
  recordActivity,
  recordSymlinkResolution,
} from "../core/activity.js";
import { readRegularTextFile } from "../core/boundedFile.js";
import { recordDegradation } from "../core/buildLedger.js";
import { extractPathEnv, isFeatureEnabled } from "../core/env.js";
import {
  getTmpDir,
  multiChecksumFile,
  ownEnvironment,
  safeCopyFileSync,
  safeExistsSync,
  safeMkdirSync,
  safeMkdtempSync,
  safeRmSync,
  safeSpawnSync,
  safeWriteSync,
  TIMEOUT_MS,
} from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { containerImage, reportMessage } from "../core/messages.js";
import { redactPackageManagerOutput } from "../core/outputRedaction.js";
import { mapWithConcurrency } from "../core/parallel.js";
import { isValidDriveRoot, stripTrailingSlashes } from "../core/paths.js";
import {
  redactCommandCredentials,
  sanitizeBomText,
  sanitizeBomUrl,
} from "../core/propertySanitizer.js";
import { listRootfsFiles } from "../core/rootfsFiles.js";
import {
  createRootfsFileLookup,
  createRootfsPathResolver,
  isSameInRootfs,
  resolveInRootfs,
  rootfsReadPath,
} from "../core/rootfsLinks.js";
import { escapeControlCharacters } from "../core/text.js";
import {
  getExecutedToolInvocation,
  getExecutedTools,
  toolNameOf,
} from "../core/toolRegistry.js";
import { ui } from "../core/ui.js";
import { collectCpanPackages } from "../ecosystems/cpanInstalled.js";
import {
  createDotnetApplicationComponent,
  dotnetApplicationDependencies,
  findBundledDotnetApplication,
  findDotnetApplications,
  MAX_APPLICATIONS,
} from "../ecosystems/dotnetApplications.js";
import { collectErlangApplications } from "../ecosystems/erlangApplications.js";
import { collectLanguageStores } from "../ecosystems/languageStores.js";
import {
  collectPearPackages,
  findUnnamedPhpExtensions,
} from "../ecosystems/pearRegistry.js";
import { collectPharPackages } from "../ecosystems/pharPackages.js";
import { romiCommand, romiScan } from "../ecosystems/romi.js";
import { collectPythonPrograms } from "../ecosystems/vendoredPython.js";
import {
  APK_INSTALLED_DB_PATHS,
  apkSourceVersions,
  readApkInstalledDb,
} from "../inventory/apkInstalledDb.js";
import { isCycloneDxComponentTypeEnabled } from "../inventory/bomUtils.js";
import {
  attachBrotliDecoder,
  createBrotliInventory,
  finishBrotliInventory,
  MAX_BROTLI_PROBE_BYTES,
  MAX_BROTLI_PROBES,
  probeBrotliDecoder,
} from "../inventory/brotliDecoder.js";
import {
  CertificateCollector,
  certificateRefsByLocation,
  classifyCryptoFile,
  keystoreProperties,
  keystoreReadability,
  mergeCryptoComponentInto,
  openPgpKeyComponents,
  privateKeyContainerProperties,
  privateKeyFormatName,
  privateKeyMaterialSize,
  publicKeyRecordsFromEntries,
} from "../inventory/certificates.js";
import { createContainerRiskProperties } from "../inventory/containerRisk.js";
import { canonicalAlgorithm } from "../inventory/cryptoIdentity.js";
import { readDebianLicenses } from "../inventory/debianCopyright.js";
import { readBundledFile } from "../inventory/dotnetBundle.js";
import {
  collectDotnetAppPackages,
  collectDotnetRuntimes,
} from "../inventory/dotnetRuntime.js";
import { resolveExecutable } from "../inventory/envcontext.js";
import {
  attachIdentityTools,
  extractToolRefs,
} from "../inventory/evidenceUtils.js";
import {
  PRE_1_18_VERSION,
  readGoBuildSettings,
} from "../inventory/goBuildInfo.js";
import { labelGoModuleHash } from "../inventory/goModuleHash.js";
import {
  attachGoToolchain,
  createGoToolchainComponent,
  createGoToolchainInventory,
  goBinaryName,
  goStdlibComponent,
  readGoToolchainVersion,
} from "../inventory/goToolchain.js";
import { createGtfoBinsProperties } from "../inventory/gtfobins.js";
import { collectRootfsHaproxyComponents } from "../inventory/infraCryptoConfig.js";
import { annotateOsPackageJdks } from "../inventory/jdkIdentity.js";
import { collectJdkInfo } from "../inventory/jdkRootfs.js";
import { collectLanguageRuntimes } from "../inventory/languageRuntimes.js";
import {
  linuxFirmwareComponents,
  nestLinuxFirmware,
} from "../inventory/linuxFirmware.js";
import {
  attachNodeBuild,
  createNodeRuntimeInventory,
  isNodeBinaryName,
  MAX_NODE_PROBES,
  readNodeBuildVersion,
} from "../inventory/nodeBuildInfo.js";
import {
  isOpenWrtRoot,
  isRootfsFile,
  readOpenWrtApkDb,
} from "../inventory/openwrtPackages.js";
import { readOpkgInstalledDb } from "../inventory/opkgInstalledDb.js";
import {
  canonicalDistroQualifier,
  getDistroInfo,
  isCleanDistroQualifier,
  OS_DISTRO_ALIAS,
  OS_NAMESPACE_ALIAS,
  readOsRelease,
} from "../inventory/osinfo.js";
import {
  addMissingOsPackagePurls,
  isRealArchitecture,
} from "../inventory/osPackagePurl.js";
import {
  collectExecutables,
  collectNativeExtensions,
  collectSharedLibs,
  fileIdentity,
  markOsInstalledOccurrences,
} from "../inventory/osPackageResolver.js";
import { osQueryName, startOsQueryStep } from "../inventory/osqueryAreas.js";
import { readPacmanInstalledDb } from "../inventory/pacmanInstalledDb.js";
import {
  attachPhpBuild,
  classifyPhpSapi,
  createPhpRuntimeInventory,
  MAX_PHP_PROBES,
  packageStoreOf,
  readPhpBuildVersion,
} from "../inventory/phpBuildInfo.js";
import {
  pluginEnvCommand,
  resolveCdxgenPlugins,
  resolvePluginBinary,
  setPluginsPathEnv,
  trustInspectorSpawnEnv,
} from "../inventory/plugins.js";
import { genericPurl, tryBuildPurl } from "../inventory/purl.js";
import {
  collectRootfsCertificates,
  isSystemCaStorePath,
  PACKAGE_KEY_LOCATIONS,
  systemTrustDomainForPath,
} from "../inventory/rootfsCerts.js";
import {
  attachRubyBuild,
  createRubyRuntimeInventory,
  deriveOsPackagedRubyRuntimes,
  isLibrubyName,
  isRubyBinaryName,
  MAX_RUBY_PROBES,
  readRubyBuildVersion,
} from "../inventory/rubyBuildInfo.js";
import {
  CRATE_LIST_PROPERTY,
  describeRustPrograms,
  findRustPrograms,
  RUST_CRATES_FLAG,
} from "../inventory/rustPrograms.js";
import {
  adjustLicenseInformation,
  findLicenseId,
  isSpdxLicenseExpression,
} from "../inventory/spdx.js";
import {
  collectRootfsTlsGroupComponents,
  hybridCombinerDependencies,
} from "../inventory/tlsGroupConfig.js";
import { readXbpsInstalledDb } from "../inventory/xbpsInstalledDb.js";
import { isValidIdnEmail } from "../parsers/email.js";
import { getDirs } from "./containerutils.js";
import {
  createDpkgFileReader,
  holdsPrivateKey,
  isSecretImageFile,
  listUnpackagedSystemFiles,
} from "./imageFiles.js";

const isWin = _platform() === "win32";
const OS_PURL_TYPES = ["deb", "apk", "rpm", "alpm", "qpkg"];
const pluginRuntime = setPluginsPathEnv(resolveCdxgenPlugins());
const platform = pluginRuntime.platform;
const CDXGEN_PLUGINS_DIR = pluginRuntime.pluginsDir;
const PLUGIN_MANIFEST_FILE = pluginRuntime.pluginManifestFile;
let pluginManifest;

// Unit files and init scripts are small; anything larger is not read.
const MAX_SERVICE_FILE_BYTES = 1024 * 1024;
// The largest package repository definition read from a root filesystem.
const MAX_REPOSITORY_FILE_BYTES = 16 * 1024 * 1024;
const MAX_SERVICE_FILE_PROPERTIES = 64;
const MAX_SERVICE_VALUE_LENGTH = 1024;
const MAX_PLUGIN_MANIFEST_BYTES = 1024 * 1024;
const MAX_PLUGIN_MANIFEST_PLUGINS = 32;
const MAX_PLUGIN_COMPONENT_HASHES = 16;
const MAX_PLUGIN_COMPONENT_REFERENCES = 32;
const MAX_PLUGIN_COMPONENT_PROPERTIES = 128;
const MAX_PLUGIN_COMPONENT_LICENSES = 8;
const MAX_PLUGIN_STRING_LENGTH = 4096;
const MAX_PLUGIN_LONG_STRING_LENGTH = 16384;
const MAX_APT_STANZA_URIS = 32;

function sanitizeManifestString(value, maxLength = MAX_PLUGIN_STRING_LENGTH) {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmedValue = value.trim();
  if (!trimmedValue || trimmedValue.length > maxLength) {
    return undefined;
  }
  return trimmedValue;
}

function sanitizeManifestObjectList(values, limit, mapper) {
  if (!Array.isArray(values) || !values.length) {
    return undefined;
  }
  const mappedValues = values
    .slice(0, limit)
    .map((value) => mapper(value))
    .filter(Boolean);
  return mappedValues.length ? mappedValues : undefined;
}

function sanitizeManifestHash(hash) {
  const alg = sanitizeManifestString(hash?.alg, 64);
  const content = sanitizeManifestString(hash?.content, 512);
  if (!alg || !content) {
    return undefined;
  }
  return { alg, content };
}

function sanitizeManifestProperty(property) {
  const name = sanitizeManifestString(property?.name, 256);
  const value = sanitizeManifestString(
    property?.value,
    MAX_PLUGIN_LONG_STRING_LENGTH,
  );
  if (!name || !value) {
    return undefined;
  }
  return { name, value };
}

function sanitizeManifestExternalReference(reference) {
  const type = sanitizeManifestString(reference?.type, 64);
  const url = sanitizeManifestString(
    reference?.url,
    MAX_PLUGIN_LONG_STRING_LENGTH,
  );
  if (!type || !url) {
    return undefined;
  }
  const sanitizedReference = { type, url };
  const comment = sanitizeManifestString(reference?.comment, 512);
  if (comment) {
    sanitizedReference.comment = comment;
  }
  return sanitizedReference;
}

function sanitizeManifestLicense(licenseEntry) {
  const licenseId = sanitizeManifestString(licenseEntry?.license?.id, 128);
  const licenseName = sanitizeManifestString(licenseEntry?.license?.name, 256);
  const licenseUrl = sanitizeManifestString(
    licenseEntry?.license?.url,
    MAX_PLUGIN_LONG_STRING_LENGTH,
  );
  if (!licenseId && !licenseName) {
    return undefined;
  }
  const license = {};
  if (licenseId) {
    license.id = licenseId;
  }
  if (licenseName) {
    license.name = licenseName;
  }
  if (licenseUrl) {
    license.url = licenseUrl;
  }
  return { license };
}

function sanitizeManifestComponent(component, fallbackName) {
  if (!component || typeof component !== "object") {
    return undefined;
  }
  const sanitizedComponent = {};
  const stringFields = {
    group: 256,
    name: 256,
    version: 256,
    description: MAX_PLUGIN_LONG_STRING_LENGTH,
    publisher: 256,
    purl: MAX_PLUGIN_LONG_STRING_LENGTH,
    "bom-ref": MAX_PLUGIN_LONG_STRING_LENGTH,
    type: 64,
  };
  for (const [field, maxLength] of Object.entries(stringFields)) {
    const sanitizedValue = sanitizeManifestString(component[field], maxLength);
    if (sanitizedValue) {
      sanitizedComponent[field] = sanitizedValue;
    }
  }
  if (!sanitizedComponent.name && fallbackName) {
    sanitizedComponent.name = fallbackName;
  }
  if (!sanitizedComponent.name || !sanitizedComponent["bom-ref"]) {
    return undefined;
  }
  const hashes = sanitizeManifestObjectList(
    component.hashes,
    MAX_PLUGIN_COMPONENT_HASHES,
    sanitizeManifestHash,
  );
  const externalReferences = sanitizeManifestObjectList(
    component.externalReferences,
    MAX_PLUGIN_COMPONENT_REFERENCES,
    sanitizeManifestExternalReference,
  );
  const properties = sanitizeManifestObjectList(
    component.properties,
    MAX_PLUGIN_COMPONENT_PROPERTIES,
    sanitizeManifestProperty,
  );
  const licenses = sanitizeManifestObjectList(
    component.licenses,
    MAX_PLUGIN_COMPONENT_LICENSES,
    sanitizeManifestLicense,
  );
  if (hashes) {
    sanitizedComponent.hashes = hashes;
  }
  if (externalReferences) {
    sanitizedComponent.externalReferences = externalReferences;
  }
  if (properties) {
    sanitizedComponent.properties = properties;
  }
  if (licenses) {
    sanitizedComponent.licenses = licenses;
  }
  return sanitizedComponent;
}

function sanitizePluginManifest(manifest) {
  if (!manifest || typeof manifest !== "object") {
    return null;
  }
  const sanitizedManifest = {
    plugins: [],
  };
  const generatedAt = sanitizeManifestString(manifest.generatedAt, 128);
  if (generatedAt) {
    sanitizedManifest.generatedAt = generatedAt;
  }
  if (manifest.package && typeof manifest.package === "object") {
    const sanitizedPackage = {};
    for (const [field, maxLength] of Object.entries({
      name: 256,
      version: 256,
      repository: MAX_PLUGIN_LONG_STRING_LENGTH,
      homepage: MAX_PLUGIN_LONG_STRING_LENGTH,
    })) {
      const sanitizedValue = sanitizeManifestString(
        manifest.package[field],
        maxLength,
      );
      if (sanitizedValue) {
        sanitizedPackage[field] = sanitizedValue;
      }
    }
    if (Object.keys(sanitizedPackage).length) {
      sanitizedManifest.package = sanitizedPackage;
    }
  }
  for (const pluginEntry of Array.isArray(manifest.plugins)
    ? manifest.plugins.slice(0, MAX_PLUGIN_MANIFEST_PLUGINS)
    : []) {
    const name = sanitizeManifestString(pluginEntry?.name, 128);
    const component = sanitizeManifestComponent(pluginEntry?.component, name);
    if (!name || !component) {
      continue;
    }
    const sanitizedPlugin = { name, component };
    for (const [field, maxLength] of Object.entries({
      version: 256,
      binaryPath: MAX_PLUGIN_LONG_STRING_LENGTH,
      sbomFile: MAX_PLUGIN_LONG_STRING_LENGTH,
      sha256: 256,
    })) {
      const sanitizedValue = sanitizeManifestString(
        pluginEntry?.[field],
        maxLength,
      );
      if (sanitizedValue) {
        sanitizedPlugin[field] = sanitizedValue;
      }
    }
    sanitizedManifest.plugins.push(sanitizedPlugin);
  }
  return sanitizedManifest.plugins.length ? sanitizedManifest : null;
}

function loadPluginManifest() {
  if (pluginManifest !== undefined) {
    return pluginManifest;
  }
  if (!PLUGIN_MANIFEST_FILE || !CDXGEN_PLUGINS_DIR) {
    pluginManifest = null;
    return pluginManifest;
  }
  try {
    const manifestRealPath = realpathSync(PLUGIN_MANIFEST_FILE);
    const manifestDirectory = dirname(manifestRealPath);
    const expectedManifestDirectory = realpathSync(CDXGEN_PLUGINS_DIR);
    const manifestStats = statSync(manifestRealPath);
    if (
      basename(manifestRealPath) !== "plugins-manifest.json" ||
      manifestDirectory !== expectedManifestDirectory ||
      !manifestStats.isFile() ||
      manifestStats.size > MAX_PLUGIN_MANIFEST_BYTES
    ) {
      pluginManifest = null;
      return pluginManifest;
    }
    pluginManifest = sanitizePluginManifest(
      JSON.parse(readFileSync(manifestRealPath, { encoding: "utf-8" })),
    );
  } catch (_err) {
    pluginManifest = null;
  }
  return pluginManifest;
}

function cloneSerializable(value) {
  if (!value || typeof value !== "object") {
    return value;
  }
  return JSON.parse(JSON.stringify(value));
}

function getPluginManifestEntry(toolName) {
  const manifest = loadPluginManifest();
  if (!manifest?.plugins?.length) {
    return undefined;
  }
  return manifest.plugins.find((entry) => entry?.name === toolName);
}

function mergeToolComponent(manifestComponent, existingComponent) {
  if (!manifestComponent) {
    return cloneSerializable(existingComponent);
  }
  if (!existingComponent) {
    return cloneSerializable(manifestComponent);
  }
  const merged = {
    ...cloneSerializable(manifestComponent),
    ...cloneSerializable(existingComponent),
  };
  for (const key of [
    "group",
    "name",
    "version",
    "description",
    "publisher",
    "purl",
    "bom-ref",
    "type",
  ]) {
    if (manifestComponent?.[key]) {
      merged[key] = manifestComponent[key];
    }
  }
  merged.hashes = manifestComponent?.hashes?.length
    ? manifestComponent.hashes
    : existingComponent?.hashes;
  merged.externalReferences = uniqueExternalReferences(
    (manifestComponent?.externalReferences || []).concat(
      existingComponent?.externalReferences || [],
    ),
  );
  merged.properties = uniqueProperties(
    (manifestComponent?.properties || []).concat(
      existingComponent?.properties || [],
    ),
  );
  merged.licenses =
    manifestComponent?.licenses?.length || !existingComponent?.licenses?.length
      ? manifestComponent?.licenses
      : existingComponent.licenses;
  merged.evidence = manifestComponent?.evidence || existingComponent?.evidence;
  return merged;
}

function uniqueExternalReferences(references) {
  const seen = new Set();
  const uniqueValues = [];
  for (const reference of references || []) {
    if (!reference?.url || !reference?.type) {
      continue;
    }
    const key = `${reference.type}\u0000${reference.url}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    uniqueValues.push(reference);
  }
  return uniqueValues;
}

const MAX_TOOL_HASH_BYTES = 256 * 1024 * 1024;

/**
 * The file a tool command runs: a bare name is looked up on PATH as the
 * shell would (PATHEXT on Windows, the execute bit elsewhere), and a path is
 * taken relative to the working directory of the invocation.
 *
 * @param {string} command Command as it was spawned
 * @param {string} [cwd] Working directory of the invocation
 * @returns {string|undefined} Real path of the executed file
 */
function resolveExecutedToolFile(command, cwd) {
  if (!command || typeof command !== "string") {
    return undefined;
  }
  if (!command.includes("/") && !command.includes("\\")) {
    return resolveExecutable(command, { executable: true, wholeName: true });
  }
  return resolveExecutable(
    isAbsolute(command) ? command : resolve(cwd || ".", command),
    { executable: true, wholeName: true },
  );
}

// SHA-256 of each tool file this process hashed, keyed by real path, size
// and modification time, so a tool component built once per certificate
// reads the file once.
const toolFileHashes = new Map();

function cachedSha256OfFile(filePath) {
  let key;
  try {
    const stats = statSync(filePath);
    key = `${realpathSync(filePath)}\u0000${stats.size}\u0000${stats.mtimeMs}`;
  } catch {
    return undefined;
  }
  if (!toolFileHashes.has(key)) {
    toolFileHashes.set(key, sha256OfFile(filePath));
  }
  return toolFileHashes.get(key);
}

/**
 * The SHA-256 the plugin manifest records for a bundled tool.
 *
 * @param {Object} entry Plugin manifest entry
 * @param {Object} component Manifest component of the tool
 * @returns {string|undefined} Lower-case hex digest
 */
function manifestSha256(entry, component) {
  const digest =
    entry?.sha256 ||
    component?.hashes?.find((hash) => hash?.alg === "SHA-256")?.content;
  return typeof digest === "string" ? digest.toLowerCase() : undefined;
}

function sha256OfFile(filePath) {
  // Streamed hashing in bounded chunks on an open descriptor whose size is
  // rechecked after opening, so a tool binary is never buffered whole and
  // a swapped file cannot exceed the cap (review L4).
  let fd;
  try {
    fd = openSync(filePath, "r");
    const size = fstatSync(fd).size;
    if (size > MAX_TOOL_HASH_BYTES) {
      return undefined;
    }
    const hash = createHash("sha256");
    const chunk = Buffer.alloc(1024 * 1024);
    let read = 0;
    let hashed = 0;
    while ((read = readSync(fd, chunk, 0, chunk.length, hashed)) > 0) {
      hashed += read;
      if (hashed > MAX_TOOL_HASH_BYTES) {
        return undefined;
      }
      hash.update(chunk.subarray(0, read));
    }
    return hashed === size ? hash.digest("hex") : undefined;
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) {
      closeSync(fd);
    }
  }
}

/**
 * Whether the executed file is the bundled tool: the same file, or a file
 * inside a bundled directory such as the osquery `.app` bundle on macOS.
 *
 * @param {string} executedFile Real path of the executed file
 * @param {string} bundledPath Bundled binary or bundle directory
 * @returns {boolean}
 */
function sameToolFile(executedFile, bundledPath) {
  if (!executedFile || !bundledPath) {
    return false;
  }
  let left;
  let right;
  try {
    left = realpathSync(executedFile);
    right = realpathSync(bundledPath);
  } catch {
    left = resolve(executedFile);
    right = resolve(bundledPath);
  }
  return left === right || left.startsWith(`${right}${sep}`);
}

/**
 * The manifest component of a plugin tool, corrected for the binary this
 * run actually executed (#5041). When an environment override such as
 * TRUSTINSPECTOR_CMD ran a different binary under the bundled name, the
 * manifest's version, hashes, purl and attestation evidence describe the
 * bundled binary, not the one that produced the inventory: the component
 * then names the executed binary, carries its own SHA-256 when it can be
 * read within bounds, and no version it cannot prove. When nothing was
 * recorded as executed, the caller is asserting the bundled tool ran and
 * the manifest component stands unchanged.
 */
function toolComponentForExecutedBinary(entry, component, toolName) {
  const recorded = getExecutedToolInvocation(toolName);
  // A renamed override binary is registered under its own basename, so the
  // logical-name lookup misses it (review L4). The environment override
  // resolvePluginBinary honors is the same command the run spawned: when
  // it resolves to a different file than the bundled one, that file is the
  // executed binary; when it resolves to the bundled path, the comparison
  // below proves sameness and the manifest identity stands.
  const overrideCommand = pluginEnvCommand(toolName);
  const invocation =
    recorded?.command || overrideCommand
      ? {
          command: recorded?.command || overrideCommand,
          cwd: recorded?.cwd,
        }
      : undefined;
  if (!invocation?.command) {
    return component;
  }
  const executedFile = resolveExecutedToolFile(
    invocation.command,
    invocation.cwd,
  );
  const bundledFile =
    entry?.binaryPath && PLUGIN_MANIFEST_FILE
      ? resolve(dirname(PLUGIN_MANIFEST_FILE), "..", entry.binaryPath)
      : undefined;
  if (executedFile && sameToolFile(executedFile, bundledFile)) {
    return component;
  }
  const hash = executedFile ? cachedSha256OfFile(executedFile) : undefined;
  // A copy of the bundled binary elsewhere is still the bundled release.
  if (hash && hash === manifestSha256(entry, component)) {
    return component;
  }
  if (
    !executedFile &&
    !invocation.command.includes("/") &&
    !invocation.command.includes("\\")
  ) {
    // A bare name no PATH entry resolves to here: bundled helpers are
    // spawned by absolute path, so this is a recording that never named a
    // file (a unit-test stub, a since-removed PATH shim). Nothing proves
    // the executed binary differed from the bundled one, so the manifest
    // identity stands rather than being stripped on suspicion.
    return component;
  }
  const executedName = toolNameOf(invocation.command) || toolName;
  const knownVersion = getExecutedTools().find(
    (tool) => tool.name === executedName,
  )?.version;
  const corrected = { ...component, name: executedName };
  delete corrected.evidence;
  delete corrected.purl;
  if (knownVersion) {
    corrected.version = knownVersion;
    corrected["bom-ref"] = `tool:${executedName}@${knownVersion}`;
  } else {
    delete corrected.version;
    corrected["bom-ref"] = `tool:${executedName}`;
  }
  if (hash) {
    corrected.hashes = [{ alg: "SHA-256", content: hash }];
  } else {
    delete corrected.hashes;
  }
  if (corrected.properties?.length) {
    corrected.properties = corrected.properties.map((property) =>
      property.name === "internal:binary_path"
        ? {
            name: property.name,
            value: executedFile
              ? basename(executedFile)
              : basename(invocation.command),
          }
        : property,
    );
  }
  return corrected;
}

/**
 * Look up plugin manifest entries for the given tool names and return their
 * CycloneDX tool component objects, de-duplicated by bom-ref.
 *
 * @param {string[]} [toolNames=[]] Plugin tool names to resolve.
 * @returns {Object[]} De-duplicated CycloneDX tool component objects.
 */
export function getPluginToolComponents(toolNames = []) {
  const components = [];
  const seenRefs = new Set();
  for (const toolName of uniqueSortedStrings(toolNames)) {
    const entry = getPluginManifestEntry(toolName);
    const manifestComponent = cloneSerializable(entry?.component);
    if (
      !manifestComponent?.["bom-ref"] ||
      seenRefs.has(manifestComponent["bom-ref"])
    ) {
      continue;
    }
    const component = toolComponentForExecutedBinary(
      entry,
      manifestComponent,
      toolName,
    );
    if (!component?.["bom-ref"] || seenRefs.has(component["bom-ref"])) {
      continue;
    }
    seenRefs.add(component["bom-ref"]);
    components.push(component);
  }
  return components;
}

function enrichToolComponents(existingTools = [], toolNames = []) {
  const manifestTools = getPluginToolComponents(toolNames);
  if (!existingTools?.length) {
    return manifestTools;
  }
  const toolMap = new Map();
  for (const tool of existingTools) {
    if (!tool) {
      continue;
    }
    toolMap.set(tool["bom-ref"] || tool.name || JSON.stringify(tool), tool);
  }
  for (const manifestTool of manifestTools) {
    const matchKey = Array.from(toolMap.keys()).find((key) => {
      const existing = toolMap.get(key);
      return (
        existing?.["bom-ref"] === manifestTool["bom-ref"] ||
        existing?.name === manifestTool.name
      );
    });
    if (matchKey) {
      toolMap.set(
        matchKey,
        mergeToolComponent(manifestTool, toolMap.get(matchKey)),
      );
      continue;
    }
    toolMap.set(manifestTool["bom-ref"], manifestTool);
  }
  return Array.from(toolMap.values());
}

const TRIVY_BIN = resolvePluginBinary("trivy", pluginRuntime);
const CARGO_AUDITABLE_BIN = resolvePluginBinary(
  "cargo-auditable",
  pluginRuntime,
);
const OSQUERY_BIN = resolvePluginBinary("osquery", pluginRuntime);
const DOSAI_BIN = resolvePluginBinary("dosai", pluginRuntime);
// The largest main assembly copied out of a single-file .NET application.
const MAX_BUNDLED_ASSEMBLY_BYTES = 64 * 1024 * 1024;
const TRUSTINSPECTOR_BIN = resolvePluginBinary("trustinspector", pluginRuntime);

// Blint bin
const BLINT_BIN = readEnvironmentVariable("BLINT_CMD") || "blint";

// sourcekitten
const SOURCEKITTEN_BIN = resolvePluginBinary("sourcekitten", pluginRuntime);

// TODO: Move the lists to a config file
const COMMON_RUNTIMES = [
  "java",
  "node",
  "nodejs",
  "nodejs-current",
  "deno",
  "bun",
  "python",
  "python3",
  "ruby",
  "ruby3",
  "php",
  "php7",
  "php8",
  "perl",
  "openjdk",
  "openjdk8",
  "openjdk11",
  "openjdk17",
  "openjdk21",
  "openjdk22",
  "openjdk23",
  "openjdk24",
  "openjdk25",
  "openjdk8-jdk",
  "openjdk11-jdk",
  "openjdk17-jdk",
  "openjdk21-jdk",
  "openjdk22-jdk",
  "openjdk23-jdk",
  "openjdk24-jdk",
  "openjdk25-jdk",
  "openjdk8-jre",
  "openjdk11-jre",
  "openjdk17-jre",
  "openjdk21-jre",
  "openjdk22-jre",
  "openjdk23-jre",
  "openjdk24-jre",
  "openjdk25-jre",
];

// Runtime packages whose name carries the series, such as Debian's ruby3.1
// and libruby3.1, openSUSE's libruby3_4-3_4 and Wolfi's ruby-3.3.
const VERSIONED_RUNTIME_PATTERNS = [
  /^(lib)?ruby\d+\.\d+(t64)?$/,
  /^ruby-\d+\.\d+$/,
  /^ruby-libs$/,
  /^libruby\d+_\d+-\d+_\d+$/,
];

/**
 * Run the `cargo-auditable` companion binary against the given source path and
 * return its stdout.
 *
 * @param {string} src Path to the Rust binary or source to inspect.
 * @returns {string|undefined} The tool's stdout, or undefined when the binary
 *   is unavailable or produced no output.
 */
export function getCargoAuditableInfo(src) {
  if (CARGO_AUDITABLE_BIN) {
    const result = safeSpawnSync(CARGO_AUDITABLE_BIN, [src]);
    if (result.status !== 0 || result.error) {
      reportMessage(
        "CDX1733",
        { tool: "cargo-auditable" },
        { ecosystem: "cargo", subject: src },
      );
      if (DEBUG_MODE && (result.stdout || result.stderr)) {
        console.error(
          redactPackageManagerOutput(result.stdout),
          redactPackageManagerOutput(result.stderr),
        );
      }
    }
    if (result) {
      const stdout = result.stdout;
      if (stdout) {
        return stdout;
      }
    }
  }
  return undefined;
}

/**
 * Check that sourcekitten (bundled plugin or SOURCEKITTEN_CMD) answers a
 * trivial syntax request.
 *
 * @param env {Object} Optional environment overrides merged over process.env
 * @returns {String} `ok`; `unavailable` when there is no bundled plugin and
 *   SOURCEKITTEN_CMD is unset; `not-found` when the configured executable does
 *   not exist; `failed` when it ran but could not answer
 */
export function probeSourcekitten(env) {
  if (!SOURCEKITTEN_BIN) {
    return "unavailable";
  }
  const result = safeSpawnSync(
    SOURCEKITTEN_BIN,
    ["syntax", "--text", "import Swift"],
    env ? { env: { ...process.env, ...env } } : undefined,
  );
  if (result?.error?.code === "ENOENT") {
    return "not-found";
  }
  if (result?.status === 0 && result.stdout) {
    try {
      JSON.parse(result.stdout);
      return "ok";
    } catch (_e) {
      // Plain-text errors on stdout are failures
    }
  }
  if (DEBUG_MODE) {
    console.log(
      "sourcekitten syntax probe failed:",
      `${result?.stderr || result?.error || ""}`
        .split("\n")
        .slice(0, 5)
        .map((l) => l.slice(0, 400))
        .join("\n"),
    );
  }
  return "failed";
}

/**
 * Execute sourcekitten plugin with the given arguments
 *
 * @param args {Array} Arguments
 * @param env {Object} Optional environment overrides merged over process.env,
 *   used to align sourcekitten with a specific Swift toolchain
 * @returns {undefined|Object} Command output
 */
export function executeSourcekitten(args, env) {
  if (!SOURCEKITTEN_BIN) {
    return undefined;
  }
  const result = safeSpawnSync(
    SOURCEKITTEN_BIN,
    args,
    env ? { env: { ...process.env, ...env } } : undefined,
  );
  if ((result.status !== 0 || result.error) && DEBUG_MODE) {
    // Failures echo whole clang invocations, so only the first diagnostic
    // lines are worth showing
    const diagnostics = `${result.stderr || ""}`.split("\n").slice(0, 5);
    console.log(
      `sourcekitten ${args?.[0]} failed:`,
      diagnostics.map((l) => l.slice(0, 400)).join("\n"),
    );
  }
  if (!result?.stdout) {
    return undefined;
  }
  try {
    return JSON.parse(result.stdout);
  } catch (_e) {
    // Oversized outputs are truncated at the spawn buffer limit, and
    // sourcekitten prints plain-text errors to stdout on some failures
    if (DEBUG_MODE) {
      console.log(
        `Ignoring unparseable sourcekitten ${args?.[0]} output of ${result.stdout.length} bytes.`,
      );
    }
    return undefined;
  }
}

/**
 * Canonicalise the distro vendor namespace of an OS package component
 * produced by trivy, regardless of whether trivy expressed the vendor via the
 * purl namespace or the component group (it is inconsistent between
 * packages). e.g. pkg:rpm/alma/... -> pkg:rpm/almalinux/... and
 * pkg:rpm/cbl-mariner/... -> pkg:rpm/azure-linux/... so the purls match the
 * vulnerability feeds. Also aligns the ``distro`` qualifier vendor prefix
 * (alma-9.8 -> almalinux-9.8, mariner-2.0 -> azure-linux-2.0), including
 * spellings that disagree with the namespace, and rebuilds ``group`` and
 * ``bom-ref`` from the rewritten purl.
 *
 * The namespace table is OS_NAMESPACE_ALIAS from lib/inventory/osinfo.js so
 * the trivy path and the os-release path (getDistroInfo) cannot drift apart.
 *
 * A `distro` qualifier that is not purl-safe (trivy emits Amazon Linux as
 * `amazon-2023.12.20260727+(Amazon Linux)`) is replaced with the os-release
 * derived value, or dropped when there is none: an unusable qualifier
 * invalidates the purl and fails validation for the whole BOM.
 *
 * @param {Object} comp trivy OS package component (mutated in place)
 * @param {Object} purlObj parsed PackageURL of comp.purl (mutated in place)
 * @param {string} name component package name (basename form)
 * @param {string} group component group derived from the trivy component name
 * @param {string} [distroId] canonical os-release distro id, e.g. "amazon-2023"
 * @returns {string} the canonicalised group
 */
export function canonicaliseOsPackageNamespace(
  comp,
  purlObj,
  name,
  group,
  distroId,
) {
  if (!purlObj) {
    return group;
  }
  // trivy invents a `bottlerocket` purl type for Bottlerocket host packages
  // (trivy pkg/purl/purl.go, packageurlTypeBottlerocket); the purl spec has
  // no such type — @cdxgen/cdx-purl has no generated type class for it, and
  // no vulnerability feed stores under it. Rewrite to the form cdxgen's own
  // os-release path produces for a Bottlerocket host: type rpm, namespace
  // bottlerocket (the os-release ID; OS_NAMESPACE_ALIAS needs no entry).
  // The distro qualifier trivy stamps (bottlerocket-<os version>) survives
  // unchanged. The caller's group is returned as for any other rpm distro
  // without an alias, so getOSPackages still records the rpm type and the
  // distro in allTypes (oci:image:componentTypes).
  if (purlObj.type === "bottlerocket") {
    purlObj.type = "rpm";
    purlObj.namespace = "bottlerocket";
    comp.group = "bottlerocket";
    comp.purl = build({
      type: purlObj.type,
      namespace: purlObj.namespace,
      name: name,
      version: purlObj.version || null,
      qualifiers: purlObj.qualifiers || null,
      subpath: purlObj.subpath || null,
    });
    comp["bom-ref"] = decodeURIComponent(comp.purl);
    return group;
  }
  if (!OS_PURL_TYPES.includes(purlObj.type)) {
    return group;
  }
  const os_ns = purlObj.namespace || group || "";
  const os_ns_alias = OS_NAMESPACE_ALIAS[os_ns];
  const distroQual = purlObj.qualifiers?.distro;
  let canonicalDistroQual = distroQual;
  if (os_ns_alias && distroQual?.startsWith(`${os_ns}-`)) {
    canonicalDistroQual = `${os_ns_alias}-${distroQual.slice(os_ns.length + 1)}`;
  }
  canonicalDistroQual = canonicalDistroQualifier(canonicalDistroQual);
  if (canonicalDistroQual && !isCleanDistroQualifier(canonicalDistroQual)) {
    canonicalDistroQual = isCleanDistroQualifier(distroId)
      ? distroId
      : undefined;
  }
  if (!os_ns_alias && canonicalDistroQual === distroQual) {
    return group;
  }
  group = os_ns_alias || purlObj.namespace || group || "";
  comp.group = group;
  purlObj.namespace = group;
  if (canonicalDistroQual !== distroQual) {
    if (canonicalDistroQual) {
      purlObj.qualifiers.distro = canonicalDistroQual;
    } else {
      delete purlObj.qualifiers.distro;
    }
  }
  comp.purl = build({
    type: purlObj.type,
    namespace: purlObj.namespace || null,
    name: name,
    version: purlObj.version || null,
    qualifiers: purlObj.qualifiers || null,
    subpath: purlObj.subpath || null,
  });
  comp["bom-ref"] = decodeURIComponent(comp.purl);
  return group;
}

/**
 * Repair a `distro` qualifier that cannot survive purl parsing, in place.
 *
 * trivy stamps Amazon Linux with the full pretty version — the qualifier
 * arrives as `distro=amazon-2023.12.20260727+%28Amazon+Linux%29`, whose spaces
 * and parentheses `Purl.parse` rejects outright ("Invalid character in
 * qualifier distro"). The component then bypasses every canonicalisation below
 * (they all need a parsed purl) and reaches the BOM verbatim, where schema
 * validation fails and the *entire* SBOM is discarded — an Amazon Linux scan
 * produces no output at all today.
 *
 * The release is already known from os-release, so the unusable value is
 * swapped for it; with no usable replacement the qualifier is dropped, since a
 * missing qualifier costs one matching hint while an invalid one costs the
 * whole document.
 *
 * @param {Object} comp component whose purl may carry an unusable qualifier
 * @param {string} [distroId] canonical os-release distro id, e.g. "amazon-2023"
 * @returns {Object} the same component
 */
export function repairOsComponentPurl(comp, distroId) {
  const purl = comp?.purl;
  if (!purl?.includes("distro=")) {
    return comp;
  }
  const match = /([?&]distro=)([^&]*)/.exec(purl);
  if (!match) {
    return comp;
  }
  let decoded = match[2];
  try {
    decoded = decodeURIComponent(match[2].replace(/\+/g, " "));
  } catch (_err) {
    // A value that cannot even be decoded is definitely not purl-safe
  }
  if (isCleanDistroQualifier(decoded)) {
    return comp;
  }
  const replacement = isCleanDistroQualifier(distroId)
    ? `${match[1]}${distroId}`
    : "";
  comp.purl = purl.replace(match[0], replacement).replace(/\?&/, "?");
  if (comp.purl.endsWith("?")) {
    comp.purl = comp.purl.slice(0, -1);
  }
  comp["bom-ref"] = decodeURIComponent(comp.purl);
  return comp;
}

/**
 * The components of trivy in an order that is the same in every scan. Trivy
 * sorts them by bom-ref, which is a random UUID for a package without a purl.
 *
 * @param {Object[]} components Components of trivy, which are not changed
 * @param {Map<string, string[]>} pathsByModule Paths of the programs each Go module is in
 * @returns {Object[]} the components by purl, or by name and version without one
 */
function inPackageOrder(components, pathsByModule) {
  const keyOf = ({ "bom-ref": ref, name, properties, purl, version }) =>
    JSON.stringify([
      purl || `${name}@${version}`,
      properties,
      pathsByModule.get(ref),
    ]);
  return components
    .map((component) => ({ component, key: keyOf(component) }))
    .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
    .map(({ component }) => component);
}

/**
 * Drop source-package shadow components that duplicate a real installed
 * package, in place.
 *
 * A shadow is emitted whenever an rpm/deb declares a source name different
 * from its own (bzip2-libs -> bzip2) so that scanners keying on source names
 * still match. When the source package is *itself* installed at the same
 * version, the shadow's purl is identical to the real component's and the two
 * collapse in trimComponents() — which keeps whichever was seen first and
 * never merges `tags`. Seen-first is trivy's listing order, so the outcome is
 * arbitrary: when the shadow wins, a genuinely installed package is reported
 * with `tags: ["source"]` and identity confidence 0, the very marker the
 * shadow carries so consumers can filter shadows out. That turns a real
 * package into a filtered-away one.
 *
 * Dropping the redundant shadow is loss-free: it duplicates the real
 * component's purl (so nothing that matches on purl changes) and its bom-ref
 * is byte-identical, so no dependency reference can dangle.
 *
 * @param {Array} pkgList component list, mutated in place
 * @returns {Array} the same list, for convenience
 */
export function dropRedundantSourceComponents(pkgList) {
  if (!Array.isArray(pkgList) || !pkgList.length) {
    return pkgList;
  }
  const installedPurls = new Set();
  for (const comp of pkgList) {
    if (comp?.purl && !comp?.tags?.includes("source")) {
      installedPurls.add(withoutArch(comp.purl));
    }
  }
  if (!installedPurls.size) {
    return pkgList;
  }
  for (let i = pkgList.length - 1; i >= 0; i--) {
    const comp = pkgList[i];
    if (
      comp?.tags?.includes("source") &&
      installedPurls.has(withoutArch(comp.purl))
    ) {
      pkgList.splice(i, 1);
    }
  }
  return pkgList;
}

// The arch qualifier deb and rpm purls give a source package.
const SOURCE_PACKAGE_ARCH = { deb: "source", rpm: "src" };

// A source shadow is named like an installed package of the same name and
// version, whatever arch either names, so arch is left out of the comparison.
function withoutArch(purl) {
  const [base, query] = `${purl}`.split("?");
  if (!query) {
    return base;
  }
  const kept = query
    .split("&")
    .filter((pair) => !pair.startsWith("arch="))
    .sort();
  return kept.length ? `${base}?${kept.join("&")}` : base;
}

// The versions of the source packages of a root filesystem that uses apk, by
// `<name>@<version>` of the packages built from them.
function readApkSourceVersions(src) {
  const location = APK_INSTALLED_DB_PATHS.find((path) =>
    isRootfsFile(src, path),
  );
  return apkSourceVersions(
    location
      ? readApkInstalledDb({
          databaseFile: rootfsReadPath(src, location),
          platform: "linux",
        }).packages
      : [],
  );
}

// The databases of rpm that the trivy helper opens in the scanned tree itself.
const RPM_SQLITE_DATABASES = [
  "usr/lib/sysimage/rpm/rpmdb.sqlite",
  "var/lib/rpm/rpmdb.sqlite",
  "usr/share/rpm/rpmdb.sqlite",
];

// How often trivy runs when another program that uses the tree disturbs it.
const MAX_TRIVY_RUNS = 3;

/**
 * List the packages of a root filesystem with trivy, and say so when the list
 * is missing or not complete.
 *
 * The helper of cdxgen-plugins-bin 4.8.0 and older opens the SQLite database
 * of rpm with its locks, and SQLite creates and removes files beside it. While
 * another scan reads the same tree, trivy can list the packages without their
 * capabilities, architecture, source and vendor and exit without an error, or
 * fail because a file it had listed is gone. Both last for a moment only, so
 * the scan is repeated.
 *
 * @param {string} src Directory of the root filesystem
 * @returns {Object|undefined} BOM of trivy, or undefined when it wrote none
 */
function scanRootfsWithTrivy(src) {
  let result;
  for (let run = 1; run <= MAX_TRIVY_RUNS; run++) {
    result = runTrivy(src);
    if (!result.problem) {
      if (!lacksRpmMetadata(result.bom, src)) {
        return result.bom;
      }
      result.problem =
        "trivy found the rpm packages but could not read all their metadata";
    } else if (!result.fileVanished) {
      break;
    }
  }
  const { bom, problem, stdout, stderr } = result;
  if (!isDryRun) {
    reportMessage("CDX1734", { path: src, reason: problem }, { subject: src });
  }
  if (DEBUG_MODE && (stdout || stderr)) {
    console.error(
      redactPackageManagerOutput(stdout),
      redactPackageManagerOutput(stderr),
    );
  }
  return bom;
}

/**
 * Run trivy once.
 *
 * @param {string} src Directory of the root filesystem
 * @returns {{bom: Object|undefined, problem: string|undefined, fileVanished: boolean, stdout: string|undefined, stderr: string|undefined}}
 *   The BOM, why it is missing or may not be complete, whether that is because
 *   a file disappeared during the scan, and the output of a run with a problem
 */
function runTrivy(src) {
  const trivyCacheDir = join(homedir(), ".cache", "trivy");
  try {
    safeMkdirSync(join(trivyCacheDir, "db"), { recursive: true });
    safeMkdirSync(join(trivyCacheDir, "java-db"), { recursive: true });
  } catch (_err) {
    // ignore errors
  }
  const tempDir = safeMkdtempSync(join(getTmpDir(), "trivy-cdxgen-"));
  const bomJsonFile = join(tempDir, "trivy-bom.json");
  // Trivy stops after five minutes by default, long before cdxgen does.
  const args = [
    "rootfs",
    "--cache-dir",
    trivyCacheDir,
    "--timeout",
    `${TIMEOUT_MS}ms`,
    "--output",
    bomJsonFile,
  ];
  if (DEBUG_MODE) {
    args.push("--debug");
  }
  args.push(src);
  if (DEBUG_MODE) {
    console.log("Executing", TRIVY_BIN, args.join(" "));
  }
  const result = safeSpawnSync(TRIVY_BIN, args);
  let problem;
  if (result.status !== 0 || result.error) {
    problem =
      result.error?.code === "ETIMEDOUT"
        ? "trivy ran out of time"
        : "trivy failed";
  }
  let bom;
  if (safeExistsSync(bomJsonFile)) {
    try {
      bom = JSON.parse(readFileSync(bomJsonFile, { encoding: "utf-8" }));
    } catch (_e) {
      bom = {};
      problem ??= "the output of trivy could not be read";
    }
  } else {
    problem ??= "trivy wrote no output";
  }
  if (tempDir?.startsWith(getTmpDir())) {
    if (DEBUG_MODE) {
      console.log(`Cleaning up ${tempDir}`);
    }
    safeRmSync(tempDir, { recursive: true, force: true });
  }
  // Without a problem, the output holds only the progress of the scan.
  const { stdout, stderr } = problem ? result : {};
  return {
    bom,
    problem,
    fileVanished:
      !result.error && `${stderr || ""}`.includes("no such file or directory"),
    stdout,
    stderr,
  };
}

/**
 * Whether trivy listed the packages of an rpm database without what the
 * database says about them. The helper reads the capabilities and the other
 * metadata separately, so either can be missing alone.
 *
 * @param {Object} bom BOM of trivy
 * @param {string} src Directory of the root filesystem
 * @returns {boolean} true when the capabilities or the other metadata of all
 *   packages are missing
 */
function lacksRpmMetadata(bom, src) {
  // A gpg-pubkey entry has no architecture and may be the only package.
  const packages = (bom?.components || []).filter(
    ({ name, purl }) =>
      purl?.startsWith("pkg:rpm/") && !name?.endsWith("gpg-pubkey"),
  );
  if (
    !packages.length ||
    !RPM_SQLITE_DATABASES.some((file) =>
      safeExistsSync(rootfsReadPath(src, file)),
    )
  ) {
    return false;
  }
  const values = (suffix) =>
    packages.flatMap(({ properties }) =>
      (properties || [])
        .filter(({ name }) => name?.endsWith(suffix))
        .map(({ value }) => value),
    );
  const architectures = values(":PackageArchitecture");
  if (!architectures.length) {
    return true;
  }
  // A package with an architecture provides its name with that architecture,
  // such as bash(x86-64).
  return (
    !["0", "false", "no", "off"].includes(
      readEnvironmentVariable("TRIVY_CDXGEN_INCLUDE_OS_CAPABILITIES")
        ?.trim()
        .toLowerCase(),
    ) &&
    architectures.some((value) => value !== "noarch") &&
    !values(":Capability").length
  );
}

/**
 * Get the packages installed in the container image filesystem.
 *
 * @param src {String} Source directory containing the extracted filesystem.
 * @param imageConfig {Object} Image configuration containing environment variables, command, entrypoints etc
 * @param options CLI options controlling inventory generation
 *
 * @returns {Object} Metadata containing packages, dependencies, etc
 */
export async function getOSPackages(src, imageConfig, options = {}) {
  if (isDryRun) {
    recordActivity({
      kind: "container",
      reason:
        "Dry run mode blocks Trivy-based OS package generation because it executes external tools and writes temporary output.",
      status: "blocked",
      target: src,
    });
    return {
      allTypes: new Set(),
      binPaths: [],
      bundledRuntimes: new Set(),
      bundledSdks: new Set(),
      dependenciesList: [],
      executables: [],
      osPackages: [],
      osPackageFiles: [],
      sharedLibs: [],
      services: [],
      tools: [],
    };
  }
  const pkgList = [];
  const osPackageEntries = [];
  const dependenciesList = [];
  const allTypes = new Set();
  const bundledSdks = new Set();
  const bundledRuntimes = new Set();
  let osPackageFiles = [];
  let unpackagedFiles = [];
  let services = [];
  let tools = [];
  // Trivy's refs, and the refs of the components they became.
  const tmpDependencies = {};
  const keptRefs = new Map();
  let goPrograms = [];
  const fileFacts = {
    capabilitiesByPath: normalizeFileCapabilities(
      options?.exportData?.fileCapabilities || options?.fileCapabilities,
    ),
    modesByPath: normalizeFileModes(
      options?.exportData?.fileModes || options?.fileModes,
    ),
    digestsByPath:
      options?.exportData?.fileDigests instanceof Map
        ? options.exportData.fileDigests
        : undefined,
    layerFiles:
      options?.exportData?.layerFiles instanceof Map
        ? options.exportData.layerFiles
        : undefined,
    pathsByFoldedName:
      options?.exportData?.pathsByFoldedName instanceof Map
        ? options.exportData.pathsByFoldedName
        : undefined,
    suppressCapabilities: isWindowsContainerImage(imageConfig, options),
    suppressModeFacts: isWindowsContainerImage(imageConfig, options) || isWin,
  };
  let binPaths = extractPathEnv(imageConfig?.Env);
  if (!binPaths?.length) {
    const rootBinPaths = getDirs(src, "{sbin,bin}", true, false);
    const usrBinPaths = getDirs(
      src,
      "/{app,opt,usr,home}/**/{sbin,bin}",
      true,
      true,
    );
    binPaths = Array.from(
      new Set(
        rootBinPaths
          .concat(usrBinPaths)
          .map((f) => relative(src, f))
          .filter(Boolean),
      ),
    ).sort();
    if (binPaths.length) {
      recordDegradation("binary.paths.inferred", {
        ecosystem: "generic",
        tool: "trivy",
        impact: "none",
        path: src,
        detail:
          "The image config carried no PATH, so executable directories were inferred by scanning the filesystem.",
      });
    }
    if (DEBUG_MODE && binPaths.length) {
      console.log(
        `Falling back to inferred binary paths for ${src}: ${binPaths.join(", ")}`,
      );
    }
  }
  // trivy-cdxgen only scans a root filesystem; it has no `image` command. The
  // caller hands over the exported image directory, so a missing path means
  // the export failed and there is nothing for trivy to scan.
  const rootfsPresent = TRIVY_BIN ? safeExistsSync(src) : false;
  if (TRIVY_BIN && !rootfsPresent) {
    reportMessage(
      "CDX1731",
      { path: src, image: containerImage() },
      { subject: src },
    );
  }
  if (TRIVY_BIN && rootfsPresent) {
    const tmpBom = scanRootfsWithTrivy(src);
    if (tmpBom) {
      const osReleaseData = readOsRelease(src);
      if (DEBUG_MODE) {
        console.log(osReleaseData);
      }
      // The distro of the rootfs is decided in getDistroInfo, which an OBOM run
      // on the same system reads too, so a package gets the same qualifiers
      // from either scan. distro_name is a real release codename/token
      // (bookworm, jammy, rhel, alpine-3.24), never a distro *display name*:
      // "Rocky Linux" or "AlmaLinux" is dropped, since RPM distros track
      // packages flat and a display name there breaks downstream vuln-db
      // matching. distro is ID-VERSION_ID with the vendor canonicalised (e.g.
      // "mariner-2.0" -> "azure-linux-2.0"), so every spelling of one release
      // yields a single qualifier value; it overwrites trivy's own qualifier
      // below.
      const distroInfo = getDistroInfo(src);
      // Both are stamped on the purl of every package below, and os-release
      // belongs to the scanned image: a value that is not purl-safe, or longer
      // than any release is named, is left out.
      let distro_codename = isCleanDistroQualifier(distroInfo.distroName)
        ? distroInfo.distroName
        : "";
      const distro_id = isCleanDistroQualifier(distroInfo.distroId)
        ? distroInfo.distroId
        : "";
      tools = enrichToolComponents(
        (Array.isArray(tmpBom?.metadata?.tools)
          ? tmpBom.metadata.tools
          : tmpBom?.metadata?.tools?.components || []
        ).filter((tool) => tool?.["bom-ref"] && tool?.name !== "cdxgen"),
        ["trivy", "trustinspector"],
      );
      const toolRefs = extractToolRefs(
        { components: tools },
        (tool) => tool?.name !== "cdxgen",
      );
      // Packages of a distro trivy does not recognise have no purl. Those of
      // OpenWrt are read by addDatabasePackages.
      if (!isOpenWrtRoot(src)) {
        addMissingOsPackagePurls(tmpBom, src);
      }
      (tmpBom.dependencies || []).forEach((d) => {
        tmpDependencies[d.ref] = d.dependsOn;
      });
      if (tmpBom?.components) {
        const { programs, pathsByModule } = collectTrivyGoPrograms(
          tmpBom.components,
          tmpDependencies,
        );
        goPrograms = programs;
        const keptComponents = [];
        const apkSources = tmpBom.components.some((comp) =>
          comp.purl?.startsWith("pkg:apk/"),
        )
          ? readApkSourceVersions(src)
          : new Map();
        for (const comp of inPackageOrder(tmpBom.components, pathsByModule)) {
          if (comp.purl) {
            const origBomRef = comp["bom-ref"];
            // Fix the group
            let group = dirname(comp.name);
            const name = basename(comp.name);
            let purlObj;
            if (group === ".") {
              group = "";
            }
            comp.group = group;
            comp.name = name;
            const modularityLabel = extractModularityLabel(comp);
            repairOsComponentPurl(comp, distro_id);
            try {
              purlObj = Purl.parse(comp.purl);
              purlObj.qualifiers = purlObj.qualifiers || {};
              if (
                OS_PURL_TYPES.includes(purlObj.type) &&
                "arch" in purlObj.qualifiers &&
                !isRealArchitecture(purlObj.qualifiers.arch)
              ) {
                // trivy writes arch=None for a package with no architecture,
                // such as an rpm's gpg-pubkey; a package has the architecture
                // it has, or none, as in an OBOM.
                delete purlObj.qualifiers.arch;
                comp.purl = build({
                  type: purlObj.type,
                  namespace: purlObj.namespace || null,
                  name: name,
                  version: purlObj.version || null,
                  qualifiers: Object.keys(purlObj.qualifiers).length
                    ? purlObj.qualifiers
                    : null,
                  subpath: purlObj.subpath || null,
                });
                comp["bom-ref"] = decodeURIComponent(comp.purl);
              }
            } catch (_err) {
              // continue regardless of error
            }
            // Canonicalise the distro vendor namespace (see
            // canonicaliseOsPackageNamespace) before any later bom-ref
            // rebuild so the rewritten purl, group and bom-ref stay in sync.
            group = canonicaliseOsPackageNamespace(
              comp,
              purlObj,
              name,
              group,
              distro_id,
            );
            if (
              group === "" &&
              purlObj &&
              OS_PURL_TYPES.includes(purlObj["type"])
            ) {
              try {
                if (purlObj?.namespace && purlObj.namespace !== "") {
                  group =
                    OS_NAMESPACE_ALIAS[purlObj.namespace] || purlObj.namespace;
                  comp.group = group;
                  purlObj.namespace = group;
                }
                if (distro_id?.length) {
                  purlObj.qualifiers["distro"] = distro_id;
                }
                allTypes.add(purlObj.type);
                // Prefix distro codename for ubuntu
                if (purlObj?.qualifiers?.distro) {
                  allTypes.add(purlObj.qualifiers.distro);
                  if (OS_DISTRO_ALIAS[purlObj.qualifiers.distro]) {
                    distro_codename =
                      OS_DISTRO_ALIAS[purlObj.qualifiers.distro];
                  } else if (group === "alpine") {
                    const dtmpA = purlObj.qualifiers.distro.split(".");
                    if (dtmpA && dtmpA.length > 2) {
                      distro_codename = `${dtmpA[0]}.${dtmpA[1]}`;
                    }
                  } else if (group === "photon") {
                    const dtmpA = purlObj.qualifiers.distro.split("-");
                    if (dtmpA && dtmpA.length > 1) {
                      distro_codename = dtmpA[0];
                    }
                  } else if (
                    group === "redhat" &&
                    // Red Hat's other products, such as its hardened images,
                    // are not a release of Enterprise Linux.
                    purlObj.qualifiers.distro.startsWith("redhat-")
                  ) {
                    const dtmpA = purlObj.qualifiers.distro.split(".");
                    if (dtmpA && dtmpA.length > 1) {
                      distro_codename = dtmpA[0].replace(
                        "redhat",
                        "enterprise_linux",
                      );
                    }
                  }
                }
                if (distro_codename !== "") {
                  purlObj.qualifiers["distro_name"] = distro_codename;
                  allTypes.add(distro_codename);
                  allTypes.add(purlObj.namespace);
                }
                // Rebuilt whether or not the distro has a codename: the distro
                // stamped above is ID-VERSION_ID for every distro, and a purl
                // left as trivy wrote it keeps trivy's own spelling (a bare
                // 20230201 for a Wolfi image).
                comp.purl = build({
                  type: purlObj.type,
                  namespace: purlObj.namespace || null,
                  name: name,
                  version: purlObj.version || null,
                  qualifiers: purlObj.qualifiers || null,
                  subpath: purlObj.subpath || null,
                });
                comp["bom-ref"] = decodeURIComponent(comp.purl);
              } catch (_err) {
                // continue regardless of error
              }
            }
            if (comp.purl.includes("epoch=")) {
              try {
                const epoch = purlObj.qualifiers?.epoch;
                // trivy seems to be removing the epoch from the version and moving it to a qualifier
                // let's fix this hack to improve confidence.
                if (epoch) {
                  purlObj.version = `${epoch}:${purlObj.version}`;
                  comp.version = purlObj.version;
                }
                comp.evidence = {
                  identity: [
                    {
                      field: "purl",
                      confidence: 1,
                      methods: [
                        {
                          technique: "other",
                          confidence: 1,
                          value: comp.purl,
                        },
                      ],
                    },
                  ],
                };
                if (distro_id?.length) {
                  purlObj.qualifiers["distro"] = distro_id;
                }
                if (distro_codename?.length) {
                  purlObj.qualifiers["distro_name"] = distro_codename;
                }
                allTypes.add(purlObj.namespace);
                comp.purl = build({
                  type: purlObj.type,
                  namespace: purlObj.namespace || null,
                  name: name,
                  version: purlObj.version || null,
                  qualifiers: purlObj.qualifiers || null,
                  subpath: purlObj.subpath || null,
                });
                comp["bom-ref"] = decodeURIComponent(comp.purl);
              } catch (err) {
                // continue regardless of error
                console.log(err);
              }
            }
            attachIdentityTools(comp, toolRefs);
            // Fix licenses
            if (
              comp.licenses &&
              Array.isArray(comp.licenses) &&
              comp.licenses.length
            ) {
              const newLicenses = [];
              for (const aLic of comp.licenses) {
                if (aLic?.license?.name) {
                  if (isSpdxLicenseExpression(aLic.license.name)) {
                    newLicenses.push({ expression: aLic.license.name });
                  } else {
                    const possibleId = findLicenseId(aLic.license.name);
                    if (possibleId !== aLic.license.name) {
                      newLicenses.push({ license: { id: possibleId } });
                    } else {
                      newLicenses.push({
                        license: { name: aLic.license.name },
                      });
                    }
                  }
                } else if (
                  aLic?.license &&
                  Object.keys(aLic).length &&
                  Object.keys(aLic.license).length
                ) {
                  newLicenses.push(aLic);
                }
              }
              comp.licenses = adjustLicenseInformation(newLicenses);
            }
            // Trivy takes `Artistic` for version 2.0 and the name of a file in
            // common-licenses for the version the package uses.
            if (comp.purl?.startsWith("pkg:deb/")) {
              const licenses = readDebianLicenses(src, comp.name);
              if (licenses?.length) {
                comp.licenses = licenses;
              } else if (licenses) {
                delete comp.licenses;
              }
            }
            // Fix hashes
            if (
              comp.hashes &&
              Array.isArray(comp.hashes) &&
              comp.hashes.length
            ) {
              const hashContent = comp.hashes[0].content;
              if (!hashContent || hashContent.length < 32) {
                delete comp.hashes;
              }
            }
            const programPaths = pathsByModule.get(origBomRef);
            if (programPaths) {
              comp.evidence = {
                ...comp.evidence,
                occurrences: programPaths.map((location) => ({ location })),
              };
              // Newer versions of the wrapper repeat the path here.
              comp.properties = comp.properties?.filter(
                (prop) => prop.name !== "aquasecurity:trivy:FilePath",
              );
            }
            const compProperties = comp.properties;
            const trivyMetadata = extractTrivyOsPackageMetadata(compProperties);
            const fallbackIdentityProperties = promoteTrivyOsPackageIdentity(
              comp,
              trivyMetadata,
            );
            let { srcName, srcVersion, srcRelease, epoch } = trivyMetadata;
            // Plugins 4.8.0 and older give the source of an apk package the
            // version of the package, which a subpackage can have of its own.
            const apkKey = `${comp.name}@${comp.version}`;
            if (comp.purl?.startsWith("pkg:apk/") && apkSources.has(apkKey)) {
              srcVersion = apkSources.get(apkKey);
            }
            // See issue #2067
            if (srcVersion && srcRelease) {
              srcVersion = `${srcVersion}-${srcRelease}`;
            }
            if (epoch) {
              srcVersion = `${epoch}:${srcVersion}`;
            }
            const labelProperties = modularityLabel
              ? [{ name: "cdx:os:modularityLabel", value: modularityLabel }]
              : [];
            if (
              trivyMetadata.retainedProperties.length ||
              fallbackIdentityProperties.length ||
              labelProperties.length
            ) {
              comp.properties = uniqueProperties(
                trivyMetadata.retainedProperties
                  .concat(fallbackIdentityProperties)
                  .concat(labelProperties),
              );
            } else {
              delete comp.properties;
            }
            // Trivy names where it read each digest, so the hash of a Go
            // module is known to be its `h1:` checksum rather than a file
            // digest.
            if (
              comp.hashes?.some((hash) =>
                comp.properties?.some(
                  (prop) =>
                    prop.name === "aquasecurity:trivy:SourcedDigest" &&
                    prop.value === `go-module-h1:sha256:${hash.content}`,
                ),
              )
            ) {
              labelGoModuleHash(comp);
            }
            // The version of a main module can come from a linker flag, where
            // it is often written without the `v` that Go versions start with.
            if (
              comp.purl?.startsWith("pkg:golang/") &&
              /^\d+\.\d+\.\d+/.test(comp.version || "")
            ) {
              comp.purl = comp.purl.replace(/@(?=\d[^@]*$)/, "@v");
              comp.version = `v${comp.version}`;
            }
            // A golang purl carries the module path in its namespace, and the
            // Go standard library has no module path — trivy reports it as the
            // bare name `stdlib`, which is not a valid purl. The component is
            // worth keeping, since the toolchain version is a real signal, so
            // the purl is dropped rather than given an invented namespace. The
            // CPE of the release lets a scanner match it.
            if (
              comp.purl?.startsWith("pkg:golang/") &&
              !tryBuildPurl({
                type: "golang",
                namespace: comp.group || null,
                name: comp.name,
                version: comp.version || null,
              })
            ) {
              comp["bom-ref"] = decodeURIComponent(comp.purl);
              delete comp.purl;
              if (comp.name === "stdlib") {
                const { cpe } = goStdlibComponent(
                  `go${comp.version?.replace(/^v/, "")}`,
                );
                if (cpe) {
                  comp.cpe = cpe;
                }
              }
            }
            // Bug fix: We can get bom-ref like this: pkg:rpm/sles/libstdc%2B%2B6@14.2.0+git10526-150000.1.6.1?arch=x86_64&distro=sles-15.5
            if (
              comp["bom-ref"] &&
              comp.purl &&
              comp["bom-ref"] !== decodeURIComponent(comp.purl)
            ) {
              comp["bom-ref"] = decodeURIComponent(comp.purl);
            }
            pkgList.push(comp);
            if (
              trivyMetadata.installedFiles.length ||
              comp.purl?.startsWith("pkg:deb/")
            ) {
              osPackageEntries.push({
                capabilities: trivyMetadata.capabilities,
                commandPaths: trivyMetadata.installedCommandPaths,
                commands: trivyMetadata.installedCommands,
                files: trivyMetadata.installedFiles,
                ghostFiles: trivyMetadata.ghostFiles,
                packageName: comp.name,
                packageRef: comp["bom-ref"],
                packageVersion: comp.version,
              });
            }
            detectSdksRuntimes(comp, bundledSdks, bundledRuntimes);
            keptRefs.set(origBomRef, comp["bom-ref"]);
            keptComponents.push([origBomRef, comp]);
            // HACK: Many vulnerability databases, including vdb, track vulnerabilities based on source package names :(
            // If there is a source package defined we include it as well to make such SCA scanners work.
            // As a compromise, we reduce the confidence to zero so that there is a way to filter these out.
            if (srcName && srcVersion && srcName !== comp.name) {
              const newComp = Object.assign({}, comp);
              newComp.name = srcName;
              newComp.version = srcVersion;
              newComp.tags = ["source"];
              // These are the digests of the binary package
              delete newComp.hashes;
              newComp.evidence = {
                identity: [
                  {
                    field: "purl",
                    confidence: 0,
                    methods: [
                      {
                        technique: "filename",
                        confidence: 0,
                        value: comp.name,
                      },
                    ],
                  },
                ],
              };
              // Track upstream and source versions as qualifiers
              if (purlObj) {
                const newCompQualifiers = {
                  ...purlObj.qualifiers,
                };
                delete newCompQualifiers.epoch;
                if (epoch) {
                  newCompQualifiers.epoch = epoch;
                }
                // A source package is built for no architecture. The deb and
                // rpm purl types name it `source` and `src`; copying the arch
                // of whichever binary led here (`all` from a -doc package)
                // misnames it.
                const sourceArch = SOURCE_PACKAGE_ARCH[purlObj.type];
                if (sourceArch && newCompQualifiers.arch) {
                  newCompQualifiers.arch = sourceArch;
                }
                newComp.purl = build({
                  type: purlObj.type,
                  namespace: purlObj.namespace || null,
                  name: srcName,
                  version: srcVersion || null,
                  qualifiers: newCompQualifiers || null,
                  subpath: purlObj.subpath || null,
                });
              }
              newComp["bom-ref"] = decodeURIComponent(newComp.purl);
              delete newComp.properties;
              attachIdentityTools(newComp, toolRefs);
              pkgList.push(newComp);
              detectSdksRuntimes(newComp, bundledSdks, bundledRuntimes);
            }
          }
        }
        for (const [origBomRef, comp] of keptComponents) {
          dependenciesList.push(
            retrieveDependencies(tmpDependencies, origBomRef, comp, keptRefs),
          );
        }
      }
    }
  }
  dropRedundantSourceComponents(pkgList);
  // Trivy reads none of the databases of opkg, pacman and xbps, nor the
  // packages of an OpenWrt release that uses apk.
  addDatabasePackages(src, {
    allTypes,
    dependenciesList,
    osPackageEntries,
    pkgList,
  });
  const rootfsRepositoryInventory = await collectRootfsRepositoryInventory(
    src,
    options,
  );
  if (rootfsRepositoryInventory.components.length) {
    pkgList.push(...rootfsRepositoryInventory.components);
  }
  if (rootfsRepositoryInventory.dependenciesList.length) {
    dependenciesList.push(...rootfsRepositoryInventory.dependenciesList);
  }
  const {
    components: ownedFileComponents,
    dependenciesList: ownedFileDependencies,
    ownedFilePaths,
    ownerByPath,
    services: ownedServices,
  } = await createOSPackageFileComponents(src, osPackageEntries, fileFacts);
  if (ownedFileComponents.length) {
    osPackageFiles = ownedFileComponents;
  }
  if (ownedFileDependencies.length) {
    dependenciesList.push(...ownedFileDependencies);
  }
  if (ownedServices.length) {
    services = ownedServices;
  }
  pkgList.push(...collectLinuxFirmware(src, pkgList, ownerByPath, options));
  let executables = [];
  if (binPaths?.length) {
    executables = await fileComponents(
      src,
      collectExecutables(src, binPaths, ownedFilePaths),
      "executable",
      fileFacts,
    );
  }
  // Directories containing shared libraries
  const defaultLibPaths = [
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/usr/local/lib64",
    "/usr/local/lib",
    "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
    "/lib/i386-linux-gnu",
    "/usr/lib/i386-linux-gnu",
    "/lib/arm-linux-gnueabihf",
    "/usr/lib/arm-linux-gnueabihf",
    "/opt/**/lib",
    "/root/**/lib",
  ];
  const sharedLibs = await fileComponents(
    src,
    collectSharedLibs(
      src,
      defaultLibPaths,
      "/etc/ld.so.conf",
      "/etc/ld.so.conf.d/*.conf",
      ownedFilePaths,
      // Apache loads libphp*.so from a modules directory that is two levels
      // below /usr, which the default one-level globs miss.
      [
        "**/usr/lib/apache2/modules/libphp*.so",
        "**/usr/lib/httpd/modules/libphp*.so",
        "**/usr/lib64/httpd/modules/libphp*.so",
      ],
    ),
    "shared_library",
    fileFacts,
  );
  dependenciesList.push(
    ...linkGoProgramFiles(
      goPrograms,
      tmpDependencies,
      keptRefs,
      [...osPackageFiles, ...executables, ...sharedLibs],
      src,
    ),
  );
  // Go executables carry the toolchain they were built with in their
  // buildinfo header. The stdlib is statically linked, so that version
  // decides whether the binary applies Go's CVE-2026-111943 distrust list.
  const goBuildInventory = collectGoBuildInfo(executables, src);
  if (goBuildInventory.stdlibComponents.length) {
    pkgList.push(...goBuildInventory.stdlibComponents);
  }
  if (goBuildInventory.dependencies.length) {
    dependenciesList.push(...goBuildInventory.dependencies);
  }
  // An installed Go toolchain, such as the /usr/local/go the cdxgen image
  // ships, is a GOROOT: a VERSION file next to bin/go names its version,
  // read without executing anything from the image.
  const goToolchainInventory = collectGoToolchainInfo(
    src,
    ownedFilePaths,
    imageConfig?.Env,
    executables,
  );
  if (goToolchainInventory.toolchainComponents.length) {
    pkgList.push(...goToolchainInventory.toolchainComponents);
  }
  if (goToolchainInventory.dependencies.length) {
    dependenciesList.push(...goToolchainInventory.dependencies);
  }
  // The JDKs no package owns: the Temurin of the eclipse-temurin images, the
  // sdkman JDKs of cdxgen's own images, a tarball unpacked under /opt. A
  // `release` file next to bin/java names the build; nothing is executed.
  // The JDKs OS packages installed carry the same facts, so the audit rules
  // cover them; the architecture comes from the package's purl.
  annotateOsPackageJdks(pkgList);
  const jdkInventory = collectJdkInfo(
    src,
    ownedFilePaths,
    imageConfig?.Env,
    executables,
    pkgList
      .filter(
        (component) =>
          /^pkg:(?:deb|rpm|apk|alpm)\//.test(component?.purl || "") &&
          !component.tags?.includes("source"),
      )
      .map((component) => component.name),
  );
  if (jdkInventory.jdkComponents.length) {
    pkgList.push(...jdkInventory.jdkComponents);
  }
  if (jdkInventory.dependencies.length) {
    dependenciesList.push(...jdkInventory.dependencies);
  }
  // Source-built PHP (the Docker Official image, FrankenPHP and custom
  // /usr/local builds) is unpackaged, so its version is only visible in the
  // binaries and the installed php_version.h.
  const phpBuildInventory = collectPhpBuildInfo(executables, sharedLibs, src);
  if (phpBuildInventory.runtimeComponents.length) {
    pkgList.push(...phpBuildInventory.runtimeComponents);
  }
  if (phpBuildInventory.dependencies.length) {
    dependenciesList.push(...phpBuildInventory.dependencies);
  }
  // Node.js from the Docker Official images, the release tarballs, nvm, fnm or
  // volta is unpackaged, so its version is only visible in the binary.
  const nodeBuildInventory = collectNodeBuildInfo(executables, sharedLibs, src);
  if (nodeBuildInventory.runtimeComponents.length) {
    pkgList.push(...nodeBuildInventory.runtimeComponents);
  }
  if (nodeBuildInventory.dependencies.length) {
    dependenciesList.push(...nodeBuildInventory.dependencies);
  }
  // Ruby from the Docker Official images, ruby-build, rbenv, rvm, asdf, mise
  // or chruby is unpackaged; its version is in rbconfig.rb and libruby.
  const rubyBuildInventory = collectRubyBuildInfo(executables, sharedLibs, src);
  if (rubyBuildInventory.runtimeComponents.length) {
    pkgList.push(...rubyBuildInventory.runtimeComponents);
  }
  if (rubyBuildInventory.dependencies.length) {
    dependenciesList.push(...rubyBuildInventory.dependencies);
  }
  // A Ruby an OS package installed is named by that package; it also gets
  // its upstream identity, without a CPE, so a BOM names the interpreter both
  // ways.
  pkgList.push(...deriveOsPackagedRubyRuntimes(pkgList));
  const rootfsFiles = listRootfsFiles(src);
  // The other languages that images build from source or unpack, such as Python
  // and Perl
  const runtimeInventory = collectLanguageRuntimes(
    [...executables, ...sharedLibs],
    src,
    rootfsFiles,
    new Set(ownedFilePaths),
  );
  pkgList.push(...runtimeInventory.components);
  dependenciesList.push(...runtimeInventory.dependencies);
  // The .NET images and dotnet-install.sh put the runtime under a dotnet root
  // without a package manager, and distros package it under names of their own.
  // Its deps.json names the runtime pack. A published application lists its
  // NuGet packages, and the runtime of a self-contained one, in its own
  // deps.json, which a single-file application holds inside its executable.
  const bundledApplications = [];
  const dotnetDependencies = new Map();
  const dotnetAppPackages = collectDotnetAppPackages(src, ownedFilePaths, {
    files: rootfsFiles,
    onDependencies: (ref, dependsOn) => dotnetDependencies.set(ref, dependsOn),
    onBundle: (bundle) => {
      const application = findBundledDotnetApplication(src, bundle);
      if (application && bundledApplications.length < MAX_APPLICATIONS) {
        bundledApplications.push(application);
      }
    },
  });
  const dotnetComponents = [
    ...collectDotnetRuntimes(src),
    ...dotnetAppPackages,
  ];
  if (dotnetComponents.length) {
    markOsInstalledOccurrences(dotnetComponents, ownerByPath);
    pkgList.push(...dotnetComponents);
    for (const component of dotnetComponents) {
      const ref = component["bom-ref"];
      dependenciesList.push({
        ref,
        dependsOn: dotnetDependencies.get(ref) || [],
      });
    }
  }
  for (const application of [
    ...findDotnetApplications(src, ownedFilePaths, rootfsFiles),
    ...bundledApplications,
  ]) {
    const component = createDotnetApplicationComponent(
      application,
      application.bundledAssembly
        ? getBundledAssemblyFileVersion(application, src)
        : getAssemblyFileVersion(application.assemblyPath),
    );
    if (!component) {
      thoughtLog(
        `I found ${application.app.repository} at ${application.location}, but not its version, so I am leaving it out.`,
      );
      continue;
    }
    pkgList.push(component);
    dependenciesList.push({
      ref: component["bom-ref"],
      dependsOn: dotnetApplicationDependencies(application, dotnetAppPackages),
    });
  }
  // An extension that the PECL installer recorded is listed as its package.
  const pearInventory = collectPearPackages(src, rootfsFiles);
  const packagedPaths = [
    ...ownedFilePaths,
    ...pearInventory.extensions.map((path) => `/${path}`),
  ];
  if (!isWindowsContainerImage(imageConfig, options)) {
    unpackagedFiles = await createUnpackagedFileComponents(
      src,
      [...osPackageFiles, ...executables, ...sharedLibs],
      packagedPaths,
      fileFacts,
    );
  }
  // The applications of an Erlang system: those of Erlang/OTP, and those of
  // programs such as RabbitMQ and of Elixir releases.
  const erlangInventory = collectErlangApplications(src, rootfsFiles);
  markOsInstalledOccurrences(erlangInventory.components, ownerByPath);
  pkgList.push(...erlangInventory.components);
  dependenciesList.push(...erlangInventory.dependencies);
  // PHP programs in one archive hold the Composer packages they use, and the
  // package managers of several languages keep records of what they installed.
  // The caller turns these packages into components.
  const languagePackages = [];
  for (const { components, dependencies } of [
    await collectPharPackages(src, rootfsFiles),
    await collectPythonPrograms(src, rootfsFiles),
    pearInventory,
    collectCpanPackages(src, rootfsFiles),
    collectLanguageStores(src, rootfsFiles),
  ]) {
    markOsInstalledOccurrences(components, ownerByPath);
    languagePackages.push(...components);
    dependenciesList.push(...dependencies);
  }
  // A Brotli decoder compiled into a native file that no package manager owns
  // (Node.js, Python wheels, PHP and Ruby extensions, the .NET runtime, static
  // binaries) is only visible by reading the file.
  const brotliInventory = await collectBrotliDecoders(
    executables,
    sharedLibs,
    src,
    ownedFilePaths,
  );

  if (brotliInventory.components.length) {
    pkgList.push(...brotliInventory.components);
  }
  if (brotliInventory.dependencies.length) {
    dependenciesList.push(...brotliInventory.dependencies);
  }
  const nativeExtensionFiles = brotliInventory.extensionFiles;
  if (isFeatureEnabled(options, RUST_CRATES_FLAG)) {
    const rustInventory = await collectRustCrates(src, rootfsFiles, [
      ...osPackageFiles,
      ...executables,
      ...sharedLibs,
      ...nativeExtensionFiles,
    ]);
    // One at a time: the programs decide how many there are, and a call takes
    // only so many arguments.
    for (const crate of rustInventory.components) {
      pkgList.push(crate);
    }
    for (const dependency of rustInventory.dependencies) {
      dependenciesList.push(dependency);
    }
    nativeExtensionFiles.push(...rustInventory.programFiles);
  }
  // The PHP extensions in the directories of the system are listed by now, but
  // not those below /usr/local or /opt.
  const phpExtensions = findUnnamedPhpExtensions(rootfsFiles, [
    ...packagedPaths,
    ...listedPaths([
      ...osPackageFiles,
      ...executables,
      ...sharedLibs,
      ...unpackagedFiles,
      ...nativeExtensionFiles,
    ]),
  ]).filter((path) => !packageStoreOf(path));
  nativeExtensionFiles.push(
    ...(await nativeFileComponents(src, phpExtensions, "shared_library")),
  );
  return {
    osPackages: pkgList,
    languagePackages,
    osPackageFiles,
    unpackagedFiles,
    // Extension modules that carry a Brotli decoder, PHP extensions outside the
    // system's directories that nothing describes, and Rust programs there when
    // their crates are listed. They are apart
    // from sharedLibs so the unpackaged-library count still counts what the
    // loader's directories hold.
    nativeExtensionFiles,
    ownerByPath,
    dependenciesList,
    allTypes: Array.from(allTypes).sort(),
    bundledSdks: Array.from(bundledSdks).sort(),
    bundledRuntimes: Array.from(bundledRuntimes).sort(),
    binPaths,
    executables,
    sharedLibs,
    services,
    tools,
  };
}

/**
 * Add the packages of the databases that cdxgen reads itself: those of opkg,
 * pacman and xbps, and OpenWrt's apk database. A package that trivy already
 * reported under the same name and version keeps trivy's component, and the
 * dependencies on it lead there.
 *
 * @param {string} src Root filesystem
 * @param {{allTypes: Set<string>, dependenciesList: Object[],
 *   osPackageEntries: Object[], pkgList: Object[]}} inventory Lists that
 *   getOSPackages fills, changed in place
 * @returns {void}
 */
function addDatabasePackages(src, inventory) {
  const { allTypes, dependenciesList, osPackageEntries, pkgList } = inventory;
  const keyOf = (component) => `${component.name}@${component.version}`;
  const known = new Map(
    pkgList
      .filter((component) => component.purl && component["bom-ref"])
      .filter((component) =>
        /^pkg:(?:apk|deb|generic|opkg|rpm)\//.test(component.purl),
      )
      .map((component) => [keyOf(component), component["bom-ref"]]),
  );
  for (const [type, { entries, dependencies }] of [
    ["opkg", readOpkgInstalledDb(src)],
    ["apk", readOpenWrtApkDb(src)],
    ["alpm", readPacmanInstalledDb(src)],
    ["xbps", readXbpsInstalledDb(src)],
  ]) {
    const refs = new Map();
    for (const { component, files, maintainer, ref } of entries) {
      const existing = known.get(keyOf(component));
      if (existing) {
        refs.set(ref, existing);
        continue;
      }
      promoteTrivyOsPackageIdentity(component, {
        packageMaintainer: maintainer,
      });
      pkgList.push(component);
      osPackageEntries.push({
        files,
        packageName: component.name,
        packageRef: ref,
        packageVersion: component.version,
      });
      allTypes.add(type);
      if (component.group) {
        allTypes.add(component.group);
      }
    }
    for (const { ref, dependsOn } of dependencies) {
      if (!refs.has(ref)) {
        dependenciesList.push({
          ref,
          dependsOn: dependsOn.map((name) => refs.get(name) || name).sort(),
        });
      }
    }
  }
}

/**
 * Describe the device firmware of a root filesystem and put it below the
 * packages that installed it.
 *
 * @param {string} src Root filesystem
 * @param {Object[]} pkgList Installed packages, changed in place
 * @param {Map<string, string>} ownerByPath bom-ref of the package by file
 * @param {Object} options CLI options
 * @returns {Object[]} Firmware that belongs to no package
 */
function collectLinuxFirmware(src, pkgList, ownerByPath, options) {
  let hasRomi;
  const firmware = linuxFirmwareComponents(src, {
    deep: Boolean(options.deep),
    ownerOf: (location) => ownerByPath.get(location.replace(/^\/+/, "")),
    romiScan: (file) => {
      hasRomi ??= !romiCommand().failure;
      return hasRomi ? romiScan(file, options).report : undefined;
    },
  });
  return [...firmware.components, ...nestLinuxFirmware(pkgList, firmware)];
}

function extractTrivyOsPackageMetadata(compProperties) {
  const metadata = {
    capabilities: [],
    ghostFiles: [],
    installedCommandPaths: [],
    installedCommands: [],
    installedFiles: [],
    packageMaintainer: undefined,
    packageVendor: undefined,
    retainedProperties: [],
    srcName: undefined,
    srcRelease: undefined,
    srcVersion: undefined,
    epoch: undefined,
  };
  if (!Array.isArray(compProperties) || !compProperties.length) {
    return metadata;
  }
  for (const aprop of compProperties) {
    if (!aprop?.name) {
      continue;
    }
    if (aprop.name.endsWith("SrcName")) {
      metadata.srcName = aprop.value;
      continue;
    }
    if (aprop.name.endsWith("SrcVersion")) {
      metadata.srcVersion = aprop.value;
      continue;
    }
    if (aprop.name.endsWith("SrcRelease")) {
      metadata.srcRelease = aprop.value;
      continue;
    }
    if (aprop.name.endsWith("SrcEpoch")) {
      metadata.epoch = aprop.value;
      continue;
    }
    if (aprop.name.endsWith("PackageMaintainer")) {
      metadata.packageMaintainer = aprop.value;
      continue;
    }
    if (aprop.name.endsWith("PackageVendor")) {
      metadata.packageVendor = aprop.value;
      continue;
    }
    if (aprop.name.endsWith("InstalledFile")) {
      metadata.installedFiles.push(aprop.value);
      // The plugin lists a ghost path a second time under this name.
      if (aprop.name.endsWith("GhostInstalledFile")) {
        metadata.ghostFiles.push(aprop.value);
      }
      continue;
    }
    if (aprop.name.endsWith("InstalledCommandPath")) {
      metadata.installedCommandPaths.push(aprop.value);
      metadata.retainedProperties.push(aprop);
      continue;
    }
    if (aprop.name.endsWith("InstalledCommand")) {
      metadata.installedCommands.push(aprop.value);
      metadata.retainedProperties.push(aprop);
      continue;
    }
    if (aprop.name.endsWith("Capability")) {
      metadata.capabilities.push(aprop.value);
      metadata.retainedProperties.push(aprop);
      continue;
    }
    if (
      aprop.name.endsWith("CapabilityCount") ||
      aprop.name.endsWith("InstalledFileCount") ||
      aprop.name.endsWith("InstalledCommandCount")
    ) {
      metadata.retainedProperties.push(aprop);
      continue;
    }
    metadata.retainedProperties.push(aprop);
  }
  metadata.capabilities = uniqueSortedStrings(metadata.capabilities);
  metadata.installedCommandPaths = uniqueSortedStrings(
    metadata.installedCommandPaths,
  );
  metadata.installedCommands = uniqueSortedStrings(metadata.installedCommands);
  metadata.installedFiles = uniqueSortedStrings(metadata.installedFiles);
  metadata.retainedProperties = uniqueProperties(metadata.retainedProperties);
  return metadata;
}

function getOrganizationalEntityName(entity) {
  if (!entity) {
    return undefined;
  }
  if (typeof entity === "string") {
    return entity.trim() || undefined;
  }
  if (typeof entity === "object" && typeof entity.name === "string") {
    return entity.name.trim() || undefined;
  }
  return undefined;
}

function sameOrganizationalEntity(entity, expectedName) {
  const currentName = getOrganizationalEntityName(entity);
  return Boolean(
    currentName &&
      expectedName &&
      currentName.localeCompare(expectedName, undefined, {
        sensitivity: "accent",
      }) === 0,
  );
}

function mergeOrganizationalEntityField(component, fieldName, entityName) {
  const normalizedName = `${entityName || ""}`.trim();
  if (!normalizedName) {
    return { applied: false, represented: false };
  }
  if (!component?.[fieldName]) {
    component[fieldName] = { name: normalizedName };
    return { applied: true, represented: true };
  }
  if (sameOrganizationalEntity(component[fieldName], normalizedName)) {
    return { applied: false, represented: true };
  }
  return { applied: false, represented: false };
}

/**
 * Split a `Name <address>` maintainer string into an `organizationalContact`.
 *
 * @param {string} value Maintainer or supplier string
 * @returns {{name: string, email?: string}|undefined} The contact, if any
 */
export function parseOrganizationalContact(value) {
  const normalizedValue = `${value || ""}`.trim();
  if (!normalizedValue) {
    return undefined;
  }
  // `Name <local@domain>` is read by position, with one pass per test: the
  // value comes from the scanned image's package database with no length
  // limit, and a pattern for this shape backtracks quadratically on long runs
  // of `@` or blanks. The name is everything before the first `<`, the only
  // `>` must be the last character, and the address between them holds no
  // `<`, no white space and an `@` that is neither first nor last.
  const open = normalizedValue.indexOf("<");
  if (open > 0 && normalizedValue.indexOf(">") === normalizedValue.length - 1) {
    const email = normalizedValue.slice(open + 1, -1);
    const at = email.indexOf("@", 1);
    if (
      at > 0 &&
      at < email.length - 1 &&
      !email.includes("<") &&
      !/\s/.test(email)
    ) {
      const name = normalizedValue.slice(0, open).trim();
      // `organizationalContact.email` is an `idn-email`; an address that is
      // not one (say `a@b@c`) would fail schema validation, so keep only the
      // name.
      return isValidIdnEmail(email) ? { name, email } : { name };
    }
  }
  return { name: normalizedValue };
}

function sameOrganizationalContact(left, right) {
  if (!left || !right) {
    return false;
  }
  const leftName = `${left.name || ""}`.trim();
  const rightName = `${right.name || ""}`.trim();
  const leftEmail = `${left.email || ""}`.trim().toLowerCase();
  const rightEmail = `${right.email || ""}`.trim().toLowerCase();
  return leftName === rightName && leftEmail === rightEmail;
}

function mergeAuthorsFromMaintainer(component, maintainerValue) {
  const authorContact = parseOrganizationalContact(maintainerValue);
  if (!authorContact?.name) {
    return { applied: false, represented: false };
  }
  if (!Array.isArray(component?.authors) || !component.authors.length) {
    component.authors = [authorContact];
    return { applied: true, represented: true };
  }
  if (
    component.authors.some((author) =>
      sameOrganizationalContact(author, authorContact),
    )
  ) {
    return { applied: false, represented: true };
  }
  return { applied: false, represented: false };
}

function promoteTrivyOsPackageIdentity(component, trivyMetadata) {
  const fallbackProperties = [];
  const vendorValue = `${trivyMetadata?.packageVendor || ""}`.trim();
  const supplierName = getOrganizationalEntityName(component?.supplier);
  const maintainerValue = `${
    trivyMetadata?.packageMaintainer || supplierName || ""
  }`.trim();

  const maintainerAuthorResult = mergeAuthorsFromMaintainer(
    component,
    maintainerValue,
  );
  const maintainerSupplierResult = mergeOrganizationalEntityField(
    component,
    "supplier",
    maintainerValue,
  );
  if (
    trivyMetadata?.packageMaintainer &&
    !maintainerAuthorResult.represented &&
    !maintainerSupplierResult.represented
  ) {
    fallbackProperties.push({
      name: "internal:PackageMaintainer",
      value: trivyMetadata.packageMaintainer,
    });
  }

  const vendorSupplierResult = mergeOrganizationalEntityField(
    component,
    "supplier",
    vendorValue,
  );
  const vendorManufacturerResult = mergeOrganizationalEntityField(
    component,
    "manufacturer",
    vendorValue,
  );
  if (
    vendorValue &&
    !vendorSupplierResult.represented &&
    !vendorManufacturerResult.represented
  ) {
    fallbackProperties.push({
      name: "internal:PackageVendor",
      value: vendorValue,
    });
  }
  return fallbackProperties;
}

async function collectRootfsRepositoryInventory(basePath, options = {}) {
  let trustedKeyComponents = [];
  let refsByPath = new Map();
  let trustMaterialDependencies = [];
  if (isCycloneDxComponentTypeEnabled("cryptographic-asset", options)) {
    let algorithmIdentities;
    ({
      components: trustedKeyComponents,
      refsByPath,
      algorithmIdentities,
    } = await collectTrustedKeyComponents(basePath));
    const trustReport = collectTrustInspectorRootfsReport(basePath);
    ({
      components: trustedKeyComponents,
      dependencies: trustMaterialDependencies,
    } = applyTrustMaterialEnhancements(
      trustedKeyComponents,
      trustReport.materials,
      basePath,
    ));
    trustedKeyComponents.push(
      ...collectRootfsTlsGroupComponents(basePath),
      ...collectRootfsHaproxyComponents(basePath),
    );
    // The plugin lists the certificates of the directories in its own table
    // only, so the Node reader runs in full beside it and its findings are
    // merged into the plugin's.
    const fallback = collectRootfsCertificates(basePath);
    const added = mergeMissingRootfsCertificates(
      trustedKeyComponents,
      fallback,
      trustMaterialDependencies,
    );
    // The keystores the walk found read through the same producers the
    // source scan uses: the Node reader states what a JKS or JCEKS carries
    // without opening it, and the certs-mode helper, with the configured
    // passwords in its environment, reads a PKCS#12 store the Node reader
    // cannot. Without the helper the stores stay unreadable, exactly as a
    // source scan without the helper reads them.
    trustMaterialDependencies = applyKeystoreInspection(
      trustedKeyComponents,
      basePath,
      added.dependencies,
    );
    if (trustReport.materials.length && added.certificates) {
      thoughtLog(
        `The Node reader added ${added.certificates} certificate(s) the trustinspector plugin did not report.`,
      );
    }
    if (fallback.warnings.length) {
      thoughtLog(
        "The certificate inventory of this root filesystem may be incomplete: a file or walk limit was reached.",
      );
    }
    // The algorithm of a trusted key usually is that of a certificate as well.
    // Where it is not, as for the EC key of an OpenWrt release, the reference
    // to it has to lead to a component all the same.
    const presentRefs = new Set(
      trustedKeyComponents.map((component) => component["bom-ref"]),
    );
    const missingAlgorithms = new CertificateCollector();
    for (const [ref, { identity, location }] of algorithmIdentities) {
      if (!presentRefs.has(ref)) {
        missingAlgorithms.addAlgorithmIdentity(identity, location);
      }
    }
    trustedKeyComponents.push(...missingAlgorithms.build().components);
    // The paths in a warning are file names chosen by the scanned image.
    if (DEBUG_MODE) {
      for (const warning of trustReport.warnings) {
        console.log(`trustinspector: ${escapeControlCharacters(warning)}`);
      }
      for (const warning of fallback.warnings) {
        console.log(`rootfs certificates: ${escapeControlCharacters(warning)}`);
      }
    }
  }
  // Index every location a component was read from, not only the first
  // internal:SrcFile, which a merge resets to its first occurrence. A key
  // merged across apt and rpm copies keeps every occurrence, and a
  // repository of either kind must resolve to it (#4964). The map
  // collectTrustedKeyComponents built already holds each trusted path;
  // the plugin and fallback components added since index the same way
  // from their occurrences and SrcFile properties.
  for (const component of trustedKeyComponents) {
    // Only key material is a verification key: an algorithm or certificate
    // component may name the same location and must not steal the edge,
    // the same rule the cbom scan applies in managedBom.js.
    if (
      !component?.["bom-ref"] ||
      component.type !== "cryptographic-asset" ||
      component.cryptoProperties?.assetType !== "related-crypto-material"
    ) {
      continue;
    }
    const locations = new Set(
      [
        ...(component.evidence?.occurrences || []).map(
          (occurrence) => occurrence?.location,
        ),
        ...(component.properties || [])
          .filter((property) => property.name === "internal:SrcFile")
          .map((property) => property.value),
      ].filter((location) => typeof location === "string" && location),
    );
    for (const location of locations) {
      const normalized = normalizeContainerPath(location);
      if (normalized) {
        addVerificationKeyRef(refsByPath, normalized, component);
      }
    }
  }
  const repositoryEntries = uniqueRepositoryEntries(
    parseAptRepositorySources(basePath).concat(
      parseYumRepositorySources(basePath),
    ),
  );
  const inline = isCycloneDxComponentTypeEnabled("cryptographic-asset", options)
    ? inlineRepositoryKeyComponents(repositoryEntries)
    : { components: [], refsByEntry: new Map() };
  const components = [...trustedKeyComponents];
  const byRef = new Map(
    components.map((component) => [component["bom-ref"], component]),
  );
  for (const component of inline.components) {
    const existing = byRef.get(component["bom-ref"]);
    if (existing) {
      mergeCryptoComponentInto(existing, component);
    } else {
      byRef.set(component["bom-ref"], component);
      components.push(component);
    }
  }
  const dependenciesList = [];
  const seenComponentRefs = new Set(components.map((comp) => comp["bom-ref"]));
  for (const entry of repositoryEntries) {
    const component = createRepositorySourceComponent(entry);
    if (seenComponentRefs.has(component["bom-ref"])) {
      continue;
    }
    seenComponentRefs.add(component["bom-ref"]);
    components.push(component);
    const dependsOn = uniqueSortedStrings([
      ...(entry.keyReferences || [])
        .map((keyRef) => normalizeLocalRepositoryReference(keyRef))
        .flatMap((keyRef) => [...(refsByPath.get(keyRef) || [])]),
      ...(inline.refsByEntry.get(entry) || []),
    ]);
    if (dependsOn.length) {
      dependenciesList.push({
        ref: component["bom-ref"],
        dependsOn,
      });
    }
  }
  dependenciesList.push(...trustMaterialDependencies);
  dependenciesList.push(...hybridCombinerDependencies(components));
  return { components, dependenciesList };
}

async function collectTrustedKeyComponents(basePath) {
  const refsByPath = new Map();
  const algorithmIdentities = new Map();
  const components = [];
  // One key read from several files is one component: the same key in
  // trusted.gpg.d and rpm-gpg shares its fingerprint-keyed bom-ref, and the
  // paths union into it.
  const byRef = new Map();
  for (const { path: normalizedPath, fileLevel } of collectTrustedKeyPaths(
    basePath,
  )) {
    for (const component of await createTrustedKeyComponents(
      basePath,
      normalizedPath,
      algorithmIdentities,
      fileLevel,
    )) {
      const existing = byRef.get(component["bom-ref"]);
      if (existing) {
        mergeCryptoComponentInto(existing, component);
      } else {
        byRef.set(component["bom-ref"], component);
        components.push(component);
      }
      addVerificationKeyRef(refsByPath, normalizedPath, component);
    }
  }
  return { components, refsByPath, algorithmIdentities };
}

// The keys a repository can be verified by, per file. A keyring holds
// several; a subkey or a private key is not what a repository names.
function addVerificationKeyRef(refsByPath, path, component) {
  if (
    component.cryptoProperties?.relatedCryptoMaterialProperties?.type ===
      "private-key" ||
    component.properties?.some(
      (property) => property.name === "cdx:crypto:primaryKeyId",
    )
  ) {
    return;
  }
  let refs = refsByPath.get(path);
  if (!refs) {
    refs = new Set();
    refsByPath.set(path, refs);
  }
  refs.add(component["bom-ref"]);
}

/**
 * The keys that apt sources carry inline in `Signed-By`, as components with
 * the algorithm components their references name.
 *
 * @param {Object[]} entries repository entries
 * @returns {{components: Object[], refsByEntry: Map<Object, string[]>}} the
 *   components and, per entry, the primary keys it is verified by
 */
export function inlineRepositoryKeyComponents(entries) {
  const collector = new CertificateCollector();
  const byRef = new Map();
  const refsByEntry = new Map();
  for (const entry of entries) {
    if (!entry.inlineKey) {
      continue;
    }
    const refs = new Map();
    for (const { component, identity } of openPgpKeyComponents(
      Buffer.from(entry.inlineKey),
      { location: entry.path, trustDomain: "apt" },
    )) {
      if (identity) {
        collector.addAlgorithmIdentity(identity, entry.path);
      }
      const existing = byRef.get(component["bom-ref"]);
      if (existing) {
        mergeCryptoComponentInto(existing, component);
      } else {
        byRef.set(component["bom-ref"], component);
      }
      addVerificationKeyRef(refs, entry.path, component);
    }
    refsByEntry.set(entry, [...(refs.get(entry.path) || [])]);
  }
  return {
    components: [...byRef.values(), ...collector.build().components],
    refsByEntry,
  };
}

function collectTrustedKeyPaths(basePath) {
  const results = new Map();
  for (const {
    dirs = [],
    files = [],
    fileLevel = false,
    inline,
  } of PACKAGE_KEY_LOCATIONS) {
    if (inline) {
      continue;
    }
    for (const dir of dirs) {
      for (const filePath of walkRootfsFiles(
        basePath,
        normalizeContainerPath(`/${dir}`),
      )) {
        results.set(filePath, results.get(filePath) || fileLevel);
      }
    }
    for (const file of files) {
      const filePath = normalizeContainerPath(`/${file}`);
      const stats = statSync(rootfsReadPath(basePath, filePath), {
        throwIfNoEntry: false,
      });
      if (stats?.isFile()) {
        results.set(filePath, results.get(filePath) || fileLevel);
      }
    }
  }
  return Array.from(results)
    .map(([path, fileLevel]) => ({ path, fileLevel }))
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

function walkRootfsFiles(basePath, normalizedDir) {
  const results = [];
  const absoluteDir = rootfsReadPath(basePath, normalizedDir);
  if (!safeExistsSync(absoluteDir)) {
    return results;
  }
  let entries;
  try {
    entries = readdirSync(absoluteDir, { withFileTypes: true });
  } catch (_e) {
    return results;
  }
  for (const entry of entries) {
    // A backslash is a separator after normalization but part of the name on
    // POSIX hosts, so such an entry has no container path.
    if (entry.name.includes("\\")) {
      continue;
    }
    const normalizedPath = normalizeContainerPath(
      `${stripTrailingSlashes(normalizedDir)}/${entry.name}`,
    );
    if (entry.isDirectory()) {
      results.push(...walkRootfsFiles(basePath, normalizedPath));
      continue;
    }
    if (entry.isFile()) {
      results.push(normalizedPath);
    }
  }
  return results;
}

async function createTrustedKeyComponents(
  basePath,
  normalizedPath,
  algorithmIdentities,
  fileLevel,
) {
  const absolutePath = rootfsReadPath(basePath, normalizedPath);
  const stats = statSync(absolutePath, { throwIfNoEntry: false });
  // A FIFO or a device is never hashed, because reading one never ends.
  if (!stats?.isFile()) {
    return [];
  }
  // The facts of the key the file holds, read the same way every other
  // producer reads it, so a package-signing key states its algorithm, key
  // id, fingerprint, dates and trust domain whichever mode found it. The
  // binary and the armoured copy of one key share the
  // fingerprint-keyed bom-ref.
  let bytes;
  if (stats.size <= 16 * 1024 * 1024) {
    try {
      bytes = readFileSync(absolutePath);
    } catch (_err) {
      bytes = undefined;
    }
  }
  if (bytes?.length) {
    const classification = classifyCryptoFile(bytes);
    if (classification.kind === "gpg") {
      return openPgpKeyComponents(bytes, {
        location: normalizedPath,
        trustDomain: deriveTrustedKeyDomain(normalizedPath),
      }).map(({ component }) => {
        component.properties = uniqueProperties(
          (component.properties || []).concat([
            { name: "cdx:crypto:keyPath", value: normalizedPath },
            {
              name: "cdx:crypto:fileExtension",
              value: extname(normalizedPath).replace(/^\./, "") || "gpg",
            },
          ]),
        );
        return component;
      });
    }
    if (
      classification.kind === "public-key" &&
      classification.publicKeys?.length
    ) {
      const record = publicKeyRecordsFromEntries(classification.publicKeys, {
        location: normalizedPath,
      })[0];
      if (record) {
        const identity = canonicalAlgorithm({
          oid: record.keyAlgorithmOid,
          curveOid: record.keyCurveOid,
          keyBits: record.keyBits,
        });
        if (identity?.bomRef) {
          algorithmIdentities.set(identity.bomRef, {
            identity,
            location: normalizedPath,
          });
        }
        return [
          {
            "bom-ref": `crypto/public-key/${encodeURIComponent(record.keyName || "public-key")}@spki-sha256:${record.spkiSha256}`,
            name: record.keyName || basename(normalizedPath),
            type: "cryptographic-asset",
            version: record.spkiSha256,
            cryptoProperties: {
              assetType: "related-crypto-material",
              relatedCryptoMaterialProperties: {
                type: "public-key",
                format: "SPKI",
                ...(Number.isInteger(record.keyBits)
                  ? { size: record.keyBits }
                  : {}),
                fingerprint: { alg: "SHA-256", content: record.spkiSha256 },
                ...(identity?.bomRef ? { algorithmRef: identity.bomRef } : {}),
                state: "active",
              },
            },
            evidence: { occurrences: [{ location: normalizedPath }] },
            properties: uniqueProperties([
              { name: "internal:SrcFile", value: normalizedPath },
              {
                name: "cdx:crypto:trustDomain",
                value: deriveTrustedKeyDomain(normalizedPath),
              },
              { name: "cdx:crypto:keyPath", value: normalizedPath },
              { name: "cdx:crypto:algorithm", value: record.keyName },
              ...(Number.isInteger(record.keyBits)
                ? [
                    {
                      name: "cdx:crypto:keyStrength",
                      value: String(record.keyBits),
                    },
                  ]
                : []),
            ]),
          },
        ];
      }
    }
  }
  // A file without a key the reader knows is listed only where the location
  // says so. Elsewhere the plugin lists the keys it can read.
  if (!fileLevel) {
    return [];
  }
  let hashValues = {};
  try {
    hashValues = await multiChecksumFile(["sha1", "sha256"], absolutePath);
  } catch (_err) {
    // ignore
  }
  const version = hashValues.sha256 || hashValues.sha1 || `${stats.mtimeMs}`;
  const hashes = [];
  if (hashValues.sha1) {
    hashes.push({ alg: "SHA-1", content: hashValues.sha1 });
  }
  if (hashValues.sha256) {
    hashes.push({ alg: "SHA-256", content: hashValues.sha256 });
  }
  return [
    {
      "bom-ref": `crypto/related-crypto-material/public-key/${encodeURIComponent(normalizedPath)}@${hashValues.sha256 ? `sha256:${hashValues.sha256}` : version}`,
      name: basename(normalizedPath),
      type: "cryptographic-asset",
      version,
      hashes,
      cryptoProperties: {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: {
          type: "public-key",
          id: hashValues.sha256 || hashValues.sha1 || normalizedPath,
          state: "active",
        },
      },
      evidence: { occurrences: [{ location: normalizedPath }] },
      properties: uniqueProperties([
        { name: "internal:SrcFile", value: normalizedPath },
        {
          name: "cdx:crypto:trustDomain",
          value: deriveTrustedKeyDomain(normalizedPath),
        },
        { name: "cdx:crypto:keyPath", value: normalizedPath },
        {
          name: "cdx:crypto:fileExtension",
          value: extname(normalizedPath).replace(/^\./, "") || "gpg",
        },
      ]),
    },
  ];
}

function deriveTrustedKeyDomain(normalizedPath) {
  const domain = systemTrustDomainForPath(normalizedPath);
  return PACKAGE_KEY_LOCATIONS.some((location) => location.domain === domain)
    ? domain
    : "generic";
}

function trustInspectorToolRefs() {
  return extractToolRefs({
    components: getPluginToolComponents(["trustinspector"]),
  });
}

function executeTrustInspector(args, activity, spawnOptions = undefined) {
  if (isDryRun) {
    recordActivity({
      kind: "trustinspector",
      reason:
        "Dry run mode blocks trustinspector execution and reports the requested inspection instead.",
      status: "blocked",
      ...activity,
    });
    return undefined;
  }
  if (!TRUSTINSPECTOR_BIN) {
    return undefined;
  }
  // The DEBUG_MODE line prints the arguments only; a configured
  // CDXGEN_KEYSTORE_PASSWORDS value travels in the child environment and is
  // never logged.
  const childEnv = trustInspectorSpawnEnv();
  const result = safeSpawnSync(TRUSTINSPECTOR_BIN, args, {
    timeout: 10 * 60 * 1000,
    ...spawnOptions,
    ...(childEnv ? { env: childEnv } : {}),
  });
  if (result?.status !== 0 || result?.error) {
    if (DEBUG_MODE && (result?.stdout || result?.stderr)) {
      console.error(
        redactPackageManagerOutput(result.stdout),
        redactPackageManagerOutput(result.stderr),
      );
    }
    return undefined;
  }
  if (!result?.stdout) {
    return undefined;
  }
  try {
    return JSON.parse(result.stdout);
  } catch (_err) {
    return undefined;
  }
}

function normalizeTrustInspectorTargetPath(basePath) {
  if (typeof basePath !== "string") {
    return undefined;
  }
  const trimmedPath = basePath.trim();
  if (
    !trimmedPath ||
    hasDangerousUnicode(trimmedPath) ||
    /[\r\n]/.test(trimmedPath)
  ) {
    return undefined;
  }
  const resolvedPath = resolve(trimmedPath);
  if (
    !resolvedPath ||
    hasDangerousUnicode(resolvedPath) ||
    /[\r\n]/.test(resolvedPath)
  ) {
    return undefined;
  }
  if (
    (isWin &&
      !(
        resolvedPath.startsWith("\\\\") ||
        isValidDriveRoot(resolvedPath.slice(0, 3))
      )) ||
    (!isWin && !resolvedPath.startsWith("/")) ||
    !safeExistsSync(resolvedPath)
  ) {
    return undefined;
  }
  const targetStats = statSync(resolvedPath, { throwIfNoEntry: false });
  if (!targetStats?.isDirectory()) {
    return undefined;
  }
  let canonicalPath;
  try {
    canonicalPath = realpathSync(resolvedPath);
  } catch (_err) {
    return undefined;
  }
  if (
    !canonicalPath ||
    hasDangerousUnicode(canonicalPath) ||
    /[\r\n]/.test(canonicalPath)
  ) {
    return undefined;
  }
  return resolvedPath;
}

function trustMaterialHashes(material) {
  const hashes = [];
  if (material?.sha1) {
    hashes.push({ alg: "SHA-1", content: material.sha1 });
  }
  if (material?.sha256) {
    hashes.push({ alg: "SHA-256", content: material.sha256 });
  }
  return hashes;
}

function trustMaterialState(material) {
  const expiresAt = material?.expiresAt
    ? Date.parse(material.expiresAt)
    : Number.NaN;
  if (!Number.isNaN(expiresAt) && expiresAt < Date.now()) {
    // The state of NIST SP 800-57 for a key past its cryptoperiod.
    return "deactivated";
  }
  return "active";
}

function createTrustMaterialComponent(material) {
  const normalizedPath = normalizeContainerPath(material?.path);
  if (!normalizedPath || !material?.kind) {
    return undefined;
  }
  const hashes = trustMaterialHashes(material);
  const sharedProperties = uniqueProperties([
    { name: "internal:SrcFile", value: normalizedPath },
    ...(material?.properties || []),
    ...(material?.fingerprint
      ? [{ name: "cdx:crypto:fingerprint", value: material.fingerprint }]
      : []),
    ...(material?.algorithm
      ? [{ name: "cdx:crypto:algorithm", value: material.algorithm }]
      : []),
    ...(material?.keyStrength
      ? [{ name: "cdx:crypto:keyStrength", value: `${material.keyStrength}` }]
      : []),
    ...(material?.createdAt
      ? [{ name: "cdx:crypto:createdAt", value: material.createdAt }]
      : []),
    ...(material?.expiresAt
      ? [{ name: "cdx:crypto:expiresAt", value: material.expiresAt }]
      : []),
  ]);
  if (material.kind === "certificate") {
    // Certificates are built by the shared collector in
    // applyTrustMaterialEnhancements; this legacy builder no longer produces
    // them, so a certificate material reaching here is skipped.
    return undefined;
  }
  // An OpenPGP key is named by its fingerprint, as the native readers name it,
  // so that both describe one component. The file names a key without one.
  const fingerprint = material.fingerprint?.toLowerCase();
  const component = {
    "bom-ref": fingerprint
      ? `crypto/related-crypto-material/public-key/${encodeURIComponent(material.keyId || fingerprint)}@pgp-fingerprint:${fingerprint}`
      : `crypto/related-crypto-material/public-key/${encodeURIComponent(normalizedPath)}@${material.sha256 ? `sha256:${material.sha256}` : material.keyId || "unknown"}`,
    name: material.name || basename(normalizedPath),
    type: "cryptographic-asset",
    version: fingerprint || material.sha256 || material.keyId || normalizedPath,
    hashes,
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: {
        type: "public-key",
        id:
          material.keyId ||
          material.fingerprint ||
          material.sha256 ||
          normalizedPath,
        ...(fingerprint
          ? {
              fingerprint: {
                alg: fingerprint.length === 64 ? "SHA-256" : "SHA-1",
                content: fingerprint,
              },
            }
          : {}),
        state: trustMaterialState(material),
      },
    },
    ...(fingerprint
      ? {
          evidence: {
            occurrences: trustMaterialPaths(material).map((location) => ({
              location,
            })),
          },
        }
      : {}),
    properties: uniqueProperties(
      sharedProperties.concat([
        {
          name: "cdx:crypto:trustDomain",
          value: material.trustDomain || deriveTrustedKeyDomain(normalizedPath),
        },
        { name: "cdx:crypto:keyPath", value: normalizedPath },
        {
          name: "cdx:crypto:fileExtension",
          value:
            material.fileExtension ||
            extname(normalizedPath).replace(/^\./, "") ||
            "gpg",
        },
        ...(material?.keyId
          ? [{ name: "cdx:crypto:keyId", value: material.keyId }]
          : []),
        ...(material?.userIds || []).map((value) => ({
          name: "cdx:crypto:userId",
          value,
        })),
      ]),
    ),
  };
  attachIdentityTools(component, trustInspectorToolRefs());
  return component;
}

// The identity facts a component states once: a fact the component
// already carries is not appended again in another spelling, so a key
// merged from the packet-level reader and the report states one
// fingerprint (lowercase hex) and one algorithm name (the more specific
// one the packet reader names). The key id is not one of
// them: a keyring component carries one key id per key it holds.
const IDENTITY_FACT_PROPERTIES = new Set([
  "cdx:crypto:fingerprint",
  "cdx:crypto:algorithm",
]);

function normalizedIdentityFact(name, value) {
  if (name === "cdx:crypto:fingerprint" && typeof value === "string") {
    const lowered = value.toLowerCase();
    return /^[0-9a-f]+$/.test(lowered) ? lowered : value;
  }
  return value;
}

function enhanceComponentFromTrustMaterial(component, material) {
  if (!component || !material) {
    return component;
  }
  component.hashes = component.hashes?.length
    ? component.hashes
    : trustMaterialHashes(material);
  // Properties are only appended here. A keyring yields one material per
  // key, so deduplicating the whole list per key would be quadratic in the
  // number of keys; applyTrustMaterialEnhancements() deduplicates each
  // enhanced component once.
  const materialComponent = createTrustMaterialComponent(material);
  component.properties = component.properties || [];
  for (const property of materialComponent?.properties || []) {
    if (
      IDENTITY_FACT_PROPERTIES.has(property.name) &&
      component.properties.some((existing) => existing.name === property.name)
    ) {
      continue;
    }
    component.properties.push({
      name: property.name,
      value: normalizedIdentityFact(property.name, property.value),
    });
  }
  if (!component.cryptoProperties) {
    component.cryptoProperties = materialComponent?.cryptoProperties;
  }
  attachIdentityTools(component, trustInspectorToolRefs());
  return component;
}

function createKeystoreComponent(material) {
  const normalizedPath = normalizeContainerPath(material?.path);
  if (!normalizedPath) {
    return undefined;
  }
  const readable =
    material?.state ||
    (material?.properties || []).find(
      (property) => property.name === "cdx:crypto:keystoreReadable",
    )?.value;
  const component = {
    "bom-ref": `crypto/related-crypto-material/keystore/${encodeURIComponent(normalizedPath)}`,
    name: basename(normalizedPath),
    type: "cryptographic-asset",
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: {
        type: "other",
        ...(material?.format ? { format: material.format } : {}),
      },
    },
    evidence: { occurrences: [{ location: normalizedPath }] },
    properties: uniqueProperties([
      { name: "internal:SrcFile", value: normalizedPath },
      // The entry descriptions (keyPairings, secret-key facts) come from the
      // same builder the Node reader uses, so both producers of a keystore
      // describe its entries the same way.
      ...keystoreProperties({
        sourceType: material?.sourceType,
        state: readable,
        privateKeyEntries: material?.privateKeyEntries,
        secretKeyEntries: material?.secretKeyEntries,
        secretKeyAlgorithm: material?.secretKeyAlgorithm,
        secretKeySize: material?.secretKeySize,
        keyPairings: material?.keyPairings,
      }),
    ]),
  };
  attachIdentityTools(component, trustInspectorToolRefs());
  return component;
}

// The facts a report states about a private key: the format, in the one
// vocabulary the private-key producers share, the algorithm, the size, the
// hash of the public key and how the file is encrypted. A report never holds
// key material.
function createPrivateKeyComponent(material) {
  const normalizedPath = normalizeContainerPath(material?.path);
  if (!normalizedPath) {
    return undefined;
  }
  const size = privateKeyMaterialSize(material);
  const component = {
    "bom-ref": `crypto/related-crypto-material/private-key/${encodeURIComponent(normalizedPath)}`,
    name: basename(normalizedPath),
    type: "cryptographic-asset",
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: {
        type: "private-key",
        ...(privateKeyFormatName(material?.format)
          ? { format: privateKeyFormatName(material?.format) }
          : {}),
        ...(Number.isInteger(size) ? { size } : {}),
      },
    },
    evidence: { occurrences: [{ location: normalizedPath }] },
    properties: [
      { name: "internal:SrcFile", value: normalizedPath },
      ...(material?.sourceType
        ? [{ name: "cdx:crypto:sourceType", value: material.sourceType }]
        : []),
      ...(material?.keyAlgorithmOid
        ? [
            {
              name: "cdx:crypto:keyAlgorithmOid",
              value: material.keyAlgorithmOid,
            },
          ]
        : []),
      ...privateKeyContainerProperties(material),
    ],
  };
  attachIdentityTools(component, trustInspectorToolRefs());
  return component;
}

// The keystore components of a component list, and the in-image path each
// was read from.
function keystoreComponentsOf(components) {
  return components
    .filter(
      (component) =>
        component?.type === "cryptographic-asset" &&
        component.cryptoProperties?.assetType === "related-crypto-material" &&
        component.cryptoProperties.relatedCryptoMaterialProperties.type ===
          "other",
    )
    .map((component) => ({
      component,
      path: (component.properties || []).find(
        (property) => property.name === "internal:SrcFile",
      )?.value,
    }))
    .filter(({ path }) => typeof path === "string" && path);
}

// The in-image paths of the files a plugin material names.
function trustMaterialPaths(material) {
  return uniqueSortedStrings(
    [material?.path, ...(material?.paths || [])]
      .filter((path) => typeof path === "string" && path)
      .map((path) => normalizeContainerPath(path)),
  );
}

// Read the keystores the rootfs walk found with the certs-mode helper, the
// way a source scan reads them, and replace the walk's own component for a
// store the helper could describe. The walk's component stays for a store
// the helper names nothing for, keeping the facts the Node reader gave it.
// The certificates the helper lists for a store join the components, and the
// store depends on them, as the certificates of a store read in a source scan
// do. Returns the dependency entries, extended with those links.
function applyKeystoreInspection(components, basePath, dependencies = []) {
  const keystores = keystoreComponentsOf(components);
  if (!keystores.length) {
    return dependencies;
  }
  const targetPath = normalizeTrustInspectorTargetPath(basePath);
  if (!targetPath) {
    return dependencies;
  }
  const trustData = executeTrustInspector(
    ["certs", "--stdin", "--root", targetPath],
    {
      target: targetPath,
    },
    {
      // The stdin list carries real file paths; --root only shapes the
      // paths of the report. The resolved root, not the raw scan argument,
      // so a relative scan path reads the same stores an absolute one does.
      input: `${keystores
        .map(({ path }) => join(targetPath, path.replace(/^\/+/, "")))
        .join("\n")}\n`,
    },
  );
  const materials = Array.isArray(trustData?.materials)
    ? trustData.materials
    : [];
  const certificateMaterials = materials.filter(
    (material) => material?.kind === "certificate",
  );
  const certificatePaths = new Set(
    certificateMaterials.flatMap((material) => trustMaterialPaths(material)),
  );
  const keystoreRefsByPath = new Map();
  for (const material of materials) {
    if (material?.kind !== "keystore" || !material.path) {
      continue;
    }
    const path = normalizeContainerPath(material.path);
    const entry = keystores.find(
      ({ path: componentPath }) => componentPath === path,
    );
    if (!entry) {
      continue;
    }
    const component = createKeystoreComponent({
      ...material,
      path,
      sourceType:
        material.sourceType ||
        (entry.component.properties || []).find(
          (property) => property.name === "cdx:crypto:sourceType",
        )?.value,
    });
    if (!component?.["bom-ref"]) {
      continue;
    }
    // The walk may know the entries of a store the report describes
    // without them (a JKS pairs by alias in the Node reader alone); the
    // entry facts the walk read stay on the component.
    component.properties ||= [];
    // The names are taken before anything is added, so every entry of a
    // repeated property is carried over.
    const stated = new Set(component.properties.map(({ name }) => name));
    for (const property of entry.component.properties || []) {
      if (
        (property.name === "cdx:crypto:privateKeyEntry" ||
          property.name === "cdx:crypto:secretKeyEntries" ||
          property.name === "cdx:crypto:secretKeyAlgorithm" ||
          property.name === "cdx:crypto:secretKeySize") &&
        !stated.has(property.name)
      ) {
        component.properties.push(property);
      }
    }
    const index = components.indexOf(entry.component);
    if (index !== -1) {
      components[index] = component;
    }
    keystoreRefsByPath.set(path, component["bom-ref"]);
  }
  // The helper names no keystore for a store it read completely that holds
  // no private key, only the certificates. The Node reader cannot open a
  // PKCS#12 store, so its `keystoreReadable=false` does not stand then.
  for (const { component, path } of keystores) {
    if (
      !keystoreRefsByPath.has(path) &&
      certificatePaths.has(path) &&
      component.cryptoProperties.relatedCryptoMaterialProperties.format ===
        "PKCS12"
    ) {
      component.properties = component.properties.filter(
        (property) => property.name !== "cdx:crypto:keystoreReadable",
      );
      keystoreRefsByPath.set(path, component["bom-ref"]);
    }
  }
  const collector = new CertificateCollector();
  collector.addTrustInspectorMaterials(
    certificateMaterials.filter((material) =>
      trustMaterialPaths(material).some((path) => keystoreRefsByPath.has(path)),
    ),
  );
  const { components: certificates, dependencies: certificateDependencies } =
    collector.build();
  for (const certificate of certificates) {
    attachIdentityTools(certificate, trustInspectorToolRefs());
  }
  const certificateRefs = certificateRefsByLocation(
    certificates,
    normalizeContainerPath,
  );
  const keystoreDependencies = [];
  for (const [path, ref] of keystoreRefsByPath) {
    const held = certificateRefs.get(path) || [];
    if (held.length) {
      keystoreDependencies.push({ ref, dependsOn: held });
    }
  }
  return mergeMissingRootfsCertificates(
    components,
    {
      components: certificates,
      dependencies: [...certificateDependencies, ...keystoreDependencies],
    },
    dependencies,
  ).dependencies;
}

// The fingerprint a public key component states, in lower case: of the key
// packet for an OpenPGP key, of the SubjectPublicKeyInfo for any other.
function keyFingerprint(component) {
  const properties =
    component?.cryptoProperties?.relatedCryptoMaterialProperties;
  return properties?.type === "public-key"
    ? properties.fingerprint?.content?.toLowerCase()
    : undefined;
}

// The record of a package key that is no OpenPGP key, such as the keys of xbps
// that the plugin takes out of property lists, for the shared collector.
function packageKeyRecord(spkiSha256, material) {
  return {
    spkiSha256,
    spkiSha256Base64: material.spkiSha256Base64,
    keyName: material.keyName,
    keyBits: material.keyBits,
    keyAlgorithmOid: material.keyAlgorithmOid,
    keyParameterSet: material.keyParameterSet,
    rsaPublicExponent: material.rsaPublicExponent,
    keyFormat: "SPKI",
    keySourceType: material.sourceType,
    occurrences: trustMaterialPaths(material).map((location) => ({
      location,
      sourceType: material.sourceType,
    })),
  };
}

// What the package manager location adds to such a key.
function packageKeyProperties(material) {
  const normalizedPath = normalizeContainerPath(material.path);
  return [
    { name: "internal:SrcFile", value: normalizedPath },
    {
      name: "cdx:crypto:trustDomain",
      value: material.trustDomain || deriveTrustedKeyDomain(normalizedPath),
    },
    { name: "cdx:crypto:keyPath", value: normalizedPath },
    ...(material.userIds || []).map((value) => ({
      name: "cdx:crypto:userId",
      value,
    })),
  ];
}

function applyTrustMaterialEnhancements(components, materials, basePath) {
  if (!materials?.length) {
    return { components: components || [], dependencies: [] };
  }
  const componentList = [...(components || [])];
  const bySrcFile = new Map();
  const seenRefs = new Set();
  const enhancedComponents = new Set();
  // A keyring holds several keys and one key is read from several files, so
  // a material that states a fingerprint is matched by it, not by its path.
  const byFingerprint = new Map();
  for (const component of componentList) {
    if (component?.["bom-ref"]) {
      seenRefs.add(component["bom-ref"]);
    }
    const srcFile = (component?.properties || []).find(
      (property) => property.name === "internal:SrcFile",
    )?.value;
    if (srcFile) {
      bySrcFile.set(normalizeContainerPath(srcFile), component);
    }
    const fingerprint = keyFingerprint(component);
    if (fingerprint) {
      byFingerprint.set(fingerprint, component);
    }
  }
  // The keys without an OpenPGP fingerprint that only the plugin read, by the
  // digest of their SubjectPublicKeyInfo.
  const spkiMaterials = new Map();
  for (const material of materials) {
    // GPG-style keyring materials (report-1 `kind: public-key`) enhance the
    // components the native readers already produced.
    const srcFile = normalizeContainerPath(material?.path);
    const atPath = bySrcFile.get(srcFile);
    const identity = (
      material?.fingerprint || material?.spkiSha256
    )?.toLowerCase();
    // A file can hold several keys, so the component of the file stands for a
    // key only when it names none itself.
    const existing = identity
      ? byFingerprint.get(identity) ||
        (keyFingerprint(atPath) ? undefined : atPath)
      : atPath;
    if (
      existing &&
      existing.type === "cryptographic-asset" &&
      material?.kind === "public-key"
    ) {
      if (!enhancedComponents.has(existing)) {
        // Appended to below, so the component gets an array of its own.
        existing.properties = [...(existing.properties || [])];
        enhancedComponents.add(existing);
      }
      enhanceComponentFromTrustMaterial(existing, material);
      continue;
    }
    if (material?.kind === "public-key") {
      if (!material.fingerprint && material.spkiSha256 && srcFile) {
        spkiMaterials.set(identity, material);
        continue;
      }
      const component = createTrustMaterialComponent(material);
      if (!component?.["bom-ref"] || seenRefs.has(component["bom-ref"])) {
        continue;
      }
      seenRefs.add(component["bom-ref"]);
      componentList.push(component);
      if (identity) {
        byFingerprint.set(identity, component);
      } else if (srcFile) {
        bySrcFile.set(srcFile, component);
      }
    }
  }
  for (const component of enhancedComponents) {
    component.properties = uniqueProperties(component.properties);
  }
  // Certificates, their SPKI public keys, algorithm components and verified
  // issuer edges come from the shared collector; keystores and private keys
  // are their own components.
  const collector = new CertificateCollector();
  collector.addTrustInspectorMaterials(materials);
  for (const [spkiSha256, material] of spkiMaterials) {
    collector.addPublicKey(packageKeyRecord(spkiSha256, material));
  }
  const { components: cryptoComponents, dependencies } = collector.build();
  for (const component of cryptoComponents) {
    const material = spkiMaterials.get(keyFingerprint(component));
    if (material) {
      component.properties = uniqueProperties([
        ...(component.properties || []),
        ...packageKeyProperties(material),
      ]);
    }
  }
  // Keystore components are not certificates, so this index stays complete
  // while they are pushed below.
  const certRefsByPath = certificateRefsByLocation(
    cryptoComponents,
    normalizeContainerPath,
  );
  const keystoreLinks = [];
  const pluginKeystorePaths = new Set();
  for (const material of materials) {
    if (material?.kind === "keystore") {
      const component = createKeystoreComponent(material);
      cryptoComponents.push(component);
      if (component) {
        pluginKeystorePaths.add(normalizeContainerPath(material.path));
        keystoreLinks.push({
          ref: component["bom-ref"],
          path: normalizeContainerPath(material.path),
        });
      }
    } else if (material?.kind === "private-key") {
      cryptoComponents.push(createPrivateKeyComponent(material));
    }
  }
  // A keystore the plugin could read is reported as the certificates it
  // holds; give it the keystore component the unreadable ones get and link
  // it to those certificates.
  if (basePath) {
    // A certificate found in several files is one material that names them
    // all. Its sourceType describes the first file only.
    const certMaterialByPath = new Map();
    for (const material of materials) {
      if (material?.kind !== "certificate") {
        continue;
      }
      for (const path of trustMaterialPaths(material)) {
        if (path === normalizeContainerPath(material.path)) {
          certMaterialByPath.set(path, material);
        } else if (!certMaterialByPath.has(path)) {
          certMaterialByPath.set(path, {});
        }
      }
    }
    let realRoot;
    try {
      realRoot = realpathSync(basePath);
    } catch (_err) {
      certMaterialByPath.clear();
    }
    for (const [path, material] of certMaterialByPath) {
      if (pluginKeystorePaths.has(path)) {
        continue;
      }
      let classification;
      try {
        const absolute = join(basePath, path.replace(/^\/+/, ""));
        // The path comes from the plugin report: it must stay inside the
        // scanned root, symlinks included.
        const realFile = realpathSync(absolute);
        const inside = relative(realRoot, realFile);
        if (inside.startsWith("..") || isAbsolute(inside)) {
          continue;
        }
        const stats = lstatSync(absolute);
        if (!stats.isFile() || stats.size > 16 * 1024 * 1024) {
          continue;
        }
        classification = classifyCryptoFile(readFileSync(absolute));
      } catch (_err) {
        continue;
      }
      if (classification.kind !== "keystore") {
        continue;
      }
      // The plugin read a PKCS#12 store completely when it listed its
      // certificates and reported no keystore; the Node reader reads JKS and
      // JCEKS itself and knows about their private-key entries.
      let { state, privateKeyEntries } = keystoreReadability(classification);
      if (classification.format === "PKCS12") {
        state = undefined;
      }
      const keystore = createKeystoreComponent({
        path,
        format: classification.format,
        sourceType: material.sourceType,
        state,
        privateKeyEntries,
      });
      cryptoComponents.push(keystore);
      keystoreLinks.push({ ref: keystore["bom-ref"], path });
    }
  }
  for (const { ref, path } of keystoreLinks) {
    const held = certRefsByPath.get(path) || [];
    if (held.length) {
      dependencies.push({ ref, dependsOn: held });
    }
  }
  for (const component of cryptoComponents) {
    if (!component?.["bom-ref"] || seenRefs.has(component["bom-ref"])) {
      continue;
    }
    seenRefs.add(component["bom-ref"]);
    attachIdentityTools(component, trustInspectorToolRefs());
    componentList.push(component);
  }
  return { components: componentList, dependencies };
}

function collectTrustInspectorRootfsReport(basePath) {
  const empty = { materials: [], warnings: [] };
  const targetPath = normalizeTrustInspectorTargetPath(basePath);
  if (!targetPath) {
    return empty;
  }
  const trustData = executeTrustInspector(["rootfs", targetPath], {
    target: targetPath,
  });
  return {
    materials: trustData?.materials || [],
    warnings: Array.isArray(trustData?.warnings)
      ? trustData.warnings.filter((warning) => typeof warning === "string")
      : [],
  };
}

// Copy into `target` what `source` states and `target` does not, at any depth.
// A value that `target` already has is never changed. Of the related assets of
// a certificate, one of each type is kept.
function fillMissingFacts(target, source) {
  for (const [key, value] of Object.entries(source || {})) {
    // These name the prototype chain of `target`, never a fact.
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      continue;
    }
    const current = target[key];
    if (current === undefined) {
      target[key] = value;
    } else if (key === "relatedCryptographicAssets") {
      const types = new Set(current.map((asset) => asset.type));
      current.push(...value.filter((asset) => !types.has(asset.type)));
    } else if (
      value &&
      typeof value === "object" &&
      !Array.isArray(value) &&
      typeof current === "object"
    ) {
      fillMissingFacts(current, value);
    }
  }
}

const NOT_TRUSTED_SOURCE_TYPES = new Set(["ca-blocklist", "ca-deselected"]);

// Whether the plugin has already answered the ca-store label of the Node
// reader. The label comes from the path, while the plugin reads what the store
// files and etc/ca-certificates.conf say about each certificate. So where it
// calls a certificate deselected or distrusted and lists every CA store file
// the Node reader found it in, the certificate is not one the store trusts.
function isStoreLabelRefuted(existing, component) {
  const sourceTypes = (existing.properties || [])
    .filter(({ name }) => name === "cdx:crypto:sourceType")
    .map(({ value }) => value);
  if (
    sourceTypes.includes("ca-store") ||
    !sourceTypes.some((value) => NOT_TRUSTED_SOURCE_TYPES.has(value))
  ) {
    return false;
  }
  const known = new Set(
    (existing.evidence?.occurrences || []).map(({ location }) => location),
  );
  return (component.evidence?.occurrences || []).every(
    ({ location }) => !isSystemCaStorePath(location) || known.has(location),
  );
}

// Merge a component of the Node rootfs reader into the component already built
// for the same asset: every location of both, and the facts the existing one
// lacks. The existing component's answers stand, so nothing is added that
// would state a second, different value.
function mergeRootfsComponent(existing, component) {
  const type = existing.cryptoProperties?.relatedCryptoMaterialProperties?.type;
  const isKeystore = type === "other";
  // A keystore and a private key component each describe one file.
  const describesOneFile = isKeystore || type === "private-key";
  const names = new Set();
  const issuerSpkis = new Set();
  for (const { name, value } of existing.properties || []) {
    names.add(name);
    if (name === "cdx:crypto:issuerSpkiSha256") {
      issuerSpkis.add(value);
    }
  }
  const keepsStoreLabel = !isStoreLabelRefuted(existing, component);
  const properties = (component.properties || []).filter(({ name, value }) => {
    if (name === "cdx:crypto:sourceType" && value === "ca-store") {
      return keepsStoreLabel;
    }
    // A keystore or certificate that is not marked was read completely, so
    // the other reader's failure to read it is not a fact about it.
    if (
      name === "cdx:crypto:keystoreReadable" ||
      name === "cdx:crypto:certificateReadable"
    ) {
      return false;
    }
    if (name === "cdx:crypto:unverifiedIssuerSpkiSha256") {
      return !issuerSpkis.has(value);
    }
    if (isKeystore && name === "cdx:crypto:privateKeyEntries") {
      return names.has("cdx:crypto:keystoreReadable") && !names.has(name);
    }
    return !(describesOneFile && names.has(name));
  });
  mergeCryptoComponentInto(existing, {
    evidence: component.evidence,
    properties,
  });
  if (!existing.evidence.occurrences.length) {
    delete existing.evidence.occurrences;
    if (!Object.keys(existing.evidence).length) {
      delete existing.evidence;
    }
  }
  if (component.cryptoProperties) {
    existing.cryptoProperties ||= {};
    fillMissingFacts(existing.cryptoProperties, component.cryptoProperties);
  }
}

// Add what the Node rootfs reader found to the components already built. A
// certificate is known by its SHA-256 (the component version), a public key by
// its SPKI hash, anything else by bom-ref. A known asset keeps its component
// and gains the locations and the missing facts of the new one; a reference to
// a public key or certificate that is named differently is pointed at the
// existing one. The dependency edges are merged into the existing entries, so
// a keystore the plugin reported is linked to the certificates the Node reader
// read from it, and a certificate to its issuer.
function mergeMissingRootfsCertificates(
  components,
  fallback,
  dependencies = [],
) {
  const byRef = new Map();
  const certificates = new Map();
  const spkiRefs = new Map();
  const hashIndexOf = (component) => {
    if (!component?.version) {
      return undefined;
    }
    if (component.cryptoProperties?.assetType === "certificate") {
      return certificates;
    }
    return component.cryptoProperties?.relatedCryptoMaterialProperties?.type ===
      "public-key"
      ? spkiRefs
      : undefined;
  };
  const index = (component) => {
    byRef.set(component["bom-ref"], component);
    const byHash = hashIndexOf(component);
    if (byHash && !byHash.has(component.version)) {
      byHash.set(component.version, component);
    }
  };
  for (const component of components) {
    index(component);
  }
  const refMap = new Map();
  let addedCertificates = 0;
  for (const component of fallback.components) {
    const ref = component["bom-ref"];
    const existing =
      hashIndexOf(component)?.get(component.version) || byRef.get(ref);
    if (existing) {
      mergeRootfsComponent(existing, component);
      if (existing["bom-ref"] !== ref) {
        refMap.set(ref, existing["bom-ref"]);
      }
      continue;
    }
    if (component.cryptoProperties?.assetType === "certificate") {
      addedCertificates += 1;
    }
    index(component);
    components.push(component);
  }
  for (const component of components) {
    const related =
      component?.cryptoProperties?.certificateProperties
        ?.relatedCryptographicAssets;
    for (const asset of Array.isArray(related) ? related : []) {
      asset.ref = refMap.get(asset.ref) || asset.ref;
    }
    const material =
      component?.cryptoProperties?.relatedCryptoMaterialProperties;
    if (material && refMap.has(material.algorithmRef)) {
      material.algorithmRef = refMap.get(material.algorithmRef);
    }
  }
  const merged = dependencies.map((dependency) => ({
    ref: dependency.ref,
    dependsOn: [...(dependency.dependsOn || [])],
  }));
  const entries = new Map(
    merged.map((dependency) => [dependency.ref, dependency]),
  );
  for (const dependency of fallback.dependencies) {
    const ref = refMap.get(dependency.ref) || dependency.ref;
    if (!byRef.has(ref)) {
      continue;
    }
    const targets = dependency.dependsOn
      .map((target) => refMap.get(target) || target)
      .filter((target) => byRef.has(target) && target !== ref);
    if (!targets.length) {
      continue;
    }
    const entry = entries.get(ref);
    if (entry) {
      entry.dependsOn = uniqueSortedStrings([...entry.dependsOn, ...targets]);
    } else {
      const created = { ref, dependsOn: uniqueSortedStrings(targets) };
      entries.set(ref, created);
      merged.push(created);
    }
  }
  return { dependencies: merged, certificates: addedCertificates };
}

export function parseAptRepositorySources(basePath) {
  const sourceFiles = [
    "/etc/apt/sources.list",
    ...walkRootfsFiles(basePath, "/etc/apt/sources.list.d").filter(
      (filePath) => filePath.endsWith(".list") || filePath.endsWith(".sources"),
    ),
  ].filter((filePath, index, values) => values.indexOf(filePath) === index);
  const entries = [];
  for (const sourceFile of sourceFiles) {
    const data = readRootfsTextFile(basePath, sourceFile);
    if (!data) {
      continue;
    }
    if (sourceFile.endsWith(".sources")) {
      entries.push(...parseDeb822AptRepositorySources(data, sourceFile));
      continue;
    }
    entries.push(...parseLegacyAptRepositorySources(data, sourceFile));
  }
  return entries;
}

function parseLegacyAptRepositorySources(data, sourceFile) {
  const entries = [];
  for (const rawLine of data.split(/\r?\n/)) {
    const line = rawLine.split("#")[0].trim();
    if (!line || (!line.startsWith("deb ") && !line.startsWith("deb-src "))) {
      continue;
    }
    // components must start at a non-blank: with `\s+.+` the engine retries
    // every split of a run of blanks when a stray line terminator (a lone
    // `\r`, U+2028, U+2029) keeps `.+` from reaching the end of the line.
    const match = line.match(
      /^(deb(?:-src)?)\s+(?:\[(?<options>[^\]]+)\]\s+)?(?<uri>\S+)\s+(?<suite>\S+)(?:\s+(?<components>\S.*))?$/,
    );
    if (!match?.groups?.uri) {
      continue;
    }
    const options = parseRepositoryOptionString(match.groups.options);
    entries.push({
      name: deriveRepositoryDisplayName(match.groups.uri, sourceFile),
      path: sourceFile,
      repoType: isPpaRepository(match.groups.uri) ? "ppa-source" : "apt-source",
      release: match.groups.suite,
      url: match.groups.uri,
      description: line,
      enabled: true,
      keyReferences: extractRepositoryKeyReferences(options["signed-by"]),
      properties: uniqueProperties([
        { name: "internal:SrcFile", value: sourceFile },
        { name: "cdx:os:repo:kind", value: match[1] },
        { name: "cdx:os:repo:url", value: match.groups.uri },
        { name: "cdx:os:repo:release", value: match.groups.suite },
        ...(match.groups.components
          ? [
              {
                name: "cdx:os:repo:components",
                value: match.groups.components,
              },
            ]
          : []),
        ...(options.arch
          ? [{ name: "cdx:os:repo:architectures", value: options.arch }]
          : []),
        ...(options["signed-by"]
          ? [{ name: "cdx:os:repo:signedBy", value: options["signed-by"] }]
          : []),
      ]),
    });
  }
  return entries;
}

function parseDeb822AptRepositorySources(data, sourceFile) {
  const entries = [];
  for (const stanza of data.split(/\n\s*\n/)) {
    const fields = parseDeb822Fields(stanza);
    const uris = splitRepositoryField(fields.uris);
    const suites = splitRepositoryField(fields.suites || fields.suite);
    if (!uris.length) {
      continue;
    }
    if (uris.length > MAX_APT_STANZA_URIS) {
      thoughtLog(
        `Only the first ${MAX_APT_STANZA_URIS} of ${uris.length} URIs in a stanza of ${sourceFile} are inventoried.`,
      );
    }
    // Every URI becomes its own component that repeats the fields shared by
    // the stanza, so describe each entry by its own values (like the legacy
    // one-line form) and bound the fan-out to keep the output linear.
    for (const uri of uris.slice(0, MAX_APT_STANZA_URIS)) {
      entries.push({
        name: deriveRepositoryDisplayName(uri, sourceFile),
        path: sourceFile,
        repoType: isPpaRepository(uri) ? "ppa-source" : "apt-source",
        release: suites.join(",") || "configured",
        url: uri,
        description: [
          fields.types || "deb",
          uri,
          ...suites,
          ...splitRepositoryField(fields.components),
        ].join(" "),
        enabled: !["no", "false", "0"].includes(
          `${fields.enabled || "yes"}`.toLowerCase(),
        ),
        keyReferences: extractRepositoryKeyReferences(fields["signed-by"]),
        inlineKey: inlineSignedByKey(stanza),
        properties: uniqueProperties([
          { name: "internal:SrcFile", value: sourceFile },
          { name: "cdx:os:repo:kind", value: fields.types || "deb" },
          { name: "cdx:os:repo:url", value: uri },
          ...(suites.length
            ? [{ name: "cdx:os:repo:release", value: suites.join(",") }]
            : []),
          ...(fields.components
            ? [{ name: "cdx:os:repo:components", value: fields.components }]
            : []),
          ...(fields.architectures
            ? [
                {
                  name: "cdx:os:repo:architectures",
                  value: fields.architectures,
                },
              ]
            : []),
          ...(fields["signed-by"]
            ? [
                {
                  name: "cdx:os:repo:signedBy",
                  value: fields["signed-by"],
                },
              ]
            : []),
        ]),
      });
    }
  }
  return entries;
}

export function parseYumRepositorySources(basePath) {
  const entries = [];
  for (const repoFile of walkRootfsFiles(basePath, "/etc/yum.repos.d").filter(
    (f) => f.endsWith(".repo"),
  )) {
    const data = readRootfsTextFile(basePath, repoFile);
    if (!data) {
      continue;
    }
    let currentSection;
    let currentConfig = {};
    const flushCurrentSection = () => {
      if (!currentSection) {
        return;
      }
      const url =
        currentConfig.baseurl ||
        currentConfig.mirrorlist ||
        currentConfig.metalink;
      if (!url) {
        return;
      }
      entries.push({
        name: currentSection,
        path: repoFile,
        repoType: "yum-source",
        release:
          `${currentConfig.enabled || "1"}` === "1" ? "enabled" : "disabled",
        url,
        description: `${repoFile}#${currentSection}`,
        enabled: `${currentConfig.enabled || "1"}` === "1",
        keyReferences: extractRepositoryKeyReferences(currentConfig.gpgkey),
        properties: uniqueProperties([
          { name: "internal:SrcFile", value: repoFile },
          { name: "cdx:os:repo:url", value: url },
          ...(currentConfig.baseurl
            ? [{ name: "cdx:os:repo:baseurl", value: currentConfig.baseurl }]
            : []),
          ...(currentConfig.mirrorlist
            ? [
                {
                  name: "cdx:os:repo:mirrorlist",
                  value: currentConfig.mirrorlist,
                },
              ]
            : []),
          ...(currentConfig.metalink
            ? [{ name: "cdx:os:repo:metalink", value: currentConfig.metalink }]
            : []),
          {
            name: "cdx:os:repo:enabled",
            value: `${currentConfig.enabled || "1"}`,
          },
          ...(currentConfig.gpgcheck
            ? [{ name: "cdx:os:repo:gpgcheck", value: currentConfig.gpgcheck }]
            : []),
          ...(currentConfig.gpgkey
            ? [{ name: "cdx:os:repo:gpgkey", value: currentConfig.gpgkey }]
            : []),
        ]),
      });
    };
    for (const rawLine of data.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#") || line.startsWith(";")) {
        continue;
      }
      if (line.startsWith("[") && line.endsWith("]")) {
        flushCurrentSection();
        currentSection = line.slice(1, -1).trim();
        currentConfig = {};
        continue;
      }
      const equalsIndex = line.indexOf("=");
      if (equalsIndex === -1) {
        continue;
      }
      currentConfig[line.slice(0, equalsIndex).trim().toLowerCase()] = line
        .slice(equalsIndex + 1)
        .trim();
    }
    flushCurrentSection();
  }
  return entries;
}

export function createRepositorySourceComponent(entry) {
  const version = entry.release || "configured";
  const purl = build({
    type: "generic",
    namespace: "os-repository",
    name: entry.name,
    version: version || null,
  });
  return {
    "bom-ref": decodeURIComponent(purl),
    purl,
    name: entry.name,
    type: "data",
    version,
    description: sanitizeBomText(entry.description || entry.url),
    properties: uniqueProperties(
      [
        { name: "internal:SrcFile", value: entry.path },
        { name: "cdx:os:repo:type", value: entry.repoType },
        { name: "cdx:os:repo:url", value: sanitizeBomUrl(entry.url) },
        {
          name: "cdx:os:repo:enabled",
          value: entry.enabled === false ? "false" : "true",
        },
      ].concat(
        (entry.properties || []).map((property) => ({
          name: property.name,
          value: sanitizeBomText(property.value),
        })),
      ),
    ),
  };
}

export function uniqueRepositoryEntries(entries) {
  const seen = new Set();
  const results = [];
  for (const entry of entries || []) {
    if (!entry?.name || !entry?.path || !entry?.url) {
      continue;
    }
    const key = `${entry.repoType}\u0000${entry.path}\u0000${entry.url}\u0000${entry.release || ""}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    results.push(entry);
  }
  return results;
}

function deriveRepositoryDisplayName(url, sourceFile) {
  try {
    const parsedUrl = new URL(url);
    const repoPath = stripTrailingSlashes(parsedUrl.pathname) || "/";
    return `${parsedUrl.hostname}${repoPath}`;
  } catch (_err) {
    return basename(sourceFile);
  }
}

function isPpaRepository(url) {
  try {
    const hostname = new URL(`${url || ""}`).hostname.toLowerCase();
    return (
      hostname === "ppa.launchpadcontent.net" ||
      hostname === "ppa.launchpad.net"
    );
  } catch (_err) {
    return false;
  }
}

function parseRepositoryOptionString(optionString) {
  const options = {};
  for (const token of `${optionString || ""}`.split(/\s+/).filter(Boolean)) {
    const [key, ...valueParts] = token.split("=");
    if (!key || !valueParts.length) {
      continue;
    }
    options[key.toLowerCase()] = valueParts.join("=");
  }
  return options;
}

function parseDeb822Fields(stanza) {
  const fields = {};
  let currentKey;
  for (const rawLine of stanza.split(/\r?\n/)) {
    if (!rawLine.trim()) {
      continue;
    }
    if (/^[ \t]/.test(rawLine) && currentKey) {
      // Both parts are already trimmed. Trimming the joined value again would
      // rescan the whole field for every continuation line (quadratic).
      fields[currentKey] = fields[currentKey]
        ? `${fields[currentKey]} ${rawLine.trim()}`
        : rawLine.trim();
      continue;
    }
    const separatorIndex = rawLine.indexOf(":");
    if (separatorIndex === -1) {
      continue;
    }
    currentKey = rawLine.slice(0, separatorIndex).trim().toLowerCase();
    fields[currentKey] = rawLine.slice(separatorIndex + 1).trim();
  }
  return fields;
}

// The armoured key a deb822 `Signed-By` field carries inline: its
// continuation lines without their leading space, and `.` for an empty line.
function inlineSignedByKey(stanza) {
  const lines = stanza.split(/\r?\n/);
  const start = lines.findIndex((line) =>
    line.toLowerCase().startsWith("signed-by:"),
  );
  if (start === -1) {
    return undefined;
  }
  const block = [lines[start].slice("signed-by:".length).trim()];
  for (const line of lines.slice(start + 1)) {
    if (!line.startsWith(" ") && !line.startsWith("\t")) {
      break;
    }
    block.push(line.slice(1) === "." ? "" : line.slice(1));
  }
  const key = block.join("\n").trim();
  return key.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----")
    ? key
    : undefined;
}

function splitRepositoryField(value) {
  return `${value || ""}`.split(/\s+/).filter(Boolean);
}

function extractRepositoryKeyReferences(value) {
  return uniqueSortedStrings(
    `${value || ""}`
      .split(/[\s,]+/)
      .map((part) => normalizeLocalRepositoryReference(part))
      .filter(Boolean),
  );
}

export function normalizeLocalRepositoryReference(value) {
  if (!value) {
    return undefined;
  }
  const trimmedValue = `${value}`.trim();
  if (!trimmedValue || trimmedValue.includes("BEGIN PGP PUBLIC KEY BLOCK")) {
    return undefined;
  }
  if (trimmedValue.startsWith("file://")) {
    return normalizeContainerPath(trimmedValue.slice("file://".length));
  }
  if (trimmedValue.startsWith("/")) {
    return normalizeContainerPath(trimmedValue);
  }
  return undefined;
}

function readRootfsTextFile(basePath, normalizedPath) {
  return readRegularTextFile(
    rootfsReadPath(basePath, normalizedPath),
    MAX_REPOSITORY_FILE_BYTES,
    basePath,
  );
}

/**
 * On a root with a merged /usr, /lib and its siblings are links into /usr. A
 * package may still list /lib/x while the scan finds the file as /usr/lib/x,
 * or the other way round.
 *
 * @param {string} basePath extracted root
 * @returns {(filePath: string) => string|undefined} the other name of a
 *   root-relative path, when it has one
 */
export function createMergedUsrAlias(basePath) {
  const mergedDirs = new Set(
    ["bin", "sbin", "lib", "lib32", "lib64", "libx32"].filter(
      (dir) => resolveInRootfs(basePath, dir) === join(basePath, "usr", dir),
    ),
  );
  return (filePath) => {
    const inUsr = filePath.startsWith("usr/");
    const rest = inUsr ? filePath.slice("usr/".length) : filePath;
    if (!mergedDirs.has(rest.split("/", 1)[0])) {
      return undefined;
    }
    return inUsr ? rest : `usr/${rest}`;
  };
}

// Where the directories of a merged /usr lead. Arch Linux and newer Fedora and
// openSUSE releases also merge usr/sbin into usr/bin. A later entry applies to
// the result of an earlier one.
const MERGED_USR_DIRS = [
  ["bin", "usr/bin"],
  ["sbin", "usr/sbin"],
  ["lib", "usr/lib"],
  ["lib32", "usr/lib32"],
  ["lib64", "usr/lib64"],
  ["libx32", "usr/libx32"],
  ["usr/sbin", "usr/bin"],
  ["usr/lib64", "usr/lib"],
];

/**
 * Find the files that packages list below a directory that the root lacks. The
 * layers of an image are extracted without their symbolic links, so an image
 * with a merged /usr has no /bin, and a package can still list /bin/x. Where
 * the directory exists, as a link or as a directory of its own, its files are
 * the ones below it, and nothing is looked up elsewhere.
 *
 * @param {string} basePath extracted root
 * @param {(filePath: string) => string|undefined} resolvePath resolver of
 *   createRootfsPathResolver() for the same root
 * @param {Map<string, Object>|undefined} layerFiles files of the image that
 *   are not in the root
 * @returns {(filePath: string) => string|undefined} Takes an absolute path of
 *   the root and returns the absolute path the file has, when it is another one
 */
function createUnlinkedFileLocator(basePath, resolvePath, layerFiles) {
  const entryExists = (filePath) => {
    if (layerFiles?.has(`/${filePath}`)) {
      return true;
    }
    const realPath = resolvePath(filePath);
    if (realPath === undefined) {
      return false;
    }
    try {
      lstatSync(join(basePath, realPath));
      return true;
    } catch (_err) {
      // Nothing is there, or the name is one that no file can have.
      return false;
    }
  };
  const missingDirs = MERGED_USR_DIRS.filter(([dir]) => !entryExists(dir));
  return (filePath) => {
    const path = filePath.replaceAll("\\", "/").replace(/^\/+/, "");
    let located = path;
    for (const [dir, target] of missingDirs) {
      if (located.startsWith(`${dir}/`)) {
        located = `${target}${located.slice(dir.length)}`;
      }
    }
    return located !== path && entryExists(located) ? `/${located}` : undefined;
  };
}

async function createOSPackageFileComponents(
  basePath,
  listedPackageEntries,
  fileFacts = {},
) {
  const components = [];
  const dependenciesList = [];
  const ownedFilePaths = new Set();
  const ownerByPath = new Map();
  const mergedUsrAlias = createMergedUsrAlias(basePath);
  const resolveOwnedPath = createRootfsPathResolver(basePath);
  const locateUnlinkedFile = createUnlinkedFileLocator(
    basePath,
    resolveOwnedPath,
    fileFacts.layerFiles,
  );
  const dpkgFilesOf = createDpkgFileReader(basePath);
  // The lists of dpkg name directories and links too, and name /etc in every one
  const regularFiles = new Map();
  const locateRegularFile = (filePath) => {
    if (!filePath.startsWith("/")) {
      return undefined;
    }
    if (!regularFiles.has(filePath)) {
      const located = locateUnlinkedFile(filePath) ?? filePath;
      const realPath = resolveOwnedPath(located);
      regularFiles.set(
        filePath,
        fileFacts.layerFiles?.has(located)
          ? located
          : realPath && isRegularFile(join(basePath, realPath))
            ? `/${realPath}`
            : undefined,
      );
    }
    return regularFiles.get(filePath);
  };
  // Files of a Debian package that trivy does not name
  const findDpkgFiles = ({ files, packageName, packageRef }) => {
    if (!packageRef?.startsWith("pkg:deb/")) {
      return [];
    }
    const { databaseFiles, listedPaths } = dpkgFilesOf(
      packageName,
      /[?&]arch=([^&#]+)/.exec(packageRef)?.[1],
    );
    const known = new Set(files);
    return [...listedPaths, ...databaseFiles]
      .filter((filePath) => !known.has(filePath))
      .map(locateRegularFile)
      .filter((filePath) => filePath && !known.has(filePath));
  };
  // Each file is read and reported under the path it has in this root. The path
  // the package lists stays a packaged one.
  const listedPaths = new Map();
  const osPackageEntries = listedPackageEntries.map((packageEntry) => {
    const locate = (filePath) => {
      const located = filePath && locateUnlinkedFile(filePath);
      if (!located) {
        return filePath;
      }
      ownedFilePaths.add(filePath);
      listedPaths.set(located, filePath);
      return located;
    };
    return {
      ...packageEntry,
      files: [...new Set((packageEntry.files || []).map(locate))],
      dpkgFiles: new Set(findDpkgFiles(packageEntry)),
      commandPaths: (packageEntry.commandPaths || []).map(locate),
      ghostFiles: (packageEntry.ghostFiles || []).map(locate),
    };
  });
  const services = [];
  const componentByPath = new Map();
  // A unit file or init script listed by several packages is read and parsed
  // once and becomes one service that names every owning package.
  const serviceStateByPath = new Map();
  const reader = createImageFileReader(basePath);
  for (const packageEntry of osPackageEntries) {
    const commandPathSet = new Set(packageEntry.commandPaths || []);
    const ghostFiles = new Set(packageEntry.ghostFiles || []);
    const providedRefs = new Set();
    for (const filePath of new Set([
      ...packageEntry.files,
      ...packageEntry.dpkgFiles,
    ])) {
      if (!filePath) {
        continue;
      }
      ownedFilePaths.add(filePath);
      // The collectors name a file by the directory it is in. The package can
      // name a link to that directory, such as /bin where /usr is merged.
      const realFilePath = resolveOwnedPath(filePath);
      if (realFilePath) {
        ownedFilePaths.add(`/${realFilePath}`);
      }
      // A package reserves a ghost path (rpm `%ghost`) but ships no content
      // for it, so it did not install the file that is there. The path is
      // still packaged: it does not count as an unpackaged file.
      const ownerKey = filePath.replaceAll("\\", "/").replace(/^\/+/, "");
      const ownerKeys = ghostFiles.has(filePath)
        ? []
        : [
            ownerKey,
            mergedUsrAlias(ownerKey),
            realFilePath,
            listedPaths.get(filePath)?.replace(/^\/+/, ""),
          ];
      for (const key of ownerKeys) {
        if (key && !ownerByPath.has(key)) {
          ownerByPath.set(key, packageEntry.packageRef);
        }
      }
      let fileComponent = componentByPath.get(filePath);
      if (!fileComponent) {
        fileComponent = await createOSPackageFileComponent(
          basePath,
          filePath,
          commandPathSet,
          reader,
          fileFacts,
          !packageEntry.dpkgFiles.has(filePath),
        );
        if (!fileComponent) {
          continue;
        }
        componentByPath.set(filePath, fileComponent);
        components.push(fileComponent);
      }
      providedRefs.add(fileComponent["bom-ref"]);
    }
    const serviceResults = createOSPackageServices(
      basePath,
      packageEntry,
      serviceStateByPath,
    );
    for (const service of serviceResults.services) {
      services.push(service);
    }
    for (const serviceRef of serviceResults.providedRefs) {
      providedRefs.add(serviceRef);
    }
    if (providedRefs.size) {
      dependenciesList.push({
        ref: packageEntry.packageRef,
        provides: Array.from(providedRefs).sort(),
      });
    }
  }
  for (const serviceState of serviceStateByPath.values()) {
    if (!serviceState) {
      continue;
    }
    const dependsOn = new Set(serviceState.ownerRefs);
    const fileComponent = componentByPath.get(serviceState.filePath);
    if (fileComponent?.["bom-ref"]) {
      dependsOn.add(fileComponent["bom-ref"]);
    }
    for (const execPath of serviceState.execPaths) {
      const execComponent = componentByPath.get(execPath);
      if (execComponent?.["bom-ref"]) {
        dependsOn.add(execComponent["bom-ref"]);
      }
    }
    dependenciesList.push({
      ref: serviceState.service["bom-ref"],
      dependsOn: Array.from(dependsOn).sort(),
    });
  }
  return {
    components,
    dependenciesList,
    ownedFilePaths: Array.from(ownedFilePaths).sort(),
    ownerByPath,
    services: dedupeServices(services),
  };
}

function isRegularFile(path) {
  try {
    return lstatSync(path, { throwIfNoEntry: false })?.isFile() === true;
  } catch (_err) {
    // The path holds a name that no file of this host can have
    return false;
  }
}

/**
 * Create the components of the files in the system directories that no package
 * owns and nothing else lists, such as /etc/os-release of an Alpine image or
 * the database of a package manager.
 *
 * @param {string} basePath extracted root
 * @param {Object[]} listedFiles File components created so far
 * @param {string[]} ownedFilePaths Paths that packages list
 * @param {Object} fileFacts Facts from the layers
 * @returns {Promise<Object[]>} File components
 */
async function createUnpackagedFileComponents(
  basePath,
  listedFiles,
  ownedFilePaths,
  fileFacts,
) {
  const configured = Number.parseInt(
    readEnvironmentVariable("CDXGEN_MAX_UNPACKAGED_FILES"),
    10,
  );
  const limit = configured >= 0 ? configured : MAX_UNPACKAGED_FILES;
  if (!limit) {
    return [];
  }
  const known = new Set(ownedFilePaths);
  const resolvePath = createRootfsPathResolver(basePath);
  for (const { properties } of listedFiles) {
    const path = properties.find(({ name }) => name === "internal:SrcFile");
    known.add(path.value).add(`/${resolvePath(path.value)}`);
  }
  const { files, complete } = listUnpackagedSystemFiles(
    basePath,
    fileFacts,
    (path) => known.has(path),
    limit,
  );
  if (!complete) {
    reportMessage(
      "CDX1715",
      { count: limit },
      { ecosystem: "container", subject: basePath },
    );
  }
  const reader = createImageFileReader(basePath);
  const components = [];
  for (const path of files) {
    if (!fileFacts.layerFiles?.has(path) && holdsPrivateKey(basePath, path)) {
      continue;
    }
    const component = await createOSPackageFileComponent(
      basePath,
      path,
      undefined,
      reader,
      fileFacts,
      false,
    );
    if (component) {
      components.push(component);
    }
  }
  return components;
}

const MAX_UNPACKAGED_FILES = 5000;

/**
 * Create the component of one file of a root filesystem.
 *
 * @param {string} basePath extracted root
 * @param {string} filePath In-image path
 * @param {Set<string>|undefined} commandPathSet Paths of the package's commands.
 *   undefined for a file without a package, which is then a plain file:
 *   fileComponents() reports and counts the unpackaged programs and libraries
 * @param {ImageFileReader} reader What was read of the root so far
 * @param {Object} [fileFacts] Facts from the layers
 * @param {boolean} [namesCommand] Whether the name alone tells what the file
 *   does. /etc/pam.d/su is not the command su
 * @returns {Promise<Object|undefined>} undefined when there is no such file, or
 *   when it can hold a secret
 */
async function createOSPackageFileComponent(
  basePath,
  filePath,
  commandPathSet,
  reader,
  fileFacts = {},
  namesCommand = true,
) {
  const normalizedFilePath = normalizeContainerPath(filePath);
  if (!normalizedFilePath || isSecretImageFile(normalizedFilePath, true)) {
    return undefined;
  }
  // The path comes from the package database of the scanned root, so look
  // before reading: hashing a device or FIFO it names would never finish.
  // A file that was hashed in its layer is not there, but on a disk that
  // ignores case another one can be.
  const layerFile = fileFacts.layerFiles?.get(normalizedFilePath);
  const located = reader.locate(normalizedFilePath);
  const stats =
    layerFile ??
    (located.path
      ? statSync(located.path, { throwIfNoEntry: false })
      : undefined);
  if (!layerFile && !stats?.isFile()) {
    return undefined;
  }
  let hashes;
  try {
    const hashValues =
      layerFile ??
      (await checksumImageFile(normalizedFilePath, reader, fileFacts));
    hashes = [
      { alg: "MD5", content: hashValues.md5 },
      { alg: "SHA-1", content: hashValues.sha1 },
      { alg: "SHA-256", content: hashValues.sha256 },
    ];
  } catch (_e) {
    // ignore
  }
  const fileName = basename(normalizedFilePath);
  let linkedName;
  let resolvedInImagePath;
  try {
    const resolvedPath = located.path;
    if (resolvedPath) {
      const resolvedRelative = relative(basePath, resolvedPath).replaceAll(
        sep,
        "/",
      );
      if (
        resolvedRelative &&
        resolvedRelative !== "." &&
        !resolvedRelative.startsWith("..")
      ) {
        resolvedInImagePath = `/${resolvedRelative}`;
      }
    }
    if (resolvedPath && located.isLink) {
      linkedName = basename(resolvedPath);
      recordSymlinkResolution(
        join(basePath, normalizedFilePath.replace(/^\/+/, "")),
        resolvedPath,
        {
          basePath,
          metadata: {
            resolutionKind: "container-os-package-file",
          },
        },
      );
    }
  } catch (_e) {
    // ignore
  }
  const fileType = commandPathSet
    ? determineOwnedFileType(normalizedFilePath, stats, commandPathSet)
    : "file";
  const properties = [{ name: "internal:SrcFile", value: normalizedFilePath }];
  if (fileType === "executable") {
    properties.push({ name: "internal:is_executable", value: "true" });
  } else if (fileType === "shared_library") {
    properties.push({ name: "internal:is_shared_library", value: "true" });
  } else {
    properties.push({ name: "internal:is_file", value: "true" });
  }
  if (!fileFacts.suppressModeFacts) {
    // Extraction strips the special bits, so the layer header bits ride
    // along in the mode map and are read together with the file mode.
    const effectiveMode =
      stats.mode |
      fileModeBitsForPath(fileFacts.modesByPath, [
        normalizedFilePath,
        resolvedInImagePath,
      ]);
    if (effectiveMode & 0o4000) {
      properties.push({ name: "internal:has_setuid", value: "true" });
    }
    if (effectiveMode & 0o2000) {
      properties.push({ name: "internal:has_setgid", value: "true" });
    }
    if (effectiveMode & 0o1000) {
      properties.push({ name: "internal:has_sticky", value: "true" });
    }
  }
  properties.push(
    ...fileCapabilityProperties(
      fileFacts.capabilitiesByPath,
      [normalizedFilePath, resolvedInImagePath],
      fileFacts.suppressCapabilities,
    ),
  );
  if (namesCommand || fileType !== "file") {
    properties.push(...createContainerRiskProperties(fileName, linkedName));
    properties.push(...createGtfoBinsProperties(fileName, linkedName));
  }
  // The file path is a purl subpath, not a qualifier: `path` is not among the
  // qualifiers the generic type allows. The SrcFile property above already
  // carries the absolute path, so the subpath is stripped to a relative one as
  // the spec requires.
  const purl = tryBuildPurl({
    type: "generic",
    name: fileName,
    subpath: normalizedFilePath ? normalizedFilePath.replace(/^\/+/, "") : null,
  });
  return {
    name: fileName,
    type: "file",
    ...(purl ? { purl, "bom-ref": purl } : {}),
    hashes,
    properties,
    evidence: {
      identity: [
        {
          field: "purl",
          confidence: 0,
          methods: [
            {
              technique: "filename",
              confidence: 0,
              value: normalizedFilePath,
            },
          ],
          concludedValue: normalizedFilePath,
        },
      ],
    },
  };
}

/**
 * Create the services described by the unit files and init scripts one OS
 * package owns. The first owner of a file creates its service; every later
 * owner is added to that service as `cdx:service:packageRef` and
 * `cdx:service:packageName` properties and as a dependency, so the size of
 * the output grows with the number of owners rather than with the number of
 * owners times the size of the file.
 *
 * @param {string} basePath Extracted root filesystem
 * @param {Object} packageEntry OS package entry with `files`
 * @param {Map<string, Object|null>} serviceStateByPath Services created so far, by normalized path
 * @returns {{services: Object[], providedRefs: string[]}} New services and the
 *   bom-refs of every service this package provides
 */
function createOSPackageServices(basePath, packageEntry, serviceStateByPath) {
  const services = [];
  const providedRefs = [];
  for (const filePath of packageEntry.files || []) {
    // parseOwnedServiceFile() depends only on the normalized path.
    const serviceKey = normalizeContainerPath(filePath);
    if (!serviceKey) {
      continue;
    }
    let serviceState = serviceStateByPath.get(serviceKey);
    if (serviceState === undefined) {
      const serviceDescriptor = parseOwnedServiceFile(basePath, filePath);
      if (!serviceDescriptor) {
        serviceStateByPath.set(serviceKey, null);
        continue;
      }
      const service = buildOwnedServiceComponent(
        packageEntry,
        serviceDescriptor,
      );
      serviceState = {
        execPaths: serviceDescriptor.execPaths,
        filePath,
        ownerRefs: new Set(),
        service,
      };
      serviceStateByPath.set(serviceKey, serviceState);
      services.push(service);
    }
    if (!serviceState) {
      continue;
    }
    if (
      packageEntry.packageRef &&
      !serviceState.ownerRefs.has(packageEntry.packageRef)
    ) {
      if (serviceState.ownerRefs.size) {
        serviceState.service.properties.push(
          { name: "cdx:service:packageRef", value: packageEntry.packageRef },
          ...(packageEntry.packageName
            ? [
                {
                  name: "cdx:service:packageName",
                  value: packageEntry.packageName,
                },
              ]
            : []),
        );
      }
      serviceState.ownerRefs.add(packageEntry.packageRef);
    }
    providedRefs.push(serviceState.service["bom-ref"]);
  }
  return { services, providedRefs };
}

function parseOwnedServiceFile(basePath, filePath) {
  const normalizedFilePath = normalizeContainerPath(filePath);
  if (!normalizedFilePath) {
    return undefined;
  }
  const fileContentPath = join(
    basePath,
    normalizedFilePath.replace(/^\/+/, ""),
  );
  if (!safeExistsSync(fileContentPath)) {
    return undefined;
  }
  if (isSystemdServiceFile(normalizedFilePath)) {
    const unitData = readRegularTextFile(
      fileContentPath,
      MAX_SERVICE_FILE_BYTES,
      basePath,
    );
    if (unitData === undefined) {
      return undefined;
    }
    const unitMetadata = parseSystemdUnitFile(unitData);
    return {
      description: unitMetadata.description,
      execPaths: unitMetadata.execPaths,
      filePath: normalizedFilePath,
      manager: "systemd",
      name: basename(normalizedFilePath).replace(/\.[^.]+$/, ""),
      properties: [
        { name: "cdx:service:manager", value: "systemd" },
        {
          name: "cdx:service:unitType",
          value: basename(normalizedFilePath).split(".").pop() || "service",
        },
        ...unitMetadata.properties,
      ],
    };
  }
  if (isInitServiceFile(normalizedFilePath)) {
    const initData = readRegularTextFile(
      fileContentPath,
      MAX_SERVICE_FILE_BYTES,
      basePath,
    );
    if (initData === undefined) {
      return undefined;
    }
    const initMetadata = parseInitScriptMetadata(initData);
    return {
      description: initMetadata.description,
      execPaths: initMetadata.execPaths,
      filePath: normalizedFilePath,
      manager: "sysvinit",
      name: initMetadata.name || basename(normalizedFilePath),
      properties: [
        { name: "cdx:service:manager", value: "sysvinit" },
        ...initMetadata.properties,
      ],
    };
  }
  return undefined;
}

function truncateServiceValue(value) {
  if (typeof value !== "string" || value.length <= MAX_SERVICE_VALUE_LENGTH) {
    return value;
  }
  return value.slice(0, MAX_SERVICE_VALUE_LENGTH);
}

// The text of a unit file or init script comes from the scanned root. An Exec*
// setting is a command line, and any of it may hold passwords, tokens or URL
// credentials.
function sanitizeServiceValue(value, isCommandLine = false) {
  const bounded = truncateServiceValue(value);
  if (typeof bounded !== "string") {
    return bounded;
  }
  return sanitizeBomText(
    isCommandLine ? redactCommandCredentials(bounded) : bounded,
  );
}

function buildOwnedServiceComponent(packageEntry, serviceDescriptor) {
  const serviceName = sanitizeServiceName(serviceDescriptor.name);
  const manager = serviceDescriptor.manager;
  return {
    "bom-ref": `urn:service:${manager}:${sanitizeServiceRefToken(packageEntry.packageRef)}:${sanitizeServiceRefToken(serviceName)}`,
    name: serviceName,
    version: packageEntry.packageVersion || "latest",
    group: packageEntry.packageName || manager,
    description: sanitizeServiceValue(serviceDescriptor.description),
    properties: uniqueProperties(
      [
        { name: "internal:SrcFile", value: serviceDescriptor.filePath },
        { name: "cdx:service:packageRef", value: packageEntry.packageRef },
        { name: "cdx:service:packageName", value: packageEntry.packageName },
      ].concat(
        (serviceDescriptor.properties || [])
          .slice(0, MAX_SERVICE_FILE_PROPERTIES)
          .map((property) => ({
            name: property.name,
            value: sanitizeServiceValue(
              property.value,
              property.name.startsWith("cdx:service:Exec"),
            ),
          })),
      ),
    ),
  };
}

function parseSystemdUnitFile(unitData) {
  const properties = [];
  const execPaths = new Set();
  let description;
  let currentSection = "";
  for (const rawLine of unitData.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) {
      continue;
    }
    if (line.startsWith("[") && line.endsWith("]")) {
      currentSection = line.slice(1, -1);
      continue;
    }
    const equalsIndex = line.indexOf("=");
    if (equalsIndex === -1) {
      continue;
    }
    const key = line.slice(0, equalsIndex).trim();
    const value = line.slice(equalsIndex + 1).trim();
    if (!value) {
      continue;
    }
    if (currentSection === "Unit" && key === "Description") {
      description = value;
    }
    if (currentSection === "Service") {
      if (key.startsWith("Exec")) {
        properties.push({ name: `cdx:service:${key}`, value });
        const execPath = extractExecPath(value);
        if (execPath) {
          execPaths.add(execPath);
        }
      } else if (
        ["Type", "User", "Group", "WorkingDirectory", "Restart"].includes(key)
      ) {
        properties.push({ name: `cdx:service:${key}`, value });
      }
    }
    if (
      currentSection === "Install" &&
      ["WantedBy", "RequiredBy", "Alias"].includes(key)
    ) {
      properties.push({ name: `cdx:service:${key}`, value });
    }
    if (
      currentSection === "Unit" &&
      ["After", "Requires", "Wants"].includes(key)
    ) {
      properties.push({ name: `cdx:service:${key}`, value });
    }
  }
  return {
    description,
    execPaths: Array.from(execPaths).sort(),
    properties: uniqueProperties(properties),
  };
}

function parseInitScriptMetadata(initData) {
  const properties = [];
  const execPaths = new Set();
  let description;
  let name;
  for (const rawLine of initData.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith("#")) {
      const execPath = extractExecPath(line);
      if (execPath) {
        execPaths.add(execPath);
      }
      continue;
    }
    const normalized = line.replace(/^#+\s*/, "");
    if (normalized.startsWith("Provides:")) {
      const providedName = normalized
        .replace(/^Provides:\s*/, "")
        .split(/\s+/)[0];
      if (providedName) {
        name = providedName;
        properties.push({ name: "cdx:service:Provides", value: providedName });
      }
      continue;
    }
    if (normalized.startsWith("Short-Description:")) {
      description = normalized.replace(/^Short-Description:\s*/, "");
      continue;
    }
    if (normalized.startsWith("Description:")) {
      description = normalized.replace(/^Description:\s*/, "");
      continue;
    }
    if (normalized.startsWith("Required-Start:")) {
      properties.push({
        name: "cdx:service:RequiredStart",
        value: normalized.replace(/^Required-Start:\s*/, ""),
      });
      continue;
    }
    if (normalized.startsWith("Default-Start:")) {
      properties.push({
        name: "cdx:service:DefaultStart",
        value: normalized.replace(/^Default-Start:\s*/, ""),
      });
    }
  }
  return {
    description,
    execPaths: Array.from(execPaths).sort(),
    name,
    properties: uniqueProperties(properties),
  };
}

function extractExecPath(commandLine) {
  if (!commandLine) {
    return undefined;
  }
  const sanitized = commandLine.replace(/^[\-@:+!|]+/, "").trim();
  const match = sanitized.match(/^("[^"]+"|'[^']+'|\S+)/);
  if (!match?.[1]) {
    return undefined;
  }
  const candidate = match[1].replace(/^['"]|['"]$/g, "");
  return candidate.startsWith("/")
    ? normalizeContainerPath(candidate)
    : undefined;
}

function determineOwnedFileType(filePath, stats, commandPathSet) {
  if (!stats) {
    return "file";
  }
  if (isSharedLibraryPath(filePath)) {
    return "shared_library";
  }
  if (commandPathSet?.has(filePath)) {
    return "executable";
  }
  if (stats.mode & 0o111) {
    return "executable";
  }
  return "file";
}

function isSharedLibraryPath(filePath) {
  // Only the file name decides, so match the last segment alone. The path comes
  // from the package database of the scanned image, and against the whole path
  // a directory name repeating ".so" makes the match quadratic in its length.
  return /^[^/]+\.(?:so(?:\.[^/]+)?|a|lib|dll)$/i.test(
    filePath.slice(filePath.lastIndexOf("/") + 1),
  );
}

function isSystemdServiceFile(filePath) {
  // Find the unit directory once and match the unit name after it. As a single
  // pattern, ".+" rescans to the end of the path from every unit directory the
  // path repeats, which is quadratic as well.
  const unitDir = /\/(?:etc|lib|usr\/lib)\/systemd\/system\//i.exec(filePath);
  if (!unitDir) {
    return false;
  }
  return /^.+\.(?:service|socket|timer|mount|path|target|slice|automount)$/i.test(
    filePath.slice(unitDir.index + unitDir[0].length),
  );
}

function isInitServiceFile(filePath) {
  return /\/(?:etc\/init\.d|etc\/rc\.d\/init\.d)\/.+/i.test(filePath);
}

function sanitizeServiceName(value) {
  return String(value || "service").trim() || "service";
}

function sanitizeServiceRefToken(value) {
  return (
    String(value || "service")
      .toLowerCase()
      .replace(/[^a-z0-9._:-]+/g, "-")
      .replace(/^-+|-+$/g, "") || "service"
  );
}

function uniqueProperties(properties) {
  const seen = new Set();
  const uniqueValues = [];
  for (const property of properties || []) {
    if (!property?.name || !property?.value) {
      continue;
    }
    const key = `${property.name}\u0000${property.value}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    uniqueValues.push(property);
  }
  return uniqueValues;
}

function uniqueSortedStrings(values) {
  return Array.from(new Set((values || []).filter(Boolean))).sort();
}

/**
 * Merge package-owned services that share a bom-ref into one service whose
 * properties are the union of theirs, first occurrence first.
 *
 * @param {Object[]} services Services, possibly sharing bom-refs
 * @returns {Object[]} One service per bom-ref
 */
export function dedupeServices(services) {
  const serviceMap = new Map();
  for (const service of services || []) {
    if (!service?.["bom-ref"]) {
      continue;
    }
    const existing = serviceMap.get(service["bom-ref"]);
    if (!existing) {
      serviceMap.set(service["bom-ref"], {
        ...service,
        properties: [...(service.properties || [])],
      });
      continue;
    }
    // The properties of every duplicate are collected first and deduplicated
    // once per service below: the scanned image decides how many services
    // share a bom-ref, and deduplicating the whole list per duplicate would
    // be quadratic in that number.
    for (const property of service.properties || []) {
      existing.properties.push(property);
    }
  }
  for (const service of serviceMap.values()) {
    service.properties = uniqueProperties(service.properties);
  }
  return Array.from(serviceMap.values());
}

/**
 * Normalise the file capability map handed over through the export data or
 * the options, whether it arrives as a `Map` from the layer scanner or as a
 * plain object. Keys become normalised in-image paths and each value becomes
 * sorted permitted, inheritable and effective name lists.
 *
 * @param {Map<string, Object>|Object|undefined} input Capability map to read
 * @returns {Map<string, {permitted: string[], inheritable: string[], effective: string[]}>}
 *   Capability map keyed by normalised in-image path
 */
function normalizeFileCapabilities(input) {
  const capabilitiesByPath = new Map();
  if (!input || typeof input !== "object") {
    return capabilitiesByPath;
  }
  const entries =
    input instanceof Map ? input.entries() : Object.entries(input);
  const nameList = (value) =>
    Array.isArray(value)
      ? Array.from(new Set(value.map((name) => `${name}`))).sort()
      : [];
  for (const [candidatePath, value] of entries) {
    const key = normalizeContainerPath(candidatePath);
    if (!key) {
      continue;
    }
    const caps = Array.isArray(value)
      ? { permitted: value, inheritable: [], effective: [] }
      : value;
    if (!caps || typeof caps !== "object") {
      continue;
    }
    capabilitiesByPath.set(key, {
      permitted: nameList(caps.permitted),
      inheritable: nameList(caps.inheritable),
      effective: nameList(caps.effective),
    });
  }
  return capabilitiesByPath;
}

/**
 * Normalise the special mode bits handed over through the export data,
 * whether they arrive as a `Map` from the layer scanner or as a plain
 * object. Values may be a mode number or an object stating the bits.
 *
 * @param {Map<string, Object>|Object|undefined} input Mode map to read
 * @returns {Map<string, number>} Special bits keyed by in-image path
 */
function normalizeFileModes(input) {
  const modesByPath = new Map();
  if (!input || typeof input !== "object") {
    return modesByPath;
  }
  const entries =
    input instanceof Map ? input.entries() : Object.entries(input);
  for (const [candidatePath, value] of entries) {
    const key = normalizeContainerPath(candidatePath);
    if (!key) {
      continue;
    }
    let bits = 0;
    if (typeof value === "number") {
      bits = value & 0o7000;
    } else if (value && typeof value === "object") {
      if (typeof value.mode === "number") {
        bits = value.mode & 0o7000;
      }
      if (value.setuid) {
        bits |= 0o4000;
      }
      if (value.setgid) {
        bits |= 0o2000;
      }
      if (value.sticky) {
        bits |= 0o1000;
      }
    }
    if (bits) {
      modesByPath.set(key, bits);
    }
  }
  return modesByPath;
}

/**
 * Read the scanned special mode bits for the first candidate path present
 * in the mode map, following a link to its target path when the file path
 * itself has no entry.
 *
 * @param {Map<string, number>|undefined} modesByPath Normalised mode map
 * @param {(string|undefined)[]} candidatePaths Paths to try, in order
 * @returns {number} Special mode bits, or 0
 */
function fileModeBitsForPath(modesByPath, candidatePaths) {
  if (!modesByPath?.size) {
    return 0;
  }
  for (const candidatePath of candidatePaths) {
    if (!candidatePath) {
      continue;
    }
    const key = normalizeContainerPath(candidatePath);
    const bits = key ? modesByPath.get(key) : undefined;
    if (bits) {
      return bits;
    }
  }
  return 0;
}

/**
 * Build the capability properties for a file, looking up each candidate
 * in-image path in turn. The second candidate is the path the file resolves
 * to inside the rootfs, so a link to a capped file carries the target
 * capabilities, matching the mode reading through `statSync`. Empty lists
 * are omitted, and a Windows image emits nothing.
 *
 * @param {Map<string, Object>|undefined} capabilitiesByPath Normalised map
 * @param {(string|undefined)[]} candidatePaths Paths to try, in order
 * @param {boolean} [suppressCapabilities] True for a Windows image
 * @returns {Object[]} Capability properties for the file
 */
function fileCapabilityProperties(
  capabilitiesByPath,
  candidatePaths,
  suppressCapabilities,
) {
  if (suppressCapabilities || !capabilitiesByPath?.size) {
    return [];
  }
  for (const candidatePath of candidatePaths) {
    if (!candidatePath) {
      continue;
    }
    const key = normalizeContainerPath(candidatePath);
    const caps = key ? capabilitiesByPath.get(key) : undefined;
    if (!caps) {
      continue;
    }
    const properties = [];
    if (caps.permitted?.length) {
      properties.push({
        name: "cdx:file:capabilitiesPermitted",
        value: caps.permitted.join(","),
      });
    }
    if (caps.inheritable?.length) {
      properties.push({
        name: "cdx:file:capabilitiesInheritable",
        value: caps.inheritable.join(","),
      });
    }
    if (caps.effective?.length) {
      properties.push({
        name: "cdx:file:capabilitiesEffective",
        value: caps.effective.join(","),
      });
    }
    return properties;
  }
  return [];
}

/**
 * Tell whether the image being scanned is a Windows image, from whichever
 * config shape stated its operating system.
 *
 * @param {Object|undefined} imageConfig Image config handed to getOSPackages
 * @param {Object} [options] CLI options carrying the export data
 * @returns {boolean} True when the image states a Windows operating system
 */
function isWindowsContainerImage(imageConfig, options) {
  const candidates = [
    imageConfig?.os,
    imageConfig?.Os,
    options?.exportData?.inspectData?.Os,
    options?.exportData?.inspectData?.os,
    options?.exportData?.lastLayerConfig?.os,
    options?.exportData?.lastLayerConfig?.Os,
  ];
  return candidates.some(
    (candidate) => `${candidate || ""}`.trim().toLowerCase() === "windows",
  );
}

/**
 * Normalize a path of the root filesystem under analysis to an absolute path
 * with forward slashes. The value is untrusted (package file lists, unit and
 * repository files), and callers join the result onto the extracted root, so
 * `.` and `..` segments are resolved here the way they resolve inside the
 * container: `..` at the root stays at the root and never reaches the host.
 *
 * @param {string} filePath Path inside the root filesystem
 * @returns {string|undefined} Normalized path starting with `/`
 */
function normalizeContainerPath(filePath) {
  if (!filePath) {
    return undefined;
  }
  const normalized = filePath.replace(/\\/g, "/").replace(/^\/+/, "/");
  return posix.normalize(
    normalized.startsWith("/") ? normalized : `/${normalized}`,
  );
}

/**
 * Remove the `modularitylabel` qualifier from a component's purl and return its
 * decoded value.
 *
 * The label is a Red Hat modularity concept that trivy expresses as a purl
 * qualifier. It is not a qualifier the rpm purl type defines, and its value is
 * a colon-separated stream that trivy percent-encodes, which a canonical purl
 * does not. Either alone makes the purl unparseable, so the label travels as a
 * component property instead.
 *
 * @param {object} comp Component whose purl is rewritten in place
 * @returns {string|undefined} The decoded label, when one was present
 */
function extractModularityLabel(comp) {
  const [base, query] = `${comp.purl}`.split("?");
  if (!query) {
    return undefined;
  }
  let label;
  const kept = query.split("&").filter((pair) => {
    if (!pair.startsWith("modularitylabel=")) {
      return true;
    }
    try {
      label = decodeURIComponent(pair.slice("modularitylabel=".length));
    } catch {
      label = pair.slice("modularitylabel=".length);
    }
    return false;
  });
  if (label === undefined) {
    return undefined;
  }
  comp.purl = kept.length ? `${base}?${kept.join("&")}` : base;
  return label;
}

// Detect common sdks and runtimes from the name
function detectSdksRuntimes(comp, bundledSdks, bundledRuntimes) {
  if (!comp?.name) {
    return;
  }
  if (/dotnet[6-9]?-sdk/.test(comp.name)) {
    bundledSdks.add(comp.name);
  }
  if (
    /dotnet[6-9]?-runtime/.test(comp.name) ||
    comp.name.includes("aspnet-runtime") ||
    /aspnetcore[6-9]?-runtime/.test(comp.name)
  ) {
    bundledRuntimes.add(comp.name);
  }
  // TODO: Need to test this for a range of base images
  if (
    COMMON_RUNTIMES.includes(comp.name) ||
    VERSIONED_RUNTIME_PATTERNS.some((pattern) => pattern.test(comp.name))
  ) {
    bundledRuntimes.add(comp.name);
  }
}

/**
 * Collect the dependency edges trivy recorded for one component.
 *
 * Trivy keys its `dependencies` by its own bom-refs. Those are purls that differ
 * from the ones cdxgen writes, or random UUIDs for a component that trivy lists
 * more than once, such as a Go module that is in two programs. So no ref is read
 * as a purl: `keptRefs` names the component each of them became.
 *
 * @param {Object<string, string[]>} tmpDependencies Trivy's refs mapped to the refs they depend on
 * @param {string} origBomRef The component's bom-ref as trivy wrote it
 * @param {object} comp The component after cdxgen rewrote its purl and bom-ref
 * @param {Map<string, string>} keptRefs Trivy's bom-refs mapped to the bom-refs of the components cdxgen keeps
 * @returns {{ref: string, dependsOn: string[]}} Dependency entry for the component
 */
export const retrieveDependencies = (
  tmpDependencies,
  origBomRef,
  comp,
  keptRefs,
) => {
  const ref = comp["bom-ref"];
  const dependsOn = new Set();
  for (const trivyRef of tmpDependencies[origBomRef] || []) {
    const keptRef = keptRefs.get(trivyRef);
    if (!keptRef) {
      ui.log.debug(
        escapeControlCharacters(
          `Trivy lists ${trivyRef} as a dependency of ${ref}, but the component is not in the BOM.`,
        ),
      );
      continue;
    }
    // Two components of trivy can become one.
    if (keptRef !== ref) {
      dependsOn.add(keptRef);
    }
  }
  return { ref, dependsOn: Array.from(dependsOn).sort() };
};

/**
 * Find the Go programs in the output of trivy, and the modules in each of them.
 * Trivy lists a program as an application component that the modules hang below.
 * The component has no purl, and cdxgen has a file component for the program.
 *
 * @param {Object[]} components Components of trivy
 * @param {Object<string, string[]>} tmpDependencies Trivy's refs mapped to the refs they depend on
 * @returns {{programs: {path: string, ref: string}[], pathsByModule: Map<string, string[]>}}
 *   The programs by their path in the image, and the paths of the programs each module is in
 */
function collectTrivyGoPrograms(components, tmpDependencies) {
  const programs = [];
  const pathsByModule = new Map();
  for (const component of components || []) {
    const path =
      component.type === "application" &&
      component.properties?.some(
        (property) =>
          property.name === "aquasecurity:trivy:Type" &&
          property.value === "gobinary",
      ) &&
      normalizeContainerPath(component.name);
    if (path) {
      programs.push({ path, ref: component["bom-ref"] });
    }
  }
  programs.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  for (const { path, ref } of programs) {
    const pending = [ref];
    const seen = new Set(pending);
    while (pending.length) {
      for (const moduleRef of tmpDependencies[pending.pop()] || []) {
        if (seen.has(moduleRef)) {
          continue;
        }
        seen.add(moduleRef);
        pending.push(moduleRef);
        const paths = pathsByModule.get(moduleRef);
        if (paths) {
          paths.push(path);
        } else {
          pathsByModule.set(moduleRef, [path]);
        }
      }
    }
  }
  return { programs, pathsByModule };
}

/**
 * Index the references of file components by their path in the image.
 *
 * @param {Object[]} files File components of the image
 * @param {string[]} paths Paths that will be looked up
 * @param {string} basePath Extracted rootfs
 * @returns {Map<string, string>} bom-ref by absolute path
 */
function indexFileRefs(files, paths, basePath) {
  const refByPath = new Map();
  for (const file of files) {
    const path = file.properties?.find(
      (property) => property.name === "internal:SrcFile",
    )?.value;
    if (path && file["bom-ref"] && !refByPath.has(path)) {
      refByPath.set(path, file["bom-ref"]);
    }
  }
  // A program is named by the directory it is in. A package can name a link to
  // that directory, such as /bin where /usr is merged.
  if (paths.some((path) => !refByPath.has(path))) {
    const resolvePath = createRootfsPathResolver(basePath);
    for (const [path, ref] of Array.from(refByPath)) {
      const realPath = resolvePath(path);
      if (realPath && !refByPath.has(`/${realPath}`)) {
        refByPath.set(`/${realPath}`, ref);
      }
    }
  }
  return refByPath;
}

/**
 * Link the file component of each Go program to the modules trivy found in it.
 * An OS package provides its files, so the modules of a packaged program can be
 * reached from the package, and those of any other program from its executable.
 *
 * @param {{path: string, ref: string}[]} programs Programs from `collectTrivyGoPrograms`
 * @param {Object<string, string[]>} tmpDependencies Trivy's refs mapped to the refs they depend on
 * @param {Map<string, string>} keptRefs Trivy's bom-refs mapped to the bom-refs of the components cdxgen keeps
 * @param {Object[]} files File components of the image
 * @param {string} basePath Extracted rootfs
 * @returns {{ref: string, dependsOn: string[]}[]} Dependency entries for the files
 */
function linkGoProgramFiles(
  programs,
  tmpDependencies,
  keptRefs,
  files,
  basePath,
) {
  const dependencies = [];
  if (!programs.length) {
    return dependencies;
  }
  const refByPath = indexFileRefs(
    files,
    programs.map(({ path }) => path),
    basePath,
  );
  for (const { path, ref } of programs) {
    const fileRef = refByPath.get(path);
    if (!fileRef) {
      continue;
    }
    const dependsOn = new Set();
    const pending = [ref];
    const seen = new Set(pending);
    while (pending.length) {
      for (const moduleRef of tmpDependencies[pending.pop()] || []) {
        if (keptRefs.has(moduleRef)) {
          dependsOn.add(keptRefs.get(moduleRef));
        } else if (!seen.has(moduleRef)) {
          // The main module of a program without a version has no purl and is
          // not kept. The modules it needs are linked to the program instead.
          seen.add(moduleRef);
          pending.push(moduleRef);
        }
      }
    }
    if (dependsOn.size) {
      dependencies.push({
        ref: fileRef,
        dependsOn: Array.from(dependsOn).sort(),
      });
    }
  }
  return dependencies;
}

function isHostInspectionPath(value) {
  if (!value) {
    return false;
  }
  if (platform === "darwin") {
    return value.startsWith("/");
  }
  if (platform === "windows") {
    return /^[a-z]:\\/i.test(value) || /^\\\\/.test(value);
  }
  return false;
}

function isDarwinSystemHostPath(value) {
  if (typeof value !== "string") {
    return false;
  }
  return (
    value.startsWith("/bin/") ||
    value.startsWith("/sbin/") ||
    value.startsWith("/System/") ||
    value.startsWith("/usr/bin/") ||
    value.startsWith("/usr/libexec/") ||
    value.startsWith("/usr/sbin/") ||
    value.startsWith("/Library/Apple/System/") ||
    value.startsWith("/System/Volumes/Preboot/Cryptexes/")
  );
}

function shouldInspectComponentHostPath(value) {
  if (!isHostInspectionPath(value)) {
    return false;
  }
  if (platform === "darwin") {
    return !(
      value.toLowerCase().endsWith(".plist") || isDarwinSystemHostPath(value)
    );
  }
  return true;
}

function shouldInspectComponentTrust(component) {
  if (platform !== "darwin") {
    return true;
  }
  const queryCategory = `${
    (component?.properties || []).find(
      (property) => property?.name === "cdx:osquery:category",
    )?.value || ""
  }`.trim();
  if (!queryCategory) {
    return true;
  }
  return new Set(["launchd_services", "startup_items", "running_apps"]).has(
    queryCategory,
  );
}

function extractComponentHostPaths(component) {
  if (!shouldInspectComponentTrust(component)) {
    return [];
  }
  const pathPropertyNames = new Set([
    "path",
    "bundle_path",
    "bundle_executable",
    "executable",
    "program",
    "image_path",
    "binary_path",
    "action_path",
  ]);
  const paths = [];
  for (const property of component?.properties || []) {
    const propertyName = `${property?.name || ""}`.toLowerCase();
    if (!pathPropertyNames.has(propertyName)) {
      continue;
    }
    const normalizedValue = `${property?.value || ""}`.trim();
    if (shouldInspectComponentHostPath(normalizedValue)) {
      paths.push(normalizedValue);
    }
  }
  return uniqueSortedStrings(paths);
}

function createHostTrustFindingComponent(finding) {
  if (!finding?.kind || !finding?.name) {
    return undefined;
  }
  const purl = build({
    type: "generic",
    namespace: "host-trust",
    name: finding.name,
    version: finding.version || "observed",
  });
  const component = {
    "bom-ref": decodeURIComponent(purl),
    name: finding.name,
    version: finding.version || "observed",
    description: finding.description,
    purl,
    type: "data",
    properties: uniqueProperties(
      (finding.properties || []).concat([
        { name: "cdx:trustinspector:kind", value: finding.kind },
        ...(finding.path
          ? [{ name: "internal:SrcFile", value: finding.path }]
          : []),
      ]),
    ),
  };
  if (finding.sha256) {
    component.hashes = [{ alg: "SHA-256", content: finding.sha256 }];
  }
  attachIdentityTools(component, trustInspectorToolRefs());
  return component;
}

/**
 * Batch-enrich operating-system components with host-path trust data using the
 * `trustinspector` helper on darwin and Windows.
 *
 * @param {Object[]} [components=[]] OS components to enrich.
 * @returns {{components: Object[], tools: Object[]}} The enriched components
 *   and any trust-inspector tool components that should be attached to the BOM
 *   metadata.
 */
export function enrichOSComponentsWithTrustData(components = []) {
  if (!["darwin", "windows"].includes(platform) || !TRUSTINSPECTOR_BIN) {
    return { components, tools: [] };
  }
  const mergedComponents = [...components];
  const pathInspectionCandidates = uniqueSortedStrings(
    components.flatMap((component) => extractComponentHostPaths(component)),
  );
  if (pathInspectionCandidates.length) {
    const inspectionMap = new Map();
    const batchSize = 200;
    for (
      let offset = 0;
      offset < pathInspectionCandidates.length;
      offset += batchSize
    ) {
      const inspectionBatch = pathInspectionCandidates.slice(
        offset,
        offset + batchSize,
      );
      const inspectionData = executeTrustInspector(
        ["paths", ...inspectionBatch],
        {
          target: `${inspectionBatch.length} path(s)`,
        },
      );
      for (const inspection of inspectionData?.inspections || []) {
        inspectionMap.set(
          inspection.path,
          uniqueProperties(inspection.properties || []),
        );
      }
    }
    if (inspectionMap.size) {
      for (const component of mergedComponents) {
        const matchingProperties = extractComponentHostPaths(component)
          .map((candidatePath) => inspectionMap.get(candidatePath))
          .filter(Boolean)
          .flat();
        if (!matchingProperties.length) {
          continue;
        }
        component.properties = uniqueProperties(
          (component.properties || []).concat(matchingProperties),
        );
        attachIdentityTools(component, trustInspectorToolRefs());
      }
    }
  }
  const hostData = executeTrustInspector(["host"], { target: platform });
  const hostComponents = (hostData?.hostFindings || [])
    .map((finding) => createHostTrustFindingComponent(finding))
    .filter(Boolean);
  if (hostComponents.length) {
    mergedComponents.push(...hostComponents);
  }
  // report-2 host mode enumerates the platform trust stores as materials;
  // they flow through the shared certificate model like any other producer.
  const hostCollector = new CertificateCollector();
  hostCollector.addTrustInspectorMaterials(hostData?.materials);
  const { components: hostMaterialComponents } = hostCollector.build();
  for (const material of hostData?.materials || []) {
    if (material?.kind === "keystore") {
      const component = createKeystoreComponent(material);
      if (component) {
        hostMaterialComponents.push(component);
      }
    } else if (material?.kind === "private-key") {
      const component = createPrivateKeyComponent(material);
      if (component) {
        hostMaterialComponents.push(component);
      }
    }
  }
  for (const component of hostMaterialComponents) {
    if (!component?.["bom-ref"]) {
      continue;
    }
    attachIdentityTools(component, trustInspectorToolRefs());
    mergedComponents.push(component);
  }
  return {
    components: mergedComponents,
    tools:
      pathInspectionCandidates.length ||
      hostComponents.length ||
      hostMaterialComponents.length
        ? getPluginToolComponents(["trustinspector"])
        : [],
  };
}

/**
 * Execute a SQL query against the bundled osquery binary and return the parsed
 * JSON result.
 *
 * @param {string} query The SQL query string to run.
 * @returns {Object|undefined} The parsed JSON result, or undefined when the
 *   binary is unavailable, dry-run blocks execution, or the output cannot be
 *   parsed.
 */
export function executeOsQuery(query) {
  if (isDryRun) {
    recordActivity({
      kind: "osquery",
      reason:
        "Dry run mode blocks osquery execution and reports the query instead.",
      status: "blocked",
      target: query,
    });
    return undefined;
  }
  if (OSQUERY_BIN) {
    if (!query.endsWith(";")) {
      query = `${query};`;
    }
    const args = ["--S", "--disable_database", "--json", query];
    // On darwin, we need to disable the safety check and run cdxgen with sudo
    // https://github.com/osquery/osquery/issues/1382
    if (platform === "darwin") {
      args.push("--allow_unsafe");
      args.push("--disable_logging");
      args.push("--disable_events");
    }
    if (DEBUG_MODE) {
      console.log("Executing", OSQUERY_BIN, args.join(" "));
    }
    // osquery's signal handler only requests a shutdown, and the shell does
    // not check it while a query runs, so SIGTERM would let the query run to
    // completion; SIGKILL makes the timeout option bound the query.
    const finishStep = startOsQueryStep(query);
    const result = safeSpawnSync(OSQUERY_BIN, args, {
      killSignal: "SIGKILL",
    });
    const rows = parseOsQueryOutput(result?.stdout, query);
    // A table that this platform does not have is not a failed query.
    const failed =
      (result.status !== 0 || Boolean(result.error)) &&
      !`${result.stderr ?? ""}`.includes("no such table");
    finishStep?.(
      failed ? "failed" : rows?.length ? "ok" : "empty",
      Array.isArray(rows) ? rows.length : 0,
    );
    if (result.status !== 0 || result.error) {
      if (
        DEBUG_MODE &&
        result.stderr &&
        !result.stderr.includes("no such table")
      ) {
        console.error(
          redactPackageManagerOutput(result.stdout),
          redactPackageManagerOutput(result.stderr),
        );
      }
    }
    return rows;
  }
  return undefined;
}

function parseOsQueryOutput(stdout, query) {
  if (!stdout) {
    return undefined;
  }
  try {
    return JSON.parse(stdout);
  } catch (_err) {
    // The pack's category is the name a reader knows the query by.
    reportMessage(
      "CDX1732",
      { name: osQueryName(query) },
      { subject: osQueryName(query) },
    );
    return undefined;
  }
}

/**
 * Method to execute dosai to create slices for dotnet
 *
 * @param {string} src Source Path
 * @param {string} slicesFile Slices file name
 * @returns boolean
 */
export function getDotnetSlices(src, slicesFile) {
  if (!DOSAI_BIN) {
    return false;
  }
  const args = ["methods", "--path", src, "--o", slicesFile];
  if (DEBUG_MODE) {
    console.log("Executing", DOSAI_BIN, args.join(" "));
  }
  const result = safeSpawnSync(DOSAI_BIN, args, {
    cwd: src,
  });
  if (
    result?.stdout?.includes(
      "You must install or update .NET to run this application",
    ) ||
    result?.stderr?.includes(
      "You must install or update .NET to run this application",
    )
  ) {
    recordDegradation("dotnet.sdk.missing", {
      ecosystem: "csharp",
      tool: "dotnet",
      impact: "components",
      command: `dosai ${args.join(" ")}`,
      detail:
        "dosai reported that no .NET SDK is installed, so dotnet-related evidence for this image is incomplete.",
    });
    reportMessage(
      "CDX1905",
      { image: containerImage("debian-dotnet9") },
      { ecosystem: "csharp", subject: src },
    );
  }
  if (result.status !== 0 || result.error) {
    reportMessage("CDX1904", {}, { ecosystem: "csharp", subject: src });
    if (DEBUG_MODE && result.stderr) {
      console.error(
        redactPackageManagerOutput(result.stdout),
        redactPackageManagerOutput(result.stderr),
      );
    }
    return false;
  }
  return true;
}

/**
 * Read the file version of one .NET assembly with dosai, which inspects the
 * assembly without running it.
 *
 * @param {string} assemblyPath Absolute path of the assembly
 * @returns {string|undefined} Four-part version, `0.0.0.0` when the assembly
 *   has none, or undefined when dosai is missing or failed
 */
export function getAssemblyFileVersion(assemblyPath) {
  if (!DOSAI_BIN) {
    return undefined;
  }
  let tempDir;
  try {
    tempDir = safeMkdtempSync(join(getTmpDir(), "cdxgen-dosai-"));
    const reportFile = join(tempDir, "assembly.json");
    const result = safeSpawnSync(
      DOSAI_BIN,
      [
        "methods",
        "--path",
        assemblyPath,
        "--o",
        reportFile,
        "--sections",
        "AssemblyInformation",
      ],
      { cwd: tempDir },
    );
    if (result?.status !== 0 || result?.error) {
      return undefined;
    }
    const name = basename(assemblyPath, ".dll");
    return JSON.parse(
      readFileSync(reportFile, "utf-8"),
    ).AssemblyInformation?.find((assembly) => assembly?.Name === name)?.Version;
  } catch {
    return undefined;
  } finally {
    if (tempDir) {
      safeRmSync(tempDir, { recursive: true, force: true });
    }
  }
}

/**
 * Read the file version of the main assembly of a single-file .NET application.
 * dosai reads assemblies from disk, so this one is copied out of the executable
 * into a temporary directory first. Nothing is run.
 *
 * @param {Object} application Application of `findBundledDotnetApplication()`
 * @param {string} rootDir Extracted root the executable must stay under
 * @returns {string|undefined} As `getAssemblyFileVersion()` returns it, and
 *   undefined when the assembly cannot be read or in a dry run
 */
export function getBundledAssemblyFileVersion(application, rootDir) {
  if (!DOSAI_BIN) {
    return undefined;
  }
  const { app, assemblyPath, bundledAssembly } = application;
  const content = readBundledFile(
    assemblyPath,
    rootDir,
    bundledAssembly,
    MAX_BUNDLED_ASSEMBLY_BYTES,
  );
  const tempDir =
    content && safeMkdtempSync(join(getTmpDir(), "cdxgen-bundle-"));
  if (!tempDir) {
    return undefined;
  }
  try {
    const copy = join(tempDir, `${app.assembly}.dll`);
    safeWriteSync(copy, content);
    return getAssemblyFileVersion(copy);
  } catch {
    return undefined;
  } finally {
    safeRmSync(tempDir, { recursive: true, force: true });
  }
}

/**
 * Method to generate binary SBOM using blint
 *
 * @param {string} src Path to binary or its directory
 * @param {string} binaryBomFile Path to binary
 * @param {boolean} deepMode Deep mode flag
 * @param {Object} [run] How to run blint
 * @param {string} [run.cwd] Working directory, by default that of the source
 * @param {Object} [run.env] Environment, by default that of cdxgen
 * @param {number} [run.timeout] Milliseconds after which blint is stopped
 * @param {(result: Object) => void} [run.onFailure] Called with the spawn
 *   result when blint did not succeed. The caller then reports it
 *
 * @return {boolean} Result of the generation
 */
export function getBinaryBom(src, binaryBomFile, deepMode, run = {}) {
  if (!BLINT_BIN) {
    return false;
  }
  const args = ["sbom", "-i", resolve(src), "-o", binaryBomFile];
  if (deepMode) {
    args.push("--deep");
  }
  if (DEBUG_MODE) {
    console.log("Executing", BLINT_BIN, args.join(" "));
  }
  const lstatResult = lstatSync(src, { throwIfNoEntry: false });
  if (!lstatResult) {
    reportMessage("CDX1001", { path: src }, { subject: src });
    return false;
  }
  const cwd = run.cwd ?? (lstatResult.isDirectory() ? src : dirname(src));
  const result = safeSpawnSync(BLINT_BIN, args, {
    cwd,
    ...(run.env ? { env: run.env } : {}),
    ...(run.timeout ? { timeout: run.timeout, killSignal: "SIGKILL" } : {}),
  });
  if (result.status !== 0 || result.error) {
    if (run.onFailure) {
      run.onFailure(result);
      return false;
    }
    reportMessage("CDX1906", {}, { subject: src });
    if (DEBUG_MODE && result.stderr) {
      console.error(
        redactPackageManagerOutput(result.stdout),
        redactPackageManagerOutput(result.stderr),
      );
    }
    return false;
  }
  return true;
}

// Bounds on reading the programs inside installed npm packages. blint takes a
// second for a small program. One of 100 MB can take most of a minute and more
// than 1 GB of memory.
const MAX_PROGRAM_BYTES = 256 * 1024 * 1024;
const MAX_PROGRAM_BOM_BYTES = 32 * 1024 * 1024;
const PROGRAM_TIMEOUT_MS = 2 * 60 * 1000;
const ALL_PROGRAMS_TIMEOUT_MS = 10 * 60 * 1000;
const MAX_IMAGE_BOM_BYTES = 128 * 1024 * 1024;
const LIBRARY_NAME = /\.(?:dll|dylib|node|pyd|so)(?:\.\d{1,9}){0,4}$/i;

// blint uses its component database when one of these leads to it, and may
// download it then. The reader below points it at an empty place instead.
const BLINT_DATABASE_VARIABLES = new Set([
  "BLINTDB_HOME",
  "BLINTDB_REFRESH",
  "USE_BLINTDB",
]);

/**
 * The environment for a blint run over untrusted programs, without the
 * component database of blint.
 *
 * @param {string} tempDir Temporary directory of the run
 * @returns {Object<string, string>}
 */
function blintEnvironment(tempDir) {
  const env = ownEnvironment();
  // They are emptied and not removed, because Deno applies no time limit to
  // a command whose environment lacks a variable of its parent.
  for (const name of Object.keys(env)) {
    if (BLINT_DATABASE_VARIABLES.has(name.toUpperCase())) {
      env[name] = "";
    }
  }
  env.BLINTDB_HOME = join(tempDir, "no-database");
  return env;
}

/**
 * Create a reader that has blint describe one program at a time.
 *
 * The programs are untrusted. blint reads them and starts none of them. It
 * runs in an empty directory, without its database, and never in deep mode,
 * which disassembles the program. A program that is too large, takes too long
 * or makes blint fail is skipped, and nothing more is started once blint turned
 * out to be missing.
 *
 * @param {{bytes?: number, bomBytes?: number, programMs?: number, totalMs?: number}} [limits]
 *   Bounds on the size of a program, the size of what blint writes, and the
 *   time for one program and for all of them
 * @returns {{read: (file: string) => Object|undefined, unread: Map<string, number>}}
 *   `read` returns the parsed BOM of a program, or undefined when there is
 *   none. `unread` counts the programs without one by the reason
 */
export function createProgramReader(limits = {}) {
  const maxBytes = limits.bytes ?? MAX_PROGRAM_BYTES;
  const maxBomBytes = limits.bomBytes ?? MAX_PROGRAM_BOM_BYTES;
  const programMs = limits.programMs ?? PROGRAM_TIMEOUT_MS;
  let msLeft = limits.totalMs ?? ALL_PROGRAMS_TIMEOUT_MS;
  let isMissing = false;
  const unread = new Map();
  const skip = (reason) => {
    unread.set(reason, (unread.get(reason) ?? 0) + 1);
    return undefined;
  };
  const read = (file) => {
    if (isDryRun) {
      // It starts no other tool, which is no reason for a warning.
      return undefined;
    }
    if (isMissing) {
      return skip("blint could not be started");
    }
    if (msLeft <= 0) {
      return skip("the time for all programs was used up");
    }
    if (lstatSync(file).size > maxBytes) {
      return skip(`larger than ${maxBytes} bytes`);
    }
    const tempDir = safeMkdtempSync(join(getTmpDir(), "blint-tmp-"));
    const startedAt = performance.now();
    try {
      const bomFile = join(tempDir, "bom.json");
      let failure = "blint failed";
      const isWritten = getBinaryBom(file, bomFile, false, {
        cwd: tempDir,
        env: blintEnvironment(tempDir),
        timeout: Math.ceil(Math.min(programMs, msLeft)),
        onFailure: ({ error }) => {
          if (error?.code === "ETIMEDOUT") {
            failure = "blint took too long";
          } else if (error && error.code !== "ENOBUFS") {
            isMissing = true;
            failure = "blint could not be started";
          }
        },
      });
      const text = isWritten
        ? readRegularTextFile(bomFile, maxBomBytes, tempDir)
        : undefined;
      return text ? JSON.parse(text) : skip(failure);
    } catch {
      return skip("blint failed");
    } finally {
      msLeft -= performance.now() - startedAt;
      if (tempDir) {
        safeRmSync(tempDir, { recursive: true, force: true });
      }
    }
  };
  return { read, unread };
}

const nameOfRustProgram = (_program, index) => `p${index}`;

/**
 * Have one blint run describe all Rust programs of an image. Starting blint
 * takes longer than reading a small program, so one run for each would
 * multiply the time.
 *
 * The same rules as in `createProgramReader` keep the untrusted programs in
 * check. blint gets a directory with a numbered link to each program, so that
 * its BOM tells them apart whatever their names are.
 *
 * @param {{file: string}[]} programs Programs with their path on this host
 * @param {{bomBytes?: number, timeoutMs?: number}} [limits] Bounds on the size
 *   of what blint writes and on its time
 * @returns {{bom?: Object, failure?: string}} The parsed BOM, or why there is none
 */
export function readProgramsTogether(programs, limits = {}) {
  let tempDir;
  let failure = "blint failed";
  try {
    tempDir = safeMkdtempSync(join(getTmpDir(), "blint-tmp-"));
    const programsDir = join(tempDir, "programs");
    safeMkdirSync(programsDir);
    programs.forEach((program, index) => {
      const link = join(programsDir, nameOfRustProgram(program, index));
      try {
        symlinkSync(resolve(program.file), link);
      } catch {
        // Windows and a runtime with restricted permissions allow no links
        safeCopyFileSync(program.file, link);
      }
    });
    const bomFile = join(tempDir, "bom.json");
    const isWritten = getBinaryBom(programsDir, bomFile, false, {
      cwd: tempDir,
      env: blintEnvironment(tempDir),
      timeout: limits.timeoutMs ?? TIMEOUT_MS,
      onFailure: ({ error, stderr }) => {
        if (error?.code === "ETIMEDOUT") {
          failure = "blint took too long";
        } else if (error && error.code !== "ENOBUFS") {
          failure = "blint could not be started";
        } else if (stderr) {
          ui.log.debug(
            escapeControlCharacters(
              redactPackageManagerOutput(`${stderr}`).slice(-2000),
            ),
          );
        }
      },
    });
    const text = isWritten
      ? readRegularTextFile(
          bomFile,
          limits.bomBytes ?? MAX_IMAGE_BOM_BYTES,
          tempDir,
        )
      : undefined;
    return text ? { bom: JSON.parse(text) } : { failure };
  } catch {
    return { failure };
  } finally {
    if (tempDir) {
      safeRmSync(tempDir, { recursive: true, force: true });
    }
  }
}

/**
 * List the crates of the compiled Rust programs in an image, as blint reads
 * them. As with the modules of Go programs, those of a program that an OS
 * package installed are listed too.
 *
 * @param {string} basePath Extracted rootfs
 * @param {string[]} rootfsFiles Files below it from `listRootfsFiles`
 * @param {Object[]} files File components of the image. Those of Rust programs
 *   gain a property that tells how their crates are known
 * @returns {Promise<{components: Object[], dependencies: Object[], programFiles: Object[]}>}
 *   The crates, the edges from the programs to them and between them, and the
 *   components of programs that had none
 */
async function collectRustCrates(basePath, rootfsFiles, files) {
  const knownPrograms = new Set(
    files
      .filter(({ properties }) =>
        properties?.some(
          ({ name, value }) =>
            value === "true" &&
            ["internal:is_executable", "internal:is_shared_library"].includes(
              name,
            ),
        ),
      )
      .map(({ properties }) =>
        properties
          .find(({ name }) => name === "internal:SrcFile")
          ?.value.replace(/^\/+/, ""),
      ),
  );
  const { programs, unread } = findRustPrograms(
    basePath,
    rootfsFiles,
    knownPrograms,
  );
  const result = { components: [], dependencies: [], programFiles: [] };
  if (programs.length) {
    const { bom, failure } = readProgramsTogether(programs);
    const inventory = describeRustPrograms(programs, bom, nameOfRustProgram);
    if (failure) {
      unread.set(failure, programs.length);
    } else if (inventory.unreadCount) {
      unread.set("blint could not read them", inventory.unreadCount);
    }
    result.components = inventory.components;
    result.dependencies = inventory.dependencies;
    const paths = inventory.programs.map(({ path }) => path);
    const refByPath = indexFileRefs(files, paths, basePath);
    for (const fileType of ["executable", "shared_library"]) {
      const missing = paths.filter(
        (path) =>
          !refByPath.has(path) &&
          LIBRARY_NAME.test(path) === (fileType === "shared_library"),
      );
      const components = await nativeFileComponents(
        basePath,
        missing.map((path) => path.slice(1)),
        fileType,
      );
      components.forEach((component, index) => {
        refByPath.set(missing[index], component["bom-ref"]);
      });
      result.programFiles.push(...components);
    }
    const crateLists = new Map();
    for (const { path, crateList, dependsOn } of inventory.programs) {
      const ref = refByPath.get(path);
      crateLists.set(ref, crateList);
      if (dependsOn.length) {
        result.dependencies.push({ ref, dependsOn });
      }
    }
    for (const component of [...files, ...result.programFiles]) {
      const crateList = crateLists.get(component["bom-ref"]);
      if (crateList) {
        component.properties.push({
          name: CRATE_LIST_PROPERTY,
          value: crateList,
        });
      }
    }
  }
  if (unread.size) {
    reportMessage(
      "CDX1735",
      {
        count: [...unread.values()].reduce((sum, count) => sum + count, 0),
        reason: [...unread.keys()].join(", "),
      },
      { ecosystem: "container", subject: basePath },
    );
  }
  return result;
}

// The Go standard library has no module path, so `pkg:golang/stdlib@v<x>` is
// not a purl cdx-purl will build. The component is built by goStdlibComponent
// in goToolchain.js, whose bom-ref is the decoded form of that string,
// exactly the ref trivy-produced stdlib components already carry, so both
// paths land on one component.

/**
 * Read the Go buildinfo version of each executable file component and link it
 * to (or create) the matching `pkg:golang/stdlib` component. Mutates the
 * components in place by adding `cdx:go:buildVersion` and the build
 * settings the module-info lines record (`cdx:go:cgoEnabled`,
 * `cdx:go:cgoEnvFlagNames`, `cdx:go:trimpath`, `cdx:go:buildmode`).
 *
 * @param {Object[]} executables file components from `fileComponents(.., "executable")`
 * @param {string} basePath extracted rootfs the paths are relative to
 * @returns {{stdlibComponents: Object[], dependencies: Object[]}}
 */
function collectGoBuildInfo(executables, basePath) {
  const stdlibComponents = [];
  const dependencies = [];
  if (!executables?.length) {
    return { stdlibComponents, dependencies };
  }
  const stdlibRefs = new Set();
  for (const component of executables) {
    if (!component?.properties) {
      continue;
    }
    const srcFile = component.properties.find(
      (property) => property.name === "internal:SrcFile",
    )?.value;
    if (!srcFile) {
      continue;
    }
    const buildInfo = readGoBuildSettings(rootfsReadPath(basePath, srcFile));
    const goVersion = buildInfo?.buildVersion;
    if (!goVersion) {
      continue;
    }
    component.properties.push({
      name: "cdx:go:buildVersion",
      value: goVersion,
    });
    // Build provenance the module-info build lines record. cgoEnabled is
    // omitted when the binary records no CGO_ENABLED line, the CGO_*FLAGS
    // names appear only when their setting is non-empty and never with their
    // values, and -ldflags is dropped entirely: its value is build input,
    // not provenance.
    if (buildInfo.cgoEnabled !== undefined) {
      component.properties.push({
        name: "cdx:go:cgoEnabled",
        value: String(buildInfo.cgoEnabled),
      });
    }
    if (buildInfo.cgoEnvFlagNames?.length) {
      component.properties.push({
        name: "cdx:go:cgoEnvFlagNames",
        value: buildInfo.cgoEnvFlagNames.join(","),
      });
    }
    if (buildInfo.trimpath) {
      component.properties.push({
        name: "cdx:go:trimpath",
        value: "true",
      });
    }
    if (buildInfo.buildmode) {
      component.properties.push({
        name: "cdx:go:buildmode",
        value: buildInfo.buildmode,
      });
    }
    if (buildInfo.cryptoGodebug?.length) {
      component.properties.push({
        name: "cdx:go:godebug",
        value: buildInfo.cryptoGodebug.join(","),
      });
    }
    // The FIPS 140-3 module version the build linked, from the GOFIPS140
    // build line the linker records (GOFIPS140=off writes none).
    if (buildInfo.fips140Module) {
      component.properties.push({
        name: "cdx:go:fips140Module",
        value: buildInfo.fips140Module,
      });
    }
    // A pre-1.18 toolchain has no version string to build a stdlib ref
    // from; the buildVersion property alone records the fact.
    if (goVersion === PRE_1_18_VERSION) {
      continue;
    }
    const stdlib = goStdlibComponent(goVersion);
    const stdlibRef = stdlib["bom-ref"];
    if (!stdlibRefs.has(stdlibRef)) {
      stdlibRefs.add(stdlibRef);
      stdlibComponents.push(stdlib);
      dependencies.push({ ref: stdlibRef, dependsOn: [] });
    }
    if (component["bom-ref"]) {
      dependencies.push({
        ref: component["bom-ref"],
        dependsOn: [stdlibRef],
      });
    }
  }
  return { stdlibComponents, dependencies };
}

// The GOROOT directories a Go toolchain is installed under, relative to the
// root of an extracted image. The official tarball unpacks to usr/local/go,
// Fedora and Alpine install to usr/lib/golang, and Debian names each minor
// version usr/lib/go-1.x.
const GO_TOOLCHAIN_VERSIONED_DIRECTORY = /^go-\d+(\.\d+)*$/;
// The most GOROOTs one rootfs is probed at, including the ones the image
// config names.
const MAX_GO_TOOLCHAIN_ROOTS = 8;

/**
 * The GOROOT candidates of an extracted rootfs: the fixed directories, the
 * versioned directories beside them, and any GOROOT the image config names.
 *
 * @param {string} basePath extracted rootfs
 * @param {string[]|undefined} envValues environment of the image config
 * @returns {string[]} absolute GOROOT paths, at most MAX_GO_TOOLCHAIN_ROOTS
 */
function candidateGoRoots(basePath, envValues) {
  const roots = [];
  const consider = (directory) => {
    if (
      roots.length < MAX_GO_TOOLCHAIN_ROOTS &&
      isSameInRootfs(basePath, directory) &&
      safeExistsSync(join(directory, "VERSION"))
    ) {
      roots.push(directory);
    }
  };
  consider(join(basePath, "usr", "local", "go"));
  consider(join(basePath, "usr", "lib", "golang"));
  try {
    for (const name of readdirSync(join(basePath, "usr", "lib")).sort()) {
      if (GO_TOOLCHAIN_VERSIONED_DIRECTORY.test(name)) {
        consider(join(basePath, "usr", "lib", name));
      }
    }
  } catch {
    // no usr/lib directory to list
  }
  if (Array.isArray(envValues)) {
    for (const entry of envValues) {
      if (typeof entry !== "string" || !entry.startsWith("GOROOT=")) {
        continue;
      }
      // An image config names its paths the way the image spells them. The
      // value is read as a path inside the rootfs: a drive letter or a ".."
      // segment would name something outside it, so such a value is ignored.
      const value = entry.slice("GOROOT=".length).trim();
      const segments = value
        .split(/[\\/]+/)
        .filter((segment) => segment && segment !== ".");
      if (
        !segments.length ||
        /^[A-Za-z]:/.test(value) ||
        segments.includes("..")
      ) {
        continue;
      }
      consider(join(basePath, ...segments));
    }
  }
  return roots;
}

/**
 * Identify an installed Go toolchain in an extracted rootfs. A GOROOT is a
 * directory with a VERSION file next to a bin/go executable; the first line
 * of the file names the version, read with a byte cap through the bounded
 * file helpers, and nothing in the image is executed. The toolchain becomes
 * one `platform` component per version, and the launcher beside the VERSION
 * file is linked to it. A GOROOT a package manager owns, such as the golang
 * deb or rpm installs, is identified by that package instead, as PHP's and
 * Ruby's runtimes are.
 *
 * @param {string} basePath extracted rootfs the paths are relative to
 * @param {string[]|undefined} ownedFilePaths root-relative paths owned by OS
 *   packages
 * @param {string[]|undefined} envValues environment of the image config
 * @param {Object[]} executables file components from
 *   `fileComponents(.., "executable")`
 * @returns {{toolchainComponents: Object[], dependencies: Object[]}}
 */
function collectGoToolchainInfo(
  basePath,
  ownedFilePaths,
  envValues,
  executables,
) {
  const owned = new Set(ownedFilePaths || []);
  const bySrcFile = new Map();
  for (const component of executables || []) {
    const srcFile = component?.properties?.find(
      (property) => property.name === "internal:SrcFile",
    )?.value;
    if (srcFile && !bySrcFile.has(srcFile)) {
      bySrcFile.set(srcFile, component);
    }
  }
  const inventory = createGoToolchainInventory();
  for (const goRoot of candidateGoRoots(basePath, envValues)) {
    const rootRelative = `/${relative(basePath, goRoot).split(sep).join("/")}`;
    // The launcher of the toolchain, under the name either platform installs
    let launcher;
    for (const name of [goBinaryName(), "go.exe"]) {
      const candidate = join(goRoot, "bin", name);
      if (safeExistsSync(candidate)) {
        launcher = candidate;
        break;
      }
    }
    if (!launcher) {
      continue;
    }
    // A GOROOT a package manager owns is left to that package
    let ownedRoot = owned.has(rootRelative);
    if (!ownedRoot) {
      for (const path of owned) {
        if (path.startsWith(`${rootRelative}/`)) {
          ownedRoot = true;
          break;
        }
      }
    }
    if (ownedRoot) {
      continue;
    }
    const build = readGoToolchainVersion(goRoot, basePath);
    if (!build) {
      continue;
    }
    const launcherComponent = bySrcFile.get(
      `/${relative(basePath, launcher).split(sep).join("/")}`,
    );
    if (launcherComponent) {
      attachGoToolchain(inventory, launcherComponent, build);
    } else {
      const toolchain = createGoToolchainComponent(build.version);
      const toolchainRef = toolchain["bom-ref"];
      if (!inventory.runtimeRefs.has(toolchainRef)) {
        inventory.runtimeRefs.add(toolchainRef);
        inventory.runtimeComponents.push(toolchain);
        inventory.dependencies.push({ ref: toolchainRef, dependsOn: [] });
      }
    }
  }
  return {
    toolchainComponents: inventory.runtimeComponents,
    dependencies: inventory.dependencies,
  };
}

/**
 * Read the PHP build version of each PHP-named executable and shared library,
 * add the cdx:php:* properties, and link the components to one platform
 * component per distinct version. Mutates the components in place, as the Go
 * collector does.
 *
 * @param {Object[]} executables file components from `fileComponents(.., "executable")`
 * @param {Object[]} sharedLibs file components from `fileComponents(.., "shared_library")`
 * @param {string} basePath extracted rootfs the paths are relative to
 * @returns {{runtimeComponents: Object[], dependencies: Object[]}}
 */
function collectPhpBuildInfo(executables, sharedLibs, basePath) {
  const inventory = createPhpRuntimeInventory();
  let probes = 0;
  for (const component of [...(executables || []), ...(sharedLibs || [])]) {
    if (probes >= MAX_PHP_PROBES) {
      break;
    }
    if (!component?.properties) {
      continue;
    }
    const srcFile = component.properties.find(
      (property) => property.name === "internal:SrcFile",
    )?.value;
    if (!srcFile) {
      continue;
    }
    const sapi = classifyPhpSapi(srcFile);
    if (!sapi) {
      continue;
    }
    const absolutePath = rootfsReadPath(basePath, srcFile);
    let resolvedPath = srcFile;
    try {
      resolvedPath = relative(
        realpathSync(basePath),
        realpathSync(absolutePath),
      );
    } catch {
      // readPhpBuildVersion decides what an unresolvable path yields.
    }
    // Trivy does not list Nix, Guix or Homebrew packages, so a PHP in their
    // stores looks unpackaged here, but it is still theirs.
    if (packageStoreOf(srcFile) || packageStoreOf(resolvedPath)) {
      continue;
    }
    probes += 1;
    const build = readPhpBuildVersion(absolutePath, basePath);
    if (!build) {
      continue;
    }
    attachPhpBuild(inventory, component, build, sapi);
  }
  return {
    runtimeComponents: inventory.runtimeComponents,
    dependencies: inventory.dependencies,
  };
}

/**
 * Read the Node.js build version of each node-named executable and libnode
 * shared library, add the cdx:node:* properties, and link the components to
 * one platform component per distinct version. Mutates the components in
 * place, as the PHP collector does.
 *
 * @param {Object[]} executables file components from `fileComponents(.., "executable")`
 * @param {Object[]} sharedLibs file components from `fileComponents(.., "shared_library")`
 * @param {string} basePath extracted rootfs the paths are relative to
 * @returns {{runtimeComponents: Object[], dependencies: Object[]}}
 */
function collectNodeBuildInfo(executables, sharedLibs, basePath) {
  const inventory = createNodeRuntimeInventory();
  let probes = 0;
  for (const component of [...(executables || []), ...(sharedLibs || [])]) {
    if (probes >= MAX_NODE_PROBES) {
      break;
    }
    const srcFile = component?.properties?.find(
      (property) => property.name === "internal:SrcFile",
    )?.value;
    if (!srcFile || !(isNodeBinaryName(srcFile) || isLibnode(srcFile))) {
      continue;
    }
    if (packageStoreOf(srcFile)) {
      continue;
    }
    probes += 1;
    const build = readNodeBuildVersion(
      rootfsReadPath(basePath, srcFile),
      basePath,
    );
    if (build) {
      attachNodeBuild(inventory, component, build);
    }
  }
  return {
    runtimeComponents: inventory.runtimeComponents,
    dependencies: inventory.dependencies,
  };
}

/**
 * Read the Ruby build version of each unpackaged ruby executable and libruby
 * shared library, add the cdx:ruby:* properties, and link the components to
 * one platform component per distinct version. Mutates the components in
 * place, as the PHP and Node.js collectors do.
 *
 * @param {Object[]} executables file components from `fileComponents(.., "executable")`
 * @param {Object[]} sharedLibs file components from `fileComponents(.., "shared_library")`
 * @param {string} basePath extracted rootfs the paths are relative to
 * @returns {{runtimeComponents: Object[], dependencies: Object[]}}
 */
function collectRubyBuildInfo(executables, sharedLibs, basePath) {
  const inventory = createRubyRuntimeInventory();
  const rubyBuildCache = new Map();
  let probes = 0;
  for (const component of [...(executables || []), ...(sharedLibs || [])]) {
    if (probes >= MAX_RUBY_PROBES) {
      break;
    }
    const srcFile = component?.properties?.find(
      (property) => property.name === "internal:SrcFile",
    )?.value;
    if (!srcFile || !(isRubyBinaryName(srcFile) || isLibrubyName(srcFile))) {
      continue;
    }
    if (packageStoreOf(srcFile)) {
      continue;
    }
    probes += 1;
    const build = readRubyBuildVersion(
      rootfsReadPath(basePath, srcFile),
      basePath,
      rubyBuildCache,
    );
    if (build) {
      attachRubyBuild(inventory, component, build);
    }
  }
  return {
    runtimeComponents: inventory.runtimeComponents,
    dependencies: inventory.dependencies,
  };
}

function isLibnode(srcFile) {
  const name = basename(srcFile.replaceAll("\\", "/"));
  return /^libnode\.so(\.\d+)*$/.test(name);
}

/** The in-image paths of file components. */
const listedPaths = (components) =>
  components.flatMap(({ properties }) =>
    (properties || [])
      .filter(({ name }) => name === "internal:SrcFile")
      .map(({ value }) => value),
  );

/**
 * Create the file components of native files outside the directories of the
 * system. Extension modules often share a basename (brotli.so is both a PHP and
 * a Ruby extension), so the path keeps each one a component of its own.
 *
 * @param {string} basePath extracted rootfs the paths are relative to
 * @param {string[]} relativePaths Paths of the files
 * @param {string} fileType `executable` or `shared_library`
 * @returns {Promise<Object[]>} One component for each path
 */
async function nativeFileComponents(basePath, relativePaths, fileType) {
  const components = await fileComponents(basePath, relativePaths, fileType);
  for (let index = 0; index < components.length; index++) {
    const component = components[index];
    const purl = tryBuildPurl({
      type: "generic",
      name: component.name,
      subpath: relativePaths[index],
    });
    if (purl) {
      component.purl = purl;
      component["bom-ref"] = purl;
    }
  }
  return components;
}

/**
 * Probe unpackaged executables, shared libraries and native extension modules
 * for a compiled-in Brotli decoder. Executables and libraries already have file
 * components and are tagged in place; an extension module becomes a file
 * component only when it carries a decoder, so the BOM does not grow by every
 * extension in the image. Executables and libraries, and extension modules,
 * each get MAX_BROTLI_PROBES files, and the scan reads at most
 * MAX_BROTLI_PROBE_BYTES in all; what a cap leaves unread is logged and
 * recorded as the binary.brotli-probe.capped degradation.
 *
 * @param {Object[]} executables file components from `fileComponents(.., "executable")`
 * @param {Object[]} sharedLibs file components from `fileComponents(.., "shared_library")`
 * @param {string} basePath extracted rootfs the paths are relative to
 * @param {string[]} ownedFilePaths root-relative paths owned by OS packages
 * @returns {Promise<{components: Object[], dependencies: Object[], extensionFiles: Object[]}>}
 */
async function collectBrotliDecoders(
  executables,
  sharedLibs,
  basePath,
  ownedFilePaths,
) {
  const inventory = createBrotliInventory();
  let bytesRead = 0;
  const unread = { files: 0, extensions: 0 };
  const probe = (relativePath) => {
    if (bytesRead >= MAX_BROTLI_PROBE_BYTES) {
      return undefined;
    }
    // A file without a decoder was read to its end to learn that, so every
    // file that was read is charged, whatever was found in it.
    const probed = probeBrotliDecoder(
      rootfsReadPath(basePath, relativePath),
      basePath,
    );
    bytesRead += probed.bytesRead;
    return probed.decoder;
  };
  let probes = 0;
  const seenPaths = new Set();
  for (const component of [...(executables || []), ...(sharedLibs || [])]) {
    const srcFile = component?.properties?.find(
      (property) => property.name === "internal:SrcFile",
    )?.value;
    if (!srcFile) {
      continue;
    }
    const relativePath = srcFile.replaceAll("\\", "/").replace(/^\/+/, "");
    seenPaths.add(relativePath);
    if (packageStoreOf(relativePath)) {
      continue;
    }
    if (probes >= MAX_BROTLI_PROBES || bytesRead >= MAX_BROTLI_PROBE_BYTES) {
      unread.files += 1;
      continue;
    }
    probes += 1;
    const decoder = probe(relativePath);
    if (decoder) {
      attachBrotliDecoder(inventory, component, decoder);
    }
  }
  const extensionHits = [];
  let extensionProbes = 0;
  for (const relativePath of collectNativeExtensions(basePath, [
    ...(ownedFilePaths || []),
    ...seenPaths,
  ])) {
    if (packageStoreOf(relativePath)) {
      continue;
    }
    if (
      extensionProbes >= MAX_BROTLI_PROBES ||
      bytesRead >= MAX_BROTLI_PROBE_BYTES
    ) {
      unread.extensions += 1;
      continue;
    }
    extensionProbes += 1;
    const decoder = probe(relativePath);
    if (decoder?.c || decoder?.go || decoder?.skipped) {
      extensionHits.push({ relativePath, decoder });
    }
  }
  if (unread.files || unread.extensions) {
    const detail = `The Brotli decoder probe left ${unread.files} executable(s) or librar(ies) and ${unread.extensions} extension module(s) unread after reaching its file or byte cap, so an embedded decoder in them is not reported.`;
    thoughtLog(detail);
    recordDegradation("binary.brotli-probe.capped", {
      ecosystem: "generic",
      tool: "brotli-probe",
      impact: "components",
      path: basePath,
      detail,
    });
  }
  const extensionFiles = [];
  if (extensionHits.length) {
    const components = await nativeFileComponents(
      basePath,
      extensionHits.map((hit) => hit.relativePath),
      "shared_library",
    );
    for (let index = 0; index < components.length; index++) {
      const component = components[index];
      attachBrotliDecoder(inventory, component, extensionHits[index].decoder);
      extensionFiles.push(component);
    }
  }
  return { ...finishBrotliInventory(inventory), extensionFiles };
}

/**
 * Compute the MD5, SHA-1 and SHA-256 of a file, reading it once however many
 * of its names are asked for. A library usually has several names (libz.so ->
 * libz.so.1 -> libz.so.1.3.1) and a rootfs can link to one file any number of
 * times, so hashing per name lets the number of links multiply the bytes read.
 *
 * @param {string} filePath Path to the file, which may be a link
 * @param {Map<string, Promise<Object>>} digestsByFile Digests of the files read so far, keyed by {@link fileIdentity}
 * @returns {Promise<Object>} hashes object as returned by multiChecksumFile
 */
function checksumFileOnce(filePath, digestsByFile) {
  const identity = fileIdentity(filePath);
  let digests = digestsByFile.get(identity);
  if (!digests) {
    digests = multiChecksumFile(["md5", "sha1", "sha256"], filePath);
    digestsByFile.set(identity, digests);
  }
  return digests;
}

/**
 * Compute the digests of a file of a root filesystem. Two files of an image
 * whose names differ in case are one file on a disk that ignores case, so the
 * digests of those come from the layers.
 *
 * @param {string} filePath Path of the file in it
 * @param {ImageFileReader} reader What was read of the root so far
 * @param {Object} fileFacts Facts from the layers, with `digestsByPath`
 * @returns {Promise<Object>} md5, sha1 and sha256 of the file, rejected when they are not known
 */
async function checksumImageFile(filePath, reader, fileFacts) {
  const key = `/${filePath.replace(/^\/+/, "")}`;
  if (fileFacts.digestsByPath?.has(key)) {
    const digests = fileFacts.digestsByPath.get(key);
    if (!digests) {
      throw new Error(`The content of ${key} is not known`);
    }
    return digests;
  }
  const { path } = reader.locate(filePath);
  if (!path) {
    throw new Error(`There is no file ${key}`);
  }
  return checksumFileOnce(path, reader.digestsByFile);
}

/**
 * @typedef {Object} ImageFileReader
 * @property {Map<string, Promise<Object>>} digestsByFile Digests of the files read so far
 * @property {ReturnType<typeof createRootfsFileLookup>} locate Lookup of a path
 */

/**
 * Start reading the files of a root filesystem.
 *
 * @param {string} basePath Root filesystem
 * @returns {ImageFileReader}
 */
function createImageFileReader(basePath) {
  return {
    digestsByFile: new Map(),
    locate: createRootfsFileLookup(basePath),
  };
}

async function fileComponents(basePath, fileList, fileType, fileFacts = {}) {
  const reader = createImageFileReader(basePath);
  const hashResults = await mapWithConcurrency(fileList, (f) =>
    checksumImageFile(f, reader, fileFacts)
      .then((hashValues) => [
        { alg: "MD5", content: hashValues["md5"] },
        { alg: "SHA-1", content: hashValues["sha1"] },
        { alg: "SHA-256", content: hashValues["sha256"] },
      ])
      .catch(() => undefined),
  );
  const components = [];
  for (let i = 0; i < fileList.length; i++) {
    let f = fileList[i];
    const hashes = hashResults[i];
    if (!f.startsWith("/")) {
      f = `/${f}`;
    }
    const name = basename(f);
    let linkedName;
    let resolvedInImagePath;
    try {
      const { path: resolvedPath, isLink } = reader.locate(f);
      if (resolvedPath) {
        const resolvedRelative = relative(basePath, resolvedPath).replaceAll(
          sep,
          "/",
        );
        if (
          resolvedRelative &&
          resolvedRelative !== "." &&
          !resolvedRelative.startsWith("..")
        ) {
          resolvedInImagePath = `/${resolvedRelative}`;
        }
      }
      if (resolvedPath && isLink) {
        linkedName = basename(resolvedPath);
        recordSymlinkResolution(
          join(basePath, f.replace(/^\/+/, "")),
          resolvedPath,
          {
            basePath,
            metadata: {
              resolutionKind: "container-binary",
            },
          },
        );
      }
    } catch (_e) {
      // ignore
    }
    const purl = genericPurl(name);
    let isExecutable;
    let isSetuid;
    let isSetgid;
    let isSticky;
    try {
      const stats = statSync(reader.locate(f).path);
      const mode = stats.mode;
      isExecutable = !!(mode & 0o111);
      isSetuid = !!(mode & 0o4000);
      isSetgid = !!(mode & 0o2000);
      isSticky = !!(mode & 0o1000);
    } catch (_e) {
      // ignore
    }
    const scannedMode = fileModeBitsForPath(fileFacts.modesByPath, [
      f,
      resolvedInImagePath,
    ]);
    if (scannedMode & 0o4000) {
      isSetuid = true;
    }
    if (scannedMode & 0o2000) {
      isSetgid = true;
    }
    if (scannedMode & 0o1000) {
      isSticky = true;
    }
    const properties = [{ name: "internal:SrcFile", value: f }];
    if (fileType === "executable" && isExecutable !== undefined) {
      properties.push({
        name: `internal:is_${fileType}`,
        value: isExecutable.toString(),
      });
    } else {
      properties.push({ name: `internal:is_${fileType}`, value: "true" });
    }
    if (isSetuid && !fileFacts.suppressModeFacts) {
      properties.push({ name: "internal:has_setuid", value: "true" });
    }
    if (isSetgid && !fileFacts.suppressModeFacts) {
      properties.push({ name: "internal:has_setgid", value: "true" });
    }
    if (isSticky && !fileFacts.suppressModeFacts) {
      properties.push({ name: "internal:has_sticky", value: "true" });
    }
    properties.push(
      ...fileCapabilityProperties(
        fileFacts.capabilitiesByPath,
        [f, resolvedInImagePath],
        fileFacts.suppressCapabilities,
      ),
    );
    properties.push(...createContainerRiskProperties(name, linkedName));
    properties.push(...createGtfoBinsProperties(name, linkedName));
    components.push({
      name,
      type: "file",
      purl,
      "bom-ref": purl,
      hashes,
      properties,
      evidence: {
        identity: [
          {
            field: "purl",
            confidence: 0,
            methods: [
              {
                technique: "filename",
                confidence: 0,
                value: f,
              },
            ],
            concludedValue: f,
          },
        ],
      },
    });
  }
  return components;
}
