import "../core/directoryOrder.js";

import { Buffer } from "node:buffer";
import {
  closeSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  statSync,
} from "node:fs";
import {
  basename,
  delimiter,
  dirname,
  extname,
  isAbsolute,
  join,
  relative,
  resolve,
} from "node:path";
import process from "node:process";

import { DEBUG_MODE, readEnvironmentVariable } from "../core/activity.js";
import { recordDegradation } from "../core/buildLedger.js";
import { compareCodeUnits } from "../core/compare.js";
import {
  getTmpDir,
  safeExistsSync,
  safeMkdtempSync,
  safeRemoveOutputLinkSync,
  safeRmSync,
  safeSpawnSync,
  safeWriteChunksSync,
  safeWriteSync,
  TIMEOUT_MS,
} from "../core/fs.js";
import { splitGlobPatternList } from "../core/globPatterns.js";
import { redactPackageManagerOutput } from "../core/outputRedaction.js";
import { formatDuration, reapProcessTree } from "../core/processTree.js";
import {
  encodeUriReference,
  sanitizeBomPropertyValue,
} from "../core/propertySanitizer.js";
import {
  normalizeHuggingFaceReference,
  toHuggingFaceSupplier,
} from "../parsers/huggingfaceUtils.js";
import {
  indexJsonObject,
  MAX_JSON_TEXT_BYTES,
  readJsonMember,
  readJsonRange,
} from "../parsers/largeJson.js";
import {
  modelCreatorEntity,
  modelCreatorFromOrganization,
  resolveModelCreator,
} from "./aiProviders.js";
import { createGlobExcludeMatcher } from "./atomUtils.js";
import {
  applyCryptoReach,
  callFrame,
  frameFile,
  indexCallEdges,
  reachOfSites,
  walkCallGraph,
} from "./cryptoReach.js";
import { appendUnique } from "./depsUtils.js";
import {
  addDosaiSetValue,
  buildDosaiPurlAliasMap,
  createDosaiEvidenceBudget,
  dosaiSourceLocation,
  dosaiSourceLocationFromNode,
  resolveDosaiComponentPurl,
  warnDosaiEvidenceBudget,
} from "./dosaiParsers.js";
import { resolvePluginBinary } from "./plugins.js";

const DOTNET_LANGUAGES = new Set([
  "c#",
  "csharp",
  "cs",
  "dotnet",
  "dotnet-framework",
  // Versioned CLI types (`-t dotnet11`): the project-type aliases map them to
  // csharp for dispatch, but gates such as shouldCollectDosaiCrypto inspect the
  // raw options.projectType, so the versioned spellings must resolve here too.
  "dotnet6",
  "dotnet7",
  "dotnet8",
  "dotnet9",
  "dotnet10",
  "dotnet11",
  "f#",
  "fsharp",
  "fs",
  "nuget",
  "vb",
  "vbnet",
  "visualbasic",
]);

const DOSAI_COMMANDS = new Set(["crypto", "dataflows", "methods"]);

function dosaiBin() {
  return resolvePluginBinary("dosai");
}

function frameFromDosaiNode(node) {
  if (!node) {
    return undefined;
  }
  const fullFilename =
    node.Path || node.FileName || node.CallLocation?.FileName;
  if (!fullFilename || fullFilename === "<unknown>") {
    return undefined;
  }
  return {
    package: node.Namespace || "",
    module: node.ClassName || node.Module || "",
    function: node.MethodName || node.Name || node.CalledMethodName || "",
    line: node.LineNumber || node.CallLocation?.LineNumber || undefined,
    column: node.ColumnNumber || node.CallLocation?.ColumnNumber || undefined,
    fullFilename,
  };
}

/**
 * Whether this slice's ApiEndpoints carry a resolved route in `Path`.
 *
 * Schema 4.0.0 introduced `Path` as the resolved route ([controller] substituted, constraints
 * stripped) alongside the verbatim `Route`. In every earlier schema `Path` is the **source file
 * path**, so preferring it unconditionally emits file paths as service endpoints. cdxgen ships a
 * pinned dosai via @cdxgen/cdxgen-plugins-bin and users can point DOSAI_CMD at any build, so both
 * shapes are live and the version has to be checked.
 *
 * @param {Object} methodsSlice Parsed dosai methods slice JSON
 * @returns {boolean} True when `Path` holds a resolved route
 */
function hasResolvedEndpointPaths(methodsSlice) {
  const version = methodsSlice?.Metadata?.SchemaVersion;
  if (typeof version !== "string") {
    return false;
  }
  const major = Number.parseInt(version.split(".")[0], 10);
  return Number.isFinite(major) && major >= 4;
}

/**
 * Coerce a dosai string list into the array-of-strings shape serviceData.source/destination require.
 * Returns undefined rather than an empty or malformed array so the key is omitted entirely.
 */
function toStringArray(value) {
  if (!Array.isArray(value)) {
    return undefined;
  }
  const strings = value.filter((entry) => typeof entry === "string" && entry);
  return strings.length ? strings : undefined;
}

const propertyKey = (property) =>
  JSON.stringify([property?.name, property?.value]);

const serviceOccurrenceKey = (occurrence) =>
  `${occurrence?.location?.path}#${occurrence?.location?.line}#${occurrence?.location?.column}`;

function appendUniqueProperty(properties, name, value) {
  if (value === undefined || value === null || value === "") {
    return;
  }
  appendUnique(properties, propertyKey, { name, value: String(value) });
}

/**
 * Build a property of an AI component. The values are text of the dosai
 * report that quotes the scanned code (prompts, tool descriptions, parameter
 * defaults), so they go through the same sanitizer as the properties of the
 * source AI collector: URLs lose userinfo, query and fragment, and token
 * shapes are redacted.
 *
 * @param {string} name Property name
 * @param {unknown} value Value from a dosai AI component
 * @returns {{name: string, value: string}} Sanitized property
 */
function aiProperty(name, value) {
  return { name, value: String(sanitizeBomPropertyValue(name, value)) };
}

/**
 * Build the `cdx:ai:toolSchema` property from the JSON Schema dosai derives
 * for a tool. The schema is decoded so that each string is sanitized as the
 * code wrote it. In the serialized form a JSON escape that follows a URL,
 * such as `\"` or `\u0026`, is read as part of the URL, which breaks the
 * schema or keeps the credentials.
 *
 * @param {unknown} toolSchema ToolSchema of a dosai AI component
 * @returns {{name: string, value: string}} Sanitized property
 */
function aiToolSchemaProperty(toolSchema) {
  const name = "cdx:ai:toolSchema";
  if (typeof toolSchema === "string") {
    try {
      return {
        name,
        value: JSON.stringify(
          JSON.parse(toolSchema, (_key, value) =>
            typeof value === "string"
              ? sanitizeBomPropertyValue(name, value)
              : value,
          ),
        ),
      };
    } catch (_err) {
      // Not JSON, so it is sanitized as plain text.
    }
  }
  return aiProperty(name, toolSchema);
}

function sanitizeEndpoint(endpoint) {
  const value = String(endpoint || "").trim();
  if (!value) {
    return undefined;
  }
  if (/^https?:\/\//i.test(value)) {
    try {
      const parsedUrl = new URL(value);
      parsedUrl.username = "";
      parsedUrl.password = "";
      parsedUrl.search = "";
      parsedUrl.hash = "";
      return parsedUrl.toString();
    } catch (_err) {
      return undefined;
    }
  }
  const routePath = value.split("?")[0].split("#")[0].slice(0, 512);
  // ASP.NET route templates carry `[controller]` tokens and `{id}` parameters.
  // CycloneDX types `services[].endpoints[]` as an iri-reference, where square
  // brackets are reserved for IPv6 literals and braces are excluded outright,
  // so the template is percent-encoded before it reaches the BOM.
  return encodeUriReference(routePath);
}

// The authored template is kept readable in a property (`api/[controller]/{id?}`),
// so it is not percent-encoded like an endpoint. It is the same text from the
// scanned code though, so URL credentials, the query string and the fragment are
// dropped the same way. A "?" or "#" inside braces belongs to a route parameter
// (`{id?}`, `{code:regex(^a?$)}`) and is kept.
function sanitizePathTemplate(template) {
  const value = String(template || "")
    .trim()
    .replace(/^((?:[a-z][a-z0-9+.-]*:)?\/\/)[^/?#]*@/i, "$1");
  let depth = 0;
  for (let i = 0; i < value.length; i++) {
    const char = value[i];
    if (char === "{") {
      depth++;
    } else if (char === "}") {
      depth = Math.max(depth - 1, 0);
    } else if (depth === 0 && (char === "?" || char === "#")) {
      return value.slice(0, i);
    }
  }
  // A brace that is never closed is not a parameter, so it must not hide a query.
  return depth > 0 ? value.split(/[?#]/)[0] : value;
}

function serviceNameFromEndpoint(endpoint) {
  const className = endpoint.ClassName || endpoint.FileName || "dotnet";
  const methodName = endpoint.MethodName || endpoint.HttpMethod || "endpoint";
  return `dosai-${className}-${methodName}-service`
    .replace(/[^A-Za-z0-9_.-]+/g, "-")
    .replace(/-+/g, "-");
}

// The .NET host prints "You must install .NET" when it finds no .NET at all,
// and "You must install or update .NET" when no installed runtime is new
// enough for the app.
const DOTNET_HOST_LAUNCH_FAILURE =
  /You must install (?:or update )?\.NET to run this application/;

/**
 * The .NET runtime a framework-dependent dosai needs, read from the error the
 * .NET host prints when it refuses to start dosai.
 *
 * When an older runtime is installed, the host names the exact framework
 * version it looked for. When it finds no .NET at all, it names only its own
 * version. The app host comes from the pack of the runtime the app targets, so
 * its major version is still the .NET release to install.
 *
 * @param {Object|string} resultOrOutput spawnSync result, or the text it printed
 * @returns {{version: (string|undefined), major: (string|undefined)}|undefined}
 *   The framework version, when the host named it, and the .NET major version;
 *   undefined when the output is not a .NET host launch failure
 */
export function dosaiDotnetRequirement(resultOrOutput) {
  const output =
    typeof resultOrOutput === "string"
      ? resultOrOutput
      : `${resultOrOutput?.stdout || ""}\n${resultOrOutput?.stderr || ""}`;
  if (!DOTNET_HOST_LAUNCH_FAILURE.test(output)) {
    return undefined;
  }
  const version = output.match(
    /Framework: 'Microsoft\.NETCore\.App', version '([^']+)'/,
  )?.[1];
  const major =
    version?.match(/^(\d+)\./)?.[1] ||
    output.match(/App host version: (\d+)\./)?.[1];
  return { version, major };
}

/**
 * What stopped dosai from starting, for warnings and ledger details.
 *
 * @param {{version: (string|undefined), major: (string|undefined)}} [requirement] Result of dosaiDotnetRequirement
 * @returns {string} A clause naming the missing .NET runtime when it is known
 */
export function dosaiDotnetRequirementDetail(requirement) {
  if (requirement?.version) {
    return `dosai needs the .NET runtime ${requirement.version} or newer, which is not installed`;
  }
  if (requirement?.major) {
    return `dosai needs the .NET ${requirement.major} runtime, and no .NET installation was found`;
  }
  return "dosai could not start because the .NET runtime it needs is not installed";
}

/**
 * How to get dosai running when the .NET host refused to start it.
 *
 * @param {{version: (string|undefined), major: (string|undefined)}} [requirement] Result of dosaiDotnetRequirement
 * @returns {string} Install instructions, naming the .NET major version when it is known
 */
export function dosaiDotnetRequirementAdvice(requirement) {
  return `Install the .NET${requirement?.major ? ` ${requirement.major}` : ""} runtime or SDK from https://dotnet.microsoft.com/download, or download the self-contained dosai (-full suffix) from https://github.com/owasp-dep-scan/dosai/releases and set DOSAI_CMD to its path.`;
}

function safeDosaiPath(value) {
  if (!value || typeof value !== "string" || /[\0\r\n]/.test(value)) {
    return undefined;
  }
  return resolve(value);
}

function safeDosaiPatternPacks(value) {
  if (!value || typeof value !== "string" || /[\0\r\n]/.test(value)) {
    return undefined;
  }
  return value
    .split(delimiter)
    .map((patternPack) => safeDosaiPath(patternPack.trim()))
    .filter(Boolean)
    .join(delimiter);
}

// A --sections value names top-level report sections, which are plain
// identifiers in dosai's report contract. Anything else is not passed.
function safeDosaiSections(value) {
  if (!value || typeof value !== "string") {
    return undefined;
  }
  const names = value.split(",");
  return names.every((name) => /^[A-Za-z]+$/.test(name)) ? value : undefined;
}

const MAX_DOSAI_EXCLUDES = 256;
// Keeps the command line within Windows' limit.
const MAX_DOSAI_RESTORE_OUTPUTS = 64;
const MAX_BRACE_RANGE = 64;
const GLOB_ESCAPABLE = "*?[]{}()!+@,";
// Characters a translated dosai glob may contain. dosai runs without a shell,
// but keeping shell metacharacters out means a pattern can never change
// meaning even if that ever changes. Anything else is reported as skipped.
const SAFE_DOSAI_GLOB = /^[\p{L}\p{N} _.+@#%~=/*?-]+$/u;
// Characters a dosai executable path may contain, including Windows drive
// letters and "Program Files (x86)". Shell metacharacters are not allowed.
const SAFE_DOSAI_EXECUTABLE = /^[\p{L}\p{N} _.,+@#%~=/\\:()-]+$/u;
const warnedDosaiMessages = new Set();
// Optional dosai flags this executable has rejected, so later runs drop them
// without the doomed first attempt. dosai reports every unknown token in one
// run, so one rejection teaches the memo about every flag of that run.
const dosaiRejectedFlagMemo = new Map();

function warnDosaiOnce(message) {
  if (!warnedDosaiMessages.has(message)) {
    warnedDosaiMessages.add(message);
    console.warn(message);
  }
}

/**
 * Find the brace group starting at `open` and return its closing index and the
 * top-level comma positions, or undefined when the brace is never closed.
 */
function scanBraceGroup(pattern, open) {
  let depth = 0;
  const commas = [];
  for (let i = open; i < pattern.length; i++) {
    const char = pattern[i];
    if (char === "{") {
      depth++;
    } else if (char === "}") {
      depth--;
      if (depth === 0) {
        return { close: i, commas };
      }
    } else if (char === "," && depth === 1) {
      commas.push(i);
    }
  }
  return undefined;
}

function braceAlternatives(pattern, open, group) {
  const body = pattern.slice(open + 1, group.close);
  if (group.commas.length) {
    const bounds = [open, ...group.commas, group.close];
    const alternatives = [];
    for (let i = 0; i < bounds.length - 1; i++) {
      alternatives.push(pattern.slice(bounds[i] + 1, bounds[i + 1]));
    }
    return alternatives;
  }
  // minimatch also expands small integer ranges such as {1..3}.
  const rangeParts = body.split("..");
  if (
    rangeParts.length === 2 &&
    /^-?\d+$/.test(rangeParts[0]) &&
    /^-?\d+$/.test(rangeParts[1])
  ) {
    const from = Number.parseInt(rangeParts[0], 10);
    const to = Number.parseInt(rangeParts[1], 10);
    if (Math.abs(to - from) < MAX_BRACE_RANGE) {
      const step = from <= to ? 1 : -1;
      const alternatives = [];
      for (let value = from; value !== to + step; value += step) {
        alternatives.push(String(value));
      }
      return alternatives;
    }
  }
  return undefined;
}

/**
 * Expand brace groups the way minimatch does. A group without a comma or a
 * numeric range, and a group written as "${...}", stays literal text.
 */
function expandGlobBraces(pattern, limit = MAX_DOSAI_EXCLUDES) {
  let open = pattern.indexOf("{");
  while (open !== -1) {
    const group = scanBraceGroup(pattern, open);
    if (!group) {
      return [pattern];
    }
    const alternatives =
      pattern[open - 1] === "$"
        ? undefined
        : braceAlternatives(pattern, open, group);
    if (alternatives) {
      const head = pattern.slice(0, open);
      const tail = pattern.slice(group.close + 1);
      const expanded = [];
      for (const alternative of alternatives) {
        for (const entry of expandGlobBraces(
          `${head}${alternative}${tail}`,
          limit,
        )) {
          expanded.push(entry);
          if (expanded.length >= limit) {
            return expanded;
          }
        }
      }
      return expanded;
    }
    open = pattern.indexOf("{", group.close + 1);
  }
  return [pattern];
}

/**
 * Normalise separators the way the atom exclude filter does: a backslash
 * before a glob character is an escape, any other backslash is a Windows path
 * separator. Returns undefined for escapes, which dosai cannot express.
 */
function normalizeDosaiGlobSeparators(pattern) {
  let normalized = "";
  for (let i = 0; i < pattern.length; i++) {
    const char = pattern[i];
    if (char !== "\\") {
      normalized += char;
      continue;
    }
    if (GLOB_ESCAPABLE.includes(pattern[i + 1] || "")) {
      return undefined;
    }
    normalized += "/";
  }
  return normalized;
}

function hasUnsupportedGlobSyntax(glob) {
  if (glob.includes("[") || glob.includes("]")) {
    return true;
  }
  for (let i = 1; i < glob.length; i++) {
    if (glob[i] === "(" && "@?+*!".includes(glob[i - 1])) {
      return true;
    }
  }
  return false;
}

/**
 * Rebase an absolute glob onto one of the scanned roots. Matching ignores case
 * on macOS and Windows, as cdxgen's own glob does there.
 */
function rebaseAbsoluteGlob(glob, roots) {
  const ignoreCase =
    process.platform === "darwin" || process.platform === "win32";
  const candidate = ignoreCase ? glob.toLowerCase() : glob;
  for (const root of roots) {
    let rootPath = root.replaceAll("\\", "/");
    while (rootPath.endsWith("/")) {
      rootPath = rootPath.slice(0, -1);
    }
    const rootPrefix = `${rootPath}/`;
    const prefix = ignoreCase ? rootPrefix.toLowerCase() : rootPrefix;
    if (candidate.startsWith(prefix)) {
      const rest = glob.slice(prefix.length);
      return rest ? rest : undefined;
    }
  }
  return undefined;
}

/**
 * Translate cdxgen --exclude globs into dosai --exclude globs.
 *
 * Dosai is an evidence analyzer, so the translation follows the exclude
 * filter cdxgen already applies to atom evidence slices
 * (`globPatternsToAtomIgnoreRegex`): a relative pattern matches at any depth,
 * and an absolute pattern is anchored to the scanned directory. Dosai itself
 * uses gitignore conventions, where a pattern with a slash is anchored, so
 * relative patterns get a leading "**\/". Like the atom filter, and unlike
 * cdxgen's file discovery, excluding a directory also excludes everything
 * beneath it.
 *
 * Brace groups and numeric ranges are expanded, and comma separated lists are
 * split, since dosai reads both as literal text. Character classes, extglobs,
 * escapes, negation, and patterns that step outside the scanned directory
 * have no dosai equivalent; they are reported as skipped rather than passed
 * on as literals that match nothing. So is any pattern that still carries a
 * character outside a small allowlist, such as a literal brace group or a
 * shell metacharacter. Dosai matches case-sensitively on Linux.
 *
 * @param {string[]} excludes cdxgen exclude globs
 * @param {string} srcPath Absolute directory dosai scans
 * @returns {{patterns: string[], skipped: string[], truncated: number}} Translated patterns, dropped patterns, and how many were left out by the cap
 */
export function toDosaiExcludePatterns(excludes, srcPath) {
  const patterns = new Set();
  const skipped = [];
  let truncated = 0;
  if (!Array.isArray(excludes)) {
    return { patterns: [], skipped, truncated };
  }
  const roots = [srcPath];
  try {
    const realRoot = realpathSync(srcPath);
    if (realRoot !== srcPath) {
      roots.push(realRoot);
    }
  } catch (_err) {
    // The directory may not exist yet in tests; the given path still applies.
  }
  const candidates = [];
  for (const pattern of excludes) {
    if (typeof pattern !== "string" || /[\0\r\n]/.test(pattern)) {
      continue;
    }
    for (const entry of splitGlobPatternList(pattern)) {
      candidates.push(entry);
    }
  }
  for (const original of candidates) {
    const normalized = original.startsWith("!")
      ? undefined
      : normalizeDosaiGlobSeparators(original);
    if (!normalized) {
      skipped.push(original);
      continue;
    }
    for (const expanded of expandGlobBraces(normalized)) {
      let glob = expanded;
      while (glob.includes("//")) {
        glob = glob.replaceAll("//", "/");
      }
      if (hasUnsupportedGlobSyntax(glob)) {
        skipped.push(expanded);
        continue;
      }
      if (isAbsolute(glob) || /^[A-Za-z]:\//.test(glob)) {
        const rebased = rebaseAbsoluteGlob(glob, roots);
        if (!rebased) {
          skipped.push(expanded);
          continue;
        }
        glob = `/${rebased}`;
      } else {
        while (glob.startsWith("./")) {
          glob = glob.slice(2);
        }
        if (glob && !glob.startsWith("**/") && glob !== "**") {
          glob = `**/${glob}`;
        }
      }
      const segments = glob.split("/").filter(Boolean);
      if (
        !segments.length ||
        segments.includes("..") ||
        segments.every((segment) => segment === ".")
      ) {
        skipped.push(expanded);
        continue;
      }
      if (!SAFE_DOSAI_GLOB.test(glob)) {
        skipped.push(expanded);
        continue;
      }
      if (patterns.size >= MAX_DOSAI_EXCLUDES) {
        if (!patterns.has(glob)) {
          truncated++;
        }
        continue;
      }
      patterns.add(glob);
    }
  }
  return { patterns: Array.from(patterns), skipped, truncated };
}

function dosaiExcludeArgs(excludes, srcPath) {
  const { patterns, skipped, truncated } = toDosaiExcludePatterns(
    excludes,
    srcPath,
  );
  if (skipped.length) {
    warnDosaiOnce(
      `dosai cannot express these exclude patterns and will not apply them: ${skipped.join(", ")}`,
    );
  }
  if (truncated) {
    warnDosaiOnce(
      `Only the first ${MAX_DOSAI_EXCLUDES} exclude patterns are passed to dosai; ${truncated} more were left out.`,
    );
  }
  return patterns.flatMap((pattern) => ["--exclude", pattern]);
}

/**
 * Every flag dosai reported as unknown in a run.
 *
 * System.CommandLine prints one `Unrecognized command or argument '--x'` line
 * per unknown token (and a second line for the value that follows it, which
 * carries no leading dashes and so never matches), so one failed run names
 * every rejected flag.
 *
 * @param {Object} result spawnSync result
 * @returns {Set<string>} The rejected flag literals, e.g. `{"--exclude"}`
 */
function dosaiRejectedFlags(result) {
  const output = `${result?.stdout || ""}${result?.stderr || ""}`;
  const rejected = new Set();
  const pattern = /Unrecognized command or argument '(--[^\s']+)'/g;
  for (const match of output.matchAll(pattern)) {
    rejected.add(match[1]);
  }
  return rejected;
}

function safeDosaiExecutable(value) {
  if (!value || typeof value !== "string") {
    return undefined;
  }
  const executable = value.trim();
  if (!SAFE_DOSAI_EXECUTABLE.test(executable)) {
    return undefined;
  }
  return executable;
}

/**
 * Check whether a language is a .NET language supported by dosai analysis.
 *
 * @param {string} language Project type or language name
 * @returns {boolean} True when the language maps to a supported .NET/dotnet identifier
 */
export function isDosaiDotnetLanguage(language) {
  return DOTNET_LANGUAGES.has(String(language || "").toLowerCase());
}

/**
 * Read and parse a dosai JSON output file.
 *
 * @param {string} jsonFile Path to the dosai JSON file
 * @returns {Object|undefined} Parsed JSON content, or undefined when missing or invalid
 */
export function readDosaiJsonFile(jsonFile) {
  if (!jsonFile || !safeExistsSync(jsonFile)) {
    return undefined;
  }
  try {
    return JSON.parse(readFileSync(jsonFile, "utf-8"));
  } catch (_err) {
    return undefined;
  }
}

// The sections of a dosai methods report that cdxgen reads. A run that will
// not run evinse asks dosai to write only these (--sections;
// Metadata.OmittedSections names the rest), so the complete report reaches
// downstream tools through the semantics slices file of an evidence run.
const DOSAI_METHODS_SECTIONS = [
  "Metadata",
  "Dependencies",
  "MethodCalls",
  "AssemblyInformation",
  "CallGraph",
  "PackageReachability",
  "Services",
  "ApiEndpoints",
  "AiComponents",
];

/**
 * The `--sections` value that writes exactly the sections cdxgen reads.
 *
 * Passed as `dosaiMethodsSections` by callers that know their run will not
 * need the whole report (see {@link runsEvidenceAnalysis}); an older dosai
 * that rejects `--sections` falls back to the full report on its own.
 *
 * @returns {string} Comma-separated section list for dosai `--sections`
 */
export function dosaiMethodsSectionsArgument() {
  return DOSAI_METHODS_SECTIONS.join(",");
}

/**
 * Whether this scan will run the evidence (evinse) analysis.
 *
 * One place answers for both the trim decision in `createCsharpBom` and the
 * evinse gate in `bin/cdxgen.js`: `--evidence` alone runs it, and so does
 * `--include-crypto` alone, after profiles are applied (`--profile research`
 * turns on both). Testing `options.evidence` alone would trim a report that
 * `--include-crypto` then needs full. An explicit `--no-evidence`
 * (`options.evidenceRefused`) turns the phase off, crypto scan or not.
 *
 * @param {Object} options Scan options after profile expansion
 * @returns {boolean} True when the scan will run evinse
 */
export function runsEvidenceAnalysis(options) {
  if (options?.evidenceRefused) {
    return false;
  }
  return Boolean(options?.evidence || options?.includeCrypto);
}

/**
 * Whether the crypto analysis keeps its data-flow graph and a durable copy
 * of its report.
 *
 * Only an evidence run does. This is `options.evidence` on purpose, not
 * {@link runsEvidenceAnalysis}: the cbom command turns evidence on, so its
 * crypto report is kept next to the semantics slices with the flows, while
 * `--include-crypto` alone asked for the assets, not the dossier, and
 * reads neither (issue 4956).
 *
 * @param {Object} options Scan options after profile expansion
 * @returns {boolean} True when the scan runs the evidence analysis
 */
export function runsCryptoEvidenceAnalysis(options) {
  return Boolean(options?.evidence);
}

/**
 * The top-level sections a dosai methods report left out, empty for a full
 * report. dosai v4 reports have no `OmittedSections`, so they count as full.
 *
 * @param {Object} [report] A dosai methods report as read by readDosaiMethodsReport
 * @returns {string[]} The omitted section names
 */
export function dosaiOmittedSections(report) {
  const omitted = report?.Metadata?.OmittedSections;
  return Array.isArray(omitted)
    ? omitted.filter((name) => typeof name === "string" && name)
    : [];
}

/**
 * The top-level sections a dosai methods report file left out, read from its
 * Metadata alone. dosai writes Metadata first, so this reads only the head of
 * the file, however large the report is. A missing or unreadable file counts
 * as full: the read that follows reports it.
 *
 * @param {string} reportFile Path to the dosai methods JSON
 * @returns {string[]} The omitted section names
 */
export function dosaiReportFileOmittedSections(reportFile) {
  if (!reportFile || !safeExistsSync(reportFile)) {
    return [];
  }
  try {
    return dosaiOmittedSections({
      Metadata: readJsonMember(reportFile, "Metadata"),
    });
  } catch (_err) {
    return [];
  }
}

/**
 * The omitted sections of a dosai methods report that cdxgen reads, so the
 * evidence built from the report lacks their input.
 *
 * @param {string[]} omittedSections Sections the report left out
 * @returns {string[]} The ones cdxgen reads
 */
export function dosaiSectionsCdxgenReads(omittedSections) {
  return omittedSections.filter((name) =>
    DOSAI_METHODS_SECTIONS.includes(name),
  );
}

// The files dosai reads from a source tree whose changes make an existing
// methods slice stale: the C#, VB, and F# sources it analyses, the project
// and MSBuild files that shape the analysis, and the Razor and WebForms
// templates whose call sites it maps from build output. packages.config is
// read by cdxgen's own dotnet analysis and holds the same package list a
// csproj does, so a change to it can change the slice too. Solution files are
// left out: dosai opens them only to budget its restore runs, and a changed
// solution does not change the occurrences a slice holds.
const DOSAI_SLICE_SOURCE_EXTENSIONS = new Set([
  ".cs",
  ".cshtml",
  ".csproj",
  ".fs",
  ".fsi",
  ".fsproj",
  ".fsx",
  ".props",
  ".razor",
  ".targets",
  ".vb",
  ".vbproj",
]);
const DOSAI_SLICE_SOURCE_FILES = new Set(["packages.config"]);

// Directories that hold nothing dosai analyses. Its own tree walk skips the
// build-output directories (obj for every file, bin for sources) and the
// package and version-control directories, so a build cannot make a slice
// stale and a dependency tree cannot slow the check down.
const DOSAI_SLICE_SOURCE_SKIP_DIRS = new Set([
  ".git",
  "bin",
  "node_modules",
  "obj",
]);

// The tree walk is bounded so a pathological tree (a symlink farm, or entries
// that appear faster than the walk reads them) cannot keep a scan from
// finishing. A walk that reaches a bound leaves freshness unknown, and the
// callers regenerate the slice, which is the run a fresh scan pays anyway.
const DOSAI_FRESHNESS_MAX_DIRS = 50_000;
const DOSAI_FRESHNESS_MAX_FILES = 200_000;

/**
 * The newest mtime among the source files dosai analyses under a directory.
 *
 * The walk is deterministic and bounded: directory entries are read and then
 * visited depth-first in sorted name order, symlinked directories are not
 * followed, and counts of visited directories and analysed files cap the
 * work. Excluded paths are pruned rather than filtered, so nothing beneath an
 * excluded directory is read.
 *
 * @param {string} projectDir Absolute directory dosai analyses
 * @param {string[]} excludePatterns Exclude globs relative to projectDir
 * @returns {{mtimeMs: number|undefined, complete: boolean}} The newest mtime seen (undefined when no analysed file was found), and whether the walk finished, which is false for an unreadable directory or file, or a tree past the bounds
 */
function newestDosaiSourceMtimeSync(projectDir, excludePatterns) {
  const newest = { mtimeMs: undefined, complete: true };
  const isExcluded = createGlobExcludeMatcher(excludePatterns);
  const stack = [[projectDir, ""]];
  let dirsVisited = 0;
  let filesVisited = 0;
  while (newest.complete && stack.length) {
    if (dirsVisited++ >= DOSAI_FRESHNESS_MAX_DIRS) {
      newest.complete = false;
      break;
    }
    const [dir, relDir] = stack.pop();
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (_err) {
      newest.complete = false;
      break;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      const relPath = relDir ? `${relDir}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (
          !DOSAI_SLICE_SOURCE_SKIP_DIRS.has(entry.name.toLowerCase()) &&
          !(excludePatterns.length && isExcluded(relPath))
        ) {
          stack.push([join(dir, entry.name), relPath]);
        }
        continue;
      }
      if (
        !DOSAI_SLICE_SOURCE_EXTENSIONS.has(extname(entry.name).toLowerCase()) &&
        !DOSAI_SLICE_SOURCE_FILES.has(entry.name.toLowerCase())
      ) {
        continue;
      }
      if (filesVisited++ >= DOSAI_FRESHNESS_MAX_FILES) {
        newest.complete = false;
        break;
      }
      try {
        // lstatSync measures a symlink itself: its target can be any path of
        // the host, and whether it exists must not change the answer.
        const mtimeMs = lstatSync(join(dir, entry.name)).mtimeMs;
        if (newest.mtimeMs === undefined || mtimeMs > newest.mtimeMs) {
          newest.mtimeMs = mtimeMs;
        }
      } catch (_err) {
        newest.complete = false;
        break;
      }
    }
  }
  return newest;
}

/**
 * The cdxgen exclude patterns that apply under a directory, as globs relative
 * to it.
 *
 * The patterns are matched the way the atom evidence filter matches
 * `options.exclude`: a relative pattern matches at any depth, and an absolute
 * pattern is anchored to the scanned directory, which for the walk means the
 * patterns that sit beneath it are rebased to relative ones. Patterns that
 * fall outside the directory are dropped.
 *
 * @param {string[]} excludes cdxgen exclude globs
 * @param {string} projectDir Absolute directory dosai analyses
 * @returns {string[]} Exclude globs relative to projectDir
 */
function dosaiSourceExcludePatterns(excludes, projectDir) {
  const rebased = [];
  if (!Array.isArray(excludes)) {
    return rebased;
  }
  for (const pattern of excludes) {
    if (typeof pattern !== "string" || !pattern.trim()) {
      continue;
    }
    // resolve() leaves a relative pattern where it was and turns an absolute
    // one into a path the relative() call drops the scanned directory from.
    const underRoot = resolve(projectDir, pattern);
    const rel = relative(projectDir, underRoot);
    if (rel && !rel.startsWith("..") && !isAbsolute(rel)) {
      rebased.push(rel.replaceAll("\\", "/"));
    }
  }
  return rebased;
}

/**
 * Whether an existing dosai methods slice is newer than the sources it
 * describes.
 *
 * A slice written by an earlier scan holds the occurrences of the sources as
 * they were then, so a slice that predates an edit must be regenerated rather
 * than reused: reusing one keeps occurrences of call sites that no longer
 * exist (issue 4675). The slice is fresh only when its mtime is not older
 * than the newest mtime among the files dosai analyses under the directory.
 * A missing slice, a slice whose mtime cannot be read, a source that cannot
 * be stat-ed, and a tree that exceeds the walk bounds all count as stale: the
 * callers regenerate the slice, which is the run a fresh scan pays anyway.
 *
 * @param {string} slicesFile Candidate dosai methods slice
 * @param {string} projectDir Directory dosai analyses
 * @param {Object} [options] Scan options; options.exclude prunes the walk
 * @returns {boolean} True when the slice is newer than every source it describes
 */
export function dosaiSlicesFileIsFresh(slicesFile, projectDir, options = {}) {
  if (!slicesFile || !projectDir || !safeExistsSync(slicesFile)) {
    return false;
  }
  let sliceMtimeMs;
  try {
    sliceMtimeMs = statSync(slicesFile).mtimeMs;
  } catch (_err) {
    return false;
  }
  const excludePatterns = dosaiSourceExcludePatterns(
    options.exclude,
    resolve(projectDir),
  );
  const newest = newestDosaiSourceMtimeSync(
    resolve(projectDir),
    excludePatterns,
  );
  if (!newest.complete) {
    return false;
  }
  // A directory with no file dosai analyses holds nothing that can go stale,
  // so the slice counts as fresh.
  return newest.mtimeMs === undefined || sliceMtimeMs >= newest.mtimeMs;
}

// The file each report returned by readDosaiReport came from, and whether it
// was trimmed to what cdxgen reads. persistDosaiSemanticsReport copies the
// file rather than re-serialising a trimmed or oversized report.
const dosaiReportSources = new WeakMap();

function referencedIds(entries, field) {
  const ids = new Set();
  for (const entry of entries || []) {
    for (const id of entry?.[field] || []) {
      ids.add(id);
    }
  }
  return ids;
}

// The fields of a MethodCalls row cdxgen reads: the component it names (Purl
// or Module), where the call site is (Path, FileName, LineNumber) and what it
// calls (ClassName, CalledMethod). Everything else a report row carries -
// arguments, evidence kinds, caller identities - no cdxgen consumer reads,
// and a report with millions of calls cannot afford to hold them.
const DOSAI_METHOD_CALL_FIELDS = [
  "Purl",
  "Module",
  "Path",
  "FileName",
  "LineNumber",
  "ClassName",
  "CalledMethod",
];

/**
 * The largest number of distinct method calls cdxgen keeps from one report.
 *
 * Reports in the millions of calls repeat the same call sites heavily, so the
 * aggregated rows stay far below this; the cap exists so a report whose calls
 * are all distinct degrades the occurrence evidence instead of the process.
 *
 * @returns {number} Cap on distinct kept rows
 */
export function maxDosaiMethodCalls() {
  const configured = Number.parseInt(
    readEnvironmentVariable("CDXGEN_DOSAI_MAX_METHOD_CALLS") || "",
    10,
  );
  if (Number.isInteger(configured) && configured > 0) {
    return configured;
  }
  return 1_000_000;
}

/**
 * Build the `map` that turns report MethodCalls rows into what cdxgen keeps:
 * rows the caller rejects are dropped, the rest are reduced to
 * {@link DOSAI_METHOD_CALL_FIELDS} and aggregated by those fields, so a call
 * site reached a million times is held once with a `CallCount`. Past
 * {@link maxDosaiMethodCalls} distinct rows, further rows are dropped and one
 * warning names the cap.
 *
 * @param {string} reportFile Report the rows come from, named in the warning
 * @param {Object} [options] Options
 * @param {Function} [options.keepMethodCall] Predicate choosing the rows to keep
 * @param {number} [options.maxMethodCalls] Cap override, for tests
 * @returns {{map: Function, finish: Function}} The row mapper, and the
 *   `finish` that reports a cap reached
 */
function dosaiMethodCallCollector(reportFile, options = {}) {
  const keep = options.keepMethodCall;
  const max = options.maxMethodCalls ?? maxDosaiMethodCalls();
  const keptByKey = new Map();
  let dropped = 0;
  return {
    map(methodCall) {
      if (keep && !keep(methodCall)) {
        return undefined;
      }
      const compact = {};
      for (const field of DOSAI_METHOD_CALL_FIELDS) {
        if (methodCall?.[field] !== undefined) {
          compact[field] = methodCall[field];
        }
      }
      const key = DOSAI_METHOD_CALL_FIELDS.map((field) => compact[field]).join(
        "\u0000",
      );
      const kept = keptByKey.get(key);
      if (kept) {
        kept.CallCount = (kept.CallCount ?? 1) + 1;
        return undefined;
      }
      if (keptByKey.size >= max) {
        dropped++;
        return undefined;
      }
      keptByKey.set(key, compact);
      return compact;
    },
    finish() {
      if (!dropped) {
        return;
      }
      console.warn(
        `The dosai report "${reportFile}" holds more distinct method calls than cdxgen keeps (${max}); ${dropped} call sites were dropped, so occurrence evidence may be incomplete. Raise the cap with CDXGEN_DOSAI_MAX_METHOD_CALLS.`,
      );
      recordDegradation("dosai.method-calls-capped", {
        ecosystem: "csharp",
        tool: "dosai",
        impact: "components",
        command: reportFile,
        detail: `The dosai report holds more distinct method calls than the cap of ${max}, so ${dropped} call sites were dropped from the occurrence evidence.`,
      });
    },
  };
}

function readDosaiReport(reportFile, options, readTrimmed) {
  if (!reportFile || !safeExistsSync(reportFile)) {
    return undefined;
  }
  try {
    const size = statSync(reportFile).size;
    let report;
    let trimmed = false;
    if (size <= (options.maxTextBytes ?? MAX_JSON_TEXT_BYTES)) {
      report = JSON.parse(readFileSync(reportFile, "utf-8"));
    } else {
      // dotnet/efcore produces a 1.9 GB methods report (issue 1033). Read it
      // in bounded runs and keep only what cdxgen uses, which is a small
      // fraction of the file.
      if (DEBUG_MODE) {
        console.log(
          `The dosai report "${reportFile}" is ${size} bytes, more than one JavaScript string can hold, so only the parts cdxgen uses are read from it.`,
        );
      }
      const index = indexJsonObject(reportFile, options);
      report = {};
      readTrimmed(report, (section, spec) => {
        const range = index.get(section);
        if (range) {
          report[section] = readJsonRange(reportFile, range, spec, options);
        }
      });
      trimmed = true;
    }
    if (report && typeof report === "object") {
      dosaiReportSources.set(report, { file: reportFile, trimmed });
    }
    return report;
  } catch (err) {
    if (err instanceof RangeError) {
      // A heap or string limit is a report-size problem the user can act on,
      // unlike a malformed report, so it is named even without debug output.
      console.warn(
        `The dosai report "${reportFile}" is too large to read: ${err.message}. Raise the Node.js heap, for example NODE_OPTIONS="--max-old-space-size=8192", or write the report with dosai's --sections so it holds less.`,
      );
    } else if (DEBUG_MODE) {
      console.log(
        `Unable to read the dosai report "${reportFile}": ${err.message}`,
      );
    }
    return undefined;
  }
}

/**
 * Read a dosai methods report of any size.
 *
 * A report that fits in one JavaScript string is parsed whole. A larger one is
 * read in bounded runs, keeping the requested sections, the CallGraph nodes and
 * edges that PackageReachability references, and the MethodCalls accepted by
 * `keepMethodCall` (none when it is omitted). A kept MethodCalls row is
 * reduced to the fields cdxgen reads and aggregated by them, so a call site
 * reached many times is held once with a `CallCount`; distinct rows past
 * {@link maxDosaiMethodCalls} are dropped with one warning. Nothing cdxgen
 * reads is lost.
 *
 * @param {string} reportFile Path to the dosai methods JSON
 * @param {Object} [options] Options
 * @param {string[]} [options.sections] Sections to keep from a large report (default: every section cdxgen reads)
 * @param {Function} [options.keepMethodCall] Predicate choosing the MethodCalls to keep from a large report
 * @param {number} [options.maxMethodCalls] Cap on distinct kept MethodCalls, for tests
 * @param {number} [options.maxTextBytes] Largest report parsed whole, for tests
 * @returns {Object|undefined} Parsed report, or undefined when missing or invalid
 */
export function readDosaiMethodsReport(reportFile, options = {}) {
  const sections = options.sections || DOSAI_METHODS_SECTIONS;
  const collector =
    sections.includes("MethodCalls") && options.keepMethodCall
      ? dosaiMethodCallCollector(reportFile, options)
      : undefined;
  const report = readDosaiReport(reportFile, options, (report, read) => {
    for (const section of sections) {
      if (section !== "CallGraph" && section !== "MethodCalls") {
        read(section);
      }
    }
    if (collector) {
      read("MethodCalls", { map: collector.map });
    }
    if (sections.includes("CallGraph")) {
      // CallGraph precedes PackageReachability in the file, which is why the
      // sections are read by range rather than in one pass.
      const edgeIds = referencedIds(report.PackageReachability, "EdgeIds");
      const nodeIds = referencedIds(report.PackageReachability, "NodeIds");
      read("CallGraph", {
        members: {
          Edges: { filter: (edge) => edgeIds.has(edge?.Id) },
          Nodes: { filter: (node) => nodeIds.has(node?.Id) },
        },
      });
    }
  });
  // A report parsed whole kept every row, as it always has: reduce them to
  // the fields cdxgen reads and aggregate repeats, without the caller's
  // predicate, which the whole parse has never applied. A report that took
  // the trimmed path already went through the collector above.
  if (report && !dosaiReportSources.get(report)?.trimmed) {
    const wholeCollector = dosaiMethodCallCollector(reportFile, {
      maxMethodCalls: options.maxMethodCalls,
    });
    const reduced = [];
    for (const methodCall of report.MethodCalls || []) {
      const kept = wholeCollector.map(methodCall);
      if (kept !== undefined) {
        reduced.push(kept);
      }
    }
    report.MethodCalls = reduced;
    wholeCollector.finish();
  }
  collector?.finish();
  return report;
}

/**
 * Read a dosai data-flow report of any size.
 *
 * A report that fits in one JavaScript string is parsed whole. A larger one
 * keeps Metadata, Slices, PackageReachability, and the Nodes those reference.
 *
 * @param {string} reportFile Path to the dosai data-flow JSON
 * @param {Object} [options] Options
 * @param {number} [options.maxTextBytes] Largest report parsed whole, for tests
 * @returns {Object|undefined} Parsed report, or undefined when missing or invalid
 */
export function readDosaiDataFlowReport(reportFile, options = {}) {
  return readDosaiReport(reportFile, options, (report, read) => {
    read("Metadata");
    read("Slices");
    read("PackageReachability");
    const nodeIds = referencedIds(report.Slices, "NodeIds");
    for (const id of referencedIds(report.PackageReachability, "NodeIds")) {
      nodeIds.add(id);
    }
    read("Nodes", { filter: (node) => nodeIds.has(node?.Id) });
  });
}

/**
 * Whether a dosai run ended because it ran out of time.
 *
 * dosai has no limit of its own: cdxgen's spawn timeout
 * (CDXGEN_TIMEOUT_MS) stops the process, which reaches the caller only as an
 * ETIMEDOUT error looking like any other failure (issue 4438).
 *
 * @param {Object} result spawnSync result
 * @returns {boolean} true when the run was stopped by the spawn timeout
 */
export function dosaiRunTimedOut(result) {
  return result?.error?.code === "ETIMEDOUT";
}

/**
 * How a dosai run was stopped before it could finish, if it was.
 *
 * Besides the spawn timeout, a run is stopped when its console output outgrows
 * CDXGEN_MAX_BUFFER (ENOBUFS) or a signal ends it, such as the kernel's
 * out-of-memory killer. A stopped run can leave its slice half written.
 *
 * @param {Object} result spawnSync result
 * @returns {"timeout"|"buffer"|"signal"|undefined} Why the run was stopped, or undefined when it ended by itself
 */
export function dosaiRunStopReason(result) {
  if (dosaiRunTimedOut(result)) {
    return "timeout";
  }
  if (result?.error?.code === "ENOBUFS") {
    return "buffer";
  }
  if (result?.signal) {
    return "signal";
  }
  return undefined;
}

// The output files of the dosai runs of this process that were stopped, so a
// caller does not follow the stop warning with advice for another failure.
const stoppedDosaiOutputs = new Set();
// The output files of the dosai runs the .NET host refused to start; the
// warning naming the missing runtime already says why they are absent.
const unstartedDosaiOutputs = new Set();
// The executable that wrote each output file of this process, and whether it
// was the cdxgen-plugins-bin build rather than an override.
const dosaiOutputProducers = new Map();
// Executables the .NET host refused to start, once that has been reported to
// the user, by the pregen check or by a dosai run.
const dosaiLaunchFailuresReported = new Set();

/**
 * Note that the .NET host's refusal to start a dosai executable has been
 * reported, so dosai runs of the same executable do not repeat the warning.
 *
 * @param {string} executable dosai executable
 */
export function markDosaiLaunchFailureReported(executable) {
  const safeExecutable = safeDosaiExecutable(executable);
  if (safeExecutable) {
    dosaiLaunchFailuresReported.add(safeExecutable);
  }
}

/**
 * Whether the dosai run that should have written a file was stopped (by the
 * time limit, the output buffer limit, or a signal) and already reported so.
 *
 * @param {string} outputFile Output file passed to the dosai run
 * @returns {boolean} true when the run was stopped
 */
export function dosaiRunWasStopped(outputFile) {
  const outputPath = safeDosaiPath(outputFile);
  return Boolean(outputPath && stoppedDosaiOutputs.has(outputPath));
}

/**
 * Whether the dosai run that should have written a file failed in a way it has
 * already reported: it was stopped (see dosaiRunWasStopped), or the .NET host
 * refused to start dosai and the warning named the missing runtime.
 *
 * @param {string} outputFile Output file passed to the dosai run
 * @returns {boolean} true when the failure has been reported
 */
export function dosaiFailureReported(outputFile) {
  const outputPath = safeDosaiPath(outputFile);
  return Boolean(
    outputPath &&
      (stoppedDosaiOutputs.has(outputPath) ||
        unstartedDosaiOutputs.has(outputPath)),
  );
}

function dosaiStopMessage(reason, signal) {
  if (reason === "timeout") {
    return `WARN: dosai did not finish within ${formatDuration(TIMEOUT_MS)} and was stopped, so its slices are missing or incomplete. Allow more time with CDXGEN_TIMEOUT_MS (milliseconds, every external command).`;
  }
  if (reason === "buffer") {
    return "WARN: dosai wrote more console output than CDXGEN_MAX_BUFFER allows and was stopped, so its slices are missing or incomplete. Raise CDXGEN_MAX_BUFFER (bytes).";
  }
  return `WARN: dosai was stopped by ${signal || "a signal"} before it finished, so its slices are missing or incomplete. A SIGKILL usually means the system ran out of memory.`;
}

/**
 * The dependency-flow mode a dosai dataflows or crypto run is asked for: the
 * `--dosai-dependency-flows` option, or the `DOSAI_DEPENDENCY_FLOWS` default,
 * or none, which leaves dosai's own default in place. A value outside the two
 * modes dosai knows is ignored with a warning, because passing it would only
 * be rejected.
 *
 * @param {Object} [options] Options carrying dosaiDependencyFlows
 * @returns {string|undefined} "all" or "reachable", or undefined
 */
export function dosaiDependencyFlowsArgument(options = {}) {
  const wanted =
    options.dosaiDependencyFlows ||
    readEnvironmentVariable("DOSAI_DEPENDENCY_FLOWS");
  if (!wanted) {
    return undefined;
  }
  if (wanted === "all" || wanted === "reachable") {
    return wanted;
  }
  warnDosaiOnce(
    `WARN: Ignoring the dosai dependency-flow mode '${wanted}' from the --dosai-dependency-flows option or DOSAI_DEPENDENCY_FLOWS. The supported modes are all and reachable.`,
  );
  return undefined;
}

/**
 * Run a dosai subcommand ("methods", "dataflows", or "crypto") against a source
 * tree and write its JSON output to the given file.
 *
 * Flags cdxgen adds for its own benefit that an older dosai may not know
 * (--exclude, --sections, --crypto-dataflows, --dependency-flows,
 * --restore-output) are optional: when dosai reports them as unknown, every
 * rejected one is dropped in a single retry, later runs of the same executable
 * skip them up front, and dropping is reported once (a warning for --exclude,
 * --dependency-flows and --restore-output, whose loss changes results; a debug
 * line for the size-only flags). A run that rejects anything else has simply
 * failed.
 *
 * @param {string} command Dosai subcommand to execute
 * @param {string} src Source directory to analyze
 * @param {string} outputFile Path where the dosai JSON output is written
 * @param {Object} [options] Options carrying dosaiCommand, dataFlowPatterns, patternPacks, exclude globs, dosaiDependencyFlows, dosaiRestoreOutputs, or dosaiMethodsSections
 * @returns {boolean} True when the command succeeded and produced the output file, false otherwise
 */
export function runDosaiCommand(command, src, outputFile, options = {}) {
  if (!DOSAI_COMMANDS.has(command)) {
    return false;
  }
  const executable = safeDosaiExecutable(options.dosaiCommand || dosaiBin());
  const srcPath = safeDosaiPath(src);
  const outputPath = safeDosaiPath(outputFile);
  if (!executable || !srcPath || !outputPath) {
    return false;
  }
  const args = [command, "--path", srcPath, "--o", outputPath];
  if (command === "dataflows") {
    if (options.dataFlowPatterns) {
      const patternsPath = safeDosaiPath(options.dataFlowPatterns);
      if (patternsPath) {
        args.push("--patterns", patternsPath);
      }
    }
    if (options.dataFlowPatternPacks || options.patternPacks) {
      const patternPacks = safeDosaiPatternPacks(
        options.dataFlowPatternPacks || options.patternPacks,
      );
      if (patternPacks) {
        args.push("--pattern-packs", patternPacks);
      }
    }
  } else if (command === "crypto") {
    args.push("--format", "dosai");
  }
  // Optional flag groups: the flag literal, the tokens to append while it is
  // active, and whether dropping it changes what dosai analyses (true) or only
  // the size of the output (false).
  const flagGroups = [];
  if (command === "crypto" && !runsCryptoEvidenceAnalysis(options)) {
    // A scan that runs no evidence analysis reads only Assets, Operations,
    // Materials and Findings from the crypto report, so the data-flow
    // graph it does not read is omitted. An evidence run keeps the flows:
    // the report it persists carries the per-record reachability and the
    // slices (issue 4956).
    flagGroups.push({
      flag: "--crypto-dataflows",
      tokens: ["--crypto-dataflows", "none"],
      changesResults: false,
    });
  }
  const sections =
    command === "methods"
      ? safeDosaiSections(options.dosaiMethodsSections)
      : undefined;
  if (sections) {
    flagGroups.push({
      flag: "--sections",
      tokens: ["--sections", sections],
      changesResults: false,
    });
  }
  // The dependency-flow mode of the dataflows and crypto runs: all analyses
  // every method of the package assemblies, reachable only the methods the
  // application's code reaches, which is much faster but can miss a flow.
  const dependencyFlows = dosaiDependencyFlowsArgument(options);
  if (dependencyFlows && (command === "dataflows" || command === "crypto")) {
    flagGroups.push({
      flag: "--dependency-flows",
      tokens: ["--dependency-flows", dependencyFlows],
      changesResults: true,
      unsupportedMessage:
        "This dosai build does not support --dependency-flows, so it runs with its own dependency-flow mode. Upgrade dosai or set DOSAI_CMD to a newer build to apply --dosai-dependency-flows.",
    });
  }
  const rejectedBefore = dosaiRejectedFlagMemo.get(executable);
  // An executable that rejected --exclude gets no exclude translation at all:
  // computing it would print warnings about patterns that are never passed.
  const excludeTokens =
    rejectedBefore?.has("--exclude") || !options.exclude
      ? []
      : dosaiExcludeArgs(options.exclude, srcPath);
  if (excludeTokens.length) {
    flagGroups.push({
      flag: "--exclude",
      tokens: excludeTokens,
      changesResults: true,
      unsupportedMessage:
        "This dosai build does not support --exclude, so it runs without the exclude patterns. Upgrade dosai or set DOSAI_CMD to a newer build to honour them.",
    });
  }
  // Restore output of the scanned projects that sits outside the source tree.
  // dosai reads no such file unless it is named.
  const restoreOutputs = (options.dosaiRestoreOutputs || [])
    .slice(0, MAX_DOSAI_RESTORE_OUTPUTS)
    .map(safeDosaiPath)
    .filter(Boolean);
  if (restoreOutputs.length) {
    flagGroups.push({
      flag: "--restore-output",
      tokens: restoreOutputs.flatMap((file) => ["--restore-output", file]),
      changesResults: true,
      unsupportedMessage:
        "This dosai build does not support --restore-output, so it cannot tell which packages are used by projects whose project.assets.json is outside the scanned folder. Upgrade dosai or set DOSAI_CMD to a newer build.",
    });
  }
  const activeGroups = flagGroups.filter(
    (group) => !rejectedBefore?.has(group.flag),
  );
  const commandArgs = [
    ...args,
    ...activeGroups.flatMap((group) => group.tokens),
  ];
  if (DEBUG_MODE) {
    console.log("Executing", executable, commandArgs.join(" "));
  }
  stoppedDosaiOutputs.delete(outputPath);
  unstartedDosaiOutputs.delete(outputPath);
  dosaiOutputProducers.delete(outputPath);
  // dosai opens the output file itself. The deps slice sits in the scanned
  // directory and the other slices next to the BOM, and dosai would follow a
  // symbolic link committed under either name and write to the file it
  // points at.
  if (!safeRemoveOutputLinkSync(outputPath)) {
    return false;
  }
  let startedAt = Date.now();
  let result = safeSpawnSync(executable, commandArgs, {
    cwd: srcPath,
    shell: false,
  });
  // Dosai releases that predate an optional flag reject it. Rerun once without
  // every flag this run rejected, so a newer cdxgen flag never turns into a
  // missing slice on an older dosai.
  if (result?.status !== 0) {
    const rejected = dosaiRejectedFlags(result);
    if (
      rejected.size &&
      [...rejected].every((flag) =>
        activeGroups.some((group) => group.flag === flag),
      )
    ) {
      const dropped = flagGroups.filter((group) => rejected.has(group.flag));
      const memo = dosaiRejectedFlagMemo.get(executable) ?? new Set();
      for (const group of dropped) {
        memo.add(group.flag);
      }
      dosaiRejectedFlagMemo.set(executable, memo);
      for (const group of dropped.filter((one) => one.changesResults)) {
        warnDosaiOnce(group.unsupportedMessage);
      }
      if (DEBUG_MODE) {
        console.log(
          `Retrying without the optional dosai flag(s) it rejected: ${dropped.map((group) => group.flag).join(", ")}.`,
        );
      }
      const retryArgs = [
        ...args,
        ...activeGroups
          .filter((group) => !rejected.has(group.flag))
          .flatMap((group) => group.tokens),
      ];
      startedAt = Date.now();
      result = safeSpawnSync(executable, retryArgs, {
        cwd: srcPath,
        shell: false,
      });
    }
  }
  const dotnetRequirement = dosaiDotnetRequirement(result);
  if (dotnetRequirement) {
    const detail = dosaiDotnetRequirementDetail(dotnetRequirement);
    recordDegradation("dotnet.sdk.missing", {
      ecosystem: "csharp",
      tool: "dotnet",
      impact: "none",
      command: `${basename(executable)} ${args.join(" ")}`,
      detail: `${detail}, so the requested dosai analysis could not run.`,
    });
    // Visible without debug output, and once per scan: every later run of
    // this executable fails the same way.
    if (!dosaiLaunchFailuresReported.has(executable)) {
      dosaiLaunchFailuresReported.add(executable);
      console.warn(
        `WARNING: ${detail}, so dosai could not run and the .NET evidence it provides (call graph, reachability, services, crypto) is missing. ${dosaiDotnetRequirementAdvice(dotnetRequirement)}`,
      );
    }
    unstartedDosaiOutputs.add(outputPath);
  }
  const stopReason = dosaiRunStopReason(result);
  if (stopReason) {
    // Visible without debug output: otherwise a stopped dosai reads like any
    // other failure while the scan silently loses its .NET evidence.
    console.warn(dosaiStopMessage(stopReason, result.signal));
    // Windows kills only the dosai process itself, and the build hosts it
    // started would keep running.
    reapProcessTree(result.pid, startedAt, Date.now(), "dosai");
    // A stopped dosai can leave its output half written, and the caller would
    // read the truncated file back as a slice.
    if (safeExistsSync(outputPath)) {
      safeRmSync(outputPath, { force: true });
    }
    stoppedDosaiOutputs.add(outputPath);
    return false;
  }
  if (result?.status !== 0 || result?.error || !safeExistsSync(outputPath)) {
    if (DEBUG_MODE) {
      if (result?.stderr || result?.stdout) {
        console.error(
          redactPackageManagerOutput(result.stdout),
          redactPackageManagerOutput(result.stderr),
        );
      } else {
        console.log("Check if the dosai plugin was installed successfully.");
      }
    }
    return false;
  }
  dosaiOutputProducers.set(outputPath, {
    executable,
    bundled: !options.dosaiCommand && !readEnvironmentVariable("DOSAI_CMD"),
  });
  return true;
}

/**
 * Produce the dosai methods (call graph) slice for a source tree.
 *
 * @param {string} src Source directory to analyze
 * @param {string} outputFile Path where the methods slice JSON is written
 * @param {Object} [options] Options forwarded to runDosaiCommand; `dosaiMethodsSections` names the top-level sections to write (see dosaiMethodsSectionsArgument), omitted for the full report
 * @returns {boolean} True when the slice was produced successfully
 */
export function createDosaiMethodsSlice(src, outputFile, options = {}) {
  return runDosaiCommand("methods", src, outputFile, options);
}

/**
 * Produce the dosai data-flow slice for a source tree.
 *
 * @param {string} src Source directory to analyze
 * @param {string} outputFile Path where the data-flow slice JSON is written
 * @param {Object} [options] Options carrying dataFlowPatterns or patternPacks overrides
 * @returns {boolean} True when the slice was produced successfully
 */
export function createDosaiDataFlowSlice(src, outputFile, options = {}) {
  return runDosaiCommand("dataflows", src, outputFile, options);
}

/**
 * Produce the dosai crypto analysis output for a source tree.
 *
 * @param {string} src Source directory to analyze
 * @param {string} outputFile Path where the crypto analysis JSON is written
 * @param {Object} [options] Options forwarded to runDosaiCommand
 * @returns {boolean} True when the analysis was produced successfully
 */
export function createDosaiCryptoAnalysis(src, outputFile, options = {}) {
  return runDosaiCommand("crypto", src, outputFile, options);
}

/**
 * Run dosai crypto analysis in a temporary directory and return the parsed result.
 *
 * @param {string} src Source directory to analyze
 * @param {Object} [options] Options forwarded to createDosaiCryptoAnalysis
 * @returns {Object|undefined} Parsed crypto analysis JSON, or undefined when the analysis fails
 */
export function analyzeDosaiCrypto(src, options = {}) {
  const tempDir = safeMkdtempSync(join(getTmpDir(), "dosai-crypto-"));
  const outputFile = join(tempDir, "dosai-crypto.json");
  try {
    if (!createDosaiCryptoAnalysis(src, outputFile, options)) {
      return undefined;
    }
    persistDosaiCryptoReport(outputFile, options);
    return readDosaiJsonFile(outputFile);
  } finally {
    if (tempDir?.startsWith(getTmpDir())) {
      safeRmSync(tempDir, { recursive: true, force: true });
    }
  }
}

/**
 * The path a --semantics-slices-file value names, for the writers that keep
 * a dosai report on disk. A relative value anchors at the working
 * directory, the anchor golem, rusi and scalasem already give the option,
 * so the files a run keeps sit together wherever the run started (issue
 * 4956).
 *
 * @param {Object} [options] Run options carrying `semanticsSlicesFile`.
 * @returns {string|undefined} The resolved slices path, or undefined when the option names none.
 */
function dosaiSemanticsSlicesPath(options) {
  return options?.semanticsSlicesFile
    ? resolve(options.semanticsSlicesFile)
    : undefined;
}

// The crypto report of an evidence run is kept next to the semantics
// slices, so cdx-audit, dep-scan and a reviewer can read the per-record
// reachability and data flows after the scan (issue 4956). A run that
// only asked for the crypto assets (--include-crypto without evidence)
// leaves the report in its temporary directory: it reads the assets, not
// the dossier.
/**
 * Keep the crypto report of an evidence run next to the semantics slices.
 * Exported for tests.
 *
 * @param {string} outputFile Path of the report dosai wrote in its temporary directory.
 * @param {Object} options Run options; the report persists only when `semanticsSlicesFile` names a durable location.
 * @returns {string|undefined} The durable path when the report was written there.
 */
export function persistDosaiCryptoReport(outputFile, options) {
  const slicesPath = dosaiSemanticsSlicesPath(options);
  if (!runsCryptoEvidenceAnalysis(options) || !slicesPath) {
    return;
  }
  // The report sits in the directory of the semantics slices file, and a
  // relative --semantics-slices-file anchors at the working directory like
  // it does for the slices themselves (issue 4956).
  const durablePath = join(dirname(slicesPath), "dosai-crypto.json");
  try {
    // safeWriteSync, not copyFileSync: the durable path sits in the
    // scanned project, and a repository can plant a symbolic link there to
    // make any write through it land in a file outside the project.
    // safeWriteSync replaces such a link with a regular file instead of
    // following it (issue 4956).
    safeWriteSync(durablePath, readFileSync(outputFile));
  } catch (err) {
    recordDegradation("dosai.crypto.persist-failed", {
      ecosystem: "csharp",
      tool: "dosai",
      impact: "none",
      command: `persistDosaiCryptoReport ${durablePath}`,
      detail: `The dosai crypto report could not be kept: ${err.message}. The SBOM evidence is unaffected.`,
    });
    return undefined;
  }
  return durablePath;
}

const DOSAI_PURL = "pkg:github/owasp-dep-scan/dosai";
const DOSAI_VERSION_PATTERN = /^\d+(?:\.\d+){1,3}(?:-[0-9A-Za-z.-]+)?$/;
// The version each dosai executable reported for itself, by executable.
const dosaiExecutableVersions = new Map();

/**
 * The version a dosai executable reports with `--version`, without its build
 * metadata: `5.0.0-rc.2+e42b205` reads as `5.0.0-rc.2`. Each executable is
 * asked once per process.
 *
 * @param {string} executable dosai executable
 * @returns {string|undefined} The version, or undefined when dosai reported none
 */
function dosaiExecutableVersion(executable) {
  const safeExecutable = safeDosaiExecutable(executable);
  if (!safeExecutable) {
    return undefined;
  }
  if (!dosaiExecutableVersions.has(safeExecutable)) {
    const result = safeSpawnSync(safeExecutable, ["--version"], {
      shell: false,
    });
    const reported =
      result?.status === 0 && !result.error
        ? `${result.stdout || ""}`.trim().split(/\s+/)[0].split("+")[0]
        : "";
    dosaiExecutableVersions.set(
      safeExecutable,
      DOSAI_VERSION_PATTERN.test(reported) ? reported : undefined,
    );
  }
  return dosaiExecutableVersions.get(safeExecutable);
}

/**
 * The dosai version a report records about its producer. AnalyzerVersion is
 * the four-part assembly version, so `4.1.0.0` reads as `4.1.0`, and a
 * prerelease build reads as the release it precedes.
 *
 * @param {Object} [report] A dosai report
 * @returns {string|undefined} The version, or undefined when the report names no dosai version
 */
function dosaiReportVersion(report) {
  const metadata = report?.Metadata;
  if (`${metadata?.Tool || ""}`.toLowerCase() !== "dosai") {
    return undefined;
  }
  const match = `${metadata.AnalyzerVersion || ""}`.match(
    /^(\d+\.\d+\.\d+)(?:\.(\d+))?$/,
  );
  if (!match) {
    return undefined;
  }
  return match[2] && match[2] !== "0" ? match[0] : match[1];
}

function dosaiToolComponent(version, manifestComponent, bundled) {
  // The manifest component describes the bundled binary, hashes included
  if (bundled && version && manifestComponent?.version === version) {
    return structuredClone(manifestComponent);
  }
  const purl = version ? `${DOSAI_PURL}@${version}` : DOSAI_PURL;
  const component = { type: "application", name: "dosai" };
  if (version) {
    component.version = version;
  }
  if (manifestComponent?.description) {
    component.description = manifestComponent.description;
  }
  component.purl = purl;
  component["bom-ref"] = purl;
  for (const field of ["licenses", "externalReferences"]) {
    if (manifestComponent?.[field]) {
      component[field] = structuredClone(manifestComponent[field]);
    }
  }
  return component;
}

/**
 * The tool component naming the dosai behind a methods report.
 *
 * A report that a dosai run of this process wrote names the executable that
 * wrote it, with the version that executable reports. A report reused from an
 * earlier run names the version recorded in its Metadata, or the configured
 * dosai's own version when that is a build of the same release. No component
 * is returned for a report that is missing or that no dosai wrote, such as
 * when the .NET host refused to start dosai.
 *
 * The cdxgen-plugins-bin manifest component is returned as-is only for its
 * own binary at its own version. Any other dosai gets a component built from
 * the manifest's project fields (description, licenses, references), without
 * the bundled binary's hashes or path.
 *
 * @param {string} reportFile Path of the dosai methods report
 * @param {Object} [report] The report as read, for its Metadata
 * @param {Object} [manifestComponent] dosai component of the cdxgen-plugins-bin manifest
 * @returns {Object[]} The dosai tool component, or an empty array
 */
export function dosaiToolComponents(reportFile, report, manifestComponent) {
  const reportPath = safeDosaiPath(reportFile);
  if (!reportPath) {
    return [];
  }
  const producer = dosaiOutputProducers.get(reportPath);
  if (producer) {
    return [
      dosaiToolComponent(
        dosaiExecutableVersion(producer.executable) ||
          dosaiReportVersion(report),
        manifestComponent,
        producer.bundled,
      ),
    ];
  }
  const recorded = dosaiReportVersion(report);
  if (!recorded) {
    return [];
  }
  const executable = dosaiBin();
  const configured = executable
    ? dosaiExecutableVersion(executable)
    : undefined;
  if (configured?.split("-")[0] === recorded) {
    return [
      dosaiToolComponent(
        configured,
        manifestComponent,
        !readEnvironmentVariable("DOSAI_CMD"),
      ),
    ];
  }
  return [dosaiToolComponent(recorded, manifestComponent, false)];
}

/**
 * Build the combined native dosai report object persisted for downstream tools.
 *
 * dosai produces TWO native artifacts (methods + dataflows); we wrap them under
 * a single object that carries the producer Metadata plus both sections so
 * downstream consumers (depscan) read one source of truth. The Metadata is
 * taken from the data-flow slice (richest) and falls back to the methods slice.
 * Native/PascalCase keys are preserved losslessly.
 */
function buildCombinedDosaiReport(methodsSlice, dataFlowSlice) {
  const metadata = dataFlowSlice?.Metadata ||
    methodsSlice?.Metadata || {
      Tool: "Dosai",
    };
  return {
    Metadata: metadata,
    methods: methodsSlice || {},
    dataflows: dataFlowSlice || {},
  };
}

function* fileChunks(filePath) {
  const fd = openSync(filePath, "r");
  try {
    const buffer = Buffer.allocUnsafe(8 * 1024 * 1024);
    for (;;) {
      const count = readSync(fd, buffer, 0, buffer.length, null);
      if (!count) {
        return;
      }
      yield buffer.subarray(0, count);
    }
  } finally {
    closeSync(fd);
  }
}

// The combined report as JSON text in pieces, with each part copied from its
// native file when there is one. Keys and their order match
// buildCombinedDosaiReport.
function* combinedDosaiReportChunks(combined, parts) {
  yield `{"Metadata":${JSON.stringify(combined.Metadata)}`;
  for (const [key, source] of parts) {
    yield `,${JSON.stringify(key)}:`;
    if (source) {
      yield* fileChunks(source.file);
    } else {
      yield JSON.stringify(combined[key]);
    }
  }
  yield "}";
}

/**
 * Persist the combined native dosai report to options.semanticsSlicesFile.
 *
 * Mirrors the rusi/golem persistence contract (analyzeRusiProject /
 * analyzeGolemProject on branch feat/rusi-persist-report): when a semantics-
 * slices path is provided, the FULL native report is written there and kept so
 * downstream tools (depscan) can consume the complete methods + data-flow
 * facts that cdxgen only projects a subset of into the SBOM evidence. A
 * methods report the user supplied with --usages-slices-file is written as
 * given, with a recorded degradation when it was trimmed with --sections.
 * dotnet does not otherwise use the semantics slice (atom is never run for
 * dotnet), so the path is free to carry the combined dosai report. Returns the
 * resolved durable path when something was persisted, otherwise undefined.
 */
export function persistDosaiSemanticsReport(
  options,
  methodsSlice,
  dataFlowSlice,
) {
  const durablePath = dosaiSemanticsSlicesPath(options);
  if (!durablePath) {
    return undefined;
  }
  if (
    (!methodsSlice || !Object.keys(methodsSlice).length) &&
    (!dataFlowSlice || !Object.keys(dataFlowSlice).length)
  ) {
    return undefined;
  }
  const combined = buildCombinedDosaiReport(methodsSlice, dataFlowSlice);
  const methodsSource = dosaiReportSources.get(methodsSlice);
  const dataFlowSource = dosaiReportSources.get(dataFlowSlice);
  // A methods report written with --sections is partial. Persist it as given
  // (a user-supplied usages slice is their choice), but say so, because the
  // semantics file is the source of truth for downstream tools.
  const omittedSections = dosaiOmittedSections(methodsSlice);
  if (omittedSections.length) {
    recordDegradation("dosai.semantics.trimmed-report", {
      ecosystem: "csharp",
      tool: "dosai",
      impact: "none",
      command: `persistDosaiSemanticsReport ${durablePath}`,
      detail: `The dosai methods report was written with --sections, so the persisted report omits: ${omittedSections.join(", ")}. Run dosai methods without --sections for the complete report.`,
    });
  }
  try {
    let text;
    if (!methodsSource?.trimmed && !dataFlowSource?.trimmed) {
      try {
        text = JSON.stringify(combined);
      } catch (err) {
        // Too large for one string: write it in parts below instead.
        if (!(err instanceof RangeError)) {
          throw err;
        }
      }
    }
    if (text !== undefined) {
      safeWriteSync(durablePath, text);
    } else {
      // A trimmed report lacks the sections cdxgen skipped, so each part is
      // copied from its native file when it has one, and serialised on its
      // own otherwise.
      safeWriteChunksSync(
        durablePath,
        combinedDosaiReportChunks(combined, [
          ["methods", methodsSource],
          ["dataflows", dataFlowSource],
        ]),
      );
    }
  } catch (err) {
    // A part with no native file can still be too large to serialise, and the
    // write can fail. The SBOM evidence is already collected by this point, so
    // skip the durable copy instead of losing the whole analysis.
    recordDegradation("dosai.semantics.persist-failed", {
      ecosystem: "csharp",
      tool: "dosai",
      impact: "none",
      command: `persistDosaiSemanticsReport ${durablePath}`,
      detail: `The combined dosai report could not be persisted: ${err.message}. The SBOM evidence is unaffected.`,
    });
    return undefined;
  }
  return durablePath;
}

/**
 * Build a purl alias map for a list of components.
 *
 * @param {Object[]} [components] Component objects with purl fields
 * @param {Object} [options] Options passed to {@link buildDosaiPurlAliasMap} (`srcPath`)
 * @returns {Map<string, string>} Map of component purls, carrying the version-free identity index
 */
export function buildPurlAliasMap(components = [], options = {}) {
  return buildDosaiPurlAliasMap(components, options);
}

/**
 * Resolve a dosai purl to the canonical component purl, by version, and for a
 * package the BOM holds in several versions by the record's location.
 *
 * @param {string} purl Purl from a dosai report
 * @param {Map<string, string>} purlAliasMap Alias map built by buildPurlAliasMap
 * @param {string} [location] Source location of the dosai record
 * @returns {string|undefined} Canonical component purl, the input purl when the BOM has no such package,
 *          or undefined when empty or ambiguous
 */
export function resolveComponentPurl(purl, purlAliasMap, location) {
  return resolveDosaiComponentPurl(purl, purlAliasMap, location);
}

/**
 * The component purls one PackageReachability fact belongs to: each of its
 * locations resolved in its own project (a versionless purl from unrestored
 * projects spans several), else the purl alone.
 *
 * @param {Object} reachability dosai PackageReachability entry
 * @param {Map<string, string>} purlAliasMap Alias map built by buildPurlAliasMap
 * @param {Object} [graph] Call graph lookups `{ edgesById, nodesById }`
 * @returns {string[]} Component purls
 */
function reachabilityComponentPurls(reachability, purlAliasMap, graph = {}) {
  const locations = [
    ...(reachability.SourceLocations || []).map((location) =>
      dosaiSourceLocation(location),
    ),
    ...(reachability.EdgeIds || []).map((edgeId) =>
      dosaiSourceLocation(graph.edgesById?.get(edgeId)),
    ),
    ...(reachability.NodeIds || []).map((nodeId) =>
      dosaiSourceLocationFromNode(graph.nodesById?.get(nodeId)),
    ),
  ].filter(Boolean);
  const purls = new Set(
    locations
      .map((location) =>
        resolveComponentPurl(reachability.Purl, purlAliasMap, location),
      )
      .filter(Boolean),
  );
  if (!purls.size) {
    const purl = resolveComponentPurl(reachability.Purl, purlAliasMap);
    if (purl) {
      purls.add(purl);
    }
  }
  return [...purls];
}

// The longest cdx:dosai:reachability:* value kept. Kinds and confidences
// are enum names, evidence kinds a short list of them, and the reasons of a
// fact a sentence or two; a fact whose purl has no version is copied to
// every version of its package.
const MAX_DOSAI_REACHABILITY_VALUE_LENGTH = 1024;

// Join the entries of a reachability list in order, up to the entry that
// would take the value past MAX_DOSAI_REACHABILITY_VALUE_LENGTH.
function joinDosaiReachabilityValues(values, separator) {
  if (!Array.isArray(values)) {
    return "";
  }
  const kept = [];
  let length = 0;
  for (const value of values) {
    const text = value === undefined || value === null ? "" : String(value);
    const added = (kept.length ? separator.length : 0) + text.length;
    if (length + added > MAX_DOSAI_REACHABILITY_VALUE_LENGTH) {
      break;
    }
    kept.push(text);
    length += added;
  }
  return kept.join(separator);
}

/**
 * Copy one dosai PackageReachability fact onto a component as properties.
 *
 * The occurrence/location consumers of PackageReachability read SourceLocations, EdgeIds,
 * and NodeIds only, so dosai's Confidence, EvidenceKinds, ReachabilityKind, and
 * ConfidenceReasons never reached the BOM: an unbuilt tree (Low confidence, unresolved
 * evidence) was indistinguishable from a package that really is only imported. These
 * properties carry that distinction to BOM consumers. They use the consumer-facing
 * `cdx:dosai:reachability:*` namespace - not `internal:`, which is cdxgen's private
 * bookkeeping namespace stripped or ignored by downstream tooling.
 *
 * @param {Object} component BOM component object (mutated; properties created on demand)
 * @param {Object} reachability dosai PackageReachability entry
 */
export function addDosaiReachabilityProperties(component, reachability) {
  if (!component || !reachability) {
    return;
  }
  component.properties = component.properties || [];
  const values = {
    "cdx:dosai:reachability:kind": reachability.ReachabilityKind,
    "cdx:dosai:reachability:confidence": reachability.Confidence,
    "cdx:dosai:reachability:evidence": joinDosaiReachabilityValues(
      reachability.EvidenceKinds,
      ", ",
    ),
    "cdx:dosai:reachability:reasons": joinDosaiReachabilityValues(
      reachability.ConfidenceReasons,
      " | ",
    ),
  };
  for (const [name, value] of Object.entries(values)) {
    if (
      !value ||
      (typeof value === "string" &&
        value.length > MAX_DOSAI_REACHABILITY_VALUE_LENGTH)
    ) {
      continue;
    }
    // First fact wins so a repeated enrichment pass cannot stack duplicate properties.
    if (component.properties.some((p) => p.name === name)) {
      continue;
    }
    component.properties.push({ name, value });
  }
}

/**
 * Attach dosai PackageReachability confidence facts to matching BOM components.
 *
 * @param {Object} methodsSlice Parsed dosai methods slice JSON
 * @param {Object[]} [components] BOM components used to resolve purl aliases and mutate
 * @param {Object} [options] Options
 * @param {string} [options.srcPath] Directory dosai analyzed; a package the BOM holds in several
 *        versions is matched by the project of the record's file
 * @returns {number} Number of distinct components enriched
 */
export function applyDosaiReachabilityEvidence(
  methodsSlice,
  components = [],
  options = {},
) {
  const purlAliasMap = buildPurlAliasMap(components, options);
  const componentsByPurl = new Map(
    components
      .filter((component) => component?.purl)
      .map((component) => [component.purl, component]),
  );
  const graph = {
    edgesById: new Map(
      (methodsSlice?.CallGraph?.Edges || []).map((edge) => [edge.Id, edge]),
    ),
    nodesById: new Map(
      (methodsSlice?.CallGraph?.Nodes || []).map((node) => [node.Id, node]),
    ),
  };
  const enriched = new Set();
  // The first fact applied to a component wins, so a fact that names the
  // component's exact purl goes before one that reached it by name.
  const facts = [...(methodsSlice?.PackageReachability || [])].sort(
    (a, b) =>
      Number(!componentsByPurl.has(a.Purl)) -
      Number(!componentsByPurl.has(b.Purl)),
  );
  for (const reachability of facts) {
    for (const purl of reachabilityComponentPurls(
      reachability,
      purlAliasMap,
      graph,
    )) {
      const component = componentsByPurl.get(purl);
      if (!component) {
        continue;
      }
      addDosaiReachabilityProperties(component, reachability);
      enriched.add(component);
    }
  }
  return enriched.size;
}

/**
 * Map a dosai methods slice to per-purl occurrence evidence.
 *
 * Extracts source locations, imported modules, and called methods from the
 * Dependencies and PackageReachability sections of the slice.
 *
 * @param {Object} methodsSlice Parsed dosai methods slice JSON
 * @param {Object[]} [components] BOM components used to resolve purl aliases
 * @param {Object} [options] Options
 * @param {string} [options.srcPath] Directory dosai analyzed; a package the BOM holds in several
 *        versions is matched by the project of the record's file
 * @param {number} [options.reportBytes] Size of the report file, which bounds the evidence
 *        the report may add (see createDosaiEvidenceBudget)
 * @param {string} [options.reportFile] Report file, named when evidence is left out
 * @returns {Object} Object with purlLocationMap, purlModulesMap, and purlMethodsMap keyed by purl
 */
export function collectDosaiPurlEvidence(
  methodsSlice,
  components = [],
  options = {},
) {
  const purlAliasMap = buildPurlAliasMap(components, options);
  // Facts refer to call graph strings by id, so a report may name one string
  // for many components; the budget bounds what the report adds in all.
  const budget =
    options.reportBytes === undefined
      ? undefined
      : createDosaiEvidenceBudget(options.reportBytes);
  const addValue = (map, key, value) =>
    addDosaiSetValue(map, key, value, budget);
  const purlLocationMap = {};
  const purlModulesMap = {};
  const purlMethodsMap = {};
  const edgesById = new Map(
    (methodsSlice?.CallGraph?.Edges || []).map((edge) => [edge.Id, edge]),
  );
  const nodesById = new Map(
    (methodsSlice?.CallGraph?.Nodes || []).map((node) => [node.Id, node]),
  );

  for (const dependency of methodsSlice?.Dependencies || []) {
    const purl = resolveComponentPurl(
      dependency.Purl,
      purlAliasMap,
      dependency.Path,
    );
    if (!purl) {
      continue;
    }
    addValue(purlLocationMap, purl, dosaiSourceLocation(dependency));
    addValue(purlModulesMap, purl, dependency.Name || dependency.Namespace);
  }

  for (const reachability of methodsSlice?.PackageReachability || []) {
    // Every location resolves in its own project: a versionless purl from
    // unrestored projects spans projects restored at different versions.
    const resolveAt = (location) =>
      resolveComponentPurl(reachability.Purl, purlAliasMap, location);
    const factPurls = new Set();
    // Modules and methods of call-graph items that name no source file
    // (frames inside the package), held for the fact's own version.
    const unplaced = [];
    let hasExplicitSourceLocations = false;
    for (const sourceLocation of reachability.SourceLocations || []) {
      const location = dosaiSourceLocation(sourceLocation);
      const purl = resolveAt(location);
      addValue(purlLocationMap, purl, location);
      if (purl) {
        factPurls.add(purl);
      }
      hasExplicitSourceLocations ||= Boolean(location);
    }
    for (const edgeId of reachability.EdgeIds || []) {
      const edge = edgesById.get(edgeId);
      const location = dosaiSourceLocation(edge);
      const purl = resolveAt(location ?? edge?.Path);
      const method = edge?.CalledMethodName || edge?.TargetName;
      if (!purl) {
        unplaced.push([purlMethodsMap, method]);
        continue;
      }
      factPurls.add(purl);
      if (!hasExplicitSourceLocations) {
        addValue(purlLocationMap, purl, location);
      }
      addValue(purlMethodsMap, purl, method);
    }
    for (const nodeId of reachability.NodeIds || []) {
      const node = nodesById.get(nodeId);
      const location = dosaiSourceLocationFromNode(node);
      const purl = resolveAt(location);
      const module = node?.ClassName || node?.Module;
      const method = node?.Name || node?.Identity?.MethodName;
      if (!purl) {
        unplaced.push([purlModulesMap, module], [purlMethodsMap, method]);
        continue;
      }
      factPurls.add(purl);
      if (!hasExplicitSourceLocations) {
        addValue(purlLocationMap, purl, location);
      }
      addValue(purlModulesMap, purl, module);
      addValue(purlMethodsMap, purl, method);
    }
    if (factPurls.size === 1) {
      const [purl] = factPurls;
      for (const [map, value] of unplaced) {
        addValue(map, purl, value);
      }
    }
  }
  warnDosaiEvidenceBudget(budget, options.reportFile);
  return { purlLocationMap, purlModulesMap, purlMethodsMap };
}

// The most nodes of one dosai data flow turned into call stack frames.
const MAX_DOSAI_FLOW_NODES = 128;

/**
 * Extract data-flow call frames per component purl from a dosai data-flow result.
 *
 * Frames are derived from slice and PackageReachability node ids, and grouped
 * under every purl referenced by each flow (source, sink, and intermediate).
 *
 * @param {Object} dataFlowResult Parsed dosai data-flow slice JSON
 * @param {Object[]} [components] BOM components used to resolve purl aliases
 * @param {Object} [options] Options
 * @param {string} [options.srcPath] Directory dosai analyzed; a package the BOM holds in several
 *        versions is matched by the project of the record's file
 * @returns {Object} Map of canonical purl to arrays of call-stack frame objects
 */
export function collectDosaiDataFlowFrames(
  dataFlowResult,
  components = [],
  options = {},
) {
  const purlAliasMap = buildPurlAliasMap(components, options);
  const nodesById = new Map(
    (dataFlowResult?.Nodes || []).map((node) => [node.Id, node]),
  );
  let cutFlows = 0;
  // The frames of one flow, from at most its first MAX_DOSAI_FLOW_NODES
  // nodes: every purl of the flow gets the whole list, and the purls of the
  // flow are resolved frame by frame.
  const flowFrames = (nodeIds) => {
    const ids = nodeIds || [];
    if (ids.length > MAX_DOSAI_FLOW_NODES) {
      cutFlows++;
    }
    return ids
      .slice(0, MAX_DOSAI_FLOW_NODES)
      .map((nodeId) => frameFromDosaiNode(nodesById.get(nodeId)))
      .filter(Boolean);
  };
  const dataFlowFrames = {};
  const addFramesForPurl = (purl, frames) => {
    if (!frames.length) {
      return;
    }
    // The flow runs in the project of its first frame that settles one.
    let componentPurl;
    for (const frame of frames) {
      componentPurl = resolveComponentPurl(
        purl,
        purlAliasMap,
        frame.fullFilename,
      );
      if (componentPurl) {
        break;
      }
    }
    if (!componentPurl) {
      return;
    }
    dataFlowFrames[componentPurl] ??= [];
    dataFlowFrames[componentPurl].push(frames);
  };

  for (const slice of dataFlowResult?.Slices || []) {
    const frames = flowFrames(slice.NodeIds);
    const purls = new Set(
      [...(slice.Purls || []), slice.SourcePurl, slice.SinkPurl].filter(
        Boolean,
      ),
    );
    for (const purl of purls) {
      addFramesForPurl(purl, frames);
    }
  }

  for (const reachability of dataFlowResult?.PackageReachability || []) {
    addFramesForPurl(reachability.Purl, flowFrames(reachability.NodeIds));
  }
  if (cutFlows) {
    console.warn(
      `WARN: ${cutFlows} dosai data-flow flow(s) name more than ${MAX_DOSAI_FLOW_NODES} nodes; their call stack evidence keeps the first ${MAX_DOSAI_FLOW_NODES}.`,
    );
  }
  return dataFlowFrames;
}

/**
 * Consume dosai's AiComponents[] inventory (schema 4.0.0): model identifiers,
 * on-disk model artifacts with hashes, MCP tools, prompts (redacted), and agents
 * become CycloneDX machine-learning-model / data components with modelCard data.
 *
 * @param {Object} methodsSlice Parsed dosai methods slice JSON
 * @param {Array} [components] Component list to mutate in place
 * @returns {Array} The updated component list
 */
export function collectDosaiAiComponents(methodsSlice, components = []) {
  for (const ai of methodsSlice?.AiComponents || []) {
    if (!ai?.Id || !ai?.Name) {
      continue;
    }
    if (components.some((c) => c["bom-ref"] === ai.Id)) {
      continue;
    }
    if (ai.Kind === "model") {
      const modelCard = {
        modelParameters: {},
      };
      if (ai.Task) {
        modelCard.modelParameters.task = ai.Task;
      }
      if (ai.ArchitectureFamily) {
        modelCard.modelParameters.architectureFamily = ai.ArchitectureFamily;
      }
      if (ai.ModelArchitecture) {
        // modelArchitecture lives under modelParameters; modelCard itself is
        // additionalProperties:false, so placing it at the top level fails validation.
        modelCard.modelParameters.modelArchitecture = ai.ModelArchitecture;
      }
      if (Array.isArray(ai.InputFormats) && ai.InputFormats.length) {
        modelCard.modelParameters.inputs = ai.InputFormats.map((format) => ({
          format,
        }));
      }
      if (Array.isArray(ai.OutputFormats) && ai.OutputFormats.length) {
        modelCard.modelParameters.outputs = ai.OutputFormats.map((format) => ({
          format,
        }));
      }
      const hubReference = String(ai.Purl || "").startsWith("pkg:huggingface/")
        ? normalizeHuggingFaceReference(ai.Purl)
        : undefined;
      const hubNamespace = hubReference?.repoId?.split("/")[0];
      // A Hub model is credited to the namespace only when it is the
      // creator's own organisation, as the source collectors do. Otherwise
      // dosai reports the provider the code calls, which names the client
      // rather than the model, so the creator is resolved from the model
      // name.
      const manufacturer = modelCreatorEntity(
        hubNamespace
          ? modelCreatorFromOrganization(hubNamespace)
          : resolveModelCreator(ai.Name, {
              fileProviders: ai.Provider ? [ai.Provider] : [],
              provider: ai.Provider,
            }),
      );
      const component = {
        "bom-ref": ai.Id,
        type: "machine-learning-model",
        name: ai.Name,
        version: ai.Version,
        purl: ai.Purl,
        modelCard,
        // The creator is the manufacturer; a Hugging Face namespace that
        // published the model is the supplier. The provider stays a
        // property either way.
        manufacturer,
        supplier: hubNamespace
          ? toHuggingFaceSupplier(hubNamespace)
          : undefined,
        properties: [
          aiProperty("cdx:ai:provider", ai.Provider || "unknown"),
          aiProperty("cdx:ai:deployment", ai.Deployment || "unknown"),
        ],
      };
      if (ai.Sha256) {
        component.hashes = [{ alg: "SHA-256", content: ai.Sha256 }];
      }
      if (ai.FilePath) {
        component.properties.push(aiProperty("cdx:ai:modelFile", ai.FilePath));
      }
      components.push(component);
    } else if (ai.Kind === "prompt" || ai.Kind === "dataset") {
      components.push({
        "bom-ref": ai.Id,
        type: "data",
        name: ai.Name,
        properties: [
          aiProperty("cdx:ai:kind", ai.Kind),
          ...(ai.PromptText
            ? [aiProperty("cdx:ai:promptText", ai.PromptText)]
            : []),
          ...Object.entries(ai.Properties || {}).map(([name, value]) =>
            aiProperty(`cdx:ai:${name}`, value),
          ),
        ],
      });
    } else if (
      ai.Kind === "tool" ||
      ai.Kind === "agent" ||
      ai.Kind === "guardrail" ||
      ai.Kind === "embedding"
    ) {
      const properties = [
        aiProperty("cdx:ai:kind", ai.Kind),
        aiProperty("cdx:ai:provider", ai.Provider || "unknown"),
      ];
      if (ai.ToolSchema) {
        properties.push(aiToolSchemaProperty(ai.ToolSchema));
      }
      components.push({
        "bom-ref": ai.Id,
        type: "data",
        name: ai.Name,
        properties,
      });
    }
  }
  return components;
}

/**
 * Consume dosai's first-class Services[] inventory (schema 4.0.0) directly: richer
 * than deriving services from ApiEndpoints alone — stable bom-refs, trust zones,
 * data classifications, providers, and per-service evidence occurrences.
 *
 * @param {Object} methodsSlice Parsed dosai methods slice JSON
 * @param {Object} [servicesMap] Map of service key to service definition, mutated in place
 * @returns {Object} The updated services map
 */
export function collectDosaiServiceComponents(methodsSlice, servicesMap = {}) {
  for (const service of methodsSlice?.Services || []) {
    if (!service?.Id || !service?.Name) {
      continue;
    }
    // The Id comes from the report. In a plain object, a key such as
    // `__proto__` would resolve to Object.prototype and the assignments below
    // would write to it, so only own keys are looked up.
    const key = service.Id;
    if (!Object.hasOwn(servicesMap, key)) {
      servicesMap[key] = {
        name: service.Name,
        bomRef: service.Id,
        endpoints: new Set(),
        properties: [],
      };
    }
    const definition = servicesMap[key];
    definition.group = definition.group || service.Group;
    definition.version = definition.version || service.Version;
    // The same service Id can appear in several Services[] entries (one per
    // implementing type or call site). Scalar facts left unset by earlier
    // entries must still be filled from later ones, in particular the
    // outbound provider: an entry that is only inbound must not lock the
    // definition into an anonymous egress.
    if (
      !definition.provider &&
      service.Provider &&
      service.Direction === "outbound"
    ) {
      definition.provider = { name: service.Provider };
    }
    if (typeof definition.authenticated === "undefined") {
      definition.authenticated = service.Authenticated ?? undefined;
    }
    if (!definition.trustZone) {
      definition.trustZone = service.TrustZone;
    }
    if (!definition["x-trust-boundary"]) {
      definition["x-trust-boundary"] =
        service.CrossesTrustBoundary === true ? true : undefined;
    }
    for (const endpoint of service.Endpoints || []) {
      const sanitized = sanitizeEndpoint(endpoint);
      if (sanitized) {
        definition.endpoints.add(sanitized);
      }
    }
    if (Array.isArray(service.Operations) && service.Operations.length) {
      appendUniqueProperty(
        definition.properties,
        "cdx:dosai:operationCount",
        service.Operations.length,
      );
      for (const operation of service.Operations) {
        // Endpoints[] can miss routes that only Operations carry (e.g. gRPC and
        // messaging operations resolved per method), so both are collected.
        const sanitized = sanitizeEndpoint(operation.Path);
        if (sanitized) {
          definition.endpoints.add(sanitized);
        }
        // Verbs are small enum values; they keep the HTTP surface auditable
        // per endpoint without copying request payloads.
        appendUniqueProperty(
          definition.properties,
          "cdx:service:httpMethod",
          operation.HttpMethod,
        );
        if (operation.RouteTemplate && operation.Path) {
          appendUniqueProperty(
            definition.properties,
            "cdx:service:pathTemplate",
            sanitizePathTemplate(operation.RouteTemplate),
          );
        }
      }
    }
    if (Array.isArray(service.Data) && service.Data.length) {
      // First population of services[].data[] for .NET: flow + classification
      // with auditable descriptions from dosai.
      definition.data = (definition.data || []).concat(
        service.Data
          // `flow` and `classification` are both required by serviceData in the 1.7 schema; an entry
          // missing either fails validation and would fail the whole BOM, so drop it instead.
          .filter((entry) => entry?.Classification && entry?.Flow)
          .map((entry) => ({
            classification: entry.Classification,
            // "unknown" is a legitimate dataFlowDirection member. Coercing it to "bi-directional"
            // turned an absence of knowledge into a positive claim that data flows both ways.
            flow: ["inbound", "outbound", "bi-directional", "unknown"].includes(
              entry.Flow,
            )
              ? entry.Flow
              : "unknown",
            name: entry.Name,
            description: entry.Description,
            // source/destination are arrays of strings (iri-reference or BOM-link) in the schema.
            source: toStringArray(entry.Source),
            destination: toStringArray(entry.Destination),
          })),
      );
    }
    const properties = definition.properties;
    appendUniqueProperty(properties, "cdx:service:kind", service.ServiceKind);
    appendUniqueProperty(
      properties,
      "cdx:service:direction",
      service.Direction,
    );
    appendUniqueProperty(
      properties,
      "cdx:service:framework",
      service.Framework,
    );
    appendUniqueProperty(
      properties,
      "cdx:dosai:confidence",
      service.Confidence,
    );
    for (const tag of service.Tags || []) {
      appendUniqueProperty(properties, "cdx:dosai:tag", tag);
    }
    // Auth surface as counts and scheme categories only; policies, roles, and
    // claim values never cross into the BOM verbatim.
    appendUniqueProperty(
      properties,
      "cdx:dosai:allowAnonymous",
      service.AllowAnonymous,
    );
    for (const scheme of service.AuthenticationSchemes || []) {
      appendUniqueProperty(properties, "cdx:dosai:authScheme", scheme);
    }
    appendUniqueProperty(
      properties,
      "cdx:dosai:authorizationPolicyCount",
      service.AuthorizationPolicies?.length,
    );
    appendUniqueProperty(
      properties,
      "cdx:dosai:roleCount",
      service.Roles?.length,
    );
    if (service.Location?.Path) {
      // Accumulate call sites: a service implemented across files must keep
      // every occurrence, not just the last one processed.
      definition.evidence ??= { occurrences: [] };
      const location = {
        path: service.Location.Path,
        line: service.Location.LineNumber || undefined,
        column: service.Location.ColumnNumber || undefined,
      };
      appendUnique(definition.evidence.occurrences, serviceOccurrenceKey, {
        location,
      });
      // services[].evidence is a CycloneDX 2.0 field that spec-version
      // compatibility strips below 2.0, so the location also lands in a
      // property where it survives at 1.6 and 1.7.
      appendUniqueProperty(
        definition.properties,
        "cdx:dosai:location",
        `${location.path}:${location.line || 0}:${location.column || 0}`,
      );
    }
  }
  return servicesMap;
}

// Calls dosai resolved in the source. A delegate handed to a registration is
// recorded as `DelegateInvoke` and is no proof that the call happens.
const DOSAI_PROVEN_CALL_TYPES = new Set([
  "MethodCall",
  "ConstructorCall",
  "PropertyGet",
  "PropertySet",
]);

function dosaiFrame(node, file, line, column) {
  const namespace =
    node.Namespace === "<global namespace>" ? "" : node.Namespace || "";
  const owner = [namespace, node.ClassName].filter(Boolean).join(".");
  return callFrame({
    module: owner,
    package: namespace,
    // A generic method is named with its arity, `Derive``1`.
    function: String(node.Name || "").replace(/``?\d+/g, ""),
    fullFilename: frameFile(file),
    line,
    column,
  });
}

function dosaiCallStackWalk(methodsReport) {
  const callGraph = methodsReport?.CallGraph;
  if (!callGraph?.Nodes?.length) {
    return undefined;
  }
  const nodes = new Map(callGraph.Nodes.map((node) => [node.Id, node]));
  const edges = indexCallEdges(
    (callGraph.Edges || [])
      .filter(
        (edge) =>
          edge.IsInternal === true &&
          DOSAI_PROVEN_CALL_TYPES.has(edge.CallType) &&
          nodes.has(edge.SourceId) &&
          nodes.has(edge.TargetId),
      )
      .map((edge) => ({
        sourceId: edge.SourceId,
        targetId: edge.TargetId,
        position: {
          filename: edge.Path || edge.FileName,
          line: edge.CallLocation?.LineNumber,
          column: edge.CallLocation?.ColumnNumber,
        },
      })),
  );
  const roots = (methodsReport.EntryPoints || [])
    .map((entry) => entry.MethodId)
    .filter((id) => nodes.has(id));
  return {
    nodes,
    walk: walkCallGraph({ edges, entries: new Map(), roots }),
  };
}

/**
 * Writes the call stack and the exposing routes of dosai's crypto components.
 *
 * The routes are the ones dosai says reach each record, so they need only the
 * crypto report. A call stack needs the call graph of the methods report: it
 * is the shortest path of resolved calls from an entry point to the method
 * that holds the record. The occurrence of an operation is also given the API
 * it calls as its symbol.
 *
 * @param {Map<string, Object>} componentsByRef Crypto components by bom-ref
 * @param {Map<string, string>} componentRefByDosaiId bom-ref of each dosai record
 * @param {Object} cryptoReport Parsed dosai crypto report
 * @param {Object} [methodsReport] Parsed dosai methods report
 * @returns {void}
 */
export function applyDosaiCryptoReach(
  componentsByRef,
  componentRefByDosaiId,
  cryptoReport,
  methodsReport,
) {
  const routes = new Map();
  for (const entry of [
    ...(cryptoReport?.CryptoDataFlows?.EntryPoints || []),
    ...(methodsReport?.EntryPoints || []),
  ]) {
    const path = entry.Route && sanitizePathTemplate(entry.Route).slice(0, 512);
    if (path) {
      const method = String(entry.HttpMethod || "").toUpperCase();
      const route = path.startsWith("/") ? path : `/${path}`;
      routes.set(
        entry.Id,
        /^[A-Z]+$/.test(method) && method !== "ANY"
          ? `${method} ${route}`
          : route,
      );
    }
  }
  const recordsByRef = new Map();
  for (const record of [
    ...(cryptoReport?.Operations || []),
    ...(cryptoReport?.Materials || []),
  ]) {
    const ref = componentRefByDosaiId.get(record.Id);
    if (ref) {
      if (!recordsByRef.has(ref)) {
        recordsByRef.set(ref, []);
      }
      recordsByRef.get(ref).push(record);
    }
  }
  const graph = dosaiCallStackWalk(methodsReport);
  for (const [ref, records] of recordsByRef) {
    const component = componentsByRef.get(ref);
    const exposedBy = new Set();
    const sites = [];
    const symbolAt = new Map();
    for (const record of records) {
      for (const id of record.EntryPointIds || []) {
        if (routes.has(id)) {
          exposedBy.add(routes.get(id));
        }
      }
      const location = record.Location || {};
      const file = location.Path || location.FileName;
      if (record.Symbol) {
        symbolAt.set(`${file}:${location.LineNumber}`, record.Symbol);
      }
      if (graph?.nodes.has(record.MethodId)) {
        sites.push({
          functionId: record.MethodId,
          file,
          line: location.LineNumber,
          column: location.ColumnNumber,
        });
      }
    }
    for (const occurrence of component.evidence?.occurrences || []) {
      const symbol = symbolAt.get(`${occurrence.location}:${occurrence.line}`);
      if (occurrence.symbol === "dosai" && symbol) {
        occurrence.symbol = symbol;
      }
    }
    sites.sort(
      (left, right) =>
        compareCodeUnits(left.file || "", right.file || "") ||
        left.line - right.line ||
        left.column - right.column,
    );
    const { site, path } = graph
      ? reachOfSites(graph.walk, sites)
      : { site: undefined, path: undefined };
    applyCryptoReach(component, {
      tool: "dosai",
      frames: path && [
        ...path.map((edge) =>
          dosaiFrame(
            graph.nodes.get(edge.sourceId),
            edge.position.filename,
            edge.position.line,
            edge.position.column,
          ),
        ),
        dosaiFrame(
          graph.nodes.get(site.functionId),
          site.file,
          site.line,
          site.column,
        ),
      ],
      engine: "dosai-callgraph",
      exposedBy: [...exposedBy].sort(compareCodeUnits),
    });
  }
}

/**
 * Infer service and endpoint definitions from a dosai methods slice.
 *
 * Sanitizes API endpoint routes, derives stable service names, and records
 * `cdx:dosai:*` properties (http method, auth requirements, claim counts) per
 * service in the supplied map, mutating it in place.
 *
 * @param {Object} methodsSlice Parsed dosai methods slice JSON
 * @param {Object} [servicesMap] Map of service name to service definition, mutated in place
 * @returns {Object} The updated services map
 */
export function collectDosaiServicesFromMethods(
  methodsSlice,
  servicesMap = {},
) {
  const resolvedPaths = hasResolvedEndpointPaths(methodsSlice);
  for (const endpoint of methodsSlice?.ApiEndpoints || []) {
    // Endpoints owned by a provider service (ServiceId set and already
    // collected) enrich the owner instead of being re-derived into a duplicate
    // service. Their method and auth metadata still lands on the owner via the
    // shared property recording below.
    const ownedDefinition =
      endpoint.ServiceId && Object.hasOwn(servicesMap, endpoint.ServiceId)
        ? servicesMap[endpoint.ServiceId]
        : undefined;
    // Schema 4.0.0: Path is the resolved route (tokens substituted, constraints
    // stripped); Route keeps the verbatim template. Preferring Path is the fix for
    // cdxgen discussion #4333, where [controller] shipped as %5Bcontroller%5D.
    const route = sanitizeEndpoint(
      resolvedPaths ? endpoint.Path || endpoint.Route : endpoint.Route,
    );
    if (!ownedDefinition && !route) {
      continue;
    }
    let definition = ownedDefinition;
    if (!definition) {
      const serviceName = serviceNameFromEndpoint(endpoint);
      definition = servicesMap[serviceName] ??= {
        endpoints: new Set(),
        authenticated: endpoint.AuthorizationRequired,
        xTrustBoundary:
          endpoint.AuthorizationRequired === true ? true : undefined,
        properties: [],
      };
    }
    if (route) {
      definition.endpoints.add(route);
    }
    const properties = definition.properties;
    appendUniqueProperty(
      properties,
      "cdx:service:httpMethod",
      endpoint.HttpMethod || "ANY",
    );
    appendUniqueProperty(
      properties,
      "cdx:dosai:endpointKind",
      endpoint.EndpointKind,
    );
    appendUniqueProperty(
      properties,
      "cdx:dosai:authorizationRequired",
      endpoint.AuthorizationRequired,
    );
    appendUniqueProperty(
      properties,
      "cdx:dosai:allowAnonymous",
      endpoint.AllowAnonymous,
    );
    appendUniqueProperty(
      properties,
      "cdx:dosai:authorizationPolicyCount",
      endpoint.AuthorizationPolicies?.length,
    );
    appendUniqueProperty(
      properties,
      "cdx:dosai:roleCount",
      endpoint.Roles?.length,
    );
    appendUniqueProperty(
      properties,
      "cdx:dosai:requiredClaimCount",
      endpoint.RequiredClaims?.length,
    );
    appendUniqueProperty(
      properties,
      "cdx:dosai:requiredScopeCount",
      endpoint.RequiredScopes?.length,
    );
    appendUniqueProperty(
      properties,
      "internal:SrcFile",
      endpoint.FilePath || endpoint.FileName,
    );
    if (endpoint.LineNumber) {
      appendUniqueProperty(
        properties,
        "cdx:dosai:location",
        // Schema 4.0.0 renamed the ApiEndpoint source file field to FilePath;
        // Path carries the resolved route there, not a location.
        `${endpoint.FilePath || endpoint.FileName}:${endpoint.LineNumber}:${endpoint.ColumnNumber || 0}`,
      );
    }
    if (endpoint.Route && endpoint.Path && endpoint.Route !== endpoint.Path) {
      // The authored template (e.g. api/[controller]/{id:int}) alongside the resolved path.
      appendUniqueProperty(
        properties,
        "cdx:service:pathTemplate",
        sanitizePathTemplate(endpoint.Route),
      );
    }
    if (endpoint.Confidence) {
      appendUniqueProperty(
        properties,
        "cdx:dosai:confidence",
        endpoint.Confidence,
      );
    }
  }
  return servicesMap;
}

/**
 * Normalize a services map into a sorted array of CycloneDX service objects.
 *
 * This is where evinse's service maps — dosai, golem, kosi, scalasem, an
 * OpenAPI document, and the atom usage and type detectors — become
 * `services[]`, so it is also where every endpoint is percent-encoded into the
 * iri-reference CycloneDX requires. The collectors keep the readable template
 * (`/users/{id}`); the BOM gets `/users/%7Bid%7D`.
 *
 * @param {Object} [servicesMap] Map of service name to service definition with Set-backed endpoints
 * @returns {Object[]} Array of service objects with sorted endpoint arrays and properties
 */
export function normalizeDosaiServiceMap(servicesMap = {}) {
  return Object.keys(servicesMap)
    .map((serviceName) => {
      const definition = servicesMap[serviceName];
      const endpoints = new Set();
      for (const endpoint of definition.endpoints || []) {
        if (typeof endpoint === "string" && endpoint) {
          endpoints.add(encodeUriReference(endpoint));
        }
      }
      const service = {
        name:
          definition.name ||
          serviceName ||
          `dosai-${basename(serviceName)}-service`,
        endpoints: Array.from(endpoints).sort(),
        authenticated: definition.authenticated,
        // Accept both spellings. Every pre-4.0.0 producer — collectDosaiServicesFromMethods here, and
        // the OpenAPI/Java/Python paths in evinser.js — sets the camelCase `xTrustBoundary`; only the
        // new Services[] path sets the hyphenated CycloneDX key. Reading just the latter silently
        // dropped the flag for all of them, including languages dosai has nothing to do with.
        "x-trust-boundary":
          definition["x-trust-boundary"] ?? definition.xTrustBoundary,
        properties: definition.properties,
      };
      if (definition.bomRef) {
        service["bom-ref"] = definition.bomRef;
      }
      if (definition.group) {
        service.group = definition.group;
      }
      if (definition.version) {
        service.version = definition.version;
      }
      if (definition.trustZone) {
        service.trustZone = definition.trustZone;
      }
      if (definition.provider) {
        service.provider = definition.provider;
      }
      if (definition.data) {
        service.data = definition.data;
      }
      if (definition.evidence) {
        service.evidence = definition.evidence;
      }
      return service;
    })
    .filter((service) => service.name);
}
