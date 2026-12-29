import "../core/directoryOrder.js";

import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { readFile } from "node:fs/promises";
import path, {
  sep as _sep,
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
  win32,
} from "node:path";

import { build, Purl } from "@cdxgen/cdx-purl";
import { globSync } from "glob";

import {
  DEBUG_MODE,
  isSecureMode,
  readEnvironmentVariable,
} from "../core/activity.js";
import { readScanFileText } from "../core/boundedFile.js";
import { recordDegradation } from "../core/buildLedger.js";
import { shouldFetchPackageMetadata } from "../core/env.js";
import {
  followsExternalSymlinks,
  isScanFile,
  linkBoundedGlobOptions,
  safeExistsSync,
} from "../core/fs.js";
import {
  boundUntrustedGlobPatterns,
  globLeavesRoot,
} from "../core/globPatterns.js";
import { integrityOf } from "../core/integrity.js";
import {
  isLinkedOutsideProject,
  isPathInsideProject,
} from "../core/lockPaths.js";
import { thoughtLog } from "../core/logger.js";
import { reportMessage } from "../core/messages.js";
import { stripTrailingSlashes } from "../core/paths.js";
import {
  sanitizeBomReferenceUrl,
  sanitizeBomUrl,
} from "../core/propertySanitizer.js";
import { registerRunReset } from "../core/runState.js";
import { printErrorDetail } from "../core/toolOutput.js";
import { parse as _load, parseAllDocuments } from "../core/yaml.js";
import { toVersRange } from "../helpers/versutils.js";
import { analyzeSuspiciousJsFile } from "../inventory/analyzer.js";
import { npmPurl, parsePurlLoose, tryBuildPurl } from "../inventory/purl.js";
import Arborist from "../third-party/arborist/lib/index.js";
import ArboristNode from "../third-party/arborist/lib/node.js";
import Shrinkwrap from "../third-party/arborist/lib/shrinkwrap.js";
import { getNpmMetadata } from "./ecosystems.js";
import { findBannerPackages, readMinJsSource } from "./minjs.js";
import {
  buildNpmGitDistributionIntakeRefs,
  buildNpmGitPurlQualifiers,
  buildPnpmGitPkgRefs,
  collectNpmManifestSources,
  hydrateNpmNodePackage,
  indexNpmWorkspacesByName,
  loadNpmrcConfig,
  normalizePnpmLockKey,
  parsePnpmGitLockKey,
  reconcileNpmRuntimeCopies,
  resolveNpmLicense,
  setNpmDevelopmentProperty,
  setNpmOptionalProperty,
  setNpmPeerProperty,
} from "./npmutils.js";
import { npmPackageName } from "./npmVersionResolution.js";
import { addComponentProperty } from "./parsers-python.js";

/**
 * Parse nodejs package json file
 *
 * @param {string} pkgJsonFile package.json file
 * @param {boolean} simple Return a simpler representation of the component by skipping extended attributes and license fetch.
 * @param {boolean} securityProps Collect security-related properties
 */
const NPM_INSTALL_HOOK_NAMES = [
  "preinstall",
  "install",
  "postinstall",
  "prepublish",
  "prepare",
];

// Results of this run keyed by the real path, size and modification time of
// the file they were read from. A scanned tree can point many lock entries or
// manifests at one file, and reading it again yields the same answer.
const lifecycleScriptAnalyses = new Map();
const simplePkgJsonLists = new Map();
registerRunReset("parsers-js:localFileCaches", () => {
  lifecycleScriptAnalyses.clear();
  simplePkgJsonLists.clear();
});

/**
 * Key of a local file for the run caches: its real path, size and
 * modification time, or undefined when the file cannot be inspected.
 *
 * @param {string} filePath File path
 * @returns {string|undefined} Cache key
 */
function localFileCacheKey(filePath) {
  try {
    const realPath = realpathSync(filePath);
    const stats = statSync(realPath);
    return `${realPath}\u0000${stats.size}\u0000${stats.mtimeMs}`;
  } catch {
    return undefined;
  }
}

/**
 * analyzeSuspiciousJsFile() for a lifecycle script, run once per file and
 * run. The install hooks of many manifests, or all five hooks of one, can
 * start the same file, and each analysis parses it with Babel.
 *
 * @param {string} sourceFile Script file
 * @returns {Object} Indicators found in the script, shared between callers
 */
function analyzeLifecycleScriptFile(sourceFile) {
  const key = localFileCacheKey(sourceFile);
  if (!key) {
    return analyzeSuspiciousJsFile(sourceFile);
  }
  if (!lifecycleScriptAnalyses.has(key)) {
    lifecycleScriptAnalyses.set(key, analyzeSuspiciousJsFile(sourceFile));
  }
  return lifecycleScriptAnalyses.get(key);
}

const NPM_BUILD_SCRIPT_NAME_PATTERN =
  /\b(build|compile|bundle|pack|dist|watch|transpile|minif(?:y|ication)|uglif(?:y|ication))\b/i;

/**
 * Linear stand-in for the regular expression `start[^stop]*end`.
 *
 * Written as one expression, every occurrence of `start` rescans the gap when
 * `end` never follows, which is quadratic on a script that repeats `start`. A
 * later `start` ahead of the next `stop` only sees a suffix of the same gap, so
 * it cannot match where the first one failed: the search resumes behind `stop`.
 *
 * @param {RegExp} start Global pattern for the start
 * @param {RegExp} tail Sticky pattern for the gap and the end
 * @param {string} stop Character the gap cannot cross
 * @returns {{test: function(string): boolean}} Object to use like a RegExp
 */
function lifecycleGapPattern(start, tail, stop) {
  return {
    test: (text) => {
      start.lastIndex = 0;
      while (start.test(text)) {
        tail.lastIndex = start.lastIndex;
        if (tail.test(text)) {
          return true;
        }
        const stopIndex = text.indexOf(stop, start.lastIndex);
        if (stopIndex < 0) {
          return false;
        }
        start.lastIndex = stopIndex + 1;
      }
      return false;
    },
  };
}

const NPM_LIFECYCLE_OBFUSCATION_PATTERNS = [
  [
    "base64-decode",
    /\b(?:base64(?:\s+--decode|\s+-d)?|openssl\s+enc\s+-base64\s+-d)\b/i,
  ],
  [
    "buffer-base64",
    lifecycleGapPattern(
      /Buffer\.from\s*\(/gi,
      /[^)]*,\s*["']base64["']\s*\)/iy,
      ")",
    ),
  ],
  ["atob", /\batob\s*\(/i],
  ["string-from-char-code", /\bString\.fromCharCode\s*\(/i],
  ["long-base64-literal", /\b[A-Za-z0-9+/]{80,}={0,2}\b/],
];

const NPM_LIFECYCLE_EXECUTION_PATTERNS = [
  ["node-eval", lifecycleGapPattern(/\bnode\b/gi, /[^\n]*\s-[ep]\b/iy, "\n")],
  ["eval", /\beval\s*\(/i],
  ["function-constructor", /\b(?:new\s+Function|Function\s*\()/i],
  [
    "child-process",
    /\b(?:child_process|node:child_process|execSync|execFileSync|spawnSync|execFile|spawn|exec)\b/i,
  ],
  [
    "shell-inline",
    lifecycleGapPattern(
      /\b(?:sh|bash|cmd|powershell|pwsh)\b/gi,
      /[^\n]*\s-(?:c|Command|EncodedCommand)\b/iy,
      "\n",
    ),
  ],
];

const NPM_LIFECYCLE_NETWORK_PATTERNS = [
  ["curl", /\bcurl\b/i],
  ["wget", /\bwget\b/i],
  ["invoke-webrequest", /\b(?:invoke-webrequest|iwr)\b/i],
  ["http-url", /https?:\/\//i],
];

const NPM_LIFECYCLE_JS_RUNNERS = new Set([
  "babel-node",
  "node",
  "ts-node",
  "tsx",
  "bun",
  "deno",
]);

const NPM_LIFECYCLE_JS_RUNNER_VALUE_OPTIONS = new Set([
  "-c",
  "-e",
  "-p",
  "-r",
  "--config",
  "--conditions",
  "--cwd-file",
  "--compilerOptions",
  "--cwd",
  "--env-file",
  "--env-file-if-exists",
  "--eval",
  "--experimental-loader",
  "--ignore",
  "--import",
  "--import-map",
  "--input-type",
  "--inspect",
  "--inspect-brk",
  "--inspect-port",
  "--loader",
  "--print",
  "--preload",
  "--project",
  "--require",
  "--test-name-pattern",
  "--test-reporter",
  "--test-reporter-destination",
  "--test-shard",
  "--title",
  "--tsconfig",
  "--watch-path",
]);

const NPM_LIFECYCLE_JS_SOURCE_FILE_PATTERN = /\.[cm]?[jt]sx?$/i;

const SHELL_ENV_ASSIGNMENT_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*=.*/;

// The root component's name when neither package.json, --project-name, nor
// the directory names one (a tree rooted at a file-system root): a purl needs
// a name.
const UNNAMED_NPM_PROJECT = "unnamed-project";

// Every path in cdx:npm:binPaths repeats the directory of the parent the bins
// are linked below, so the property grows with the number of bins times the
// length of that directory, and a lockfile chooses both. This is the most
// characters one package may spend on that repetition.
const MAX_NPM_BIN_PATHS_PREFIX_LENGTH = 16384;

function splitLifecycleScriptCommands(scriptValue) {
  const commands = [];
  let current = "";
  let escaped = false;
  let quoteChar = "";

  for (let index = 0; index < scriptValue.length; index++) {
    const character = scriptValue[index];
    if (escaped) {
      current += character;
      escaped = false;
      continue;
    }
    if (character === "\\") {
      current += character;
      escaped = true;
      continue;
    }
    if (quoteChar) {
      current += character;
      if (character === quoteChar) {
        quoteChar = "";
      }
      continue;
    }
    if (character === '"' || character === "'") {
      current += character;
      quoteChar = character;
      continue;
    }
    if (character === ";" || character === "|") {
      if (current.trim()) {
        commands.push(current.trim());
      }
      current = "";
      continue;
    }
    if (character === "&") {
      if (current.trim()) {
        commands.push(current.trim());
      }
      current = "";
      if (scriptValue[index + 1] === "&") {
        index += 1;
      }
      continue;
    }
    current += character;
  }
  if (current.trim()) {
    commands.push(current.trim());
  }
  return commands;
}

function lifecycleRunnerOptionConsumesValue(token) {
  if (!token?.startsWith("-") || token === "--") {
    return false;
  }
  if (token.includes("=")) {
    return false;
  }
  if (token.startsWith("--")) {
    return NPM_LIFECYCLE_JS_RUNNER_VALUE_OPTIONS.has(token);
  }
  if (token.length > 2) {
    return false;
  }
  return NPM_LIFECYCLE_JS_RUNNER_VALUE_OPTIONS.has(token);
}

function isLifecycleScriptSourceFile(token) {
  if (!token || token.startsWith("-")) {
    return false;
  }
  const fileToken = token.split(/[?#]/u, 1)[0];
  return NPM_LIFECYCLE_JS_SOURCE_FILE_PATTERN.test(fileToken);
}

/**
 * For each token of a command, find the first token at or after it that is
 * not an option, an option value, `--` or an environment assignment.
 *
 * A runner name can itself be the value of an option (`-r bun`), so the
 * searches started at different runners would walk the same tokens again and
 * again. Resolving every index in one backward pass keeps the analysis linear
 * in the length of the command.
 *
 * @param {string[]} tokens Tokens of one command
 * @returns {(number|undefined)[]} Operand index for each token index
 */
function findLifecycleOperandIndexes(tokens) {
  const operandIndexes = new Array(tokens.length);
  for (let index = tokens.length - 1; index >= 0; index--) {
    const token = tokens[index]?.trim();
    if (!token || token === "--" || SHELL_ENV_ASSIGNMENT_PATTERN.test(token)) {
      operandIndexes[index] = operandIndexes[index + 1];
    } else if (token.startsWith("-")) {
      operandIndexes[index] =
        operandIndexes[
          index + (lifecycleRunnerOptionConsumesValue(token) ? 2 : 1)
        ];
    } else {
      operandIndexes[index] = index;
    }
  }
  return operandIndexes;
}

function findLifecycleScriptSourceArg(tokens, startIndex, operandIndexes) {
  const token = tokens[operandIndexes[startIndex]]?.trim();
  return isLifecycleScriptSourceFile(token) ? token : undefined;
}

function findLifecycleScriptSourceStartIndex(
  tokens,
  runnerIndex,
  operandIndexes,
) {
  const runnerToken = tokens[runnerIndex];
  const index = operandIndexes[runnerIndex + 1];
  if (index === undefined) {
    return undefined;
  }
  const token = tokens[index].trim();
  if (runnerToken === "deno") {
    return token === "run" ? index + 1 : undefined;
  }
  if (runnerToken === "bun" && token === "run") {
    return index + 1;
  }
  return index;
}

function isResolvedPathWithinDirectory(baseDir, resolvedFile) {
  const relativePath = relative(baseDir, resolvedFile);
  if (!relativePath) {
    return true;
  }
  return (
    !relativePath.startsWith(`..${path.sep}`) &&
    relativePath !== ".." &&
    !path.isAbsolute(relativePath)
  );
}

function collectLifecyclePatternIndicators(scriptValue, patterns) {
  const indicators = [];
  patterns.forEach(([name, pattern]) => {
    if (pattern.test(scriptValue)) {
      indicators.push(name);
    }
  });
  return indicators;
}

function extractLifecycleScriptSourceFiles(pkgJsonFile, scriptValue) {
  const sourceFiles = [];
  const seen = new Set();
  if (!scriptValue || typeof scriptValue !== "string") {
    return sourceFiles;
  }
  const pkgJsonDir = resolve(dirname(pkgJsonFile));
  const commandSegments = splitLifecycleScriptCommands(scriptValue);
  for (const commandSegment of commandSegments) {
    const tokens = splitCommandArgs(commandSegment);
    const operandIndexes = findLifecycleOperandIndexes(tokens);
    for (let index = 0; index < tokens.length; index++) {
      if (!NPM_LIFECYCLE_JS_RUNNERS.has(tokens[index])) {
        continue;
      }
      const scriptStartIndex = findLifecycleScriptSourceStartIndex(
        tokens,
        index,
        operandIndexes,
      );
      if (scriptStartIndex === undefined) {
        continue;
      }
      const relativeFile = findLifecycleScriptSourceArg(
        tokens,
        scriptStartIndex,
        operandIndexes,
      );
      if (!relativeFile) {
        continue;
      }
      const resolvedFile = resolve(pkgJsonDir, relativeFile);
      if (
        !isResolvedPathWithinDirectory(pkgJsonDir, resolvedFile) ||
        !isScanFile(resolvedFile, pkgJsonDir) ||
        seen.has(resolvedFile)
      ) {
        continue;
      }
      seen.add(resolvedFile);
      sourceFiles.push(resolvedFile);
    }
  }
  return sourceFiles;
}

function analyzeNpmLifecycleScripts(pkgJsonFile, scripts) {
  const executionIndicators = new Set();
  const networkIndicators = new Set();
  const obfuscationIndicators = new Set();
  const obfuscatedScripts = [];
  const suspiciousScripts = [];
  const scriptIndicatorMap = [];
  const riskyScripts = NPM_INSTALL_HOOK_NAMES.filter(
    (scriptName) => scripts?.[scriptName],
  );
  riskyScripts.forEach((scriptName) => {
    const scriptValue = String(scripts[scriptName] || "");
    const scriptExecutionIndicators = new Set(
      collectLifecyclePatternIndicators(
        scriptValue,
        NPM_LIFECYCLE_EXECUTION_PATTERNS,
      ),
    );
    const scriptNetworkIndicators = new Set(
      collectLifecyclePatternIndicators(
        scriptValue,
        NPM_LIFECYCLE_NETWORK_PATTERNS,
      ),
    );
    const scriptObfuscationIndicators = new Set(
      collectLifecyclePatternIndicators(
        scriptValue,
        NPM_LIFECYCLE_OBFUSCATION_PATTERNS,
      ),
    );
    extractLifecycleScriptSourceFiles(pkgJsonFile, scriptValue).forEach(
      (sourceFile) => {
        const astIndicators = analyzeLifecycleScriptFile(sourceFile);
        astIndicators.executionIndicators.forEach((indicator) => {
          scriptExecutionIndicators.add(`ast:${indicator}`);
        });
        astIndicators.networkIndicators.forEach((indicator) => {
          scriptNetworkIndicators.add(`ast:${indicator}`);
        });
        astIndicators.obfuscationIndicators.forEach((indicator) => {
          scriptObfuscationIndicators.add(`ast:${indicator}`);
        });
      },
    );
    if (scriptObfuscationIndicators.size) {
      scriptExecutionIndicators.forEach((indicator) => {
        executionIndicators.add(indicator);
      });
      scriptObfuscationIndicators.forEach((indicator) => {
        obfuscationIndicators.add(indicator);
      });
    }
    if (
      scriptObfuscationIndicators.size &&
      (scriptExecutionIndicators.size || scriptNetworkIndicators.size)
    ) {
      obfuscatedScripts.push(scriptName);
    }
    if (
      scriptObfuscationIndicators.size ||
      (scriptExecutionIndicators.size && scriptNetworkIndicators.size)
    ) {
      suspiciousScripts.push(scriptName);
    }
    scriptNetworkIndicators.forEach((indicator) => {
      networkIndicators.add(indicator);
    });
    if (
      scriptExecutionIndicators.size ||
      scriptNetworkIndicators.size ||
      scriptObfuscationIndicators.size
    ) {
      scriptIndicatorMap.push(
        `${scriptName}:${[
          ...scriptObfuscationIndicators,
          ...scriptExecutionIndicators,
          ...scriptNetworkIndicators,
        ].join("+")}`,
      );
    }
  });
  return {
    executionIndicators: Array.from(executionIndicators).sort(),
    networkIndicators: Array.from(networkIndicators).sort(),
    obfuscatedScripts: [...new Set(obfuscatedScripts)].sort(),
    obfuscationIndicators: Array.from(obfuscationIndicators).sort(),
    riskyScripts,
    scriptIndicatorMap: scriptIndicatorMap.sort(),
    suspiciousScripts: [...new Set(suspiciousScripts)].sort(),
  };
}

// The largest package.json read from a scanned node_modules tree.
const MAX_PACKAGE_JSON_BYTES = 16 * 1024 * 1024;

/**
 * Whether a package.json path is the manifest at the root of an installed
 * package. The directory holding the manifest must be node_modules/<name> or
 * node_modules/@<scope>/<name>, at any nesting depth, which also covers a
 * nested node_modules/a/node_modules/b layout and pnpm's
 * node_modules/.pnpm/<pkg>@<ver>/node_modules/<name> virtual store. Manifests
 * deeper inside a package directory return false; these subpath manifests,
 * which packages such as dom-helpers and styled-components ship for deep
 * imports, are not installable packages of their own. Dot directories such as
 * node_modules/.bin and the .pnpm store itself never count as package roots.
 *
 * @param {string} filePath Path to a package.json file, POSIX or Windows
 * @returns {boolean} true when the manifest sits at an installed package root
 */
export function isInstalledPackageManifest(filePath) {
  const segments = filePath.split(/[\\/]/).filter(Boolean);
  if (segments.at(-1) !== "package.json" || segments.length < 3) {
    return false;
  }
  const name = segments.at(-2);
  if (name.startsWith(".") || name.startsWith("@")) {
    return false;
  }
  const parent = segments.at(-3);
  if (parent === "node_modules") {
    return true;
  }
  return (
    parent.startsWith("@") &&
    parent.length > 1 &&
    segments.at(-4) === "node_modules"
  );
}

/**
 * Whether a path runs through any node_modules directory, at any depth.
 *
 * @param {string} filePath Path to a file, POSIX or Windows
 * @returns {boolean} true when some segment of the path is node_modules
 */
export function isInsideNodeModulesDir(filePath) {
  return filePath.split(/[\\/]/).includes("node_modules");
}

/**
 * Parse a package.json file into CycloneDX component objects.
 *
 * @param {string} pkgJsonFile Path to the package.json file.
 * @param {boolean} [simple=false] When true, omit component properties and
 *   identity evidence and skip npm registry metadata fetching.
 * @param {boolean} [securityProps=false] When true, append npm security-relevant
 *   properties such as lifecycle scripts, binaries, native addons, and deprecation notices.
 * @param {Object} [options] Options
 * @param {boolean} [options.fetchMetadata=true] When false, skip the npm
 *   registry round so that a caller can make one round for many manifests.
 * @param {string} [options.scanRoot] When set, the file is read only when it
 *   resolves inside this directory, is a regular file and is no larger than
 *   MAX_PACKAGE_JSON_BYTES.
 * @returns {Promise<Array<object>>} Parsed component list, enriched with npm
 *   registry metadata when available and not in simple mode.
 */
export async function parsePkgJson(
  pkgJsonFile,
  simple = false,
  securityProps = false,
  options = {},
) {
  const pkgList = [];
  if (safeExistsSync(pkgJsonFile)) {
    try {
      const text = options?.scanRoot
        ? readScanFileText(
            pkgJsonFile,
            MAX_PACKAGE_JSON_BYTES,
            options.scanRoot,
          )
        : readFileSync(pkgJsonFile, "utf8");
      if (text === undefined) {
        return pkgList;
      }
      // npm and Node.js both accept a package.json that starts with a UTF-8 BOM
      const pkgData = JSON.parse(text.replace(/^\uFEFF/, ""));
      const pkgIdentifier = parsePackageJsonName(pkgData.name);
      let name = pkgIdentifier.fullName || pkgData.name;
      if (!name && !pkgJsonFile.includes("node_modules")) {
        name = basename(dirname(pkgJsonFile));
      }
      const group = pkgIdentifier.scope || "";
      const purl = build({
        type: "npm",
        namespace: group || null,
        name: name,
        version: pkgData.version || null,
      });
      const author = pkgData.author;
      const authorString =
        author instanceof Object
          ? `${author.name}${author.email ? ` <${author.email}>` : ""}${
              author.url ? ` (${author.url})` : ""
            }`
          : author;
      const apkg = {
        name,
        group,
        version: pkgData.version,
        description: pkgData.description,
        purl: purl,
        "bom-ref": decodeURIComponent(purl),
        author: authorString,
        license: resolveNpmLicense(pkgData),
      };
      if (pkgData.homepage) {
        apkg.homepage = { url: pkgData.homepage };
      }
      if (pkgData.repository?.url) {
        apkg.repository = { url: pkgData.repository.url };
      }
      if (!simple) {
        apkg.properties = [
          {
            name: "internal:SrcFile",
            value: pkgJsonFile,
          },
        ];
        apkg.evidence = {
          identity: {
            field: "purl",
            confidence: 0.7,
            methods: [
              {
                technique: "manifest-analysis",
                confidence: 0.7,
                value: pkgJsonFile,
              },
            ],
          },
        };
      }
      if (securityProps) {
        if (!apkg.properties) {
          apkg.properties = [];
        }
        // Track executable binaries (potential code execution vectors)
        if (pkgData.bin) {
          const binValue =
            typeof pkgData.bin === "object"
              ? Object.keys(pkgData.bin).join(", ")
              : pkgData.bin;
          apkg.properties.push({
            name: "cdx:npm:bin",
            value: binValue,
          });
          apkg.properties.push({
            name: "cdx:npm:has_binary",
            value: "true",
          });
        }
        // Track lifecycle scripts (preinstall, postinstall, etc. - code execution risk)
        if (pkgData.scripts && Object.keys(pkgData.scripts).length) {
          const scriptNames = Object.keys(pkgData.scripts).join(", ");
          const lifecycleAnalysis = analyzeNpmLifecycleScripts(
            pkgJsonFile,
            pkgData.scripts,
          );
          apkg.properties.push({
            name: "cdx:npm:scripts",
            value: scriptNames,
          });
          // Highlight build-related scripts for downstream tooling consumers
          const buildScriptNames = Object.keys(pkgData.scripts).filter(
            (scriptName) => NPM_BUILD_SCRIPT_NAME_PATTERN.test(scriptName),
          );
          if (buildScriptNames.length) {
            apkg.properties.push({
              name: "cdx:npm:buildScripts",
              value: buildScriptNames.join(", "),
            });
          }
          // Flag high-risk scripts specifically
          const riskyScripts = lifecycleAnalysis.riskyScripts;
          if (riskyScripts.length) {
            apkg.properties.push({
              name: "cdx:npm:hasInstallScript",
              value: "true",
            });
            apkg.properties.push({
              name: "cdx:npm:risky_scripts",
              value: riskyScripts.join(", "),
            });
          }
          if (lifecycleAnalysis.suspiciousScripts.length) {
            apkg.properties.push({
              name: "cdx:npm:hasSuspiciousLifecycleScript",
              value: "true",
            });
            apkg.properties.push({
              name: "cdx:npm:suspiciousLifecycleScripts",
              value: lifecycleAnalysis.suspiciousScripts.join(", "),
            });
          }
          if (lifecycleAnalysis.obfuscatedScripts.length) {
            apkg.properties.push({
              name: "cdx:npm:hasObfuscatedLifecycleScript",
              value: "true",
            });
            apkg.properties.push({
              name: "cdx:npm:obfuscatedLifecycleScripts",
              value: lifecycleAnalysis.obfuscatedScripts.join(", "),
            });
          }
          if (lifecycleAnalysis.obfuscationIndicators.length) {
            apkg.properties.push({
              name: "cdx:npm:lifecycleObfuscationIndicators",
              value: lifecycleAnalysis.obfuscationIndicators.join(", "),
            });
          }
          if (lifecycleAnalysis.executionIndicators.length) {
            apkg.properties.push({
              name: "cdx:npm:lifecycleExecutionIndicators",
              value: lifecycleAnalysis.executionIndicators.join(", "),
            });
          }
          if (lifecycleAnalysis.networkIndicators.length) {
            apkg.properties.push({
              name: "cdx:npm:lifecycleNetworkIndicators",
              value: lifecycleAnalysis.networkIndicators.join(", "),
            });
          }
          if (lifecycleAnalysis.scriptIndicatorMap.length) {
            apkg.properties.push({
              name: "cdx:npm:lifecycleIndicatorMap",
              value: lifecycleAnalysis.scriptIndicatorMap.join(" | "),
            });
          }
        }
        // Track platform/architecture constraints
        if (pkgData.cpu && Array.isArray(pkgData.cpu) && pkgData.cpu.length) {
          apkg.properties.push({
            name: "cdx:npm:cpu",
            value: pkgData.cpu.join(", "),
          });
        }
        if (pkgData.os && Array.isArray(pkgData.os) && pkgData.os.length) {
          apkg.properties.push({
            name: "cdx:npm:os",
            value: pkgData.os.join(", "),
          });
        }
        if (
          pkgData.libc &&
          Array.isArray(pkgData.libc) &&
          pkgData.libc.length
        ) {
          apkg.properties.push({
            name: "cdx:npm:libc",
            value: pkgData.libc.join(", "),
          });
        }
        // Track deprecation notices
        if (pkgData.deprecated) {
          apkg.properties.push({
            name: "cdx:npm:deprecation_notice",
            value: pkgData.deprecated,
          });
        }
        // Track if package uses node-gyp (native C/C++ addons = higher risk)
        if (
          pkgData.gypfile === true ||
          pkgData.files?.some((f) => f.endsWith(".gyp") || f.endsWith(".gypi"))
        ) {
          apkg.properties.push({
            name: "cdx:npm:gypfile",
            value: "true",
          });
          apkg.properties.push({
            name: "cdx:npm:native_addon",
            value: "true",
          });
          const nativeDeps = [
            "nan",
            "node-addon-api",
            "bindings",
            "node-gyp-build",
          ];
          const foundNativeDeps = Object.keys(
            pkgData.dependencies || {},
          ).filter((dep) => nativeDeps.includes(dep));
          if (foundNativeDeps.length) {
            apkg.properties.push({
              name: "cdx:npm:native_deps",
              value: foundNativeDeps.join(", "),
            });
          }
        }
      }
      pkgList.push(apkg);
    } catch (_err) {
      // continue regardless of error
    }
  }
  if (
    !simple &&
    options.fetchMetadata !== false &&
    shouldFetchPackageMetadata() &&
    pkgList?.length
  ) {
    if (DEBUG_MODE) {
      console.log(
        `About to fetch npm registry metadata for ${pkgList.length} packages in parsePkgJson`,
      );
    }
    return await getNpmMetadata(pkgList);
  }
  return pkgList;
}

// npm specifiers that name a source outside the registry. A dependency named
// by one of these resolves to whatever the install step fetches from that
// source, so no version range can describe it.
const NPM_NON_REGISTRY_SPECIFIER_PREFIXES = [
  "git+",
  "git://",
  "git@",
  "github:",
  "https://",
  "http://",
  "file:",
  "link:",
];

/**
 * Report whether an npm specifier names a source other than the registry:
 * a git repository, a GitHub shorthand, a tarball URL, or a local file or
 * link.
 *
 * @param {string} specifier Specifier from a package.json dependency map
 * @returns {boolean} true when the specifier names a non-registry source
 */
function isNonRegistryNpmSpecifier(specifier) {
  return NPM_NON_REGISTRY_SPECIFIER_PREFIXES.some((prefix) =>
    specifier.startsWith(prefix),
  );
}

/**
 * Split an `npm:` alias specifier into the real package name it names and the
 * range it declares for that package.
 *
 * `npm:other@^1` names the package `other` with the range `^1`, and
 * `npm:@scope/thing@^2` names `@scope/thing`. The separator is the first `@`
 * that follows the name's scope, since a range itself never carries one.
 *
 * @param {string} specifier Specifier starting with `npm:`
 * @returns {{name: string, range: string}} Real package name and declared range
 */
function splitNpmAliasSpecifier(specifier) {
  const rest = specifier.slice("npm:".length);
  let searchFrom = 0;
  if (rest.startsWith("@")) {
    const slash = rest.indexOf("/");
    if (slash > -1) {
      searchFrom = slash + 1;
    }
  }
  const at = rest.indexOf("@", searchFrom);
  if (at === -1) {
    return { name: rest, range: "" };
  }
  return { name: rest.slice(0, at), range: rest.slice(at + 1) };
}

/**
 * Parse the npm-style dependency maps of a package.json manifest
 * (`dependencies`, `optionalDependencies`, `peerDependencies` and
 * `devDependencies`) and build one declared-dependency package object per
 * entry, together with the dependency-graph entry that lists them against the
 * component that declares them.
 *
 * The entries describe what the manifest declares, never what is installed:
 * no version is resolved. A CycloneDX 1.7 document marks them
 * `isExternal: true` and carries their range in `versionRange`, which the
 * schema allows only on an external component and never next to a version
 * (data/bom-1.7.schema.json: "May only be used if `.isExternal` is set to
 * `true`. Must be used exclusively, either 'version' or 'versionRange', but
 * not both."). The declared range also travels in the
 * `cdx:npm:declaredVersionRange` property, so it survives on older
 * specification versions where `versionRange` does not exist.
 *
 * Specifier handling:
 * - an `npm:` alias names its real package, so the object is for that name;
 * - `workspace:` specifiers name a member of the same checkout, so they get
 *   neither the external mark nor a converted range;
 * - git, GitHub, tarball and `file:`/`link:` specifiers carry no range; their
 *   cleaned URL (credentials, query string and userinfo removed) is kept in
 *   the property and the object is marked `cdx:npm:isRegistryDependency=false`
 *   the way the lockfile parsers mark such components;
 * - every other specifier is a registry range, converted with `toVersRange`
 *   and recorded as declared.
 *
 * An entry whose name cannot form a valid purl is dropped rather than emitted
 * with an invalid one.
 *
 * @param {Object} pkg Parsed package.json object
 * @param {string} parentPurl Purl of the component that declares the
 *   dependencies; when set, the returned dependency graph lists the entries
 *   against it
 * @param {Object} [options] Reader options; `requiredOnly` reads only the
 *   `dependencies` map, so no dev, peer or optional component is emitted
 * @returns {{ components: Object[], dependencies: Object[] }} Declared
 *   dependency package objects and the dependency-graph entry for the parent
 */
export function parseNpmManifestDependencies(pkg, parentPurl, options = {}) {
  const components = [];
  const dependsOn = [];
  const seen = new Set();

  const depGroups = [
    { key: "dependencies", scope: "required" },
    { key: "devDependencies", scope: "optional" },
    { key: "peerDependencies", scope: "optional" },
    { key: "optionalDependencies", scope: "optional" },
  ];

  for (const { key, scope } of depGroups) {
    if (options.requiredOnly && scope !== "required") {
      continue;
    }
    const deps = pkg[key];
    if (!deps || typeof deps !== "object") {
      continue;
    }
    for (const [depName, declaredSpecifier] of Object.entries(deps)) {
      if (!depName || typeof declaredSpecifier !== "string") {
        continue;
      }
      // An alias names its real package, so the component is for that name.
      let rangeSpecifier = declaredSpecifier;
      let name = depName;
      if (declaredSpecifier.startsWith("npm:")) {
        const alias = splitNpmAliasSpecifier(declaredSpecifier);
        if (!alias.name) {
          continue;
        }
        name = alias.name;
        rangeSpecifier = alias.range;
      }
      // Parse scoped npm package names
      let group = "";
      let bareName = name;
      if (name.startsWith("@") && name.includes("/")) {
        const parts = name.split("/");
        group = parts[0];
        bareName = parts.slice(1).join("/");
      }
      const purlString = tryBuildPurl({
        type: "npm",
        namespace: group || null,
        name: bareName,
      });
      if (!purlString || seen.has(purlString)) {
        continue;
      }
      seen.add(purlString);
      const properties = [];
      const component = {
        group,
        name: bareName,
        purl: purlString,
        "bom-ref": decodeURIComponent(purlString),
        type: "library",
        scope,
        // A declared dependency is not part of the assembled product; the
        // install step provides it. A workspace member stays out: it is
        // built from the same checkout.
        isExternal: !rangeSpecifier.startsWith("workspace:") ? true : undefined,
      };
      const emit = () => {
        if (properties.length) {
          component.properties = properties;
        }
        components.push(component);
        dependsOn.push(decodeURIComponent(purlString));
      };
      if (rangeSpecifier.startsWith("workspace:")) {
        // The range names a member of this checkout, not a registry release,
        // so it is recorded as declared and never converted.
        properties.push({
          name: "cdx:npm:declaredVersionRange",
          value: declaredSpecifier,
        });
        emit();
        continue;
      }
      if (isNonRegistryNpmSpecifier(rangeSpecifier)) {
        // A URL or path carries no range. The cleaned URL keeps the source
        // traceable without the credentials a private URL may embed.
        const cleaned = sanitizeBomUrl(rangeSpecifier);
        if (cleaned) {
          properties.push({
            name: "cdx:npm:declaredVersionRange",
            value: cleaned,
          });
        }
        properties.push({
          name: "cdx:npm:isRegistryDependency",
          value: "false",
        });
        emit();
        continue;
      }
      const versRange = toVersRange(rangeSpecifier);
      if (versRange) {
        component.versionRange = versRange;
      }
      properties.push({
        name: "cdx:npm:declaredVersionRange",
        value: declaredSpecifier,
      });
      emit();
    }
  }

  const dependencies = [];
  if (parentPurl && dependsOn.length) {
    dependencies.push({
      ref: decodeURIComponent(parentPurl),
      dependsOn: dependsOn.sort(),
    });
  }

  return { components, dependencies };
}

// The four manifest fields that npm packageExtensions and .npm-extension
// transformManifest may add or correct. Mirrors EXTENSION_FIELDS in the
// vendored arborist's package-extensions.js and the upstream npm-extension.js
// at the pinned commit, so overlays and provenance stay in lockstep with npm.
const EXTENSION_FIELDS = [
  "dependencies",
  "optionalDependencies",
  "peerDependencies",
  "peerDependenciesMeta",
];

/**
 * parsePkgJson() in simple mode, once per file and run, for readers that only
 * look up a manifest's name, version or descriptive fields. Lock entries and
 * importers of a scanned tree can name one manifest many times. The returned
 * list is shared between callers and must not be modified.
 *
 * @param {string} pkgJsonFile Path to the package.json file.
 * @returns {Promise<Array<object>>} Parsed component list
 */
export async function parseLocalPkgJsonOnce(pkgJsonFile) {
  const key = localFileCacheKey(pkgJsonFile);
  if (!key) {
    return parsePkgJson(pkgJsonFile, true);
  }
  if (!simplePkgJsonLists.has(key)) {
    simplePkgJsonLists.set(key, parsePkgJson(pkgJsonFile, true));
  }
  return simplePkgJsonLists.get(key);
}
/**
 * Collect the dependency names that an extension provenance object says changed,
 * sorted and comma-separated per the component-level list convention.
 *
 * @param {object|null|undefined} applied Provenance from arborist
 *   ({ selector|extensionPoint, dependencies?, optionalDependencies?, peerDependencies?, peerDependenciesMeta? })
 * @returns {string|null} Sorted comma-separated names, or null when nothing changed.
 */
function formatExtensionAppliedList(applied) {
  if (!applied || typeof applied !== "object") {
    return null;
  }
  const names = new Set();
  for (const field of EXTENSION_FIELDS) {
    const changed = applied[field];
    if (Array.isArray(changed)) {
      for (const name of changed) {
        if (typeof name === "string" && name) {
          names.add(name);
        }
      }
    }
  }
  if (!names.size) {
    return null;
  }
  return [...names].sort().join(", ");
}

/**
 * Hash a root `.npm-extension` file exactly as npm does: a sha512 integrity string over
 * `npm-extension:v1:<format>\n` followed by the raw file bytes. Mirrors
 * `hashFile` in the vendored arborist's upstream npm-extension.js so the value
 * is comparable to what npm writes into the lockfile as `npmExtensionHash`.
 *
 * @param {string} format Either "mjs" or "cjs"
 * @param {Buffer} bytes Raw file contents
 * @returns {string} Integrity string (`sha512-<base64>`)
 */
export function hashNpmExtensionFile(format, bytes) {
  return integrityOf(
    Buffer.concat([Buffer.from(`npm-extension:v1:${format}\n`), bytes]),
    "sha512",
  );
}

/**
 * Detect a root-owned `.npm-extension.mjs` or `.npm-extension.cjs` file and
 * return its format, path, and npm-comparable hash. Returns null when no file
 * is present. A non-root workspace file is never consulted, matching upstream.
 *
 * @param {string} rootPath Real path of the project root (tree.realpath)
 * @param {string} [scanRoot] Directory the file must resolve inside; rootPath
 *   when not given
 * @returns {{format: string, path: string, hash: string, duplicate: boolean}|null}
 */
export function detectRootNpmExtension(rootPath, scanRoot = undefined) {
  const candidates = [
    { ext: "mjs", file: ".npm-extension.mjs" },
    { ext: "cjs", file: ".npm-extension.cjs" },
  ];
  let found = null;
  let duplicate = false;
  for (const candidate of candidates) {
    const filePath = join(rootPath, candidate.file);
    if (isScanFile(filePath, scanRoot || rootPath)) {
      if (found) {
        duplicate = true;
        break;
      }
      found = { ext: candidate.ext, file: filePath };
    }
  }
  if (!found) {
    return null;
  }
  const bytes = readFileSync(found.file);
  return {
    format: found.ext,
    path: found.file,
    hash: hashNpmExtensionFile(found.ext, bytes),
    duplicate,
  };
}

/**
 * Overlay the four post-extension dependency fields from the lockfile onto each
 * node whose lockfile entry records an `.npm-extension` repair. This reproduces
 * npm's repaired edges exactly without executing any project-supplied code.
 * The lockfile entries hold the post-extension manifest because npm writes
 * `node.package` — already repaired at that point — into the lockfile.
 *
 * @param {object} tree The arborist root node from `loadActual`
 */
function applyNpmExtensionOverlay(tree) {
  const sw = tree.meta;
  const packages = sw?.data?.packages;
  if (!packages) {
    return;
  }
  for (const node of tree.inventory.values()) {
    if (node.isProjectRoot) {
      continue;
    }
    const loc = node.location;
    if (!loc) {
      continue;
    }
    const swEntry = packages[loc];
    if (!swEntry?.npmExtensionApplied) {
      continue;
    }
    const merged = { ...node.package };
    for (const field of EXTENSION_FIELDS) {
      if (swEntry[field] !== undefined) {
        merged[field] = swEntry[field];
      } else {
        delete merged[field];
      }
    }
    node.package = merged;
    node.npmExtensionApplied = swEntry.npmExtensionApplied;
  }
}

/**
 * Undo packageExtensions repairs applied by the vendored arborist during
 * loadActual, so the BOM reflects manifests as published. Only the four fields
 * an extension can touch are restored from the node's on-disk package.json;
 * every other field arborist derived while building the tree is left alone.
 * Reassigning `package` rebuilds the node's edges from the restored manifest.
 *
 * @param {object} tree The arborist root node from `loadActual`
 * @param {string} scanRoot Directory a manifest must resolve inside
 */
function undoPackageExtensions(tree, scanRoot) {
  for (const node of tree.inventory.values()) {
    if (!node.packageExtensionsApplied) {
      continue;
    }
    const manifest = join(node.path, "package.json");
    if (!isScanFile(manifest, scanRoot)) {
      continue;
    }
    let published;
    try {
      published = JSON.parse(readFileSync(manifest, "utf8"));
    } catch {
      // Without a readable manifest there is nothing to restore from, so the
      // repaired one stands and the provenance property keeps saying so.
      continue;
    }
    const restored = { ...node.package };
    for (const field of EXTENSION_FIELDS) {
      if (published[field] === undefined) {
        delete restored[field];
      } else {
        restored[field] = published[field];
      }
    }
    node.package = restored;
    node.packageExtensionsApplied = null;
  }
}

/**
 * True for a home-relative path such as `~/pkg`; a `~1.2.3` range is not one.
 *
 * @param {string} value Path or specifier
 *
 * @returns {Boolean} True when the value starts with `~/` or `~\`, or is `~`
 */
function isHomeRelativePath(value) {
  return value === "~" || value.startsWith("~/") || value.startsWith("~\\");
}

/**
 * Extract the filesystem path a lockfile `version` or `resolved` value names,
 * if any. `file:` and `link:` specifiers and bare relative or absolute paths
 * are paths; registry and git URLs, other scheme-bearing specifiers such as
 * `npm:` aliases, and plain versions are not.
 *
 * @param {string} value Lockfile `version` or `resolved` value
 *
 * @returns {string|undefined} The path, or undefined when the value is not one
 */
function lockfileValuePath(value) {
  if (typeof value !== "string" || !value) {
    return undefined;
  }
  if (value.startsWith("file:") || value.startsWith("link:")) {
    return value.slice(5);
  }
  if (
    value.startsWith(".") ||
    value.startsWith("/") ||
    value.startsWith("\\") ||
    isHomeRelativePath(value) ||
    value.includes("\0") ||
    win32.isAbsolute(value)
  ) {
    return value;
  }
  return undefined;
}

/**
 * Identify a lockfile node whose `version`, `resolved`, or link target names a
 * path outside the project root (issue #3816). A crafted package-lock.json
 * can use such values to point at arbitrary directories and to put traversal
 * strings into purls; a legitimate one uses them for sibling `file:` and
 * `npm link` dependencies.
 *
 * A path that is inside the project as written but reaches outside it through
 * a symbolic link on disk counts as outside.
 *
 * Arborist reports a link's `resolved` relative to the folder holding the
 * link, so links are judged by their absolute `realpath`. Other nodes carry
 * `resolved` already absolutised against the lockfile, and a path-valued
 * `version` is written relative to the lockfile, so the lockfile directory is
 * their only base.
 *
 * @param {Object} node Arborist node from the virtual tree
 * @param {string} projectRoot Directory the lockfile paths are relative to
 *
 * @returns {string|undefined} The offending path, relative to projectRoot when
 *   it was absolute, or undefined when the node stays inside.
 */
function findOutsideNpmNodePath(node, projectRoot) {
  const pathValues = [];
  if (node?.isLink) {
    if (typeof node.realpath === "string" && node.realpath) {
      pathValues.push(node.realpath);
    }
  } else {
    pathValues.push(lockfileValuePath(node?.resolved));
  }
  pathValues.push(lockfileValuePath(node?.version));
  for (const pathValue of pathValues) {
    if (pathValue === undefined) {
      continue;
    }
    // `~` expands to the home directory, which never sits inside the project,
    // and a Windows drive or UNC path read on POSIX names a foreign root.
    if (
      isHomeRelativePath(pathValue) ||
      (win32.isAbsolute(pathValue) && !isAbsolute(pathValue)) ||
      !isPathInsideProject(pathValue, projectRoot) ||
      isLinkedOutsideProject(pathValue, projectRoot)
    ) {
      return isAbsolute(pathValue)
        ? relative(projectRoot, pathValue)
        : pathValue;
    }
  }
  return undefined;
}

/**
 * Why the package.json of a directory must not be read: "outside" when it
 * resolves out of the scan root, "unreadable" when it is not a regular file, so
 * that reading it might never end. Undefined when it is absent or may be read.
 *
 * @param {string} dir Package directory
 * @param {string} scanRoot Directory being scanned
 * @returns {"outside"|"unreadable"|undefined} The reason
 */
function refusedManifest(dir, scanRoot) {
  const manifest = join(dir, "package.json");
  if (!safeExistsSync(manifest) || isScanFile(manifest, scanRoot)) {
    return undefined;
  }
  try {
    return statSync(manifest).isFile() ? "outside" : "unreadable";
  } catch {
    return "unreadable";
  }
}

/**
 * Directories whose package.json the virtual tree loader reads from disk: the
 * project root, link targets, workspace members and local packages.
 *
 * @param {string} lockDir Directory of the lock file
 * @param {Object} lockPackages The packages section of the lock file
 * @param {string} scanRoot Directory being scanned
 * @returns {{dirs: Set<string>, unsafeWorkspaces: boolean}} Absolute directory
 *   paths, and whether the root manifest declares member patterns that must not
 *   be searched, since they lead out of the scan or expand without bound
 */
function npmDiskManifestDirs(lockDir, lockPackages, scanRoot) {
  const dirs = new Set([lockDir]);
  let unsafeWorkspaces = false;
  for (const [location, entry] of Object.entries(lockPackages)) {
    if (entry?.link && typeof entry.resolved === "string") {
      dirs.add(resolve(lockDir, entry.resolved));
    } else if (location && !location.split("/").includes("node_modules")) {
      dirs.add(resolve(lockDir, location));
    }
  }
  if (!refusedManifest(lockDir, scanRoot)) {
    // Members the root manifest declares are read even when the lock file
    // does not list them.
    const declared = npmWorkspacePatterns(join(lockDir, "package.json"));
    const patterns = boundWorkspacePatterns(
      declared,
      "member",
      WORKSPACE_MEMBER_EXPANSION_BUDGET,
    );
    // Patterns written twice are searched once, so distinct ones are counted
    unsafeWorkspaces =
      patterns.length <
        new Set(declared.map((n) => stripTrailingSlashes(n) || n)).size ||
      (!followsExternalSymlinks() &&
        patterns.some((n) => globLeavesRoot(n, lockDir, scanRoot)));
    for (const pattern of unsafeWorkspaces ? [] : patterns) {
      for (const manifest of globSync(
        `${pattern}/package.json`,
        linkBoundedGlobOptions({
          absolute: true,
          cwd: lockDir,
          ignore: ["**/node_modules/**"],
        }),
      )) {
        dirs.add(dirname(manifest));
      }
    }
  }
  return { dirs, unsafeWorkspaces };
}

/**
 * The workspace member patterns a package.json declares, without the
 * exclusions.
 *
 * @param {string} packageJsonFile Path to the package.json file
 * @returns {string[]} Patterns
 */
function npmWorkspacePatterns(packageJsonFile) {
  try {
    const workspaces = JSON.parse(
      readFileSync(packageJsonFile, "utf8").replace(/^\uFEFF/, ""),
    )?.workspaces;
    const patterns = Array.isArray(workspaces)
      ? workspaces
      : workspaces?.packages;
    if (!Array.isArray(patterns)) {
      return [];
    }
    return patterns
      .filter((n) => typeof n === "string" && !n.startsWith("!"))
      .map((n) => n.replace(/^\.\//, ""));
  } catch {
    return [];
  }
}

/**
 * Whether an installed package.json below node_modules is not a regular file.
 * The actual tree loader reads all of them, so one such file would stall it.
 *
 * @param {string[]} projectDirs Directories whose node_modules are loaded
 * @param {string} scanRoot Directory being scanned
 * @returns {boolean} True when one is found
 */
function hasUnreadableInstalledManifest(projectDirs, scanRoot) {
  const pending = projectDirs.map((dir) => join(dir, "node_modules"));
  const seen = new Set();
  while (pending.length) {
    const nodeModules = pending.pop();
    let entries;
    try {
      const real = realpathSync(nodeModules);
      if (seen.has(real)) {
        continue;
      }
      seen.add(real);
      entries = readdirSync(nodeModules);
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.startsWith(".")) {
        continue;
      }
      const dir = join(nodeModules, entry);
      if (entry.startsWith("@")) {
        try {
          for (const name of readdirSync(dir)) {
            const scoped = join(dir, name);
            if (refusedManifest(scoped, scanRoot) === "unreadable") {
              return true;
            }
            pending.push(join(scoped, "node_modules"));
          }
        } catch {
          // not a directory
        }
        continue;
      }
      if (refusedManifest(dir, scanRoot) === "unreadable") {
        return true;
      }
      pending.push(join(dir, "node_modules"));
    }
  }
  return false;
}

/**
 * Reads the named lock file alone: package-lock.json without the yarn.lock
 * beside it, or npm-shrinkwrap.json, which has the same format and which
 * arborist stopped loading with npm 12. Projects still commit it.
 */
class SingleLockFile extends Shrinkwrap {
  lockfileName = "package-lock.json";

  get loadFiles() {
    return Promise.all([
      readFile(join(this.path, this.lockfileName), "utf8"),
      "",
    ]);
  }
}

/**
 * Load the virtual tree without letting arborist open a package.json or a
 * yarn.lock that is not a regular file. The root node is built here, from the
 * lock file when the root manifest is one of those, and links to such a target
 * are left out.
 *
 * @param {Arborist} arb Arborist instance for the lock file's directory
 * @param {string} lockDir Directory of the lock file
 * @param {Set<string>} unreadable Directories whose manifest must not be opened
 * @param {boolean} unsafeWorkspaces True when the member patterns of the root
 *   manifest must not be searched; the members are then those of the lock file
 * @param {string} lockfileName Name of the lock file read
 * @returns {Promise<object>} The virtual tree
 */
async function loadVirtualAvoiding(
  arb,
  lockDir,
  unreadable,
  unsafeWorkspaces,
  lockfileName,
) {
  const meta = new SingleLockFile({
    path: lockDir,
    resolveOptions: arb.options,
  });
  meta.lockfileName = lockfileName;
  await meta.load();
  if (!meta.loadedFromDisk) {
    throw new Error("loadVirtual requires existing package-lock.json file");
  }
  const packages = meta.data.packages || {};
  for (const [location, entry] of Object.entries(packages)) {
    if (entry?.link && unreadable.has(resolve(lockDir, entry.resolved || ""))) {
      delete packages[location];
    }
  }
  let pkg = { ...packages[""] };
  if (!unreadable.has(lockDir)) {
    try {
      pkg = JSON.parse(readFileSync(join(lockDir, "package.json"), "utf8"));
    } catch {
      // the lock file's own record of the root stands
    }
  }
  const root = new ArboristNode({
    legacyPeerDeps: arb.options.legacyPeerDeps,
    loadOverrides: true,
    path: lockDir,
    realpath: lockDir,
    pkg,
  });
  if (!unsafeWorkspaces && [...unreadable].every((dir) => dir === lockDir)) {
    await arb[Symbol.for("setWorkspaces")](root);
  }
  root.meta = meta;
  const tree = await arb.loadVirtual({ root });
  tree.assertRootOverrides();
  return tree;
}

/**
 * Replace what arborist read from manifests outside the scan root with what
 * the lock file records for the same package.
 *
 * @param {object} tree Arborist tree
 * @param {Object} lockPackages The packages section of the lock file
 * @param {Function} isOutside Whether a package directory was read from outside
 * @param {boolean} fromDisk True for a tree read from node_modules, where a
 *   package the lock file does not list is left out altogether
 * @returns {Set<object>} Nodes to leave out of the BOM
 */
function replaceOutsideManifests(tree, lockPackages, isOutside, fromDisk) {
  const omitted = new Set();
  const handled = new Set();
  const nodes = [...(tree.inventory?.values() || [])].sort(
    (a, b) => Number(Boolean(b.isLink)) - Number(Boolean(a.isLink)),
  );
  for (const node of nodes) {
    const target = node.isLink ? node.target : node;
    if (!target?.path || handled.has(target) || !isOutside(target)) {
      continue;
    }
    handled.add(target);
    let entry = lockPackages[node.location];
    if (entry?.link) {
      entry = lockPackages[entry.resolved];
    }
    entry = entry || lockPackages[target.location];
    // A tree loaded from a path that goes through a link is a link to the root
    if (node === tree) {
      target.package = { ...entry };
      continue;
    }
    target.package = { ...entry, name: entry?.name || node.name };
    // A link holds its own reference to the manifest of its target
    for (const linkNode of target.linksIn || []) {
      linkNode.package = target.package;
    }
    if (!entry && fromDisk) {
      omitted.add(node).add(target);
    }
  }
  return omitted;
}

/**
 * Parse nodejs package lock file
 *
 * @param {string} pkgLockFile package-lock.json file
 * @param {object} options Command line options
 * @param {string} [options.scanRoot] Directory being scanned. Files that
 *   resolve outside it are not read; the lock file's directory (or
 *   options.projectRoot) when not given
 */
export async function parsePkgLock(pkgLockFile, options = {}) {
  let pkgList = [];
  let dependenciesList = [];
  if (!options) {
    options = {};
  }
  const scanRoot = resolve(
    options.scanRoot || options.projectRoot || dirname(pkgLockFile),
  );
  const npmrcConfig = loadNpmrcConfig(
    options.projectRoot || dirname(pkgLockFile),
    scanRoot,
  );
  const pkgSpecVersionCache = {};
  let omittedOutsideNodes = new Set();
  // Nodes whose lockfile paths point outside the project (issue #3816),
  // reported once per lockfile after the walk instead of once per entry. In
  // secure mode they are omitted together with the edges into them; otherwise
  // they are kept, since sibling `file:` and `npm link` dependencies are
  // legitimate.
  const outsidePathEntries = [];
  const outsidePathByNode = new Map();
  const projectRoot = dirname(resolve(pkgLockFile));
  const lockfileName =
    basename(pkgLockFile) === "npm-shrinkwrap.json"
      ? "npm-shrinkwrap.json"
      : "package-lock.json";
  const outsideNpmNodePath = (node, rootNode) => {
    if (!node || node === rootNode) {
      return undefined;
    }
    if (!outsidePathByNode.has(node)) {
      const value = findOutsideNpmNodePath(node, projectRoot);
      outsidePathByNode.set(node, value);
      if (value) {
        outsidePathEntries.push({
          name: node.packageName || node.name || node.location,
          value,
        });
      }
    }
    return outsidePathByNode.get(node);
  };
  // Every node is checked, so the default mode can still report what it kept.
  const isOmittedNpmNode = (node, rootNode) =>
    omittedOutsideNodes.has(node) ||
    (Boolean(outsideNpmNodePath(node, rootNode)) && isSecureMode);
  if (!safeExistsSync(pkgLockFile)) {
    return {
      pkgList,
      dependenciesList,
    };
  }

  const parseArboristNode = (
    node,
    rootNode,
    parentRef = null,
    visited = new Set(),
    pkgSpecVersionCache = {},
    options = {},
  ) => {
    if (visited.has(node)) {
      return { pkgList: [], dependenciesList: [] };
    }
    visited.add(node);
    // A dependency whose lockfile paths point outside the project is omitted
    // in secure mode (issue #3816).
    if (isOmittedNpmNode(node, rootNode)) {
      return { pkgList: [], dependenciesList: [] };
    }
    let pkgList = [];
    let dependenciesList = [];

    // Create the package entry. The cut is made at a whole path segment so
    // that a directory whose name merely starts with node_modules keeps its
    // lock file, which is the base for internal:LocalNodeModulesPath.
    const srcFilePath = node.path.includes(`${_sep}node_modules${_sep}`)
      ? node.path.split(`${_sep}node_modules${_sep}`)[0]
      : node.path;
    const isDevelopmentNode = node.dev === true || node.devOptional === true;
    const scope =
      isDevelopmentNode || node.optional === true ? "optional" : undefined;
    const integrity = node.integrity ? node.integrity : undefined;
    const { nodePackage, diskPkg, packageJsonPath } = hydrateNpmNodePackage(
      node,
      options,
      scanRoot,
    );

    let pkg;
    let purlString;
    // The license the installed package.json declares, for a package whose
    // lockfile entry carries none (see the spoofing check below).
    let installedManifestLicense;
    const author = nodePackage.author;
    const authorString =
      author instanceof Object
        ? `${author.name}${author.email ? ` <${author.email}>` : ""}${
            author.url ? ` (${author.url})` : ""
          }`
        : author;
    if (node === rootNode) {
      const projectGroup = options.projectGroup;
      // A package.json without a name still installs, so the root of a deep
      // tree can lack one: name the root component after its directory, the
      // way the scans without node_modules already do, rather than fail to
      // build its purl (issue 4440). A tree rooted at a file-system root has
      // no directory name either, and neither has the --project-name the CLI
      // derives from it.
      const projectName =
        ("project-name" in options && options.projectName) ||
        node.packageName ||
        basename(node.path || "") ||
        node.name ||
        UNNAMED_NPM_PROJECT;
      const projectVersion = options.projectVersion || node.version;
      // A package.json need not declare a version, and npm installs without
      // one, so the root of a lockfile can reach here with none. A purl carries
      // no version rather than an empty one.
      purlString = (
        projectGroup
          ? build({
              type: "npm",
              namespace: projectGroup,
              name: projectName,
              version: projectVersion || null,
            })
          : npmPurl(projectName, projectVersion)
      ).replace(/%2F/g, "/");
      pkg = {
        author: authorString,
        group: options.projectGroup || "",
        name: projectName,
        version: options.projectVersion || node.version,
        type: "application",
        purl: purlString,
        "bom-ref": decodeURIComponent(purlString),
        properties: [],
      };
      if (lockfilePackageExtensionsHash) {
        pkg.properties.push({
          name: "cdx:npm:packageExtensionsHash",
          value: lockfilePackageExtensionsHash,
        });
      }
      if (extensionFile) {
        pkg.properties.push({
          name: "cdx:npm:extensionHash",
          value: extensionFile.hash,
        });
        pkg.properties.push({
          name: "cdx:npm:extensionFormat",
          value: extensionFile.format,
        });
      }
      if (extensionAppliedStatus !== null) {
        pkg.properties.push({
          name: "cdx:npm:extensionApplied",
          value: extensionAppliedStatus,
        });
      }
      if (noPackageExtensions && isDeep) {
        pkg.properties.push({
          name: "cdx:npm:packageExtensionsDisabled",
          value: "true",
        });
      }
    } else {
      // A package.json without a name installs as a file: or workspace
      // dependency too, and arborist then has no packageName for it: such a
      // package goes by the name its folder has in the tree, which is also
      // the name the edges into it carry (issue 4440).
      const packageName =
        node.packageName || node.name || basename(node.path || "");
      let namespace = "";
      let name = packageName;
      if (packageName.startsWith("@")) {
        const slashIndex = packageName.indexOf("/");
        if (slashIndex > 0) {
          namespace = packageName.substring(0, slashIndex);
          name = packageName.substring(slashIndex + 1);
        }
      }
      let qualifiers = null;
      let extRefs = [];
      const isGitDep =
        node.resolved &&
        (node.resolved.startsWith("git+") ||
          node.resolved.startsWith("git://") ||
          node.resolved.startsWith("ssh://") ||
          node.resolved.startsWith("git@"));
      if (isGitDep) {
        qualifiers = buildNpmGitPurlQualifiers(
          node.resolved,
          namespace,
          npmrcConfig,
        );
        const gitIntakeRefs = buildNpmGitDistributionIntakeRefs(
          namespace,
          name,
          node.version,
          npmrcConfig,
        );
        if (gitIntakeRefs) {
          extRefs = extRefs.concat(gitIntakeRefs);
        }
      }
      purlString = build({
        type: "npm",
        namespace: namespace || null,
        name: name,
        version: node.version || null,
        qualifiers: qualifiers || null,
      });
      const pkgLockFile = join(srcFilePath.replace("/", _sep), lockfileName);
      pkg = {
        group: namespace,
        name: name,
        version: node.version,
        author: authorString,
        scope: scope,
        _integrity: integrity,
        externalReferences: extRefs,
        properties: [
          {
            name: "internal:SrcFile",
            value: pkgLockFile,
          },
        ],
        evidence: {
          identity: {
            field: "purl",
            confidence: 1,
            methods: [
              {
                technique: "manifest-analysis",
                confidence: 1,
                value: pkgLockFile,
              },
            ],
          },
        },
        type: parentRef ? "npm" : "application",
        purl: purlString,
        "bom-ref": decodeURIComponent(purlString),
      };
      if (isDevelopmentNode) {
        setNpmDevelopmentProperty(pkg);
      }
      if (node.optional === true) {
        setNpmOptionalProperty(pkg);
      }
      if (node.peer === true) {
        setNpmPeerProperty(pkg);
      }
      if (node.resolved) {
        if (node.resolved.startsWith("file:")) {
          pkg.properties.push({
            name: "cdx:npm:resolvedPath",
            value: node.realpath
              ? relative(dirname(pkgLockFile), node.realpath)
              : relative(
                  dirname(pkgLockFile),
                  resolve(node.resolved.replace("file:", "")),
                ),
          });
        } else {
          // A private registry URL can carry a password or a token.
          const resolvedUrl = sanitizeBomReferenceUrl(node.resolved);
          pkg.properties.push({
            name: "internal:ResolvedUrl",
            value: resolvedUrl,
          });
          pkg.externalReferences.push({
            type: "distribution",
            url: resolvedUrl,
          });
        }
      }
      // The location is the install directory relative to the lock file's
      // directory, and --deep reads the manifest there. A lock key written
      // with backslashes keeps a single-name path but gets a location that
      // leaves the project or is absolute, so such a location is not kept.
      if (
        node.location &&
        !isAbsolute(node.location) &&
        !win32.isAbsolute(node.location) &&
        isPathInsideProject(node.location, projectRoot)
      ) {
        pkg.properties.push({
          name: "internal:LocalNodeModulesPath",
          value: node.location,
        });
      }
      if (node?.installLinks) {
        pkg.properties.push({
          name: "cdx:npm:installLinks",
          value: "true",
        });
      }
      // node.binPaths builds one absolute path per bin on every read, each
      // below the node_modules/.bin of the parent. The list is sized before
      // the getter is read, and one out of proportion is left out:
      // cdx:npm:bin below still names the commands.
      const nodeBin = node?.package?.bin;
      const nodeBinCount = !nodeBin
        ? 0
        : typeof nodeBin === "string"
          ? 1
          : Object.keys(nodeBin).length;
      // What the paths keep of the parent's directory once they are made
      // relative to srcFilePath.
      const binDirLength = node?.parent
        ? node.parent.path.length - srcFilePath.length
        : 0;
      const binPaths =
        nodeBinCount * binDirLength <= MAX_NPM_BIN_PATHS_PREFIX_LENGTH
          ? node.binPaths
          : undefined;
      if (binPaths?.length) {
        // Absolute bin paths would leak the generating machine's home
        // directory into the SBOM and differ between checkouts, so they are
        // emitted relative to the project root the package was resolved from,
        // with forward slashes on every platform (issue 4467).
        pkg.properties.push({
          name: "cdx:npm:binPaths",
          value: binPaths
            .map((binPath) =>
              relative(srcFilePath, binPath).split(_sep).join("/"),
            )
            .join(", "),
        });
      }
      if (nodePackage?.bin) {
        const binValue =
          typeof nodePackage.bin === "object"
            ? Object.keys(nodePackage.bin).join(", ")
            : nodePackage.bin;
        pkg.properties.push({
          name: "cdx:npm:bin",
          value: binValue,
        });
        pkg.properties.push({
          name: "cdx:npm:has_binary",
          value: "true",
        });
      }
      if (node?.hasInstallScript) {
        pkg.properties.push({
          name: "cdx:npm:hasInstallScript",
          value: "true",
        });
      }
      if (node?.isLink) {
        pkg.properties.push({
          name: "cdx:npm:isLink",
          value: "true",
        });
      }
      const npmManifestSources = collectNpmManifestSources(node);
      if (npmManifestSources.length) {
        addComponentProperty(
          pkg,
          "cdx:npm:manifestSourceType",
          npmManifestSources
            .map((manifestSource) => manifestSource.type)
            .join(","),
        );
        addComponentProperty(
          pkg,
          "cdx:npm:manifestSource",
          npmManifestSources
            .map((manifestSource) => manifestSource.value)
            .join(","),
        );
      }
      // This getter method could fail with errors at times.
      // Example Error: Invalid tag name "^>=6.0.0" of package "^>=6.0.0": Tags may not have any characters that encodeURIComponent encodes.
      try {
        if (!node?.isRegistryDependency) {
          pkg.properties.push({
            name: "cdx:npm:isRegistryDependency",
            value: "false",
          });
        }
      } catch (_err) {
        // ignore
      }
      if (node?.isWorkspace) {
        pkg.properties.push({
          name: "cdx:npm:isWorkspace",
          value: "true",
        });
      }
      // Detect version spoofing by comparing the version in the lockfile with the version in package.json
      if (packageJsonPath && isScanFile(packageJsonPath, scanRoot)) {
        try {
          const onDiskPkg =
            diskPkg || JSON.parse(readFileSync(packageJsonPath, "utf8"));
          // A package that declares no name on disk and none in the lockfile
          // (a nameless file: dependency) disagrees with nothing.
          if (
            (onDiskPkg.name || node.packageName) &&
            onDiskPkg.name !== node.packageName
          ) {
            reportMessage(
              "CDX1308",
              { name: packageName },
              {
                ecosystem: "js",
                subject: `${packageName}: the lock file says ${node.packageName}, the disk says ${onDiskPkg.name}`,
              },
            );
            if (onDiskPkg.name) {
              pkg.properties.push({
                name: "cdx:npm:nameMismatchError",
                value: `${onDiskPkg.name} used instead of ${node.packageName}`,
              });
            }
          }
          if (
            (onDiskPkg.version || node.version) &&
            onDiskPkg.version !== node.version
          ) {
            reportMessage(
              "CDX1308",
              { name: packageName },
              {
                ecosystem: "js",
                subject: `${packageName}: the lock file says version ${node.version}, the disk says ${onDiskPkg.version}`,
              },
            );
            if (onDiskPkg.version) {
              pkg.properties.push({
                name: "cdx:npm:versionMismatchError",
                value: `${onDiskPkg.version} used instead of ${node.version}`,
              });
            }
          }
          // npm records only the modern `license` field in the lockfile, so a
          // package that declares the legacy `licenses` array (issue 4466) has
          // no license in the tree loaded from it. The installed manifest is
          // then the only local declaration, and only when it is the package
          // the lockfile describes.
          if (
            onDiskPkg.name === node.packageName &&
            onDiskPkg.version === node.version
          ) {
            installedManifestLicense = resolveNpmLicense(onDiskPkg);
          }
        } catch (_err) {
          // ignore
        }
      }
      if (node?.inBundle) {
        pkg.properties.push({
          name: "cdx:npm:inBundle",
          value: "true",
        });
      }
      if (node?.inDepBundle) {
        pkg.properties.push({
          name: "cdx:npm:inDepBundle",
          value: "true",
        });
      }
      const packageExtensionsAppliedList = formatExtensionAppliedList(
        node.packageExtensionsApplied,
      );
      if (packageExtensionsAppliedList) {
        pkg.properties.push({
          name: "cdx:npm:packageExtensionsApplied",
          value: packageExtensionsAppliedList,
        });
      }
      const npmExtensionAppliedList = formatExtensionAppliedList(
        node.npmExtensionApplied,
      );
      if (npmExtensionAppliedList) {
        pkg.properties.push({
          name: "cdx:npm:extensionFieldsApplied",
          value: npmExtensionAppliedList,
        });
      }
      if (nodePackage?.repository?.url) {
        pkg.externalReferences.push({
          type: "vcs",
          url: nodePackage.repository.url,
        });
      }
      if (nodePackage?.bugs?.url) {
        pkg.externalReferences.push({
          type: "issue-tracker",
          url: nodePackage.bugs.url,
        });
      }
      if (nodePackage?.keywords?.length) {
        pkg.tags = Array.isArray(nodePackage.keywords)
          ? nodePackage.keywords.sort()
          : nodePackage.keywords.split(",");
      }
      if (nodePackage?.description) {
        pkg.description = nodePackage.description;
      }
    }
    const npmLicense =
      resolveNpmLicense(nodePackage) || installedManifestLicense;
    if (npmLicense) {
      // License will be overridden if shouldFetchLicense() is enabled
      pkg.license = npmLicense;
    }
    const deprecatedMessage = nodePackage?.deprecated;
    if (deprecatedMessage) {
      pkg.properties.push({
        name: "cdx:npm:deprecated",
        value: deprecatedMessage,
      });
    }
    if (!pkg.properties.length) {
      delete pkg.properties;
    }
    pkgList.push(pkg);
    // retrieve workspace node pkglists
    const workspaceDependsOn = [];
    if (node.fsChildren && node.fsChildren.size > 0) {
      for (const workspaceNode of node.fsChildren) {
        if (isOmittedNpmNode(workspaceNode, rootNode)) {
          continue;
        }
        const {
          pkgList: childPkgList,
          dependenciesList: childDependenciesList,
        } = parseArboristNode(
          workspaceNode,
          rootNode,
          purlString,
          visited,
          pkgSpecVersionCache,
          options,
        );
        pkgList = pkgList.concat(childPkgList);
        dependenciesList = dependenciesList.concat(childDependenciesList);
        let depWorkspacePurlString = decodeURIComponent(
          new Purl({
            type: "npm",
            namespace: "" || null,
            name: workspaceNode.name,
            version: workspaceNode.version || null,
          })
            .toString()
            .replace(/%2F/g, "/"),
        );
        let purlStringFromPkgid;
        if (workspaceNode.pkgid) {
          purlStringFromPkgid = `pkg:npm/${workspaceNode.pkgid.replace(`${workspaceNode.name}@npm:`, "")}`;
        }
        if (
          purlStringFromPkgid &&
          purlStringFromPkgid !== depWorkspacePurlString
        ) {
          if (DEBUG_MODE) {
            console.log(
              `Internal warning: Got two different refs for this workspace node: ${depWorkspacePurlString} and ${purlStringFromPkgid}. Assuming the bom-ref as ${purlStringFromPkgid} based on pkgid.`,
            );
          }
          depWorkspacePurlString = purlStringFromPkgid;
        }
        if (decodeURIComponent(purlString) !== depWorkspacePurlString) {
          workspaceDependsOn.push(depWorkspacePurlString);
        }
      }
    }

    // this handles the case when a node has ["dependencies"] key in a package-lock.json
    // for a node. We exclude the root node because it's already been handled
    // If the node has "requires", we don't have to track the "dependencies"
    const childrenDependsOn = [];
    if (node !== rootNode && !node.edgesOut.size) {
      for (const child of node.children) {
        const childNode = child[1];
        if (isOmittedNpmNode(childNode, rootNode)) {
          continue;
        }
        const {
          pkgList: childPkgList,
          dependenciesList: childDependenciesList,
        } = parseArboristNode(
          childNode,
          rootNode,
          decodeURIComponent(purlString),
          visited,
          pkgSpecVersionCache,
          options,
        );
        pkgList = pkgList.concat(childPkgList);
        dependenciesList = dependenciesList.concat(childDependenciesList);
        const depChildString = decodeURIComponent(
          new Purl({
            type: "npm",
            namespace: "" || null,
            name: childNode.name,
            version: childNode.version || null,
          })
            .toString()
            .replace(/%2F/g, "/"),
        );
        if (decodeURIComponent(purlString) !== depChildString) {
          childrenDependsOn.push(depChildString);
        }
      }
    }

    // this handles the case when a node has a ["requires"] key
    const pkgDependsOn = [];
    for (const edge of node.edgesOut.values()) {
      if (isOmittedNpmNode(edge.to, rootNode)) {
        continue;
      }
      let targetVersion;
      let targetName;
      let foundMatch = false;
      // This cache is required to help us down the line.
      if (edge?.to?.version && edge?.spec) {
        pkgSpecVersionCache[`${edge.name}-${edge.spec}`] = edge.to.version;
      }
      // if the edge doesn't have an integrity, it's likely a peer dependency
      // which isn't installed
      // Bug #795. At times, npm loses the integrity node completely and such packages are getting missed out
      // To keep things safe, we include these packages.
      let edgeToIntegrityOrLocation = edge.to ? edge.to.integrity : undefined;
      // Fallback to location based lookups when integrity is missing
      if (!edgeToIntegrityOrLocation && edge.to && edge.to.location) {
        edgeToIntegrityOrLocation = edge.to.location;
      }
      if (!edgeToIntegrityOrLocation) {
        // This hack is required to fix the package name
        targetName = edge.name.replace(/-cjs$/, "");
        foundMatch = false;
      } else {
        // the edges don't actually contain a version, so we need to search the root node
        // children to find the correct version. we check the node children first, then
        // we check the root node children
        for (const child of node.children) {
          if (edgeToIntegrityOrLocation) {
            if (
              child[1].integrity === edgeToIntegrityOrLocation ||
              child[1].location === edgeToIntegrityOrLocation
            ) {
              targetName = child[0].replace(/node_modules\//g, "");
              // The package name could be different from the targetName retrieved
              // Eg: "string-width-cjs": "npm:string-width@^4.2.0",
              if (child[1].packageName && child[1].packageName !== targetName) {
                targetName = child[1].packageName;
              }
              targetVersion = child[1].version;
              foundMatch = true;
              break;
            }
          }
        }
      }
      if (!foundMatch) {
        for (const child of rootNode.children) {
          if (
            edgeToIntegrityOrLocation &&
            (child[1].integrity === edgeToIntegrityOrLocation ||
              child[1].location === edgeToIntegrityOrLocation)
          ) {
            targetName = child[0].replace(/node_modules\//g, "");
            targetVersion = child[1].version;
            // The package name could be different from the targetName retrieved
            // "string-width-cjs": "npm:string-width@^4.2.0",
            if (child[1].packageName && child[1].packageName !== targetName) {
              targetName = child[1].packageName;
            }
            break;
          }
        }
        if (!targetVersion || !targetName) {
          if (pkgSpecVersionCache[`${edge.name}-${edge.spec}`]) {
            targetVersion = pkgSpecVersionCache[`${edge.name}-${edge.spec}`];
            targetName = edge.name.replace(/-cjs$/, "");
          }
        }
      }

      // if we can't find the version of the edge, continue
      // it may be an optional peer dependency
      if (!targetVersion || !targetName) {
        if (
          DEBUG_MODE &&
          !options.deep &&
          !["optional", "peer", "peerOptional"].includes(edge?.type)
        ) {
          if (!targetVersion) {
            console.log(
              `Unable to determine the version for the dependency ${edge.name} from the path ${edge?.from?.path}. This is likely an edge case that is not handled.`,
              edge,
            );
          } else if (!targetName) {
            console.log(
              `Unable to determine the name for the dependency from the edge from the path ${edge?.from?.path}. This is likely an edge case that is not handled.`,
              edge,
            );
          }
        }
        // juice-shop
        // Lock files created with --legacy-peer-deps will have certain peer dependencies missing
        // This flags any non-missing peers
        if (DEBUG_MODE && edge?.type === "peer" && edge?.error !== "MISSING") {
          console.log(
            `Unable to determine the version for the dependency ${edge.name} from the path ${edge?.from?.path}. This is likely an edge case that is not handled.`,
            edge,
          );
        }
        continue;
      }
      const depPurlString = decodeURIComponent(
        npmPurl(targetName, targetVersion),
      );
      if (decodeURIComponent(purlString) !== depPurlString) {
        pkgDependsOn.push(depPurlString);
      }
      if (edge.to == null) {
        continue;
      }
      const { pkgList: childPkgList, dependenciesList: childDependenciesList } =
        parseArboristNode(
          edge.to,
          rootNode,
          decodeURIComponent(purlString),
          visited,
          pkgSpecVersionCache,
          options,
        );
      pkgList = pkgList.concat(childPkgList);
      dependenciesList = dependenciesList.concat(childDependenciesList);
    }
    dependenciesList.push({
      ref: decodeURIComponent(purlString),
      dependsOn: [
        ...new Set(
          workspaceDependsOn.concat(childrenDependsOn).concat(pkgDependsOn),
        ),
      ].sort(),
    });

    return { pkgList, dependenciesList };
  };

  let arb = new Arborist({
    path: path.dirname(pkgLockFile),
    // legacyPeerDeps=false enables npm >v3 package dependency resolution
    legacyPeerDeps: false,
  });
  let tree;
  let lockPackages = {};
  try {
    lockPackages =
      JSON.parse(readFileSync(pkgLockFile, "utf8").replace(/^\uFEFF/, ""))
        ?.packages || {};
  } catch {
    // arborist reports a lock file that does not parse
  }
  const { dirs: diskDirs, unsafeWorkspaces } = npmDiskManifestDirs(
    projectRoot,
    lockPackages,
    scanRoot,
  );
  const outsideDirs = new Set();
  const unreadableDirs = new Set();
  for (const dir of diskDirs) {
    const refused = refusedManifest(dir, scanRoot);
    if (refused === "outside") {
      outsideDirs.add(dir);
    } else if (refused) {
      unreadableDirs.add(dir);
    }
  }
  if (unsafeWorkspaces) {
    reportMessage(
      "CDX1310",
      {
        name: pkgLockFile,
        reason:
          "declared workspaces lead outside the scanned directory or expand to too many patterns",
      },
      { ecosystem: "js", subject: pkgLockFile },
    );
  }
  // Arborist opens these beside the lock file by name, whatever they are.
  const isRefusedFile = (file) =>
    safeExistsSync(join(projectRoot, file)) &&
    !isScanFile(join(projectRoot, file), scanRoot);
  const refusedYarnLock = isRefusedFile("yarn.lock");
  const refusedLockFile = refusedYarnLock
    ? "yarn.lock"
    : isRefusedFile("node_modules/.package-lock.json") &&
      "node_modules/.package-lock.json";
  const stallsActualTree =
    Boolean(options.deep) &&
    (unreadableDirs.size > 0 ||
      Boolean(refusedLockFile) ||
      hasUnreadableInstalledManifest([...diskDirs], scanRoot));
  if (unreadableDirs.size || stallsActualTree) {
    reportMessage(
      "CDX1113",
      {
        file: join(
          dirname(pkgLockFile),
          (!unreadableDirs.size && refusedLockFile) || "package.json",
        ),
      },
      { ecosystem: "js", subject: pkgLockFile },
    );
    recordDegradation("js.lockfile-unsafe-path", {
      ecosystem: "npm",
      tool: "npm",
      impact: "transitive-deps",
      path: pkgLockFile,
      detail:
        "A package.json or lock file of the project is not a regular file inside it, so the dependency tree was built from the lock file without it.",
    });
  }
  const loadVirtualTree = () =>
    unreadableDirs.size ||
    unsafeWorkspaces ||
    refusedYarnLock ||
    lockfileName === "npm-shrinkwrap.json"
      ? loadVirtualAvoiding(
          arb,
          projectRoot,
          unreadableDirs,
          unsafeWorkspaces,
          lockfileName,
        )
      : arb.loadVirtual();
  let fromDisk = false;
  try {
    const rootNodeModulesDir = join(path.dirname(pkgLockFile), "node_modules");
    if (safeExistsSync(rootNodeModulesDir)) {
      if (options.deep && !stallsActualTree && !unsafeWorkspaces) {
        console.log(
          `Constructing the actual dependency hierarchy from ${rootNodeModulesDir}.`,
        );
        tree = await arb.loadActual();
        fromDisk = true;
      } else {
        if (DEBUG_MODE) {
          console.log(
            "Constructing virtual dependency tree based on the lock file. Pass --deep argument to construct the actual dependency tree from disk.",
          );
        }
        tree = await loadVirtualTree();
      }
    } else {
      tree = await loadVirtualTree();
    }
  } catch (e) {
    recordDegradation("js.lockfile-version", {
      ecosystem: "npm",
      tool: "npm",
      impact: "transitive-deps",
      path: pkgLockFile,
      detail:
        "The package-lock.json could not be parsed with the current npm dependency-resolution semantics, so the legacy parser is used instead.",
    });
    console.log(
      `Unable to parse ${pkgLockFile} without legacy peer dependencies. Retrying ...`,
    );
    if (DEBUG_MODE) {
      console.log(e);
    }
    try {
      arb = new Arborist({
        path: path.dirname(pkgLockFile),
        legacyPeerDeps: true,
      });
      tree = await loadVirtualTree();
    } catch (e) {
      recordDegradation("js.lockfile-version", {
        ecosystem: "npm",
        tool: "npm",
        kind: "evidence.degraded",
        impact: "transitive-deps",
        path: pkgLockFile,
        detail:
          "The package-lock.json could not be parsed in either npm resolution mode, so the resulting SBOM is incomplete.",
      });
      reportMessage(
        "CDX1306",
        { file: pkgLockFile },
        { ecosystem: "js", subject: pkgLockFile },
      );
      if (DEBUG_MODE) {
        console.log(e);
      }
      return { pkgList, dependenciesList };
    }
  }
  if (!tree) {
    return { pkgList, dependenciesList };
  }

  omittedOutsideNodes = replaceOutsideManifests(
    tree,
    lockPackages,
    fromDisk
      ? (node) =>
          refusedManifest(node.realpath || node.path, scanRoot) === "outside"
      : (node) => outsideDirs.has(node.path),
    fromDisk,
  );

  const isDeep = Boolean(options.deep);
  const noPackageExtensions = options.packageExtensions === false;
  const lockfilePackageExtensionsHash =
    tree.meta?.packageExtensionsHash || null;
  const lockfileNpmExtensionHash = tree.meta?.npmExtensionHash || null;

  let extensionFile = null;
  try {
    extensionFile = detectRootNpmExtension(tree.realpath, scanRoot);
  } catch (e) {
    if (DEBUG_MODE) {
      console.log(`Failed to inspect .npm-extension: ${e.message}`);
    }
  }

  // Whether the repairs the root .npm-extension defines are reflected in this
  // BOM. null when no extension file is present, so an absent property always
  // means "no extension", never "we did not look".
  //
  // The lockfile is the only source for those repairs, since cdxgen never
  // executes the file. A lockfile written against the same file bytes carries
  // the repaired dependency fields, whichever load path built the tree:
  // loadVirtual reads them directly, loadActual overlays them onto the
  // manifests found on disk. So the hash comparison, not the load path, decides
  // the status.
  let extensionAppliedStatus = null;
  if (extensionFile) {
    if (extensionFile.duplicate) {
      console.warn(
        "WARNING: Found both .npm-extension.mjs and .npm-extension.cjs at the project root. Using the .mjs file.",
      );
    }
    if (!lockfileNpmExtensionHash) {
      extensionAppliedStatus = "false";
      reportMessage("CDX1311", {}, { ecosystem: "js", subject: pkgLockFile });
    } else if (extensionFile.hash !== lockfileNpmExtensionHash) {
      extensionAppliedStatus = "unverified";
      reportMessage("CDX1315", {}, { ecosystem: "js", subject: pkgLockFile });
    } else {
      if (isDeep) {
        applyNpmExtensionOverlay(tree);
      }
      extensionAppliedStatus = "true";
    }
  }

  if (noPackageExtensions && isDeep) {
    undoPackageExtensions(tree, scanRoot);
  }

  ({ pkgList, dependenciesList } = parseArboristNode(
    tree,
    tree,
    null,
    new Set(),
    pkgSpecVersionCache,
    options,
  ));
  reconcileNpmRuntimeCopies(pkgList);

  if (outsidePathEntries.length) {
    const first = outsidePathEntries[0];
    if (isSecureMode) {
      reportMessage(
        "CDX1316",
        { count: outsidePathEntries.length },
        {
          ecosystem: "js",
          subject: `${pkgLockFile}: first entry "${first.name}" (${first.value})`,
        },
      );
      recordDegradation("js.lockfile-unsafe-path", {
        ecosystem: "npm",
        tool: "npm",
        impact: "transitive-deps",
        path: pkgLockFile,
        detail: `The lockfile carries ${outsidePathEntries.length} entries with file or link paths outside the project root; secure mode omits them.`,
      });
    } else {
      reportMessage(
        "CDX1317",
        { count: outsidePathEntries.length },
        {
          ecosystem: "js",
          subject: `${pkgLockFile}: first entry "${first.name}" (${first.value})`,
        },
      );
    }
  }

  if (shouldFetchPackageMetadata() && pkgList?.length) {
    if (DEBUG_MODE) {
      console.log(
        `About to fetch npm registry metadata for ${pkgList.length} packages in parsePkgLock`,
      );
    }
    pkgList = await getNpmMetadata(pkgList, undefined, { npmrcConfig });
    return { pkgList, dependenciesList };
  }
  return {
    pkgList,
    dependenciesList,
  };
}

/**
 * Given a lock file this method would return an Object with the identity as the key and parsed name and value
 * eg: "@actions/core@^1.2.6", "@actions/core@^1.6.0":
 *        version "1.6.0"
 * would result in two entries
 *
 * @param {string} lockData Yarn Lockfile data
 */
export function yarnLockToIdentMap(lockData) {
  const identMap = {};
  let currentIdents = [];
  lockData.split("\n").forEach((l) => {
    l = l.replaceAll("\r", "");
    if (l === "\n" || !l.length || l.startsWith("#")) {
      return;
    }
    // "@actions/core@^1.2.6", "@actions/core@^1.6.0":
    if (!l.startsWith(" ") && l.trim().length > 0) {
      const tmpA = l.replace(/["']/g, "").split(", ");
      if (tmpA?.length) {
        for (let s of tmpA) {
          if (!s.startsWith("__")) {
            if (s.endsWith(":")) {
              s = s.substring(0, s.length - 1);
            }
            // Non-strict mode parsing
            const ident = _splitYarnIdent(s);
            if (!ident) {
              continue;
            }
            let { group, name, range } = ident;
            if (group) {
              group = `${group}/`;
            }
            // "lru-cache@npm:^6.0.0":
            // "string-width-cjs@npm:string-width@^4.2.0":
            // Here range can be
            // - npm:^6.0.0
            // - npm:@types/ioredis@^4.28.10
            // - npm:strip-ansi@^6.0.1
            // - npm:@example/left-lib
            // See test cases with yarn3.lock and yarn6.lock
            if (range?.startsWith("npm:")) {
              // The target of an npm: alias is `name[@range]`, so split at the
              // last "@" beyond index 0 and a scope is never mistaken for a
              // version separator. A bare scoped target names a package with
              // no version; "*" is the placeholder the version lookup uses for
              // such targets. A bare unscoped target is a tag or range of the
              // declared package ("npm:latest"), never an alias.
              const spec = range.slice("npm:".length);
              const sepIdx = spec.lastIndexOf("@");
              if (sepIdx > 0) {
                range = spec.slice(sepIdx + 1);
              } else if (spec.startsWith("@")) {
                range = "*";
              } else {
                range = spec;
              }
              if (
                !l.includes(" ") &&
                l.includes("@npm:") &&
                l.match(/@/g).length === 2
              ) {
                const newName = l
                  .split("@npm:")
                  .pop()
                  .replace(`@${range}`, "")
                  .replace(/[:"']/g, "");
                if (
                  !newName.startsWith("*") &&
                  !newName.includes(range) &&
                  newName.length > name.length
                ) {
                  name = newName;
                }
              }
            }
            currentIdents.push(`${group || ""}${name}|${range}`);
          }
        }
      }
    } else if (
      (l.startsWith("  version") || l.startsWith('  "version')) &&
      currentIdents.length
    ) {
      const tmpA = l.replace(/"/g, "").split(" ");
      const version = tmpA[tmpA.length - 1].trim();
      for (const id of currentIdents) {
        identMap[id] = version;
      }
      currentIdents = [];
    }
  });
  return identMap;
}

/**
 * Split one `<name>@<range>` key of a lock entry, with the scope handled
 * first: `@scope/name@range` -> group "@scope", name "name", range "range".
 * The name is everything up to the first "@" that is not the leading scope
 * marker and must not contain "/"; a trailing "@" stays in the name. Plain
 * string splitting keeps the cost linear in the key length, whatever
 * characters the key holds.
 *
 * @param {string} s Lock entry key without the surrounding quotes and colon
 * @returns {{group: string|undefined, name: string, range: string|undefined}|undefined}
 */
function _splitYarnIdent(s) {
  if (s.startsWith("@")) {
    const slashIdx = s.indexOf("/");
    if (slashIdx > 1) {
      const ident = _splitYarnNameRange(s.slice(slashIdx + 1));
      if (ident) {
        return { group: s.slice(0, slashIdx), ...ident };
      }
    }
  }
  const ident = _splitYarnNameRange(s);
  return ident ? { group: undefined, ...ident } : undefined;
}

function _splitYarnNameRange(s) {
  const sepIdx = s.indexOf("@", 1);
  let name = s;
  let range;
  // An "@" needs a non-empty range after it to count as the separator
  if (sepIdx > 0 && sepIdx < s.length - 1) {
    name = s.slice(0, sepIdx);
    range = s.slice(sepIdx + 1);
  }
  if (!name.length || name.includes("/")) {
    return undefined;
  }
  return { name, range };
}

function _parseYarnLine(l) {
  let name = "";
  let group = "";
  let fullName;
  // A yarn lock key is `<name>@<descriptor>`. The first "@" that is not the
  // leading scope marker separates the package name from its descriptor:
  //   asap@~2.0.3                       -> name "asap"
  //   @babel/cli@7.10.1                 -> name "@babel/cli"
  //   lru-cache@npm:^6.0.0              -> name "lru-cache"
  //   react-is-18@npm:react-is@^18.3.1  -> npm alias, real name "react-is"
  //   lru-cache@patch:lru-cache@npm:... -> patch protocol, name "lru-cache"
  const sepIdx = l.startsWith("@") ? l.indexOf("@", 1) : l.indexOf("@");
  if (sepIdx > -1) {
    fullName = l.slice(0, sepIdx);
    const descriptor = l.slice(sepIdx + 1);
    // Only an npm: descriptor placed immediately after the name can alias to a
    // different real package. Other protocols (patch:, workspace:, file:, ...)
    // keep the original name; the "@npm:" nested inside a patch locator is not
    // an alias marker, so we must not treat it as one.
    if (descriptor.startsWith("npm:")) {
      const target = descriptor.slice("npm:".length);
      // An alias target is `name@range`; a plain version is just a `range`.
      // A leading "@" only marks a scoped package, so look for the separator
      // beyond it.
      const aliasSepIdx = target.startsWith("@")
        ? target.indexOf("@", 1)
        : target.indexOf("@");
      if (aliasSepIdx > -1) {
        // Aliased dependency: use the real package name from the target.
        fullName = target.slice(0, aliasSepIdx);
      } else if (target.startsWith("@")) {
        // A bare scoped target names a package with no version, so the alias
        // points at the target itself; a key line closes with ":".
        const bareName = target.endsWith(":") ? target.slice(0, -1) : target;
        if (bareName) {
          fullName = bareName;
        }
      }
    }
  }
  if (fullName) {
    const slashIdx = fullName.indexOf("/");
    if (slashIdx > -1) {
      group = fullName.slice(0, slashIdx);
      name = fullName.slice(slashIdx + 1);
    } else {
      name = fullName;
    }
  }
  return { group, name };
}

/**
 * Index purls by their text before the last "@", which for a workspace member
 * purl is everything before the version. The first purl in the list wins.
 *
 * @param {string[]} purls Purls in decoded or encoded form
 * @returns {Map<string, number>} Prefix to the index of the first purl with it
 */
function _indexPurlsByPrefix(purls = []) {
  const byPrefix = new Map();
  purls.forEach((purl, index) => {
    const versionSeparator =
      typeof purl === "string" ? purl.lastIndexOf("@") : -1;
    if (versionSeparator <= 0) {
      return;
    }
    const prefix = purl.slice(0, versionSeparator);
    if (!byPrefix.has(prefix)) {
      byPrefix.set(prefix, index);
    }
  });
  return byPrefix;
}

/**
 * Index a yarn.lock ident map by package name, so that resolving a dependency
 * the lock file has no exact key for looks the name up instead of walking
 * every lock key. The workspace members are indexed by name the first time
 * such a dependency names none of the lock keys.
 *
 * @param {Object} identMap Lock keys (`name|range`) and their resolved versions
 * @param {string[]} workspacePackages Workspace member purls
 * @returns {Object} Index for _resolveYarnDependencyBomRef()
 */
function _createYarnResolveIndex(identMap, workspacePackages = []) {
  const firstIdentKeys = new Map();
  let order = 0;
  for (const key of Object.keys(identMap)) {
    const separator = key.indexOf("|");
    const packageName = separator === -1 ? key : key.slice(0, separator);
    if (!firstIdentKeys.has(packageName)) {
      firstIdentKeys.set(packageName, { key, order });
    }
    order++;
  }
  return {
    identMap,
    firstIdentKeys,
    workspacePackages,
    workspacesByName: undefined,
  };
}

function _resolveYarnDependencyBomRef(packageName, versionRange, yarnIndex) {
  const { identMap, firstIdentKeys, workspacePackages } = yarnIndex;
  if (!packageName || !versionRange) {
    return undefined;
  }
  let packageNameToUse = packageName;
  let versionRangeToUse = versionRange;
  if (versionRange.startsWith("npm:")) {
    // The target of an npm: alias is `name[@range]`, so split at the last "@"
    // beyond index 0 and a scope is never mistaken for a version separator.
    const spec = versionRange.slice("npm:".length);
    const sepIdx = spec.lastIndexOf("@");
    if (sepIdx > 0) {
      packageNameToUse = spec.slice(0, sepIdx);
      versionRangeToUse = spec.slice(sepIdx + 1);
    } else if (spec.startsWith("@")) {
      // A bare scoped target names a package with no version; the version is
      // looked up from identMap below.
      packageNameToUse = spec;
      versionRangeToUse = "*";
    } else {
      // A bare unscoped target is a tag or range of the declared package
      // ("npm:latest"), never an alias.
      versionRangeToUse = spec;
    }
  }
  let resolvedVersion =
    identMap[`${packageName}|${versionRangeToUse}`] ||
    identMap[`${packageNameToUse}|${versionRangeToUse}`];
  if (!resolvedVersion) {
    // The first lock key, in file order, for either name.
    const byName = firstIdentKeys.get(packageName);
    const byTarget = firstIdentKeys.get(packageNameToUse);
    let firstKey = byName || byTarget;
    if (byName && byTarget && byTarget.order < byName.order) {
      firstKey = byTarget;
    }
    resolvedVersion = firstKey ? identMap[firstKey.key] : undefined;
  }
  if (!resolvedVersion && workspacePackages?.length) {
    if (!yarnIndex.workspacesByName) {
      yarnIndex.workspacesByName = indexNpmWorkspacesByName(workspacePackages);
    }
    const matchingWorkspace = yarnIndex.workspacesByName.get(packageNameToUse);
    if (matchingWorkspace) {
      // The workspace reference may be an escaped purl, so its version is read
      // through the purl parser rather than cut out of the string.
      resolvedVersion =
        parsePurlLoose(matchingWorkspace)?.version || resolvedVersion;
    }
  }
  return decodeURIComponent(
    npmPurl(packageNameToUse, resolvedVersion?.length ? resolvedVersion : null),
  );
}

function _collectYarnRootDependencyRefs(yarnLockFile, yarnIndex, scanRoot) {
  const rootRefs = _createYarnRootDependencyRefs();
  const packageJsonFile = join(dirname(yarnLockFile), "package.json");
  if (
    !(scanRoot
      ? isScanFile(packageJsonFile, scanRoot)
      : safeExistsSync(packageJsonFile))
  ) {
    return rootRefs;
  }
  let packageJson;
  try {
    packageJson = JSON.parse(readFileSync(packageJsonFile, "utf-8"));
  } catch {
    return rootRefs;
  }
  for (const dependencyType of Object.keys(rootRefs)) {
    for (const [packageName, versionRange] of Object.entries(
      packageJson[dependencyType] || {},
    )) {
      const bomRef = _resolveYarnDependencyBomRef(
        packageName,
        String(versionRange),
        yarnIndex,
      );
      if (bomRef) {
        rootRefs[dependencyType].add(bomRef);
      }
    }
  }
  return rootRefs;
}

function _createYarnRootDependencyRefs() {
  return {
    dependencies: new Set(),
    devDependencies: new Set(),
    optionalDependencies: new Set(),
    peerDependencies: new Set(),
  };
}

function _buildDependencyClosure(rootRefs, dependenciesMap) {
  const closure = new Set();
  const stack = [...rootRefs];
  while (stack.length) {
    const ref = stack.pop();
    if (!ref || closure.has(ref)) {
      continue;
    }
    closure.add(ref);
    for (const childRef of dependenciesMap[ref] || []) {
      stack.push(childRef);
    }
  }
  return closure;
}

function _markYarnDependencyScopeClosures(
  pkgList,
  dependenciesList,
  yarnRootRefs,
  yarnOptionalDependencyRefs,
) {
  const dependenciesMap = {};
  for (const dependency of dependenciesList || []) {
    if (!dependenciesMap[dependency.ref]) {
      dependenciesMap[dependency.ref] = [];
    }
    dependenciesMap[dependency.ref] = Array.from(
      new Set([
        ...dependenciesMap[dependency.ref],
        ...(dependency.dependsOn || []),
      ]),
    );
  }
  const runtimeClosure = _buildDependencyClosure(
    yarnRootRefs.dependencies,
    dependenciesMap,
  );
  const devClosure = _buildDependencyClosure(
    yarnRootRefs.devDependencies,
    dependenciesMap,
  );
  const optionalClosure = _buildDependencyClosure(
    new Set([
      ...yarnRootRefs.optionalDependencies,
      ...yarnOptionalDependencyRefs,
    ]),
    dependenciesMap,
  );
  const peerClosure = _buildDependencyClosure(
    yarnRootRefs.peerDependencies,
    dependenciesMap,
  );
  for (const pkg of pkgList) {
    const ref = pkg["bom-ref"];
    if (!ref) {
      continue;
    }
    if (
      optionalClosure.has(ref) &&
      (!runtimeClosure.has(ref) ||
        yarnRootRefs.optionalDependencies.has(ref) ||
        yarnOptionalDependencyRefs.has(ref))
    ) {
      pkg.scope = "optional";
      setNpmOptionalProperty(pkg);
    }
    if (peerClosure.has(ref) && !runtimeClosure.has(ref)) {
      pkg.scope = "optional";
      setNpmPeerProperty(pkg);
    }
    if (devClosure.has(ref) && !runtimeClosure.has(ref)) {
      pkg.scope = "optional";
      setNpmDevelopmentProperty(pkg);
    }
  }
}

/**
 * Parse nodejs yarn lock file
 *
 * @param {string} yarnLockFile yarn.lock file
 * @param {Object} parentComponent parent component
 * @param {Array[String]} workspacePackages Workspace packages
 * @param {Object} workspaceSrcFiles Workspace package.json files
 * @param {Object} workspaceDirectDeps Declared dependencies (name to range) of each workspace package
 * @param {Object} depsWorkspaceRefs Workspace references for each dependency
 */
export async function parseYarnLock(
  yarnLockFile,
  parentComponent = null,
  workspacePackages = [],
  workspaceSrcFiles = {},
  workspaceDirectDeps = {},
  depsWorkspaceRefs = {},
  scanRoot = undefined,
) {
  let pkgList = [];
  const dependenciesList = [];
  const depKeys = {};
  // The lock keys and the resolved version required to solve the dependency
  // tree, indexed by package name
  let yarnIndex = _createYarnResolveIndex({}, workspacePackages);
  let yarnRootRefs = _createYarnRootDependencyRefs();
  const yarnOptionalDependencyRefs = new Set();
  const npmrcConfig = loadNpmrcConfig(dirname(yarnLockFile), scanRoot);
  if (safeExistsSync(yarnLockFile)) {
    const lockData = readFileSync(yarnLockFile, "utf8");
    let name = "";
    // Other package names on the key line, keyed by their full name so that
    // a repeated name is recorded and looked up only once
    let name_aliases = new Map();
    let group = "";
    let version = "";
    let integrity = "";
    let resolvedUrl = "";
    let depsMode = false;
    let optionalDepsMode = false;
    let purlString = "";
    let deplist = new Set();
    const pkgAddedMap = {};
    // Map to track workspace package PURL replacements from 0.0.0-use.local to actual versions
    const workspacePurlMap = {};
    // Workspace members keyed by their purl text before the version, built on
    // the first placeholder entry, and the first package recorded with a real
    // version for each group and name, so that a placeholder entry is matched
    // by lookup rather than by walking the members and the package list.
    let workspacesByPurlPrefix;
    const realVersionPkgs = new Map();
    yarnIndex = _createYarnResolveIndex(
      yarnLockToIdentMap(lockData),
      workspacePackages,
    );
    yarnRootRefs = _collectYarnRootDependencyRefs(
      yarnLockFile,
      yarnIndex,
      scanRoot,
    );
    lockData.split("\n").forEach((l) => {
      l = l.replaceAll("\r", "");
      if (l.startsWith("#")) {
        return;
      }
      if (!l.startsWith(" ") || l.trim() === "") {
        // Create an entry for the package and reset variables
        if (
          name !== "" &&
          version !== "" &&
          (integrity !== "" ||
            version.includes("local") ||
            (integrity === "" && (depsMode || l.trim() === "")))
        ) {
          name_aliases.set(group ? `${group}/${name}` : name, { group, name });
          // FIXME: What should we do about the dependencies for such aliases
          for (const ang of name_aliases.values()) {
            group = ang.group;
            name = ang.name;
            let qualifiers = null;
            let extRefs = [];
            const isGitDep =
              resolvedUrl &&
              (resolvedUrl.startsWith("git+") ||
                resolvedUrl.startsWith("git://") ||
                resolvedUrl.startsWith("ssh://") ||
                resolvedUrl.startsWith("git@") ||
                resolvedUrl.includes(".git"));
            if (isGitDep) {
              qualifiers = buildNpmGitPurlQualifiers(
                resolvedUrl,
                group,
                npmrcConfig,
              );
              const gitIntakeRefs = buildNpmGitDistributionIntakeRefs(
                group,
                name,
                version,
                npmrcConfig,
              );
              if (gitIntakeRefs) {
                extRefs = extRefs.concat(gitIntakeRefs);
              }
            }
            // Create a purl ref for the current package
            purlString = build({
              type: "npm",
              namespace: group || null,
              name: name,
              version: version || null,
              qualifiers: qualifiers || null,
            });
            // Skip workspace packages with placeholder version "0.0.0-use.local"
            // These are yarn's internal placeholders for local workspace packages
            // The actual workspace packages are already added with their real versions
            const isPlaceholderVersion = version === "0.0.0-use.local";
            if (isPlaceholderVersion) {
              // Find the matching workspace package by its purl before the
              // version, written decoded or encoded
              if (!workspacesByPurlPrefix) {
                workspacesByPurlPrefix = _indexPurlsByPrefix(workspacePackages);
              }
              const fullName = group ? `${group}/${name}` : name;
              const decodedIndex = workspacesByPurlPrefix.get(
                `pkg:npm/${fullName}`,
              );
              const encodedIndex = workspacesByPurlPrefix.get(
                npmPurl(fullName),
              );
              const workspaceIndex = Math.min(
                decodedIndex ?? Number.POSITIVE_INFINITY,
                encodedIndex ?? Number.POSITIVE_INFINITY,
              );
              const actualWorkspacePurl = workspacePackages[workspaceIndex];
              // Also check if this package already exists in pkgList with a real version
              const existingPkg = realVersionPkgs.get(
                `${group || ""}\u0000${name}`,
              );
              // Check if this is a root workspace package by looking at parentComponent
              const isRootWorkspacePackage =
                parentComponent &&
                parentComponent.name === name &&
                parentComponent.group === (group || "");
              if (
                actualWorkspacePurl ||
                existingPkg ||
                isRootWorkspacePackage
              ) {
                if (actualWorkspacePurl) {
                  // Store mapping from placeholder PURL to actual workspace PURL (both URL-decoded for bom-ref)
                  workspacePurlMap[decodeURIComponent(purlString)] =
                    decodeURIComponent(actualWorkspacePurl);
                } else if (existingPkg) {
                  // Store mapping to existing package's PURL
                  workspacePurlMap[decodeURIComponent(purlString)] =
                    existingPkg["bom-ref"];
                } else if (isRootWorkspacePackage) {
                  // Store mapping to parent component's PURL
                  workspacePurlMap[decodeURIComponent(purlString)] =
                    parentComponent["bom-ref"];
                }
                continue;
              }
            }
            // Trim duplicates
            if (!pkgAddedMap[purlString]) {
              pkgAddedMap[purlString] = true;
              const properties = [
                {
                  name: "internal:SrcFile",
                  value: yarnLockFile,
                },
              ];
              const pkgObj = {
                group: group || "",
                name: name,
                version: version,
                _integrity: integrity,
                purl: purlString,
                "bom-ref": decodeURIComponent(purlString),
                properties,
                evidence: {
                  identity: {
                    field: "purl",
                    confidence: 1,
                    methods: [
                      {
                        technique: "manifest-analysis",
                        confidence: 1,
                        value: yarnLockFile,
                      },
                    ],
                  },
                },
              };
              if (extRefs && extRefs.length > 0) {
                pkgObj.externalReferences = extRefs;
              }
              pkgList.push(pkgObj);
              const realVersionKey = `${pkgObj.group}\u0000${pkgObj.name}`;
              if (
                pkgObj.version !== "0.0.0-use.local" &&
                !realVersionPkgs.has(realVersionKey)
              ) {
                realVersionPkgs.set(realVersionKey, pkgObj);
              }
            }
          }
          // Reset all the variables
          group = "";
          name = "";
          name_aliases = new Map();
          version = "";
          integrity = "";
        }
        if (purlString && purlString !== "" && !depKeys[purlString]) {
          // Map workspace placeholder PURLs to actual workspace PURLs
          const resolvedRef =
            workspacePurlMap[decodeURIComponent(purlString)] ||
            decodeURIComponent(purlString);
          const resolvedDependsOn = [...deplist]
            .map((dep) => workspacePurlMap[dep] || dep)
            .sort();
          // Create an entry for dependencies
          dependenciesList.push({
            ref: resolvedRef,
            dependsOn: resolvedDependsOn,
          });
          depKeys[purlString] = true;
          deplist = new Set();
          purlString = "";
          resolvedUrl = "";
          depsMode = false;
          optionalDepsMode = false;
        }
        // Collect the group and the name
        l = l.replace(/["']/g, "");
        // Deals with lines including aliases
        // Eg: string-width-cjs@npm:string-width@^4.2.0, string-width@npm:^1.0.2 || 2 || 3 || 4, string-width@npm:^4.1.0, string-width@npm:^4.2.0, string-width@npm:^4.2.3
        const fragments = l.split(", ");
        for (let i = 0; i < fragments.length; i++) {
          const parsedline = _parseYarnLine(fragments[i]);
          if (i === 0) {
            group = parsedline.group;
            name = parsedline.name;
          } else {
            let fullName = parsedline.name;
            if (parsedline.group?.length) {
              fullName = `${parsedline.group}/${parsedline.name}`;
            }
            if (
              fullName !== name &&
              fullName !== `${group}/${name}` &&
              !name_aliases.has(fullName)
            ) {
              name_aliases.set(fullName, {
                group: parsedline.group,
                name: parsedline.name,
              });
            }
          }
        }
      } else if (
        name !== "" &&
        (l.startsWith("  dependencies:") ||
          l.startsWith('  "dependencies:') ||
          l.startsWith("  optionalDependencies:") ||
          l.startsWith('  "optionalDependencies:'))
      ) {
        if (
          l.startsWith("  dependencies:") ||
          l.startsWith('  "dependencies:')
        ) {
          depsMode = true;
          optionalDepsMode = false;
        } else {
          depsMode = false;
          optionalDepsMode = true;
        }
      } else if ((depsMode || optionalDepsMode) && l.startsWith("    ")) {
        // Given "@actions/http-client" "^1.0.11"
        // We need the resolved version from identMap
        // Deal with values with space within the quotes. Eg: minimatch "2 || 3"
        // vinyl-sourcemaps-apply ">=0.1.1 <0.2.0-0"
        l = l.trim();
        let splitPattern = ' "';
        // yarn v7 has a different split pattern
        if (l.includes('": ')) {
          splitPattern = '": ';
        } else if (l.includes(": ")) {
          splitPattern = ": ";
        }
        const tmpA = l.trim().split(splitPattern);
        if (tmpA && tmpA.length === 2) {
          let dgroupname = tmpA[0].replace(/"/g, "");
          if (dgroupname.endsWith(":")) {
            dgroupname = dgroupname.substring(0, dgroupname.length - 1);
          }
          const range = tmpA[1].replace(/["']/g, "");
          const depBomRef = _resolveYarnDependencyBomRef(
            dgroupname,
            range,
            yarnIndex,
          );
          if (depBomRef) {
            deplist.add(depBomRef);
          }
          if (optionalDepsMode && depBomRef) {
            yarnOptionalDependencyRefs.add(depBomRef);
          }
        }
      } else if (name !== "") {
        if (!l.startsWith("    ")) {
          depsMode = false;
          optionalDepsMode = false;
        }
        l = l.replace(/"/g, "").trim();
        const parts = l.split(" ");
        if (l.startsWith("version")) {
          version = parts[1].replace(/"/g, "");
        }
        if (l.startsWith("integrity")) {
          integrity = parts[1];
        }
        // checksum used by yarn 2/3 is hex encoded
        if (l.startsWith("checksum")) {
          // in some cases yarn 4 will add a prefix to the checksum, containing the cachekey and compression level
          // example: 10c0/53c2b231a61a46792b39a0d43bc4f4f77...
          const checksum = parts[1].split("/").pop();
          integrity = `sha512-${Buffer.from(checksum, "hex").toString(
            "base64",
          )}`;
        }
        if (l.startsWith("resolved")) {
          resolvedUrl = parts[1].replace(/"/g, "");
          const tmpB = resolvedUrl.split("#");
          if (tmpB.length > 1) {
            const digest = tmpB[1].replace(/"/g, "");
            integrity = `sha256-${digest}`;
          }
        }
      }
    });
  }
  // The bom-refs that each workspace member's declared dependencies resolve
  // to in this lock file. Both the workspace references below and the
  // members' own dependency entries are built from it.
  const memberDependencyRefs = new Map();
  for (const [wref, declaredDeps] of Object.entries(
    workspaceDirectDeps || {},
  )) {
    const depRefs = new Set();
    for (const [depName, depRange] of Object.entries(declaredDeps || {})) {
      const depRef = _resolveYarnDependencyBomRef(
        depName,
        String(depRange),
        yarnIndex,
      );
      if (depRef) {
        depRefs.add(depRef);
      }
    }
    memberDependencyRefs.set(wref, depRefs);
  }
  // Add workspace references for yarn workspaces
  if (depsWorkspaceRefs && Object.keys(depsWorkspaceRefs).length) {
    // A member that declares a range is recorded in depsWorkspaceRefs under
    // the package name alone, so only the version the lock file resolved that
    // range to gets the member's reference, never every locked version of the
    // package. The exact-version keys of depsWorkspaceRefs remain a fallback
    // for a declared version the lock file does not resolve.
    const resolvedWorkspaceRefs = new Map();
    for (const [wref, depRefs] of memberDependencyRefs) {
      for (const depRef of depRefs) {
        if (!resolvedWorkspaceRefs.has(depRef)) {
          resolvedWorkspaceRefs.set(depRef, []);
        }
        resolvedWorkspaceRefs.get(depRef).push(wref);
      }
    }
    for (const apkg of pkgList) {
      if (!apkg.properties) {
        apkg.properties = [];
      }
      const wsRefs =
        resolvedWorkspaceRefs.get(apkg["bom-ref"]) ||
        depsWorkspaceRefs[apkg["bom-ref"]];
      // There is a workspace reference
      if (wsRefs?.length) {
        const wsprops = apkg.properties.filter(
          (p) => p.name === "internal:workspaceRef",
        );
        // workspace properties are already set.
        if (wsprops.length) {
          continue;
        }
        const purlObj = Purl.parse(apkg.purl);
        purlObj.version = undefined;
        const wrefNoVersion = decodeURIComponent(purlObj.toString());
        for (const wref of wsRefs) {
          // Such a cycle should never happen, but we can't sure
          if (wref === apkg["bom-ref"]) {
            continue;
          }
          apkg.properties.push({
            name: "internal:workspaceRef",
            value: wref,
          });
          const wsrcFile =
            workspaceSrcFiles[wref] || workspaceSrcFiles[wrefNoVersion];
          if (wsrcFile) {
            apkg.properties.push({
              name: "internal:workspaceSrcFile",
              value: wsrcFile,
            });
          }
        }
      }
    }
  }
  // Create components for workspace packages that are referenced but not yet created
  if (workspacePackages?.length) {
    // The bom-refs of the components collected so far, kept up to date below
    const knownRefs = new Set(pkgList.map((pkg) => pkg["bom-ref"]));
    for (const workspacePkg of workspacePackages) {
      if (!knownRefs.has(decodeURIComponent(workspacePkg))) {
        try {
          if (DEBUG_MODE) {
            console.log(`Processing workspace package: "${workspacePkg}"`);
          }
          // Workspace references arrive both escaped (built by cdx-purl) and in
          // the decoded bom-ref form, so they are split structurally and
          // rebuilt. Copying the version text across forms is what turned
          // `3.0.0+ws` into `3.0.0%252Bws`.
          const workspaceParts = parsePurlLoose(workspacePkg);
          if (!workspaceParts) {
            continue;
          }
          const purlObj = new Purl({
            type: "npm",
            namespace: workspaceParts.namespace,
            name: workspaceParts.name,
            version: workspaceParts.version,
            subpath: workspaceParts.subpath,
          });

          // Create the workspace component using the properly parsed PURL
          const workspaceComponent = {
            group: purlObj.namespace || "",
            name: purlObj.name,
            version: purlObj.version,
            purl: purlObj.toString(),
            "bom-ref": decodeURIComponent(purlObj.toString()),
            type: "library",
            scope: "required",
            properties: [
              {
                name: "internal:SrcFile",
                value: workspaceSrcFiles[workspacePkg] || "package.json",
              },
              {
                name: "internal:workspaceRef",
                value: purlObj.toString(),
              },
              {
                name: "cdx:npm:is_workspace",
                value: workspaceSrcFiles[workspacePkg] ? "true" : "false",
              },
            ],
            evidence: {
              identity: {
                field: "purl",
                confidence: 0.7,
                methods: [
                  {
                    technique: "manifest-analysis",
                    confidence: 0.7,
                    value: workspaceSrcFiles[workspacePkg] || "package.json",
                  },
                ],
              },
            },
          };

          if (workspaceSrcFiles[workspacePkg]) {
            workspaceComponent.properties.push({
              name: "internal:workspaceSrcFile",
              value: workspaceSrcFiles[workspacePkg],
            });
          }
          pkgList.push(workspaceComponent);
          knownRefs.add(workspaceComponent["bom-ref"]);
        } catch (err) {
          if (DEBUG_MODE) {
            console.log(
              `Error parsing workspace package PURL: ${workspacePkg}`,
              err.message,
            );
          }
          // Create a fallback component with minimal information that will trigger warnings
          // Removed property `cdx:invalid-purl` in favour of a lower confidence value.
          const fallbackComponent = {
            group: "",
            name: workspacePkg.includes("/")
              ? workspacePkg.split("/").pop()
              : workspacePkg,
            version: "",
            purl: workspacePkg,
            "bom-ref": decodeURIComponent(workspacePkg),
            type: "library",
            scope: "required",
            properties: [
              {
                name: "internal:SrcFile",
                value: workspaceSrcFiles[workspacePkg] || "package.json",
              },
              {
                name: "internal:workspaceRef",
                value: workspacePkg,
              },
              {
                name: "cdx:npm:is_workspace",
                value: workspaceSrcFiles[workspacePkg] ? "true" : "false",
              },
            ],
            evidence: {
              identity: {
                field: "purl",
                confidence: 0.1,
                methods: [
                  {
                    technique: "manifest-analysis",
                    confidence: 0.1,
                    value: workspaceSrcFiles[workspacePkg] || "package.json",
                  },
                ],
              },
            },
          };
          pkgList.push(fallbackComponent);
          knownRefs.add(fallbackComponent["bom-ref"]);
          if (DEBUG_MODE) {
            console.log(
              `Created fallback workspace component with invalid PURL: ${workspacePkg}`,
            );
          }
        }
      }
    }
    // A yarn v1 lock file has no entries for workspace packages, so a member
    // would otherwise have no dependency entry and nothing would reach it.
    // Each member gets one built from the dependencies its own package.json
    // declares; the root's entry, built from every dependency entry, then
    // includes the member too. A lock file that already recorded the member
    // (yarn berry) keeps the entry it produced.
    const recordedRefs = new Set(dependenciesList.map((d) => d.ref));
    for (const workspacePkg of workspacePackages) {
      const workspaceRef = decodeURIComponent(workspacePkg);
      if (recordedRefs.has(workspaceRef) || !knownRefs.has(workspaceRef)) {
        continue;
      }
      const dependsOn = new Set();
      for (const depRef of memberDependencyRefs.get(workspacePkg) || []) {
        if (depRef !== workspaceRef) {
          dependsOn.add(depRef);
        }
      }
      dependenciesList.push({
        ref: workspaceRef,
        dependsOn: [...dependsOn].sort(),
      });
      recordedRefs.add(workspaceRef);
    }
  }

  _markYarnDependencyScopeClosures(
    pkgList,
    dependenciesList,
    yarnRootRefs,
    yarnOptionalDependencyRefs,
  );

  if (shouldFetchPackageMetadata() && pkgList?.length) {
    if (DEBUG_MODE) {
      console.log(
        `About to fetch npm registry metadata for ${pkgList.length} packages in parseYarnLock`,
      );
    }
    pkgList = await getNpmMetadata(pkgList, undefined, { npmrcConfig });
    return {
      pkgList,
      dependenciesList,
    };
  }
  return {
    pkgList,
    dependenciesList,
  };
}

/**
 * Parse nodejs shrinkwrap deps file
 *
 * @param {string} swFile shrinkwrap-deps.json file
 * @param {string} [scanRoot] Directory being scanned, for the rc files
 */
export async function parseNodeShrinkwrap(swFile, scanRoot = undefined) {
  const pkgList = [];
  const npmrcConfig = loadNpmrcConfig(dirname(swFile), scanRoot);
  if (safeExistsSync(swFile)) {
    const lockData = JSON.parse(readFileSync(swFile, "utf8"));
    const pkgKeys = Object.keys(lockData);
    for (const k in pkgKeys) {
      const fullName = pkgKeys[k];
      const integrity = lockData[fullName];
      const parts = fullName.split("@");
      if (parts?.length) {
        let name = "";
        let version = "";
        let group = "";
        if (parts.length === 2) {
          name = parts[0];
          version = parts[1];
        } else if (parts.length === 3) {
          if (parts[0] === "") {
            const gnameparts = parts[1].split("/");
            group = gnameparts[0];
            name = gnameparts[1];
          } else {
            name = parts[0];
          }
          version = parts[2];
        }
        pkgList.push({
          group: group,
          name: name,
          version: version,
          _integrity: integrity,
          properties: [
            {
              name: "internal:SrcFile",
              value: swFile,
            },
          ],
          evidence: {
            identity: {
              field: "purl",
              confidence: 1,
              methods: [
                {
                  technique: "manifest-analysis",
                  confidence: 1,
                  value: swFile,
                },
              ],
            },
          },
        });
      }
    }
  }
  if (shouldFetchPackageMetadata() && pkgList?.length) {
    if (DEBUG_MODE) {
      console.log(
        `About to fetch npm registry metadata for ${pkgList.length} packages in parseNodeShrinkwrap`,
      );
    }
    return await getNpmMetadata(pkgList, undefined, { npmrcConfig });
  }
  return pkgList;
}

// visited records the packages whose dependency list has already been walked.
// Callers share one map between all the walks of a pass, so that a subtree
// reachable from many marked packages is walked once and not once per package.
function _markTreeOptional(
  dbomRef,
  dependenciesMap,
  possibleOptionalDeps,
  visited,
) {
  // Walk iteratively, a long dependency chain must not exhaust the call stack
  const optionalDependencyStack = [dbomRef];
  while (optionalDependencyStack.length > 0) {
    const optionalDependencyRef = optionalDependencyStack.pop();
    if (possibleOptionalDeps[optionalDependencyRef] === undefined) {
      possibleOptionalDeps[optionalDependencyRef] = true;
    }
    if (
      dependenciesMap[optionalDependencyRef] &&
      !visited[optionalDependencyRef]
    ) {
      visited[optionalDependencyRef] = true;
      for (const eachDep of dependenciesMap[optionalDependencyRef]) {
        if (possibleOptionalDeps[eachDep] !== false) {
          optionalDependencyStack.push(eachDep);
        }
      }
    }
  }
}

function _markTreeDevelopment(
  dbomRef,
  dependenciesMap,
  possibleDevelopmentDeps,
  visited,
) {
  // Like _markTreeOptional, this walks iteratively and expects the callers to
  // share the visited map between the walks of a pass.
  const developmentDependencyStack = [dbomRef];
  while (developmentDependencyStack.length > 0) {
    const developmentDependencyRef = developmentDependencyStack.pop();
    // Production-required packages set this map entry to false, and that wins
    // over any later attempt to propagate a development-only marking.
    if (possibleDevelopmentDeps[developmentDependencyRef] === undefined) {
      possibleDevelopmentDeps[developmentDependencyRef] = true;
    }
    if (
      dependenciesMap[developmentDependencyRef] &&
      !visited[developmentDependencyRef]
    ) {
      visited[developmentDependencyRef] = true;
      for (const eachDep of dependenciesMap[developmentDependencyRef]) {
        // Undefined means we have not classified this dependency yet, so we
        // continue propagating the dev-only marking unless it was already proven
        // to be non-development via a false entry.
        if (possibleDevelopmentDeps[eachDep] !== false) {
          developmentDependencyStack.push(eachDep);
        }
      }
    }
  }
}

/**
 * Give every package reachable from depref that has no workspace reference yet
 * the reference of workspace member wref. The walk is depth-first in the order
 * of the dependency lists, and the workspaceRef property it adds is also what
 * keeps it from entering a package twice, so it ends on cyclic graphs and
 * visits each package once. An explicit stack keeps long dependency chains
 * from exhausting the call stack.
 *
 * @param {Object} dependenciesMap Dependency refs of each package ref
 * @param {string} depref Ref whose dependencies are walked
 * @param {Object} pkgRefMap Package of each ref
 * @param {string} wref Workspace member purl
 * @param {string|undefined} wsrcFile package.json of the workspace member
 * @param {Object} depsWorkspaceRefs Workspace references of each package ref
 */
function _setTreeWorkspaceRef(
  dependenciesMap,
  depref,
  pkgRefMap,
  wref,
  wsrcFile,
  depsWorkspaceRefs,
) {
  const stack = [(dependenciesMap[depref] || [])[Symbol.iterator]()];
  while (stack.length) {
    const next = stack[stack.length - 1].next();
    if (next.done) {
      stack.pop();
      continue;
    }
    const dref = next.value;
    const depPkg = pkgRefMap[dref];
    if (!depPkg) {
      continue;
    }
    depPkg.properties = depPkg.properties || [];
    if (depPkg.properties.some((p) => p.name === "internal:workspaceRef")) {
      continue;
    }
    // Added even when another property, such as a deprecation notice copied
    // from the lock file, has the same value as wref.
    depPkg.properties.push({
      name: "internal:workspaceRef",
      value: wref,
    });
    if (wsrcFile) {
      depPkg.properties.push({
        name: "internal:workspaceSrcFile",
        value: wsrcFile,
      });
    }
    depsWorkspaceRefs[dref] = depsWorkspaceRefs[dref] || [];
    if (!depsWorkspaceRefs[dref].includes(wref)) {
      depsWorkspaceRefs[dref].push(wref);
    }
    stack.push((dependenciesMap[dref] || [])[Symbol.iterator]());
  }
}

/**
 * Strip the peer-dependency resolution that pnpm encodes into a version string.
 *
 * pnpm 5 and below append it after an underscore, either as a peer spec or as a hash
 * of one, while 6 and above wrap it in parentheses:
 *
 *   7.26.0_typescript@6.0.2
 *   2.3.3_5b3b7d3a75edb27abc53579646941536
 *   3.0.1(ajv@8.14.0)
 *
 * An npm version can contain neither an underscore nor a parenthesis, so both are
 * unambiguous separators. The suffix must not survive into a version or a purl: no
 * SCA tool can match `2.3.3_5b3b7d...` against an advisory, so a component carrying
 * one is effectively invisible to vulnerability lookups.
 *
 * @param {String} version Version string from a pnpm lock file
 *
 * @returns {String} The published version, without the peer-resolution suffix
 */
export function stripPnpmPeerSuffix(version) {
  // Only a registry version carries this suffix. Git refs, file:/link: paths and
  // package aliases may legitimately contain an underscore, and they never begin
  // with a digit.
  if (typeof version !== "string" || !/^\d/.test(version)) {
    return version;
  }
  return version.split("(")[0].split("_")[0];
}

/**
 * Resolve a concrete version for a pnpm dependency.
 *
 * Link/file references are resolved by reading the target package.json, while
 * registry versions have their pnpm peer-dependency suffix stripped via
 * {@link stripPnpmPeerSuffix}.
 *
 * @param {string|object} depPkg Dependency version string or package object.
 * @param {string} relativePath Base path for resolving link/file references:
 *   the directory of the importer that declares the dependency. Without it the
 *   path is tried against the working directory, which only works when cdxgen
 *   runs from the lock file's directory.
 * @param {string} [projectRoot] Directory a linked package.json must
 *   resolve inside, links included. Without it any path is read.
 * @returns {Promise<string|undefined>} The resolved published version.
 */
export async function getVersionNumPnpm(depPkg, relativePath, projectRoot) {
  let version = depPkg;
  if (typeof version === "object" && depPkg.version) {
    version = depPkg.version;
  }
  // link:../packages/plugin-highlight-ssr
  if (version.startsWith("link:") || version.startsWith("file:")) {
    version = version.replace("link:", "").replace("file:", "");
    const relativePkgJson = relativePath
      ? join(relativePath, version, "package.json")
      : join(version.replaceAll("../", "packages/"), "package.json");
    // A link: or file: value may climb out of the project, directly or
    // through a symbolic link; such a package.json is not read.
    const readable = (candidate) =>
      projectRoot
        ? isScanFile(resolve(candidate), projectRoot)
        : safeExistsSync(candidate);
    if (readable(relativePkgJson)) {
      const importedComponentObj = await parseLocalPkgJsonOnce(relativePkgJson);
      version = importedComponentObj[0]?.version;
    } else if (readable(join(version, "package.json"))) {
      const importedComponentObj = await parseLocalPkgJsonOnce(
        join(version, "package.json"),
      );
      version = importedComponentObj[0]?.version;
    } else if (readable(join(version.replaceAll("../", ""), "package.json"))) {
      const importedComponentObj = await parseLocalPkgJsonOnce(
        join(version.replaceAll("../", ""), "package.json"),
      );
      version = importedComponentObj[0]?.version;
    }
  } else {
    // version: 3.0.1(ajv@8.14.0) or, under lockfile 5, 3.0.1_ajv@8.14.0
    version = stripPnpmPeerSuffix(version);
  }
  return version;
}

/**
 * Split the package name of a pnpm `file:` lock key into scope and name.
 *
 * @param {string} fullName Package name as written before `@file:`, eg `@scope/pkg`
 * @returns {{group: string, name: string}} Scope (with its `@`) and bare name
 */
function splitPnpmFilePackageName(fullName) {
  if (fullName.startsWith("@")) {
    const slash = fullName.indexOf("/");
    if (slash > 0) {
      return {
        group: fullName.slice(0, slash),
        name: fullName.slice(slash + 1),
      };
    }
  }
  return { group: "", name: fullName };
}

/**
 * Resolve a pnpm dependency to its PURL string.
 *
 * Moved here from npmutils.js to break the npmutils ↔ parsers-js cycle.
 * Only callers are in this file.
 *
 * @param {string|object} depPkg Dependency package version or object
 * @param {string} packageName Package name
 * @param {object} gitPkgRefs Git package refs map
 * @param {string} relativePath Relative path for resolution
 * @param {string} githubServerHost GitHub server host
 * @param {object} [npmrcConfig={}] npmrc configuration
 * @param {string} [projectRoot] Directory a linked package.json must resolve
 *   inside
 * @returns {Promise<string>} Decoded PURL string
 */
export async function getPnpmDepPurl(
  depPkg,
  packageName,
  gitPkgRefs,
  relativePath,
  githubServerHost,
  npmrcConfig = {},
  projectRoot = undefined,
) {
  let name = packageName;
  let group = "";
  let version;
  const versionObj = typeof depPkg === "object" ? depPkg : { version: depPkg };
  if (versionObj?.version?.startsWith(githubServerHost)) {
    const parts = versionObj.version.split("/");
    version = parts.pop();
    name = parts.pop();
    group = parts.pop();
    if (group === githubServerHost) {
      group = "";
    } else {
      group = `@${group}`;
    }
    gitPkgRefs[versionObj.version] = { group, name, version };
  } else {
    const rawSpec =
      typeof versionObj?.version === "string" ? versionObj.version : "";
    version = await getVersionNumPnpm(depPkg, relativePath, projectRoot);
    const gitEntry =
      gitPkgRefs[packageName] ||
      gitPkgRefs[version] ||
      gitPkgRefs[normalizePnpmLockKey(`${packageName}@${version}`)] ||
      (rawSpec.startsWith("file:")
        ? gitPkgRefs[normalizePnpmLockKey(`${packageName}@${rawSpec}`)]
        : undefined);
    if (gitEntry) {
      group = gitEntry.group;
      name = gitEntry.name;
      version = gitEntry.version;
      const qualifiers =
        gitEntry.qualifiers ||
        buildNpmGitPurlQualifiers(gitEntry.vcsUrl, group, npmrcConfig);
      return decodeURIComponent(
        build({
          type: "npm",
          namespace: group || null,
          name: name,
          version: version || null,
          qualifiers: qualifiers || null,
        }),
      );
    }
    // An aliased dependency names the package it installs, `ms@2.0.0` (or
    // `/ms/2.0.0` before lockfile 6), where others record only a version.
    const alias = version?.includes(":")
      ? undefined
      : parsePnpmAliasRef(version);
    if (alias) {
      [group, name] = alias.name.startsWith("@")
        ? alias.name.split("/")
        : ["", alias.name];
      version = stripPnpmPeerSuffix(alias.version);
    }
  }
  return decodeURIComponent(
    build({
      type: "npm",
      namespace: group || null,
      name: name,
      version: version || null,
    }),
  );
}

/**
 * Most patterns the member list of a workspace manifest may stand for once
 * brace expressions are expanded. Each member pattern is a file search of its
 * own, so the total decides the cost.
 */
const WORKSPACE_MEMBER_EXPANSION_BUDGET = 1024;

/**
 * Keep workspace patterns read from a scanned manifest within the bounds of
 * boundUntrustedGlobPatterns(), and say which ones were left out. glob
 * expands the braces of every pattern on every search, and the exclusions are
 * the ignore list of every member search, so they get the smaller default
 * budget. A pattern listed more than once, or with extra trailing slashes,
 * counts once, since each copy would walk the same tree again.
 *
 * @param {string[]} patterns Patterns as written in the manifest
 * @param {string} kind What the patterns are, for the warning
 * @param {number} [budget] Expanded patterns allowed in all
 * @returns {string[]} The patterns to use
 */
function boundWorkspacePatterns(patterns, kind, budget = undefined) {
  const distinct = new Map();
  for (const pattern of patterns) {
    const key = stripTrailingSlashes(pattern) || pattern;
    if (!distinct.has(key)) {
      distinct.set(key, pattern);
    }
  }
  const { accepted, refused } = boundUntrustedGlobPatterns(
    [...distinct.values()],
    budget ? { budget } : {},
  );
  if (refused.length) {
    const reason = `${refused.length} workspace ${kind} pattern(s), such as '${refused[0].pattern.substring(0, 64)}', which ${refused[0].reason}`;
    reportMessage(
      "CDX1310",
      { name: "the project", reason },
      { ecosystem: "js", subject: refused[0].pattern.substring(0, 64) },
    );
  }
  return accepted;
}

/**
 * Parse pnpm workspace file
 *
 * @param {string} workspaceFile pnpm-workspace.yaml
 * @param {string} [scanRoot] When set, the file is read only when it is a
 *   regular file that resolves inside this directory
 * @returns {object} Object containing packages and catalogs
 */
export function parsePnpmWorkspace(workspaceFile, scanRoot = undefined) {
  if (scanRoot && !isScanFile(workspaceFile, scanRoot)) {
    return {};
  }
  const workspaceData = readFileSync(workspaceFile, "utf-8");
  let yamlObj;
  try {
    yamlObj = _load(workspaceData);
  } catch (err) {
    reportMessage(
      "CDX1112",
      { file: workspaceFile },
      { ecosystem: "js", subject: workspaceFile },
    );
    printErrorDetail(err);
    return {};
  }
  if (!yamlObj) {
    return {};
  }
  const workspacePackages = Array.isArray(yamlObj.packages)
    ? yamlObj.packages.filter((n) => typeof n === "string").map((n) => n.trim())
    : typeof yamlObj.packages === "string"
      ? [yamlObj.packages.trim()]
      : [];
  // Normalize a leading "./" so relative patterns such as "./packages/*" are
  // treated identically to "packages/*".
  const stripDotSlash = (n) => n.replace(/^\.\//, "");
  const excludePackages = boundWorkspacePatterns(
    workspacePackages
      .filter((n) => n.startsWith("!"))
      .map((n) => stripDotSlash(n.replace(/^!/, ""))),
    "exclusion",
  );
  const packagePatterns = boundWorkspacePatterns(
    workspacePackages
      // Drop exclusions ("!"), internal dirs ("__"), and the workspace root
      // self-reference ("." / "./"). Relative subpaths such as "./packages/*"
      // and dotdir members such as ".meta-updater" are kept - only the bare
      // root reference is dropped.
      .filter((n) => !/^(!|__)/.test(n) && n !== "." && n !== "./")
      .map(stripDotSlash),
    "member",
    WORKSPACE_MEMBER_EXPANSION_BUDGET,
  );
  const packages = packagePatterns.map((n) =>
    n.replaceAll("/**", "").replaceAll("/*", ""),
  );
  const catalogs = yamlObj.catalog || {};
  return {
    excludePackages,
    packagePatterns,
    packages,
    catalogs,
  };
}

/**
 * Parses the workspaces field from a package.json file and returns the list of
 * workspace glob patterns. Handles both array and object (with packages key) formats.
 *
 * @param {string} packageJsonFile Path to the package.json file to parse
 * @param {string} [scanRoot] When set, the file is read only when it is a
 *   regular file that resolves inside this directory
 * @returns {Object} Object with a packages array of workspace glob patterns, or an empty object on error
 */
export function parseYarnWorkspace(packageJsonFile, scanRoot = undefined) {
  if (scanRoot && !isScanFile(packageJsonFile, scanRoot)) {
    return {};
  }
  try {
    const packageData = JSON.parse(readFileSync(packageJsonFile, "utf-8"));
    if (!packageData?.workspaces) {
      return {};
    }

    let packages = [];
    // Handle both array and object formats
    if (Array.isArray(packageData.workspaces)) {
      packages = packageData.workspaces;
    } else if (
      packageData.workspaces.packages &&
      Array.isArray(packageData.workspaces.packages)
    ) {
      packages = packageData.workspaces.packages;
    }
    // Filter and normalize package patterns - don't strip the glob patterns as they're needed
    packages = boundWorkspacePatterns(
      packages.filter((n) => typeof n === "string" && !/^(!|\.|__)/.test(n)),
      "member",
      WORKSPACE_MEMBER_EXPANSION_BUDGET,
    );
    return {
      packages,
    };
  } catch (_err) {
    return {};
  }
}

/**
 * Names of the directories under node_modules/.pnpm, which is where pnpm keeps
 * the installed copies. Read once per base directory, because the metadata
 * pass looks up every package the lock file holds.
 *
 * @param {string} baseDir Base directory containing node_modules
 * @returns {string[]} Directory names, empty when there is no virtual store
 */
function pnpmVirtualStoreEntries(baseDir) {
  const pnpmDir = join(baseDir, "node_modules", ".pnpm");
  if (!safeExistsSync(pnpmDir)) {
    return [];
  }
  try {
    return readdirSync(pnpmDir);
  } catch (_err) {
    return [];
  }
}

/**
 * The unpadded lowercase base32 of an md5 digest, which is how pnpm 6 through
 * 9 shorten an over-long virtual store directory name (createBase32Hash in
 * @pnpm/crypto.base32-hash, RFC 4648 base32).
 *
 * @param {string} input String pnpm hashed
 * @returns {string} 26 base32 characters
 */
function pnpmBase32Md5(input) {
  const digest = createHash("md5").update(input).digest();
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let bits = 0;
  let value = 0;
  let encoded = "";
  for (const byte of digest) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      encoded += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    encoded += alphabet[(value << (5 - bits)) & 31];
  }
  return encoded;
}

/**
 * The virtual store directory name pnpm computes for a lock file key, before
 * any shortening. Scoped names have their slash turned into a plus, every
 * character Windows forbids in a file name becomes a plus as well, and the
 * peer resolutions in parentheses become underscores after one trailing
 * parenthesis is dropped: ajv-keywords@5.1.0(ajv@8.20.0) is stored as
 * ajv-keywords@5.1.0_ajv@8.20.0, and a nested peer resolution leaves two
 * underscores and can leave a trailing one. Mirrors depPathToFilename in
 * pnpm's dependency-path package for lock file keys from version 6 on,
 * whose name@version shape the escaping applies to directly; the older
 * /name/version keys are matched through the store index instead, which
 * reads names off the disk.
 *
 * @param {string} lockKey Raw pnpm-lock.yaml key, peers included
 * @param {RegExp} [escapedCharacters] Characters turned into a plus, which
 *        only pnpm 10 and later sets apart from the Windows-forbidden set by
 *        including the hash sign
 * @returns {string} Encoded directory name
 */
function pnpmVirtualStoreDirName(
  lockKey,
  escapedCharacters = /[\\/:*?"<>|#]/g,
) {
  let name = lockKey;
  if (lockKey.startsWith("file:")) {
    // A file: key keeps its path apart from the colon, which the length
    // shortening below then treats as an ordinary file+ name
    name = lockKey.replace(":", "+");
  } else if (name.startsWith("/")) {
    name = name.slice(1);
  }
  name = name.replace(escapedCharacters, "+");
  if (name.includes("(")) {
    name = name.replace(/\)$/, "").replace(/(\)\()|\(|\)/g, "_");
  }
  return name;
}

// pnpm caps a virtual store directory name at virtual-store-dir-max-length
// characters: 60 on Windows and 120 elsewhere since pnpm 10, 120 on every
// platform before that. A name over the cap, or one carrying an uppercase
// letter outside a file+ key, is cut and suffixed with a hash of the full
// name. pnpm 10 and later write the first 32 hex characters of a sha256 and
// keep cap - 33 characters of the name; pnpm 6 through 9 write the unpadded
// base32 of an md5, 26 characters, and keep cap - 27.
const PNPM_STORE_DIR_CAPS = [60, 120];
const PNPM_SHA256_SUFFIX_LENGTH = 33;
const PNPM_BASE32_SUFFIX_LENGTH = 27;

/**
 * Every virtual store directory name pnpm may have computed for a lock file
 * key: the unshortened name, and the shortened forms of both hash
 * generations for each cap pnpm defaults to. A store configured with another
 * cap is matched by {@link pnpmVirtualStoreIndex} instead, which reads the
 * cut names off the disk.
 *
 * @param {string} lockKey Raw pnpm-lock.yaml key, peers included
 * @returns {string[]} Candidate directory names
 */
export function pnpmVirtualStoreDirNames(lockKey) {
  const name = pnpmVirtualStoreDirName(lockKey);
  const names = [name];
  const carriesUppercase = /[A-Z]/.test(name) && !name.startsWith("file+");
  const shortened = (encoded, cap, hash, suffixLength) =>
    `${encoded.substring(0, cap - suffixLength)}_${hash}`;
  for (const cap of PNPM_STORE_DIR_CAPS) {
    if (name.length <= cap && !carriesUppercase) {
      continue;
    }
    names.push(
      shortened(
        name,
        cap,
        createHash("sha256").update(name).digest("hex").substring(0, 32),
        PNPM_SHA256_SUFFIX_LENGTH,
      ),
      shortened(name, cap, pnpmBase32Md5(name), PNPM_BASE32_SUFFIX_LENGTH),
    );
  }
  // pnpm 6 through 9 escaped no hash sign, so a git or tarball key carrying
  // one was written under a different name in their stores
  if (lockKey.includes("#")) {
    const legacyName = pnpmVirtualStoreDirName(lockKey, /[\\/:*?"<>|]/g);
    const legacyCarriesUppercase =
      /[A-Z]/.test(legacyName) && !legacyName.startsWith("file+");
    names.push(legacyName);
    for (const cap of PNPM_STORE_DIR_CAPS) {
      if (legacyName.length <= cap && !legacyCarriesUppercase) {
        continue;
      }
      names.push(
        shortened(
          legacyName,
          cap,
          pnpmBase32Md5(legacyName),
          PNPM_BASE32_SUFFIX_LENGTH,
        ),
      );
    }
  }
  return names;
}

/**
 * Append a value to the list a map key holds, creating the list first.
 *
 * @param {Map} map Map of keys to lists
 * @param {string} key Key to append under
 * @param {string} value Value to append
 */
function addToMapOfLists(map, key, value) {
  const list = map.get(key);
  if (list) {
    list.push(value);
  } else {
    map.set(key, [value]);
  }
}

/**
 * The virtual store entries of a base directory, indexed for lookup by
 * package. pnpm keeps a package under <name>@<version> when it has no peers
 * and under <name>@<version>_<peers> when it has, and both are covered by
 * peerEntries, keyed by the part before the first underscore after the
 * version's @. A name that grew past the cap or carried an uppercase letter
 * was cut and hashed; hashedHeads maps the part such an entry keeps before
 * its "_<hash>" tail, which for a cut inside the name is only a prefix of
 * the sought <name>@<version>.
 *
 * @param {string} baseDir Base directory containing node_modules
 * @returns {{entries: string[], entrySet: Set<string>, peerEntries: Map<string, string[]>, hashedHeads: Map<string, string[]>}}
 *         Directory listing and its lookup indexes
 */
function pnpmVirtualStoreIndex(baseDir) {
  const entries = pnpmVirtualStoreEntries(baseDir);
  const entrySet = new Set(entries);
  const peerEntries = new Map();
  const hashedHeads = new Map();
  for (const entry of entries) {
    // pnpm 10 and later append 32 hex characters, pnpm 6 through 9 append 26
    // base32 characters. One entry rarely reads both ways, and a wrong head
    // is held back by the manifest check in the callers. A cut can also fall
    // before the name's @, so these heads are read without requiring one;
    // lock.yaml and node_modules end in no such tail.
    const hexHead = entry.match(/^(.*)_[0-9a-f]{32}$/);
    if (hexHead) {
      addToMapOfLists(hashedHeads, hexHead[1], entry);
    }
    const base32Head = entry.match(/^(.*)_[a-z2-7]{26}$/);
    if (base32Head) {
      addToMapOfLists(hashedHeads, base32Head[1], entry);
    }
    // A registry version contains no underscore, so the peer or hash suffix
    // starts at the first underscore after it. A hash that cut the name
    // short of its version still splits at its own underscore, which keeps
    // the entry findable by name@version whenever the version survived.
    const versionAt = entry.indexOf("@", 1);
    if (versionAt === -1) {
      continue;
    }
    const suffixAt = entry.indexOf("_", versionAt + 1);
    if (suffixAt > versionAt) {
      addToMapOfLists(peerEntries, entry.substring(0, suffixAt), entry);
    }
  }
  return { entries, entrySet, peerEntries, hashedHeads };
}

/**
 * Directories that may hold the installed copy of a pnpm package, in the
 * order they are tried: node_modules/<name> first (a symbolic link for
 * direct dependencies), then the version-named entries of node_modules/.pnpm.
 * The name and version come from pnpm-lock.yaml keys, so a candidate that
 * does not stay below node_modules, or below node_modules/.pnpm, is left
 * out. The paths are resolved first because the check resolves a relative
 * candidate against the root.
 *
 * @param {string} baseDir Base directory containing node_modules
 * @param {string} packageName Package name (with or without scope)
 * @param {string} version Package version
 * @param {object} [storeIndex] Index from {@link pnpmVirtualStoreIndex}, read
 *        here when the caller has none to share
 * @param {string[]} [lockKeys] Raw pnpm-lock.yaml keys of this package,
 *        peers included, from which pnpm's shortened names are computed
 * @returns {string[]} Candidate package directories, possibly missing on disk
 */
function pnpmPackagePathCandidates(
  baseDir,
  packageName,
  version,
  storeIndex,
  lockKeys,
) {
  const nodeModulesDir = join(baseDir, "node_modules");
  const directPath = join(nodeModulesDir, packageName);
  if (
    resolve(directPath) === resolve(nodeModulesDir) ||
    !isPathInsideProject(resolve(directPath), nodeModulesDir)
  ) {
    return [];
  }
  const candidates = [directPath];
  // pnpm stores packages as {name}@{version} in .pnpm directory
  const pnpmDir = join(nodeModulesDir, ".pnpm");
  const index = storeIndex ?? pnpmVirtualStoreIndex(baseDir);
  const encodedName = packageName.replaceAll("/", "%2f");
  const virtualStoreName = packageName.replaceAll("/", "+");
  const seen = new Set();
  const pushEntryCandidate = (entry, innerName = packageName) => {
    // Such an entry holds a node_modules and no manifest of its own, which is
    // why the directory itself is not a candidate. A key computed from a git
    // source names no package directory, so the bare name is tried as well.
    const candidate = join(pnpmDir, entry, "node_modules", innerName);
    if (seen.has(candidate)) {
      return;
    }
    seen.add(candidate);
    if (
      resolve(candidate) !== resolve(pnpmDir) &&
      isPathInsideProject(resolve(candidate), pnpmDir)
    ) {
      candidates.push(candidate);
    }
  };
  const innerNames = packageName.includes("/")
    ? [packageName, packageName.substring(packageName.lastIndexOf("/") + 1)]
    : undefined;
  // The name pnpm computed from the raw lock file key covers the peer
  // resolutions and the cut and hashed names of both hash generations, which
  // the name and version alone cannot reach
  for (const lockKey of lockKeys ?? []) {
    for (const dirName of pnpmVirtualStoreDirNames(lockKey)) {
      if (index.entrySet.has(dirName)) {
        if (innerNames) {
          for (const innerName of innerNames) {
            pushEntryCandidate(dirName, innerName);
          }
        } else {
          pushEntryCandidate(dirName);
        }
      }
    }
  }
  for (const plainName of [
    `${virtualStoreName}@${version}`,
    `${encodedName}@${version}`,
    `${packageName}@${version}`,
  ]) {
    if (index.entrySet.has(plainName)) {
      pushEntryCandidate(plainName);
    }
    // ajv-keywords@5.1.0(ajv@8.20.0) is stored as ajv-keywords@5.1.0_ajv@8.20.0,
    // and stripPnpmPeerSuffix has cut that resolution out of the version here.
    // Entries whose own name was shortened past their version keep the same
    // prefix, so the index still finds them.
    for (const entry of index.peerEntries.get(plainName) ?? []) {
      pushEntryCandidate(entry);
    }
  }
  // A shortened name whose cut fell inside the <name>@<version> part is left
  // with a head that only prefixes the name sought here, so every prefix of
  // the name is looked up. The manifest check in pnpmMetadata rejects the
  // rare head shared by two packages.
  const soughtNames = [
    `${virtualStoreName}@${version}`,
    `${encodedName}@${version}`,
    `${packageName}@${version}`,
  ];
  for (const soughtName of soughtNames) {
    for (let cut = 1; cut <= soughtName.length; cut++) {
      for (const entry of index.hashedHeads.get(soughtName.substring(0, cut)) ??
        []) {
        pushEntryCandidate(entry);
      }
    }
  }
  return candidates;
}

/**
 * Read just the name and version an installed manifest declares, without the
 * analysis parsePkgJson runs on it. A shortened store entry can share its
 * surviving head with another version of the same name, so a candidate is
 * only the sought package when its manifest says so.
 *
 * @param {string} packageJsonPath Path to the candidate's package.json
 * @returns {{name: string|undefined, version: string|undefined}|undefined}
 *         The declared fields, or undefined when the manifest is unreadable
 */
function readInstalledManifestIdentity(packageJsonPath) {
  const text = readScanFileText(
    packageJsonPath,
    MAX_PACKAGE_JSON_BYTES,
    dirname(packageJsonPath),
  );
  if (text === undefined) {
    return undefined;
  }
  try {
    const manifest = JSON.parse(text);
    if (manifest && typeof manifest === "object") {
      return { name: manifest.name, version: manifest.version };
    }
  } catch (_err) {
    // An unparsable manifest describes no version, so the caller moves on
  }
  return undefined;
}

/**
 * Helper function to find a package path in pnpm node_modules structure
 *
 * @param {string} baseDir Base directory containing node_modules
 * @param {string} packageName Package name (with or without scope)
 * @param {string} version Package version
 * @returns {string|null} Path to the package directory or null if not found
 */
export function findPnpmPackagePath(baseDir, packageName, version) {
  if (!baseDir || !packageName) {
    return null;
  }
  if (!safeExistsSync(join(baseDir, "node_modules"))) {
    return null;
  }
  for (const candidate of pnpmPackagePathCandidates(
    baseDir,
    packageName,
    version,
    pnpmVirtualStoreIndex(baseDir),
  )) {
    const packageJsonPath = join(candidate, "package.json");
    if (!safeExistsSync(candidate) || !safeExistsSync(packageJsonPath)) {
      continue;
    }
    // A shortened entry can hold another version of the name: pnpm cuts the
    // name at a fixed length, so the head two versions share is the same.
    const identity = readInstalledManifestIdentity(packageJsonPath);
    if (
      typeof identity?.name === "string" &&
      typeof identity?.version === "string" &&
      (identity.name === packageName ||
        identity.name ===
          packageName.substring(packageName.lastIndexOf("/") + 1)) &&
      identity.version === version
    ) {
      return candidate;
    }
  }
  return null;
}

/**
 * The key a package's raw lock file keys are held under while they are handed
 * from the lock parser to the metadata pass.
 *
 * @param {string} group Package scope with its @, or an empty string
 * @param {string} name Package name without the scope
 * @param {string} version Version with the peer suffix stripped
 * @returns {string} Lookup key
 */
function pnpmPkgLookupKey(group, name, version) {
  return `${group ? `${group}/` : ""}${name}@${version}`;
}

/**
 * pnpm packages with metadata from local node_modules
 *
 * @param {Array} pkgList Package list to enhance
 * @param {string} lockFilePath Path to the pnpm-lock.yaml file
 * @param {object} [pnpmLockKeys] Raw lock file keys each package was read
 *        from, peers included, keyed by {@link pnpmPkgLookupKey}
 * @returns {Array} Enhanced package list
 */
export async function pnpmMetadata(pkgList, lockFilePath, pnpmLockKeys = {}) {
  if (!pkgList?.length || !lockFilePath) {
    return pkgList;
  }
  const baseDir = dirname(lockFilePath);
  const nodeModulesDir = join(baseDir, "node_modules");
  if (!safeExistsSync(nodeModulesDir)) {
    return pkgList;
  }
  if (DEBUG_MODE) {
    console.log(
      `Metadata for ${pkgList.length} pnpm packages using local node_modules at ${nodeModulesDir}`,
    );
  }
  let enhancedCount = 0;
  // Installed manifests parsed in this call, keyed by real path. Every locked
  // version of a name finds node_modules/<name>, several names can link to one
  // directory, and parsing a manifest analyses its lifecycle scripts.
  const localManifests = new Map();
  const storeIndex = pnpmVirtualStoreIndex(baseDir);
  const readLocalManifest = async (packageJsonPath) => {
    let realPath;
    try {
      realPath = realpathSync(packageJsonPath);
    } catch {
      return undefined;
    }
    if (!localManifests.has(realPath)) {
      let localMetadata;
      try {
        const localPkgList = await parsePkgJson(packageJsonPath, true, true);
        if (localPkgList?.length === 1) {
          localMetadata = localPkgList[0];
        }
      } catch (error) {
        // Silently ignore parsing errors for individual packages
        if (DEBUG_MODE) {
          console.log(
            "Failed to parse package.json at %s:",
            packageJsonPath,
            error.message,
          );
        }
      }
      localManifests.set(realPath, localMetadata);
    }
    return localManifests.get(realPath);
  };
  for (const pkg of pkgList) {
    const packageName = pkg.group ? `${pkg.group}/${pkg.name}` : pkg.name;
    if (!packageName) {
      continue;
    }
    // An installed copy describes only the name and version it declares, so a
    // candidate holding another version is passed over for the next one.
    let packagePath;
    let localMetadata;
    for (const candidate of pnpmPackagePathCandidates(
      baseDir,
      packageName,
      pkg.version,
      storeIndex,
      pnpmLockKeys?.[pnpmPkgLookupKey(pkg.group, pkg.name, pkg.version)],
    )) {
      const packageJsonPath = join(candidate, "package.json");
      // node_modules/<name> is a symbolic link under pnpm, so the manifest is
      // checked with links resolved: it must stay below the lock file's
      // directory.
      if (!isScanFile(packageJsonPath, baseDir)) {
        continue;
      }
      const manifest = await readLocalManifest(packageJsonPath);
      if (
        manifest &&
        Object.keys(manifest).length &&
        npmPackageName(manifest) === npmPackageName(pkg) &&
        manifest.version === pkg.version
      ) {
        packagePath = candidate;
        localMetadata = manifest;
        break;
      }
    }
    if (!localMetadata) {
      continue;
    }
    // The parsed manifest is shared, so object values are copied
    const copyOf = (value) =>
      value && typeof value === "object" ? structuredClone(value) : value;
    if (!pkg.description && localMetadata.description) {
      pkg.description = localMetadata.description;
    }
    if (!pkg.author && localMetadata.author) {
      pkg.author = copyOf(localMetadata.author);
    }
    if (!pkg.license && localMetadata.license) {
      pkg.license = copyOf(localMetadata.license);
    }
    if (!pkg.homepage && localMetadata.homepage) {
      pkg.homepage = copyOf(localMetadata.homepage);
    }
    if (!pkg.repository && localMetadata.repository) {
      pkg.repository = copyOf(localMetadata.repository);
    }
    if (!pkg.properties) {
      pkg.properties = [];
    }
    if (localMetadata?.properties?.length) {
      const seenProperties = new Set(
        pkg.properties.map(
          (prop) => `${String(prop?.name)}\u0000${String(prop?.value)}`,
        ),
      );
      for (const prop of localMetadata.properties) {
        const propertyKey = `${String(prop?.name)}\u0000${String(prop?.value)}`;
        if (!seenProperties.has(propertyKey)) {
          pkg.properties.push({ ...prop });
          seenProperties.add(propertyKey);
        }
      }
    }
    pkg.properties.push({
      name: "internal:LocalNodeModulesPath",
      value: packagePath,
    });
    enhancedCount++;
  }
  if (DEBUG_MODE && enhancedCount > 0) {
    console.log(
      `Enhanced metadata for ${enhancedCount} packages from local node_modules`,
    );
  }
  return pkgList;
}

/**
 * Resolve a pnpm dependency value that is an alias pointing at another lock entry
 * rather than a plain version.
 *
 * pnpm writes such a value in the same shape as its package keys, and that shape
 * changed between lockfile versions:
 *
 *   v5 and below: /@wdio/utils/7.26.0_typescript@6.0.2, /string-width/4.2.3
 *   v6 and above: /@wdio/utils@7.26.0, string-width@4.2.3
 *
 * The version is returned verbatim, peer-dependency suffix included, because that
 * is how the aliased package's own lock key is turned into a version elsewhere in
 * parsePnpmLock - stripping it here would leave the dependency ref pointing at a
 * component that does not exist.
 *
 * @param {String} value Raw dependency value from the lock file
 *
 * @returns {Object|undefined} `{name, version}`, or undefined when the value is a
 *          plain version and not an alias
 */
export function parsePnpmAliasRef(value) {
  if (!value) {
    return undefined;
  }
  const spec = value.startsWith("/") ? value.slice(1) : value;
  // A leading @ introduces a scope, so the name spans two path segments there
  const nameSegCount = spec.startsWith("@") ? 2 : 1;
  const segments = spec.split("/");
  if (segments.length > nameSegCount) {
    // v5 style: the version is a path segment of its own
    return {
      name: segments.slice(0, nameSegCount).join("/"),
      version: segments.slice(nameSegCount).join("/"),
    };
  }
  if (segments.length < nameSegCount) {
    return undefined;
  }
  // v6 style: the version is glued to the last name segment with an @. Index 0 is
  // excluded so that the scope leader of an unversioned /@scope/pkg is not mistaken
  // for the separator.
  const lastSegment = segments[nameSegCount - 1];
  const sepIdx = lastSegment.indexOf("@");
  if (sepIdx < 1) {
    return undefined;
  }
  segments[nameSegCount - 1] = lastSegment.slice(0, sepIdx);
  return {
    name: segments.join("/"),
    version: lastSegment.slice(sepIdx + 1),
  };
}

/**
 * Read the patch file paths that pnpm applies, keyed by name@version.
 *
 * The lockfile records only the hash of each patch. The paths live in the
 * `patchedDependencies` of pnpm-workspace.yaml, or in the `pnpm` field of
 * package.json for projects that predate pnpm-workspace.yaml settings.
 *
 * @param {string} projectDir Directory holding the lockfile
 *
 * @returns {Object} Patch file path by name@version
 */
function readPnpmPatchFiles(projectDir, scanRoot) {
  const patchFiles = {};
  const sources = [
    ["pnpm-workspace.yaml", (data) => _load(data)?.patchedDependencies],
    ["package.json", (data) => JSON.parse(data)?.pnpm?.patchedDependencies],
  ];
  for (const [fileName, extract] of sources) {
    const sourceFile = join(projectDir, fileName);
    if (!isScanFile(sourceFile, scanRoot)) {
      continue;
    }
    try {
      for (const [patchKey, patchValue] of Object.entries(
        extract(readFileSync(sourceFile, "utf-8")) || {},
      )) {
        if (
          typeof patchValue === "string" &&
          patchValue &&
          !patchFiles[patchKey]
        ) {
          patchFiles[patchKey] = patchValue;
        }
      }
    } catch (_e) {
      // A malformed settings file must not break the lockfile parse
    }
  }
  return patchFiles;
}

/**
 * Decide whether a parsed pnpm lockfile document is a boot document.
 *
 * Since pnpm 12 a lockfile can hold two YAML documents. The first, the boot
 * document, records the project's config dependencies and the resolved pnpm
 * version under its importers, and the last is the project lockfile. The
 * boot document is recognised by these keys rather than by its position
 * alone, and tolerates either key missing.
 *
 * See: https://pnpm.io/lockfile
 *
 * @param {Object} docObj Parsed YAML document
 *
 * @returns {boolean} true when the document looks like a boot document
 */
export function isPnpmBootDocument(docObj) {
  const importers = docObj?.importers;
  if (!importers || typeof importers !== "object") {
    return false;
  }
  for (const importer of Object.values(importers)) {
    if (
      importer &&
      typeof importer === "object" &&
      ("configDependencies" in importer ||
        "packageManagerDependencies" in importer)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Find which pnpm catalog pinned each dependency of the workspace.
 *
 * A lockfile importer records the specifier next to the resolved version,
 * and a specifier of `catalog:` or `catalog:<name>` means the version came
 * from the default or the named catalog of pnpm-workspace.yaml. The lockfile
 * is enough, so the workspace file is not read.
 *
 * @param {Object} importers The importers section of a pnpm lockfile
 *
 * @returns {Object} Sorted catalog names, keyed by name@version
 */
function collectPnpmCatalogUsage(importers) {
  const usage = {};
  if (!importers || typeof importers !== "object") {
    return {};
  }
  for (const importer of Object.values(importers)) {
    for (const section of [
      "dependencies",
      "devDependencies",
      "optionalDependencies",
    ]) {
      for (const [depName, depEntry] of Object.entries(
        importer?.[section] || {},
      )) {
        const specifier = depEntry?.specifier;
        if (
          typeof specifier !== "string" ||
          !specifier.startsWith("catalog:") ||
          typeof depEntry.version !== "string"
        ) {
          continue;
        }
        const catalogName = specifier.slice("catalog:".length).trim();
        const key = `${depName}@${depEntry.version.split("(")[0]}`;
        usage[key] = usage[key] || new Set();
        usage[key].add(catalogName || "default");
      }
    }
  }
  return Object.fromEntries(
    Object.entries(usage).map(([key, names]) => [key, [...names].sort()]),
  );
}

/**
 * Drop the userinfo of a pnpm lock key and everything after a query marker, so
 * a key can be shown in a message. Keys before lockfile 9 name a tarball
 * dependency by its URL without the scheme, which can carry credentials.
 *
 * @param {string} key Lock key
 * @returns {string} The key without userinfo and query string
 */
function redactPnpmLockKey(key) {
  const text = String(key);
  const slash = text.indexOf("/");
  const head = slash < 0 ? text : text.slice(0, slash);
  const at = head.lastIndexOf("@");
  const rest = (at >= 0 ? text.slice(at + 1) : text).split("?")[0];
  return rest;
}

/**
 * Drop the userinfo from the host of a pnpm lock key such as
 * `user+token@git.example.com/org/repo/sha`.
 *
 * @param {string} key Lock key
 * @returns {string|undefined} The key from the host on, or undefined when the
 *   host has no userinfo
 */
function stripPnpmLockKeyUserinfo(key) {
  const slash = key.indexOf("/");
  const head = slash < 0 ? key : key.slice(0, slash);
  const at = head.lastIndexOf("@");
  if (at < 0) {
    return undefined;
  }
  const stripped = key.slice(at + 1);
  return stripped || undefined;
}

/**
 * Before lockfile 9, pnpm keys a tarball dependency by its URL without the
 * scheme (`@host/pkg-1.0.0.tgz`, or `user+token@host/pkg-1.0.0.tgz`), which can
 * carry credentials or a signed query string. Such a key is not a registry
 * key, so it cannot be split into a name and a version. Each of these entries
 * is re-keyed in registry form from the name and version the entry records,
 * every reference to the old key is rewritten to that version, and an entry
 * that records no name and version is dropped. An entry that pnpm resolved
 * from a git repository keeps its key without the userinfo, and the references
 * to it follow.
 *
 * @param {Object} yamlObj Parsed pnpm-lock.yaml, changed in place
 * @param {number} lockfileVersion Lockfile version
 */
function rekeyPnpmUrlLockEntries(yamlObj, lockfileVersion) {
  const packages = yamlObj?.packages;
  if (!packages || typeof packages !== "object" || lockfileVersion >= 9) {
    return;
  }
  const resolvedVersions = new Map();
  for (const key of Object.keys(packages)) {
    if (key.startsWith("/") || key.startsWith("file:")) {
      continue;
    }
    const head = key.split("/")[0];
    if (!head.includes("@")) {
      continue;
    }
    const entry = packages[key];
    const resolution = entry?.resolution;
    if (resolution?.type === "git" || resolution?.repo) {
      // A key in the `name@git+https:` form is read by parsePnpmGitLockKey(),
      // which keeps the credentials out of what it returns. Any other git
      // key is split at its slashes into the group, name and version of the
      // component, so it loses its userinfo here.
      const gitKey = stripPnpmLockKeyUserinfo(key);
      if (gitKey && !parsePnpmGitLockKey(key)) {
        if (!Object.hasOwn(packages, gitKey)) {
          packages[gitKey] = entry;
        }
        delete packages[key];
        resolvedVersions.set(key, gitKey);
      }
      continue;
    }
    delete packages[key];
    const name = typeof entry?.name === "string" ? entry.name : "";
    const version = entry?.version === undefined ? "" : String(entry.version);
    if (!name || !version) {
      resolvedVersions.set(key, "");
      continue;
    }
    const newKey =
      lockfileVersion >= 6 ? `/${name}@${version}` : `/${name}/${version}`;
    if (!Object.hasOwn(packages, newKey)) {
      packages[newKey] = entry;
    }
    resolvedVersions.set(key, version);
  }
  if (!resolvedVersions.size) {
    return;
  }
  const rewrite = (holder) => {
    if (!holder || typeof holder !== "object") {
      return;
    }
    for (const [dependencyName, value] of Object.entries(holder)) {
      if (typeof value === "string" && resolvedVersions.has(value)) {
        holder[dependencyName] = resolvedVersions.get(value);
      } else if (
        value &&
        typeof value === "object" &&
        typeof value.version === "string" &&
        resolvedVersions.has(value.version)
      ) {
        value.version = resolvedVersions.get(value.version);
      }
    }
  };
  const dependencyFields = [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
  ];
  for (const field of dependencyFields) {
    rewrite(yamlObj[field]);
  }
  for (const importer of Object.values(yamlObj.importers || {})) {
    for (const field of dependencyFields) {
      rewrite(importer?.[field]);
    }
  }
  for (const entry of Object.values(packages)) {
    for (const field of dependencyFields) {
      rewrite(entry?.[field]);
    }
  }
}

/**
 * Parse nodejs pnpm lock file
 *
 * @param {string} pnpmLock pnpm-lock.yaml file
 * @param {Object} parentComponent parent component
 * @param {Array[String]} workspacePackages Workspace packages
 * @param {Object} workspaceSrcFiles Workspace package.json files
 * @param {Object} _workspaceDirectDeps Direct dependencies of each workspace
 * @param {Object} depsWorkspaceRefs Workspace references for each dependency
 * @param {string} projectRoot Root path used to relativize pnpm-lock evidence paths
 * @param {Object<string, string>} npmrcConfig Merged npmrc configuration. Loaded from projectRoot, or the lockfile directory, when omitted
 */
export async function parsePnpmLock(
  pnpmLock,
  parentComponent = null,
  workspacePackages = [],
  workspaceSrcFiles = {},
  _workspaceDirectDeps = {},
  depsWorkspaceRefs = {},
  projectRoot = undefined,
  npmrcConfig = loadNpmrcConfig(projectRoot || dirname(pnpmLock), projectRoot),
) {
  let pkgList = [];
  const dependenciesList = [];
  const formulationList = [];
  const pnpmLockDir = dirname(pnpmLock);
  const pnpmEvidenceRoot = projectRoot ? resolve(projectRoot) : pnpmLockDir;
  const pnpmLockSrcFile = path.isAbsolute(pnpmLock)
    ? relative(pnpmEvidenceRoot, pnpmLock)
    : pnpmLock;
  // For lockfile >= 9, we need to track dev and optional packages manually
  // See: #1163
  // Moreover, we have changed >= 9 for >= 6
  // See: discussion #1359
  const possibleDevelopmentDeps = {};
  const possibleOptionalDeps = {};
  // Packages whose dependencies already received the markings above while the
  // lock entries are being read. Every walk started from that loop shares
  // these, so a package is expanded once and not once per marked package.
  // Whatever this leaves unmarked is found by the repeat passes after the loop.
  const visitedDevelopmentDeps = {};
  const visitedOptionalDeps = {};
  const dependenciesMap = {};
  let ppurl = "";
  let lockfileVersion = 0;
  const parentSubComponents = [];
  const srcFilesMap = {};
  const workspacePackageNames = {};
  const pkgRefMap = {};
  // Track references to packages that are directly installed from github.com
  const gitPkgRefs = {};
  // Directories outside the workspace that an importer links to, by ref.
  // pnpm locks no entry for them, so their components are made here.
  const linkedPackages = new Map();
  // The names a package is installed under when they differ from its own
  const aliasNames = new Map();
  const recordAlias = (ref, installedName) => {
    const target = ref.toLowerCase();
    const own = `pkg:npm/${installedName}`.toLowerCase();
    if (
      target === own ||
      target.startsWith(`${own}@`) ||
      target.startsWith(`${own}?`)
    ) {
      return;
    }
    if (!aliasNames.has(ref)) {
      aliasNames.set(ref, new Set());
    }
    aliasNames.get(ref).add(installedName);
  };
  // Raw lock file keys each package was read from, peers and patch hashes
  // included, because those are what pnpm hashed into the virtual store
  // directory names the metadata pass looks the packages up under
  const pnpmLockKeys = {};
  // pnpm could refer to packages from git sources
  const githubServerHost =
    readEnvironmentVariable("CDXGEN_GIT_HOST") || "github.com";
  // Convert workspace package names to an object to help with the lookup
  for (const w of workspacePackages || []) {
    workspacePackageNames[w] = true;
  }
  if (parentComponent?.name) {
    ppurl =
      parentComponent.purl ||
      build({
        type: "npm",
        namespace: parentComponent.group || null,
        name: parentComponent.name,
        version: parentComponent.version || null,
      });
  }
  if (safeExistsSync(pnpmLock)) {
    const lockData = readFileSync(pnpmLock, "utf8");
    const yamlDocs = parseAllDocuments(lockData);
    if (!yamlDocs) {
      return {};
    }
    let yamlObj = yamlDocs;
    if (Array.isArray(yamlDocs)) {
      try {
        // The project lockfile is always the last document
        yamlObj = yamlDocs[yamlDocs.length - 1].toJS();
      } catch (_e) {
        recordDegradation("js.pnpm-lock-unparseable", {
          ecosystem: "npm",
          tool: "pnpm",
          impact: "transitive-deps",
          path: pnpmLock,
          detail:
            "The pnpm-lock.yaml could not be parsed, so no locked versions were captured from it.",
        });
        reportMessage(
          "CDX1306",
          { file: pnpmLock },
          { ecosystem: "js", subject: pnpmLock },
        );
        return {};
      }
    }
    // Earlier documents can hold a boot document with the project's config
    // dependencies and the resolved pnpm version. It is detected by shape,
    // and a malformed document must not break the project parse.
    let bootDocObj = null;
    if (Array.isArray(yamlDocs) && yamlDocs.length > 1) {
      for (const yamlDoc of yamlDocs.slice(0, -1)) {
        let docObj;
        try {
          docObj = yamlDoc.toJS();
        } catch (_e) {
          continue;
        }
        if (isPnpmBootDocument(docObj)) {
          bootDocObj = docObj;
          break;
        }
      }
    }
    lockfileVersion = yamlObj.lockfileVersion;
    try {
      lockfileVersion = Number.parseFloat(lockfileVersion, 10);
    } catch (_e) {
      // ignore parse errors
    }
    rekeyPnpmUrlLockEntries(yamlObj, lockfileVersion);
    // The lockfile's patchedDependencies maps name@version to a hash of the
    // patch file; the patch file path itself lives in pnpm-workspace.yaml.
    const patchedDependencies = {};
    for (const [patchKey, patchValue] of Object.entries(
      yamlObj.patchedDependencies || {},
    )) {
      if (typeof patchValue === "string" && patchValue) {
        patchedDependencies[patchKey] = patchValue;
      }
    }
    const patchFiles = Object.keys(patchedDependencies).length
      ? readPnpmPatchFiles(pnpmLockDir, pnpmEvidenceRoot)
      : {};
    const catalogUsage = collectPnpmCatalogUsage(yamlObj.importers);
    Object.assign(
      gitPkgRefs,
      buildPnpmGitPkgRefs(
        yamlObj.packages || {},
        yamlObj.snapshots || {},
        npmrcConfig,
      ),
    );
    // A `file:` package is keyed by its path (`localdep@file:localdep.tgz`) and
    // pnpm copies the manifest version into its `packages` entry. Registering
    // it lets an importer that names the path resolve to the same ref the
    // package loop below builds, instead of a version made from the path.
    if (lockfileVersion >= 9) {
      for (const [lockKey, pkgEntry] of Object.entries(
        yamlObj.packages || {},
      )) {
        const fileAt = lockKey.indexOf("@file:", 1);
        if (fileAt < 1) {
          continue;
        }
        const normalizedKey = normalizePnpmLockKey(lockKey);
        if (gitPkgRefs[normalizedKey]) {
          continue;
        }
        const { group, name } = splitPnpmFilePackageName(
          lockKey.slice(0, fileAt),
        );
        gitPkgRefs[normalizedKey] = {
          group,
          name,
          // A directory dependency may have no version of its own
          version: String(pkgEntry?.version || ""),
          vcsUrl: lockKey.slice(fileAt + 1),
        };
      }
    }
    const linkedDepRef = async (linkPath, installedName, importerDir) => {
      const target = resolve(importerDir, linkPath);
      const lockPath = relative(pnpmLockDir, target).replaceAll("\\", "/");
      // A link to a member of the workspace is that member
      if (!lockPath || yamlObj.importers[lockPath]) {
        return undefined;
      }
      const manifest = join(target, "package.json");
      let linked;
      if (isScanFile(manifest, pnpmEvidenceRoot)) {
        linked = (await parseLocalPkgJsonOnce(manifest))[0];
      }
      const [group, name] = linked?.name
        ? [linked.group || "", linked.name]
        : installedName.startsWith("@")
          ? installedName.split("/")
          : ["", installedName];
      const version = linked?.version || "";
      const purl = build({
        type: "npm",
        namespace: group || null,
        name,
        version: version || null,
        qualifiers: { vcs_url: `link:${lockPath}` },
      });
      const ref = decodeURIComponent(purl);
      linkedPackages.set(ref, {
        group,
        name,
        version,
        purl,
        "bom-ref": ref,
        type: "library",
        properties: [
          { name: "internal:SrcFile", value: pnpmLockSrcFile },
          { name: "cdx:npm:isLink", value: "true" },
        ],
        evidence: {
          identity: {
            field: "purl",
            confidence: 1,
            methods: [
              {
                technique: "manifest-analysis",
                confidence: 1,
                value: pnpmLockSrcFile,
              },
            ],
          },
        },
      });
      return ref;
    };
    const importerDepRef = async (versionObj, installedName, importerDir) => {
      const spec =
        typeof versionObj === "object" ? versionObj?.version : versionObj;
      if (spec?.startsWith("link:")) {
        const linkedRef = await linkedDepRef(
          spec.slice("link:".length),
          installedName,
          importerDir,
        );
        if (linkedRef) {
          recordAlias(linkedRef, installedName);
          return linkedRef;
        }
      }
      const ref = await getPnpmDepPurl(
        versionObj,
        installedName,
        gitPkgRefs,
        importerDir,
        githubServerHost,
        npmrcConfig,
        pnpmEvidenceRoot,
      );
      recordAlias(ref, installedName);
      return ref;
    };
    // This logic matches the pnpm list command to include only direct dependencies
    if (ppurl !== "" && yamlObj?.importers) {
      // In lock file version 6, direct dependencies is under importers
      const rootDirectDeps =
        lockfileVersion >= 6
          ? yamlObj.importers["."]?.dependencies || {}
          : yamlObj.dependencies || {};
      const rootDevDeps =
        lockfileVersion >= 6
          ? yamlObj.importers["."]?.devDependencies || {}
          : {};
      const rootOptionalDeps =
        lockfileVersion >= 6
          ? yamlObj.importers["."]?.optionalDependencies || {}
          : {};
      const rootPeerDeps =
        lockfileVersion >= 6
          ? yamlObj.importers["."]?.peerDependencies || {}
          : {};
      const ddeplist = new Set();
      // Find the root dev dependencies
      for (const rdk of Object.keys(rootDevDeps)) {
        const dpurl = await importerDepRef(rootDevDeps[rdk], rdk, pnpmLockDir);
        // Dev dependencies are still edges from the root: a monorepo root often
        // declares only devDependencies (the build tooling), and without this
        // edge the root component under-reports what the install pulls in.
        // See #2020.
        ddeplist.add(dpurl);
        if (lockfileVersion >= 6) {
          // A dev dependency of the workspace is a direct dependency, so it is
          // never optional, even when a package lists it as an optional peer.
          possibleOptionalDeps[dpurl] = false;
        }
        possibleDevelopmentDeps[dpurl] = true;
      }
      // Find the root optional and peer dependencies. They are edges from the
      // root like the others: the version chooser picks the copy a project
      // file uses from the root's direct dependencies, so an import of an
      // optional package would otherwise go to another installed version.
      for (const rdk of Object.keys({ ...rootOptionalDeps, ...rootPeerDeps })) {
        const versionObj = rootOptionalDeps[rdk] || rootPeerDeps[rdk];
        const dpurl = await importerDepRef(versionObj, rdk, pnpmLockDir);
        ddeplist.add(dpurl);
        possibleOptionalDeps[dpurl] = true;
        possibleDevelopmentDeps[dpurl] = false;
      }
      // Find the root direct dependencies
      for (const dk of Object.keys(rootDirectDeps)) {
        const dpurl = await importerDepRef(rootDirectDeps[dk], dk, pnpmLockDir);
        ddeplist.add(dpurl);
        if (lockfileVersion >= 6) {
          // These are direct dependencies so cannot be optional
          possibleOptionalDeps[dpurl] = false;
        }
        possibleDevelopmentDeps[dpurl] = false;
      }
      // pnpm-lock.yaml contains more than root dependencies in importers
      // we do what we did above but for all the other components
      for (const importedComponentName of Object.keys(yamlObj?.importers)) {
        // if component name is '.' continue loop
        if (importedComponentName === ".") {
          continue;
        }
        const componentDeps =
          yamlObj?.importers[importedComponentName]?.["dependencies"] || {};
        const componentDevDeps =
          yamlObj?.importers[importedComponentName]?.["devDependencies"] || {};
        const componentOptionalDeps =
          yamlObj?.importers[importedComponentName]?.["optionalDependencies"] ||
          {};
        const componentPeerDeps =
          yamlObj?.importers[importedComponentName]?.["peerDependencies"] || {};
        if (
          DEBUG_MODE &&
          !Object.keys(componentDeps).length &&
          Object.keys(componentDevDeps).length
        ) {
          console.log(
            `The workspace ${importedComponentName} declares only devDependencies, so its dependency tree is scoped as development. --required-only will exclude these components.`,
          );
        }
        let compPurl;
        let pkgSrcFile;
        let fallbackMode = true;
        // The importer key is a path written by the lock file, so the
        // manifest it leads to has to stay inside the scan.
        const importerManifest = join(
          pnpmLockDir,
          importedComponentName,
          "package.json",
        );
        if (isScanFile(importerManifest, pnpmEvidenceRoot)) {
          pkgSrcFile = importerManifest;
          const importedComponentObj = await parseLocalPkgJsonOnce(pkgSrcFile);
          if (importedComponentObj.length) {
            const version = importedComponentObj[0].version;
            compPurl = build({
              type: "npm",
              namespace: importedComponentObj[0]?.group || null,
              name: importedComponentObj[0]?.name,
              version: version || null,
            });
            const compRef = decodeURIComponent(compPurl);
            // Add this package to the root dependency list and parent component
            ddeplist.add(compRef);
            const psObj = {
              group: importedComponentObj[0]?.group,
              name: importedComponentObj[0]?.name,
              version,
              type: "application",
              purl: compPurl,
              "bom-ref": compRef,
            };
            const purlNoVersion = build({
              type: "npm",
              namespace: importedComponentObj[0]?.group || null,
              name: importedComponentObj[0]?.name,
              version: version || null,
            });
            const matchRef =
              workspacePackageNames[decodeURIComponent(purlNoVersion)] ||
              workspacePackageNames[compRef];
            const matchSrcFile =
              workspaceSrcFiles[decodeURIComponent(purlNoVersion)] ||
              workspaceSrcFiles[compRef];
            if (matchRef || matchSrcFile) {
              psObj.properties = [
                { name: "internal:is_workspace", value: "true" },
              ];
            }
            if (matchSrcFile) {
              psObj.properties.push({
                name: "internal:SrcFile",
                value: matchSrcFile,
              });
              psObj.properties.push({
                name: "internal:virtual_path",
                value: relative(dirname(pnpmLock), dirname(matchSrcFile)),
              });
            }
            parentSubComponents.push(psObj);
            fallbackMode = false;
          }
        }
        if (fallbackMode) {
          const name = importedComponentName.split("/");
          const lastname = name[name.length - 1];
          // let subpath = name.filter(part => part !== '.' && part !== '..').join('/');
          const subpath = name
            .join("/")
            .replaceAll("../", "")
            .replaceAll("./", "");
          const fallback = {
            type: "npm",
            namespace: parentComponent.group || null,
            name: `${parentComponent.name}/${lastname}`,
            version: parentComponent.version || "latest" || null,
          };
          // A key such as "/a" or "a//b" has no subpath form
          compPurl =
            tryBuildPurl({ ...fallback, subpath: subpath || null }) ||
            build(fallback);
        }
        // Find the component optional dependencies
        const comDepList = new Set();
        for (const cdk of Object.keys(componentDeps)) {
          const versionObj = componentDeps[cdk];
          const depRef = await importerDepRef(
            versionObj,
            cdk,
            join(pnpmLockDir, importedComponentName),
          );
          // This is a definite dependency of this component
          comDepList.add(depRef);
          possibleOptionalDeps[depRef] = false;
          possibleDevelopmentDeps[depRef] = false;
          // Track the package.json files
          if (pkgSrcFile) {
            if (!srcFilesMap[depRef]) {
              srcFilesMap[depRef] = [];
            }
            srcFilesMap[depRef].push(pkgSrcFile);
          }
        }
        for (const cdk of Object.keys(componentDevDeps)) {
          const devDpRef = await importerDepRef(
            componentDevDeps[cdk],
            cdk,
            join(pnpmLockDir, importedComponentName),
          );
          if (lockfileVersion >= 6) {
            possibleOptionalDeps[devDpRef] = false;
          }
          // A runtime declaration elsewhere in the workspace wins over this
          // one, so the package stays in the required set below.
          if (possibleDevelopmentDeps[devDpRef] !== false) {
            possibleDevelopmentDeps[devDpRef] = true;
          }
          // This is also a dependency of this component
          comDepList.add(devDpRef);
        }
        // Optional and peer dependencies are edges from the member too, so a
        // file of the member is credited to the version the member declares.
        for (const cdk of Object.keys({
          ...componentOptionalDeps,
          ...componentPeerDeps,
        })) {
          const depRef = await importerDepRef(
            componentOptionalDeps[cdk] || componentPeerDeps[cdk],
            cdk,
            join(pnpmLockDir, importedComponentName),
          );
          comDepList.add(depRef);
          if (possibleOptionalDeps[depRef] !== false) {
            possibleOptionalDeps[depRef] = true;
          }
          possibleDevelopmentDeps[depRef] = false;
        }
        dependenciesList.push({
          ref: decodeURIComponent(compPurl),
          dependsOn: [...comDepList].sort(),
        });
      }
      dependenciesList.push({
        ref: decodeURIComponent(ppurl),
        dependsOn: [...ddeplist].sort(),
      });
    }
    const packages = yamlObj.packages || {};
    // snapshots is a new key under lockfile version 9
    const snapshots = yamlObj.snapshots || {};
    const pkgKeys = { ...Object.keys(packages), ...Object.keys(snapshots) };
    // A lock entry named `__proto__` is not a real package: emitting it as a
    // component produces SBOM data that breaks naive JSON consumers, and the
    // name can never come from the npm registry. Legitimate names such as
    // `constructor` or `prototype` are unaffected.
    const protoLockKey = /(^|\/)__proto__(@|$)/;
    // A peer-suffixed key without a dependency list of its own inherits the
    // list of its base entry. Every such key builds the base entry's bom-ref,
    // so the inherited list is handed out only once per base entry; resolving
    // it again for each key adds nothing to the graph and costs keys x deps.
    const inheritedDepLists = new Set();
    const ownOrInheritedDeps = (lockKey, baseKey, field) => {
      const ownList = packages[lockKey]?.[field] || snapshots[lockKey]?.[field];
      if (ownList) {
        return ownList;
      }
      const inheritedKey = `${field}|${baseKey}`;
      if (inheritedDepLists.has(inheritedKey)) {
        return {};
      }
      inheritedDepLists.add(inheritedKey);
      return packages[baseKey]?.[field] || snapshots[baseKey]?.[field] || {};
    };
    for (const k in pkgKeys) {
      // Eg: @babel/code-frame/7.10.1
      // In lockfileVersion 6, /@babel/code-frame@7.18.6
      let fullName = pkgKeys[k].replace("/@", "@");
      // Handle /vite@4.2.1(@types/node@18.15.11) in lockfileVersion 6
      if (lockfileVersion >= 6 && fullName.includes("(")) {
        fullName = fullName.split("(")[0];
      }
      if (protoLockKey.test(pkgKeys[k]) || protoLockKey.test(fullName)) {
        continue;
      }
      const parts = fullName.split("/");
      const packageNode =
        packages[pkgKeys[k]] ||
        snapshots[pkgKeys[k]] ||
        packages[fullName] ||
        snapshots[fullName];
      if (!packageNode) {
        continue;
      }
      const resolution =
        packages[pkgKeys[k]]?.resolution ||
        snapshots[pkgKeys[k]]?.resolution ||
        packages[fullName]?.resolution ||
        snapshots[fullName]?.resolution;
      const integrity = resolution?.integrity;
      const tarball = resolution?.tarball;
      const cpu =
        packages[pkgKeys[k]]?.cpu ||
        snapshots[pkgKeys[k]]?.cpu ||
        packages[fullName]?.cpu ||
        snapshots[fullName]?.cpu;
      const os =
        packages[pkgKeys[k]]?.os ||
        snapshots[pkgKeys[k]]?.os ||
        packages[fullName]?.os ||
        snapshots[fullName]?.os;
      const libc =
        packages[pkgKeys[k]]?.libc ||
        snapshots[pkgKeys[k]]?.libc ||
        packages[fullName]?.libc ||
        snapshots[fullName]?.libc;
      // In lock file version 9, dependencies is under snapshots
      const deps = ownOrInheritedDeps(pkgKeys[k], fullName, "dependencies");
      const optionalDeps = ownOrInheritedDeps(
        pkgKeys[k],
        fullName,
        "optionalDependencies",
      );
      const _peerDeps =
        packages[pkgKeys[k]]?.peerDependencies ||
        snapshots[pkgKeys[k]]?.peerDependencies ||
        packages[fullName]?.peerDependencies ||
        snapshots[fullName]?.peerDependencies ||
        {};
      // Track the explicit optional dependencies of this package
      for (const opkgName of Object.keys(optionalDeps)) {
        let vers = optionalDeps[opkgName];
        if (vers?.includes("(")) {
          vers = vers.split("(")[0];
        }
        let opurlString;
        if (vers.includes("@")) {
          // An aliased optional dependency records `name@version`, and the
          // version may carry semver build metadata that must be escaped.
          const aliasParts = parsePurlLoose(`pkg:npm/${vers}`);
          opurlString = aliasParts
            ? npmPurl(
                aliasParts.namespace
                  ? `${aliasParts.namespace}/${aliasParts.name}`
                  : aliasParts.name,
                aliasParts.version,
              )
            : npmPurl(opkgName, vers);
        } else {
          opurlString = npmPurl(opkgName, vers);
        }
        const obomRef = decodeURIComponent(opurlString);
        if (possibleOptionalDeps[obomRef] === undefined) {
          possibleOptionalDeps[obomRef] = true;
        }
        recordAlias(obomRef, opkgName);
      }
      let scope =
        packageNode.dev === true || packageNode.optional === true
          ? "optional"
          : undefined;
      // In v9, a package can be declared optional in more places :(
      if (
        lockfileVersion >= 9 &&
        (packages[pkgKeys[k]]?.optional === true ||
          snapshots[pkgKeys[k]]?.optional === true ||
          packages[fullName]?.optional === true ||
          snapshots[fullName]?.optional === true)
      ) {
        scope = "optional";
      }
      if (parts?.length) {
        let name = "";
        let version = "";
        let group = "";
        let srcUrl;
        const hasBin = packageNode?.hasBin;
        const deprecatedMessage = packageNode?.deprecated;
        const parsedGitKey =
          parsePnpmGitLockKey(fullName) || parsePnpmGitLockKey(pkgKeys[k]);
        if (parsedGitKey) {
          group = parsedGitKey.group;
          name = parsedGitKey.name;
          version =
            gitPkgRefs[parsedGitKey.fullName]?.version ||
            gitPkgRefs[parsedGitKey.packageName]?.version ||
            packageNode.version ||
            resolution?.commit ||
            "";
          const repo =
            resolution?.repo || gitPkgRefs[parsedGitKey.fullName]?.repo || "";
          const commit =
            resolution?.commit ||
            gitPkgRefs[parsedGitKey.fullName]?.commit ||
            "";
          if (repo && commit) {
            srcUrl = `${repo}#${commit}`;
          } else {
            srcUrl =
              gitPkgRefs[parsedGitKey.fullName]?.vcsUrl || parsedGitKey.gitSpec;
          }
        } else if (lockfileVersion >= 9 && fullName.includes("@")) {
          // ci-info@https://codeload.github.com/watson/ci-info/tar.gz/f43f6a1cefff47fb361c88cf4b943fdbcaafe540
          const possibleHttpParts = fullName.split("@");
          if (
            possibleHttpParts[possibleHttpParts.length - 1].startsWith("http")
          ) {
            srcUrl = possibleHttpParts[possibleHttpParts.length - 1];
            name = fullName.replace(`@${srcUrl}`, "");
            version = srcUrl.split("/").pop();
          } else if (
            possibleHttpParts[possibleHttpParts.length - 1].startsWith("file")
          ) {
            srcUrl = possibleHttpParts[possibleHttpParts.length - 1];
            ({ group, name } = splitPnpmFilePackageName(
              fullName.replace(`@${srcUrl}`, ""),
            ));
            // The key names the path, not a version. pnpm copies the version
            // from the package's own manifest into its `packages` entry, and
            // that may carry semver build metadata (`2.0.0+local`).
            version = String(
              packages[pkgKeys[k]]?.version ||
                packages[fullName]?.version ||
                "",
            );
          } else {
            group = parts.length > 1 ? parts[0] : "";
            const tmpA = parts[parts.length - 1].split("@");
            if (tmpA.length > 1) {
              name = tmpA[0];
              version = tmpA[1];
            }
            if (version?.includes("(")) {
              version = version.split("(")[0];
            }
          }
        } else if (
          lockfileVersion >= 6 &&
          lockfileVersion < 9 &&
          fullName.includes("@")
        ) {
          const tmpA = parts[parts.length - 1].split("@");
          group = parts[0];
          if (parts.length === 2 && tmpA.length > 1) {
            name = tmpA[0];
            version = tmpA[1];
          } else {
            thoughtLog(
              `Unable to split the lock key ${redactPnpmLockKey(pkgKeys[k])}`,
            );
          }
        } else {
          if (parts.length === 2) {
            name = parts[0];
            version = parts[1];
          } else if (parts.length === 3) {
            group = parts[0];
            name = parts[1];
            version = parts[2];
          }
        }
        // Let's have some warnings till we fully support pnpm 8
        if (!name) {
          if (gitPkgRefs[fullName]) {
            name = gitPkgRefs[fullName].name;
            group = gitPkgRefs[fullName].group;
            version = gitPkgRefs[fullName].version;
          } else if (parts?.length >= 3 && parts[0] === githubServerHost) {
            version = parts[parts.length - 1];
            name = parts[parts.length - 2];
            group = parts.length === 4 ? `@${parts[parts.length - 3]}` : "";
            gitPkgRefs[fullName] = {
              group,
              name,
              version,
              purl: build({
                type: "npm",
                namespace: group || null,
                name: name,
                version: version || null,
              }),
            };
          } else {
            reportMessage(
              "CDX1111",
              { reason: "a pnpm lock file entry has no name or version" },
              { ecosystem: "js", subject: redactPnpmLockKey(pkgKeys[k]) },
            );
            continue;
          }
        }
        if (name.indexOf("file:") !== 0) {
          // The version segment of a lockfile 5 key carries the peer-dependency
          // resolution, eg /@wdio/utils/7.26.0_typescript@6.0.2. Normalising here,
          // before the purl exists, keeps `version`, `purl` and `bom-ref` in
          // agreement and keeps the bom-ref equal to the purl, which trimComponents
          // and dedupeBom both rely on.
          version = stripPnpmPeerSuffix(version);
          // The raw key names the peer resolutions pnpm hashed into the
          // virtual store directory name, so it is kept for pnpmMetadata.
          // Several keys can hold the same name and version, one per peer
          // combination, and each names its own directory.
          const pkgLookupKey = pnpmPkgLookupKey(group, name, version);
          if (!pnpmLockKeys[pkgLookupKey]) {
            pnpmLockKeys[pkgLookupKey] = [];
          }
          if (!pnpmLockKeys[pkgLookupKey].includes(pkgKeys[k])) {
            pnpmLockKeys[pkgLookupKey].push(pkgKeys[k]);
          }
          const gitEntry =
            gitPkgRefs[parsedGitKey?.fullName] ||
            gitPkgRefs[parsedGitKey?.packageName];
          const purlQualifiers = srcUrl
            ? buildNpmGitPurlQualifiers(srcUrl, group, npmrcConfig)
            : null;
          const purlString = build({
            type: "npm",
            namespace: group || null,
            name: name,
            version: version || null,
            qualifiers: purlQualifiers || null,
          });
          const bomRef = decodeURIComponent(purlString);
          if (
            packageNode.dev === true &&
            possibleDevelopmentDeps[bomRef] === undefined
          ) {
            possibleDevelopmentDeps[bomRef] = true;
          }
          const isBaseOptional = possibleOptionalDeps[bomRef];
          // optionalDependencies are tracked separately because they may still
          // be runtime-relevant and should keep the CycloneDX optional scope.
          // packageNode.dev captures explicit dev-only packages from the lock
          // entry, while possibleDevelopmentDeps lets that marking propagate to
          // transitive dependencies discovered through the dependency graph.
          const isBaseDevelopment =
            packageNode.dev === true ||
            possibleDevelopmentDeps[bomRef] === true;
          const deplist = [];
          for (let dpkgName of Object.keys(deps)) {
            const installedName = dpkgName;
            let vers = deps[dpkgName];
            if (vers?.includes("(")) {
              vers = vers.split("(")[0];
            }
            // A value beginning with a "/" is never a version - it is an alias
            // pointing at another lock entry, which pnpm writes in its package-key
            // shape. The dual-published *-cjs shims are the common source of these,
            // and from lockfile v6 they lose the leading slash, so those are trusted
            // as aliases on the strength of the name alone.
            // Eg: '@wdio/utils-cjs': /@wdio/utils/7.26.0_typescript@6.0.2
            //     string-width-cjs: string-width@4.2.3
            const aliasRef =
              vers?.startsWith("/") || dpkgName.endsWith("-cjs")
                ? parsePnpmAliasRef(vers)
                : undefined;
            if (aliasRef) {
              dpkgName = aliasRef.name;
              vers = aliasRef.version;
            }
            // A dependency value carries the same peer-resolution suffix as the lock
            // key it points at, eg jest-cli: 25.5.1_jest-resolve@25.5.1. Stripping it
            // here is what keeps this ref equal to that package's bom-ref.
            vers = stripPnpmPeerSuffix(vers);
            if (vers.includes("file:") || vers.includes("link:")) {
              vers = await getVersionNumPnpm(
                vers.split("@").pop(),
                undefined,
                pnpmEvidenceRoot,
              );
            }
            // With overrides version could be like this: @nolyfill/side-channel@1.0.29
            // An alias has already been split into its name and version, and its
            // version legitimately contains an @ when it carries a peer suffix, so
            // it must not be re-split here.
            if (!aliasRef && vers.includes("@")) {
              const overrideVersion = vers.split("@").pop();
              dpkgName = vers
                .replace(`@${overrideVersion}`, "")
                .replace(/^\//, "");
              vers = overrideVersion;
            }
            // A file: dependency has the ref of the lock entry it names
            const lockedFile =
              deps[installedName].startsWith("file:") &&
              gitPkgRefs[
                normalizePnpmLockKey(`${installedName}@${deps[installedName]}`)
              ];
            const dbomRef = lockedFile
              ? await getPnpmDepPurl(
                  deps[installedName],
                  installedName,
                  gitPkgRefs,
                  pnpmLockDir,
                  githubServerHost,
                  npmrcConfig,
                  pnpmEvidenceRoot,
                )
              : decodeURIComponent(npmPurl(dpkgName, vers));
            recordAlias(dbomRef, installedName);
            deplist.push(dbomRef);
            // If the base package is optional, make the dependencies optional too
            // We need to repeat the optional detection down the line to find these new packages
            if (isBaseOptional && possibleOptionalDeps[dbomRef] === undefined) {
              possibleOptionalDeps[dbomRef] = true;
              scope = "optional";
              _markTreeOptional(
                dbomRef,
                dependenciesMap,
                possibleOptionalDeps,
                visitedOptionalDeps,
              );
            }
            if (
              isBaseDevelopment &&
              possibleDevelopmentDeps[dbomRef] === undefined
            ) {
              possibleDevelopmentDeps[dbomRef] = true;
              _markTreeDevelopment(
                dbomRef,
                dependenciesMap,
                possibleDevelopmentDeps,
                visitedDevelopmentDeps,
              );
            }
          }
          if (!dependenciesMap[bomRef]) {
            dependenciesMap[bomRef] = [];
          }

          // Append in place: concat() would copy everything collected so far
          // for each lock key that builds this bom-ref.
          for (const dbomRef of deplist) {
            dependenciesMap[bomRef].push(dbomRef);
          }
          const properties = [
            {
              name: "internal:SrcFile",
              value: pnpmLockSrcFile,
            },
          ];
          if (hasBin) {
            properties.push({
              name: "cdx:npm:has_binary",
              value: "true",
            });
          }
          if (deprecatedMessage) {
            properties.push({
              name: "cdx:npm:deprecation_notice",
              value: deprecatedMessage,
            });
          }
          const patchKey = `${group ? `${group}/${name}` : name}@${version}`;
          const patchHash = patchedDependencies[patchKey];
          if (patchHash) {
            // The component keeps its upstream purl, so vulnerability matching
            // sees the published version the patch was applied to. See #803.
            properties.push({
              name: "cdx:pnpm:patched",
              value: "true",
            });
            properties.push({
              name: "cdx:pnpm:patchHash",
              value: patchHash,
            });
            if (patchFiles[patchKey]) {
              properties.push({
                name: "cdx:pnpm:patchFile",
                value: patchFiles[patchKey],
              });
            }
          }
          const catalogNames = catalogUsage[patchKey];
          if (catalogNames?.length) {
            // The version is pinned by a catalog entry in pnpm-workspace.yaml
            // and not by the importer's own package.json. See #4611.
            properties.push({
              name: "cdx:pnpm:catalog",
              value: catalogNames.join(","),
            });
          }
          const binary_metadata = { os, cpu, libc };
          Object.entries(binary_metadata).forEach(([key, value]) => {
            if (!value) return;
            properties.push({
              name: `cdx:npm:${key}`,
              value: Array.isArray(value) ? value.join(", ") : value,
            });
          });
          if (srcFilesMap[decodeURIComponent(purlString)]) {
            for (const sf of srcFilesMap[decodeURIComponent(purlString)]) {
              properties.push({
                name: "cdx:npm:package_json",
                value: relative(pnpmEvidenceRoot, sf).replaceAll("\\", "/"),
              });
            }
          }
          const purlNoVersion = build({
            type: "npm",
            namespace: group || null,
            name: name,
          });
          let packageType = "library";
          const theBomRef = decodeURIComponent(purlString);
          if (
            workspacePackageNames[decodeURIComponent(purlNoVersion)] ||
            workspacePackageNames[theBomRef]
          ) {
            properties.push({
              name: "internal:is_workspace",
              value: "true",
            });
            packageType = "application";
            const wsSrcFile =
              workspaceSrcFiles[decodeURIComponent(purlNoVersion)] ||
              workspaceSrcFiles[theBomRef];
            if (wsSrcFile) {
              properties.push({
                name: "internal:virtual_path",
                value: relative(dirname(pnpmLock), dirname(wsSrcFile)),
              });
            }
          }
          // Capture all the workspaces that directly depend on this package and their source file
          for (const wref of Array.from(
            depsWorkspaceRefs[purlNoVersion] ||
              depsWorkspaceRefs[purlString] ||
              [],
          )) {
            // This cycle shouldn't happen, but we can't be sure
            if (wref === purlString) {
              continue;
            }
            properties.push({
              name: "internal:workspaceRef",
              value: wref,
            });
            if (workspaceSrcFiles[wref]) {
              properties.push({
                name: "internal:workspaceSrcFile",
                value: workspaceSrcFiles[wref],
              });
            }
            // Add workspaceRef to the dependent components as well
            for (const dref of dependenciesMap[theBomRef]) {
              if (!depsWorkspaceRefs[dref]) {
                depsWorkspaceRefs[dref] = [];
              }
              if (!depsWorkspaceRefs[dref].includes(wref)) {
                depsWorkspaceRefs[dref].push(wref);
              }
              if (dependenciesMap[dref]) {
                for (const l2ref of dependenciesMap[dref]) {
                  if (!depsWorkspaceRefs[l2ref]) {
                    depsWorkspaceRefs[l2ref] = [];
                  }
                  if (!depsWorkspaceRefs[l2ref].includes(wref)) {
                    depsWorkspaceRefs[l2ref].push(wref);
                  }
                }
              }
            }
          }
          const thePkg = {
            group: group,
            name: name,
            version: version,
            purl: purlString,
            "bom-ref": theBomRef,
            type: packageType,
            scope,
            _integrity: integrity,
            properties,
            evidence: {
              identity: {
                field: "purl",
                confidence: 1,
                methods: [
                  {
                    technique: "manifest-analysis",
                    confidence: 1,
                    value: pnpmLockSrcFile,
                  },
                ],
              },
            },
          };
          if (tarball) {
            thePkg.externalReferences = [
              {
                type: "distribution",
                url: sanitizeBomReferenceUrl(tarball),
              },
            ];
          } else if (gitEntry?.externalReferences?.length) {
            thePkg.externalReferences = gitEntry.externalReferences;
          }
          if (possibleOptionalDeps[thePkg["bom-ref"]]) {
            setNpmOptionalProperty(thePkg);
          }
          // Don't add internal workspace packages to the components list
          if (thePkg.type !== "application") {
            if (pkgRefMap[theBomRef]) {
              continue;
            }
            pkgList.push(thePkg);
          }
          pkgRefMap[thePkg["bom-ref"]] = thePkg;
        }
      }
    }
    for (const [ref, linked] of linkedPackages) {
      if (!pkgRefMap[ref]) {
        pkgList.push(linked);
        pkgRefMap[ref] = linked;
        dependenciesMap[ref] ||= [];
      }
    }
    // Config dependencies and the resolved pnpm version live in the boot
    // document. pnpm installs config dependencies before anything else and
    // they may run hooks, so they are reported as components even though
    // they are not part of the project dependency graph.
    if (bootDocObj) {
      const bootImporter = bootDocObj.importers?.["."];
      const configDeps = bootImporter?.configDependencies;
      if (configDeps && typeof configDeps === "object") {
        for (const [depName, depEntry] of Object.entries(configDeps)) {
          const version =
            typeof depEntry === "string" ? depEntry : depEntry?.version;
          if (!depName || !version || protoLockKey.test(depName)) {
            continue;
          }
          let group = "";
          let name = depName;
          const slashIdx = name.indexOf("/");
          if (name.startsWith("@") && slashIdx > 0) {
            group = name.slice(0, slashIdx);
            name = name.slice(slashIdx + 1);
          }
          const purlString = build({
            type: "npm",
            namespace: group || null,
            name,
            version,
          });
          const bomRef = decodeURIComponent(purlString);
          const bootLockKey = `${depName}@${version}`;
          // The boot document holds its own package keys, which reach the
          // metadata pass the same way the main lock file keys do
          const bootLookupKey = pnpmPkgLookupKey(group, name, version);
          if (!pnpmLockKeys[bootLookupKey]) {
            pnpmLockKeys[bootLookupKey] = [];
          }
          if (!pnpmLockKeys[bootLookupKey].includes(bootLockKey)) {
            pnpmLockKeys[bootLookupKey].push(bootLockKey);
          }
          const bootEntry =
            bootDocObj.packages?.[bootLockKey] ||
            bootDocObj.snapshots?.[bootLockKey];
          const existingPkg = pkgRefMap[bomRef];
          if (existingPkg) {
            // The package is also a runtime dependency of the project, so
            // keep that component and record the additional config role.
            existingPkg.properties = existingPkg.properties || [];
            if (
              !existingPkg.properties.some(
                (p) => p.name === "cdx:pnpm:configDependency",
              )
            ) {
              existingPkg.properties.push({
                name: "cdx:pnpm:configDependency",
                value: "true",
              });
            }
          } else {
            const thePkg = {
              group,
              name,
              version,
              purl: purlString,
              "bom-ref": bomRef,
              type: "library",
              _integrity: bootEntry?.resolution?.integrity,
              properties: [
                { name: "internal:SrcFile", value: pnpmLockSrcFile },
                { name: "cdx:pnpm:configDependency", value: "true" },
              ],
              evidence: {
                identity: {
                  field: "purl",
                  confidence: 1,
                  methods: [
                    {
                      technique: "manifest-analysis",
                      confidence: 1,
                      value: pnpmLockSrcFile,
                    },
                  ],
                },
              },
            };
            pkgList.push(thePkg);
            pkgRefMap[bomRef] = thePkg;
          }
        }
      }
      const pnpmVersion =
        bootImporter?.packageManagerDependencies?.pnpm?.version;
      if (pnpmVersion) {
        // The pnpm version resolved for this project belongs next to the
        // other build tools in the formulation section. Like the toolchain
        // components there, it carries no bom-ref so that it cannot collide
        // with the document's bom-ref namespace.
        formulationList.push({
          type: "application",
          name: "pnpm",
          version: pnpmVersion,
          purl: build({
            type: "npm",
            namespace: null,
            name: "pnpm",
            version: pnpmVersion,
          }),
          description:
            "pnpm version resolved for this project, read from the lockfile boot document.",
          properties: [{ name: "internal:SrcFile", value: pnpmLockSrcFile }],
        });
      }
    }
  }
  // We need to repeat optional packages detection
  if (Object.keys(possibleOptionalDeps).length) {
    // The dependency graph is complete now, so this pass expands every package
    // afresh, and shares one map to do that only once.
    const revisitedOptionalDeps = {};
    for (const apkg of pkgList) {
      if (!apkg.scope) {
        if (possibleOptionalDeps[apkg["bom-ref"]]) {
          apkg.scope = "optional";
          _markTreeOptional(
            apkg["bom-ref"],
            dependenciesMap,
            possibleOptionalDeps,
            revisitedOptionalDeps,
          );
        }
      }
    }
  }
  // Repeat development dependency detection after the dependency graph is fully
  // built, since a single package iteration can encounter a dev-only component
  // before its own dependency list has been captured in dependenciesMap.
  const revisitedDevelopmentDeps = {};
  for (const dependencyRef of Object.keys(possibleDevelopmentDeps)) {
    if (possibleDevelopmentDeps[dependencyRef] === true) {
      _markTreeDevelopment(
        dependencyRef,
        dependenciesMap,
        possibleDevelopmentDeps,
        revisitedDevelopmentDeps,
      );
    }
  }

  // Problem: We might have over aggressively marked a package as optional even it is both required and optional
  // The below loops ensure required packages continue to stay required
  // See #1184
  const requiredDependencies = {};
  const requiredDependencyStack = [];
  // Initialize the required dependency stack
  for (const dependency in possibleOptionalDeps) {
    // A package declared only as a development dependency is direct but not
    // part of the runtime set, so it keeps the scope the development pass
    // gives it.
    if (
      possibleOptionalDeps[dependency] === false &&
      possibleDevelopmentDeps[dependency] !== true
    ) {
      requiredDependencyStack.push(dependency);
    }
  }

  // Walk the required dependency stack iteratively and mark it as required
  while (requiredDependencyStack.length > 0) {
    const requiredDependencyRef = requiredDependencyStack.pop();
    if (!requiredDependencies[requiredDependencyRef]) {
      requiredDependencies[requiredDependencyRef] = true;
      if (dependenciesMap[requiredDependencyRef]) {
        for (const subDependencyRef of dependenciesMap[requiredDependencyRef]) {
          requiredDependencyStack.push(subDependencyRef);
        }
      }
    }
  }
  // Ensure any required dependency is not scoped optionally
  for (const apkg of pkgList) {
    if (requiredDependencies[apkg["bom-ref"]]) {
      apkg.scope = undefined;
    }
    if (
      !requiredDependencies[apkg["bom-ref"]] &&
      possibleDevelopmentDeps[apkg["bom-ref"]]
    ) {
      if (!apkg.scope) {
        apkg.scope = "optional";
      }
      setNpmDevelopmentProperty(apkg);
    }
    if (aliasNames.has(apkg["bom-ref"])) {
      apkg.properties.push({
        name: "cdx:pnpm:alias",
        value: [...aliasNames.get(apkg["bom-ref"])].sort().join(","),
      });
    }
    // There are no workspaces so exit early
    if (!Object.keys(workspacePackageNames).length) {
      continue;
    }
    const purlNoVersion = decodeURIComponent(
      build({ type: "npm", namespace: apkg.group || null, name: apkg.name }),
    );
    const wsRefs =
      depsWorkspaceRefs[apkg["bom-ref"]] || depsWorkspaceRefs[purlNoVersion];
    // There is a workspace reference
    if (wsRefs?.length) {
      const wsprops = apkg.properties.filter(
        (p) => p.name === "internal:workspaceRef",
      );
      // workspace properties are already set.
      if (wsprops.length) {
        continue;
      }
      for (const wref of wsRefs) {
        // Such a cycle should never happen, but we can't sure
        if (wref === apkg["bom-ref"]) {
          continue;
        }
        apkg.properties.push({
          name: "internal:workspaceRef",
          value: wref,
        });
        const purlObj = Purl.parse(apkg.purl);
        purlObj.version = undefined;
        const wrefNoVersion = decodeURIComponent(purlObj.toString());
        const wsrcFile =
          workspaceSrcFiles[wref] || workspaceSrcFiles[wrefNoVersion];
        if (wsrcFile) {
          apkg.properties.push({
            name: "internal:workspaceSrcFile",
            value: wsrcFile,
          });
        }
        // Repeat for the children
        _setTreeWorkspaceRef(
          dependenciesMap,
          apkg["bom-ref"],
          pkgRefMap,
          wref,
          wsrcFile,
          depsWorkspaceRefs,
        );
      }
    }
  }

  if (Object.keys(dependenciesMap).length) {
    for (const aref of Object.keys(dependenciesMap)) {
      dependenciesList.push({
        ref: aref,
        dependsOn: [...new Set(dependenciesMap[aref])].sort(),
      });
    }
  }

  // Enhance metadata from local node_modules if available
  if (pkgList?.length) {
    pkgList = await pnpmMetadata(pkgList, pnpmLock, pnpmLockKeys);
  }

  if (shouldFetchPackageMetadata() && pkgList?.length) {
    if (DEBUG_MODE) {
      console.log(
        `About to fetch npm registry metadata for ${pkgList.length} packages in parsePnpmLock`,
      );
    }
    pkgList = await getNpmMetadata(pkgList, undefined, { npmrcConfig });
  }
  const result = {
    pkgList,
    dependenciesList,
    parentSubComponents,
  };
  // Reported only when the boot document contributed, so that lockfiles
  // without one keep producing the result shape they always did.
  if (formulationList.length) {
    result.formulationList = formulationList;
  }
  return result;
}

/**
 * Parse bower json file
 *
 * @param {string} bowerJsonFile bower.json file
 */
export async function parseBowerJson(bowerJsonFile) {
  const pkgList = [];
  if (safeExistsSync(bowerJsonFile)) {
    try {
      const pkgData = JSON.parse(readFileSync(bowerJsonFile, "utf8"));
      const pkgIdentifier = parsePackageJsonName(pkgData.name);
      pkgList.push({
        name: pkgIdentifier.fullName || pkgData.name,
        group: pkgIdentifier.scope || "",
        version: pkgData.version || "",
        description: pkgData.description || "",
        license: resolveNpmLicense(pkgData) || "",
        properties: [
          {
            name: "internal:SrcFile",
            value: bowerJsonFile,
          },
        ],
        evidence: {
          identity: {
            field: "purl",
            confidence: 1,
            methods: [
              {
                technique: "manifest-analysis",
                confidence: 1,
                value: bowerJsonFile,
              },
            ],
          },
        },
      });
    } catch (_err) {
      // continue regardless of error
    }
  }
  if (shouldFetchPackageMetadata() && pkgList?.length) {
    if (DEBUG_MODE) {
      console.log(
        `About to fetch npm registry metadata for ${pkgList.length} packages in parseBowerJson`,
      );
    }
    return await getNpmMetadata(pkgList);
  }
  return pkgList;
}

/**
 * Parse minified js file
 *
 * The packages are read from the banner comments of the file; see
 * lib/ecosystems/minjs.js.
 *
 * @param {string} minJsFile min.js file
 */
export async function parseMinJs(minJsFile) {
  const pkgList = [];
  if (safeExistsSync(minJsFile)) {
    try {
      for (const pkg of findBannerPackages(
        readMinJsSource(minJsFile),
        minJsFile,
      )) {
        pkgList.push({
          ...pkg,
          properties: [
            {
              name: "internal:SrcFile",
              value: minJsFile,
            },
          ],
          evidence: {
            identity: {
              field: "purl",
              confidence: 0.25,
              methods: [
                {
                  technique: "filename",
                  confidence: 0.25,
                  value: minJsFile,
                },
              ],
            },
          },
        });
      }
    } catch (_err) {
      // continue regardless of error
    }
  }
  if (shouldFetchPackageMetadata() && pkgList?.length) {
    if (DEBUG_MODE) {
      console.log(
        `About to fetch npm registry metadata for ${pkgList.length} packages in parseMinJs`,
      );
    }
    return await getNpmMetadata(pkgList);
  }
  return pkgList;
}

// taken from a very old package https://github.com/keithamus/parse-packagejson-name/blob/master/index.js
/**
 * Parse a package.json `name` field (or a plain string) and extract its scope,
 * full name, project name, and module name components.
 *
 * @param {string|Object} name The package name string or an object with a `name` property
 * @returns {{ scope: string|null, fullName: string, projectName: string|null, moduleName: string|null }}
 */
export function parsePackageJsonName(name) {
  const nameRegExp = /^(?:@([^/]+)\/)?(([^.]+)(?:\.(.*))?)$/;
  const returnObject = {
    scope: null,
    fullName: "",
    projectName: "",
    moduleName: "",
  };
  const safeName = name?.name ?? name ?? "";
  const match = safeName.match(nameRegExp);
  if (match) {
    returnObject.scope =
      (match[1] && name.includes("@") ? `@${match[1]}` : match[1]) || null;
    returnObject.fullName = match[2] || match[0];
    returnObject.projectName = match[3] === match[2] ? null : match[3];
    returnObject.moduleName = match[4] || match[2] || null;
  }
  return returnObject;
}

/**
 * Helper to split a command line string into an array of arguments,
 * respecting single and double quotes.
 *
 * @param {String} commandString The full command line string
 * @returns {Array<String>} Array of tokens
 */
export function splitCommandArgs(commandString) {
  const args = [];
  let current = "";
  let inQuote = false;
  let quoteChar = "";
  let escaped = false;

  for (let i = 0; i < commandString.length; i++) {
    const char = commandString[i];
    if (escaped) {
      current += char;
      escaped = false;
      continue;
    }
    if (char === "\\") {
      escaped = true;
      continue;
    }
    if (inQuote) {
      if (char === quoteChar) {
        inQuote = false;
      } else {
        current += char;
      }
    } else {
      if (char === '"' || char === "'") {
        inQuote = true;
        quoteChar = char;
      } else if (char === " " || char === "\t") {
        if (current.length > 0) {
          args.push(current);
          current = "";
        }
      } else {
        current += char;
      }
    }
  }
  if (current.length > 0) {
    args.push(current);
  }
  return args;
}
