#!/usr/bin/env node
import "../lib/core/directoryOrder.js";
import "../lib/ecosystems/preflight/index.js";

import { Buffer } from "node:buffer";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
} from "node:path";
import process from "node:process";

import yargs from "yargs";
import { hideBin } from "yargs/helpers";

import {
  applyAdvancedOptions as applyAdvancedOptionsImpl,
  applyOperatorToolingChoice,
  buildOptionsFromArgs,
  configFileSelections,
  dropConfigAuditOverrides,
  dropConfigFileServerUrl,
  findInTreeSlicesFiles,
  isCbomCommandName,
  isUserProvided,
  markConfigFileTeaTargets,
  mayUploadBomTo,
  validateSpecVersion,
} from "../lib/cli/cliOptions.js";
import { reportOnExit } from "../lib/cli/egressReport.js";
import { createBom, submitBom } from "../lib/cli/index.js";
import {
  checkLocalInputList,
  getDirectHuggingFaceSource,
  resolveScanRoot,
} from "../lib/cli/inputReference.js";
import {
  detectRoutesForRun,
  registerScanTargets,
} from "../lib/cli/packageRun.js";
import { buildRunFacts, createRunCollector } from "../lib/cli/runFacts.js";
import { createBoardModel, reduceBoard } from "../lib/core/board.js";
import { closeLedger } from "../lib/core/buildLedger.js";
import { reportRun, setupCommandUi } from "../lib/core/commandUi.js";
import {
  getDeferredFailures,
  INTROSPECTION_FAILURE_EXIT_CODE,
  isDeferredFailOnError,
} from "../lib/core/deferredExit.js";
import { areAllProjectTypesPathless, getCommandName } from "../lib/core/env.js";
import { safeMkdtempSync } from "../lib/core/fs.js";
import {
  INTERNAL_PACKAGE_OPTIONS,
  internalPackageOptions,
} from "../lib/core/internalPackageOptions.js";
import {
  invokedCommandPath,
  selfExecutablePath,
} from "../lib/core/invocation.js";
import { TRACE_MODE, thoughtEnd, thoughtLog } from "../lib/core/logger.js";
import { getNoteGroups } from "../lib/core/notes.js";
import {
  createPackagePolicy,
  withPackagePolicy,
} from "../lib/core/packagePolicy.js";
import { isStandaloneExecutable } from "../lib/core/packagesRoot.js";
import { resolveSourcePathArgument } from "../lib/core/pluginRun.js";
import { emitProgress, onProgress } from "../lib/core/progress.js";
import {
  PROJECT_CONFIG_FILENAMES,
  sanitizeProjectConfig,
} from "../lib/core/projectConfig.js";
import { isSecureModeActive } from "../lib/core/projectTooling.js";
import { sanitizeBomUrl } from "../lib/core/propertySanitizer.js";
import { CDXGEN_DEFAULT_AUTHOR } from "../lib/core/state.js";
import { escapeControlCharacters } from "../lib/core/text.js";
import { ui as defaultUi } from "../lib/core/ui.js";
import { parse as _load } from "../lib/core/yaml.js";
import { fetchPomXmlAsJson } from "../lib/ecosystems/ecosystems.js";
import {
  commandsExecuted,
  DEBUG_MODE,
  getDefaultBomAuditCategories,
  getTmpDir,
  isAllowedHttpHost,
  isBun,
  isDeno,
  isDryRun,
  isMac,
  isNode,
  isSecureMode,
  isWin,
  readEnvironmentVariable,
  recordActivity,
  recordSensitiveFileRead,
  remoteHostsAccessed,
  retrieveCdxgenVersion,
  safeExistsSync,
  safeMkdirSync,
  safeRmSync,
  safeSpawnSync,
  safeWriteSync,
  setActivityContext,
  setDryRunMode,
  shouldRunPredictiveBomAudit,
} from "../lib/ecosystems/utils.js";
import { runEvidenceAnalysisPhase } from "../lib/evinser/evinser.js";
import {
  generateSigningKeyPair,
  signBom,
  verifyBom,
} from "../lib/helpers/bomSigner.js";
import {
  createOutputPlan,
  getOutputDirectory,
} from "../lib/helpers/exportUtils.js";
import {
  generateJssKeyPair,
  signJssBom,
  verifyJssBom,
} from "../lib/helpers/jssSigner.js";
import { evidenceSlicesFileOptions } from "../lib/inventory/atomUtils.js";
import {
  DEFAULT_CDX_SPEC_VERSION,
  getSupportedCycloneDxComponentTypes,
  isCycloneDx20SpecVersion,
  isCycloneDxBom,
  normalizeCycloneDxComponentTypeFilter,
  toCycloneDxSpecVersionString,
} from "../lib/inventory/bomUtils.js";
import { getCiParseFailures } from "../lib/inventory/ciParsers/common.js";
import {
  DEPENDENCY_TRACK_CDX20_ERROR,
  getInternalBom,
  refreshRenderedBom,
} from "../lib/inventory/cyclonedx20.js";
import {
  displaySelfThreatModel,
  printActivitySummary,
  printDependencyTree,
  printEnvironmentAuditFindings,
  printFormulation,
  printSponsorBanner,
  printSummary,
  printTable,
} from "../lib/inventory/display.js";
import {
  ensureNoMixedHbomProjectTypes,
  ensureSupportedHbomSpecVersion,
  hasHbomProjectType,
  isHbomOnlyProjectTypes,
} from "../lib/inventory/hbom.js";
import { resolvePluginBinary } from "../lib/inventory/plugins.js";
import { importProtobomModule } from "../lib/inventory/protobomLoader.js";
import {
  buildPurlSourceParentComponent,
  cleanupSourceDir,
  findGitRefForPurlVersion,
  getSourceBaseName,
  getSourceLabel,
  gitClone,
  isAllowedPath,
  isAllowedRealPath,
  isAllowedWinPath,
  maybePurlSource,
  maybeRemotePath,
  PURL_REGISTRY_LOOKUP_WARNING,
  parseGitTreeUrl,
  resolveGitUrlFromPurl,
  resolvePurlSourceDirectory,
  sanitizeRemoteUrlForLogs,
  splitSourcePaths,
  validateAndRejectGitSource,
  validatePurlSource,
} from "../lib/inventory/source.js";
import { executeOsQuery } from "../lib/managers/binary.js";
import { getBomWithOras } from "../lib/managers/oci.js";
import { applyInternalPackageProperties } from "../lib/stages/postgen/internalPackages.js";
import { resolveIntrospectionReportPaths } from "../lib/stages/postgen/introspection/emit.js";
import { postProcess } from "../lib/stages/postgen/postgen.js";
import { convertCycloneDxToSpdx } from "../lib/stages/postgen/spdxConverter.js";
import { auditEnvironment } from "../lib/stages/pregen/envAudit.js";
import { prepareEnv } from "../lib/stages/pregen/pregen.js";
import { validateSpdx } from "../lib/validator/bomValidator.js";
import { validateGeneratedBom } from "../lib/validator/index.js";

// The environment as the operator launched cdxgen. The CLI later copies some
// parsed options into the environment (--introspect becomes
// CDXGEN_INTROSPECT), so the operator's own choices are read from this copy.
const launchEnv = { ...process.env };

// Support for config files. The config file lives in the directory under
// analysis, so it carries that directory's trust level; see
// sanitizeProjectConfig for the boundary this applies.
let config = {};
for (const configPattern of PROJECT_CONFIG_FILENAMES) {
  const configPath = join(process.cwd(), configPattern);
  // Values from the file, and the path of the directory it is in, are written
  // to the terminal as text.
  const shownConfigPath = escapeControlCharacters(configPath);
  if (!safeExistsSync(configPath)) {
    continue;
  }
  try {
    const parsedConfig =
      configPath.endsWith(".yml") || configPath.endsWith(".yaml")
        ? _load(fs.readFileSync(configPath, "utf-8"))
        : JSON.parse(fs.readFileSync(configPath, "utf-8"));
    if (isSecureMode || DEBUG_MODE) {
      console.log(`Config file '${shownConfigPath}' loaded successfully.`);
    }
    const sanitized = sanitizeProjectConfig(parsedConfig, dirname(configPath));
    config = sanitized.config;
    for (const key of dropConfigAuditOverrides(config, {
      env: launchEnv,
      isSecureMode: isSecureModeActive(),
    })) {
      console.warn(
        `\x1b[1;35mConfig file '${shownConfigPath}' sets '${escapeControlCharacters(key)}', which would change the BOM audit that --bom-audit, CDXGEN_BOM_AUDIT or secure mode controls. Ignoring it. Pass the option on the command line if this is intentional.\x1b[0m`,
      );
    }
    for (const key of sanitized.operatorOnly) {
      console.warn(
        `\x1b[1;35mConfig file '${shownConfigPath}' sets '${escapeControlCharacters(key)}', which only the command line or a CDXGEN_ environment variable may set. Ignoring it.\x1b[0m`,
      );
    }
    for (const projectType of sanitized.hostScopeTypes) {
      console.warn(
        `\x1b[1;35mConfig file '${shownConfigPath}' selects the project type '${escapeControlCharacters(projectType)}', which inventories this host rather than the project. Ignoring it. Pass '-t ${escapeControlCharacters(projectType)}' on the command line if this is intentional.\x1b[0m`,
      );
    }
    for (const projectType of sanitized.unknownTypes) {
      console.warn(
        `\x1b[1;35mConfig file '${shownConfigPath}' selects the project type '${escapeControlCharacters(projectType)}', which cdxgen does not know by that name. Ignoring it. Project types are matched case-sensitively; see docs/PROJECT_TYPES.md.\x1b[0m`,
      );
    }
    for (const key of sanitized.ignored) {
      console.warn(
        `Config file '${shownConfigPath}' sets '${escapeControlCharacters(key)}', which is not an option a config file can set. Ignoring it.`,
      );
    }
    for (const { key, pattern, reason } of sanitized.refusedPatterns) {
      const shownPattern =
        pattern.length > 80 ? `${pattern.slice(0, 77)}...` : pattern;
      console.warn(
        `\x1b[1;35mConfig file '${shownConfigPath}' sets the ${escapeControlCharacters(key)} pattern '${escapeControlCharacters(shownPattern)}', which ${reason}. Ignoring it. Pass the pattern on the command line if this is intentional.\x1b[0m`,
      );
    }
    for (const entry of sanitized.rejected) {
      console.warn(
        `\x1b[1;35mConfig file '${shownConfigPath}' sets '${escapeControlCharacters(entry)}', which points outside the project directory or has a '..' segment. Ignoring it. Pass the option on the command line if this is intentional.\x1b[0m`,
      );
    }
    for (const foundKey of sanitized.announced) {
      console.warn(
        `Config file '${shownConfigPath}' sets '${escapeControlCharacters(foundKey)}'. Verify this is intentional.`,
      );
    }
    for (const propertyName of sanitized.reservedProperties) {
      console.warn(
        `\x1b[1;35mConfig file '${shownConfigPath}' sets the metadata property '${escapeControlCharacters(propertyName)}', whose namespace cdxgen reserves for its own findings. Ignoring it. Pass the property with --metadata-property if this is intentional.\x1b[0m`,
      );
    }
  } catch (_e) {
    console.log("Invalid config file", configPath);
  }
}

const _yargs = yargs(hideBin(process.argv));
/** Actions accepted by the `cdxgen cache` subcommand. */
const CACHE_ACTIONS = ["info", "clear"];
// Lowercase, because Windows also starts obom.exe when OBOM is typed.
const invokedCommandName = getCommandName(invokedCommandPath() || "cdxgen");
const defaultComponentTypeChoices = getSupportedCycloneDxComponentTypes(
  DEFAULT_CDX_SPEC_VERSION,
);

// Intercept --version --verbose BEFORE yargs' built-in --version handler exits.
if (
  (process.argv.includes("--version") || process.argv.includes("-v")) &&
  process.argv.includes("--verbose")
) {
  console.log(`cdxgen ${retrieveCdxgenVersion()}`);
  try {
    const { cdxrsAvailable } = await import("../lib/inventory/cdxrs.js");
    const rs = cdxrsAvailable("info");
    if (rs.available) {
      console.log(`cdxrs ${rs.version} (available)`);
    } else {
      console.log(`cdxrs: not available (${rs.reason})`);
    }
  } catch {
    console.log("cdxrs: bridge not loaded");
  }
  process.exit(0);
}

const args = _yargs
  .env("CDXGEN")
  .parserConfiguration({
    "greedy-arrays": false,
    "short-option-groups": false,
    "dot-notation": false,
    "parse-numbers": true,
    "boolean-negation": true,
  })
  .option("output", {
    alias: "o",
    description:
      "Output file. Default bom.json. Use -o - to write the BOM to stdout.",
    default: "bom.json",
    nargs: 1,
  })
  .option("evinse-output", {
    description:
      "Create bom with evidence as a separate file. Default bom.json",
    hidden: true,
  })
  .option("type", {
    alias: "t",
    description:
      "Project type. Please refer to https://cdxgen.github.io/cdxgen/#/PROJECT_TYPES for supported languages/platforms.",
  })
  .option("exclude-type", {
    description:
      "Project types to exclude. Please refer to https://cdxgen.github.io/cdxgen/#/PROJECT_TYPES for supported languages/platforms.",
  })
  .option("recurse", {
    alias: "r",
    type: "boolean",
    default: true,
    description:
      "Recurse mode suitable for mono-repos. Defaults to true. Pass --no-recurse to disable.",
  })
  .option("print", {
    alias: "p",
    type: "boolean",
    description: "Print the SBOM as a table with tree.",
  })
  .option("resolve-class", {
    alias: "c",
    type: "boolean",
    description: "Resolve class names for packages. jars only for now.",
  })
  .option("deep", {
    type: "boolean",
    description:
      "Perform deep searches for components. Useful while scanning C/C++ apps, live OS and oci images.",
  })
  .option("cmake-cache", {
    type: "string",
    description:
      "Path to the CMakeCache.txt of a configured C/C++ build. Overrides the lookup in the build directories of the CMake presets, build*/, out/, builddir/ and cmake-build-*/.",
  })
  .option("compile-commands", {
    type: "string",
    description:
      "Path to the compile_commands.json of a C/C++ build, or a directory holding one. atom then parses each file with its build's include paths, macros and language. Overrides the lookup in the project root and its build directories (those of the CMake presets, build*/, out/, builddir/, cmake-build-*/), which is skipped in secure mode.",
  })
  .option("git-branch", {
    description: "Git branch to clone when the source is a git URL or purl",
    type: "string",
  })
  .option("purl-source", {
    description:
      "How a purl source is scanned: artifact downloads, verifies and extracts the release the registry publishes for the purl's version (default); repo clones the repository the registry points at",
    choices: ["artifact", "repo"],
    default: "artifact",
  })
  .option("server-url", {
    description: "Dependency track url. Eg: https://deptrack.cyclonedx.io",
    type: "string",
  })
  .option("skip-dt-tls-check", {
    type: "boolean",
    default: false,
    description: "Skip TLS certificate check when calling Dependency-Track. ",
  })
  .option("api-key", {
    description: "Dependency track api key",
    type: "string",
  })
  .option("tea-fetch", {
    description:
      "Fetch upstream SBOMs for a Transparency Exchange Identifier (TEI, e.g. urn:tei:uuid:products.example.com:<uuid>) and merge them into the generated BOM.",
    type: "string",
  })
  .option("tea-publish", {
    description:
      "Publish the generated BOM as a TEA Artifact in a Collection at the given TEA server URL (draft publisher API).",
    type: "string",
  })
  .option("tea-leaf-identifier", {
    description:
      "UUID of the TEA leaf/release that the published Collection belongs to (required with --tea-publish).",
    type: "string",
  })
  .option("tea-collection-name", {
    description:
      "Artifact name used with --tea-publish. Defaults to '<project> sbom'.",
    type: "string",
  })
  .option("tea-reason", {
    description:
      "Collection update reason with --tea-publish: INITIAL_RELEASE, ARTIFACT_UPDATED, ARTIFACT_ADDED, ARTIFACT_REMOVED, or VEX_UPDATED.",
    type: "string",
    choices: [
      "INITIAL_RELEASE",
      "VEX_UPDATED",
      "ARTIFACT_UPDATED",
      "ARTIFACT_REMOVED",
      "ARTIFACT_ADDED",
    ],
    default: "INITIAL_RELEASE",
  })
  .option("tea-author-name", {
    description: "Author name recorded in the published TEA Collection.",
    type: "string",
  })
  .option("tea-author-email", {
    description: "Author email recorded in the published TEA Collection.",
    type: "string",
  })
  .option("tea-artifact-url", {
    description:
      "Publicly reachable URL where the published BOM artifact can be downloaded. Defaults to the local output path, which a TEA server will usually not be able to fetch, so supply this whenever the BOM is hosted somewhere.",
    type: "string",
  })
  .option("tea-token", {
    description:
      "Bearer token for TEA authentication. Sent only as an Authorization header and never logged. May also be supplied via the TEA_TOKEN environment variable.",
    type: "string",
    hidden: true,
  })
  .option("project-group", {
    description: "Dependency track project group",
  })
  .option("project-name", {
    description:
      "Dependency track project name. Default use the directory name",
  })
  .option("project-version", {
    description: "Dependency track project version",
    default: "",
    type: "string",
  })
  .option("project-tag", {
    description: "Dependency track project tag. Multiple values allowed.",
  })
  .option("project-id", {
    description:
      "Dependency track project id. Either provide the id or the project name and version together",
    type: "string",
  })
  .option("parent-project-id", {
    description: "Dependency track parent project id",
    type: "string",
  })
  .option("parent-project-name", {
    description: "Dependency track parent project name",
    type: "string",
  })
  .option("parent-project-version", {
    description: "Dependency track parent project version",
    type: "string",
  })
  .option("auto-create", {
    description: "Dependency track autoCreate value for BOM uploads",
    type: "boolean",
    hidden: true,
  })
  .option("is-latest", {
    description: "Dependency track isLatest value for BOM uploads",
    type: "boolean",
    hidden: true,
  })
  .option("required-only", {
    type: "boolean",
    description:
      "Include only the packages with required scope on the SBOM. Would set compositions.aggregate to incomplete unless --no-auto-compositions is passed.",
  })
  .option("fail-on-error", {
    type: "boolean",
    default: isSecureMode,
    description: "Fail if any dependency extractor fails.",
  })
  .option("dry-run", {
    type: "boolean",
    default: isDryRun,
    description:
      "Read-only mode. cdxgen only performs file reads and reports blocked writes, command execution, temp creation, network access, and submissions.",
  })
  .option("include-runtime", {
    type: "boolean",
    default: false,
    description:
      "For HBOM runs, also collect OBOM runtime inventory and emit a merged host view with strict hardware/runtime topology links.",
  })
  .option("activity-report", {
    choices: ["json", "jsonl"],
    description: "Render the activity report as JSON or JSON Lines.",
    hidden: true,
    type: "string",
  })
  .option("no-babel", {
    type: "boolean",
    description:
      "Do not use babel to perform usage analysis for JavaScript/TypeScript projects.",
  })
  .option("generate-key-and-sign", {
    type: "boolean",
    description:
      "Generate a public/private key pair for SBOM_SIGN_ALGORITHM and then sign the generated SBOM: with the JSON Signature Format (JSF, RS512 by default) at 1.x, or the JSON Signature Scheme (JSS, ITU-T X.590; Ed25519 by default) at --spec-version 2.0.",
  })
  .option("server", {
    type: "boolean",
    description: "Run cdxgen as a server",
  })
  .option("server-host", {
    description: "Listen address",
    default: "127.0.0.1",
    type: "string",
  })
  .option("server-port", {
    description: "Listen port",
    default: 9090,
    type: "number",
  })
  .option("install-deps", {
    type: "boolean",
    default: !isSecureMode,
    description:
      "Install dependencies automatically for some projects. Defaults to true but disabled for containers, oci and AI scans (the types ai, mcp and ai-skill, alone or combined), where it is opt-in. Use --no-install-deps to disable this feature.",
  })
  .option("package-extensions", {
    type: "boolean",
    default: true,
    description:
      "Apply npm packageExtensions manifest repairs on --deep scans. Defaults to true, matching npm. Pass --no-package-extensions to produce a BOM that reflects manifests as published.",
  })
  .option("validate", {
    type: "boolean",
    default: true,
    description:
      "Validate the generated SBOM using json schema. Defaults to true. Pass --no-validate to disable.",
  })
  .option("evidence", {
    type: "boolean",
    default: false,
    description:
      "Generate SBOM with evidence for supported languages. The cbom and saasbom commands turn this on; --no-evidence turns it off for cbom and for --include-crypto.",
  })
  .option("scalasem", {
    type: "boolean",
    default: true,
    description:
      "Run the Scala semantic analyzer for the evidence of Scala projects. Use --no-scalasem to skip it.",
  })
  .option("scalasem-command", {
    type: "string",
    description:
      "Use a specific scalasem script for the Scala evidence. Defaults to SCALASEM_CMD.",
  })
  .option("scalasem-include-tests", {
    type: "boolean",
    default: false,
    description:
      "Include test sources in the Scala evidence, tagged with their usage scope.",
  })
  .option("deps-slices-file", {
    description: "Path for the parsedeps slice file created by atom.",
    default: "deps.slices.json",
    hidden: true,
  })
  .option("usages-slices-file", {
    description: "Path for the usages slices file created by atom.",
    hidden: true,
  })
  .option("callsites-slices-file", {
    description: "Path for the callsites slices file created by atom.",
    hidden: true,
  })
  .option("data-flow-slices-file", {
    description: "Path for the data-flow slices file created by atom.",
    hidden: true,
  })
  .option("reachables-slices-file", {
    description: "Path for the reachables slices file created by atom.",
    hidden: true,
  })
  .option("semantics-slices-file", {
    description: "Path for the semantics slices file.",
    default: "semantics.slices.json",
    hidden: true,
  })
  .option("openapi-spec-file", {
    description: "Path for the openapi specification file (SaaSBOM).",
    hidden: true,
  })
  .option("memory-safety-sarif", {
    description:
      "With --evidence, write the memory-safety findings of the run as one combined SARIF 2.1.0 document to this path.",
    type: "string",
    hidden: true,
  })
  .option("spec-version", {
    description:
      "CycloneDX Specification version to use. Defaults to 1.7. Accepted generation targets: 1.6, 1.7, 2.0. (1.4 and 1.5 are rejected as generation targets; downgrade the serialized output if a legacy document is required.)",
    default: DEFAULT_CDX_SPEC_VERSION,
    type: "number",
  })
  .option("filter", {
    description:
      "Filter components containing this word in purl or component.properties.value. Multiple values allowed.",
  })
  .option("only", {
    description:
      "Include components only containing this word in purl. Useful to generate BOM with first party components alone. Multiple values allowed.",
  })
  .option("author", {
    description:
      "The person(s) who created the BOM. Set this value if you're intending the modify the BOM and claim authorship.",
    default: CDXGEN_DEFAULT_AUTHOR,
  })
  .option("profile", {
    description: "BOM profile to use for generation. Default generic.",
    default: "generic",
    choices: [
      "appsec",
      "research",
      "operational",
      "threat-modeling",
      "license-compliance",
      "generic",
      "machine-learning",
      "ml",
      "deep-learning",
      "ml-deep",
      "ml-tiny",
      "introspect",
    ],
  })
  .option("introspect", {
    type: "boolean",
    description:
      "Reflect on how the build environment limited BOM completeness and write an introspection report. Enabled by --profile introspect or CDXGEN_INTROSPECT=true. Pass --no-introspect to keep it off.",
  })
  .option("introspect-report", {
    description:
      "Path for the markdown introspection report. Defaults to <output>.introspection.md; '-' writes the report to stderr.",
  })
  .option("introspect-json", {
    description:
      "Path for the JSON introspection report consumed by remediation loops. Defaults to <output>.introspection.json.",
  })
  .option("introspect-fail-below", {
    type: "number",
    description:
      "CI gate: exit with status 4 after the BOM is written when the overall introspection score is below this 0-100 threshold. Absent means the gate never fails.",
  })
  .option("introspect-annotate", {
    type: "boolean",
    default: true,
    description:
      "Carry the introspection verdict inside the BOM as metadata properties and annotations. Enabled with --introspect; pass --no-introspect-annotate to keep the BOM untouched.",
  })
  .option("lifecycle", {
    description: "Product lifecycle for the generated BOM.",
    hidden: true,
    choices: ["pre-build", "build", "post-build"],
  })
  .option("include-release-notes", {
    type: "boolean",
    default: false,
    hidden: true,
    description:
      "Attach CycloneDX releaseNotes to the cdxgen tool component in metadata.",
  })
  .option("release-notes-current-tag", {
    type: "string",
    hidden: true,
    description:
      "Current git tag used to build CycloneDX releaseNotes for cdxgen metadata.",
  })
  .option("release-notes-previous-tag", {
    type: "string",
    hidden: true,
    description:
      "Previous git tag used to build CycloneDX releaseNotes for cdxgen metadata.",
  })
  .option("include-regex", {
    description:
      "glob pattern to include. This overrides the default pattern used during auto-detection.",
    type: "string",
  })
  .option("exclude", {
    alias: "exclude-regex",
    description: "Additional glob pattern(s) to ignore",
    nargs: 1,
    type: "array",
  })
  .option("no-ignore", {
    type: "boolean",
    default: false,
    description: "Disable default ignore lists during scanning.",
  })
  .option("caxa-app-dir", {
    type: "string",
    description:
      "Directory of the app a caxa binary extracts. With -t caxa, also records the native tools, the vendored PHP, Ruby and Java packages, and the npm integrity hashes found there.",
  })
  .option("export-proto", {
    type: "boolean",
    default: false,
    description: "Serialize and export BOM as protobuf binary.",
  })
  .option("format", {
    description:
      "Export format(s). Supports cyclonedx, spdx, repeated --format flags, or a comma-separated list such as cyclonedx,spdx.",
  })
  .option("proto-bin-file", {
    description: "Path for the serialized protobuf binary.",
    default: "bom.cdx",
  })
  .option("include-formulation", {
    type: "boolean",
    default: false,
    description:
      "Generate formulation section with git metadata, build tools and build inputs. On by default when CI=true, for BOM audits, the research and introspect profiles, OS project types and the cbom command; --no-include-formulation turns it off.",
  })
  .option("include-crypto", {
    type: "boolean",
    default: false,
    description: "Include crypto libraries as components.",
  })
  .option("dosai-dependency-flows", {
    type: "string",
    choices: ["all", "reachable"],
    description:
      "Which package methods the dosai data-flow and crypto analysis of .NET projects follows: all analyses every method of the package assemblies, reachable only the methods the application's code reaches, which is much faster but can miss a flow. Defaults to the DOSAI_DEPENDENCY_FLOWS environment variable, and to dosai's own default when neither is set.",
  })
  .option("include-crypto-node-modules", {
    type: "boolean",
    description:
      "Scan the JavaScript library internals under node_modules in the crypto source analysis, attributing what it finds to the package that owns it. Off by default: the source crypto scan reads the project's own files. (Env: CDXGEN_INCLUDE_CRYPTO_NODE_MODULES)",
  })
  .option("experimental-mcp-pinning", {
    type: "boolean",
    default: false,
    hidden: true,
    description:
      "Experimental: record an explicit pinning state (cdx:mcp:pinning) and composition (cdx:mcp:composition) for MCP server components. Off by default; the emitted property names are subject to change until the CycloneDX agent-BOM proposal is ratified.",
  })
  .option("license-policy", {
    type: "string",
    description: "Path to a license compliance policy YAML file.",
  })
  .option("license-ref", {
    type: "boolean",
    default: false,
    description: "Synthesize custom LicenseRef IDs for unresolved licenses.",
  })
  .option("metadata-property", {
    description:
      "Custom property to add to the BOM metadata, as name=value. Repeat the flag for several properties. Combined with the properties of the CDXGEN_METADATA_PROPERTIES environment variable and of a config file.",
    nargs: 1,
    type: "array",
  })
  .option("standard", {
    description:
      "The list of standards which may consist of regulations, industry or organizational-specific standards, maturity models, best practices, or any other requirements which can be evaluated against or attested to.",
    choices: [
      "asvs-5.0",
      "asvs-4.0.3",
      "bsimm-v13",
      "masvs-2.0.0",
      "nist_ssdf-1.1",
      "pcissc-secure-slc-1.1",
      "scvs-1.0.0",
      "ssaf-DRAFT-2023-11",
    ],
  })
  .option("no-banner", {
    type: "boolean",
    default: false,
    hidden: true,
    description:
      "Do not show the donation banner. Set this attribute if you are an active sponsor for OWASP CycloneDX.",
  })
  .option("json-pretty", {
    type: "boolean",
    default: DEBUG_MODE,
    description: "Pretty-print the generated BOM json.",
  })
  .option("feature-flags", {
    description: "Experimental feature flags to enable. Advanced users only.",
    hidden: true,
    choices: [
      "safe-pip-install",
      "suggest-build-tools",
      "ruby-docker-install",
      "resolve-gradle-distribution",
      "gradle-prefer-lockfile",
      "gradle-verification-fallback",
      "jvm-tool-setup",
      "go-mod-only",
      "bundler-metadata",
    ],
  })
  .option("min-confidence", {
    description:
      "Minimum confidence needed for the identity of a component from 0 - 1, where 1 is 100% confidence.",
    default: 0,
    type: "number",
  })
  .option("technique", {
    description: "Analysis technique to use",
    choices: [
      "auto",
      "source-code-analysis",
      "binary-analysis",
      "manifest-analysis",
      "hash-comparison",
      "instrumentation",
      "filename",
    ],
  })
  .option("component-type", {
    description:
      "CycloneDX component type(s) to include. Choices are validated against --spec-version.",
    choices: defaultComponentTypeChoices,
    type: "string",
  })
  .option("tlp-classification", {
    description:
      "Traffic Light Protocol (TLP) classification recorded under metadata.distributionConstraints.tlp (CycloneDX 1.7+). One of: CLEAR, GREEN, AMBER, AMBER_AND_STRICT, RED. See https://www.first.org/tlp/ for guidance.",
    choices: ["CLEAR", "GREEN", "AMBER", "AMBER_AND_STRICT", "RED"],
  })
  .option("env-audit", {
    type: "boolean",
    description:
      "Display a pre-generation environment and configuration security assessment",
    default: false,
    hidden: true,
  })
  .option("bom-audit", {
    type: "boolean",
    description: "Perform post-generation security audit of BOM data",
    default: false,
    hidden: true,
  })
  .option("bom-audit-rules-dir", {
    description:
      "Directory containing additional YAML audit rules (merged with built-in)",
    type: "string",
    hidden: true,
  })
  .option("bom-audit-categories", {
    description:
      "Comma-separated list of rule categories to enable (default: all)",
    type: "string",
    hidden: true,
  })
  .option("bom-audit-min-severity", {
    description:
      "Minimum severity to report: low, medium, or high (default: low)",
    type: "string",
    choices: ["low", "medium", "high"],
    default: "low",
    hidden: true,
  })
  .option("bom-audit-policy", {
    description:
      "Post-quantum rule profile for the cbom-pqc category: nist-ir-8547 (default) or cnsa-2.0",
    type: "string",
    choices: ["nist-ir-8547", "cnsa-2.0"],
    default: "nist-ir-8547",
    hidden: true,
  })
  .option("bom-audit-fail-severity", {
    description: "Severity threshold for secure mode failure (default: high)",
    type: "string",
    choices: ["high", "medium", "low"],
    default: "high",
    hidden: true,
  })
  .option("bom-audit-scope", {
    description:
      "Predictive audit target scope. Use 'required' to scan only dependencies with scope=required (missing scope is treated as required).",
    type: "string",
    choices: ["all", "required"],
    default: "all",
    hidden: true,
  })
  .option("bom-audit-max-targets", {
    description:
      "Optional upper bound for predictive audit targets. By default cdxgen scans required dependencies first and expands to at least 50 targets.",
    type: "number",
    hidden: true,
  })
  .option("allowed-agent-marketplaces", {
    description:
      "Comma-separated list of approved agent marketplace sources (github:owner/repo, npm:name). Mirrors the strictKnownMarketplaces and Codex allowed_sources policies. Also read from CDXGEN_ALLOWED_AGENT_MARKETPLACES.",
    type: "string",
  })
  .option("bom-audit-include-bundled", {
    description:
      "Keep harness-bundled skills and plugins in the BOM audit. By default the audit skips content the harness itself ships.",
    type: "boolean",
    default: false,
    hidden: true,
  })
  .option("bom-audit-include-trusted", {
    description:
      "Include packages already marked with trusted publishing metadata in predictive BOM audit target selection.",
    type: "boolean",
    default: false,
    hidden: true,
  })
  .option("bom-audit-only-trusted", {
    description:
      "Restrict predictive BOM audit target selection to packages marked with trusted publishing metadata.",
    type: "boolean",
    default: false,
    hidden: true,
  })
  .option("tui", {
    type: "boolean",
    description: "Launch the terminal user interface (cdxui)",
    default: false,
  })
  .option(
    "internal-package-prefix",
    INTERNAL_PACKAGE_OPTIONS["internal-package-prefix"],
  )
  .option(
    "internal-package-prefix-file",
    INTERNAL_PACKAGE_OPTIONS["internal-package-prefix-file"],
  )
  .option("internal-registry", INTERNAL_PACKAGE_OPTIONS["internal-registry"])
  .option(
    "internal-package-policy",
    INTERNAL_PACKAGE_OPTIONS["internal-package-policy"],
  )
  .option(
    "internal-package-detect",
    INTERNAL_PACKAGE_OPTIONS["internal-package-detect"],
  )
  .option(
    "internal-registry-only",
    INTERNAL_PACKAGE_OPTIONS["internal-registry-only"],
  )
  .option("egress-report", INTERNAL_PACKAGE_OPTIONS["egress-report"])
  .completion("completion", "Generate bash/zsh completion")
  .array("type")
  .array("excludeType")
  .array("filter")
  .array("only")
  .array("author")
  .array("format")
  .array("standard")
  .array("feature-flags")
  .array("technique")
  .array("componentType")
  .check((argv) => {
    const specVersionError = validateSpecVersion(
      argv.specVersion,
      invokedCommandName,
    );
    if (specVersionError) {
      throw new Error(specVersionError);
    }
    return true;
  })
  .check((argv) => {
    const requestedComponentTypes = normalizeCycloneDxComponentTypeFilter(
      argv.componentType,
    );
    if (!requestedComponentTypes.length) {
      return true;
    }
    const normalizedSpecVersion =
      toCycloneDxSpecVersionString(argv.specVersion) ||
      toCycloneDxSpecVersionString(DEFAULT_CDX_SPEC_VERSION);
    const supportedComponentTypes = getSupportedCycloneDxComponentTypes(
      normalizedSpecVersion,
    );
    const unsupportedComponentTypes = requestedComponentTypes.filter(
      (componentType) => !supportedComponentTypes.includes(componentType),
    );
    if (unsupportedComponentTypes.length) {
      throw new Error(
        `Unsupported --component-type value(s) for CycloneDX ${normalizedSpecVersion}: ${unsupportedComponentTypes.join(", ")}. Supported values: ${supportedComponentTypes.join(", ")}`,
      );
    }
    return true;
  })
  .option("auto-compositions", {
    type: "boolean",
    default: true,
    description:
      "Automatically set compositions when the BOM was filtered. Defaults to true",
  })
  .example([
    ["$0 -t java .", "Generate a Java SBOM for the current directory"],
    [
      "$0 -t java -t js .",
      "Generate a SBOM for Java and JavaScript in the current directory",
    ],
    ["$0 -t hbom .", "Generate an HBOM for the current host"],
    [
      "$0 -t java --profile ml .",
      "Generate a Java SBOM for machine learning purposes.",
    ],
    [
      "$0 -t python --profile research .",
      "Generate a Python SBOM for appsec research.",
    ],
    ["$0 --server", "Run cdxgen as a server"],
  ])
  .epilogue(
    `Subcommands:\n  cache <${CACHE_ACTIONS.join("|")}>  Inspect or purge the registry metadata cache.\n\nfor documentation, visit https://cdxgen.github.io/cdxgen`,
  )
  .config(config)
  .scriptName(invokedCommandName || "cdxgen")
  .version(retrieveCdxgenVersion())
  .alias("v", "version")
  .help(false)
  .option("help", {
    alias: "h",
    type: "boolean",
    description: "Show help",
  })
  .option("verbose", {
    count: true,
    description:
      "Increase log verbosity. Repeat for more detail: --verbose shows per-file detail, --verbose --verbose enables debug output. (Env: CDXGEN_LOG_LEVEL, CDXGEN_DEBUG_MODE)",
  })
  .option("quiet", {
    alias: "q",
    type: "boolean",
    default: false,
    description:
      "Silent mode: show errors only. (Env: CDXGEN_LOG_LEVEL=silent)",
  })
  .option("progress", {
    type: "boolean",
    default: true,
    description:
      "Live progress region. Pass --no-progress to force static output. (Env: CDXGEN_NO_PROGRESS)",
  })
  .option("color", {
    description:
      "When to colorize output. auto detects the terminal. (Env: CDXGEN_COLOR, NO_COLOR, FORCE_COLOR)",
    choices: ["auto", "always", "never"],
    default: "auto",
  })
  .option("log-format", {
    description:
      "Diagnostic log format. json emits NDJSON records to stderr and disables the live region. (Env: CDXGEN_LOG_FORMAT)",
    choices: ["text", "json"],
    default: "text",
  })
  .option("rust", {
    type: "boolean",
    default: true,
    description:
      "Use Rust-native (cdxrs) acceleration where available. Pass --no-rust to force the JS path.",
  })
  .option("cache", {
    type: "boolean",
    default: true,
    description:
      "Use the on-disk metadata cache for registry lookups. Pass --no-cache to bypass it for this run; answers are still remembered within the run.",
  })
  .option("cache-ttl", {
    type: "number",
    description:
      "Override the metadata cache TTL in seconds. 0 means never expire. Default: 86400 (24h).",
  })
  .option("plain", {
    type: "boolean",
    description:
      "One line per event and nothing redrawn, for screen readers and simple terminals. (Env: CDXGEN_PLAIN)",
  })
  .wrap(Math.min(120, yargs().terminalWidth())).argv;

if (readEnvironmentVariable("CDXGEN_NODE_OPTIONS")) {
  process.env.NODE_OPTIONS = `${process.env.NODE_OPTIONS || ""} ${process.env.CDXGEN_NODE_OPTIONS}`;
}

// `--no-rust` is a front-end for CDXGEN_RS_DISABLE=all: the bridge reads only
// the env var, so every consumer honours the flag without threading an option
// through each call site. Declared as `rust` (default true) rather than
// `no-rust` so yargs' own boolean negation produces the flag.
if (args.rust === false) {
  process.env.CDXGEN_RS_DISABLE = "all";
}

// `--no-cache` and `--cache-ttl` are front-ends for env vars that the fetch
// bridge reads when constructing cdxrs arguments. Declared as `cache` (default
// true) so yargs' boolean negation produces `--no-cache`.
if (args.cache === false) {
  process.env.CDXGEN_NO_CACHE = "true";
}
if (args.cacheTtl != null && Number.isFinite(args.cacheTtl)) {
  process.env.CDXGEN_CACHE_TTL = String(args.cacheTtl);
}

// The `cache` subcommand takes its action as a positional word rather than a
// flag, so an unrecognised action can be rejected instead of silently meaning
// `info`. A bare `cdxgen cache` is left alone: it is a path, so scanning a
// directory named `cache` keeps working.
if (args._[0] === "cache" && args._.length > 1) {
  const action = String(args._[1]);
  if (!CACHE_ACTIONS.includes(action)) {
    console.error(
      `Unknown cache action "${action}". Expected one of: ${CACHE_ACTIONS.join(", ")}.`,
    );
    process.exit(1);
  }
  const { runCacheCommand } = await import("../lib/inventory/cacheCommands.js");
  process.exit(await runCacheCommand(action));
}

if (args.help) {
  console.log(`${retrieveCdxgenVersion()}\n`);
  _yargs.showHelp();
  process.exit(0);
}
if (args.bomAuditIncludeTrusted && args.bomAuditOnlyTrusted) {
  console.error(
    "Use either --bom-audit-include-trusted or --bom-audit-only-trusted, not both.",
  );
  process.exit(1);
}

/**
 * The words that start this cdxgen again: the runtime, whatever it needs to
 * run a script, and the script. Deno runs a script only through its run
 * subcommand, and the new process gets exactly the permissions this one was
 * given in full, so the interface it starts cannot widen them.
 *
 * @returns {string[]} Command parts, without empty entries
 */
function selfCommandParts() {
  // An executable is the whole command: its argv[1] is a path inside itself.
  if (isStandaloneExecutable) {
    return [selfExecutablePath()];
  }
  const parts = [process.argv[0]];
  const permissions = globalThis.Deno?.permissions;
  if (isDeno && typeof permissions?.querySync === "function") {
    parts.push("run");
    for (const name of ["read", "write", "env", "run", "net", "sys", "ffi"]) {
      try {
        const status = permissions.querySync({ name });
        if (status.state === "granted" && !status.partial) {
          parts.push(`--allow-${name}`);
        }
      } catch (_err) {
        // A permission this Deno does not know is left out.
      }
    }
  }
  parts.push(process.argv[1]);
  return parts.filter(Boolean);
}

if (args.tui && !readEnvironmentVariable("CI")) {
  const cdxuiPath = resolvePluginBinary("cdxui");
  if (!cdxuiPath) {
    console.error(
      "The terminal user interface requires the cdxui plugin binary, which is not installed for this platform.\nInstall @cdxgen/cdxgen-plugins-bin, or set CDXUI_CMD to a cdxui binary, then retry. Continuing without the interface.",
    );
  } else {
    // The cdxgen that cdxui starts must not open the interface again. It is
    // told so with --no-tui, because dropping --tui leaves a CDXGEN_TUI it
    // inherits in force. --no-tui comes first, so a `--` among the operator's
    // arguments does not turn it into a path.
    const cdxgenArgs = [
      "--no-tui",
      ...process.argv
        .slice(2)
        .filter((a) => a !== "--tui" && !a.startsWith("--tui=")),
    ];
    // Arguments cross the process boundary separated by the unit separator
    // rather than by spaces: a scan path may legitimately contain a space, and
    // re-splitting on whitespace would silently turn it into two paths.
    const cdxuiResult = safeSpawnSync(cdxuiPath, ["--generate"], {
      stdio: "inherit",
      env: {
        ...process.env,
        CDXGEN_CMD:
          readEnvironmentVariable("CDXGEN_CMD") ||
          selfCommandParts().join("\x1f") ||
          "cdxgen",
        CDXGEN_ARGS: cdxgenArgs.join("\x1f"),
      },
    });
    process.exit(cdxuiResult.status || 0);
  }
}

// Native Enterprise Network Configuration (Node.js v22.21+, Bun, Deno)
// https://nodejs.org/en/learn/http/enterprise-network-configuration
// https://docs.deno.com/runtime/reference/env_variables/#special-environment-variables
// https://bun.com/docs/guides/http/proxy#environment-variables
if (
  readEnvironmentVariable("HTTP_PROXY") ||
  readEnvironmentVariable("HTTPS_PROXY")
) {
  if (isNode && !isBun && !isDeno) {
    process.env.NODE_USE_ENV_PROXY = "1";
    try {
      const proxyEnv = {
        HTTP_PROXY: readEnvironmentVariable("HTTP_PROXY"),
        HTTPS_PROXY: readEnvironmentVariable("HTTPS_PROXY"),
        NO_PROXY: readEnvironmentVariable("NO_PROXY"),
      };
      http.globalAgent = new http.Agent({ proxyEnv });
      https.globalAgent = new https.Agent({ proxyEnv });
      thoughtLog("Configured native Node.js global agents for HTTP proxy. 🌐");
    } catch (_e) {
      console.warn(
        "Warning: Native proxy configuration failed. Please use Node.js v22.21.0+ for proxy support.",
      );
    }
  } else {
    thoughtLog("Using runtime-native (Deno/Bun) proxy support. 🌐");
  }
}

if (!readEnvironmentVariable("NODE_USE_SYSTEM_CA")) {
  process.env.NODE_USE_SYSTEM_CA = "1";
}

let filePath = args._[0] || process.cwd();
const sourceInputIsRemoteOrPurl =
  maybeRemotePath(filePath) || maybePurlSource(filePath);
// Resolve the source argument once, before anything uses it. With the working
// directory already set to the project and the argument relative to a
// repository root (depscan's launch shape), every later resolve would produce
// <project>/<argument>, a directory that does not exist: the BOM came out
// empty and the plugins analyzed nothing, while the run still exited 0.
if (!sourceInputIsRemoteOrPurl && args._?.[0]) {
  const sourceResolution = resolveSourcePathArgument(filePath);
  if (sourceResolution.rewritten) {
    console.warn(
      `Source path '${filePath}' does not exist relative to the working directory, which is itself the directory it names; using '${sourceResolution.path}'.`,
    );
    filePath = sourceResolution.path;
    args._[0] = filePath;
  }
}
// One policy covers the whole run. It is built here so that a mistake in a
// pattern stops the run before anything is asked of a registry. A server builds
// one per request from the same input.
const packagePolicyInput = {
  options: {
    ...internalPackageOptions({
      argv: hideBin(process.argv),
      projectConfig: config,
    }),
    server: args.server,
    secureMode: isSecureMode,
  },
  env: launchEnv,
};
let packagePolicy;
try {
  packagePolicy = createPackagePolicy(packagePolicyInput);
} catch (err) {
  console.error(err.message);
  process.exit(1);
}
// A server writes its report as it answers requests.
if (!args.server) {
  reportOnExit(packagePolicy, {
    command: invokedCommandName || "cdxgen",
    reportPath: args.egressReport,
  });
}
// Activity records and messages name a git URL or purl source without its
// credentials; the raw value is kept for resolving and cloning.
const sourcePathForLogs = getSourceLabel(filePath);
if (!args.projectName) {
  if (filePath !== ".") {
    args.projectName = getSourceBaseName(filePath);
  } else {
    args.projectName = basename(resolve(filePath));
  }
}
thoughtLog(
  `Let's try to generate a CycloneDX BOM for the path '${sourcePathForLogs}'`,
);
if (
  !sourceInputIsRemoteOrPurl &&
  (filePath.includes(" ") || filePath.includes("\r") || filePath.includes("\n"))
) {
  console.log(
    `'${filePath}' contains spaces. This could lead to bugs when invoking external build tools.`,
  );
  if (isSecureMode) {
    process.exit(1);
  }
}
// Support for obom/cbom aliases
if (invokedCommandName.includes("obom") && !args.type) {
  thoughtLog(
    "Ok, the user wants to generate an Operations Bill-of-Materials (OBOM).",
  );
}
if (invokedCommandName.includes("spdxgen") && !args.format) {
  thoughtLog("Ok, defaulting the export format to SPDX.");
}
if (invokedCommandName.includes("aibom") && !args.type) {
  thoughtLog(
    "Ok, the user wants to generate an AI-BOM with direct model metadata and AI-focused inventory defaults.",
  );
}

/**
 * Command line options — built via the extracted buildOptionsFromArgs
 * function in lib/cli/cliOptions.js. That function handles:
 * - Command-name alias expansion (obom, spdxgen, aibom)
 * - Field renames (type→projectType, recurse→multiProject, etc.)
 * - Derived values (deep, noBabel, output path)
 * - Post-construction overrides (dedup, cbom/saasbom, secure, dry-run,
 *   standard→specVersion, HBOM formulation)
 *
 * The `userSetSpecVersion` flag solves a subtle bug: yargs always
 * populates `specVersion` with its default (1.7), so checking
 * `!options.specVersion` is always false. We compare against the
 * yargs default to detect explicit user intent.
 */
const YARGS_SPEC_VERSION_DEFAULT = DEFAULT_CDX_SPEC_VERSION;
const userSetSpecVersion = isUserProvided(
  args.specVersion,
  YARGS_SPEC_VERSION_DEFAULT,
);
const { options, warnings: phase3Warnings } = buildOptionsFromArgs(args, {
  invokedCommandName,
  filePath,
  isRemoteOrPurl: sourceInputIsRemoteOrPurl,
  userSetSpecVersion,
  isDryRun,
  isSecureMode,
  projectConfig: config,
  env: launchEnv,
});
// Exit status reserved for the introspection CI gate: the BOM was generated
// and written, but its introspection score missed the configured threshold.
// Distinct from 1 so CI can tell a generation failure from a not-good-enough
// SBOM.
const INTROSPECTION_GATE_EXIT_CODE = 4;
// The ledger recorder resolves its environment lazily, so the parsed flag is
// bridged into the environment it reads: a run started with --introspect
// records the same events as one started with CDXGEN_INTROSPECT=true. Without
// an explicitly configured sidecar, an automatic temp sidecar captures
// worker-thread events the main thread never sees; it is removed once the
// reports are written. Dry-run creates no files, so it keeps an in-memory
// ledger only.
let autoLedgerSidecar;
if (options.introspect) {
  process.env.CDXGEN_INTROSPECT = "true";
  if (!isDryRun && !readEnvironmentVariable("CDXGEN_INTROSPECT_LEDGER")) {
    // The temp directory, not the OS one: under the permission model it is
    // the directory cdxgen is granted writes to.
    autoLedgerSidecar = join(
      getTmpDir(),
      `cdxgen-introspect-ledger-${process.pid}.jsonl`,
    );
    process.env.CDXGEN_INTROSPECT_LEDGER = autoLedgerSidecar;
  }
}
const cliActivityProjectType = Array.isArray(options.projectType)
  ? options.projectType.join(",")
  : options.projectType;
const cliActivityContext = {
  projectType: cliActivityProjectType,
  sourcePath: sourcePathForLogs,
};
setDryRunMode(options.dryRun);
setActivityContext(cliActivityContext);
const outputPlan = createOutputPlan(options);
const outputIsStdout = options.output === "-";
// Set when the SPDX export failed its own validation. The CycloneDX outputs
// are written before the run acts on it, so a refused export does not take
// the valid BOM down with it.
let spdxValidationFailed = false;
for (const outputFile of Object.values(outputPlan.outputs)) {
  if (outputFile === "-") {
    continue;
  }
  const outputDirectory = getOutputDirectory(outputFile);
  if (
    outputDirectory &&
    outputDirectory !== process.cwd() &&
    !safeExistsSync(outputDirectory)
  ) {
    safeMkdirSync(outputDirectory, { recursive: true });
  }
}
// Set up the console from the parsed flags, so that every console call lands on
// the diagnostic stream. Environment variables win over the flags.
setupCommandUi(args);
// HBOM validation (side-effects that must stay in the CLI entry point)
try {
  ensureNoMixedHbomProjectTypes(options.projectType);
  if (hasHbomProjectType(options.projectType)) {
    ensureSupportedHbomSpecVersion(options.specVersion);
  }
} catch (error) {
  console.error(error.message);
  process.exit(1);
}
// The config file comes from the working directory, usually the scanned
// project, so a server it names does not receive the operator's API key.
if (
  dropConfigFileServerUrl(options, {
    env: launchEnv,
    projectConfig: config,
  })
) {
  console.warn(
    "\x1b[1;35mThe config file sets 'server-url', but the API key comes from the command line or the environment. Ignoring 'server-url', so the key is not sent to a server the scanned project chose. Pass '--server-url' on the command line to send the BOM there.\x1b[0m",
  );
}
// Dependency-Track ingests CycloneDX 1.x only. Refuse an upload (server URL
// plus API key, the same condition the submission below uses) before
// generating, so a long scan does not end in an upload that cannot succeed.
// Server mode checks each request instead, since a request may choose its own
// version.
if (
  !options.server &&
  typeof options.serverUrl === "string" &&
  options.serverUrl.length > 0 &&
  options.apiKey &&
  isCycloneDx20SpecVersion(options.specVersion)
) {
  console.error(DEPENDENCY_TRACK_CDX20_ERROR);
  process.exit(1);
}
if (!options.projectType) {
  thoughtLog(
    "Ok, the user wants me to identify all the project types and generate a consolidated BOM document.",
  );
}
// Handle dedicated cbom and saasbom commands
if (
  isCbomCommandName(invokedCommandName) ||
  invokedCommandName.includes("saasbom")
) {
  if (isCbomCommandName(invokedCommandName)) {
    thoughtLog(
      "Ok, the user wants to generate Cryptographic Bill-of-Materials (CBOM).",
    );
  } else if (invokedCommandName.includes("saasbom")) {
    thoughtLog(
      "Ok, the user wants to generate a Software as a Service Bill-of-Materials (SaaSBOM). I should carefully collect the services, endpoints, and data flows.",
    );
    if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true") {
      thoughtLog(
        "Wait, I'm not running in a container. This means the chances of successfully collecting this inventory are quite low. Perhaps this is an advanced user who has set up atom and atom-tools already 🤔?",
      );
    }
  }
}
if (invokedCommandName.includes("cdxgen-secure")) {
  thoughtLog(
    "Ok, the user wants cdxgen to run in secure mode by default. Let's try and use the permissions api.",
  );
  process.env.CDXGEN_SECURE_MODE = true;
}
if (isDryRun) {
  thoughtLog(
    "Ok, the user wants cdxgen to run in dry-run mode. I must avoid writes, child processes, temp directories, network submissions, and cloning.",
  );
}
for (const warning of phase3Warnings) {
  if (warning.level === "error") {
    console.error(warning.message);
    process.exit(1);
  } else if (warning.level === "warn") {
    console.warn(`\x1b[1;35m${warning.message}\x1b[0m`);
    if (isSecureMode) {
      process.exit(1);
    }
  } else {
    console.log(warning.message);
  }
}
if (options.includeFormulation && options.serverUrl) {
  thoughtLog(
    "Wait, the user specified a server URL and wants to include formulation data. Let's warn about accidentally disclosing sensitive data to a remote server.",
  );
} else if (options.includeFormulation) {
  thoughtLog(
    "Wait, the user wants to include formulation data. Let's warn about accidentally disclosing sensitive data via the generated BOM.",
  );
}

/**
 * Apply advanced options (profile, lifecycle, technique expansion).
 */
if (options?.profile !== "generic") {
  thoughtLog(`BOM profile to use is '${options.profile}'.`);
} else {
  thoughtLog(
    "The user hasn't specified a profile. Should I suggest one to optimize the BOM for a specific use case or persona 🤔?",
  );
}
if (options.lifecycle) {
  thoughtLog(`BOM must be generated for the lifecycle '${options.lifecycle}'.`);
}
const isHbomOnlyInvocation = isHbomOnlyProjectTypes(options.projectType);
const advancedWarnings = applyAdvancedOptionsImpl(options, {
  isSecureMode: isSecureModeActive(),
  invokedCommandName,
  ...configFileSelections(config, { env: launchEnv }),
});
// The config file comes from the working directory, usually the scanned
// project, so whether the project's own code may run, and whether formulation
// queries this host's crypto material, stays the operator's choice from the
// command line and environment.
for (const dropped of applyOperatorToolingChoice(options, {
  env: launchEnv,
  invokedCommandName,
  isSecureMode: isSecureModeActive(),
  projectConfig: config,
})) {
  console.warn(
    `\x1b[1;35mThe config file sets '${dropped}', which secure mode takes only from the command line or the environment. Ignoring it. Pass '--${dropped}' on the command line if this is intentional.\x1b[0m`,
  );
}
for (const teaOption of markConfigFileTeaTargets(options, {
  env: launchEnv,
  projectConfig: config,
})) {
  console.warn(
    `\x1b[1;35mThe config file sets '${teaOption}', so its TEA requests are sent without the TEA token. Pass '--${teaOption}' on the command line to send the token.\x1b[0m`,
  );
}
if (options?.technique && Array.isArray(options.technique)) {
  if (options.technique.length === 1) {
    thoughtLog(
      `Wait, the user wants me to use only the following technique: '${options.technique.join(", ")}'.`,
    );
  } else {
    thoughtLog(
      `Alright, I will use only the following techniques: '${options.technique.join(", ")}' for the final BOM.`,
    );
  }
}
if (!options.installDeps) {
  thoughtLog(
    "I must avoid any package installations and focus solely on the available artefacts, such as lock files.",
  );
}
if (options.bomAudit && isHbomOnlyInvocation) {
  thoughtLog(
    "HBOM-only bom-audit runs should stay focused on hardware inventory. Skipping automatic formulation collection.",
  );
}
// Surface warnings from applyAdvancedOptions
for (const warning of advancedWarnings) {
  if (warning.level === "error") {
    console.log(warning.message);
    process.exit(1);
  } else {
    console.log(warning.message);
  }
}
if (options.bomAudit && !options.bomAuditCategories) {
  const defaultBomAuditCategories = getDefaultBomAuditCategories(
    options,
    invokedCommandPath(),
  );
  if (defaultBomAuditCategories) {
    options.bomAuditCategories = defaultBomAuditCategories;
    thoughtLog(
      `Defaulting BOM audit categories to '${defaultBomAuditCategories}' for this OBOM or explicit os-only invocation.`,
    );
  }
}
// The approved agent marketplace sources, from the command line or the
// environment. The values are compared against the reduced marketplace
// sources the BOM carries, such as github:owner/repo or npm:name.
const allowedAgentMarketplacesArg =
  args.allowedAgentMarketplaces ||
  readEnvironmentVariable("CDXGEN_ALLOWED_AGENT_MARKETPLACES");
if (allowedAgentMarketplacesArg) {
  options.allowedAgentMarketplaces = `${allowedAgentMarketplacesArg}`
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
}

setActivityContext({
  projectType: "environment",
  sourcePath: sourcePathForLogs,
});
const envAuditFindings = auditEnvironment(process.env, options);
setActivityContext(cliActivityContext);
if (options.envAudit) {
  displaySelfThreatModel(sourcePathForLogs, config, options, envAuditFindings);
}

/**
 * Check for node permission model
 *
 * @param {string} filePath File path
 * @param {Object} options CLI Options
 * @returns
 */
const checkPermissions = (filePath, options) => {
  const fullFilePath = resolve(filePath);
  if (
    process.getuid &&
    process.getuid() === 0 &&
    readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true" &&
    readEnvironmentVariable("RUNNING_IN_SAFER_EXEC_SANDBOX") !== "true"
  ) {
    console.log(
      "\x1b[1;35mSECURE MODE: DO NOT run cdxgen with root privileges.\x1b[0m",
    );
  }
  if (!process.permission) {
    // NODE_OPTIONS does nothing to a standalone executable built with Bun.
    if (isSecureMode && isStandaloneExecutable) {
      console.log(
        "\x1b[1;35mSecure mode: this binary is built with Bun, which has no permission model, so file system and process access are not restricted. Use the Node.js binary or the secure container image when they must be.\x1b[0m",
      );
    } else if (isSecureMode) {
      console.log(
        "\x1b[1;35mSecure mode requires permission-related arguments. These can be passed as CLI arguments directly to the node runtime or set the NODE_OPTIONS environment variable as shown below.\x1b[0m",
      );
      const childProcessArgs = isDryRun
        ? ""
        : options?.lifecycle !== "pre-build"
          ? " --allow-child-process"
          : "";
      const fsWriteArgs = isDryRun
        ? ""
        : ` --allow-fs-write="${getTmpDir()}/*" --allow-fs-write="${options.output}"`;
      const nodeOptionsVal = `--permission --allow-fs-read="${getTmpDir()}/*" --allow-fs-read="${fullFilePath}/*"${fsWriteArgs}${childProcessArgs}`;
      console.log(
        `${isWin ? "$env:" : "export "}NODE_OPTIONS='${nodeOptionsVal}'`,
      );
      if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true") {
        console.log(
          "TIP: Run cdxgen using the secure container image 'ghcr.io/cdxgen/cdxgen-secure' for best experience.",
        );
      }
    }
    return true;
  }
  // Secure mode checks
  if (isSecureMode) {
    if (readEnvironmentVariable("GITHUB_TOKEN")) {
      console.log(
        "Ensure that the GitHub token provided to cdxgen is restricted to read-only scopes.",
      );
    }
    if (process.permission.has("fs.read", "*")) {
      console.log(
        "\x1b[1;35mSECURE MODE: DO NOT run cdxgen with FileSystemRead permission set to wildcard.\x1b[0m",
      );
    }
    if (process.permission.has("fs.write", "*")) {
      console.log(
        "\x1b[1;35mSECURE MODE: DO NOT run cdxgen with FileSystemWrite permission set to wildcard.\x1b[0m",
      );
    }
    if (process.permission.has("worker")) {
      console.log(
        "SECURE MODE: DO NOT run cdxgen with worker thread permission! Remove `--allow-worker` argument.",
      );
    }
    if (filePath !== fullFilePath) {
      console.log(
        `\x1b[1;35mSECURE MODE: Invoke cdxgen with an absolute path to improve security. Use '${fullFilePath}' instead of '${filePath}'\x1b[0m`,
      );
      if (fullFilePath.includes(" ")) {
        console.log(
          "\x1b[1;35mSECURE MODE: Directory names containing spaces are known to cause issues. Rename the directories by replacing spaces with hyphens or underscores.\x1b[0m",
        );
      } else if (fullFilePath.length > 255 && isWin) {
        console.log(
          "Ensure 'Enable Win32 Long paths' is set to 'Enabled' by using Group Policy Editor.",
        );
      }
      return false;
    }
  }

  if (!process.permission.has("fs.read", filePath)) {
    console.log(
      `\x1b[1;35mSECURE MODE: FileSystemRead permission required. Please invoke cdxgen with the argument --allow-fs-read="${resolve(
        filePath,
      )}"\x1b[0m`,
    );
    return false;
  }
  if (
    !isDryRun &&
    options.output !== "-" &&
    !process.permission.has("fs.write", options.output)
  ) {
    console.log(
      `\x1b[1;35mSECURE MODE: FileSystemWrite permission is required to create the output BOM file. Please invoke cdxgen with the argument --allow-fs-write="${options.output}"\x1b[0m`,
    );
  }
  if (!isDryRun && options.evidence) {
    for (const sf of evidenceSlicesFileOptions(options)) {
      let issueFound = false;
      if (!process.permission.has("fs.write", options[sf])) {
        console.log(
          `SECURE MODE: FileSystemWrite permission is required to create the output slices file. Please invoke cdxgen with the argument --allow-fs-write="${options[sf]}"`,
        );
        if (!issueFound) {
          issueFound = true;
        }
      }
      if (issueFound) {
        return false;
      }
    }
  }
  if (!isDryRun && !process.permission.has("fs.write", getTmpDir())) {
    console.log(
      `FileSystemWrite permission may be required for the TEMP directory. Please invoke cdxgen with the argument --allow-fs-write="${join(getTmpDir(), "*")}" in case of any crashes.`,
    );
    if (isMac) {
      console.log(
        "TIP: macOS doesn't use the `/tmp` prefix for TEMP directories. Use the argument shown above.",
      );
    }
  }
  if (!isDryRun && !process.permission.has("child") && !isSecureMode) {
    console.log(
      "ChildProcess permission is missing. This is required to spawn commands for some languages. Please invoke cdxgen with the argument --allow-child-process in case of issues.",
    );
  }
  if (
    !isDryRun &&
    process.permission.has("child") &&
    options?.lifecycle === "pre-build"
  ) {
    console.log(
      "SECURE MODE: ChildProcess permission is not required for pre-build SBOM generation. Please invoke cdxgen without the argument --allow-child-process.",
    );
    return false;
  }
  return true;
};

let warnedAboutSigningAlgorithm = false;

const needsBomSigning = ({ generateKeyAndSign }) =>
  generateKeyAndSign ||
  (() => {
    setActivityContext({ projectType: "environment" });
    const sbomSignAlgorithm = readEnvironmentVariable("SBOM_SIGN_ALGORITHM");
    const sbomSignPrivateKey = readEnvironmentVariable(
      "SBOM_SIGN_PRIVATE_KEY",
      {
        sensitive: true,
      },
    );
    const sbomSignPrivateKeyBase64 = readEnvironmentVariable(
      "SBOM_SIGN_PRIVATE_KEY_BASE64",
      {
        sensitive: true,
      },
    );
    const keyConfigured = Boolean(
      sbomSignPrivateKey || sbomSignPrivateKeyBase64,
    );
    if (keyConfigured && !sbomSignAlgorithm && !warnedAboutSigningAlgorithm) {
      warnedAboutSigningAlgorithm = true;
      console.warn(
        "SBOM_SIGN_PRIVATE_KEY is set without SBOM_SIGN_ALGORITHM, so the BOM is not signed. Set SBOM_SIGN_ALGORITHM (for example RS512) to sign it, or SBOM_SIGN_ALGORITHM=none to silence this warning.",
      );
    }
    // A configured key file that is missing counts as a signing request, so
    // that signing fails loudly instead of being skipped.
    return Boolean(
      sbomSignAlgorithm && sbomSignAlgorithm !== "none" && keyConfigured,
    );
  })();

const stringifyJson = (jsonPayload, jsonPretty) =>
  typeof jsonPayload === "string" || jsonPayload instanceof String
    ? jsonPayload
    : JSON.stringify(jsonPayload, null, jsonPretty ? 2 : null);

const SIGNING_HINT =
  "Check that the private key is in PEM format and that SBOM_SIGN_ALGORITHM matches its key type.";

/**
 * Signs a CycloneDX payload with the configured or generated key.
 *
 * @param {string} jsonPayload Serialized CycloneDX BOM
 * @param {string|undefined} keyDir Directory for --generate-key-and-sign keys
 * @param {string} target Output the signed BOM is written to (for the activity log)
 * @param {Object} options CLI options
 * @returns {Object} Signed BOM
 * @throws {Error} When signing was requested but cannot be completed
 */
const signCycloneDxPayload = (jsonPayload, keyDir, target, options) => {
  const sbomSignAlgorithm = readEnvironmentVariable("SBOM_SIGN_ALGORITHM");
  const sbomSignPrivateKey = readEnvironmentVariable("SBOM_SIGN_PRIVATE_KEY", {
    sensitive: true,
  });
  const sbomSignPrivateKeyBase64 = readEnvironmentVariable(
    "SBOM_SIGN_PRIVATE_KEY_BASE64",
    {
      sensitive: true,
    },
  );
  const sbomSignPublicKey = readEnvironmentVariable("SBOM_SIGN_PUBLIC_KEY");
  const sbomSignPublicKeyBase64 = readEnvironmentVariable(
    "SBOM_SIGN_PUBLIC_KEY_BASE64",
  );
  const alg = sbomSignAlgorithm || "RS512";
  let privateKeyToUse;
  let jwkPublicKey;
  let publicKeyFile;
  if (options.generateKeyAndSign) {
    if (!keyDir) {
      throw new Error(
        "--generate-key-and-sign needs a file output (-o) to write the generated keys next to.",
      );
    }
    publicKeyFile = join(keyDir, "public.key");
    const privateKeyFile = join(keyDir, "private.key");
    const privateKeyB64File = join(keyDir, "private.key.base64");
    const { privateKey, publicKey } = generateSigningKeyPair(alg);
    safeWriteSync(publicKeyFile, publicKey);
    safeWriteSync(privateKeyFile, privateKey);
    safeWriteSync(
      privateKeyB64File,
      Buffer.from(privateKey, "utf8").toString("base64"),
    );
    console.log(
      "Created public/private key pairs for testing purposes",
      publicKeyFile,
      privateKeyFile,
      privateKeyB64File,
    );
    privateKeyToUse = privateKey;
    jwkPublicKey = crypto.createPublicKey(publicKey).export({ format: "jwk" });
  } else {
    if (sbomSignPrivateKey) {
      if (!safeExistsSync(sbomSignPrivateKey)) {
        throw new Error(
          `The SBOM_SIGN_PRIVATE_KEY file '${sbomSignPrivateKey}' was not found.`,
        );
      }
      recordSensitiveFileRead(sbomSignPrivateKey, {
        label: "SBOM signing private key",
      });
      privateKeyToUse = fs.readFileSync(sbomSignPrivateKey);
    } else if (sbomSignPrivateKeyBase64) {
      privateKeyToUse = Buffer.from(sbomSignPrivateKeyBase64, "base64");
    }
    if (sbomSignPublicKey && safeExistsSync(sbomSignPublicKey)) {
      jwkPublicKey = crypto
        .createPublicKey(fs.readFileSync(sbomSignPublicKey, "utf8"))
        .export({ format: "jwk" });
    } else if (sbomSignPublicKeyBase64) {
      jwkPublicKey = crypto
        .createPublicKey(Buffer.from(sbomSignPublicKeyBase64, "base64"))
        .export({ format: "jwk" });
    }
  }
  thoughtLog(`Signing the BOM for "${target}".`);
  const signedBom = signBom(JSON.parse(jsonPayload), {
    privateKey: privateKeyToUse,
    algorithm: alg,
    publicKeyJwk: jwkPublicKey,
    mode: readEnvironmentVariable("SBOM_SIGN_MODE") || "replace",
    signComponents: true,
    signServices: true,
    signAnnotations: true,
  });
  if (publicKeyFile) {
    if (!verifyBom(signedBom, fs.readFileSync(publicKeyFile, "utf8"))) {
      throw new Error(
        `The new signature does not verify with ${publicKeyFile}.`,
      );
    }
    console.log(
      "SBOM signature is verifiable natively with the public key and the algorithm",
      publicKeyFile,
      alg,
    );
  }
  recordActivity({
    kind: "sign",
    status: "completed",
    target,
  });
  return signedBom;
};

/**
 * Signs a CycloneDX 2.0 payload with JSS (ITU-T X.590) using the configured
 * or generated key: the root and the nested members the draft allows (see
 * lib/helpers/jssSigner.js). A generated key is checked against the fresh
 * signature, as the JSF path does.
 *
 * @param {string} jsonPayload Serialized CycloneDX 2.0 BOM
 * @param {string|undefined} keyDir Directory for --generate-key-and-sign keys
 * @param {string} target Output the signed BOM is written to (for the activity log)
 * @param {Object} options CLI options
 * @returns {Object} Signed BOM
 * @throws {Error} When signing was requested but cannot be completed
 */
const signJssPayload = (jsonPayload, keyDir, target, options) => {
  // Signing a supplied key needs SBOM_SIGN_ALGORITHM (see needsBomSigning);
  // only --generate-key-and-sign reaches here without one.
  const algorithm = readEnvironmentVariable("SBOM_SIGN_ALGORITHM") || "Ed25519";
  const sbomSignPrivateKey = readEnvironmentVariable("SBOM_SIGN_PRIVATE_KEY", {
    sensitive: true,
  });
  const sbomSignPrivateKeyBase64 = readEnvironmentVariable(
    "SBOM_SIGN_PRIVATE_KEY_BASE64",
    { sensitive: true },
  );
  let privateKey;
  let publicKeyFile;
  if (options.generateKeyAndSign) {
    if (!keyDir) {
      throw new Error(
        "--generate-key-and-sign needs a file output (-o) to write the generated keys next to.",
      );
    }
    publicKeyFile = join(keyDir, "public.key");
    const privateKeyFile = join(keyDir, "private.key");
    const generated = generateJssKeyPair(algorithm);
    safeWriteSync(
      publicKeyFile,
      generated.publicKey.export({ type: "spki", format: "pem" }),
    );
    // The private key is readable by the owner only.
    safeWriteSync(
      privateKeyFile,
      generated.privateKey.export({ type: "pkcs8", format: "pem" }),
      { mode: 0o600 },
    );
    console.log(
      "Created public/private key pairs for testing purposes",
      publicKeyFile,
      privateKeyFile,
    );
    privateKey = generated.privateKey;
  } else if (sbomSignPrivateKey) {
    if (!safeExistsSync(sbomSignPrivateKey)) {
      throw new Error(
        `The SBOM_SIGN_PRIVATE_KEY file '${sbomSignPrivateKey}' was not found.`,
      );
    }
    recordSensitiveFileRead(sbomSignPrivateKey, {
      label: "SBOM signing private key",
    });
    privateKey = fs.readFileSync(sbomSignPrivateKey);
  } else if (sbomSignPrivateKeyBase64) {
    privateKey = Buffer.from(sbomSignPrivateKeyBase64, "base64");
  } else {
    throw new Error(
      `Signing a CycloneDX 2.0 document needs a private key: set SBOM_SIGN_PRIVATE_KEY (PEM), SBOM_SIGN_PRIVATE_KEY_BASE64, or pass --generate-key-and-sign. Algorithm in use: ${algorithm}.`,
    );
  }
  thoughtLog(`Signing the BOM for "${target}" with JSS (${algorithm}).`);
  const signedBom = signJssBom(JSON.parse(jsonPayload), {
    algorithm,
    privateKey,
  });
  if (publicKeyFile) {
    const verdict = verifyJssBom(signedBom, {
      publicKey: fs.readFileSync(publicKeyFile, "utf8"),
      requireAll: true,
    });
    if (!verdict.valid) {
      throw new Error(
        `The new JSS signature does not verify with ${publicKeyFile}.`,
      );
    }
    console.log(
      "SBOM signature is verifiable natively with the public key and the algorithm",
      publicKeyFile,
      algorithm,
    );
  }
  recordActivity({ kind: "sign", status: "completed", target });
  return signedBom;
};

/**
 * Signs the BOM for an output when signing is configured. A failure is
 * recorded and returned so that the caller can stop with a non-zero exit
 * instead of publishing an unsigned BOM.
 *
 * @returns {{ bomJson: Object, jsonPayload: string, signingError?: Error }}
 */
const signForOutput = (bomJson, jsonPayload, keyDir, target, options) => {
  if (!jsonPayload || !needsBomSigning(options)) {
    return { bomJson, jsonPayload };
  }
  if (isDryRun) {
    recordActivity({
      kind: "sign",
      reason: "Dry run mode skips BOM signing and key generation.",
      status: "blocked",
      target,
    });
    return { bomJson, jsonPayload };
  }
  if (isCycloneDx20SpecVersion(bomJson?.specVersion || options?.specVersion)) {
    // A CycloneDX 2.0 document signs with JSS (ITU-T X.590) instead of JSF.
    try {
      const signedBom = signJssPayload(jsonPayload, keyDir, target, options);
      return {
        bomJson: signedBom,
        jsonPayload: stringifyJson(signedBom, options.jsonPretty),
      };
    } catch (err) {
      recordActivity({
        kind: "sign",
        reason: err.message,
        status: "failed",
        target,
      });
      return { bomJson, jsonPayload, signingError: err };
    }
  }
  try {
    const signedBom = signCycloneDxPayload(
      jsonPayload,
      keyDir,
      target,
      options,
    );
    return {
      bomJson: signedBom,
      jsonPayload: JSON.stringify(
        signedBom,
        null,
        options.jsonPretty ? 2 : null,
      ),
    };
  } catch (err) {
    recordActivity({
      kind: "sign",
      reason: err.message,
      status: "failed",
      target,
    });
    return { bomJson, jsonPayload, signingError: err };
  }
};

const reportSigningFailure = (signingError, target) => {
  console.error(`SBOM signing was unsuccessful: ${signingError.message}`);
  console.error(SIGNING_HINT);
  if (target !== "stdout") {
    console.error(`The BOM at '${target}' was written without a signature.`);
  }
};

const writeCycloneDxOutput = (jsonFile, bomJson, options) => {
  const result = signForOutput(
    bomJson,
    stringifyJson(bomJson, options.jsonPretty),
    dirname(jsonFile),
    jsonFile,
    options,
  );
  safeWriteSync(jsonFile, result.jsonPayload);
  if (jsonFile.endsWith("bom.json")) {
    thoughtLog(
      `Let's save the file to "${jsonFile}". Should I suggest the '.cdx.json' file extension for better semantics?`,
    );
  } else {
    thoughtLog(`Let's save the file to "${jsonFile}".`);
  }
  return result;
};

const runStartedAt = Date.now();
const runCollector = createRunCollector();

// The outputs this run has written, each with its own line in the summary.
const writtenOutputs = [];

/** The title of the scan board, in the name of the invoked command. */
function scanTitleFor(source) {
  const shown = getSourceLabel(source);
  return invokedCommandName === "cdxgen"
    ? `Scanning ${shown}`
    : `${invokedCommandName}: scanning ${shown}`;
}

/** Keep the board up to date and the facts for the summary. */
function followBoard(collector) {
  let model = createBoardModel();
  return onProgress((event) => {
    collector.listen(event);
    if (defaultUi.interactive && defaultUi.level >= 1) {
      model = reduceBoard(model, event);
      if (model.title || model.steps.length) {
        defaultUi.setBoard(model);
      }
    }
  });
}

/** One line for the findings of the environment audit. */
function environmentAuditLine(findings) {
  const counts = new Map();
  for (const finding of findings) {
    counts.set(finding.severity, (counts.get(finding.severity) || 0) + 1);
  }
  const summary = [...counts]
    .map(([severity, count]) => `${count} ${severity}`)
    .join(", ");
  const variables = [
    ...new Set(findings.map((finding) => finding.variable).filter(Boolean)),
  ];
  const named = variables.length
    ? ` (${escapeControlCharacters(variables.join(", "))})`
    : "";
  return `SECURE MODE: Environment audit: ${summary} finding(s)${named}. Run with --env-audit or --verbose for details.`;
}

/** Add an output to the summary once it exists. */
function recordOutput(label, file, detail) {
  writtenOutputs.push({
    label,
    path: file ? resolve(file) : undefined,
    detail,
  });
}

/** Whether a file was written by this run. */
function writtenByThisRun(file) {
  try {
    return fs.statSync(file).mtimeMs >= runStartedAt - 1000;
  } catch {
    return false;
  }
}

/**
 * Report the run as the last lines of the process, whichever way it ends.
 */
function reportAtExit(bomNSData, options) {
  process.once("exit", (exitStatus) => {
    // The summary is a report about the run and never changes how it ends.
    try {
      summarizeRun(bomNSData, options, exitStatus);
    } catch (err) {
      thoughtLog(`The closing summary failed: ${err?.message}`);
    }
  });
}

/** Print the closing summary and publish the written BOMs. */
function summarizeRun(bomNSData, options, exitStatus) {
  const reports = [];
  if (options.introspect) {
    const paths = resolveIntrospectionReportPaths(options);
    reports.push(["Report", paths.reportPath], ["Report", paths.jsonPath]);
  }
  if (args.egressReport) {
    reports.push(["Egress", args.egressReport]);
  }
  for (const [label, file] of reports) {
    if (file && writtenByThisRun(file)) {
      recordOutput(label, file);
    }
  }
  const bomFile = writtenOutputs.find((output) => output.label === "BOM");
  const facts = buildRunFacts({
    command: invokedCommandName,
    path: getSourceLabel(filePath),
    options,
    bomJson: getInternalBom(bomNSData),
    spdxJson: bomNSData.spdxJson,
    formats: outputPlan.formats,
    collector: runCollector,
    noteGroups: getNoteGroups(),
    outputs: writtenOutputs,
    bomFile: bomFile?.path,
    elapsedMs: Date.now() - runStartedAt,
    exitStatus,
  });
  for (const output of writtenOutputs.filter((o) =>
    ["BOM", "SPDX"].includes(o.label),
  )) {
    emitProgress({
      type: "bom.written",
      path: output.path,
      format: output.label === "SPDX" ? "SPDX" : "CycloneDX",
      specVersion:
        output.label === "SPDX" ? "3.0.1" : bomNSData.bomJson?.specVersion,
      components: getInternalBom(bomNSData)?.components?.length || 0,
      outcome: facts.outcome,
      elapsedMs: facts.elapsedMs,
    });
  }
  reportRun(facts);
}

/**
 * Method to start the bom creation process
 */
withPackagePolicy(packagePolicy, async () => {
  // Display the sponsor banner
  printSponsorBanner(options);
  // Our quest to audit and check the SBOM generation environment to prevent our users from getting exploited
  // during SBOM generation.
  if (envAuditFindings?.length) {
    const serious = envAuditFindings.some((f) =>
      ["high", "critical"].includes(f.severity),
    );
    // The table is shown when asked for, and when the findings end the run.
    if (options.envAudit || defaultUi.level >= 2 || (isSecureMode && serious)) {
      printEnvironmentAuditFindings(envAuditFindings);
    } else {
      console.warn(environmentAuditLine(envAuditFindings));
    }
    // Only abort in secure mode for high or critical findings; low/medium are informational.
    if (isSecureMode && serious) {
      process.exit(1);
    }
  }
  // Start SBOM server
  if (options.server) {
    const serverModule = await import("../lib/server/server.js");
    return serverModule.start({ ...options, packagePolicyInput });
  }
  let sourcePath = filePath;
  let purlResolution;
  // The verified artifact a purl source is scanned from, when artifact mode
  // resolved one. Its cleanup removes the temporary download and extraction
  // directories the scan reads from.
  let purlArtifact;
  let cleanup = false;
  // The root a temporary clone was checked out to, captured before the
  // narrowing or the tree URL handling moves the scan into a directory
  // inside it. Every exit path cleans this root, never the directory that
  // was scanned, so a narrowed scan leaves nothing behind.
  let scanCleanupDir;
  // A clone is removed by cleanupSourceDir; an artifact scan removes its whole
  // temporary root, the downloaded file included. Both are removed wherever
  // this run stops.
  const cleanupScanSource = (dir) => {
    cleanupSourceDir(dir);
    if (purlArtifact) {
      purlArtifact.cleanup();
    }
  };
  // Direct HuggingFace interpretation of the source path is opt-in: bare
  // `owner/repo`-shaped values are ordinary relative paths (eg: repotests/
  // sveltejs-realworld) unless an AI inventory type such as `-t ai` is
  // explicitly selected. Unambiguous purls and huggingface.co URLs always
  // resolve.
  const directHuggingFaceSource = getDirectHuggingFaceSource(
    sourcePath,
    options,
  );
  // A forge tree URL names a repository, a ref and a subdirectory; the
  // repository is cloned and the scan runs inside the subdirectory.
  // --git-branch keeps priority over a ref spelled in the URL.
  const gitTreeSource = directHuggingFaceSource
    ? undefined
    : parseGitTreeUrl(sourcePath, { gitBranch: options.gitBranch });
  if (gitTreeSource?.error) {
    console.error(gitTreeSource.error.error, gitTreeSource.error.details);
    process.exit(1);
  }
  if (gitTreeSource?.repoUrl) {
    sourcePath = gitTreeSource.repoUrl;
  }
  if (isDryRun && directHuggingFaceSource) {
    recordActivity({
      kind: "read",
      reason: "Dry run mode blocks direct Hugging Face metadata resolution.",
      status: "blocked",
      target: getSourceLabel(sourcePath),
    });
    console.warn("Dry run mode skips direct Hugging Face metadata resolution.");
    printActivitySummary(options.activityReport);
    return;
  }
  if (isDryRun && maybePurlSource(sourcePath) && !directHuggingFaceSource) {
    recordActivity({
      kind: "clone",
      reason:
        "Dry run mode blocks package-url source resolution and repository cloning.",
      status: "blocked",
      target: getSourceLabel(sourcePath),
    });
    console.warn("Dry run mode skips purl source resolution.");
    printActivitySummary(options.activityReport);
    return;
  }
  // The operator's own configuration applies to the lookups of a purl source,
  // and the host of what was typed may be asked about it.
  detectRoutesForRun();
  registerScanTargets(sourcePath, options);
  if (maybePurlSource(sourcePath) && !directHuggingFaceSource) {
    const { prepareArtifactScan } = await import(
      "../lib/inventory/purlArtifacts.js"
    );
    try {
      purlArtifact = await prepareArtifactScan(sourcePath, options);
    } catch (err) {
      console.error(err instanceof Error ? err.message : err);
      process.exit(1);
    }
    if (purlArtifact) {
      sourcePath = purlArtifact.dirPath;
      scanCleanupDir = sourcePath;
      cleanup = true;
    } else {
      const purlValidationError = validatePurlSource(sourcePath);
      if (purlValidationError) {
        console.error(purlValidationError.error, purlValidationError.details);
        process.exit(1);
      }
      purlResolution = await resolveGitUrlFromPurl(sourcePath, {
        fetchPomXmlAsJson,
      });
      if (!purlResolution?.repoUrl) {
        console.error(
          "Unable to resolve the provided package URL to a repository URL.",
        );
        process.exit(1);
      }
      console.warn(
        `${PURL_REGISTRY_LOOKUP_WARNING} Registry: ${sanitizeRemoteUrlForLogs(purlResolution.registry)}, purl type: ${purlResolution.type}, resolved URL: ${sanitizeRemoteUrlForLogs(purlResolution.repoUrl)}`,
      );
      sourcePath = purlResolution.repoUrl;
    }
  }
  if (
    maybeRemotePath(sourcePath) &&
    !directHuggingFaceSource &&
    isSecureMode &&
    !readEnvironmentVariable("CDXGEN_GIT_ALLOWED_HOSTS") &&
    !readEnvironmentVariable("CDXGEN_SERVER_ALLOWED_HOSTS")
  ) {
    console.error(
      "SECURE MODE: Configure CDXGEN_GIT_ALLOWED_HOSTS (or CDXGEN_SERVER_ALLOWED_HOSTS) before using git URL or purl sources.",
    );
    process.exit(1);
  }
  // A comma-separated list names several directories, and every entry has to
  // pass the allowlist. Check where a symlinked path really points as well,
  // as the server does, so a link inside an allowed directory cannot take the
  // scan outside it.
  const localSourcePaths =
    maybeRemotePath(sourcePath) || maybePurlSource(sourcePath)
      ? [sourcePath]
      : splitSourcePaths(sourcePath);
  if (
    !maybeRemotePath(sourcePath) &&
    localSourcePaths.some(
      (entry) => !isAllowedPath(resolve(entry)) || !isAllowedRealPath(entry),
    )
  ) {
    console.error(
      "Path is not allowed as per CDXGEN_ALLOWED_PATHS/CDXGEN_SERVER_ALLOWED_PATHS.",
    );
    process.exit(1);
  }
  if (
    !maybeRemotePath(sourcePath) &&
    localSourcePaths.some((entry) => !isAllowedWinPath(resolve(entry)))
  ) {
    console.error("Path is not allowed on this platform.");
    process.exit(1);
  }
  if (maybeRemotePath(sourcePath) && !directHuggingFaceSource) {
    const validationError = validateAndRejectGitSource(sourcePath);
    if (validationError) {
      console.error(validationError.error, validationError.details);
      process.exit(1);
    }
  }
  const checkPath = directHuggingFaceSource
    ? process.cwd()
    : maybeRemotePath(sourcePath)
      ? getTmpDir()
      : sourcePath;
  if (maybeRemotePath(sourcePath) && !directHuggingFaceSource) {
    options.releaseNotesGitUrl = sourcePath;
  }
  if (!checkPermissions(checkPath, options)) {
    if (isSecureMode) {
      process.exit(1);
    }
    return;
  }
  let srcDir = sourcePath;
  // Entries of a comma-separated list; they are scanned together
  let scanTarget;
  if (localSourcePaths.length > 1) {
    // Every entry is a local path, so one that is missing fails the run: a BOM
    // that silently leaves a named directory out would read as complete.
    const listFailure = areAllProjectTypesPathless(options.projectType)
      ? undefined
      : checkLocalInputList(localSourcePaths, options, options.projectType);
    if (listFailure) {
      console.error(`cdxgen failed to generate a BOM: ${listFailure}.`);
      process.exit(1);
    }
    srcDir = localSourcePaths[0];
    scanTarget = localSourcePaths;
  }
  // A link given as the scan root is scanned as the directory it points to, so
  // that every name derived from the root, in the scan and after it, comes
  // from the same path.
  if (!areAllProjectTypesPathless(options.projectType)) {
    srcDir = resolveScanRoot(srcDir);
    scanTarget = scanTarget?.map(resolveScanRoot);
  }
  let gitRef = options.gitBranch;
  if (!gitRef && gitTreeSource?.ref) {
    gitRef = gitTreeSource.ref;
  }
  if (maybeRemotePath(sourcePath) && !directHuggingFaceSource) {
    if (isDryRun) {
      recordActivity({
        kind: "clone",
        reason: "Dry run mode blocks cloning git URL sources.",
        status: "blocked",
        target: getSourceLabel(sourcePath),
      });
      console.warn("Dry run mode skips remote git source cloning.");
      printActivitySummary(options.activityReport);
      return;
    }
    if (!gitRef && purlResolution?.version) {
      gitRef = findGitRefForPurlVersion(sourcePath, purlResolution);
      if (!gitRef) {
        console.warn(
          `Unable to find a matching git tag for version '${purlResolution.version}'. Falling back to repository default branch.`,
        );
      }
    }
    srcDir = gitClone(sourcePath, gitRef);
    scanCleanupDir = srcDir;
    if (purlResolution) {
      const cloneRootDir = srcDir;
      let purlSourceRelativeDir;
      const purlSourceDir = resolvePurlSourceDirectory(srcDir, purlResolution);
      if (purlSourceDir) {
        if (purlSourceDir !== cloneRootDir) {
          const relativeDir = relative(cloneRootDir, purlSourceDir);
          if (relativeDir.startsWith("..") || isAbsolute(relativeDir)) {
            console.warn(
              `Ignoring detected package directory outside clone root: ${purlSourceDir}`,
            );
          } else {
            console.warn(
              `Using package directory '${purlSourceDir}' for purl '${purlResolution.namespace ? `${purlResolution.namespace}/` : ""}${purlResolution.name}'.`,
            );
            srcDir = purlSourceDir;
            purlSourceRelativeDir = relativeDir;
          }
        }
      }
      // The BOM describes the package the purl names, whatever the clone's
      // manifests say, and records the repository, ref and directory the
      // scan was checked out from. The name of the temporary clone
      // directory must never become a component name. A purl without a
      // version keeps the detected identity, which knows the version the
      // repository published.
      const purlParentComponent = buildPurlSourceParentComponent(filePath, {
        repoUrl: purlResolution.repoUrl,
        ref: gitRef,
        directory: purlSourceRelativeDir,
      });
      if (purlParentComponent) {
        options.parentComponent = purlParentComponent;
      }
    }
    if (gitTreeSource?.subdirectory) {
      const treeSubDir = join(srcDir, ...gitTreeSource.subdirectory.split("/"));
      const relativeDir = relative(resolve(srcDir), resolve(treeSubDir));
      if (
        relativeDir.startsWith("..") ||
        isAbsolute(relativeDir) ||
        !safeExistsSync(treeSubDir)
      ) {
        console.error(
          `The subdirectory '${gitTreeSource.subdirectory}' of the cloned repository does not exist.`,
        );
        cleanupSourceDir(scanCleanupDir);
        process.exit(1);
      }
      console.warn(
        `Using the subdirectory '${gitTreeSource.subdirectory}' of the cloned repository${gitRef ? ` at ref ${gitRef}` : ""}.`,
      );
      srcDir = treeSubDir;
    }
    // The scan directory is a temporary clone the run removes, so
    // downstream phases keep their own artefacts out of it and out of the
    // operator's output directory (see the evidence phase's owned
    // directory).
    options.scanPathIsTemporary = true;
    cleanup = true;
  }
  setActivityContext({ sourcePath: srcDir });
  // A slices file that exists before generation came with the scanned tree,
  // so secure mode writes this run's slices to a directory of its own.
  let inTreeSlicesDir;
  for (const { option, path: plantedPath } of findInTreeSlicesFiles(options, {
    scanPath: srcDir,
    isSecureMode: isSecureModeActive(),
  })) {
    inTreeSlicesDir ??= safeMkdtempSync(join(getTmpDir(), "cdxgen-slices-"));
    options[option] = join(inTreeSlicesDir, basename(plantedPath));
    console.warn(
      `\x1b[1;35mSecure mode: not reusing the slices file '${plantedPath}' found in the scanned directory. This run writes its own to '${options[option]}'.\x1b[0m`,
    );
  }
  // Preparing the environment can start package tools, so the routes of the
  // scan roots are read first.
  if (
    !hasHbomProjectType(options.projectType) &&
    !areAllProjectTypesPathless(options.projectType)
  ) {
    detectRoutesForRun(scanTarget || srcDir);
  }
  if (!hasHbomProjectType(options.projectType)) {
    const prepPhase = defaultUi.phase("Preparing environment");
    try {
      for (const entry of scanTarget || [srcDir]) {
        prepareEnv(entry, options);
      }
      prepPhase.succeed("");
    } catch (err) {
      if (isDeferredFailOnError(err)) {
        // A deep-mode provisioning failure under --fail-on-error: the scan
        // continues so the run still produces the verdict that explains it.
        prepPhase.fail("environment preparation failed");
      } else {
        prepPhase.fail(err);
        throw err;
      }
    }
  }
  thoughtLog("Getting ready to generate the BOM ⚡️.");
  if (DEBUG_MODE) {
    try {
      const { cdxrsAvailable } = await import("../lib/inventory/cdxrs.js");
      const rs = cdxrsAvailable("info");
      console.log(
        `cdxrs: ${rs.available ? `available (${rs.version})` : `not available (${rs.reason}) — using JS path`}`,
      );
    } catch {
      console.log("cdxrs: bridge not loaded — using JS path");
    }
  }
  const originalFetchPackageMetadata = readEnvironmentVariable(
    "CDXGEN_FETCH_PKG_METADATA",
  );
  const shouldRunPredictiveAudit = shouldRunPredictiveBomAudit(
    options,
    invokedCommandPath(),
  );
  if (options.bomAudit && shouldRunPredictiveAudit) {
    process.env.CDXGEN_FETCH_PKG_METADATA = "true";
  }
  let bomNSData;
  // On a terminal a board of the scan steps takes the place of the phase and
  // the lines of each path; --verbose keeps them. Trace consumers read phases.
  options.scanBoard =
    defaultUi.interactive && defaultUi.level === 1 && !TRACE_MODE;
  options.scanTitle = scanTitleFor(filePath);
  const offBoard = followBoard(runCollector);
  const bomPhase = options.scanBoard
    ? undefined
    : defaultUi.phase("Generating BOM");
  try {
    bomNSData = (await createBom(scanTarget || srcDir, options)) || {};
    bomPhase?.succeed(
      `${bomNSData?.bomJson?.components?.length || 0} components`,
    );
  } catch (err) {
    bomPhase?.fail(err);
    throw err;
  } finally {
    offBoard();
    defaultUi.setBoard(null);
    if (originalFetchPackageMetadata === undefined) {
      delete process.env.CDXGEN_FETCH_PKG_METADATA;
    } else {
      process.env.CDXGEN_FETCH_PKG_METADATA = originalFetchPackageMetadata;
    }
  }
  if (bomNSData?.exportFailure) {
    console.error(
      `cdxgen failed to generate a BOM: ${bomNSData.exportFailure}.`,
    );
    if (cleanup) {
      cleanupScanSource(scanCleanupDir);
    }
    process.exit(1);
  }
  // A run that produced no BOM must not look like a scan that found nothing:
  // a pipeline that reads only the exit code would pass, and the BOM audit
  // would never have looked at the project. A dry run produces none on purpose.
  // A failure deferred by --fail-on-error is reported, with its own exit code,
  // further down.
  if (!bomNSData?.bomJson && !isDryRun && !getDeferredFailures().length) {
    const requestedTypes = [options.projectType].flat().filter(Boolean);
    const auditNote = options.bomAudit ? " The BOM audit did not run." : "";
    if (requestedTypes.length) {
      console.error(
        `cdxgen did not produce a BOM for ${sourcePathForLogs} with the project type ${requestedTypes.join(", ")}, so nothing was written.${auditNote}`,
      );
    } else {
      console.error(
        `cdxgen did not produce a BOM for ${sourcePathForLogs}, so nothing was written.${auditNote}`,
      );
      console.error("Try running the command with -t <type> or -r argument.");
    }
    if (cleanup) {
      cleanupScanSource(scanCleanupDir);
    }
    process.exit(1);
  }
  if (bomNSData?.bomJson) {
    thoughtLog(
      "Tweaking the generated BOM data with useful annotations and properties.",
    );
  }
  // AI provenance/oversight detection is opt-in during generation via
  // `-t ai-provenance`. The detected cdx:ai:codegen:* / cdx:ai:oversight:*
  // properties are written to the BOM document root (bomJson.properties) BEFORE
  // post-processing so the generated annotation summary can reference them.
  const isAiProvenanceGeneration =
    Array.isArray(options.projectType) &&
    options.projectType.some((t) =>
      ["ai-provenance", "ai-authorship", "aicode", "ai-codegen"].includes(t),
    );
  if (isAiProvenanceGeneration && bomNSData?.bomJson) {
    const { ensureAiProvenanceProperties, ensureAiOversightProperties } =
      await import("../lib/stages/postgen/auditBom.js");
    // Name the scanned directory, or the collectors fall back to process.cwd().
    const aiProvenanceOptions = { ...options, path: srcDir };
    ensureAiProvenanceProperties(bomNSData.bomJson, aiProvenanceOptions);
    await ensureAiOversightProperties(bomNSData.bomJson, aiProvenanceOptions);
  }
  // TEA upstream SBOM fetch runs BEFORE post-processing so the "upstream wins"
  // merge and the provenance citations flow through the normal pipeline.
  if (options.teaFetch) {
    const { applyTeaFetch } = await import("../lib/ecosystems/tea.js");
    bomNSData = await applyTeaFetch(bomNSData, options);
  }
  // Add extra metadata and annotations with post processing
  {
    const postPhase = defaultUi.phase("Post-processing BOM");
    try {
      bomNSData = await postProcess(
        bomNSData,
        {
          ...options,
          executeOsQuery,
          scanRoots: scanTarget,
        },
        srcDir,
      );
      postPhase.succeed("");
    } catch (err) {
      postPhase.fail(err);
      throw err;
    }
  }
  setActivityContext({
    projectType: Array.isArray(options.projectType)
      ? options.projectType.join(",")
      : options.projectType,
    sourcePath: srcDir,
  });
  if (options.bomAudit && bomNSData?.bomJson) {
    const { finalizeAuditReport, runAuditFromBoms } = await import(
      "../lib/audit/index.js"
    );
    const { createProgressTracker } = await import("../lib/audit/progress.js");
    const { collectAuditTargets } = await import("../lib/audit/targets.js");
    const { formatPredictiveAnnotations, renderConsoleReport } = await import(
      "../lib/audit/reporters.js"
    );
    const {
      auditBom,
      formatDryRunSupportSummary,
      formatAnnotations,
      formatConsoleOutput,
      getBomAuditDryRunSupportSummary,
      hasCriticalFindings,
    } = await import("../lib/stages/postgen/auditBom.js");
    thoughtLog("Let's run security audit...");
    // The audit and its annotations read the 1.x-shaped model; at 2.0 the
    // rendered document is refreshed once after the last mutation.
    const auditInternalBom = getInternalBom(bomNSData);
    const postAuditFindings = await auditBom(auditInternalBom, {
      ...options,
      getBomWithOras,
      path: srcDir,
    });
    if (postAuditFindings.length) {
      formatConsoleOutput(postAuditFindings);
    } else if (DEBUG_MODE) {
      console.log("BOM audit: No findings");
    }
    if (isDryRun) {
      const dryRunSupportSummary =
        await getBomAuditDryRunSupportSummary(options);
      const dryRunSupportMessage =
        formatDryRunSupportSummary(dryRunSupportSummary);
      if (dryRunSupportMessage) {
        console.log(dryRunSupportMessage);
      }
    }
    if (postAuditFindings.length && options.specVersion >= 1.4) {
      auditInternalBom.annotations = [
        ...(auditInternalBom.annotations || []),
        ...formatAnnotations(postAuditFindings, auditInternalBom),
      ];
      thoughtLog(
        `Embedded ${postAuditFindings.length} audit findings as CycloneDX annotations`,
      );
    }
    // A CI file that could not be parsed was never audited, so secure mode
    // does not let the audit pass over it.
    const ciParseFailures = getCiParseFailures();
    if (isSecureMode && ciParseFailures.length) {
      const failedFiles = [...new Set(ciParseFailures.map((f) => f.file))];
      console.error(
        `\nSecure mode: ${failedFiles.length} CI configuration file(s) could not be parsed, so the BOM audit did not check them.`,
      );
      for (const failedFile of failedFiles.slice(0, 20)) {
        console.error(`  ${failedFile}`);
      }
      console.error(
        "Fix or remove these files, or run without secure mode to proceed.",
      );
      if (cleanup) {
        cleanupScanSource(scanCleanupDir);
      }
      process.exit(1);
    }
    if (isSecureMode && hasCriticalFindings(postAuditFindings, options)) {
      console.error("\nSecure mode: Critical audit findings detected.");
      console.error(
        "Review findings above or adjust --bom-audit-fail-severity to proceed.",
      );
      if (cleanup) {
        cleanupScanSource(scanCleanupDir);
      }
      process.exit(1);
    }

    if (!shouldRunPredictiveAudit) {
      thoughtLog(
        "Skipping predictive dependency audit for this OBOM or explicit os-only invocation.",
      );
    } else {
      thoughtLog("Let's run predictive dependency audit...");
      const progressTracker = createProgressTracker();
      const predictiveAuditScope =
        options.bomAuditScope === "required" ? "required" : undefined;
      const predictiveAuditTrusted = options.bomAuditOnlyTrusted
        ? "only"
        : options.bomAuditIncludeTrusted
          ? "include"
          : undefined;
      const requiredAuditTargetCount = collectAuditTargets(
        [
          {
            bomJson: auditInternalBom,
            source: filePath,
          },
        ],
        {
          scope: "required",
          trusted: predictiveAuditTrusted,
        },
      ).targets.length;
      const predictiveAuditMaxTargets =
        typeof options.bomAuditMaxTargets === "number" &&
        options.bomAuditMaxTargets > 0
          ? options.bomAuditMaxTargets
          : predictiveAuditScope === "required"
            ? undefined
            : Math.max(50, requiredAuditTargetCount);
      let predictiveReport;
      try {
        predictiveReport = await runAuditFromBoms(
          [
            {
              bomJson: auditInternalBom,
              source: filePath,
            },
          ],
          {
            categories: options.bomAuditCategories
              ? options.bomAuditCategories
                  .split(",")
                  .map((category) => category.trim())
                  .filter(Boolean)
              : undefined,
            failSeverity: options.bomAuditFailSeverity,
            maxTargets: predictiveAuditMaxTargets,
            minSeverity: options.bomAuditMinSeverity,
            onProgress: progressTracker.onProgress,
            scope: predictiveAuditScope,
            trusted: predictiveAuditTrusted,
            trustedSelectionHelp:
              "Use --bom-audit-include-trusted to include them or --bom-audit-only-trusted to audit just those packages.",
          },
        );
      } finally {
        progressTracker.stop();
      }
      if (predictiveReport.summary.totalTargets > 0) {
        process.stderr.write(
          renderConsoleReport(predictiveReport, {
            minSeverity: options.bomAuditMinSeverity,
          }),
        );
      } else if (DEBUG_MODE) {
        console.log(
          "Predictive BOM audit: No supported npm/PyPI targets found",
        );
      }
      const predictiveAnnotations = formatPredictiveAnnotations(
        predictiveReport,
        auditInternalBom,
        {
          minSeverity: options.bomAuditMinSeverity,
        },
      );
      if (predictiveAnnotations.length && options.specVersion >= 1.4) {
        auditInternalBom.annotations = [
          ...(auditInternalBom.annotations || []),
          ...predictiveAnnotations,
        ];
        thoughtLog(
          `Embedded ${predictiveAnnotations.length} predictive audit annotations`,
        );
      }
      const predictiveResult = finalizeAuditReport(predictiveReport, {
        failSeverity: options.bomAuditFailSeverity,
        minSeverity: options.bomAuditMinSeverity,
        report: "console",
      });
      if (isSecureMode && predictiveResult.exitCode === 3) {
        console.error(
          "\nSecure mode: Predictive audit findings exceeded the configured threshold.",
        );
        console.error(
          "Review findings above or adjust --bom-audit-fail-severity to proceed.",
        );
        if (cleanup) {
          cleanupScanSource(scanCleanupDir);
        }
        process.exit(1);
      }
    }
  }
  // Evidence generation runs in lib/evinser/evinser.js so the server and the
  // CLI execute the same phase over the same BOM data.
  await runEvidenceAnalysisPhase(
    bomNSData,
    options,
    args,
    srcDir,
    outputPlan.outputs.cyclonedx,
  );

  // The audit and the evidence phase can withhold more lookups and add
  // components, so the marks and counts are written again.
  applyInternalPackageProperties(getInternalBom(bomNSData));

  // The last post-postProcess mutation is done; at 2.0 the rendered document
  // is refreshed from the internal model once, before validation, signing
  // and writing. At 1.x this is a no-op.
  refreshRenderedBom(bomNSData, options);
  // Perform automatic validation
  if (options.validate && bomNSData?.bomJson) {
    thoughtLog("Wait, let's check the generated BOM file for any issues.");
    const validatePhase = defaultUi.phase("Validating BOM");
    const validation = await validateGeneratedBom(bomNSData.bomJson);
    const validationTarget = `cyclonedx-${bomNSData.bomJson.specVersion || options.specVersion}`;
    if (!validation.valid) {
      validatePhase.fail("schema validation failed");
      recordActivity({
        kind: "validate",
        reason: `The BOM failed schema validation using the ${validation.source} validator.`,
        status: "failed",
        target: validationTarget,
      });
      if (cleanup) {
        cleanupScanSource(scanCleanupDir);
      }
      process.exit(1);
    } else {
      validatePhase.succeed(`valid (${validation.source})`);
      recordActivity({
        kind: "validate",
        reason: `Validated the BOM against the CycloneDX schema using the ${validation.source} validator.`,
        status: "completed",
        target: validationTarget,
      });
      thoughtLog("✅ BOM file looks valid.");
    }
  } else if (bomNSData?.bomJson) {
    recordActivity({
      kind: "validate",
      reason: "Validation is disabled with --no-validate.",
      status: "blocked",
      target: `cyclonedx-${bomNSData.bomJson.specVersion || options.specVersion}`,
    });
  }
  if (
    outputPlan.formats.has("spdx") &&
    bomNSData?.bomJson &&
    isCycloneDxBom(bomNSData.bomJson)
  ) {
    thoughtLog(
      "Preparing the SPDX 3.0.1 export from the validated CycloneDX BOM.",
    );
    if (isDryRun) {
      recordActivity({
        kind: "convert",
        reason:
          "Dry run mode skips SPDX conversion because the export path is read-only.",
        status: "blocked",
        target: "spdx",
      });
    } else {
      // The SPDX converter reads the 1.x shape; at 2.0 that is the internal
      // model.
      bomNSData.spdxJson = convertCycloneDxToSpdx(
        getInternalBom(bomNSData),
        options,
      );
      recordActivity({
        kind: "convert",
        status: "completed",
        target: "spdx",
      });
      if (options.validate && !validateSpdx(bomNSData.spdxJson)) {
        // The refusal is acted on after the outputs are written: a valid
        // CycloneDX BOM must not be lost because its SPDX export failed.
        spdxValidationFailed = true;
      }
    }
  }
  // A refused SPDX export ends the run with status 1 once the CycloneDX
  // outputs are written. A stream that asked for SPDX gets nothing rather
  // than a document of a different format.
  const exitOnRefusedSpdx = () => {
    if (!spdxValidationFailed) {
      return;
    }
    if (cleanup) {
      cleanupScanSource(scanCleanupDir);
    }
    process.exit(1);
  };
  const spdxPayloadRefused =
    spdxValidationFailed && outputPlan.formats.has("spdx");
  const recordStdout = (data) =>
    recordOutput(
      outputPlan.formats.has("spdx") && data.spdxJson ? "SPDX" : "BOM",
      undefined,
    );
  if (outputIsStdout) {
    if (spdxPayloadRefused) {
      console.error(
        "The SPDX export failed its validation, so nothing was written to stdout.",
      );
    } else if (!isDryRun && bomNSData.bomJson) {
      let payload;
      if (outputPlan.formats.has("spdx") && bomNSData.spdxJson) {
        payload = stringifyJson(bomNSData.spdxJson, options.jsonPretty);
      } else {
        const result = signForOutput(
          bomNSData.bomJson,
          stringifyJson(bomNSData.bomJson, options.jsonPretty),
          undefined,
          "stdout",
          options,
        );
        if (result.signingError) {
          reportSigningFailure(result.signingError, "stdout");
          if (cleanup) {
            cleanupScanSource(scanCleanupDir);
          }
          process.exit(1);
        }
        bomNSData.bomJson = result.bomJson;
        payload = result.jsonPayload;
      }
      process.stdout.write(payload);
      recordStdout(bomNSData);
    } else if (isDryRun) {
      recordActivity({
        kind: "write",
        reason: "Dry run mode skips stdout BOM output.",
        status: "blocked",
        target: "stdout",
      });
    }
  } else if (
    options.output &&
    (typeof options.output === "string" || options.output instanceof String)
  ) {
    if (!isDryRun && outputPlan.outputs.cyclonedx && bomNSData.bomJson) {
      const result = writeCycloneDxOutput(
        outputPlan.outputs.cyclonedx,
        bomNSData.bomJson,
        options,
      );
      if (result.signingError) {
        reportSigningFailure(result.signingError, outputPlan.outputs.cyclonedx);
        if (cleanup) {
          cleanupScanSource(scanCleanupDir);
        }
        process.exit(1);
      }
      // Later consumers, such as the Dependency-Track upload, get the signed BOM.
      bomNSData.bomJson = result.bomJson;
      recordOutput(
        "BOM",
        outputPlan.outputs.cyclonedx,
        `CycloneDX ${bomNSData.bomJson.specVersion || options.specVersion}`,
      );
      if (bomNSData.nsMapping && Object.keys(bomNSData.nsMapping).length) {
        const nsFile = `${outputPlan.outputs.cyclonedx}.map`;
        safeWriteSync(nsFile, JSON.stringify(bomNSData.nsMapping));
        recordOutput("Map", nsFile);
      }
    } else if (isDryRun && outputPlan.outputs.cyclonedx) {
      recordActivity({
        kind: "write",
        reason: "Dry run mode skips CycloneDX file output.",
        status: "blocked",
        target: outputPlan.outputs.cyclonedx,
      });
    }
    if (!isDryRun && outputPlan.outputs.spdx && bomNSData.spdxJson) {
      if (spdxValidationFailed) {
        console.error(
          `The SPDX export failed its validation, so ${outputPlan.outputs.spdx} was not written.`,
        );
      } else {
        safeWriteSync(
          outputPlan.outputs.spdx,
          stringifyJson(bomNSData.spdxJson, options.jsonPretty),
        );
        thoughtLog(`Let's save the SPDX file to "${outputPlan.outputs.spdx}".`);
        recordOutput("SPDX", outputPlan.outputs.spdx, "SPDX 3.0.1");
      }
    } else if (isDryRun && outputPlan.outputs.spdx) {
      recordActivity({
        kind: "write",
        reason: "Dry run mode skips SPDX file output.",
        status: "blocked",
        target: outputPlan.outputs.spdx,
      });
    }
  } else if (!options.print) {
    if (spdxPayloadRefused) {
      console.error(
        "The SPDX export failed its validation, so it is not printed.",
      );
    } else if (outputPlan.formats.has("spdx") && bomNSData?.spdxJson) {
      console.log(stringifyJson(bomNSData.spdxJson, options.jsonPretty));
      recordStdout(bomNSData);
    } else if (bomNSData.bomJson) {
      const result = signForOutput(
        bomNSData.bomJson,
        stringifyJson(bomNSData.bomJson, options.jsonPretty),
        undefined,
        "stdout",
        options,
      );
      if (result.signingError) {
        reportSigningFailure(result.signingError, "stdout");
        if (cleanup) {
          cleanupScanSource(scanCleanupDir);
        }
        process.exit(1);
      }
      bomNSData.bomJson = result.bomJson;
      console.log(result.jsonPayload);
      recordStdout(bomNSData);
    } else {
      console.log("Unable to produce BOM for", sourcePathForLogs);
      console.log("Try running the command with -t <type> or -r argument");
    }
  }
  // A run that wrote nothing has no summary; every exit after this point does.
  if (writtenOutputs.length) {
    reportAtExit(bomNSData, options);
  }
  // The reflection consumed the ledger while producing its reports, so an
  // automatic sidecar can be released and removed. An explicitly configured
  // sidecar belongs to the user and is left alone.
  if (autoLedgerSidecar) {
    closeLedger();
    try {
      safeRmSync(autoLedgerSidecar, { force: true });
    } catch {
      // Best-effort cleanup of our own temp file: a runtime whose permission
      // model denies the removal must not fail a run whose BOM and reports
      // are already written.
    }
  }
  exitOnRefusedSpdx();
  // A --fail-on-error extractor failure on an introspected run was deferred
  // until the BOM and both reports existed; here it finally claims its
  // non-zero exit. It outranks the fidelity gate because a failed toolchain is
  // the more fundamental claim, and the report still carries the gate
  // decision.
  const deferredFailures = getDeferredFailures();
  if (deferredFailures.length) {
    const reported = new Set();
    for (const failure of deferredFailures) {
      const message = `fail-on-error: ${failure.detail} (tool: ${failure.tool}${failure.exitCode !== undefined ? `, exit ${failure.exitCode}` : ""}).`;
      if (!reported.has(message)) {
        reported.add(message);
        console.error(message);
      }
    }
    // Exit 5 is the promise that the outputs exist. A run that failed before
    // producing any BOM never made that promise and keeps the historical
    // exit 1, which is what "cdxgen failed to generate a BOM" has always
    // meant.
    const wroteBom = Boolean(bomNSData?.bomJson);
    console.error(
      wroteBom
        ? `fail-on-error: ${reported.size} extractor failure(s) were deferred so the BOM and the introspection report could be written; exiting ${INTROSPECTION_FAILURE_EXIT_CODE}.`
        : "fail-on-error: no BOM was produced, so there is no verdict to report; exiting 1.",
    );
    if (cleanup) {
      cleanupScanSource(scanCleanupDir);
    }
    process.exit(wroteBom ? INTROSPECTION_FAILURE_EXIT_CODE : 1);
  }
  // The introspection CI gate fires only after the BOM and the reports are
  // written: a below-threshold score reports a not-good-enough SBOM, never a
  // lost one.
  if (
    bomNSData?.introspectionGate &&
    bomNSData.introspectionGate.passed === false
  ) {
    console.error(
      `Build introspection: score ${bomNSData.introspectionGate.score} is below the --introspect-fail-below threshold ${bomNSData.introspectionGate.threshold}.`,
    );
    if (cleanup) {
      cleanupScanSource(scanCleanupDir);
    }
    process.exit(INTROSPECTION_GATE_EXIT_CODE);
  }
  thoughtEnd();
  // A server that only the scanned project's config file names gets no BOM
  // holding internal names.
  for (const [option, key] of [
    ["server-url", "serverUrl"],
    ["tea-publish", "teaPublish"],
  ]) {
    if (
      typeof options[key] === "string" &&
      !mayUploadBomTo(option, options[key], {
        env: launchEnv,
        policy: packagePolicy,
        projectConfig: config,
      })
    ) {
      console.warn(
        `\x1b[1;35mThe BOM was not uploaded. Only the config file sets '${option}', and the BOM may name internal packages. Pass '--${option}' on the command line, or trust the host with '--internal-registry'.\x1b[0m`,
      );
      delete options[key];
    }
  }
  // Automatically submit the bom data
  // biome-ignore lint/suspicious/noDoubleEquals: yargs passes true for empty values
  if (options.serverUrl && options.serverUrl != true && options.apiKey) {
    if (isSecureMode) {
      let serverHostname;
      try {
        serverHostname = new URL(options.serverUrl).hostname;
      } catch (err) {
        // The error carries the URL it could not parse, credentials included.
        console.log("Invalid Dependency-Track server URL", err.message);
        process.exit(1);
      }
      if (!isAllowedHttpHost(serverHostname)) {
        recordActivity({
          kind: "submit",
          reason: "The URL host is not allowed as per the allowlist.",
          status: "blocked",
          target: sanitizeBomUrl(options.serverUrl),
        });
        console.log(
          `Dependency-Track server host '${serverHostname}' is not allowed by CDXGEN_ALLOWED_HOSTS.`,
        );
        process.exit(1);
      }
    }
    if (isDryRun) {
      recordActivity({
        kind: "submit",
        reason: "Dry run mode skips remote BOM submission.",
        status: "blocked",
        target: sanitizeBomUrl(options.serverUrl),
      });
    } else if (isCycloneDx20SpecVersion(bomNSData.bomJson?.specVersion)) {
      // Unreachable from the CLI, which refuses this before generating; kept
      // so a 2.0 document can never reach Dependency-Track.
      recordActivity({
        kind: "submit",
        reason: DEPENDENCY_TRACK_CDX20_ERROR,
        status: "blocked",
        target: sanitizeBomUrl(options.serverUrl),
      });
      console.error(DEPENDENCY_TRACK_CDX20_ERROR);
      if (cleanup) {
        cleanupScanSource(scanCleanupDir);
      }
      process.exit(1);
    } else {
      try {
        recordActivity({
          kind: "submit",
          status: "completed",
          target: sanitizeBomUrl(options.serverUrl),
        });
        await submitBom(options, bomNSData.bomJson);
      } catch (err) {
        console.log(err);
        if (cleanup) {
          cleanupScanSource(scanCleanupDir);
        }
        process.exit(1);
      }
    }
  }
  // TEA publish (draft publisher API). The CycloneDX BOM is already written to
  // disk above, so a publish failure never costs the user their SBOM: the
  // failure is reported and the process exits with a distinct status (3).
  if (options.teaPublish && bomNSData?.bomJson) {
    if (!options.teaLeafIdentifier) {
      console.error(
        "cdxgen: --tea-publish requires --tea-leaf-identifier (UUID of the TEA leaf/release).",
      );
      process.exit(3);
    }
    if (isDryRun) {
      recordActivity({
        kind: "submit",
        reason: "Dry run mode skips TEA collection publishing.",
        status: "blocked",
        target: sanitizeBomUrl(options.teaPublish),
      });
    } else {
      try {
        const { buildPublishCollectionPayload, publishTeaCollection } =
          await import("../lib/ecosystems/tea.js");
        const parentComponent =
          getInternalBom(bomNSData).metadata?.component || {};
        const projectName =
          options.teaCollectionName ||
          parentComponent.name ||
          basename(resolve(srcDir));
        // The checksum has to describe the bytes a consumer will download, so
        // it is taken from the file that was written rather than from a fresh
        // re-serialisation of the in-memory BOM.
        const bomFile = outputPlan.outputs.cyclonedx;
        const artifactContent = bomFile
          ? fs.readFileSync(bomFile, "utf-8")
          : JSON.stringify(bomNSData.bomJson);
        const payload = buildPublishCollectionPayload({
          leafIdentifier: options.teaLeafIdentifier,
          productName: projectName,
          // The product's own version, not bomJson.version, which counts
          // revisions of the document.
          productVersion: parentComponent.version || "unknown",
          authorName: options.teaAuthorName || "cdxgen",
          authorEmail: options.teaAuthorEmail,
          reasonType: options.teaReason,
          artifactName: `${projectName} sbom`,
          artifactUrl: options.teaArtifactUrl || bomFile || "bom.json",
          artifactContent,
        });
        const result = await publishTeaCollection(
          options.teaPublish,
          payload,
          options,
        );
        recordActivity({
          kind: "submit",
          status: "completed",
          target: sanitizeBomUrl(options.teaPublish),
        });
        console.log(
          `cdxgen: published TEA collection to ${sanitizeBomUrl(options.teaPublish)} (collection version ${result.body?.version ?? "assigned by server"}).`,
        );
      } catch (err) {
        console.error(
          `cdxgen: failed to publish TEA collection to ${sanitizeBomUrl(options.teaPublish)}: ${err?.message || err}. The local BOM was written regardless.`,
        );
        process.exit(3);
      }
    }
  }
  // Protobuf serialization
  if (options.exportProto) {
    if (isDryRun) {
      recordActivity({
        kind: "write",
        reason: "Dry run mode skips protobuf export.",
        status: "blocked",
        target: options.protoBinFile,
      });
    } else {
      const protobomModule = await importProtobomModule(
        invokedCommandName || "cdxgen",
        "protobuf export",
      );
      try {
        protobomModule.assertProtoSupportedSpecVersion(
          bomNSData?.bomJson?.specVersion || options.specVersion,
          "protobuf export",
        );
      } catch (error) {
        console.error(error.message);
        if (cleanup) {
          cleanupScanSource(scanCleanupDir);
        }
        process.exit(1);
      }
      protobomModule.writeBinary(bomNSData.bomJson, options.protoBinFile);
      recordOutput("Protobuf", options.protoBinFile);
      thoughtLog("BOM file is also available in .proto format!");
    }
  }
  if (options.print && getInternalBom(bomNSData)?.components) {
    const printBom = getInternalBom(bomNSData);
    printSummary(printBom);
    if (options.includeFormulation) {
      printFormulation(printBom);
    }
    printDependencyTree(printBom);
    printTable(printBom);
    // CBOM related print
    if (options.includeCrypto) {
      printTable(printBom, ["cryptographic-asset"]);
      printDependencyTree(printBom, "provides");
    }
  }
  if (isDryRun || DEBUG_MODE) {
    printActivitySummary(options.activityReport);
  }
  if (
    (DEBUG_MODE || TRACE_MODE) &&
    (!readEnvironmentVariable("CDXGEN_ALLOWED_HOSTS") ||
      !readEnvironmentVariable("CDXGEN_ALLOWED_COMMANDS"))
  ) {
    let allowListSuggestion = "";
    const envPrefix = isWin ? "set $env:" : "export ";
    if (remoteHostsAccessed.size) {
      allowListSuggestion = `${envPrefix}CDXGEN_ALLOWED_HOSTS="${Array.from(remoteHostsAccessed).join(",")}"\n`;
    }
    if (commandsExecuted.size) {
      allowListSuggestion = `${allowListSuggestion}${envPrefix}CDXGEN_ALLOWED_COMMANDS="${Array.from(commandsExecuted).join(",")}"\n`;
    }
    if (allowListSuggestion) {
      console.log(
        "SECURE MODE: cdxgen supports allowlists for remote hosts and external commands. Set the following environment variables to get started.",
      );
      console.log(allowListSuggestion);
    }
  }
  if (cleanup) {
    cleanupScanSource(scanCleanupDir);
  }
});
