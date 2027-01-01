import "../core/directoryOrder.js";

import fs from "node:fs";
import { builtinModules } from "node:module";
import path, { basename, join, resolve } from "node:path";
import process from "node:process";

import { Purl } from "@cdxgen/cdx-purl";

import {
  DEBUG_MODE,
  isDryRun,
  readEnvironmentVariable,
  recordActivity,
  setActivityContext,
} from "../core/activity.js";
import { recordDegradation } from "../core/buildLedger.js";
import { compareCodeUnits } from "../core/compare.js";
import { isDeferredFailOnError } from "../core/deferredExit.js";
import { isContainerOrOsScan, PROJECT_TYPE_ALIASES } from "../core/env.js";
import {
  getAllFiles,
  getTimestamp,
  getTmpDir,
  isScanFile,
  readScanFile,
  safeExistsSync,
  safeMkdtempSync,
  safeRemoveOutputLinkSync,
  safeRmSync,
  safeWriteSync,
} from "../core/fs.js";
import { stripTrailingSlashes } from "../core/paths.js";
import { resolvePluginSourceDir } from "../core/pluginRun.js";
import { isProjectToolingAllowed } from "../core/projectTooling.js";
import { createComposerClassResolver } from "../ecosystems/composerAutoload.js";
import { hasCppSources } from "../ecosystems/cppEvidence.js";
import {
  createIncludeAttributor,
  parseCIncludeSlices,
} from "../ecosystems/cppIncludeResolver.js";
import {
  analyzeGolemProject,
  collectGolemEvidence,
  collectGolemServices,
  isGolemGoLanguage,
} from "../ecosystems/golem.js";
import { goBuildSettings } from "../ecosystems/goModules.js";
import {
  collectGradleDependencies,
  getMavenCommand,
} from "../ecosystems/gradleutils.js";
import {
  analyzeKosiProject,
  collectKosiApiEndpoints,
  collectKosiEvidence,
  collectKosiServices,
  isKosiKotlinLanguage,
  kosiWorkspaceComponent,
  mergeKosiEvidence,
} from "../ecosystems/kosi.js";
import {
  readMemorySafetyFindings,
  resolveMemorySafetySarifFile,
  writeMemorySafetySarif,
} from "../ecosystems/memorySafety.js";
import { keepResolvedNpmVersions } from "../ecosystems/npmVersionResolution.js";
import { outsideDotnetRestoreOutputs } from "../ecosystems/parsers-dotnet.js";
import "../ecosystems/preflight/index.js";

import {
  analyzeRusiProject,
  collectRusiEvidence,
  isRusiRustLanguage,
  resolveCargoProjectDir,
} from "../ecosystems/rusi.js";
import {
  analyzeScalaProject,
  collectScalasemApiEndpoints,
  collectScalasemEvidence,
  collectScalasemServices,
  isScalasemLanguage,
} from "../ecosystems/scalasem.js";
import { collectAtomTlsCrypto } from "../inventory/atomTlsRecords.js";
import {
  atomBomFileArgs,
  atomBuildToolArgs,
  atomCompileCommandsArgs,
  atomConfigArgs,
  atomLanguageForProjectType,
  buildAtomCommandEnv,
  executeAtomDetailed,
  filterAtomSlicesByExcludePatterns,
  isAtomShellSafe,
  readReachablesSlices,
  readSlicesFile,
  removeReachablesChunkFiles,
} from "../inventory/atomUtils.js";
import { isCycloneDxComponentTypeEnabled } from "../inventory/bomUtils.js";
import {
  algorithmUsagesFromFlowNode,
  applyFlowAlgorithmProperties,
  attachAlgorithmFlowUsage,
  collectDosaiCryptoComponents,
  flowAlgorithmHints,
  flowOperationHints,
  foldUnsizedFlowAlgorithms,
} from "../inventory/cbomutils.js";
import { cmakeBuildDirCandidates } from "../inventory/cmakeBuildDirs.js";
import {
  addCryptoComponents,
  CRYPTO_FUNCTIONS_ORDER,
} from "../inventory/cryptoMerge.js";
import { applyCryptoReach } from "../inventory/cryptoReach.js";
import {
  formatReadLossNotice,
  getInternalBom,
  loadBomForAnalysis,
  thoughtLogReadLosses,
} from "../inventory/cyclonedx20.js";
import {
  collectMavenRepositoryJars,
  collectMvnDependencies,
  countMavenJarsRead,
  reportIncompleteMavenCopy,
} from "../inventory/deps.js";
import {
  appendUniqueProperty,
  mergeDependencies,
  mergeServices,
  specVersionAllowsProvides,
} from "../inventory/depsUtils.js";
import {
  printCallStack,
  printOccurrences,
  printReachables,
  printServices,
} from "../inventory/display.js";
import {
  applyDosaiReachabilityEvidence,
  collectDosaiAiComponents,
  collectDosaiDataFlowFrames,
  collectDosaiPurlEvidence,
  collectDosaiServiceComponents,
  collectDosaiServicesFromMethods,
  createDosaiDataFlowSlice,
  createDosaiMethodsSlice,
  dosaiFailureReported,
  dosaiOmittedSections,
  dosaiReportFileOmittedSections,
  dosaiSectionsCdxgenReads,
  dosaiSlicesFileIsFresh,
  isDosaiDotnetLanguage,
  normalizeDosaiServiceMap,
  persistDosaiSemanticsReport,
  readDosaiDataFlowReport,
  readDosaiMethodsReport,
  runsEvidenceAnalysis,
} from "../inventory/dosai.js";
import {
  parseOccurrenceEvidenceLocation,
  usageOccurrences,
} from "../inventory/evidenceUtils.js";
import {
  dropSubsumedOccurrenceKeys,
  occurrenceLocationKey,
} from "../inventory/occurrenceKey.js";
import { splitPurlLoose } from "../inventory/purl.js";
import {
  isPythonFlowNode,
  operationsForPrimitive,
  pythonCryptoNode,
  pythonFlowContext,
  pythonOperationHints,
} from "../inventory/pythonCrypto.js";
import { addPythonUsageCrypto } from "../inventory/pythonCryptoUsages.js";
import {
  operatorNamedSliceFiles,
  SLICES_FILE_OPTIONS,
  SLICES_FILE_OWNED_NAMES,
} from "../inventory/sliceFileOptions.js";
import { collectSwiftCryptoComponents } from "../inventory/swiftCrypto.js";
import { executeOsQuery } from "../managers/binary.js";
import { MAX_JSON_TEXT_BYTES, readJsonFile } from "../parsers/largeJson.js";
import {
  applyEvidenceBasedFilter,
  postProcess,
} from "../stages/postgen/postgen.js";
import {
  annotatedRoutes,
  entryFlowFacts,
  indexEntryFlows,
  isCryptoCallNode,
  operationNodeKey,
} from "./atomReach.js";
import { createOrLoad } from "./db.js";
import { createJsCryptoJoin } from "./jsCryptoFlows.js";
import {
  addPhpDeclaredNames,
  isPhpUserType,
  phpDeclaredNames,
  phpDeclaredTypePurls,
  phpGlobalClassPurls,
  phpGlobalClassUses,
  phpRecordPurls,
} from "./phpNames.js";
import { evidenceStep } from "./progress.js";
import { createRubyConstantResolver, recordGemNamesFrom } from "./rubyNames.js";
import { findPurlLocations } from "./scalasem.js";
import { createSemanticsSlices } from "./swiftsem.js";

// keyed by type names, which can be "constructor", "toString", ...: no prototype
const typePurlsCache = Object.create(null);

function appendComponentProperties(component, properties = []) {
  if (!component || !properties.length) {
    return;
  }
  component.properties ??= [];
  for (const property of properties) {
    appendUniqueProperty(component.properties, property.name, property.value);
  }
}

/**
 * Merges one analyzer run's metadata properties into the BOM's metadata
 * component. Analyzer metadata describes a single run, so when the input BOM
 * already carries facts from an earlier run (cdxgen --profile research, then
 * evinse), everything under the analyzer's own `cdx:<analyzer>:` prefix is
 * replaced. Replacing by exact name would keep facts the new run no longer
 * emits, such as a cdx:rusi:requestedBackend left from a fallback run.
 *
 * @param {Object} component Metadata component to update in place
 * @param {Object[]} metadataProperties Properties from the analyzer run
 */
export function mergeAnalyzerMetadataProperties(
  component,
  metadataProperties = [],
) {
  if (!component || !metadataProperties.length) {
    return;
  }
  if (component.properties?.length) {
    const analyzerPrefixes = [
      ...new Set(
        metadataProperties
          .map((p) => /^cdx:[^:]+:/.exec(p.name)?.[0])
          .filter(Boolean),
      ),
    ];
    component.properties = component.properties.filter(
      (p) => !analyzerPrefixes.some((prefix) => p.name?.startsWith(prefix)),
    );
  }
  appendComponentProperties(component, metadataProperties);
}

function filterAtomSliceData(sliceData, options = {}) {
  return filterAtomSlicesByExcludePatterns(sliceData, options.exclude);
}

/**
 * The project type whose evidence a package URL type belongs to. Generic
 * purls are left out because many collectors use that type; they count as C
 * only when the tree holds C or C++ sources.
 */
const EVIDENCE_LANGUAGE_BY_PURL_TYPE = {
  cargo: "rust",
  cocoapods: "swift",
  composer: "php",
  conan: "c",
  gem: "ruby",
  golang: "go",
  maven: "java",
  npm: "js",
  nuget: "csharp",
  pypi: "python",
  swift: "swift",
};

/**
 * The project types of a run that an evidence analyzer can read, as the
 * language each one analyses in.
 *
 * The `universal` type and its container and manifest aliases (dockerfile,
 * kubernetes, tekton and the like) and the `os` group (os, macos, windows and
 * the like, which macos also carries in the swift group) describe the host or
 * the files a scan looks at, not a project language, so no analyzer reads
 * them and they are dropped. A type a dedicated analyzer serves (golem for
 * Go, rusi for Rust, kosi for Kotlin, dosai for .NET, the swift semantics
 * path) is kept as it is, because those analyzers dispatch on the alias
 * spellings and never hand them to atom.
 * Every other alias maps to the canonical atom language through
 * {@link atomLanguageForProjectType}, so `-t npm` analyses as `js` and
 * `-t gradle` as `java` instead of asking atom for a frontend it does not
 * have, and a type that maps to nothing (the index and cache scans, the
 * ecosystems no evidence analyzer reads) is dropped for the same reason.
 *
 * A comma-joined entry such as the `["npm,python"]` the CLI builds from
 * `-t npm,python` is split first, the way the project-type checks elsewhere
 * read a comma-joined list.
 *
 * @param {string|string[]|undefined} projectType Project types of the run, as
 * the CLI delivers them: an array, possibly with comma-joined entries
 * @returns {string[]|undefined} The languages left once those are removed, or
 * `undefined` when none is left, so the BOM decides the language
 */
export function evidenceProjectTypes(projectType) {
  // The os group goes before the analyzer keep-list: macos sits in the swift
  // group too, and a host-scan spelling must not reach the swift semantics
  // path through it.
  const manifestTypes = new Set([
    ...PROJECT_TYPE_ALIASES.universal,
    ...PROJECT_TYPE_ALIASES.os,
  ]);
  const kept = [];
  const types = (
    Array.isArray(projectType) ? projectType : projectType ? [projectType] : []
  )
    .flatMap((type) => `${type}`.split(","))
    .map((type) => type.trim().toLowerCase());
  for (const lower of types) {
    if (!lower || manifestTypes.has(lower)) {
      continue;
    }
    if (
      isGolemGoLanguage(lower) ||
      isRusiRustLanguage(lower) ||
      isKosiKotlinLanguage(lower) ||
      isDosaiDotnetLanguage(lower) ||
      PROJECT_TYPE_ALIASES.swift.includes(lower)
    ) {
      kept.push(lower);
      continue;
    }
    const language = atomLanguageForProjectType(lower);
    if (language) {
      kept.push(language);
    }
  }
  return kept.length ? [...new Set(kept)] : undefined;
}

/**
 * The evidence language of a `cdxgen --evidence` run that names no project
 * type.
 *
 * A directory with a Scala build takes the scalasem path. Otherwise the
 * generated BOM decides: the subject component counts one vote like every
 * dependency does, so a package with no lockfile and no dependencies still
 * names its language, Java when the BOM lists Maven packages, as before, and
 * else the language most of its packages belong to. A BOM with no package in
 * a language the evidence step analyses falls back to the build manifest at
 * the project root, and without one gives no language, so no analyzer runs
 * over sources it cannot read.
 *
 * @param {string} dirPath Project directory
 * @param {Object} [bomJson] The BOM generated for the directory
 * @param {Object} [options] CLI options, for the exclude patterns
 * @returns {string|undefined} Project type for the evidence phase
 */
export function defaultEvidenceLanguage(dirPath, bomJson, options = {}) {
  const scalaBuildFiles = [
    "build.sbt",
    "build.sc",
    "build.mill",
    "project.scala",
  ];
  if (
    scalaBuildFiles.some((file) => safeExistsSync(join(dirPath || ".", file)))
  ) {
    return "scala";
  }
  const counts = new Map();
  let cppSources;
  const countPurl = (purl) => {
    if (!purl.startsWith("pkg:") || !purl.includes("/")) {
      return;
    }
    const purlType = purl.slice(4, purl.indexOf("/")).toLowerCase();
    let language = EVIDENCE_LANGUAGE_BY_PURL_TYPE[purlType];
    if (!language && purlType === "generic") {
      cppSources ??= hasCppSources(dirPath || ".", options);
      language = cppSources ? "c" : undefined;
    }
    if (language) {
      counts.set(language, (counts.get(language) || 0) + 1);
    }
  };
  // The subject of the BOM: a manifest-only package lists its own purl there
  // even when the dependency tree is empty.
  countPurl(`${bomJson?.metadata?.component?.purl || ""}`);
  for (const component of bomJson?.components || []) {
    countPurl(`${component?.purl || ""}`);
  }
  if (counts.has("java")) {
    return "java";
  }
  let chosen;
  for (const [language, count] of counts) {
    if (!chosen || count > counts.get(chosen)) {
      chosen = language;
    }
  }
  if (chosen) {
    return chosen;
  }
  // A project that declares no package (an application using only the JDK
  // or the Python standard library) still has sources worth analysing, for
  // their crypto use among others: its build manifest names the language.
  const rootEntries = EVIDENCE_LANGUAGE_MANIFESTS.some(([, manifests]) =>
    manifests.some((manifest) => manifest.includes("*")),
  )
    ? evidenceManifestRootEntries(dirPath)
    : undefined;
  for (const [language, manifests] of EVIDENCE_LANGUAGE_MANIFESTS) {
    if (evidenceManifestExists(dirPath, manifests, rootEntries)) {
      return language;
    }
  }
  return undefined;
}

/**
 * Read the names of the project root's entries, for the manifest fallback's
 * `*`-patterns. A root that cannot be read contributes no names.
 *
 * @param {string} dirPath Project directory
 * @returns {string[]} Lower-cased entry names, empty when the root cannot be read
 */
function evidenceManifestRootEntries(dirPath) {
  try {
    return fs
      .readdirSync(dirPath || ".", { withFileTypes: false })
      .map((name) => `${name}`.toLowerCase());
  } catch {
    return [];
  }
}

/**
 * Whether one of the manifests of a language exists at the project root. A
 * `*`-pattern matches the root's entry names by their suffix, so `*.gemspec`
 * and `*.csproj` name any gemspec or project file at the root.
 *
 * @param {string} dirPath Project directory
 * @param {string[]} manifests Manifest names and `*`-patterns of the language
 * @param {string[]|undefined} rootEntries Lower-cased root entry names, read once per call
 * @returns {boolean} True when a manifest exists
 */
function evidenceManifestExists(dirPath, manifests, rootEntries) {
  for (const manifest of manifests) {
    if (manifest.includes("*")) {
      const suffix = manifest.slice(manifest.indexOf("*") + 1);
      if (rootEntries?.some((name) => name.endsWith(suffix))) {
        return true;
      }
    } else if (safeExistsSync(join(dirPath || ".", manifest))) {
      return true;
    }
  }
  return false;
}

// Build manifests at the project root that name an evidence language when
// the BOM lists no package in a language the evidence step analyses.
const EVIDENCE_LANGUAGE_MANIFESTS = [
  [
    "java",
    [
      "pom.xml",
      "build.gradle",
      "build.gradle.kts",
      "settings.gradle",
      "settings.gradle.kts",
    ],
  ],
  [
    "python",
    ["pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "Pipfile"],
  ],
  ["js", ["package.json"]],
  ["go", ["go.mod"]],
  ["rust", ["Cargo.toml"]],
  ["php", ["composer.json"]],
  ["ruby", ["Gemfile", "*.gemspec"]],
  ["csharp", ["*.csproj"]],
  ["swift", ["Package.swift"]],
];

/**
 * Build the options for the evinse phase (prepareDB, analyzeProject, and
 * createEvinseFile) from the cdxgen CLI options.
 *
 * This object used to be assembled inline in bin/cdxgen.js, which dropped
 * fields the analyzers read - most notably `exclude`, so every dosai and atom
 * run triggered by `--evidence` ignored the user's `--exclude` patterns. Keep
 * the wiring in one place so the forwarded fields stay testable.
 *
 * @param {Object} options CLI options
 * @param {Object} args Parsed CLI arguments; `args._[0]` is the source directory
 * @param {string} input Path of the BOM file the evinse phase enriches
 * @returns {Object} Options for prepareDB, analyzeProject, and createEvinseFile
 */
export function buildEvinseOptions(options, args, input) {
  const sourceDir = args._?.[0] || ".";
  return {
    _: args._,
    input,
    output: options.evinseOutput,
    language: options.projectType,
    // Forwarded so the slice creation can tell a container or OS scan, where
    // the source argument is an image reference no analyzer may resolve as a
    // path (issue 4874).
    projectType: options.projectType,
    skipMavenCollector: false,
    force: false,
    withReachables: options.deep,
    usagesSlicesFile: options.usagesSlicesFile,
    callsitesSlicesFile: options.callsitesSlicesFile,
    dataFlowSlicesFile: options.dataFlowSlicesFile,
    reachablesSlicesFile: options.reachablesSlicesFile,
    semanticsSlicesFile: options.semanticsSlicesFile,
    // The memory-safety pass is evinse's own switch; the SARIF path comes
    // from either CLI, and for Go the SARIF path implies the golem pass.
    rusiMemorySafety: options.rusiMemorySafety,
    golemMemorySafety: options.golemMemorySafety,
    // golem has to analyze the build whose modules the BOM lists, so the build
    // settings go along, and with them the packages they were given for.
    golemOverlay: options.golemOverlay,
    golemMod: options.golemMod,
    golemTags: options.golemTags,
    golemGoexperiment: options.golemGoexperiment,
    golemIncludeStdlib: options.golemIncludeStdlib,
    ...(goBuildSettings(options) && { golemPatterns: options.golemPatterns }),
    memorySafetySarif: options.memorySafetySarif,
    openapiSpecFile: options.openapiSpecFile,
    componentType: options.componentType,
    includeCrypto:
      options.includeCrypto &&
      isCycloneDxComponentTypeEnabled("cryptographic-asset", options),
    specVersion: options.specVersion,
    profile: options.profile,
    jsonPretty: options.jsonPretty,
    exclude: options.exclude,
    dosaiDependencyFlows: options.dosaiDependencyFlows,
    // Forwarded so a failed rusi/golem run can claim the --fail-on-error exit
    // instead of degrading the reachability evidence in silence.
    failOnError: options.failOnError,
    // The scala analyzer reads these: a command override, the test-source
    // switch and the install policy that decides whether builds may run.
    scalasemCommand: options.scalasemCommand,
    scalasemIncludeTests: options.scalasemIncludeTests,
    scalasem: options.scalasem,
    installDeps: options.installDeps,
    requiredOnly: options.requiredOnly,
    // --deep publishes the namespaces the Scala classpath join reads.
    scalasemNamespaces: options.deep,
    // Absolute path of the deps slice createCsharpBom writes for --deep runs,
    // so analyzeProject can reuse it instead of rerunning dosai methods.
    depsSlicesFile: options.depsSlicesFile
      ? resolve(sourceDir, options.depsSlicesFile)
      : undefined,
  };
}

/**
 * Read the evinse input BOM as cdxgen's 1.x-shaped internal model. A
 * CycloneDX 2.0 document is converted with loadBomForAnalysis; a 1.x document
 * (or an internal model) is returned as is. When `options.inputBomJson` holds
 * a model converted earlier, a copy of it is returned instead of reading
 * `options.input` again, so prepareDB, analyzeProject and createEvinseFile
 * each get their own object, as they did when each parsed the file.
 *
 * @param {Object} options Evinse options with `input` and optional
 *   `inputBomJson`
 * @returns {{bomJson: Object, losses: Array<{pointer: string, reason: string}>}}
 *   The internal model and the losses of the 2.0 read (none when
 *   `inputBomJson` was given)
 */
export function loadEvinseInputBom(options) {
  if (options?.inputBomJson && typeof options.inputBomJson === "object") {
    return { bomJson: structuredClone(options.inputBomJson), losses: [] };
  }
  const parsedBom = JSON.parse(fs.readFileSync(options.input, "utf8"));
  const { internalBom, losses } = loadBomForAnalysis(parsedBom);
  return { bomJson: internalBom, losses };
}

/**
 * Print the one-line notice for the losses of reading a 2.0 evinse input,
 * with the details in thoughtLog.
 *
 * @param {Array<{pointer: string, reason: string}>} losses Reader losses
 */
export function reportEvinseInputLosses(losses) {
  if (!losses?.length) {
    return;
  }
  console.log(formatReadLossNotice(losses));
  thoughtLogReadLosses("evinse", losses);
}

/**
 * Function to create the db for the libraries referred in the sbom.
 *
 * @param {Object} options Command line options
 */
export async function prepareDB(options) {
  const dirPath = options._[0] || ".";
  const bomJsonFile = options.input;
  if (!safeExistsSync(bomJsonFile)) {
    console.log(
      "Bom file doesn't exist. Check if cdxgen was invoked with the correct type argument.",
    );
    if (!readEnvironmentVariable("CDXGEN_DEBUG_MODE")) {
      console.log(
        "Set the environment variable CDXGEN_DEBUG_MODE to debug to troubleshoot the issue further.",
      );
    }
    return;
  }
  const { bomJson } = loadEvinseInputBom(options);
  if (bomJson.specVersion < 1.5) {
    console.log(
      "Evinse requires the input SBOM in CycloneDX 1.5 format or above. You can generate one by invoking cdxgen without any --spec-version argument.",
    );
    process.exit(0);
  }
  const components = bomJson.components || [];
  const { sequelize, Namespaces, Usages, DataFlows } = await createOrLoad();
  let hasMavenPkgs = false;
  // We need to slice only non-maven packages
  const purlsToSlice = {};
  const purlsJars = {};
  let usagesSlice;
  for (const comp of components) {
    if (!comp.purl) {
      continue;
    }
    usagesSlice = await Usages.findByPk(comp.purl);
    const namespaceSlice = await Namespaces.findByPk(comp.purl);
    if ((!usagesSlice && !namespaceSlice) || options.force) {
      if (comp.purl.startsWith("pkg:maven")) {
        hasMavenPkgs = true;
      }
    }
  }
  // If there are maven packages we collect and store the namespaces
  if (!options.skipMavenCollector && hasMavenPkgs) {
    const pomXmlFiles = getAllFiles(dirPath, "**/" + "pom.xml");
    const gradleFiles = getAllFiles(dirPath, "**/" + "build.gradle*");
    if (pomXmlFiles?.length) {
      await catalogMavenDeps(
        dirPath,
        purlsJars,
        Namespaces,
        options,
        components,
      );
    }
    if (gradleFiles?.length) {
      await catalogGradleDeps(dirPath, purlsJars, Namespaces, options);
    }
  }
  for (const purl of Object.keys(purlsToSlice)) {
    await createAndStoreSlice(purl, purlsJars, Usages, options);
  }
  return { sequelize, Namespaces, Usages, DataFlows };
}

/**
 * Read the jar namespace map cdxgen writes next to the BOM it generates
 * (`<bom>.map`). The map for the BOM passed as `--input` is preferred; a
 * `bom.json.map` in the project directory is the fallback.
 *
 * @param {string} dirPath Project directory scanned by evinse
 * @param {Object} [options] CLI options, for `input`
 * @returns {Object|undefined} The mapping, when a non-empty one exists.
 */
export function readNamespaceMap(dirPath, options = {}) {
  const candidates = [
    options?.input ? `${options.input}.map` : undefined,
    join(dirPath, "bom.json.map"),
  ];
  for (const mapFile of candidates) {
    // The map is looked up by name, often in the scanned directory, so a link
    // that leaves its directory is not followed.
    const mapText = mapFile
      ? readScanFile(mapFile, MAX_JSON_TEXT_BYTES)?.toString("utf-8")
      : undefined;
    if (!mapText) {
      continue;
    }
    try {
      const mapData = JSON.parse(mapText);
      if (mapData && Object.keys(mapData).length) {
        return mapData;
      }
    } catch (_err) {
      // An unreadable map is the same as no map.
    }
  }
  return undefined;
}

/**
 * Collect Maven jar namespace mappings for the purls found in the SBOM.
 *
 * If cdxgen left a namespace map next to the BOM (see {@link readNamespaceMap})
 * it is reused; otherwise the maven command is invoked to collect the jar
 * dependencies. Each
 * resolved purl is recorded in the `purlsJars` map and persisted in the
 * `Namespaces` model.
 *
 * @param {string} dirPath Project directory scanned by evinse
 * @param {Object<string, string>} purlsJars Map populated with purl -> jar file path. A jar
 *   Maven copied is read from a temporary directory, so it has no path here.
 * @param {Object} Namespaces Sequelize-like Namespaces model used to persist pom and namespaces
 * @param {object} options CLI options
 * @param {Object[]} [components] Components of the SBOM. The jars of those Maven could not
 *   copy are read from the local repository.
 * @returns {Promise<void>}
 */
export async function catalogMavenDeps(
  dirPath,
  purlsJars,
  Namespaces,
  options = {},
  components = [],
) {
  let jarNSMapping = readNamespaceMap(dirPath, options);
  if (!jarNSMapping && !isProjectToolingAllowed(options)) {
    // `mvn dependency:copy-dependencies` evaluates the project's build and
    // its `.mvn` configuration, so only the local repository is read.
    console.log(
      options.withDeepJarCollector
        ? "Skipping 'mvn dependency:copy-dependencies' since dependency installation is disabled. Only the jars already in the local Maven repository are used."
        : "Skipping 'mvn dependency:copy-dependencies' since dependency installation is disabled. Pass --with-deep-jar-collector to use the jars already in the local Maven repository.",
    );
    if (options.withDeepJarCollector) {
      jarNSMapping = await collectMvnDependencies(
        undefined,
        undefined,
        true,
        true,
      );
    }
  } else if (!jarNSMapping) {
    console.log("About to collect jar dependencies for the path", dirPath);
    const mavenCmd = getMavenCommand(dirPath, dirPath, options);
    // collect all jars including from the cache if data-flow mode is enabled
    const copyOutcome = {};
    jarNSMapping = await collectMvnDependencies(
      mavenCmd,
      dirPath,
      true,
      options.withDeepJarCollector,
      copyOutcome,
    );
    if (copyOutcome.incomplete) {
      jarNSMapping = {
        ...(await collectMavenRepositoryJars(components, jarNSMapping, {
          projectDir: dirPath,
        })),
        ...jarNSMapping,
      };
      const { found, total } = countMavenJarsRead(
        components,
        jarNSMapping,
        getAllFiles(dirPath, "**/pom.xml"),
      );
      // The rate limit has its own message.
      if (found < total && !copyOutcome.rateLimited) {
        reportIncompleteMavenCopy(dirPath, `${found} of ${total}`);
      }
    }
  }
  if (jarNSMapping) {
    for (const purl of Object.keys(jarNSMapping)) {
      if (safeExistsSync(jarNSMapping[purl].jarFile)) {
        purlsJars[purl] = jarNSMapping[purl].jarFile;
      }
      await Namespaces.findOrCreate({
        where: { purl },
        defaults: {
          purl,
          data: JSON.stringify(
            {
              pom: jarNSMapping[purl].pom,
              namespaces: jarNSMapping[purl].namespaces,
            },
            null,
            null,
          ),
        },
      });
    }
  }
}

/**
 * Collect Gradle cache jar namespace mappings for the purls found in the SBOM.
 *
 * Invokes the gradle command to collect all jars (including from the cache) and
 * records each resolved purl in the `purlsJars` map and the `Namespaces` model.
 *
 * @param {string} dirPath Project directory scanned by evinse
 * @param {Object<string, string>} purlsJars Map populated with purl -> jar file path
 * @param {Object} Namespaces Sequelize-like Namespaces model used to persist pom and namespaces
 * @returns {Promise<void>}
 */
export async function catalogGradleDeps(
  dirPath,
  purlsJars,
  Namespaces,
  options = {},
) {
  // The map cdxgen wrote next to the BOM already holds the namespaces; the
  // Gradle cache is walked only without it.
  let jarNSMapping = readNamespaceMap(dirPath, options);
  if (!jarNSMapping) {
    console.log(
      "About to collect jar dependencies from the gradle cache. This would take a while ...",
    );
    // Only the Gradle cache is read, so no Gradle command is resolved: that
    // would probe the project's own gradlew.
    jarNSMapping = await collectGradleDependencies(
      undefined,
      dirPath,
      false,
      true,
    );
  }
  if (jarNSMapping) {
    for (const purl of Object.keys(jarNSMapping)) {
      purlsJars[purl] = jarNSMapping[purl].jarFile;
      await Namespaces.findOrCreate({
        where: { purl },
        defaults: {
          purl,
          data: JSON.stringify(
            {
              pom: jarNSMapping[purl].pom,
              namespaces: jarNSMapping[purl].namespaces,
            },
            null,
            null,
          ),
        },
      });
    }
  }
  console.log(
    "To speed up successive re-runs, pass the argument --skip-maven-collector to evinse command.",
  );
}

/**
 * Generate a usage slice for the given purl and persist it in the Usages model.
 *
 * Delegates to {@link createSlice} to produce the slice file, then stores the
 * file contents in the `Usages` model keyed by purl. Any temporary directory
 * created under the cdxgen temp root is cleaned up afterwards.
 *
 * @param {string} purl Package URL to slice
 * @param {Object<string, string>} purlsJars Map of purl -> jar/file path
 * @param {Object} Usages Sequelize-like Usages model used to persist slice data
 * @param {object} options CLI options
 * @returns {Promise<Object|undefined>} The created or found Usages record
 */
export async function createAndStoreSlice(
  purl,
  purlsJars,
  Usages,
  options = {},
) {
  const retMap = createSlice(purl, purlsJars[purl], "usages", options);
  let sliceData;
  if (retMap?.slicesFile && safeExistsSync(retMap.slicesFile)) {
    sliceData = await Usages.findOrCreate({
      where: { purl },
      defaults: {
        purl,
        data: fs.readFileSync(retMap.slicesFile, "utf-8"),
      },
    });
  }
  if (retMap?.tempDir?.startsWith(getTmpDir())) {
    safeRmSync(retMap.tempDir, { recursive: true, force: true });
  }
  return sliceData;
}

/**
 * Name the option a slice type reads its output path from.
 *
 * The CLI flags are hyphenated (`--data-flow-slices-file`) and yargs hands them
 * over camel-cased, so a slice type containing a hyphen cannot be turned into
 * its option name by concatenation alone.
 *
 * @param {string} sliceType Slice type such as `usages` or `data-flow`
 * @returns {string} Matching option name
 */
export function sliceFileOption(sliceType) {
  const camelCased = sliceType.replace(/-([a-z])/g, (_match, letter) =>
    letter.toUpperCase(),
  );
  return `${camelCased}SlicesFile`;
}

// A language as createSlice may put it in a file name and hand it to atom:
// one name such as `js`, `c++` or `objective-c`, with no path separator and no
// leading `-` or `.`.
const SLICE_LANGUAGE_NAME = /^[a-z][\w.+-]*$/i;

/**
 * Run atom/sourcekitten/dosai to produce a usage or data-flow slice file for a purl or language.
 *
 * Accepts either a package url (resolved to a language via {@link purlToLanguage})
 * or an explicit language string. The chosen language is normalised to the
 * canonical atom language name and the requested slice type (`usages`,
 * `data-flow`, `reachables`, or `semantics`) is generated into a temporary
 * directory.
 *
 * @param {string|string[]} purlOrLanguages Package URL or language name (or array whose first entry is used)
 * @param {string} filePath Path to the source file, jar, or project directory to slice
 * @param {string} [sliceType="usages"] Slice type: `usages`, `data-flow`, `reachables`, or `semantics`
 * @param {object} [options={}] CLI options controlling slice generation
 * @returns {Promise<Object>} Result map with `slicesFile`, `callsitesSlicesFile`, `atomFile`, `openapiSpecFile`, `semanticsSlicesFile`, `tempDir`, and `tempDirOwned`
 */
export async function createSlice(
  purlOrLanguages,
  filePath,
  sliceType = "usages",
  options = {},
) {
  if (!filePath) {
    return {};
  }
  const firstLanguage = Array.isArray(purlOrLanguages)
    ? purlOrLanguages[0]
    : purlOrLanguages;
  let language = firstLanguage.startsWith("pkg:")
    ? purlToLanguage(firstLanguage, filePath)
    : firstLanguage;
  if (!language) {
    return {};
  }
  // A project type from a config file arrives as written, and atom matches
  // `-l` in any case.
  language = `${language}`.toLowerCase();
  // Handle language with version types
  if (language.startsWith("ruby")) {
    language = "ruby";
  } else if (language.startsWith("java") && language !== "javascript") {
    language = "java";
  } else if (language.startsWith("node")) {
    language = "js";
  } else if (language.startsWith("python")) {
    language = "python";
  } else if (PROJECT_TYPE_ALIASES.scala.includes(language)) {
    language = "scala";
  } else if (isDosaiDotnetLanguage(language)) {
    language = "csharp";
  }
  // Atom slices source trees. A container or OS scan has none: the scan
  // argument is an image reference that would otherwise be resolved as a
  // path here, and the layers of an unpacked image hold installed packages
  // rather than the project's sources (issue 4874).
  if (isContainerOrOsScan(options)) {
    return {};
  }
  // The language names the slice, OpenAPI and atom files below and is passed
  // to atom as the value of -l. It can be a project type set by a config file
  // of the scanned tree, so one that is not a plain name (a path, an option)
  // is refused before any file name is built from it.
  if (!SLICE_LANGUAGE_NAME.test(language)) {
    console.warn(
      `Skipping the ${sliceType} slice since '${language}' is not a language name.`,
    );
    return {};
  }
  if (
    PROJECT_TYPE_ALIASES.swift.includes(language) &&
    sliceType !== "semantics"
  ) {
    return {};
  }

  let sliceOutputDir = safeMkdtempSync(join(getTmpDir(), `atom-${sliceType}-`));
  let tempDirOwned = true;
  if (options?.output) {
    const resolvedOutputPath = resolve(options.output);
    sliceOutputDir =
      safeExistsSync(resolvedOutputPath) &&
      fs.lstatSync(resolvedOutputPath).isDirectory()
        ? resolvedOutputPath
        : path.dirname(resolvedOutputPath);
    tempDirOwned = false;
  }
  const slicesFile =
    options[sliceFileOption(sliceType)] ||
    join(sliceOutputDir, `${language}-${sliceType}.slices.json`);
  const openapiSpecFile = basename(
    options.openapiSpecFile ||
      readEnvironmentVariable("ATOM_TOOLS_OPENAPI_FILENAME") ||
      join(sliceOutputDir, `${language}-openapi.json`),
  );
  // For some languages such as scala, semantics slices file would get created during usages slicing.
  let semanticsSlicesFile;
  if (sliceType === "semantics") {
    const slicesData = createSemanticsSlices(resolve(filePath), options);
    // Write the semantics slices data
    if (slicesData) {
      safeWriteSync(
        slicesFile,
        JSON.stringify(slicesData, null, options.jsonPretty ? 2 : null),
      );
    }
    return { tempDir: sliceOutputDir, tempDirOwned, slicesFile };
  }
  if (isDosaiDotnetLanguage(language)) {
    console.log(
      `Creating ${sliceType} slice for ${resolve(filePath)} using dosai. Please wait ...`,
    );
    const dosaiOptions = {
      ...options,
      dosaiRestoreOutputs: outsideDotnetRestoreOutputs(filePath, options),
    };
    const sliceResult = await evidenceStep(
      options,
      {
        id: `slice-${sliceType}`,
        name: `Slicing ${sliceType} with dosai`,
        outcome: (done) => (done ? "ok" : "failed"),
      },
      () =>
        sliceType === "data-flow"
          ? createDosaiDataFlowSlice(
              resolve(filePath),
              resolve(slicesFile),
              dosaiOptions,
            )
          : createDosaiMethodsSlice(
              resolve(filePath),
              resolve(slicesFile),
              dosaiOptions,
            ),
    );
    // A stopped run, or one the .NET host refused to start, has already said
    // why; it says nothing about whether the project is supported (issue 4438).
    if (!sliceResult && !dosaiFailureReported(resolve(slicesFile))) {
      console.warn(
        `Unable to generate ${sliceType} slice using dosai. Check if this is a supported .NET project.`,
      );
    }
    return {
      tempDir: sliceOutputDir,
      tempDirOwned,
      slicesFile,
    };
  }
  const buildToolArgs = atomBuildToolArgs(language, options);
  if (!buildToolArgs) {
    console.log(
      `Skipping the ${sliceType} slice for ${resolve(filePath)} since dependency installation is disabled and atom cannot be stopped from running the project's build for ${language}.`,
    );
    return { tempDir: sliceOutputDir, tempDirOwned };
  }
  console.log(
    `Creating ${sliceType} slice for ${resolve(filePath)}. Please wait ...`,
  );
  const atomFile = join(sliceOutputDir, `${language}-app.atom`);
  if (sliceType === "reachables") {
    // atom writes reachables in numbered chunks next to the slices file; one
    // left by an earlier run must not be read back as part of this one.
    removeReachablesChunkFiles(slicesFile);
  }
  let args = [sliceType];
  // Support for crypto slices aka CBOM
  if (sliceType === "reachables" && options.includeCrypto) {
    args.push("--include-crypto");
  }
  let callsitesSlicesFile;
  // editor.swagger.io doesn't support 3.1.0 yet
  const openapiFormat =
    readEnvironmentVariable("ATOM_TOOLS_OPENAPI_FORMAT") || "openapi3.1.0";
  // This must be the directory containing semantics.slices.json
  const atomToolsWorkDir =
    readEnvironmentVariable("ATOM_TOOLS_WORK_DIR") || resolve(filePath);
  if (sliceType === "usages") {
    // Generate OpenAPI specification for endpoints. Needs atom-tools pypi package to be installed.
    // atom runs `atom-tools convert -i <slices file> -t <language> -f <format>
    // -o <work dir>/<spec file>` as one unquoted shell command line, and the
    // scanned project can name the slices file, the spec file and the work
    // dir (through its config file and its directory names), so a value a
    // shell would interpret is never handed to that command line.
    const unsafeShellValue = [
      resolve(slicesFile),
      language,
      openapiFormat,
      atomToolsWorkDir,
      openapiSpecFile,
    ].find((value) => !isAtomShellSafe(value));
    if (unsafeShellValue === undefined) {
      // atom-tools writes the spec file below the scanned directory, where a
      // repository can hold a link of that name to a file elsewhere.
      if (safeRemoveOutputLinkSync(join(atomToolsWorkDir, openapiSpecFile))) {
        args.push("--extract-endpoints");
      }
    } else {
      console.warn(
        `The value ${JSON.stringify(unsafeShellValue)} contains characters a shell would interpret. Skipping the endpoints extraction for ${resolve(filePath)}.`,
      );
    }
    if (
      readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true" &&
      !readEnvironmentVariable("DEVENV_NIX") &&
      !readEnvironmentVariable("NIX_STORE")
    ) {
      console.log(
        "Use an official cdxgen container image to improve the precision of endpoints detection (for SaaSBOM).",
      );
    }
    if (language === "ruby") {
      args.push("--remove-atom");
    }
    // One atom build for both slices (atom writes the callsites slice from the
    // atom the usages slice just used). A path the user gave with
    // --callsites-slices-file is the output target, the same way
    // --usages-slices-file names where the usages slice lands; an existing
    // file is never overwritten, it is the slice the run reuses.
    callsitesSlicesFile =
      options.callsitesSlicesFile ||
      join(sliceOutputDir, `${language}-callsites.slices.json`);
    if (
      !options.callsitesSlicesFile ||
      !safeExistsSync(options.callsitesSlicesFile)
    ) {
      args.push("--also-callsites", resolve(callsitesSlicesFile));
    }
  }
  args = args.concat([
    "-l",
    language,
    "-o",
    resolve(atomFile),
    "--slice-outfile",
    resolve(slicesFile),
  ]);
  // For projects with several layers, slice depth needs to be increased from the default 7 to 15 or 20
  // This would increase the time but would yield more deeper paths
  if (
    sliceType === "data-flow" &&
    readEnvironmentVariable("ATOM_SLICE_DEPTH")
  ) {
    args.push("--slice-depth");
    args.push(readEnvironmentVariable("ATOM_SLICE_DEPTH"));
  }
  args.push(...atomBomFileArgs(sliceType, options));
  args.push(...atomCompileCommandsArgs(filePath, language, options));
  args.push(...buildToolArgs);
  args.push(...atomConfigArgs());
  args.push(resolve(filePath));
  const atomExcludeEnv = buildAtomCommandEnv(options, language);
  // Execute atom
  const outcome = await evidenceStep(
    options,
    {
      id: `slice-${sliceType}`,
      name: `Slicing ${sliceType} with atom`,
      outcome: (run) => (run.ran && !run.ok ? "failed" : "ok"),
    },
    () =>
      executeAtomDetailed(filePath, args, {
        ...atomExcludeEnv,
        ATOM_TOOLS_OPENAPI_FILENAME: openapiSpecFile, // The file would get over-written
        ATOM_TOOLS_OPENAPI_FORMAT: openapiFormat,
        ATOM_TOOLS_WORK_DIR: atomToolsWorkDir,
        OPENAPI_SERVER_URL: readEnvironmentVariable("OPENAPI_SERVER_URL"),
      }),
  );
  // A non-zero atom exit no longer discards a slices file that was written:
  // atom can fail a late phase (endpoint extraction, cleanup) after the slices
  // are on disk, and throwing that work away would be a regression against
  // atom 2.x, where the exit status was not observable at all. A failed atom
  // run is recorded whether or not a slices file lies at the output path,
  // because a file an earlier run left there would otherwise pass for this
  // run's evidence; the caller distinguishes the two cases in the run
  // summary and the BOM.
  const atomFailed = outcome.ran && !outcome.ok;
  if (!safeExistsSync(slicesFile)) {
    if (atomFailed) {
      console.warn(
        `atom reported a failure and produced no ${sliceType} slice for ${language}.`,
      );
    }
    console.warn(
      `Unable to generate ${sliceType} slice using atom. Check if this is a supported language.`,
    );
    if (!readEnvironmentVariable("CDXGEN_DEBUG_MODE")) {
      console.log(
        "Set the environment variable CDXGEN_DEBUG_MODE=debug to troubleshoot.",
      );
    } else {
      if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") === "true") {
        console.log(
          "TIP: Try creating the slices using the official atom container image `ghcr.io/appthreat/atom:main` directly. Refer to the documentation: https://atom-docs.appthreat.dev/",
        );
        console.log(
          `evinse will automatically reuse any slices matching the name ${slicesFile}`,
        );
      } else {
        console.log(
          `TIP: Try using a cdxgen container image optimized for ${language}. Refer to the documentation or ask cdxgenGPT for the image details.`,
        );
      }
    }
  } else if (
    DEBUG_MODE &&
    sliceType === "usages" &&
    !safeExistsSync(join(filePath, openapiSpecFile))
  ) {
    console.log(
      `openapi spec file "${join(filePath, openapiSpecFile)}" was not generated successfully. Check if atom-tools pypi package is installed and available in PATH.`,
    );
  }
  const openapiSpecPath = resolve(join(filePath, openapiSpecFile));
  return {
    tempDir: sliceOutputDir,
    tempDirOwned,
    slicesFile,
    callsitesSlicesFile,
    atomFile,
    atomFailed,
    openapiSpecFile: isScanFile(openapiSpecPath, filePath)
      ? openapiSpecPath
      : undefined,
    semanticsSlicesFile,
  };
}

/**
 * Map a package URL type to an analysis language (java, python, js, …).
 *
 * @param {string} purl Package URL to inspect
 * @param {string} [filePath] Optional file path used to distinguish jar vs java for maven purls
 * @returns {string|undefined} Resolved language name or `undefined` when the purl type is unsupported
 */
export function purlToLanguage(purl, filePath) {
  let language;
  const purlObj = Purl.parse(purl);
  switch (purlObj.type) {
    case "maven":
      language = filePath?.endsWith(".jar") ? "jar" : "java";
      break;
    case "npm":
      language = "javascript";
      break;
    case "pypi":
      language = "python";
      break;
    case "composer":
      language = "php";
      break;
    case "gem":
      language = "ruby";
      break;
    case "nuget":
      language = "csharp";
      break;
    case "generic":
      language = "c";
  }
  return language;
}

/**
 * The names a list property holds. An empty name claims nothing: as a prefix it
 * would claim every type.
 *
 * @param {string|undefined} value property value
 * @param {string} delimiter list delimiter
 * @returns {string[]} trimmed, non-empty names
 */
function claimNames(value, delimiter) {
  return `${value || ""}`
    .split(delimiter)
    .map((name) => name.trim())
    .filter(Boolean);
}

/**
 * Seed purl-location and import maps from SBOM component evidence.
 *
 * Walks the supplied components reading `internal:ImportedModules` (or
 * `internal:Namespaces` for php/ruby, plus the `internal:ImportedSymbols` the
 * C/C++ collector records) and `evidence.occurrences` properties to construct
 * lookup maps used during slice analysis. An occurrence that carries `offset`
 * or `symbol` seeds those too, so a re-run over a previous evinse output keys
 * and annotates the same use sites the fresh slice adds.
 * The names PHP components declare are indexed under the returned imports map
 * (see `phpNames.js`).
 *
 * @param {Object[]} components CycloneDX components from the input SBOM
 * @param {string} language Application language used to select the import property name
 * @returns {{ purlLocationMap: Object<string, Set>, purlImportsMap: Object<string, string[]>, purlSymbolMap: Object<string, Object<string, string>> }} Seeded purl location, import and symbol maps
 */
export function initFromSbom(components, language) {
  // keyed by purls and occurrence locations read from the input BOM, which
  // can be "__proto__", "constructor", ...: no prototype
  const purlLocationMap = Object.create(null);
  const purlImportsMap = Object.create(null);
  const purlSymbolMap = Object.create(null);
  for (const comp of components) {
    if (!comp?.evidence) {
      continue;
    }
    // The maps are keyed by purl, so a value that is not a purl has no use here.
    if (typeof comp.purl !== "string" || !comp.purl.startsWith("pkg:")) {
      continue;
    }
    if (["php", "ruby"].includes(language)) {
      (comp.properties || [])
        .filter((v) => v.name === "internal:Namespaces")
        .forEach((v) => {
          purlImportsMap[comp.purl] = claimNames(v.value, ",");
        });
      if (language === "php") {
        addPhpDeclaredNames(purlImportsMap, comp);
      }
    } else {
      (comp.properties || [])
        .filter((v) => v.name === "internal:ImportedModules")
        .forEach((v) => {
          purlImportsMap[comp.purl] = claimNames(v.value, ",");
        });
      // A C/C++ component records the symbols the project uses from it, which
      // are what C usages are matched against. The list is pipe-separated:
      // C++ symbols may contain commas.
      if (["c", "cpp", "c++"].includes(language)) {
        (comp.properties || [])
          .filter((v) => v.name === "internal:ImportedSymbols")
          .forEach((v) => {
            purlImportsMap[comp.purl] = (
              purlImportsMap[comp.purl] || []
            ).concat((v.value || "").split("|").filter(Boolean));
          });
      }
    }
    if (comp.evidence.occurrences) {
      // A declaration occurrence names the manifest a component without
      // observed usage is declared by, not a use site, so it seeds nothing:
      // the slice merge and the version resolution would treat it as usage
      // (discussion 4565). The post-processing pass re-adds it to the output.
      const useSiteOccurrences = usageOccurrences(comp);
      if (useSiteOccurrences.length) {
        // Keep the `location#line` shape so a re-run over a cdxgen BOM does
        // not degrade seeded occurrences to file-only entries and duplicate
        // the richer locations the fresh slice merge adds to the same set.
        // The key function also writes the location with `/`, so a Windows
        // BOM's backslash spelling and a slice's forward-slash spelling of
        // one place are one occurrence.
        purlLocationMap[comp.purl] = new Set(
          useSiteOccurrences
            .map((v) => occurrenceLocationKey(v.location, v.line, v.offset))
            .filter(Boolean),
        );
        // The first symbol a key carries wins, so a line two records without
        // a column share keeps one symbol across a re-run over this output.
        const symbols = (purlSymbolMap[comp.purl] ??= Object.create(null));
        for (const v of useSiteOccurrences) {
          const key = occurrenceLocationKey(v.location, v.line, v.offset);
          if (v.symbol && key && symbols[key] === undefined) {
            symbols[key] = v.symbol;
          }
        }
      }
    }
  }
  return {
    purlLocationMap,
    purlImportsMap,
    purlSymbolMap,
  };
}

function usableSlicesFile(slicesFile) {
  if (!slicesFile || !safeExistsSync(slicesFile)) {
    return false;
  }
  const stats = fs.statSync(slicesFile);
  if (!stats.isFile()) {
    return false;
  }
  const fileSizeInBytes = stats.size;
  return fileSizeInBytes > 1024;
}

/**
 * Load a semantics slices file for reuse when it belongs to this project.
 *
 * `--semantics-slices-file` defaults to `semantics.slices.json` in the working
 * directory, which is shared by every project scanned from there and also
 * receives the reports of other analyzers (dosai, rusi, golem). A file is
 * only reused when its shape matches the language. Swift slices must also
 * describe the same project directory and must not predate the input SBOM:
 * `cdxgen --evidence` writes a fresh SBOM before evinse runs, so an older
 * slice was made from an earlier state of the sources and is regenerated.
 * Scala reports are handled by the scalasem analyzer, which applies its own
 * rules.
 *
 * @param {string} language Project language
 * @param {string} slicesFile Candidate semantics slices file
 * @param {string} bomFile Input SBOM
 * @param {string} dirPath Project directory
 * @returns {undefined|Object} Parsed slice when it can be reused
 */
export function loadReusableSemanticsSlice(
  language,
  slicesFile,
  bomFile,
  dirPath,
) {
  if (!usableSlicesFile(slicesFile)) {
    return undefined;
  }
  let parsed;
  try {
    parsed = readJsonFile(slicesFile);
  } catch (_e) {
    return undefined;
  }
  if (!parsed || typeof parsed !== "object") {
    return undefined;
  }
  if (!PROJECT_TYPE_ALIASES.swift.includes(language)) {
    return undefined;
  }
  if (!(parsed.fileIndexes || parsed.buildSymbols || parsed.moduleInfos)) {
    return undefined;
  }
  if (parsed.projectPath && resolve(parsed.projectPath) !== resolve(dirPath)) {
    return undefined;
  }
  try {
    if (fs.statSync(slicesFile).mtimeMs < fs.statSync(bomFile).mtimeMs) {
      return undefined;
    }
  } catch (_e) {
    // Without timestamps the shape and project checks decide
  }
  return parsed;
}

/**
 * The Scala evidence path: scalasem only, never atom. The branch returns
 * early for every entry point (evinse, --evidence, cbom, saasbom) and every
 * Scala project type, so no usages, reachables, data-flow or atom-run
 * scalasem happens here. Slices the user passes are still read: a version 1
 * semantics slice keeps its usedTypes join, usages and reachables slices
 * keep their own evidence, and an OpenAPI spec keeps its services.
 *
 * @param {string} language Project language, normalized to `scala`.
 * @param {string} dirPath Project directory.
 * @param {Object} options Command line options.
 * @param {Object} bomJson Parsed input SBOM.
 * @param {Object[]} components Components of the input SBOM.
 * @param {Object} purlLocationMap Occurrences seeded from the input SBOM.
 * @param {Object} purlImportsMap Imports seeded from the input SBOM.
 * @param {Object} dbObjMap The evinse database objects.
 * @returns {Promise<Object>} Slice artefacts for `createEvinseFile`.
 */
async function analyzeScalaEvidenceProject(
  language,
  dirPath,
  options,
  bomJson,
  components,
  purlLocationMap,
  purlImportsMap,
  dbObjMap,
) {
  // Keyed by service names taken from the report, so it has no prototype
  let servicesMap = Object.create(null);
  const dataFlowFrames = {};
  let componentPropertiesMap = {};
  let metadataProperties = [];
  let cryptoComponents = [];
  const cryptoGeneratePurls = {};
  const mergeLocations = (locationMap) => {
    for (const [purl, locations] of Object.entries(locationMap || {})) {
      purlLocationMap[purl] ??= new Set();
      for (const location of locations) {
        purlLocationMap[purl].add(location);
      }
    }
  };
  const mergeFrames = (framesMap) => {
    for (const [purl, stacks] of Object.entries(framesMap || {})) {
      dataFlowFrames[purl] = [...(dataFlowFrames[purl] || []), ...stacks];
    }
  };
  const mergeProvides = (providesMap) => {
    for (const [purl, refs] of Object.entries(providesMap || {})) {
      cryptoGeneratePurls[purl] ??= new Set();
      for (const ref of refs || []) {
        cryptoGeneratePurls[purl].add(ref);
      }
    }
  };
  const analysis = analyzeScalaProject(dirPath, options);
  if (analysis?.report) {
    const evidence = await collectScalasemEvidence(
      analysis.report,
      [bomJson.metadata?.component, ...components].filter(Boolean),
      { ...options, scalaNamespaceMap: readNamespaceMap(dirPath, options) },
    );
    mergeLocations(evidence.purlLocationMap);
    mergeFrames(evidence.dataFlowFrames);
    mergeProvides(evidence.cryptoGeneratePurls);
    componentPropertiesMap = evidence.componentPropertiesMap;
    cryptoComponents = evidence.cryptoComponents || [];
    metadataProperties = evidence.metadataProperties;
    servicesMap = collectScalasemServices(analysis.report, servicesMap);
    servicesMap = collectScalasemApiEndpoints(analysis.report, servicesMap);
  }
  if (analysis?.metadataProperties?.length) {
    for (const property of analysis.metadataProperties) {
      if (
        !metadataProperties.some(
          (known) =>
            known.name === property.name && known.value === property.value,
        )
      ) {
        metadataProperties.push(property);
      }
    }
  }
  // A version 1 semantics slice still goes through the usedTypes join, merged
  // with the report evidence rather than replacing it.
  if (analysis?.v1Slice) {
    mergeLocations(
      findPurlLocations(components, analysis.v1Slice, analysis.projectDir)
        .purlLocationMap,
    );
  }
  // Usages and reachables slices the user made, with atom or otherwise, are
  // read as they are for any other language; none is ever generated here.
  let usagesSlicesFile;
  let reachablesSlicesFile;
  if (
    (options.withReachables || options.includeCrypto) &&
    usableSlicesFile(options.reachablesSlicesFile)
  ) {
    reachablesSlicesFile = options.reachablesSlicesFile;
    const reachables = collectReachableFrames(
      language,
      filterAtomSliceData(readReachablesSlices(reachablesSlicesFile), options),
    );
    mergeFrames(reachables.dataFlowFrames);
    mergeProvides(reachables.cryptoGeneratePurls);
    addCryptoComponents(cryptoComponents, reachables.cryptoComponents);
    if (options.includeCrypto) {
      const tls = collectAtomTlsCrypto(reachablesSlicesFile, dirPath);
      mergeProvides(tls.providesByPurl);
      addCryptoComponents(cryptoComponents, tls.components);
    }
  }
  let userDefinedTypesMap = {};
  if (usableSlicesFile(options.usagesSlicesFile)) {
    usagesSlicesFile = options.usagesSlicesFile;
    const usageSlice = filterAtomSliceData(
      readSlicesFile(usagesSlicesFile, "usages"),
      options,
    );
    if (usageSlice && Object.keys(usageSlice).length) {
      const retMap = await parseObjectSlices(
        language,
        usageSlice,
        dbObjMap,
        servicesMap,
        purlLocationMap,
        purlImportsMap,
      );
      servicesMap = retMap.servicesMap || servicesMap;
      userDefinedTypesMap = retMap.userDefinedTypesMap || {};
    }
  }
  // An OpenAPI spec the user has (atom-tools' conversion of this report, or
  // the project's own) adds its routes to the report's: a route both name is
  // one service.
  const openapiSpecFile = options.openapiSpecFile
    ? resolve(dirPath, options.openapiSpecFile)
    : undefined;
  if (openapiSpecFile && safeExistsSync(openapiSpecFile)) {
    const openapiServices = {};
    detectServicesFromOpenAPI(language, openapiSpecFile, openapiServices);
    mergeServiceDefinitions(servicesMap, openapiServices);
  }
  // A BOM without a project component still needs somewhere for the run's
  // metadata properties to live; a nameless entry would explain nothing.
  let workspaceComponent;
  if (!bomJson.metadata?.component) {
    workspaceComponent = {
      type: "application",
      name: basename(resolve(dirPath)),
    };
  }
  return {
    purlLocationMap,
    servicesMap,
    dataFlowFrames,
    componentPropertiesMap,
    metadataProperties,
    cryptoComponents,
    cryptoGeneratePurls,
    usagesSlicesFile,
    reachablesSlicesFile,
    semanticsSlicesFile: analysis?.reportFile,
    userDefinedTypesMap,
    workspaceComponent,
  };
}

/**
 * Merge service definitions into a services map: endpoints join, and a
 * property another source already carries is not added again, whatever the
 * case of an HTTP method.
 *
 * @param {Object} target Services map that receives the definitions.
 * @param {Object} source Services map to merge in.
 * @returns {Object} The target map.
 */
export function mergeServiceDefinitions(target, source) {
  const sameProperty = (left, right) =>
    left.name === right.name &&
    (left.name === "cdx:service:httpMethod"
      ? String(left.value).toUpperCase() === String(right.value).toUpperCase()
      : left.value === right.value);
  for (const [name, definition] of Object.entries(source || {})) {
    const existing = Object.hasOwn(target, name) ? target[name] : undefined;
    if (!existing) {
      target[name] = definition;
      continue;
    }
    existing.endpoints ??= new Set();
    for (const endpoint of definition.endpoints || []) {
      existing.endpoints.add(endpoint);
    }
    existing.properties ??= [];
    for (const property of definition.properties || []) {
      if (!existing.properties.some((known) => sameProperty(known, property))) {
        existing.properties.push(property);
      }
    }
    if (definition.authenticated) {
      existing.authenticated = true;
    }
    if (definition.xTrustBoundary) {
      existing.xTrustBoundary = true;
    }
  }
  return target;
}

/**
 * Collect the services of a Go project for the golem evidence path (#4498).
 *
 * Two sources are kept and merged by service name, the way the Scala path
 * merges a user-provided spec into its report's services. They roll services
 * up differently — golem per server, OpenAPI per path and method — so a
 * route both name appears under both entries:
 *
 * - the golem report itself, whose `services[]` section rolls the registered
 *   routes up per server (a gin engine, a net/http listener) with methods and
 *   frameworks, and the outbound hosts it calls into `kind: "external"`
 *   services flagged as trust-boundary crossings;
 * - an OpenAPI document, either the one `--openapi-spec-file` names or the
 *   `openapi.json` an earlier `atom-tools convert -t go` left in the repo,
 *   which is reused when present so `golem`/`atom-tools` and `cdxgen` can be
 *   run as separate steps.
 *
 * @param {object|null|undefined} golemReport Parsed golem analysis report,
 *   when one was produced; a missing or `null` report adds no services.
 * @param {string} dirPath Project directory the report was produced from.
 * @param {Object} options Command line options.
 * @param {Object} [servicesMap={}] Service map to populate.
 * @returns {Object} The service map
 */
export function collectGoServices(
  golemReport,
  dirPath,
  options = {},
  servicesMap = {},
) {
  servicesMap = collectGolemServices(golemReport, servicesMap);
  const openapiSpecFile = resolve(
    dirPath,
    options.openapiSpecFile || "openapi.json",
  );
  if (
    options.openapiSpecFile
      ? safeExistsSync(openapiSpecFile)
      : isScanFile(openapiSpecFile, dirPath)
  ) {
    const openapiServices = {};
    detectServicesFromOpenAPI("go", openapiSpecFile, openapiServices);
    mergeServiceDefinitions(servicesMap, openapiServices);
  }
  return servicesMap;
}

/**
 * The memory-safety findings of one analyzer and the directory their files
 * are relative to, as the `--memory-safety-sarif` document names the base.
 * Findings of another run or shape are dropped by the reader, so an empty
 * list means the tool produced none and the artefact stays undefined.
 *
 * @param {Array<object>} findings Findings of the shared contract
 * @param {string|undefined} srcRoot Directory the finding files are relative to
 * @returns {{findings: Array<object>, srcRoot: string|undefined}|undefined} The artefact, or undefined without findings
 */
function memorySafetyArtefacts(findings, srcRoot) {
  return findings.length ? { findings, srcRoot } : undefined;
}

/**
 * Writes the combined SARIF 2.1.0 document of a run's memory-safety findings
 * when `--memory-safety-sarif` named a path. A run whose tools produced no
 * findings still writes the document, with no runs in it, so a consumer of
 * the file can rely on it existing. A relative path resolves against the
 * working directory, like `-o` and the other outputs of the same command,
 * never against the scanned project directory.
 *
 * @param {Object} options Command line options
 * @param {Object<string, {findings: Array<object>, srcRoot: string}>|undefined} memorySafety
 *   The findings artefacts of the analyzers that ran
 */
export function writeMemorySafetySarifFile(options, memorySafety) {
  const sarifFile = resolveMemorySafetySarifFile(
    options.memorySafetySarif,
    process.cwd(),
  );
  if (!sarifFile) {
    return;
  }
  const findingsByTool = {};
  const srcRoots = {};
  for (const [tool, artefact] of Object.entries(memorySafety || {})) {
    if (artefact?.findings?.length) {
      findingsByTool[tool] = artefact.findings;
      srcRoots[tool] = artefact.srcRoot;
    }
  }
  if (writeMemorySafetySarif(sarifFile, findingsByTool, srcRoots)) {
    console.log(`Memory-safety findings written as SARIF to ${sarifFile}.`);
  }
}

/**
 * The metadata property that names a language whose atom run failed during
 * the evidence step. The value is the language and the enumerated status:
 * `no-evidence` when the run joined no slices for the language, `atom-failed`
 * when slices left by an earlier run were joined and the evidence may be
 * stale, for example `npm:no-evidence`.
 */
const ATOM_EVIDENCE_STATUS_PROPERTY = "cdx:evinx:evidenceStatus";

/**
 * Record which languages an atom failure left without evidence, or with
 * slices an earlier run left behind. The entries land on the subject
 * component when the BOM has one, and on metadata.properties otherwise, so a
 * manifest-only package without a subject is still marked; the entries of
 * the current run replace any earlier ones in both places, so a run over an
 * enriched BOM does not keep a failure the new run did not have, and a run
 * with no failure removes them all.
 *
 * @param {Object} bomJson The BOM the evidence was folded into
 * @param {Object} atomFailures Language to enumerated status, from analyzeProject
 */
function recordAtomFailedLanguages(bomJson, atomFailures = {}) {
  const failures = Object.entries(atomFailures);
  const metadata = bomJson?.metadata;
  const component = metadata?.component;
  const statusEntries = [
    ...(component?.properties || []),
    ...(metadata?.properties || []),
  ].some((prop) => prop.name === ATOM_EVIDENCE_STATUS_PROPERTY);
  if (!failures.length && !statusEntries) {
    return;
  }
  const toProperty = ([language, status]) => ({
    name: ATOM_EVIDENCE_STATUS_PROPERTY,
    value: `${language}:${status}`,
  });
  // Stale entries in the place this run does not write to go too, so a run
  // over a BOM that was enriched before never keeps an old failure beside
  // the new one.
  if (
    metadata?.properties?.some(
      (prop) => prop.name === ATOM_EVIDENCE_STATUS_PROPERTY,
    )
  ) {
    metadata.properties = metadata.properties.filter(
      (prop) => prop.name !== ATOM_EVIDENCE_STATUS_PROPERTY,
    );
    if (!metadata.properties.length) {
      delete metadata.properties;
    }
  }
  if (component) {
    component.properties = [
      ...(component.properties || []).filter(
        (prop) => prop.name !== ATOM_EVIDENCE_STATUS_PROPERTY,
      ),
      ...failures.map(toProperty),
    ];
    return;
  }
  bomJson.metadata ??= {};
  bomJson.metadata.properties = [
    ...(bomJson.metadata.properties || []).filter(
      (prop) => prop.name !== ATOM_EVIDENCE_STATUS_PROPERTY,
    ),
    ...failures.map(toProperty),
  ];
}

/**
 * Function to analyze the project
 *
 * @param {Object} dbObjMap DB and model instances
 * @param {Object} options Command line options
 */
export async function analyzeProject(dbObjMap, options) {
  const dirPath = options._[0] || ".";
  const languages = Array.isArray(options.language)
    ? options.language
    : options.language
      ? [options.language]
      : [];
  let language = languages[0];
  // cdxgen --evidence forwards the raw project type, so -t sbt, -t mill and
  // -t scala3 must be normalized once to behave like -l scala everywhere.
  if (PROJECT_TYPE_ALIASES.scala.includes(language)) {
    language = "scala";
  }
  // The atom database and the slices are per language, and every analyzer
  // joins its evidence onto one BOM pass, so a run analyses its first
  // language only. Saying which languages are left out keeps a
  // `cbom -t js,python` run from passing for a complete one.
  if (languages.length > 1) {
    console.warn(
      `The evidence analysis runs for one language per invocation: analysing ${language} and skipping ${languages
        .slice(1)
        .join(", ")}. Run cdxgen once per language to analyse the rest.`,
    );
  }
  let usageSlice;
  let dataFlowSlice;
  let reachablesSlice;
  let semanticsSlice;
  let usagesSlicesFile;
  let dataFlowSlicesFile;
  let reachablesSlicesFile;
  let semanticsSlicesFile;
  let dataFlowFrames = {};
  const gemNamesFrom = {};
  // Installed composer class files, read on first use by both slices
  const classResolver =
    language === "php" ? createComposerClassResolver(dirPath) : undefined;
  // Keyed by service ids taken from the analyzer reports, so it has no prototype
  let servicesMap = Object.create(null);
  let retMap = {};
  let userDefinedTypesMap = {};
  // Languages whose atom run failed, and the languages that had a slices
  // file when their slice creation returned: a failed atom beside a slices
  // file left by an earlier run means evidence was joined, but it may not
  // reflect the current sources. The run summary and the BOM record the
  // per-language status.
  const atomFailedLanguages = new Set();
  const languagesWithSlices = new Set();
  const bomFile = options.input;
  const { bomJson } = loadEvinseInputBom(options);
  const components = bomJson.components || [];
  let cryptoComponents = [];
  let aiComponents = [];
  let cryptoGeneratePurls = {};
  let cryptoEntryFunctions;
  let openapiSpecFile;
  // Load any existing purl-location information from the sbom.
  // For eg: cdxgen populates this information for javascript projects
  let { purlLocationMap, purlImportsMap, purlSymbolMap } = initFromSbom(
    components,
    language,
  );
  // purls whose input occurrences all belong to another installed version
  let clearedOccurrencePurls = new Set();
  // The places the input BOM's own import evidence gives each npm version,
  // before any slice adds to them: they say which version a file uses.
  const seededJsLocationMap = JS_LANGUAGES.includes(language)
    ? Object.fromEntries(
        Object.entries(purlLocationMap).map(([purl, keys]) => [
          purl,
          new Set(keys),
        ]),
      )
    : {};

  if (isGolemGoLanguage(language)) {
    const golemReport = await evidenceStep(
      options,
      {
        id: "analyse",
        name: "Analysing with golem",
        outcome: (report) =>
          report && Object.keys(report).length ? "ok" : "empty",
      },
      () => analyzeGolemProject(dirPath, options),
    );
    servicesMap = collectGoServices(golemReport, dirPath, options, servicesMap);
    if (golemReport && Object.keys(golemReport).length) {
      const golemEvidence = collectGolemEvidence(
        golemReport,
        [bomJson.metadata?.component, ...components],
        { projectPurl: bomJson.metadata?.component?.purl },
      );
      return {
        purlLocationMap: golemEvidence.purlLocationMap,
        dataFlowFrames: golemEvidence.dataFlowFrames,
        componentPropertiesMap: golemEvidence.componentPropertiesMap,
        metadataProperties: golemEvidence.metadataProperties,
        cryptoComponents: golemEvidence.cryptoComponents,
        cryptoGeneratePurls: golemEvidence.cryptoGeneratePurls,
        memorySafety: {
          golem: memorySafetyArtefacts(
            readMemorySafetyFindings(golemReport, "golem"),
            golemReport.options?.directory || golemReport.runtime?.workingDir,
          ),
        },
        servicesMap,
        userDefinedTypesMap,
        purlSymbolMap,
      };
    }
    return {
      purlLocationMap,
      servicesMap,
      dataFlowFrames,
      userDefinedTypesMap,
      purlSymbolMap,
    };
  }

  if (isRusiRustLanguage(language)) {
    const rusiReport = await evidenceStep(
      options,
      {
        id: "analyse",
        name: "Analysing with rusi",
        outcome: (report) =>
          report && Object.keys(report).length ? "ok" : "empty",
      },
      () => analyzeRusiProject(dirPath, options),
    );
    if (rusiReport && Object.keys(rusiReport).length) {
      const rusiEvidence = collectRusiEvidence(
        rusiReport,
        [bomJson.metadata?.component, ...components],
        bomJson.dependencies,
        { projectPurl: bomJson.metadata?.component?.purl },
      );
      return {
        purlLocationMap: rusiEvidence.purlLocationMap,
        dataFlowFrames: rusiEvidence.dataFlowFrames,
        componentPropertiesMap: rusiEvidence.componentPropertiesMap,
        metadataProperties: rusiEvidence.metadataProperties,
        cryptoComponents: rusiEvidence.cryptoComponents,
        cryptoGeneratePurls: rusiEvidence.cryptoGeneratePurls,
        memorySafety: {
          rusi: memorySafetyArtefacts(
            readMemorySafetyFindings(rusiReport, "rusi"),
            resolveCargoProjectDir(
              resolvePluginSourceDir(dirPath, ["Cargo.toml"]),
              options,
            ),
          ),
        },
        servicesMap,
        userDefinedTypesMap,
        purlSymbolMap,
      };
    }
    return {
      purlLocationMap,
      servicesMap,
      dataFlowFrames,
      userDefinedTypesMap,
      purlSymbolMap,
    };
  }

  if (isKosiKotlinLanguage(language)) {
    const kosiReports = await evidenceStep(
      options,
      {
        id: "analyse",
        name: "Analysing with kosi",
        outcome: (report) =>
          report?.report && Object.keys(report?.report).length ? "ok" : "empty",
      },
      () => analyzeKosiProject(dirPath, options),
    );
    if (kosiReports?.report && Object.keys(kosiReports.report).length) {
      // The workspace component: cdxgen's Kotlin BOM carries no project
      // component, so every workspace-anchored slice (reachability, the
      // app's own flows) would have nothing to attach to. createEvinseFile
      // re-reads the BOM from disk, so the candidate rides the artefacts
      // instead of a mutation here — applied when the BOM lacks a project
      // component OR carries one with no purl: every kosi evidence join is
      // keyed by purl, so a purl-less component anchors nothing and is, for
      // this purpose, no anchor at all (found on the sample app: Gradle
      // identity with empty group and version "latest" emits no purl, and
      // the reachableFromRoots/cryptoFlow evidence silently attached to
      // nothing while the dependency-joined kinds landed).
      const metadataComponentHasPurl = Boolean(
        bomJson.metadata?.component?.purl,
      );
      let workspaceComponent;
      if (!metadataComponentHasPurl) {
        // kosi's modules[] holds the project's OWN Gradle/Maven modules
        // (dependencies never appear there), so the project component is
        // its root: the shortest modulePath, ties broken by name so the
        // choice is deterministic. `workspaceMember` is not the selector —
        // it is a String naming the owning workspace member in kosi's
        // schema, empty for a single-module build and then omitted from the
        // JSON entirely, so testing it against `undefined` picked nothing
        // on exactly the single-module projects this fallback exists for.
        const workspaceModule = (kosiReports.report.modules || [])
          .filter((candidate) => candidate?.purl)
          .sort(
            (a, b) =>
              (a.modulePath || "").length - (b.modulePath || "").length ||
              compareCodeUnits(a.name, b.name),
          )[0];
        if (workspaceModule?.purl) {
          workspaceComponent = kosiWorkspaceComponent(workspaceModule);
        }
      }
      const analysisComponents = [
        bomJson.metadata?.component,
        workspaceComponent,
        ...components,
      ].filter(Boolean);
      const projectPurl =
        bomJson.metadata?.component?.purl || workspaceComponent?.purl;
      const kosiEvidence = collectKosiEvidence(
        kosiReports.report,
        analysisComponents,
        { projectPurl },
      );
      mergeKosiEvidence(
        kosiEvidence,
        collectKosiEvidence(
          kosiReports.reachableReport || {},
          analysisComponents,
          { projectPurl },
        ),
      );
      servicesMap = collectKosiServices(kosiReports.report, servicesMap);
      // The INBOUND surface: the routes the app serves, with the
      // authentication kosi found declared on them.
      servicesMap = collectKosiApiEndpoints(kosiReports.report, servicesMap);
      return {
        purlLocationMap: kosiEvidence.purlLocationMap,
        dataFlowFrames: kosiEvidence.dataFlowFrames,
        componentPropertiesMap: kosiEvidence.componentPropertiesMap,
        metadataProperties: kosiEvidence.metadataProperties,
        cryptoComponents: kosiEvidence.cryptoComponents,
        cryptoGeneratePurls: kosiEvidence.cryptoGeneratePurls,
        memorySafety: {
          // Both passes detect the same sites; the writer deduplicates on
          // the fingerprint, so the reachable pass's copy of a finding adds
          // nothing.
          kosi: memorySafetyArtefacts(
            [
              ...readMemorySafetyFindings(kosiReports.report, "kosi"),
              ...readMemorySafetyFindings(
                kosiReports.reachableReport || {},
                "kosi",
              ),
            ],
            kosiReports.report.runtime?.workingDirectory,
          ),
        },
        servicesMap,
        userDefinedTypesMap,
        workspaceComponent,
        purlSymbolMap,
      };
    }
    return {
      purlLocationMap,
      servicesMap,
      dataFlowFrames,
      userDefinedTypesMap,
      purlSymbolMap,
    };
  }

  if (isScalasemLanguage(language)) {
    return evidenceStep(
      options,
      { id: "analyse", name: "Analysing with scalasem" },
      () =>
        analyzeScalaEvidenceProject(
          language,
          dirPath,
          options,
          bomJson,
          components,
          purlLocationMap,
          purlImportsMap,
          dbObjMap,
        ),
    );
  }

  if (isDosaiDotnetLanguage(language)) {
    if (options.profile === "research") {
      options.withDataFlow = true;
      options.includeCrypto = true;
    }
    let needsUsagesRun = true;
    if (
      options.usagesSlicesFile &&
      usableSlicesFile(options.usagesSlicesFile)
    ) {
      usageSlice = readDosaiMethodsReport(options.usagesSlicesFile);
      usagesSlicesFile = options.usagesSlicesFile;
      needsUsagesRun = false;
      // A user-supplied usages slice is used as given. When it was written
      // with --sections and left out a section cdxgen reads, the evidence
      // lacks that input; persistDosaiSemanticsReport reports separately
      // that the persisted report is partial.
      const missingInputs = dosaiSectionsCdxgenReads(
        dosaiOmittedSections(usageSlice),
      );
      if (missingInputs.length) {
        recordDegradation("dosai.usages.trimmed-report", {
          ecosystem: "csharp",
          tool: "dosai",
          impact: "components",
          command: `usages ${usagesSlicesFile}`,
          detail: `The supplied dosai methods report was written without sections cdxgen reads: ${missingInputs.join(", ")}. The evidence from those sections is missing. Run dosai methods without --sections, or with every section cdxgen reads.`,
        });
      }
    } else if (usableSlicesFile(options.depsSlicesFile)) {
      // createCsharpBom already ran dosai methods on this tree for --deep runs
      // and wrote the deps slice. For dosai, that output IS the usages slice,
      // so reuse it instead of invoking dosai a second time - unless it was
      // written with --sections (a --deep run that performs no evidence
      // analysis trims it): evinse persists this file as the full native
      // report, so it must not build on a trimmed one and dosai runs again.
      const omittedSections = dosaiReportFileOmittedSections(
        options.depsSlicesFile,
      );
      if (omittedSections.length) {
        if (DEBUG_MODE) {
          console.log(
            `The dosai deps slices file "${options.depsSlicesFile}" omits sections (${omittedSections.join(", ")}); running dosai for the full usages report.`,
          );
        }
      } else if (
        !dosaiSlicesFileIsFresh(options.depsSlicesFile, dirPath, options)
      ) {
        // A slice older than the sources it describes holds the occurrences
        // of the sources as they were when it was written, so reusing it
        // keeps occurrences of call sites that no longer exist (issue 4675).
        if (DEBUG_MODE) {
          console.log(
            `The dosai deps slices file "${options.depsSlicesFile}" is older than the sources it describes; running dosai for a fresh usages report.`,
          );
        }
      } else {
        if (DEBUG_MODE) {
          console.log(
            `Reusing the dosai deps slices file "${options.depsSlicesFile}" for the usages analysis.`,
          );
        }
        usageSlice = readDosaiMethodsReport(options.depsSlicesFile);
        usagesSlicesFile = options.depsSlicesFile;
        needsUsagesRun = false;
      }
    }
    if (needsUsagesRun) {
      retMap = await createSlice(language, dirPath, "usages", options);
      if (retMap?.slicesFile && safeExistsSync(retMap.slicesFile)) {
        usageSlice = readDosaiMethodsReport(retMap.slicesFile);
        usagesSlicesFile = retMap.slicesFile;
      }
    }
    if (usageSlice && Object.keys(usageSlice).length) {
      // dosai locations are relative to the analyzed directory; a package the
      // BOM holds in several versions is matched by the project of the file.
      let reportBytes;
      try {
        reportBytes = fs.statSync(usagesSlicesFile).size;
      } catch (_err) {
        reportBytes = 0;
      }
      const dosaiEvidence = collectDosaiPurlEvidence(usageSlice, components, {
        srcPath: resolve(dirPath),
        reportBytes,
        reportFile: usagesSlicesFile,
      });
      // Confidence/evidence facts ride along as properties so an unbuilt tree (Low
      // confidence, unresolved evidence) stays distinguishable from an only-imported
      // package in the emitted BOM.
      applyDosaiReachabilityEvidence(usageSlice, components, {
        srcPath: resolve(dirPath),
      });
      for (const [purl, locations] of Object.entries(
        dosaiEvidence.purlLocationMap,
      )) {
        purlLocationMap[purl] ??= new Set();
        for (const location of locations) {
          purlLocationMap[purl].add(location);
        }
      }
      // Rich Services[] inventory first (bom-refs, trust zones, data); endpoint
      // derivation fills any services the providers did not emit.
      // AI components must be carried out of analyzeProject explicitly. Mutating the local
      // `components` array here had no effect: the return below omits it and createEvinseFile
      // re-reads the BOM from disk, so the whole AI-BOM contribution was silently discarded.
      collectDosaiAiComponents(usageSlice, aiComponents);
      servicesMap = collectDosaiServiceComponents(usageSlice, servicesMap);
      servicesMap = collectDosaiServicesFromMethods(usageSlice, servicesMap);
      userDefinedTypesMap = {};
    }
    if (options.withDataFlow) {
      if (
        options.dataFlowSlicesFile &&
        safeExistsSync(options.dataFlowSlicesFile)
      ) {
        dataFlowSlicesFile = options.dataFlowSlicesFile;
        dataFlowSlice = readDosaiDataFlowReport(options.dataFlowSlicesFile);
      } else {
        retMap = await createSlice(language, dirPath, "data-flow", options);
        if (retMap?.slicesFile && safeExistsSync(retMap.slicesFile)) {
          dataFlowSlicesFile = retMap.slicesFile;
          dataFlowSlice = readDosaiDataFlowReport(retMap.slicesFile);
        }
      }
      if (dataFlowSlice && Object.keys(dataFlowSlice).length) {
        dataFlowFrames = collectDosaiDataFlowFrames(dataFlowSlice, components, {
          srcPath: resolve(dirPath),
        });
      }
    }
    if (options.includeCrypto) {
      ({ components: cryptoComponents } = await collectDosaiCryptoComponents(
        dirPath,
        // The call graph of the methods report, for the call stacks.
        { ...options, dosaiMethodsReport: usageSlice },
      ));
    }
    // Persist the combined native dosai report (methods + dataflows) to the
    // semantics-slices path when one was provided (--semantics-slices-file).
    // Mirrors analyzeRusiProject/analyzeGolemProject on feat/rusi-persist-report:
    // dotnet does not otherwise use the semantics slice (atom is never run for
    // dotnet), so the path is free to carry the full native dosai report that
    // downstream tools (depscan) consume as the source of truth. Only the full
    // native report is persisted; the existing SBOM evidence projection below
    // is unchanged.
    semanticsSlicesFile = persistDosaiSemanticsReport(
      options,
      usageSlice,
      dataFlowSlice,
    );
    return {
      usagesSlicesFile,
      dataFlowSlicesFile,
      semanticsSlicesFile,
      purlLocationMap,
      servicesMap,
      dataFlowFrames,
      tempDir: retMap?.tempDir,
      tempDirOwned: retMap?.tempDirOwned,
      userDefinedTypesMap,
      cryptoComponents,
      aiComponents,
      cryptoGeneratePurls,
      purlSymbolMap,
    };
  }
  // Do reachables first so that usages slicing can reuse the atom file
  // We need reachables slicing even when trying to infer crypto packages
  if (options.withReachables || options.includeCrypto) {
    if (
      options.reachablesSlicesFile &&
      usableSlicesFile(options.reachablesSlicesFile)
    ) {
      reachablesSlicesFile = options.reachablesSlicesFile;
      reachablesSlice = filterAtomSliceData(
        readReachablesSlices(options.reachablesSlicesFile),
        options,
      );
      languagesWithSlices.add(language);
    } else {
      retMap = await createSlice(language, dirPath, "reachables", options);
      if (retMap?.atomFailed) {
        atomFailedLanguages.add(language);
      }
      if (retMap?.slicesFile && safeExistsSync(retMap.slicesFile)) {
        languagesWithSlices.add(language);
        reachablesSlicesFile = retMap.slicesFile;
        reachablesSlice = filterAtomSliceData(
          readReachablesSlices(retMap.slicesFile),
          options,
        );
      }
    }
  }
  if (reachablesSlice && Object.keys(reachablesSlice).length) {
    const retMap = collectReachableFrames(language, reachablesSlice);
    dataFlowFrames = retMap.dataFlowFrames;
    cryptoComponents = retMap.cryptoComponents || [];
    aiComponents = retMap.aiComponents || [];
    cryptoGeneratePurls = retMap.cryptoGeneratePurls;
    cryptoEntryFunctions = retMap.cryptoEntryFunctions;
  }
  // TLS settings written in the code come from atom's crypto records, which it
  // writes beside the reachables slices even when it finds no flow.
  if (options.includeCrypto && reachablesSlicesFile) {
    const tls = collectAtomTlsCrypto(reachablesSlicesFile, dirPath);
    addCryptoComponents(cryptoComponents, tls.components);
    for (const [purl, refs] of Object.entries(tls.providesByPurl)) {
      cryptoGeneratePurls[purl] = new Set([
        ...(cryptoGeneratePurls[purl] || []),
        ...refs,
      ]);
    }
  }
  // Reuse existing usages slices
  let callsitesSlicesFile;
  let callsitesSlice;
  // A callsites file the user gave is read whenever it exists: the slices are
  // small (a few records are a few hundred bytes), so the larger floor the
  // usages file needs to prove it is not a truncated write would reject real
  // slices here. atom 4 writes the file through a temporary sibling, so a
  // half-written file does not reach this path.
  const reuseCallsitesFile =
    options.callsitesSlicesFile && safeExistsSync(options.callsitesSlicesFile);
  if (options.usagesSlicesFile && usableSlicesFile(options.usagesSlicesFile)) {
    usageSlice = filterAtomSliceData(
      readSlicesFile(options.usagesSlicesFile, "usages"),
      options,
    );
    usagesSlicesFile = options.usagesSlicesFile;
    languagesWithSlices.add(language);
    if (reuseCallsitesFile) {
      callsitesSlicesFile = options.callsitesSlicesFile;
      callsitesSlice = readSlicesFile(callsitesSlicesFile, "callsites");
    }
  } else {
    // Generate our own slices. The usages run writes the callsites slice from
    // the same atom build, so one atom start serves both.
    retMap = await createSlice(language, dirPath, "usages", options);
    if (retMap?.atomFailed) {
      atomFailedLanguages.add(language);
    }
    if (retMap?.slicesFile && safeExistsSync(retMap.slicesFile)) {
      languagesWithSlices.add(language);
      usageSlice = filterAtomSliceData(
        readSlicesFile(retMap.slicesFile, "usages"),
        options,
      );
      usagesSlicesFile = retMap.slicesFile;
    }
    if (reuseCallsitesFile) {
      callsitesSlicesFile = options.callsitesSlicesFile;
      callsitesSlice = readSlicesFile(callsitesSlicesFile, "callsites");
      languagesWithSlices.add(language);
    } else if (
      retMap?.callsitesSlicesFile &&
      safeExistsSync(retMap.callsitesSlicesFile)
    ) {
      callsitesSlicesFile = retMap.callsitesSlicesFile;
      callsitesSlice = readSlicesFile(callsitesSlicesFile, "callsites");
    }
    if (retMap?.semanticsSlicesFile) {
      options.semanticsSlicesFile = retMap.semanticsSlicesFile;
      semanticsSlicesFile = retMap.semanticsSlicesFile;
      if (DEBUG_MODE) {
        console.log(
          `Reusing the generated semantics slices file "${semanticsSlicesFile}".`,
        );
      }
    }
    if (retMap.openapiSpecFile) {
      // Retain any generated openapi spec file
      openapiSpecFile = retMap.openapiSpecFile;
    }
  }
  if (options.includeCrypto && PROJECT_TYPE_ALIASES.py.includes(language)) {
    cryptoGeneratePurls ??= {};
    addPythonUsageCrypto(
      usageSlice,
      cryptoComponents,
      cryptoGeneratePurls,
      purlImportsMap,
    );
  }
  attachAtomExposure(cryptoComponents, cryptoEntryFunctions, usageSlice);
  // Support for semantics slicing
  if (PROJECT_TYPE_ALIASES.swift.includes(language)) {
    // Reuse existing semantics slices for swift
    const reusableSlice = loadReusableSemanticsSlice(
      language,
      options.semanticsSlicesFile,
      bomFile,
      dirPath,
    );
    if (reusableSlice) {
      semanticsSlice = reusableSlice;
      semanticsSlicesFile = options.semanticsSlicesFile;
    } else {
      // Generate our own slices for swift
      retMap = await createSlice(language, dirPath, "semantics", options);
      if (retMap?.slicesFile && safeExistsSync(retMap.slicesFile)) {
        semanticsSlice = readSlicesFile(retMap.slicesFile, "semantics");
        semanticsSlicesFile = retMap.slicesFile;
      }
    }
  }
  let cIncludeLocations = new Map();
  // A C/C++ include names the file it resolved to and the functions the
  // including file calls from it (atom 4 and later): those functions are the
  // usages of the component that provides the file
  if (
    ["c", "cpp", "c++"].includes(language) &&
    usageSlice &&
    Object.keys(usageSlice).length
  ) {
    const attributed = attributeCIncludes(
      usageSlice,
      components,
      dirPath,
      options,
    );
    for (const [purl, names] of attributed.symbols) {
      purlImportsMap[purl] = Array.from(
        new Set([...(purlImportsMap[purl] || []), ...names]),
      );
    }
    cIncludeLocations = attributed.locations;
  }
  // Parse usage slices
  if (usageSlice && Object.keys(usageSlice).length) {
    const retMap = await parseObjectSlices(
      language,
      usageSlice,
      dbObjMap,
      servicesMap,
      purlLocationMap,
      purlImportsMap,
      openapiSpecFile,
      classResolver,
    );
    purlLocationMap = retMap.purlLocationMap;
    servicesMap = retMap.servicesMap;
    userDefinedTypesMap = retMap.userDefinedTypesMap;
  }
  // Parse the callsites slice: one record per external use site, each record's
  // own (file, line, column) is an occurrence of the component providing the
  // module. The usages slice above still provides services and endpoints.
  if (callsitesSlice?.callsites?.length) {
    callsitesSlice = filterAtomSliceData(callsitesSlice, options);
    await attributeCallsites(
      callsitesSlice,
      language,
      components,
      purlImportsMap,
      purlLocationMap,
      purlSymbolMap,
      dbObjMap,
      dirPath,
      options,
      { userDefinedTypesMap, gemNamesFrom },
    );
  }
  // A slice record names a package, not a version: keep each occurrence on
  // the installed version its file uses.
  if (JS_LANGUAGES.includes(language)) {
    clearedOccurrencePurls = keepResolvedNpmVersions(
      purlLocationMap,
      purlSymbolMap,
      seededJsLocationMap,
      bomJson,
    );
  }
  // A component whose calls the slices do not show (code inside the project,
  // such as a vendored library) is still used where its header is included
  for (const [purl, includeLocations] of cIncludeLocations) {
    if (!purlLocationMap[purl]?.size) {
      purlLocationMap[purl] = new Set(includeLocations);
    }
  }
  // Parse the semantics slices for swift
  if (semanticsSlice && Object.keys(semanticsSlice).length) {
    // Identify the purl locations
    const retMap = parseSemanticSlices(
      language,
      components,
      semanticsSlice,
      dirPath,
    );
    // The usages step may already have locations for a purl; the semantics
    // pass adds its own rather than replacing them.
    for (const [apurl, locations] of Object.entries(
      retMap.purlLocationMap || {},
    )) {
      purlLocationMap[apurl] ??= new Set();
      for (const alocation of locations) {
        purlLocationMap[apurl].add(alocation);
      }
    }
    addCryptoComponents(cryptoComponents, retMap.cryptoComponents);
  }
  // A user-supplied OpenAPI spec must yield services even when the usages
  // slice is empty.
  if (
    openapiSpecFile &&
    safeExistsSync(openapiSpecFile) &&
    !Object.keys(servicesMap).length
  ) {
    detectServicesFromOpenAPI(language, openapiSpecFile, servicesMap);
  }
  if (options.withDataFlow) {
    if (
      options.dataFlowSlicesFile &&
      safeExistsSync(options.dataFlowSlicesFile)
    ) {
      dataFlowSlicesFile = options.dataFlowSlicesFile;
      dataFlowSlice = filterAtomSliceData(
        readSlicesFile(options.dataFlowSlicesFile, "data-flow"),
        options,
      );
      languagesWithSlices.add(language);
    } else if (!PROJECT_TYPE_ALIASES.scala.includes(language)) {
      retMap = await createSlice(language, dirPath, "data-flow", options);
      if (retMap?.atomFailed) {
        atomFailedLanguages.add(language);
      }
      if (retMap?.slicesFile && safeExistsSync(retMap.slicesFile)) {
        languagesWithSlices.add(language);
        dataFlowSlicesFile = retMap.slicesFile;
        dataFlowSlice = filterAtomSliceData(
          readSlicesFile(retMap.slicesFile, "data-flow"),
          options,
        );
      }
    }
  }
  if (dataFlowSlice && Object.keys(dataFlowSlice).length) {
    dataFlowFrames = await collectDataFlowFrames(
      language,
      userDefinedTypesMap,
      dataFlowSlice,
      dbObjMap,
      purlLocationMap,
      purlImportsMap,
      classResolver,
    );
    attachSensitiveDataClassifications(
      servicesMap,
      collectSensitiveDataClassifications(dataFlowSlice),
    );
  }
  return {
    atomFile: retMap?.atomFile,
    usagesSlicesFile,
    callsitesSlicesFile,
    dataFlowSlicesFile,
    reachablesSlicesFile,
    semanticsSlicesFile,
    purlLocationMap,
    purlSymbolMap,
    gemNamesFrom,
    clearedOccurrencePurls,
    servicesMap,
    dataFlowFrames,
    tempDir: retMap?.tempDir,
    tempDirOwned: retMap?.tempDirOwned,
    userDefinedTypesMap,
    cryptoComponents,
    aiComponents,
    cryptoGeneratePurls,
    openapiSpecFile,
    // What the JavaScript call stacks of crypto assets are read from.
    jsCryptoSlices:
      options.includeCrypto && JS_LANGUAGES.includes(language)
        ? {
            reachables: reachablesSlice,
            usageSlice,
            callsitesSlice,
            base: resolve(dirPath),
          }
        : undefined,
    atomFailures: Object.fromEntries(
      [...atomFailedLanguages].map((failed) => [
        failed,
        languagesWithSlices.has(failed) ? "atom-failed" : "no-evidence",
      ]),
    ),
  };
}

/**
 * Build the lookup of the BOM component an include attribution target stands
 * for: a component naming its location (`cdx:vendored:path`,
 * `cdx:cmake:sourceDir`), an operating-system package, a vcpkg port or a Conan
 * package. Every include looks its package up, so the components are indexed
 * once: the first one of each purl, of each name, and of each purl type and
 * name.
 *
 * @param {Object[]} withPurl Components of the input BOM that have a purl
 * @returns {(a: Object) => (Object|undefined)} Resolver from an attribution
 *   target of `createIncludeAttributor` to its component
 */
function createIncludeTargetResolver(withPurl) {
  const firstByPurl = new Map();
  const firstByName = new Map();
  const firstByTypeAndName = new Map();
  const remember = (index, key, component) => {
    if (!index.has(key)) {
      index.set(key, component);
    }
  };
  for (const c of withPurl) {
    remember(firstByPurl, c.purl, c);
    if (typeof c.name !== "string") {
      continue;
    }
    const name = c.name.toLowerCase();
    remember(firstByName, name, c);
    const typeEnd = typeof c.purl === "string" ? c.purl.indexOf("/") : -1;
    if (typeEnd >= 0) {
      // keyed the way the purl spells it: `pkg:<type>/<name>`
      remember(firstByTypeAndName, `${c.purl.slice(0, typeEnd + 1)}${name}`, c);
    }
  }
  const byName = (name, purlType) =>
    purlType
      ? firstByTypeAndName.get(`pkg:${purlType}/${`${name}`.toLowerCase()}`)
      : firstByName.get(`${name}`.toLowerCase());
  return (target) => {
    if (target?.kind === "component") {
      return target.component;
    }
    if (target?.kind === "os") {
      return (
        firstByPurl.get(target.pkgInfo.purl) || byName(target.pkgInfo.name)
      );
    }
    if (target?.kind === "vcpkg") {
      return byName(target.port);
    }
    if (target?.kind === "conan") {
      return byName(target.name, "conan") || byName(target.name);
    }
    return undefined;
  };
}

/**
 * Attribute the include slices of a C/C++ usages report to the BOM
 * components that provide the files they resolved to: each header's imported
 * symbols (the functions the including file calls that it declares), and the
 * include directive's location. Reports from atom releases that do not name
 * the resolved file attribute nothing.
 *
 * @param {Object} usageSlice Parsed usages report
 * @param {Object[]} components Components of the input BOM
 * @param {string} dirPath Source directory
 * @param {Object} options CLI options
 * @returns {{symbols: Map<string, Set<string>>, locations: Map<string, Set<string>>}}
 *   Imported symbols and include locations (`file#line`) by purl
 */
export function attributeCIncludes(
  usageSlice,
  components,
  dirPath,
  options = {},
) {
  const symbols = new Map();
  const locations = new Map();
  const includes = [...parseCIncludeSlices(usageSlice)].filter(
    ([, e]) => e.paths.size && e.symbols.size,
  );
  if (!includes.length || !components?.length) {
    return { symbols, locations };
  }
  const attribute = createIncludeAttributor({
    src: dirPath,
    components,
    buildDirs: cmakeBuildDirCandidates(dirPath, options),
  });
  const componentForTarget = createIncludeTargetResolver(
    components.filter((c) => c?.purl),
  );
  const purlByHeader = new Map();
  for (const [header, entry] of includes) {
    const component = componentForTarget(attribute(entry.paths));
    if (!component?.purl) {
      continue;
    }
    purlByHeader.set(header, component.purl);
    const known = symbols.get(component.purl) || new Set();
    for (const symbol of entry.symbols) {
      known.add(symbol);
    }
    symbols.set(component.purl, known);
  }
  // the directives that include an attributed header and use it
  for (const slice of usageSlice?.objectSlices || []) {
    const purl = purlByHeader.get(slice?.fullName);
    if (
      !purl ||
      !`${slice.code || ""}`.startsWith("#include") ||
      !slice.fileName ||
      !slice.importedSymbols?.length
    ) {
      continue;
    }
    const known = locations.get(purl) || new Set();
    known.add(occurrenceLocationKey(slice.fileName, slice.lineNumber));
    locations.set(purl, known);
  }
  return { symbols, locations };
}

/**
 * Seed the C/C++ imports from the include slices of a usages report (see
 * `attributeCIncludes`).
 *
 * @param {Object} usageSlice Parsed usages report
 * @param {Object[]} components Components of the input BOM
 * @param {string} dirPath Source directory
 * @param {Object} purlImportsMap Imports by purl, extended in place
 * @param {Object} options CLI options
 * @returns {Object} purlImportsMap
 */
export function seedCImportsFromIncludes(
  usageSlice,
  components,
  dirPath,
  purlImportsMap = {},
  options = {},
) {
  const { symbols } = attributeCIncludes(
    usageSlice,
    components,
    dirPath,
    options,
  );
  for (const [purl, names] of symbols) {
    purlImportsMap[purl] = Array.from(
      new Set([...(purlImportsMap[purl] || []), ...names]),
    );
  }
  return purlImportsMap;
}

/**
 * Parse atom object slices into usages, user-defined types, services, and purl-location evidence.
 *
 * Iterates over the `objectSlices` and `userDefinedTypes` of an atom usage slice,
 * delegating to {@link parseSliceUsages} to record purl locations and imports.
 * Services are detected first from an OpenAPI spec (when present) and then from
 * usage slices or user-defined types as fallbacks.
 *
 * @param {string} language Application language
 * @param {Object} usageSlice Parsed atom usage slice object
 * @param {Object} dbObjMap DB models handle containing Namespaces and Usages models
 * @param {Object} [servicesMap={}] Map populated with detected service definitions
 * @param {Object<string, Set>} [purlLocationMap={}] Map populated with purl -> source locations
 * @param {Object<string, string[]>} [purlImportsMap={}] Map populated with purl -> imported modules
 * @param {string} [openapiSpecFile=undefined] Optional path to an OpenAPI spec used for service detection
 * @returns {Promise<Object>} Map with `purlLocationMap`, `servicesMap`, and `userDefinedTypesMap`
 */
export async function parseObjectSlices(
  language,
  usageSlice,
  dbObjMap,
  servicesMap = {},
  purlLocationMap = {},
  purlImportsMap = {},
  openapiSpecFile = undefined,
  classResolver = undefined,
) {
  let openapiServicesMode = false;
  if (!usageSlice || !Object.keys(usageSlice).length) {
    return purlLocationMap;
  }
  // Prefer openapi for identifying services. What the spec yields does not
  // depend on the slice, so it is read once here and not once per slice.
  if (openapiSpecFile && safeExistsSync(openapiSpecFile)) {
    detectServicesFromOpenAPI(language, openapiSpecFile, servicesMap);
    if (servicesMap && Object.keys(servicesMap).length) {
      openapiServicesMode = true;
    }
  }
  const userDefinedTypesMap = {};
  (usageSlice.userDefinedTypes || []).forEach((ut) => {
    userDefinedTypesMap[ut.name] = true;
  });
  for (const slice of [
    ...(usageSlice.objectSlices || []),
    ...(usageSlice.userDefinedTypes || []),
  ]) {
    // Skip the library code typically without filename
    if (
      !slice.fileName?.trim().length ||
      slice.fileName === "<empty>" ||
      slice.fileName === "<unknown>"
    ) {
      continue;
    }
    await parseSliceUsages(
      language,
      userDefinedTypesMap,
      slice,
      dbObjMap,
      purlLocationMap,
      purlImportsMap,
      classResolver,
    );
    // Only identify services from usage slices as a fallback
    if (!openapiServicesMode) {
      detectServicesFromUsages(language, slice, servicesMap);
    }
  }
  // Only identify services from user defined types as a second fallback
  if (!openapiServicesMode) {
    detectServicesFromUDT(language, usageSlice.userDefinedTypes, servicesMap);
  }
  return {
    purlLocationMap,
    servicesMap,
    userDefinedTypesMap,
  };
}

/**
 * The implementation of this function is based on the logic proposed in the atom slices specification
 * https://github.com/AppThreat/atom/blob/main/specification/docs/slices.md#use
 *
 * @param {string} language Application language
 * @param {Object} userDefinedTypesMap User Defined types in the application
 * @param {Array} slice Usages array for each objectSlice
 * @param {Object} dbObjMap DB Models
 * @param {Object} purlLocationMap Object to track locations where purls are used
 * @param {Object} purlImportsMap Object to track package urls and their import aliases
 * @param {Function} [classResolver] composer class file lookup for php
 * @returns
 */
export async function parseSliceUsages(
  language,
  userDefinedTypesMap,
  slice,
  dbObjMap,
  purlLocationMap,
  purlImportsMap,
  classResolver,
) {
  const fileName = slice.fileName;
  const typesToLookup = new Set();
  // keyed by type names, which can be "constructor", "toString", ...: no prototype
  const lKeyOverrides = Object.create(null);
  // A user defined type has no usages; its fields' types are evidence at the fields' lines.
  const usages =
    slice.usages ||
    (slice.fields || [])
      .filter((f) => f?.typeFullName)
      .map((f) => ({ targetObj: f }));
  const isJs = JS_LANGUAGES.includes(language);
  // What should be the line number to use. slice.lineNumber would be quite coarse and could lead to reports such as
  // #1670. Line numbers under targetObj and definedBy is a safe bet for dynamic languages, but occassionally leads to
  // confusion when inter-procedural tracking works better than expected.
  let sliceLineNumber;
  if (["java", "jar"].includes(language)) {
    sliceLineNumber = slice.lineNumber;
  }
  // Annotations from usages
  if (slice.signature?.startsWith("@") && !usages.length) {
    typesToLookup.add(slice.fullName);
    addToOverrides(lKeyOverrides, slice.fullName, fileName, slice.lineNumber);
  }
  // PHP imports from usages
  if (slice.code?.startsWith("use") && !usages.length) {
    typesToLookup.add(slice.fullName);
    addToOverrides(lKeyOverrides, slice.fullName, fileName, slice.lineNumber);
  }
  for (const ausage of usages) {
    const ausageLine =
      sliceLineNumber ||
      ausage?.targetObj?.lineNumber ||
      ausage?.definedBy?.lineNumber;
    // JavaScript entries name the imported module they resolve to; attribute those by package
    // and keep the symbol-based matching below for entries without one.
    if (isJs) {
      attributeJsModules(ausage, fileName, purlImportsMap, purlLocationMap);
    }
    const viaSymbols = (o) => !(isJs && o?.module);
    // First capture the types in the targetObj and definedBy
    for (const atype of [
      ...(viaSymbols(ausage?.targetObj)
        ? [
            [ausage?.targetObj?.isExternal, ausage?.targetObj?.typeFullName],
            [ausage?.targetObj?.isExternal, ausage?.targetObj?.resolvedMethod],
          ]
        : []),
      ...(viaSymbols(ausage?.definedBy)
        ? [
            [ausage?.definedBy?.name?.includes("::"), ausage?.definedBy?.name],
            [ausage?.definedBy?.isExternal, ausage?.definedBy?.typeFullName],
            [ausage?.definedBy?.isExternal, ausage?.definedBy?.resolvedMethod],
          ]
        : []),
      ...(ausage?.fields || []).map((f) => [f?.isExternal, f?.typeFullName]),
    ]) {
      if (
        !atype[0] &&
        (!atype[1] || ["ANY", "(...)", "<empty>"].includes(atype[1]))
      ) {
        continue;
      }
      if (
        atype[0] !== false &&
        !isFilterableType(language, userDefinedTypesMap, atype[1])
      ) {
        if (!atype[1].includes("(") && !atype[1].includes(".py")) {
          typesToLookup.add(simplifyType(atype[1]));
          // Javascript and Ruby calls can be resolved to a precise line number only from the call nodes
          if (
            ["javascript", "js", "ts", "typescript", "ruby"].includes(
              language,
            ) &&
            ausageLine
          ) {
            if (language !== "ruby" && atype[1].includes(":")) {
              typesToLookup.add(
                simplifyType(atype[1].split("::")[0].replace(/:/g, "/")),
              );
            }
            addToOverrides(lKeyOverrides, atype[1], fileName, ausageLine);
          }
        }
        const maybeClassType = getClassTypeFromSignature(language, atype[1]);
        typesToLookup.add(maybeClassType);
        if (ausageLine) {
          addToOverrides(lKeyOverrides, maybeClassType, fileName, ausageLine);
        }
      }
    }
    // Now capture full method signatures from invokedCalls, argToCalls including the paramtypes
    for (const acall of []
      .concat(ausage?.invokedCalls || [])
      .concat(ausage?.argToCalls || [])
      .concat(ausage?.procedures || [])
      .filter(viaSymbols)) {
      if (
        acall.resolvedMethod?.startsWith("@") ||
        acall?.callName?.includes("::")
      ) {
        typesToLookup.add(acall.callName);
        if (acall.lineNumber) {
          addToOverrides(
            lKeyOverrides,
            acall.callName,
            fileName,
            acall.lineNumber,
          );
        }
      } else if (acall.isExternal === false) {
        continue;
      }
      if (
        !isFilterableType(language, userDefinedTypesMap, acall?.resolvedMethod)
      ) {
        if (
          !acall?.resolvedMethod.includes("(") &&
          !acall?.resolvedMethod.includes(".py")
        ) {
          typesToLookup.add(simplifyType(acall?.resolvedMethod));
          // Javascript calls can be resolved to a precise line number only from the call nodes
          if (acall.lineNumber) {
            addToOverrides(
              lKeyOverrides,
              acall?.resolvedMethod,
              fileName,
              acall.lineNumber,
            );
          }
        }
        const maybeClassType = getClassTypeFromSignature(
          language,
          acall?.resolvedMethod,
        );
        typesToLookup.add(maybeClassType);
        if (acall.lineNumber) {
          addToOverrides(
            lKeyOverrides,
            maybeClassType,
            fileName,
            acall.lineNumber,
          );
        }
      }
      for (const aparamType of acall?.paramTypes || []) {
        if (!isFilterableType(language, userDefinedTypesMap, aparamType)) {
          if (!aparamType.includes("(") && !aparamType.includes(".py")) {
            typesToLookup.add(simplifyType(aparamType));
            if (acall.lineNumber) {
              if (language !== "ruby" && aparamType.includes(":")) {
                typesToLookup.add(
                  simplifyType(aparamType.split("::")[0].replace(/:/g, "/")),
                );
              }
              addToOverrides(
                lKeyOverrides,
                aparamType,
                fileName,
                acall.lineNumber,
              );
            }
          }
          const maybeClassType = getClassTypeFromSignature(
            language,
            aparamType,
          );
          typesToLookup.add(maybeClassType);
          if (acall.lineNumber) {
            addToOverrides(
              lKeyOverrides,
              maybeClassType,
              fileName,
              acall.lineNumber,
            );
          }
        }
      }
    }
  }
  // A PHP class without a namespace is dropped above unless a component
  // declares it
  if (language === "php" && phpDeclaredNames(purlImportsMap)) {
    for (const [className, keys] of phpGlobalClassUses(usages, fileName)) {
      for (const apurl of phpGlobalClassPurls(
        className,
        purlImportsMap,
        userDefinedTypesMap,
        classResolver,
      )) {
        purlLocationMap[apurl] ??= new Set();
        addAllLocations(purlLocationMap[apurl], keys);
      }
    }
  }
  const importsIndex = purlImportsMap && indexImports(purlImportsMap);
  for (const atype of typesToLookup) {
    if (isFilterableType(language, userDefinedTypesMap, atype)) {
      continue;
    }
    if (importsIndex?.purlOrder.size) {
      // php, python and ruby match the longest import covering the type; the
      // others match the whole name
      const typePurls = ["php", "python", "ruby"].includes(language)
        ? purlsImportingPrefix(importsIndex, language, atype, classResolver)
        : purlsImporting(importsIndex, [atype]);
      for (const apurl of typePurls) {
        if (!purlLocationMap[apurl]) {
          purlLocationMap[apurl] = new Set();
        }
        addAllLocations(purlLocationMap[apurl], lKeyOverrides[atype]);
      }
    } else {
      // Check the namespaces db
      let nsHits = typePurlsCache[atype];
      if (!nsHits && ["java", "jar"].includes(language)) {
        nsHits = await findJarsByType(dbObjMap, atype);
      }
      if (nsHits?.length) {
        for (const ns of nsHits) {
          if (!purlLocationMap[ns.purl]) {
            purlLocationMap[ns.purl] = new Set();
          }
          addAllLocations(purlLocationMap[ns.purl], lKeyOverrides[atype]);
        }
        typePurlsCache[atype] = nsHits;
      } else {
        // Avoid persistent lookups
        typePurlsCache[atype] = [];
      }
    }
  }
}

/**
 * Method to parse semantic slice data. Currently supported for swift and scala languages.
 *
 * Swift slices created by cdxgen record, for every indexed source file, the
 * lines that reference each dependency module (`moduleReferences`); the module
 * of a reference is the declaring module recovered from the compiler-resolved
 * USR. Components are mapped to their package's modules through the
 * `packages` slice, so every occurrence is backed by a resolved reference.
 * Slices without `moduleReferences` (created by older cdxgen versions) fall
 * back to matching symbol names.
 *
 * A slice keys its files by their absolute path on the host that created it.
 * Occurrences name them relative to the project directory, like every other
 * evidence source, so that no path of the scanning machine reaches the BOM.
 *
 * @param {String} language Project language.
 * @param {Array} components Components from the input SBOM
 * @param {Object} semanticsSlice Semantic slice data
 * @param {String} [projectPath] Project directory, for slices that do not record their `projectPath`
 * @returns {Object} Parsed metadata
 */
export function parseSemanticSlices(
  _language,
  components,
  semanticsSlice,
  projectPath,
) {
  if (!components) {
    return undefined;
  }
  const fileIndexes = semanticsSlice?.fileIndexes || {};
  const projectDirs = swiftProjectDirs(
    semanticsSlice?.projectPath,
    projectPath,
  );
  const occurrenceFiles = new Map();
  for (const aswiftFile of Object.keys(fileIndexes)) {
    occurrenceFiles.set(
      aswiftFile,
      swiftOccurrenceFile(aswiftFile, projectDirs),
    );
  }
  const hasModuleReferences = Object.values(fileIndexes).some(
    (afileIndex) => afileIndex?.moduleReferences,
  );
  const purlLocationsSet = {};
  // A module belongs to one package, and a workspace resolves one version of
  // each package, so the references to a module are evidence for one
  // component. Components are matched by repository regardless of version,
  // so a further pin of the same repository (in the BOM order) gets none.
  const attributedModules = new Set();
  for (const comp of components) {
    // Local packages and the root application have no purl, so there is
    // nothing the evidence could be attached to downstream
    if (!comp?.purl) {
      continue;
    }
    const moduleNames = resolveSwiftComponentModules(comp, semanticsSlice);
    for (const amodule of moduleNames) {
      if (attributedModules.has(amodule)) {
        moduleNames.delete(amodule);
      } else {
        attributedModules.add(amodule);
      }
    }
    if (!moduleNames.size) {
      continue;
    }
    const locations = purlLocationsSet[comp.purl] || new Set();
    if (hasModuleReferences) {
      for (const [aswiftFile, afileIndex] of Object.entries(fileIndexes)) {
        for (const [amodule, lines] of Object.entries(
          afileIndex?.moduleReferences || {},
        )) {
          if (!moduleNames.has(amodule)) {
            continue;
          }
          for (const aline of lines) {
            locations.add(
              occurrenceLocationKey(occurrenceFiles.get(aswiftFile), aline),
            );
          }
        }
      }
    } else {
      for (const ahit of searchSymbolLocations(
        collectLegacySwiftSymbols(moduleNames, semanticsSlice),
        fileIndexes,
      )) {
        for (const aline of ahit.lineNumbers) {
          locations.add(
            occurrenceLocationKey(occurrenceFiles.get(ahit.file), aline),
          );
        }
      }
    }
    if (locations.size) {
      purlLocationsSet[comp.purl] = locations;
    }
  }
  const purlLocationMap = {};
  for (const apurl of Object.keys(purlLocationsSet)) {
    purlLocationMap[apurl] = Array.from(purlLocationsSet[apurl]).sort();
  }
  // CryptoKit and CommonCrypto uses resolve from the same slice (#4954):
  // the slice is the only Swift crypto evidence there is, so it is read
  // even when no BOM component carries a purl to attach locations to.
  const cryptoComponents = collectSwiftCryptoComponents(
    semanticsSlice,
    projectPath,
  );
  return { purlLocationMap, cryptoComponents };
}

/**
 * The spellings of the project directory a Swift semantics slice may name its
 * files under: the directory as given, and the directory with its symlinks
 * resolved, which is how `swift build` reports the sources of a project that
 * was scanned through a symlink (`/tmp` on macOS).
 *
 * @param {...String} dirs Candidate project directories
 * @returns {String[]} Absolute project directories
 */
function swiftProjectDirs(...dirs) {
  const projectDirs = new Set();
  for (const adir of dirs) {
    if (!adir || typeof adir !== "string") {
      continue;
    }
    const projectDir = resolve(adir);
    projectDirs.add(projectDir);
    try {
      projectDirs.add(fs.realpathSync(projectDir));
    } catch (_e) {
      // The slice may describe a directory of another host
    }
  }
  return Array.from(projectDirs);
}

/**
 * Name a file of a Swift semantics slice the way an occurrence records it:
 * relative to the project directory. An absolute path that is not below the
 * project gives way to the file name, as for dosai call sites.
 *
 * @param {String} file File path from the slice
 * @param {String[]} projectDirs Absolute project directories
 * @returns {String} Project-relative path, or the file name
 */
function swiftOccurrenceFile(file, projectDirs) {
  if (!path.isAbsolute(file)) {
    return file;
  }
  for (const projectDir of projectDirs) {
    const rel = path.relative(projectDir, file);
    if (
      rel &&
      rel !== ".." &&
      !rel.startsWith(`..${path.sep}`) &&
      !path.isAbsolute(rel)
    ) {
      return rel;
    }
  }
  return basename(file);
}

/**
 * Normalise a repository location or Swift purl into `host/owner/name`.
 *
 * @param {String} value Repository URL, scp-style git location, or swift purl
 * @returns {undefined|String} Lowercase `host/path` without scheme and `.git`
 */
function normalizeSwiftPackageLocation(value) {
  if (!value || typeof value !== "string") {
    return undefined;
  }
  let text = value.trim();
  if (text.startsWith("pkg:swift/")) {
    text = text.slice("pkg:swift/".length).split("?")[0].split("#")[0];
    const at = text.lastIndexOf("@");
    if (at > 0) {
      text = text.slice(0, at);
    }
    try {
      text = decodeURIComponent(text);
    } catch (_e) {
      // Keep the raw value
    }
  } else {
    text = text.split("?")[0].split("#")[0];
    const scheme = text.indexOf("://");
    if (scheme >= 0) {
      text = text.slice(scheme + 3);
      // Drop userinfo such as git@
      const slash = text.indexOf("/");
      const at = text.indexOf("@");
      if (at >= 0 && (slash < 0 || at < slash)) {
        text = text.slice(at + 1);
      }
    } else if (text.includes("@") && text.includes(":")) {
      // scp-style git@github.com:owner/name.git
      text = text.slice(text.indexOf("@") + 1).replace(":", "/");
    } else {
      return undefined;
    }
  }
  text = stripTrailingSlashes(text);
  if (text.endsWith(".git")) {
    text = text.slice(0, -4);
  }
  if (text.startsWith("www.")) {
    text = text.slice(4);
  }
  return text.toLowerCase() || undefined;
}

/**
 * Resolve the Swift module names that belong to a SBOM component.
 *
 * A component is named after its package repository or identity while the
 * semantic slices are keyed by module names. With the `packages` slice, a
 * package cloned from a repository matches the component whose purl names
 * the same repository, so a fork with the same name never inherits another
 * package's evidence; registry and local packages, which have no repository
 * URL, match by identity or name. Older slices only carry the
 * `packageModules` aliases (identity, package name, repository name), which
 * are matched against the component name and the `cdx:swift:packageName`
 * property, so that `swift-argument-parser` resolves to its `ArgumentParser`
 * module.
 *
 * @param {Object} comp SBOM component
 * @param {Object} semanticsSlice Semantic slice data
 * @returns {Set<string>} Module names associated with the component
 */
function resolveSwiftComponentModules(comp, semanticsSlice) {
  const moduleNames = new Set();
  if (!comp?.name) {
    return moduleNames;
  }
  const aliases = new Set(
    [comp.name, getPropertyValue(comp, "cdx:swift:packageName")]
      .filter(Boolean)
      .map((alias) => String(alias).toLowerCase()),
  );
  if (Array.isArray(semanticsSlice?.packages)) {
    const componentLocation = normalizeSwiftPackageLocation(comp.purl);
    for (const apkg of semanticsSlice.packages) {
      const packageLocation = normalizeSwiftPackageLocation(apkg?.location);
      const matches =
        packageLocation && componentLocation
          ? packageLocation === componentLocation
          : [apkg?.identity, apkg?.name].some(
              (alias) => alias && aliases.has(String(alias).toLowerCase()),
            );
      if (matches) {
        for (const amodule of apkg.modules || []) {
          moduleNames.add(amodule);
        }
      }
    }
    return moduleNames;
  }
  const packageModules = semanticsSlice?.packageModules || {};
  for (const alias of new Set([comp.name, ...aliases])) {
    if (Array.isArray(packageModules[alias])) {
      for (const amodule of packageModules[alias]) {
        moduleNames.add(amodule);
      }
    }
  }
  // Modules named after the package (Yams, SWXMLHash) still match
  if (!moduleNames.size) {
    moduleNames.add(comp.name);
  }
  return moduleNames;
}

function getPropertyValue(comp, propertyName) {
  for (const aproperty of comp?.properties || []) {
    if (aproperty?.name === propertyName) {
      return aproperty.value;
    }
  }
  return undefined;
}

/**
 * Collect the symbol names of a component's modules from slices that predate
 * `moduleReferences`, using the moduleInfos data and the coarser buildSymbols
 * derived from the build's output file maps.
 *
 * @param {Set<String>} moduleNames Module names of the component
 * @param {Object} semanticsSlice Semantic slice data
 * @returns {Object} `{ symbols, freeFunctions }` name sets
 */
function collectLegacySwiftSymbols(moduleNames, semanticsSlice) {
  const symbols = new Set();
  const freeFunctions = new Set();
  for (const moduleName of moduleNames) {
    for (const asym of semanticsSlice?.buildSymbols?.[moduleName] || []) {
      symbols.add(asym);
    }
    const moduleInfo = semanticsSlice?.moduleInfos?.[moduleName] || {};
    for (const asym of [
      ...(moduleInfo.classes || []),
      ...(moduleInfo.protocols || []),
      ...(moduleInfo.enums || []),
    ]) {
      symbols.add(asym);
    }
    for (const methods of [
      ...Object.values(moduleInfo.classMethods || {}),
      ...Object.values(moduleInfo.protocolMethods || {}),
    ]) {
      for (const asym of methods || []) {
        symbols.add(asym);
      }
    }
    for (const asym of moduleInfo.functions || []) {
      freeFunctions.add(asym);
    }
  }
  return { symbols, freeFunctions };
}

function searchSymbolLocations(componentSymbols, fileIndexes) {
  const searchHits = [];
  const { symbols, freeFunctions } = componentSymbols;
  for (const aswiftFile of Object.keys(fileIndexes || {})) {
    const symbolLocations = fileIndexes[aswiftFile]?.symbolLocations;
    if (!symbolLocations) {
      continue;
    }
    for (const asym of Object.keys(symbolLocations)) {
      // The index records free functions by their full selector
      // (`dump(object:canonical:...)`) while module interfaces give the base
      // name. Only top-level functions are matched by base name: members such
      // as `encode(to:)` exist in nearly every module
      const baseName = asym.includes("(") ? asym.split("(")[0] : undefined;
      if (symbols.has(asym) || (baseName && freeFunctions.has(baseName))) {
        searchHits.push({
          file: aswiftFile,
          symbol: asym,
          lineNumbers: symbolLocations[asym],
        });
      }
    }
  }
  return searchHits;
}

/**
 * Decide whether a type name should be ignored during slice analysis.
 *
 * Returns `true` for placeholder/builtin/unresolved names and for language
 * specific primitives and JDK/runtime packages. User-defined types recorded in
 * `userDefinedTypesMap` are also considered filterable.
 *
 * @param {string} language Application language
 * @param {Object<string, boolean>} userDefinedTypesMap Known user-defined type names
 * @param {string} typeFullName Full type name to test
 * @returns {boolean} `true` when the type should be filtered out
 */
export function isFilterableType(language, userDefinedTypesMap, typeFullName) {
  if (
    !typeFullName ||
    ["ANY", "UNKNOWN", "VOID", "IMPORT"].includes(typeFullName.toUpperCase())
  ) {
    return true;
  }
  for (const ab of [
    "<operator",
    "<unresolved",
    "<unknownFullName",
    "__builtin",
    "LAMBDA",
    "../",
  ]) {
    if (typeFullName.startsWith(ab)) {
      return true;
    }
  }
  if (language && ["java", "jar"].includes(language)) {
    if (
      !typeFullName.includes(".") ||
      typeFullName.startsWith("@") ||
      typeFullName.startsWith("java.") ||
      typeFullName.startsWith("sun.") ||
      typeFullName.startsWith("jdk.") ||
      typeFullName.startsWith("org.w3c.") ||
      typeFullName.startsWith("org.xml.") ||
      typeFullName.startsWith("javax.xml.")
    ) {
      return true;
    }
  }
  if (["javascript", "js", "ts", "typescript"].includes(language)) {
    if (
      typeFullName.includes(".js") ||
      typeFullName.includes("=>") ||
      typeFullName.startsWith("__") ||
      typeFullName.startsWith("{ ") ||
      typeFullName.startsWith("JSON") ||
      typeFullName.startsWith("void:") ||
      typeFullName.startsWith("node:")
    ) {
      return true;
    }
  }
  if (["python", "py"].includes(language)) {
    if (
      typeFullName.startsWith("tmp") ||
      typeFullName.startsWith("self.") ||
      typeFullName.startsWith("_") ||
      typeFullName.startsWith("def ")
    ) {
      return true;
    }
  }
  if (["php"].includes(language)) {
    if (!typeFullName.includes("\\") && !typeFullName.startsWith("use")) {
      return true;
    }
    if (isPhpUserType(userDefinedTypesMap, typeFullName)) {
      return true;
    }
  }
  if (["ruby"].includes(language)) {
    if (
      !typeFullName ||
      ["<empty>"].includes(typeFullName) ||
      typeFullName.startsWith("__core.") ||
      typeFullName.startsWith("@") ||
      typeFullName.toLowerCase() === typeFullName
    ) {
      return true;
    }
  }
  return !!userDefinedTypesMap[typeFullName];
}

// The operations a Path Item Object can hold: the OpenAPI 3.x fields, which
// are case sensitive, plus the `query` operation 3.2 adds. Its other members
// (summary, description, servers, parameters, $ref and any number of x-
// extensions) are not operations and must not become services.
const OPENAPI_HTTP_METHODS = new Set([
  "get",
  "put",
  "post",
  "delete",
  "options",
  "head",
  "patch",
  "trace",
  "query",
]);

/**
 * Extract service and endpoint definitions from an OpenAPI spec file.
 *
 * Parses the JSON spec and, for every operation under `paths`, records a
 * service entry keyed by the URL pattern and HTTP method into `servicesMap`.
 * Only the operation fields of a path item are read, so a spec yields at most
 * one service per path and method however many other keys a path item has.
 *
 * @param {string} _language Application language (unused; reserved for future use)
 * @param {string} openapiSpecFile Path to the OpenAPI JSON spec file
 * @param {Object} servicesMap Map populated with detected services
 * @returns {void}
 */
export function detectServicesFromOpenAPI(
  _language,
  openapiSpecFile,
  servicesMap,
) {
  try {
    const specData = readJsonFile(openapiSpecFile);
    if (!specData?.paths || !Object.keys(specData.paths).length) {
      return;
    }
    for (const aurlPattern of Object.keys(specData.paths)) {
      const httpMethodObj = specData.paths[aurlPattern];
      if (!httpMethodObj || typeof httpMethodObj !== "object") {
        continue;
      }
      for (const httpMethod of Object.keys(httpMethodObj)) {
        if (!OPENAPI_HTTP_METHODS.has(httpMethod)) {
          continue;
        }
        const hobj = httpMethodObj[httpMethod];
        if (!hobj || typeof hobj !== "object") {
          continue;
        }
        const serviceName = `service-${aurlPattern.replaceAll("/", "")}-${httpMethod}`;
        const operationId = hobj["operationId"];
        const properties = [
          { name: "cdx:service:httpMethod", value: httpMethod },
        ];
        if (operationId) {
          properties.push({ name: "internal:operationId", value: operationId });
        }
        servicesMap[serviceName] = {
          endpoints: new Set([aurlPattern]),
          authenticated: undefined,
          xTrustBoundary: undefined,
          properties,
        };
      }
    }
  } catch (_e) {
    // Ignore malformed or unsupported OpenAPI files and fall back to usage slices.
  }
}

/**
 * Method to detect services from annotation objects in the usage slice
 *
 * @param {string} language Application language
 * @param {Array} slice Usages array for each objectSlice
 * @param {Object} servicesMap Existing service map
 */
/**
 * The text routes and endpoints are read from: JavaScript slices keep a call's source text in
 * `code` and the resolved callee name in `resolvedMethod`; other languages have only the latter.
 *
 * @param {Object|undefined} entry slice entry
 * @returns {string|undefined} text
 */
function sourceTextOf(entry) {
  return entry?.code || entry?.resolvedMethod;
}

export function detectServicesFromUsages(language, slice, servicesMap = {}) {
  const usages = slice.usages;
  if (!usages) {
    return [];
  }
  for (const usage of usages) {
    const targetObj = usage?.targetObj;
    const definedBy = usage?.definedBy;
    let endpoints = [];
    let authenticated;
    if (language === "ruby" && definedBy?.name?.includes("/")) {
      endpoints = extractEndpoints(language, definedBy.name);
    } else if (sourceTextOf(targetObj)) {
      if (language !== "php") {
        endpoints = extractEndpoints(language, sourceTextOf(targetObj));
      }
      if (sourceTextOf(targetObj).toLowerCase().includes("auth")) {
        authenticated = true;
      }
    } else if (sourceTextOf(definedBy)) {
      if (language !== "php") {
        endpoints = extractEndpoints(language, sourceTextOf(definedBy));
      }
      if (sourceTextOf(definedBy).toLowerCase().includes("auth")) {
        authenticated = true;
      }
    }
    if (usage.invokedCalls) {
      for (const acall of usage.invokedCalls) {
        if (sourceTextOf(acall)) {
          if (language !== "php") {
            const tmpEndpoints = extractEndpoints(
              language,
              sourceTextOf(acall),
            );
            if (sourceTextOf(acall).toLowerCase().includes("auth")) {
              authenticated = true;
            }
            if (tmpEndpoints?.length) {
              endpoints = (endpoints || []).concat(tmpEndpoints);
            }
          }
        }
      }
    }
    if (endpoints?.length) {
      const serviceName = constructServiceName(language, slice);
      if (!servicesMap[serviceName]) {
        servicesMap[serviceName] = {
          endpoints: new Set(),
          authenticated,
          xTrustBoundary: authenticated === true ? true : undefined,
          // The file the service was detected in, so sensitive-data tags
          // from a data-flow slice can join onto it (#5004). Internal only:
          // the service normalizer does not copy it to the BOM.
          fileName: slice?.fileName,
        };
      }
      for (const endpoint of endpoints) {
        servicesMap[serviceName].endpoints.add(endpoint);
      }
    }
  }
}

/**
 * Method to detect services from user defined types in the usage slice
 *
 * @param {string} language Application language
 * @param {Array} userDefinedTypes User defined types
 * @param {Object} servicesMap Existing service map
 */
export function detectServicesFromUDT(language, userDefinedTypes, servicesMap) {
  if (
    ["python", "py", "c", "cpp", "c++", "php", "ruby"].includes(language) &&
    userDefinedTypes?.length
  ) {
    for (const audt of userDefinedTypes) {
      if (
        audt.name.toLowerCase().includes("route") ||
        audt.name.toLowerCase().includes("path") ||
        audt.name.toLowerCase().includes("url") ||
        audt.name.toLowerCase().includes("registerhandler") ||
        audt.name.toLowerCase().includes("endpoint") ||
        audt.name.toLowerCase().includes("api") ||
        audt.name.toLowerCase().includes("add_method") ||
        audt.name.toLowerCase().includes("get") ||
        audt.name.toLowerCase().includes("post") ||
        audt.name.toLowerCase().includes("delete") ||
        audt.name.toLowerCase().includes("put") ||
        audt.name.toLowerCase().includes("head") ||
        audt.name.toLowerCase().includes("options") ||
        audt.name.toLowerCase().includes("addRoute") ||
        audt.name.toLowerCase().includes("connect")
      ) {
        const fields = audt.fields || [];
        if (fields.length && fields[0]?.name && fields[0].name.length > 1) {
          const endpoints = extractEndpoints(language, fields[0].name);
          let serviceName = "service";
          if (audt.fileName) {
            serviceName = `${path.basename(
              audt.fileName.replace(".py", ""),
            )}-service`;
          }
          if (endpoints?.length) {
            if (!servicesMap[serviceName]) {
              servicesMap[serviceName] = {
                endpoints: new Set(),
                authenticated: false,
                xTrustBoundary: undefined,
              };
            }
            for (const endpoint of endpoints) {
              servicesMap[serviceName].endpoints.add(endpoint);
            }
          }
        }
      }
    }
  }
}

/**
 * Derive a service name from a slice's fullName or file name.
 *
 * Uses the portion of `slice.fullName` before the first `:` (dots replaced with
 * hyphens), falling back to the file basename. A `-service` suffix is appended
 * when not already present.
 *
 * @param {string} _language Application language (unused; reserved for future use)
 * @param {Object} slice Object slice containing `fullName` and/or `fileName`
 * @returns {string} Constructed service name
 */
export function constructServiceName(_language, slice) {
  let serviceName = "service";
  if (slice?.fullName) {
    serviceName = slice.fullName.split(":")[0].replace(/\./g, "-");
  } else if (slice?.fileName) {
    serviceName = path.basename(slice.fileName).split(".")[0];
  }
  if (!serviceName.endsWith("service")) {
    serviceName = `${serviceName}-service`;
  }
  return serviceName;
}

/**
 * Extract HTTP endpoint paths from source code annotations for a given language.
 *
 * Examines the supplied code snippet for framework-specific routing annotations
 * (e.g. Spring `@*Mapping`, Express `app.`/`route`, Rails route verbs) and
 * returns the matched endpoint path strings.
 *
 * @param {string} language Application language such as `java`, `js`, or `ruby`
 * @param {string} code Source code snippet to inspect
 * @returns {string[]|undefined} Array of endpoint paths or `undefined` when none are found
 */
export function extractEndpoints(language, code) {
  if (!code) {
    return undefined;
  }
  let endpoints;
  switch (language) {
    case "java":
    case "jar":
      if (
        code.startsWith("@") &&
        (code.includes("Mapping") || code.includes("Path")) &&
        code.includes("(")
      ) {
        const matches = code.match(/['"](.*?)['"]/gi) || [];
        endpoints = matches
          .map((v) => v.replace(/["']/g, ""))
          .filter(
            (v) =>
              v.length &&
              !v.startsWith(".") &&
              v.includes("/") &&
              !v.startsWith("@"),
          );
      }
      break;
    case "js":
    case "ts":
    case "javascript":
    case "typescript":
      if (code.includes("app.") || code.includes("route")) {
        const matches = code.match(/['"](.*?)['"]/gi) || [];
        endpoints = matches
          .map((v) => v.replace(/["']/g, ""))
          .filter(
            (v) =>
              v.length &&
              !v.startsWith(".") &&
              v.includes("/") &&
              !v.startsWith("@") &&
              !v.startsWith("application/") &&
              !v.startsWith("text/"),
          );
      }
      break;
    case "ruby":
    case "rb": {
      let urlPrefix = "";
      let urlSuffix = "";
      // Remove the ellipsis added by the frontend
      code = code.replaceAll("...", "");
      if (code.includes("namespace ")) {
        urlPrefix = code.split("namespace ").pop().split(" ")[0];
      } else if (code.includes("collection do get ")) {
        urlPrefix = code.split("collection do get ").pop().split(" ")[0];
      }
      for (const m of ["get", "post", "delete", "options", "put", "head"]) {
        if (code.includes(`${m} `)) {
          urlSuffix = code.split(`${m} `).pop().split(" ")[0];
        }
      }
      if (code.includes("http") && code.includes('"')) {
        endpoints = code.split('"').filter((s) => s.startsWith("http"));
      }
      if (urlPrefix !== "" || urlSuffix !== "") {
        if (!endpoints) {
          endpoints = [];
        }
        endpoints.push(
          `${urlPrefix.replace(/['"]/g, "")}${urlSuffix.replace(/['"]/g, "")}`,
        );
      }
      endpoints =
        endpoints && Array.isArray(endpoints)
          ? endpoints.filter(
              (u) => u.length > 1 && !u.startsWith(".") && u !== "https:/",
            )
          : endpoints;
      break;
    }
    default:
      endpoints = (code.match(/['"](.*?)['"]/gi) || [])
        .map((v) => v.replace(/["']/g, "").replaceAll("\n", ""))
        .filter((v) => v.length > 2 && v.includes("/"));
      break;
  }
  return endpoints;
}

/**
 * Key naming the package a purl refers to, independent of its version,
 * qualifiers and subpath. Namespace and name are the decoded purl segments,
 * so an encoded scope (`%40angular/common`) keys like a plain one.
 *
 * @param {string} purl Purl string
 * @returns {string|undefined} `type/namespace/name`, or undefined for a non-purl
 */
export function versionlessPurlKey(purl) {
  const parts = splitPurlLoose(purl);
  if (!parts) {
    return undefined;
  }
  return `${parts.type}/${parts.namespace || ""}/${parts.name}`;
}

/**
 * Index the data-flow frames recorded under versionless flow purls by
 * {@link versionlessPurlKey}. A flow purl without a version attaches to every
 * BOM component of the same package name, whatever its version (maintainer
 * decision, 2026-10-27); chen leaves the version off exactly when it cannot
 * pick one between apps that pin the package differently.
 *
 * @param {Object} dataFlowFrames Frames keyed by flow purl
 * @returns {Object} Frames keyed by versionless purl key
 */
export function indexVersionlessPurls(dataFlowFrames) {
  const index = {};
  for (const [purl, frames] of Object.entries(dataFlowFrames || {})) {
    if (splitPurlLoose(purl)?.version === null) {
      const key = versionlessPurlKey(purl);
      if (!key) {
        continue;
      }
      index[key] ??= [];
      index[key].push(...frames);
    }
  }
  return index;
}

/**
 * Index the crypto generate pools recorded under versionless flow purls by
 * {@link versionlessPurlKey}, the crypto counterpart of
 * {@link indexVersionlessPurls}.
 *
 * @param {Object} cryptoGeneratePurls Algorithm bom-refs keyed by flow purl
 * @returns {Object} Algorithm bom-ref sets keyed by versionless purl key
 */
export function indexVersionlessCrypto(cryptoGeneratePurls) {
  const index = {};
  for (const [purl, algos] of Object.entries(cryptoGeneratePurls || {})) {
    if (splitPurlLoose(purl)?.version === null) {
      const key = versionlessPurlKey(purl);
      if (!key) {
        continue;
      }
      index[key] ??= new Set();
      for (const ref of algos || []) {
        index[key].add(ref);
      }
    }
  }
  return index;
}

/**
 * Most `provides` entries evinse writes into the dependency tree of one BOM.
 * A dependency lists the whole algorithm pool of its component, and one pool
 * reaches many components: a versionless flow purl offers its pool to every
 * version of the package, a flow node to every purl in its tags. Components
 * and algorithms both come from the scanned project, so without a bound the
 * tree holds their product. Real pools stay orders of magnitude below this.
 */
const MAX_CRYPTO_PROVIDES = 10000;

/**
 * Method to create the SBOM with evidence file called evinse file.
 *
 * @param {Object} sliceArtefacts Various artefacts from the slice operation
 * @param {Object} options Command line options. With `returnInternalModel`,
 *   a CycloneDX 2.0 run returns the 1.x-shaped internal model instead of the
 *   rendered document; the file written is the rendered document either way.
 * @returns {Promise<Object>} The BOM written to the output file, or its
 *   internal model when `returnInternalModel` is set
 */
export async function createEvinseFile(sliceArtefacts, options) {
  const {
    tempDir,
    tempDirOwned,
    usagesSlicesFile,
    callsitesSlicesFile,
    dataFlowSlicesFile,
    reachablesSlicesFile,
    purlLocationMap,
    purlSymbolMap = {},
    gemNamesFrom,
    clearedOccurrencePurls,
    servicesMap,
    dataFlowFrames,
    componentPropertiesMap = {},
    metadataProperties = [],
    cryptoComponents,
    aiComponents,
    cryptoGeneratePurls,
    workspaceComponent,
    memorySafety,
    atomFailures = {},
    jsCryptoSlices,
  } = sliceArtefacts;
  const evinseOutFile = options.output;
  // A 2.0 input is read into the 1.x internal model; everything below works
  // on the 1.x shape and the final postProcess renders 2.0 again. A caller
  // that converted the input already (bin/evinse.js) passes the model as
  // `inputBomJson` and has printed the losses.
  const { bomJson, losses: bomLosses } = loadEvinseInputBom(options);
  reportEvinseInputLosses(bomLosses);
  const components = bomJson.components || [];
  // Clear existing annotations
  bomJson.annotations = [];
  // The combined SARIF document of the run's memory-safety findings is a
  // file beside the BOM, written before the BOM itself so a failed write is
  // reported while the run can still complain about both.
  writeMemorySafetySarifFile(options, memorySafety);
  if (workspaceComponent && !bomJson.metadata?.component?.purl) {
    if (bomJson.metadata?.component) {
      // A purl-less project component: keep cdxgen's own identity fields
      // and supply the purl kosi's module discovery published, so the
      // evidence loop below can anchor workspace evidence to it.
      bomJson.metadata.component.purl = workspaceComponent.purl;
      bomJson.metadata.component["bom-ref"] ??= workspaceComponent.purl;
    } else {
      bomJson.metadata ??= {};
      bomJson.metadata.component = workspaceComponent;
    }
  }
  mergeAnalyzerMetadataProperties(
    bomJson.metadata?.component,
    metadataProperties,
  );
  recordAtomFailedLanguages(bomJson, atomFailures);
  let occEvidencePresent = false;
  let csEvidencePresent = false;
  let servicesPresent = false;
  const propertyEvidencePresent =
    metadataProperties.length || Object.keys(componentPropertiesMap).length;
  // Versionless flow purls attach to every same-name component (see
  // indexVersionlessPurls), so look both ways: exact purl first, then the
  // versionless index.
  const versionlessFrames = indexVersionlessPurls(dataFlowFrames);
  // Every component of that name gets these stacks, so they are ranked once
  // here rather than all of them again in each component's framePicker().
  for (const [key, stacks] of Object.entries(versionlessFrames)) {
    versionlessFrames[key] = framePickerCandidates(stacks);
  }
  // Flow entries that only repeat a curve the BOM already names give way to
  // it, in the component list and in the pools that provide them.
  const flowCrypto = foldUnsizedFlowAlgorithms(components, cryptoComponents);
  // Flow sightings of calls the JavaScript source scan reads give way to it.
  const jsJoin =
    jsCryptoSlices &&
    createJsCryptoJoin(
      jsCryptoSlices,
      [...components, ...flowCrypto.components],
      jsCryptoSlices.base,
    );
  if (jsJoin) {
    const absorbed = jsJoin.absorbFlowSightings(
      components,
      flowCrypto.components,
    );
    flowCrypto.components = absorbed.components;
    for (const [dropped, covering] of absorbed.replaced) {
      flowCrypto.replaced.set(dropped, covering);
    }
  }
  for (const refs of Object.values(cryptoGeneratePurls || {})) {
    for (const [dropped, covering] of flowCrypto.replaced) {
      if (refs.delete(dropped)) {
        for (const ref of covering) {
          refs.add(ref);
        }
      }
    }
  }
  const versionlessCrypto = indexVersionlessCrypto(cryptoGeneratePurls);
  const depCryptoPurls =
    Object.keys(versionlessCrypto).length && cryptoGeneratePurls
      ? { ...cryptoGeneratePurls }
      : cryptoGeneratePurls;
  for (const comp of [bomJson.metadata?.component, ...components]) {
    if (!comp?.purl) {
      continue;
    }
    delete comp.signature;
    appendComponentProperties(comp, componentPropertiesMap[comp.purl]);
    recordGemNamesFrom(comp, gemNamesFrom?.[comp.purl]);
    // A key with an offset names a use site; the line-only key of the same
    // line names no place of its own then, so it is dropped rather than
    // counted beside the use sites (see dropSubsumedOccurrenceKeys).
    const locationOccurrences = dropSubsumedOccurrenceKeys(
      Array.from(purlLocationMap[comp.purl] || [])
        .filter(Boolean)
        .sort(),
    );
    if (locationOccurrences.length) {
      if (!comp.evidence) {
        comp.evidence = {};
      }
      // This step would replace any existing occurrences
      // This is fine as long as the input sbom was also generated by cdxgen
      // A callsites occurrence carries its column as `offset` and its member
      // as `symbol`; an occurrence from any other source has neither.
      const symbols = purlSymbolMap[comp.purl] || {};
      comp.evidence.occurrences = locationOccurrences.map((l) =>
        parseOccurrenceEvidenceLocation(
          l,
          symbols[l] ? { symbol: symbols[l] } : {},
        ),
      );
      occEvidencePresent = true;
    } else if (
      clearedOccurrencePurls?.has(comp.purl) &&
      comp.evidence?.occurrences
    ) {
      // The input BOM credited this version with places another installed
      // version of the package takes.
      delete comp.evidence.occurrences;
      if (!Object.keys(comp.evidence).length) {
        delete comp.evidence;
      }
    }
    const compKey = versionlessPurlKey(comp.purl);
    let dfFrames = dataFlowFrames[comp.purl];
    const extraFrames = compKey ? versionlessFrames[compKey] : undefined;
    if (extraFrames?.length) {
      dfFrames = [...(dfFrames || []), ...extraFrames];
    }
    if (dfFrames?.length) {
      if (!comp.evidence) {
        comp.evidence = {};
      }
      if (!comp.evidence.callstack) {
        comp.evidence.callstack = {};
      }
      if (!comp.evidence.callstack.frames) {
        comp.evidence.callstack.frames = framePicker(dfFrames);
        csEvidencePresent = true;
      }
    }
    // Add crypto tags if this purl offers any generation algorithm
    let compCryptoPurls = cryptoGeneratePurls?.[comp.purl];
    const extraCrypto = compKey ? versionlessCrypto[compKey] : undefined;
    if (extraCrypto?.size) {
      // A version without a pool of its own shares the versionless set; only
      // a version the slice also names exactly needs a merged copy.
      compCryptoPurls = compCryptoPurls
        ? new Set([...compCryptoPurls, ...extraCrypto])
        : extraCrypto;
      // The provides section below looks pool entries up by bom-ref, so the
      // merged set has to be reachable that way too.
      if (depCryptoPurls) {
        depCryptoPurls[comp.purl] = compCryptoPurls;
        if (comp["bom-ref"]) {
          depCryptoPurls[comp["bom-ref"]] = compCryptoPurls;
        }
      }
    }
    if (compCryptoPurls && Array.from(compCryptoPurls).length) {
      comp.tags = ["crypto", "crypto-generate"];
    }
  } // for
  if (servicesMap && Object.keys(servicesMap).length) {
    // normalizeDosaiServiceMap is the single mapping from the internal service
    // definitions to CycloneDX services[]. The OpenAPI/Java/Python detectors set
    // the camelCase `xTrustBoundary` while dosai's provider inventory (schema
    // 4.0.0) carries stable bom-refs, trust zones, data classifications, and
    // evidence occurrences; both shapes flow through the same normalizer.
    const services = normalizeDosaiServiceMap(servicesMap);
    // Add to existing services while preserving CycloneDX uniqueItems validity
    bomJson.services = mergeServices(bomJson.services || [], services);
    servicesPresent = true;
  }
  // Add the crypto components to the components list
  // Multi-type scans may have collected the same crypto assets during BOM
  // generation; those sightings are merged into the one component.
  addCryptoComponents(bomJson.components, flowCrypto.components);
  jsJoin?.applyCallStacks(bomJson.components);
  // Add the AI components (machine-learning-model, dataset) discovered by dosai
  if (aiComponents?.length) {
    bomJson.components = bomJson.components.concat(aiComponents);
  }
  // Fix the dependencies section with provides information. CycloneDX 1.6
  // introduced `provides`, so older versions skip the wiring rather than
  // emit a field their schema rejects.
  if (
    depCryptoPurls &&
    Object.keys(depCryptoPurls).length &&
    bomJson.dependencies &&
    specVersionAllowsProvides(options.specVersion)
  ) {
    const newDependencies = [];
    // A dependency gets its whole pool or none of it, so a list that is
    // present is complete. See MAX_CRYPTO_PROVIDES. The subject's row is
    // placed first: it is the one row every reader of the BOM looks for, so
    // the dependency pools take what the limit leaves.
    let providesCount = 0;
    let providesSkipped = 0;
    let subjectRowSkipped = false;
    // The crypto the evidence phase attributes to the subject provides the
    // subject, the way every library pool below provides its package. The
    // pools are keyed by purl and bom-ref, and a versionless subject purl
    // shares the versionless index, so all three spellings are read; a
    // subject without a dependency row of its own keeps the link through
    // the merge.
    const subjectComponent = bomJson.metadata?.component;
    const subjectRef = subjectComponent?.["bom-ref"];
    const subjectRefs = new Set();
    for (const key of [subjectComponent?.purl, subjectRef]) {
      for (const ref of depCryptoPurls[key] || []) {
        subjectRefs.add(ref);
      }
    }
    const subjectKey = subjectComponent?.purl
      ? versionlessPurlKey(subjectComponent.purl)
      : undefined;
    for (const ref of (subjectKey && versionlessCrypto[subjectKey]) || []) {
      subjectRefs.add(ref);
    }
    let subjectRow;
    if (subjectRef && subjectRefs.size) {
      const providedAlgos = [...subjectRefs].sort((left, right) =>
        compareCodeUnits(left, right),
      );
      if (providedAlgos.length > MAX_CRYPTO_PROVIDES) {
        providesSkipped++;
        subjectRowSkipped = true;
      } else {
        subjectRow = { ref: subjectRef, provides: providedAlgos };
        providesCount += providedAlgos.length;
      }
    }
    for (const depObj of bomJson.dependencies) {
      // The subject's pool is already part of its own row above.
      if (
        depObj.ref &&
        depObj.ref !== subjectRef &&
        depCryptoPurls[depObj.ref]
      ) {
        const providedAlgos = Array.from(depCryptoPurls[depObj.ref]);
        if (providesCount + providedAlgos.length > MAX_CRYPTO_PROVIDES) {
          providesSkipped++;
        } else if (providedAlgos.length) {
          depObj.provides = providedAlgos;
          providesCount += providedAlgos.length;
        }
      }
      newDependencies.push(depObj);
    }
    if (subjectRow) {
      bomJson.dependencies = mergeDependencies(newDependencies, [subjectRow]);
    }
    if (providesSkipped) {
      console.warn(
        `Not listing the provided algorithms of ${providesSkipped} dependencies: the BOM already lists ${providesCount}, and the limit is ${MAX_CRYPTO_PROVIDES}.`,
      );
      // A skipped row is otherwise invisible in the document: the BOM
      // records the omission on the subject component, with the evidence
      // language or the subject itself as the scope. One
      // small enumerated value per scope, deduplicated.
      const omittedOn = bomJson.metadata?.component;
      if (omittedOn) {
        omittedOn.properties ||= [];
        if (providesSkipped - (subjectRowSkipped ? 1 : 0) > 0) {
          appendUniqueProperty(
            omittedOn.properties,
            "cdx:crypto:providesOmitted",
            options.language || "unknown",
          );
        }
        if (subjectRowSkipped) {
          appendUniqueProperty(
            omittedOn.properties,
            "cdx:crypto:providesOmitted",
            "subject",
          );
        }
      }
    }
  }
  if (options.annotate) {
    for (const slicesFile of [
      usagesSlicesFile,
      callsitesSlicesFile,
      dataFlowSlicesFile,
      reachablesSlicesFile,
    ]) {
      if (!slicesFile || !safeExistsSync(slicesFile)) {
        continue;
      }
      // The annotation embeds the slice as one string, which a file this
      // large cannot become.
      if (fs.statSync(slicesFile).size > MAX_JSON_TEXT_BYTES) {
        console.warn(
          `Not annotating the BOM with the slices file "${slicesFile}", which is too large to embed as text.`,
        );
        continue;
      }
      bomJson.annotations.push({
        subjects: [bomJson.serialNumber],
        annotator: { component: bomJson.metadata.tools.components[0] },
        timestamp: getTimestamp(),
        text: fs.readFileSync(slicesFile, "utf8"),
      });
    }
  }
  // Increment the version
  bomJson.version = (bomJson.version || 1) + 1;
  // Set the current timestamp to indicate this is newer
  bomJson.metadata.timestamp = getTimestamp();
  delete bomJson.signature;
  // Redo post-processing with evinse data. `executeOsQuery` has to be injected
  // because postgen no longer imports it directly (stages is below managers);
  // without it the crypto formulation path receives `undefined` and throws.
  const { inputBomJson: _inputBomJson, ...postProcessOptions } = options;
  const bomNSData = await postProcess(
    { bomJson },
    { ...postProcessOptions, executeOsQuery },
  );
  safeWriteSync(
    evinseOutFile,
    JSON.stringify(bomNSData.bomJson, null, options.jsonPretty ? 2 : null),
  );
  // The summary says what the run actually collected: a language whose atom
  // failed and joined no slices has no evidence, while one whose atom failed
  // beside slices an earlier run left behind has evidence that may be stale.
  const noEvidenceLanguages = Object.keys(atomFailures).filter(
    (language) => atomFailures[language] === "no-evidence",
  );
  const staleSlicesLanguages = Object.keys(atomFailures).filter(
    (language) => atomFailures[language] === "atom-failed",
  );
  if (noEvidenceLanguages.length) {
    console.warn(
      `atom failed to analyse the sources for ${noEvidenceLanguages.join(", ")} and wrote no slices: no evidence was collected for it. The BOM records this as ${ATOM_EVIDENCE_STATUS_PROPERTY}=${noEvidenceLanguages.map((language) => `${language}:no-evidence`).join(",")}.`,
    );
  }
  if (staleSlicesLanguages.length) {
    console.warn(
      `atom failed to analyse the sources for ${staleSlicesLanguages.join(", ")} but slices an earlier run left behind were joined: the evidence may not reflect the current sources. The BOM records this as ${ATOM_EVIDENCE_STATUS_PROPERTY}=${staleSlicesLanguages.map((language) => `${language}:atom-failed`).join(",")}.`,
    );
  }
  if (
    occEvidencePresent ||
    csEvidencePresent ||
    servicesPresent ||
    propertyEvidencePresent
  ) {
    console.log(evinseOutFile, "created successfully.");
  } else if (
    bomJson.components?.some((c) => c.type === "cryptographic-asset")
  ) {
    // The cryptographic assets are in the BOM already; only the packages
    // gained nothing from the slices.
    console.log(
      "The cryptographic assets of the BOM were kept. The slices from atom added no occurrence, call stack or service evidence to the packages.",
    );
  } else {
    console.log(
      "Unable to identify component evidence for the input SBOM based on the slices from atom. The slices are either empty or lack appropriate tags.",
    );
    if (DEBUG_MODE) {
      console.log(
        "1. Ensure cdxgen was installed without omitting any optional dependencies.",
      );
      console.log(
        "2. Retry after removing the following files from the root directory: app.atom, usages.slices.json, reachables.slices.json.",
      );
      if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true") {
        console.log(
          "3. Additional environment variables may have to be set for local invocations. Check the documentation for atom and evinse.",
        );
      } else {
        console.log(
          "TIP: Try creating the slices using the official atom container image `ghcr.io/appthreat/atom:main` directly. Refer to the documentation: https://atom-docs.appthreat.dev/",
        );
      }
      console.log(
        "Large projects may require more memory. Consider increasing the memory to 16GB or higher.",
      );
    }
  }
  if (tempDirOwned && tempDir?.startsWith(getTmpDir())) {
    safeRmSync(tempDir, { recursive: true, force: true });
  }
  if (options.returnInternalModel && bomNSData?.internalBomJson) {
    return bomNSData.internalBomJson;
  }
  return bomNSData?.bomJson;
}

/**
 * The sensitive-data classifications a data-flow slice tags, per file
 * (#5004). Chen's PII pass tags `sensitive-data`, `pii-*`, `phi-*` and
 * `pci-*`; the JVM front ends run it today (AppThreat/atom#445 extends it),
 * and the consumer here is ready for every frontend that tags.
 *
 * @param {Object} dataFlowSlice Data flow slice object from atom
 * @returns {Map<string, Set<string>>} File to classifications
 */
export function collectSensitiveDataClassifications(dataFlowSlice) {
  const byFile = new Map();
  const classificationOf = (tag) => {
    const lower = tag.trim().toLowerCase();
    if (lower === "sensitive-data") {
      return "sensitive-data";
    }
    if (lower.startsWith("pii-")) {
      return "PII";
    }
    if (lower.startsWith("phi-")) {
      return "PHI";
    }
    if (lower.startsWith("pci-")) {
      return "PCI";
    }
    return undefined;
  };
  for (const node of dataFlowSlice?.graph?.nodes || []) {
    const file = node?.parentFileName;
    if (!file || typeof node.tags !== "string") {
      continue;
    }
    for (const tag of node.tags.split(",")) {
      const classification = classificationOf(tag);
      if (classification) {
        if (!byFile.has(file)) {
          byFile.set(file, new Set());
        }
        byFile.get(file).add(classification);
      }
    }
  }
  return byFile;
}

/**
 * Attaches sensitive-data classifications to the services detected in the
 * files that carry them (#5004), as `services[].data[]` entries. A service
 * with no tagged file gains nothing: a non-sensitive payload produces no
 * entry. Matching is by the service's detection file (exact or
 * whole-suffix path), with a basename fallback only when that basename is
 * unique across the slice.
 *
 * @param {Object} servicesMap Internal service definitions
 * @param {Map<string, Set<string>>} byFile Output of collectSensitiveDataClassifications
 * @returns {Object} The same servicesMap
 */
export function attachSensitiveDataClassifications(servicesMap, byFile) {
  if (!byFile?.size) {
    return servicesMap;
  }
  const normalize = (file) =>
    String(file || "")
      .replaceAll("\\", "/")
      .replace(/^\.\//, "")
      .replace(/^\/+/, "");
  const normalizedFiles = [...byFile.entries()].map(
    ([file, classifications]) => [normalize(file), classifications],
  );
  const basenameOwners = new Map();
  for (const [normalized] of normalizedFiles) {
    const base = normalized.split("/").pop();
    basenameOwners.set(base, (basenameOwners.get(base) || 0) + 1);
  }
  for (const definition of Object.values(servicesMap || {})) {
    const fileName = definition?.fileName;
    if (!fileName) {
      continue;
    }
    const wanted = normalize(fileName);
    // Exact (or whole-relationship suffix) path match only, plus a
    // basename match when that basename is unique across the slice:
    // unioning classifications from every same-named file stamps
    // PII/PHI/PCI on innocent services (review H6).
    const matches = normalizedFiles.filter(
      ([candidate]) =>
        candidate === wanted ||
        candidate.endsWith(`/${wanted}`) ||
        wanted.endsWith(`/${candidate}`),
    );
    let classifications;
    if (matches.length === 1) {
      classifications = matches[0][1];
    } else if (
      !matches.length &&
      basenameOwners.get(wanted.split("/").pop()) === 1
    ) {
      const base = wanted.split("/").pop();
      classifications = normalizedFiles.find(
        ([candidate]) => candidate.split("/").pop() === base,
      )?.[1];
    }
    if (!classifications?.size) {
      continue;
    }
    const existing = new Set(
      (definition.data || []).map((entry) => entry.classification),
    );
    definition.data = [
      ...(definition.data || []),
      ...[...classifications]
        .filter((classification) => !existing.has(classification))
        .sort()
        .map((classification) => ({
          classification,
          flow: "unknown",
          // Basename only: the slice's raw path may be an absolute host
          // path, which has no place in a BOM.
          description: `Sensitive data tagged by source analysis in ${wanted.split("/").pop()}`,
        })),
    ];
  }
  return servicesMap;
}

/**
 * Method to convert dataflow slice into usable callstack frames
 * Implemented based on the logic proposed here - https://github.com/AppThreat/atom/blob/main/specification/docs/slices.md#data-flow-slice
 *
 * @param {string} language Application language
 * @param {Object} userDefinedTypesMap User Defined types in the application
 * @param {Object} dataFlowSlice Data flow slice object from atom
 * @param {Object} dbObjMap DB models
 * @param {Object} _purlLocationMap Object to track locations where purls are used
 * @param {Object} purlImportsMap Object to track package urls and their import aliases
 */
export async function collectDataFlowFrames(
  language,
  userDefinedTypesMap,
  dataFlowSlice,
  dbObjMap,
  _purlLocationMap,
  purlImportsMap,
  classResolver,
) {
  const nodes = dataFlowSlice?.graph?.nodes || [];
  // Cache the nodes based on the id to improve lookup
  const nodeCache = {};
  // purl key and an array of frames array
  // CycloneDX 1.5 currently accepts only 1 frame as evidence
  // so this method is more future-proof
  const dfFrames = {};
  for (const n of nodes) {
    nodeCache[n.id] = n;
  }
  // The purls and the frame of a node depend on the node alone, while paths
  // may visit the same node any number of times. Resolve each node once.
  const resolvedNodes = new Map();
  const paths = dataFlowSlice?.paths || [];
  const importsIndex = purlImportsMap && indexImports(purlImportsMap);
  for (const apath of paths) {
    const aframe = [];
    let referredPurls = new Set();
    for (const nid of apath) {
      const theNode = nodeCache[nid];
      if (!theNode) {
        continue;
      }
      const resolved = resolvedNodes.get(theNode);
      if (resolved) {
        for (const apurl of resolved.purls) {
          referredPurls.add(apurl);
        }
        aframe.push(resolved.frame);
        continue;
      }
      const nodePurls = new Set();
      let typeFullName = theNode.typeFullName;
      if (
        ["javascript", "js", "ts", "typescript"].includes(language) &&
        typeFullName === "ANY"
      ) {
        if (
          theNode.code &&
          (theNode.code.startsWith("new ") ||
            ["METHOD_PARAMETER_IN", "IDENTIFIER"].includes(theNode.label))
        ) {
          typeFullName = theNode.code.split("(")[0].replace("new ", "");
        } else {
          typeFullName = theNode.fullName || theNode.name;
        }
      }
      const maybeClassType = getClassTypeFromSignature(language, typeFullName);
      if (!isFilterableType(language, userDefinedTypesMap, typeFullName)) {
        if (importsIndex?.purlOrder.size) {
          // php, python and ruby types are credited like those of the usages
          // slice, except that a Ruby namespace does not stand for the gems
          // nested below it. A type naming a python source file is the
          // project's own module, which only an exact name matches.
          const byPrefix =
            ["php", "python", "ruby"].includes(language) &&
            !typeFullName.includes(".py");
          for (const apurl of byPrefix
            ? purlsImportingPrefix(
                importsIndex,
                language,
                maybeClassType || typeFullName,
                classResolver,
                false,
              )
            : purlsImporting(importsIndex, [typeFullName, maybeClassType])) {
            nodePurls.add(apurl);
          }
        } else {
          // Check the namespaces db
          let nsHits = typePurlsCache[typeFullName];
          if (!nsHits && ["java", "jar"].includes(language)) {
            nsHits = await findJarsByType(dbObjMap, typeFullName);
          }
          if (nsHits?.length) {
            for (const ns of nsHits) {
              nodePurls.add(ns.purl);
            }
            typePurlsCache[typeFullName] = nsHits;
          } else {
            typePurlsCache[typeFullName] = [];
            if (DEBUG_MODE) {
              console.log("Unable to identify purl for", typeFullName);
            }
          }
        }
      } else if (language === "php" && typeFullName) {
        for (const apurl of phpGlobalClassPurls(
          typeFullName,
          purlImportsMap,
          userDefinedTypesMap,
          classResolver,
        )) {
          nodePurls.add(apurl);
        }
      }
      for (const apurl of nodePurls) {
        referredPurls.add(apurl);
      }
      let parentPackageName = theNode.parentPackageName || "";
      if (
        parentPackageName === "<global>" &&
        theNode.parentClassName &&
        theNode.parentClassName.includes("::")
      ) {
        parentPackageName = theNode.parentClassName.split("::")[0];
        if (parentPackageName.includes(".js")) {
          const tmpA = parentPackageName.split("/");
          if (tmpA.length > 1) {
            tmpA.pop();
          }
          parentPackageName = tmpA.join("/");
        }
      }
      const frame = {
        package: parentPackageName,
        module: theNode.parentClassName || "",
        function: theNode.parentMethodName || "",
        line: theNode.lineNumber || undefined,
        column: theNode.columnNumber || undefined,
        fullFilename: theNode.parentFileName || "",
      };
      resolvedNodes.set(theNode, { purls: nodePurls, frame });
      aframe.push(frame);
    }
    referredPurls = Array.from(referredPurls);
    if (referredPurls.length) {
      for (const apurl of referredPurls) {
        if (!dfFrames[apurl]) {
          dfFrames[apurl] = [];
        }
        // Store this frame as an evidence for this purl
        dfFrames[apurl].push(aframe);
      }
    }
  }
  return dfFrames;
}

/**
 * The nodes of a flow whose calls consume the algorithm of one sighting: the
 * ones up to the next sighting, leaving out a Python call that belongs to
 * another class unless the sighted call is written among its arguments, and
 * every call on the sighted class itself.
 */
function consumingEntries(codeEntries, python, sighting, nextPosition) {
  if (!isPythonFlowNode(sighting.entry.fnode)) {
    return codeEntries.slice(sighting.position, nextPosition);
  }
  return codeEntries.filter((entry, position) => {
    // An identifier repeats the code of the call that reads it.
    if (entry.fnode.label === "IDENTIFIER" && entry !== sighting.entry) {
      return false;
    }
    const owner = python.get(entry).owner;
    if (owner && sighting.owner === owner) {
      return true;
    }
    if (position < sighting.position || position >= nextPosition) {
      return false;
    }
    return !owner || entry.code.includes(sighting.entry.code);
  });
}

/**
 * Method to convert reachable slice into usable callstack frames and crypto components
 *
 * Implemented based on the logic proposed here - https://github.com/AppThreat/atom/blob/main/specification/docs/slices.md#data-flow-slice
 *
 * @param {string} _language Application language
 * @param {Object} reachablesSlice Reachables slice object from atom
 */
export function collectReachableFrames(_language, reachablesSlice) {
  const reachableNodes = Array.isArray(reachablesSlice)
    ? reachablesSlice
    : reachablesSlice?.reachables || [];
  // purl key and an array of frames array
  // CycloneDX 1.5 currently accepts only 1 frame as evidence
  // so this method is more future-proof
  const dfFrames = {};
  const cryptoComponentsMap = {};
  // What the flows from framework inputs show about each crypto call.
  const entryCalls = indexEntryFlows(reachableNodes);
  // Track purls which provide the specific generate algorithm
  const cryptoGeneratePurls = {};
  // Python calls on an object, placed once every constructor is known.
  const methodSightings = [];
  const constructedByOwner = new Map();
  const addOperations = (record, sighted) => {
    for (const operation of sighted.operations) {
      record.operations.add(operation);
    }
    for (const call of sighted.calls) {
      record.calls.add(call);
    }
  };
  const recordSighting = (sighted) => {
    const { fnode } = sighted;
    const operation = CRYPTO_FUNCTIONS_ORDER.find((fn) =>
      sighted.operations.has(fn),
    );
    for (const parsed of sighted.usages) {
      let record = cryptoComponentsMap[parsed.ref];
      if (!record) {
        record = {
          parsed,
          python: sighted.python,
          operations: new Set(),
          paddings: new Set(),
          frames: undefined,
          calls: new Set(),
          component: {
            type: "cryptographic-asset",
            name: parsed.name,
            "bom-ref": parsed.ref,
            cryptoProperties: {
              assetType: "algorithm",
              ...(parsed.oid ? { oid: parsed.oid } : {}),
            },
          },
        };
        cryptoComponentsMap[parsed.ref] = record;
      }
      addOperations(record, sighted);
      if (sighted.ownerKey) {
        if (!constructedByOwner.has(sighted.ownerKey)) {
          constructedByOwner.set(sighted.ownerKey, new Set());
        }
        constructedByOwner.get(sighted.ownerKey).add(record);
      }
      // The first flow that sighted the algorithm is its callstack;
      // frames of separate flows are separate paths and never join one
      // stack.
      record.frames ??= sighted.frames;
      if (parsed.padding) {
        record.paddings.add(parsed.padding);
      }
      attachAlgorithmFlowUsage(record.component, {
        fileName: fnode.parentFileName,
        lineNumber: fnode.lineNumber || undefined,
        columnNumber: fnode.columnNumber || undefined,
        symbol: fnode.parentMethodName || undefined,
        sourceType: "atom:crypto-flow",
        primitive: parsed.primitiveHint,
        operation,
      });
      for (const cpurl of sighted.cpurls) {
        cryptoGeneratePurls[cpurl].add(parsed.ref);
      }
    }
  };
  for (const anode of reachableNodes) {
    const aframe = [];
    let referredPurls = new Set(anode.purls || []);
    let isCryptoFlow = false;
    let cpurls = [];
    const flowNodes = [];
    for (const fnode of anode.flows) {
      const tagStr = fnode.tags || "";
      if (tagStr.includes("crypto")) {
        isCryptoFlow = true;
      }
      flowNodes.push(fnode);
      // Pool membership is tag-driven: a node contributes its pkg: tags only
      // when the tagger marked it crypto-generate. Code substring tests read
      // assign/design/signup into encrypt/decrypt/sign and are gone.
      if (tagStr.includes("crypto-generate")) {
        cpurls = tagStr.split(", ").filter((t) => t.startsWith("pkg:"));
        for (const cpurl of cpurls) {
          if (!cryptoGeneratePurls[cpurl]) {
            cryptoGeneratePurls[cpurl] = new Set();
          }
        }
      }
      if (!fnode.parentFileName || fnode.parentFileName === "<unknown>") {
        continue;
      }
      aframe.push({
        package: fnode.parentPackageName,
        module: fnode.parentClassName || "",
        function: fnode.parentMethodName || "",
        line: fnode.lineNumber || undefined,
        column: fnode.columnNumber || undefined,
        fullFilename: fnode.parentFileName || "",
      });
    }
    referredPurls = Array.from(referredPurls);
    if (referredPurls.length) {
      for (const apurl of referredPurls) {
        if (!dfFrames[apurl]) {
          dfFrames[apurl] = [];
        }
        // Store this frame as an evidence for this purl
        dfFrames[apurl].push(aframe);
      }
    }
    // Detect crypto algorithms used in a crypto flow (#4921): parse the
    // algorithm name where the flow states it - the node tagged
    // `crypto-algorithm`, or each node on its own when no node carries the
    // tag - instead of text-matching every registry name over the joined
    // code of the flow. Key size and mode hints come from sibling nodes of
    // the same flow (`kg.init(256)`, `modes.GCM(iv)`), and every sighting
    // records its location and operation as evidence.
    if (isCryptoFlow && flowNodes.length) {
      const codeEntries = flowNodes
        .filter((fnode) => typeof fnode.code === "string" && fnode.code)
        .map((fnode) => ({ fnode, code: fnode.code }));
      const codes = codeEntries.map((entry) => entry.code);
      const hints = flowAlgorithmHints(codes);
      const tagged = flowNodes.filter((fnode) =>
        (fnode.tags || "").includes("crypto-algorithm"),
      );
      // A Python node names its class in its fullName, so it is read
      // whether or not the tagger marked it.
      const pythonContext = pythonFlowContext(flowNodes);
      const python = new Map(
        codeEntries.map((entry) => [
          entry,
          pythonCryptoNode(entry.fnode, pythonContext),
        ]),
      );
      const candidateEntries = tagged.length
        ? codeEntries.filter(
            (entry) =>
              tagged.includes(entry.fnode) || python.get(entry).usages.length,
          )
        : codeEntries;
      // Without a node tagged crypto-algorithm every node is a candidate, so
      // a short name in ordinary code (`ec`, `des`, `sha`) counts only where
      // the code calls it or calls through it.
      const sightings = candidateEntries
        .map((entry) => {
          const stated = python.get(entry);
          const parsed =
            stated.exclusive || (tagged.length && !tagged.includes(entry.fnode))
              ? []
              : algorithmUsagesFromFlowNode(stated.code ?? entry.code, hints, {
                  requireCallContext: !tagged.length,
                });
          return {
            entry,
            position: codeEntries.indexOf(entry),
            usages: [
              ...stated.usages,
              ...parsed.filter(
                (usage) =>
                  !stated.usages.some((other) => other.ref === usage.ref),
              ),
            ],
            owner: stated.owner,
            viaMethod: stated.viaMethod,
          };
        })
        .filter((sighting) => sighting.usages.length);
      // A call on an object repeats the algorithm its constructor names, so
      // it opens no range of its own.
      const primary = sightings.filter((sighting) => !sighting.viaMethod);
      for (const sighting of sightings) {
        const fnode = sighting.entry.fnode;
        if (!fnode.parentFileName) {
          continue;
        }
        // Operations are read from this sighting node up to the next one:
        // the nodes in between are the calls that consume the
        // algorithm it names, while earlier and later nodes belong to other
        // algorithms' uses.
        const nextPosition = sighting.viaMethod
          ? sighting.position + 1
          : (primary.find((other) => other.position > sighting.position)
              ?.position ?? codeEntries.length);
        const consuming = consumingEntries(
          codeEntries,
          python,
          sighting,
          nextPosition,
        );
        const operations = flowOperationHints(
          consuming.map((entry) => entry.code),
        );
        for (const entry of consuming) {
          if (isPythonFlowNode(entry.fnode)) {
            for (const operation of pythonOperationHints(
              entry.fnode,
              python.get(entry).owner,
            )) {
              operations.add(operation);
            }
          }
        }
        const sighted = {
          fnode,
          operations,
          calls: consuming
            .filter(({ fnode: call }) => isCryptoCallNode(call))
            .map(({ fnode: call }) => operationNodeKey(call)),
          frames: aframe,
          cpurls,
          python: isPythonFlowNode(fnode),
          usages: sighting.usages,
          ownerKey: sighting.owner
            ? `${fnode.parentFileName}|${sighting.owner}`
            : undefined,
        };
        if (sighting.viaMethod && sighted.ownerKey) {
          methodSightings.push(sighted);
        } else {
          recordSighting(sighted);
        }
      }
    }
  }
  // A method call adds its operations to the algorithm its file constructs,
  // and is a sighting of its own only where the file constructs none.
  for (const sighted of methodSightings) {
    const constructed = constructedByOwner.get(sighted.ownerKey);
    if (!constructed) {
      recordSighting(sighted);
      continue;
    }
    for (const record of constructed) {
      addOperations(record, sighted);
      for (const cpurl of sighted.cpurls) {
        cryptoGeneratePurls[cpurl].add(record.parsed.ref);
      }
    }
  }
  const cryptoComponents = [];
  const cryptoEntryFunctions = new Map();
  for (const cref of Object.keys(cryptoComponentsMap)) {
    const record = cryptoComponentsMap[cref];
    const { parsed, component } = record;
    const algoProps = applyFlowAlgorithmProperties(component, parsed);
    if (record.paddings.size === 1) {
      algoProps.padding = [...record.paddings][0];
    }
    const fitting = record.python
      ? operationsForPrimitive(record.operations, algoProps.primitive)
      : record.operations;
    const cryptoFunctions = CRYPTO_FUNCTIONS_ORDER.filter((fn) =>
      fitting.has(fn),
    );
    if (cryptoFunctions.length) {
      algoProps.cryptoFunctions = cryptoFunctions;
    }
    // A flow from a framework input that runs into one of the calls gives
    // the call stack from the entry point (#4967).
    const entry = entryFlowFacts(entryCalls, record.calls, record.operations);
    if (entry.entries.length) {
      cryptoEntryFunctions.set(cref, entry.entries);
    }
    applyCryptoReach(component, {
      tool: "atom",
      frames: entry.frames,
      engine: "atom-reachables",
      protects: entry.protects,
    });
    // Otherwise the flow that sighted the algorithm is its callstack: the
    // frames of its statements, bounded.
    if (!entry.frames && record.frames?.length) {
      const seenFrames = new Set();
      const frames = [];
      for (const frame of record.frames) {
        const key = `${frame.fullFilename}:${frame.line}:${frame.function}`;
        if (seenFrames.has(key)) {
          continue;
        }
        seenFrames.add(key);
        // `module` is required in a callstack frame (1.5 and later); a C or
        // C++ flow node has no enclosing class, so it is the empty string.
        frames.push({
          module: frame.module || "",
          function: frame.function || undefined,
          fullFilename: frame.fullFilename,
          line: frame.line || undefined,
          column: frame.column || undefined,
        });
        if (frames.length >= 8) {
          break;
        }
      }
      applyCryptoReach(component, {
        tool: "atom",
        frames,
        engine: "atom-reachables",
        granularity: "statement",
      });
    }
    cryptoComponents.push(component);
  }
  return {
    dataFlowFrames: dfFrames,
    cryptoComponents,
    cryptoEntryFunctions,
    cryptoGeneratePurls,
  };
}

/**
 * Names, on each crypto component, the annotated routes whose handler's input
 * flows into it.
 *
 * @param {Object[]} cryptoComponents Components of the reachables flows
 * @param {Map<string, Object[]>} entryFunctions Entry functions by bom-ref
 * @param {Object} usageSlice atom usages slice, which states the annotations
 * @returns {void}
 */
function attachAtomExposure(cryptoComponents, entryFunctions, usageSlice) {
  if (!entryFunctions?.size || !usageSlice) {
    return;
  }
  const routesOf = annotatedRoutes(usageSlice);
  for (const component of cryptoComponents) {
    const routes = new Set(
      (entryFunctions.get(component["bom-ref"]) || []).flatMap(routesOf),
    );
    applyCryptoReach(component, {
      tool: "atom",
      exposedBy: [...routes].sort(compareCodeUnits),
    });
  }
}

// Most frames a synthesized stack collects from the ranked single-frame stacks
const MAX_SYNTHESIZED_FRAMES = 8;

// The most distinct frames of one stack a component's callstack evidence
// keeps, from the head of the flow. A flow hands its whole stack to every
// purl it names, so without a bound the BOM grows with the product of a
// flow's frames and purls, both of which a scanned slice decides.
const MAX_STACK_FRAMES = 128;

let warnedStackFramesCut = false;

const frameKey = (frame) =>
  `${frame.fullFilename}#${frame.line || ""}#${frame.column || ""}`;

const dedupeFrames = (frames) => {
  const seen = new Set();
  const out = [];
  for (const frame of frames) {
    if (out.length >= MAX_STACK_FRAMES) {
      break;
    }
    const key = frameKey(frame);
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    out.push(frame);
  }
  return out;
};

const stackScore = (stack) => {
  const deduped = dedupeFrames(stack);
  const uniqueFiles = new Set(deduped.map((frame) => frame.fullFilename)).size;
  return uniqueFiles * 100 + deduped.length;
};

/**
 * The stacks framePicker chooses from, best first: frames without a file
 * dropped, repeated frames removed, ranked by the files and then the frames
 * they span. The sort is stable, so equally ranked stacks keep their order.
 *
 * @param {Array} dfFrames Data flow frames
 * @returns {Array[]} Ranked stacks
 */
function rankStacks(dfFrames) {
  if (!dfFrames?.length) {
    return [];
  }
  return dfFrames
    .filter((stack) => Array.isArray(stack) && stack.length)
    .map((stack) =>
      stack.filter(
        (frame) => frame?.fullFilename && frame.fullFilename !== "<unknown>",
      ),
    )
    .filter((stack) => stack.length)
    .map((stack) => {
      const deduped = dedupeFrames(stack);
      if (
        !warnedStackFramesCut &&
        deduped.length >= MAX_STACK_FRAMES &&
        stack.length > deduped.length
      ) {
        warnedStackFramesCut = true;
        console.warn(
          `WARN: Call stack evidence keeps at most the first ${MAX_STACK_FRAMES} distinct frames of a flow; longer flows are shortened.`,
        );
      }
      return deduped;
    })
    .sort((left, right) => stackScore(right) - stackScore(left));
}

/**
 * Reduce a list of stacks to the few framePicker can still pick from when it
 * is later given them after other stacks: the best ranked one, and as many
 * more as a synthesized stack needs for its frames. framePicker() of any
 * stacks followed by the result picks what it picks when given all of
 * dfFrames after them, so stacks that many components share are ranked once
 * instead of once per component.
 *
 * @param {Array} dfFrames Data flow frames
 * @returns {Array[]} Ranked stacks, at most MAX_SYNTHESIZED_FRAMES of them,
 *   or the first stack when none is usable
 */
export function framePickerCandidates(dfFrames) {
  const rankedStacks = rankStacks(dfFrames);
  if (!rankedStacks.length) {
    // None is usable; one is kept so the caller still sees there were some
    return (dfFrames || []).slice(0, 1);
  }
  const candidates = [];
  const seen = new Set();
  for (const stack of rankedStacks) {
    if (seen.size >= MAX_SYNTHESIZED_FRAMES) {
      break;
    }
    const before = seen.size;
    for (const frame of stack) {
      seen.add(frameKey(frame));
    }
    // A stack of frames already seen adds nothing to a synthesized stack
    if (seen.size > before) {
      candidates.push(stack);
    }
  }
  return candidates;
}

/**
 * Method to pick a callstack frame as an evidence. This method is required since CycloneDX 1.5 accepts only a single frame as evidence.
 * A stack keeps at most MAX_STACK_FRAMES distinct frames, from the head of
 * the flow.
 *
 * @param {Array} dfFrames Data flow frames
 * @returns
 */
export function framePicker(dfFrames) {
  const rankedStacks = rankStacks(dfFrames);
  if (!rankedStacks.length) {
    return undefined;
  }
  const best = rankedStacks[0];
  const bestUniqueFiles = new Set(best.map((frame) => frame.fullFilename)).size;
  if (bestUniqueFiles >= 2 || best.length >= 2) {
    return best;
  }
  const synthesized = [];
  const seen = new Set();
  for (const stack of rankedStacks) {
    for (const frame of stack) {
      const key = frameKey(frame);
      if (seen.has(key)) {
        continue;
      }
      seen.add(key);
      synthesized.push(frame);
      if (synthesized.length >= MAX_SYNTHESIZED_FRAMES) {
        return synthesized;
      }
    }
  }
  return synthesized.length ? synthesized : best;
}

/**
 * Method to simplify types. For example, arrays ending with [] could be simplified.
 *
 * @param {string} typeFullName Full name of the type to simplify
 * @returns Simplified type string
 */
export function simplifyType(typeFullName) {
  return typeFullName.replace("[]", "");
}

/**
 * Reduce a full type signature to its enclosing class type for a given language.
 *
 * Strips method, call, and member qualifiers from the signature using language
 * specific rules (e.g. java method selectors, javascript `::`/`new`/`await`,
 * python module/body suffixes) and returns the simplified class type via
 * {@link simplifyType}.
 *
 * @param {string} language Application language
 * @param {string} typeFullName Full type signature to reduce
 * @returns {string|undefined} Enclosing class type or `undefined` when it cannot be resolved
 */
export function getClassTypeFromSignature(language, typeFullName) {
  if (["java", "jar"].includes(language) && typeFullName.includes(":")) {
    typeFullName = typeFullName.split(":")[0];
    const tmpA = typeFullName.split(".");
    tmpA.pop();
    typeFullName = tmpA.join(".");
  } else if (["javascript", "js", "ts", "typescript"].includes(language)) {
    typeFullName = typeFullName.replace("new: ", "").replace("await ", "");
    if (typeFullName.includes(":")) {
      const tmpA = typeFullName.split("::")[0].replace(/:/g, "/").split("/");
      if (tmpA.length > 1) {
        tmpA.pop();
      }
      typeFullName = tmpA.join("/");
    }
  } else if (["python", "py"].includes(language)) {
    if (typeFullName.includes("/")) {
      typeFullName = typeFullName.split("/").pop();
    }
    typeFullName = typeFullName
      .replace(".py:<module>", "")
      .replace(/\//g, ".")
      .replace(".<metaClassCallHandler>", "")
      .replace(".<fakeNew>", "")
      .replace(".<body>", "")
      .replace(".__iter__", "")
      .replace(".__init__", "");
  } else if (["php"].includes(language)) {
    typeFullName = typeFullName.split("->")[0].split("::")[0];
  } else if (["ruby"].includes(language)) {
    if (
      ["<empty>"].includes(typeFullName) ||
      typeFullName.startsWith("__core.")
    ) {
      return undefined;
    }
    typeFullName = typeFullName.split(" ").pop();
  }
  if (
    typeFullName.startsWith("<unresolved") ||
    typeFullName.startsWith("<operator") ||
    typeFullName.startsWith("<unknownFullName")
  ) {
    return undefined;
  }
  if (typeFullName.includes("$")) {
    typeFullName = typeFullName.split("$")[0];
  }
  return simplifyType(typeFullName);
}

const JS_LANGUAGES = ["javascript", "js", "ts", "typescript"];

/**
 * Add every location of a set to a purl's locations (Set.add takes a single value).
 *
 * @param {Set<string>} target purl location set
 * @param {Set<string>|undefined} locations locations to add
 */
function addAllLocations(target, locations) {
  for (const l of locations || []) {
    target.add(l);
  }
}

/**
 * npm package name of a JavaScript module specifier: `@scope/pkg/sub` -> `@scope/pkg`,
 * `lodash/fp` -> `lodash`. Node.js builtins (`node:fs`, `fs`) are not packages.
 *
 * @param {string} module module specifier
 * @returns {string|undefined} package name
 */
export function jsPackageOfModule(module) {
  if (!module || module.startsWith("node:") || module.startsWith(".")) {
    return undefined;
  }
  const parts = module.split("/");
  const pkg = module.startsWith("@") ? parts.slice(0, 2).join("/") : parts[0];
  if (isNodeBuiltin(pkg)) {
    return undefined;
  }
  return pkg;
}

function isNodeBuiltin(name) {
  return NODE_BUILTINS.has(name);
}

// Bun also lists the npm packages it replaces with its own code, and its own
// modules. Here those are not Node.js builtins: `undici` and `ws` are packages
// the application depends on.
const NODE_BUILTINS = new Set(
  builtinModules.filter(
    (name) =>
      !["bun", "undici", "ws"].includes(name) && !name.startsWith("bun:"),
  ),
);

const importsIndexCache = new WeakMap();

/**
 * Index the imported names of every purl, once per imports map, so that a type
 * is looked up by name rather than compared with every import of every purl.
 * The index is kept with the map, like the one of `jsPurlsByPackage`: the
 * imports are seeded before the slices are parsed.
 *
 * @param {Object<string, string[]>} purlImportsMap purl -> imported modules and symbols
 * @returns {{ purlsByName: Map<string, Set<string>>, purlOrder: Map<string, number> }} imported name -> purls, and purl -> its position in the map
 */
function indexImports(purlImportsMap) {
  let importsIndex = importsIndexCache.get(purlImportsMap);
  if (!importsIndex) {
    importsIndex = {
      importsMap: purlImportsMap,
      purlsByName: new Map(),
      purlOrder: new Map(),
    };
    for (const [apurl, apurlImports] of Object.entries(purlImportsMap)) {
      importsIndex.purlOrder.set(apurl, importsIndex.purlOrder.size);
      for (const aimp of apurlImports || []) {
        if (typeof aimp !== "string" || !aimp) {
          continue;
        }
        if (!importsIndex.purlsByName.has(aimp)) {
          importsIndex.purlsByName.set(aimp, new Set());
        }
        importsIndex.purlsByName.get(aimp).add(apurl);
      }
    }
    importsIndexCache.set(purlImportsMap, importsIndex);
  }
  return importsIndex;
}

/**
 * Purls that import any of the names.
 *
 * @param {Object} importsIndex index of an imports map (see `indexImports`)
 * @param {string[]} names imported names
 * @param {Iterable<string>} [morePurls] purls to return along with them
 * @returns {string[]} purls in the order of the imports map, the order a walk over the map finds them in
 */
function purlsImporting(importsIndex, names, morePurls = []) {
  const purls = new Set(morePurls);
  for (const aname of names) {
    for (const apurl of importsIndex.purlsByName.get(aname) || []) {
      purls.add(apurl);
    }
  }
  return Array.from(purls).sort(
    (a, b) => importsIndex.purlOrder.get(a) - importsIndex.purlOrder.get(b),
  );
}

// What may follow a claimed name in a type, per language: the namespace
// separator or the start of a member.
const NAME_BOUNDARIES = {
  java: ["."],
  php: ["\\", ".", "::", "->", "("],
  python: [".", ":"],
  ruby: [".", "#", "("],
};

/**
 * The spelling claims and types are compared in: without the separators around
 * it (composer's PSR-4 keys end in one, a Ruby constant path can start with
 * one), and with Ruby's `::` written as the `.` atom joins resolved methods
 * with. A Ruby call written as `<tmp-0> = Faraday::Connection.initialize` is
 * reduced to the constant path. PHP names are case-insensitive, so they are
 * compared in lower case.
 *
 * @param {string} language Application language
 * @param {string} name Namespace, import name, module or type
 * @returns {string} canonical name, empty when nothing is left
 */
function canonicalName(language, name) {
  let text = `${name ?? ""}`.trim();
  if (language === "php") {
    text = text.toLowerCase();
  }
  let separator = language === "php" ? "\\" : ".";
  if (language === "ruby") {
    text = text.split(" ").pop().replace(/::/g, separator);
  } else if (language === "java") {
    separator = "";
  }
  let start = 0;
  let end = text.length;
  while (separator && text[start] === separator) {
    start++;
  }
  while (separator && end > start && text[end - 1] === separator) {
    end--;
  }
  return text.slice(start, end);
}

/**
 * Whether a claimed name that the type starts with ends on a name boundary of
 * the type, so `requests` does not claim `requests_oauthlib`. A PHP PSR-0
 * prefix may end in `_` (`Twig_`), and one without a namespace may continue
 * with `_` (`HTMLPurifier_Config`).
 *
 * @param {string} language Application language
 * @param {string} type canonical type
 * @param {string} name canonical claimed name the type starts with
 * @returns {boolean} true when the claim covers the type
 */
function endsOnNameBoundary(language, type, name) {
  if (name.length === type.length) {
    return true;
  }
  if (
    language === "php" &&
    (name.endsWith("_") || (type[name.length] === "_" && !name.includes("\\")))
  ) {
    return true;
  }
  return NAME_BOUNDARIES[language].some((boundary) =>
    type.startsWith(boundary, name.length),
  );
}

/**
 * The longest claimed name covering a type. The type's prefixes are looked up,
 * one for each length the claims have, rather than every claim compared.
 *
 * @param {Map<string, *>} claimsByName canonical claimed name -> claimants
 * @param {number[]} nameLengths lengths of the claimed names, longest first
 * @param {string} language Application language
 * @param {string} type canonical type
 * @returns {string|undefined} the claimed name
 */
function longestClaimedName(claimsByName, nameLengths, language, type) {
  for (const length of nameLengths) {
    if (length > type.length) {
      continue;
    }
    const name = type.slice(0, length);
    if (claimsByName.has(name) && endsOnNameBoundary(language, type, name)) {
      return name;
    }
  }
  return undefined;
}

function namesByDescendingLength(claimsByName) {
  return Array.from(
    new Set(Array.from(claimsByName.keys(), (name) => name.length)),
  ).sort((a, b) => b - a);
}

/**
 * The imports index in one language's canonical spelling, built once per map.
 *
 * @param {Object} importsIndex index of an imports map (see `indexImports`)
 * @param {string} language Application language
 * @returns {Object} claimed names, their lengths and the composer purls by package
 */
function prefixIndex(importsIndex, language) {
  importsIndex.byLanguage ??= new Map();
  let index = importsIndex.byLanguage.get(language);
  if (index) {
    return index;
  }
  const purlsByName = new Map();
  for (const [aimp, purls] of importsIndex.purlsByName) {
    const name = canonicalName(language, aimp);
    if (!name) {
      continue;
    }
    if (!purlsByName.has(name)) {
      purlsByName.set(name, new Set());
    }
    for (const apurl of purls) {
      purlsByName.get(name).add(apurl);
    }
  }
  index = {
    purlsByName,
    nameLengths: namesByDescendingLength(purlsByName),
    sortedNames:
      language === "ruby" ? Array.from(purlsByName.keys()).sort() : [],
    composerPurls: new Map(),
  };
  if (language === "php") {
    for (const apurl of importsIndex.purlOrder.keys()) {
      const parts = splitPurlLoose(apurl);
      if (parts?.type !== "composer") {
        continue;
      }
      const name = `${parts.namespace ?? ""}/${parts.name}`.toLowerCase();
      if (!index.composerPurls.has(name)) {
        index.composerPurls.set(name, []);
      }
      index.composerPurls.get(name).push(apurl);
    }
  }
  importsIndex.byLanguage.set(language, index);
  return index;
}

/**
 * Add the purls of the longest claim covering a type and, for Ruby when asked,
 * of the claims below the type: a gem can list only the constants nested in the
 * namespace a type names.
 */
function addClaimingPurls(purls, index, language, type, withNested) {
  const claimed = longestClaimedName(
    index.purlsByName,
    index.nameLengths,
    language,
    type,
  );
  for (const apurl of index.purlsByName.get(claimed) || []) {
    purls.add(apurl);
  }
  if (!withNested || language !== "ruby" || !type) {
    return;
  }
  // The claims below the type are a run of the sorted names
  const below = `${type}.`;
  let start = 0;
  let end = index.sortedNames.length;
  while (start < end) {
    const mid = (start + end) >>> 1;
    if (index.sortedNames[mid] < below) {
      start = mid + 1;
    } else {
      end = mid;
    }
  }
  for (; index.sortedNames[start]?.startsWith(below); start++) {
    for (const apurl of index.purlsByName.get(index.sortedNames[start])) {
      purls.add(apurl);
    }
  }
}

/**
 * The purls a php, python or ruby type is credited to: those of the longest
 * claim that covers it on a name boundary, all of them when packages share the
 * claim. An installed composer vendor directory overrides the claims for a
 * class whose file it holds.
 *
 * @param {Object} importsIndex index of an imports map (see `indexImports`)
 * @param {string} language Application language
 * @param {string} atype type name
 * @param {Function} [classResolver] composer class file lookup, see `createComposerClassResolver`
 * @param {boolean} [withNested] also credit the Ruby gems claiming names below the type
 * @returns {string[]} purls in the order of the imports map
 */
function purlsImportingPrefix(
  importsIndex,
  language,
  atype,
  classResolver,
  withNested = true,
) {
  const index = prefixIndex(importsIndex, language);
  if (language === "php" && classResolver) {
    const resolved = classResolver(atype).flatMap(
      (name) => index.composerPurls.get(name) || [],
    );
    if (resolved.length) {
      return purlsImporting(importsIndex, [], resolved);
    }
  }
  const purls = new Set();
  const type = canonicalName(language, atype);
  const declared =
    language === "php"
      ? phpDeclaredTypePurls(phpDeclaredNames(importsIndex.importsMap), atype)
      : undefined;
  if (declared) {
    return purlsImporting(importsIndex, [], declared);
  }
  addClaimingPurls(purls, index, language, type, withNested);
  // A constant path nothing claims is looked up by its top-level namespace
  if (!purls.size && language === "ruby" && atype.includes("::")) {
    addClaimingPurls(purls, index, language, type.split(".")[0], withNested);
  }
  return purlsImporting(importsIndex, [], purls);
}

const jsPurlsByPackageCache = new WeakMap();

function jsPurlsByPackage(purlImportsMap) {
  let byPackage = jsPurlsByPackageCache.get(purlImportsMap);
  if (!byPackage) {
    // keyed by module names read from scanned sources: no prototype
    byPackage = Object.create(null);
    for (const apurl of Object.keys(purlImportsMap || {})) {
      try {
        const purlObj = Purl.parse(apurl);
        if (purlObj.type !== "npm") {
          continue;
        }
        const name = purlObj.namespace
          ? `${purlObj.namespace}/${purlObj.name}`
          : purlObj.name;
        (byPackage[name] = byPackage[name] || []).push(apurl);
      } catch (_e) {
        // not a valid purl
      }
    }
    jsPurlsByPackageCache.set(purlImportsMap, byPackage);
  }
  return byPackage;
}

/**
 * Attribute a JavaScript usage's module-qualified entries to the packages providing them.
 *
 * Each call entry with a `module` is a use of that module's package at the call's line. When
 * the slice's object is an import binding (defined by a require/import naming the module),
 * every call the object takes part in is a use of that package too.
 *
 * @param {Object} ausage usage entry of an object slice
 * @param {string} fileName file of the slice
 * @param {Object} purlImportsMap purl -> imported modules and symbols
 * @param {Object} purlLocationMap purl -> Set of `file#line`
 */
export function attributeJsModules(
  ausage,
  fileName,
  purlImportsMap,
  purlLocationMap,
) {
  const byPackage = jsPurlsByPackage(purlImportsMap);
  const record = (module, line) => {
    const pkg = jsPackageOfModule(module);
    if (!pkg || !line) {
      return;
    }
    for (const apurl of byPackage[pkg] || []) {
      if (!purlLocationMap[apurl]) {
        purlLocationMap[apurl] = new Set();
      }
      purlLocationMap[apurl].add(occurrenceLocationKey(fileName, line));
    }
  };
  const calls = []
    .concat(ausage?.invokedCalls || [])
    .concat(ausage?.argToCalls || []);
  for (const c of [ausage?.targetObj, ausage?.definedBy, ...calls]) {
    if (c?.module) {
      record(c.module, c.lineNumber);
    }
  }
  // Only an import binding stands for its module: a value merely returned by a package's call
  // (`const s = purl.toString()`) is not a use of that package wherever it goes.
  const definedBy = ausage?.definedBy;
  const isImportBinding =
    definedBy?.name === "require" ||
    definedBy?.name === "import" ||
    /^(require|import)\(/.test(definedBy?.code || "");
  const bindingModule = isImportBinding ? definedBy?.module : undefined;
  if (bindingModule) {
    for (const c of calls) {
      record(bindingModule, c?.lineNumber);
    }
  }
}

/**
 * Attribute a callsites slice's records to the packages providing their modules.
 *
 * Each record of `{"callsites": [...]}` (atom `callsites` command) is one external use site
 * carrying its own file, line and column; the record is an occurrence of every purl whose
 * package matches the record's module. A record with a column (0 or more; atom writes -1 for
 * none) is keyed `file:line:col`, so two use sites on one line are two occurrences, and its
 * occurrence carries the column as `offset` and `module` joined with `path` by `.` as
 * `symbol`. A record without a column keys the line (`file#line`) and its occurrence carries
 * the `symbol` alone; a record without a `path` leaves the symbol at the bare `module`.
 *
 * @param {Object} callsitesSlice callsites slice with a `callsites` array
 * @param {Object} purlImportsMap purl -> imported modules and symbols
 * @param {Object} purlLocationMap purl -> Set of occurrence keys
 * @param {Object} [purlSymbolMap] purl -> occurrence key -> symbol, filled in place
 */
export function attributeJsCallsites(
  callsitesSlice,
  purlImportsMap,
  purlLocationMap,
  purlSymbolMap = {},
) {
  const byPackage = jsPurlsByPackage(purlImportsMap);
  for (const record of callsitesSlice?.callsites || []) {
    const pkg = jsPackageOfModule(record?.module);
    if (!pkg || !(record.line > 0)) {
      continue;
    }
    const key = occurrenceLocationKey(record.file, record.line, record.col);
    const symbol = record.path
      ? `${record.module}.${record.path}`
      : record.module;
    for (const apurl of byPackage[pkg] || []) {
      if (!purlLocationMap[apurl]) {
        purlLocationMap[apurl] = new Set();
      }
      purlLocationMap[apurl].add(key);
      // The first symbol a key carries wins, so a re-run over a previous
      // output, which seeds the symbol the first run wrote, stays stable.
      if (symbol) {
        const symbols = (purlSymbolMap[apurl] ??= {});
        if (symbols[key] === undefined) {
          symbols[key] = symbol;
        }
      }
    }
  }
}

/**
 * The component names that stand for a language's runtime or standard library.
 *
 * A builtin callsites record has no import to match, so it can only belong to
 * the component that ships the language itself. The names are matched
 * case-insensitively against the component name and the name part of its purl.
 */
const JVM_RUNTIME_NAMES = [
  "java",
  "jdk",
  "openjdk",
  "temurin",
  "corretto",
  "zulu",
  "graalvm",
  "liberica",
  "dragonwell",
];
const C_RUNTIME_NAMES = ["glibc", "musl", "libc", "libstdc++"];
const RUNTIME_COMPONENT_NAMES = {
  python: ["python", "python3", "cpython", "pypy"],
  java: JVM_RUNTIME_NAMES,
  jar: JVM_RUNTIME_NAMES,
  android: [...JVM_RUNTIME_NAMES, "android"],
  php: ["php"],
  ruby: ["ruby"],
  c: C_RUNTIME_NAMES,
  cpp: C_RUNTIME_NAMES,
};

/**
 * The `-l` spellings evinse accepts for a language whose callsites records
 * follow another language's attribution rule.
 */
const CALLSITES_LANGUAGE_ALIASES = {
  py: "python",
  python3: "python",
  kotlin: "java",
  kt: "java",
  nodejs: "js",
  "c++": "cpp",
};

/**
 * The single runtime or standard-library component of a BOM, when there is
 * exactly one.
 *
 * A builtin record goes to this component; with no candidate, or with two
 * (a BOM listing both glibc and musl, say), it goes to nothing: which of two
 * standard libraries a call resolved to is not written anywhere the BOM or
 * the slice can see.
 *
 * @param {string} language Application language
 * @param {Object[]} withPurl Components of the input BOM that have a purl
 * @returns {Object|undefined} The runtime component, when there is exactly one
 */
function runtimeComponent(language, withPurl) {
  const names = RUNTIME_COMPONENT_NAMES[language];
  if (!names?.length) {
    return undefined;
  }
  const candidates = withPurl.filter((c) => {
    const componentName = `${c.name || ""}`.toLowerCase();
    if (names.includes(componentName)) {
      return true;
    }
    const purlParts = splitPurlLoose(c.purl);
    return purlParts && names.includes(`${purlParts.name}`.toLowerCase());
  });
  return candidates.length === 1 ? candidates[0] : undefined;
}

/**
 * Index purl claims by the names they claim, for the longest-prefix lookup.
 *
 * @param {Object[]} claims purl claims `{purl, package, names}`
 * @returns {{packagesByName: Map<string, Set<string>>, purlsByPackage: Map<string, Set<string>>, nameLengths: number[]}}
 *   The packages claiming each name, the purls of each package and the name
 *   lengths, longest first
 */
function indexClaims(claims) {
  const packagesByName = new Map();
  const purlsByPackage = new Map();
  for (const claim of claims || []) {
    if (!claim?.purl || !claim.package) {
      continue;
    }
    if (!purlsByPackage.has(claim.package)) {
      purlsByPackage.set(claim.package, new Set());
    }
    purlsByPackage.get(claim.package).add(claim.purl);
    for (const name of claim.names || []) {
      if (typeof name !== "string" || !name) {
        continue;
      }
      if (!packagesByName.has(name)) {
        packagesByName.set(name, new Set());
      }
      packagesByName.get(name).add(claim.package);
    }
  }
  return {
    packagesByName,
    purlsByPackage,
    nameLengths: namesByDescendingLength(packagesByName),
  };
}

/**
 * The purls whose import or namespace claim covers a record's module, by the
 * longest matching prefix, when exactly one package does.
 *
 * A claim matches when it equals the module or continues into it on a name
 * boundary (`endsOnNameBoundary`): the composer namespace `Acme\Widgets`
 * covers `Acme\Widgets\Widget`, the gem namespace `Faraday` covers
 * `Faraday::Middleware`, the maven namespace `org.apache.commons.io` covers
 * the class `org.apache.commons.io.FileUtils`, the pypi import `zope.interface`
 * covers `zope.interface.declarations` and beats another package's claim on
 * plain `zope`. Every purl of the winning package is credited, the versions
 * included, the way the npm rule credits every purl of a package. Two
 * different packages claiming the longest matching prefix leave the record
 * unattributed: a name two packages share is not resolved by guessing.
 *
 * @param {Object} claimIndex Index from `indexClaims`
 * @param {string} module The record's module, in canonical spelling
 * @param {string} language Application language, `java` for the JVM
 * @returns {string[]} The purls of the single claiming package, or an empty array
 */
function purlsByLongestPrefixClaim(claimIndex, module, language) {
  const claimed = longestClaimedName(
    claimIndex.packagesByName,
    claimIndex.nameLengths,
    language,
    module,
  );
  const packages = claimIndex.packagesByName.get(claimed);
  if (packages?.size !== 1) {
    return [];
  }
  const [winner] = packages;
  return [...claimIndex.purlsByPackage.get(winner)];
}

/**
 * The jars whose class names cover a java type: the class itself, a class
 * nested in it, or a class below the package it names. The store matches text,
 * without regard to case and anywhere in the record, the POM included, so its
 * hits are checked against the class names.
 *
 * @param {Object} dbObjMap DB models handle with the Namespaces model
 * @param {string} typeName java type or package name
 * @returns {Promise<Object[]>} the matching rows
 */
async function findJarsByType(dbObjMap, typeName) {
  const rows = await dbObjMap.Namespaces.findAll({
    attributes: ["purl", "data"],
    where: { data: { like: `%${typeName}%` } },
  });
  const name = simplifyType(typeName);
  return (rows || []).filter((row) =>
    row.data?.namespaces?.some?.(
      (entry) =>
        `${entry}`.startsWith(name) &&
        [undefined, ".", "$"].includes(`${entry}`[name.length]),
    ),
  );
}

/**
 * The maven namespace claims the evidence database holds, one per purl with
 * the namespaces of its jars.
 *
 * @param {Object} dbObjMap DB models handle with the Namespaces model
 * @returns {Promise<Object[]>} purl claims `{purl, package, names}`
 */
async function mavenNamespaceClaims(dbObjMap) {
  const claims = [];
  if (!dbObjMap?.Namespaces) {
    return claims;
  }
  const rows = await dbObjMap.Namespaces.findAll({
    attributes: ["purl", "data"],
  });
  for (const row of rows || []) {
    let namespaces;
    try {
      const data =
        typeof row.data === "string" ? JSON.parse(row.data) : row.data;
      namespaces = data?.namespaces;
    } catch (_e) {
      continue;
    }
    if (row.purl && Array.isArray(namespaces) && namespaces.length) {
      const parts = splitPurlLoose(row.purl);
      claims.push({
        purl: row.purl,
        package: parts
          ? `${parts.type}/${parts.namespace ?? ""}/${parts.name}`
          : row.purl,
        names: namespaces,
      });
    }
  }
  return claims;
}

/**
 * Attribute a callsites slice's records to the components providing their
 * modules.
 *
 * atom writes callsites for every language it reads, so evinse reads the slice
 * for every language, too. Each record of `{"callsites": [...]}` is one
 * external use site carrying its own file, line and column; a record is an
 * occurrence of every purl attributed to it. The attribution order is the
 * record's `purl` when it names a component of the BOM (atom fills it where
 * it is unambiguous), then the ecosystem rule, then, for a `builtin` record,
 * the BOM's single runtime or standard-library component. A record nothing
 * attributes is counted but produces no occurrence.
 *
 * The ecosystem rules: npm through the package of the module specifier
 * (`jsPackageOfModule`, every purl of the package); pypi, composer and gem
 * through the import or namespace claims of the input BOM's components, by
 * longest prefix; maven through the namespaces the evidence database holds
 * for the BOM's jars; C and C++ through the include resolver. A gem without
 * collected names is matched by its own name (see `rubyNames.js`), and a
 * `builtin` Ruby record goes to the gem that replaces the library it names,
 * such as `date` or `json`, when the BOM lists one. JavaScript keeps
 * `attributeJsCallsites` and its own version resolution, since atom leaves the
 * purl out for npm packages installed in several versions.
 *
 * @param {Object} callsitesSlice callsites slice with a `callsites` array
 * @param {string} language Application language
 * @param {Object[]} components Components of the input BOM
 * @param {Object} purlImportsMap purl -> imported modules and symbols
 * @param {Object} purlLocationMap purl -> Set of occurrence keys
 * @param {Object} purlSymbolMap purl -> occurrence key -> symbol, filled in place
 * @param {Object} dbObjMap DB models handle, for the maven namespaces
 * @param {string} dirPath Project directory
 * @param {Object} options CLI options
 * @param {Object} [ruby] For Ruby: `userDefinedTypesMap`, the types the sources
 *   declare, and `gemNamesFrom`, purl -> Set of the sources of the constant
 *   names its records were matched by, filled in place
 * @returns {Promise<Object>} Counts of the records attributed by each rule
 */
export async function attributeCallsites(
  callsitesSlice,
  language,
  components,
  purlImportsMap,
  purlLocationMap,
  purlSymbolMap,
  dbObjMap,
  dirPath,
  options = {},
  { userDefinedTypesMap, gemNamesFrom = {} } = {},
) {
  const records = (callsitesSlice?.callsites || []).filter(Boolean);
  const stats = {
    records: records.length,
    byPurl: 0,
    byEcosystem: 0,
    byRuntime: 0,
    unattributed: 0,
  };
  if (!records.length) {
    return stats;
  }
  language = CALLSITES_LANGUAGE_ALIASES[language] || language;
  if (language === "ruby") {
    // Those of byEcosystem that a guess from the gem's name attributed
    stats.byConvention = 0;
  }
  const logStats = () =>
    console.log(
      `Callsites attribution: ${stats.records} records; ${stats.byPurl} by purl, ${stats.byEcosystem} by the ecosystem rule${stats.byConvention ? ` (${stats.byConvention} of them by the naming convention of gems)` : ""}, ${stats.byRuntime} to the runtime, ${stats.unattributed} unattributed.`,
    );
  if (JS_LANGUAGES.includes(language)) {
    attributeJsCallsites(
      callsitesSlice,
      purlImportsMap,
      purlLocationMap,
      purlSymbolMap,
    );
    const byPackage = jsPurlsByPackage(purlImportsMap);
    for (const record of records) {
      const pkg = jsPackageOfModule(record?.module);
      if (pkg && (byPackage[pkg] || []).length && record.line > 0) {
        stats.byEcosystem++;
      } else {
        stats.unattributed++;
      }
    }
    logStats();
    return stats;
  }
  const withPurl = (components || []).filter((c) => c?.purl);
  const componentByPurl = new Map(withPurl.map((c) => [c.purl, c]));
  // A record's purl and the component's can differ in qualifiers (jar scans
  // write `?type=jar`, atom's record purl carries none), so the match is on
  // the package coordinates. Two components sharing the coordinates stay
  // unattributed, like a shared name.
  const purlCoordinates = (purl) => {
    const parts = splitPurlLoose(purl);
    if (!parts) {
      return undefined;
    }
    return `${parts.type}/${parts.namespace ?? ""}/${parts.name}@${parts.version ?? ""}`;
  };
  const componentsByCoordinates = new Map();
  for (const c of withPurl) {
    const key = purlCoordinates(c.purl);
    if (!key) {
      continue;
    }
    if (componentsByCoordinates.has(key)) {
      componentsByCoordinates.set(key, undefined);
    } else {
      componentsByCoordinates.set(key, c);
    }
  }
  const componentForRecordPurl = (purl) => {
    if (componentByPurl.has(purl)) {
      return componentByPurl.get(purl);
    }
    const key = purlCoordinates(purl);
    return key ? componentsByCoordinates.get(key) : undefined;
  };
  const runtime = runtimeComponent(language, withPurl);
  // The import and namespace claims of the components, read the same
  // properties the usages attribution reads (`initFromSbom`).
  const ecosystemType = { python: "pypi", php: "composer", ruby: "gem" }[
    language
  ];
  const claims = [];
  if (ecosystemType) {
    for (const [purl, names] of Object.entries(purlImportsMap || {})) {
      const purlParts = splitPurlLoose(purl);
      if (purlParts?.type === ecosystemType && Array.isArray(names)) {
        claims.push({
          purl,
          names: names.map((name) => canonicalName(language, name)),
          package: `${purlParts.type}/${purlParts.namespace ?? ""}/${purlParts.name}`,
        });
      }
    }
  }
  const claimIndex = indexClaims(claims);
  const rubyConstants =
    language === "ruby"
      ? createRubyConstantResolver(
          withPurl,
          claims.map(({ purl }) => ({ purl, names: purlImportsMap[purl] })),
          userDefinedTypesMap,
          dirPath,
        )
      : undefined;
  const classResolver =
    language === "php" ? createComposerClassResolver(dirPath) : undefined;
  const purlsByComposerName = new Map();
  for (const claim of claims) {
    const name = claim.package.slice("composer/".length).toLowerCase();
    if (!purlsByComposerName.has(name)) {
      purlsByComposerName.set(name, new Set());
    }
    purlsByComposerName.get(name).add(claim.purl);
  }
  const isJvm = ["java", "jar", "android"].includes(language);
  const mavenClaimIndex = indexClaims(
    isJvm ? await mavenNamespaceClaims(dbObjMap) : [],
  );
  // A class the BOM's own imports name exactly, from the purls claiming it
  const jvmPurlsByImport = new Map();
  if (isJvm) {
    for (const [purl, names] of Object.entries(purlImportsMap || {})) {
      for (const name of Array.isArray(names) ? names : []) {
        if (!jvmPurlsByImport.has(name)) {
          jvmPurlsByImport.set(name, new Set());
        }
        jvmPurlsByImport.get(name).add(purl);
      }
    }
  }
  const isCFamily = ["c", "cpp"].includes(language);
  let cppAttributor;
  let cppBuildDirs;
  let cppComponentForTarget;
  if (isCFamily) {
    cppBuildDirs = cmakeBuildDirCandidates(dirPath, options);
    cppAttributor = createIncludeAttributor({
      src: dirPath,
      components,
      buildDirs: cppBuildDirs,
    });
    cppComponentForTarget = createIncludeTargetResolver(withPurl);
  }
  // atom spells a C header as the include does (`openssl/ssl.h`); the record
  // of a header resolved outside the input names no absolute path, so the
  // resolver sees the spelling resolved under the project and the build
  // directories, and a header that exists at neither stays unattributed.
  const cppPurlsByModule = new Map();
  const purlsForRecord = (record) => {
    const purlComponent = record.purl && componentForRecordPurl(record.purl);
    if (purlComponent) {
      return { purls: [purlComponent.purl], source: "byPurl" };
    }
    if (record.builtin === true) {
      const gemPurls = rubyConstants?.runtimeGemOf(record.module);
      if (gemPurls?.length) {
        return { purls: gemPurls, source: "byEcosystem" };
      }
      // A builtin with no runtime component to go to is its own gap
      return runtime
        ? { purls: [runtime.purl], source: "byRuntime" }
        : { purls: [], source: "unattributed" };
    }
    if (language === "php") {
      const purls = phpRecordPurls(record, {
        names: phpDeclaredNames(purlImportsMap),
        classResolver,
        purlsByComposerName,
        prefixClaim: (name) =>
          longestClaimedName(
            claimIndex.packagesByName,
            claimIndex.nameLengths,
            language,
            name,
          ) === undefined
            ? undefined
            : purlsByLongestPrefixClaim(claimIndex, name, language),
      });
      return purls.length
        ? { purls, source: "byEcosystem" }
        : { purls: [], source: "unattributed" };
    }
    if (rubyConstants) {
      const found = rubyConstants.gemOf(record.module, record.file);
      return found
        ? { ...found, source: "byEcosystem" }
        : { purls: [], source: "unattributed" };
    }
    if (ecosystemType) {
      const purls = purlsByLongestPrefixClaim(
        claimIndex,
        canonicalName(language, record.module),
        language,
      );
      return purls.length
        ? { purls, source: "byEcosystem" }
        : { purls: [], source: "unattributed" };
    }
    if (isJvm) {
      const exact = jvmPurlsByImport.get(record.module);
      if (exact?.size === 1) {
        return { purls: [...exact], source: "byEcosystem" };
      }
      const purls = purlsByLongestPrefixClaim(
        mavenClaimIndex,
        record.module,
        "java",
      );
      return purls.length
        ? { purls, source: "byEcosystem" }
        : { purls: [], source: "unattributed" };
    }
    if (isCFamily) {
      let purls = cppPurlsByModule.get(record.module);
      if (!purls) {
        purls = [];
        const candidate = [
          resolve(dirPath, record.module),
          ...cppBuildDirs.map((d) => resolve(d, record.module)),
        ].find((p) => safeExistsSync(p));
        if (candidate) {
          const component = cppComponentForTarget(cppAttributor([candidate]));
          if (component?.purl) {
            purls = [component.purl];
          }
        }
        cppPurlsByModule.set(record.module, purls);
      }
      return purls.length
        ? { purls, source: "byEcosystem" }
        : { purls: [], source: "unattributed" };
    }
    return { purls: [], source: "unattributed" };
  };
  for (const record of records) {
    if (!(record.line > 0) || !record.file || !record.module) {
      stats.unattributed++;
      continue;
    }
    const { purls, source, namesFrom } = purlsForRecord(record);
    if (!purls.length) {
      stats[source]++;
      continue;
    }
    const key = occurrenceLocationKey(record.file, record.line, record.col);
    const symbol = record.path
      ? `${record.module}.${record.path}`
      : record.module;
    if (namesFrom === "naming-convention") {
      stats.byConvention++;
    }
    for (const purl of purls) {
      if (!purlLocationMap[purl]) {
        purlLocationMap[purl] = new Set();
      }
      purlLocationMap[purl].add(key);
      if (namesFrom) {
        (gemNamesFrom[purl] ??= new Set()).add(namesFrom);
      }
      const symbols = (purlSymbolMap[purl] ??= {});
      if (symbol && symbols[key] === undefined) {
        symbols[key] = symbol;
      }
    }
    stats[source]++;
  }
  logStats();
  return stats;
}

function addToOverrides(lKeyOverrides, atype, fileName, ausageLineNumber) {
  if (!lKeyOverrides[atype]) {
    lKeyOverrides[atype] = new Set();
  }
  lKeyOverrides[atype].add(occurrenceLocationKey(fileName, ausageLineNumber));
}

/**
 * Point the slice file options of a temporary scan at a directory the run
 * owns.
 *
 * A scan of a temporary clone or an extracted artifact deletes that
 * directory when the run ends, so slices written next to the output file
 * (the atom file among them, at about 10 MB the heaviest) would survive
 * the tree they describe or be written into a directory the operator
 * never asked to see filled. The options the operator did not name are
 * redirected into the owned directory; the ones named explicitly, such as
 * --usages-slices-file, are honored where the operator put them.
 *
 * Does nothing unless the caller marked the scan directory as temporary
 * with options.scanPathIsTemporary and created an owned directory.
 *
 * @param {Object} options CLI or request options, mutated in place
 * @param {string|undefined} evidenceDirOwned Directory the run owns under the temp root
 * @returns {string[]} The option names the call redirected
 */
export function redirectEvidenceOutputForTemporaryScan(
  options,
  evidenceDirOwned,
) {
  if (options?.scanPathIsTemporary !== true || !evidenceDirOwned) {
    return [];
  }
  const namedOptions = operatorNamedSliceFiles(options);
  const redirected = [];
  for (const option of SLICES_FILE_OPTIONS) {
    if (namedOptions.includes(option)) {
      continue;
    }
    options[option] = join(evidenceDirOwned, SLICES_FILE_OWNED_NAMES[option]);
    redirected.push(option);
  }
  return redirected;
}

/**
 * The evidence phase of a BOM run: slice the scanned sources with atom and
 * the dedicated analyzers, and fold the collected evidence back into the BOM.
 *
 * The CLI and the server run this same phase, so a request with
 * `includeCrypto` or the research profile answers with the crypto evidence
 * the CLI produces, and a failed atom run is reported the same way in both.
 * The phase runs after `postProcess` and mutates `bomNSData` in place:
 * `internalBomJson` when the BOM carries one, else `bomJson`.
 *
 * A caller that has no output file of its own (the server) gets one in a
 * request-scoped directory of the cdxgen temp root, because
 * `createEvinseFile` writes the enriched BOM to a path even when the response
 * is built in memory, and the slice artefacts are named after the language
 * beside it.
 *
 * @param {Object} bomNSData BOM data returned by `createBom`
 * @param {Object} options CLI or request options with `evidence` or `includeCrypto` on
 * @param {Object} args Parsed arguments; only `args._` is read and replaced with `[srcDir]`
 * @param {string} srcDir Directory the evidence analysis works on
 * @param {string} [cycloneDxInputPath] Path the internal BOM model may be written to; a temp path is used when absent
 * @returns {Promise<Object>} The same `bomNSData`, with the evidence folded in
 */
export async function runEvidenceAnalysisPhase(
  bomNSData,
  options,
  args,
  srcDir,
  cycloneDxInputPath,
) {
  let internalCycloneDxInputPath = cycloneDxInputPath;
  // Whether the scanned directory is a temporary clone or an extracted
  // artifact the run removes afterwards. Signalled by the caller, which
  // knows where the clone or extraction happened; never guessed from the
  // path.
  const scanPathIsTemporary = options.scanPathIsTemporary === true;
  // The request-scoped directory a caller with no output file of its own
  // (the server) gets for the evinse output and the slice artefacts beside
  // it, and the one a temporary scan gets for the same files even when it
  // has an output file, so the BOM stays the only artefact at -o. Removed
  // when the phase ends, whatever it ended with.
  let evidenceDirOwned;
  // The temporary copy of the BOM the analysis reads, when this phase made it.
  let inputCopyOwned;
  if (runsEvidenceAnalysis(options) && bomNSData?.bomJson) {
    if (!internalCycloneDxInputPath) {
      inputCopyOwned = true;
      internalCycloneDxInputPath = join(
        getTmpDir(),
        `cdxgen-${Date.now()}-${basename(srcDir)}.cdx.json`,
      );
    }
    if (isDryRun) {
      recordActivity({
        kind: "write",
        reason:
          "Dry run mode skips evidence input materialization because it writes a temporary BOM file.",
        status: "blocked",
        target: internalCycloneDxInputPath,
      });
    } else {
      // Evinse reads and writes the 1.x shape, so the temp input is the
      // internal model, not the rendered 2.0 document.
      safeWriteSync(
        internalCycloneDxInputPath,
        JSON.stringify(
          getInternalBom(bomNSData),
          null,
          options.jsonPretty ? 2 : null,
        ),
      );
    }
  }
  // The same helper decides in createCsharpBom whether the dosai methods
  // report may be trimmed: --include-crypto alone runs evinse too, so testing
  // options.evidence alone here would trim a report this scan needs full.
  if (runsEvidenceAnalysis(options)) {
    try {
      if (isDryRun) {
        recordActivity({
          kind: "write",
          reason:
            "Dry run mode skips evidence and crypto enrichment because those flows require temp files and additional processing.",
          status: "blocked",
          target: options.evinseOutput || options.output || "evinse",
        });
      } else {
        // Set the evinse output file to be the same as output file. A caller
        // with no output file of its own, such as the server, gets a
        // request-scoped directory for it, because the slice artefacts are
        // named after the language beside the evinse output, and two
        // concurrent requests must neither share them nor leave them behind in
        // the shared temp root. A temporary scan gets such a directory even
        // with an output file: the enriched BOM returns through bomNSData and
        // the caller writes it to the output path itself, while the slice
        // artefacts stay out of the operator's directory. The directory is
        // removed when the phase ends, success or failure.
        if (!options.evinseOutput) {
          if (options.output && !scanPathIsTemporary) {
            options.evinseOutput = options.output;
          } else {
            evidenceDirOwned = safeMkdtempSync(
              join(getTmpDir(), "cdxgen-evidence-"),
            );
            options.evinseOutput = join(evidenceDirOwned, "bom.evinse.json");
          }
        }
        redirectEvidenceOutputForTemporaryScan(options, evidenceDirOwned);
        // The evidence step works on the directory that was scanned. For a git
        // URL or purl source that is the clone, not the command-line argument,
        // which names no directory and can carry credentials.
        setActivityContext({
          projectType: "evinse",
          sourcePath: srcDir,
        });
        // A container or manifest type such as universal names no language an
        // analyzer reads, so the BOM decides the language as it does when no
        // type was given.
        let evidenceProjectType = evidenceProjectTypes(options.projectType);
        if (!evidenceProjectType) {
          const evidenceLanguage = defaultEvidenceLanguage(
            srcDir,
            getInternalBom(bomNSData),
            options,
          );
          if (evidenceLanguage) {
            evidenceProjectType = [evidenceLanguage];
          }
        }
        if (!evidenceProjectType) {
          console.log(
            "Skipping the evidence analysis since the BOM lists no package in a language it supports. Pass -t to choose the language.",
          );
          if (bomNSData) {
            // The filter mutates the 1.x model; the rendered 2.0 document is
            // refreshed by the caller, once, after this last mutation.
            const filteredBom = applyEvidenceBasedFilter(
              getInternalBom(bomNSData),
              options,
            );
            if (bomNSData.internalBomJson) {
              bomNSData.internalBomJson = filteredBom;
            } else {
              bomNSData.bomJson = filteredBom;
            }
          }
        } else {
          const evinseOptions = buildEvinseOptions(
            { ...options, projectType: evidenceProjectType },
            { ...args, _: [srcDir] },
            internalCycloneDxInputPath || options.output,
          );
          // The analysis reads the in-memory 1.x model. At 2.0 that model is
          // labelled 2.0 but is not a 2.0 document, so it is handed over
          // directly instead of being read back from the temporary file.
          if (bomNSData?.internalBomJson) {
            evinseOptions.inputBomJson = bomNSData.internalBomJson;
          }
          try {
            const dbObjMap = await prepareDB(evinseOptions);
            if (dbObjMap) {
              const sliceArtefacts = await analyzeProject(
                dbObjMap,
                evinseOptions,
              );
              const evinseJson = await createEvinseFile(sliceArtefacts, {
                ...evinseOptions,
                returnInternalModel: true,
              });
              // The scope filter is deferred until here so the analyzers get to
              // prove that an optional dependency is actually used. At 2.0
              // createEvinseFile runs postProcess again and would return the
              // rendered 2.0 document; `returnInternalModel` asks for the 1.x
              // model instead, which becomes the internal model and is
              // re-rendered by the caller.
              const evinseInternalBom = evinseJson;
              if (bomNSData.internalBomJson) {
                bomNSData.internalBomJson = applyEvidenceBasedFilter(
                  evinseInternalBom,
                  options,
                );
              } else {
                bomNSData.bomJson = applyEvidenceBasedFilter(
                  evinseInternalBom,
                  options,
                );
              }
              if (options.print && evinseInternalBom) {
                printOccurrences(evinseInternalBom);
                printCallStack(evinseInternalBom);
                printReachables(sliceArtefacts);
                printServices(evinseInternalBom);
              }
            }
          } catch (err) {
            // A rusi/golem analysis failure under --fail-on-error on an
            // introspected run defers its exit so the BOM and the reports are
            // still written; the run continues here without the reachability
            // evidence, exactly as the deferral contract describes.
            if (!isDeferredFailOnError(err)) {
              throw err;
            }
          }
        }
      }
    } finally {
      if (evidenceDirOwned) {
        safeRmSync(evidenceDirOwned, { recursive: true, force: true });
      }
      if (inputCopyOwned && internalCycloneDxInputPath && !isDryRun) {
        safeRmSync(internalCycloneDxInputPath, { force: true });
      }
    }
  }
  return bomNSData;
}
