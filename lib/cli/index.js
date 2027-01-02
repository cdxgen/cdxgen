import "../core/directoryOrder.js";

import {
  accessSync,
  constants,
  lstatSync,
  readFileSync,
  statSync,
} from "node:fs";
import { platform as _platform, availableParallelism, homedir } from "node:os";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
} from "node:path";
import process from "node:process";

import {
  cdxgenAgent,
  DEBUG_MODE,
  isAllowedHttpHost,
  isDryRun,
  readEnvironmentVariable,
  recordActivity,
  setActivityContext,
} from "../core/activity.js";
import { readRegularTextFile, readScanFileText } from "../core/boundedFile.js";
import {
  LEDGER_EVENT_IMPACTS,
  LEDGER_EVENT_KINDS,
  recordDegradation,
  recordLedgerEvent,
} from "../core/buildLedger.js";
import {
  areAllProjectTypesPathless,
  hasAnyProjectType,
  listsInstalledOnly,
  PROJECT_TYPE_ALIASES,
  splitProjectTypes,
} from "../core/env.js";
import {
  clearFileDiscoveryCache,
  getAllFiles,
  getTmpDir,
  safeExistsSync,
  safeRmSync,
  setDirWalkCacheRoot,
} from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { reportMessage } from "../core/messages.js";
import { currentPackagePolicy } from "../core/packagePolicy.js";
import { mapWithConcurrency } from "../core/parallel.js";
import { dirNameStr } from "../core/paths.js";
import { emitProgress, onProgress } from "../core/progress.js";
import { formatCount } from "../core/theme.js";
import { ui } from "../core/ui.js";
import { findComposerVendors } from "../ecosystems/composerVendor.js";
import { reportUnconfirmedJars } from "../ecosystems/ecosystems.js";
import { isElmProjectFile } from "../ecosystems/parsers-elm.js";
import {
  isJuliaManifestFile,
  isJuliaProjectFile,
} from "../ecosystems/parsers-julia.js";
import {
  MAX_CONTAINER_SPEC_BYTES,
  parseBitbucketPipelinesFile,
  parseContainerFile,
  parseContainerSpecData,
  parseContainerWorkloads,
  parseOpenapiSpecData,
  parsePrivadoFile,
} from "../ecosystems/parsers-misc.js";
import { hasTerraformConfiguration } from "../ecosystems/parsers-terraform.js";
import {
  applicationRootComponent,
  applyPhpApplications,
  detectPhpApplications,
} from "../ecosystems/phpApplications.js";
import "../ecosystems/preflight/index.js";
import { isPyLockFile } from "../ecosystems/pylockutils.js";
import { linkInstalledGems } from "../ecosystems/rubyutils.js";
import {
  buildDependencyTrackBomRequest,
  getDependencyTrackBomApiUrl,
} from "../helpers/remote/dependency-track.js";
import { collectObomIdeInventory } from "../helpers/vsixutils.js";
import { optionIncludesAiInventoryProjectType } from "../inventory/aiInventory.js";
import { readApkInstalledDb } from "../inventory/apkInstalledDb.js";
import { createGlobExcludeMatcher } from "../inventory/atomUtils.js";
import {
  isCycloneDx20SpecVersion,
  isCycloneDxComponentTypeEnabled,
} from "../inventory/bomUtils.js";
import { DEPENDENCY_TRACK_CDX20_ERROR } from "../inventory/cyclonedx20.js";
import {
  mergeDependencies,
  mergeServices,
  specVersionAllowsProvides,
  subjectCryptoProvidesRow,
  trimComponents,
} from "../inventory/depsUtils.js";
import { buildDynamicComponents } from "../inventory/dynamic.js";
import {
  convertApkPackages,
  convertOSQueryResults,
} from "../inventory/evidenceUtils.js";
import {
  linkFirmwareImageFiles,
  missingFirmwareLinks,
} from "../inventory/firmwareHostLink.js";
import {
  createHbomDocument,
  ensureHbomRuntimeSupport,
  ensureNoMixedHbomProjectTypes,
  hasHbomProjectType,
} from "../inventory/hbom.js";
import { mergeHostInventoryBoms } from "../inventory/hostTopology.js";
import { probeHostNode } from "../inventory/nodeHostProbe.js";
import {
  markOsInstalledCryptoAssets,
  markOsInstalledLanguagePackages,
} from "../inventory/osPackageResolver.js";
import {
  orderParentCandidates,
  parentHasManifest,
} from "../inventory/parentSelection.js";
import { probeHostPhp } from "../inventory/phpHostProbe.js";
import {
  deriveOsPackagedRubyRuntimes,
  linkDefaultGemsToRuntimes,
} from "../inventory/rubyBuildInfo.js";
import { probeHostRuby } from "../inventory/rubyHostProbe.js";
import { CRATE_LIST_PROPERTY } from "../inventory/rustPrograms.js";
import { table } from "../inventory/table.js";

export { summarizeAiInventory } from "../inventory/aiInventory.js";

import { probeHostRubyGems } from "../ecosystems/gemHostProbe.js";
import {
  mergeHostPythonEnvironmentPackages,
  probeHostPythonEnvironments,
} from "../ecosystems/venvProbe.js";
import { probeHostGo } from "../inventory/goHostProbe.js";
import {
  annotateJavaProcessOptions,
  linkJdkProcessRows,
  probeHostJdk,
} from "../inventory/jdkHostProbe.js";
import { annotateOsPackageJdks } from "../inventory/jdkIdentity.js";
import {
  enrichOSComponentsWithTrustData,
  executeOsQuery,
  getOSPackages,
  getPluginToolComponents,
} from "../managers/binary.js";
import {
  addSkippedSrcFiles,
  exportArchive,
  exportImage,
  getPkgPathList,
  isFollowableManifestImage,
  parseImageName,
} from "../managers/docker.js";
import {
  buildBomNSData,
  createAndroidBom,
  createBinaryBom,
  createDefaultParentComponent,
  createImageComponent,
  dedupeBom,
  determineParentComponent,
  dropDirectoryApplications,
  listComponents,
  splitCryptoSubjectProperties,
} from "./bomAssembly.js";
import { createFirmwareBom, withScanTools } from "./firmwareBom.js";
import { nestPackagedFirmware } from "./firmwareInPackages.js";
import {
  checkLocalInput,
  checkLocalInputList,
  isContainerImageInput,
  resolveScanRoot,
} from "./inputReference.js";
import {
  createAgenticBom,
  createAsarBom,
  createCaxaBom,
  createChromeExtensionBom,
  createNodejsBom,
  createVscodeExtensionBom,
  getDirectAiInventoryType,
} from "./jsBom.js";
import {
  createJarBom,
  createJavaBom,
  GRADLE_CACHE_DIR,
  SBT_CACHE_DIR,
} from "./jvmBom.js";

export {
  createAndroidBom,
  createBinaryBom,
  dedupeBom,
  listComponents,
} from "./bomAssembly.js";
export { createFirmwareBom } from "./firmwareBom.js";
export {
  createAsarBom,
  createCaxaBom,
  createChromeExtensionBom,
  createNodejsBom,
  createVscodeExtensionBom,
} from "./jsBom.js";
export { createJarBom, createJavaBom } from "./jvmBom.js";

import {
  createCloudBuildBom,
  createCryptoCertsBom,
  createCsharpBom,
  createGitHubBom,
  createHelmBom,
  createJenkinsBom,
  createPerlBom,
  createPHPBom,
  createPythonBom,
  createRBom,
  createRubyBom,
  createTerraformBom,
} from "./managedBom.js";
import {
  createBloodBom,
  createCargoCacheBom,
  createClojureBom,
  createCocoaBom,
  createCppBom,
  createCrystalBom,
  createDartBom,
  createElixirBom,
  createElmBom,
  createErlangBom,
  createGleamBom,
  createGoBom,
  createHaskellBom,
  createJuliaBom,
  createLuaBom,
  createNimBom,
  createNixBom,
  createOCamlBom,
  createRustBom,
  createSpackBom,
  createSwiftBom,
  createZigBom,
  findStackLockFiles,
  getCargoCacheDir,
} from "./nativeBom.js";
import { detectRoutesForRun, registerScanTargets } from "./packageRun.js";
import {
  inScanStep,
  planScan,
  reportRunningTools,
  runStep,
  STEP_NAMES,
  scanTitle,
  stepForType,
} from "./scanProgress.js";

export {
  createCloudBuildBom,
  createCryptoCertsBom,
  createCsharpBom,
  createGitHubBom,
  createHelmBom,
  createJenkinsBom,
  createPerlBom,
  createPHPBom,
  createPixiBom,
  createPythonBom,
  createRBom,
  createRubyBom,
  createTerraformBom,
} from "./managedBom.js";
export {
  createBloodBom,
  createClojureBom,
  createCocoaBom,
  createCppBom,
  createCrystalBom,
  createDartBom,
  createElixirBom,
  createElmBom,
  createErlangBom,
  createGleamBom,
  createGoBom,
  createHaskellBom,
  createJuliaBom,
  createLuaBom,
  createNimBom,
  createNixBom,
  createOCamlBom,
  createRustBom,
  createSpackBom,
  createSwiftBom,
  createZigBom,
} from "./nativeBom.js";

import {
  deferFailOnError,
  isDeferredFailOnError,
} from "../core/deferredExit.js";

const dirName = dirNameStr;

const isWin = _platform() === "win32";

let osQueries = {};
switch (_platform()) {
  case "win32":
    osQueries = JSON.parse(
      readFileSync(join(dirName, "data", "queries-win.json"), "utf-8"),
    );
    break;
  case "darwin":
    osQueries = JSON.parse(
      readFileSync(join(dirName, "data", "queries-darwin.json"), "utf-8"),
    );
    break;
  default:
    osQueries = JSON.parse(
      readFileSync(join(dirName, "data", "queries.json"), "utf-8"),
    );
    break;
}

/**
 * Home directories whose editor extension folders an OBOM reads: every user's
 * home from osquery when cdxgen runs as root, and otherwise the current
 * user's, which is the only one it can read.
 *
 * @returns {string[]} Home directories
 */
function obomUserHomes() {
  const ownHome = homedir();
  if (typeof process.getuid !== "function" || process.getuid() !== 0) {
    return [ownHome];
  }
  const homes = new Set([ownHome]);
  for (const row of executeOsQuery("SELECT directory FROM users;") || []) {
    const dir = row?.directory;
    if (typeof dir === "string" && dir.startsWith("/") && safeExistsSync(dir)) {
      homes.add(dir);
    }
  }
  return [...homes];
}

/**
 * Function to create obom string for the current OS using osquery
 *
 * @param {string} _path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export async function createOSBom(_path, options) {
  console.warn(
    "About to generate OBOM for the current OS installation. This will take several minutes ...",
  );
  if (typeof process.getuid === "function" && process.getuid() !== 0) {
    console.warn(
      "Directories that are not readable by the current user will be skipped. Re-run with sudo for a complete OBOM.",
    );
  }
  let pkgList = [];
  let bomData = {};
  let parentComponent = {};
  let externalTools = getPluginToolComponents(["osquery"]);
  for (const queryCategory of Object.keys(osQueries)) {
    const queryObj = osQueries[queryCategory];
    const results = executeOsQuery(queryObj.query);
    // The rows describe this host, so the conversion may also read the
    // bundled skills the ai_agent_skills table misses on the same host.
    const dlist = convertOSQueryResults(
      queryCategory,
      queryObj,
      results,
      false,
      undefined,
      { localRun: true },
    );
    if (dlist?.length) {
      if (!Object.keys(parentComponent).length) {
        parentComponent = dlist.splice(0, 1)[0];
      }
      pkgList = pkgList.concat(
        dlist.sort((a, b) => a.name.localeCompare(b.name)),
      );
    }
  } // for
  // osquery has no apk table, so the packages of an Alpine, Wolfi or Chainguard
  // host come from the apk installed database, after the osquery categories and
  // as a category of their own. They are all components: the OS itself is the
  // first row of the first osquery category, as before.
  if (_platform() === "linux") {
    const apkInventory = readApkInstalledDb();
    if (apkInventory.state === "unreadable") {
      recordDegradation("os.apk-installed-db.unreadable", {
        ecosystem: "generic",
        tool: "apk",
        impact: "components",
        path: apkInventory.path,
        detail:
          "The apk installed database exists but could not be read in full, so the packages it lists are missing from the OBOM.",
      });
    }
    if (apkInventory.packages.length) {
      pkgList = pkgList.concat(
        convertApkPackages(apkInventory.packages).sort((a, b) =>
          a.name.localeCompare(b.name),
        ),
      );
    }
  }
  // The package tables cannot see a PHP that no package manager installed. Its
  // edges stay out: an OBOM has no dependency graph, and a partial one makes
  // post-processing infer the OS root's dependencies from these files alone.
  const hostPhp = probeHostPhp({ executeOsQuery, packageComponents: pkgList });
  if (hostPhp.components.length) {
    pkgList = pkgList.concat(hostPhp.components);
  }
  // Nor a Node.js from a release tarball or a version manager, or the Brotli
  // decoder compiled into it.
  const hostNode = probeHostNode({
    executeOsQuery,
    packageComponents: pkgList,
  });
  if (hostNode.components.length) {
    pkgList = pkgList.concat(hostNode.components);
  }
  // Nor a Ruby from ruby-build, a version manager or a toolcache tarball.
  const hostRuby = probeHostRuby({
    executeOsQuery,
    packageComponents: pkgList,
  });
  if (hostRuby.components.length) {
    pkgList = pkgList.concat(hostRuby.components);
  }
  // Nor a Go toolchain from the official tarball, a Homebrew formula or the
  // sdk tree of golang.org/dl; the toolchains an OS package owns are left to
  // their packages.
  const hostGo = probeHostGo({ executeOsQuery, packageComponents: pkgList });
  if (hostGo.components.length) {
    pkgList = pkgList.concat(hostGo.components);
  }
  // Nor a JDK from sdkman, an installer or a tarball; a JDK an OS package
  // owns is left to its package. The listening-port and process rows of a
  // java launcher osquery reports with the version 0 take the version of the
  // JDK found at their path.
  const hostJdk = probeHostJdk({ executeOsQuery, packageComponents: pkgList });
  // The JDKs OS packages installed carry the same facts, so the host rules
  // cover them; their architecture is the host's unless the package names it.
  annotateOsPackageJdks(pkgList, {
    hostArch: process.arch === "x64" ? "x86_64" : process.arch,
  });
  // The JVM options that switch the Base64 intrinsic path off are read from
  // every java process row, whether or not its JDK was probed.
  annotateJavaProcessOptions(pkgList);
  const jdkComponents = hostJdk.components
    .filter((component) => component.type === "platform")
    .concat(
      pkgList.filter((component) =>
        component.properties?.some(
          (property) => property.name === "cdx:java:home",
        ),
      ),
    );
  if (jdkComponents.length) {
    linkJdkProcessRows(pkgList, jdkComponents);
  }
  if (hostJdk.components.length) {
    pkgList = pkgList.concat(hostJdk.components);
  }
  // A Ruby a package manager installed is also named by its upstream version.
  pkgList = pkgList.concat(deriveOsPackagedRubyRuntimes(pkgList));
  // osquery has no table for RubyGems; the gems of the host's gem homes are
  // read from their specifications.
  const hostGems = await probeHostRubyGems({
    executeOsQuery,
    packageComponents: pkgList,
  });
  if (hostGems.length) {
    const knownRefs = new Set(pkgList.map((component) => component["bom-ref"]));
    pkgList = pkgList.concat(
      hostGems.filter((gem) => !knownRefs.has(gem["bom-ref"])),
    );
  }
  // osquery reads the interpreter's own site-packages; packages installed into
  // a virtual environment or a pyenv interpreter are read from their METADATA.
  pkgList = mergeHostPythonEnvironmentPackages(
    pkgList,
    probeHostPythonEnvironments(),
  );
  // osquery reads the extension registry of a fixed list of editors; the
  // editors themselves, and the extensions of the others, come from the
  // extension folders. A root scan reads every user's home, as osquery does.
  try {
    pkgList = pkgList.concat(
      collectObomIdeInventory(pkgList, { homes: obomUserHomes() }),
    );
  } catch (err) {
    thoughtLog(`Unable to read the editor extension folders: ${err.message}`);
  }
  const hostTrustInventory = enrichOSComponentsWithTrustData(pkgList);
  if (hostTrustInventory?.components?.length) {
    pkgList = hostTrustInventory.components;
  }
  if (hostTrustInventory?.tools?.length) {
    externalTools = externalTools.concat(hostTrustInventory.tools);
  }
  if (externalTools.length) {
    options.tools = Array.from(
      new Map(
        externalTools.map((tool) => [tool["bom-ref"] || tool.name, tool]),
      ).values(),
    );
  }
  if (pkgList.length) {
    bomData = buildBomNSData(options, pkgList, "", {
      src: "",
      filename: "",
      parentComponent,
    });
  }
  options.bomData = bomData;
  options.multiProject = true;
  options.installDeps = false;
  options.parentComponent = parentComponent;
  // Force the project type to os
  options.projectType = ["os"];
  options.lastWorkingDir = undefined;
  options.allLayersExplodedDir = isWin ? "C:\\" : "";
  const exportData = {
    lastWorkingDir: undefined,
    allLayersDir: options.allLayersExplodedDir,
    allLayersExplodedDir: options.allLayersExplodedDir,
  };
  const pkgPathList = [];
  if (options.deep) {
    getPkgPathList(exportData, undefined);
  }
  return createMultiXBom(pkgPathList, options);
}

/**
 * Merge two property lists, keeping existing entries first. By default an
 * addition is kept when its name and value pair is absent, so one name may
 * carry several values. With dedupeByName, an addition is dropped when its
 * name is already present, whatever value the existing entry carries.
 *
 * @param {Array<{name: string, value: string}>|undefined} existing Properties already present
 * @param {Array<{name: string, value: string}>|undefined} additions Properties to add when absent
 * @param {Object} [options] Merge options
 * @param {boolean} [options.dedupeByName] Drop additions whose name is already present
 * @returns {Array<{name: string, value: string}>} The merged properties
 */
function mergePropertyLists(existing, additions, options) {
  const dedupeByName = options?.dedupeByName === true;
  const merged = [...(existing || [])];
  for (const property of additions || []) {
    if (
      property?.name &&
      !merged.some((known) =>
        dedupeByName
          ? known.name === property.name
          : known.name === property.name && known.value === property.value,
      )
    ) {
      merged.push(property);
    }
  }
  return merged;
}

/**
 * Function to create bom string for docker compose
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export async function createContainerSpecLikeBom(path, options) {
  let services = [];
  const ociSpecs = [];
  // A build file a manifest names is left out like the files the walk skips,
  // when the exclude patterns match it relative to the scanned directory.
  const isExcludedPath = createGlobExcludeMatcher(options.exclude);
  const isOciSpecExcluded = (ociSpec, manifestFile) =>
    isExcludedPath(
      relative(resolve(path), resolve(dirname(manifestFile), ociSpec)),
    );
  let components = [];
  let parentComponent = {};
  let dependencies = [];
  const doneimages = new Set();
  const skippedImageSrcs = [];
  const unavailableImages = [];
  const doneservices = new Set();
  const doneWorkloadRefs = new Set();
  const seenWorkloadFingerprints = new Set();
  const workloadRefCounts = new Map();
  const imageBomRefs = new Map();
  const origProjectType = options.projectType;
  let dcFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.yml`,
    options,
  );
  const dfFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*Dockerfile*`,
    options,
  );
  const bbPipelineFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}bitbucket-pipelines.yml`,
    options,
  );
  const cfFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*Containerfile*`,
    options,
  );
  const yamlFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.yaml`,
    options,
  );
  let oapiFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}open*.json`,
    options,
  );
  const oapiYamlFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}open*.yaml`,
    options,
  );
  if (oapiYamlFiles?.length) {
    oapiFiles = oapiFiles.concat(oapiYamlFiles);
  }
  if (yamlFiles.length) {
    dcFiles = dcFiles.concat(yamlFiles);
  }
  // Privado.ai json files
  const privadoFiles = getAllFiles(path, ".privado/" + "*.json", options);

  // Parse yaml manifest files, dockerfiles, containerfiles or bitbucket pipeline files
  if (
    dcFiles.length ||
    dfFiles.length ||
    cfFiles.length ||
    bbPipelineFiles.length
  ) {
    // bitbucket-pipelines.yml also matches *.yml, so parse each file only once
    for (const f of new Set([
      ...dcFiles,
      ...dfFiles,
      ...cfFiles,
      ...bbPipelineFiles,
    ])) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }

      let dData = readRegularTextFile(f, MAX_CONTAINER_SPEC_BYTES);
      if (dData === undefined) {
        let scanRoot = path;
        try {
          if (!lstatSync(path).isDirectory()) {
            scanRoot = dirname(resolve(f));
          }
        } catch {
          scanRoot = dirname(resolve(f));
        }
        // Lexical containment check before the bounded reader resolves
        // links: the reader then confirms the real path stays inside
        // the same root, so a symlink escape yields no text either way.
        const resolvedRoot = resolve(scanRoot);
        const resolvedFile = resolve(f);
        const pathWithinRoot = relative(resolvedRoot, resolvedFile);
        if (
          pathWithinRoot &&
          !pathWithinRoot.startsWith("..") &&
          !isAbsolute(pathWithinRoot)
        ) {
          dData = readScanFileText(
            resolvedFile,
            MAX_CONTAINER_SPEC_BYTES,
            resolvedRoot,
          );
        }
      }
      if (dData === undefined) {
        thoughtLog(
          `Skipping ${f}: it is not a regular file inside the scan root, or it exceeds the ${MAX_CONTAINER_SPEC_BYTES} byte read cap.`,
        );
        continue;
      }
      let imgList = [];
      let workloadData = { workloads: [], composeServices: [] };
      // parse yaml manifest files
      if (f.endsWith("bitbucket-pipelines.yml")) {
        imgList = parseBitbucketPipelinesFile(dData);
      } else if (f.endsWith(".yml") || f.endsWith(".yaml")) {
        imgList = parseContainerSpecData(dData);
        workloadData = parseContainerWorkloads(dData);
      } else {
        imgList = parseContainerFile(dData);
      }
      const composeByName = new Map(
        workloadData.composeServices.map((service) => [
          service.serviceName,
          service,
        ]),
      );

      if (imgList?.length) {
        if (DEBUG_MODE) {
          console.log("Images identified in", f, "are", imgList);
        }
        for (const img of imgList) {
          const commonProperties = [
            {
              name: "internal:SrcFile",
              value: f,
            },
          ];
          if (img.image) {
            commonProperties.push({
              name: "oci:SrcImage",
              value: img.image,
            });
          }
          if (img.service) {
            commonProperties.push({
              name: "internal:ServiceName",
              value: img.service,
            });
          }

          // img could have .service, .ociSpec or .image
          if (img.ociSpec && !isOciSpecExcluded(img.ociSpec, f)) {
            console.log(
              `NOTE: ${img.ociSpec} needs to built using docker or podman and referred with a name to get included in this SBOM.`,
            );
            ociSpecs.push({
              group: "",
              name: img.ociSpec,
              version: "latest",
              properties: commonProperties,
            });
          }
          if (img.service) {
            let version = "latest";
            let name = img.service;
            if (img.service.includes(":")) {
              const tmpA = img.service.split(":");
              if (tmpA && tmpA.length === 2) {
                name = tmpA[0];
                version = tmpA[1];
              }
            }
            const servbomRef = `urn:service:${name}:${version}`;
            if (!doneservices.has(servbomRef)) {
              const composeService =
                composeByName.get(img.service) || composeByName.get(name);
              services.push({
                "bom-ref": servbomRef,
                name: name,
                version: version,
                group: "",
                properties: mergePropertyLists(
                  commonProperties,
                  composeService?.properties || [],
                ),
              });
              doneservices.add(servbomRef);
            }
          }
          if (img.image) {
            const dockerfileProperties = Array.isArray(img.properties)
              ? img.properties
              : [];
            if (doneimages.has(img.image)) {
              if (DEBUG_MODE) {
                console.log(
                  "Skipping image as it's already been processed",
                  img.image,
                );
              }

              skippedImageSrcs.push({ image: img.image, src: f });
              // The image entry already exists, but this file may still
              // carry Dockerfile facts the first file did not set. Merge
              // them by name, so the first file wins any name both files
              // set and facts only this file sets are kept.
              if (dockerfileProperties.length) {
                const doneRef = imageBomRefs.get(img.image);
                const existingImage =
                  components.find(
                    (component) => component["bom-ref"] === doneRef,
                  ) ||
                  components.find((component) =>
                    (component.properties || []).some(
                      (property) =>
                        property.name === "oci:SrcImage" &&
                        property.value === img.image,
                    ),
                  );
                if (existingImage) {
                  existingImage.properties = mergePropertyLists(
                    existingImage.properties,
                    dockerfileProperties,
                    { dedupeByName: true },
                  );
                }
              }

              continue;
            }
            if (DEBUG_MODE) {
              console.log(`Parsing image ${img.image}`);
            }
            const imageObj = parseImageName(img.image);

            const pkg = {
              name: imageObj.name,
              group: imageObj.group,
              version:
                imageObj.tag ||
                (imageObj.digest ? `sha256:${imageObj.digest}` : "latest"),
              qualifiers: {},
              properties: [...commonProperties, ...dockerfileProperties],
              type: "container",
            };
            if (imageObj.registry) {
              // Skip adding repository_url if the registry or repo contains variables.
              if (
                imageObj.registry.includes("${") ||
                imageObj.repo.includes("${")
              ) {
                if (DEBUG_MODE) {
                  console.warn(
                    "Skipping adding repository_url qualifier as it contains variables, which are not yet supported",
                    img.image,
                  );
                }
              } else {
                pkg["qualifiers"]["repository_url"] =
                  `${imageObj.registry}/${imageObj.repo}`;
              }
            }
            if (imageObj.platform) {
              pkg["qualifiers"]["platform"] = imageObj.platform;
            }
            if (imageObj.tag) {
              pkg["qualifiers"]["tag"] = imageObj.tag;
            }
            // Create an entry for the oci image
            const componentsBeforeImage = components.length;
            const imageBomData = buildBomNSData(options, [pkg], "oci", {
              src: img.image,
              filename: f,
              nsMapping: {},
            });
            if (imageBomData?.bomJson?.components) {
              components.push(...imageBomData.bomJson.components);
              const imageComponent = components[componentsBeforeImage];
              if (imageComponent?.["bom-ref"]) {
                imageBomRefs.set(img.image, imageComponent["bom-ref"]);
              }
            }
            doneimages.add(img.image);
            if (!isFollowableManifestImage(img.image)) {
              continue;
            }
            // An image is only inventoried, so no build tooling runs for it.
            const bomData = await createBom(img.image, {
              specVersion: options.specVersion,
              projectType: ["oci"],
              // The name comes from the scanned manifest: it may be pulled
              // and is never matched against the local filesystem.
              manifestImage: true,
              installDeps: false,
              platform: options.platform,
            });
            if (bomData?.exportFailure || !bomData) {
              unavailableImages.push(img.image);
              recordLedgerEvent(LEDGER_EVENT_KINDS.EVIDENCE_DEGRADED, {
                ecosystem: "container",
                tool: "docker",
                impact: LEDGER_EVENT_IMPACTS.COMPONENTS,
                path: f,
                detail: `The image ${img.image} named by the manifest could not be pulled or exported, so its packages are not in the BOM.`,
              });
            }
            if (bomData) {
              if (bomData.components?.length) {
                // Merge properties so facts recorded during the image scan,
                // such as dockerfile and file capability facts, are kept
                // alongside the manifest origin properties. A pulled
                // component may already carry a property with the name of a
                // manifest property, such as its own SrcFile from inside
                // the image, so dedupe by name here and keep the pulled
                // value rather than emitting the name twice.
                for (const co of bomData.components) {
                  co.properties = mergePropertyLists(
                    co.properties,
                    commonProperties,
                    { dedupeByName: true },
                  );
                }
                components = components.concat(bomData.components);
              }
            }
          } // img.image
        } // for img
      }
      for (const descriptor of [
        ...workloadData.workloads,
        ...workloadData.composeServices,
      ]) {
        if (!descriptor?.bomRef) {
          continue;
        }
        // The same file contributes a workload once, however often its
        // descriptor is listed. Different files may still describe the
        // same workload with different facts, as dev and prod overlays
        // do, so the dedupe key carries the source file. Across files a
        // workload with identical facts is one component, while one
        // whose facts differ is kept as its own component under a
        // suffixed ref, since two components cannot share a bom-ref.
        const workloadKey = `${f}\0${descriptor.bomRef}`;
        if (doneWorkloadRefs.has(workloadKey)) {
          continue;
        }
        doneWorkloadRefs.add(workloadKey);
        const workloadFingerprint = JSON.stringify([
          descriptor.bomRef,
          descriptor.name || "",
          descriptor.imageRef || "",
          (descriptor.properties || [])
            .map(
              (property) => `${property?.name || ""}\0${property?.value || ""}`,
            )
            .sort(),
        ]);
        if (seenWorkloadFingerprints.has(workloadFingerprint)) {
          continue;
        }
        seenWorkloadFingerprints.add(workloadFingerprint);
        const workloadRefCount = workloadRefCounts.get(descriptor.bomRef) || 0;
        workloadRefCounts.set(descriptor.bomRef, workloadRefCount + 1);
        const emittedBomRef =
          workloadRefCount === 0
            ? descriptor.bomRef
            : `${descriptor.bomRef}#${workloadRefCount + 1}`;
        components.push({
          "bom-ref": emittedBomRef,
          type: "application",
          name: descriptor.name,
          properties: mergePropertyLists(
            [{ name: "internal:SrcFile", value: f }],
            descriptor.properties || [],
          ),
        });
        const imageBomRef = descriptor.imageRef
          ? imageBomRefs.get(descriptor.imageRef)
          : undefined;
        if (imageBomRef) {
          dependencies.push({
            ref: emittedBomRef,
            dependsOn: [imageBomRef],
          });
        }
      }
    } // for

    if (unavailableImages.length) {
      console.warn(
        `WARNING: ${unavailableImages.length} image(s) named by the container manifests could not be pulled or exported, so their packages are missing from this BOM: ${unavailableImages.join(", ")}`,
      );
    }
    // Add additional SrcFile property to skipped image components
    addSkippedSrcFiles(skippedImageSrcs, components);
  } // if
  // Parse openapi files
  if (oapiFiles.length) {
    for (const af of oapiFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${af}`);
      }
      const oaData = readFileSync(af, { encoding: "utf-8" });
      const servlist = parseOpenapiSpecData(oaData);
      if (servlist?.length) {
        // Inject SrcFile property
        for (const se of servlist) {
          se.properties = [
            {
              name: "internal:SrcFile",
              value: af,
            },
          ];
        }
        services = mergeServices(services, servlist);
      }
    }
  }
  // Parse privado files
  if (privadoFiles.length) {
    console.log(
      "Enriching your SBOM with information from privado.ai scan reports",
    );
    let rows = [["Classification", "Flow"]];
    const config = {
      header: {
        alignment: "center",
        content: "Data Privacy Insights from privado.ai",
      },
      columns: [{ width: 50 }, { width: 10 }],
    };
    for (const f of privadoFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const servlist = parsePrivadoFile(f);
      services = mergeServices(services, servlist);
      if (servlist.length) {
        const aservice = servlist[0];
        if (aservice.data) {
          for (const d of aservice.data) {
            rows.push([d.classification, d.flow]);
          }
          console.log(table(rows, config));
        }
        if (aservice.endpoints) {
          rows = [["Leaky Endpoints"]];
          for (const e of aservice.endpoints) {
            rows.push([e]);
          }
          console.log(
            table(rows, {
              columnDefault: {
                width: 50,
              },
            }),
          );
        }
      }
    }
  }
  if (origProjectType?.includes("universal")) {
    // In case of universal, repeat to collect multiX Boms
    const mbomData = await createMultiXBom(path, {
      ...options,
      projectType: [],
      multiProject: true,
      excludeType: options.excludeType,
    });
    if (mbomData) {
      if (mbomData.components?.length) {
        components = components.concat(mbomData.components);
      }
      // We need to retain the parentComponent. See #527
      // Parent component returned by multi X search is usually good
      parentComponent = mbomData.parentComponent;
      options.parentComponent = parentComponent;
      if (mbomData.bomJson) {
        if (mbomData.bomJson.dependencies) {
          dependencies = mergeDependencies(
            dependencies,
            mbomData.bomJson.dependencies,
            parentComponent,
          );
        }
        if (mbomData.bomJson.services) {
          services = mergeServices(services, mbomData.bomJson.services);
        }
      }
      if (DEBUG_MODE) {
        console.log(
          `Received ${components.length} unfiltered components ${dependencies.length} dependencies so far.`,
        );
      }
    }
  }
  options.services = mergeServices([], services);
  options.ociSpecs = ociSpecs;
  return dedupeBom(options, components, parentComponent, dependencies);
}

/**
 * Decide how many paths of a multi-path scan may be inspected at once.
 *
 * A container image contributes around twenty rootfs paths, each of which is
 * offered to every ecosystem, so overlapping them shortens the scan. Two
 * situations stay sequential. A single path has nothing to overlap. Dry run and
 * debug mode narrate their progress through one activity context and one log,
 * so their output describes the paths one at a time.
 *
 * The bound follows the processor count and stops at eight, matching the worker
 * pool. Every path also resolves packages over the network, where requests are
 * already batched per host, so a registry sees the product of the two bounds.
 *
 * @param {string[]} pathList Paths about to be scanned
 * @returns {number} Number of paths to scan at once
 */
function pathScanConcurrency(pathList) {
  if (!pathList || pathList.length < 2 || isDryRun || DEBUG_MODE) {
    return 1;
  }
  const defaultLimit = Math.min(availableParallelism() || 4, 8);
  const configured = Number.parseInt(
    readEnvironmentVariable("CDXGEN_MAX_PATH_SCANS") || String(defaultLimit),
    10,
  );
  const limit =
    Number.isNaN(configured) || configured < 1 ? defaultLimit : configured;
  return Math.min(pathList.length, limit);
}

/**
 * Function to create bom string for all languages
 *
 * @param {string[]} pathList list of to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
/**
 * Join non-zero counts into a phase summary.
 *
 * Each entry carries its own plural form rather than having one appended, so
 * nouns like "shared library" read correctly.
 *
 * @param {Array<[number, string, string]>} entries Count, singular, and plural
 * @returns {string} Summary such as "412 OS packages, 3 services"
 */
export function summarizeCounts(entries) {
  return entries
    .filter(([count]) => count > 0)
    .map(
      ([count, singular, plural]) =>
        `${formatCount(count)} ${count === 1 ? singular : plural}`,
    )
    .join(", ");
}

/**
 * Count the packages in the list getOSPackages returns. It also holds the
 * certificates, keys and package repositories of the image and the modules of
 * its Go programs, and names a source package once for each of its binary
 * packages.
 *
 * @param {object[]} components Components of the image
 * @returns {number} Number of packages
 */
export function countOsPackages(components) {
  return new Set(
    components
      .filter(
        ({ type, "bom-ref": ref }) =>
          type !== "cryptographic-asset" &&
          type !== "data" &&
          !ref?.startsWith("pkg:golang/") &&
          !ref?.startsWith("pkg:cargo/"),
      )
      .map((component) => component["bom-ref"]),
  ).size;
}

/**
 * Summarize components by purl type, so a scan reports "412 npm, 88 pypi"
 * rather than an anonymous total.
 *
 * @param {object[]} components Components carrying purls
 * @returns {string} Comma-separated counts, busiest type first
 */
export function summarizePurlTypes(components) {
  const counts = new Map();
  for (const component of components) {
    const purlType = `${component?.purl || ""}`.split("/")[0].slice(4);
    const key = purlType || component?.type || "component";
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([type, count]) => `${count} ${type}`)
    .join(", ");
}

/**
 * Generates BOMs across multiple project types and/or paths, then merges and
 * deduplicates the results into a single BOM namespace data object. Handles
 * OCI/container inventory, per-path scans, formulation accumulation, and
 * parent-component reconciliation.
 *
 * @param {string|string[]} pathList Path or array of paths
 * @param {object} options CLI options
 * @returns {Promise<object>} Promise resolving to a deduplicated BOM namespace
 *   data object (components, dependencies, bomJson, parentComponent, etc.)
 */
export async function createMultiXBom(pathList, options) {
  /**
   * What createMultiXBom reads from the result of a create*Bom builder.
   *
   * @typedef {Object} BuilderBomData
   * @property {{components?: Object[], dependencies?: Object[], services?: Object[]}} [bomJson] The generated BOM
   * @property {Object} [parentComponent] The project the builder detected
   * @property {Object[]} [dependencies] Dependencies returned beside bomJson (crypto scan)
   * @property {Object[]} [formulationList] Formulation components for postProcess
   * @property {Object[]} [metadataProperties] Properties for metadata (php platform data)
   * @property {boolean} [needsSubject] The builder found a project at the path with no name of its own
   * @property {Object[]} [subModules] Its modules, which are parts of the subject and never the subject
   * @property {string[]} [rootDependsOn] Refs the subject depends on directly
   */

  /**
   * One ecosystem that createMultiXBom scans every path for.
   *
   * @typedef {Object} PathScanStep
   * @property {string} id Step id in the progress events
   * @property {(path: string, options: Object) => string} [name] Display name, when it depends on the scan
   * @property {(path: string, options: Object) => boolean} applies Whether the step runs for this path
   * @property {(path: string, options: Object) => any} [prepare] Computes a value once for the hooks below
   * @property {(path: string, options: Object, context: any) => void} [announce] Thought logs written before the scan
   * @property {string|((context: any) => string)} activityType Project type recorded in the activity context
   * @property {(path: string) => void} [beforeBuild] Runs after the activity context is set
   * @property {(path: string, options: Object) => any} build The create*Bom builder, whose result is read as BuilderBomData
   * @property {(bomData: BuilderBomData | undefined) => boolean} [isUseful] Whether the result is merged; by default, when it has components
   * @property {(count: number, path: string, context: any) => string} [foundThought] Thought log for the components found
   * @property {(count: number, path: string, context: any) => string} debugMessage Debug log for the components found
   * @property {"concat"|"topLevel"|"mergeWithParent"} [dependencyMerge] How dependencies are merged; mergeDependencies by default
   * @property {boolean} [mergeServices] Merge bomJson.services into options.services
   * @property {boolean} [keepParent] Record the detected project as a sub-component; true by default
   * @property {"plain"|"gradle"} [hoistSubComponents] Hoist the project's own sub-components
   * @property {boolean} [collectMetadataProperties] Collect metadataProperties whether or not components were found
   * @property {boolean} [collectFormulation] Collect the formulation list whether or not components were found
   * @property {boolean} [collectSubjectHints] Read needsSubject, subModules and rootDependsOn from the result
   */

  /** @type {Object[]} */
  let components = [];
  /** @type {Object[]} */
  let dependencies = [];
  /** @type {BuilderBomData | undefined} */
  let bomData;
  /** @type {Object[]} */
  let formulationList = [];
  /** @type {Object[]} */
  let metadataProperties = [];
  let parentComponent = determineParentComponent(options) || {};
  /** @type {Object[]} */
  let parentSubComponents = [];
  // Modules below a project that names none of its own. They never become the
  // subject, and the project needs one.
  const subModuleRefs = new Set();
  let needsSubject = false;
  /** @type {string[]} */
  let rootDependsOn = [];
  let osFileOwners;
  const setProjectTypeActivityContext = (projectType, sourcePath) => {
    setActivityContext({
      projectType,
      sourcePath,
    });
  };
  options.createMultiXBom = true;
  // Convert single path to an array. A string is always one path and is never
  // split on commas: the callers check it as a whole against the path
  // allowlist, and a directory name from a cloned repo may contain a comma.
  if (!Array.isArray(pathList)) {
    pathList = [pathList];
  }
  // A caller that draws a board of the steps has no use for the phase lines.
  const noLine = () => undefined;
  const linePhase = (label) =>
    options.scanBoard
      ? { detail: noLine, progress: noLine, succeed: noLine }
      : ui.phase(label);
  const nested = inScanStep();
  const hasOsInventory = !!(
    options.projectType &&
    hasAnyProjectType(["oci"], options, false) &&
    options.allLayersExplodedDir
  );
  const isOsScan = hasAnyProjectType(["os"], options, false);
  // The OS packages of an exploded image are read before the paths are scanned.
  const inventoryOsPackages = async () => {
    const osPhase = linePhase("Inventorying OS packages");
    const {
      osPackages: systemPackages,
      languagePackages,
      osPackageFiles,
      unpackagedFiles,
      nativeExtensionFiles,
      ownerByPath,
      dependenciesList,
      allTypes,
      bundledSdks,
      bundledRuntimes,
      binPaths,
      executables,
      sharedLibs,
      services,
      tools,
    } = await runStep(
      { id: "os" },
      options.allLayersExplodedDir,
      () =>
        getOSPackages(
          options.allLayersExplodedDir,
          options.exportData?.inspectData?.Config,
          options,
        ),
      (result) => result?.osPackages?.length || 0,
    );
    osFileOwners = ownerByPath;
    const osPackages = systemPackages.concat(
      listComponents(options, {}, languagePackages || [], "composer"),
    );
    const crates = osPackages.filter(
      ({ purl, properties }) =>
        purl && properties?.some(({ name }) => name === CRATE_LIST_PROPERTY),
    );
    if (crates.length) {
      // For the Python builder, whose wheels can name the same crates
      options.imageCrateRefs = new Map(
        crates.map((crate) => [crate.purl, crate["bom-ref"]]),
      );
    }
    const osPackageCount = countOsPackages(osPackages);
    osPhase.succeed(
      summarizeCounts([
        [osPackageCount, "OS package", "OS packages"],
        [osPackageFiles?.length, "package-owned file", "package-owned files"],
        [unpackagedFiles?.length, "other system file", "other system files"],
        [executables?.length, "executable", "executables"],
        [sharedLibs?.length, "shared library", "shared libraries"],
        [services?.length, "service", "services"],
      ]),
    );
    // TODO: Need to test these with docker-compose type where multiple images could have different values.
    // This is also clearly misusing options, which must become immutable at some point.
    options.bundledSdks = bundledSdks;
    options.bundledRuntimes = bundledRuntimes;
    options.binPaths = binPaths;
    options.unpackagedExecutableCount = executables?.length || 0;
    options.unpackagedSharedLibraryCount = sharedLibs?.length || 0;
    if (DEBUG_MODE) {
      console.log(
        `**OS**: Found ${osPackageCount} OS packages, ${osPackageFiles?.length} package-owned files, ${executables?.length} unpackaged executables, ${sharedLibs.length} unpackaged shared libraries, and ${services?.length || 0} packaged services at ${options.allLayersExplodedDir}`,
      );
    }
    if (osPackageCount) {
      thoughtLog(
        `I found ${osPackageCount} OS packages, ${osPackageFiles?.length || 0} package-owned files, and ${services?.length || 0} packaged services at ${options.allLayersExplodedDir}`,
      );
    } else if (executables?.length || sharedLibs?.length) {
      thoughtLog(
        `I couldn't find any OS packages, but I found ${executables.length} executables and ${sharedLibs.length} shared libraries at ${options.allLayersExplodedDir}. Perhaps the binary plugin wasn't available, or the architecture is unsupported.`,
      );
    } else {
      thoughtLog(
        `I couldn't find any OS packages at ${options.allLayersExplodedDir}. Perhaps the binary plugin wasn't available, or the architecture is unsupported.`,
      );
    }
    if (allTypes?.length) {
      options.allOSComponentTypes = allTypes;
    }
    if (tools?.length) {
      options.tools = (
        Array.isArray(options.tools)
          ? options.tools
          : options.tools?.components || []
      ).concat(tools);
    }
    components = components.concat(osPackages);
    components = components.concat(osPackageFiles || []);
    components = components.concat(unpackagedFiles || []);
    components = components.concat(executables);
    components = components.concat(sharedLibs);
    components = components.concat(nativeExtensionFiles || []);
    if (dependenciesList?.length) {
      dependencies = mergeDependencies(dependencies, dependenciesList);
    }
    if (services?.length) {
      options.services = mergeServices(options.services || [], services);
    }
    if (parentComponent && Object.keys(parentComponent).length) {
      // Make the parent oci image depend on all os components
      const parentDependsOn = new Set(
        osPackages.concat(osPackageFiles || []).map((p) => p["bom-ref"]),
      );
      dependencies.splice(0, 0, {
        ref: parentComponent["bom-ref"],
        dependsOn: Array.from(parentDependsOn).sort(),
      });
    }
  };
  const sharedOptions = options;
  // Filled by the Ruby builder, whose gems can depend on those of another path
  const imageGems = [];
  if (hasOsInventory) {
    sharedOptions.imageGems = imageGems;
  }
  // The exploded image layers are written once by the extractor and only read
  // from here on, so repeated walks of them can share one view of the tree.
  setDirWalkCacheRoot(options.allLayersExplodedDir);
  // The ecosystems every path is scanned for, in the order their builders run.
  // Each step reads the per-path copy of options that scanOnePathInner passes
  // in. One list merged by one loop also keeps type checking of this function
  // linear: a separate block per ecosystem, each reassigning an untyped
  // evolving array, makes TypeScript's control-flow analysis exponential in
  // the number of blocks (issue #4705).
  /**
   * @param {string} path Scanned path
   * @returns {boolean} Whether the path is a Chrome extension directory or its manifest.json
   */
  const isChromeExtensionPath = (path) => {
    if (!safeExistsSync(path)) {
      return false;
    }
    if (basename(path) === "manifest.json") {
      return true;
    }
    try {
      return (
        statSync(path).isDirectory() &&
        safeExistsSync(join(path, "manifest.json"))
      );
    } catch (_err) {
      return false;
    }
  };
  /**
   * @param {string} thought Thought log written unless the scan is of a container image
   * @returns {(path: string, scanOptions: Object) => void} The announce hook
   */
  const ociQuiet = (thought) => (_path, scanOptions) => {
    if (!hasAnyProjectType(["oci"], scanOptions, false)) {
      thoughtLog(thought);
    }
  };
  // Ecosystems that a scan of a directory looks for and that need nothing
  // beyond the default merge rules. A container image is not scanned for them
  // unless they are asked for.
  /** @type {PathScanStep[]} */
  const directoryScanSteps = Object.entries({
    zig: createZigBom,
    gleam: createGleamBom,
    julia: createJuliaBom,
    erlang: createErlangBom,
    ocaml: createOCamlBom,
    elm: createElmBom,
    crystal: createCrystalBom,
    nim: createNimBom,
    lua: createLuaBom,
    spack: createSpackBom,
    r: createRBom,
    perl: createPerlBom,
  }).map(([id, build]) => ({
    id,
    applies: (_path, scanOptions) => hasAnyProjectType([id], scanOptions),
    activityType: id,
    build,
    foundThought: (count) => `I found ${count} ${STEP_NAMES[id]} packages.`,
    debugMessage: (count, path) =>
      `Found ${count} ${STEP_NAMES[id]} packages at ${path}`,
    hoistSubComponents: "plain",
  }));
  // Files that describe a deployment rather than a project of their own are
  // read only when their type is asked for.
  /** @type {PathScanStep[]} */
  const requestedScanSteps = Object.entries({
    jenkins: createJenkinsBom,
    helm: createHelmBom,
  }).map(([id, build]) => ({
    id,
    applies: (_path, scanOptions) =>
      hasAnyProjectType([id], scanOptions, false),
    activityType: id,
    build,
    debugMessage: (count, path) =>
      `Found ${count} ${STEP_NAMES[id]} components at ${path}`,
  }));
  // These read nothing but lock files and project files.
  const readsProjects = (type, scanOptions) =>
    hasAnyProjectType(["oci", type], scanOptions) &&
    !listsInstalledOnly([type], scanOptions);
  /** @type {PathScanStep[]} */
  const pathScanSteps = [
    {
      id: "js",
      name: (path, scanOptions) => {
        const exact = getDirectAiInventoryType(path, scanOptions);
        return exact ? STEP_NAMES[exact] : STEP_NAMES.js;
      },
      // Node.js and AI inventory
      applies: (path, scanOptions) =>
        hasAnyProjectType(["oci", "js"], scanOptions) ||
        hasAnyProjectType(["mcp", "ai-skill", "ai"], scanOptions) ||
        !!getDirectAiInventoryType(path, scanOptions),
      prepare: (path, scanOptions) =>
        getDirectAiInventoryType(path, scanOptions),
      announce: (_path, scanOptions, exactAiInventoryType) => {
        if (hasAnyProjectType(["oci"], scanOptions, false)) {
          return;
        }
        if (exactAiInventoryType === "mcp") {
          thoughtLog(
            "**MCP**: Looking for MCP services, MCP configs, and related AI control-plane artifacts.",
          );
        } else if (exactAiInventoryType === "ai") {
          thoughtLog(
            "**AI-BOM**: Looking for AI models, direct model metadata, pedigree, quantization, and operator-facing AI context.",
          );
        } else if (exactAiInventoryType === "ai-skill") {
          thoughtLog(
            "**AI-SKILL**: Looking for AI instruction, skill, and agent-definition files that can influence build or release flows.",
          );
        } else {
          thoughtLog(
            "**JS**: Now looking for JavaScript projects (npm, yarn, pnpm) and files.",
          );
        }
      },
      activityType: (exactAiInventoryType) => exactAiInventoryType || "js",
      build: createNodejsBom,
      foundThought: (count, _path, exactAiInventoryType) =>
        exactAiInventoryType
          ? `I found ${count} ${exactAiInventoryType} component(s). Let's keep looking.`
          : `I found ${count} npm packages. Let's keep looking.`,
      debugMessage: (count, path, exactAiInventoryType) =>
        `Found ${count} ${exactAiInventoryType || "npm"} components at ${path}`,
      mergeServices: true,
      collectMetadataProperties: true,
      hoistSubComponents: "plain",
    },
    {
      id: "java",
      applies: (_path, scanOptions) => readsProjects("java", scanOptions),
      announce: ociQuiet(
        "**JAVA**: Looking for Java projects (e.g., Maven, Gradle, SBT). I hope all configurations—from Java version to individual build settings—are correctly aligned.",
      ),
      activityType: "java",
      build: createJavaBom,
      foundThought: (count) => `I found ${count} java packages.`,
      debugMessage: (count, path) => `Found ${count} java packages at ${path}`,
      hoistSubComponents: "gradle",
    },
    {
      id: "py",
      applies: (_path, scanOptions) =>
        hasAnyProjectType(["oci", "py"], scanOptions),
      announce: (path, scanOptions) => {
        ociQuiet(
          "**PYTHON**: Looking for Python projects with package managers such as pip, poetry, uv, etc. Wish me good luck!",
        )(path, scanOptions);
        if (
          readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true" &&
          pathList.length <= 2
        ) {
          thoughtLog(
            "I'm running in a non-container environment. Let's hope the correct build tools are available ✌️.",
          );
        }
      },
      activityType: "py",
      build: createPythonBom,
      foundThought: (count) => `I found ${count} python packages.`,
      debugMessage: (count, path) =>
        `Found ${count} python packages at ${path}`,
      // uv workspace members are nested under the python project, so hoisting
      // them keeps them siblings of the other sub-components instead of riding
      // one level deeper (or being dropped by the same-name collapse) when
      // another ecosystem's project becomes the parent.
      hoistSubComponents: "plain",
      collectFormulation: true,
    },
    {
      id: "go",
      applies: (_path, scanOptions) =>
        hasAnyProjectType(["oci", "go"], scanOptions),
      announce: ociQuiet(
        "**GO**: Looking for go projects. I need to be cautious about purl namespaces and potential failures with the 'go list' command.",
      ),
      activityType: "go",
      build: createGoBom,
      foundThought: (count) => `I found ${count} go packages.`,
      debugMessage: (count, path) => `Found ${count} go packages at ${path}`,
    },
    {
      id: "rust",
      applies: (_path, scanOptions) => readsProjects("rust", scanOptions),
      announce: ociQuiet(
        "**RUST**: Let's search for Cargo/Rust projects. Should I warn the user that we don't support Cargo 'features' and native dependencies, which may lead to both false positives and false negatives? 🤔?",
      ),
      activityType: "rust",
      build: createRustBom,
      foundThought: (count) => `I found ${count} rust packages.`,
      debugMessage: (count, path) => `Found ${count} rust packages at ${path}`,
      hoistSubComponents: "plain",
    },
    {
      id: "php",
      applies: (_path, scanOptions) =>
        hasAnyProjectType(["oci", "php"], scanOptions),
      announce: ociQuiet(
        "**PHP**: About to search for Composer-based projects. I hope lock files are available; otherwise, the 'composer install' command might fail for various reasons.",
      ),
      activityType: "php",
      build: createPHPBom,
      // A lock with no packages can still hold the project's platform data.
      collectMetadataProperties: true,
      collectSubjectHints: true,
      foundThought: (count) => `I found ${count} php packages.`,
      debugMessage: (count, path) => `Found ${count} php packages at ${path}`,
      hoistSubComponents: "plain",
    },
    {
      id: "ruby",
      applies: (_path, scanOptions) =>
        hasAnyProjectType(["oci", "ruby"], scanOptions),
      announce: ociQuiet(
        "**RUBY**: Are there any Ruby projects in this path? There's only one way to know.",
      ),
      activityType: "ruby",
      build: createRubyBom,
      foundThought: (count) => `We got ${count} ruby packages.`,
      debugMessage: (count, path) => `Found ${count} ruby packages at ${path}`,
      dependencyMerge: "mergeWithParent",
      hoistSubComponents: "plain",
    },
    {
      id: "csharp",
      applies: (_path, scanOptions) =>
        hasAnyProjectType(["oci", "csharp"], scanOptions),
      announce: ociQuiet("**CSHARP**: What about csharp and fsharp projects?"),
      activityType: "csharp",
      build: createCsharpBom,
      // Every project the scan read has a dependency entry of its own, so a
      // project that uses no packages is kept along with its parent.
      isUseful: (bomData) =>
        !!(
          bomData?.bomJson?.components?.length ||
          bomData?.bomJson?.dependencies?.length
        ),
      foundThought: (count) => `There are ${count} csharp packages.`,
      debugMessage: (count, path) =>
        `Found ${count} csharp packages at ${path}`,
      hoistSubComponents: "plain",
    },
    {
      id: "dart",
      applies: (_path, scanOptions) => readsProjects("dart", scanOptions),
      announce: ociQuiet(
        "**DART**: Looking for Dart projects. These are rare ones. Should I inform the user that they can pass the types argument via the command-line to speed things up?",
      ),
      activityType: "dart",
      build: createDartBom,
      foundThought: (count) => `I found ${count} pub packages.`,
      debugMessage: (count, path) => `Found ${count} pub packages at ${path}`,
    },
    {
      id: "haskell",
      applies: (_path, scanOptions) => readsProjects("haskell", scanOptions),
      announce: ociQuiet(
        "**HASKELL**: Looking for Haskell projects. They're rarely encountered.",
      ),
      activityType: "haskell",
      build: createHaskellBom,
      foundThought: (count) => `I found ${count} hackage packages.`,
      debugMessage: (count, path) =>
        `Found ${count} hackage packages at ${path}`,
    },
    {
      id: "elixir",
      applies: (_path, scanOptions) => readsProjects("elixir", scanOptions),
      announce: ociQuiet(
        "**ELIXIR**: Looking for Elixir projects—they're quite rare as well.",
      ),
      activityType: "elixir",
      build: createElixirBom,
      foundThought: (count) => `I found ${count} mix packages.`,
      debugMessage: (count, path) => `Found ${count} mix packages at ${path}`,
    },
    {
      id: "c",
      applies: (_path, scanOptions) => readsProjects("c", scanOptions),
      announce: ociQuiet(
        "**C/C++**: Looking for C/C++ projects. Should I warn the user that the generated SBOM might have low accuracy and contain errors?",
      ),
      activityType: "c",
      build: createCppBom,
      foundThought: (count) => `I found ${count} cpp packages.`,
      debugMessage: (count, path) => `Found ${count} cpp packages at ${path}`,
      // presets and compilers describe the build, whatever it depends on
      collectFormulation: true,
    },
    {
      id: "clojure",
      applies: (_path, scanOptions) => readsProjects("clojure", scanOptions),
      announce: ociQuiet(
        "**CLOJURE**: Looking for Clojure projects. Should I warn the user that the purl namespace 'clojars' isn't widely supported by tools like Dependency-Track?",
      ),
      activityType: "clojure",
      build: createClojureBom,
      foundThought: (count) => `I found ${count} clojure packages.`,
      debugMessage: (count, path) =>
        `Found ${count} clojure packages at ${path}`,
    },
    {
      id: "github",
      applies: (_path, scanOptions) => readsProjects("github", scanOptions),
      announce: ociQuiet(
        "**GITHUB**: Looking for any github packages and workflows.",
      ),
      activityType: "github",
      build: createGitHubBom,
      foundThought: (count) =>
        `I found ${count} github action packages as well. Should I convert these to formulation instead 🤔`,
      debugMessage: (count, path) =>
        `Found ${count} GitHub action packages at ${path}`,
    },
    {
      id: "cloudbuild",
      applies: (_path, scanOptions) => readsProjects("cloudbuild", scanOptions),
      announce: ociQuiet(
        "**CLOUDBUILD**: Let's check for CloudBuild configuration files that include package dependencies.",
      ),
      activityType: "cloudbuild",
      build: createCloudBuildBom,
      foundThought: (count) => `I found ${count} cloudbuild packages.`,
      debugMessage: (count, path) =>
        `Found ${count} CloudBuild configuration at ${path}`,
    },
    {
      id: "swift",
      applies: (_path, scanOptions) => readsProjects("swift", scanOptions),
      announce: ociQuiet(
        "**SWIFT**: Now checking for Swift projects. We don't support CocoaPods, Objective-C, or pure Xcode projects, so the SBOM will be incomplete.",
      ),
      activityType: "swift",
      build: createSwiftBom,
      foundThought: (count) => `I found ${count} swift packages here.`,
      debugMessage: (count, path) => `Found ${count} Swift packages at ${path}`,
    },
    {
      id: "jar",
      applies: (_path, scanOptions) =>
        hasAnyProjectType(["oci", "jar", "war", "ear"], scanOptions),
      announce: ociQuiet(
        "**JAR**: Let's check for any bundled jar/war/ear files to improve the SBOM accuracy.",
      ),
      activityType: "jar",
      beforeBuild: (path) => {
        recordDegradation("jvm.jar.heuristic", {
          ecosystem: "java",
          tool: "jar",
          impact: "versions",
          path,
          detail:
            "Components are being inferred by scanning jar/war/ear files from disk.",
        });
      },
      // An archive below two of the scanned paths is read for one of them.
      build: (path, scanOptions) =>
        createJarBom(path, { ...scanOptions, scanPaths: pathList }),
      foundThought: (count) => `I found ${count} jar packages as well.`,
      debugMessage: (count, path) => `Found ${count} jar packages at ${path}`,
    },
    {
      id: "cocoa",
      applies: (_path, scanOptions) => readsProjects("cocoa", scanOptions),
      activityType: "cocoa",
      build: createCocoaBom,
      debugMessage: (count, path) => `Found ${count} Cocoa packages at ${path}`,
      dependencyMerge: "concat",
    },
    {
      id: "nix",
      applies: (_path, scanOptions) => readsProjects("nix", scanOptions),
      activityType: "nix",
      build: createNixBom,
      debugMessage: (count, path) =>
        `Found ${count} Nix flake packages at ${path}`,
    },
    {
      id: "caxa",
      applies: (_path, scanOptions) =>
        hasAnyProjectType(["caxa"], scanOptions, false),
      activityType: "caxa",
      build: createCaxaBom,
      debugMessage: (count, path) => `Found ${count} caxa packages at ${path}`,
    },
    {
      id: "asar",
      applies: (_path, scanOptions) =>
        hasAnyProjectType(["asar"], scanOptions, false),
      activityType: "asar",
      build: createAsarBom,
      debugMessage: (count, path) =>
        `Found ${count} ASAR component(s) at ${path}`,
    },
    {
      id: "firmware",
      applies: (_path, scanOptions) =>
        hasAnyProjectType(["firmware"], scanOptions, false),
      activityType: "firmware",
      build: createFirmwareBom,
      collectMetadataProperties: true,
      collectSubjectHints: true,
      debugMessage: (count, path) =>
        `Found ${count} firmware image(s) at ${path}`,
    },
    {
      id: "vscode-extension",
      applies: (_path, scanOptions) =>
        hasAnyProjectType(["vscode-extension"], scanOptions, false),
      activityType: "vscode-extension",
      build: createVscodeExtensionBom,
      debugMessage: (count, path) =>
        `Found ${count} VS Code extension(s) at ${path}`,
    },
    {
      id: "chrome-extension",
      // A path that is a Chrome extension is always scanned. Any other path
      // scans the extensions installed on this host, which happens once per
      // run however many paths there are.
      applies: (path, scanOptions) =>
        hasAnyProjectType(["chrome-extension"], scanOptions, false) &&
        (isChromeExtensionPath(path) ||
          !sharedOptions.__didScanChromeExtensions),
      beforeBuild: (path) => {
        if (!isChromeExtensionPath(path)) {
          sharedOptions.__didScanChromeExtensions = true;
        }
      },
      activityType: "chrome-extension",
      build: createChromeExtensionBom,
      debugMessage: (count) =>
        `Found ${count} Chrome extension(s) on this host`,
    },
    {
      id: "blood",
      applies: (_path, scanOptions) =>
        hasAnyProjectType(["blood"], scanOptions),
      activityType: "blood",
      build: createBloodBom,
      foundThought: (count) => `I found ${count} blood packages.`,
      debugMessage: (count, path) => `Found ${count} blood packages at ${path}`,
      // native build flags describe the build, whatever it depends on
      collectFormulation: true,
      hoistSubComponents: "plain",
    },
    ...directoryScanSteps,
    ...requestedScanSteps,
    {
      id: "terraform",
      applies: (_path, scanOptions) =>
        hasAnyProjectType(["terraform"], scanOptions),
      announce: () => {
        thoughtLog(
          "**TERRAFORM**: Looking for Terraform and OpenTofu modules and providers. The registry metadata fetch is opt-in, so I will rely on the lock file, the module manifest and the configuration files.",
        );
      },
      activityType: "terraform",
      build: createTerraformBom,
      foundThought: (count) =>
        `I found ${count} terraform components. Should I also resolve their licenses from the registry when FETCH_LICENSE is enabled?`,
      debugMessage: (count, path) =>
        `Found ${count} terraform components at ${path}`,
    },
    {
      id: "cbom",
      // Collect any crypto keys
      applies: (_path, scanOptions) =>
        scanOptions.specVersion >= 1.6 &&
        !!scanOptions.includeCrypto &&
        isCycloneDxComponentTypeEnabled("cryptographic-asset", scanOptions),
      announce: ociQuiet(
        "**CBOM**: Wait, the user wants me to look for cryptographic assets. Let's check thoroughly.",
      ),
      activityType: "cbom",
      build: createCryptoCertsBom,
      foundThought: (count) => `I found ${count} crypto assets.`,
      debugMessage: (count, path) => `Found ${count} crypto assets at ${path}`,
      dependencyMerge: "topLevel",
      collectMetadataProperties: true,
      keepParent: false,
    },
  ];
  const stepName = (step, path, scanOptions) =>
    step.name?.(path, scanOptions) || STEP_NAMES[step.id];
  // Every step that applies to any path is announced before the first one
  // runs. A step that never runs after all is finished as skipped.
  const planned = new Map();
  if (hasOsInventory) {
    planned.set("os", STEP_NAMES.os);
  }
  for (const path of pathList) {
    const scanOptions = { ...sharedOptions, isPathBom: true };
    for (const step of pathScanSteps) {
      if (!planned.has(step.id) && step.applies(path, scanOptions)) {
        planned.set(step.id, stepName(step, path, scanOptions));
      }
    }
  }
  const startedSteps = new Set();
  const offStarted = onProgress((event) => {
    if (event.type === "step.started") {
      startedSteps.add(event.id);
    }
  });
  planScan(
    scanTitle(options, pathList),
    [...planned].map(([id, name]) => ({ id, name })),
  );
  if (hasOsInventory) {
    await inventoryOsPackages();
  }
  if (hasAnyProjectType(["os"], options, false) && options.bomData) {
    bomData = options.bomData;
    if (bomData?.bomJson?.components) {
      if (DEBUG_MODE) {
        console.log(`Found ${bomData.bomJson.components.length} OS components`);
      }
      if (bomData.bomJson.components.length) {
        thoughtLog(
          `I found ${bomData.bomJson.components.length} OS packages 😎.`,
        );
      }
      components = components.concat(bomData.bomJson.components);
    }
  }
  const scanOnePath = async (path) => {
    try {
      return await scanOnePathInner(path);
    } catch (err) {
      if (!isDeferredFailOnError(err)) {
        throw err;
      }
      // The failing path contributes nothing, and the remaining paths still
      // do: fail-on-error scopes the loss to the leg that failed.
      return {
        components: [],
        dependencies: [],
        options: { ...sharedOptions },
        parentSubComponents: [],
        metadataProperties: [],
        formulationList: [],
      };
    }
  };
  const scanOnePathInner = async (path) => {
    // Each path accumulates into its own lists and its own view of options, so
    // that legs which record a parent component or a tool cannot overwrite
    // another path's. The lists are merged below in pathList order.
    const options = { ...sharedOptions, isPathBom: true };
    /** @type {BuilderBomData | undefined} */
    let bomData;
    /** @type {Object[]} */
    let components = [];
    /** @type {Object[]} */
    let dependencies = [];
    /** @type {Object[]} */
    let parentSubComponents = [];
    /** @type {Object[]} */
    let metadataProperties = [];
    /** @type {Object[]} */
    let pathFormulationList = [];
    /** @type {BuilderBomData | undefined} */
    let subjectHints;
    // Each builder detects the project of its own ecosystem. A builder that sets
    // options.parentComponent to force its project into its own BOM must not
    // make that project the next builder's too, or the next ecosystem's project
    // is lost: every builder starts from the parent the caller gave.
    const callerParent = options.parentComponent;
    const withOwnParent = async (build) => {
      options.parentComponent = callerParent;
      try {
        return await build();
      } finally {
        options.parentComponent = callerParent;
      }
    };
    setActivityContext({
      projectType: Array.isArray(options.projectType)
        ? options.projectType.join(",")
        : options.projectType,
      sourcePath: path,
    });
    recordActivity({
      kind: "read",
      reason:
        "Scanning project path for supported languages and package managers.",
      status: "completed",
      target: path,
    });
    if (DEBUG_MODE) {
      console.log("Scanning", path);
    }
    if (pathList.length > 2) {
      thoughtLog(`Let's thoroughly check the path ${path}.`);
    }
    for (const step of pathScanSteps) {
      if (!step.applies(path, options)) {
        continue;
      }
      const context = step.prepare?.(path, options);
      step.announce?.(path, options, context);
      setProjectTypeActivityContext(
        typeof step.activityType === "function"
          ? step.activityType(context)
          : step.activityType,
        path,
      );
      step.beforeBuild?.(path);
      const { build } = step;
      bomData = /** @type {BuilderBomData | undefined} */ (
        await runStep(
          { id: step.id, name: stepName(step, path, options) },
          path,
          () => withOwnParent(() => build(path, options)),
        )
      );
      if (
        step.collectMetadataProperties &&
        bomData?.metadataProperties?.length
      ) {
        metadataProperties = metadataProperties.concat(
          bomData.metadataProperties,
        );
      }
      if (step.collectSubjectHints && bomData?.needsSubject) {
        subjectHints = bomData;
        parentSubComponents.push(...(bomData.subModules || []));
      }
      const isUseful = step.isUseful
        ? step.isUseful(bomData)
        : !!bomData?.bomJson?.components?.length;
      const detectedParent =
        step.keepParent !== false &&
        bomData?.parentComponent &&
        Object.keys(bomData.parentComponent).length
          ? bomData.parentComponent
          : undefined;
      if (isUseful) {
        // a csharp result can be kept for its dependencies alone
        const count = bomData.bomJson.components?.length || 0;
        const thought = step.foundThought?.(count, path, context);
        if (thought) {
          thoughtLog(thought);
        }
        if (DEBUG_MODE) {
          console.log(step.debugMessage(count, path, context));
        }
        components = components.concat(bomData.bomJson.components || []);
        if (step.dependencyMerge === "concat") {
          dependencies = dependencies.concat(
            bomData.bomJson.dependencies || [],
          );
        } else if (step.dependencyMerge === "topLevel") {
          // the crypto scan returns its dependencies beside bomJson
          if (bomData.dependencies?.length) {
            dependencies = mergeDependencies(
              dependencies,
              bomData.dependencies,
            );
          }
        } else if (step.dependencyMerge === "mergeWithParent") {
          dependencies = mergeDependencies(
            dependencies,
            bomData.bomJson.dependencies,
            bomData.parentComponent,
          );
        } else {
          dependencies = mergeDependencies(
            dependencies,
            bomData.bomJson.dependencies,
          );
        }
        if (step.mergeServices && bomData?.bomJson?.services?.length) {
          options.services = mergeServices(
            options.services || [],
            bomData.bomJson.services,
          );
        }
        if (detectedParent) {
          parentSubComponents.push(detectedParent);
        }
        // Retain metadata.component.components
        if (
          step.hoistSubComponents &&
          bomData.parentComponent?.components?.length
        ) {
          let bomSubComponents = bomData.parentComponent.components;
          // For java, sub-components that are already components are added
          // to the list of current components and removed from
          // metadata.component.components; the components are merged later.
          if (
            step.hoistSubComponents === "gradle" &&
            !["false", "0"].includes(
              readEnvironmentVariable("GRADLE_RESOLVE_FROM_NODE"),
            )
          ) {
            thoughtLog(
              "Wait, the user wants me to resolve gradle projects from npm.",
            );
            const allRefs = components.map((c) => c["bom-ref"]);
            const duplicateComponents = bomSubComponents.filter((c) =>
              allRefs.includes(c["bom-ref"]),
            );
            components = components.concat(duplicateComponents);
            const duplicateComponentRefs = duplicateComponents.map(
              (c) => c["bom-ref"],
            );
            bomSubComponents = bomSubComponents.filter(
              (c) => !duplicateComponentRefs.includes(c["bom-ref"]),
            );
          }
          parentSubComponents = parentSubComponents.concat(bomSubComponents);
          delete bomData.parentComponent.components;
        }
      } else if (
        detectedParent &&
        parentHasManifest(path, detectedParent, options)
      ) {
        // A builder that read a manifest but resolved no packages from it,
        // such as a package.json with no lockfile and no dependencies, still
        // detected a project: the parent it returned is the only place the
        // subject of the BOM is recorded. Its ecosystem has a manifest under
        // the scanned path, which is what separates it from the builders
        // that answer with a project named after the directory when they
        // find nothing, so those do not give a path without any manifest a
        // subject it never had.
        parentSubComponents.push(detectedParent);
      }
      if (step.collectFormulation && bomData?.formulationList?.length) {
        pathFormulationList = pathFormulationList.concat(
          bomData.formulationList,
        );
      }
    }
    return {
      components,
      dependencies,
      options,
      parentSubComponents,
      metadataProperties,
      formulationList: pathFormulationList,
      subjectHints,
    };
  };
  const pathResults = [];
  // A container scan walks hundreds of paths, so the phase carries a bar and
  // names the path in flight rather than sitting silent for minutes.
  const scanPhase = linePhase(
    `Scanning ${pathList.length} ${pathList.length === 1 ? "path" : "paths"}`,
  );
  let scannedPaths = 0;
  let foundComponents = 0;
  // Layer paths live under a temp directory whose name carries no information.
  // Reporting them relative to the exploded root shows the path as it exists
  // inside the image.
  const explodedRoot = options.allLayersExplodedDir;
  const displayPath = (path) =>
    explodedRoot && path.startsWith(explodedRoot)
      ? path.slice(explodedRoot.length) || "/"
      : path;
  const trackedScanOnePath = async (path) => {
    scanPhase.detail(displayPath(path));
    try {
      const result = await scanOnePath(path);
      // Paths that yielded nothing stay silent, so the scrollback above the
      // live region reads as a running list of what was actually found.
      if (result.components.length) {
        foundComponents += result.components.length;
        if (!options.scanBoard) {
          ui.print(
            `  ${summarizePurlTypes(result.components)} in ${displayPath(path)}`,
          );
        }
      }
      return result;
    } finally {
      scannedPaths += 1;
      scanPhase.progress(scannedPaths, pathList.length);
      if (pathList.length > 1 && !nested) {
        emitProgress({
          type: "scan.updated",
          done: scannedPaths,
          total: pathList.length,
        });
      }
    }
  };
  if (pathScanConcurrency(pathList) > 1) {
    pathResults.push(
      ...(await mapWithConcurrency(
        pathList,
        trackedScanOnePath,
        pathScanConcurrency(pathList),
      )),
    );
  } else {
    for (const path of pathList) {
      pathResults.push(await trackedScanOnePath(path));
    }
  }
  scanPhase.succeed(
    summarizeCounts([[foundComponents, "component", "components"]]),
  );
  setDirWalkCacheRoot(undefined);
  // Every path starts from the services known before the scan, and a path
  // that found none of its own still holds that very list: merged once, a list
  // has nothing more to add
  const mergedServiceLists = new Set();
  for (const pathResult of pathResults) {
    components = components.concat(pathResult.components);
    parentSubComponents = parentSubComponents.concat(
      pathResult.parentSubComponents,
    );
    metadataProperties = metadataProperties.concat(
      pathResult.metadataProperties,
    );
    formulationList = formulationList.concat(pathResult.formulationList);
    if (pathResult.subjectHints) {
      needsSubject = true;
      rootDependsOn = rootDependsOn.concat(
        pathResult.subjectHints.rootDependsOn || [],
      );
      for (const module of pathResult.subjectHints.subModules || []) {
        subModuleRefs.add(module["bom-ref"]);
      }
    }
    const pathServices = pathResult.options.services;
    if (pathServices?.length && !mergedServiceLists.has(pathServices)) {
      mergedServiceLists.add(pathServices);
      sharedOptions.services = mergeServices(
        sharedOptions.services || [],
        pathServices,
      );
    }
  }
  // mergeDependencies rebuilds every edge it is given, and an image decides
  // how many of its directories are scanned, so the dependencies of all paths
  // are folded in through a single merge rather than one per path
  if (pathResults.length) {
    dependencies = mergeDependencies(
      dependencies,
      pathResults.flatMap((pathResult) => pathResult.dependencies || []),
      parentComponent,
    );
  }
  if (
    options.lastWorkingDir &&
    options.lastWorkingDir !== "" &&
    options.lastWorkingDir !== "/" &&
    !options.lastWorkingDir.includes("/opt/") &&
    !options.lastWorkingDir.includes("/home/")
  ) {
    setProjectTypeActivityContext("jar", options.lastWorkingDir);
    bomData = await runStep({ id: "jar" }, options.lastWorkingDir, () =>
      createJarBom(options.lastWorkingDir, options),
    );
    if (bomData?.bomJson?.components?.length) {
      if (DEBUG_MODE) {
        console.log(
          `Found ${bomData.bomJson.components.length} jar packages at ${options.lastWorkingDir}`,
        );
      }
      components = components.concat(bomData.bomJson.components);
      dependencies = mergeDependencies(
        dependencies,
        bomData.bomJson.dependencies,
      );
      if (
        bomData.parentComponent &&
        Object.keys(bomData.parentComponent).length
      ) {
        parentSubComponents.push(bomData.parentComponent);
      }
    }
  }
  offStarted();
  for (const [id, name] of planned) {
    if (!startedSteps.has(id) && !nested) {
      emitProgress({
        type: "step.finished",
        id,
        name,
        outcome: "skipped",
        components: 0,
      });
    }
  }
  const isImageScan = hasAnyProjectType(["oci"], options, false);
  const coversPhp =
    hasAnyProjectType(["oci", "php"], options) &&
    !options.excludeType?.includes("php");
  // The paths are still on disk here: exploded image paths are removed below.
  const pathApplications = (coversPhp ? pathList : []).map((path) => ({
    path,
    applications: detectPhpApplications(path, options),
  }));
  const rootApplications = isImageScan
    ? []
    : pathApplications.flatMap(({ path, applications }) =>
        applications.filter((app) => app.directory === resolve(path)),
      );
  // In a directory scan, a project that names none of its own, or an installed
  // application, decides the subject unless a manifest at the root names one.
  const subjectIsOpen =
    !isImageScan && (needsSubject || rootApplications.length > 0);
  if (
    subjectIsOpen &&
    (!parentComponent || !Object.keys(parentComponent).length)
  ) {
    parentComponent =
      orderParentCandidates(
        parentSubComponents.filter((c) => !subModuleRefs.has(c["bom-ref"])),
        pathList,
        options,
      ).find((c) =>
        pathList.some((path) => parentHasManifest(path, c, options)),
      ) ||
      applicationRootComponent(rootApplications, options, pathList[0]) ||
      createDefaultParentComponent(pathList[0], "generic", options);
  }
  // Retain the components of parent component
  if (parentSubComponents.length) {
    if (!hasAnyProjectType(["oci"], options, false)) {
      thoughtLog("**METADATA**: Tweaking the parent component hierarchy.");
    }
    if (!parentComponent || !Object.keys(parentComponent).length) {
      // the project whose manifest sits at the scan root describes the
      // repository; ties keep the order the ecosystems were scanned in
      parentComponent = orderParentCandidates(
        parentSubComponents,
        pathList,
        options,
      )[0];
    }
    // Our naive approach to appending to sub-components could result in same parent being included as a child
    // This is filtered out here
    parentSubComponents = parentSubComponents.filter(
      (c) => c["bom-ref"] !== parentComponent["bom-ref"],
    );
    // keep the parent's own sub-components (a CMake project's sub-projects)
    parentComponent.components = trimComponents([
      ...(parentComponent.components || []),
      ...parentSubComponents,
    ]);
    // A lone sub-component of the same name takes the parent's place, unless it
    // is only named after the directory, is a gem from a git repository or has
    // no purl while the parent has one. A parent that is itself only named
    // after the directory always gives way.
    const isNamedAfterDirectory = ({ purl, "bom-ref": ref }) =>
      !!purl &&
      pathList.some(
        (path) =>
          createDefaultParentComponent(
            path,
            purl.slice("pkg:".length).split("/")[0],
            options,
          )["bom-ref"] === ref,
      );
    const [onlyChild] = parentComponent.components;
    if (
      parentComponent.components.length === 1 &&
      onlyChild.name === parentComponent.name &&
      !parentComponent.purl?.startsWith("pkg:container") &&
      (isNamedAfterDirectory(parentComponent) ||
        !(
          isNamedAfterDirectory(onlyChild) ||
          (parentComponent.purl && !onlyChild.purl) ||
          onlyChild.properties?.some((p) => p.name === "cdx:gem:remoteRevision")
        ))
    ) {
      const replacedRef = parentComponent["bom-ref"];
      parentComponent = onlyChild;
      delete parentComponent.components;
      // The dependencies of the replaced project are those of the new subject.
      dependencies = dependencies.map((dependency) =>
        dependency.ref === replacedRef
          ? { ...dependency, ref: parentComponent["bom-ref"] }
          : dependency,
      );
    }
    // Add references between the multiple sub-boms
    // mergeDependencies returns fresh objects and unions dependsOn per ref,
    // so the parent edges are folded in through a single merge
    const parentRef = parentComponent["bom-ref"];
    const parentSubRefs = parentSubComponents
      .map((c) => c["bom-ref"])
      .filter((ref) => ref && ref !== parentRef);
    dependencies = mergeDependencies(dependencies, [
      { ref: parentRef, dependsOn: parentSubRefs },
    ]);
  }
  if (subjectIsOpen && parentComponent?.["bom-ref"] && rootDependsOn.length) {
    dependencies = mergeDependencies(
      dependencies,
      [{ ref: parentComponent["bom-ref"], dependsOn: rootDependsOn }],
      parentComponent,
    );
  }
  for (const { path, applications } of pathApplications) {
    const applied = applyPhpApplications(
      applications,
      { components, parentComponent, dependencies },
      options,
      { scanPath: path, addComponents: true },
    );
    components = applied.components;
    dependencies = applied.dependencies;
  }
  // some cleanup, but not complete
  for (const path of pathList) {
    if (path.startsWith(join(getTmpDir(), "docker-images-"))) {
      safeRmSync(path, { recursive: true, force: true });
    }
  }
  // The crypto scan's project-level properties describe the subject once one
  // has been picked, the way attachCryptoAssets places them for a single
  // type; a BOM without a subject keeps them on the document metadata.
  const { subjectProperties, documentProperties } =
    splitCryptoSubjectProperties(metadataProperties);
  if (subjectProperties.length && parentComponent?.["bom-ref"]) {
    parentComponent.properties = [
      ...(parentComponent.properties || []),
      ...subjectProperties,
    ];
    metadataProperties = documentProperties;
  }
  // Hypervisors and boot loaders bring firmware images in packages of their own.
  if (options.deep && (hasOsInventory || isOsScan)) {
    const firmware = await nestPackagedFirmware(
      components,
      {
        rootDir: options.allLayersExplodedDir,
        ownerByPath: osFileOwners,
        executeOsQuery: hasOsInventory ? undefined : executeOsQuery,
      },
      options,
    );
    if (firmware.dependencies.length) {
      dependencies = mergeDependencies(dependencies, firmware.dependencies);
    }
    options.tools = withScanTools(options.tools, firmware.tools);
  }
  reportUnconfirmedJars();
  if (isImageScan && !options.projectVersion) {
    ({ components, dependencies } = dropDirectoryApplications(
      { components, parentComponent, dependencies },
      pathList,
    ));
  }
  const multiResult = dedupeBom(
    options,
    components,
    parentComponent,
    dependencies,
    metadataProperties,
  );
  // Language packages an OS package installed are judged by that package.
  // Duplicates have merged by now, so a component found both where the distro
  // put it and where pip did is seen whole and left unmarked.
  markOsInstalledLanguagePackages(
    multiResult.bomJson?.components,
    osFileOwners,
    options.allLayersExplodedDir,
  );
  markOsInstalledCryptoAssets(
    multiResult.bomJson?.components,
    osFileOwners,
    options.allLayersExplodedDir,
  );
  delete sharedOptions.imageGems;
  delete sharedOptions.imageCrateRefs;
  const gemRefs = new Set(
    (multiResult.bomJson?.components || []).map((comp) => comp["bom-ref"]),
  );
  const gemEdges = linkInstalledGems(
    imageGems.filter((gem) => gemRefs.has(gem.ref)),
  );
  if (gemEdges.length) {
    multiResult.bomJson.dependencies = mergeDependencies(
      multiResult.bomJson.dependencies || [],
      gemEdges,
    );
  }
  // The default gems of an unpackaged Ruby, such as resolv in a Docker
  // Official image, ship with that Ruby and are updated by its releases.
  const defaultGemEdges = linkDefaultGemsToRuntimes(
    multiResult.bomJson?.components,
    options.allLayersExplodedDir,
  );
  if (defaultGemEdges.length && multiResult.bomJson) {
    multiResult.bomJson.dependencies = mergeDependencies(
      multiResult.bomJson.dependencies || [],
      defaultGemEdges,
    );
  }
  if (formulationList.length) {
    multiResult.formulationList = formulationList;
  }
  return multiResult;
}

/**
 * Function to create a dynamic SBOM by executing a command and tracing the
 * shared libraries it loads at runtime via instrumentation.
 *
 * Components receive scope=required, evidence.identity[].methods[].technique=
 * instrumentation, and confidence 0.8 (version known) or 0.5 (version unknown).
 *
 * @param {string} path - Target path (used as working directory fallback)
 * @param {Object} options - CLI options; must include options.traceCmd
 * @returns {Promise<Object>} Promise resolving to BOM data object
 */
export async function createDynamicBom(path, options) {
  const commandStr = options.traceCmd;
  const workingDir = options.traceWorkingDir || path || process.cwd();

  if (!commandStr) {
    console.error(
      "Missing required --trace-cmd option for dynamic project type.",
    );
    return buildBomNSData(options, [], "generic", {
      src: workingDir,
      projectType: "dynamic",
    });
  }

  const traceOptions = {
    readPaths: options.traceReadPaths,
    writePaths: options.traceWritePaths,
    maxMemoryMB: options.traceMaxMemoryMB,
    maxCPUCores: options.traceMaxCPUCores,
    maxProcesses: options.traceMaxProcesses,
    timeoutMs: options.traceTimeoutMs,
    defaultLimits: options.traceDefaultLimits,
    disableNetwork: options.traceDisableNetwork ?? true,
    traceHTTPURLs: options.traceHTTPURLs,
    tracePeriod: options.tracePeriod,
    allowEnvs: options.traceAllowEnvs,
    allowHidden: options.traceAllowHidden,
    allowListen: options.traceAllowListen,
    cryptoProbeMode: options.traceCryptoProbeMode,
    enableDiff: options.traceEnableDiff,
    strict: options.traceStrict,
    allowHosts: options.traceAllowHosts,
    allowPorts: options.traceAllowPorts,
    allowUrls: options.traceAllowUrls,
    blockFork: options.traceBlockFork,
    traceExec: options.traceTraceExec,
    allowExec: options.traceAllowExec,
    blockExec: options.traceBlockExec,
    traceCrypto: options.traceCrypto,
    cbom: options.cbom,
    proxyEgress: options.traceProxyEgress,
    allowLoopback: options.traceAllowLoopback,
    dryRun: options.traceDryRun,
    policy: options.tracePolicy,
    policyFile: options.tracePolicyFile,
    blockInterpreters: options.traceBlockInterpreters,
    denyPersistenceWrites: options.traceDenyPersistenceWrites,
    privateTmp: options.tracePrivateTmp,
    protectHome: options.traceProtectHome,
  };

  const {
    components: pkgList,
    services: traceServices,
    dependencies: traceDependencies,
    dryRunSummary,
  } = await buildDynamicComponents(commandStr, workingDir, traceOptions);

  const bomNSData = buildBomNSData(options, pkgList, "generic", {
    src: workingDir,
    projectType: "dynamic",
    filename: commandStr,
    services: traceServices,
    dependencies: traceDependencies || [],
  });
  // A dry run denies every side effect, so the attempted-operation counts are
  // the result. Only counts are recorded, never the paths or targets.
  if (dryRunSummary && bomNSData?.bomJson?.metadata) {
    const metadata = bomNSData.bomJson.metadata;
    metadata.properties = metadata.properties || [];
    metadata.properties.push({ name: "cdx:dynamic:dryRun", value: "true" });
    metadata.properties.push({
      name: "cdx:dynamic:dryRun:captured",
      value: dryRunSummary.captured === false ? "false" : "true",
    });
    for (const [key, value] of Object.entries(dryRunSummary)) {
      if (Number.isInteger(value)) {
        metadata.properties.push({
          name: `cdx:dynamic:dryRun:${key}`,
          value: String(value),
        });
      }
    }
  }
  return bomNSData;
}

/**
 * Remove the temporary directory an image or archive export created
 * (`docker-images-*` under the temporary directory), with every layer in it.
 * The sub-paths the multi-type scan removes are only part of it, and a
 * 1.5 GB image export used to stay behind for every scan. A directory the
 * user named, such as an OCI directory scanned in place, is never removed,
 * and debug mode keeps the export for inspection.
 *
 * @param {Object|undefined} exportData result of exportImage or exportArchive
 */
export function removeImageExport(exportData) {
  const exported = exportData?.allLayersDir;
  if (
    DEBUG_MODE ||
    typeof exported !== "string" ||
    !basename(exported).startsWith("docker-images-") ||
    dirname(resolve(exported)) !== resolve(getTmpDir())
  ) {
    return;
  }
  safeRmSync(exported, { recursive: true, force: true });
}

// A builder chosen from the files of a project, announced and run as the only
// step of the scan.
function detected(id, path, options, build) {
  const step = { id, name: STEP_NAMES[id] };
  planScan(scanTitle(options, path), [step]);
  return runStep(step, path, build);
}

/**
 * Function to create bom string for various languages
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object|undefined>} Promise resolving to BOM object, or undefined if path is not readable
 */
export async function createXBom(path, options) {
  try {
    accessSync(path, constants.R_OK);
  } catch (_err) {
    return undefined;
  }
  if (
    safeExistsSync(join(path, "package.json")) ||
    safeExistsSync(join(path, "rush.json")) ||
    safeExistsSync(join(path, "yarn.lock")) ||
    safeExistsSync(join(path, "bun.lock")) ||
    safeExistsSync(join(path, "bun.lockb")) ||
    safeExistsSync(join(path, "deno.lock")) ||
    safeExistsSync(join(path, "deno.json")) ||
    safeExistsSync(join(path, "deno.jsonc"))
  ) {
    return await detected("js", path, options, () =>
      createNodejsBom(path, options),
    );
  }
  // maven - pom.xml
  const pomFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}pom.xml`,
    options,
  );
  // gradle
  const gradleFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}build.gradle*`,
    options,
  );
  // scala sbt
  const sbtFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}{build.sbt*,Build.scala*,build.mill,build.sc}`,
    options,
  );
  if (pomFiles.length || gradleFiles.length || sbtFiles.length) {
    return await detected("java", path, options, () =>
      createJavaBom(path, options),
    );
  }
  // python
  const pipenvMode = safeExistsSync(join(path, "Pipfile"));
  const poetryMode = safeExistsSync(join(path, "poetry.lock"));
  const pyLockFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}pylock*.toml`,
    options,
  ).filter((f) => isPyLockFile(f));
  const pyLockMode = pyLockFiles.length > 0;
  const pyProjectMode =
    !poetryMode && !pyLockMode && safeExistsSync(join(path, "pyproject.toml"));
  const setupPyMode = safeExistsSync(join(path, "setup.py"));
  if (pipenvMode || poetryMode || pyLockMode || pyProjectMode || setupPyMode) {
    return await detected("py", path, options, () =>
      createPythonBom(path, options),
    );
  }
  const reqFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*requirements*.txt`,
    options,
  );
  const reqDirFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}requirements/*.txt`,
    options,
  );
  const requirementsMode = reqFiles?.length || reqDirFiles?.length;
  const whlFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.whl`,
    options,
  );
  if (requirementsMode || whlFiles.length) {
    return await detected("py", path, options, () =>
      createPythonBom(path, options),
    );
  }
  // go
  const gosumFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}go.sum`,
    options,
  );
  const gomodFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}go.mod`,
    options,
  );
  const gopkgLockFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}Gopkg.lock`,
    options,
  );
  if (gomodFiles.length || gosumFiles.length || gopkgLockFiles.length) {
    return await detected("go", path, options, () =>
      createGoBom(path, options),
    );
  }

  // rust
  const cargoLockFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}Cargo.lock`,
    options,
  );
  const cargoFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}Cargo.toml`,
    options,
  );
  if (cargoLockFiles.length || cargoFiles.length) {
    return await detected("rust", path, options, () =>
      createRustBom(path, options),
    );
  }

  // php
  const composerJsonFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}composer.json`,
    options,
  );
  const composerLockFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}composer.lock`,
    options,
  );
  if (
    composerJsonFiles.length ||
    composerLockFiles.length ||
    findComposerVendors(path, options).length ||
    detectPhpApplications(path, options).length
  ) {
    return await detected("php", path, options, () =>
      createPHPBom(path, options),
    );
  }

  // Ruby
  const gemFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}Gemfile`,
    options,
  );
  const gemLockFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}Gemfile*.lock`,
    options,
  );
  if (gemFiles.length || gemLockFiles.length) {
    return await detected("ruby", path, options, () =>
      createRubyBom(path, options),
    );
  }

  // .Net
  const csProjFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.{cs,vb,fs,ts,hmi,plc}proj`,
    options,
  );
  if (csProjFiles.length) {
    return await detected("csharp", path, options, () =>
      createCsharpBom(path, options),
    );
  }

  // Dart
  const pubFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}pubspec.lock`,
    options,
  );
  const pubSpecFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}pubspec.yaml`,
    options,
  );
  if (pubFiles.length || pubSpecFiles.length) {
    return await detected("dart", path, options, () =>
      createDartBom(path, options),
    );
  }

  // Haskell
  const hackageFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}cabal.project.freeze`,
    options,
  );
  const stackLockDetectFiles = findStackLockFiles(path, options);
  if (hackageFiles.length || stackLockDetectFiles.length) {
    return await detected("haskell", path, options, () =>
      createHaskellBom(path, options),
    );
  }

  // Elixir
  const mixFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}mix.lock`,
    options,
  );
  if (mixFiles.length) {
    return await detected("elixir", path, options, () =>
      createElixirBom(path, options),
    );
  }

  // cpp
  const conanLockFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}conan.lock`,
    options,
  );
  const colliderLockFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}collider.lock`,
    options,
  );
  const conanFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}conanfile.txt`,
    options,
  );
  const cmakeListFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}CMakeLists.txt`,
    options,
  );
  const mesonBuildFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}meson.build`,
    options,
  );
  if (
    colliderLockFiles.length ||
    conanLockFiles.length ||
    conanFiles.length ||
    cmakeListFiles.length ||
    mesonBuildFiles.length
  ) {
    return await detected("c", path, options, () =>
      createCppBom(path, options),
    );
  }

  // clojure
  const ednFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}deps.edn`,
    options,
  );
  const leinFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}project.clj`,
    options,
  );
  if (ednFiles.length || leinFiles.length) {
    return await detected("clojure", path, options, () =>
      createClojureBom(path, options),
    );
  }

  // GitHub actions
  const ghactionFiles = getAllFiles(
    path,
    ".github/workflows/" + "*.{yml,yaml}",
    options,
  );
  if (ghactionFiles.length) {
    return await detected("github", path, options, () =>
      createGitHubBom(path, options),
    );
  }

  // Jenkins plugins
  const hpiFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.hpi`,
    options,
  );
  if (hpiFiles.length) {
    return await detected("jenkins", path, options, () =>
      createJenkinsBom(path, options),
    );
  }

  // VS Code extensions (.vsix files)
  const vsixFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.vsix`,
    options,
  );
  if (vsixFiles.length) {
    return await detected("vscode-extension", path, options, () =>
      createVscodeExtensionBom(path, options),
    );
  }

  // Electron ASAR archives
  const asarFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.asar`,
    options,
  );
  if (asarFiles.length) {
    return await detected("asar", path, options, () =>
      createAsarBom(path, options),
    );
  }

  // Helm charts
  const chartFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}Chart.yaml`,
    options,
  );
  const yamlFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}values.yaml`,
    options,
  );
  if (chartFiles.length || yamlFiles.length) {
    return await detected("helm", path, options, () =>
      createHelmBom(path, options),
    );
  }

  // Docker compose, dockerfile, containerfile, kubernetes and skaffold
  const dcFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}docker-compose*.yml`,
    options,
  );
  const dfFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*Dockerfile*`,
    options,
  );
  const cfFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*Containerfile*`,
    options,
  );
  const skFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}skaffold.yaml`,
    options,
  );
  const deplFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}deployment.yaml`,
    options,
  );
  if (
    dcFiles.length ||
    dfFiles.length ||
    cfFiles.length ||
    skFiles.length ||
    deplFiles.length
  ) {
    return await createContainerSpecLikeBom(path, options);
  }

  // Google CloudBuild
  const cbFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}cloudbuild.yaml`,
    options,
  );
  if (cbFiles.length) {
    return await detected("cloudbuild", path, options, () =>
      createCloudBuildBom(path, options),
    );
  }

  // Swift
  const swiftFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}Package*.swift`,
    options,
  );
  const pkgResolvedFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}Package.resolved`,
    options,
  );
  if (swiftFiles.length || pkgResolvedFiles.length) {
    return await detected("swift", path, options, () =>
      createSwiftBom(path, options),
    );
  }

  // Cocoa
  const cocoaFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}Podfile`,
    options,
  );
  if (cocoaFiles.length) {
    return await detected("cocoa", path, options, () =>
      createCocoaBom(path, options),
    );
  }

  // Nix flakes
  const flakeNixFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}flake.nix`,
    options,
  );
  const flakeLockFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}flake.lock`,
    options,
  );
  if (flakeNixFiles.length || flakeLockFiles.length) {
    return await detected("nix", path, options, () =>
      createNixBom(path, options),
    );
  }

  // Zig
  const zigZonFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}build.zig.zon`,
    options,
  );
  if (zigZonFiles.length) {
    return await detected("zig", path, options, () =>
      createZigBom(path, options),
    );
  }

  // Blood
  const bloodFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}{package,workspace}.blood`,
    options,
  );
  if (bloodFiles.length) {
    return await detected("blood", path, options, () =>
      createBloodBom(path, options),
    );
  }

  // Gleam
  const gleamTomlFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}gleam.toml`,
    options,
  );
  if (gleamTomlFiles.length) {
    return await detected("gleam", path, options, () =>
      createGleamBom(path, options),
    );
  }

  // Julia
  const juliaProjectFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}Project.toml`,
    options,
  );
  const juliaManifestFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}Manifest.toml`,
    options,
  );
  // `Project.toml` is not a name Julia owns — Cloud Native Buildpacks use it
  // too — so dispatch only when a file actually declares a Julia environment.
  if (
    juliaManifestFiles.some(isJuliaManifestFile) ||
    juliaProjectFiles.some(isJuliaProjectFile)
  ) {
    return await detected("julia", path, options, () =>
      createJuliaBom(path, options),
    );
  }

  // Erlang with rebar3
  const rebarLockFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}rebar.lock`,
    options,
  );
  if (rebarLockFiles.length) {
    return await detected("erlang", path, options, () =>
      createErlangBom(path, options),
    );
  }

  // OCaml with opam
  const opamLockedFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.opam.locked`,
    options,
  );
  if (opamLockedFiles.length) {
    return await detected("ocaml", path, options, () =>
      createOCamlBom(path, options),
    );
  }

  // Elm with elm.json (0.19) or elm-package.json (0.18)
  const elmJsonFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}elm.json`,
    options,
  ).filter(isElmProjectFile);
  const legacyElmFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}elm-package.json`,
    options,
  );
  if (elmJsonFiles.length || legacyElmFiles.length) {
    return await detected("elm", path, options, () =>
      createElmBom(path, options),
    );
  }

  // Crystal with shards
  const shardYmlFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}shard.yml`,
    options,
  );
  if (shardYmlFiles.length) {
    return await detected("crystal", path, options, () =>
      createCrystalBom(path, options),
    );
  }

  // Nim with nimble
  const nimbleFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.nimble`,
    options,
  );
  if (nimbleFiles.length) {
    return await detected("nim", path, options, () =>
      createNimBom(path, options),
    );
  }

  // Lua with LuaRocks
  const rockspecFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.rockspec`,
    options,
  );
  if (rockspecFiles.length) {
    return await detected("lua", path, options, () =>
      createLuaBom(path, options),
    );
  }

  // Spack environments
  const spackLockFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}spack.lock`,
    options,
  );
  if (spackLockFiles.length) {
    return await detected("spack", path, options, () =>
      createSpackBom(path, options),
    );
  }

  // R with renv
  const renvLockFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}renv.lock`,
    options,
  );
  if (renvLockFiles.length) {
    return await detected("r", path, options, () => createRBom(path, options));
  }

  // Perl with Carton
  const cpanSnapshotFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}cpanfile.snapshot`,
    options,
  );
  if (cpanSnapshotFiles.length) {
    return await detected("perl", path, options, () =>
      createPerlBom(path, options),
    );
  }

  // Terraform and OpenTofu providers and modules, discovered with the same
  // patterns and exclusions the workspace assembly uses.
  if (hasTerraformConfiguration(path, options)) {
    return await detected("terraform", path, options, () =>
      createTerraformBom(path, options),
    );
  }
}

/**
 * Function to create a hardware BOM for the current host.
 *
 * @param {string} _path Source path (unused for live host HBOM generation)
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export async function createHBom(_path, options) {
  ensureHbomRuntimeSupport(options, options.commandName || "hbom");
  let bomJson = await createHbomDocument(options);
  if (options.includeRuntime) {
    const runtimeOptions = {
      ...options,
      includeRuntime: false,
      multiProject: false,
      projectType: ["os"],
    };
    const obomData = await createOSBom(_path, runtimeOptions);
    bomJson = mergeHostInventoryBoms(bomJson, obomData);
  } else {
    bomJson = mergeHostInventoryBoms(bomJson);
  }
  const imageBoms = [options.firmwareImageBoms || []].flat().filter(Boolean);
  if (imageBoms.length) {
    const linked = linkFirmwareImageFiles(bomJson, imageBoms);
    bomJson = linked.bomJson;
    for (const reason of [
      ...linked.problems,
      ...missingFirmwareLinks(linked),
    ]) {
      reportMessage("CDX1918", { reason }, { ecosystem: "hbom" });
    }
  }
  return {
    bomJson,
    dependencies: bomJson.dependencies || [],
    parentComponent: bomJson.metadata?.component,
  };
}

/**
 * Generate a BOM for one path, or for several, and return it with the data
 * the later stages need.
 *
 * The result holds `bomJson` when a BOM was produced. A scan that could not
 * be carried out returns `{ exportFailure }` instead, with a sentence naming
 * the cause: a path that does not exist or cannot be read, or an image that
 * cannot be exported. Check `bomJson` before using the result. A deferred
 * fail-on-error abort returns the empty BOM the flag promises rather than
 * unwinding past the reports.
 *
 * @param {string|string[]} path Source path, or a list of paths
 * @param {Object} options CLI options
 * @param {(event: Object) => void} [options.onProgress] Called with each
 *   progress event of this call, as docs/PROGRESS_EVENTS.md describes them
 * @returns {Promise<{bomJson?: Object, exportFailure?: string, [key: string]: any}>}
 *   BOM data, or the reason no BOM was produced
 */
export async function createBom(path, options) {
  // An invalid pattern in the environment fails the run here, before a lookup
  // whose errors are caught could hide it.
  currentPackagePolicy();
  // An image named in a scanned manifest was not typed by the operator.
  if (options.manifestImage !== true) {
    registerScanTargets(path, options);
  }
  // The routes of every root are known before the first lookup and tool.
  detectRoutesForRun(
    areAllProjectTypesPathless(splitProjectTypes(options.projectType) || []) ||
      hasHbomProjectType(splitProjectTypes(options.projectType) || [])
      ? []
      : path,
    { untrustedProject: options.untrustedProject === true },
  );
  // The listener is kept out of the options the builders see and pass on.
  const { onProgress: listener } = options;
  delete options.onProgress;
  const offListener = onProgress(listener);
  const offTools = reportRunningTools();
  try {
    return await createBomForPath(path, options);
  } catch (err) {
    if (!isDeferredFailOnError(err)) {
      throw err;
    }
    // fail-on-error forbids an incomplete result, so the extractor kept
    // nothing; the CLI still writes the reports and exits non-zero.
    return buildBomNSData(options, [], "", { src: path, filename: "" });
  } finally {
    offTools();
    offListener();
    if (listener) {
      options.onProgress = listener;
    }
  }
}

/**
 * Attach the cryptographic assets the crypto builder collects to the result of
 * a language builder, when the scan asked for a CBOM. The multi-type path runs
 * the crypto builder as part of its builder list; an explicit single project
 * type does not, so the components and their dependencies are merged here,
 * keeping the result of the language builder otherwise unchanged.
 *
 * @param {Object} bomData Result of a language builder
 * @param {string} path Scanned path
 * @param {Object} options Generation options
 * @returns {Object} The merged result
 */
async function attachCryptoAssets(bomData, path, options) {
  if (
    !bomData?.bomJson ||
    !specVersionAllowsProvides(options.specVersion) ||
    !options.includeCrypto ||
    !isCycloneDxComponentTypeEnabled("cryptographic-asset", options)
  ) {
    return bomData;
  }
  const cryptoBomData = await runStep({ id: "cbom" }, path, () =>
    createCryptoCertsBom(path, options),
  );
  const cryptoComponents = cryptoBomData?.bomJson?.components || [];
  const cryptoDependencies = cryptoBomData?.dependencies || [];
  if (
    !cryptoComponents.length &&
    !cryptoDependencies.length &&
    !cryptoBomData?.metadataProperties?.length
  ) {
    return bomData;
  }
  const components = bomData.bomJson.components || [];
  const knownRefs = new Set(
    components.map((component) => component["bom-ref"]).filter(Boolean),
  );
  for (const component of cryptoComponents) {
    if (component["bom-ref"] && knownRefs.has(component["bom-ref"])) {
      continue;
    }
    if (component["bom-ref"]) {
      knownRefs.add(component["bom-ref"]);
    }
    components.push(component);
  }
  bomData.bomJson.components = components;
  // The subject of the scan is the metadata.component of the BOM (WP1 gives
  // manifest-only scans one). Crypto the scan attributed to an installed
  // library stays on that library's purl through the rows the crypto builder
  // returned; every other crypto component was found in the subject's own
  // tree and provides the subject.
  const subjectComponent =
    bomData.bomJson.metadata?.component || bomData.parentComponent;
  const subjectRef = subjectComponent?.["bom-ref"];
  const cryptoDependencyRows = [...cryptoDependencies];
  const subjectRow = subjectCryptoProvidesRow(
    subjectRef,
    components,
    [bomData.dependencies, cryptoDependencies],
    options.specVersion,
  );
  if (subjectRow) {
    cryptoDependencyRows.push(subjectRow);
  }
  if (cryptoDependencyRows.length) {
    const mergedDependencies = mergeDependencies(
      bomData.dependencies || [],
      cryptoDependencyRows,
    );
    // buildBomNSData gives bomJson.dependencies and dependencies the same
    // array, and the document is what gets written, so the merged list has
    // to replace both: assigning it to the return value alone would leave
    // the unmerged rows in the BOM and lose the crypto attribution
    // (issue 4963).
    bomData.dependencies = mergedDependencies;
    if (bomData.bomJson) {
      bomData.bomJson.dependencies = mergedDependencies;
    }
  }
  // A dosai finding that matched no crypto entry is stated on the project
  // component, so the run never reads as if the tool had nothing to say
  // (issue 4956).
  if (cryptoBomData.metadataProperties?.length) {
    const metadataComponent =
      bomData.bomJson.metadata?.component || bomData.parentComponent;
    if (metadataComponent) {
      metadataComponent.properties = [
        ...(metadataComponent.properties || []),
        ...cryptoBomData.metadataProperties,
      ];
    }
  }
  return bomData;
}

// The purl type a builder gives the subject of its BOM, by project type.
// A type that is not an ecosystem has no entry and uses `generic`.
const SUBJECT_PURL_TYPES = {
  java: "maven",
  jar: "maven",
  py: "pypi",
  go: "golang",
  rust: "cargo",
  ruby: "gem",
  csharp: "nuget",
  swift: "swift",
};

/**
 * Build the BOM for an explicit project type whose builder found nothing. The
 * subject is made by createDefaultParentComponent with the purl type the
 * builder of that project type uses. When the run names the project with
 * `--project-name` and `--project-version`, no subject is passed, so the
 * options give it the way they do for a run that finds something.
 *
 * @param {string} path Scanned path
 * @param {Object} options Generation options
 * @param {string[]} projectType The single project type
 * @returns {Object} BOM data
 */
function createEmptyTypedBom(path, options, projectType) {
  // A type that takes no path, such as the helm repository cache, may be given
  // one that does not exist; only a file that exists is worth a warning.
  const isFile = safeExistsSync(path) && !statSync(path).isDirectory();
  if (isFile) {
    let suggestedDir = dirname(resolve(path));
    // A workflow file belongs to the project that holds its .github directory.
    if (suggestedDir.replaceAll("\\", "/").endsWith("/.github/workflows")) {
      suggestedDir = dirname(dirname(suggestedDir));
    }
    console.warn(
      `The project type ${projectType[0]} scans a directory and found nothing in the file ${path}. Pass the directory ${suggestedDir} to scan its contents.`,
    );
  }
  const subjectGroup = Object.keys(SUBJECT_PURL_TYPES).find((group) =>
    PROJECT_TYPE_ALIASES[group]?.includes(projectType[0]),
  );
  return buildBomNSData(options, [], projectType.join(","), {
    src: path,
    filename: "",
    parentComponent: determineParentComponent(options)
      ? undefined
      : createDefaultParentComponent(
          path,
          SUBJECT_PURL_TYPES[subjectGroup] || "generic",
          options,
        ),
  });
}

async function createBomForPath(path, options) {
  clearFileDiscoveryCache();
  // Several local paths, already checked against the allowlist by the caller
  if (Array.isArray(path)) {
    const listFailure = checkLocalInputList(path, options, options.projectType);
    if (listFailure) {
      return { exportFailure: listFailure };
    }
    return await createMultiXBom(path.map(resolveScanRoot), options);
  }
  let projectType = splitProjectTypes(options.projectType);
  if (
    projectType &&
    (!Array.isArray(options.projectType) ||
      projectType.length !== options.projectType.length)
  ) {
    options.projectType = projectType;
  }
  if (!projectType) {
    projectType = [];
  }
  ensureNoMixedHbomProjectTypes(projectType);
  if (hasHbomProjectType(projectType)) {
    const selectedHbomProjectType = Array.isArray(projectType)
      ? projectType[0]
      : `${projectType}`.split(",")[0];
    options.projectType = [selectedHbomProjectType];
    setActivityContext({
      projectType: selectedHbomProjectType,
      sourcePath: path,
    });
    thoughtLog(
      "The user wants a Hardware Bill-of-Materials (HBOM) for the current host. Let's use the dedicated hardware collector.",
    );
    const hbomStep = { id: "hbom", name: STEP_NAMES.hbom };
    planScan(scanTitle(options, path), [hbomStep]);
    return await runStep(hbomStep, path, () => createHBom(path, options));
  }
  let exportData;
  let isContainerMode = false;
  // An image named in a scanned manifest (compose, Kubernetes, Dockerfile) is
  // a reference to pull and nothing else: a name such as "opt/app" or
  // "backup.tar" is also a path relative to the working directory, and
  // following it would read a directory or archive outside the allowed paths.
  const isManifestImage = options.manifestImage === true;
  const isLocalDirectoryInput =
    !isManifestImage &&
    !options.projectType?.includes("universal") &&
    safeExistsSync(path) &&
    statSync(path).isDirectory();
  // Docker and image archive support
  // TODO: Support any source archive
  // A device update is often a tar archive. With the firmware type it is an
  // image to open, and not a container image or a Java archive.
  const isFirmwareInput = projectType.some((type) =>
    PROJECT_TYPE_ALIASES["firmware"].includes(type),
  );
  if (
    !isManifestImage &&
    !isFirmwareInput &&
    (path.endsWith(".tar") || path.endsWith(".tar.gz"))
  ) {
    // An archive that is not there is a missing path, not a failed export.
    const archiveFailure = checkLocalInput(path, options, projectType, {
      localOnly: true,
    });
    if (archiveFailure) {
      return { exportFailure: archiveFailure };
    }
    exportData = await exportArchive(path, options);
    if (!exportData) {
      console.log(
        `OS BOM generation has failed due to problems with exporting the image ${path}`,
      );
      deferFailOnError(options, {
        ecosystem: "container",
        tool: "docker",
        detail: "exporting the image for the OS BOM failed",
      });
      // The caller turns this into a failed run, as for an image that cannot
      // be exported. A dry run blocks the export on purpose.
      return isDryRun
        ? {}
        : { exportFailure: `could not export the image archive ${path}` };
    }
    isContainerMode = true;
  } else if (
    isLocalDirectoryInput &&
    (hasAnyProjectType(["oci-dir"], options, false) ||
      hasAnyProjectType(["oci"], options, false))
  ) {
    isContainerMode = true;
    exportData = {
      inspectData: undefined,
      lastWorkingDir: "",
      allLayersDir: path,
      allLayersExplodedDir: path,
    };
    // Only a real all-layers directory is a staged export. A link with that
    // name comes from the root filesystem itself and may point anywhere.
    if (
      safeExistsSync(join(path, "all-layers")) &&
      lstatSync(join(path, "all-layers")).isDirectory()
    ) {
      exportData.allLayersExplodedDir = join(path, "all-layers");
    }
    exportData.pkgPathList = getPkgPathList(exportData, undefined);
  } else if (isContainerImageInput(path, options, isManifestImage)) {
    exportData = await exportImage(path, options);
    if (exportData) {
      isContainerMode = true;
    } else {
      // An input that names an image to pull is not a directory that a
      // builder can scan, so a failed pull ends the run for every project
      // type. The caller turns it into a failed run: an empty BOM with a zero
      // exit code reads as a scan that found nothing.
      const isOciType = hasAnyProjectType(["oci"], options, false);
      console.log(
        isOciType
          ? `OCI BOM generation has failed due to problems with exporting the image ${path}.`
          : `The image ${path} could not be pulled or exported.`,
      );
      deferFailOnError(options, {
        ecosystem: "container",
        tool: "docker",
        detail: isOciType
          ? "exporting the image for the OCI BOM failed"
          : "pulling or exporting the image failed",
      });
      // A dry run blocks the export on purpose and reports it in the
      // activity summary, so it is not a failure.
      return isDryRun
        ? {}
        : { exportFailure: `could not export the image ${path}` };
    }
  }
  if (isContainerMode) {
    // The root filesystem of the image has routes of its own. An image is
    // often somebody else's work, so no host it names is trusted.
    detectRoutesForRun(exportData?.allLayersExplodedDir, {
      untrustedProject: true,
    });
    options.multiProject = true;
    options.installDeps = false;
    // Force the project type to oci, and keep what else was asked for
    options.imageProjectTypes = splitProjectTypes(options.projectType);
    options.projectType = ["oci"];
    // Pass the original path
    options.path = path;
    // Create parent component based on the inspect config
    const inspectData = exportData?.inspectData;
    options.parentComponent =
      createImageComponent(inspectData) ||
      createDefaultParentComponent(path, "container", options);
    // Pass the entire export data about the image layers
    options.exportData = exportData;
    if (exportData?.binPaths) {
      options.binPaths = exportData.binPaths;
    }
    options.lastWorkingDir = exportData?.lastWorkingDir;
    options.allLayersExplodedDir = exportData?.allLayersExplodedDir;
    try {
      return await createMultiXBom(
        [...new Set(exportData?.pkgPathList)],
        options,
      );
    } finally {
      removeImageExport(exportData);
    }
  }
  // From here the input is a local path, and the project types that take no
  // path of their own have been dealt with. One check for every type, in a
  // dry run as in a real one, keeps a missing or unreadable input from
  // ending in a BOM that says the project is empty.
  const inputFailure = checkLocalInput(path, options, projectType, {
    isManifestImage,
  });
  if (inputFailure) {
    return { exportFailure: inputFailure };
  }
  if (!isManifestImage && !areAllProjectTypesPathless(projectType)) {
    path = resolveScanRoot(path);
  }
  if (path.endsWith(".war") && !isFirmwareInput) {
    projectType = ["java"];
  }
  if (!projectType.length && path.endsWith(".asar")) {
    projectType = ["asar"];
  }
  if (projectType.length > 1) {
    setActivityContext({
      projectType: projectType.join(","),
      sourcePath: path,
    });
    thoughtLog(
      `The user has specified multiple project types: ${projectType.join(", ")}. Let's focus on the types one at a time.`,
    );
    return await createMultiXBom(path, options);
  }
  if (projectType.length === 1) {
    setActivityContext({ projectType: projectType[0], sourcePath: path });
    if (hasAnyProjectType(["oci"], options, false)) {
      thoughtLog(
        "Okay, we're generating an SBOM for the OCI type. We'll need a compatible tool like Docker, Podman, or Nerdctl, along with the binary plugins.",
      );
    } else {
      thoughtLog(
        `The user wants me to focus on a single type, '${projectType}'.`,
      );
    }
  }
  const state = { viaMultiType: false };
  // A type with one builder is one step of the scan, followed by the crypto
  // assets when they are asked for. A type that runs several builders
  // announces its own steps.
  const step = projectType.length === 1 ? stepForType(projectType[0]) : null;
  const build = () =>
    createBomForProjectType(path, options, projectType, state);
  if (step) {
    const withCrypto =
      isLocalDirectoryInput &&
      !PROJECT_TYPE_ALIASES["os"].includes(projectType[0]) &&
      specVersionAllowsProvides(options.specVersion) &&
      !!options.includeCrypto &&
      isCycloneDxComponentTypeEnabled("cryptographic-asset", options);
    planScan(scanTitle(options, path), [
      step,
      ...(withCrypto ? [{ id: "cbom", name: STEP_NAMES.cbom }] : []),
    ]);
  }
  let bomData = step ? await runStep(step, path, build) : await build();
  // A builder that finds none of its files answers with an empty result, and
  // the caller would then write nothing. An existing path without anything
  // for the chosen type gets the empty BOM that the other builders produce, so
  // the output file exists and records what the scan did not find.
  if (
    !bomData?.bomJson &&
    !bomData?.exportFailure &&
    projectType.length === 1 &&
    !isManifestImage &&
    !PROJECT_TYPE_ALIASES["universal"].includes(projectType[0])
  ) {
    // An input that names something to fetch, and that the builder could not
    // use, has nothing local to be empty: the BOM would have a subject that
    // the run made up. A dry run blocks the fetch on purpose.
    if (
      !isDryRun &&
      !safeExistsSync(path) &&
      !areAllProjectTypesPathless(projectType)
    ) {
      return {
        exportFailure: `the project type ${projectType[0]} cannot scan the remote input ${path}`,
      };
    }
    bomData = createEmptyTypedBom(path, options, projectType);
  }
  // The multi-type builder list runs the crypto builder itself. Every other
  // explicit project type runs only its language builder, so the crypto
  // assets of a local source directory are attached here. OS inventories are
  // left out, as in the cbom command.
  if (
    state.viaMultiType ||
    !isLocalDirectoryInput ||
    PROJECT_TYPE_ALIASES["os"].includes(projectType[0])
  ) {
    return bomData;
  }
  return await attachCryptoAssets(bomData, path, options);
}

/**
 * Create the BOM for a single explicit project type, or for the detected types
 * when none was given.
 *
 * @param {string} path Scanned path
 * @param {Object} options Generation options
 * @param {string[]} projectType Project types
 * @param {{viaMultiType: boolean}} state Set when the multi-type builder list ran
 * @returns {Promise<Object>} BOM data
 */
export async function createBomForProjectType(
  path,
  options,
  projectType,
  state,
) {
  // Use the project type alias to return any singular BOM
  if (PROJECT_TYPE_ALIASES["java"].includes(projectType[0])) {
    return await createJavaBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["android"].includes(projectType[0])) {
    return createAndroidBom(path, options);
  }
  if (
    PROJECT_TYPE_ALIASES["js"].includes(projectType[0]) ||
    projectType?.[0]?.startsWith("node")
  ) {
    return await createNodejsBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["mcp"].includes(projectType[0])) {
    return await createNodejsBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["ai-skill"].includes(projectType[0])) {
    return await createNodejsBom(path, options);
  }
  if (optionIncludesAiInventoryProjectType(projectType, "ai")) {
    return await createNodejsBom(path, options);
  }
  if (
    PROJECT_TYPE_ALIASES["py"].includes(projectType[0]) ||
    projectType?.[0]?.startsWith("python")
  ) {
    return await createPythonBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["go"].includes(projectType[0])) {
    return await createGoBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["rust"].includes(projectType[0])) {
    return await createRustBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["cargo-cache"].includes(projectType[0])) {
    return await createCargoCacheBom(getCargoCacheDir(), options);
  }
  if (PROJECT_TYPE_ALIASES["php"].includes(projectType[0])) {
    return createPHPBom(path, options);
  }
  if (
    PROJECT_TYPE_ALIASES["ruby"].includes(projectType[0]) ||
    projectType?.[0]?.startsWith("ruby")
  ) {
    return await createRubyBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["csharp"].includes(projectType[0])) {
    return await createCsharpBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["dart"].includes(projectType[0])) {
    return await createDartBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["haskell"].includes(projectType[0])) {
    return createHaskellBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["elixir"].includes(projectType[0])) {
    return createElixirBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["c"].includes(projectType[0])) {
    return createCppBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["clojure"].includes(projectType[0])) {
    return createClojureBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["github"].includes(projectType[0])) {
    return createGitHubBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["os"].includes(projectType[0])) {
    return await createOSBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["jenkins"].includes(projectType[0])) {
    return await createJenkinsBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["helm"].includes(projectType[0])) {
    return createHelmBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["helm-index"].includes(projectType[0])) {
    return createHelmBom(
      join(homedir(), ".cache", "helm", "repository"),
      options,
    );
  }
  if (PROJECT_TYPE_ALIASES["universal"].includes(projectType[0])) {
    // A universal scan repeats through the multi-type builder list, which
    // already runs the crypto builder.
    state.viaMultiType = true;
    return await createContainerSpecLikeBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["cloudbuild"].includes(projectType[0])) {
    return createCloudBuildBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["swift"].includes(projectType[0])) {
    return await createSwiftBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["binary"].includes(projectType[0])) {
    return createBinaryBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["cocoa"].includes(projectType[0])) {
    return await createCocoaBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["nix"].includes(projectType[0])) {
    return await createNixBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["zig"].includes(projectType[0])) {
    return await createZigBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["blood"].includes(projectType[0])) {
    return await createBloodBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["gleam"].includes(projectType[0])) {
    return await createGleamBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["julia"].includes(projectType[0])) {
    return await createJuliaBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["erlang"].includes(projectType[0])) {
    return await createErlangBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["ocaml"].includes(projectType[0])) {
    return await createOCamlBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["elm"].includes(projectType[0])) {
    return await createElmBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["crystal"].includes(projectType[0])) {
    return await createCrystalBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["nim"].includes(projectType[0])) {
    return await createNimBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["lua"].includes(projectType[0])) {
    return await createLuaBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["spack"].includes(projectType[0])) {
    return await createSpackBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["r"].includes(projectType[0])) {
    return createRBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["perl"].includes(projectType[0])) {
    return createPerlBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["terraform"].includes(projectType[0])) {
    return await createTerraformBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["caxa"].includes(projectType[0])) {
    return await createCaxaBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["firmware"].includes(projectType[0])) {
    return await createFirmwareBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["asar"].includes(projectType[0])) {
    return await createAsarBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["vscode-extension"].includes(projectType[0])) {
    return await createVscodeExtensionBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["agentic"].includes(projectType[0])) {
    return await createAgenticBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["chrome-extension"].includes(projectType[0])) {
    return await createChromeExtensionBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["dynamic"].includes(projectType[0])) {
    return await createDynamicBom(path, options);
  }
  if (PROJECT_TYPE_ALIASES["ai-provenance"].includes(projectType[0])) {
    return buildBomNSData(options, [], "ai-provenance", { src: path });
  }
  switch (projectType[0]) {
    case "jar":
      return createJarBom(path, options);
    case "gradle-index":
    case "gradle-cache":
      options.useGradleCache = true;
      return createJarBom(GRADLE_CACHE_DIR, options);
    case "sbt-index":
    case "sbt-cache":
      options.useSbtCache = true;
      return createJarBom(SBT_CACHE_DIR, options);
    case "maven-index":
    case "maven-cache":
    case "maven-repo":
      options.useMavenCache = true;
      return createJarBom(
        readEnvironmentVariable("MAVEN_CACHE_DIR") ||
          join(homedir(), ".m2", "repository"),
        options,
      );
    default:
      // In recurse mode return multi-language Bom
      // https://github.com/cdxgen/cdxgen/issues/95
      if (options.multiProject) {
        state.viaMultiType = true;
        return await createMultiXBom(path, options);
      }
      return await createXBom(path, options);
  }
}

/** Longest part of a Dependency-Track answer that a message quotes. */
const MAX_SUBMISSION_ANSWER = 500;

/**
 * Say in one line why a submission to Dependency-Track failed.
 *
 * @param {Error & {code?: string, response?: {statusCode?: number, body?: unknown}}} error What submitBom() threw
 * @returns {string} The status and the server's answer, or the connection error
 */
export function describeSubmissionFailure(error) {
  const response = error?.response;
  if (!response?.statusCode) {
    return error?.message || error?.code || "unknown error";
  }
  const body = response.body;
  const answer =
    typeof body === "string" ? body.trim() : body ? JSON.stringify(body) : "";
  return `the server answered HTTP ${response.statusCode}${answer ? `: ${answer.slice(0, MAX_SUBMISSION_ANSWER)}` : ""}`;
}

/**
 * Method to submit the generated bom to dependency-track or cyclonedx server
 *
 * @param {Object} args CLI args
 * @param {Object} bomContents BOM Json
 * @return {Promise<{ token: string } | undefined>} a promise with a token (if request was successful) or undefined (in case of invalid arguments)
 * @throws {Error} if the request fails
 */
export async function submitBom(args, bomContents) {
  // Dependency-Track ingests CycloneDX 1.x only. The CLI and the server refuse
  // a 2.0 upload before generating; this covers library callers.
  if (
    isCycloneDx20SpecVersion(bomContents?.specVersion) ||
    bomContents?.specFormat !== undefined
  ) {
    console.log(DEPENDENCY_TRACK_CDX20_ERROR);
    args.failOnError && process.exit(1);
    return undefined;
  }
  const dependencyTrackApiUrl = getDependencyTrackBomApiUrl(args.serverUrl);
  const serverUrl = dependencyTrackApiUrl?.toString();
  if (!dependencyTrackApiUrl || !serverUrl) {
    console.log(
      "Invalid Dependency-Track server URL. Provide an absolute http(s) URL without dangerous characters.",
    );
    args.failOnError && process.exit(1);
    return undefined;
  }
  const serverHost = dependencyTrackApiUrl.hostname;
  if (!isAllowedHttpHost(serverHost)) {
    console.log(
      `Dependency-Track server host '${serverHost}' is not allowed by CDXGEN_ALLOWED_HOSTS.`,
    );
    args.failOnError && process.exit(1);
    return undefined;
  }
  if (isDryRun) {
    recordActivity({
      kind: "network",
      reason:
        "Dry run mode blocks Dependency-Track submission and reports the request instead.",
      status: "blocked",
      target: serverUrl,
    });
    return undefined;
  }
  const bomRequest = buildDependencyTrackBomRequest(args, bomContents);
  if (!bomRequest) {
    console.log(
      "Invalid Dependency-Track submission arguments. Provide projectId or projectName (projectVersion defaults to main) and specify parent project either by UUID or by parent project name + version.",
    );
    args.failOnError && process.exit(1);
    return;
  }
  if (DEBUG_MODE) {
    console.log(
      "Submitting BOM to",
      serverUrl,
      "params",
      args.projectName,
      args.projectVersion || "main",
    );
  }
  try {
    const requestOptions = {
      method: "POST",
      followRedirect: false,
      https: {
        rejectUnauthorized: !args.skipDtTlsCheck,
      },
      headers: {
        "X-Api-Key": (args.apiKey || "").replace(/[\r\n]/g, ""),
        "Content-Type": bomRequest.contentType,
      },
      body: bomRequest.body,
      // Read as text, so that an answer that is not JSON is told from a failed
      // request and the status of every answer is known.
      responseType: "text",
      context: {
        activityIntent: "bom-submit",
      },
    };
    if (DEBUG_MODE && args.skipDtTlsCheck) {
      console.log(
        "Calling ",
        serverUrl,
        "with --skip-dt-tls-check argument: Skip DT TLS check.",
      );
    }
    // See issue #1963 regarding CRLF hardening
    const response = await cdxgenAgent(dependencyTrackApiUrl, requestOptions);
    // Redirects are not followed, so an answer that is not a success is a
    // failure here, as a 4xx or 5xx answer is.
    if (response.statusCode < 200 || response.statusCode >= 300) {
      const statusError = new Error(
        `Dependency-Track answered HTTP ${response.statusCode}`,
      );
      statusError.response = response;
      throw statusError;
    }
    try {
      return JSON.parse(response.body);
    } catch (parseError) {
      parseError.name = "ParseError";
      parseError.response = response;
      throw parseError;
    }
  } catch (error) {
    // The error list of Dependency-Track is JSON, whatever the status.
    if (typeof error.response?.body === "string") {
      try {
        error.response.body = JSON.parse(error.response.body);
      } catch {
        // The body stays the text it was.
      }
    }
    if (error.response && error.response.statusCode === 401) {
      // Unauthorized
      console.log(
        "Received Unauthorized error. Check the API key used is valid and has necessary permissions to create projects and upload bom.",
      );
    } else if (error.response && error.response.statusCode === 405) {
      console.log(
        `The server at ${serverUrl} does not accept a multipart/form-data POST on /api/v1/bom. Check that the URL points to a Dependency-Track 4.x or later API server.`,
      );
    } else if (DEBUG_MODE) {
      console.log(
        "Unable to submit the SBOM to the Dependency-Track server",
        error,
      );
    } else {
      console.log("Unable to submit the SBOM to the Dependency-Track server");
    }
    // rethrow error as function is async and we should try to catch it in the caller
    throw error;
  }
}
