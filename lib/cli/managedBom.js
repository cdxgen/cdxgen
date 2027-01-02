import { readFileSync, realpathSync, statSync } from "node:fs";
import { platform as _platform } from "node:os";
import {
  basename,
  dirname,
  extname,
  isAbsolute,
  join,
  parse,
  relative,
  resolve,
  sep,
} from "node:path";
import process from "node:process";

import { build } from "@cdxgen/cdx-purl";

import {
  DEBUG_MODE,
  hasDangerousUnicode,
  isDryRun,
  readEnvironmentVariable,
  recordActivity,
} from "../core/activity.js";
import { readRegularTextFile, realPathWithin } from "../core/boundedFile.js";
import { recordDegradation } from "../core/buildLedger.js";
import { compareCodeUnits } from "../core/compare.js";
import { deferFailOnError } from "../core/deferredExit.js";
import {
  DOTNET_CMD,
  hasAnyProjectType,
  isContainerOrOsScan,
  isFeatureEnabled,
  listsInstalledOnly,
  shouldFetchLicense,
  shouldFetchPackageMetadata,
} from "../core/env.js";
import {
  checksumFile,
  followsExternalSymlinks,
  getAllFiles,
  getDiscoveryRootDir,
  getTmpDir,
  isDiscoverableFile,
  isScanFile,
  readScanFile,
  safeCopyFileSync,
  safeExistsSync,
  safeMkdirSync,
  safeMkdtempSync,
  safeRmSync,
  safeSpawnSync,
  safeWriteSync,
} from "../core/fs.js";
import { isPathInsideProject } from "../core/lockPaths.js";
import { thoughtLog } from "../core/logger.js";
import { redactPackageManagerOutput } from "../core/outputRedaction.js";
import {
  isDependencyInstallAllowed,
  isProjectToolingAllowed,
  reportProjectToolingSkipped,
} from "../core/projectTooling.js";
import { escapeControlCharacters } from "../core/text.js";
import {
  composerPackageNames,
  configuredVendorDir,
  findComposerVendors,
  installedComposerTest,
  isBelow,
} from "../ecosystems/composerVendor.js";
import {
  extractJarArchive,
  getNugetMetadata,
  getPyMetadata,
  parseBdistMetadata,
} from "../ecosystems/ecosystems.js";
import {
  linkInstalledPythonPackages,
  parseEggRequirements,
} from "../ecosystems/installedDependencies.js";
import {
  agreedNugetVersions,
  applyNugetVersion,
  dotnetManifestProjectDir,
  dotnetRestoreAssetsFile,
  dotnetRestoreDir,
  dotnetRestoredProjectFile,
  evaluateDotnetProject,
  getCentralPackageVersions,
  getImportedProps,
  indexPropsProperties,
  namesAnotherProject,
  outsideDotnetRestoreOutputs,
  parseCsPkgData,
  parseCsPkgLockData,
  parseCsProjAssetsData,
  parseCsProjData,
  parseNupkg,
  parsePaketLockData,
  projectPropertyCandidates,
  resolveInstalledNugetVersion,
} from "../ecosystems/parsers-dotnet.js";
import { parseMinJs } from "../ecosystems/parsers-js.js";
import {
  MAX_CONTAINER_SPEC_BYTES,
  parseCloudBuildData,
  parseComposerInstalled,
  parseComposerJson,
  parseComposerLock,
  parseComposerManifestDependencies,
  parseContainerWorkloads,
  parseGitHubWorkflowDataWithEdges,
  parseHelmYamlData,
} from "../ecosystems/parsers-misc.js";
import { parseCpanSnapshot } from "../ecosystems/parsers-perl.js";
import {
  addComponentProperty,
  condaAttributedKeys,
  dropEnvYmlCondaDuplicates,
  enrichFromInstalledMetadata,
  generatePixiLockFile,
  installedMetadataKey,
  parseCondaMetaRecords,
  parseEnvironmentYmlFile,
  parseMojoProject,
  parsePiplockData,
  parsePixiLockFile,
  parsePixiTomlFile,
  parsePyLockData,
  parsePyProjectManifestDependencies,
  parsePyProjectTomlFile,
  parseReqFile,
  parseSetupCfgManifestDependencies,
  parseSetupPyFile,
} from "../ecosystems/parsers-python.js";
import { parseRenvLock } from "../ecosystems/parsers-r.js";
import { parseTerraformWorkspace } from "../ecosystems/parsers-terraform.js";
import {
  adoptImageRefs,
  collectEmbeddedSboms,
  nestEmbeddedComponents,
} from "../ecosystems/pep770.js";
import {
  applicationRootComponent,
  applyModuleVersion,
  applyPhpApplications,
  detectPhpApplications,
} from "../ecosystems/phpApplications.js";
import { isPyLockFile } from "../ecosystems/pylockutils.js";
import {
  createUVLock,
  getPipFrozenTree,
  getPipTreeForPackages,
  getPyModules,
} from "../ecosystems/pythonutils.js";
import { collectGemConstants } from "../ecosystems/rubyConstants.js";
import {
  addRubyGemsDistributionUrls,
  addRubyRuntimeComponent,
  collectProjectRubyDeclarations,
  describeProjectGem,
  enrichGemsFromLocalCache,
  findBundledProgramGem,
  installedGemHome,
  keepInstalledGems,
  linkInstalledGems,
  listInstalledGems,
  parseBundleConfig,
  parseGemfileLockData,
  parseGemspecData,
  parseGemspecDeclaredDependencies,
  parseGemspecRuntimeDependencies,
  resolveProjectRuby,
  toGemPurl,
} from "../ecosystems/rubyutils.js";
import { getTerraformRegistryMetadata } from "../ecosystems/terraformRegistry.js";
import {
  pinnedVendoredPackages,
  readWheelPackages,
} from "../ecosystems/vendoredPython.js";
import {
  collectAiInventory,
  summarizeAiInventory,
} from "../inventory/aiInventory.js";
import { detectPythonMcpInventory } from "../inventory/analyzer.js";
import {
  DEFAULT_CDX_SPEC_VERSION,
  isCycloneDxComponentTypeEnabled,
} from "../inventory/bomUtils.js";
import {
  collectDosaiCryptoComponents,
  collectSourceCryptoComponents,
  isTestScopePath,
  nodeModulesPurlForFile,
} from "../inventory/cbomutils.js";
import {
  androidNetworkSecurityConfigPins,
  CertificateCollector,
  certificateRefsByLocation,
  classifyCryptoFile,
  containerRelativePath,
  createVerifyBudget,
  isKubernetesManifestFile,
  keystoreProperties,
  keystoreReadability,
  kubernetesTlsSecretRecordsFromBytes,
  linkFallbackIssuers,
  mergeCryptoComponentInto,
  openPgpKeyComponents,
  privateKeyContainerProperties,
  privateKeyFileIdentity,
  privateKeyFormatName,
  privateKeyMaterialSize,
  publicKeyRecordsFromEntries,
  recordsFromEntries,
} from "../inventory/certificates.js";
import {
  mergeCryptoAssets,
  parseSourceLocation,
} from "../inventory/cryptoMerge.js";
import {
  filterInvalidCryptoComponents,
  isPartialTree,
  mergeDependencies,
  mergeServices,
  recomputeScope,
  trimComponents,
} from "../inventory/depsUtils.js";
import {
  collectDosaiServiceComponents,
  collectDosaiServicesFromMethods,
  createDosaiMethodsSlice,
  dosaiFailureReported,
  dosaiMethodsSectionsArgument,
  dosaiReportFileOmittedSections,
  dosaiSlicesFileIsFresh,
  dosaiToolComponents,
  isDosaiDotnetLanguage,
  normalizeDosaiServiceMap,
  readDosaiMethodsReport,
  runsEvidenceAnalysis,
} from "../inventory/dosai.js";
import { addEvidenceForDotnet } from "../inventory/evidenceUtils.js";
import { infraCryptoComponents } from "../inventory/infraCryptoConfig.js";
import { findProjectFiles } from "../inventory/installedPackagePath.js";
import {
  KEY_MATERIAL_HEAD_BYTES,
  looksLikeKeyMaterial,
  readKeyMaterialHead,
} from "../inventory/keyMaterial.js";
import {
  resolvePluginBinary,
  trustInspectorSpawnEnv,
} from "../inventory/plugins.js";
import { nugetPurl, pypiBomRef } from "../inventory/purl.js";
import {
  deriveCryptoSourceType,
  PACKAGE_KEY_LOCATIONS,
  systemTrustDomainForPath,
} from "../inventory/rootfsCerts.js";
import { isInsideInstalledGem } from "../inventory/rubyBuildInfo.js";
import { sigstoreBundleComponents } from "../inventory/sigstore.js";
import { operatorNamedSliceFiles } from "../inventory/sliceFileOptions.js";
import {
  configuredRevokedKeyPaths,
  isRevokedKeyFile,
  SSH_CONFIG_GLOB,
} from "../inventory/sshRevokedKeys.js";
import {
  createOpensshIncludeReader,
  hybridCombinerDependencies,
  parseProtocolConfigSettings,
  parseTlsGroupSettings,
  protocolConfigAlgorithmComponents,
  protocolConfigComponent,
  readTlsConfigInclude,
  sessionTicketKeyComponents,
  tlsGroupAlgorithmComponents,
  tlsGroupConfigComponent,
  tlsGroupConfigSource,
} from "../inventory/tlsGroupConfig.js";
import {
  classifyProbeResult,
  parseGemfileLockBundlerVersion,
} from "../inventory/toolRequirements.js";
import {
  parseTransportSettings,
  transportConfigComponents,
} from "../inventory/transportConfig.js";
import {
  createRepositorySourceComponent,
  getPluginToolComponents,
  inlineRepositoryKeyComponents,
  normalizeLocalRepositoryReference,
  parseAptRepositorySources,
  parseYumRepositorySources,
  uniqueRepositoryEntries,
} from "../managers/binary.js";
import { parseImageName } from "../managers/docker.js";
import { getTreeWithPlugin } from "../managers/piptree.js";
import {
  buildBomNSData,
  createBinaryBom,
  createDefaultParentComponent,
  determineParentComponent,
  emitAiInventorySummary,
  getIncludedAiInventoryTypes,
  shouldIncludeNodeModulesDir,
} from "./bomAssembly.js";

const isWin = _platform() === "win32";

/**
 * Checks whether a directory contains .NET project or solution files
 * (`*.csproj`, `*.fsproj`, `*.vbproj`, `*.sln`).
 *
 * @param {string} src Directory to inspect
 * @param {object} [options={}] CLI options
 * @returns {boolean} True when at least one .NET project/solution file exists
 */
export const hasDotnetProjectIndicators = (src, options = {}) => {
  return Boolean(
    getAllFiles(src, "**/*.{csproj,fsproj,vbproj,sln}", options)?.length,
  );
};

/**
 * Decides whether dosai crypto collection should run for a .NET source. Returns
 * true when an explicit dosai .NET project type is selected, or when no project
 * type (or `universal`) is selected and .NET project indicators are present.
 *
 * @param {string} src Directory to inspect
 * @param {object} [options={}] CLI options
 * @returns {boolean} True when dosai crypto collection should run
 */
export const shouldCollectDosaiCrypto = (src, options = {}) => {
  const projectTypes = Array.isArray(options.projectType)
    ? options.projectType
    : options.projectType
      ? [options.projectType]
      : [];
  if (projectTypes.some((projectType) => isDosaiDotnetLanguage(projectType))) {
    return true;
  }
  if (!projectTypes.length || projectTypes.includes("universal")) {
    return hasDotnetProjectIndicators(src, options);
  }
  return false;
};

/**
 * Function to create bom string for Projects that use Pixi package manager.
 * createPixiBom is based on createPythonBom.
 * Pixi package manager utilizes many languages like python, rust, C/C++, ruby, etc.
 * It produces a Lockfile which help produce reproducible envs across operating systems.
 * This code will look at the operating system of our machine and create a BOM specific to that machine.
 *
 *
 * @param {String} path
 * @param {Object} options
 * @returns {Object | null} BOM object, or `null` when `pixi.lock` is absent and `options.installDeps` is false
 */
export function createPixiBom(path, options) {
  const allImports = {};
  let metadataFilename = "";
  let dependencies = [];
  let pkgList = [];
  let formulationList = [];
  let parentComponent = createDefaultParentComponent(path, "pypi", options);
  let PixiLockData = {};

  const pixiToml = join(path, "pixi.toml");

  // if pixi.toml file found then we
  // Add parentComponent Details
  const pixiTomlMode = isScanFile(pixiToml, path);
  if (pixiTomlMode) {
    parentComponent = parsePixiTomlFile(pixiToml);
    parentComponent.type = "application";
    const ppurl = build({
      type: "pypi",
      namespace: parentComponent.group || "" || null,
      name: parentComponent.name,
      version: parentComponent.version || "latest" || null,
    });
    parentComponent["bom-ref"] = decodeURIComponent(ppurl);
    parentComponent["purl"] = ppurl;
  }

  const pixiLockFile = join(path, "pixi.lock");
  const pixiFilesMode = isScanFile(pixiLockFile, path);
  if (pixiFilesMode) {
    // Instead of what we do in createPythonBOM
    // where we install packages and run `getPipFrozenTree`
    // here I assume `pixi.lock` file to contain the accuracte version information
    // across all platforms
    PixiLockData = parsePixiLockFile(pixiLockFile, path);
    metadataFilename = "pixi.lock";
  } else {
    // pixi would read and write through a pixi.lock that was refused
    if (options.installDeps && !safeExistsSync(pixiLockFile)) {
      generatePixiLockFile(path);

      const pixiLockFile = join(path, "pixi.lock");
      if (!isScanFile(pixiLockFile, path)) {
        if (DEBUG_MODE) {
          console.log(
            "Unexpected Error tried to generate pixi.lock file but failed.",
          );
        }
        // Let createPythonBOM() generate the BOM from the other manifests.
        return null;
      }
      PixiLockData = parsePixiLockFile(pixiLockFile);
      metadataFilename = "pixi.lock";
    } else {
      // Without a readable pixi.lock, and none to generate,
      // return None and let `createPythonBOM()` handle generation of BOM.
      return null;
    }
  }

  pkgList = PixiLockData.pkgList;
  formulationList = PixiLockData.formulationList;
  dependencies = PixiLockData.dependenciesList || [];

  return buildBomNSData(options, pkgList, "pypi", {
    allImports,
    src: path,
    filename: metadataFilename,
    dependencies,
    parentComponent,
    formulationList,
  });
}

// Lock files inside installed packages describe how those packages were
// developed, not what the scanned project uses. Hidden directories such as
// .venv are not searched in the first place.
const MAX_EGG_REQUIRES_BYTES = 1024 * 1024;

const PIPLOCK_EXCLUDED_DIRS = [
  "**/site-packages/**",
  "**/dist-packages/**",
  "**/venv/**",
  "**/__pypackages__/**",
];

/**
 * Find the distributions whose metadata is a directory of setuptools, as
 * `setup.py install` and the packages of Debian and ROS leave it. A project that
 * is being developed has such a directory of its own beside its code, which is
 * no installed package, so outside an image only those in a directory of
 * packages count.
 *
 * @param {string} path Scanned directory
 * @param {Object} options CLI options
 * @returns {string[]} Paths of PKG-INFO files
 */
function findEggMetadata(path, options) {
  const files = [
    "**/*.egg-info/PKG-INFO",
    "**/*.egg/EGG-INFO/PKG-INFO",
  ].flatMap((pattern) =>
    getAllFiles(path, pattern, { ...options, includeDot: true }),
  );
  return isContainerOrOsScan(options)
    ? files
    : files.filter((file) => /[\\/](?:site|dist)-packages[\\/]/.test(file));
}

/**
 * List the packages that an installed pip or setuptools has a copy of.
 *
 * @param {string} vendorFile Path of `_vendor/vendor.txt` or `vendored.txt`
 * @returns {Object[]} Components
 */
function vendoredPythonPackages(vendorFile) {
  return pinnedVendoredPackages(
    readFileSync(vendorFile, "utf-8"),
    vendorFile,
    (moduleName) => {
      const module = join(dirname(vendorFile), moduleName);
      return safeExistsSync(module) || safeExistsSync(`${module}.py`);
    },
  );
}

/**
 * Read the Pipfile.lock of the project and, in multi-project mode, of every
 * project below it. Each package records the lock file that pins it.
 *
 * @param {string} path Path to the project
 * @param {Object} options Parse options from the cli
 * @param {Object[]} installedMetadata Components parsed from the installed
 *   `*.dist-info/METADATA` files
 * @returns {Promise<Object[]>} Packages of all the lock files
 */
async function parsePiplockFiles(path, options, installedMetadata) {
  const lockFiles = findProjectFiles(
    path,
    `${options.multiProject ? "**/" : ""}Pipfile.lock`,
    {
      ...options,
      exclude: [...(options.exclude || []), ...PIPLOCK_EXCLUDED_DIRS],
    },
  ).filter((f) => realPathWithin(f, path));
  let pkgList = [];
  for (const f of lockFiles) {
    if (DEBUG_MODE) {
      console.log(`Parsing ${f}`);
    }
    try {
      const lockData = JSON.parse(readFileSync(f, { encoding: "utf-8" }));
      const dlist = await parsePiplockData(lockData, installedMetadata);
      for (const apkg of dlist) {
        addComponentProperty(apkg, "internal:SrcFile", f);
        apkg.evidence = apkg.evidence || {
          identity: {
            field: "purl",
            confidence: 1,
            methods: [
              { technique: "manifest-analysis", confidence: 1, value: f },
            ],
          },
        };
      }
      pkgList = pkgList.concat(dlist);
    } catch (err) {
      recordDegradation("python.lockfile-unparseable.pipenv", {
        ecosystem: "python",
        impact: "transitive-deps",
        path: f,
        detail:
          "The Pipfile.lock could not be parsed, so no locked versions were captured from it.",
      });
      console.log("Error while parsing the lock file %s.", f, err);
    }
  }
  return pkgList;
}

/**
 * Function to create bom string for Python projects
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export async function createPythonBom(path, options) {
  let allImports = {};
  let metadataFilename = "";
  let dependencies = [];
  let pkgList = [];
  let formulationList = [];
  let embeddedSbomCitations = [];
  // The files of a project, none of them when only what is installed counts
  const installedOnly = listsInstalledOnly(["py"], options);
  const findManifests = (pattern) =>
    installedOnly ? [] : findProjectFiles(path, pattern, options);
  const isManifest = (file) => !installedOnly && isScanFile(file, path);
  const includedAiInventoryTypes = getIncludedAiInventoryTypes(options);
  let aiInventory = { components: [], dependencies: [], services: [] };
  let mcpInventory = { components: [], dependencies: [], services: [] };
  const tempDir = safeMkdtempSync(join(getTmpDir(), "cdxgen-venv-"));
  let parentComponent = createDefaultParentComponent(path, "pypi", options);
  // `pipenv install` runs only for a Pipfile at the root. The Pipfile.lock
  // files of nested projects are read without running anything.
  const pipenvMode = isManifest(join(path, "Pipfile"));

  // If pixi is used then just return that as output instead
  const pixiLockFile = join(path, "pixi.lock");
  const pixiFilesMode = isManifest(pixiLockFile);
  const pixiToml = join(path, "pixi.toml");
  const pixiTomlMode = isManifest(pixiToml);
  // Mojo projects are pixi-managed and carry a `mojoproject.toml` manifest.
  // Its Mojo-specific dependencies use the unregistered `mojo` type, so they
  // are emitted as generic with a proposedType marker; conda/PyPI deps pulled
  // through pixi.lock keep their correct types via the pixi path.
  const mojoProjectFile = join(path, "mojoproject.toml");
  const mojoMode = isManifest(mojoProjectFile);
  let mojoPackages = [];
  let mojoParent = {};
  if (mojoMode) {
    const mojoResult = parseMojoProject(mojoProjectFile);
    mojoPackages = mojoResult.pkgList || [];
    if (mojoResult.parentComponent?.name) {
      mojoParent = mojoResult.parentComponent;
    }
  }
  if (pixiTomlMode || pixiFilesMode) {
    const BomNSData = createPixiBom(path, options);
    if (BomNSData) {
      // Merge Mojo's own packages into the pixi-derived component list.
      if (mojoPackages.length) {
        const existing = BomNSData.bomJson?.components || [];
        BomNSData.bomJson.components = existing.concat(mojoPackages);
      }
      return BomNSData;
    }
  } else if (mojoMode) {
    // A mojoproject.toml without pixi.lock: emit the Mojo manifest packages.
    if (mojoParent.name) {
      parentComponent = mojoParent;
    }
    pkgList = pkgList.concat(mojoPackages);
  }

  // A conda environment file (`environment.yml`, or `env.yaml`) describes an
  // environment the way a requirements file describes a python one: conda
  // dependencies plus a nested pip list. Nothing is installed to read it.
  const envYmlFiles = findManifests(
    `${options.multiProject ? "**/" : ""}{environment,env}.{yml,yaml}`,
  )?.filter((f) => realPathWithin(f, path));
  if (envYmlFiles?.length) {
    for (const f of envYmlFiles) {
      const envResult = await parseEnvironmentYmlFile(f);
      if (envResult?.pkgList?.length) {
        pkgList = pkgList.concat(envResult.pkgList);
      }
    }
    if (!metadataFilename) {
      metadataFilename = envYmlFiles.join(", ");
    }
  }

  let poetryFiles = findManifests(
    `${options.multiProject ? "**/" : ""}poetry.lock`,
  );
  const pdmLockFiles = findManifests(
    `${options.multiProject ? "**/" : ""}pdm.lock`,
  );
  if (pdmLockFiles?.length) {
    poetryFiles = poetryFiles.concat(pdmLockFiles);
  }
  let uvLockFiles = findManifests(
    `${options.multiProject ? "**/" : ""}uv.lock`,
  );
  if (uvLockFiles?.length) {
    poetryFiles = poetryFiles.concat(uvLockFiles);
  }
  const pyLockFiles = findManifests(
    `${options.multiProject ? "**/" : ""}pylock*.toml`,
  )?.filter((f) => isPyLockFile(f));
  if (pyLockFiles?.length) {
    poetryFiles = poetryFiles.concat(pyLockFiles);
  }
  let reqFiles = findManifests(
    `${options.multiProject ? "**/" : ""}*requirements*.txt`,
  );
  // A requirements file that links out of the scanned tree is not read.
  reqFiles = reqFiles.filter(
    (f) =>
      !f.includes(join("mercurial", "helptext", "internals")) &&
      realPathWithin(f, path),
  );
  const reqDirFiles = findManifests(
    `${options.multiProject ? "**/" : ""}requirements/*.txt`,
  ).filter((f) => realPathWithin(f, path));
  let metadataFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/site-packages/**/" : ""}METADATA`,
    { ...options, includeDot: true },
  );
  if (options.multiProject) {
    // Packages installed with pip install --target, a layout common in
    // distroless images, keep their *.dist-info directory beside the package
    // instead of under a site-packages directory.
    metadataFiles = Array.from(
      new Set(
        metadataFiles.concat(
          getAllFiles(path, "**/*.dist-info/METADATA", {
            ...options,
            includeDot: true,
          }),
          findEggMetadata(path, options),
        ),
      ),
    );
  }
  const whlFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.whl`,
    { ...options, includeDot: true },
  );
  const eggInfoFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.egg-info`,
    { ...options, includeDot: true },
  );

  // Is this a pyproject based project.
  // TODO: Support nested directories
  const pyProjectFile = join(path, "pyproject.toml");
  const pyProjectMode = isManifest(pyProjectFile);
  if (pyProjectMode) {
    const pyProjMap = parsePyProjectTomlFile(pyProjectFile);
    const tmpParentComponent = pyProjMap.parentComponent;
    if (tmpParentComponent?.name) {
      // Bug fix. Version could be missing in pyproject.toml
      if (!tmpParentComponent.version && parentComponent.version) {
        tmpParentComponent.version = parentComponent.version;
      }
      tmpParentComponent.properties = tmpParentComponent.properties || [];
      tmpParentComponent.properties.push({
        name: "internal:SrcFile",
        value: pyProjectFile,
      });
      parentComponent = tmpParentComponent;
      delete parentComponent.homepage;
      delete parentComponent.repository;
    }
    // Is this a uv project without a lock file?
    if (options.installDeps && pyProjMap.uvMode && !uvLockFiles.length) {
      createUVLock(path, options);
      uvLockFiles = findManifests(
        `${options.multiProject ? "**/" : ""}uv.lock`,
      );
      if (uvLockFiles?.length) {
        poetryFiles = poetryFiles.concat(uvLockFiles);
      }
    }
  }
  // When we identify uv lock files, do not parse requirements files
  const requirementsMode =
    (reqFiles?.length || reqDirFiles?.length) &&
    !uvLockFiles.length &&
    !pyLockFiles?.length;
  const poetryMode = poetryFiles?.length;

  // The installed dist-info METADATA files describe the distributions this
  // machine holds. They are read once, before any lockfile is parsed, so the
  // lockfile entries they match are enriched before PyPI is asked and the
  // registry is left only what the installations do not answer.
  const installed = [];
  const readInstalled = (file) => {
    const requires = [];
    const dlist = parseBdistMetadata(file, undefined, requires);
    if (basename(file) === "PKG-INFO" && !requires.length) {
      const text = readScanFile(
        join(dirname(file), "requires.txt"),
        MAX_EGG_REQUIRES_BYTES,
        path,
      )?.toString("utf8");
      requires.push(...parseEggRequirements(text ?? ""));
    }
    installed.push({ file, component: dlist[0], requires });
    return dlist;
  };
  const installedLists = (metadataFiles || []).map(readInstalled);
  const installedMetadata = installedLists
    .map((dlist) => dlist?.[0])
    .filter((md) => md?.name);

  // Installed conda environments keep a conda-meta record for every conda
  // package they hold, wherever the environment lives under the scan root (an
  // environment directory, .pixi/envs, a container layer). Each record is a
  // pinned conda artifact, and its keys also decide below which
  // site-packages distributions are that artifact rather than a second PyPI
  // component. A pixi.lock parsed for this root already pins the same
  // packages, so the .pixi environments under it are not read again.
  let condaMetaFiles = getAllFiles(path, "**/conda-meta/*.json", {
    ...options,
    includeDot: true,
  });
  if (pixiFilesMode) {
    condaMetaFiles = condaMetaFiles.filter(
      (f) => !f.startsWith(`${join(path, ".pixi")}${sep}`),
    );
  }
  let condaMetaPkgList = [];
  let condaEnvKeys = new Map();
  if (condaMetaFiles?.length) {
    const condaResult = parseCondaMetaRecords(condaMetaFiles);
    condaMetaPkgList = condaResult.pkgList || [];
    condaEnvKeys = condaResult.envKeys || new Map();
    if (condaResult.dependenciesList?.length) {
      dependencies = mergeDependencies(
        dependencies,
        condaResult.dependenciesList,
        parentComponent,
      );
    }
    // An environment.yml that declares a package the installed environment
    // also records describes the same artifact twice; the record wins.
    pkgList = dropEnvYmlCondaDuplicates(pkgList, condaMetaPkgList, envYmlFiles);
  }

  // TODO: Support for nested directories
  const setupPy = join(path, "setup.py");
  const setupPyMode = isManifest(setupPy);
  // setuptools reads the declared dependencies of a project from setup.cfg
  // when the pyproject.toml does not hold them
  const setupCfgFile = join(path, "setup.cfg");
  const setupCfgMode = isManifest(setupCfgFile);
  // Poetry sets up its own virtual env containing site-packages so
  // we give preference to poetry lock file. Issue# 129
  if (poetryMode) {
    // Several lock files can share one pyproject.toml; parse each manifest
    // and expand each of its workspace patterns once for the whole scan.
    const pyProjectCache = new Map();
    const workspaceFilesCache = new Map();
    // trimComponents and mergeDependencies rebuild the whole list they are
    // given, so the results of every lock file are collected here and folded
    // in once after the loop.
    const lockDependencies = [];
    for (const f of poetryFiles) {
      const basePath = dirname(f);
      const lockData = readFileSync(f, { encoding: "utf-8" });
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      let retMap = await parsePyLockData(lockData, f, undefined, {
        installedMetadata,
        pyProjectCache,
        workspaceFilesCache,
        projectRoot: path,
      });
      if (retMap?.workspaceWarningShown) {
        deferFailOnError(options, {
          ecosystem: "python",
          tool: "python",
          detail: "the python lock file could not be parsed",
        });
      }
      if (retMap?.pyLockProperties?.length) {
        parentComponent.properties = parentComponent.properties || [];
        parentComponent.properties = parentComponent.properties.concat(
          retMap.pyLockProperties,
        );
      }
      for (const apkg of retMap.pkgList || []) {
        pkgList.push(apkg);
      }
      if (retMap?.parentComponent?.components?.length) {
        if (!parentComponent.components) {
          parentComponent.components = [];
        }
        parentComponent.components = parentComponent.components.concat(
          retMap?.parentComponent?.components,
        );
      }
      for (const adep of retMap.dependenciesList || []) {
        lockDependencies.push(adep);
      }
      if (
        (options.deep || !(dependencies.length || lockDependencies.length)) &&
        !f.endsWith("uv.lock") &&
        !isPyLockFile(f)
      ) {
        if (options.installDeps) {
          retMap = await getPipFrozenTree(
            basePath,
            f,
            tempDir,
            parentComponent,
            path,
            getTreeWithPlugin,
          );
          if (retMap.pkgList?.length) pkgList = pkgList.concat(retMap.pkgList);
          if (retMap.formulationList?.length)
            formulationList = formulationList.concat(retMap.formulationList);
          for (const adep of retMap.dependenciesList || []) {
            lockDependencies.push(adep);
          }
        } else if (isProjectToolingAllowed(options)) {
          // poetry export and pdm export load plugins from the project tree
          // (.poetry/plugins, .pdm-plugins), so they run only when the
          // project's own tooling may.
          let exportedReqs = "";
          if (f.endsWith("poetry.lock")) {
            thoughtLog(
              "Using poetry export to collect the resolved closure without installing anything.",
            );
            const expCmd = safeSpawnSync(
              "poetry",
              ["export", "-f", "requirements.txt"],
              { cwd: basePath, shell: false },
            );
            if (expCmd.status === 0 && expCmd.stdout)
              exportedReqs = expCmd.stdout.toString();
          } else if (f.endsWith("pdm.lock")) {
            thoughtLog(
              "Using pdm export to collect the resolved closure without installing anything.",
            );
            const expCmd = safeSpawnSync(
              "pdm",
              ["export", "-f", "requirements"],
              { cwd: basePath, shell: false },
            );
            if (expCmd.status === 0 && expCmd.stdout)
              exportedReqs = expCmd.stdout.toString();
          }
          if (exportedReqs) {
            // The export contains the resolved closure, not just the first
            // level, so it contributes components only. The root edge comes
            // from parsePyLockData (seeded from the manifest); for locks
            // without a neighbouring pyproject.toml the generic postgen
            // parent-edge repair keeps the tree reachable.
            const tmpReqFile = join(
              tempDir,
              `exported-${basename(basePath)}-reqs.txt`,
            );
            safeWriteSync(tmpReqFile, exportedReqs);
            const dlist = await parseReqFile(
              tmpReqFile,
              false,
              installedMetadata,
            );
            if (dlist?.length) {
              pkgList = pkgList.concat(dlist);
            }
          }
        } else {
          reportProjectToolingSkipped(
            options,
            "python.poetry-export.tooling-disabled",
            "Skipping 'poetry export' and 'pdm export' since dependency installation is disabled. Only the packages parsed from the lock file will be used.",
            {
              ecosystem: "python",
              tool: f.endsWith("pdm.lock") ? "pdm" : "poetry",
              impact: "transitive-deps",
              detail:
                "Dependency installation is disabled, so poetry or pdm export was not run and only the packages parsed from the lock file are available.",
            },
          );
        }
      }
    }
    pkgList = trimComponents(pkgList);
    if (lockDependencies.length) {
      dependencies = mergeDependencies(
        dependencies,
        lockDependencies,
        parentComponent,
      );
    }
    options.parentComponent = parentComponent;
  } // poetryMode
  // .whl files. Zip file containing dist-info directory
  if (whlFiles?.length) {
    for (const wf of whlFiles) {
      // The copies inside a wheel are listed like those of an installed
      // package, which is looked for in the same mode only.
      pkgList = pkgList.concat(
        readWheelPackages(wf, path, options.multiProject) || [],
      );
    }
  }
  // .egg-info files
  if (eggInfoFiles?.length) {
    for (const ef of eggInfoFiles) {
      const dlist = readInstalled(ef);
      if (dlist?.length) {
        pkgList = pkgList.concat(dlist);
      }
    }
  }
  // PEP 770: discover SBOMs embedded under `<dist>.dist-info/sboms/` in
  // installed distributions and wheels. An embedded SBOM is stronger than
  // cdxgen's inference, so its components belong to the distribution that
  // supplied them. The data is untrusted third-party input, so the collector
  // bounds its size, validates it, and skips anything invalid. The components
  // are held back here and nested under their distribution once the whole
  // list is in (nestEmbeddedComponents below): an auditwheel SBOM grafts rpm
  // packages into a wheel, and those must not present themselves as OS
  // packages of the image.
  const embedded = await collectEmbeddedSboms({
    metadataFiles,
    whlFiles,
    scanRoot: getDiscoveryRootDir(path, options),
  });
  adoptImageRefs(embedded, options.imageCrateRefs);
  if (embedded.dependencies.length) {
    dependencies = mergeDependencies(
      dependencies,
      embedded.dependencies,
      parentComponent,
    );
  }
  if (embedded.citations.length) {
    embeddedSbomCitations = embedded.citations;
  }
  if (requirementsMode || pipenvMode) {
    if (pipenvMode) {
      // `pipenv install` builds and installs the project's own dependencies
      // (including `-e .` self-references that execute setup.py), so unlike
      // the lockfile parsing below it must honor --no-install-deps and the
      // pre-build lifecycle.
      if (isDependencyInstallAllowed(options)) {
        safeSpawnSync("pipenv", ["install"], { cwd: path, shell: isWin });
      } else {
        console.log(
          "Skipping 'pipenv install' since dependency installation is disabled.",
        );
      }
      if (!safeExistsSync(join(path, "Pipfile.lock"))) {
        console.error("Pipfile.lock not found at", path);
        deferFailOnError(options, {
          ecosystem: "python",
          tool: "pipenv",
          detail: "Pipfile.lock was not found",
        });
      }
    } else {
      // A file can match both patterns and be included by another one. The
      // shared state has each file read once.
      const requirementsScan = {
        scanRoot: path,
        seen: new Set(),
        accepts: (f) => isDiscoverableFile(path, f, options),
      };
      const requirementsFiles = [...new Set([...reqFiles, ...reqDirFiles])];
      for (const f of requirementsFiles) {
        const dlist = await parseReqFile(
          f,
          false,
          installedMetadata,
          requirementsScan,
        );
        if (dlist?.length) {
          pkgList = pkgList.concat(dlist);
        }
      }
      if (reqDirFiles.length) {
        metadataFilename = requirementsFiles.join(", ");
      }
    }
  }
  // Every project of a monorepo can carry its own Pipfile.lock. They are read
  // after `pipenv install`, which can write the one at the root. A lock file
  // that belongs to an installed package, or links out of the scanned tree,
  // is not read.
  const pipLockPkgList = installedOnly
    ? []
    : await parsePiplockFiles(path, options, installedMetadata);
  // The lock files of nested projects say nothing about the project at the
  // root, so the fallbacks for a root without packages ignore them.
  const onlyNestedLocks =
    !pkgList.length && !isScanFile(join(path, "Pipfile.lock"), path);
  if (pipLockPkgList.length) {
    pkgList = trimComponents(pkgList.concat(pipLockPkgList));
  }
  const nestedLockCount = onlyNestedLocks ? pkgList.length : 0;
  const lacksRootPackages = () => pkgList.length <= nestedLockCount;
  if (metadataFiles?.length) {
    // dist-info directories, after every manifest block has added its
    // entries. An installation whose package a lockfile, Pipfile.lock or
    // requirements entry already lists enriched that entry, so it is not
    // also emitted as a component of its own; an installation nothing else
    // covers still is one. This pass is the emission decision only: each
    // parser enriched its own entries before it asked PyPI.
    const enriched = enrichFromInstalledMetadata(pkgList, installedMetadata);
    // A distribution its environment's conda-meta records describe is that
    // conda package (its INSTALLER file names conda), so it is not also
    // emitted as a PyPI component.
    const condaClaimed = condaAttributedKeys(
      metadataFiles,
      installedLists,
      condaEnvKeys,
      path,
    );
    for (const dlist of installedLists) {
      if (dlist?.length) {
        const installedKey = installedMetadataKey(dlist[0]);
        if (enriched.has(installedKey) || condaClaimed.has(installedKey)) {
          continue;
        }
        pkgList = pkgList.concat(dlist);
      }
    }
  }
  if (options.multiProject) {
    for (const f of getAllFiles(path, "**/_vendor/{vendor,vendored}.txt", {
      ...options,
      includeDot: true,
    })) {
      if (realPathWithin(f, path)) {
        pkgList = pkgList.concat(vendoredPythonPackages(f));
      }
    }
  }
  if (condaMetaPkgList.length) {
    pkgList = pkgList.concat(condaMetaPkgList);
  }

  const parentDependsOn = new Set();

  // Use atom in requirements, setup.py and pyproject.toml mode
  if (requirementsMode || setupPyMode || pyProjectMode || options.deep) {
    /**
     * The order of preference is pyproject.toml (newer) and then setup.py
     */
    if (options.installDeps) {
      let pkgMap;
      if (pyProjectMode && !poetryMode) {
        pkgMap = await getPipFrozenTree(
          path,
          pyProjectFile,
          tempDir,
          parentComponent,
          path,
          getTreeWithPlugin,
        );
      } else if (setupPyMode) {
        pkgMap = await getPipFrozenTree(
          path,
          setupPy,
          tempDir,
          parentComponent,
          path,
          getTreeWithPlugin,
        );
      } else if (requirementsMode && reqFiles?.length) {
        if (options.installDeps && DEBUG_MODE) {
          console.log(
            "cdxgen will now attempt to generate an SBOM for 'build' lifecycle phase for Python. This would take some time ...\nTo speed up this step, invoke cdxgen from within a virtual environment with all the dependencies installed.\nAlternatively, pass the argument '--lifecycle pre-build' to generate a faster but less precise SBOM.",
          );
        }
        for (const f of reqFiles) {
          const basePath = dirname(f);
          if (options.installDeps) {
            const rpkgMap = await getPipFrozenTree(
              basePath,
              f,
              tempDir,
              parentComponent,
              path,
              getTreeWithPlugin,
            );
            if (rpkgMap.pkgList?.length) {
              pkgList = pkgList.concat(rpkgMap.pkgList);
              pkgList = trimComponents(pkgList);
            }
            if (rpkgMap.formulationList?.length) {
              formulationList = formulationList.concat(rpkgMap.formulationList);
              formulationList = trimComponents(formulationList);
            }
            if (rpkgMap.dependenciesList) {
              dependencies = mergeDependencies(
                dependencies,
                rpkgMap.dependenciesList,
                parentComponent,
              );
            }
            // Add the root packages from this file to the parent's dependencies
            for (const p of rpkgMap.rootList) {
              if (
                parentComponent &&
                p.name === parentComponent.name &&
                (p.version === parentComponent.version ||
                  p.version === "latest")
              ) {
                continue;
              }
              parentDependsOn.add(pypiBomRef(p.name, p.version));
            }
          }
        }
      } else if (!poetryMode) {
        pkgMap = await getPipFrozenTree(
          path,
          undefined,
          tempDir,
          parentComponent,
          path,
          getTreeWithPlugin,
        );
      }
      if (pkgMap) {
        // Complete the dependency tree by making parent component depend on the first level
        for (const p of pkgMap.rootList) {
          if (
            parentComponent &&
            p.name === parentComponent.name &&
            (p.version === parentComponent.version || p.version === "latest")
          ) {
            continue;
          }
          parentDependsOn.add(pypiBomRef(p.name, p.version));
        }
        if (pkgMap?.pkgList?.length) {
          pkgList = pkgList.concat(pkgMap.pkgList);
        }
        if (pkgMap?.formulationList?.length) {
          formulationList = formulationList.concat(pkgMap.formulationList);
        }
        if (pkgMap?.dependenciesList) {
          dependencies = mergeDependencies(
            dependencies,
            pkgMap.dependenciesList,
            parentComponent,
          );
        }
      }
    }
    // ATOM parsedeps block
    // Atom parsedeps slices can be used to identify packages that are not declared in manifests
    // Since it is a slow operation, we only use it as a fallback or in deep mode
    // This change was made in 10.9.2 release onwards. It reads the sources and
    // installs nothing, so it runs whether or not dependencies are installed.
    // A container or OS scan has no manifests to fall back on: the paths of an
    // unpacked image hold the installed sources of every layer, and parsing
    // them costs minutes per path without naming anything the image does not
    // already provide, so atom never runs for one (issue 4874).
    if (
      !isContainerOrOsScan(options) &&
      (options.deep || lacksRootPackages())
    ) {
      if (lacksRootPackages()) {
        thoughtLog(
          "I couldn't find any components yet. Let's try static analysis with atom parsedeps command.",
        );
      }
      const retMap = await getPyModules(path, pkgList, options, [tempDir]);
      // We need to patch the existing package list to add ImportedModules for evinse to work
      if (retMap.modList?.length) {
        // A package can be named like a member of Object.prototype.
        const iSymbolsMap = Object.create(null);
        retMap.modList.forEach((v) => {
          iSymbolsMap[v.name] = v.importedSymbols;
          iSymbolsMap[v.name.replace(/_/g, "-")] = v.importedSymbols;
          if (v.packageName) {
            iSymbolsMap[v.packageName] = v.importedSymbols;
          }
        });
        for (const apkg of pkgList) {
          if (iSymbolsMap[apkg.name]) {
            apkg.scope = "required";
            apkg.properties = apkg.properties || [];
            apkg.properties.push({
              name: "internal:ImportedModules",
              value: iSymbolsMap[apkg.name],
            });
          }
        }
      }
      if (retMap.pkgList?.length) {
        pkgList = pkgList.concat(retMap.pkgList);
        for (const p of retMap.pkgList) {
          if (
            !p.version ||
            (parentComponent &&
              p.name === parentComponent.name &&
              (p.version === parentComponent.version || p.version === "latest"))
          ) {
            continue;
          }
          parentDependsOn.add(pypiBomRef(p.name, p.version));
        }
      }
      if (retMap.dependenciesList) {
        dependencies = mergeDependencies(
          dependencies,
          retMap.dependenciesList,
          parentComponent,
        );
      }
      if (retMap.allImports) {
        allImports = { ...allImports, ...retMap.allImports };
      }
    }
    // ATOM parsedeps block
    let parentPresent = false;
    for (const d of dependencies) {
      if (d.ref === parentComponent["bom-ref"]) {
        parentPresent = true;
        break;
      }
    }
    // Without an install, the parent's dependencies are known only when the
    // import scan found some: an empty list would claim it has none.
    if (!parentPresent && (options.installDeps || parentDependsOn.size)) {
      const pdependencies = {
        ref: parentComponent["bom-ref"],
        dependsOn: Array.from(parentDependsOn).filter(
          (r) => parentComponent && r !== parentComponent["bom-ref"],
        ),
      };
      dependencies.splice(0, 0, pdependencies);
    }
  }
  // Final fallback is to manually parse setup.py if we still
  // have an empty list
  if (lacksRootPackages() && setupPyMode) {
    const setupPyData = readFileSync(setupPy, { encoding: "utf-8" });
    const dlist = await parseSetupPyFile(setupPyData);
    if (dlist?.length) {
      pkgList = pkgList.concat(dlist);
    }
  }
  // A manifest-only python project still has a subject. When no
  // lockfile, requirements file or installed distribution named the
  // dependencies, the manifest at the scan root is the only record of them,
  // so its declarations are reported as external components carrying the
  // ranges it declares. The lockfile-backed flows above keep precedence.
  if (lacksRootPackages() && (pyProjectMode || setupCfgMode)) {
    let declaredComponents = [];
    let declaredDependencies = [];
    if (pyProjectMode) {
      const declared = parsePyProjectManifestDependencies(
        pyProjectFile,
        parentComponent["bom-ref"],
      );
      declaredComponents = declaredComponents.concat(declared.components);
      declaredDependencies = declaredDependencies.concat(declared.dependencies);
    }
    if (setupCfgMode) {
      const declared = parseSetupCfgManifestDependencies(
        setupCfgFile,
        parentComponent["bom-ref"],
      );
      declaredComponents = declaredComponents.concat(declared.components);
      declaredDependencies = declaredDependencies.concat(declared.dependencies);
      // A project whose only manifest is setup.cfg names itself there the
      // way a pyproject.toml names its project; without this the subject
      // keeps the directory name and the version "latest".
      if (
        !pyProjectMode &&
        !("project-name" in options) &&
        (declared.name || declared.version)
      ) {
        parentComponent.name = declared.name || parentComponent.name;
        parentComponent.version =
          declared.version || parentComponent.version || "latest";
        const setupCfgPurl = build({
          type: "pypi",
          namespace: parentComponent.group || "" || null,
          name: parentComponent.name,
          version: parentComponent.version || null,
        });
        parentComponent["bom-ref"] = decodeURIComponent(setupCfgPurl);
        parentComponent["purl"] = setupCfgPurl;
        // The parent edge parsed above hangs off the ref this rebuilds, so
        // the declared graph is re-pointed at it here.
        declaredDependencies = declaredDependencies.map((adep) =>
          adep.ref ? { ...adep, ref: parentComponent["bom-ref"] } : adep,
        );
        parentComponent.properties = parentComponent.properties || [];
        parentComponent.properties.push({
          name: "internal:SrcFile",
          value: setupCfgFile,
        });
      }
    }
    if (declaredComponents.length) {
      pkgList = trimComponents(pkgList.concat(declaredComponents));
      dependencies = mergeDependencies(
        dependencies,
        declaredDependencies,
        parentComponent,
      );
    }
  }
  if (includedAiInventoryTypes.length) {
    aiInventory = collectAiInventory(path, options, includedAiInventoryTypes);
    if (includedAiInventoryTypes.includes("mcp")) {
      mcpInventory = detectPythonMcpInventory(path, options.deep);
    }
  }
  const aiInventorySummary = summarizeAiInventory(aiInventory);
  if (aiInventorySummary.instructionCount || aiInventorySummary.skillCount) {
    thoughtLog(
      `I found ${aiInventorySummary.instructionCount + aiInventorySummary.skillCount} AI skill/instruction file component(s). Use '--exclude-type ai-skill' for a package-only BOM, or '--bom-audit --bom-audit-categories ai-inventory' for review-friendly reporting.`,
    );
  }
  if (aiInventorySummary.mcpConfigCount) {
    thoughtLog(
      `I found ${aiInventorySummary.mcpConfigCount} MCP config component(s). Use '--exclude-type mcp' to drop them, or '--bom-audit --bom-audit-categories ai-inventory --tlp-classification AMBER' to keep and flag them.`,
    );
  }
  emitAiInventorySummary(aiInventory, path);
  // Check and complete the dependency tree. This installs every package into a
  // virtual environment, so --no-install-deps turns it off too.
  if (
    isFeatureEnabled(options, "safe-pip-install") &&
    isDependencyInstallAllowed(options) &&
    pkgList.length &&
    isPartialTree(dependencies, pkgList.length)
  ) {
    // Trim the current package list first
    pkgList = trimComponents(pkgList);
    console.log(
      `Attempting to recover the pip dependency tree from ${pkgList.length} packages. Please wait ...`,
    );
    const newPkgMap = getPipTreeForPackages(
      path,
      pkgList,
      tempDir,
      parentComponent,
      getTreeWithPlugin,
    );
    if (DEBUG_MODE && newPkgMap?.failedPkgList?.length) {
      if (newPkgMap.failedPkgList.length < pkgList.length) {
        console.log(
          `${newPkgMap.failedPkgList.length} packages failed to install.`,
        );
      }
    }
    if (newPkgMap?.pkgList?.length) {
      pkgList = pkgList.concat(newPkgMap.pkgList);
      pkgList = trimComponents(pkgList);
    }
    if (newPkgMap.dependenciesList) {
      dependencies = mergeDependencies(
        dependencies,
        newPkgMap.dependenciesList,
        parentComponent,
      );
      if (DEBUG_MODE && dependencies.length > 1) {
        console.log("Recovered", dependencies.length, "dependencies.");
      }
    }
  }
  // Clean up
  if (tempDir?.startsWith(getTmpDir())) {
    safeRmSync(tempDir, { recursive: true, force: true });
  }
  // Attach the components the embedded SBOMs declared to their distribution,
  // now that every leg has contributed and the distribution components are
  // final. Whatever found no distribution stays at the top level, ahead of
  // the inferred components so the dedupe keeps the embedded assertion.
  if (embedded.groups.length) {
    const nested = nestEmbeddedComponents(
      embedded.groups,
      pkgList,
      options.imageCrateRefs,
    );
    pkgList = nested.orphans.concat(nested.pkgList);
  }
  // Re-compute the component scope
  pkgList = recomputeScope(pkgList, dependencies);
  if (shouldFetchLicense()) {
    pkgList = await getPyMetadata(pkgList, false);
  }
  // The edges come after the scope, which they would otherwise change for the
  // packages that a scope is known of.
  if (isContainerOrOsScan(options) && installed.length) {
    const refs = new Map(
      pkgList
        .filter((pkg) => pkg.purl?.startsWith("pkg:pypi/"))
        .map((pkg) => [installedMetadataKey(pkg), pkg["bom-ref"]]),
    );
    dependencies = mergeDependencies(
      dependencies,
      linkInstalledPythonPackages(installed, (component) =>
        refs.get(installedMetadataKey(component)),
      ),
      parentComponent,
    );
  }
  if (mcpInventory.components?.length) {
    pkgList = trimComponents(pkgList.concat(mcpInventory.components));
  }
  if (mcpInventory.dependencies?.length) {
    dependencies = mergeDependencies(
      dependencies,
      mcpInventory.dependencies,
      parentComponent,
    );
  }
  if (aiInventory.components?.length) {
    pkgList = trimComponents(pkgList.concat(aiInventory.components));
  }
  if (aiInventory.dependencies?.length) {
    dependencies = mergeDependencies(
      dependencies,
      aiInventory.dependencies,
      parentComponent,
    );
  }
  const inventoryServices = mergeServices(
    mergeServices([], mcpInventory.services || []),
    aiInventory.services || [],
  );
  return buildBomNSData(options, pkgList, "pypi", {
    allImports,
    src: path,
    filename: metadataFilename,
    dependencies,
    parentComponent,
    formulationList,
    citations: embeddedSbomCitations,
    services: inventoryServices,
  });
}

/**
 * Function to create bom string for GitHub action workflows
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Object} BOM object
 */
export function createGitHubBom(path, options) {
  const ghactionFiles = getAllFiles(
    path,
    ".github/workflows/" + "*.{yml,yaml}",
    options,
  );
  let pkgList = [];
  let ghDependencies = [];
  if (ghactionFiles.length) {
    for (const f of ghactionFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const { components: dlist, dependencies: dEdges } =
        parseGitHubWorkflowDataWithEdges(f, path);
      if (dlist?.length) {
        pkgList = pkgList.concat(dlist);
      }
      if (dEdges?.length) {
        ghDependencies = ghDependencies.concat(dEdges);
      }
    }
    // The edges name action refs, while the workflow and job entries the
    // parser also recorded use bom-refs with no component in this mode. Merge
    // the edges by ref, then keep the entries whose ref one of the components
    // carries: the direct actions to their transitive actions.
    const componentRefs = new Set(
      pkgList.map((component) => component["bom-ref"]),
    );
    const dependencies = mergeDependencies(ghDependencies, []).filter((dep) =>
      componentRefs.has(dep.ref),
    );
    return buildBomNSData(options, pkgList, "github", {
      src: path,
      filename: ghactionFiles.join(", "),
      dependencies,
    });
  }
  return {};
}

/**
 * Function to create bom string for cloudbuild yaml
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Object} BOM object
 */
export function createCloudBuildBom(path, options) {
  const cbFiles = getAllFiles(path, "cloudbuild.yml", options);
  let pkgList = [];
  if (cbFiles.length) {
    for (const f of cbFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const cbwData = readFileSync(f, { encoding: "utf-8" });
      const dlist = parseCloudBuildData(cbwData);
      if (dlist?.length) {
        pkgList = pkgList.concat(dlist);
      }
    }
    return buildBomNSData(options, pkgList, "cloudbuild", {
      src: path,
      filename: cbFiles.join(", "),
    });
  }
  return {};
}

/**
 * Function to create bom string for Jenkins plugins
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export async function createJenkinsBom(path, options) {
  let pkgList = [];
  const hpiFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.hpi`,
    options,
  );
  for (const hpiFile of hpiFiles) {
    // Each plugin gets a directory of its own: extractJarArchive reads the
    // nested libraries from the WEB-INF/lib it finds there, and those must be
    // this plugin's only.
    const tempDir = safeMkdtempSync(join(getTmpDir(), "hpi-deps-"));
    try {
      if (DEBUG_MODE) {
        console.log(`Parsing ${hpiFile}`);
      }
      const dlist = await extractJarArchive(hpiFile, tempDir);
      if (dlist?.length) {
        pkgList = pkgList.concat(dlist);
      }
      for (const f of getAllFiles(tempDir, "**/*.js", options)) {
        if (DEBUG_MODE) {
          console.log(`Parsing ${f}`);
        }
        const jsList = await parseMinJs(f);
        if (jsList?.length) {
          pkgList = pkgList.concat(jsList);
        }
      }
    } finally {
      // Clean up, even when reading a plugin throws
      if (tempDir?.startsWith(getTmpDir())) {
        safeRmSync(tempDir, { recursive: true, force: true });
      }
    }
  }
  return buildBomNSData(options, pkgList, "maven", {
    src: path,
    filename: hpiFiles.join(", "),
    nsMapping: {},
  });
}

function helmChartProperties(info) {
  const properties = [
    {
      name: "cdx:helm:rendered",
      value: info.rendered ? "true" : "false",
    },
  ];
  if (info.chartName) {
    properties.push({ name: "cdx:helm:chartName", value: info.chartName });
  }
  if (!info.rendered && info.errorClass) {
    properties.push({
      name: "cdx:helm:renderErrorClass",
      value: info.errorClass,
    });
  }
  return properties;
}

function setNamedProperties(component, additions) {
  const existing = (component.properties || []).filter(
    (property) =>
      !additions.some((addition) => addition.name === property.name),
  );
  component.properties = [...existing, ...additions];
}

// Best-effort removal of a Helm render temp directory. On Windows a
// just-copied tree can still be locked briefly by the scanner that
// indexed it or by the spawn that ran inside it, and rm then fails
// with EPERM. Cleanup failure must never fail the scan, so removal
// retries a few times and then gives up quietly. A leftover temp
// directory is harmless next to a crashed run.
function removeHelmTempDir(tempRoot) {
  if (!tempRoot) {
    return;
  }
  try {
    safeRmSync(tempRoot, {
      recursive: true,
      force: true,
      maxRetries: 3,
      retryDelay: 100,
    });
  } catch {
    // Leave the directory for the operating system temp cleanup.
  }
}

/**
 * Copy a chart into a temporary directory for a render attempt. The scanned
 * tree is never written to. The result carries an error class instead of the
 * copy locations when the copy cannot be made: ToolingNotAllowed for a dry
 * run, ChartTooLarge when the file count or byte caps are hit during copy
 * enumeration, and CopyFailed for any other copy failure.
 *
 * @param {string} chartDir Chart directory
 * @param {Object} options Parse options
 * @returns {{copyRoot: string, tempRoot: string}|{errorClass: string}} Copy locations or an error class
 */
function copyHelmChart(chartDir, options) {
  if (isDryRun) {
    return { errorClass: "ToolingNotAllowed" };
  }
  let tempRoot;
  try {
    tempRoot = safeMkdtempSync(join(getTmpDir(), "cdxgen-helm-"));
  } catch {
    return { errorClass: "CopyFailed" };
  }
  if (!tempRoot || !safeExistsSync(tempRoot)) {
    return { errorClass: "CopyFailed" };
  }
  try {
    const copyRoot = join(tempRoot, "chart");
    safeMkdirSync(copyRoot, { recursive: true });
    let copiedBytes = 0;
    const allFiles = getAllFiles(chartDir, "**/*", options);
    if (allFiles.length > 1000) {
      removeHelmTempDir(tempRoot);
      return { errorClass: "ChartTooLarge" };
    }
    const files = allFiles;
    for (const file of files) {
      let stats;
      try {
        stats = statSync(file);
      } catch {
        continue;
      }
      if (!stats.isFile() || stats.size > 2 * 1024 * 1024) {
        continue;
      }
      copiedBytes += stats.size;
      if (copiedBytes > 32 * 1024 * 1024) {
        removeHelmTempDir(tempRoot);
        return { errorClass: "ChartTooLarge" };
      }
      const rel = relative(chartDir, file);
      if (!rel || rel.startsWith("..")) {
        continue;
      }
      const dest = join(copyRoot, rel);
      safeMkdirSync(dirname(dest), { recursive: true });
      safeCopyFileSync(file, dest);
    }
    return { copyRoot, tempRoot };
  } catch {
    removeHelmTempDir(tempRoot);
    return { errorClass: "CopyFailed" };
  }
}

/**
 * Attempt to render a chart with the helm binary. Dependencies are used only
 * when vendored under charts in the copy. No dependency download runs, and
 * stderr text is never returned, because it can contain rendered values.
 *
 * @param {string} chartDir Chart directory
 * @param {string|undefined} chartName Chart name for the release name
 * @param {Object} options Parse options
 * @returns {{renderedText: string}|{errorClass: string}} Render result or error class only
 */
function renderHelmChart(chartDir, chartName, options) {
  if (!isProjectToolingAllowed(options)) {
    return { errorClass: "ToolingNotAllowed" };
  }
  const copied = copyHelmChart(chartDir, options);
  if (!copied?.copyRoot) {
    return { errorClass: copied?.errorClass || "CopyFailed" };
  }
  try {
    const releaseName =
      typeof chartName === "string" &&
      /^[A-Za-z0-9][A-Za-z0-9-]*$/.test(chartName)
        ? chartName
        : "cdxgen";
    const args = [
      "template",
      releaseName,
      copied.copyRoot,
      "--namespace",
      "default",
    ];
    const valuesFiles = Array.isArray(options?.helmValuesFiles)
      ? options.helmValuesFiles
      : [];
    for (const valuesFile of valuesFiles) {
      if (typeof valuesFile !== "string" || !safeExistsSync(valuesFile)) {
        return { errorClass: "Error" };
      }
      args.push("-f", resolve(valuesFile));
    }
    const result = safeSpawnSync("helm", args, {
      cwd: copied.tempRoot,
      encoding: "utf-8",
      maxBuffer: MAX_CONTAINER_SPEC_BYTES * 2,
      timeout: 30000,
    });
    if (result?.error) {
      return { errorClass: result.error.constructor?.name || "Error" };
    }
    if (result?.status !== 0) {
      return { errorClass: "ExitStatus" };
    }
    if (
      typeof result.stdout !== "string" ||
      result.stdout.length > MAX_CONTAINER_SPEC_BYTES
    ) {
      return { errorClass: "Error" };
    }
    return { renderedText: result.stdout };
  } catch (err) {
    return { errorClass: err?.constructor?.name || "Error" };
  } finally {
    if (copied.tempRoot?.startsWith(getTmpDir())) {
      removeHelmTempDir(copied.tempRoot);
    }
  }
}

/**
 * Function to create bom string for Helm charts
 *
 * When a Chart.yaml is present, a render is attempted on a temporary copy
 * and the rendered manifests go through the workload walker. Charts whose
 * dependencies are not vendored, charts the local helm binary rejects, and
 * scans that disallow project tooling fall back to the chart and values
 * facts with cdx:helm:rendered=false. Only the error class is recorded.
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Object} BOM object
 */
export function createHelmBom(path, options) {
  let pkgList = [];
  const yamlFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.yaml`,
    options,
  );
  if (yamlFiles.length) {
    for (const f of yamlFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const helmData = readFileSync(f, { encoding: "utf-8" });
      const dlist = parseHelmYamlData(helmData, f);
      if (dlist?.length) {
        if (basename(f).toLowerCase() === "chart.yaml") {
          // Record the chart file on its packages so the rendered stamp
          // below can follow the chart directory instead of the chart name.
          for (const pkg of dlist) {
            pkg.properties = [
              ...(pkg.properties || []),
              { name: "internal:SrcFile", value: f },
            ];
          }
        }
        pkgList = pkgList.concat(dlist);
      }
    }
    const chartFiles = getAllFiles(
      path,
      `${options.multiProject ? "**/" : ""}Chart.yaml`,
      options,
    );
    const chartInfos = [];
    for (const chartYaml of chartFiles) {
      const chartDir = dirname(chartYaml);
      const chartText =
        readRegularTextFile(chartYaml, MAX_CONTAINER_SPEC_BYTES) || "";
      const chartPkg = parseHelmYamlData(chartText, chartYaml)[0];
      const chartName =
        typeof chartPkg?.name === "string" &&
        /^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(chartPkg.name)
          ? chartPkg.name
          : undefined;
      const render = renderHelmChart(chartDir, chartName, options);
      const info = {
        chartDir,
        chartYaml,
        chartName,
        rendered: Boolean(render.renderedText !== undefined),
        errorClass: render.errorClass,
        workloads: [],
      };
      if (render.renderedText !== undefined) {
        info.workloads = parseContainerWorkloads(render.renderedText).workloads;
      } else {
        thoughtLog(
          `Helm render for chart at ${chartDir} did not run or failed with ${info.errorClass}; workload facts come from chart defaults only.`,
        );
      }
      chartInfos.push(info);
    }
    const result = buildBomNSData(options, pkgList, "helm", {
      src: path,
      filename: yamlFiles.join(", "),
    });
    if (result?.bomJson?.components && chartInfos.length) {
      const components = result.bomJson.components;
      const dependencies = result.bomJson.dependencies || [];
      const doneRefs = new Set(
        components.map((component) => component["bom-ref"]).filter(Boolean),
      );
      for (const info of chartInfos) {
        const helmProps = helmChartProperties(info);
        if (info.chartName) {
          for (const component of components) {
            if (component.name !== info.chartName) {
              continue;
            }
            // Stamp only the component that came from this chart directory.
            // A component merged from charts in two directories carries both
            // source files and is left unstamped rather than taking the
            // rendered state of whichever chart was processed last.
            const srcDirs = new Set(
              (component.properties || [])
                .filter(
                  (property) =>
                    property.name === "internal:SrcFile" &&
                    typeof property.value === "string",
                )
                .map((property) => dirname(property.value)),
            );
            if (srcDirs.size === 1 && srcDirs.has(info.chartDir)) {
              setNamedProperties(component, helmProps);
            }
          }
        }
        if (!info.rendered) {
          continue;
        }
        const imageBomRefs = new Map();
        const seenImages = new Set();
        for (const descriptor of info.workloads) {
          const image = descriptor.imageRef;
          if (!image || seenImages.has(image)) {
            continue;
          }
          seenImages.add(image);
          const imageObj = parseImageName(image);
          const pkg = {
            name: imageObj.name,
            group: imageObj.group,
            version:
              imageObj.tag ||
              (imageObj.digest ? `sha256:${imageObj.digest}` : "latest"),
            qualifiers: {},
            properties: [
              { name: "internal:SrcFile", value: info.chartYaml },
              { name: "oci:SrcImage", value: image },
            ],
            type: "container",
          };
          if (imageObj.registry) {
            pkg["qualifiers"]["repository_url"] =
              `${imageObj.registry}/${imageObj.repo}`;
          }
          if (imageObj.platform) {
            pkg["qualifiers"]["platform"] = imageObj.platform;
          }
          if (imageObj.tag) {
            pkg["qualifiers"]["tag"] = imageObj.tag;
          }
          const imageBomData = buildBomNSData(options, [pkg], "oci", {
            src: image,
            filename: info.chartYaml,
            nsMapping: {},
          });
          const imageComponents = imageBomData?.bomJson?.components || [];
          if (imageComponents.length) {
            components.push(...imageComponents);
            if (imageComponents[0]?.["bom-ref"]) {
              imageBomRefs.set(image, imageComponents[0]["bom-ref"]);
            }
          }
        }
        for (const descriptor of info.workloads) {
          if (!descriptor.bomRef || doneRefs.has(descriptor.bomRef)) {
            continue;
          }
          doneRefs.add(descriptor.bomRef);
          const component = {
            "bom-ref": descriptor.bomRef,
            type: "application",
            name: descriptor.name,
            properties: [
              { name: "internal:SrcFile", value: info.chartYaml },
              ...(descriptor.properties || []),
              ...helmProps,
            ],
          };
          components.push(component);
          const imageBomRef = descriptor.imageRef
            ? imageBomRefs.get(descriptor.imageRef)
            : undefined;
          if (imageBomRef) {
            dependencies.push({
              ref: descriptor.bomRef,
              dependsOn: [imageBomRef],
            });
          }
        }
      }
      result.bomJson.dependencies = dependencies;
      if (Array.isArray(result.dependencies)) {
        result.dependencies = dependencies;
      }
    }
    return result;
  }
  return {};
}

/**
 * The properties of a list followed by those of another it does not hold yet.
 * It returns a new array, so a shallow copy of a component keeps its own
 * properties.
 *
 * @param {{name: string, value: string}[]|undefined} existing Properties held so far
 * @param {{name: string, value: string}[]} additions Properties to add
 * @returns {{name: string, value: string}[]} The merged properties
 */
function withMissingProperties(existing, additions) {
  const held = existing || [];
  return [
    ...held,
    ...additions.filter(
      (added) =>
        !held.some(
          (known) => known.name === added.name && known.value === added.value,
        ),
    ),
  ];
}

// The directories WordPress keeps one plugin or theme each in.
const WORDPRESS_EXTENSION_AREAS = new Set(["plugins", "themes", "mu-plugins"]);

/**
 * Dependency rows from each WordPress plugin or theme to the libraries of the
 * vendor directories it holds.
 *
 * @param {Object[]} applications Detected PHP applications
 * @param {Object[]} components Components of the BOM
 * @param {{vendorDir: string, refs: string[]}[]} libraries Direct libraries of
 *   each vendor directory
 * @param {string} rootDir Directory application locations are relative to
 * @returns {{ref: string, dependsOn: string[]}[]} Dependency rows
 */
function extensionDependencies(applications, components, libraries, rootDir) {
  const rows = [];
  const extensions = applications
    .flatMap((app) => app.components || [])
    .filter((entry) => /^wordpress\/(plugin|theme)$/.test(entry.group));
  for (const extension of extensions) {
    const location = extension.evidence?.occurrences?.[0]?.location;
    if (!location) {
      continue;
    }
    const directory = dirname(resolve(rootDir, location));
    // A single-file plugin has no directory of its own.
    if (!WORDPRESS_EXTENSION_AREAS.has(basename(dirname(directory)))) {
      continue;
    }
    const refs = libraries
      .filter((library) => isBelow(directory, library.vendorDir))
      .flatMap((library) => library.refs);
    if (!refs.length) {
      continue;
    }
    // A plugin a lock lists as a Composer package keeps that component.
    const component =
      components.find((c) => c["bom-ref"] === extension["bom-ref"]) ||
      components.find((c) =>
        c.evidence?.occurrences?.some((o) => o.location === location),
      );
    const ref = component?.["bom-ref"] || extension["bom-ref"];
    rows.push({
      ref,
      dependsOn: [...new Set(refs)].filter((target) => target !== ref).sort(),
    });
  }
  return rows;
}

/**
 * The packages of a parsed lock or installed.json that the project uses
 * directly: those its composer.json requires, else those no other package
 * requires, else all of them.
 *
 * @param {Object} parsed Result of parseComposerLock or parseComposerInstalled
 * @returns {string[]} Refs
 */
function directLibraryRefs(parsed) {
  if (parsed.rootList?.length) {
    return parsed.rootList.map((p) => p["bom-ref"]);
  }
  const required = new Set(
    (parsed.dependenciesList || []).flatMap((row) =>
      row.dependsOn.map((target) => decodeURIComponent(target)),
    ),
  );
  const all = (parsed.pkgList || []).map((p) => p["bom-ref"]);
  const top = all.filter((ref) => !required.has(ref));
  return top.length ? top : all;
}

/**
 * The composer.json files whose dependencies Composer has to resolve: those of
 * projects with no lock and nothing installed. A composer.json inside a vendor
 * directory belongs to a dependency, one below a project that is locked or
 * installed is covered by it, and so is a package that project lists, such as
 * a path repository.
 *
 * @param {string[]} composerJsonFiles composer.json files of the scan
 * @param {string} path Scanned path
 * @param {Object} found What the scan already knows
 * @param {string[]} found.lockFiles composer.lock files
 * @param {string[]} found.vendorDirs Vendor directories
 * @param {Object[]} found.installed Vendor directories with no lock beside them
 * @returns {string[]} composer.json files
 */
function unresolvedComposerProjects(
  composerJsonFiles,
  path,
  { lockFiles, vendorDirs, installed },
) {
  const scanPath = resolve(path);
  const resolvedDirs = [
    ...new Set([
      ...lockFiles.map((file) => dirname(resolve(file))),
      ...installed.map((vendor) => vendor.projectDir),
    ]),
  ];
  const candidates = composerJsonFiles.filter((file) => {
    const directory = dirname(resolve(file));
    return !(
      relative(scanPath, directory).split(sep).includes("vendor") ||
      vendorDirs.some(
        (vendorDir) => directory === vendorDir || isBelow(vendorDir, directory),
      ) ||
      resolvedDirs.some(
        (resolved) => directory === resolved || isBelow(resolved, directory),
      )
    );
  });
  if (!candidates.length || !resolvedDirs.length) {
    return candidates;
  }
  const listed = new Set(
    [
      ...lockFiles.map((file) => parseComposerLock(file)),
      ...installed.map((vendor) => vendor.result),
    ]
      .flatMap((parsed) => parsed.pkgList || [])
      .map((p) => (p.group ? `${p.group}/${p.name}` : p.name)),
  );
  return candidates.filter((file) => {
    const { moduleParent } = parseComposerJson(file);
    const name = moduleParent.group
      ? `${moduleParent.group}/${moduleParent.name}`
      : moduleParent.name;
    return !listed.has(name);
  });
}

/**
 * Function to create bom string for php projects
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Object} BOM object
 */
export function createPHPBom(path, options) {
  let dependencies = [];
  let parentComponent = {};
  const searchOptions = {
    ...options,
    includeNodeModulesDir:
      typeof options.includeNodeModulesDir === "undefined"
        ? shouldIncludeNodeModulesDir(options, ["php"])
        : options.includeNodeModulesDir,
  };
  const composerLockSearchOptions = {
    ...searchOptions,
    exclude: [...(options.exclude || []), "**/vendor/**"],
  };
  const composerJsonFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}composer.json`,
    searchOptions,
  );
  const findLockFiles = () =>
    findProjectFiles(
      path,
      `${options.multiProject ? "**/" : ""}composer.lock`,
      composerLockSearchOptions,
    );
  let composerLockFiles = findLockFiles();
  const scanRoot =
    options.allLayersExplodedDir && isBelow(options.allLayersExplodedDir, path)
      ? options.allLayersExplodedDir
      : path;
  // Vendor directories with no lock beside them are read from their
  // installed.json.
  const vendorDirs = [];
  const installed = [];
  // Projects that install into their own directory, with the names of the
  // packages installed there.
  const selfInstalled = new Map();
  const lockDirs = new Set(
    composerLockFiles.map((file) => dirname(resolve(file))),
  );
  const composerVendors = findComposerVendors(path, options);
  for (const vendor of composerVendors) {
    if (vendor.selfInstalled) {
      selfInstalled.set(
        vendor.vendorDir,
        composerPackageNames(vendor.vendorDir, scanRoot),
      );
    }
    // A lock in the parent directory is taken to cover a vendor directory,
    // unless that directory is a project of its own.
    if (
      lockDirs.has(vendor.projectDir) ||
      (!vendor.selfInstalled && lockDirs.has(dirname(vendor.vendorDir)))
    ) {
      vendorDirs.push(vendor.vendorDir);
      continue;
    }
    const manifest = join(vendor.projectDir, "composer.json");
    const result = parseComposerInstalled(
      vendor.file,
      isScanFile(manifest, scanRoot)
        ? parseComposerJson(manifest).rootRequires
        : undefined,
      scanRoot,
      { vendorDir: vendor.vendorDir, scanRoot },
    );
    // An installed.json that cannot be read still marks a project that is
    // installed when the autoloader is there.
    if (
      result &&
      (!result.unreadable ||
        safeExistsSync(join(vendor.vendorDir, "autoload.php")))
    ) {
      vendorDirs.push(vendor.vendorDir);
      installed.push({ ...vendor, result });
    }
  }
  // A locked project that installs into its own directory holds its libraries
  // there, whether or not composer/installed.json is shipped.
  for (const directory of lockDirs) {
    if (
      !selfInstalled.has(directory) &&
      basename(directory) !== "vendor" &&
      configuredVendorDir(directory, scanRoot) === directory
    ) {
      selfInstalled.set(directory, composerPackageNames(directory, scanRoot));
      vendorDirs.push(directory);
    }
  }
  // A lock inside a vendor directory is a dependency's own development lock.
  // A project that installs into its own directory keeps its lock and its other
  // subdirectories there too, so only the locks of its packages are left out.
  // Those in a directory named vendor are already excluded.
  const isLibraryLock = (vendorDir, file) => {
    const packageNames = selfInstalled.get(vendorDir);
    if (!packageNames) {
      return vendorDir !== resolve(path) && isBelow(vendorDir, file);
    }
    const [vendor, name] = relative(vendorDir, resolve(file)).split(sep);
    return packageNames.has(`${vendor}/${name}`.toLowerCase());
  };
  const projectLocks = (lockFiles) =>
    lockFiles.filter(
      (file) => !vendorDirs.some((vendorDir) => isLibraryLock(vendorDir, file)),
    );
  composerLockFiles = projectLocks(composerLockFiles);
  let pkgList = [];
  // Platform facts of the scanned directory's lock when its composer.json names
  // no project: there is no module component to carry them, so they go on the
  // document. A nested lock like that has nowhere to put them.
  let metadataProperties = [];
  const composerJsonMode = composerJsonFiles.length;
  const applications = detectPhpApplications(path, options);
  // A lock of a site lists plugins and themes, and so does the installed.json
  // of its project.
  for (const component of applications.flatMap((a) => a.components || [])) {
    if (component.sameAsDirectories) {
      component.sameAsDirectories = [
        ...component.sameAsDirectories,
        ...installed
          .filter((v) => component.sameAsDirectories.includes(v.projectDir))
          .map((v) => dirname(resolve(v.file))),
      ];
    }
  }
  // Libraries of each vendor directory, for the plugins that hold them.
  const vendorLibraries = [];
  const rootApplications = applications.filter(
    (app) => app.directory === resolve(path),
  );
  const parseModule = (directory) => {
    const retMap = parseComposerJson(join(directory, "composer.json"));
    applyModuleVersion(retMap.moduleParent, directory, applications);
    return retMap;
  };
  // The subject of a scan whose root manifest names no project.
  const composerSubject = () =>
    determineParentComponent(options) ||
    applicationRootComponent(rootApplications, options, path) ||
    createDefaultParentComponent(path, "generic", options);
  const buildSubjectBom = (filename, subject) => {
    const applied = applyPhpApplications(
      applications,
      { components: pkgList, parentComponent: subject, dependencies },
      options,
      { scanPath: path, addComponents: !options.isPathBom },
    );
    const rows = extensionDependencies(
      applications,
      applied.components,
      vendorLibraries,
      scanRoot,
    );
    return buildBomNSData(options, applied.components, "composer", {
      src: path,
      filename,
      dependencies: rows.length
        ? mergeDependencies(applied.dependencies, rows, subject)
        : applied.dependencies,
      parentComponent: subject,
      metadataProperties,
    });
  };
  // The require maps of the root composer.json, as declared external
  // dependencies of its component.
  const addDeclaredDependencies = () => {
    const manifest = join(path, "composer.json");
    if (!isScanFile(manifest, scanRoot)) {
      return;
    }
    const declared = parseComposerManifestDependencies(
      manifest,
      parentComponent["bom-ref"],
    );
    if (declared.components.length) {
      pkgList = trimComponents(pkgList.concat(declared.components));
      dependencies = mergeDependencies(
        dependencies,
        declared.dependencies,
        parentComponent,
      );
    }
  };
  // Create a composer.lock file for each project that needs one.
  const unresolved = options.installDeps
    ? unresolvedComposerProjects(composerJsonFiles, path, {
        lockFiles: composerLockFiles,
        vendorDirs,
        installed,
      })
    : [];
  if (unresolved.length) {
    if (DEBUG_MODE) {
      console.log("About to invoke composer --version");
    }
    const versionResult = safeSpawnSync("composer", ["--version"], {
      shell: isWin,
    });
    if (versionResult.status !== 0 || versionResult.error) {
      // A composer the runtime or a policy denied is not an unavailable
      // composer; the version probes report that as degraded evidence.
      if (classifyProbeResult(versionResult) === "missing") {
        recordDegradation("php.composer.missing", {
          ecosystem: "php",
          tool: "composer",
          impact: "components",
          command: "composer --version",
          exitCode:
            typeof versionResult.status === "number"
              ? versionResult.status
              : undefined,
          detail:
            "The composer executable could not be run, so the composer.lock generation could not be attempted.",
        });
      }
      console.error(
        "No composer version found. Check if composer is installed and available in PATH.",
      );
      if (DEBUG_MODE) {
        console.log(
          redactPackageManagerOutput(versionResult.error),
          redactPackageManagerOutput(versionResult.stderr),
        );
      }
      deferFailOnError(options, {
        ecosystem: "php",
        tool: "composer",
        detail: "the composer version command failed",
      });
    }
    let composerVersion;
    if (DEBUG_MODE) {
      console.log(
        "Parsing version",
        redactPackageManagerOutput(versionResult.stdout),
      );
    }
    let tmpV;
    if (versionResult?.stdout) {
      tmpV = versionResult.stdout.split(" ");
    }
    if (tmpV && tmpV.length > 1) {
      composerVersion = tmpV[1];
    }
    for (const f of unresolved) {
      const basePath = dirname(f);
      let args = [];
      if (composerVersion && !composerVersion.startsWith("1")) {
        console.log("Generating composer.lock in", basePath);
        args = ["update", "--no-install", "--ignore-platform-reqs"];
      } else {
        console.log("Executing 'composer install' in", basePath);
        args = ["install", "--ignore-platform-reqs"];
      }
      const result = safeSpawnSync("composer", args, {
        cwd: basePath,
        shell: isWin,
      });
      if (result.status !== 0 || result.error) {
        console.error("Error running composer:");
        if (result.stdout) {
          console.log(redactPackageManagerOutput(result.stdout));
        }
        if (result.stderr) {
          console.log(redactPackageManagerOutput(result.stderr));
        }
        console.log(redactPackageManagerOutput(result.error));
        deferFailOnError(options, {
          ecosystem: "php",
          tool: "composer",
          detail: "the composer install command failed",
        });
      }
    }
  }
  composerLockFiles = projectLocks(findLockFiles());
  // The files that say which packages a project has, and where it is.
  const sources = [
    ...composerLockFiles.map((file) => ({ file, basePath: dirname(file) })),
    ...installed
      .filter((vendor) => !vendor.result.unreadable)
      .map((vendor) => ({
        file: vendor.file,
        basePath: vendor.projectDir,
        vendorDir: vendor.vendorDir,
        parsed: vendor.result,
      })),
  ];
  if (sources.length) {
    // Look for any root composer.json to capture the parentComponent
    const hasRootManifest = isScanFile(join(path, "composer.json"), scanRoot);
    if (hasRootManifest) {
      parentComponent = parseModule(path).moduleParent;
    }
    const rootIsNamed = !!parentComponent["bom-ref"];
    // Without a named root, the modules below it are parts of a subject that
    // is chosen once all of them are known.
    const nestedModules = [];
    let rootRequiredRefs = [];
    const addModule = (modules, module) => {
      if (!modules.some((m) => m["bom-ref"] === module["bom-ref"])) {
        modules.push(module);
      }
    };
    const isImage = hasAnyProjectType(["oci"], options, false);
    for (const { file: f, basePath, vendorDir, parsed } of sources) {
      let moduleParent;
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      let rootRequires = [];
      // Is there a composer.json to find the module parent component
      if (isScanFile(join(basePath, "composer.json"), scanRoot)) {
        const retMap = parseModule(basePath);
        moduleParent = retMap.moduleParent;
        rootRequires = retMap.rootRequires;
        // Track all the modules in a mono-repo
        if (rootIsNamed) {
          if (
            moduleParent?.["bom-ref"] &&
            moduleParent["bom-ref"] !== parentComponent["bom-ref"]
          ) {
            parentComponent.components = parentComponent.components || [];
            addModule(parentComponent.components, moduleParent);
          }
        } else if (
          moduleParent?.["bom-ref"] &&
          resolve(basePath) !== resolve(path)
        ) {
          addModule(nestedModules, moduleParent);
        }
      }
      const installDir =
        configuredVendorDir(basePath, scanRoot) ||
        (selfInstalled.has(resolve(basePath))
          ? basePath
          : join(basePath, "vendor"));
      const retMap =
        parsed ||
        parseComposerLock(f, rootRequires, {
          vendorDir: installDir,
          scanRoot,
          isInstalled: isImage
            ? installedComposerTest(
                [
                  installDir,
                  ...composerVendors
                    .filter((vendor) =>
                      [vendor.projectDir, dirname(vendor.vendorDir)].includes(
                        resolve(basePath),
                      ),
                    )
                    .map((vendor) => vendor.vendorDir),
                ],
                scanRoot,
              )
            : undefined,
        });
      const libraryDir =
        vendorDir ||
        (retMap.pkgList?.length ? join(basePath, "vendor") : undefined);
      if (libraryDir) {
        vendorLibraries.push({
          vendorDir: resolve(libraryDir),
          refs: directLibraryRefs(retMap),
        });
      }
      if (retMap.platformProperties?.length) {
        if (moduleParent?.["bom-ref"]) {
          // The root composer.json is parsed twice, once for the parent
          // component and once per lock, so the object that ends up as
          // metadata.component is not always the module parsed here.
          for (const module of [moduleParent, parentComponent]) {
            if (module?.["bom-ref"] === moduleParent["bom-ref"]) {
              module.properties = withMissingProperties(
                module.properties,
                retMap.platformProperties,
              );
            }
          }
        } else if (resolve(basePath) === resolve(path)) {
          // The document describes the scanned directory, so only the lock
          // in it may put its facts on the document.
          metadataProperties = withMissingProperties(
            metadataProperties,
            retMap.platformProperties,
          );
        } else {
          recordDegradation("php.composer.platform-unattributed", {
            ecosystem: "php",
            tool: "composer",
            impact: "versions",
            path: f,
            detail:
              "The composer.json beside this lock names no project, so no component can carry the PHP and extension requirements of the lock.",
          });
        }
      }
      if (retMap.pkgList?.length) {
        pkgList = pkgList.concat(retMap.pkgList);
        pkgList = trimComponents(pkgList);
      }
      if (retMap.dependenciesList) {
        if (!rootIsNamed && resolve(basePath) === resolve(path)) {
          rootRequiredRefs = [
            ...new Set([
              ...rootRequiredRefs,
              ...retMap.rootList.map((p) => p["bom-ref"]).filter(Boolean),
            ]),
          ].sort();
        }
        if (moduleParent?.["bom-ref"]) {
          // Complete the dependency tree by making parent component depend on the first level
          dependencies.splice(0, 0, {
            ref: moduleParent["bom-ref"],
            dependsOn: [
              ...new Set(
                retMap.rootList.map((p) => p["bom-ref"]).filter(Boolean),
              ),
            ].sort(),
          });
        }
        dependencies = mergeDependencies(
          dependencies,
          retMap.dependenciesList,
          parentComponent,
        );
      }
    }
    let subModules;
    let needsSubject = false;
    if (!rootIsNamed) {
      // A lone module below a directory without a composer.json is the
      // project, unless an application is installed in the directory.
      if (
        !hasRootManifest &&
        nestedModules.length === 1 &&
        !rootApplications.length
      ) {
        parentComponent = nestedModules[0];
      } else if (
        hasRootManifest ||
        nestedModules.length ||
        rootApplications.length
      ) {
        if (options.isPathBom) {
          // createMultiXBom chooses one subject for all the paths.
          subModules = nestedModules;
          needsSubject = true;
        } else {
          parentComponent = composerSubject();
          if (nestedModules.length) {
            parentComponent.components = nestedModules;
          }
          if (rootRequiredRefs.length) {
            dependencies = mergeDependencies(
              dependencies,
              [
                {
                  ref: parentComponent["bom-ref"],
                  dependsOn: rootRequiredRefs,
                },
              ],
              parentComponent,
            );
          }
        }
      }
    }
    // Complete the root dependency tree
    if (parentComponent?.components?.length) {
      const parentDependsOn = parentComponent.components
        .map((d) => d["bom-ref"])
        .filter(Boolean);
      dependencies = mergeDependencies(
        [{ ref: parentComponent["bom-ref"], dependsOn: parentDependsOn }],
        dependencies,
        parentComponent,
      );
    }
    // With nothing but vendor directories of other projects, the root's
    // composer.json is all that says what it needs.
    if (
      rootIsNamed &&
      !composerLockFiles.length &&
      !sources.some((source) => source.basePath === resolve(path))
    ) {
      addDeclaredDependencies();
    }
    const bomData = buildSubjectBom(
      sources.map((source) => source.file).join(", "),
      parentComponent,
    );
    if (needsSubject) {
      bomData.needsSubject = true;
      bomData.subModules = subModules;
      bomData.rootDependsOn = rootRequiredRefs;
    }
    return bomData;
  }
  if (composerJsonMode && !composerLockFiles.length) {
    recordDegradation("php.no-lockfile", {
      ecosystem: "php",
      tool: "composer",
      impact: "components",
      detail:
        "No composer.lock was found or generated, and the lock file is the source the Composer parser reads.",
    });
    // A manifest-only project still has a subject: the composer.json
    // at the scan root names the component even when no lock was found or
    // generated, and its require maps become declared external dependencies.
    const rootComposerJsonFile = join(path, "composer.json");
    if (isScanFile(rootComposerJsonFile, scanRoot)) {
      try {
        const { moduleParent } = parseModule(path);
        if (moduleParent?.["bom-ref"]) {
          parentComponent = moduleParent;
        } else if (rootApplications.length && !options.isPathBom) {
          parentComponent = composerSubject();
        }
        if (parentComponent["bom-ref"]) {
          addDeclaredDependencies();
          return buildSubjectBom(composerJsonFiles.join(", "), parentComponent);
        }
      } catch (_err) {
        // A composer.json that cannot be read leaves the BOM empty.
      }
    }
  }
  // An application can be installed without any Composer file.
  if (rootApplications.length && !options.isPathBom) {
    return buildSubjectBom("", composerSubject());
  }
  return {};
}

// The gems of an image are listed once for all the directories it is scanned
// by. Those scans share the list that collects their gems.
const gemsByImage = new WeakMap();
function installedGemsOf(imageRoot, imageGems) {
  if (!imageGems) {
    return listInstalledGems(imageRoot);
  }
  if (!gemsByImage.has(imageGems)) {
    gemsByImage.set(imageGems, listInstalledGems(imageRoot));
  }
  return gemsByImage.get(imageGems);
}

// The locked version of the gem that a gemspec describes, by name
function pathGemVersionsAt(pathGemVersions, gemspecFile) {
  const name = basename(gemspecFile, ".gemspec");
  const version = pathGemVersions.get(
    `${dirname(resolve(gemspecFile))}/${name}`,
  );
  return version ? { [name]: version } : {};
}

/**
 * Function to create bom string for ruby projects
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export async function createRubyBom(path, options) {
  // Gem files can sit inside node_modules, so this collector looks there. The
  // widening stays on a local copy: a multi-type scan shares one options
  // object across collectors, and the ones that run after this must keep
  // skipping node_modules.
  if (typeof options.includeNodeModulesDir === "undefined" || options.deep) {
    options = { ...options, includeNodeModulesDir: true };
  }
  // RubyGems caches the specs it fetched from a source under ~/.cache/gem/specs
  // and ~/.gem/specs, Marshal-dumped into files named <gem>-<version>.gemspec.
  // Those describe what a source offered, not what is installed.
  const excludeList = (options.exclude || []).concat([
    "**/vendor/cache/**",
    "**/.cache/gem/specs/**",
    "**/.gem/specs/**",
  ]);
  const gemLockExcludeList = (options.exclude || []).concat([
    "**/vendor/bundle/ruby/**/Gemfile.lock",
    "**/test/data/**/Gemfile*.lock",
    "**/.rbenv/versions/**/Gemfile.lock",
  ]);
  if (!hasAnyProjectType(["oci"], options, false)) {
    excludeList.push("**/vendor/bundle/**");
    gemLockExcludeList.push("**/vendor/cache/**");
  }
  const gemFiles = findProjectFiles(
    path,
    `${options.multiProject ? "**/" : ""}Gemfile`,
    {
      ...options,
      exclude: excludeList,
    },
  );
  let gemLockFiles = findProjectFiles(
    path,
    `${options.multiProject ? "**/" : ""}Gemfile*.lock`,
    {
      ...options,
      exclude: gemLockExcludeList,
    },
  );
  // An installed gem's own directory can hold its development Gemfile.lock,
  // nested gemspecs and manifests (rbs ships steep/Gemfile.lock, typeprof a
  // VS Code extension). They describe how the gem is developed, not what is
  // installed, and would add gems that are not there.
  const isGemInternalFile = (f) =>
    isInsideInstalledGem(f, safeExistsSync, path);
  let gemspecFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.gemspec`,
    {
      ...options,
      exclude: excludeList,
    },
  ).filter((f) => !isGemInternalFile(f));
  let gemHome =
    readEnvironmentVariable("CDXGEN_GEM_HOME") ||
    readEnvironmentVariable("GEM_HOME");
  if (
    !gemHome &&
    (readEnvironmentVariable("BUNDLE_PATH") ||
      readEnvironmentVariable("GEM_PATH"))
  ) {
    gemHome =
      readEnvironmentVariable("BUNDLE_PATH") ||
      readEnvironmentVariable("GEM_PATH");
  }
  // Bundler records the install path and the excluded groups in .bundle/config,
  // so honour it to locate the gems and to warn about an incomplete BOM.
  const bundleConfigFile = join(path, ".bundle", "config");
  const bundleConfig = parseBundleConfig(
    isScanFile(bundleConfigFile, path) ? bundleConfigFile : undefined,
  );
  if (!gemHome && bundleConfig.BUNDLE_PATH) {
    // The scanned project writes this setting, so a directory outside the scan
    // is not searched for gemspecs. The BUNDLE_PATH and GEM_HOME variables of
    // the operator, read above, may name any directory.
    const bundlePath = resolve(path, bundleConfig.BUNDLE_PATH);
    if (followsExternalSymlinks() || realPathWithin(bundlePath, path)) {
      gemHome = bundlePath;
    }
    if (DEBUG_MODE) {
      console.log(
        gemHome
          ? `Using the BUNDLE_PATH from .bundle/config: ${gemHome}`
          : `Ignoring the BUNDLE_PATH from .bundle/config, since ${bundlePath} is missing or outside the scanned directory.`,
      );
    }
  }
  const bundleWithout =
    bundleConfig.BUNDLE_WITHOUT || readEnvironmentVariable("BUNDLE_WITHOUT");
  if (bundleWithout?.length) {
    console.log(
      `NOTE: The bundle groups '${bundleWithout.replaceAll(":", ", ")}' were excluded by bundler, so these gems might be missing from the BOM.`,
    );
  }
  let isGemHomeEmpty = true;
  // In deep mode, let's collect all gems that got installed in our custom GEM_HOME directory.
  // This would improve the accuracy of any security analysis downstream at cost of a slight increase in time.
  if (options.deep && readEnvironmentVariable("CDXGEN_GEM_HOME")) {
    const gemHomeSpecFiles = getAllFiles(
      readEnvironmentVariable("CDXGEN_GEM_HOME") ||
        readEnvironmentVariable("BUNDLE_PATH"),
      "**/specifications/**/*.gemspec",
      options,
    );
    if (gemHomeSpecFiles?.length) {
      isGemHomeEmpty = false;
      gemspecFiles = gemspecFiles.concat(gemHomeSpecFiles);
    }
  }
  let pkgList = [];
  let dependencies = [];
  let rootList = [];
  const projectGemRefs = [];
  const parentComponent = createDefaultParentComponent(path, "gem", options);
  const gemFileMode = gemFiles.length;
  const gemLockMode = gemLockFiles.length;
  if (gemFileMode && !gemLockMode && options.installDeps) {
    for (const f of gemFiles) {
      const basePath = dirname(f);
      console.log("Executing 'bundle install' in", basePath);
      const result = safeSpawnSync("bundle", ["install"], {
        cwd: basePath,
        shell: isWin,
      });
      if (result.status !== 0 || result.error) {
        console.error(
          "Bundle install has failed. Check if bundle is installed and available in PATH.",
        );
        console.log(
          redactPackageManagerOutput(result.error),
          redactPackageManagerOutput(result.stderr),
        );
        deferFailOnError(options, {
          ecosystem: "ruby",
          tool: "bundler",
          detail: "the bundler command failed",
        });
      }
    }
  }
  gemLockFiles = findProjectFiles(
    path,
    `${options.multiProject ? "**/" : ""}Gemfile*.lock`,
    {
      ...options,
      exclude: gemLockExcludeList,
    },
  ).filter((f) => !isGemInternalFile(f));
  // The gem home and the compact index cache are the same for every lockfile,
  // so what one lockfile reads of them is kept for the next
  const localCache = {};
  // The lockfiles each Bundler release resolved
  const bundlerVersions = new Map();
  // In an image, a lockfile next to the gems it locked adds only those that
  // are installed.
  const imageRoot = hasAnyProjectType(["oci"], options, false)
    ? options.allLayersExplodedDir || path
    : undefined;
  let imageGems;
  // The release of each gem that a lockfile takes from a directory. Its gemspec
  // there often computes the version.
  const pathGemVersions = new Map();
  // Gems a lockfile lists keep the dependencies it records for them
  const lockedRefs = new Set();
  if (gemLockFiles.length) {
    // trimComponents and mergeDependencies rebuild the whole list they are
    // given, so the results of every lock file are collected here and folded
    // in once after the loop.
    const lockPkgList = [];
    const lockDependencies = [];
    for (const f of gemLockFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const gemLockData = readFileSync(f, { encoding: "utf-8" });
      let retMap = await parseGemfileLockData(gemLockData, f, {
        gemHome,
        localCache,
      });
      let isBundleInstalled = false;
      if (imageRoot) {
        imageGems ??= installedGemsOf(imageRoot, options.imageGems);
        ({ locked: retMap, isInstalled: isBundleInstalled } = keepInstalledGems(
          retMap,
          f,
          imageRoot,
          imageGems,
          listsInstalledOnly(["ruby"], options),
        ));
      }
      // Bundler is not listed among the specs, but runs every bundle: the
      // lockfile names the release that resolved it under BUNDLED WITH.
      const bundlerVersion = parseGemfileLockBundlerVersion(gemLockData);
      if (
        bundlerVersion &&
        (!isBundleInstalled || imageGems.specs.has(`bundler-${bundlerVersion}`))
      ) {
        bundlerVersions.set(bundlerVersion, [
          ...(bundlerVersions.get(bundlerVersion) || []),
          f,
        ]);
      }
      for (const apkg of retMap.pkgList || []) {
        lockPkgList.push(apkg);
        lockedRefs.add(apkg["bom-ref"]);
        const remote = apkg.properties?.find(
          ({ name }) => name === "cdx:gem:remote",
        )?.value;
        const directory = retMap.projectGemRefs?.includes(apkg["bom-ref"])
          ? "."
          : remote;
        if (
          imageRoot &&
          directory &&
          apkg.version &&
          !directory.includes(":")
        ) {
          pathGemVersions.set(
            `${resolve(dirname(f), directory)}/${apkg.name}`,
            apkg.version,
          );
        }
      }
      for (const adep of retMap.dependenciesList || []) {
        lockDependencies.push(adep);
      }
      if (retMap.rootList?.length) {
        rootList = rootList.concat(retMap.rootList);
      }
      // `PATH remote: .` is relative to the lockfile, so only the lockfiles
      // of the scanned directory can serve the gem the root gemspec builds
      if (
        retMap.projectGemRefs?.length &&
        dirname(resolve(f)) === resolve(path)
      ) {
        projectGemRefs.push(...retMap.projectGemRefs);
      }
    }
    if (lockPkgList.length) {
      pkgList = trimComponents(pkgList.concat(lockPkgList));
    }
    if (lockDependencies.length) {
      dependencies = mergeDependencies(
        dependencies,
        lockDependencies,
        parentComponent,
      );
    }
  }
  // Parsing .gemspec files would help us get more metadata such as description, authors, licenses etc
  let projectGem;
  let rootGemspecData;
  // The gemspecs of installed gems, to be linked to each other. A gem home
  // below a lockfile's directory, or outside the scanned directory when there
  // is a lockfile, holds the bundle that lockfile describes, so its gems are
  // left as the lockfile links them. In an image only the gems of the lockfile
  // are: a Ruby below that directory, as Logstash has one, brings its own.
  const installedGems = [];
  const lockDirs = gemLockFiles.map((f) => dirname(resolve(f)));
  const isLockedGemHome = (home) =>
    !options.imageGems &&
    lockDirs.length > 0 &&
    (!isPathInsideProject(home, path) ||
      lockDirs.some((lockDir) => isPathInsideProject(home, lockDir)));
  if (gemspecFiles.length) {
    if (!gemLockFiles.length && !hasAnyProjectType(["oci"], options, false)) {
      console.log(
        "SBOM generation using only gemspec files is imprecise and results in an inaccurate dependency tree.",
      );
      deferFailOnError(options, {
        ecosystem: "ruby",
        tool: "bundler",
        detail: "only gemspec files were available to parse",
      });
    }
    // Bundler evaluated the root gemspec to lock it under `PATH remote: .`,
    // so the locked release stands in for a version computed at runtime. It
    // is resolved before the merge, so that the gemspec and lockfile
    // sightings of the gem reconcile into one component.
    const lockedVersions = Object.create(null);
    for (const p of pkgList) {
      if (p.version && projectGemRefs.includes(p["bom-ref"])) {
        lockedVersions[p.name] = p.version;
      }
    }
    for (const f of gemspecFiles) {
      const gemspecData = readFileSync(f, { encoding: "utf-8" });
      const isRootGemspec = dirname(resolve(f)) === resolve(path);
      if (isRootGemspec) {
        rootGemspecData = gemspecData;
      }
      const gpkgList = await parseGemspecData(
        gemspecData,
        f,
        isRootGemspec
          ? { lockedVersions, projectGemspec: true }
          : {
              lockedVersions: pathGemVersionsAt(pathGemVersions, f),
            },
      );
      if (!gpkgList.length) {
        continue;
      }
      // The gemspec in the scanned directory is the gem the project builds
      if (!projectGem && isRootGemspec && gpkgList[0]?.name) {
        projectGem = gpkgList[0];
      }
      pkgList = trimComponents(pkgList.concat(gpkgList));
      const home = installedGemHome(f);
      const ref = gpkgList[0]["bom-ref"];
      if (home && !isLockedGemHome(home)) {
        installedGems.push({
          home,
          isDefault: basename(dirname(resolve(f))) === "default",
          name: gpkgList[0].name,
          version: gpkgList[0].version,
          ref,
          dependencies: lockedRefs.has(ref)
            ? []
            : parseGemspecRuntimeDependencies(gemspecData),
        });
      }
    }
  }
  // Without a Ruby manifest in the scanned directory, a bundle inside an
  // installed npm package can still name its gem. The project options describe
  // the scanned project, so they are never applied to that gem.
  if (
    !projectGem &&
    !options.projectVersion &&
    !options.projectGroup &&
    ![...gemFiles, ...gemLockFiles, ...gemspecFiles].some(
      (f) => dirname(resolve(f)) === resolve(path),
    )
  ) {
    projectGem = findBundledProgramGem(path, gemLockFiles, pkgList, rootList);
  }
  // Describe that gem in metadata.component, unless `--project-name` names a
  // different project or an image is being scanned
  let projectGemDescribed = false;
  if (
    projectGem &&
    !hasAnyProjectType(["oci"], options, false) &&
    (!("project-name" in options) || options.projectName === projectGem.name)
  ) {
    ({ pkgList, dependencies, rootList } = describeProjectGem(
      parentComponent,
      projectGem,
      pkgList,
      dependencies,
      rootList,
      projectGemRefs,
      options,
    ));
    projectGemDescribed = true;
  }
  // A project whose only manifest is its gemspec still has a subject.
  // Without a Gemfile.lock nothing has resolved what the gemspec declares, so
  // the gems it names are reported as external components carrying the
  // constraints it declares, listed against the subject. A lockfile keeps
  // precedence, and an image scan has no project manifest to declare from.
  if (
    projectGemDescribed &&
    !gemLockFiles.length &&
    !hasAnyProjectType(["oci"], options, false) &&
    rootGemspecData
  ) {
    const declared = parseGemspecDeclaredDependencies(
      rootGemspecData,
      parentComponent["bom-ref"],
    );
    if (declared.components.length) {
      pkgList = trimComponents(pkgList.concat(declared.components));
      dependencies = mergeDependencies(
        dependencies,
        declared.dependencies,
        parentComponent,
      );
    }
  }
  if (options.imageGems) {
    // The gems of an image can be in several scanned directories, so the caller
    // links them once all of those are read.
    options.imageGems.push(...installedGems);
  } else if (installedGems.length) {
    const componentRefs = new Set(pkgList.map((p) => p["bom-ref"]));
    const edges = linkInstalledGems(installedGems)
      .filter((edge) => componentRefs.has(edge.ref))
      .map((edge) => ({
        ref: edge.ref,
        dependsOn: edge.dependsOn.filter((ref) => componentRefs.has(ref)),
      }))
      .filter((edge) => edge.dependsOn.length);
    if (edges.length) {
      dependencies = mergeDependencies(dependencies, edges, parentComponent);
    }
  }
  for (const [bundlerVersion, lockFiles] of [...bundlerVersions.entries()].sort(
    (a, b) => a[0].localeCompare(b[0]),
  )) {
    const purl = toGemPurl("bundler", bundlerVersion);
    const ref = decodeURIComponent(purl);
    if (pkgList.some((p) => p["bom-ref"] === ref)) {
      continue;
    }
    pkgList.push({
      name: "bundler",
      version: bundlerVersion,
      purl,
      "bom-ref": ref,
      scope: "required",
      properties: [
        { name: "cdx:gem:bundledWith", value: "true" },
        { name: "internal:SrcFile", value: lockFiles.join(", ") },
      ],
      evidence: {
        identity: [
          {
            field: "purl",
            confidence: 0.8,
            methods: [
              {
                technique: "manifest-analysis",
                confidence: 0.8,
                value: lockFiles.join(", "),
              },
            ],
          },
        ],
      },
    });
    rootList.push(ref);
  }
  if (rootList.length) {
    dependencies = mergeDependencies(
      dependencies,
      [
        {
          ref: parentComponent["bom-ref"],
          dependsOn: [...new Set(rootList)].sort(),
        },
      ],
      parentComponent,
    );
  }
  // The constants the installed gems define, read from their files. No Ruby
  // runs, so this needs no permission to run the project's tooling.
  if (
    options.resolveClass ||
    (options.deep && !hasAnyProjectType(["oci"], options, false))
  ) {
    const vendoredBundle = join(path, "vendor", "bundle");
    const constantsByGem = collectGemConstants(pkgList, [
      gemHome,
      readEnvironmentVariable("GEM_HOME"),
      readEnvironmentVariable("BUNDLE_PATH"),
      readEnvironmentVariable("GEM_PATH"),
      followsExternalSymlinks() || realPathWithin(vendoredBundle, path)
        ? vendoredBundle
        : undefined,
    ]);
    for (const [apkg, constants] of constantsByGem) {
      apkg.properties ??= [];
      apkg.properties.push(
        // atom reads this list too and does not trim the names
        { name: "internal:Namespaces", value: constants.join(",") },
        { name: "cdx:gem:namesFrom", value: "installed-files" },
      );
    }
    if (!constantsByGem.size && pkgList.length) {
      console.log(
        `The module names of the gems could not be collected (${readEnvironmentVariable("CDXGEN_GEM_HOME") || path}). Run bundle install first and set CDXGEN_GEM_HOME or GEM_HOME.`,
      );
    }
    // A directory below the temporary directory is the one the preparation
    // step installed the gems to, unless it was not allowed to install any
    if (
      isProjectToolingAllowed(options) &&
      gemHome &&
      !isGemHomeEmpty &&
      readEnvironmentVariable("CDXGEN_GEM_HOME")?.startsWith(getTmpDir())
    ) {
      safeRmSync(readEnvironmentVariable("CDXGEN_GEM_HOME"), {
        recursive: true,
        force: true,
      });
    }
  }
  // Enrich from the caches on this machine. This is free compared to a registry
  // lookup, gives us the sha256 of the exact native build, and unlike the
  // registry lookups it also works in dry-run mode.
  pkgList = await enrichGemsFromLocalCache(pkgList, { gemHome, localCache });
  // The download URL of a gem from the public registry needs no network call
  pkgList = addRubyGemsDistributionUrls(pkgList);
  // The project and its gems declare the Ruby they run on; surface it as the
  // runtime they depend on. A pinned Ruby (Gemfile.lock, .ruby-version,
  // .tool-versions, mise, the Gemfile) is a version with a CPE, which every
  // spec version can carry. A bare range needs CycloneDX 1.7's versionRange
  // and isExternal. A container image ships its own Ruby, which the image
  // scan reads from the interpreter's files.
  if (!hasAnyProjectType(["oci"], options, false)) {
    // Each project of a multi-project scan pins its own Ruby
    const rootDir = resolve(path);
    const projectDirs = [rootDir];
    if (options.multiProject) {
      for (const f of [...gemLockFiles, ...gemFiles]) {
        const dir = dirname(resolve(f));
        if (!projectDirs.includes(dir)) {
          projectDirs.push(dir);
        }
      }
    }
    const rubies = [];
    for (const dir of projectDirs) {
      const ruby = resolveProjectRuby(collectProjectRubyDeclarations(dir));
      if (!ruby) {
        continue;
      }
      if (dir !== rootDir && ruby.source) {
        ruby.source = relative(rootDir, join(dir, ruby.source)).replaceAll(
          "\\",
          "/",
        );
      }
      if (ruby.conflicts?.length) {
        console.log(
          `NOTE: The project in ${dir} declares more than one Ruby. The BOM records ${ruby.engine} ${ruby.version} from ${ruby.source}; also declared: ${ruby.conflicts.join(", ")}.`,
        );
      }
      rubies.push(ruby);
    }
    // One runtime per distinct pinned Ruby; the scanned directory's first
    const pinned = [];
    for (const ruby of rubies) {
      if (
        ruby.version &&
        !pinned.some(
          (other) =>
            other.engine === ruby.engine && other.version === ruby.version,
        )
      ) {
        pinned.push(ruby);
      }
    }
    const [primary, ...others] = pinned.length ? pinned : rubies.slice(0, 1);
    if (options.specVersion >= 1.7 || primary?.version) {
      ({ pkgList, dependencies } = addRubyRuntimeComponent(
        pkgList,
        parentComponent,
        dependencies,
        primary,
      ));
    }
    // The gems were linked to the first; the others hang off the project
    for (const ruby of others) {
      let extra;
      ({ pkgList: extra, dependencies } = addRubyRuntimeComponent(
        [],
        parentComponent,
        dependencies,
        ruby,
      ));
      pkgList = pkgList.concat(extra);
    }
  }
  return buildBomNSData(options, pkgList, "gem", {
    src: path,
    dependencies,
    parentComponent,
    filename: gemLockFiles.join(", "),
  });
}

/**
 * The project.assets.json files of a .NET scan. NuGet writes the file to the
 * project's `obj/`, so a scan that does not recurse looks there as well as in
 * the directory itself. A project whose build files make restore write
 * elsewhere, such as the artifacts directory or a folder starting with a dot,
 * adds the file it has there. Without recursion, one in its own `obj/` is enough.
 *
 * @param {string} path Directory being scanned
 * @param {string[]} projectFiles Project files of the scan
 * @param {Object} propsCache Per-scan props cache
 * @param {Object} options CLI options
 * @returns {string[]} Assets files
 */
function findDotnetAssetsFiles(path, projectFiles, propsCache, options) {
  const patterns = options.multiProject
    ? ["**/project.assets.json"]
    : ["project.assets.json", "obj/project.assets.json"];
  const assetsFiles = new Set(
    patterns.flatMap((pattern) => getAllFiles(path, pattern, options)),
  );
  const found = new Set(Array.from(assetsFiles, (file) => resolve(file)));
  for (const projectFile of projectFiles) {
    const restoreDir = dotnetRestoreDir(projectFile, propsCache, path);
    const objDir = join(dirname(resolve(projectFile)), "obj");
    if (
      !restoreDir ||
      restoreDir === objDir ||
      found.has(join(restoreDir, "project.assets.json"))
    ) {
      continue;
    }
    const objFile = join(objDir, "project.assets.json");
    if (
      !options.multiProject &&
      safeExistsSync(objFile) &&
      !namesAnotherProject(objFile, projectFile)
    ) {
      continue;
    }
    const assetsFile = dotnetRestoreAssetsFile(projectFile, propsCache, path);
    // --exclude still applies to a file in the scanned directory
    if (
      assetsFile &&
      (!isPathInsideProject(assetsFile, resolve(path)) ||
        isDiscoverableFile(path, assetsFile, options))
    ) {
      assetsFiles.add(assetsFile);
    }
  }
  return [...assetsFiles];
}

/**
 * The manifests NuGet names after one project of a shared directory, such as
 * `packages.App.lock.json` beside `App.csproj`. Spaces in the project name are
 * underscores in the manifest name. A file without a project of its name beside
 * it is left alone.
 *
 * @param {string} path Directory being scanned
 * @param {string[]} projectFiles Project files of the scan
 * @param {"config"|"lock.json"} suffix Manifest kind
 * @param {Object} options CLI options
 * @returns {Map<string, string>} Project file by manifest path
 */
function findPerProjectManifests(path, projectFiles, suffix, options) {
  const expected = new Map();
  for (const projectFile of projectFiles) {
    const name = basename(projectFile, extname(projectFile)).replaceAll(
      " ",
      "_",
    );
    const manifest = join(
      dirname(resolve(projectFile)),
      `packages.${name}.${suffix}`,
    );
    expected.set(manifest.toLowerCase(), resolve(projectFile));
  }
  const manifests = new Map();
  if (!expected.size) {
    return manifests;
  }
  for (const file of getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}packages.*.${suffix}`,
    options,
  )) {
    const projectFile = expected.get(resolve(file).toLowerCase());
    if (projectFile) {
      manifests.set(file, projectFile);
    }
  }
  return manifests;
}

/**
 * The NuGet lock files of a .NET scan, shared and per project.
 *
 * @param {string} path Directory being scanned
 * @param {string[]} projectFiles Project files of the scan
 * @param {Object} options CLI options
 * @returns {string[]} Lock files
 */
function findDotnetLockFiles(path, projectFiles, options) {
  return getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}packages.lock.json`,
    options,
  ).concat([
    ...findPerProjectManifests(path, projectFiles, "lock.json", options).keys(),
  ]);
}

/**
 * The project files that nothing in the scan has restored or locked: no
 * project.assets.json, packages lock file or packages.config of their own, and
 * no paket.lock at or above them.
 *
 * @param {string[]} projectFiles Project files of the scan
 * @param {Object} found Manifests of the scan
 * @param {string[]} found.assetsFiles project.assets.json files
 * @param {string[]} found.manifestFiles Lock files and packages.config files
 * @param {Map<string, string>} found.perProjectManifests Project file by
 *        manifest path, for manifests named after a project
 * @param {string[]} found.paketLockFiles paket.lock files
 * @returns {string[]} Project files to restore
 */
function unrestoredDotnetProjects(
  projectFiles,
  { assetsFiles, manifestFiles, perProjectManifests, paketLockFiles },
) {
  const restored = new Set();
  const coveredDirs = new Set();
  for (const assetsFile of assetsFiles) {
    let restore;
    try {
      restore = JSON.parse(readFileSync(assetsFile, "utf-8")).project?.restore;
    } catch (_e) {
      // Reported when the file is parsed; its directory still counts
    }
    const projectFile = dotnetRestoredProjectFile(
      assetsFile,
      restore?.projectPath,
      restore?.outputPath,
    );
    if (projectFile) {
      restored.add(projectFile.toLowerCase());
    } else {
      coveredDirs.add(dotnetManifestProjectDir(assetsFile));
    }
  }
  // A manifest named after a project covers that project alone
  const lockedProjects = new Set(
    [...perProjectManifests.values()].map((f) => f.toLowerCase()),
  );
  for (const file of manifestFiles) {
    if (!perProjectManifests.has(file)) {
      coveredDirs.add(dotnetManifestProjectDir(file));
    }
  }
  const paketDirs = new Set(paketLockFiles.map((f) => dirname(resolve(f))));
  const underPaket = (projectDir) => {
    for (let dir = projectDir; ; dir = dirname(dir)) {
      if (paketDirs.has(dir)) {
        return true;
      }
      if (dirname(dir) === dir) {
        return false;
      }
    }
  };
  return projectFiles.filter((f) => {
    const extension = extname(f).toLowerCase();
    const projectFile = resolve(f);
    const projectDir = dirname(projectFile);
    return (
      [".csproj", ".vbproj", ".fsproj"].includes(extension) &&
      !restored.has(projectFile.toLowerCase()) &&
      !coveredDirs.has(projectDir) &&
      !lockedProjects.has(projectFile.toLowerCase()) &&
      !underPaket(projectDir)
    );
  });
}

/**
 * Parse a project.assets.json or packages.lock.json. A file that is empty,
 * truncated or not a JSON object is reported and left out, so the scan carries
 * on with the lock file or project file of that project.
 *
 * @param {string} file Manifest path
 * @param {Function} parse Parser taking the text and the path
 * @param {Object} options CLI options
 * @returns {Object|undefined} The parsed result, or undefined
 */
function parseDotnetRestoreFile(file, parse, options) {
  try {
    const data = readFileSync(file, { encoding: "utf-8" }).trim();
    if (!data.startsWith("{")) {
      throw new Error("not a JSON object");
    }
    return parse(data, file);
  } catch (_e) {
    console.warn(
      `Unable to read '${escapeControlCharacters(file)}', so it is left out of the SBOM.`,
    );
    deferFailOnError(options, {
      ecosystem: "csharp",
      tool: "dotnet",
      detail: `${basename(file)} could not be read`,
    });
    return undefined;
  }
}

// Imports of .NET project files that one scan reports as unread
const MAX_REPORTED_IMPORTS = 10;

/**
 * Function to create bom string for csharp projects
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object|undefined>} Promise resolving to BOM object
 */
export async function createCsharpBom(path, options) {
  let manifestFiles = [];
  let pkgData;
  let dependencies = [];
  if (options?.lifecycle?.includes("post-build")) {
    return createBinaryBom(path, options);
  }
  let parentComponent = createDefaultParentComponent(path, "nuget", options);
  // The directory a scan starts from is not a package, so it has a version
  // only when --project-version gives it one; "latest" is not a version.
  applyNugetVersion(
    parentComponent,
    options.projectVersion ? `${options.projectVersion}` : undefined,
  );
  // The files of a project, none of them when only what is installed counts
  const installedOnly = listsInstalledOnly(["csharp"], options);
  const findManifests = (pattern) =>
    installedOnly ? [] : findProjectFiles(path, pattern, options);
  const slnFiles = findManifests(`${options.multiProject ? "**/" : ""}*.sln*`);
  const csProjFiles = findManifests(
    `${options.multiProject ? "**/" : ""}*.{cs,vb,fs,ts,hmi,plc}proj`,
  );
  const propsFiles = findManifests(
    `${options.multiProject ? "**/" : ""}*.props`,
  );
  const pkgConfigFiles = findManifests(
    `${options.multiProject ? "**/" : ""}packages.config`,
  );
  const projectPkgConfigFiles = installedOnly
    ? []
    : findPerProjectManifests(path, csProjFiles, "config", options);
  // The props files at and above each project, read once for the whole scan
  const propsCache = {};
  const findProjectAssetsFiles = () =>
    installedOnly
      ? []
      : findDotnetAssetsFiles(path, csProjFiles, propsCache, options);
  const findPackageLockFiles = () =>
    installedOnly ? [] : findDotnetLockFiles(path, csProjFiles, options);
  let projAssetsFiles = findProjectAssetsFiles();
  let pkgLockFiles = findPackageLockFiles();
  const paketLockFiles = findManifests(
    `${options.multiProject ? "**/" : ""}paket.lock`,
  );
  let nupkgFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.nupkg`,
    options,
  );
  // Support for detecting and suggesting build tools for this project
  // We parse all the .csproj files to collect the target framework strings
  if (isFeatureEnabled(options, "suggest-build-tools")) {
    const targetFrameworks = new Set();
    for (const f of csProjFiles) {
      const csProjData = readFileSync(f, { encoding: "utf-8" });
      const retMap = parseCsProjData(csProjData, f, {});
      if (retMap?.parentComponent?.properties) {
        retMap.parentComponent.properties
          .filter(
            (p) =>
              p.name === "cdx:dotnet:target_framework" && p.value.trim().length,
          )
          .forEach((p) => {
            p.value
              .split(";")
              .filter((v) => v.trim().length && !v.startsWith("$("))
              .forEach((v) => {
                targetFrameworks.add(v);
              });
          });
      }
    }
    console.log("Target frameworks found:", Array.from(targetFrameworks));
  }
  // Support for automatic restore for .Net projects
  // A tree with restore output or a lock file can still hold projects that
  // were never restored. Those are restored one by one, and the whole solution
  // only when nothing was restored at all.
  const partlyRestored = Boolean(
    projAssetsFiles.length || pkgLockFiles.length || paketLockFiles.length,
  );
  let filesToRestore = [];
  if (options.installDeps) {
    filesToRestore = partlyRestored
      ? unrestoredDotnetProjects(csProjFiles, {
          assetsFiles: projAssetsFiles,
          manifestFiles: [...pkgLockFiles, ...pkgConfigFiles],
          perProjectManifests: new Map([
            ...findPerProjectManifests(path, csProjFiles, "lock.json", options),
            ...projectPkgConfigFiles,
          ]),
          paketLockFiles,
        })
      : slnFiles.concat(csProjFiles);
  }
  if (filesToRestore.length) {
    for (const f of filesToRestore) {
      let buildCmd = options.projectType?.includes("dotnet-framework")
        ? "nuget"
        : "dotnet";
      let buildArgs = options.projectType?.includes("dotnet-framework")
        ? [
            "restore",
            "-NonInteractive",
            "-PackageSaveMode",
            "nuspec;nupkg",
            "-Verbosity",
            "quiet",
          ]
        : ["restore", "--force", "--ignore-failed-sources", f];
      if (isWin && options.projectType?.includes("dotnet-framework")) {
        buildCmd = "msbuild";
        buildArgs = ["-t:restore", "-p:RestorePackagesConfig=true"];
      }
      // nuget and msbuild restore what they find in the directory unless the
      // project is named
      if (partlyRestored && !buildArgs.includes(f)) {
        buildArgs.push(f);
      }
      if (DEBUG_MODE) {
        const basePath = dirname(f);
        console.log(
          `Executing '${buildCmd} ${buildArgs.join(" ")}' in ${basePath}`,
        );
      }
      const result = safeSpawnSync(buildCmd, buildArgs, {
        cwd: path,
        shell: isWin,
        env: { ...process.env, DOTNET_ROLL_FORWARD: "Major" },
      });
      if (DEBUG_MODE && (result.status !== 0 || result.error)) {
        if (
          result?.stderr?.includes(
            "only packages.config files will be restored",
          ) &&
          buildCmd === "nuget"
        ) {
          console.log(
            `This project needs to be restored using msbuild. Example: 'msbuild -t:restore -p:RestorePackagesConfig=true'. cdxgen is attempting to use ${buildCmd}, which might result in an incomplete SBOM!`,
          );
          if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true") {
            console.log(
              "Ensure the restore step is performed prior to invoking cdxgen.",
            );
          } else {
            console.log(
              "TIP: msbuild is not available for Linux. Try using a Windows build agent to generate an SBOM for this project.",
            );
          }
          deferFailOnError(options, {
            ecosystem: "csharp",
            tool: "dotnet",
            detail: "the dotnet command failed",
          });
        }
        if (result?.stderr?.includes("To install missing framework")) {
          console.log(
            "This project requires a specific version of dotnet sdk to be installed. The cdxgen container image bundles dotnet SDK 8.0, which might be incompatible.",
          );
          console.log(
            "TIP: Try using the custom `ghcr.io/cdxgen/cdxgen-debian-dotnet8:v13` or `ghcr.io/cdxgen/cdxgen-debian-dotnet9:v13` container images.",
          );
        } else if (
          result?.stderr?.includes("is not found on source") ||
          result?.stderr?.includes("Unable to find version")
        ) {
          console.log(
            `The project ${f} refers to private packages that are not available on nuget.org!`,
          );
          console.log(
            "TIP: Authenticate with any private registries such as Azure Artifacts feed before running cdxgen. Alternatively, commit the contents of the 'packages' folder to the repository.",
          );
        } else if (result?.stderr?.includes("but the current NuGet version")) {
          if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true") {
            console.log(
              "TIP: Try downloading the correct version from here: https://learn.microsoft.com/en-us/nuget/install-nuget-client-tools",
            );
          } else {
            console.log(
              "TIP: This project requires a specific version of nuget client to be installed. Try using a Windows build agent to generate an SBOM for this project.",
            );
          }
        } else {
          console.error(
            `Restore has failed. Check if ${buildCmd} is installed and available in PATH.`,
          );
          console.log(
            "Authenticate with any private registries such as Azure Artifacts feed before running cdxgen.",
          );
          if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true") {
            console.log(
              "Alternatively, try using the custom `ghcr.io/cdxgen/cdxgen-debian-dotnet8:v13` container image, which bundles nuget (mono) and a range of dotnet SDKs.",
            );
          }
        }
        console.log("---------");
        if (result.stderr) {
          console.log(redactPackageManagerOutput(result.stderr));
        } else if (result.stdout) {
          console.log(redactPackageManagerOutput(result.stdout));
        }
        console.log("---------");
        deferFailOnError(options, {
          ecosystem: "csharp",
          tool: "dotnet",
          detail: "the dotnet restore did not produce a usable assets file",
        });
      }
    }
    // Collect the assets, lock, and nupkg files generated from restore
    projAssetsFiles = findProjectAssetsFiles();
    pkgLockFiles = findPackageLockFiles();
    nupkgFiles = getAllFiles(
      path,
      `${options.multiProject ? "**/" : ""}*.nupkg`,
      options,
    );
  }
  let pkgList = [];
  const parentDependsOn = new Set();
  if (nupkgFiles.length && projAssetsFiles.length === 0) {
    manifestFiles = manifestFiles.concat(nupkgFiles);
    // A nuspec states the range each dependency accepts, not the version
    // installed. The installed packages are the components, and a dependency
    // edge points at the installed version its range resolves to; a minimum
    // version nobody installed is not a component.
    const installedVersions = {};
    const installedNames = {};
    const dependencyRanges = {};
    for (const nf of nupkgFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${nf}`);
      }
      const retMap = await parseNupkg(nf);
      const installed = retMap?.pkgList?.[0];
      if (installed) {
        pkgList.push(installed);
        parentDependsOn.add(installed["bom-ref"]);
        const key = installed.name.toLowerCase();
        installedNames[key] ??= installed.name;
        installedVersions[key] ??= [];
        if (installed.version) {
          installedVersions[key].push(installed.version);
        }
      }
      if (retMap?.dependencyRanges) {
        // Merged in place, so a package costs its own ranges and not a copy
        // of every range collected before it.
        Object.assign(dependencyRanges, retMap.dependencyRanges);
      }
    } // end for
    // Any number of ranges can resolve to one installed version, and a nuspec
    // can state a version of any length, so the ref of an installed version is
    // built once rather than again for every range that resolves to it.
    const installedRefs = new Map();
    const installedRef = (key, version) => {
      if (!installedRefs.has(key)) {
        installedRefs.set(key, new Map());
      }
      const refs = installedRefs.get(key);
      if (!refs.has(version)) {
        const purl = nugetPurl(installedNames[key], version);
        refs.set(version, purl ? decodeURIComponent(purl) : null);
      }
      return refs.get(version);
    };
    for (const [ref, ranges] of Object.entries(dependencyRanges)) {
      const dependsOn = new Set();
      for (const [name, range] of Object.entries(ranges)) {
        const key = name.toLowerCase();
        const version = resolveInstalledNugetVersion(
          range,
          installedVersions[key],
        );
        const dependencyRef = version ? installedRef(key, version) : null;
        if (dependencyRef) {
          dependsOn.add(dependencyRef);
        }
      }
      dependencies.push({ ref, dependsOn: [...dependsOn].sort() });
    }
  }
  // Versions each project restored, by project directory and lowercased
  // package id. Two projects of one tree routinely restore different versions
  // of a package, so a version missing from one project's manifest is taken
  // from that project's restore output, never from another project's.
  // The restore output also spells each package id the way its nuspec does.
  const projectVersions = {};
  const projectNames = {};
  const recordProjectVersions = (projectDir, pkgs) => {
    projectVersions[projectDir] ??= {};
    projectNames[projectDir] ??= {};
    for (const p of pkgs || []) {
      if (
        p?.name &&
        p.version &&
        !["application", "project"].includes(p.type)
      ) {
        projectVersions[projectDir][p.name.toLowerCase()] ??= p.version;
        projectNames[projectDir][p.name.toLowerCase()] ??= p.name;
      }
    }
  };
  // Direct dependencies of each project directory from its lock file or
  // packages.config, attached to that project once the project files are read.
  const rootsByProjectDir = {};
  const recordRoots = (projectDir, pkgs) => {
    rootsByProjectDir[projectDir] ??= new Set();
    for (const p of pkgs || []) {
      if (p?.["bom-ref"]) {
        rootsByProjectDir[projectDir].add(p["bom-ref"]);
      }
    }
  };
  // In a multi-project scan, different projects may use different manifest
  // formats: modern SDK-style (project.assets.json / packages.lock.json) or
  // legacy (packages.config). Apply the assets > lock > config precedence per
  // project directory instead of across the whole scan, so dependencies from
  // one project's manifest are not dropped just because another format exists
  // elsewhere in the scan.
  const assetsProjectDirs = new Set();
  // Restore records a project file the way the build was pointed at it, which
  // on a case-insensitive file system can differ in case from the file found
  // here. Such a path takes the found file's spelling, unless that is ambiguous.
  const foundProjectFiles = new Set();
  const foundProjectFilesByKey = new Map();
  for (const f of csProjFiles) {
    const file = resolve(f);
    const key = file.toLowerCase();
    foundProjectFiles.add(file);
    foundProjectFilesByKey.set(
      key,
      foundProjectFilesByKey.has(key) ? null : file,
    );
  }
  const foundProjectFile = (file) =>
    !file || foundProjectFiles.has(file)
      ? file
      : foundProjectFilesByKey.get(file.toLowerCase()) || file;
  // The package id and version each project's restore output records, by
  // project file. A project whose restore outputs disagree, such as a stale
  // obj/ beside an artifacts directory, takes neither.
  const restoredIdentities = new Map();
  const recordRestoredIdentity = (projectFile, identity) => {
    if (!projectFile || !identity) {
      return;
    }
    const known = restoredIdentities.get(projectFile);
    if (known === undefined) {
      restoredIdentities.set(projectFile, identity);
    } else if (
      known &&
      (known.name !== identity.name || known.version !== identity.version)
    ) {
      if (DEBUG_MODE) {
        console.log(
          `Restore outputs disagree on the package id or version of ${projectFile}, so the identity its project file states is used.`,
        );
      }
      restoredIdentities.set(projectFile, null);
    }
  };
  // Project files that have restore output or a lock file of their own, and
  // directories whose restore output names none of the project files found
  const restoredProjects = new Set();
  const unattributedDirs = new Set();
  let readAssetsFiles = 0;
  // project.assets.json parsing
  if (projAssetsFiles.length) {
    manifestFiles = manifestFiles.concat(projAssetsFiles);
    for (const af of projAssetsFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${af}`);
      }
      const results = parseDotnetRestoreFile(
        af,
        parseCsProjAssetsData,
        options,
      );
      if (!results) {
        continue;
      }
      readAssetsFiles++;
      const deps = results["dependenciesList"];
      const dlist = results["pkgList"];
      // Restore output names its project; an artifacts layout keeps it outside
      // the project directory.
      const projectFile = foundProjectFile(
        dotnetRestoredProjectFile(af, results.projectPath, results.outputPath),
      );
      const projectDir = dotnetManifestProjectDir(af, projectFile, path);
      assetsProjectDirs.add(projectDir);
      if (foundProjectFiles.has(projectFile)) {
        restoredProjects.add(projectFile);
      } else {
        unattributedDirs.add(projectDir);
      }
      recordProjectVersions(projectDir, dlist);
      recordRestoredIdentity(projectFile, results.projectIdentity);
      if (dlist?.length) {
        pkgList = pkgList.concat(dlist);
      }
      if (deps?.length) {
        dependencies = mergeDependencies(dependencies, deps, parentComponent);
      }
    }
    // We are now in a scenario where the restore operation didn't yield correct project.assets.json files.
    // This usually happens when restore was performed with an incorrect version of the SDK.
    if (readAssetsFiles && (!pkgList.length || dependencies.length < 2)) {
      console.log(
        "Unable to obtain the correct dependency tree from the project.assets.json files. Ensure the correct version of the dotnet SDK was installed and used.",
      );
      console.log(
        "1. Create a global.json file in the project directory to specify the required version of the dotnet SDK.",
      );
      console.log(
        "2. Use the environment variable `DOTNET_ROLL_FORWARD` to roll forward to a closest available SDK such as .Net core or dotnet 6.",
      );
      console.log(
        "3. If the project uses the legacy .Net Framework 4.6/4.7/4.8, it might require execution on Windows.",
      );
      console.log(
        "Alternatively, try using the custom `ghcr.io/cdxgen/cdxgen-dotnet:v13` container image, which bundles a range of dotnet SDKs.",
      );
      deferFailOnError(options, {
        ecosystem: "csharp",
        tool: "dotnet",
        detail: "no dotnet dependency evidence could be collected",
      });
    }
  }
  // Direct dependencies of a manifest that NuGet names after one project of a
  // shared directory, kept apart from those of the directory
  const rootsByProjectFile = new Map();
  const lockProjectDirs = new Set();
  // Lock file entries that stand for a referenced project rather than a
  // package: their bom-ref and the lowercased name of the project
  const lockedProjectRefs = new Map();
  const perProjectLocks = findPerProjectManifests(
    path,
    csProjFiles,
    "lock.json",
    options,
  );
  // packages.lock.json parsing for any project without a project.assets.json
  const pkgLockToParse = pkgLockFiles.filter((af) => {
    const projectFile = perProjectLocks.get(af);
    const projectDir = dotnetManifestProjectDir(af);
    return projectFile
      ? !restoredProjects.has(projectFile) && !unattributedDirs.has(projectDir)
      : !assetsProjectDirs.has(projectDir);
  });
  // packages.lock.json from nuget
  for (const af of pkgLockToParse) {
    if (DEBUG_MODE) {
      console.log(`Parsing ${af}`);
    }
    const results = parseDotnetRestoreFile(af, parseCsPkgLockData, options);
    if (!results) {
      continue;
    }
    manifestFiles.push(af);
    const deps = results["dependenciesList"];
    const dlist = results["pkgList"];
    const rootList = results["rootList"];
    for (const [ref, name] of results.projectRefs || []) {
      lockedProjectRefs.set(ref, name);
    }
    const projectFile = perProjectLocks.get(af);
    const projectDir = dotnetManifestProjectDir(af);
    if (projectFile) {
      restoredProjects.add(projectFile);
    } else {
      lockProjectDirs.add(projectDir);
    }
    recordProjectVersions(projectFile || projectDir, dlist);
    if (dlist?.length) {
      pkgList = pkgList.concat(dlist);
    }
    if (deps?.length) {
      dependencies = mergeDependencies(dependencies, deps, parentComponent);
    }
    if (projectFile) {
      rootsByProjectFile.set(projectFile, rootList);
    } else {
      recordRoots(projectDir, rootList);
    }
  }
  // packages.config parsing for any project without a modern manifest
  // (project.assets.json / packages.lock.json) covering the same directory
  const pkgConfigToParse = pkgConfigFiles
    .concat([...projectPkgConfigFiles.keys()])
    .filter((f) => {
      const projectFile = projectPkgConfigFiles.get(f);
      const projDir = dotnetManifestProjectDir(f);
      if (lockProjectDirs.has(projDir)) {
        return false;
      }
      return projectFile
        ? !restoredProjects.has(projectFile) && !unattributedDirs.has(projDir)
        : !assetsProjectDirs.has(projDir);
    });
  if (pkgConfigToParse.length) {
    manifestFiles = manifestFiles.concat(pkgConfigToParse);
    // A templated or missing version is backfilled only from a version every
    // other manifest of the scan agrees on: these projects restored nothing of
    // their own, and another project's version may not be theirs.
    const resolvedVersions = agreedNugetVersions(pkgList);
    // packages.config parsing
    for (const f of pkgConfigToParse) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      pkgData = readFileSync(f, { encoding: "utf-8" });
      const dlist = parseCsPkgData(pkgData, f, resolvedVersions);
      const projectFile = projectPkgConfigFiles.get(f);
      const projectDir = dotnetManifestProjectDir(f);
      recordProjectVersions(projectFile || projectDir, dlist);
      if (dlist?.length) {
        pkgList = pkgList.concat(dlist);
        if (projectFile) {
          rootsByProjectFile.set(
            projectFile,
            (rootsByProjectFile.get(projectFile) || []).concat(dlist),
          );
        } else {
          recordRoots(projectDir, dlist);
        }
      }
    }
  }
  if (paketLockFiles.length) {
    manifestFiles = manifestFiles.concat(paketLockFiles);
    // paket.lock parsing. mergeDependencies rebuilds the whole list it is
    // given, so the lists of every lock file are merged once after the loop.
    const paketDependencies = [];
    for (const f of paketLockFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      pkgData = readFileSync(f, { encoding: "utf-8" });
      const results = parsePaketLockData(pkgData, f);
      const dlist = results.pkgList;
      const deps = results.dependenciesList;
      if (dlist?.length) {
        pkgList = pkgList.concat(dlist);
      }
      for (const adep of deps || []) {
        paketDependencies.push(adep);
      }
    }
    if (paketDependencies.length) {
      dependencies = mergeDependencies(
        dependencies,
        paketDependencies,
        parentComponent,
      );
    }
  }
  const projectRefByDir = {};
  const projectRefByFile = new Map();
  // The bom-ref of each project by its lowercased name, or null when several
  // projects of the scan share the name
  const projectRefByName = new Map();
  let services = [];
  let dosaiTools = [];
  if (csProjFiles.length) {
    manifestFiles = manifestFiles.concat(csProjFiles);
    // Parsing csproj is quite error-prone. Some project files may not have
    // versions specified. Such a version comes from what this project restored,
    // then from central package management, and only then from a version the
    // whole scan agrees on.
    const agreedVersions = agreedNugetVersions(pkgList);
    let msbuildInstalled = false;
    // `dotnet msbuild` evaluates the project (loading Directory.Build.rsp,
    // Directory.Build.props/targets and build extensions), so it belongs to
    // the dependency-tooling surface disabled by --no-install-deps and the
    // pre-build lifecycle. Version labels it would resolve then fall back to
    // the static props/central-version resolution.
    if (isProjectToolingAllowed(options)) {
      const result = safeSpawnSync(DOTNET_CMD, ["msbuild", "--version"], {
        shell: isWin,
      });
      if (result.status === 0 && !result.error && result.stdout?.trim()) {
        msbuildInstalled = true;
      }
    }
    // `$(Name)` version labels resolve from the props files that can apply to
    // each project (beside and above it), read once for the whole scan.
    // msbuild evaluates only what they leave unresolved.
    const propsIndex = indexPropsProperties(propsFiles);
    // Imports that could not be followed, with the packages that have no version
    // in the projects they belong to
    const unfollowedImports = new Map();
    // Directory.Build.props and Directory.Packages.props can sit above the
    // directory being scanned, so they are resolved per project file by walking
    // up rather than from the props glob. The cache keeps a repository with many
    // projects from re-parsing the same file and from repeating a walk that
    // found nothing.
    // .csproj parsing
    for (const f of csProjFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const csProjData = readFileSync(f, { encoding: "utf-8" });
      const projectDir = dotnetManifestProjectDir(f);
      const projectFile = resolve(f);
      // A manifest named after the project is more precise than its directory's
      const ownOrShared = (byPath) =>
        byPath[projectFile]
          ? { ...byPath[projectDir], ...byPath[projectFile] }
          : byPath[projectDir] || {};
      const importedProperties = (name) =>
        getImportedProps(f, name, propsCache, path)?.properties;
      // Restore output and lock files already hold what MSBuild made of the
      // project, so only a project without them is evaluated here
      const evaluation =
        restoredProjects.has(projectFile) ||
        unattributedDirs.has(projectDir) ||
        lockProjectDirs.has(projectDir)
          ? undefined
          : evaluateDotnetProject(f, propsCache, path, csProjData);
      const retMap = parseCsProjData(
        csProjData,
        f,
        ownOrShared(projectVersions),
        msbuildInstalled,
        projectPropertyCandidates(f, propsIndex, {
          packagesProps: importedProperties("Directory.Packages.props"),
          buildProps: importedProperties("Directory.Build.props"),
        }),
        getCentralPackageVersions(f, propsCache, path),
        agreedVersions,
        ownOrShared(projectNames),
        restoredIdentities.get(projectFile) || undefined,
        evaluation,
      );
      if (retMap?.parentComponent?.purl) {
        projectRefByDir[projectDir] ??= retMap.parentComponent["bom-ref"];
        projectRefByFile.set(projectFile, retMap.parentComponent["bom-ref"]);
        const projectName = retMap.parentComponent.name.toLowerCase();
        projectRefByName.set(
          projectName,
          projectRefByName.has(projectName)
            ? null
            : retMap.parentComponent["bom-ref"],
        );
        // If there are multiple project files, track the parent components using nested components
        if (csProjFiles.length > 1) {
          if (!parentComponent.components) {
            parentComponent.components = [];
          }
          parentComponent.components.push(retMap.parentComponent);
        } else {
          // There is only one project file. Make it the parent.
          parentComponent = retMap.parentComponent;
        }
      }
      if (retMap?.pkgList?.length) {
        pkgList = pkgList.concat(retMap.pkgList);
      }
      if (retMap.dependencies?.length) {
        dependencies = mergeDependencies(
          dependencies,
          retMap.dependencies,
          parentComponent,
        );
      }
      if (retMap?.unversionedPackages?.length) {
        for (const entry of evaluation?.unfollowedImports || []) {
          const key = JSON.stringify([entry.file, entry.imported]);
          if (!unfollowedImports.has(key)) {
            unfollowedImports.set(key, { ...entry, packages: new Set() });
          }
          for (const name of retMap.unversionedPackages) {
            unfollowedImports.get(key).packages.add(name);
          }
        }
      }
      // Only a version that needed msbuild makes its skip a loss
      if (
        retMap?.unresolvedVersionLabels?.length &&
        !isProjectToolingAllowed(options)
      ) {
        reportProjectToolingSkipped(
          options,
          "dotnet.msbuild.tooling-disabled",
          "Skipping 'dotnet msbuild' property evaluation since dependency installation is disabled. Package versions that come from MSBuild properties no project or props file sets stay empty.",
          {
            ecosystem: "csharp",
            tool: "msbuild",
            impact: "versions",
            detail:
              "Dependency installation is disabled, so $(Property) version references that the project and props files do not set were not evaluated with msbuild.",
          },
        );
      }
    }
    for (const { file, imported, packages } of [
      ...unfollowedImports.values(),
    ].slice(0, MAX_REPORTED_IMPORTS)) {
      const text = `${relative(path, file)} imports ${imported}`;
      console.warn(
        `${escapeControlCharacters(text.slice(0, 400))}, which could not be read, so package versions may be missing. Packages without a version: ${packages.size}. Scan the directory that holds the imported file, or run dotnet restore before the scan.`,
      );
    }
  }
  // A lock file's or packages.config's direct dependencies belong to the
  // project in that directory; without a project file there, to the parent.
  const rootGroups = Object.entries(rootsByProjectDir).map(
    ([projectDir, roots]) => [projectRefByDir[projectDir], roots],
  );
  for (const [projectFile, rootList] of rootsByProjectFile) {
    rootGroups.push([
      projectRefByFile.get(projectFile),
      new Set(rootList.map((p) => p["bom-ref"]).filter(Boolean)),
    ]);
  }
  for (const [projectRef, roots] of rootGroups) {
    if (!roots.size) {
      continue;
    }
    if (projectRef && projectRef !== parentComponent?.["bom-ref"]) {
      dependencies = mergeDependencies(
        dependencies,
        [{ ref: projectRef, dependsOn: [...roots].sort() }],
        parentComponent,
      );
    } else {
      for (const ref of roots) {
        parentDependsOn.add(ref);
      }
    }
  }
  // A lock file names a referenced project in lowercase and without a version.
  // When the scan read that project, its own component stands for the entry.
  const projectRefOf = (ref) =>
    projectRefByName.get(lockedProjectRefs.get(ref)) || ref;
  if (lockedProjectRefs.size) {
    pkgList = pkgList.filter(
      (p) => projectRefOf(p["bom-ref"]) === p["bom-ref"],
    );
    dependencies = mergeDependencies(
      [],
      dependencies.map((dependency) => ({
        ...dependency,
        ref: projectRefOf(dependency.ref),
        dependsOn: dependency.dependsOn?.map(projectRefOf),
      })),
      parentComponent,
    );
    for (const ref of [...parentDependsOn]) {
      if (projectRefOf(ref) !== ref) {
        parentDependsOn.delete(ref);
        parentDependsOn.add(projectRefOf(ref));
      }
    }
  }
  // A scan of several projects is made of them, so the directory depends on
  // each, as a Gradle build does on its subprojects. Restore output also lists
  // every project it restored as a package; the parent and its projects are
  // already in the BOM, and a second component with the same bom-ref would
  // merge the two in every consumer.
  const projectRefs = new Set([parentComponent?.["bom-ref"]]);
  for (const project of parentComponent?.components || []) {
    parentDependsOn.add(project["bom-ref"]);
    projectRefs.add(project["bom-ref"]);
  }
  pkgList = pkgList.filter((p) => !projectRefs.has(p["bom-ref"]));
  if (pkgList.length) {
    pkgList = trimComponents(pkgList);
    // Perform deep analysis using dosai
    if (options.deep) {
      // resolve (not join) so a fully-qualified --deps-slices-file is used
      // as-is: join would append it to the scan path, which is never a valid
      // path on Windows and silently loses the .NET evidence elsewhere
      // (issue 4394). A relative value still resolves against the scan path.
      // Without --deps-slices-file the slice goes to a directory of this run:
      // a fixed name in the shared temp directory was reused by every later
      // scan, of any project, as if it were that project's evidence.
      let slicesFile = options.depsSlicesFile
        ? resolve(path, options.depsSlicesFile)
        : undefined;
      // The option has a default, which names a file in the scanned tree. One
      // that is there but links out of it, or is not a regular file, is not
      // the evidence of an earlier run.
      if (
        slicesFile &&
        safeExistsSync(slicesFile) &&
        !operatorNamedSliceFiles(options).includes("depsSlicesFile") &&
        !isScanFile(slicesFile, path)
      ) {
        slicesFile = undefined;
      }
      const slicesDir = slicesFile
        ? undefined
        : safeMkdtempSync(join(getTmpDir(), "cdxgen-dosai-"));
      slicesFile ??= join(slicesDir, "dosai.json");
      try {
        // A run that will run evinse (--evidence or --include-crypto, after
        // profiles are applied) keeps the report full: evinse reuses this
        // file as its usages slice and persists it as the native report.
        // Anything else needs only the sections cdxgen reads, so dosai
        // leaves the rest out (Metadata.OmittedSections names it).
        const willRunEvinse = runsEvidenceAnalysis(options);
        // Reuse an existing slice as-is, with two exceptions. A trimmed file
        // (an earlier --deep run left it behind) is regenerated full before
        // an evidence run uses it, so dosai still runs once per scan. A slice
        // older than the sources it describes is regenerated for every run:
        // it holds the occurrences of the sources as they were when it was
        // written, so reusing one keeps occurrences of call sites that no
        // longer exist (issue 4675).
        let reuseExisting = safeExistsSync(slicesFile);
        if (reuseExisting && willRunEvinse) {
          const omitted = dosaiReportFileOmittedSections(slicesFile);
          if (omitted.length) {
            if (DEBUG_MODE) {
              console.log(
                `The existing dosai methods slice "${slicesFile}" omits sections (${omitted.join(", ")}); regenerating the full report because this run performs evidence analysis.`,
              );
            }
            reuseExisting = false;
          }
        }
        if (
          reuseExisting &&
          !dosaiSlicesFileIsFresh(slicesFile, path, options)
        ) {
          if (DEBUG_MODE) {
            console.log(
              `The existing dosai methods slice "${slicesFile}" is older than the sources it describes; regenerating it.`,
            );
          }
          reuseExisting = false;
        }
        // Create the slices file if it doesn't exist
        if (!reuseExisting) {
          thoughtLog(
            "Alright, the next step is to invoke the dosai command to identify evidence of occurrences for various components.",
          );
          const sliceResult = createDosaiMethodsSlice(
            resolve(path),
            resolve(slicesFile),
            {
              ...options,
              dosaiRestoreOutputs: outsideDotnetRestoreOutputs(
                path,
                options,
                propsCache,
              ),
              dosaiMethodsSections: willRunEvinse
                ? undefined
                : dosaiMethodsSectionsArgument(),
            },
          );
          // A stopped run, or one the .NET host refused to start, has
          // already said why and what to change; the debug output would show
          // no other dosai error for it (issue 4438).
          if (!sliceResult && !dosaiFailureReported(resolve(slicesFile))) {
            // Visible without debug output: otherwise the components silently
            // lose the dependency-slice evidence while the scan still exits 0.
            // --evidence (which implies --deep) runs dosai again during evinse
            // and can still add occurrences, so this names only what is lost.
            // Debug output comes from the environment, not a CLI flag (issue
            // 4438).
            console.warn(
              "Slicing with dosai was unsuccessful, so the .NET components get no occurrence, reachability, or services evidence from the dependency slice. Re-run with CDXGEN_DEBUG_MODE=debug for the dosai errors.",
            );
          }
        } else if (DEBUG_MODE) {
          console.log(
            `Reusing the existing dosai methods slice "${slicesFile}", which is newer than the sources it describes. The slice is still not checked against the current --exclude patterns; delete the file to force a fresh run.`,
          );
        }
        pkgList = addEvidenceForDotnet(pkgList, slicesFile, {
          srcPath: resolve(path),
        });
        const methodsSlice = readDosaiMethodsReport(slicesFile, {
          sections: ["Metadata", "Services", "ApiEndpoints"],
        });
        // Provider-backed Services[] first so bom-refs, trust zones, and data
        // classifications survive; ApiEndpoints derivation fills in the rest.
        // The map is keyed by service ids taken from the report, so it has no
        // prototype.
        const servicesMap = collectDosaiServiceComponents(
          methodsSlice,
          Object.create(null),
        );
        collectDosaiServicesFromMethods(methodsSlice, servicesMap);
        services = normalizeDosaiServiceMap(servicesMap);
        dosaiTools = dosaiToolComponents(
          slicesFile,
          methodsSlice,
          getPluginToolComponents(["dosai"])[0],
        );
      } finally {
        if (slicesDir) {
          safeRmSync(slicesDir, { recursive: true, force: true });
        }
      }
    }
  }
  // Parent dependency tree. A single project file already contributed an
  // entry for the same parent, so the lock file roots are merged into it
  // rather than added as a second entry for the same ref.
  if (parentDependsOn.size && parentComponent?.["bom-ref"]) {
    dependencies = mergeDependencies(
      [
        {
          ref: parentComponent["bom-ref"],
          dependsOn: Array.from(parentDependsOn).sort(),
        },
      ],
      dependencies,
      parentComponent,
    );
  }
  if (shouldFetchLicense()) {
    const retMap = await getNugetMetadata(pkgList, dependencies);
    if (retMap.dependencies?.length) {
      dependencies = mergeDependencies(
        dependencies,
        retMap.dependencies,
        parentComponent,
      );
    }
    pkgList = trimComponents(pkgList);
  }
  return buildBomNSData(options, pkgList, "nuget", {
    src: path,
    filename: manifestFiles.join(", "),
    dependencies,
    parentComponent,
    services,
    tools: dosaiTools,
  });
}

/**
 * A file's path relative to the scan root, with forward slashes. A path
 * outside the root (a scan root that is a single file, say) falls back to the
 * file name.
 *
 * @param {string} file absolute or root-relative path
 * @param {string} scanRoot resolved scan root
 * @returns {string} relative location
 */
export function scanRelativeLocation(file, scanRoot) {
  // A scan of the filesystem root (`cdxgen /`) keeps the absolute path, the
  // form a host trust store is reported in, rather than `etc/ssl/...`.
  if (scanRoot === parse(scanRoot).root) {
    return resolve(file).split(sep).join("/");
  }
  const relativePath = relative(scanRoot, resolve(file));
  if (
    !relativePath ||
    relativePath.startsWith("..") ||
    isAbsolute(relativePath)
  ) {
    return basename(file);
  }
  return relativePath.split(sep).join("/");
}

// The package managers whose key directories name what a key signs.
const PACKAGE_TRUST_DOMAINS = new Set(
  PACKAGE_KEY_LOCATIONS.map(({ domain }) => domain),
);

// A public key read from the key directory of a package manager states that
// trust domain, as it does in a root filesystem scan.
function markPackageKeyTrustDomain(components) {
  for (const component of components) {
    if (
      component.cryptoProperties?.relatedCryptoMaterialProperties?.type !==
        "public-key" ||
      component.properties?.some(
        (property) => property.name === "cdx:crypto:trustDomain",
      )
    ) {
      continue;
    }
    const domain = (component.evidence?.occurrences || [])
      .map((occurrence) => systemTrustDomainForPath(occurrence.location))
      .find((value) => PACKAGE_TRUST_DOMAINS.has(value));
    if (domain) {
      component.properties = [
        ...(component.properties || []),
        { name: "cdx:crypto:trustDomain", value: domain },
      ];
    }
  }
}

// The scan-relative locations a crypto component was found at: the
// internal:SrcFile property the producers write, rebased onto the scan root,
// and the evidence occurrences, which are scan-relative for every producer.
function cryptoComponentLocations(component, scanRoot) {
  const locations = new Set();
  for (const property of component.properties || []) {
    if (
      property?.name === "internal:SrcFile" &&
      typeof property.value === "string" &&
      property.value
    ) {
      // Producers write internal:SrcFile relative to the working directory
      // or to the scan root. A value that resolves inside the scan root is
      // rebased onto it, so a segment of the scan path itself never reads as
      // part of the location.
      const rebased = relative(scanRoot, resolve(property.value));
      const location =
        rebased && !rebased.startsWith("..") && !isAbsolute(rebased)
          ? rebased
          : isAbsolute(property.value)
            ? undefined
            : property.value;
      if (location) {
        locations.add(location.replaceAll("\\", "/"));
      }
    }
    // An algorithm that a configuration file names has no occurrence.
    if (property?.name === "cdx:crypto:sourceLocation") {
      locations.add(
        parseSourceLocation(property.value).file.replaceAll("\\", "/"),
      );
    }
  }
  for (const occurrence of component.evidence?.occurrences || []) {
    if (typeof occurrence?.location === "string" && occurrence.location) {
      locations.add(occurrence.location);
    }
  }
  return [...locations];
}

/**
 * Mark the crypto components whose every recorded location sits in a test
 * directory with the test scope, so a consumer reads them as what the tests
 * exercise rather than what the shipped code runs. Components
 * the source analysis already marked keep their property; a component with
 * no location at all is left alone, because nothing decides its scope.
 *
 * @param {Object[]} components Crypto components of one scan, changed in place
 * @param {string} scanRoot Resolved scan root
 * @returns {void}
 */
function markCryptoTestScope(components, scanRoot) {
  for (const component of components) {
    if (component.type !== "cryptographic-asset" || !component["bom-ref"]) {
      continue;
    }
    if (
      (component.properties || []).some(
        (property) => property?.name === "cdx:crypto:testOnly",
      )
    ) {
      continue;
    }
    const locations = cryptoComponentLocations(component, scanRoot);
    if (!locations.length) {
      continue;
    }
    if (locations.every((location) => isTestScopePath(location))) {
      component.properties ||= [];
      component.properties.push({ name: "cdx:crypto:testOnly", value: "true" });
    }
  }
}

/**
 * Give every crypto component found inside an installed library a `provides`
 * row for the purl of the package that owns the file, the way the source
 * scan attributes its uses. The mapping runs only when the
 * package.json of the node_modules package names it, so a guess never
 * attributes; below CycloneDX 1.6, where `provides` does not exist, no row
 * is built at all.
 *
 * @param {Object[]} components Crypto components of one scan
 * @param {string} scanRoot Resolved scan root
 * @param {Object} options Parse options from the cli
 * @returns {Object[]} Dependency entries keyed by the owning package purl
 */
function attributeCryptoMaterialToLibraries(components, scanRoot, options) {
  if ((options.specVersion || DEFAULT_CDX_SPEC_VERSION) < 1.6) {
    return [];
  }
  const providesByPurl = new Map();
  const purlCache = new Map();
  for (const component of components) {
    if (component.type !== "cryptographic-asset" || !component["bom-ref"]) {
      continue;
    }
    for (const location of cryptoComponentLocations(component, scanRoot)) {
      const purl = nodeModulesPurlForFile(scanRoot, location, purlCache);
      if (!purl) {
        continue;
      }
      const refs = providesByPurl.get(purl) || new Set();
      refs.add(component["bom-ref"]);
      providesByPurl.set(purl, refs);
    }
  }
  return [...providesByPurl]
    .map(([purl, refs]) => ({
      ref: purl,
      provides: [...refs].sort((left, right) => compareCodeUnits(left, right)),
    }))
    .sort((left, right) => compareCodeUnits(left.ref, right.ref));
}

/**
 * Function to create bom object for cryptographic certificate files
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export async function createCryptoCertsBom(path, options) {
  if (!isCycloneDxComponentTypeEnabled("cryptographic-asset", options)) {
    return {
      bomJson: {
        components: [],
      },
      metadataProperties: [],
    };
  }
  const collector = new CertificateCollector();
  const pkgList = [];
  // Findings that matched no crypto entry carry on the project component
  // through the metadata properties.
  const metadataProperties = [];
  // In rootfs/container mode the scan path sits inside the extracted tree;
  // locations are recorded relative to that tree so they merge with the
  // trustinspector rootfs producer (G18).
  // The exploded tree may be handed over as a relative path (`cdxgen r -t
  // rootfs`); the roots are resolved once here, so every location, ref and
  // trustinspector call derives from the same absolute root and a relative
  // scan argument produces the BOM the absolute one produces.
  const locationRoot = options.allLayersExplodedDir
    ? resolve(options.allLayersExplodedDir)
    : undefined;
  // The scan path is resolved first: `cdxgen .` hands over a relative path
  // while getAllFiles returns absolute files, and a relative root would not
  // be stripped from them.
  const scanRoot = resolve(path);
  // Outside rootfs mode every occurrence is relative to the scanned path
  // (`keys.js`, `certs/root.crt`), the form the source analysis already
  // uses, so a certificate, a key file and a source call that share an
  // algorithm identity list their locations in one form and no host path
  // reaches the BOM. In rootfs mode the in-image path (`/etc/ssl/x.crt`)
  // is kept.
  const relativeLocation = (file) =>
    locationRoot
      ? containerRelativePath(file, locationRoot) || file
      : scanRelativeLocation(file, scanRoot);
  // Bom-refs never carry host paths, and one BOM carries one location
  // form: outside rootfs mode the scan-relative form every other producer
  // records, in rootfs mode the in-image absolute path. A path the
  // trustinspector report names is normalised the same way a path the Node
  // reader found is.
  const refLocation = relativeLocation;
  const certFiles = [
    ...new Set([
      ...getAllFiles(
        path,
        `${
          options.multiProject ? "**/" : ""
        }*.{p12,jks,jceks,bks,keystore,key,pem,cer,crt,der,p7b,p7c,pfx,truststore,gpg,pub,asc}`,
        options,
      ),
      // Java truststores carry no extension; match them by exact name.
      ...getAllFiles(
        path,
        `${options.multiProject ? "**/" : ""}{cacerts,jssecacerts}`,
        options,
      ),
      // SSH key files have no extension either; the places ssh and sshd read
      // them from are the .ssh directories of the users and etc/ssh, and the
      // private host keys and user keys there are found by content.
      ...getAllFiles(path, "**/.ssh/*", {
        ...options,
        includeDot: true,
      }),
      ...getAllFiles(path, "**/etc/ssh/*", options),
      // The host keys clients trust, wherever a project or image keeps them.
      ...getAllFiles(
        path,
        "**/{known_hosts,known_hosts2,ssh_known_hosts,ssh_known_hosts2}",
        { ...options, includeDot: true },
      ),
      // The extensionless package-signing keys of rpm.
      ...getAllFiles(path, "**/RPM-GPG-KEY-*", options),
    ]),
  ].sort();
  // The content-based sweep: every file whose first bytes name
  // key material is classified however it is named, so a private key without
  // an extension and an OpenPGP key in an unlisted format are found too. The
  // walk shares the ignores of every other pass (node_modules and the
  // version-control directories stay out) and enters the dot directories.
  const contentCandidates = getAllFiles(path, "**/*", {
    ...options,
    includeDot: true,
  });
  // The files the SSH configurations name as revoked-key files join the named
  // candidates, so they are read whatever they are called.
  const revokedKeyPaths = new Set();
  for (const config of getAllFiles(path, SSH_CONFIG_GLOB, {
    ...options,
    includeDot: true,
  })) {
    if (
      statSync(config, { throwIfNoEntry: false })?.size > MAX_CRYPTO_FILE_BYTES
    ) {
      continue;
    }
    try {
      for (const named of configuredRevokedKeyPaths(
        readFileSync(config, "utf-8"),
      )) {
        revokedKeyPaths.add(named);
      }
    } catch {
      // An unreadable configuration names nothing.
    }
  }
  certFiles.push(
    ...contentCandidates.filter(
      (file) =>
        !certFiles.includes(file) &&
        isRevokedKeyFile(relativeLocation(file), revokedKeyPaths),
    ),
  );
  // A DER container found by its content, such as a PKCS#12 store without an
  // extension, goes to the plugin too: the Node reader cannot open it.
  const namedCandidates = new Set(certFiles);
  const sweepCandidates = contentCandidates.filter(
    (file) => !namedCandidates.has(file),
  );
  const derCandidates = sweepCandidates.filter((file) => {
    const head = readKeyMaterialHead(file, KEY_MATERIAL_HEAD_BYTES);
    return head?.[0] === 0x30 && looksLikeKeyMaterial(head);
  });
  // Newlines would corrupt the plugin's stdin file list, and oversized
  // files are capped in the fallback; the plugin list gets the same caps.
  const pluginCandidateFiles = [...certFiles, ...derCandidates].filter(
    (file) =>
      !/[\r\n]/.test(file) &&
      statSync(file, { throwIfNoEntry: false })?.size <= MAX_CRYPTO_FILE_BYTES,
  );
  const pluginReport = runTrustInspectorCertsMode(
    pluginCandidateFiles,
    locationRoot,
  );
  const pluginMaterials = pluginReport?.materials;
  // One place corrects a trust-domain label the plugin derived from a path
  // the scanned tree does not confirm: the collector, the keystore and
  // private-key components and the occurrence sourceTypes below all read
  // the corrected materials.
  confirmPluginTrustDomains(pluginMaterials);
  // Keystore components (from either reader) and where they live, linked to
  // the certificates read from that location once those are built.
  const keystoreComponents = [];
  // The private-key components the plugin built, by location, so the
  // algorithm facts the DER walk reads here can name what the plugin
  // deliberately reports without key material.
  const pluginPrivateKeyComponents = new Map();
  const pluginKeystoreComponents = new Map();
  const pluginByLocation = new Map();
  const pluginAt = (location) => {
    let entry = pluginByLocation.get(location);
    if (!entry) {
      entry = { certificates: new Set(), keystore: false, privateKey: false };
      pluginByLocation.set(location, entry);
    }
    return entry;
  };
  const fallbackRecords = [];
  const verifyBudget = createVerifyBudget();
  if (pluginMaterials) {
    collector.addTrustInspectorMaterials(
      pluginMaterials,
      locationRoot ? undefined : { mapLocation: relativeLocation },
    );
    for (const material of pluginMaterials) {
      const locations = (
        Array.isArray(material?.paths) && material.paths.length
          ? material.paths
          : [material?.path]
      ).filter((entry) => typeof entry === "string" && entry);
      if (!locations.length) {
        continue;
      }
      if (material.kind === "certificate") {
        for (const entry of locations) {
          pluginAt(relativeLocation(entry)).certificates.add(
            material.certSha256,
          );
        }
        continue;
      }
      const location = locations[0];
      if (material.kind === "keystore") {
        const component = sourceKeystoreComponent(
          {
            format: material.format,
            sourceType: material.sourceType,
            state: keystoreStateOfMaterial(material),
            privateKeyEntries: material.privateKeyEntries,
            secretKeyEntries: material.secretKeyEntries,
            secretKeyAlgorithm: material.secretKeyAlgorithm,
            secretKeySize: material.secretKeySize,
            keyPairings: material.keyPairings,
          },
          refLocation(location),
        );
        pkgList.push(component);
        keystoreComponents.push({
          component,
          location: relativeLocation(location),
        });
        pluginKeystoreComponents.set(refLocation(location), component);
        pluginAt(relativeLocation(location)).keystore = true;
      } else if (material.kind === "private-key") {
        // The plugin reports one private-key material per key in a file.
        // The file's first key is the plugin component; the Node reader
        // below adds each further key of a PEM bundle as its own component.
        if (pluginPrivateKeyComponents.has(refLocation(location))) {
          continue;
        }
        const component = sourcePrivateKeyComponent(
          material,
          refLocation(location),
        );
        pkgList.push(component);
        pluginPrivateKeyComponents.set(refLocation(location), component);
        pluginAt(relativeLocation(location)).privateKey = true;
      }
    }
  }
  // Files the plugin was not given (names with line breaks, oversized
  // files) are read here, and so is every file it was given: a certificate
  // the plugin does not list for a file (a plugin that refuses what the Node
  // reader reads, or an older one) is added from here, and the plugin's own
  // certificates are not counted twice because the collector keys on the
  // certificate hash. The plugin's keystore and private-key components are
  // kept; the Node ones are built only where it reported none.
  const pluginFiles = new Set(pluginMaterials ? pluginCandidateFiles : []);
  const addedFromNode = [];
  const unreadFiles = [];
  // The sweep candidates are the files the name globs did not list; they are
  // read only when their head names key material.
  // One OpenPGP component per key id, whatever file or file format the key
  // was read from.
  const openPgpByRef = new Map();
  for (const f of [...certFiles, ...sweepCandidates]) {
    let bytes;
    try {
      const stats = statSync(f);
      if (stats.size > MAX_CRYPTO_FILE_BYTES) {
        continue;
      }
      const namedCandidate = namedCandidates.has(f);
      if (!namedCandidate) {
        const head = readKeyMaterialHead(f, KEY_MATERIAL_HEAD_BYTES);
        if (!looksLikeKeyMaterial(head)) {
          continue;
        }
      }
      bytes = readFileSync(f);
    } catch {
      continue;
    }
    const location = relativeLocation(f);
    const classification = classifyCryptoFile(bytes);
    const known = pluginFiles.has(f)
      ? pluginByLocation.get(location)
      : undefined;
    const sourceType = deriveCryptoSourceType(f);
    let produced = false;
    if (classification.entries?.length) {
      const records = recordsFromEntries(classification.entries, {
        verifyBudget,
        location,
        sourceType,
        fileBase: basename(f),
        fileExtension: extname(f).replace(/^\./, "") || undefined,
      });
      for (const record of records) {
        // A malformed CERTIFICATE block beside a readable private key is
        // noise, not a certificate: it merges by content hash across
        // files and invents an unreadable-cert component named for the
        // wrong file (#4964). A lone unreadable certificate still records.
        if (record.readable === false && classification.privateKey) {
          continue;
        }
        produced = true;
        if (known?.certificates.has(record.certSha256)) {
          continue;
        }
        if (known) {
          addedFromNode.push(`${record.name} in ${location}`);
        }
        fallbackRecords.push(record);
      }
    }
    const privateKeyClass =
      classification.kind === "private-key"
        ? classification
        : classification.privateKey;
    if (privateKeyClass) {
      produced = true;
      // The key the file holds names its algorithm, and the component links
      // to it the way a public key and a certificate link to theirs. A
      // cert+key bundle reaches here through classification.privateKey
      // (#4964), so the plugin's private key gains the size and algorithm
      // facts the certificate-only classification used to drop.
      const identity = privateKeyFileIdentity(privateKeyClass);
      if (identity) {
        collector.addPrivateKeyIdentity(identity, location);
      }
      // A PEM bundle may hold several keys. The first is the file's key, as
      // before; each further key is its own component, told apart by its
      // position in the file.
      (classification.privateKeys || []).slice(1).forEach((keyFacts, i) => {
        const extraIdentity = privateKeyFileIdentity(keyFacts);
        if (extraIdentity) {
          collector.addPrivateKeyIdentity(extraIdentity, location);
        }
        const extra = sourcePrivateKeyComponent(
          keyFacts,
          refLocation(f),
          extraIdentity,
        );
        extra["bom-ref"] = `${extra["bom-ref"]}#${i + 2}`;
        pkgList.push(extra);
      });
      if (!known?.privateKey) {
        pkgList.push(
          sourcePrivateKeyComponent(privateKeyClass, refLocation(f), identity),
        );
      } else {
        // The plugin reported the private key without key material; the
        // facts the DER or container walk read here go on the plugin's own
        // component.
        attachPrivateKeyFacts(
          pluginPrivateKeyComponents.get(refLocation(f)),
          privateKeyClass,
          identity,
        );
      }
    } else if (classification.kind === "gpg") {
      produced = true;
      // The key id and fingerprint name a component, so the binary and the
      // armoured copy of one key are one component with both paths.
      for (const {
        component: gpgComponent,
        identity: gpgIdentity,
      } of openPgpKeyComponents(bytes, {
        location,
        sourceType,
        trustDomain: systemTrustDomainForPath(f),
      })) {
        if (gpgIdentity) {
          collector.addAlgorithmIdentity(gpgIdentity, location);
        }
        const existingGpg = openPgpByRef.get(gpgComponent["bom-ref"]);
        if (existingGpg) {
          mergeCryptoComponentInto(existingGpg, gpgComponent);
        } else {
          openPgpByRef.set(gpgComponent["bom-ref"], gpgComponent);
          pkgList.push(gpgComponent);
        }
      }
    } else if (
      classification.kind === "public-key" &&
      !classification.publicKeys?.length
    ) {
      // A PEM PUBLIC KEY block that does not parse as a key stays a file
      // level component.
      produced = true;
      pkgList.push(
        await sourceUnparsedPublicKeyComponent(f, location, options),
      );
    } else if (classification.kind === "keystore") {
      produced = true;
      if (known?.keystore) {
        // The plugin reported the store; the Node reader may know the
        // entries a JKS pairs by alias, which the report does not carry.
        attachKeystoreEntryFacts(
          pluginKeystoreComponents.get(refLocation(f)),
          classification,
        );
      }
      if (!known?.keystore) {
        let { state, privateKeyEntries } = keystoreReadability(classification);
        // The Node reader cannot open a PKCS#12 file; certificates the
        // plugin listed for it mean the plugin read it completely.
        if (classification.format === "PKCS12" && known?.certificates.size) {
          state = undefined;
        }
        const component = sourceKeystoreComponent(
          {
            format: classification.format,
            sourceType,
            state,
            privateKeyEntries,
            secretKeyEntries: classification.secretKeyEntries,
            keyPairings: classification.keyPairings,
          },
          refLocation(f),
        );
        pkgList.push(component);
        keystoreComponents.push({ component, location });
      }
    }
    if (classification.publicKeys?.length) {
      const keyRecords = publicKeyRecordsFromEntries(
        classification.publicKeys,
        {
          location,
          sourceType,
          revoked: isRevokedKeyFile(location, revokedKeyPaths),
        },
      );
      for (const keyRecord of keyRecords) {
        produced = true;
        collector.addPublicKey(keyRecord);
      }
    }
    if (!produced && !known?.certificates.size && namedCandidates.has(f)) {
      unreadFiles.push(location);
    }
  }
  if (DEBUG_MODE) {
    for (const warning of pluginReport?.warnings || []) {
      console.log(`trustinspector: ${escapeControlCharacters(warning)}`);
    }
    for (const location of unreadFiles) {
      console.log(`No certificate material read from ${location}`);
    }
  }
  if (addedFromNode.length) {
    thoughtLog(
      `The Node reader added ${addedFromNode.length} certificate(s) the trustinspector plugin did not report: ${addedFromNode.slice(0, 5).join(", ")}${addedFromNode.length > 5 ? ", ..." : ""}`,
    );
  }
  if (unreadFiles.length) {
    thoughtLog(
      `${unreadFiles.length} candidate certificate file(s) gave no certificate or key material from either reader.`,
    );
  }
  // Kubernetes TLS secrets and Android SPKI pins are cdxgen-side producers:
  // the plugin has no YAML or Android-config parser.
  // Manifests are taken from the files of the sweep, so those in dot
  // directories are read too.
  const oversizedManifests = [];
  for (const file of contentCandidates) {
    let bytes;
    try {
      if (!isKubernetesManifestFile(file)) {
        continue;
      }
      const stats = statSync(file);
      if (!stats.isFile()) {
        continue;
      }
      if (stats.size > MAX_CRYPTO_FILE_BYTES) {
        oversizedManifests.push(relativeLocation(file));
        continue;
      }
      bytes = readFileSync(file);
    } catch {
      continue;
    }
    for (const record of kubernetesTlsSecretRecordsFromBytes(bytes, {
      file: relativeLocation(file),
    })) {
      fallbackRecords.push(record);
    }
  }
  if (DEBUG_MODE) {
    for (const location of oversizedManifests) {
      console.log(
        `Manifest too large to read for TLS secrets: ${escapeControlCharacters(location)}`,
      );
    }
  }
  if (oversizedManifests.length) {
    thoughtLog(
      `${oversizedManifests.length} YAML or JSON manifest(s) over ${MAX_CRYPTO_FILE_BYTES} bytes were not read for Kubernetes TLS secrets.`,
    );
  }
  const androidXmlFiles = getAllFiles(path, "**/res/xml/*.xml", options);
  for (const xmlFile of androidXmlFiles) {
    let xmlText;
    try {
      const stats = statSync(xmlFile, { throwIfNoEntry: false });
      if (!stats || stats.size > MAX_CRYPTO_FILE_BYTES) {
        continue;
      }
      xmlText = readFileSync(xmlFile, "utf-8");
    } catch {
      continue;
    }
    if (!xmlText.includes("<network-security-config")) {
      continue;
    }
    for (const pin of androidNetworkSecurityConfigPins(xmlText, {
      file: relativeLocation(xmlFile),
    })) {
      collector.addPin(pin);
    }
  }
  // TLS key-exchange group settings from server and library configuration:
  // nginx ssl_ecdh_curve, Apache SSLOpenSSLConfCmd Groups/Curves, the
  // openssl.cnf system_default chain and java.security's jdk.tls.namedGroups.
  // One component per file with an explicit setting; a value that means "the
  // library default" is not an explicit setting.
  // The files live under etc/ and the JDK tree, never at the top of a
  // project or image, so the search always recurses; the patterns name only
  // the files tlsGroupConfigSource accepts.
  const tlsConfigFiles = [
    ...new Set([
      ...getAllFiles(
        path,
        "**/{nginx.conf,httpd.conf,apache2.conf,openssl.cnf,java.security,sshd_config,ssh_config,ipsec.conf,swanctl.conf}",
        options,
      ),
      ...getAllFiles(path, "**/{nginx,apache2,httpd}/**/*.conf", options),
      ...getAllFiles(
        path,
        "**/ssh/{sshd_config.d,ssh_config.d}/**/*.conf",
        options,
      ),
      ...getAllFiles(path, "**/swanctl/conf.d/*.conf", options),
    ]),
  ];
  const knownComponentRefs = new Set(
    pkgList.map((component) => component["bom-ref"]).filter(Boolean),
  );
  // The configuration, infrastructure and Sigstore readers below can name
  // the same algorithm or certificate from several files. A repeat merges
  // into the component already listed: its occurrences are unioned, and
  // every value of the properties that carry one value per file or per
  // signed artifact is kept.
  const cryptoComponentsByRef = new Map(
    pkgList
      .filter((component) => component?.type === "cryptographic-asset")
      .map((component) => [component["bom-ref"], component]),
  );
  const addReaderCryptoComponent = (component) => {
    const ref = component?.["bom-ref"];
    if (!ref) {
      return;
    }
    const existing = cryptoComponentsByRef.get(ref);
    if (existing && component.type === "cryptographic-asset") {
      mergeCryptoComponentInto(existing, component);
      return;
    }
    if (knownComponentRefs.has(ref)) {
      return;
    }
    knownComponentRefs.add(ref);
    if (component.type === "cryptographic-asset") {
      cryptoComponentsByRef.set(ref, component);
    }
    pkgList.push(component);
  };
  // An OpenSSH configuration reads its drop-in files through Include; the
  // top-level files go first so a drop-in they read is not reported again as
  // a configuration of its own.
  const isSshDropIn = (file) => /[\\/]ssh_?config\.d[\\/]/.test(file);
  const sshIncluded = new Set();
  const canonicalPath = (file) => {
    try {
      return realpathSync(file);
    } catch {
      return resolve(file);
    }
  };
  for (const tlsConfigFile of [
    ...tlsConfigFiles.filter((file) => !isSshDropIn(file)),
    ...tlsConfigFiles.filter(isSshDropIn),
  ]) {
    const source = tlsGroupConfigSource(tlsConfigFile);
    if (!source) {
      continue;
    }
    if (source === "openssh" && sshIncluded.has(canonicalPath(tlsConfigFile))) {
      continue;
    }
    let stats;
    let text;
    try {
      stats = statSync(tlsConfigFile);
      if (stats.size > MAX_CRYPTO_FILE_BYTES) {
        continue;
      }
      text = readFileSync(tlsConfigFile, "utf-8");
    } catch {
      continue;
    }
    const readInclude = locationRoot
      ? (includePath) => readTlsConfigInclude(locationRoot, includePath)
      : undefined;
    const parsed = parseTlsGroupSettings(source, text, { readInclude });
    const protocolParsed = parseProtocolConfigSettings(source, text, {
      readInclude,
      readOpensshInclude:
        source === "openssh"
          ? createOpensshIncludeReader({
              root: locationRoot ?? scanRoot,
              rootfs: Boolean(locationRoot),
              configFile: tlsConfigFile,
            })
          : undefined,
    });
    for (const included of protocolParsed?.includedFiles ?? []) {
      sshIncluded.add(canonicalPath(included));
    }
    if (parsed || protocolParsed) {
      for (const candidate of [parsed, protocolParsed]) {
        if (candidate?.includedFrom) {
          candidate.includedFrom = relativeLocation(candidate.includedFrom);
        }
      }
      const location = refLocation(tlsConfigFile);
      if (protocolParsed?.protocolType === "tls" || !protocolParsed) {
        pkgList.push(
          tlsGroupConfigComponent(source, location, {
            ...protocolParsed,
            ...parsed,
            line: parsed?.line ?? protocolParsed?.line,
            includedFrom: parsed?.includedFrom ?? protocolParsed?.includedFrom,
          }),
        );
      } else {
        pkgList.push(protocolConfigComponent(source, location, protocolParsed));
      }
      // The algorithms the configured suites, SSH lists and IPsec proposals
      // name, deduped against what the source and certificate scans found.
      for (const constituent of [
        ...tlsGroupAlgorithmComponents(
          source,
          location,
          parsed?.groups,
          parsed?.line,
        ),
        ...protocolConfigAlgorithmComponents(source, location, protocolParsed),
        ...sessionTicketKeyComponents(location, protocolParsed),
      ]) {
        addReaderCryptoComponent(constituent);
      }
    }
  }
  // Client transport settings (#5005): Kafka security.protocol, Postgres
  // sslmode, MySQL ssl-mode, MongoDB tls=, Redis/AMQP URIs in Spring
  // properties/YAML, .env examples and Helm values. Cleartext east-west
  // traffic is the finding; the configured value itself is never copied
  // (a DSN carries credentials). The transport and infrastructure walks
  // below share one read budget: a hostile tree of thousands of YAML
  // files must not turn a CBOM scan into unbounded IO (review M6).
  const configReadBudget = { files: 0, bytes: 0 };
  const withinConfigBudget = (size) => {
    if (
      configReadBudget.files >= 512 ||
      configReadBudget.bytes + size > 64 * 1024 * 1024
    ) {
      thoughtLog(
        "Skipping remaining configuration files: transport/infra read budget exhausted.",
      );
      return false;
    }
    configReadBudget.files += 1;
    configReadBudget.bytes += size;
    return true;
  };
  const transportConfigFiles = [
    ...new Set([
      ...getAllFiles(
        path,
        "**/{application.properties,application.yml,application.yaml,.env.example,.env.sample,values.yaml}",
        options,
      ),
    ]),
  ];
  for (const transportFile of transportConfigFiles) {
    const base = transportFile.split(/[\\/]/).pop() || "";
    const format = base.endsWith(".properties")
      ? "properties"
      : base.startsWith(".env")
        ? "env"
        : "yaml";
    let text;
    try {
      const size = statSync(transportFile).size;
      if (size > MAX_CRYPTO_FILE_BYTES || !withinConfigBudget(size)) {
        continue;
      }
      text = readFileSync(transportFile, "utf-8");
      if (text.length > MAX_CRYPTO_FILE_BYTES) {
        continue;
      }
    } catch {
      continue;
    }
    const findings = parseTransportSettings(format, text);
    if (findings.length) {
      pkgList.push(
        ...transportConfigComponents(
          format,
          refLocation(transportFile),
          findings,
        ),
      );
    }
  }
  // Infrastructure cryptography (#4966): Terraform key/TLS resources,
  // Kubernetes/Envoy/Istio YAML settings, HAProxy binds, OpenVPN and
  // WireGuard configs. Values that are keys are never copied.
  const infraConfigFiles = [
    ...new Set([
      ...getAllFiles(path, "**/*.tf", options),
      ...getAllFiles(path, "**/*.{yaml,yml}", options),
      ...getAllFiles(path, "**/*.ovpn", options),
      ...getAllFiles(path, "**/wireguard/**/*.conf", options),
      ...getAllFiles(path, "**/haproxy/**/*.cfg", options),
      // HAProxy's own file name, wherever the project keeps it.
      ...getAllFiles(path, "**/haproxy*.cfg", options),
      ...getAllFiles(path, "**/{haproxy,openvpn}/**/*.{conf,cfg}", options),
    ]),
  ];
  for (const infraFile of infraConfigFiles) {
    const base = infraFile.split(/[\\/]/).pop() || "";
    const lowerPath = infraFile.toLowerCase();
    const isHaproxyName = /^haproxy[^/]*\.cfg$/i.test(base);
    // Dispatch by extension first, then by well-known directory: an
    // unknown .conf is not HAProxy by fallback, and a YAML file under a
    // wireguard-named directory is still YAML (review M5).
    const format = base.endsWith(".tf")
      ? "terraform"
      : base.endsWith(".ovpn")
        ? "openvpn"
        : base.endsWith(".yaml") || base.endsWith(".yml")
          ? "yaml"
          : lowerPath.includes("wireguard") && base.endsWith(".conf")
            ? "wireguard"
            : lowerPath.includes("openvpn") &&
                (base.endsWith(".conf") || base.endsWith(".cfg"))
              ? "openvpn"
              : isHaproxyName ||
                  (lowerPath.includes("haproxy") &&
                    (base.endsWith(".cfg") || base.endsWith(".conf")))
                ? "haproxy"
                : undefined;
    if (!format) {
      continue;
    }
    let text;
    try {
      const size = statSync(infraFile).size;
      if (size > MAX_CRYPTO_FILE_BYTES || !withinConfigBudget(size)) {
        continue;
      }
      text = readFileSync(infraFile, "utf-8");
      if (text.length > MAX_CRYPTO_FILE_BYTES) {
        continue;
      }
    } catch {
      continue;
    }
    let infraComponents = [];
    try {
      infraComponents = infraCryptoComponents(
        format,
        refLocation(infraFile),
        text,
      );
    } catch {
      continue;
    }
    for (const component of infraComponents) {
      addReaderCryptoComponent(component);
    }
  }
  // Sigstore bundles (#4965): signing certificate and signature scheme
  // per bundle.
  for (const sigstoreFile of getAllFiles(path, "**/*.sigstore.json", options)) {
    let text;
    try {
      if (statSync(sigstoreFile).size > MAX_CRYPTO_FILE_BYTES) {
        continue;
      }
      text = readFileSync(sigstoreFile, "utf-8");
    } catch {
      continue;
    }
    let sigstoreComponents = [];
    try {
      sigstoreComponents = sigstoreBundleComponents(
        text,
        refLocation(sigstoreFile),
      );
    } catch {
      continue;
    }
    for (const component of sigstoreComponents) {
      addReaderCryptoComponent(component);
    }
  }
  if (fallbackRecords.length) {
    linkFallbackIssuers(fallbackRecords, verifyBudget);
    collector.addRecords(fallbackRecords);
  }
  const {
    components: certificateComponents,
    dependencies: certificateDependencies,
  } = collector.build();
  // Every keystore component, whichever reader built it, depends on the
  // certificates read from its location (the plugin's partial and unreadable
  // stores included).
  if (keystoreComponents.length) {
    const certRefsByLocation = certificateRefsByLocation(certificateComponents);
    for (const { component, location } of keystoreComponents) {
      const held = certRefsByLocation.get(location) || [];
      if (held.length) {
        certificateDependencies.push({
          ref: component["bom-ref"],
          dependsOn: held,
        });
      }
    }
  }
  pkgList.push(...certificateComponents);
  const {
    components: sourceCryptoComponents,
    dependencies: sourceCryptoDependencies,
    skippedAlgorithms: sourceCryptoSkippedAlgorithms = [],
  } = await collectSourceCryptoComponents(path, options);
  if (sourceCryptoComponents.length) {
    pkgList.push(...sourceCryptoComponents);
  }
  // The apt and yum repository sources of the tree are inventoried the way
  // rootfs mode inventories them, and a source that names a key file it is
  // verified by depends on the key the scan read from that file.
  const keyRefsByPath = new Map();
  for (const component of pkgList) {
    // Only key material is a verification key: an algorithm component may
    // name the same location and must not steal the edge.
    if (
      component.type !== "cryptographic-asset" ||
      component.cryptoProperties?.assetType !== "related-crypto-material"
    ) {
      continue;
    }
    // Every location the component was read from names it: a key installed
    // in two trust domains verifies repositories of both.
    const locations = new Set([
      ...(component.evidence?.occurrences || []).map((o) => o.location),
      ...[
        (component.properties || []).find(
          (property) => property.name === "internal:SrcFile",
        )?.value,
      ].filter(Boolean),
    ]);
    for (const location of locations) {
      const path = containerRelativePath(location, scanRoot);
      if (
        component.cryptoProperties.relatedCryptoMaterialProperties?.type ===
          "private-key" ||
        component.properties?.some(
          (property) => property.name === "cdx:crypto:primaryKeyId",
        )
      ) {
        continue;
      }
      if (!keyRefsByPath.has(path)) {
        keyRefsByPath.set(path, new Set());
      }
      keyRefsByPath.get(path).add(component["bom-ref"]);
    }
  }
  const repositoryInventory = collectRepositoryKeyDependencies(
    path,
    keyRefsByPath,
  );
  if (repositoryInventory.components.length) {
    pkgList.push(...repositoryInventory.components);
  }
  certificateDependencies.push(...repositoryInventory.dependencies);
  // A detected algorithm the OID table cannot map is counted and named here,
  // so the CBOM shows the gap the debug log tells and a consumer can tell a
  // skipped detection from an unused algorithm. The list stays
  // small: the names are algorithm-name tokens, capped, with the full
  // distinct count beside them.
  if (sourceCryptoSkippedAlgorithms.length) {
    metadataProperties.push(
      {
        name: "cdx:crypto:skippedAlgorithmCount",
        value: `${sourceCryptoSkippedAlgorithms.length}`,
      },
      {
        name: "cdx:crypto:skippedAlgorithms",
        value: sourceCryptoSkippedAlgorithms.slice(0, 12).join(","),
      },
    );
  }
  if (shouldCollectDosaiCrypto(path, options)) {
    const {
      components: dosaiCryptoComponents,
      metadataProperties: dosaiMetadataProperties,
    } = await collectDosaiCryptoComponents(path, {
      ...options,
      dosaiRestoreOutputs: outsideDotnetRestoreOutputs(path, options),
    });
    if (dosaiCryptoComponents.length) {
      pkgList.push(...dosaiCryptoComponents);
    }
    metadataProperties.push(...dosaiMetadataProperties);
  }
  // The certificate, source and dosai producers meet here: merge the
  // crypto assets they share a canonical identity for, and rewrite every
  // reference to a ref that did not survive, before the invalid components
  // are filtered.
  mergeCryptoAssets(pkgList, certificateDependencies);
  const cryptoComponents = filterInvalidCryptoComponents(pkgList);
  // Hygiene over the components that survived: the test scope of the files
  // they were found in, and the library attribution of the material an
  // installed package carries.
  markCryptoTestScope(cryptoComponents, scanRoot);
  markPackageKeyTrustDomain(cryptoComponents);
  const materialDependencies = attributeCryptoMaterialToLibraries(
    cryptoComponents,
    scanRoot,
    options,
  );
  return {
    bomJson: {
      components: cryptoComponents,
    },
    dependencies: mergeDependencies(certificateDependencies, [
      ...sourceCryptoDependencies,
      ...materialDependencies,
      ...hybridCombinerDependencies(cryptoComponents),
    ]),
    metadataProperties,
  };
}

// The repository source components of a scan tree and their dependencies on
// the keys of the same scan: the same parse, components and edges rootfs
// mode produces in lib/managers/binary.js, over the scan's own key
// components. A key reference matches when it names a location a key was
// read from, in the in-image form both modes record.
function collectRepositoryKeyDependencies(treePath, keyRefsByPath) {
  const entries = uniqueRepositoryEntries(
    parseAptRepositorySources(treePath).concat(
      parseYumRepositorySources(treePath),
    ),
  );
  const inline = inlineRepositoryKeyComponents(entries);
  const components = [...inline.components];
  const dependencies = [];
  for (const entry of entries) {
    const component = createRepositorySourceComponent(entry);
    components.push(component);
    const dependsOn = [
      ...new Set([
        ...(entry.keyReferences || [])
          .map((keyRef) => normalizeLocalRepositoryReference(keyRef))
          .flatMap((keyRef) => [...(keyRefsByPath.get(keyRef) || [])]),
        ...(inline.refsByEntry.get(entry) || []),
      ]),
    ].sort();
    if (dependsOn.length) {
      dependencies.push({ ref: component["bom-ref"], dependsOn });
    }
  }
  return { components, dependencies };
}

// Files larger than this are not classified: no real certificate bundle or
// keystore comes close, and the cap bounds hostile inputs.
const MAX_CRYPTO_FILE_BYTES = 16 * 1024 * 1024;

// The trust domains the plugin derives from the file path and cdxgen
// confirms against the coverage table; anything else a report names, such
// as a hostStore entry, is not a path guess. ca-distrusted is not one either,
// because a file can state the distrust of a certificate itself, and a stated
// distrust is never dropped.
const PATH_DERIVED_TRUST_DOMAINS = new Set([
  "ca-store",
  ...PACKAGE_TRUST_DOMAINS,
]);

// trustinspector's certs mode derives a material's trustDomain and
// sourceType from the file path, and a plugin that matches loose substrings
// of the path labels a project's own deployed CA under deploy/ca-certificates/
// ca-store and a project's own deploy/keyrings/ directory apt, rpm or apk. A
// value in one of those domains is kept only when one of the
// material's paths lies in that domain's system location, by the coverage
// table the rootfs producer keeps in lib/inventory/rootfsCerts.js (the CA
// store rows for ca-store, the repository-keyring rows for apt, rpm and
// apk); anything unconfirmed takes generic, the label the plugin gives a
// path outside every trust store. The hostStore facts (cdx:crypto:hostStore)
// come from the plugin's host mode, which runs no path match on a project
// directory: they stay as reported.
function confirmPluginTrustDomains(materials) {
  for (const material of materials || []) {
    if (!material || typeof material !== "object") {
      continue;
    }
    const paths = (
      Array.isArray(material.paths) && material.paths.length
        ? material.paths
        : [material.path]
    ).filter((entry) => typeof entry === "string" && entry);
    const confirmed = new Set();
    for (const entry of paths) {
      const domain = systemTrustDomainForPath(entry);
      if (domain) {
        confirmed.add(domain);
      }
    }
    if (
      PATH_DERIVED_TRUST_DOMAINS.has(material.trustDomain) &&
      !confirmed.has(material.trustDomain)
    ) {
      material.trustDomain = "generic";
    }
    if (
      PATH_DERIVED_TRUST_DOMAINS.has(material.sourceType) &&
      !confirmed.has(material.sourceType)
    ) {
      material.sourceType = "generic";
    }
    if (Array.isArray(material.sourceTypes)) {
      material.sourceTypes = [
        ...new Set(
          material.sourceTypes.map((value) =>
            PATH_DERIVED_TRUST_DOMAINS.has(value) && !confirmed.has(value)
              ? "generic"
              : value,
          ),
        ),
      ];
    }
  }
}

function sourceCryptoFileEvidence(location, options) {
  if (!options.evidence) {
    return undefined;
  }
  const identityEvidence = {
    field: "name",
    confidence: 1,
    concludedValue: basename(location),
    methods: [
      {
        technique: "filename",
        confidence: 1,
        value: location,
      },
    ],
  };
  return {
    identity:
      options.specVersion >= 1.6 ? [identityEvidence] : identityEvidence,
    occurrences: [{ location }],
  };
}

async function sourceUnparsedPublicKeyComponent(srcFile, location, options) {
  const fileHash = await checksumFile("sha256", srcFile);
  return {
    name: basename(location),
    type: "cryptographic-asset",
    version: fileHash,
    "bom-ref": `crypto/related-crypto-material/public-key/${encodeURIComponent(basename(location))}@sha256:${fileHash}`,
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: {
        type: "public-key",
        format: "SPKI",
      },
    },
    ...(sourceCryptoFileEvidence(location, options)
      ? { evidence: sourceCryptoFileEvidence(location, options) }
      : {}),
    properties: [
      { name: "internal:SrcFile", value: location },
      { name: "cdx:crypto:sourceType", value: "generic" },
    ],
  };
}

// The facts the DER or container walk read for a private key the plugin
// reported without key material: the algorithm link, the size and the
// container facts go on the plugin's own component, once each.
function attachPrivateKeyFacts(component, classification, identity) {
  if (!component) {
    return;
  }
  const related = component.cryptoProperties?.relatedCryptoMaterialProperties;
  if (related && !related.algorithmRef && identity?.bomRef) {
    related.algorithmRef = identity.bomRef;
  }
  if (
    related &&
    related.size === undefined &&
    Number.isInteger(privateKeyMaterialSize(classification))
  ) {
    related.size = privateKeyMaterialSize(classification);
  }
  const properties = (component.properties ||= []);
  const addOnce = (name, value) => {
    if (
      value === undefined ||
      properties.some((property) => property.name === name)
    ) {
      return;
    }
    properties.push({ name, value });
  };
  addOnce("cdx:crypto:keyAlgorithmOid", classification?.keyAlgorithmOid);
  for (const property of privateKeyContainerProperties(classification)) {
    addOnce(property.name, property.value);
  }
}

function sourcePrivateKeyComponent(material, location, identity = undefined) {
  const algorithmOid = material?.keyAlgorithmOid;
  const size = privateKeyMaterialSize(material);
  return {
    name: basename(location),
    type: "cryptographic-asset",
    "bom-ref": `crypto/related-crypto-material/private-key/${encodeURIComponent(location)}`,
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: {
        type: "private-key",
        ...(privateKeyFormatName(material?.format)
          ? { format: privateKeyFormatName(material?.format) }
          : {}),
        ...(Number.isInteger(size) ? { size } : {}),
        ...(identity?.bomRef ? { algorithmRef: identity.bomRef } : {}),
      },
    },
    evidence: { occurrences: [{ location }] },
    properties: [
      { name: "internal:SrcFile", value: location },
      ...(material?.sourceType
        ? [{ name: "cdx:crypto:sourceType", value: material.sourceType }]
        : []),
      ...(algorithmOid
        ? [{ name: "cdx:crypto:keyAlgorithmOid", value: algorithmOid }]
        : []),
      ...privateKeyContainerProperties(material),
    ],
  };
}

// The keystoreReadable value a plugin keystore material carries. The plugin
// emits a keystore material only for a store it could not read completely or
// that holds private-key entries; a material without the property is an
// unreadable store, as it always was.
function keystoreStateOfMaterial(material) {
  return (
    (material?.properties || []).find(
      (property) => property.name === "cdx:crypto:keystoreReadable",
    )?.value || "false"
  );
}

// The entry facts the Node reader read for a keystore the plugin reported:
// the JKS alias pairing and the secret-key entries go on the plugin's own
// component, once each.
function attachKeystoreEntryFacts(component, classification) {
  if (!component) {
    return;
  }
  const properties = (component.properties ||= []);
  // The names are taken before anything is added, so every entry of a
  // repeated property is carried over.
  const stated = new Set(properties.map(({ name }) => name));
  for (const { name, value } of keystoreProperties({
    keyPairings: classification?.keyPairings,
    secretKeyEntries: classification?.secretKeyEntries,
  })) {
    if (value !== undefined && !stated.has(name)) {
      properties.push({ name, value });
    }
  }
}

function sourceKeystoreComponent(material, location) {
  return {
    name: basename(location),
    type: "cryptographic-asset",
    "bom-ref": `crypto/related-crypto-material/keystore/${encodeURIComponent(location)}`,
    cryptoProperties: {
      assetType: "related-crypto-material",
      relatedCryptoMaterialProperties: {
        type: "other",
        ...(material?.format ? { format: material.format } : {}),
      },
    },
    evidence: { occurrences: [{ location }] },
    properties: [
      { name: "internal:SrcFile", value: location },
      ...keystoreProperties(material),
    ],
  };
}

/**
 * Parse the candidate certificate files with the trustinspector `certs`
 * mode. Only a report-2 envelope is accepted: report-1 output has no
 * certificate identity to build the shared model from, and the Node
 * fallback covers that case.
 *
 * @param {string[]} files candidate files
 * @param {string} root paths are reported relative to this directory
 * @returns {{materials: object[], warnings: string[], features: string[]}|undefined}
 *   the report, or undefined when the plugin is absent, blocked or not report-2
 */
function runTrustInspectorCertsMode(files, root) {
  if (!files?.length) {
    return undefined;
  }
  if (isDryRun) {
    recordActivity({
      kind: "trustinspector",
      reason:
        "Dry run mode blocks trustinspector execution and reports the requested inspection instead.",
      status: "blocked",
      target: `certs --stdin (${files.length} files)`,
    });
    return undefined;
  }
  const trustInspectorBin = resolvePluginBinary("trustinspector");
  if (!trustInspectorBin) {
    return undefined;
  }
  // `--root` is passed only in rootfs/container mode, where locations must
  // come out relative to the extracted tree; a plain source scan keeps the
  // host paths every other producer records. The value reaches a spawned
  // command, so it gets the same rejection the rootfs path applies:
  // dangerous unicode or line breaks disable the plugin call.
  const args = ["certs", "--stdin"];
  const safeRoot =
    typeof root === "string" &&
    !hasDangerousUnicode(root) &&
    !/[\r\n]/.test(root)
      ? root
      : undefined;
  if (safeRoot) {
    args.push("--root", safeRoot);
  }
  // Keystore passwords travel in the child environment only, never in the
  // argument list.
  const childEnv = trustInspectorSpawnEnv();
  const result = safeSpawnSync(trustInspectorBin, args, {
    input: `${files.join("\n")}\n`,
    maxBuffer: 256 * 1024 * 1024,
    // A hung plugin must not hang cdxgen; the Node fallback takes over.
    timeout: 10 * 60 * 1000,
    ...(childEnv ? { env: childEnv } : {}),
  });
  if (result?.status !== 0 || result?.error || !result?.stdout) {
    return undefined;
  }
  try {
    const report = JSON.parse(result.stdout);
    if (report?.schema !== "trustinspector/report-2") {
      return undefined;
    }
    return {
      materials: report.materials || [],
      warnings: Array.isArray(report.warnings)
        ? report.warnings.filter((warning) => typeof warning === "string")
        : [],
      features: Array.isArray(report.features) ? report.features : [],
    };
  } catch {
    return undefined;
  }
}

/**
 * Function to create bom string for R projects using renv.
 *
 * The `renv.lock` file carries the resolved package set for the project
 * library, including the R version it was produced under.
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Object} BOM object
 */
export function createRBom(path, options) {
  let pkgList = [];
  let dependencies = [];
  let rootInputs = [];
  let rVersion;
  const renvLockFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}renv.lock`,
    options,
  );
  for (const renvLockFile of renvLockFiles) {
    if (DEBUG_MODE) {
      console.log(`Parsing ${renvLockFile}`);
    }
    const result = parseRenvLock(renvLockFile);
    if (result.pkgList?.length) {
      pkgList = pkgList.concat(result.pkgList);
    }
    if (result.dependencies?.length) {
      dependencies = dependencies.concat(result.dependencies);
    }
    if (result.rootInputs?.length) {
      rootInputs = rootInputs.concat(result.rootInputs);
    }
    if (!rVersion) {
      rVersion = result.rVersion;
    }
  }
  if (!pkgList.length) {
    return {};
  }
  // renv locks the library, not the project: they carry no project name, so
  // the directory is the name the project is already known by. The R version
  // the library was resolved under is a property of that project.
  const projectName = basename(resolve(path));
  const parentComponent = {
    type: "application",
    name: projectName,
    "bom-ref": `application:${projectName}:latest`,
    description: `R project: ${projectName}`,
    properties: [
      { name: "internal:SrcFile", value: renvLockFiles.join(", ") },
      ...(rVersion ? [{ name: "cdx:renv:rVersion", value: rVersion }] : []),
    ],
  };
  if (rootInputs.length) {
    dependencies.push({
      ref: parentComponent["bom-ref"],
      dependsOn: [...new Set(rootInputs)].sort(),
    });
  }
  return buildBomNSData(options, pkgList, "cran", {
    src: path,
    filename: renvLockFiles.join(", "),
    dependencies,
    parentComponent,
  });
}

/**
 * Function to create bom string for Perl projects using Carton.
 *
 * The `cpanfile.snapshot` carries the resolved install set; the declared
 * `cpanfile` is consulted to distinguish direct dependencies.
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Object} BOM object
 */
export function createPerlBom(path, options) {
  let pkgList = [];
  let dependencies = [];
  const snapshotFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}cpanfile.snapshot`,
    options,
  );
  for (const snapshotFile of snapshotFiles) {
    if (DEBUG_MODE) {
      console.log(`Parsing ${snapshotFile}`);
    }
    const baseDir = dirname(snapshotFile);
    const cpanfile = join(baseDir, "cpanfile");
    const result = parseCpanSnapshot(
      snapshotFile,
      isScanFile(cpanfile, path) ? cpanfile : undefined,
    );
    if (result.pkgList?.length) {
      pkgList = pkgList.concat(result.pkgList);
    }
    if (result.dependencies?.length) {
      dependencies = dependencies.concat(result.dependencies);
    }
  }
  if (pkgList.length) {
    return buildBomNSData(options, pkgList, "cpan", {
      src: path,
      filename: snapshotFiles.join(", "),
      dependencies,
    });
  }
  return {};
}

/**
 * Function to create bom string for Terraform and OpenTofu projects.
 *
 * The workspace assembly turns the provider lock file, the module manifest
 * `init` writes and the configuration files into module and provider
 * components with a dependency graph and offline licenses. When metadata
 * fetching is enabled, the public registries add licenses, repository URLs
 * and registry flags to components the offline pass could not resolve.
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} BOM object
 */
export async function createTerraformBom(path, options) {
  const parentComponent = createDefaultParentComponent(
    path,
    "generic",
    options,
  );
  const { pkgList, dependencies, parentProperties, srcFiles } =
    parseTerraformWorkspace(path, options, parentComponent["bom-ref"]);
  // No module or provider found (for example, resources only, or a stray
  // .tf in a JS repo): emit nothing, including no root applications, so
  // multi-type scans do not gain an empty Terraform parent.
  if (!pkgList.some((p) => p.type === "library")) {
    return {};
  }
  parentComponent.properties = [
    ...(parentComponent.properties || []),
    ...parentProperties,
  ];
  if (pkgList.length && shouldFetchPackageMetadata()) {
    await getTerraformRegistryMetadata(pkgList);
  }
  return buildBomNSData(options, pkgList, "terraform", {
    src: path,
    filename: srcFiles.join(", "),
    dependencies,
    parentComponent,
  });
}
