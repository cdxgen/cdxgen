import "../core/directoryOrder.js";

import { Buffer } from "node:buffer";
import { readFileSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import process from "node:process";

import { build } from "@cdxgen/cdx-purl";

import { DEBUG_MODE, readEnvironmentVariable } from "../core/activity.js";
import { readScanFileHead, readScanFileText } from "../core/boundedFile.js";
import { recordDegradation } from "../core/buildLedger.js";
import { deferFailOnError } from "../core/deferredExit.js";
import {
  CARGO_CMD,
  CARGO_TARGET,
  CLJ_CMD,
  GO_CMD,
  hasAnyProjectType,
  isFeatureEnabled,
  LEIN_CMD,
  listsInstalledOnly,
  SWIFT_CMD,
  shouldFetchLicense,
  shouldFetchPackageMetadata,
  shouldFetchVCS,
} from "../core/env.js";
import {
  checksumFile,
  getAllFiles,
  getTmpDir,
  isScanFile,
  safeExistsSync,
  safeSpawnSync,
} from "../core/fs.js";
import { thoughtLog } from "../core/logger.js";
import { redactPackageManagerOutput } from "../core/outputRedaction.js";
import { dirNameStr, isMac } from "../core/paths.js";
import {
  isDependencyInstallAllowed,
  isProjectToolingAllowed,
  reportProjectToolingSkipped,
} from "../core/projectTooling.js";
import { recordToolVersion } from "../core/toolRegistry.js";
import { reportUnparseableFile } from "../core/unparseableFile.js";
import { parse as loadYaml } from "../core/yaml.js";
import { readCrateArchiveValues } from "../ecosystems/cargoCache.js";
import { rememberCargoLockFiles } from "../ecosystems/cargoLockFiles.js";
import {
  buildDependentPurl,
  collapseCmakeVersions,
  preferFetchedCmakeDependencies,
  resolveCmakeContext,
  withoutScrapedFetchDependency,
} from "../ecosystems/cmakeResolver.js";
import {
  emptyCppBuildContext,
  resolveCppBuildContext,
} from "../ecosystems/cppBuildContext.js";
import {
  getCppModules,
  hasCppSources,
  installedVcpkgPorts,
  parseVcpkgManifest,
} from "../ecosystems/cppEvidence.js";
import {
  getCratesMetadata,
  getSwiftPackageMetadata,
} from "../ecosystems/ecosystems.js";
import { addGoLocalVcsReferences } from "../ecosystems/goLocalVcs.js";
import {
  findLeftOutGoDirs,
  goBuildSettings,
  goSourceDirs,
  hasGoFlagsBuildSettings,
  listProjectGoPackages,
  selectGoModFiles,
} from "../ecosystems/goModules.js";
import { parseShardsProject } from "../ecosystems/parsers-crystal.js";
import {
  createElmCacheReader,
  getElmMetadata,
  isElmProjectFile,
  parseElmProject,
  parseLegacyElmProject,
} from "../ecosystems/parsers-elm.js";
import { parseGleamProject } from "../ecosystems/parsers-gleam.js";
import {
  compareGoVersions,
  isGoModWhyNotNeeded,
  parseGoListDep,
  parseGoModDirectives,
  parseGoModFile,
  parseGoModGraph,
  parseGoModuleDirs,
  parseGoModuleReplacements,
  parseGoModulesTxt,
  parseGoModWhy,
  parseGopkgData,
  parseGosumData,
  parseGosumHashes,
} from "../ecosystems/parsers-go.js";
import { parseJuliaProject } from "../ecosystems/parsers-julia.js";
import {
  parseCljDep,
  parseEdnData,
  parseLeinDep,
  parseLeiningenData,
} from "../ecosystems/parsers-jvm.js";
import {
  parseLuaRocksLock,
  parseRockspecFile,
} from "../ecosystems/parsers-lua.js";
import {
  buildObjectForCocoaPod,
  classifySwiftDependencyScopes,
  collectCargoDepInfoFiles,
  executeAlpmList,
  executeApkList,
  executeDpkgList,
  executeEqueryList,
  executePodCommand,
  executeRpmList,
  mergeNixDependencies,
  mergeNixPackages,
  nixPackageSource,
  parseCabalData,
  parseCmakeLikeFile,
  parseCocoaDependency,
  parseColliderLockData,
  parseConanData,
  parseConanLockData,
  parseFlakeLock,
  parseFlakeNix,
  parseMixLockData,
  parsePodfileLock,
  parsePodfileTargets,
  parsePubLockData,
  parsePubYamlData,
  parseSwiftJsonTree,
  parseSwiftResolved,
  prefetchCocoaPodspecs,
} from "../ecosystems/parsers-misc.js";
import { parseNimProject } from "../ecosystems/parsers-nim.js";
import { parseOpamLockedFile } from "../ecosystems/parsers-opam.js";
import { parseRebarLock } from "../ecosystems/parsers-rebar.js";
import {
  applyCargoDependencyKindMetadata,
  buildCargoLockDependencyGraph,
  buildCargoNativeLibraryComponents,
  cargoComponentKey,
  cargoLockPackageNames,
  parseCargoData,
  parseCargoDependencyData,
  parseCargoManifestDependencyData,
  parseCargoManifestDependencyKinds,
  parseCargoMetadataResolve,
  parseCargoTomlData,
  rollupCargoDependencyKinds,
} from "../ecosystems/parsers-rust.js";
import { parseSpackLock } from "../ecosystems/parsers-spack.js";
import { parseStackProject } from "../ecosystems/parsers-stack.js";
import { findVendoredCode } from "../ecosystems/vendoredCode.js";
import { resolveZigGraphs } from "../ecosystems/zigResolver.js";
import { cmakeBuildDirCandidates } from "../inventory/cmakeBuildDirs.js";
import { mergeDependencies, trimComponents } from "../inventory/depsUtils.js";
import { VERSION_PROBE_TIMEOUT_MS } from "../inventory/envcontext.js";
import { convertOSQueryResults } from "../inventory/evidenceUtils.js";
import { isRecordedGodebugSetting } from "../inventory/goBuildInfo.js";
import {
  declaredGoToolchain,
  findGoRoot,
  findGoWorkFile,
  GO_WORK_FILE_MAX_BYTES,
  goStdlibComponent,
  parseGoVersionOutput,
  readGoToolchainVersion,
} from "../inventory/goToolchain.js";
import { findProjectFiles } from "../inventory/installedPackagePath.js";
import {
  clojureMirrorArgs,
  leiningenMirrorArgs,
} from "../inventory/mavenCentralMirror.js";
import { applyPurl, nixBomRef, tryBuildPurl } from "../inventory/purl.js";
import {
  classifyProbeResult,
  classifySpawnRestriction,
} from "../inventory/toolRequirements.js";
import { executeOsQuery } from "../managers/binary.js";
import { mixLockDependencies } from "../parsers/mixLock.js";
import {
  buildBomNSData,
  createBinaryBom,
  createDefaultParentComponent,
} from "./bomAssembly.js";

const isWin = process.platform === "win32";

const cosDbQueries = JSON.parse(
  readFileSync(join(dirNameStr, "data", "cosdb-queries.json"), "utf-8"),
);

/**
 * Strip an unresolved CMake/MSBuild variable from a component's version and purl.
 *
 * A variable defined in a parent `CMakeLists.txt` (`project(foo VERSION
 * ${PARENT_VERSION})`) cannot be resolved from the file that references it, and
 * percent-encoding one into a purl publishes the variable name as the version
 * (`pkg:generic/foo@%24%7B...%7D`). The scrapers drop such versions at the
 * point they are read; this is the final check over everything reaching the
 * BOM, covering components contributed by `cppEvidence` and the CMake cache
 * resolver as well.
 *
 * @param {object} component Component to sanitise in place
 */
function sanitizeUnresolvedPurl(component) {
  if (!component) {
    return;
  }
  const hasUnresolvedVar =
    component.version?.includes("${") ||
    (component.purl &&
      (component.purl.includes("%24%7B") || component.purl.includes("${")));
  if (!hasUnresolvedVar) {
    return;
  }
  if (component.version?.includes("${")) {
    component.version = "";
  }
  applyPurl(
    component,
    tryBuildPurl({
      type: "generic",
      namespace: component.group || null,
      name: component.name,
      version: null,
    }),
  );
}

/**
 * Resolves the local Cargo registry cache directory from the `CARGO_CACHE_DIR`
 * or `CARGO_HOME` environment variables, falling back to `~/.cargo/registry/cache`.
 *
 * @returns {string|undefined} Absolute path to the Cargo cache directory
 */
export function getCargoCacheDir() {
  return readEnvironmentVariable("CARGO_CACHE_DIR")
    ? resolve(readEnvironmentVariable("CARGO_CACHE_DIR"))
    : resolve(
        readEnvironmentVariable("CARGO_HOME") || join(homedir(), ".cargo"),
        "registry",
        "cache",
      );
}

/**
 * Add a Go module of the project, a nested go.mod or a go.work member, under
 * the parent component. A module that is already the parent, one of its
 * subcomponents, or a component (a directory replacement inside the project)
 * is not added again, so no bom-ref appears twice.
 *
 * @param {Object} parentComponent The project's parent component
 * @param {Object} moduleComponent The module to add
 * @param {Object[]} pkgList Components found so far
 */
function addGoSubComponent(parentComponent, moduleComponent, pkgList) {
  const ref = moduleComponent?.["bom-ref"];
  if (
    !ref ||
    ref === parentComponent["bom-ref"] ||
    parentComponent.components?.some((c) => c["bom-ref"] === ref) ||
    pkgList.some((c) => c["bom-ref"] === ref)
  ) {
    return;
  }
  parentComponent.components = parentComponent.components || [];
  parentComponent.components.push(moduleComponent);
}

/**
 * Attach the toolchain facts a Go source scan collected to the root
 * component, and add the standard library component they version (issue
 * #4849). The Go vulnerability database lists standard library fixes under
 * `stdlib`, so a source SBOM carries the component a container scan already
 * adds for every Go binary, with the same bom-ref.
 *
 * The standard library is versioned from the toolchain the project declares,
 * not from the one that resolved the dependency data: toolchain selection
 * only moves up, so `go env GOVERSION` names the scanner's Go whenever it is
 * newer than the project's, and that says nothing about the project. The go
 * and toolchain lines of the go.work that applies to the root module decide
 * first, then the directives of the root module's go.mod, and the version
 * `go env GOVERSION` reported comes last, on the path where `go list` ran.
 * A go.mod without a `go` line declares nothing, although `go list` reports
 * Go's implicit `go 1.16` for it. When none of them names a released version,
 * no component is added. The toolchain that resolved the module graph is
 * still recorded, as `cdx:go:resolvedToolchain`.
 *
 * @param {Object} parentComponent the project's root component
 * @param {Object[]} pkgList components found so far
 * @param {Object[]} dependencies dependency edges found so far
 * @param {Object} facts toolchain facts of the scan
 * @param {string|undefined} facts.resolvedVersion version `go env GOVERSION`
 *   reported in the project, without the `go` prefix
 * @param {string|undefined} facts.goModFile path of the root module's go.mod,
 *   when the directives may still be missing from the component
 * @param {string|undefined} facts.scanDir directory the scan started from,
 *   which bounds the search for the go.work that applies
 * @returns {{stdlib: (Object|undefined), dependencies: Object[]}} the
 *   standard library component, when one was added, and the extended edges
 */
function attachGoSourceToolchain(
  parentComponent,
  pkgList,
  dependencies,
  { resolvedVersion, goModFile, scanDir } = {},
) {
  if (!parentComponent || !Object.keys(parentComponent).length) {
    return { stdlib: undefined, dependencies };
  }
  const propertyValue = (name) =>
    parentComponent.properties?.find((property) => property.name === name)
      ?.value;
  if (resolvedVersion) {
    if (!propertyValue("cdx:go:resolvedToolchain")) {
      parentComponent.properties = parentComponent.properties || [];
      parentComponent.properties.push({
        name: "cdx:go:resolvedToolchain",
        value: resolvedVersion,
      });
    }
  }
  // `go list` names neither directive in its module rows, so the toolchain
  // directive is read from the root module's go.mod. The text-parser path has
  // already recorded both, and keeps `cdx:go:toolchain` for the rules.
  // The directives of the root module's go.mod as its file spells them. They
  // decide the stdlib version once the file was read.
  let modDirectives;
  if (goModFile) {
    let directives = {};
    try {
      directives = parseGoModDirectives(readFileSync(goModFile, "utf-8"));
      modDirectives = directives;
    } catch (_err) {
      directives = {};
    }
    if (directives.go && !propertyValue("cdx:go:goDirective")) {
      parentComponent.properties = parentComponent.properties || [];
      parentComponent.properties.push({
        name: "cdx:go:goDirective",
        value: directives.go,
      });
    }
    if (directives.toolchain && !propertyValue("cdx:go:toolchainDirective")) {
      parentComponent.properties = parentComponent.properties || [];
      parentComponent.properties.push({
        name: "cdx:go:toolchainDirective",
        value: directives.toolchain,
      });
    }
    // The godebug block of the root module turns library TLS defaults off
    // (tlsmlkem=0 and friends), so the key-exchange enrichment reads it from
    // this property instead of the file. Only the crypto/tls and FIPS
    // settings travel, plus the `default` line that moves the GODEBUG base
    // the enrichment reads beside them; anything else in the block stays
    // out, so this property keeps one vocabulary with the one a Go binary's
    // DefaultGODEBUG line writes.
    if (directives.godebug?.size && !propertyValue("cdx:go:godebug")) {
      const recorded = [...directives.godebug.entries()]
        .filter(
          ([setting, value]) =>
            (setting === "default" && /^go\d+(\.\d+)*$/.test(value)) ||
            isRecordedGodebugSetting(setting, value),
        )
        .map(([setting, value]) => `${setting}=${value}`)
        .sort();
      if (recorded.length) {
        parentComponent.properties = parentComponent.properties || [];
        parentComponent.properties.push({
          name: "cdx:go:godebug",
          value: recorded.join(","),
        });
      }
    }
  }
  // The go.work that applies to the root module decides before go.mod: the
  // go command reads the go and toolchain lines of that file alone when it
  // resolves a workspace, and a member's own lines apply again only with
  // GOWORK=off. The search and the read stay inside the scanned tree.
  if (goModFile) {
    let workDirectives = {};
    try {
      const goWorkFile = findGoWorkFile(dirname(goModFile), scanDir);
      if (goWorkFile) {
        const goWorkData = readScanFileText(
          goWorkFile,
          GO_WORK_FILE_MAX_BYTES,
          // Without the directory the scan started from, the bounded reader
          // takes the file's own directory as the tree the read must stay in.
          scanDir ? resolve(scanDir) : undefined,
        );
        workDirectives = parseGoModDirectives(goWorkData || "");
      }
    } catch (_err) {
      workDirectives = {};
    }
    if (workDirectives.go && !propertyValue("cdx:go:workGoDirective")) {
      parentComponent.properties = parentComponent.properties || [];
      parentComponent.properties.push({
        name: "cdx:go:workGoDirective",
        value: workDirectives.go,
      });
    }
    if (
      workDirectives.toolchain &&
      !propertyValue("cdx:go:workToolchainDirective")
    ) {
      parentComponent.properties = parentComponent.properties || [];
      parentComponent.properties.push({
        name: "cdx:go:workToolchainDirective",
        value: workDirectives.toolchain,
      });
    }
  }
  // `go list` reports Go's implicit `go 1.16` as the Go version of a module
  // whose go.mod has no go line, and that names no toolchain the project
  // declared. The file decides once it was read; without it the properties
  // stand in.
  const declared =
    declaredGoToolchain({
      go: propertyValue("cdx:go:workGoDirective"),
      toolchain: propertyValue("cdx:go:workToolchainDirective"),
    }) ||
    declaredGoToolchain(
      modDirectives || {
        go: propertyValue("cdx:go:goDirective"),
        toolchain: propertyValue("cdx:go:toolchainDirective"),
      },
    );
  // The go line of a module inside a toolchain names the language version, and
  // the toolchain itself states its release.
  const goRoot = goModFile && scanDir && findGoRoot(goModFile, scanDir);
  const ownVersion =
    goRoot && readGoToolchainVersion(goRoot, resolve(scanDir))?.version;
  const stdlibVersion = ownVersion
    ? { raw: `go${ownVersion}`, source: "goroot" }
    : declared
      ? { raw: `go${declared.version}`, source: declared.source }
      : resolvedVersion
        ? { raw: `go${resolvedVersion}`, source: "go-env" }
        : undefined;
  if (!stdlibVersion) {
    thoughtLog(
      "Neither the go.mod directives nor go env GOVERSION named a Go toolchain, so the source BOM carries no standard library component.",
    );
    return { stdlib: undefined, dependencies };
  }
  const stdlib = goStdlibComponent(stdlibVersion.raw);
  const stdlibRef = stdlib["bom-ref"];
  if (!pkgList.some((component) => component["bom-ref"] === stdlibRef)) {
    pkgList.push(stdlib);
    dependencies.push({ ref: stdlibRef, dependsOn: [] });
  }
  const rootRef = parentComponent["bom-ref"];
  if (rootRef && rootRef !== stdlibRef) {
    dependencies = mergeDependencies(
      dependencies,
      [{ ref: rootRef, dependsOn: [stdlibRef] }],
      parentComponent,
    );
  }
  parentComponent.properties = parentComponent.properties || [];
  if (!propertyValue("cdx:go:stdlibVersionSource")) {
    parentComponent.properties.push({
      name: "cdx:go:stdlibVersionSource",
      value: stdlibVersion.source,
    });
  }
  return { stdlib, dependencies };
}

// The fields after Dir name the module content checksum and, for a module a
// replace directive swapped out, the replacement Go builds.
const GO_LIST_FORMAT_ARGS = [
  "-f",
  "'{{with .Module}}{{.Path}}|{{.Version}}|{{.Indirect}}|{{.GoMod}}|{{.GoVersion}}|{{.Main}}|{{.Time}}|{{.Deprecated}}|{{.GoModSum}}|{{.Dir}}|{{.Sum}}|{{with .Replace}}{{.Path}}{{end}}|{{with .Replace}}{{.Version}}{{end}}|{{with .Replace}}{{.Sum}}{{end}}{{end}}'",
];

// Windows limits a command line to 32767 characters, so a long list of packages
// is passed to more than one `go list`.
const GO_LIST_PATTERNS_MAX_CHARS = 30000;

/**
 * The environment of a go command that runs with the build settings.
 *
 * @param {Object|undefined} settings Build settings from goBuildSettings
 * @param {Object} [extra] Further variables
 * @returns {Object|undefined} The environment, or undefined for that of cdxgen
 */
function goCommandEnv(settings, extra) {
  const added = { ...settings?.env, ...extra };
  return Object.keys(added).length ? { ...process.env, ...added } : undefined;
}

/**
 * Run `go list -deps` on the packages of a module, leaving out those in the
 * given directories. The packages `--golem-patterns` names are listed as they
 * are, as golem analyzes them.
 *
 * @param {string} moduleDir Directory of the module
 * @param {Set<string>} leftOut Directories from findLeftOutGoDirs
 * @param {Object|undefined} env Environment of the go command
 * @param {Object|undefined} settings Build settings from goBuildSettings
 * @returns {Object} safeSpawnSync result, with the output of every run
 */
function goListDeps(moduleDir, leftOut, env, settings) {
  const flags = settings?.flags || [];
  const given = settings?.patterns?.length ? settings.patterns : undefined;
  const patterns = given ||
    (leftOut.size &&
      listProjectGoPackages(moduleDir, leftOut, { env, flags })) || ["./..."];
  const chunks = [];
  let length = GO_LIST_PATTERNS_MAX_CHARS;
  for (const pattern of patterns) {
    if (length + pattern.length >= GO_LIST_PATTERNS_MAX_CHARS) {
      chunks.push([]);
      length = 0;
    }
    chunks.at(-1).push(pattern);
    length += pattern.length + 1;
  }
  let result = { status: 0, stdout: "", stderr: "" };
  const outputs = [];
  for (const chunk of chunks) {
    result = safeSpawnSync(
      GO_CMD,
      [
        "list",
        "-deps",
        ...flags,
        ...GO_LIST_FORMAT_ARGS,
        // Go reads a pattern the user gave that starts with a dash as a flag.
        ...(given ? ["--"] : []),
        ...chunk,
      ],
      {
        cwd: moduleDir,
        ...(env && { env }),
      },
    );
    if (goCommandFailed(result)) {
      return result;
    }
    outputs.push(`${result.stdout || ""}`);
  }
  return { ...result, stdout: outputs.join("\n") };
}

/**
 * Whether a spawned go command did not complete successfully.
 *
 * @param {Object} result safeSpawnSync result
 * @returns {boolean} True on a spawn error or a non-zero exit
 */
function goCommandFailed(result) {
  return result.status !== 0 || !!result.error;
}

/**
 * The go.work file `go env GOWORK` reports for a module directory.
 *
 * @param {string} moduleDir Directory of the module
 * @returns {string|undefined} Path of the file, or undefined when no
 *   workspace applies or go cannot say
 */
function activeGoWorkFile(moduleDir) {
  const result = safeSpawnSync(GO_CMD, ["env", "GOWORK"], {
    cwd: moduleDir,
    timeout: VERSION_PROBE_TIMEOUT_MS,
  });
  if (goCommandFailed(result)) {
    return undefined;
  }
  const goWork = `${result.stdout || ""}`.trim();
  return goWork && goWork !== "off" ? goWork : undefined;
}

/**
 * Whether the GOFLAGS in effect hold build settings. `go env` also reports a
 * value that `go env -w` stored.
 *
 * @param {string} dir Directory of the scan
 * @returns {boolean} True for build settings, false as well when go cannot say
 */
function goFlagsSetBuild(dir) {
  const result = safeSpawnSync(GO_CMD, ["env", "GOFLAGS"], {
    cwd: dir,
    timeout: VERSION_PROBE_TIMEOUT_MS,
  });
  return !goCommandFailed(result) && hasGoFlagsBuildSettings(result.stdout);
}

/**
 * Run `go list -deps` for one module. A module that the applicable go.work does
 * not use cannot be listed in that workspace, so a failure under a go.work is
 * retried once with `GOWORK=off`.
 *
 * @param {string} moduleDir Directory of the module
 * @param {Set<string>} leftOut Directories from findLeftOutGoDirs
 * @param {Object|undefined} settings Build settings from goBuildSettings
 * @returns {{result: Object, env: (Object|undefined)}} The spawn result, and
 *   the environment the other go commands of this module must use
 */
function runGoListDeps(moduleDir, leftOut, settings) {
  let env = goCommandEnv(settings);
  let result = goListDeps(moduleDir, leftOut, env, settings);
  if (goCommandFailed(result) && !result.error && activeGoWorkFile(moduleDir)) {
    env = goCommandEnv(settings, { GOWORK: "off" });
    result = goListDeps(moduleDir, leftOut, env, settings);
  }
  return { result, env };
}

/**
 * Run `go mod graph` for one module.
 *
 * @param {string} moduleDir Directory of the module
 * @param {Object|undefined} env Environment of the module's go commands
 * @param {Object|undefined} settings Build settings from goBuildSettings
 * @returns {Object} safeSpawnSync result
 */
function runGoModGraph(moduleDir, env, settings) {
  if (DEBUG_MODE) {
    console.log("Executing go mod graph in", moduleDir);
  }
  // The graph depends on go.mod files alone. An overlay can replace one of
  // them; the module mode and the build tags have no effect on it.
  const args = ["mod", "graph", ...(settings?.overlayFlags || [])];
  const result = safeSpawnSync(GO_CMD, args, {
    cwd: moduleDir,
    ...(env && { env }),
  });
  if (goCommandFailed(result)) {
    console.log("go mod graph command has failed for", moduleDir);
    if (DEBUG_MODE && result.stdout) {
      console.log(redactPackageManagerOutput(result.stdout));
    }
    if (DEBUG_MODE && result.stderr) {
      console.log(redactPackageManagerOutput(result.stderr));
    }
  }
  return result;
}

/**
 * The toolchain `go env GOVERSION` names in a module directory, which is also
 * recorded as the version of the go entry in metadata.tools.
 *
 * GOTOOLCHAIN=auto switches to a newer toolchain than the go on the PATH when
 * go.mod asks for one, so the version is read in the module, under the same
 * conditions that let go list run.
 *
 * @param {string} moduleDir Directory of the module
 * @param {Object|undefined} env Environment of the module's go commands
 * @returns {string|undefined} Version without the `go` prefix
 */
function resolvedGoVersion(moduleDir, env) {
  const result = safeSpawnSync(GO_CMD, ["env", "GOVERSION"], {
    cwd: moduleDir,
    timeout: VERSION_PROBE_TIMEOUT_MS,
    ...(env && { env }),
  });
  if (goCommandFailed(result) || !result.stdout) {
    return undefined;
  }
  const version = parseGoVersionOutput(
    `${result.stdout}`.split(/\r?\n/, 1)[0].trim(),
  );
  if (version) {
    recordToolVersion(GO_CMD, version);
  }
  return version;
}

/**
 * The line of a failed go command's output that names the cause. Go writes
 * `go: ` before its own errors, and ends the import chain of a package it
 * cannot load with the reason.
 *
 * @param {Object} result Spawn result of go list
 * @returns {string} The reason
 */
function goFailureReason(result) {
  const lines = `${result.stderr || ""}`
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("go: downloading "));
  const reason =
    lines.find((line) => line.startsWith("go: ")) ||
    lines.at(-1) ||
    result.error?.message ||
    "go list failed";
  return reason.endsWith(".") ? reason.slice(0, -1) : reason;
}

/**
 * Report that the components of a module are not those of the build the user
 * described, because go did not answer for that build.
 *
 * @param {string} moduleDir Directory of the module
 * @param {string} reason Why the build could not be listed
 */
function reportGoBuildNotListed(moduleDir, reason) {
  console.error(
    `The Go build of ${moduleDir} could not be listed with the given build settings (${redactPackageManagerOutput(reason)}), so its components can include modules that the build does not have. Check that go build works there with the same --golem-overlay, --golem-mod, --golem-tags, --golem-goexperiment and --golem-patterns.`,
  );
}

/**
 * Report a failed `go list`: the degradation for a toolchain that cannot run,
 * and `--fail-on-error`.
 *
 * @param {Object} result Spawn result of go list
 * @param {string} moduleDir Directory of the module
 * @param {Object} options CLI options
 * @param {Object|undefined} settings Build settings from goBuildSettings
 */
function reportGoListFailure(result, moduleDir, options, settings) {
  if (settings) {
    reportGoBuildNotListed(moduleDir, goFailureReason(result));
  } else {
    console.log("go list -deps command has failed for", moduleDir);
  }
  // A spawn the runtime or a policy denied is neither a missing toolchain nor
  // an engaged fallback; the version probes report that as degraded evidence
  // and the policy entries name the fix.
  if (
    !classifySpawnRestriction(GO_CMD) &&
    result.error &&
    classifyProbeResult(result) === "missing"
  ) {
    recordDegradation("go.toolchain.missing", {
      ecosystem: "go",
      tool: "go",
      impact: "transitive-deps",
      command: "go list -deps ./...",
      detail:
        "The go executable could not be run, so the module graph was not resolved.",
    });
  }
  if (DEBUG_MODE && result.stdout) {
    console.log(redactPackageManagerOutput(result.stdout));
  }
  if (DEBUG_MODE && result.stderr) {
    console.log(redactPackageManagerOutput(result.stderr));
  }
  deferFailOnError(options, {
    ecosystem: "go",
    tool: "go",
    detail: "the go list command failed",
  });
}

/**
 * Print what to check when the go toolchain yields no dependency data.
 */
function printGoSetupHelp() {
  console.log(
    "1. Check if the correct version of golang is installed. Try building the application using go build or make command to troubleshoot.",
  );
  console.log(
    "2. If the application uses private go modules, ensure the environment variable GOPRIVATE is set with the comma-separated repo names.\nEnsure $HOME/.netrc file contains a valid username and password for the private repos.",
  );
  console.log(
    "3. Alternatively, consider generating a post-build SBOM from the built binary using blint. Use the official container image and invoke cdxgen with the arguments `-t binary --lifecycle post-build`.",
  );
}

/**
 * Whether a module holds a Go source file that is part of the project. A module
 * without one has nothing to build on any platform.
 *
 * @param {string} moduleDir Directory of the module
 * @param {Set<string>} leftOut Directories from findLeftOutGoDirs
 * @returns {boolean} True when a .go file belongs to the module
 */
function hasGoSources(moduleDir, leftOut) {
  for (const { dir } of goSourceDirs(moduleDir)) {
    if (!leftOut.has(dir)) {
      return true;
    }
  }
  return false;
}

/**
 * Warn that `go list` matched no package of a module that has Go sources, and
 * record that its dependencies come from go.mod instead.
 *
 * @param {string|undefined} moduleName Name of the module
 * @param {string} location Module directory relative to the scanned one
 */
function reportNoGoPackages(moduleName, location) {
  console.warn(
    `No package of the Go module ${moduleName || ""} in ${location} matches this platform, so its dependencies are read from go.mod and can include modules this platform does not build. Build tags, GOOS/GOARCH and CGO_ENABLED decide which files match.`,
  );
  recordDegradation("go.list-no-packages", {
    ecosystem: "go",
    tool: "go",
    impact: "transitive-deps",
    command: "go list -deps ./...",
    detail:
      "No package of a module matches the platform and build tags of this host, so its dependencies are read from go.mod.",
  });
}

/**
 * Whether vendor/modules.txt describes the dependencies of a module: the one in
 * the scanned directory, or every member of a workspace that `go work vendor`
 * vendored.
 *
 * @param {string} moduleDir Directory of the module
 * @param {Object} scan State of the go.mod scan
 * @returns {boolean} True when the vendor directory is that of the module
 */
function usesScannedVendorDir(moduleDir, scan) {
  return (
    scan.vendorPkgList.length > 0 &&
    (scan.isWorkspaceVendor || resolve(moduleDir) === resolve(scan.scanDir))
  );
}

/**
 * Record the scopes go list or a go.mod gives the dependencies of one module. A
 * component that any module of the scan requires is `required`.
 *
 * @param {Object} scan State of the go.mod scan, which is updated
 * @param {Object[]} [components] Dependencies of the module
 * @param {Map<string, string>} [vendorScopes] Scopes vendor/modules.txt gives,
 *   when go did not answer for a module that uses the vendor directory
 */
function recordGoScopes(scan, components = [], vendorScopes = undefined) {
  for (const { "bom-ref": ref, scope } of components) {
    if (scope && scan.scopes.get(ref) !== "required") {
      scan.scopes.set(ref, vendorScopes?.get(ref) || scope);
    }
  }
}

/**
 * Give the components of a scan the scopes that go list and the go.mod files
 * gave them. A vendored module that neither go list nor a go.mod read in its
 * place names is used by tests, another platform, unset build tags or nothing at
 * all, so it is `optional` once go list answered for the vendor directory.
 *
 * @param {Object[]} pkgList Components, which are updated
 * @param {Object} scan State of the go.mod scan
 */
function applyGoScopes(pkgList, scan) {
  for (const component of pkgList) {
    const ref = component["bom-ref"];
    const isVendored = scan.vendorScopes.has(ref);
    const scope =
      scan.scopes.get(ref) ||
      (isVendored && scan.vendorListed
        ? "optional"
        : scan.vendorScopes.get(ref));
    if (scope) {
      component.scope = scope;
    } else if (isVendored) {
      delete component.scope;
    }
  }
}

/**
 * Read one module from its go.mod, adding the edges of `go mod graph` when its
 * output is given.
 *
 * @param {string} goModFile Path of the module's go.mod
 * @param {Object} scan State of the go.mod scan, which is updated
 * @param {string} [graphOutput] Output of go mod graph
 * @returns {Promise<{component: Object, source: string}>} The module
 */
async function readGoModule(goModFile, scan, graphOutput) {
  if (DEBUG_MODE) {
    console.log(`Parsing ${goModFile}`);
  }
  const parsed = await parseGoModFile(goModFile, scan.gosumMap, {
    graphOutput,
  });
  scan.parsedPkgList = scan.parsedPkgList.concat(parsed.pkgList || []);
  const usesVendorDir = usesScannedVendorDir(dirname(goModFile), scan);
  if (usesVendorDir) {
    scan.vendorListed = false;
  }
  recordGoScopes(
    scan,
    parsed.pkgList,
    usesVendorDir ? scan.vendorScopes : undefined,
  );
  if (parsed.dependenciesList?.length) {
    scan.dependencies = mergeDependencies(
      scan.dependencies,
      parsed.dependenciesList,
      scan.root || parsed.parentComponent,
    );
  }
  return { component: parsed.parentComponent, source: parsed.source };
}

/**
 * Resolve one module with the go toolchain, falling back to its go.mod when
 * `go list` fails. Neither outcome affects the other modules of the scan.
 *
 * @param {string} goModFile Path of the module's go.mod
 * @param {Object} scan State of the go.mod scan, which is updated
 * @returns {Promise<{component: Object, source: string,
 *   resolvedVersion: (string|undefined)}>} The module
 */
async function resolveGoModule(goModFile, scan) {
  const moduleDir = dirname(goModFile);
  if (DEBUG_MODE) {
    console.log("Executing go list -deps in", moduleDir);
  }
  const leftOut = findLeftOutGoDirs(
    moduleDir,
    scan.scanDir,
    scan.options.exclude,
  );
  const { settings } = scan;
  const { result, env } = runGoListDeps(moduleDir, leftOut, settings);
  if (goCommandFailed(result)) {
    // go list fails on private modules and cold caches that go mod graph
    // can still answer for.
    reportGoListFailure(result, moduleDir, scan.options, settings);
    const graph = runGoModGraph(moduleDir, env, settings);
    const graphOutput =
      !goCommandFailed(graph) && graph.stdout ? `${graph.stdout}` : undefined;
    if (!graphOutput && !scan.helpPrinted) {
      scan.helpPrinted = true;
      printGoSetupHelp();
    }
    if (!scan.toolchainFailed) {
      scan.toolchainFailed = true;
      console.log(
        "Manually parsing go.mod files. The resultant BOM would be incomplete.",
      );
    }
    return readGoModule(goModFile, scan, graphOutput);
  }
  const resolvedVersion = resolvedGoVersion(moduleDir, env);
  const listed = await parseGoListDep(`${result.stdout || ""}`, scan.gosumMap, {
    mainModuleDir: moduleDir,
    scanDir: scan.scanDir,
    noticeDirs: scan.noticeDirs,
  });
  let component = listed.parentComponent?.["bom-ref"]
    ? listed.parentComponent
    : undefined;
  const matchedNothing =
    !component && !listed.pkgList?.length && !listed.workspaceModules?.length;
  component =
    component ||
    (await parseGoModFile(goModFile, scan.gosumMap)).parentComponent;
  if (matchedNothing) {
    // go list has nothing to answer from and go.mod decides: only the manifests
    // of the project were checked out, or build tags, the platform or a
    // disabled cgo exclude every Go file. The second case is reported, as
    // another host can build the module.
    if (hasGoSources(moduleDir, leftOut)) {
      reportNoGoPackages(
        component?.name,
        relative(scan.scanDir, moduleDir) || ".",
      );
    }
    if (settings) {
      reportGoBuildNotListed(moduleDir, "no package matches the settings");
    }
    const graph = runGoModGraph(moduleDir, env, settings);
    const manifest = await readGoModule(
      goModFile,
      scan,
      goCommandFailed(graph) ? undefined : `${graph.stdout || ""}`,
    );
    return { ...manifest, resolvedVersion };
  }
  // The graph is filtered against what this module builds. Another module of
  // the scan can build a different version of the same dependency.
  const modulePkgList = [
    // vendor/modules.txt also names modules that this build leaves out.
    ...(!scan.isBuildSelected && resolve(moduleDir) === resolve(scan.scanDir)
      ? scan.vendorPkgList
      : []),
    ...(listed.pkgList || []),
  ];
  scan.pkgList = scan.pkgList.concat(listed.pkgList || []);
  recordGoScopes(scan, listed.pkgList);
  if (usesScannedVendorDir(moduleDir, scan)) {
    scan.vendorListed ??= true;
  }
  // The other members of a go.work workspace are modules of the same project,
  // which no registry holds.
  scan.workspaceModules.push(...(listed.workspaceModules || []));
  const graph = runGoModGraph(moduleDir, env, settings);
  if (goCommandFailed(graph)) {
    deferFailOnError(scan.options, {
      ecosystem: "go",
      tool: "go",
      detail: "the go module graph command failed",
    });
  }
  if (graph.stdout) {
    const rootComponent = scan.root || component;
    const fromGraph = await parseGoModGraph(
      `${graph.stdout}`,
      goModFile,
      scan.gosumMap,
      modulePkgList,
      rootComponent,
    );
    if (fromGraph.pkgList?.length) {
      scan.pkgList = trimComponents(scan.pkgList.concat(fromGraph.pkgList));
    }
    if (fromGraph.dependenciesList?.length) {
      scan.dependencies = mergeDependencies(
        scan.dependencies,
        fromGraph.dependenciesList,
        rootComponent,
      );
    }
  }
  return { component, source: "go-list", resolvedVersion };
}

/**
 * Record on a module's component where its dependencies came from.
 *
 * @param {Object} component Component of the module
 * @param {string} source `go-list`, `go-mod-graph` or `go-mod`
 */
function setGoDependencySource(component, source) {
  component.properties = component.properties || [];
  // A module's own resolution is recorded before the row go list prints for it
  // as a workspace member.
  if (component.properties.some((p) => p.name === "cdx:go:dependencySource")) {
    return;
  }
  component.properties.push({
    name: "cdx:go:dependencySource",
    value: source,
  });
}

/**
 * Whether `go work vendor` wrote a vendor directory, which then holds the
 * dependencies of every member of the workspace.
 *
 * @param {string} path Scanned directory that holds the vendor directory
 * @returns {boolean} True for the vendor directory of a workspace
 */
function hasGoWorkspaceVendorDir(path) {
  const marker = "## workspace";
  const modulesFile = join(path, "vendor", "modules.txt");
  return readScanFileHead(modulesFile, marker.length, path) === marker;
}

/**
 * The go.mod files of the build the settings describe. `--golem-patterns` are
 * relative to the scanned directory, so they select packages of the module
 * there, and golem analyzes that module alone.
 *
 * @param {string} path Directory of the scan
 * @param {string[]} goModFiles go.mod files in the order to read them
 * @param {Object|undefined} settings Build settings from goBuildSettings
 * @returns {{goModFiles: string[], settings: (Object|undefined)}} The files to
 *   read and the settings to read them with
 */
function selectGoBuild(path, goModFiles, settings) {
  if (!settings?.patterns.length) {
    return { goModFiles, settings };
  }
  const own = goModFiles.filter(
    (file) => resolve(dirname(file)) === resolve(path),
  );
  if (own.length) {
    return { goModFiles: own, settings };
  }
  reportGoBuildNotListed(
    path,
    "--golem-patterns needs a go.mod in the scanned directory",
  );
  return { goModFiles, settings: { ...settings, patterns: [] } };
}

/**
 * Create the BOM of the Go modules of a scan. Each go.mod is resolved on its
 * own, and the first one in the selected order is the root component.
 *
 * @param {string} path Directory of the scan
 * @param {Object} options CLI options
 * @param {Object} inputs Inputs of the scan
 * @param {string[]} inputs.goModFiles go.mod files in the order to read them
 * @param {Object} inputs.gosumMap Hashes read from go.sum
 * @param {Object[]} inputs.vendorPkgList Components of vendor/modules.txt
 * @param {Map} inputs.noticeDirs Licence notice directories already read
 * @param {Object} inputs.defaultParent Parent component when no go.mod names one
 * @param {Object} [inputs.settings] Build settings from goBuildSettings
 * @returns {Promise<Object>} The BOM
 */
async function createGoModBom(
  path,
  options,
  { goModFiles, gosumMap, vendorPkgList, noticeDirs, defaultParent, settings },
) {
  // A container or OS file system is only read, never built.
  const isFileSystemScan = hasAnyProjectType(
    ["docker", "oci", "container", "os"],
    options,
    false,
  );
  const goModOnly = isFeatureEnabled(options, "go-mod-only");
  if (settings && (isFileSystemScan || goModOnly)) {
    reportGoBuildNotListed(
      path,
      goModOnly
        ? "the go-mod-only feature flag keeps go from running"
        : "go does not run for a container or file system scan",
    );
    settings = undefined;
  }
  ({ goModFiles, settings } = selectGoBuild(path, goModFiles, settings));
  // Build settings that go reads from GOFLAGS decide which vendored modules the
  // build has, as the options do. They need no handling without a vendor
  // directory, because every go command follows them.
  const isBuildSelected =
    !!settings ||
    (vendorPkgList.length > 0 &&
      !isFileSystemScan &&
      !goModOnly &&
      goFlagsSetBuild(path));
  const scan = {
    scanDir: path,
    options,
    gosumMap,
    noticeDirs,
    vendorPkgList,
    // The scopes vendor/modules.txt gives, by bom-ref. Merging components
    // changes those of vendorPkgList.
    vendorScopes: new Map(vendorPkgList.map((c) => [c["bom-ref"], c.scope])),
    isWorkspaceVendor:
      vendorPkgList.length > 0 && hasGoWorkspaceVendorDir(path),
    // Whether go listed the packages of every module that uses the vendor
    // directory. Undefined as long as no such module was read.
    vendorListed: undefined,
    // The scopes of go list and go.mod, by bom-ref.
    scopes: new Map(),
    settings,
    isBuildSelected,
    // Components from vendor/modules.txt, go list and go mod graph. With build
    // settings those of vendor/modules.txt follow once the build is known.
    pkgList: isBuildSelected ? [] : vendorPkgList,
    // Components read from go.mod files.
    parsedPkgList: [],
    dependencies: [],
    workspaceModules: [],
    root: undefined,
    toolchainFailed: false,
    helpPrinted: false,
  };
  const modules = [];
  let rootModule;
  for (const goModFile of goModFiles) {
    const module =
      isFileSystemScan || goModOnly
        ? await readGoModule(goModFile, scan)
        : await resolveGoModule(goModFile, scan);
    if (!module.component?.["bom-ref"]) {
      continue;
    }
    modules.push({ ...module, goModFile });
    if (!rootModule) {
      rootModule = { ...module, goModFile };
      scan.root = module.component;
      scan.root.type = "application";
    }
  }
  if (!isFileSystemScan) {
    if (goModOnly) {
      recordDegradation("go.mod-only-requested", {
        ecosystem: "go",
        tool: "go",
        impact: "transitive-deps",
        detail:
          "The go-mod-only feature flag asked for go.mod to be read without the go toolchain, so components carry only the declared requires.",
      });
    } else if (scan.toolchainFailed && !classifySpawnRestriction(GO_CMD)) {
      // When the environment itself denies the go command, the version probes
      // record the restriction as degraded evidence and the policy entries
      // name the fix.
      recordDegradation("go.mod-only-fallback", {
        ecosystem: "go",
        tool: "go",
        impact: "transitive-deps",
        detail:
          "The go toolchain could not resolve the module graph, so go.mod was parsed manually and components carry only the declared requires.",
      });
    }
  }
  if (isBuildSelected) {
    // The vendor directory holds every module of go.mod's build, and the
    // settings can leave some of them out. The whole list stays when go did not
    // answer for the vendor directory.
    const inBuild = new Set(scan.pkgList.map((c) => c["bom-ref"]));
    scan.pkgList = vendorPkgList
      .filter((c) => !scan.vendorListed || inBuild.has(c["bom-ref"]))
      .concat(scan.pkgList);
  }
  const parentComponent = scan.root || defaultParent;
  const rootRef = parentComponent["bom-ref"];
  const pkgList = trimComponents(
    scan.pkgList.concat(scan.parsedPkgList),
  ).filter((component) => component["bom-ref"] !== rootRef);
  applyGoScopes(pkgList, scan);
  if (rootModule) {
    setGoDependencySource(parentComponent, rootModule.source);
  }
  // Subcomponents are added once every component is known, because a
  // directory replacement of one module can name another. A module's own
  // resolution comes before the row go list printed for a workspace member.
  const subModules = modules.slice(1).concat(
    scan.workspaceModules.map((component) => ({
      component,
      source: "go-list",
    })),
  );
  for (const { component, source } of subModules) {
    addGoSubComponent(parentComponent, component, pkgList);
    // A module that a directory replacement names stays the component it is.
    const ref = component["bom-ref"];
    const reported =
      pkgList.find((c) => c["bom-ref"] === ref) ||
      parentComponent.components?.find((c) => c["bom-ref"] === ref);
    if (reported) {
      setGoDependencySource(reported, source);
    }
  }
  const { dependencies } = attachGoSourceToolchain(
    parentComponent,
    pkgList,
    scan.dependencies,
    {
      resolvedVersion: rootModule?.resolvedVersion,
      goModFile: rootModule?.goModFile,
      scanDir: path,
    },
  );
  // Local modules have no registry entry to name their repository, so the git
  // checkout does. A file system scan describes installed software, not a
  // checkout of the project.
  if (!isFileSystemScan && rootModule && shouldFetchVCS()) {
    addGoLocalVcsReferences(
      [parentComponent, ...(parentComponent.components || []), ...pkgList],
      modules,
    );
  }
  return buildBomNSData(options, pkgList, "golang", {
    src: path,
    dependencies,
    parentComponent,
    filename: goModFiles.join(", "),
  });
}

/**
 * Real path of a file or directory, so that the paths go prints can be compared
 * with those of the scan.
 *
 * @param {string} path Path
 * @returns {string} Its real path, or the absolute path when it does not exist
 */
function realGoPath(path) {
  try {
    return realpathSync(path);
  } catch (_err) {
    return resolve(path);
  }
}

/**
 * Group the go.sum files of a scan by the build they belong to. The members of a
 * go.work workspace are built together. Any other module is a build of its own,
 * for which go must not read the go.work above it.
 *
 * @param {{dir: string, modules: Object[]}[]} gosumLists Directory and
 *   components of each go.sum
 * @returns {{dir: string, env: (Object|undefined), manifests: string[],
 *   modules: Object[]}[]} The directory and environment of the go commands of
 *   each build, the go.mod and go.work files that hold its replace directives,
 *   and the components its go.sum files name
 */
function groupGoSumBuilds(gosumLists) {
  const builds = new Map();
  for (const { dir, modules } of gosumLists) {
    const goWorkFile = activeGoWorkFile(dir);
    let members = [];
    if (goWorkFile) {
      try {
        const { uses } = parseGoModuleDirs(
          readFileSync(goWorkFile, { encoding: "utf-8" }),
        );
        members = uses.map((use) => resolve(dirname(goWorkFile), use));
      } catch (_err) {
        // Without the list of members, the module is read on its own.
      }
    }
    const isMember = members.some(
      (member) => realGoPath(member) === realGoPath(dir),
    );
    const key = isMember ? goWorkFile : dir;
    if (!builds.has(key)) {
      builds.set(key, {
        dir,
        env:
          goWorkFile && !isMember
            ? goCommandEnv(undefined, { GOWORK: "off" })
            : undefined,
        manifests: isMember
          ? [goWorkFile, ...members.map((member) => join(member, "go.mod"))]
          : [join(dir, "go.mod")],
        modules: [],
      });
    }
    builds.get(key).modules.push(...modules);
  }
  return [...builds.values()];
}

/**
 * The modules that the replace directives of a build put other modules in the
 * place of. go.sum names the replacement, and `go mod why` only knows the module
 * it replaces.
 *
 * @param {string[]} manifests go.mod and go.work files of the build
 * @returns {Map<string, Set<string>>} Paths of the replaced modules by the path
 *   of their replacement
 */
function goReplacedModules(manifests) {
  const replaced = new Map();
  for (const file of manifests) {
    let data;
    try {
      data = readFileSync(file, { encoding: "utf-8" });
    } catch (_err) {
      continue;
    }
    for (const { path, newPath } of parseGoModuleReplacements(data)) {
      if (!replaced.has(newPath)) {
        replaced.set(newPath, new Set());
      }
      replaced.get(newPath).add(path);
    }
  }
  return replaced;
}

/**
 * Ask `go mod why` whether a build needs a package of a module, either under
 * its own path or in the place of a module it replaces.
 *
 * @param {string} name Path of the module as go.sum names it
 * @param {Set<string>} [replacedPaths] Paths of the modules it replaces
 * @param {{dir: string, env: (Object|undefined)}} build Build from
 *   groupGoSumBuilds
 * @returns {{failed: (boolean|undefined), needed: (boolean|undefined)}} See
 *   askGoModWhy. The answer is `needed: false` when go says so for every path
 */
function isGoSumModuleNeeded(name, replacedPaths, build) {
  let needed = false;
  for (const modulePath of new Set([...(replacedPaths || []), name])) {
    const answer = askGoModWhy(modulePath, build);
    if (answer.failed || answer.needed) {
      return answer;
    }
    if (answer.needed === undefined) {
      needed = undefined;
    }
  }
  return { needed };
}

/**
 * Run `go mod why` for one module.
 *
 * @param {string} modulePath Path of the module
 * @param {{dir: string, env: (Object|undefined)}} build Build from
 *   groupGoSumBuilds
 * @returns {Object} safeSpawnSync result
 */
function runGoModWhy(modulePath, { dir, env }) {
  if (DEBUG_MODE) {
    console.log(`go mod why -m -vendor -- ${modulePath}`);
  }
  // The module path comes from the scanned project; `--` ends the options so go
  // never reads it as one.
  return safeSpawnSync(
    GO_CMD,
    ["mod", "why", "-m", "-vendor", "--", modulePath],
    { cwd: dir, ...(env && { env }) },
  );
}

/**
 * Ask `go mod why` whether a build needs a package of a module.
 *
 * @param {string} modulePath Path of the module
 * @param {{dir: string, env: (Object|undefined)}} build Build from
 *   groupGoSumBuilds
 * @returns {{failed: (boolean|undefined), needed: (boolean|undefined)}} Whether
 *   the command failed, and the answer, undefined when go gave none
 */
function askGoModWhy(modulePath, build) {
  let result = runGoModWhy(modulePath, build);
  // go says that a module is not needed, with status 0, when it could not
  // download the sources that would show the need. It names a module it
  // downloads on stderr, and names it again the next time only when the download
  // failed.
  const isUnverified = () =>
    isGoModWhyNotNeeded(`${result.stdout || ""}`) &&
    `${result.stderr || ""}`.includes("go: downloading ");
  if (!goCommandFailed(result) && isUnverified()) {
    result = runGoModWhy(modulePath, build);
  }
  if (goCommandFailed(result) || isUnverified()) {
    if (DEBUG_MODE) {
      if (result.stdout) {
        console.log(redactPackageManagerOutput(result.stdout));
      }
      if (result.stderr) {
        console.log(redactPackageManagerOutput(result.stderr));
      }
    }
    return { failed: true };
  }
  const output = `${result.stdout || ""}`;
  if (isGoModWhyNotNeeded(output)) {
    return { needed: false };
  }
  // The last line of the import chain is a package of the module:
  // github.com/golang/protobuf/proto for github.com/golang/protobuf
  const whyPkg = parseGoModWhy(output);
  return {
    needed:
      whyPkg === modulePath ||
      whyPkg?.startsWith(`${modulePath}/`) ||
      undefined,
  };
}

/**
 * Scope the modules of the go.sum files of a scan with `go mod why`, which
 * answers for the module it runs in. A module that one build needs is
 * `required`. A module is `optional` only when go answered for every module of
 * each build that names it and none needs it: once go mod why fails, the
 * answers are incomplete, and a tool failure is not evidence that a module is
 * unused.
 *
 * @param {{dir: string, modules: Object[]}[]} gosumLists Directory and
 *   components of each go.sum. The components are updated
 */
function scopeGoSumModules(gosumLists) {
  const needed = new Set();
  const unneeded = new Set();
  const undecided = new Set();
  for (const build of groupGoSumBuilds(gosumLists)) {
    const names = new Set(build.modules.map(({ name }) => name));
    const replaced = goReplacedModules(build.manifests);
    const neededHere = new Set();
    const unneededHere = new Set();
    let failed = false;
    for (const name of names) {
      // One build that needs the module is enough.
      if (needed.has(name)) {
        continue;
      }
      const answer = isGoSumModuleNeeded(name, replaced.get(name), build);
      if (answer.failed) {
        failed = true;
        break;
      }
      if (answer.needed) {
        needed.add(name);
        neededHere.add(name);
      } else if (answer.needed === false) {
        unneededHere.add(name);
      }
    }
    for (const name of names) {
      (!failed && unneededHere.has(name) ? unneeded : undecided).add(name);
    }
    // go mod why answers for a module path, but go.sum also names versions
    // that only took part in version selection. Only a version whose content
    // go.sum holds a checksum for was ever downloaded, and of those, MVS
    // builds the highest.
    const builtVersions = new Map();
    for (const { _integrity, name, version } of build.modules) {
      const built = builtVersions.get(name);
      if (_integrity && (!built || compareGoVersions(version, built) > 0)) {
        builtVersions.set(name, version);
      }
    }
    for (const component of build.modules) {
      if (
        neededHere.has(component.name) &&
        builtVersions.get(component.name) === component.version
      ) {
        component.scope = "required";
      }
    }
  }
  for (const { modules } of gosumLists) {
    for (const component of modules) {
      const { name } = component;
      if (!component.scope && unneeded.has(name) && !undecided.has(name)) {
        component.scope = "optional";
      }
    }
  }
  if (DEBUG_MODE) {
    console.log(
      `Required packages: ${needed.size}, not needed: ${unneeded.size}, undecided: ${undecided.size}`,
    );
  }
}

/**
 * List the Go modules whose source is in an image, as the Go toolchain has its
 * own dependencies, and the standard library of each toolchain. Those in
 * programs are read from the programs.
 *
 * @param {string} path Scanned directory
 * @param {Object} options CLI options
 * @param {Object} parentComponent Subject of the scan
 * @returns {Promise<Object>} BOM object
 */
async function createVendoredGoBom(path, options, parentComponent) {
  const files = getAllFiles(path, "**/vendor/modules.txt", options);
  const pkgList = [];
  for (const file of files) {
    const project = dirname(dirname(file));
    const goRoot = findGoRoot(join(project, "go.mod"), path);
    const version =
      goRoot && readGoToolchainVersion(goRoot, resolve(path))?.version;
    if (version) {
      pkgList.push(goStdlibComponent(`go${version}`));
    }
    const goSum = join(project, "go.sum");
    const hashes = isScanFile(goSum, path)
      ? parseGosumHashes(readFileSync(goSum, { encoding: "utf-8" }))
      : {};
    pkgList.push(
      ...(await parseGoModulesTxt(file, hashes, { presentIn: path })),
    );
  }
  if (!pkgList.length) {
    return {};
  }
  return buildBomNSData(options, trimComponents(pkgList), "golang", {
    src: path,
    dependencies: [],
    parentComponent,
    filename: files.join(", "),
  });
}

/**
 * Function to create bom string for Go projects
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object | undefined>} Promise resolving to a BOM object or `undefined`
 */
export async function createGoBom(path, options) {
  let pkgList = [];
  const dependencies = [];
  const parentComponent = createDefaultParentComponent(path, "golang", options);
  // Is this a binary file
  let maybeBinary;
  try {
    maybeBinary = statSync(path).isFile();
  } catch (_err) {
    maybeBinary = false;
  }
  if (maybeBinary || options?.lifecycle?.includes("post-build")) {
    return createBinaryBom(path, options);
  }
  if (listsInstalledOnly(["go"], options)) {
    return createVendoredGoBom(path, options, parentComponent);
  }
  const settings = goBuildSettings(options);

  // Read in go.sum and merge all go.sum files.
  const gosumFiles = findProjectFiles(
    path,
    `${options.multiProject ? "**/" : ""}go.sum`,
    options,
  );

  // If USE_GOSUM is true|1, generate BOM components only using go.sum. The
  // go-mod-only feature flag wins over it.
  const useGosum =
    !isFeatureEnabled(options, "go-mod-only") &&
    readEnvironmentVariable("USE_GOSUM") &&
    ["true", "1"].includes(readEnvironmentVariable("USE_GOSUM"));
  if (useGosum && gosumFiles.length) {
    if (settings) {
      reportGoBuildNotListed(path, "USE_GOSUM asks for the modules of go.sum");
    }
    console.warn(
      "Using go.sum to generate BOMs for go projects may return an inaccurate representation of transitive dependencies.\nSee: https://github.com/golang/go/wiki/Modules#is-gosum-a-lock-file-why-does-gosum-include-information-for-module-versions-i-am-no-longer-using\n",
      "Set USE_GOSUM=false to generate BOMs using go.mod as the dependency source of truth.",
    );
    const gosumLists = [];
    for (const f of gosumFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const gosumData = readFileSync(f, { encoding: "utf-8" });
      gosumLists.push({
        dir: dirname(f),
        modules: await parseGosumData(gosumData),
      });
    }
    scopeGoSumModules(gosumLists);
    pkgList = gosumLists.flatMap(({ modules }) => modules);
    return buildBomNSData(options, pkgList, "golang", {
      src: path,
      dependencies,
      parentComponent,
      filename: gosumFiles.join(", "),
    });
  }

  // If USE_GOSUM is false, generate BOM components using go.mod.
  const gosumMap = {};
  if (gosumFiles.length) {
    for (const f of gosumFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const gosumData = readFileSync(f, { encoding: "utf-8" });
      // Only the hashes are needed here; reading them costs no registry
      // round trip. The components come from go.mod and the go list output.
      Object.assign(gosumMap, parseGosumHashes(gosumData));
    }
  }

  // Read in data from Gopkg.lock files if they exist
  const gopkgLockFiles = findProjectFiles(
    path,
    `${options.multiProject ? "**/" : ""}Gopkg.lock`,
    options,
  );

  // Read in go.mod files and parse BOM components with checksums from gosumData
  const gomodFiles = findProjectFiles(
    path,
    `${options.multiProject ? "**/" : ""}go.mod`,
    options,
  );
  // The licence notice directories read in this scan, so that modules that
  // lead to one directory embed its notices once.
  const goNoticeDirs = new Map();
  // Collect any vendored dependencies
  const modulesTxtFiles = getAllFiles(path, "vendor/**/modules.txt", options);
  for (const f of modulesTxtFiles) {
    const dlist = await parseGoModulesTxt(f, gosumMap, {
      noticeDirs: goNoticeDirs,
    });
    pkgList = pkgList.concat(dlist);
  }
  if (gomodFiles.length) {
    return createGoModBom(path, options, {
      goModFiles: selectGoModFiles(path, gomodFiles, {
        keepAll: hasAnyProjectType(
          ["docker", "oci", "container", "os"],
          options,
          false,
        ),
      }),
      gosumMap,
      vendorPkgList: pkgList,
      noticeDirs: goNoticeDirs,
      defaultParent: parentComponent,
      settings,
    });
  }
  if (gopkgLockFiles.length) {
    for (const f of gopkgLockFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const gopkgData = readFileSync(f, {
        encoding: "utf-8",
      });
      const dlist = await parseGopkgData(gopkgData);
      if (dlist?.length) {
        pkgList = pkgList.concat(dlist);
      }
    }
    return buildBomNSData(options, pkgList, "golang", {
      src: path,
      dependencies,
      parentComponent,
      filename: gopkgLockFiles.join(", "),
    });
  }
  return {};
}

/**
 * Whether the cargo executable answers a version probe.
 *
 * A cargo command run through a shell — the Windows path — reports an absent
 * executable as a non-zero exit with the shell's own complaint on stderr, not
 * as a spawn error, so a failed build alone cannot tell a missing toolchain
 * from a broken project. The probe answers that question directly.
 *
 * @param {string} cwd Directory to probe from.
 * @returns {boolean} True when cargo answered.
 */
function cargoAnswersVersion(cwd) {
  const probe = safeSpawnSync(CARGO_CMD, ["--version"], {
    cdxgenActivity: {
      kind: "probe",
      metadata: { tool: "cargo" },
      probeType: "build-tool-availability",
    },
    cwd,
    encoding: "utf-8",
    shell: isWin,
  });
  return classifyProbeResult(probe) === "found";
}

/**
 * Function to create bom string for Rust projects
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object|undefined>} Promise resolving to a BOM object or undefined
 */
/**
 * Run `cargo metadata` for a manifest and return its parsed resolve graph.
 *
 * The lock file is the union of every dependency kind and every target triple,
 * so it cannot answer which crates are dev-only or platform-gated. Only
 * `cargo metadata` carries that, per dependency edge, in `resolve.nodes[].deps[].dep_kinds`.
 *
 * @param {string} cargoTomlFile Manifest path
 * @param {string} [filterPlatform] Target triple to resolve the graph for
 * @param {Object} options CLI options
 * @param {Map<string, object|undefined>} [metadataCache] Results of this scan,
 *   so the dep-info collection and the dependency-kind annotation share one
 *   `cargo metadata` run per manifest and platform
 * @returns {object|undefined} Parsed `cargo metadata` output
 */
function runCargoMetadata(
  cargoTomlFile,
  filterPlatform,
  options,
  metadataCache,
) {
  // cargo reads `.cargo/config.toml` (rustc, rustc-wrapper, [env]) and rustup
  // reads `rust-toolchain.toml` from the working directory, and `cargo
  // metadata` runs rustc to learn the target. Without permission to run the
  // project's tooling, cargo starts outside the project and stays offline.
  const toolingAllowed = isProjectToolingAllowed(options);
  const cacheKey = `${cargoTomlFile}|${filterPlatform || ""}|${toolingAllowed}`;
  if (metadataCache?.has(cacheKey)) {
    return metadataCache.get(cacheKey);
  }
  const remember = (metadata) => {
    metadataCache?.set(cacheKey, metadata);
    return metadata;
  };
  const basePath = toolingAllowed ? dirname(cargoTomlFile) : getTmpDir();
  const platformArgs = filterPlatform
    ? ["--filter-platform", filterPlatform]
    : [];
  if (!toolingAllowed) {
    platformArgs.push("--offline");
  }
  // `--locked` keeps the user's lock file untouched; a workspace that is out of
  // date with its lock file needs the retry without it.
  for (const lockArgs of [["--locked"], []]) {
    const cargoArgs = [
      "metadata",
      "--format-version",
      "1",
      "--manifest-path",
      cargoTomlFile,
      ...platformArgs,
      ...lockArgs,
    ];
    if (DEBUG_MODE) {
      console.log("Executing", CARGO_CMD, cargoArgs.join(" "), "in", basePath);
    }
    const result = safeSpawnSync(CARGO_CMD, cargoArgs, {
      cwd: basePath,
      shell: isWin,
    });
    if (result.status === 0 && !result.error && result.stdout) {
      try {
        return remember(JSON.parse(result.stdout));
      } catch (err) {
        if (DEBUG_MODE) {
          console.log(`Unable to parse the cargo metadata output: ${err}`);
        }
        return remember(undefined);
      }
    }
    if (DEBUG_MODE) {
      console.log(
        redactPackageManagerOutput(result.error),
        redactPackageManagerOutput(result.stderr),
      );
    }
  }
  return remember(undefined);
}

/**
 * Annotate cargo components with their dependency kind, platform gate and
 * scope.
 *
 * With `--deep`, the edge kinds come from `cargo metadata` and are exact at
 * every depth. Otherwise they are recovered from the manifests, which is exact
 * for the dependencies a workspace member declares and inherited below them.
 *
 * @param {object[]} pkgList Components to annotate
 * @param {object[]} dependencyTree Lockfile dependency relationships
 * @param {string[]} cargoFiles Manifest paths
 * @param {Map<string, string>} manifestRootKeys Manifest path to root component key
 * @param {object} options CLI options
 * @param {Map<string, object|undefined>} [metadataCache] Shared `cargo
 *   metadata` results of this scan, so a manifest already resolved for the
 *   dep-info collection is not asked again
 * @param {Map<string, object>} [manifestCache] Manifests parsed so far in this scan
 * @param {string} [scanRoot] Directory being scanned
 */
function annotateCargoDependencyKinds(
  pkgList,
  dependencyTree,
  cargoFiles,
  manifestRootKeys,
  options,
  metadataCache,
  manifestCache,
  scanRoot,
) {
  if (!pkgList?.length) {
    return;
  }
  const allEdges = new Map();
  if (options?.deep) {
    const rollups = new Map();
    const packageInfo = new Map();
    const visitedWorkspaceRoots = new Set();
    // The keys that survive resolution for the requested target triple. The
    // unfiltered graph still supplies the kinds, because a crate's kind does
    // not change with the triple.
    const targetIncludedKeys = CARGO_TARGET ? new Set() : undefined;
    let targetFilterApplied = !CARGO_TARGET;
    let anyMetadata = false;
    let everyMetadata = true;
    for (const cargoTomlFile of cargoFiles) {
      const metadata = runCargoMetadata(
        cargoTomlFile,
        undefined,
        options,
        metadataCache,
      );
      if (!metadata) {
        everyMetadata = false;
        continue;
      }
      // Every member of a workspace answers with the same resolve graph.
      const workspaceRoot = metadata.workspace_root || cargoTomlFile;
      if (visitedWorkspaceRoots.has(workspaceRoot)) {
        anyMetadata = true;
        continue;
      }
      visitedWorkspaceRoots.add(workspaceRoot);
      anyMetadata = true;
      if (CARGO_TARGET) {
        const targetMetadata = runCargoMetadata(
          cargoTomlFile,
          CARGO_TARGET,
          options,
          metadataCache,
        );
        if (targetMetadata) {
          for (const key of parseCargoMetadataResolve(targetMetadata)
            .resolvedKeys) {
            targetIncludedKeys.add(key);
          }
          targetFilterApplied = true;
        } else {
          console.warn(
            `cargo metadata could not resolve the dependency graph for the target ${CARGO_TARGET}. The components are not filtered by target.`,
          );
        }
      }
      const graph = parseCargoMetadataResolve(metadata);
      for (const [key, value] of graph.packageInfo) {
        packageInfo.set(key, value);
      }
      for (const [key, value] of graph.edges) {
        allEdges.set(key, [...(allEdges.get(key) || []), ...value]);
      }
      for (const [key, value] of rollupCargoDependencyKinds(graph)) {
        const existing = rollups.get(key);
        if (!existing) {
          rollups.set(key, value);
          continue;
        }
        // A crate that is a runtime dependency of any workspace in the scan is
        // a runtime dependency of the BOM.
        for (const kind of value.kinds) {
          existing.kinds.add(kind);
        }
        for (const target of value.targets) {
          existing.targets.add(target);
        }
        const precedence = ["root", "runtime", "build", "dev"];
        if (
          precedence.indexOf(value.kind) < precedence.indexOf(existing.kind)
        ) {
          existing.kind = value.kind;
          existing.targetGated = value.targetGated;
        } else if (value.kind === existing.kind && !value.targetGated) {
          existing.targetGated = false;
        }
      }
    }
    if (anyMetadata && rollups.size) {
      applyCargoDependencyKindMetadata(pkgList, rollups, packageInfo, {
        resolveIsComplete: everyMetadata,
        filterPlatform: targetFilterApplied ? CARGO_TARGET : undefined,
        targetIncludedKeys: targetFilterApplied
          ? targetIncludedKeys
          : undefined,
      });
      // A `-sys` crate puts a C library into the artifact that the cargo
      // dependency graph itself cannot describe.
      const nativeLibraries = buildCargoNativeLibraryComponents(
        packageInfo,
        allEdges,
        rollups,
      );
      if (nativeLibraries.components.length) {
        pkgList.push(...nativeLibraries.components);
        if (dependencyTree) {
          dependencyTree.push(...nativeLibraries.dependencies);
        }
      }
      return;
    }
    recordDegradation("rust.cargo-metadata-unavailable", {
      ecosystem: "rust",
      tool: "cargo",
      impact: "components",
      command: `${basename(CARGO_CMD)} metadata`,
      detail:
        "cargo metadata could not be executed, so dependency kinds and platform gates were recovered from the manifests alone.",
    });
  }
  if (!dependencyTree?.length || !manifestRootKeys.size) {
    return;
  }
  const declaredEdgesByRoot = new Map();
  for (const [cargoTomlFile, rootKey] of manifestRootKeys) {
    if (!rootKey) {
      continue;
    }
    const declaredEdges = parseCargoManifestDependencyKinds(cargoTomlFile, {
      includeWorkspaceMembers: !options.multiProject,
      manifestCache,
      scanRoot,
    });
    const existing = declaredEdgesByRoot.get(rootKey);
    if (!existing) {
      declaredEdgesByRoot.set(rootKey, declaredEdges);
      continue;
    }
    for (const [name, value] of declaredEdges) {
      const knownEdge = existing.get(name);
      if (!knownEdge) {
        existing.set(name, value);
        continue;
      }
      for (const kind of value.kinds) {
        knownEdge.kinds.add(kind);
      }
      for (const target of value.targets) {
        knownEdge.targets.add(target);
      }
    }
  }
  const graph = buildCargoLockDependencyGraph(
    dependencyTree,
    declaredEdgesByRoot,
  );
  applyCargoDependencyKindMetadata(pkgList, rollupCargoDependencyKinds(graph));
}

/**
 * Collect the dep-info files rustc wrote for a Rust scan and key them by
 * package name.
 *
 * `cargo metadata` names the directory cargo builds in, which
 * `CARGO_TARGET_DIR` or a `[build] build-dir` setting can move out of the
 * scanned tree, and maps every crate name to its package name, which differs
 * for hyphenated packages. The metadata-reported directories are trusted even
 * outside the scan root; the glob under the scan root never is, and a monorepo
 * keeps a target directory per subproject, so the glob pattern gains a
 * subdirectory prefix in multi-project mode. Without metadata, the glob plus
 * the lock file's package names keep the collection working.
 *
 * @param {string} scanPath Directory the scan was asked for
 * @param {string[]} cargoFiles Manifest paths cargo check ran on
 * @param {string[]} cargoLockFiles Lock file paths in the scan
 * @param {Object} options CLI options
 * @param {Map<string, object|undefined>} [metadataCache] Shared `cargo
 *   metadata` results of this scan, filled here and reused by the
 *   dependency-kind annotation
 * @returns {Object} pkgFilesMap Dep-info files per package name
 */
function collectRustDepInfo(
  scanPath,
  cargoFiles,
  cargoLockFiles,
  options,
  metadataCache,
) {
  const crateToPackage = new Map();
  const knownPackages = new Set();
  const buildDirectories = new Set();
  const workspaces = new Map();
  if (options.deep && cargoFiles.length) {
    for (const cargoTomlFile of cargoFiles) {
      const metadata = runCargoMetadata(
        cargoTomlFile,
        undefined,
        options,
        metadataCache,
      );
      if (!metadata) {
        continue;
      }
      // Rust 1.100 writes every dep-info file under the build directory,
      // which differs from the target directory when `[build] build-dir` is
      // set; both are globbed so a stale tree of either layout is read.
      const workspaceBuildDirectories = [
        metadata.build_directory,
        metadata.target_directory,
      ]
        .filter((buildDir) => typeof buildDir === "string" && buildDir)
        .map((buildDir) => resolve(buildDir));
      for (const buildDir of workspaceBuildDirectories) {
        buildDirectories.add(buildDir);
      }
      let workspace;
      if (
        typeof metadata.workspace_root === "string" &&
        metadata.workspace_root
      ) {
        const root = resolve(metadata.workspace_root);
        workspace = workspaces.get(root) || {
          root,
          buildDirectories: workspaceBuildDirectories,
          members: new Set(),
        };
        workspaces.set(root, workspace);
      }
      const memberIds = new Set(metadata.workspace_members || []);
      for (const pkg of metadata.packages || []) {
        if (!pkg?.name) {
          continue;
        }
        knownPackages.add(pkg.name);
        if (memberIds.has(pkg.id)) {
          workspace?.members.add(pkg.name);
        }
        for (const target of pkg.targets || []) {
          // Every package with a build script has a target named
          // `build_script_build`, so those are attributed by their directory
          // in collectCargoDepInfoFiles instead of by name.
          if (!target?.name || (target.kind || []).includes("custom-build")) {
            continue;
          }
          // rustc replaces hyphens with underscores in artifact file names,
          // so each target is registered under both spellings.
          for (const crateName of new Set([
            target.name,
            target.name.replaceAll("-", "_"),
          ])) {
            if (!crateToPackage.has(crateName)) {
              crateToPackage.set(crateName, pkg.name);
            }
          }
        }
      }
    }
  }
  for (const cargoLockFile of cargoLockFiles) {
    for (const packageName of cargoLockPackageNames(cargoLockFile)) {
      knownPackages.add(packageName);
    }
  }
  const seenFiles = new Set();
  const makeDFiles = [];
  const addDepInfoFiles = (files) => {
    for (const dfile of files) {
      const key = resolve(dfile);
      if (!seenFiles.has(key)) {
        seenFiles.add(key);
        makeDFiles.push(dfile);
      }
    }
  };
  addDepInfoFiles(
    getAllFiles(
      scanPath,
      `${options.multiProject ? "**/" : ""}target/**/*.d`,
      options,
    ),
  );
  for (const buildDir of buildDirectories) {
    addDepInfoFiles(getAllFiles(buildDir, "**/*.d", {}));
  }
  if (!makeDFiles.length) {
    return {};
  }
  // Every source is recorded relative to the scanned directory, whichever
  // workspace compiled it. A scan of one member of a larger workspace also
  // meets sources outside of that directory, which are named relative to the
  // workspace root.
  const scanRoot = resolve(scanPath);
  const outerRoots = [...workspaces.keys()].filter((root) => {
    const inside = relative(scanRoot, root);
    return inside === ".." || inside.startsWith(`..${sep}`);
  });
  return collectCargoDepInfoFiles(makeDFiles, {
    crateToPackage,
    knownPackages: knownPackages.size ? knownPackages : undefined,
    crateRoot: [scanRoot, ...outerRoots],
    workspaces: [...workspaces.values()],
  });
}

export async function createRustBom(path, options) {
  // Is this a binary file
  let maybeBinary;
  try {
    maybeBinary = statSync(path).isFile();
  } catch (_err) {
    maybeBinary = false;
  }
  if (maybeBinary || options?.lifecycle?.includes("post-build")) {
    return createBinaryBom(path, options);
  }

  // This function assumes that the given path is prioritized, i.e that the
  // Cargo.toml-file directly inside the directory `path` (or the one in the
  // shortest distance from the `path` directory) will be the first returned
  // object. If that assumption is broken, the parent component may be
  // inaccurate.
  const cargoFiles = findProjectFiles(
    path,
    `${options.multiProject ? "**/" : ""}Cargo.toml`,
    options,
  );
  const lockFiles = rememberCargoLockFiles(cargoFiles);
  try {
    return await createCargoProjectBom(path, cargoFiles, options);
  } finally {
    // An install may leave the lock file it generated for a project without
    // one. A scan that must not install leaves nothing behind.
    lockFiles.restore({ removeCreated: !isDependencyInstallAllowed(options) });
  }
}

/**
 * Create the BOM of a Rust project from its manifests, its lock files and,
 * where cargo may run, what cargo reports about them.
 *
 * @param {string} path Directory the scan was asked for
 * @param {string[]} cargoFiles Manifest paths, the project's own first
 * @param {Object} options CLI options
 * @returns {Promise<Object>} Promise resolving to a BOM object
 */
async function createCargoProjectBom(path, cargoFiles, options) {
  let pkgList = [];
  let parentComponent = {};
  // `cargo check` compiles the project, running its build scripts and
  // procedural macros, so --deep runs it only when the project's own tooling
  // may run.
  const cargoToolingAllowed = isProjectToolingAllowed(options);
  if (
    options.deep &&
    cargoFiles.length &&
    !cargoToolingAllowed &&
    !hasAnyProjectType(["oci"], options, false)
  ) {
    reportProjectToolingSkipped(
      options,
      null,
      "Skipping 'cargo check' since dependency installation is disabled. Build scripts and procedural macros are not run, so the files each crate uses are not recorded.",
    );
  }
  // Attempt to build or generate lock files automatically
  for (const f of cargoFiles) {
    // If there are no cargo.lock files, we can attempt a cargo install when
    //    options.deep is true or options.lifecycle == build or post-build with installDeps
    // Why the need for installDeps? It currently defaults to true, so let's obey if someone wants no installs
    if (
      (options.deep &&
        cargoToolingAllowed &&
        !hasAnyProjectType(["oci"], options, false)) ||
      (options.installDeps &&
        !safeExistsSync(f.replace(".toml", ".lock")) &&
        ["build", "post-build"].includes(options.lifecycle))
    ) {
      const basePath = dirname(f);
      const cargoArgs = options.deep
        ? ["check", "--all-features", "--manifest-path", f]
        : ["generate-lockfile", "--manifest-path", f];
      if (!DEBUG_MODE) {
        cargoArgs.push("--quiet");
      }
      if (DEBUG_MODE) {
        console.log(
          "Executing ",
          CARGO_CMD,
          cargoArgs.join(" "),
          "in",
          basePath,
        );
      }
      const cargoInstallResult = safeSpawnSync(CARGO_CMD, cargoArgs, {
        cwd: basePath,
        shell: isWin,
      });
      if (cargoInstallResult.status !== 0 || cargoInstallResult.error) {
        console.error("Error running the cargo command");
        console.log(
          redactPackageManagerOutput(cargoInstallResult.error),
          redactPackageManagerOutput(cargoInstallResult.stderr),
        );
        // A spawn the runtime or a policy denied is neither a missing
        // toolchain nor an engaged fallback; the version probes record
        // that as degraded evidence.
        const toolchainMissing = cargoInstallResult.error
          ? classifyProbeResult(cargoInstallResult) === "missing"
          : !cargoAnswersVersion(basePath);
        if (!classifySpawnRestriction(CARGO_CMD) && toolchainMissing) {
          recordDegradation("rust.toolchain.missing", {
            ecosystem: "rust",
            tool: "cargo",
            impact: "transitive-deps",
            command: `${basename(CARGO_CMD)} ${cargoArgs.join(" ")}`,
            detail:
              "The cargo executable could not be run, so the lock file could not be generated.",
          });
        }
        deferFailOnError(options, {
          ecosystem: "rust",
          tool: "cargo",
          detail: "the cargo command failed",
        });
      }
    }
  }
  const cargoLockFiles = findProjectFiles(
    path,
    `${options.multiProject ? "**/" : ""}Cargo.lock`,
    options,
  );
  // After running cargo check, dep-info files record which sources each
  // crate compiled. They are keyed by package name, which is what the
  // parsers look up, and filtered against the lock file's packages. The
  // metadata the collection asks for is cached and reused by the
  // dependency-kind annotation below, so a scan runs one `cargo metadata`
  // per manifest and platform, as before this collection existed.
  const cargoMetadataCache = new Map();
  let pkgFilesMap = {};
  if (options.deep || ["build", "post-build"].includes(options.lifecycle)) {
    pkgFilesMap = collectRustDepInfo(
      path,
      cargoFiles,
      cargoLockFiles,
      options,
      cargoMetadataCache,
    );
  }
  const cargoLockMode = cargoLockFiles.length;
  if (cargoFiles.length && !cargoLockMode) {
    recordDegradation("rust.cargo-lock-missing", {
      ecosystem: "rust",
      tool: "cargo",
      impact: "transitive-deps",
      detail:
        "No Cargo.lock was found beside the manifest, so components carry the declared dependencies without locked versions or the resolved crate graph.",
    });
  }
  const manifestRootKeys = new Map();
  // Every manifest is looked at together with the workspace root above it, the
  // members of that workspace and the crates its path dependencies name. Both
  // caches live for this scan, so each manifest is parsed and each member map
  // built once, however many manifests refer to it.
  const manifestCache = new Map();
  const workspaceMemberCache = new Map();
  for (const f of cargoFiles) {
    if (DEBUG_MODE) {
      console.log(`Parsing ${f}`);
    }
    const dlist = await parseCargoTomlData(f, cargoLockMode, pkgFilesMap, {
      includeWorkspaceMembers: !options.multiProject,
      manifestCache,
      workspaceMemberCache,
      scanRoot: path,
    });
    if (dlist?.length) {
      manifestRootKeys.set(f, cargoComponentKey(dlist[0]));
      // The manifest's own crate names the project whether or not a lock file
      // resolves it, so it becomes the parent component either way.
      if (!Object.keys(parentComponent).length) {
        parentComponent = dlist[0];
        parentComponent.type = "application";
        parentComponent.components = [];
        if (DEBUG_MODE) {
          console.log(
            `Assigning parent component "${parentComponent.name}" from ${f}`,
          );
        }
      } else {
        parentComponent.components.push(dlist[0]);
      }
      if (!cargoLockMode) {
        // Without a lock file the declared dependencies of the manifest are
        // the only inventory there is; the crate itself is the subject above.
        pkgList = pkgList.concat(dlist.slice(1));
      }
    }
  }
  let dependencyTree = [];
  // mergeDependencies rebuilds the whole list it is given, so the lists of
  // every lock file and manifest are collected and merged once.
  const cargoDependencies = [];
  if (cargoLockMode) {
    for (const f of cargoLockFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const dlist = await parseCargoData(f, false, pkgFilesMap);
      for (const apkg of dlist || []) {
        pkgList.push(apkg);
      }

      if (DEBUG_MODE) {
        console.log(`Constructing dependency tree from ${f}`);
      }
      const cargoLockData = readFileSync(f, { encoding: "utf-8" });
      const fileDependencylist = parseCargoDependencyData(cargoLockData, f);
      for (const adep of fileDependencylist || []) {
        cargoDependencies.push(adep);
      }
    }
  }
  for (const f of cargoFiles) {
    const manifestDependencyList = parseCargoManifestDependencyData(f, {
      includeWorkspaceMembers: !options.multiProject,
      manifestCache,
      workspaceMemberCache,
      scanRoot: path,
    });
    for (const adep of manifestDependencyList || []) {
      cargoDependencies.push(adep);
    }
  }
  if (cargoDependencies.length) {
    dependencyTree = mergeDependencies(
      dependencyTree,
      cargoDependencies,
      parentComponent,
    );
  }
  if (cargoLockMode) {
    annotateCargoDependencyKinds(
      pkgList,
      dependencyTree,
      cargoFiles,
      manifestRootKeys,
      options,
      cargoMetadataCache,
      manifestCache,
      path,
    );
  }
  return buildBomNSData(options, pkgList, "cargo", {
    src: path,
    filename: cargoLockFiles.join(", "),
    dependencies: dependencyTree,
    parentComponent,
  });
}

/**
 * Parses a `.crate` file name into a CycloneDX component (name, version, purl,
 * bom-ref, and source/cache properties). Returns undefined when the file name
 * does not match the `name-version` convention.
 *
 * @param {string} crateFile Absolute path to a `.crate` archive
 * @returns {object|undefined} Component object or undefined
 */
export function buildCargoCacheComponent(crateFile) {
  const crateFileName = basename(crateFile, ".crate");
  const nameVersionMatch = crateFileName.match(/^(.+)-([0-9][A-Za-z0-9.+-]*)$/);
  if (!nameVersionMatch) {
    return undefined;
  }
  const [, name, version] = nameVersionMatch;
  const purl = build({
    type: "cargo",
    namespace: "" || null,
    name: name,
    version: version || null,
  });
  return {
    "bom-ref": decodeURIComponent(purl),
    group: "",
    name,
    properties: [
      {
        name: "internal:SrcFile",
        value: crateFile,
      },
      {
        name: "cdx:cargo:cacheSource",
        value: "registry-cache",
      },
    ],
    purl,
    type: "library",
    version,
  };
}

/**
 * Enriches a cargo cache component with a SHA-256 hash and filename-based
 * identity evidence (confidence 0.5), and with what the archive's own manifest
 * says: its licence, description and repository, read from the archive without
 * extracting it anywhere. Hash computation failures are ignored.
 *
 * @param {string} crateFile Absolute path to the `.crate` archive
 * @param {object} [component] Component produced by `buildCargoCacheComponent`
 * @returns {Promise<object|undefined>} The enriched component or undefined
 */
export async function enrichCargoCacheComponent(crateFile, component) {
  if (!component) {
    return undefined;
  }
  try {
    component.hashes = [
      {
        alg: "SHA-256",
        content: await checksumFile("sha256", crateFile),
      },
    ];
  } catch {
    // continue without hashes
  }
  const archive = await readCrateArchiveValues(
    crateFile,
    component.name,
    component.version,
  );
  if (archive) {
    if (archive.values.license && !component.license) {
      component.license = archive.values.license;
    }
    if (archive.values.licenses && !component.licenses) {
      component.licenses = archive.values.licenses;
    }
    if (archive.values.description && !component.description) {
      component.description = archive.values.description;
    }
    if (archive.values.repository && !component.repository) {
      component.repository = { url: archive.values.repository };
    }
    if (archive.values.homepage && !component.homepage) {
      component.homepage = { url: archive.values.homepage };
    }
    component.properties = component.properties || [];
    component.properties.push({
      name: "cdx:cargo:metadataSource",
      value: "local-registry",
    });
  }
  component.evidence = {
    identity: {
      field: "purl",
      confidence: 0.5,
      methods: [
        {
          technique: "filename",
          confidence: 0.5,
          value: crateFile,
        },
      ],
    },
  };
  return component;
}

/**
 * Builds a BOM from `.crate` files found in the Cargo registry cache (or from a
 * single `.crate` path). Optionally fetches crates.io license metadata when
 * license fetching is enabled.
 *
 * @param {string} path Directory or `.crate` file path
 * @param {object} options CLI options
 * @returns {Promise<object>} Promise resolving to a BOM namespace data object
 */
export async function createCargoCacheBom(path, options) {
  const parentComponent = createDefaultParentComponent(path, "cargo", options);
  const crateFiles = path.endsWith(".crate")
    ? [resolve(path)]
    : getAllFiles(path, "**/*.crate", options);
  let pkgList = [];
  for (const crateFile of crateFiles) {
    const component = await enrichCargoCacheComponent(
      crateFile,
      buildCargoCacheComponent(crateFile),
    );
    if (component) {
      pkgList.push(component);
    }
  }
  if (pkgList.length && shouldFetchLicense()) {
    pkgList = await getCratesMetadata(pkgList);
  }
  return buildBomNSData(options, pkgList, "cargo", {
    src: path,
    parentComponent,
  });
}

/**
 * Function to create bom string for Dart projects
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export async function createDartBom(path, options) {
  const pubFiles = findProjectFiles(
    path,
    `${options.multiProject ? "**/" : ""}pubspec.lock`,
    options,
  );
  const pubSpecYamlFiles = findProjectFiles(
    path,
    `${options.multiProject ? "**/" : ""}pubspec.yaml`,
    options,
  );
  if (pubSpecYamlFiles.length && !pubFiles.length) {
    recordDegradation("dart.pub-get-needed", {
      ecosystem: "dart",
      tool: "dart",
      impact: "versions",
      detail:
        "pubspec.yaml was parsed without pubspec.lock, so components carry version constraints instead of the locked versions.",
    });
  }
  let dependencies = [];
  let pkgList = [];
  let parentComponent;
  if (pubSpecYamlFiles.length) {
    for (const f of pubSpecYamlFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const pubYamlData = readFileSync(f, { encoding: "utf-8" });
      const dlist = parsePubYamlData(pubYamlData, f);
      if (dlist?.length) {
        pkgList = pkgList.concat(dlist);
        if (!parentComponent) {
          parentComponent = pkgList[0];
          parentComponent.type = "application";
        }
      }
    }
  }
  if (pubFiles.length) {
    for (const f of pubFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const pubLockData = readFileSync(f, { encoding: "utf-8" });
      const retMap = await parsePubLockData(pubLockData, f);
      if (retMap.pkgList?.length) {
        pkgList = pkgList.concat(retMap.pkgList);
      }
      if (retMap?.rootList?.length) {
        // A pubspec.lock read without its pubspec.yaml still names the
        // project's direct dependencies; the project is then named after the
        // directory that holds the lock file.
        if (!parentComponent) {
          parentComponent = createDefaultParentComponent(
            dirname(f),
            "generic",
            options,
          );
        }
        const thisParentDependsOn = [
          {
            ref: parentComponent["bom-ref"],
            dependsOn: [
              ...new Set(retMap.rootList.map((c) => c["bom-ref"])),
            ].sort(),
          },
        ];
        dependencies = mergeDependencies(
          dependencies,
          thisParentDependsOn,
          parentComponent,
        );
      }
    }
  }
  return buildBomNSData(options, pkgList, "pub", {
    src: path,
    dependencies,
    parentComponent,
    filename: pubFiles.join(", "),
  });
}

/**
 * The largest Conan or Collider lock file or manifest read in a C/C++ scan.
 */
const MAX_CPP_MANIFEST_BYTES = 16 * 1024 * 1024;

/**
 * Read a C/C++ manifest of the scanned tree. A file that is not a regular file
 * inside the scan root, or that is larger than the limit, reads as empty so
 * the scan carries on without it.
 *
 * @param {string} file Path of the manifest
 * @param {string} scanRoot Directory the scan was started from
 * @returns {string} The text, or an empty string
 */
function readCppManifest(file, scanRoot) {
  const text = readScanFileText(file, MAX_CPP_MANIFEST_BYTES, scanRoot);
  if (text === undefined) {
    thoughtLog(
      `Skipping ${file}: it is not a regular file inside the scan, or it is larger than ${MAX_CPP_MANIFEST_BYTES} bytes.`,
    );
    return "";
  }
  return text;
}

/**
 * Function to create bom string for cpp projects
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Object} BOM object
 */
export function createCppBom(path, options) {
  let parentComponent;
  let dependencies = [];
  const addedParentComponentsMap = {};
  const isImageScan = hasAnyProjectType(
    ["docker", "oci", "container", "os"],
    options,
    false,
  );
  const findFiles = (name) =>
    findProjectFiles(
      path,
      `${options.multiProject ? "**/" : ""}${name}`,
      options,
    );
  const colliderLockFiles = findFiles("collider.lock");
  const conanLockFiles = findFiles("conan.lock");
  const conanFiles = findFiles("conanfile.txt");
  let cmakeLikeFiles = [];
  // CMake and Meson files describe how a project is built from source. An image
  // or an OS installation carries build output, and the files that libraries
  // install for others name what a build could look for, not what is there.
  const mesonBuildFiles = isImageScan ? [] : findFiles("meson.build");
  if (mesonBuildFiles?.length) {
    cmakeLikeFiles = cmakeLikeFiles.concat(mesonBuildFiles);
  }
  cmakeLikeFiles = cmakeLikeFiles.concat(
    isImageScan ? [] : findFiles("CMakeLists.txt"),
  );
  const cmakeFiles = isImageScan ? [] : findFiles("*.cmake");
  if (cmakeFiles?.length) {
    cmakeLikeFiles = cmakeLikeFiles.concat(cmakeFiles);
  }
  let pkgList = [];
  let parentComponentDependencies = [];
  const subProjects = [];
  if (conanLockFiles.length) {
    for (const f of conanLockFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const conanLockData = readCppManifest(f, path);
      const {
        pkgList: conanPkgList,
        dependencies: conanDependencies,
        parentComponentDependencies: parentCompDeps,
      } = parseConanLockData(conanLockData, f);

      if (conanPkgList.length) {
        pkgList = pkgList.concat(conanPkgList);
      }

      if (Object.keys(conanDependencies).length) {
        dependencies = mergeDependencies(
          dependencies,
          Object.keys(conanDependencies).map((dependentBomRef) => ({
            ref: dependentBomRef,
            dependsOn: conanDependencies[dependentBomRef],
          })),
        );
      }

      if (parentCompDeps.length) {
        parentComponentDependencies = [
          ...new Set(parentComponentDependencies.concat(parentCompDeps)),
        ];
      }
    }
  } else if (conanFiles.length) {
    for (const f of conanFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const conanData = readCppManifest(f, path);
      const dlist = parseConanData(conanData);
      if (dlist?.length) {
        pkgList = pkgList.concat(dlist);
      }
    }
  }
  if (colliderLockFiles.length) {
    for (const f of colliderLockFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const colliderLockData = readCppManifest(f, path);
      const {
        pkgList: colliderPkgList,
        dependencies: colliderDependencies,
        parentComponentDependencies: parentCompDeps,
      } = parseColliderLockData(colliderLockData, f);

      if (colliderPkgList.length) {
        pkgList = pkgList.concat(colliderPkgList);
      }

      if (Object.keys(colliderDependencies).length) {
        dependencies = mergeDependencies(
          dependencies,
          Object.keys(colliderDependencies).map((dependentBomRef) => ({
            ref: dependentBomRef,
            dependsOn: colliderDependencies[dependentBomRef],
          })),
        );
      }

      if (parentCompDeps.length) {
        parentComponentDependencies = [
          ...new Set(parentComponentDependencies.concat(parentCompDeps)),
        ];
      }
    }
  }
  if (cmakeLikeFiles.length) {
    const beforeCmake = pkgList.length;
    // The files at the scan root name the project, so they are read before
    // the files of any sub-project (the sort is stable otherwise). The scan
    // root may be given as a relative path while the files come back absolute.
    const scanRoot = resolve(path);
    const atScanRoot = (f) => resolve(dirname(f)) === scanRoot;
    cmakeLikeFiles.sort(
      (a, b) => (atScanRoot(a) ? 0 : 1) - (atScanRoot(b) ? 0 : 1),
    );
    for (const f of cmakeLikeFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const retMap = parseCmakeLikeFile(f, "generic", { scanRoot: path });
      if (retMap.pkgList?.length) {
        pkgList = pkgList.concat(retMap.pkgList);
      }
      if (
        atScanRoot(f) &&
        retMap.parentComponent &&
        Object.keys(retMap.parentComponent).length
      ) {
        if (!parentComponent) {
          parentComponent = retMap.parentComponent;
          // a sub-project reusing the root project's name is the root itself
          addedParentComponentsMap[retMap.parentComponent.name] = true;
        } else {
          parentComponent.components = parentComponent.components || [];
          if (!addedParentComponentsMap[retMap.parentComponent.name]) {
            parentComponent.components.push(retMap.parentComponent);
            addedParentComponentsMap[retMap.parentComponent.name] = true;
          }
        }
      } else if (
        retMap.parentComponent &&
        Object.keys(retMap.parentComponent).length &&
        !addedParentComponentsMap[retMap.parentComponent.name]
      ) {
        // a project() below the scan root is a part of this project, not a
        // dependency of it
        retMap.parentComponent.type = "library";
        const subprojectDir = relative(scanRoot, resolve(dirname(f)))
          .split(sep)
          .join("/");
        retMap.parentComponent.properties = [
          ...(retMap.parentComponent.properties || []),
          { name: "cdx:cmake:subprojectDir", value: subprojectDir || "." },
        ];
        subProjects.push(retMap.parentComponent);
        addedParentComponentsMap[retMap.parentComponent.name] = true;
      }
      // Retain the dependency tree from cmake
      if (retMap.dependenciesList) {
        if (dependencies.length) {
          dependencies = mergeDependencies(
            dependencies,
            retMap.dependenciesList,
            parentComponent,
          );
        } else {
          dependencies = retMap.dependenciesList;
        }
      }
    }
    // Only the entries this loop appended state version *requirements* that
    // several files may repeat. The conan and collider entries above name
    // resolved versions and are left as they are.
    pkgList = pkgList
      .slice(0, beforeCmake)
      .concat(
        collapseCmakeVersions(
          preferFetchedCmakeDependencies(pkgList.slice(beforeCmake)),
        ),
      );
  }
  // Resolving CMake context over every directory of an exploded rootfs costs a
  // filesystem walk and a git invocation per directory.
  const cmakeContext = isImageScan
    ? {
        rootProject: undefined,
        findPackages: new Map(),
        submodules: [],
        fetchDeps: [],
        boundaries: new Map(),
      }
    : resolveCmakeContext(path, options);
  // How the project is built: its presets and compilers (formulation), its
  // hardening options (project properties) and its own include directories.
  // Code carried in the tree under a license of its own, outside the sources
  // of the dependencies CMake already knows and the build trees
  const vendored = isImageScan
    ? { components: [], dirs: [] }
    : findVendoredCode(path, options, [
        ...[...(cmakeContext.boundaries || new Map())]
          .filter(([, e]) => e?.kind === "fetch" || e?.kind === "submodule")
          .map(([dir]) => resolve(path, dir)),
        ...cmakeBuildDirCandidates(path, options),
      ]);
  if (vendored.components.length) {
    pkgList = pkgList.concat(vendored.components);
  }
  const buildContext = isImageScan
    ? emptyCppBuildContext()
    : resolveCppBuildContext(path, options, cmakeContext, vendored.dirs);
  if (cmakeContext.rootProject?.version && parentComponent) {
    const resolvedVersion = cmakeContext.rootProject.version;
    const scrapedVersion = parentComponent.version;
    if (!scrapedVersion || scrapedVersion.includes("${")) {
      parentComponent.version = resolvedVersion;
      applyPurl(
        parentComponent,
        tryBuildPurl({
          type: "generic",
          namespace: parentComponent.group || null,
          name: parentComponent.name,
          version: resolvedVersion,
        }),
      );
    }
  }
  if (cmakeContext.findPackages.size) {
    for (const pkg of pkgList) {
      if (pkg.version) {
        continue;
      }
      const resolved =
        cmakeContext.findPackages.get(pkg.name) ||
        cmakeContext.findPackages.get(pkg.name.toUpperCase());
      if (resolved) {
        pkg.version = resolved;
        applyPurl(
          pkg,
          tryBuildPurl({
            type: "generic",
            name: pkg.name,
            version: resolved,
          }),
        );
        pkg.properties = pkg.properties || [];
        pkg.properties.push({
          name: "cdx:cmake:resolvedVia",
          value: "cmake-cache",
        });
      }
    }
  }
  pkgList = withoutScrapedFetchDependency(
    pkgList,
    cmakeContext.fetchDeps.map((dep) => dep.name),
  );
  for (const dep of cmakeContext.fetchDeps) {
    const depPurl = buildDependentPurl(dep.url, dep.version);
    const depRef = depPurl
      ? decodeURIComponent(depPurl)
      : `library:${dep.name}:${dep.version || ""}`;
    const depComponent = {
      name: dep.name,
      version: dep.version || "",
      type: "library",
      purl: depPurl,
      "bom-ref": depRef,
      evidence: {
        identity: {
          field: "purl",
          confidence: 0.6,
          methods: [
            {
              technique: "manifest-analysis",
              confidence: 0.6,
              value: "FetchContent gitclone script",
            },
          ],
        },
      },
      properties: [
        { name: "cdx:cmake:depKind", value: "fetch" },
        { name: "cdx:cmake:resolvedVia", value: "gitclone-script" },
      ],
    };
    if (dep.sourceDir) {
      depComponent.properties.push({
        name: "cdx:cmake:sourceDir",
        value: dep.sourceDir,
      });
    }
    pkgList.push(depComponent);
  }
  for (const sub of cmakeContext.submodules) {
    const subPurl = buildDependentPurl(sub.url, sub.version);
    const subRef = subPurl
      ? decodeURIComponent(subPurl)
      : `library:${sub.name}:${sub.version || ""}`;
    const props = [
      { name: "cdx:cmake:depKind", value: "submodule" },
      { name: "cdx:cmake:resolvedVia", value: "git-submodule" },
    ];
    if (sub.uninitialised) {
      props.push({ name: "cdx:cmake:uninitialised", value: "true" });
    }
    if (sub.path) {
      props.push({ name: "cdx:cmake:sourceDir", value: sub.path });
    }
    pkgList.push({
      name: sub.name,
      version: sub.version || "",
      type: "library",
      purl: subPurl,
      "bom-ref": subRef,
      evidence: {
        identity: {
          field: "purl",
          confidence: 0.6,
          methods: [
            {
              technique: "manifest-analysis",
              confidence: 0.6,
              value: "git ls-files --stage",
            },
          ],
        },
      },
      properties: props,
    });
  }
  // The need for java >= 21 with atom is causing confusions since there could be C projects
  // inside of other project types. So we currently limit this analyis only when -t argument
  // is used.
  if (!isImageScan && options.createMultiXBom && !options.deep) {
    // The atom analysis below is skipped in this mode, but a vcpkg manifest is
    // read without running anything, and its declared ports are as much a
    // part of the project as CMake's find_package names.
    // the names found so far are indexed once, since every dependency of the
    // manifest is looked up against them
    const listedNames = new Set(
      pkgList
        .filter((p) => !p.group && p.name)
        .map((p) => `${p.name}`.toLowerCase()),
    );
    const manifest = parseVcpkgManifest(path, {
      installedPorts: installedVcpkgPorts(path, options),
      isListed: (name) => listedNames.has(`${name}`.toLowerCase()),
    });
    if (manifest.pkgList.length) {
      pkgList = pkgList.concat(manifest.pkgList);
      if (!parentComponent && manifest.parentComponent) {
        parentComponent = manifest.parentComponent;
      }
      if (parentComponent?.["bom-ref"]) {
        dependencies = mergeDependencies(dependencies, [
          {
            ref: parentComponent["bom-ref"],
            dependsOn: manifest.pkgList.map((p) => p["bom-ref"]),
          },
        ]);
      }
    }
  }
  if (!isImageScan && (!options.createMultiXBom || options.deep)) {
    let osPkgsList = [];
    // Case 1: Development libraries installed in this OS environment might be used for build
    // We collect OS packages with the word dev in the name using osquery here
    // rpm, deb and ebuild are supported
    // TODO: For archlinux and alpine users we need a different mechanism to collect this information
    // The packages only resolve the headers named by the usages slice, so
    // they are not queried when there is neither a slice to reuse nor a C or
    // C++ source for atom to read. The server turns hostDevPackages off when
    // it was not started with a C/C++ type, since the packages describe the
    // host and not the scan path.
    if (
      options.hostDevPackages !== false &&
      ((options.usagesSlicesFile && safeExistsSync(options.usagesSlicesFile)) ||
        hasCppSources(path, options))
    ) {
      for (const queryCategory of Object.keys(cosDbQueries)) {
        const queryObj = cosDbQueries[queryCategory];
        const results = executeOsQuery(queryObj.query);
        const dlist = convertOSQueryResults(
          queryCategory,
          queryObj,
          results,
          true,
          {
            deb: executeDpkgList,
            rpm: executeRpmList,
            apk: executeApkList,
            ebuild: executeEqueryList,
            alpm: executeAlpmList,
          },
        );
        if (dlist?.length) {
          osPkgsList = osPkgsList.concat(dlist);
        }
      }
    }
    // Now we check with atom and attempt to detect all external modules via usages
    // We pass the current list of packages so that we enhance the current list and replace
    // components inadvertently. For example, we might resolved a name, version and url information already via cmake
    const retMap = getCppModules(
      path,
      options,
      osPkgsList,
      pkgList,
      buildContext.isFirstPartyHeader,
    );
    if (retMap.pkgList?.length) {
      pkgList = pkgList.concat(retMap.pkgList);
    }
    if (retMap.dependenciesList) {
      if (dependencies.length) {
        dependencies = mergeDependencies(
          dependencies,
          retMap.dependenciesList,
          parentComponent,
        );
      } else {
        dependencies = retMap.dependenciesList;
      }
    }
    if (!parentComponent) {
      parentComponent = retMap.parentComponent;
    } else {
      parentComponent.components = parentComponent.components || [];
      if (
        retMap?.parentComponent?.name &&
        !addedParentComponentsMap[retMap.parentComponent.name]
      ) {
        parentComponent.components.push(retMap.parentComponent);
        addedParentComponentsMap[retMap.parentComponent.name] = true;
      }
    }
  }
  if (!options.createMultiXBom) {
    if (!parentComponent) {
      parentComponent = createDefaultParentComponent(path, "generic", options);
    }
    options.parentComponent = parentComponent;
  }

  if (parentComponent && parentComponentDependencies.length) {
    dependencies = mergeDependencies(dependencies, [
      {
        ref: parentComponent["bom-ref"],
        dependsOn: parentComponentDependencies,
      },
    ]);
  }

  if (subProjects.length) {
    if (parentComponent) {
      parentComponent.components = parentComponent.components || [];
      for (const sub of subProjects) {
        if (
          !parentComponent.components.some(
            (c) => c["bom-ref"] === sub["bom-ref"],
          ) &&
          sub["bom-ref"] !== parentComponent["bom-ref"]
        ) {
          parentComponent.components.push(sub);
        }
      }
    } else {
      // with no project at the scan root there is nothing to nest them under
      pkgList = pkgList.concat(subProjects);
    }
  }
  if (parentComponent && buildContext.parentProperties.length) {
    parentComponent.properties = (parentComponent.properties || []).filter(
      (p) =>
        !buildContext.parentProperties.some(
          (bp) => bp.name === p.name && bp.value === p.value,
        ),
    );
    parentComponent.properties.push(...buildContext.parentProperties);
  }
  if (parentComponent) {
    sanitizeUnresolvedPurl(parentComponent);
    if (parentComponent.components) {
      for (const sub of parentComponent.components) {
        sanitizeUnresolvedPurl(sub);
      }
    }
  }
  for (const pkg of pkgList) {
    sanitizeUnresolvedPurl(pkg);
  }

  return buildBomNSData(options, pkgList, "generic", {
    src: path,
    parentComponent,
    dependencies,
    formulationList: buildContext.formulationComponents,
  });
}

/**
 * Function to create bom string for clojure projects
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Object} BOM object
 */
export function createClojureBom(path, options) {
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
  let pkgList = [];
  // Adds the dependencies a manifest declares, read without running any tool.
  const addDeclaredDependencies = (file, parseManifest) => {
    const dlist = parseManifest(
      readFileSync(file, { encoding: "utf-8" }),
      file,
    );
    if (dlist?.length) {
      pkgList = pkgList.concat(dlist);
    }
  };
  if (leinFiles.length) {
    let LEIN_ARGS = ["deps", ":tree-data"];
    if (readEnvironmentVariable("LEIN_ARGS")) {
      LEIN_ARGS = readEnvironmentVariable("LEIN_ARGS").split(" ");
    }
    const leinProjectContent = safeExistsSync(leinFiles[0])
      ? readFileSync(leinFiles[0], { encoding: "utf-8" })
      : undefined;
    LEIN_ARGS = leiningenMirrorArgs(LEIN_ARGS, leinProjectContent);
    // `lein deps :tree-data` evaluates project.clj, which is a Clojure
    // program, so it belongs to the dependency-tooling surface disabled by
    // --no-install-deps and the pre-build lifecycle.
    const leinToolingAllowed = isProjectToolingAllowed(options);
    for (const f of leinFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const basePath = dirname(f);
      if (!leinToolingAllowed) {
        reportProjectToolingSkipped(
          options,
          "clojure.lein.tooling-disabled",
          "Skipping 'lein deps :tree-data' since dependency installation is disabled. Only the dependencies declared in project.clj will be used.",
          {
            ecosystem: "clojure",
            tool: "lein",
            impact: "transitive-deps",
            detail:
              "Dependency installation is disabled, so project.clj was not evaluated and only its directly declared dependencies are available.",
          },
        );
        addDeclaredDependencies(f, parseLeiningenData);
        continue;
      }
      console.log("Executing", LEIN_CMD, "in", basePath);
      const result = safeSpawnSync(LEIN_CMD, LEIN_ARGS, {
        cwd: basePath,
      });
      if (result.status !== 0 || result.error) {
        if (result.stderr) {
          console.error(
            redactPackageManagerOutput(result.stdout),
            redactPackageManagerOutput(result.stderr),
          );
          deferFailOnError(options, {
            ecosystem: "clojure",
            tool: "lein",
            detail: "the leiningen command failed",
          });
        }
        recordDegradation("clojure.lein.missing", {
          ecosystem: "clojure",
          tool: "lein",
          impact: "transitive-deps",
          command: `${LEIN_CMD} ${LEIN_ARGS.join(" ")}`,
          exitCode:
            typeof result.status === "number" ? result.status : undefined,
          detail:
            "lein did not produce a dependency list, so the project.clj manifest is parsed manually.",
        });
        console.log(
          "Check if the correct version of lein is installed and available in PATH. Falling back to manual parsing.",
        );
        if (DEBUG_MODE) {
          console.log(`Parsing ${f}`);
        }
        addDeclaredDependencies(f, parseLeiningenData);
      } else {
        const stdout = result.stdout;
        if (stdout) {
          const cmdOutput = Buffer.from(stdout).toString();
          const dlist = parseLeinDep(cmdOutput);
          if (dlist?.length) {
            pkgList = pkgList.concat(dlist);
          }
        } else {
          console.error("lein unexpectedly didn't return any output");
          deferFailOnError(options, {
            ecosystem: "clojure",
            tool: "lein",
            detail: "the leiningen command produced no output",
          });
        }
      }
    }
    return buildBomNSData(options, pkgList, "clojars", {
      src: path,
      filename: leinFiles.join(", "),
    });
  }
  if (ednFiles.length && !hasAnyProjectType(["oci"], options, false)) {
    let CLJ_ARGS = ["-Stree"];
    if (readEnvironmentVariable("CLJ_ARGS")) {
      CLJ_ARGS = readEnvironmentVariable("CLJ_ARGS").split(" ");
    }
    CLJ_ARGS = clojureMirrorArgs(CLJ_ARGS);
    // deps.edn is data, but `clj -Stree` resolves the git and Maven remotes it
    // names and writes to the :mvn/local-repo path it chooses, which may be
    // outside the project.
    const cljToolingAllowed = isProjectToolingAllowed(options);
    for (const f of ednFiles) {
      const basePath = dirname(f);
      if (!cljToolingAllowed) {
        reportProjectToolingSkipped(
          options,
          "clojure.cli.tooling-disabled",
          "Skipping 'clj -Stree' since dependency installation is disabled. Only the dependencies declared in deps.edn will be used.",
          {
            ecosystem: "clojure",
            tool: "clj",
            impact: "transitive-deps",
            detail:
              "Dependency installation is disabled, so the clojure CLI did not resolve deps.edn and only its directly declared dependencies are available.",
          },
        );
        if (DEBUG_MODE) {
          console.log(`Parsing ${f}`);
        }
        addDeclaredDependencies(f, parseEdnData);
        continue;
      }
      console.log("Executing", CLJ_CMD, "in", basePath);
      const result = safeSpawnSync(CLJ_CMD, CLJ_ARGS, {
        cwd: basePath,
      });
      if (result.status !== 0 || result.error) {
        if (result.stderr) {
          console.error(
            redactPackageManagerOutput(result.stdout),
            redactPackageManagerOutput(result.stderr),
          );
          deferFailOnError(options, {
            ecosystem: "clojure",
            tool: "clj",
            detail: "the clojure cli command failed",
          });
        }
        recordDegradation("clojure.cli.missing", {
          ecosystem: "clojure",
          tool: "clojure",
          impact: "transitive-deps",
          command: `${CLJ_CMD} ${CLJ_ARGS.join(" ")}`,
          exitCode:
            typeof result.status === "number" ? result.status : undefined,
          detail:
            "The clojure CLI did not produce a dependency tree, so the deps.edn manifest is parsed manually.",
        });
        console.log(
          "Check if the correct version of clojure cli is installed and available in PATH. Falling back to manual parsing.",
        );
        if (DEBUG_MODE) {
          console.log(`Parsing ${f}`);
        }
        addDeclaredDependencies(f, parseEdnData);
      } else {
        const stdout = result.stdout;
        if (stdout) {
          const cmdOutput = Buffer.from(stdout).toString();
          const dlist = parseCljDep(cmdOutput);
          if (dlist?.length) {
            pkgList = pkgList.concat(dlist);
          }
        } else {
          console.error("clj unexpectedly didn't return any output");
          deferFailOnError(options, {
            ecosystem: "clojure",
            tool: "clj",
            detail: "the clojure cli command produced no output",
          });
        }
      }
    }
    return buildBomNSData(options, pkgList, "clojars", {
      src: path,
      filename: ednFiles.join(", "),
    });
  }

  return {};
}

/**
 * Locate the Stack lock files under a path.
 *
 * Stack names the lock after the configuration file it completes, so the
 * default `stack.yaml` produces `stack.yaml.lock` and a project with several
 * configurations produces one lock per configuration. `stack.lock` is also
 * accepted because tooling and documentation examples have used that name.
 *
 * @param {string} path Project path
 * @param {Object} options Parse options from the cli
 * @returns {string[]} Lock file paths, deduplicated
 */
export function findStackLockFiles(path, options) {
  const prefix = options.multiProject ? "**/" : "";
  const candidates = new Set([
    ...getAllFiles(path, `${prefix}*.yaml.lock`, options),
    ...getAllFiles(path, `${prefix}stack.lock`, options),
  ]);
  return [...candidates].filter((lockFile) => {
    if (/(^|[\\/])stack\.(yaml\.)?lock$/u.test(lockFile)) {
      return true;
    }
    // `*.yaml.lock` is not a name Stack owns, so a custom configuration is
    // accepted only when the file it completes names a snapshot.
    const configFile = lockFile.replace(/\.lock$/u, "");
    if (!isScanFile(configFile, path)) {
      return false;
    }
    try {
      // The white space around the key stays on one line, so a file of blank
      // lines is read in linear time.
      return /^[^\S\r\n\u2028\u2029]*(snapshot|resolver)[^\S\r\n\u2028\u2029]*:/mu.test(
        readFileSync(configFile, "utf-8"),
      );
    } catch {
      return false;
    }
  });
}

/**
 * Function to create bom string for Haskell projects
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Object} BOM object
 */
export function createHaskellBom(path, options) {
  const cabalFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}cabal.project.freeze`,
    options,
  );
  let pkgList = [];
  if (cabalFiles.length) {
    for (const f of cabalFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const cabalData = readFileSync(f, { encoding: "utf-8" });
      const dlist = parseCabalData(cabalData);
      if (dlist?.length) {
        pkgList = pkgList.concat(dlist);
      }
    }
    return buildBomNSData(options, pkgList, "hackage", {
      src: path,
      filename: cabalFiles.join(", "),
    });
  }
  // Stack projects keep the resolved extra-deps in a lock file named after
  // the configuration file, so `stack.yaml` locks to `stack.yaml.lock`.
  const stackLockFiles = findStackLockFiles(path, options);
  if (stackLockFiles.length) {
    const dependencies = [];
    let parentComponent = {};
    for (const stackLockFile of stackLockFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${stackLockFile}`);
      }
      const stackYamlFile = stackLockFile.replace(/\.lock$/u, "");
      const result = parseStackProject(
        stackLockFile,
        isScanFile(stackYamlFile, path) ? stackYamlFile : undefined,
      );
      if (result.pkgList?.length) {
        pkgList = pkgList.concat(result.pkgList);
      }
      if (!Object.keys(parentComponent).length) {
        parentComponent = result.parentComponent;
        attachRootEdge(result, parentComponent, dependencies);
      }
    }
    if (pkgList.length) {
      return buildBomNSData(options, pkgList, "hackage", {
        src: path,
        filename: stackLockFiles.join(", "),
        dependencies,
        parentComponent,
      });
    }
  }
  recordDegradation("haskell.freeze-missing", {
    ecosystem: "haskell",
    tool: "cabal",
    impact: "components",
    detail:
      "No cabal.project.freeze or stack.yaml.lock was found; those lock files are the sources the parsers read for the package set.",
  });
  return {};
}

/**
 * Function to create bom string for Elixir projects
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Object} BOM object
 */
export function createElixirBom(path, options) {
  const mixFiles = findProjectFiles(
    path,
    `${options.multiProject ? "**/" : ""}mix.lock`,
    options,
  );
  let pkgList = [];
  let dependencies = [];
  if (mixFiles.length) {
    for (const f of mixFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${f}`);
      }
      const mixData = readFileSync(f, { encoding: "utf-8" });
      const dlist = parseMixLockData(mixData);
      if (dlist?.length) {
        pkgList = pkgList.concat(dlist);
        dependencies = mergeDependencies(
          dependencies,
          mixLockDependencies(mixData),
        );
      }
    }
    return buildBomNSData(options, pkgList, "hex", {
      src: path,
      dependencies,
      filename: mixFiles.join(", "),
    });
  }
  recordDegradation("elixir.deps-not-fetched", {
    ecosystem: "elixir",
    tool: "mix",
    impact: "components",
    detail:
      "No mix.lock was found, and the lock file written by fetching the dependencies is the source the parser reads.",
  });
  return {};
}

/**
 * Function to create bom string for swift projects
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export async function createSwiftBom(path, options) {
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
  let pkgList = [];
  let dependencies = [];
  let parentComponent = {};
  const completedPath = [];
  let packageArgsMessageShown = false;
  // Packages that only the root package's tests use are scoped optional so
  // that `--required-only` can narrow the BOM. A package some project (or
  // some production path) needs stays required.
  const swiftScopes = {
    optionalRefs: new Set(),
    requiredRefs: new Set(),
    optionalNames: new Set(),
    requiredNames: new Set(),
  };
  const classifiedPaths = new Set();
  const classifyScopes = (basePath, swiftCommand, treeData) => {
    if (classifiedPaths.has(basePath)) {
      return;
    }
    classifiedPaths.add(basePath);
    const dumpArgs =
      swiftCommand === "xcrun"
        ? ["swift", "package", "dump-package"]
        : ["package", "dump-package"];
    const dumpResult = safeSpawnSync(swiftCommand, dumpArgs, {
      cwd: basePath,
    });
    if (!dumpResult?.stdout) {
      return;
    }
    let dumpJson;
    let treeJson;
    try {
      dumpJson = JSON.parse(Buffer.from(dumpResult.stdout).toString());
    } catch (_e) {
      return;
    }
    try {
      treeJson = treeData ? JSON.parse(treeData) : undefined;
    } catch (_e) {
      treeJson = undefined;
    }
    const scopes = classifySwiftDependencyScopes(dumpJson, treeJson);
    for (const key of Object.keys(swiftScopes)) {
      for (const value of scopes[key]) {
        swiftScopes[key].add(value);
      }
    }
  };
  if (pkgResolvedFiles.length) {
    for (const f of pkgResolvedFiles) {
      if (!parentComponent || !Object.keys(parentComponent).length) {
        parentComponent = createDefaultParentComponent(f, "swift", options);
      }
      if (DEBUG_MODE) {
        console.log("Parsing", f);
      }
      const dlist = parseSwiftResolved(f);
      if (dlist?.length) {
        pkgList = pkgList.concat(dlist);
      }
    }
    thoughtLog(
      `It looks like we have ${pkgResolvedFiles.length} Package.resolved files, which is good. To compute the dependency tree, let's try using the swift package command 📦.`,
    );
  }
  if (swiftFiles.length) {
    // A SwiftPM manifest is a Swift program, so `swift package dump-package`
    // and `show-dependencies` execute the scanned project's code (and fetch
    // missing dependencies). They belong to the dependency-tooling surface
    // disabled by --no-install-deps and the pre-build lifecycle; the BOM then
    // comes from Package.resolved alone.
    const swiftToolingAllowed = isProjectToolingAllowed(options);
    if (!swiftToolingAllowed) {
      reportProjectToolingSkipped(
        options,
        "swift.tooling-disabled",
        "Skipping 'swift package show-dependencies' since dependency installation is disabled. Only the packages in Package.resolved will be used.",
        {
          ecosystem: "swift",
          tool: "swift",
          impact: "transitive-deps",
          detail:
            "Dependency installation is disabled, so the Package.swift manifest was not evaluated and only the packages from Package.resolved are available.",
        },
      );
      // The manifest is not run, so a project without Package.resolved still
      // gets a parent component named after its directory.
      if (!Object.keys(parentComponent).length) {
        parentComponent = createDefaultParentComponent(
          swiftFiles[0],
          "swift",
          options,
        );
      }
    }
    for (const f of swiftFiles) {
      if (!swiftToolingAllowed) {
        break;
      }
      const basePath = dirname(f);
      if (completedPath.includes(basePath)) {
        continue;
      }
      let treeData;
      let packageArgs = ["package"];
      // Additional arguments to pass to the swift package command.
      // Example: --swift-sdks-path <swift-sdks-path> --jobs <jobs>
      if (readEnvironmentVariable("SWIFT_PACKAGE_ARGS")) {
        packageArgs = packageArgs.concat(
          readEnvironmentVariable("SWIFT_PACKAGE_ARGS").split(" "),
        );
        if (!packageArgsMessageShown) {
          thoughtLog(
            `Wait, let's use the additional arguments '${readEnvironmentVariable("SWIFT_PACKAGE_ARGS")}' for the swift package command.`,
          );
          packageArgsMessageShown = true;
        }
      }
      packageArgs = packageArgs.concat([
        "show-dependencies",
        "--format",
        "json",
      ]);
      let swiftCommand = SWIFT_CMD;
      if (swiftCommand.startsWith("xcrun")) {
        swiftCommand = "xcrun";
        packageArgs = ["swift"].concat(packageArgs);
      }
      if (DEBUG_MODE) {
        console.log(
          `Executing '${swiftCommand} ${packageArgs.join(" ")}' in ${basePath}. Please wait ...`,
        );
      }
      const result = safeSpawnSync(swiftCommand, packageArgs, {
        cwd: basePath,
      });
      if (result.stdout) {
        completedPath.push(basePath);
        treeData = Buffer.from(result.stdout).toString();
        const retData = parseSwiftJsonTree(treeData, f);
        if (retData.rootList?.length) {
          if (!Object.keys(parentComponent).length) {
            parentComponent = retData.rootList[0];
            if (retData.rootList.length > 1) {
              if (!parentComponent.components) {
                parentComponent.components = [];
              }
              for (const p of retData.rootList.splice(0, 1)) {
                parentComponent.components.push(p);
              }
            }
          } else {
            if (!parentComponent.components) {
              parentComponent.components = [];
            }
            parentComponent.components.concat(retData.rootList);
          }
        }
        pkgList = pkgList.concat(retData.pkgList);
        if (retData.dependenciesList) {
          dependencies = mergeDependencies(
            dependencies,
            retData.dependenciesList,
            parentComponent,
          );
        }
      }
      if (result.status !== 0 || result.error) {
        if (result?.stderr?.includes("Source files for target")) {
          console.log(
            "The Sources directory is missing. Please run cdxgen from the directory that contains the complete source code.",
          );
          thoughtLog(
            `It looks like the 'Sources' directory is missing, so we are missing the components and dependencies for '${basename(basePath)}'.`,
          );
        } else if (readEnvironmentVariable("CDXGEN_IN_CONTAINER") !== "true") {
          recordDegradation("swift.toolchain.missing", {
            ecosystem: "swift",
            tool: "swift",
            impact: "transitive-deps",
            command: `${swiftCommand} ${packageArgs.join(" ")}`,
            exitCode:
              typeof result.status === "number" ? result.status : undefined,
            detail:
              "The swift package command did not succeed, so the swift package graph was not resolved.",
          });
          console.log(
            "Consider using the cdxgen container image (`ghcr.io/cdxgen/cdxgen`), which includes Swift and additional build tools.",
          );
          if (!isMac) {
            console.log("Alternatively, try building this project from a Mac.");
            thoughtLog(
              "I'm wondering if the results might be better on a Mac 🤔.",
            );
          }
        }
        console.error(redactPackageManagerOutput(result.stderr));
        deferFailOnError(options, {
          ecosystem: "swift",
          tool: "swift",
          detail: "the swift package command failed",
        });
      }
      // Scope classification also works without the dependency graph
      classifyScopes(basePath, swiftCommand, treeData);
    }
  }
  // Scope packages that only tests use as optional. A package some project or
  // production path needs keeps its default (required) scope; evidence-based
  // filtering after generation can still promote an optional package when
  // the sources are found to use it.
  for (const apkg of pkgList) {
    if (apkg?.scope || !apkg?.name) {
      continue;
    }
    const refs = [apkg["bom-ref"], apkg.purl].filter(Boolean);
    const names = [String(apkg.name).toLowerCase()];
    for (const aproperty of apkg.properties || []) {
      if (aproperty?.name === "cdx:swift:packageName" && aproperty.value) {
        names.push(String(aproperty.value).toLowerCase());
      }
    }
    const isOptional =
      refs.some((r) => swiftScopes.optionalRefs.has(r)) ||
      names.some((n) => swiftScopes.optionalNames.has(n));
    const isRequired =
      refs.some((r) => swiftScopes.requiredRefs.has(r)) ||
      names.some((n) => swiftScopes.requiredNames.has(n));
    if (isOptional && !isRequired) {
      apkg.scope = "optional";
    }
  }
  if (shouldFetchLicense()) {
    pkgList = await getSwiftPackageMetadata(pkgList);
  }
  return buildBomNSData(options, pkgList, "swift", {
    src: path,
    filename: swiftFiles.join(", "),
    parentComponent,
    dependencies,
  });
}

/**
 * Function to create bom string for cocoa projects
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object | undefined>} Promise resolving to a BOM object, or `undefined` when no Podfiles are found
 */
export async function createCocoaBom(path, options) {
  const cocoaFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}Podfile`,
    options,
  );
  if (cocoaFiles.length > 1) {
    thoughtLog(
      `There are ${cocoaFiles.length} pod files. I will carefully process each one.`,
    );
  }
  let excludeMessageShown = false;
  for (const podFile of cocoaFiles) {
    const projectPath = dirname(podFile);
    const lockFile = `${podFile}.lock`;
    let missingLockWarningShown = false;
    if (!safeExistsSync(lockFile)) {
      if (options.installDeps) {
        executePodCommand(["install"], projectPath, options);
      } else {
        console.log(
          "No 'Podfile.lock' found and '--no-install-deps' is set -- A Podfile.lock is needed to parse dependencies!",
        );
        missingLockWarningShown = true;
        deferFailOnError(options, {
          ecosystem: "cocoa",
          tool: "pod",
          detail: "no Podfile.lock was found",
        });
      }
    } else if (
      options.deep &&
      options.installDeps &&
      isScanFile(lockFile, path)
    ) {
      // `pod install` reads and writes through a Podfile.lock link, so it
      // does not run over one the scan refuses
      executePodCommand(["install"], projectPath, options);
    }
    if (!isScanFile(lockFile, path)) {
      if (!missingLockWarningShown) {
        console.log(
          `No 'Podfile.lock' found for ${projectPath}. Skipping CocoaPods dependency parsing for this project.`,
        );
      }
      continue;
    }
    const parentComponent = await buildObjectForCocoaPod(
      {
        name: basename(projectPath),
        version: "latest",
      },
      undefined,
      "application",
    );
    let podfileLock;
    try {
      podfileLock = loadYaml(readFileSync(lockFile, "utf-8"));
    } catch (err) {
      console.warn(
        `Skipping ${lockFile}: the YAML document is not usable (${err.message}).`,
      );
      continue;
    }
    const lockedDependencies = podfileLock?.DEPENDENCIES ?? [];
    if (
      (podfileLock && typeof podfileLock !== "object") ||
      !Array.isArray(lockedDependencies) ||
      lockedDependencies.some((pod) => typeof pod !== "string") ||
      (podfileLock?.PODS && !lockedDependencies.length)
    ) {
      reportUnparseableFile(lockFile, "cocoa");
      continue;
    }
    if (!podfileLock) {
      continue;
    }
    const pods = await parsePodfileLock(podfileLock, projectPath, path);
    const allObjects = new Map();
    if (options) {
      // Every remote podspec the scan below reads is known from the lockfile,
      // so they are fetched in batched rounds rather than one at a time inside
      // the loop.
      await prefetchCocoaPodspecs(
        [...pods.values()].map((pod) => pod.metadata),
      );
    }
    for (const [name, pod] of pods) {
      allObjects.set(
        name,
        await buildObjectForCocoaPod(pod.metadata, options, "library", path),
      );
    }
    const allDependencies = new Map();
    for (const [name, pod] of pods) {
      const podDependencies = new Set();
      if (pod.dependencies) {
        for (const podDependency of pod.dependencies) {
          podDependencies.add(podDependency.name);
        }
      }
      allDependencies.set(name, podDependencies);
    }
    const targetDependencies = new Map();
    // `pod ipc podfile-json` evaluates the Podfile, which is a Ruby program,
    // so per-target filtering through it belongs to the dependency-tooling
    // surface disabled by --no-install-deps and the pre-build lifecycle. A
    // gated scan then keeps every pod the lockfile resolved (the union across
    // targets) instead of the configured target subset.
    const cocoaTargetsConfigured =
      readEnvironmentVariable("COCOA_INCLUDED_TARGETS") ||
      readEnvironmentVariable("COCOA_EXCLUDED_TARGETS");
    const cocoaToolingAllowed = isProjectToolingAllowed(options);
    // True only when target names the Podfile actually resolved are known, so
    // the include/exclude filters below can be applied to real targets.
    let targetFilteringActive = false;
    if (!cocoaTargetsConfigured || !cocoaToolingAllowed) {
      if (cocoaTargetsConfigured) {
        reportProjectToolingSkipped(
          options,
          "cocoa.podfile-json.tooling-disabled",
          "Skipping 'pod ipc podfile-json' since dependency installation is disabled. Every pod from Podfile.lock is included without per-target filtering.",
          {
            ecosystem: "cocoa",
            tool: "pod",
            impact: "components",
            detail:
              "Dependency installation is disabled, so the Podfile was not evaluated and target filtering fell back to all pods resolved in Podfile.lock.",
          },
        );
      }
      targetDependencies.set("Pods", lockedDependencies);
    } else {
      const result = executePodCommand(
        ["ipc", "podfile-json", "--silent", podFile],
        projectPath,
        options,
      );
      let resolvedPodFile;
      try {
        resolvedPodFile = JSON.parse(result.stdout);
      } catch (_e) {
        resolvedPodFile = undefined;
      }
      if (resolvedPodFile?.target_definitions?.length) {
        parsePodfileTargets(
          resolvedPodFile["target_definitions"][0],
          targetDependencies,
        );
        targetFilteringActive = true;
      } else {
        // pod failed or printed nothing usable (it refuses to run as root,
        // for one), and an unparseable Podfile used to abort the whole scan.
        // Keep every locked pod rather than none.
        console.log(
          "The Podfile could not be resolved with CocoaPods, so all pods from Podfile.lock are included without per-target filtering.",
        );
        targetDependencies.set("Pods", lockedDependencies);
      }
    }
    const usedTargets = new Set(
      targetFilteringActive && readEnvironmentVariable("COCOA_INCLUDED_TARGETS")
        ? readEnvironmentVariable("COCOA_INCLUDED_TARGETS").split(",")
        : targetDependencies.keys(),
    );
    // Without the resolved Podfile there are no target names to exclude, and
    // excluding the lockfile's stand-in "Pods" target would drop every pod.
    if (
      targetFilteringActive &&
      readEnvironmentVariable("COCOA_EXCLUDED_TARGETS")
    ) {
      readEnvironmentVariable("COCOA_EXCLUDED_TARGETS")
        .split(",")
        .forEach((excludedTarget) => {
          usedTargets.delete(excludedTarget);
        });
      if (!excludeMessageShown) {
        thoughtLog(
          "Wait, the user wants me to exclude certain targets from this CocoaPods project. Perhaps they don't want dev and test projects included in the SBOM 🤔?",
        );
        excludeMessageShown = true;
      }
    }
    let addedObjects = new Set();
    for (const target of usedTargets) {
      if (targetDependencies.has(target)) {
        for (const dependency of targetDependencies.get(target)) {
          let dependencyName = parseCocoaDependency(dependency, false).name;
          if (
            !["false", "0"].includes(
              readEnvironmentVariable("COCOA_MERGE_SUBSPECS"),
            )
          ) {
            dependencyName = dependencyName.split("/")[0];
          }
          addedObjects.add(dependencyName);
        }
      }
    }
    // A Podfile target can name a pod that the lockfile does not resolve (a
    // subspec collapsed by COCOA_MERGE_SUBSPECS, or a pod declared but never
    // locked). Those names have no entry in allObjects/allDependencies, so every
    // lookup here is filtered rather than dereferenced — the unguarded version
    // threw "allDependencies.get(...) is not iterable" and aborted the scan.
    const bomRefFor = (name) => allObjects.get(name)?.["bom-ref"];
    const dependenciesOf = (name) => allDependencies.get(name) ?? [];
    let includedDependencies = [
      {
        ref: parentComponent["bom-ref"],
        dependsOn: [
          ...new Set([...addedObjects].map(bomRefFor).filter(Boolean)),
        ],
      },
    ];
    const includedObjects = new Set(addedObjects);
    while (addedObjects.size !== 0) {
      const newlyAddedObjects = new Set();
      for (const addedObject of addedObjects) {
        for (const dependency of dependenciesOf(addedObject)) {
          if (!includedObjects.has(dependency)) {
            includedObjects.add(dependency);
            newlyAddedObjects.add(dependency);
          }
        }
      }
      addedObjects = newlyAddedObjects;
    }
    // mergeDependencies rebuilds every edge it is given, and a lock file
    // decides how many pods it lists, so the edges of all pods are merged
    // once.
    const objectDependencies = [];
    for (const object of includedObjects) {
      const ref = bomRefFor(object);
      if (!ref) {
        continue;
      }
      objectDependencies.push({
        ref,
        dependsOn: [
          ...new Set(
            [...dependenciesOf(object)].map(bomRefFor).filter(Boolean),
          ),
        ],
      });
    }
    includedDependencies = mergeDependencies(
      includedDependencies,
      objectDependencies,
    );
    return buildBomNSData(
      options,
      [...includedObjects].map((obj) => allObjects.get(obj)).filter(Boolean),
      "cocoapods",
      {
        src: path,
        filename: lockFile,
        dependencies: includedDependencies,
        parentComponent,
      },
    );
  }
}

/**
 * Copy what a flake.nix input knows about itself onto the flake.lock node
 * that locks it, so the one component carries both: the reference written in
 * flake.nix, whether the input is a flake, the `follows` relations and the
 * name of the input. The lock node keeps its own purl, version and hashes.
 *
 * @param {Object} lockPkg Component built from the flake.lock node
 * @param {Object} nixPkg Component built from the flake.nix input
 */
function mergeNixInputProperties(lockPkg, nixPkg) {
  const carried = new Set([
    "cdx:nix:input_url",
    "cdx:nix:flake",
    "cdx:nix:inputFollows",
    "cdx:nix:followedBy",
    "cdx:nix:inputName",
    "cdx:nix:unusableDir",
  ]);
  lockPkg.properties = lockPkg.properties || [];
  for (const prop of nixPkg.properties || []) {
    if (
      carried.has(prop.name) &&
      !lockPkg.properties.some(
        (p) => p.name === prop.name && p.value === prop.value,
      )
    ) {
      lockPkg.properties.push(prop);
    }
  }
}

/**
 * The part of a purl that says which package it is: type, namespace and name,
 * without version, subpath or other qualifiers, and the `vcs_url` and
 * `download_url` qualifiers.
 *
 * @param {string|undefined} purl Package URL
 * @returns {{ id: string, vcsUrl: string, downloadUrl: string }|undefined}
 * Identity of the package
 */
function nixPurlIdentity(purl) {
  if (typeof purl !== "string" || !purl.startsWith("pkg:")) {
    return undefined;
  }
  const hash = purl.indexOf("#");
  const withoutSubpath = hash === -1 ? purl : purl.slice(0, hash);
  const subpath = hash === -1 ? "" : purl.slice(hash + 1);
  const queryStart = withoutSubpath.indexOf("?");
  const main =
    queryStart === -1 ? withoutSubpath : withoutSubpath.slice(0, queryStart);
  const query = new URLSearchParams(
    queryStart === -1 ? "" : withoutSubpath.slice(queryStart + 1),
  );
  const at = main.lastIndexOf("@");
  return {
    id: (at > main.indexOf("/") ? main.slice(0, at) : main).toLowerCase(),
    vcsUrl: (query.get("vcs_url") || "").toLowerCase(),
    downloadUrl: (query.get("download_url") || "").toLowerCase(),
    subpath,
  };
}

/**
 * Whether two structured sources (see nixPackageSource) are one source: the
 * same tool, host, path and `dir` for a repository, however it is reached
 * (ssh or https), and the same scheme, host, path and `dir` for an archive.
 * The revision is not compared: flake.nix names a branch and flake.lock the
 * commit.
 *
 * @param {Object} a Source of a flake.nix input
 * @param {Object} b Source of a flake.lock node
 * @returns {boolean} true when both name the same source
 */
function isSameNixSource(a, b) {
  if (a.kind !== b.kind || a.dir !== b.dir || a.host !== b.host) {
    return false;
  }
  if (a.kind === "repository") {
    return a.tool === b.tool && a.path === b.path;
  }
  return a.scheme === b.scheme && a.path === b.path;
}

/**
 * Whether a flake.nix input and a flake.lock node name the same package. A
 * stale lock file can hold a node of the same name that is another
 * repository, and that node is not the input. An input that names no
 * repository (a registry id such as `nixpkgs/nixos-unstable`, a `path:`) has
 * nothing to compare, and the lock file's root mapping decides. A generic
 * purl carries the name of the input or of the node (`foo` and `foo_2` when
 * the lock file had to tell two nodes apart), so two generic purls are
 * compared by the source they name, not by their names.
 */
function isSameNixPackage(nixPkg, lockPkg) {
  const a = nixPurlIdentity(nixPkg.purl);
  const b = nixPurlIdentity(lockPkg.purl);
  if (!a || !b) {
    return nixPkg.name === lockPkg.name;
  }
  if (a.id.startsWith("pkg:generic/")) {
    const [nixSource] = nixPackageSource(nixPkg);
    if (!nixSource) {
      return true;
    }
    return (
      b.id.startsWith("pkg:generic/") &&
      nixPackageSource(lockPkg).some((lockSource) =>
        isSameNixSource(nixSource, lockSource),
      )
    );
  }
  return (
    a.id === b.id &&
    a.subpath === b.subpath &&
    (!a.vcsUrl || !b.vcsUrl || a.vcsUrl === b.vcsUrl) &&
    (!a.downloadUrl || !b.downloadUrl || a.downloadUrl === b.downloadUrl)
  );
}

/**
 * Merge the flake.nix inputs of one directory into the components of the
 * flake.lock of the same directory. An input is the lock node that the
 * lock file's root names for it, as long as that node is the same package;
 * an input the lock file does not name, or names as another package, stays a
 * component of its own.
 *
 * @param {Object[]} nixPkgs Components of the flake.nix inputs
 * @param {Object} lock Result of parseFlakeLock
 * @returns {{ pkgs: Object[], refRemap: Map<string, string> }} The
 * components of the project, and the refs of flake.nix inputs that are now the
 * ref of a lock node
 */
function mergeNixProject(nixPkgs, lock) {
  const refRemap = new Map();
  const pkgs = [...lock.pkgList];
  const lockByRef = new Map(lock.pkgList.map((pkg) => [pkg["bom-ref"], pkg]));
  const lockByName = new Map(lock.pkgList.map((pkg) => [pkg.name, pkg]));
  for (const nixPkg of nixPkgs) {
    // The lock file says which node an input is. Only a lock file that names
    // no inputs of the root at all is matched by node name.
    let lockPkg;
    if (lock.hasRootInputs) {
      const lockRef = lock.rootInputsByName?.[nixPkg.name];
      lockPkg = lockRef ? lockByRef.get(lockRef) : undefined;
    } else {
      lockPkg = lockByName.get(nixPkg.name);
    }
    if (!lockPkg || !isSameNixPackage(nixPkg, lockPkg)) {
      pkgs.push(nixPkg);
      continue;
    }
    mergeNixInputProperties(lockPkg, nixPkg);
    if (nixPkg["bom-ref"] !== lockPkg["bom-ref"]) {
      refRemap.set(nixPkg["bom-ref"], lockPkg["bom-ref"]);
    }
  }
  return { pkgs, refRemap };
}

/**
 * Function to create bom string for Nix flakes
 *
 * Each flake.nix is read together with the flake.lock in its own directory,
 * so the projects of a monorepo keep their own inputs and revisions.
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export async function createNixBom(path, options) {
  let pkgList = [];
  let dependencies = [];
  let parentComponent = {};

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

  // One project per directory: its flake.lock first, then the directories
  // that only have a flake.nix.
  const projects = new Map();
  for (const flakeLockFile of flakeLockFiles) {
    projects.set(dirname(flakeLockFile), { lockFile: flakeLockFile });
  }
  for (const flakeNixFile of flakeNixFiles) {
    const project = projects.get(dirname(flakeNixFile));
    if (project) {
      project.nixFile = flakeNixFile;
    } else {
      projects.set(dirname(flakeNixFile), { nixFile: flakeNixFile });
    }
  }

  // The bom-refs of the inputs the projects declare. The edge from the
  // parent component is built once at the end, from the refs that survive
  // merging.
  const rootRefs = [];

  for (const [flakeDir, { nixFile, lockFile }] of projects) {
    let nixPkgs = [];
    let nixRootInputs = [];
    if (nixFile) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${nixFile}`);
      }
      const nix = parseFlakeNix(nixFile);
      nixPkgs = nix.pkgList || [];
      nixRootInputs = nix.rootInputs || [];
      if (nix.dependencies?.length) {
        dependencies = dependencies.concat(nix.dependencies);
      }
    }
    let refRemap = new Map();
    let projectPkgs = nixPkgs;
    if (lockFile) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${lockFile}`);
      }
      const lock = parseFlakeLock(lockFile);
      if (lock.pkgList?.length) {
        const merged = mergeNixProject(nixPkgs, lock);
        projectPkgs = merged.pkgs;
        refRemap = merged.refRemap;
      }
      if (lock.dependencies?.length) {
        dependencies = dependencies.concat(lock.dependencies);
      }
      if (lock.rootInputs?.length) {
        rootRefs.push(...lock.rootInputs);
      }
    }
    pkgList = pkgList.concat(projectPkgs);
    rootRefs.push(...nixRootInputs.map((ref) => refRemap.get(ref) || ref));

    // The parent component is named after the first project, from its
    // flake.lock when it has one.
    if (!Object.keys(parentComponent).length) {
      const srcFile = lockFile || nixFile;
      const projectName = basename(flakeDir);
      parentComponent = {
        type: "application",
        name: projectName,
        version: "latest",
        description: `Nix flake project: ${projectName}`,
        "bom-ref": nixBomRef(projectName),
        properties: [
          {
            name: "internal:SrcFile",
            value: srcFile,
          },
          {
            name: "cdx:nix:flake_dir",
            value: flakeDir,
          },
        ],
      };
    }
  }

  // Inputs and lock nodes of one repository and revision, and projects that
  // share a lock file, have the same bom-ref: one component, one entry.
  pkgList = mergeNixPackages(pkgList);
  dependencies = mergeNixDependencies(dependencies);
  // A component that depends on nothing has an entry with an empty list, as
  // the other ecosystems write it, so that "no dependencies" can be told
  // from "not analysed".
  const withEntry = new Set(dependencies.map((dep) => dep.ref));
  for (const pkg of pkgList) {
    if (!withEntry.has(pkg["bom-ref"])) {
      dependencies.push({ ref: pkg["bom-ref"], dependsOn: [] });
    }
  }

  // The root dependency edge is built here, where the parent component's real
  // bom-ref is known, from the refs of the components that remain.
  const knownRefs = new Set(pkgList.map((pkg) => pkg["bom-ref"]));
  const rootDependsOn = [...new Set(rootRefs)].filter((ref) =>
    knownRefs.has(ref),
  );
  if (rootDependsOn.length && parentComponent?.["bom-ref"]) {
    dependencies.push({
      ref: parentComponent["bom-ref"],
      dependsOn: rootDependsOn,
    });
  }

  if (pkgList.length || Object.keys(parentComponent).length) {
    return buildBomNSData(options, pkgList, "nix", {
      src: path,
      filename: [...flakeNixFiles, ...flakeLockFiles].join(", "),
      dependencies,
      parentComponent,
    });
  }

  return {};
}

/**
 * Function to create bom string for Zig projects.
 *
 * Zig moved package management into the build system, so the dependency list
 * lives in `build.zig.zon` (ZON, not JSON). The resolver walks the full
 * dependency graph by locating each dependency's manifest through the in-tree
 * `zig-pkg/` directory or the global cache, producing both a flat component
 * list and a CycloneDX `dependencies[]` edge list.
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export async function createZigBom(path, options) {
  let parentComponent = {};

  const zonFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}build.zig.zon`,
    options,
  ).filter((f) => !/[\\/]zig-pkg[\\/]/.test(f));

  // Vendored manifests under zig-pkg/ describe dependencies, not projects. The
  // resolver reaches them through their hash, so treating one as a root would
  // duplicate the component and invent a second parent component.
  if (DEBUG_MODE) {
    for (const zonFile of zonFiles) {
      console.log(`Parsing ${zonFile}`);
    }
  }
  // All roots are resolved together, so a dependency that several workspace
  // members share is read and walked once.
  const {
    pkgList,
    dependencies: resolvedDeps,
    parentComponents,
    unresolvedCount,
  } = await resolveZigGraphs(zonFiles, path, options);
  const dependencies = resolvedDeps.length
    ? mergeDependencies([], resolvedDeps)
    : [];
  for (const zonParent of parentComponents) {
    if (!Object.keys(parentComponent).length && Object.keys(zonParent).length) {
      parentComponent = zonParent;
    }
  }
  if (unresolvedCount && DEBUG_MODE) {
    console.log(
      `${unresolvedCount} Zig package hash(es) could not be resolved, so the dependency graph may be partial.`,
    );
  }

  if (pkgList.length || Object.keys(parentComponent).length) {
    return buildBomNSData(options, pkgList, "zig", {
      src: path,
      filename: zonFiles.join(", "),
      parentComponent,
      dependencies,
    });
  }

  return {};
}

/**
 * Function to create bom string for Gleam projects.
 *
 * Every `gleam.toml` found is a project. The one at the scan root, or else the
 * first one that no other project uses as a local dependency, is the subject of
 * the BOM. The others are its subcomponents, except that a project which
 * another one uses is already a component, and its own dependencies are linked
 * to that component. The packages that the build tool unpacks into
 * `build/packages` are dependencies and not projects.
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} Promise resolving to BOM object
 */
export async function createGleamBom(path, options) {
  const gleamTomlFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}gleam.toml`,
    options,
  ).filter(
    (file) =>
      !`/${relative(path, file).split(sep).join("/")}`.includes(
        "/build/packages/",
      ),
  );
  const projects = gleamTomlFiles.map((gleamTomlFile) => {
    if (DEBUG_MODE) {
      console.log(`Parsing ${gleamTomlFile}`);
    }
    const directory = resolve(dirname(gleamTomlFile));
    const manifestTomlFile = join(directory, "manifest.toml");
    return {
      directory,
      ...parseGleamProject(
        gleamTomlFile,
        isScanFile(manifestTomlFile, path) ? manifestTomlFile : undefined,
      ),
    };
  });
  const localRefs = new Map(
    projects.flatMap((project) => [...(project.localPackages || [])]),
  );
  const named = projects.filter((project) => project.parentComponent.name);
  const subject =
    named.find((project) => project.directory === resolve(path)) ||
    named.find((project) => !localRefs.has(project.directory)) ||
    named[0];
  const parentComponent = subject?.parentComponent || {};
  const subjectLocalRef = localRefs.get(subject?.directory);

  let pkgList = projects.flatMap((project) => project.pkgList);
  let dependencies = projects.flatMap((project) => project.dependencies);
  const subComponents = [];
  for (const { directory, parentComponent: project, rootInputs } of named) {
    const localRef = localRefs.get(directory);
    const isSubject = project === parentComponent;
    if (isSubject || !localRef) {
      project["bom-ref"] =
        `application:${project.name}:${project.version || "latest"}`;
      if (!isSubject) {
        subComponents.push(project);
      }
    }
    dependencies.push({
      ref: project["bom-ref"] || localRef,
      dependsOn: [...new Set(rootInputs)],
    });
  }
  if (subjectLocalRef) {
    pkgList = pkgList.filter((pkg) => pkg["bom-ref"] !== subjectLocalRef);
    dependencies = dependencies
      .filter(({ ref }) => ref !== subjectLocalRef)
      .map(({ ref, dependsOn }) => ({
        ref,
        dependsOn: dependsOn.filter((name) => name !== subjectLocalRef),
      }));
  }
  if (subComponents.length) {
    parentComponent.components = trimComponents(subComponents);
    dependencies.push({
      ref: parentComponent["bom-ref"],
      dependsOn: subComponents.map((component) => component["bom-ref"]),
    });
  }

  if (pkgList.length || parentComponent.name) {
    pkgList = trimComponents(pkgList);
    for (const pkg of pkgList) {
      // One project can need at runtime what another needs for development.
      if (pkg.scope === "required") {
        pkg.properties = pkg.properties.filter(
          ({ name }) => name !== "cdx:gleam:scope",
        );
      }
    }
    return buildBomNSData(options, pkgList, "gleam", {
      src: path,
      filename: gleamTomlFiles.join(", "),
      dependencies: mergeDependencies([], dependencies, parentComponent),
      parentComponent,
    });
  }

  return {};
}

/**
 * Function to create bom string for Julia projects.
 *
 * The resolved `Manifest.toml` is preferred over the declared `Project.toml`
 * so the BOM carries pinned versions and the package graph.
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} BOM object
 */
export async function createJuliaBom(path, options) {
  let pkgList = [];
  let dependencies = [];
  let parentComponent = {};

  const projectTomlFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}Project.toml`,
    options,
  );
  const manifestOnly = !projectTomlFiles.length;

  for (const projectTomlFile of projectTomlFiles) {
    if (DEBUG_MODE) {
      console.log(`Parsing ${projectTomlFile}`);
    }
    const baseDir = dirname(projectTomlFile);
    const manifestTomlFile = join(baseDir, "Manifest.toml");
    const result = parseJuliaProject(
      projectTomlFile,
      isScanFile(manifestTomlFile, path) ? manifestTomlFile : undefined,
    );
    collectProjectResult(result);
  }
  if (manifestOnly) {
    for (const manifestTomlFile of getAllFiles(
      path,
      `${options.multiProject ? "**/" : ""}Manifest.toml`,
      options,
    )) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${manifestTomlFile}`);
      }
      // Gleam also writes a `manifest.toml`; on case-insensitive filesystems
      // the lookup above can surface it, so only accept files that parse as
      // a Julia manifest.
      const parsed = parseJuliaProject(undefined, manifestTomlFile);
      if (parsed.pkgList.length) {
        collectProjectResult(parsed);
      }
    }
  }

  function collectProjectResult(result) {
    if (result.pkgList?.length) {
      pkgList = pkgList.concat(result.pkgList);
    }
    if (result.dependencies?.length) {
      dependencies = dependencies.concat(result.dependencies);
    }
    if (
      !Object.keys(parentComponent).length &&
      Object.keys(result.parentComponent).length
    ) {
      parentComponent = result.parentComponent;
      attachRootEdge(result, parentComponent, dependencies);
    }
  }

  if (pkgList.length || Object.keys(parentComponent).length) {
    return buildBomNSData(options, pkgList, "julia", {
      src: path,
      filename: projectTomlFiles.join(", "),
      dependencies,
      parentComponent,
    });
  }
  return {};
}

/**
 * Give the parent component a bom-ref, and attach a root dependency edge from
 * it to its direct dependencies when there are any, following the shape used by the Gleam and Nix flows.
 *
 * @param {{rootInputs?: string[]}} result Parser result with root inputs
 * @param {Object} parentComponent Parent component to give a bom-ref
 * @param {Object[]} dependencies Dependency edge list to append to
 */
function attachRootEdge(result, parentComponent, dependencies) {
  if (!parentComponent.name) {
    return;
  }
  const rootRef = `application:${parentComponent.name}:${parentComponent.version || "latest"}`;
  parentComponent["bom-ref"] = rootRef;
  if (result.rootInputs?.length) {
    dependencies.push({
      ref: rootRef,
      dependsOn: [...new Set(result.rootInputs)],
    });
  }
}

/**
 * Function to create bom string for Erlang projects using rebar3.
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} BOM object
 */
export async function createErlangBom(path, options) {
  let pkgList = [];
  const rebarLockFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}rebar.lock`,
    options,
  ).filter(
    // rebar3 fetches dependencies, with the locks they ship, into `_build`.
    (file) => !relative(path, file).split(sep).includes("_build"),
  );
  for (const rebarLockFile of rebarLockFiles) {
    if (DEBUG_MODE) {
      console.log(`Parsing ${rebarLockFile}`);
    }
    const result = parseRebarLock(rebarLockFile);
    if (result.pkgList?.length) {
      pkgList = pkgList.concat(result.pkgList);
    }
  }
  if (pkgList.length) {
    return buildBomNSData(options, pkgList, "erlang", {
      src: path,
      filename: rebarLockFiles.join(", "),
    });
  }
  return {};
}

/**
 * Function to create bom string for OCaml projects using opam.
 *
 * Resolved `.opam.locked` files are preferred; a plain `.opam` file is used
 * as a declared fallback with unpinned versions.
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} BOM object
 */
export async function createOCamlBom(path, options) {
  let pkgList = [];
  const opamLockedFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.opam.locked`,
    options,
  );
  const opamFiles = opamLockedFiles.length
    ? []
    : getAllFiles(path, `${options.multiProject ? "**/" : ""}*.opam`, options);
  for (const opamFile of [...opamLockedFiles, ...opamFiles]) {
    if (DEBUG_MODE) {
      console.log(`Parsing ${opamFile}`);
    }
    const result = parseOpamLockedFile(opamFile);
    if (result.pkgList?.length) {
      pkgList = pkgList.concat(result.pkgList);
    }
  }
  if (pkgList.length) {
    return buildBomNSData(options, pkgList, "ocaml", {
      src: path,
      filename: [...opamLockedFiles, ...opamFiles].join(", "),
    });
  }
  return {};
}

/**
 * Function to create bom string for Elm projects.
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} BOM object
 */
export async function createElmBom(path, options) {
  let pkgList = [];
  let dependencies = [];
  let parentComponent = {};

  const elmJsonFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}elm.json`,
    options,
  ).filter(isElmProjectFile);
  // A single reader memoises the cache lookups shared by every manifest.
  const cacheReader = createElmCacheReader();
  for (const elmJsonFile of elmJsonFiles) {
    if (DEBUG_MODE) {
      console.log(`Parsing ${elmJsonFile}`);
    }
    const result = parseElmProject(elmJsonFile, cacheReader);
    if (result.pkgList?.length) {
      pkgList = pkgList.concat(result.pkgList);
    }
    if (result.dependencies?.length) {
      dependencies = dependencies.concat(result.dependencies);
    }
    if (!Object.keys(parentComponent).length) {
      parentComponent = result.parentComponent;
      attachRootEdge(result, parentComponent, dependencies);
    }
  }
  const legacyFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}elm-package.json`,
    options,
  );
  for (const legacyFile of legacyFiles) {
    if (DEBUG_MODE) {
      console.log(`Parsing ${legacyFile}`);
    }
    const baseDir = dirname(legacyFile);
    const exactDepsFile = join(baseDir, "elm-stuff", "exact-dependencies.json");
    const result = parseLegacyElmProject(
      legacyFile,
      isScanFile(exactDepsFile, path) ? exactDepsFile : undefined,
    );
    if (result.pkgList?.length) {
      pkgList = pkgList.concat(result.pkgList);
    }
    if (result.dependencies?.length) {
      dependencies = dependencies.concat(result.dependencies);
    }
    if (!Object.keys(parentComponent).length) {
      parentComponent = result.parentComponent;
      attachRootEdge(result, parentComponent, dependencies);
    }
  }
  if (pkgList.length && shouldFetchPackageMetadata()) {
    pkgList = await getElmMetadata(pkgList, dependencies);
  }
  if (pkgList.length || Object.keys(parentComponent).length) {
    return buildBomNSData(options, pkgList, "elm", {
      src: path,
      filename: [...elmJsonFiles, ...legacyFiles].join(", "),
      dependencies,
      parentComponent,
    });
  }
  return {};
}

/**
 * Function to create bom string for Crystal projects using shards.
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} BOM object
 */
export async function createCrystalBom(path, options) {
  let pkgList = [];
  const dependencies = [];
  let parentComponent = {};

  const shardYmlFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}shard.yml`,
    options,
  );
  for (const shardYmlFile of shardYmlFiles) {
    if (DEBUG_MODE) {
      console.log(`Parsing ${shardYmlFile}`);
    }
    const baseDir = dirname(shardYmlFile);
    const shardLockFile = join(baseDir, "shard.lock");
    const result = parseShardsProject(
      shardYmlFile,
      isScanFile(shardLockFile, path) ? shardLockFile : undefined,
    );
    if (result.pkgList?.length) {
      pkgList = pkgList.concat(result.pkgList);
    }
    if (!Object.keys(parentComponent).length) {
      parentComponent = result.parentComponent;
      attachRootEdge(result, parentComponent, dependencies);
    }
  }
  if (pkgList.length || Object.keys(parentComponent).length) {
    return buildBomNSData(options, pkgList, "crystal", {
      src: path,
      filename: shardYmlFiles.join(", "),
      dependencies,
      parentComponent,
    });
  }
  return {};
}

/**
 * Function to create bom string for Nim projects using nimble.
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} BOM object
 */
export async function createNimBom(path, options) {
  let pkgList = [];
  let dependencies = [];
  let parentComponent = {};
  // nimble.lock → whether it held package records, once it has been read
  const readLockFiles = new Map();

  const nimbleFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.nimble`,
    options,
  );
  for (const nimbleFile of nimbleFiles) {
    if (DEBUG_MODE) {
      console.log(`Parsing ${nimbleFile}`);
    }
    const baseDir = dirname(nimbleFile);
    const nimbleLockFile = join(baseDir, "nimble.lock");
    // Every .nimble file of a directory shares the nimble.lock beside it, so
    // the lock is read once and its packages and edges are listed once. A
    // lock without package records leaves the other manifests to their
    // declared requirements, as it would when read again.
    if (readLockFiles.get(nimbleLockFile) === true) {
      continue;
    }
    const readLock =
      !readLockFiles.has(nimbleLockFile) && isScanFile(nimbleLockFile, path);
    const result = parseNimProject(
      nimbleFile,
      readLock ? nimbleLockFile : undefined,
    );
    if (readLock) {
      readLockFiles.set(nimbleLockFile, result.lockEntries > 0);
    }
    if (result.pkgList?.length) {
      pkgList = pkgList.concat(result.pkgList);
    }
    if (result.dependencies?.length) {
      dependencies = dependencies.concat(result.dependencies);
    }
    if (!Object.keys(parentComponent).length) {
      parentComponent = result.parentComponent;
      attachRootEdge(result, parentComponent, dependencies);
    }
  }
  if (pkgList.length || Object.keys(parentComponent).length) {
    return buildBomNSData(options, pkgList, "nim", {
      src: path,
      filename: nimbleFiles.join(", "),
      dependencies,
      parentComponent,
    });
  }
  return {};
}

/**
 * Function to create bom string for Lua projects using LuaRocks.
 *
 * When a `luarocks.lock` is present next to a rockspec it supplies the
 * resolved versions; otherwise the rockspec's declared dependencies are
 * inventoried without versions.
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} BOM object
 */
export async function createLuaBom(path, options) {
  let pkgList = [];
  let parentComponent = {};
  const dependencies = [];
  const seenLockFiles = new Set();
  const rockspecFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}*.rockspec`,
    options,
  );
  // Every rockspec of a directory (one per rock version, typically) shares
  // the luarocks.lock beside it, so the lock is read and listed once, against
  // the declared sets of all of them, rather than once per rockspec.
  const rockspecsByDir = new Map();
  for (const rockspecFile of rockspecFiles) {
    const dir = dirname(rockspecFile);
    if (!rockspecsByDir.has(dir)) {
      rockspecsByDir.set(dir, []);
    }
    rockspecsByDir.get(dir).push(rockspecFile);
  }
  for (const [baseDir, dirRockspecFiles] of rockspecsByDir) {
    const lockFile = join(baseDir, "luarocks.lock");
    // The rockspecs name the project and its declared set either way; the
    // lock, when present, supplies the resolved versions.
    const declared = [];
    for (const rockspecFile of dirRockspecFiles) {
      if (DEBUG_MODE) {
        console.log(`Parsing ${rockspecFile}`);
      }
      const result = parseRockspecFile(rockspecFile);
      if (!Object.keys(parentComponent).length) {
        parentComponent = result.parentComponent;
        attachRootEdge(result, parentComponent, dependencies);
      }
      for (const pkg of result.pkgList || []) {
        declared.push(pkg);
      }
    }
    let resolved;
    if (isScanFile(lockFile, path)) {
      seenLockFiles.add(lockFile);
      resolved = parseLuaRocksLock(lockFile, dirRockspecFiles);
    }
    const chosen = resolved?.pkgList?.length ? resolved.pkgList : declared;
    if (chosen.length) {
      pkgList = pkgList.concat(chosen);
    }
  }
  // A lock can also stand alone, in a project whose rockspec is generated at
  // release time rather than committed.
  for (const lockFile of getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}luarocks.lock`,
    options,
  )) {
    if (seenLockFiles.has(lockFile)) {
      continue;
    }
    if (DEBUG_MODE) {
      console.log(`Parsing ${lockFile}`);
    }
    const result = parseLuaRocksLock(lockFile);
    if (result.pkgList?.length) {
      pkgList = pkgList.concat(result.pkgList);
    }
  }
  if (pkgList.length) {
    return buildBomNSData(options, pkgList, "lua", {
      src: path,
      filename: rockspecFiles.join(", "),
      dependencies,
      parentComponent,
    });
  }
  return {};
}

/**
 * Function to create bom string for Spack environments.
 *
 * @param {string} path to the project
 * @param {Object} options Parse options from the cli
 * @returns {Promise<Object>} BOM object
 */
export async function createSpackBom(path, options) {
  let pkgList = [];
  let dependencies = [];
  let rootInputs = [];
  const spackLockFiles = getAllFiles(
    path,
    `${options.multiProject ? "**/" : ""}spack.lock`,
    options,
  );
  for (const spackLockFile of spackLockFiles) {
    if (DEBUG_MODE) {
      console.log(`Parsing ${spackLockFile}`);
    }
    const result = parseSpackLock(spackLockFile);
    if (result.pkgList?.length) {
      pkgList = pkgList.concat(result.pkgList);
    }
    if (result.dependencies?.length) {
      dependencies = dependencies.concat(result.dependencies);
    }
    if (result.rootInputs?.length) {
      rootInputs = rootInputs.concat(result.rootInputs);
    }
  }
  if (!pkgList.length) {
    return {};
  }
  // The lock names no project component, so the environment directory is the
  // name the environment is already known by. Its roots are the specs the
  // lock records as requested, which is why they are linked explicitly rather
  // than inferred from which nodes have no incoming edge: a build-only tool
  // such as gmake also has none, and it is not a root.
  const envName = basename(resolve(path));
  const parentComponent = {
    type: "application",
    name: envName,
    "bom-ref": `application:${envName}:latest`,
    description: `Spack environment: ${envName}`,
    properties: [
      { name: "internal:SrcFile", value: spackLockFiles.join(", ") },
    ],
  };
  if (rootInputs.length) {
    dependencies.push({
      ref: parentComponent["bom-ref"],
      dependsOn: [...new Set(rootInputs)].sort(),
    });
  }
  return buildBomNSData(options, pkgList, "spack", {
    src: path,
    filename: spackLockFiles.join(", "),
    dependencies,
    parentComponent,
  });
}
