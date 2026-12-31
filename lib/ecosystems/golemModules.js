/**
 * golem analyzes one module per run when the analyzed directory holds a go.mod
 * or a go.work. These helpers find the modules of a project and fold the
 * reports of their runs into the single report the evidence code reads.
 */

import { dirname, isAbsolute, join, relative, sep } from "node:path";

import { readEnvironmentVariable } from "../core/activity.js";
import { getAllFiles, safeExistsSync } from "../core/fs.js";
import { selectGoModFiles } from "./goModules.js";

/**
 * The module directories golem has to be run in, one run each, or an empty
 * list when a single run in the analyzed directory covers the project.
 *
 * A directory with a go.mod or a go.work is analyzed by golem as that module
 * alone, so nested modules need their own runs. A directory with neither makes
 * golem recurse by itself, which merges reports without keeping apart the
 * versions two modules select, so two or more modules are run here too.
 *
 * @param {string} analysisDir Directory golem would be run in
 * @param {object} [options={}] Evinse options; `exclude` applies
 * @returns {string[]} Module directories, the shallowest first
 */
export function findGolemModuleDirs(analysisDir, options = {}) {
  const moduleDirs = selectGoModFiles(
    analysisDir,
    getAllFiles(analysisDir, "**/go.mod", options),
  ).map((goModFile) => dirname(goModFile));
  const hasRoot = ["go.mod", "go.work"].some((name) =>
    safeExistsSync(join(analysisDir, name)),
  );
  if (!hasRoot) {
    return moduleDirs.length > 1 ? moduleDirs : [];
  }
  const onlyRoot =
    moduleDirs.length === 1 && !relative(analysisDir, moduleDirs[0]);
  return onlyRoot ? [] : moduleDirs;
}

/**
 * Whether the go command would read a go.work file for a module directory, so
 * that a module the file does not list cannot be loaded.
 *
 * @param {string} moduleDir Module directory
 * @returns {boolean} True when `GOWORK=off` would change the load
 */
export function goWorkApplies(moduleDir) {
  const gowork = readEnvironmentVariable("GOWORK");
  if (gowork) {
    return gowork !== "off";
  }
  for (let dir = moduleDir; ; dir = dirname(dir)) {
    if (safeExistsSync(join(dir, "go.work"))) {
      return true;
    }
    if (dirname(dir) === dir) {
      return false;
    }
  }
}

/**
 * Whether golem could not analyze the directory it was run in: there is no
 * report, or it has no main module and says why. A module without Go files, or
 * without any for this platform, has neither and is not a failure.
 *
 * @param {object|undefined} report Parsed golem report
 * @returns {boolean} True when the analysis failed
 */
export function isFailedGolemReport(report) {
  return (
    !report ||
    (!report.rootModules?.length && Boolean(report.diagnostics?.length))
  );
}

const isPlainObject = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);

/**
 * The identity of a list entry. Call graph nodes share the id of a function
 * between two versions of its module, services share one id per host while
 * their endpoints differ, and cgo summaries are kept per package and module
 * version.
 */
function entryKey(listName, entry) {
  if (!isPlainObject(entry) || listName === "services") {
    return JSON.stringify(entry);
  }
  if (listName === "packages" && entry.packagePath && !entry.id) {
    return `${entry.packagePath}\0${entry.modulePurl || ""}`;
  }
  if (entry.id && listName === "nodes") {
    return `${entry.id}\0${entry.purl || ""}`;
  }
  return entry.id || JSON.stringify(entry);
}

/**
 * Fold one value of a later report into the same value of the earlier ones:
 * lists are joined without repeats, objects merged by key, counters below
 * `stats` and `cgo` added, flags combined, and any other scalar kept from the
 * first report that states it.
 */
function mergeValue(target, source, name, counting, seenByList) {
  if (source === undefined || source === null) {
    return target;
  }
  if (target === undefined || target === null) {
    return source;
  }
  if (Array.isArray(target) && Array.isArray(source)) {
    let seen = seenByList.get(target);
    if (!seen) {
      seen = new Set(target.map((entry) => entryKey(name, entry)));
      seenByList.set(target, seen);
    }
    for (const entry of source) {
      const key = entryKey(name, entry);
      if (!seen.has(key)) {
        seen.add(key);
        target.push(entry);
      }
    }
    return target;
  }
  if (isPlainObject(target) && isPlainObject(source)) {
    const sums = counting || name === "stats" || name === "cgo";
    for (const [key, value] of Object.entries(source)) {
      // In a parsed report this is an ordinary key; read from the target, it
      // is the prototype all objects share.
      if (key === "__proto__") {
        continue;
      }
      target[key] = mergeValue(target[key], value, key, sums, seenByList);
    }
    return target;
  }
  if (typeof target === "boolean") {
    return target || source;
  }
  if (counting && typeof target === "number") {
    return name === "workerCount" || name === "maxPathLength"
      ? Math.max(target, source)
      : target + source;
  }
  return target;
}

/**
 * Make the parts of one run's report that are only meaningful inside it valid
 * for the whole project: memory-safety files are relative to the module
 * directory, and a cgo summary names its module by path alone, whose version
 * only the run's own module list tells.
 */
function localizeReport(report, prefix) {
  if (prefix) {
    const rebase = (site) => {
      if (site?.file && !isAbsolute(site.file)) {
        site.file = `${prefix}/${site.file}`;
      }
    };
    for (const finding of report.memorySafetyFindings || []) {
      rebase(finding);
      (finding.flow || []).forEach(rebase);
    }
  }
  for (const summary of report.cgo?.packages || []) {
    const module = (report.modules || []).find(
      (item) => item.path === summary.modulePath,
    );
    const purl = module?.replace?.purl || module?.purl;
    // A merged report already names the module each run knew.
    if (purl && !summary.modulePurl) {
      summary.modulePurl = purl;
    }
  }
}

/**
 * Recompute the counts that adding up per-module values would get wrong,
 * because the lists they count hold a shared entry once.
 */
function recount(report) {
  if (report.stats && report.modules) {
    report.stats.moduleCount = report.modules.length;
  }
  const licensed = report.supplyChain?.modules?.filter(
    (module) => module.licenseFiles?.length,
  );
  if (report.stats && licensed) {
    report.stats.licenseFileModuleCount = licensed.length;
  }
  for (const graph of [report.callGraph, report.dataFlow]) {
    if (graph?.stats) {
      graph.stats.nodeCount = graph.nodes?.length || 0;
      graph.stats.edgeCount = graph.edges?.length || 0;
    }
  }
  const stats = report.dataFlow?.stats;
  if (stats) {
    stats.sliceCount = report.dataFlow.slices?.length || 0;
    stats.summaryCount = report.dataFlow.summaries?.length || 0;
  }
  if (report.cgo?.packages) {
    report.cgo.packageCount = report.cgo.packages.length;
    report.cgo.unloadedPackageCount = report.cgo.packages.filter(
      (summary) => summary.loaded === false,
    ).length;
    report.cgo.riskyFlagCount = report.cgo.riskyFlags?.length || 0;
  }
}

/**
 * Merge the golem reports of a project's modules into one report of the
 * analyzed directory, following golem's own merge of the modules it recurses
 * into. The reports are consumed.
 *
 * @param {Array<{dir: string, report: object}>} runs Module directory and
 *   report of every successful run, in module order
 * @param {string} scanDir Directory the analysis was asked for
 * @returns {object|undefined} The merged report, or undefined without runs
 */
export function mergeGolemReports(runs, scanDir) {
  const seenByList = new WeakMap();
  const known = runs.map(({ report }) => report.runtime?.modulesComplete);
  let merged;
  for (const { dir, report } of runs) {
    localizeReport(report, relative(scanDir, dir).split(sep).join("/"));
    const reach = merged?.dataFlow?.sliceReachability;
    const status = report.dataFlow?.sliceReachability?.status;
    if (reach && status && reach.status !== status) {
      reach.status = "partial";
    }
    merged = mergeValue(merged, report, "report", false, seenByList);
  }
  if (!merged) {
    return undefined;
  }
  recount(merged);
  merged.options = {
    ...merged.options,
    directory: scanDir,
    noRecurse: false,
  };
  merged.runtime = { ...merged.runtime, workingDir: scanDir };
  // The list of modules is complete only when that of every run is.
  if (known.some((complete) => complete !== undefined)) {
    merged.runtime.modulesComplete = known.every(
      (complete) => complete === true,
    );
  }
  if (safeExistsSync(join(scanDir, "go.work"))) {
    merged.supplyChain = { ...merged.supplyChain, goWorkPresent: true };
  }
  return merged;
}
