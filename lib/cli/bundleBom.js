import { realpathSync } from "node:fs";
import { basename, dirname, join, posix, relative } from "node:path";

import { DEBUG_MODE } from "../core/activity.js";
import { recordDegradation } from "../core/buildLedger.js";
import { deferFailOnError } from "../core/deferredExit.js";
import { getAllFiles } from "../core/fs.js";
import { isPathInsideProject } from "../core/lockPaths.js";
import { reportMessage } from "../core/messages.js";
import {
  addUnreferencedPackages,
  BUNDLE_LOCKFILES,
  chooseSourceLock,
  loadBundleLockfile,
  resolveBundle,
  toPosix,
} from "../ecosystems/bundlePackages.js";
import { addEvidenceForImports } from "../ecosystems/jsEvidence.js";
import { isNpmOptionalDependency } from "../ecosystems/npmutils.js";
import { applyPurl, tryBuildPurl } from "../inventory/purl.js";
import {
  addBundleGap,
  bundleText,
  readBundleMetadata,
} from "../parsers/bundleMetadata.js";
import { buildBomNSData, createDefaultParentComponent } from "./bomAssembly.js";

/** The feature flag that makes a JavaScript scan describe its bundles. */
export const BUNDLER_METADATA_FLAG = "bundler-metadata";

const MAX_OCCURRENCES = 10;
const MAX_UNRESOLVED_NAMES = 100;

// JSON files that are certain to be something else
const OTHER_JSON_FILES = new Set([
  ...BUNDLE_LOCKFILES,
  "package.json",
  "composer.json",
  "tsconfig.json",
]);

// Lockfiles whose packages a bundle cannot be matched to
const UNSUPPORTED_LOCKFILES = ["yarn.lock", "bun.lock", "bun.lockb"];

const COMPLETE_STATS_HINT =
  "Write the stats with stats.toJson({ all: false, version: true, errorsCount: true, outputPath: true, modules: true, nestedModules: true, orphanModules: true, reasons: true, chunks: true, ids: true, children: true })";

/**
 * What each gap means for the reader of the BOM. A gap that hides can leave
 * out a package that ships, or an edge, so it fails a --fail-on-error run.
 */
const GAPS = {
  "ambiguous-root": {
    hides: true,
    text: "metadata files fit more than one lockfile or folder, which give different versions",
    fix: "Keep the metadata inside the project it was written for, and scan it with the project's own source files",
  },
  "failed-build": {
    hides: true,
    text: "errors are recorded in the metadata, so that build is left out",
    fix: "Build again and scan the new metadata",
  },
  "hidden-modules": {
    hides: true,
    text: "modules are counted in the metadata but not listed",
    fix: COMPLETE_STATS_HINT,
  },
  "no-imports": {
    hides: true,
    text: "build without the reasons its modules are included for, so packages are not linked",
    fix: COMPLETE_STATS_HINT,
  },
  "no-modules": {
    hides: true,
    text: "build without a list of modules",
    fix: COMPLETE_STATS_HINT,
  },
  "outside-root": {
    hides: true,
    text: "modules lie outside the project of the lockfile",
    fix: "Scan the folder that holds the whole project",
  },
  unmapped: {
    hides: true,
    text: "modules lie in packages the lockfile does not list",
    fix: "Scan the lockfile the bundle was built from",
  },
  "unreadable-metadata": {
    hides: true,
    text: "metadata files could not be read",
    fix: "Write the metadata again",
  },
  "unsupported-module": {
    hides: true,
    text: "modules are loaded through Module Federation, which is not followed",
    fix: "Scan the builds that provide them as well",
  },
  "externals-unconfirmed": {
    hides: false,
    text: "external imports are listed as written, since the metadata does not say which of them the output kept",
  },
  "global-external": {
    hides: false,
    text: "external imports name a variable or a URL that the page provides",
  },
  "unresolved-external": {
    hides: false,
    text: "external imports are not installed by the lockfile of the deployment folder",
    fix: "Put the metadata or the bundle in the folder it is deployed from, next to that folder's lockfile",
  },
  "unsupported-lockfile": {
    hides: false,
    text: "deployment folder has a Yarn or Bun lockfile, which is not read for bundles",
    fix: "Only package-lock.json, npm-shrinkwrap.json and pnpm-lock.yaml are supported",
  },
};

/** A path below the scanned directory as written in the BOM. */
function scanPath(path, scanRoot) {
  return isPathInsideProject(path, scanRoot)
    ? toPosix(relative(scanRoot, path)) || "."
    : basename(path);
}

/** Component of the project a bundle was built from. */
function projectComponent(root, options) {
  const component = {
    ...root,
    group: options.projectGroup || root.group || "",
    name: ("project-name" in options && options.projectName) || root.name,
    version: options.projectVersion || root.version,
    type: "application",
  };
  delete component.purl;
  delete component["bom-ref"];
  applyPurl(
    component,
    tryBuildPurl({
      type: "npm",
      namespace: component.group || null,
      name: component.name.startsWith(`${component.group}/`)
        ? component.name.slice(component.group.length + 1)
        : component.name,
      version: component.version || null,
    }),
  );
  return component;
}

/** Where on disk the build wrote its output, when the metadata tells. */
function outputDirectory(model, source, metadataDir) {
  if (model.bundler === "esbuild") {
    return join(source.root);
  }
  return model.outputPath
    ? // Lockfiles are looked up by their native path
      join(
        source.lock.dir,
        posix.relative(source.root, toPosix(model.outputPath)),
      )
    : metadataDir;
}

/**
 * The lockfile of the folder a bundle is deployed in: the nearest one at or
 * above its output, or else its metadata, that is not the lockfile it was
 * built from. A project that deploys its own node_modules has only that one.
 */
function chooseRuntimeLock(source, directories, lockAt, scanRoot) {
  for (const start of directories) {
    for (
      let dir = start;
      isPathInsideProject(dir, scanRoot);
      dir = dirname(dir)
    ) {
      const found = lockAt.get(dir);
      if (found) {
        if (found.locks.includes(source.lock)) {
          break;
        }
        return found;
      }
      if (dir === dirname(dir)) {
        break;
      }
    }
  }
  return { locks: [source.lock] };
}

/** End the scan of the bundles. A scan of several types goes on without them. */
function failure(reason) {
  reportMessage("CDX1102", { reason }, { ecosystem: "js" });
  return { exportFailure: reason };
}

/** Print the gaps and hand them to the build ledger. */
function reportGaps(gaps, options) {
  const hiding = [];
  for (const [kind, { count, samples }] of gaps) {
    const { hides, text, fix } = GAPS[kind];
    const examples = samples.length ? ` (${samples.join(", ")})` : "";
    console.warn(
      `Bundler metadata, ${kind}: ${count} ${text}${examples}.${fix ? ` ${fix}.` : ""}`,
    );
    if (hides) {
      hiding.push(`${kind}: ${count}`);
    }
  }
  if (gaps.size) {
    recordDegradation("js.bundle-incomplete", {
      ecosystem: "npm",
      tool: "cdxgen",
      impact: "transitive-deps",
      detail: `The bundler metadata does not account for the whole bundle (${[...gaps].map(([kind, gap]) => `${kind}: ${gap.count}`).join(", ")}).`,
    });
  }
  if (hiding.length) {
    deferFailOnError(options, {
      ecosystem: "npm",
      tool: "cdxgen",
      detail: `the bundler metadata leaves out shipped modules or their imports (${hiding.join(", ")})`,
    });
  }
}

/** Read every bundler metadata file below the scanned directory. */
function readModels(path, pattern, options, gaps) {
  const searchOptions = { ...options, includeDot: true };
  const found = [];
  for (const file of getAllFiles(path, `${pattern}*.json`, searchOptions)) {
    if (OTHER_JSON_FILES.has(basename(file).toLowerCase())) {
      continue;
    }
    let models;
    try {
      models = readBundleMetadata(file);
    } catch (err) {
      addBundleGap(gaps, "unreadable-metadata", 1, basename(file));
      reportMessage("CDX1113", { file }, { ecosystem: "js", subject: file });
      if (DEBUG_MODE) {
        console.log(bundleText(err.message));
      }
      continue;
    }
    for (const model of models || []) {
      found.push({ file, model });
    }
  }
  return found;
}

/**
 * Read every lockfile below the scanned directory.
 *
 * @returns {Promise<{lockAt: Map<string, {locks: Object[]}>, locks: Object[]}>} The usable lockfiles, and by directory also the places where only an unsupported one lies
 */
async function loadLockfiles(path, pattern, options) {
  const searchOptions = { ...options, includeDot: true };
  const lockAt = new Map();
  const locks = [];
  for (const name of [...BUNDLE_LOCKFILES, ...UNSUPPORTED_LOCKFILES]) {
    for (const file of getAllFiles(path, `${pattern}${name}`, searchOptions)) {
      const dir = realpathSync(dirname(file));
      const entry = lockAt.get(dir) || { locks: [] };
      lockAt.set(dir, entry);
      if (UNSUPPORTED_LOCKFILES.includes(name)) {
        continue;
      }
      const lock = await loadBundleLockfile(file, path, options);
      if (lock.byRef.size || lock.root["bom-ref"]) {
        entry.locks.push(lock);
        locks.push(lock);
      }
    }
  }
  return { lockAt, locks };
}

/**
 * Find the output files of a bundle on disk. What ships without a named output
 * file is assigned the name "", which stands for the metadata file, as that is
 * what shows that it ships.
 *
 * @returns {{outputs: Map<string, string>, directories: Set<string>}} Path of each output file by name, and the directories to look for the deployment lockfile in, in order
 */
function locateOutputs(model, outputDir, metadataFile) {
  const outputs = new Map();
  for (const entries of [model.modules, model.externals]) {
    for (const { ships, files } of entries.values()) {
      if (!ships) {
        continue;
      }
      for (const name of files) {
        outputs.set(name, join(outputDir, name));
      }
      if (!files.size) {
        files.add("");
      }
    }
  }
  const directories = new Set([...outputs.values()].map(dirname));
  directories.add(outputDir).add(dirname(metadataFile));
  outputs.set("", metadataFile);
  return { outputs, directories };
}

/** Add the packages of one bundle to those of all bundles. */
function mergeUsedPackages(used, own) {
  for (const [ref, entry] of own) {
    const known = used.get(ref);
    if (!known) {
      used.set(ref, entry);
      continue;
    }
    known.required ||= entry.required;
    for (const list of ["roles", "dependsOn"]) {
      for (const value of entry[list]) {
        known[list].add(value);
      }
    }
  }
}

/**
 * The subject of the BOM: the project the bundles were built from, or a parent
 * of them all when there are several.
 *
 * @param {Map<Object, Set<string>>} projects What each project depends on, by its lockfile
 * @param {string} path Directory being scanned
 * @param {Object} options CLI options
 * @param {Map<string, Set<string>>} edges What each bom-ref depends on; the projects are added to it
 * @returns {Object} The parent component
 */
function describeSubject(projects, path, options, edges) {
  const roots = new Map();
  for (const [lock, dependsOn] of projects) {
    // The --project-* options name the subject of the BOM
    const root = projectComponent(lock.root, projects.size > 1 ? {} : options);
    const ref = root["bom-ref"];
    roots.set(ref, root);
    // Projects of one name and version, or one that another bundle holds as a
    // package, share an entry
    edges.set(ref, new Set([...(edges.get(ref) || []), ...dependsOn]));
  }
  if (roots.size === 1) {
    return roots.values().next().value;
  }
  const parentComponent = createDefaultParentComponent(path, "npm", options);
  parentComponent.components = [...roots.values()];
  edges.set(parentComponent["bom-ref"], new Set(roots.keys()));
  return parentComponent;
}

/** Turn a used package into the component that is listed. */
function finishComponent(entry, occurrences, runtimeLockFiles, isComplete) {
  const { pkg, roles } = entry;
  const isUsed = roles.has("bundled") || roles.has("external");
  // The metadata shows what ships, whatever the lockfile calls the package.
  // A package no bundle loads is only installed beside it, which is certain
  // only when the metadata hides no module that could load it.
  pkg.scope = entry.required
    ? "required"
    : isUsed || !isComplete || isNpmOptionalDependency(pkg)
      ? "optional"
      : "excluded";
  pkg.type = "library";
  pkg.properties = [
    ...(pkg.properties || []),
    ...[...roles]
      .sort()
      .map((role) => ({ name: "cdx:bundler:role", value: role })),
  ];
  if (occurrences.length) {
    pkg.evidence = {
      ...pkg.evidence,
      occurrences: occurrences
        .slice(0, MAX_OCCURRENCES)
        .map((location) => ({ location })),
    };
  } else if (roles.has("unreferenced")) {
    pkg.evidence ||= {
      identity: {
        field: "purl",
        confidence: 1,
        methods: runtimeLockFiles.map((value) => ({
          technique: "manifest-analysis",
          confidence: 1,
          value,
        })),
      },
    };
  }
  return pkg;
}

/**
 * Describe the bundles of a JavaScript project from the metadata their
 * bundler wrote. The BOM lists the packages whose code a bundle holds, the
 * external packages it loads with all they depend on, and, marked apart, the
 * other packages of the lockfile it is deployed with.
 *
 * @param {string} path Directory being scanned
 * @param {Object} options CLI options
 * @returns {Promise<Object|undefined>} BOM namespace data, `{ exportFailure }` when the metadata cannot be used, or undefined when there is none
 */
export async function createBundleBom(path, options) {
  const scanRoot = realpathSync(path);
  const pattern = options.multiProject ? "**/" : "";
  const gaps = new Map();
  const bundles = readModels(path, pattern, options, gaps);
  if (!bundles.length && !gaps.size) {
    console.warn(
      `No Webpack stats or esbuild metafile was found in ${path}, so the ${BUNDLER_METADATA_FLAG} feature flag has no effect. The metadata must be a .json file in the scanned folder.`,
    );
    recordDegradation("js.bundle-metadata-missing", {
      ecosystem: "npm",
      tool: "cdxgen",
      impact: "transitive-deps",
      detail:
        "No bundler metadata was found, so the BOM lists what the lockfiles declare and not what the bundle holds.",
    });
    return undefined;
  }
  const { lockAt, locks } = await loadLockfiles(path, pattern, options);
  if (!locks.length) {
    return failure(
      `found bundler metadata in ${path} but no package-lock.json, npm-shrinkwrap.json or pnpm-lock.yaml that lists packages`,
    );
  }

  const used = new Map();
  const occurrences = new Map();
  const unresolved = new Set();
  const deploymentLocks = new Set();
  const projects = new Map();
  const bundlers = new Set();
  const manifests = new Set();
  let usable = 0;
  for (const { file, model } of bundles) {
    const metadataDir = realpathSync(dirname(file));
    bundlers.add(
      model.version ? `${model.bundler}@${model.version}` : model.bundler,
    );
    manifests.add(scanPath(join(metadataDir, basename(file)), scanRoot));
    const source = model.modules.size
      ? chooseSourceLock(model, locks, metadataDir, path)
      : undefined;
    if (source?.folders && !source.matched) {
      addBundleGap(gaps, "unmapped", source.folders, scanPath(file, path));
    } else if (source) {
      usable++;
      if (source.ambiguous) {
        addBundleGap(gaps, "ambiguous-root", 1, scanPath(file, path));
      }
      const { outputs, directories } = locateOutputs(
        model,
        outputDirectory(model, source, metadataDir),
        join(metadataDir, basename(file)),
      );
      const runtime = chooseRuntimeLock(source, directories, lockAt, scanRoot);
      const runtimeLock = runtime.locks[0];
      if (!runtimeLock) {
        addBundleGap(gaps, "unsupported-lockfile", 1);
      } else if (runtimeLock !== source.lock) {
        deploymentLocks.add(runtimeLock);
      }
      // The output files of one bundle, without those of the others
      const own = new Map();
      const result = resolveBundle(model, source, runtimeLock, own);
      mergeUsedPackages(used, own);
      for (const [ref, entry] of own) {
        const locations = occurrences.get(ref) || new Set();
        for (const name of entry.files) {
          locations.add(scanPath(outputs.get(name), scanRoot));
        }
        occurrences.set(ref, locations);
      }
      for (const name of result.unresolved) {
        unresolved.add(name);
      }
      const project = projects.get(source.lock) || new Set();
      for (const ref of result.rootDependsOn) {
        project.add(ref);
      }
      projects.set(source.lock, project);
    }
    for (const [kind, gap] of model.gaps) {
      addBundleGap(gaps, kind, gap.count - gap.samples.length);
      for (const sample of gap.samples) {
        addBundleGap(gaps, kind, 1, sample);
      }
    }
  }
  reportGaps(gaps, options);
  if (!usable) {
    return failure(
      `the bundler metadata in ${path} could not be matched to its packages (${[...gaps.keys()].join(", ")})`,
    );
  }
  for (const lock of deploymentLocks) {
    addUnreferencedPackages(lock, used);
  }

  const lockFile = (lock) =>
    scanPath(join(lock.dir, basename(lock.file)), scanRoot);
  const runtimeLockFiles = [...deploymentLocks].map(lockFile);
  const isComplete = ![...gaps.keys()].some((kind) => GAPS[kind].hides);
  const components = [];
  const edges = new Map();
  for (const [ref, entry] of used) {
    components.push(
      finishComponent(
        entry,
        [...(occurrences.get(ref) || [])].sort(),
        runtimeLockFiles,
        isComplete,
      ),
    );
    edges.set(ref, entry.dependsOn);
  }
  const parentComponent = describeSubject(projects, path, options, edges);
  const dependencies = [...edges].map(([ref, dependsOn]) => ({
    ref,
    dependsOn: [...dependsOn].sort(),
  }));
  // Fills in descriptions and licenses for --deep. There are no imports to
  // give, so the scopes stay as they are.
  await addEvidenceForImports(components, {}, {}, options.deep, {
    srcDir: path,
    dependencies,
  });

  const property = (name, value) => ({ name, value: `${value}` });
  return buildBomNSData(options, components, "npm", {
    src: path,
    filename: [...manifests].join(", "),
    dependencies,
    parentComponent,
    metadataProperties: [
      ...[...bundlers].sort().map((v) => property("cdx:bundler:name", v)),
      ...[...projects.keys()].map((lock) =>
        property("cdx:bundler:sourceLockfile", lockFile(lock)),
      ),
      ...runtimeLockFiles.map((v) =>
        property("cdx:bundler:runtimeLockfile", v),
      ),
      ...[...gaps].map(([kind, gap]) =>
        property("cdx:bundler:gap", `${kind}:${gap.count}`),
      ),
      ...[...unresolved]
        .sort()
        .slice(0, MAX_UNRESOLVED_NAMES)
        .map((name) => property("cdx:bundler:unresolved", bundleText(name))),
    ],
  });
}
