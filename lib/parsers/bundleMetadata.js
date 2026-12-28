/**
 * Readers for the metadata JavaScript bundlers write about a build: Webpack
 * and Rspack stats, and the esbuild metafile. Each becomes a BundleModel that
 * says which modules ship, which imports stay external, and who imports whom.
 *
 * What a file leaves out is recorded as a gap on the model and never guessed.
 */

import { indexJsonObject, readJsonFile } from "./largeJson.js";

/**
 * @typedef {Object} BundleModule
 * @property {string|undefined} path File path as written; undefined for modules that are no file, such as context modules
 * @property {boolean} ships Whether the output holds code of the module
 * @property {Set<string>} files Output files that hold it
 *
 * @typedef {Object} BundleExternal
 * @property {string|undefined} request What is loaded at run time; undefined when it is a global or a URL
 * @property {string} label Text that names the external in a message
 * @property {boolean} optional Whether every import of it may fail
 * @property {boolean} ships Whether the output still loads it
 * @property {Set<string>} files Output files that load it
 *
 * @typedef {Object} BundleGap
 * @property {number} count How often the gap was met
 * @property {string[]} samples The first few cases
 *
 * @typedef {Object} BundleModel
 * @property {"webpack"|"rspack"|"esbuild"} bundler
 * @property {string|undefined} version
 * @property {string|undefined} outputPath Output directory, when the file names it
 * @property {Map<string, BundleModule>} modules
 * @property {Map<string, BundleExternal>} externals
 * @property {Map<string, Set<string>>} imports Importer id to target ids, without the imports tree shaking removed
 * @property {Map<string, BundleGap>} gaps
 */

const MAX_GAP_SAMPLES = 5;
const MAX_SAMPLE_LENGTH = 200;
const MAX_MODULES = 2_000_000;
const MAX_NESTING = 8;

// A larger file is decoded in parts, which keeps the source text that Webpack
// can store for every module out of memory.
const MAX_TEXT_BYTES = 64 * 1024 * 1024;

// The external types that make the bundle load a module by its package name.
// The others name a variable or a URL that the page provides.
const PACKAGE_EXTERNAL_TYPES = new Set([
  "commonjs",
  "commonjs2",
  "commonjs-module",
  "commonjs-static",
  "node-commonjs",
  "module",
  "import",
  "module-import",
  "umd",
  "umd2",
]);

const UNSUPPORTED_MODULE_TYPES = new Set([
  "remote-module",
  "consume-shared-module",
]);

/**
 * Text from a metadata file in a form that is safe to print and to store.
 *
 * @param {*} value Text from the file
 * @returns {string} The text without control characters, cut to a fixed length
 */
export function bundleText(value) {
  let text = "";
  for (const char of `${value ?? ""}`.slice(0, MAX_SAMPLE_LENGTH)) {
    const code = char.codePointAt(0);
    text += code < 32 || (code > 126 && code < 160) ? " " : char;
  }
  return text;
}

/**
 * Record something the metadata does not tell.
 *
 * @param {Map<string, BundleGap>} gaps Gaps to add to
 * @param {string} kind Kind of gap
 * @param {number} count How many cases
 * @param {string} [sample] One case, for the message
 */
export function addBundleGap(gaps, kind, count, sample = undefined) {
  const gap = gaps.get(kind) || { count: 0, samples: [] };
  gap.count += count;
  const text = sample === undefined ? "" : bundleText(sample);
  if (
    text &&
    gap.samples.length < MAX_GAP_SAMPLES &&
    !gap.samples.includes(text)
  ) {
    gap.samples.push(text);
  }
  gaps.set(kind, gap);
}

function newModel(bundler, version) {
  return {
    bundler,
    version: typeof version === "string" ? bundleText(version) : undefined,
    outputPath: undefined,
    modules: new Map(),
    externals: new Map(),
    imports: new Map(),
    gaps: new Map(),
  };
}

function addImport(model, from, to) {
  const targets = model.imports.get(from);
  if (targets) {
    targets.add(to);
  } else {
    model.imports.set(from, new Set([to]));
  }
}

const isObject = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const asText = (value) => (typeof value === "string" ? value : undefined);
const asCount = (value) =>
  Number.isSafeInteger(value) && value > 0 ? value : 0;

// ---------------------------------------------------------------------------
// Webpack and Rspack
// ---------------------------------------------------------------------------

/**
 * Keep the fields of a stats module that the reader needs. Runs while the file
 * is decoded, so the source text of a module is dropped at once.
 */
function pickModule(module, depth = 0) {
  if (!isObject(module)) {
    return undefined;
  }
  if (depth > MAX_NESTING) {
    throw new RangeError("the modules are nested too deeply");
  }
  return {
    type: asText(module.type),
    moduleType: asText(module.moduleType),
    identifier: asText(module.identifier),
    name: asText(module.name),
    path: asText(module.nameForCondition),
    chunks: Array.isArray(module.chunks) ? module.chunks : undefined,
    orphan: module.orphan,
    optional: module.optional === true,
    filteredChildren: asCount(module.filteredChildren),
    filteredModules: asCount(module.filteredModules),
    importers: Array.isArray(module.reasons)
      ? module.reasons
          .filter((reason) => isObject(reason) && reason.active !== false)
          .map(
            (reason) =>
              asText(reason.resolvedModuleIdentifier) ||
              asText(reason.moduleIdentifier),
          )
          .filter(Boolean)
      : undefined,
    modules: Array.isArray(module.modules)
      ? module.modules
          .map((nested) => pickModule(nested, depth + 1))
          .filter(Boolean)
      : undefined,
  };
}

const pickChunk = (chunk) =>
  isObject(chunk)
    ? {
        id: chunk.id,
        files: Array.isArray(chunk.files) ? chunk.files.filter(asText) : [],
      }
    : undefined;

function pickBuild(build, depth = 0) {
  if (!isObject(build)) {
    return undefined;
  }
  if (depth > MAX_NESTING) {
    throw new RangeError("the builds are nested too deeply");
  }
  return {
    ...build,
    chunks: Array.isArray(build.chunks)
      ? build.chunks.map(pickChunk).filter(Boolean)
      : undefined,
    modules: Array.isArray(build.modules)
      ? build.modules.map((module) => pickModule(module)).filter(Boolean)
      : undefined,
    // Beside modules of its own, children are helper compilers whose code
    // does not ship.
    children:
      Array.isArray(build.children) && !Array.isArray(build.modules)
        ? build.children
            .map((child) => pickBuild(child, depth + 1))
            .filter(Boolean)
        : undefined,
  };
}

const STATS_SPEC = {
  members: {
    version: undefined,
    rspackVersion: undefined,
    hash: undefined,
    outputPath: undefined,
    errorsCount: undefined,
    filteredModules: undefined,
    chunks: { map: pickChunk },
    modules: { map: (module) => pickModule(module) },
    children: { map: (child) => pickBuild(child) },
  },
};

/** Whether a decoded build has a field that only Webpack and Rspack write. */
function isStatsBuild(build) {
  return (
    typeof build.rspackVersion === "string" ||
    Number.isInteger(build.errorsCount) ||
    Number.isInteger(build.filteredModules) ||
    (build.modules || []).some(
      (module) =>
        module.identifier !== undefined && module.moduleType !== undefined,
    ) ||
    (build.children || []).some(isStatsBuild)
  );
}

/** The number in the ` + N modules` suffix of a merged module's name. */
function mergedSuffix(name) {
  const at = name?.lastIndexOf(" + ") ?? -1;
  const words = at > 0 ? name.slice(at + 3).split(" ") : [];
  const count = Number(words[0]);
  return words.length === 2 &&
    words[1].startsWith("module") &&
    Number.isSafeInteger(count) &&
    count > 0
    ? { count, base: name.slice(0, at) }
    : undefined;
}

/**
 * The identifier the first part of a merged module has on its own. Webpack
 * writes `javascript/esm|<identifier>|<hash>` for the merged module.
 */
function firstPartIdentifier(identifier) {
  const parts = identifier.split("|");
  if (parts.length > 2 && parts[0].startsWith("javascript/")) {
    return parts.slice(1, -1).join("|");
  }
  return parts.length > 1 ? parts.slice(0, -1).join("|") : identifier;
}

/** What an identifier such as `external commonjs "is-number"` loads. */
function parseExternal(identifier) {
  let rest = identifier.slice("external ".length);
  let type = "";
  if (!['"', "[", "{"].includes(rest[0])) {
    const space = rest.indexOf(" ");
    type = space > 0 ? rest.slice(0, space) : rest;
    rest = space > 0 ? rest.slice(space + 1) : "";
  }
  let target;
  // Import attributes follow the target after a bar
  for (const text of [rest, rest.slice(0, rest.indexOf("|"))]) {
    try {
      target = JSON.parse(text);
      break;
    } catch {
      // tried without what follows the bar, or left undefined
    }
  }
  if (isObject(target)) {
    target = target.commonjs ?? target.commonjs2;
  }
  if (Array.isArray(target)) {
    target = target[0];
  }
  return {
    label: rest,
    request:
      PACKAGE_EXTERNAL_TYPES.has(type) && typeof target === "string"
        ? target
        : undefined,
  };
}

function readStatsBuild(build) {
  const model = newModel(
    build.rspackVersion ? "rspack" : "webpack",
    build.rspackVersion || build.version,
  );
  model.outputPath = asText(build.outputPath);
  if (asCount(build.errorsCount)) {
    addBundleGap(model.gaps, "failed-build", build.errorsCount);
    return model;
  }
  if (!build.modules?.length) {
    addBundleGap(model.gaps, "no-modules", 1);
    return model;
  }
  if (asCount(build.filteredModules)) {
    addBundleGap(model.gaps, "hidden-modules", build.filteredModules);
  }
  const chunkFiles = new Map(
    (build.chunks || []).map((chunk) => [chunk.id, chunk.files]),
  );
  const hasChunkIds = build.modules.some((module) => module.chunks);
  // The identifiers of merged modules, with the one of their first part
  const aliases = new Map();
  const edges = [];
  let hasImports = false;
  const visit = (module, container) => {
    if (module.type !== undefined && module.type !== "module") {
      if (
        module.filteredChildren &&
        !["runtime modules", "orphan modules"].includes(module.type)
      ) {
        addBundleGap(
          model.gaps,
          "hidden-modules",
          module.filteredChildren,
          module.type,
        );
      }
      return;
    }
    if (model.modules.size + model.externals.size > MAX_MODULES) {
      throw new RangeError("the file lists too many modules");
    }
    const ships =
      container?.ships ||
      (hasChunkIds ? module.chunks?.length > 0 : module.orphan === false);
    const files = new Set(container?.files);
    for (const chunk of module.chunks || []) {
      for (const file of chunkFiles.get(chunk) || []) {
        files.add(file);
      }
    }
    const merged = mergedSuffix(module.name);
    let id = module.identifier || module.path || module.name;
    if (!id) {
      return;
    }
    if (merged) {
      const first = module.modules?.find((part) => part.name === merged.base);
      const own = id;
      id = first?.identifier || firstPartIdentifier(id);
      aliases.set(own, id);
      if (ships && !module.modules?.length) {
        addBundleGap(model.gaps, "hidden-modules", merged.count, module.name);
      }
    }
    if (ships && module.filteredModules) {
      addBundleGap(
        model.gaps,
        "hidden-modules",
        module.filteredModules,
        module.name,
      );
    }
    if (id.startsWith("external ")) {
      const known = model.externals.get(id);
      const external = known || {
        ...parseExternal(id),
        optional: module.optional,
        ships: false,
        files: new Set(),
      };
      external.ships ||= Boolean(ships);
      external.optional &&= module.optional;
      for (const file of files) {
        external.files.add(file);
      }
      model.externals.set(id, external);
    } else {
      const known = model.modules.get(id);
      // A module without a path of its own, such as a context module, only
      // passes its imports on.
      const isFile =
        module.path !== undefined ||
        (!id.includes("|") && module.moduleType !== "runtime");
      const entry = known || {
        path: module.path ?? (isFile ? module.name : undefined),
        ships: false,
        files: new Set(),
      };
      entry.ships ||= Boolean(ships);
      for (const file of files) {
        entry.files.add(file);
      }
      model.modules.set(id, entry);
      if (ships && UNSUPPORTED_MODULE_TYPES.has(module.moduleType)) {
        addBundleGap(model.gaps, "unsupported-module", 1, module.name);
      }
    }
    for (const importer of module.importers || []) {
      hasImports = true;
      edges.push([importer, id]);
    }
    for (const part of module.modules || []) {
      visit(part, { ships, files });
    }
  };
  for (const module of build.modules) {
    visit(module, undefined);
  }
  for (const [importer, target] of edges) {
    const from = aliases.get(importer) || importer;
    if (from !== target) {
      addImport(model, from, target);
    }
  }
  const shipped = [...model.modules.values()].filter((module) => module.ships);
  if (!shipped.length) {
    addBundleGap(model.gaps, "no-modules", 1);
  } else if (!hasImports && shipped.length > 1) {
    addBundleGap(model.gaps, "no-imports", 1);
  }
  return model;
}

function readStatsModels(build) {
  return !build.modules && build.children?.length
    ? build.children.flatMap(readStatsModels)
    : [readStatsBuild(build)];
}

// ---------------------------------------------------------------------------
// esbuild
// ---------------------------------------------------------------------------

const isEsbuildFile = (path) =>
  !path.startsWith("(disabled):") && path !== "<runtime>";

function readMetafile(metafile) {
  const model = newModel("esbuild", undefined);
  // For each shipped input, the external paths its outputs still load
  const loadedBy = new Map();
  let outputsNameExternals = false;
  for (const [file, output] of Object.entries(metafile.outputs)) {
    const externals = (
      Array.isArray(output?.imports) ? output.imports : []
    ).filter((entry) => entry?.external === true && asText(entry.path));
    outputsNameExternals ||= externals.length > 0;
    for (const [path, input] of Object.entries(output?.inputs || {})) {
      if (!asCount(input?.bytesInOutput) || !isEsbuildFile(path)) {
        continue;
      }
      const module = model.modules.get(path) || {
        path: path === "<stdin>" ? undefined : path,
        ships: true,
        files: new Set(),
      };
      module.files.add(file);
      model.modules.set(path, module);
      const loaded = loadedBy.get(path) || new Set();
      for (const external of externals) {
        loaded.add(external.path);
      }
      loadedBy.set(path, loaded);
    }
  }
  if (!model.modules.size) {
    addBundleGap(model.gaps, "no-modules", 1);
    return model;
  }
  const inputs = Object.entries(metafile.inputs);
  if (inputs.length > MAX_MODULES) {
    throw new RangeError("the file lists too many modules");
  }
  let unconfirmed = 0;
  for (const [path, input] of inputs) {
    if (!isEsbuildFile(path)) {
      continue;
    }
    const importer = model.modules.get(path);
    if (!importer) {
      model.modules.set(path, { path, ships: false, files: new Set() });
    }
    for (const entry of Array.isArray(input?.imports) ? input.imports : []) {
      const target = asText(entry?.path);
      if (!target || !isEsbuildFile(target)) {
        continue;
      }
      if (entry.external !== true) {
        addImport(model, path, target);
        continue;
      }
      // A stylesheet's @import and url() load no package
      if (!importer || ["import-rule", "url-token"].includes(entry.kind)) {
        continue;
      }
      if (!outputsNameExternals) {
        unconfirmed++;
      } else if (!loadedBy.get(path).has(target)) {
        continue;
      }
      const id = `external ${target}`;
      const external = model.externals.get(id) || {
        request: target,
        label: target,
        optional: false,
        ships: true,
        files: new Set(),
      };
      for (const file of importer.files) {
        external.files.add(file);
      }
      model.externals.set(id, external);
      addImport(model, path, id);
    }
  }
  // Bun writes the same format and leaves the externals out of the outputs
  if (unconfirmed) {
    addBundleGap(model.gaps, "externals-unconfirmed", unconfirmed);
  }
  return model;
}

/**
 * Read a JSON file as bundler metadata.
 *
 * @param {string} file JSON file
 * @returns {BundleModel[]|undefined} One model for each build in the file, or undefined when no bundler wrote it
 * @throws {Error} When a file that looks like bundler metadata cannot be read
 */
export function readBundleMetadata(file) {
  let members;
  try {
    members = indexJsonObject(file);
  } catch {
    // Not a JSON object, so nothing a bundler wrote
    return undefined;
  }
  if (members.has("inputs") && members.has("outputs")) {
    const metafile = readJsonFile(
      file,
      { members: { inputs: undefined, outputs: undefined } },
      { maxTextBytes: MAX_TEXT_BYTES },
    );
    const outputs = isObject(metafile.outputs)
      ? Object.values(metafile.outputs)
      : [];
    return isObject(metafile.inputs) &&
      outputs.length &&
      outputs.every((output) => isObject(output?.inputs))
      ? [readMetafile(metafile)]
      : undefined;
  }
  if (
    !["modules", "children", "filteredModules", "rspackVersion"].some((name) =>
      members.has(name),
    ) &&
    !(members.has("errorsCount") && members.has("warningsCount"))
  ) {
    return undefined;
  }
  const build = readJsonFile(file, STATS_SPEC, {
    maxTextBytes: MAX_TEXT_BYTES,
  });
  for (const list of ["chunks", "modules", "children"]) {
    if (!Array.isArray(build[list])) {
      delete build[list];
    }
  }
  return isStatsBuild(build) ? readStatsModels(build) : undefined;
}
