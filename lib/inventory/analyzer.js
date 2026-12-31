import "../core/directoryOrder.js";

import {
  lstatSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
} from "node:fs";
import {
  basename,
  dirname,
  isAbsolute,
  join,
  relative,
  resolve,
  sep,
} from "node:path";
import { URL } from "node:url";

import { parse } from "@babel/parser";
import traverse from "@babel/traverse";
import { Ignore } from "glob";

import { readEnvironmentVariable } from "../core/activity.js";
import { compareCodeUnits } from "../core/compare.js";
import { mapInWorkers } from "../core/parallel.js";
import { dirNameStr, isWin, stripTrailingSlashes } from "../core/paths.js";
import {
  sanitizeBomEndpointUrl,
  sanitizeBomPropertyValue,
} from "../core/propertySanitizer.js";
import {
  collectStaticHelperBodies,
  getScopedStaticValueByName,
  getStaticNumberValue,
  getStaticObjectProperty,
  hasOnlyResolvedValues,
  resolveStaticValue,
  ScopedBindingValues,
  toResolvedValueArray,
} from "./analyzerScope.js";
import { resolveEllipticCurve } from "./cryptoAlgorithmFamily.js";
import { canonicalDigestName } from "./digestNames.js";
import { classifyMcpReference } from "./mcp.js";
import { isLocalHost, sanitizeMcpRefToken } from "./mcpDiscovery.js";
import {
  isReadOnlyContainerReference,
  MAX_COMPUTED_MEMBER_VALUES,
  readStringContainer,
  stringContainerOfEnum,
  stringContainerOfInit,
  unwrapTypeWrappers,
} from "./stringContainers.js";
import {
  isPackageStyleUrlReference,
  STYLE_PACKAGE_REFERENCE_PATTERNS,
} from "./stylePackageRefs.js";
import {
  extractSvelteScriptLanguages,
  extractSvelteStyleReferences,
  findSvelteRunes,
  getSvelteTemplateParser,
  maskSvelteScripts,
  parseSvelteConfigSource,
  primeSvelteParser,
  SVELTE_DEFAULT_LIB_ALIAS,
  SVELTE_KIT_VIRTUAL_MODULE_PREFIXES,
  SVELTE_SCRIPT_EXECUTABLE_PACKAGE_MAP,
  SVELTE_STYLE_LANG_PACKAGES,
} from "./svelteUtils.js";
import { createProjectImports } from "./tlsProjectImports.js";
import { analyzeTlsSourceSettings } from "./tlsSourceSettings.js";

const IGNORE_DIRS = readEnvironmentVariable("ASTGEN_IGNORE_DIRS")
  ? readEnvironmentVariable("ASTGEN_IGNORE_DIRS").split(",")
  : [
      "venv",
      "docs",
      "test",
      "tests",
      "e2e",
      "examples",
      "cypress",
      "site-packages",
      "typings",
      "api_docs",
      "dev_docs",
      "types",
      "mock",
      "mocks",
      "jest-cache",
      "eslint-rules",
      "codemods",
      "flow-typed",
      "i18n",
      "coverage",
    ];

// The pattern is tested against file names. Config files are skipped because
// their imports are mostly build and test tooling. The exceptions hold code the
// application is built from: the Vite, Vue CLI, Svelte, and Astro configs name
// the build plugins and integrations the app needs, and app.config.* holds
// application code, such as the root providers of an Angular app. The app
// exception is anchored to the start of the name, so names such as
// webapp.config.ts are still skipped. [cm]?[jt]sx? covers every JavaScript and
// TypeScript module extension, as the default test globs of Jest and Vitest do.
// Keep the config exceptions in step with IGNORE_SOURCE_FILE_PATTERN in
// aiCollector.js.
const IGNORE_FILE_PATTERN = new RegExp(
  readEnvironmentVariable("ASTGEN_IGNORE_FILE_PATTERN") ||
    "(test|spec|mock|setup-jest|\\.d)\\.[cm]?[jt]sx?$|(?<!vite\\.|vue\\.|svelte\\.|astro\\.|^app\\.)(conf|config)\\.[cm]?[jt]sx?$",
  "i",
);

const _astWorkerUrl = new URL("./astWorker.js", import.meta.url);

const normalizeAnalyzerPathForGlob = (filePath) =>
  String(filePath || "").replaceAll("\\", "/");

const normalizeAnalyzerSearchOptions = (deepOrOptions = false) => {
  if (deepOrOptions && typeof deepOrOptions === "object") {
    return {
      deep: Boolean(deepOrOptions.deep),
      noIgnore: Boolean(deepOrOptions.noIgnore),
      exclude: Array.isArray(deepOrOptions.exclude)
        ? deepOrOptions.exclude
        : [],
      includeNodeModules: Boolean(deepOrOptions.includeNodeModules),
      excludeNodeModules: Boolean(deepOrOptions.excludeNodeModules),
    };
  }
  return {
    deep: Boolean(deepOrOptions),
    noIgnore: false,
    exclude: [],
    includeNodeModules: false,
    excludeNodeModules: false,
  };
};

// Exclude patterns are matched with glob's Ignore, the matcher that
// getAllFiles in lib/core/fs.js applies the same list with through globSync.
// It does not backtrack on extglob or repeated-wildcard patterns, which may
// come from a server request. The matchers are compiled once per exclude
// list rather than once per directory entry. Matching ignores case on
// Windows only, as path.matchesGlob does. Ignore also lets `*` and `**`
// match dot-files, as the globSync ignore list does.
const analyzerExcludeMatchers = new WeakMap();

const getAnalyzerExcludeMatcher = (excludePatterns) => {
  const key = excludePatterns.join("\0");
  let cached = analyzerExcludeMatchers.get(excludePatterns);
  if (cached?.key !== key) {
    const matcher = new Ignore([], { nocase: isWin });
    for (const pattern of excludePatterns) {
      try {
        matcher.add(normalizeAnalyzerPathForGlob(pattern));
      } catch (_e) {
        // A pattern that cannot be compiled, such as ".", excludes nothing.
      }
    }
    cached = { key, matcher };
    analyzerExcludeMatchers.set(excludePatterns, cached);
  }
  return cached.matcher;
};

const shouldExcludeAnalyzerPath = (rootDir, filePath, excludePatterns) => {
  if (!excludePatterns?.length) {
    return false;
  }
  // Relative patterns are tested against the path relative to rootDir and
  // absolute patterns against the absolute path, each with and without a
  // trailing slash, so "legacy", "./legacy/**" and "/abs/legacy/" all apply.
  return getAnalyzerExcludeMatcher(excludePatterns).ignored({
    fullpath: () => normalizeAnalyzerPathForGlob(resolve(filePath)),
    relative: () => normalizeAnalyzerPathForGlob(relative(rootDir, filePath)),
  });
};

// The containment check of an entry link compares the resolved target
// with the scan root, so the root enters the comparison resolved too: a
// root spelled through a symlinked ancestor, such as /tmp on macOS, and
// the resolved target of an entry are two spellings of one tree, and
// comparing them as spelled refused every entry (issue 4963).
const resolveWalkRoot = (rootDir) => {
  try {
    return realpathSync(rootDir);
  } catch (_error) {
    // A root that cannot be resolved keeps the comparison as spelled.
    return rootDir;
  }
};

// Node returns a directory sorted by name and Bun in the order the file system
// keeps it. The walk order reaches the BOM, in occurrences and in the names of
// the imported modules, so it is fixed here.
const listDirSorted = (dir) => readdirSync(dir).sort();

const getAllFiles = (
  deep,
  dir,
  extn,
  files,
  result,
  regex,
  rootDir,
  excludePatterns,
  noIgnore,
  includeNodeModules,
  excludeNodeModules,
  realRoot,
  visitedDirs,
) => {
  files = files || listDirSorted(dir);
  result = result || [];
  regex = regex || new RegExp(`\\${extn}$`);
  rootDir = rootDir || dir;
  excludePatterns = excludePatterns || [];
  noIgnore = Boolean(noIgnore);
  includeNodeModules = Boolean(includeNodeModules);
  excludeNodeModules = Boolean(excludeNodeModules);
  // The recursive calls carry both values, so the top call resolves the
  // root once and opens one set of visited directories per walk.
  realRoot = realRoot || resolveWalkRoot(rootDir);
  visitedDirs = visitedDirs || new Set();

  for (let i = 0; i < files.length; i++) {
    if (
      !noIgnore &&
      // pnpm keeps its store in the dot directory .pnpm; the
      // library-internals walk enters it, because the top-level links of
      // node_modules resolve there (issue 4963).
      (IGNORE_FILE_PATTERN.test(files[i]) ||
        (files[i].startsWith(".") &&
          !(includeNodeModules && files[i] === ".pnpm")))
    ) {
      continue;
    }
    let file = join(dir, files[i]);
    let fileStat = lstatSync(file);
    if (fileStat.isSymbolicLink()) {
      // The library-internals walk follows a link only when the option is
      // on, and only when the target stays inside the scan root, so a
      // planted link cannot lead the walk outside the project (issue
      // 4963).
      if (!includeNodeModules) {
        continue;
      }
      let target;
      try {
        target = realpathSync(file);
      } catch (_error) {
        continue;
      }
      const fromRoot = relative(realRoot, target);
      if (!fromRoot || fromRoot.startsWith("..") || isAbsolute(fromRoot)) {
        continue;
      }
      file = target;
      fileStat = statSync(file);
    }
    if (shouldExcludeAnalyzerPath(rootDir, file, excludePatterns)) {
      continue;
    }
    if (fileStat.isDirectory()) {
      // Ignore directories; the pnpm store is the one dot directory the
      // library-internals walk enters (issue 4963).
      const dirName = basename(file);
      if (
        !noIgnore &&
        (dirName.startsWith(".") ||
          dirName.startsWith("__") ||
          IGNORE_DIRS.includes(dirName.toLowerCase())) &&
        !(includeNodeModules && dirName === ".pnpm")
      ) {
        continue;
      }
      // We need to include node_modules in deep mode to track exports.
      // The crypto source scan skips them whatever the deep flag does
      // unless the caller turned the library-internals option on (issue
      // 4963); other scans keep ignoring them for non-deep analysis.
      if (
        !noIgnore &&
        dirName === "node_modules" &&
        (excludeNodeModules || (!deep && !includeNodeModules))
      ) {
        continue;
      }
      if (includeNodeModules) {
        // Only a followed link can bring the walk back to a directory it
        // has already entered, and two links can bring it back and forth
        // until the stack limit (issue 4963). The directories entered by
        // this walk are remembered by their real path, which is the form
        // a link target names, so the walk ends at either of them.
        let realDir;
        try {
          realDir = realpathSync(file);
        } catch (_error) {
          continue;
        }
        if (visitedDirs.has(realDir)) {
          continue;
        }
        visitedDirs.add(realDir);
      }
      try {
        result = getAllFiles(
          deep,
          file,
          extn,
          listDirSorted(file),
          result,
          regex,
          rootDir,
          excludePatterns,
          noIgnore,
          includeNodeModules,
          excludeNodeModules,
          realRoot,
          visitedDirs,
        );
      } catch (_error) {
        // ignore
      }
    } else {
      // A read of a FIFO or a device never ends.
      if (fileStat.isFile() && regex.test(file)) {
        result.push(file);
      }
    }
  }
  return result;
};

/**
 * Walk a directory tree once and return the files whose names end with any of
 * the given extensions.
 *
 * Files are grouped by extension in the order of `extensions`, and each group
 * keeps the walk order. That is the order one walk per extension produced, and
 * occurrences reach the BOM in it.
 *
 * @param {string} dir Directory to walk
 * @param {string[]} extensions File extensions, each with its leading dot
 * @param {boolean|Object} deepOrOptions Deep flag, or `{ deep, exclude, noIgnore }`
 * @returns {string[]} Matching file paths
 */
const getAllFilesByExtensions = (dir, extensions, deepOrOptions) => {
  const searchOptions = normalizeAnalyzerSearchOptions(deepOrOptions);
  const files = getAllFiles(
    searchOptions.deep,
    dir,
    undefined,
    undefined,
    undefined,
    new RegExp(
      `(?:${extensions.map((extension) => `\\${extension}`).join("|")})$`,
    ),
    dir,
    searchOptions.exclude,
    searchOptions.noIgnore,
    searchOptions.includeNodeModules,
    searchOptions.excludeNodeModules,
  );
  const filesByExtension = extensions.map(() => []);
  for (const file of files) {
    const extensionIndex = extensions.findIndex((extension) =>
      file.endsWith(extension),
    );
    if (extensionIndex !== -1) {
      filesByExtension[extensionIndex].push(file);
    }
  }
  return filesByExtension.flat();
};

const babelParserOptions = {
  sourceType: "unambiguous",
  allowImportExportEverywhere: true,
  allowAwaitOutsideFunction: true,
  allowNewTargetOutsideFunction: true,
  allowReturnOutsideFunction: true,
  allowSuperOutsideMethod: true,
  // Keep recovery off: with it Babel retains a full SyntaxError for every
  // problem it steps over and nothing bounds their number (`a:a:a:…x` raises
  // one per pair of labels), so a few kB of scanned source can exhaust the
  // heap, which no try/catch around the parse can intercept. Throwing on the
  // first error lets the callers skip the file instead.
  errorRecovery: false,
  allowUndeclaredExports: true,
  tokens: true,
  attachComment: false,
  plugins: [
    "decorators-legacy",
    "exportDefaultFrom",
    "doExpressions",
    "jsx",
    "typescript",
    // Source phase imports (`import source m from "x"`, `import.source("x")`)
    // and deferred imports (`import defer * as ns from "x"`,
    // `import.defer("x")`), which TypeScript 7.1 accepts. Babel needs these
    // plugins for them, and with recovery off a file that used either form
    // would be skipped whole, losing every other import in it.
    "sourcePhaseImports",
    "deferredImportEvaluation",
  ],
};

// Module specifiers resolved for the file being analyzed. A specifier is
// written once but can be referenced any number of times through a variable,
// such as a .wasm module and every read of its exports, so it is matched and
// normalized once per file instead of once per reference.
let fileRefCache = { src: undefined, file: undefined, refs: new Map() };

/**
 * Resolve a module specifier against the file that references it.
 *
 * @param {string} src Project root.
 * @param {string} file Absolute file path being analyzed.
 * @param {string} pathway Module specifier as written in the source.
 * @returns {Object} Resolved reference. `skip` is set for the extensions that
 * are not tracked.
 */
const resolveFileRef = (src, file, pathway) => {
  if (fileRefCache.src !== src || fileRefCache.file !== file) {
    fileRefCache = { src, file, refs: new Map() };
  }
  let fileRef = fileRefCache.refs.get(pathway);
  if (fileRef) {
    return fileRef;
  }
  // remove unexpected extension imports
  if (/\.(svg|png|jpg|json|d\.ts)/.test(pathway)) {
    fileRef = { skip: true };
    fileRefCache.refs.set(pathway, fileRef);
    return fileRef;
  }
  // replace relative imports with full path
  let moduleFullPath = pathway;
  let wasAbsolute = false;
  let isExternal = true;
  if (/\.\//g.test(pathway) || /\.\.\//g.test(pathway)) {
    moduleFullPath = resolve(file, "..", pathway);
    if (isAbsolute(moduleFullPath)) {
      moduleFullPath = relative(src, moduleFullPath);
      wasAbsolute = true;
    }
    if (!moduleFullPath.startsWith("node_modules/")) {
      isExternal = false;
    }
  }
  // Handle module package name
  // Eg: zone.js/dist/zone will be referred to as zone.js in package.json
  // A scoped specifier keeps its scope: `@scope/pkg/lib/x` is the package
  // `@scope/pkg`, and the scope segment alone names no package, so it would
  // match every package in the scope (discussion 4458).
  const modPkg = !wasAbsolute
    ? moduleFullPath.startsWith("@")
      ? moduleFullPath.split("/").slice(0, 2).join("/")
      : moduleFullPath.includes("/")
        ? moduleFullPath.split("/")[0]
        : undefined
    : undefined;
  // Name the module is exported under
  const exportPath = moduleFullPath
    .replace("node_modules/", "")
    .replace("dist/", "")
    .replace(/\.(js|ts|cjs|mjs)$/g, "")
    .replace("src/", "");
  fileRef = { skip: false, moduleFullPath, isExternal, modPkg, exportPath };
  fileRefCache.refs.set(pathway, fileRef);
  return fileRef;
};

/**
 * Filter only references to (t|jsx?) or (less|scss) files for now.
 * Opt to use our relative paths.
 */
const setFileRef = (
  allImports,
  allExports,
  src,
  file,
  pathnode,
  specifiers = [],
  isTypeOnly = false,
) => {
  const pathway = pathnode.value || pathnode.name;
  const sourceLoc = pathnode.loc?.start;
  if (!pathway) {
    return;
  }
  const { skip, moduleFullPath, isExternal, modPkg, exportPath } =
    resolveFileRef(src, file, pathway);
  if (skip) {
    return;
  }
  const fileRelativeLoc = relative(src, file);
  const importedModules = specifiers
    .map((s) => s.imported?.name)
    .filter((v) => v !== undefined);
  const exportedModules = specifiers
    .map((s) => s.exported?.name)
    .filter((v) => v !== undefined);
  const occurrence = {
    importedAs: pathway,
    importedModules,
    exportedModules,
    isExternal,
    fileName: fileRelativeLoc,
    lineNumber: sourceLoc?.line ?? undefined,
    columnNumber: sourceLoc?.column ?? undefined,
    isTypeOnly,
  };
  allImports[moduleFullPath] = allImports[moduleFullPath] || new Set();
  allImports[moduleFullPath].add(occurrence);
  noteAngularPackageSignal(allImports, moduleFullPath);

  if (modPkg !== undefined) {
    allImports[modPkg] = allImports[modPkg] || new Set();
    allImports[modPkg].add(occurrence);
    noteAngularPackageSignal(allImports, modPkg);
  }
  if (exportedModules?.length) {
    allExports[exportPath] = allExports[exportPath] || new Set();
    occurrence.exportedModules = exportedModules;
    allExports[exportPath].add(occurrence);
  }
};

/**
 * Record a usage occurrence for an imported binding at a specific call site.
 * This provides lightweight call tracking (method calls and direct invocations
 * of an imported binding) beyond the import declaration itself, without
 * requiring a full data-flow slice from atom. The occurrence is keyed by the
 * original module specifier so it lines up with the import-declaration
 * occurrences already collected in `allImports`.
 *
 * @param {Object} allImports Accumulated imports map.
 * @param {string} src Project root.
 * @param {string} file Absolute file path being analyzed.
 * @param {string} moduleFullPath Module specifier the binding was imported from.
 * @param {Object} loc Babel source location (`{line, column}`).
 */
const addUsageOccurrence = (allImports, src, file, moduleFullPath, loc) => {
  if (!moduleFullPath) {
    return;
  }
  const occurrence = {
    importedAs: moduleFullPath,
    importedModules: [],
    exportedModules: [],
    isExternal: true,
    fileName: relative(src, file),
    lineNumber: loc?.line ?? undefined,
    columnNumber: loc?.column ?? undefined,
    isTypeOnly: false,
  };
  allImports[moduleFullPath] = allImports[moduleFullPath] || new Set();
  allImports[moduleFullPath].add(occurrence);
  noteAngularPackageSignal(allImports, moduleFullPath);
};

// The markup of a Vue SFC is blanked with forward scans rather than with
// `opener[\s\S]*?closer` regexes: from every opener that is never closed, such
// a regex rescans the rest of the file, which is quadratic on a crafted file.
const vueTagOpenRegex = /<\/?script|<style|<\/?br\s*\/?>/gi;
const vueStyleCloseRegex = /<\/style\s*>/gi;
const vueTemplateOpenRegex = /<template/i;
const vueTemplateBodyRegex = /([\s\S]*)(<\/template>)/iy;

const blankNonSpace = (text) => text.replaceAll(/\S/g, " ");

/**
 * Linear equivalent of `text.replace(/open[\s\S]*?close/g, replacer)`. The scan
 * ends at the first opener without a closer, as no later opener can have one.
 *
 * @param {string} text Text to scan.
 * @param {string} open Opening delimiter.
 * @param {string} close Closing delimiter.
 * @param {(span: string) => string} replacer Maps a span, delimiters included, to its replacement.
 * @returns {string} Text with every span replaced.
 */
const replaceDelimitedSpans = (text, open, close, replacer) => {
  let result = "";
  let cursor = 0;
  while (cursor < text.length) {
    const start = text.indexOf(open, cursor);
    if (start === -1) {
      break;
    }
    const closeIndex = text.indexOf(close, start + open.length);
    if (closeIndex === -1) {
      break;
    }
    const end = closeIndex + close.length;
    result += text.slice(cursor, start) + replacer(text.slice(start, end));
    cursor = end;
  }
  return result + text.slice(cursor);
};

/**
 * Blank the `<script ...>`, `</script>` and `<br>` tags and the whole `<style>`
 * blocks, leaving a `;` in place of the last character of each.
 *
 * @param {string} code Vue SFC source.
 * @returns {string} Same-length source.
 */
const blankVueTags = (code) => {
  let result = "";
  let cursor = 0;
  let hasStyleClose = true;
  for (const opener of code.matchAll(vueTagOpenRegex)) {
    const isStyle = opener[0].toLowerCase() === "<style";
    if (opener.index < cursor || (isStyle && !hasStyleClose)) {
      continue;
    }
    let end = opener.index + opener[0].length;
    if (!opener[0].endsWith(">")) {
      end = code.indexOf(">", end) + 1;
      if (!end) {
        // Every remaining tag needs a `>` too.
        break;
      }
    }
    if (isStyle) {
      vueStyleCloseRegex.lastIndex = end;
      hasStyleClose = vueStyleCloseRegex.test(code);
      if (!hasStyleClose) {
        continue;
      }
      end = vueStyleCloseRegex.lastIndex;
    }
    result += `${code.slice(cursor, opener.index)}${blankNonSpace(code.slice(opener.index + 1, end))};`;
    cursor = end;
  }
  return result + code.slice(cursor);
};

/**
 * Blank everything from the first `<template ...>` to the last `</template>`,
 * keeping the newlines of the content.
 *
 * @param {string} code Vue SFC source.
 * @returns {string} Same-length source.
 */
const blankVueTemplate = (code) => {
  const start = code.search(vueTemplateOpenRegex);
  if (start === -1) {
    return code;
  }
  const openTagEnd = code.indexOf(">", start);
  if (openTagEnd === -1) {
    return code;
  }
  const bodyStart = openTagEnd + 1;
  // One sticky, greedy attempt from the first opener is linear; if it finds
  // no `</template>`, no later opener can either.
  vueTemplateBodyRegex.lastIndex = bodyStart;
  const body = vueTemplateBodyRegex.exec(code);
  if (!body) {
    return code;
  }
  return (
    code.slice(0, start) +
    blankNonSpace(code.slice(start, bodyStart)) +
    body[1].replaceAll(/[^\n]/g, " ") +
    blankNonSpace(body[2]) +
    code.slice(bodyStart + body[0].length)
  );
};

const fileToParseableCode = (file) => {
  let code = readFileSync(file, "utf-8");
  if (file.endsWith(".svelte")) {
    // Svelte components have no <template> element — markup sits at the top
    // level — so the Vue blanking path would leave the raw Svelte markup in
    // the Babel input. Mask everything outside the script bodies instead;
    // the mask preserves offsets and newlines, so import line numbers stay
    // true to the original file.
    return maskSvelteScripts(code);
  }
  if (file.endsWith(".vue")) {
    code = replaceDelimitedSpans(code, "<!--", "-->", blankNonSpace);
    code = blankVueTags(code);
    code = replaceDelimitedSpans(
      code,
      ":[",
      "]",
      (span) => `  ${span.slice(2, -1)} `,
    );
    // Strip the entire <template> block content to spaces (preserving newlines
    // for accurate line numbers). Vue-specific binding attributes such as
    // `:prop-name`, `@update:model-value` and `v-*` directives are not valid
    // JSX and cause Babel to throw, so the template HTML must be blanked out
    // before AST parsing.
    code = blankVueTemplate(code);
  }
  return code;
};

/**
 * Read a file and produce its Babel `File` AST. `.svelte` components prefer
 * the optional atom-parsetools template parser (which re-emits the markup as
 * JSX with absolute offsets) and fall back to a Babel parse of the masked
 * script buffer, both position-preserving. Every other extension goes through
 * `fileToParseableCode` unchanged.
 *
 * @param {string} file Absolute file path.
 * @returns {Object} Babel `File` AST.
 */
const parseSourceFileAST = (file) => {
  if (!file.endsWith(".svelte")) {
    return parse(fileToParseableCode(file), babelParserOptions);
  }
  const code = readFileSync(file, "utf-8");
  const maskedSource = maskSvelteScripts(code);
  const templateParser = getSvelteTemplateParser();
  if (templateParser) {
    try {
      return templateParser.parseSvelteFile(file, code, babelParserOptions);
    } catch (err) {
      // A genuinely broken template must not abort the component: parse the
      // masked script buffer, recording the template failure when the
      // fallback entry point is available. If that also throws, fall through
      // to the built-in mask parse below.
      try {
        if (typeof templateParser.parseSvelteScriptBuffer === "function") {
          return templateParser.parseSvelteScriptBuffer(
            file,
            code,
            maskedSource,
            babelParserOptions,
            err?.message || String(err),
          );
        }
      } catch (_fallbackErr) {
        // ignore — the tier 1 parse below is the last resort
      }
    }
  }
  return parse(maskedSource, babelParserOptions);
};

const isWasmPath = (modulePath) =>
  typeof modulePath === "string" && /\.wasm([?#][\s\S]*)?$/i.test(modulePath);

const getStringValue = (astNode) => {
  if (!astNode) {
    return undefined;
  }
  if (astNode.type === "StringLiteral") {
    return astNode.value;
  }
  if (
    astNode.type === "TemplateLiteral" &&
    astNode.expressions.length === 0 &&
    astNode.quasis.length === 1
  ) {
    return astNode.quasis[0].value.cooked;
  }
  return undefined;
};

const ANGULAR_WORKSPACE_MANIFEST_NAMES = new Set([
  "angular.json",
  "workspace.json",
  "project.json",
]);

const ANGULAR_RESOURCE_METADATA_KEYS = new Set([
  "styleUrl",
  "styleUrls",
  "templateUrl",
]);

const ANGULAR_INLINE_TEMPLATE_METADATA_KEYS = new Set(["template"]);

const ANGULAR_ICON_METADATA_KEYS = new Set([
  "collapsedIcon",
  "expandedIcon",
  "icon",
]);

const ANGULAR_PACKAGE_STRING_KEYS = new Set([
  "builder",
  "executor",
  "loadChildren",
]);

const ANGULAR_WORKSPACE_PACKAGE_STRING_KEYS = new Set([
  "assets",
  "builder",
  "executor",
  "includePaths",
  "polyfills",
  "plugins",
  "scripts",
  "styles",
]);

const ANGULAR_STYLE_FILE_EXTENSIONS = [".css", ".less", ".sass", ".scss"];

const ANGULAR_CONFIG_EVIDENCE_FILE_NAMES = new Set([
  "karma.conf.js",
  "karma.conf.cjs",
  "karma.conf.mjs",
  "protractor.conf.js",
  "protractor.conf.cjs",
  "protractor.conf.mjs",
]);

const VUE_CONFIG_FILE_NAMES = new Set([
  "vite.config.cjs",
  "vite.config.js",
  "vite.config.mjs",
  "vite.config.mts",
  "vite.config.ts",
  "vue.config.cjs",
  "vue.config.js",
  "vue.config.mjs",
  "vue.config.mts",
  "vue.config.ts",
]);

const ANGULAR_SCRIPT_COMMAND_PACKAGES = [
  { pattern: /(?:^|[\s;&|()])ng\s+test(?:\s|$)/, packages: ["karma"] },
  { pattern: /(?:^|[\s;&|()])ng\s+e2e(?:\s|$)/, packages: ["protractor"] },
  {
    pattern: /(?:^|[\s;&|()])ng\s+lint(?:\s|$)/,
    packages: ["codelyzer", "tslint"],
  },
  {
    pattern: /(?:^|[\s;&|()])ng\s+(?:build|serve|run|xi18n)(?:\s|$)/,
    packages: ["@angular/compiler-cli", "typescript"],
  },
  { pattern: /(?:^|[\s;&|()])ng(?:\s|$)/, packages: ["@angular/cli"] },
  {
    pattern: /(?:^|[\s;&|()])ngc(?:\s|$)/,
    packages: ["@angular/compiler-cli"],
  },
  { pattern: /(?:^|[\s;&|()])tsc(?:\s|$)/, packages: ["typescript"] },
  { pattern: /(?:^|[\s;&|()])ttsc(?:\s|$)/, packages: ["ttypescript"] },
  { pattern: /(?:^|[\s;&|()])ts-node(?:\s|\/|$)/, packages: ["ts-node"] },
  { pattern: /(?:^|[\s;&|()])tslint(?:\s|$)/, packages: ["tslint"] },
  { pattern: /(?:^|[\s;&|()])karma(?:\s|$)/, packages: ["karma"] },
  { pattern: /(?:^|[\s;&|()])protractor(?:\s|$)/, packages: ["protractor"] },
  { pattern: /(?:^|[\s;&|()])jasmine(?:\s|$)/, packages: ["jasmine"] },
  {
    pattern: /(?:^|[\s;&|()])webpack-bundle-analyzer(?:\s|$)/,
    packages: ["webpack-bundle-analyzer"],
  },
  { pattern: /(?:^|[\s;&|()])ng-packagr(?:\s|$)/, packages: ["ng-packagr"] },
  {
    pattern: /(?:^|[\s;&|()])firebase-tools(?:\s|$)/,
    packages: ["firebase-tools"],
  },
  { pattern: /(?:^|[\s;&|()])typedoc(?:\s|$)/, packages: ["typedoc"] },
  { pattern: /(?:^|[\s;&|()])rimraf(?:\s|$)/, packages: ["rimraf"] },
  { pattern: /(?:^|[\s;&|()])rollup(?:\s|$)/, packages: ["rollup"] },
];

const ANGULAR_SCRIPT_EXECUTABLE_PACKAGE_MAP = {
  "@angular/cli": "@angular/cli",
  esbuild: "esbuild",
  "firebase-tools": "firebase-tools",
  jasmine: "jasmine",
  karma: "karma",
  lessc: "less",
  ng: "@angular/cli",
  "ng-packagr": "ng-packagr",
  ngc: "@angular/compiler-cli",
  postcss: "postcss-cli",
  protractor: "protractor",
  rimraf: "rimraf",
  rollup: "rollup",
  sass: "sass",
  tailwindcss: "tailwindcss",
  "ts-node": "ts-node",
  tsc: "typescript",
  tslint: "tslint",
  ttsc: "ttypescript",
  typedoc: "typedoc",
  vite: "vite",
  webpack: "webpack",
  "webpack-bundle-analyzer": "webpack-bundle-analyzer",
};

const ANGULAR_PACKAGE_MANAGER_WRAPPER_COMMANDS = new Set([
  "npx",
  "pnpm",
  "yarn",
]);

const ANGULAR_EXECUTION_WRAPPER_COMMANDS = new Set(["node"]);

const angularScriptSegmentSplitRegex = /&&|\|\||;|\|/;
const angularShellTokenRegex =
  /"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'|\S+/g;
const angularShellEnvAssignRegex = /^[A-Za-z_][A-Za-z0-9_]*=/;

// Karma patterns are matched in two steps: "list" captures the body of every
// such list once, up to its closing bracket, and "pattern" is tested against
// each body. A single regex with the name required after [^\]]* rescans the
// rest of the file from every opener that is missing its name or its bracket.
const ANGULAR_KARMA_CONFIG_PATTERNS = [
  {
    list: /\bframeworks\s*:\s*\[([^\]]*)/g,
    pattern: /['"]jasmine['"]/,
    packages: ["karma-jasmine", "jasmine-core"],
  },
  {
    list: /\bbrowsers\s*:\s*\[([^\]]*)/g,
    pattern: /['"]Chrome/,
    packages: ["karma-chrome-launcher"],
  },
  {
    list: /\bbrowsers\s*:\s*\[([^\]]*)/g,
    pattern: /['"]Firefox/,
    packages: ["karma-firefox-launcher"],
  },
  {
    list: /\bbrowsers\s*:\s*\[([^\]]*)/g,
    pattern: /['"]Safari/,
    packages: ["karma-safarinative-launcher"],
  },
  {
    list: /\breporters\s*:\s*\[([^\]]*)/g,
    pattern: /['"]coverage-istanbul['"]/,
    packages: ["karma-coverage-istanbul-reporter"],
  },
  {
    list: /\breporters\s*:\s*\[([^\]]*)/g,
    pattern: /['"]html['"]/,
    packages: ["karma-jasmine-html-reporter"],
  },
];

const ANGULAR_PROTRACTOR_CONFIG_PATTERNS = [
  {
    pattern: /\bframework\s*:\s*['"]jasmine['"]/,
    packages: ["jasmine-core", "jasminewd2"],
  },
  { pattern: /\bts-node\/register\b/, packages: ["ts-node"] },
];

const isAngularTsconfigFileName = (fileName) =>
  /^tsconfig(?:[.-].*)?\.json$/i.test(fileName);

const ANGULAR_TEMPLATE_PACKAGE_PATTERNS = [
  {
    packageName: "@angular/router",
    pattern: /<\s*router-outlet\b|\brouterLink(?:Active)?\b/,
  },
  {
    packageName: "@angular/common",
    pattern:
      /\*(ngIf|ngFor|ngSwitch)|\b(ngClass|ngStyle|ngTemplateOutlet)\b|\|\s*(async|date|currency|decimal|json|keyvalue|lowercase|number|percent|slice|titlecase|uppercase)\b/,
  },
  {
    packageName: "@angular/forms",
    pattern:
      /\b(formControl|formControlName|formGroup|formArrayName|ngModel)\b/,
  },
  {
    packageName: "@angular/material",
    pattern: /<\s*mat-[\w-]+\b|\bmat[A-Z][\w-]*\b|\bmat-[\w-]+\b/,
  },
  {
    packageName: "@angular/cdk",
    pattern: /<\s*cdk-[\w-]+\b|\bcdk[A-Z][\w-]*\b|\bcdk-[\w-]+\b/,
  },
  {
    packageName: "@ionic/angular",
    pattern: /<\s*ion-[\w-]+\b/,
  },
  {
    packageName: "@fortawesome/angular-fontawesome",
    pattern: /<\s*fa-icon\b/,
  },
  // An icon font is used through two classes, its family and an icon, as in
  // class="bi bi-alarm". pattern finds the two side by side anywhere on the
  // line. In a class attribute they may also be apart, as in
  // class="bi me-2 bi-alarm": classFamilyPattern and classIconPattern name
  // the two for hasAngularIconFontClass, which looks for one and then the
  // other. A single pattern for "family, anything, icon" read the rest of the
  // class value again from every family class when no icon followed.
  {
    packageName: "@fortawesome/fontawesome-free",
    pattern: /\b(?:fa|fas|far|fab|fa-solid|fa-regular|fa-brands)\s+fa-[\w-]+\b/,
    classFamilyPattern: /\b(?:fa|fas|far|fab|fa-solid|fa-regular|fa-brands)\b/,
    classIconPattern: /\bfa-[\w-]+\b/,
  },
  {
    packageName: "ag-grid-angular",
    pattern: /<\s*ag-grid-angular\b/,
  },
  {
    packageName: "bootstrap-icons",
    pattern: /\bbi\s+bi-[\w-]+\b/,
    classFamilyPattern: /\bbi\b/,
    classIconPattern: /\bbi-[\w-]+\b/,
  },
  // The closing quote is looked for first, from the opening quote, so that a
  // value without one is given up at once and not after reading on from every
  // material-symbols in it.
  {
    packageName: "material-symbols",
    pattern:
      /\b(?:fontSet|class)\s*=\s*["'](?=[^"']*["'])[^"']*material-symbols/,
  },
  {
    packageName: "primeicons",
    pattern: /\bpi\s+(?:pi-fw\s+)?pi-[\w-]+\b/,
    classFamilyPattern: /\bpi\b/,
    classIconPattern: /\bpi-[\w-]+\b/,
  },
  {
    packageName: "@ng-select/ng-select",
    pattern: /<\s*ng-select\b/,
  },
  {
    packageName: "@swimlane/ngx-charts",
    pattern: /<\s*ngx-charts-[\w-]+\b/,
  },
];

const angularLocalPathPrefixRegex =
  /^(\.|\/|\\|src\/|app\/|assets\/|styles\/|environments\/)/i;
const angularUrlRegex = /^[a-z][a-z0-9+.-]*:/i;
const angularBareFileRegex =
  /^[\w.-]+\.(css|eot|gif|html|ico|jpeg|jpg|js|json|less|mjs|png|sass|scss|svg|ts|ttf|webp|woff|woff2)$/i;

const stripAngularRouteFragment = (reference) =>
  String(reference || "")
    .split("#")[0]
    .split("?")[0]
    .trim();

const extractAngularPackageName = (reference, allowBare = true) => {
  let candidate = stripAngularRouteFragment(reference)
    .replace(/^~+/, "")
    .replace(/^\.\//, "");
  if (!candidate || angularUrlRegex.test(candidate)) {
    return undefined;
  }
  candidate = candidate.replaceAll("\\", "/");
  if (candidate.startsWith("node_modules/")) {
    candidate = candidate.slice("node_modules/".length);
  } else if (angularLocalPathPrefixRegex.test(candidate)) {
    return undefined;
  }
  if (!allowBare && !candidate.includes("/")) {
    return undefined;
  }
  if (candidate === "zone.js") {
    return candidate;
  }
  if (angularBareFileRegex.test(candidate)) {
    return undefined;
  }
  if (candidate.startsWith("@")) {
    const scopedMatch = candidate.match(/^(@[^/\s:]+\/[^/\s:]+)/);
    return scopedMatch?.[1];
  }
  const unscopedMatch = candidate.match(
    /^([a-zA-Z0-9][a-zA-Z0-9._-]*)(?=\/|:|$)/,
  );
  return unscopedMatch?.[1];
};

const stripQuotedShellToken = (token) =>
  String(token || "")
    .trim()
    .replace(/^['"]|['"]$/g, "");

const getExecutableNameFromPathLikeToken = (token) => {
  let normalizedToken = stripQuotedShellToken(token)
    .replaceAll("\\", "/")
    .split(/[?#]/)[0]
    .trim();
  if (!normalizedToken) {
    return undefined;
  }
  if (normalizedToken.startsWith("@")) {
    const scopedPackageMatch = normalizedToken.match(/^(@[^/\s]+\/[^/\s]+)/);
    return scopedPackageMatch?.[1];
  }
  if (normalizedToken.startsWith("node_modules/.bin/")) {
    normalizedToken = normalizedToken.slice("node_modules/.bin/".length);
  }
  if (normalizedToken.includes("/")) {
    normalizedToken = basename(normalizedToken);
  }
  return normalizedToken.replace(/\.(cjs|cts|js|jsx|mjs|mts|ts|tsx)$/i, "");
};

const extractScriptSegmentExecutableName = (scriptSegment) => {
  const tokens = (
    String(scriptSegment || "").match(angularShellTokenRegex) || []
  )
    .map((token) => stripQuotedShellToken(token))
    .filter(Boolean);
  if (!tokens.length) {
    return undefined;
  }
  let index = 0;
  while (
    index < tokens.length &&
    angularShellEnvAssignRegex.test(tokens[index])
  ) {
    index += 1;
  }
  if (index >= tokens.length) {
    return undefined;
  }
  const commandToken = tokens[index];
  if (commandToken === "npm") {
    if (["exec", "x"].includes(tokens[index + 1])) {
      return {
        executableName: getExecutableNameFromPathLikeToken(tokens[index + 2]),
        packageHintOnly: true,
      };
    }
    return undefined;
  }
  if (ANGULAR_PACKAGE_MANAGER_WRAPPER_COMMANDS.has(commandToken)) {
    if (["exec", "dlx"].includes(tokens[index + 1])) {
      return {
        executableName: getExecutableNameFromPathLikeToken(tokens[index + 2]),
        packageHintOnly: true,
      };
    }
    if (commandToken === "npx") {
      return {
        executableName: getExecutableNameFromPathLikeToken(tokens[index + 1]),
        packageHintOnly: true,
      };
    }
    return undefined;
  }
  if (ANGULAR_EXECUTION_WRAPPER_COMMANDS.has(commandToken)) {
    for (
      let tokenIndex = index + 1;
      tokenIndex < tokens.length;
      tokenIndex += 1
    ) {
      const value = tokens[tokenIndex];
      if (!value || value.startsWith("-")) {
        continue;
      }
      if (value.startsWith("node_modules/.bin/") || value.includes("/.bin/")) {
        return {
          executableName: getExecutableNameFromPathLikeToken(value),
          packageHintOnly: false,
        };
      }
      return undefined;
    }
    return undefined;
  }
  return {
    executableName: getExecutableNameFromPathLikeToken(commandToken),
    packageHintOnly: false,
  };
};

const addScriptExecutablePackageRef = (
  allImports,
  allExports,
  src,
  file,
  executable,
  executablePackageMap,
) => {
  const executableName = executable?.executableName;
  if (!executableName) {
    return;
  }
  const packageName = executablePackageMap[executableName.toLowerCase()];
  if (packageName) {
    setAngularPackageRef(
      allImports,
      allExports,
      src,
      file,
      packageName,
      undefined,
    );
    return;
  }
  // For npx/npm exec/pnpm dlx/yarn dlx, executable token usually maps to a package.
  if (!executable.packageHintOnly) {
    return;
  }
  setSyntheticImportRef(
    allImports,
    allExports,
    src,
    file,
    `cdx:npm:bin/${executableName}`,
    [executableName],
    undefined,
  );
};

const setAngularPackageRef = (
  allImports,
  allExports,
  src,
  file,
  reference,
  sourceLoc,
  allowBare = true,
) => {
  const packageName = extractAngularPackageName(reference, allowBare);
  if (!packageName) {
    return;
  }
  setSyntheticImportRef(
    allImports,
    allExports,
    src,
    file,
    packageName,
    [],
    sourceLoc,
  );
};

// The value is captured in a lookahead, so the search for the next class
// attribute resumes after the opening quote, as an unanchored pattern would.
const angularClassAttributeRegex = /\bclass\s*=\s*["'](?=([^"']*))/g;

/**
 * Check whether a class attribute on a template line names an icon font
 * family and, after it, one of its icons, as in class="bi me-2 bi-alarm".
 * The family is looked up once in each class value and the icon only in what
 * follows it, so the work is linear in the length of the line.
 *
 * @param {string} line template line
 * @param {Object} templatePattern entry of ANGULAR_TEMPLATE_PACKAGE_PATTERNS
 * @returns {boolean} true when a class value has the family and then an icon
 */
const hasAngularIconFontClass = (line, templatePattern) => {
  const { classFamilyPattern, classIconPattern } = templatePattern;
  if (!classFamilyPattern || !classIconPattern) {
    return false;
  }
  for (const classAttribute of line.matchAll(angularClassAttributeRegex)) {
    const classValue = classAttribute[1];
    const family = classFamilyPattern.exec(classValue);
    if (
      family &&
      classIconPattern.test(classValue.slice(family.index + family[0].length))
    ) {
      return true;
    }
  }
  return false;
};

const addAngularTemplatePatternPackageRefs = (
  allImports,
  allExports,
  src,
  file,
  content,
  baseSourceLoc,
) => {
  const lines = String(content || "").split(/\r?\n/);
  for (const [index, line] of lines.entries()) {
    for (const templatePattern of ANGULAR_TEMPLATE_PACKAGE_PATTERNS) {
      templatePattern.pattern.lastIndex = 0;
      if (
        templatePattern.pattern.test(line) ||
        hasAngularIconFontClass(line, templatePattern)
      ) {
        setAngularPackageRef(
          allImports,
          allExports,
          src,
          file,
          templatePattern.packageName,
          baseSourceLoc
            ? {
                column: index === 0 ? baseSourceLoc.column : 0,
                line: baseSourceLoc.line + index,
              }
            : { column: 0, line: index + 1 },
        );
      }
    }
  }
};

const getObjectPropertyKeyName = (propertyNode) => {
  if (!propertyNode) {
    return undefined;
  }
  return getMemberExpressionPropertyName(propertyNode);
};

const getAngularStringNodes = (astNode) => {
  if (!astNode) {
    return [];
  }
  if (getStringValue(astNode)) {
    return [astNode];
  }
  if (astNode.type === "ArrayExpression") {
    return (astNode.elements || []).filter((element) =>
      getStringValue(element),
    );
  }
  return [];
};

const unwrapAwait = (astNode) =>
  astNode?.type === "AwaitExpression" ? astNode.argument : astNode;

const isImportMetaUrl = (astNode) =>
  astNode?.type === "MemberExpression" &&
  astNode.object?.type === "MetaProperty" &&
  astNode.object.meta?.name === "import" &&
  astNode.object.property?.name === "meta" &&
  astNode.property?.type === "Identifier" &&
  astNode.property.name === "url";

const getMemberExpressionPropertyName = (propertyNode) => {
  if (!propertyNode) {
    return undefined;
  }
  if (propertyNode.type === "Identifier") {
    return propertyNode.name;
  }
  if (propertyNode.type === "StringLiteral") {
    return propertyNode.value;
  }
  return undefined;
};

// The name a static key names (issue 5015): a non-computed identifier, or a
// string literal in either position. Any other computed key, one the module
// or the consumer computes from a variable or an expression, names nothing,
// since the source text of such a key is not the property the key reaches.
const staticExportKeyName = (keyNode, computed) => {
  if (keyNode?.type === "Identifier" && !computed) {
    return keyNode.name;
  }
  if (keyNode?.type === "StringLiteral") {
    return keyNode.value;
  }
  return undefined;
};

// Whether the statement runs a `return` at the module's top level (issue
// 5015): the statement is a return itself, or its subtree holds one outside
// every function body, as a top-level `if (cond) return;` has. A return
// inside a function body is the function's own and does not stop the module.
const topLevelReturnOf = (node) => {
  if (!node || typeof node.type !== "string") {
    return false;
  }
  if (node.type === "ReturnStatement") {
    return true;
  }
  if (
    node.type === "FunctionDeclaration" ||
    node.type === "FunctionExpression" ||
    node.type === "ArrowFunctionExpression" ||
    node.type === "ObjectMethod" ||
    node.type === "ClassMethod" ||
    node.type === "ClassPrivateMethod"
  ) {
    return false;
  }
  for (const key of Object.keys(node)) {
    if (key === "loc" || key === "start" || key === "end") {
      continue;
    }
    const value = node[key];
    if (Array.isArray(value)) {
      for (const item of value) {
        if (topLevelReturnOf(item)) {
          return true;
        }
      }
    } else if (value && typeof value.type === "string") {
      if (topLevelReturnOf(value)) {
        return true;
      }
    }
  }
  return false;
};

const resolveWasmLiteralFromNode = (astNode, wasmBufferByVarName) => {
  const normalizedNode = unwrapAwait(astNode);
  const directLiteral = getStringValue(normalizedNode);
  if (isWasmPath(directLiteral)) {
    return directLiteral;
  }
  if (normalizedNode?.type === "Identifier") {
    return wasmBufferByVarName.get(normalizedNode.name);
  }
  if (normalizedNode?.type === "CallExpression") {
    if (
      normalizedNode.callee?.type === "Identifier" &&
      normalizedNode.callee.name === "fetch" &&
      normalizedNode.arguments?.length
    ) {
      return resolveWasmLiteralFromNode(
        normalizedNode.arguments[0],
        wasmBufferByVarName,
      );
    }
  }
  if (normalizedNode?.type === "NewExpression") {
    if (
      normalizedNode.callee?.type === "Identifier" &&
      normalizedNode.callee.name === "URL" &&
      normalizedNode.arguments?.length
    ) {
      const urlLiteral = getStringValue(normalizedNode.arguments[0]);
      const baseArg = normalizedNode.arguments[1];
      if (isWasmPath(urlLiteral) && (!baseArg || isImportMetaUrl(baseArg))) {
        return urlLiteral;
      }
    }
  }
  return undefined;
};

const getWasmSourceFromInstantiateCall = (callNode, wasmBufferByVarName) => {
  if (callNode.callee?.type !== "MemberExpression") {
    return undefined;
  }
  const objectNode = callNode.callee.object;
  const propertyNode = callNode.callee.property;
  const calleeObjectName = getMemberExpressionPropertyName(objectNode);
  const calleePropertyName = getMemberExpressionPropertyName(propertyNode);
  if (calleeObjectName !== "WebAssembly") {
    return undefined;
  }
  if (
    calleePropertyName !== "instantiate" &&
    calleePropertyName !== "instantiateStreaming" &&
    calleePropertyName !== "compile" &&
    calleePropertyName !== "compileStreaming"
  ) {
    return undefined;
  }
  if (!callNode.arguments?.length) {
    return undefined;
  }
  return resolveWasmLiteralFromNode(callNode.arguments[0], wasmBufferByVarName);
};

const getWasmSourceFromCallExpression = (callNode, wasmBufferByVarName) => {
  const wasmSourceFromInstantiate = getWasmSourceFromInstantiateCall(
    callNode,
    wasmBufferByVarName,
  );
  if (wasmSourceFromInstantiate) {
    return wasmSourceFromInstantiate;
  }
  if (
    callNode?.callee?.type === "Identifier" &&
    ["fetch", "locateFile"].includes(callNode.callee.name) &&
    callNode.arguments?.length
  ) {
    return resolveWasmLiteralFromNode(
      callNode.arguments[0],
      wasmBufferByVarName,
    );
  }
  return undefined;
};

const getNamedImportsFromObjectPattern = (idNode) => {
  const namedImports = [];
  if (idNode?.type !== "ObjectPattern") {
    return namedImports;
  }
  for (const prop of idNode.properties || []) {
    if (prop.type !== "ObjectProperty") {
      continue;
    }
    const keyName = getMemberExpressionPropertyName(prop.key);
    if (keyName) {
      namedImports.push(keyName);
    }
  }
  return namedImports;
};

const setSyntheticImportRef = (
  allImports,
  allExports,
  src,
  file,
  importPath,
  modules,
  sourceLoc,
) => {
  if (!importPath) {
    return;
  }
  const safeModules = modules || [];
  const syntheticSpecifiers = safeModules.map((moduleName) => ({
    imported: { name: moduleName },
  }));
  setFileRef(
    allImports,
    allExports,
    src,
    file,
    { value: importPath, loc: sourceLoc ? { start: sourceLoc } : undefined },
    syntheticSpecifiers,
  );
};

const setSyntheticExportRef = (
  allImports,
  allExports,
  src,
  file,
  importPath,
  modules,
  sourceLoc,
) => {
  if (!importPath) {
    return;
  }
  const safeModules = modules || [];
  const syntheticSpecifiers = safeModules.map((moduleName) => ({
    exported: { name: moduleName },
  }));
  setFileRef(
    allImports,
    allExports,
    src,
    file,
    { value: importPath, loc: sourceLoc ? { start: sourceLoc } : undefined },
    syntheticSpecifiers,
  );
};

const getWasmExportMemberInfo = (astNode) => {
  if (!astNode) {
    return undefined;
  }
  if (astNode.type === "AssignmentExpression") {
    return getWasmExportMemberInfo(astNode.right);
  }
  if (
    astNode.type !== "MemberExpression" ||
    astNode.object?.type !== "Identifier"
  ) {
    return undefined;
  }
  return {
    aliasName: astNode.object.name,
    exportName: getMemberExpressionPropertyName(astNode.property),
  };
};

// A `wasmExports.<name>` assignment does not say which .wasm file it reads
// from, so it is recorded against every .wasm path the file loads. Emscripten
// glue loads one. Both counts come from the scanned source, so past this many
// paths the assignments are left unattributed rather than multiplied.
const MAX_WASM_EXPORT_SOURCES = 4;

const getAssignmentTargetName = (astNode) => {
  if (!astNode) {
    return undefined;
  }
  if (astNode.type === "Identifier") {
    return astNode.name;
  }
  if (
    astNode.type === "MemberExpression" &&
    astNode.object?.type === "Identifier" &&
    astNode.object.name === "Module"
  ) {
    return getMemberExpressionPropertyName(astNode.property);
  }
  return undefined;
};

/**
 * Check AST tree for any (j|tsx?) files and set a file
 * references for any import, require or dynamic import files.
 */
const parseFileASTTree = (src, file, allImports, allExports) => {
  const ast = parseSourceFileAST(file);
  const wasmBufferByVarName = new Map();
  const wasmResultByVarName = new Map();
  const wasmInstanceByVarName = new Map();
  const wasiConstructorAliases = new Set(["WASI"]);
  const wasiNamespaceAliases = new Set();
  const wasiInstanceAliases = new Set();
  const wasmPathLiterals = new Set();
  const wasmExportAliases = new Set(["wasmExports"]);
  // Map of local binding name -> external module specifier, used to attribute
  // method calls / invocations back to the imported package (lightweight call
  // tracking). Only external (non-relative) imports are tracked.
  const bindingModules = new Map();
  // None of the visitors in this file read path.scope. Without noScope, Babel
  // crawls the whole program first and records every reference on its binding,
  // which is quadratic in the number of references to a single name.
  traverse(ast, {
    noScope: true,
    ImportDeclaration: (path) => {
      if (path?.node) {
        const importSource = path.node.source?.value;
        if (
          importSource &&
          !importSource.startsWith(".") &&
          !importSource.startsWith("/")
        ) {
          for (const specifier of path.node.specifiers || []) {
            const localName = specifier.local?.name;
            if (localName) {
              bindingModules.set(localName, importSource);
            }
          }
        }
        const isTypeOnly =
          path.node.importKind === "type" ||
          path.node.importKind === "typeof" ||
          (path.node.specifiers &&
            path.node.specifiers.length > 0 &&
            path.node.specifiers.every(
              (specifier) =>
                specifier.importKind === "type" ||
                specifier.importKind === "typeof",
            ));
        setFileRef(
          allImports,
          allExports,
          src,
          file,
          path.node.source,
          path.node.specifiers,
          isTypeOnly,
        );
        const sourceValue = path.node.source?.value;
        if (sourceValue === "@angular/platform-browser/animations") {
          setSyntheticImportRef(
            allImports,
            allExports,
            src,
            file,
            "@angular/animations",
            [],
            path.node.loc?.start,
          );
        }
        if (sourceValue === "@angular/platform-browser-dynamic") {
          setSyntheticImportRef(
            allImports,
            allExports,
            src,
            file,
            "@angular/compiler",
            [],
            path.node.loc?.start,
          );
        }
        if (
          sourceValue === "@angular/fire" ||
          sourceValue?.startsWith("@angular/fire/")
        ) {
          setSyntheticImportRef(
            allImports,
            allExports,
            src,
            file,
            "firebase",
            [],
            path.node.loc?.start,
          );
        }
        if (sourceValue === "node:wasi" || sourceValue === "wasi") {
          for (const specifier of path.node.specifiers || []) {
            if (
              specifier.type === "ImportSpecifier" &&
              specifier.imported?.name === "WASI"
            ) {
              wasiConstructorAliases.add(specifier.local?.name || "WASI");
            }
            if (specifier.type === "ImportNamespaceSpecifier") {
              wasiNamespaceAliases.add(specifier.local?.name);
            }
          }
        }
      }
    },
    // For require('') statements
    Identifier: (path) => {
      if (
        path?.node &&
        path.node.name === "require" &&
        path.parent.type === "CallExpression"
      ) {
        setFileRef(allImports, allExports, src, file, path.parent.arguments[0]);
      }
    },
    // Use for dynamic imports like routes.jsx
    CallExpression: (path) => {
      if (path?.node && path.node.callee.type === "Import") {
        setFileRef(allImports, allExports, src, file, path.node.arguments[0]);
      }
      // Lightweight call tracking: record a usage occurrence at each site where
      // an imported binding is invoked directly or via a method call, so the
      // package's evidence covers use sites and not just the import statement.
      const callee = path?.node?.callee;
      if (callee?.type === "Identifier" && bindingModules.has(callee.name)) {
        addUsageOccurrence(
          allImports,
          src,
          file,
          bindingModules.get(callee.name),
          path.node.loc?.start,
        );
      } else if (
        callee?.type === "MemberExpression" &&
        callee.object?.type === "Identifier" &&
        bindingModules.has(callee.object.name)
      ) {
        addUsageOccurrence(
          allImports,
          src,
          file,
          bindingModules.get(callee.object.name),
          path.node.loc?.start,
        );
      }
      const wasmSourceLiteral = getWasmSourceFromCallExpression(
        path?.node,
        wasmBufferByVarName,
      );
      if (wasmSourceLiteral) {
        wasmPathLiterals.add(wasmSourceLiteral);
        setSyntheticImportRef(
          allImports,
          allExports,
          src,
          file,
          wasmSourceLiteral,
          [],
          path.node.loc?.start,
        );
      }
      if (
        path?.node?.callee?.type === "MemberExpression" &&
        path.node.callee.object?.type === "Identifier" &&
        wasiInstanceAliases.has(path.node.callee.object.name)
      ) {
        const methodName = getMemberExpressionPropertyName(
          path.node.callee.property,
        );
        if (methodName === "start" || methodName === "initialize") {
          setSyntheticImportRef(
            allImports,
            allExports,
            src,
            file,
            "node:wasi",
            [methodName],
            path.node.loc?.start,
          );
        }
      }
    },
    ImportExpression: (path) => {
      if (path?.node?.source) {
        setFileRef(allImports, allExports, src, file, path.node.source);
      }
    },
    VariableDeclarator: (path) => {
      const idNode = path?.node?.id;
      const initNode = unwrapAwait(path?.node?.init);
      if (!idNode || !initNode) {
        return;
      }
      if (
        idNode.type === "Identifier" &&
        initNode.type === "CallExpression" &&
        initNode.callee?.type === "MemberExpression"
      ) {
        const calleePropertyName = getMemberExpressionPropertyName(
          initNode.callee.property,
        );
        if (
          calleePropertyName === "readFile" ||
          calleePropertyName === "readFileSync"
        ) {
          const pathArg = initNode.arguments?.[0];
          const wasmPath = getStringValue(pathArg);
          if (isWasmPath(wasmPath)) {
            wasmBufferByVarName.set(idNode.name, wasmPath);
            wasmPathLiterals.add(wasmPath);
            setSyntheticImportRef(
              allImports,
              allExports,
              src,
              file,
              wasmPath,
              [],
              path.node.loc?.start,
            );
          }
        }
        const wasmSource = getWasmSourceFromInstantiateCall(
          initNode,
          wasmBufferByVarName,
        );
        if (wasmSource) {
          wasmResultByVarName.set(idNode.name, wasmSource);
          wasmPathLiterals.add(wasmSource);
          setSyntheticImportRef(
            allImports,
            allExports,
            src,
            file,
            wasmSource,
            [],
            path.node.loc?.start,
          );
        }
        if (
          initNode.callee?.type === "MemberExpression" &&
          initNode.callee.object?.type === "Identifier" &&
          wasiNamespaceAliases.has(initNode.callee.object.name) &&
          getMemberExpressionPropertyName(initNode.callee.property) === "WASI"
        ) {
          wasiInstanceAliases.add(idNode.name);
          setSyntheticImportRef(
            allImports,
            allExports,
            src,
            file,
            "node:wasi",
            ["WASI"],
            path.node.loc?.start,
          );
        }
      }
      if (
        idNode.type === "Identifier" &&
        initNode.type === "CallExpression" &&
        initNode.callee?.type === "Identifier" &&
        wasiConstructorAliases.has(initNode.callee.name)
      ) {
        wasiInstanceAliases.add(idNode.name);
        setSyntheticImportRef(
          allImports,
          allExports,
          src,
          file,
          "node:wasi",
          ["WASI"],
          path.node.loc?.start,
        );
      }
      if (idNode.type === "Identifier" && initNode.type === "NewExpression") {
        if (
          initNode.callee?.type === "Identifier" &&
          wasiConstructorAliases.has(initNode.callee.name)
        ) {
          wasiInstanceAliases.add(idNode.name);
          setSyntheticImportRef(
            allImports,
            allExports,
            src,
            file,
            "node:wasi",
            ["WASI"],
            path.node.loc?.start,
          );
        }
        if (
          initNode.callee?.type === "MemberExpression" &&
          initNode.callee.object?.type === "Identifier" &&
          wasiNamespaceAliases.has(initNode.callee.object.name) &&
          getMemberExpressionPropertyName(initNode.callee.property) === "WASI"
        ) {
          wasiInstanceAliases.add(idNode.name);
          setSyntheticImportRef(
            allImports,
            allExports,
            src,
            file,
            "node:wasi",
            ["WASI"],
            path.node.loc?.start,
          );
        }
      }
      if (idNode.type === "ObjectPattern") {
        if (initNode.type === "CallExpression") {
          const wasmSource = getWasmSourceFromInstantiateCall(
            initNode,
            wasmBufferByVarName,
          );
          if (wasmSource) {
            wasmPathLiterals.add(wasmSource);
            for (const prop of idNode.properties || []) {
              if (
                prop.type === "ObjectProperty" &&
                getMemberExpressionPropertyName(prop.key) === "instance" &&
                prop.value?.type === "Identifier"
              ) {
                wasmInstanceByVarName.set(prop.value.name, wasmSource);
              }
            }
            setSyntheticImportRef(
              allImports,
              allExports,
              src,
              file,
              wasmSource,
              [],
              path.node.loc?.start,
            );
          }
          if (
            initNode.callee?.type === "Identifier" &&
            initNode.callee.name === "require"
          ) {
            const requiredModule = getStringValue(initNode.arguments?.[0]);
            if (requiredModule === "node:wasi" || requiredModule === "wasi") {
              for (const prop of idNode.properties || []) {
                if (
                  prop.type === "ObjectProperty" &&
                  getMemberExpressionPropertyName(prop.key) === "WASI" &&
                  prop.value?.type === "Identifier"
                ) {
                  wasiConstructorAliases.add(prop.value.name);
                }
              }
            }
          }
        }
        if (initNode.type === "MemberExpression") {
          const exportNames = getNamedImportsFromObjectPattern(idNode);
          if (!exportNames.length) {
            return;
          }
          if (
            initNode.object?.type === "MemberExpression" &&
            initNode.object.object?.type === "Identifier" &&
            getMemberExpressionPropertyName(initNode.object.property) ===
              "instance" &&
            getMemberExpressionPropertyName(initNode.property) === "exports"
          ) {
            const wasmSource = wasmResultByVarName.get(
              initNode.object.object.name,
            );
            if (wasmSource) {
              setSyntheticImportRef(
                allImports,
                allExports,
                src,
                file,
                wasmSource,
                exportNames,
                path.node.loc?.start,
              );
            }
          }
          if (
            initNode.object?.type === "Identifier" &&
            getMemberExpressionPropertyName(initNode.property) === "exports"
          ) {
            const wasmSource = wasmInstanceByVarName.get(initNode.object.name);
            if (wasmSource) {
              setSyntheticImportRef(
                allImports,
                allExports,
                src,
                file,
                wasmSource,
                exportNames,
                path.node.loc?.start,
              );
            }
          }
        }
      }
      if (
        idNode.type === "Identifier" &&
        initNode.type === "MemberExpression" &&
        initNode.object?.type === "Identifier" &&
        getMemberExpressionPropertyName(initNode.property) === "instance"
      ) {
        const wasmSource = wasmResultByVarName.get(initNode.object.name);
        if (wasmSource) {
          wasmInstanceByVarName.set(idNode.name, wasmSource);
        }
      }
      if (
        idNode.type === "Identifier" &&
        initNode.type === "CallExpression" &&
        initNode.callee?.type === "MemberExpression" &&
        initNode.callee.object?.type === "Identifier" &&
        initNode.callee.object.name === "WebAssembly"
      ) {
        const wasmSource = getWasmSourceFromInstantiateCall(
          initNode,
          wasmBufferByVarName,
        );
        if (wasmSource) {
          wasmResultByVarName.set(idNode.name, wasmSource);
          wasmPathLiterals.add(wasmSource);
        }
      }
    },
    AssignmentExpression: (path) => {
      const wasmExportMemberInfo = getWasmExportMemberInfo(path?.node?.right);
      if (!wasmExportMemberInfo?.exportName) {
        return;
      }
      if (!wasmExportAliases.has(wasmExportMemberInfo.aliasName)) {
        return;
      }
      if (
        !wasmPathLiterals.size ||
        wasmPathLiterals.size > MAX_WASM_EXPORT_SOURCES
      ) {
        return;
      }
      for (const wasmPath of wasmPathLiterals) {
        setSyntheticImportRef(
          allImports,
          allExports,
          src,
          file,
          wasmPath,
          [wasmExportMemberInfo.exportName],
          path.node.loc?.start,
        );
      }
      const targetName = getAssignmentTargetName(path?.node?.left);
      if (!targetName) {
        return;
      }
      for (const wasmPath of wasmPathLiterals) {
        setSyntheticExportRef(
          allImports,
          allExports,
          src,
          file,
          wasmPath,
          [targetName],
          path.node.loc?.start,
        );
      }
    },
    NewExpression: (path) => {
      if (path?.node?.callee?.type === "Identifier") {
        if (wasiConstructorAliases.has(path.node.callee.name)) {
          setSyntheticImportRef(
            allImports,
            allExports,
            src,
            file,
            "node:wasi",
            ["WASI"],
            path.node.loc?.start,
          );
        }
      }
      if (
        path?.node?.callee?.type === "MemberExpression" &&
        path.node.callee.object?.type === "Identifier" &&
        wasiNamespaceAliases.has(path.node.callee.object.name) &&
        getMemberExpressionPropertyName(path.node.callee.property) === "WASI"
      ) {
        setSyntheticImportRef(
          allImports,
          allExports,
          src,
          file,
          "node:wasi",
          ["WASI"],
          path.node.loc?.start,
        );
      }
    },
    ObjectProperty: (path) => {
      const keyName = getObjectPropertyKeyName(path?.node?.key);
      if (!keyName) {
        return;
      }
      if (ANGULAR_RESOURCE_METADATA_KEYS.has(keyName)) {
        for (const stringNode of getAngularStringNodes(path.node.value)) {
          setFileRef(allImports, allExports, src, file, stringNode);
        }
      }
      if (ANGULAR_PACKAGE_STRING_KEYS.has(keyName)) {
        for (const stringNode of getAngularStringNodes(path.node.value)) {
          const reference = getStringValue(stringNode);
          if (keyName === "loadChildren" && /^[./]/.test(reference || "")) {
            setFileRef(allImports, allExports, src, file, {
              value: stripAngularRouteFragment(reference),
              loc: stringNode.loc,
            });
            continue;
          }
          setAngularPackageRef(
            allImports,
            allExports,
            src,
            file,
            reference,
            stringNode.loc?.start,
          );
        }
      }
      if (
        (ANGULAR_INLINE_TEMPLATE_METADATA_KEYS.has(keyName) ||
          ANGULAR_ICON_METADATA_KEYS.has(keyName)) &&
        importsWithAngularPackageSignal.has(allImports)
      ) {
        for (const stringNode of getAngularStringNodes(path.node.value)) {
          const content = getStringValue(stringNode);
          addAngularTemplatePatternPackageRefs(
            allImports,
            allExports,
            src,
            file,
            content,
            stringNode.loc?.start,
          );
        }
      }
    },
    // Use for export barrells
    ExportAllDeclaration: (path) => {
      const isTypeOnly =
        path.node.exportKind === "type" || path.node.exportKind === "typeof";
      setFileRef(
        allImports,
        allExports,
        src,
        file,
        path.node.source,
        undefined,
        isTypeOnly,
      );
    },
    ExportNamedDeclaration: (path) => {
      // ensure there is a path export
      if (path?.node?.source) {
        const isTypeOnly =
          path.node.exportKind === "type" ||
          path.node.exportKind === "typeof" ||
          (path.node.specifiers &&
            path.node.specifiers.length > 0 &&
            path.node.specifiers.every(
              (specifier) =>
                specifier.exportKind === "type" ||
                specifier.exportKind === "typeof",
            ));
        setFileRef(
          allImports,
          allExports,
          src,
          file,
          path.node.source,
          path.node.specifiers,
          isTypeOnly,
        );
      }
    },
  });
};

/**
 * Parse a single file and return its imports/exports as isolated objects,
 * without mutating shared state. Intended for parallel execution.
 *
 * @param {string} src Project root
 * @param {string} file Absolute file path
 * @returns {{imports: Object, exports: Object}}
 */
export const parseFileASTTreeCollected = (src, file) => {
  const imports = {};
  const exports = {};
  parseFileASTTree(src, file, imports, exports);
  return { imports, exports };
};

const JS_TS_SOURCE_EXTENSIONS = [
  ".js",
  ".jsx",
  ".cjs",
  ".mjs",
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".vue",
  ".svelte",
];

/**
 * Return paths to all JavaScript, TypeScript, Vue, and Svelte source files,
 * found in one walk of the tree.
 *
 * @param {string} src Directory to walk
 * @param {boolean|Object} deep Deep flag, or `{ deep, exclude, noIgnore }`
 * @returns {string[]} Source file paths, grouped by extension
 */
const getAllSrcJSAndTSFiles = (src, deep) =>
  getAllFilesByExtensions(src, JS_TS_SOURCE_EXTENSIONS, deep);

const getAngularWorkspaceManifestFiles = (
  dir,
  deep,
  result = [],
  rootDir = dir,
  excludePatterns = [],
  noIgnore = false,
) => {
  let files;
  try {
    files = listDirSorted(dir);
  } catch {
    return result;
  }
  for (const entry of files) {
    if (!noIgnore && entry.startsWith(".")) {
      continue;
    }
    const file = join(dir, entry);
    let fileStat;
    try {
      fileStat = lstatSync(file);
    } catch {
      continue;
    }
    if (fileStat.isSymbolicLink()) {
      continue;
    }
    if (shouldExcludeAnalyzerPath(rootDir, file, excludePatterns)) {
      continue;
    }
    if (fileStat.isDirectory()) {
      const dirName = basename(file);
      if (
        !noIgnore &&
        (dirName.startsWith("__") ||
          IGNORE_DIRS.includes(dirName.toLowerCase()) ||
          dirName === "node_modules")
      ) {
        continue;
      }
      getAngularWorkspaceManifestFiles(
        file,
        deep,
        result,
        rootDir,
        excludePatterns,
        noIgnore,
      );
      continue;
    }
    if (fileStat.isFile() && ANGULAR_WORKSPACE_MANIFEST_NAMES.has(entry)) {
      result.push(file);
    }
  }
  return result;
};

const getAngularEvidenceFiles = (
  dir,
  deep,
  result = [],
  rootDir = dir,
  excludePatterns = [],
  noIgnore = false,
) => {
  let files;
  try {
    files = listDirSorted(dir);
  } catch {
    return result;
  }
  for (const entry of files) {
    if (!noIgnore && entry.startsWith(".")) {
      continue;
    }
    const file = join(dir, entry);
    let fileStat;
    try {
      fileStat = lstatSync(file);
    } catch {
      continue;
    }
    if (fileStat.isSymbolicLink()) {
      continue;
    }
    if (shouldExcludeAnalyzerPath(rootDir, file, excludePatterns)) {
      continue;
    }
    if (fileStat.isDirectory()) {
      const dirName = basename(file);
      if (
        !noIgnore &&
        (dirName.startsWith("__") ||
          IGNORE_DIRS.includes(dirName.toLowerCase()) ||
          dirName === "node_modules" ||
          (!deep && dirName === "dist"))
      ) {
        continue;
      }
      getAngularEvidenceFiles(
        file,
        deep,
        result,
        rootDir,
        excludePatterns,
        noIgnore,
      );
      continue;
    }
    if (
      fileStat.isFile() &&
      (entry === "package.json" ||
        ANGULAR_CONFIG_EVIDENCE_FILE_NAMES.has(entry) ||
        isAngularTsconfigFileName(entry))
    ) {
      result.push(file);
    }
  }
  return result;
};

const parseAngularJsonFile = (file) => {
  try {
    return JSON.parse(readFileSync(file, "utf-8"));
  } catch {
    return undefined;
  }
};

const parseAngularJsonLikeFile = (file) => {
  try {
    // The indentation class stays on its line: `^\s*` would rescan a run of
    // blank lines from each of them.
    const content = replaceDelimitedSpans(
      readFileSync(file, "utf-8"),
      "/*",
      "*/",
      () => "",
    ).replace(/^[^\S\r\n\u2028\u2029]*\/\/.*$/gm, "");
    return JSON.parse(content);
  } catch {
    return undefined;
  }
};

const addAngularBuilderImpliedPackageRefs = (reference, refs) => {
  const normalizedReference = String(reference || "").trim();
  if (!normalizedReference.includes(":")) {
    return;
  }
  const [builderPackage, builderTarget] = normalizedReference.split(":");
  if (
    builderPackage === "@angular-devkit/build-angular" ||
    builderPackage === "@angular/build"
  ) {
    if (
      [
        "application",
        "browser",
        "browser-esbuild",
        "dev-server",
        "extract-i18n",
        "server",
      ].includes(builderTarget)
    ) {
      refs.add("@angular/compiler-cli");
      refs.add("typescript");
    }
    if (builderTarget === "karma") {
      refs.add("karma");
    }
    if (builderTarget === "protractor") {
      refs.add("protractor");
    }
  }
  if (builderPackage === "@angular-devkit/build-ng-packagr") {
    refs.add("ng-packagr");
  }
  if (builderPackage === "@nguniversal/builders") {
    refs.add("@angular/compiler-cli");
    refs.add("typescript");
  }
};

const isAngularPackageSignal = (packageName) =>
  packageName === "@angular" ||
  packageName?.startsWith("@angular/") ||
  packageName?.startsWith("@angular-") ||
  packageName === "@nx/angular" ||
  packageName === "@schematics/angular";

// Import maps that setFileRef() or addUsageOccurrence() gave an Angular package
// key. Recorded as the key is added, so that the per-property check in
// parseFileASTTree() does not enumerate every import of the file again.
const importsWithAngularPackageSignal = new WeakSet();

const noteAngularPackageSignal = (allImports, importName) => {
  if (isAngularPackageSignal(importName)) {
    importsWithAngularPackageSignal.add(allImports);
  }
};

const collectAngularWorkspacePackageRefs = (node, keyName, refs) => {
  if (typeof node === "string") {
    if (ANGULAR_WORKSPACE_PACKAGE_STRING_KEYS.has(keyName)) {
      const packageName = extractAngularPackageName(node, true);
      if (packageName) {
        refs.add(packageName);
      }
      if (keyName === "builder" || keyName === "executor") {
        addAngularBuilderImpliedPackageRefs(node, refs);
      }
    }
    return;
  }
  if (Array.isArray(node)) {
    for (const item of node) {
      collectAngularWorkspacePackageRefs(item, keyName, refs);
    }
    return;
  }
  if (!node || typeof node !== "object") {
    return;
  }
  if (
    ANGULAR_WORKSPACE_PACKAGE_STRING_KEYS.has(keyName) &&
    typeof node.input === "string"
  ) {
    const packageName = extractAngularPackageName(node.input, true);
    if (packageName) {
      refs.add(packageName);
    }
  }
  for (const [childKey, childValue] of Object.entries(node)) {
    if (typeof childKey === "string" && childKey.includes(":")) {
      const packageName = extractAngularPackageName(childKey, true);
      if (packageName) {
        refs.add(packageName);
      }
    }
    if (
      ANGULAR_WORKSPACE_PACKAGE_STRING_KEYS.has(childKey) &&
      typeof childValue === "object" &&
      !Array.isArray(childValue) &&
      typeof childValue?.input === "string"
    ) {
      const packageName = extractAngularPackageName(childValue.input, true);
      if (packageName) {
        refs.add(packageName);
      }
    }
    collectAngularWorkspacePackageRefs(childValue, childKey, refs);
  }
};

const parseAngularWorkspaceManifests = (
  src,
  allImports,
  allExports,
  deep,
  excludePatterns,
  noIgnore = false,
) => {
  const manifestFiles = getAngularWorkspaceManifestFiles(
    src,
    deep,
    [],
    src,
    excludePatterns,
    noIgnore,
  );
  const parsedAngularManifestFiles = [];
  const hasAngularSourceEvidence = Object.keys(allImports).some((importName) =>
    isAngularPackageSignal(importName),
  );
  for (const manifestFile of manifestFiles) {
    const manifest = parseAngularJsonFile(manifestFile);
    if (!manifest) {
      continue;
    }
    const packageRefs = new Set();
    collectAngularWorkspacePackageRefs(manifest, undefined, packageRefs);
    if (
      basename(manifestFile) === "project.json" &&
      !hasAngularSourceEvidence &&
      !Array.from(packageRefs).some((packageRef) =>
        isAngularPackageSignal(packageRef),
      )
    ) {
      continue;
    }
    parsedAngularManifestFiles.push(manifestFile);
    for (const packageRef of packageRefs) {
      setAngularPackageRef(
        allImports,
        allExports,
        src,
        manifestFile,
        packageRef,
        undefined,
      );
    }
  }
  return parsedAngularManifestFiles;
};

const hasAngularImportEvidence = (allImports, manifestFiles) =>
  manifestFiles.length > 0 ||
  Object.keys(allImports).some((importName) =>
    isAngularPackageSignal(importName),
  );

const parseAngularTemplateFiles = (
  src,
  allImports,
  allExports,
  deep,
  excludePatterns,
  noIgnore = false,
) => {
  const templateFiles = getAllFiles(
    deep,
    src,
    ".html",
    undefined,
    undefined,
    undefined,
    src,
    excludePatterns,
    noIgnore,
  );
  for (const templateFile of templateFiles) {
    let content;
    try {
      content = readFileSync(templateFile, "utf-8");
    } catch {
      continue;
    }
    addAngularTemplatePatternPackageRefs(
      allImports,
      allExports,
      src,
      templateFile,
      content,
      undefined,
    );
  }
};

const parseAngularStyleFiles = (
  src,
  allImports,
  allExports,
  deep,
  excludePatterns,
  noIgnore = false,
) => {
  const styleFiles = getAllFilesByExtensions(
    src,
    ANGULAR_STYLE_FILE_EXTENSIONS,
    { deep, exclude: excludePatterns, noIgnore },
  );
  for (const styleFile of styleFiles) {
    let content;
    try {
      content = readFileSync(styleFile, "utf-8");
    } catch {
      continue;
    }
    const lineColumnForIndex = createLineColumnLookup(content);
    for (const referencePattern of STYLE_PACKAGE_REFERENCE_PATTERNS) {
      for (const match of content.matchAll(referencePattern)) {
        const reference = match[1];
        if (!reference) {
          continue;
        }
        if (
          match[0]?.trim().startsWith("url") &&
          !isPackageStyleUrlReference(reference)
        ) {
          continue;
        }
        setAngularPackageRef(
          allImports,
          allExports,
          src,
          styleFile,
          reference,
          lineColumnForIndex(match.index),
        );
      }
    }
  }
};

/**
 * Walk an npm script value's shell segments and attribute each leading
 * executable to the npm package that provides it, using the given
 * executable→package map plus the `cdx:npm:bin/` fallback for npx-style
 * package hints. Shared by the Angular and Svelte script-evidence passes.
 */
const addScriptExecutableSegmentRefs = (
  allImports,
  allExports,
  src,
  file,
  scriptValue,
  executablePackageMap,
) => {
  const script = String(scriptValue || "");
  if (!script) {
    return;
  }
  const scriptSegments = script
    .split(angularScriptSegmentSplitRegex)
    .map((segment) => segment.trim())
    .filter(Boolean);
  for (const scriptSegment of scriptSegments) {
    const executable = extractScriptSegmentExecutableName(scriptSegment);
    addScriptExecutablePackageRef(
      allImports,
      allExports,
      src,
      file,
      executable,
      executablePackageMap,
    );
  }
};

const addAngularScriptPackageRefs = (
  allImports,
  allExports,
  src,
  file,
  scriptValue,
) => {
  addScriptExecutableSegmentRefs(
    allImports,
    allExports,
    src,
    file,
    scriptValue,
    ANGULAR_SCRIPT_EXECUTABLE_PACKAGE_MAP,
  );
  const script = String(scriptValue || "");
  for (const commandPackage of ANGULAR_SCRIPT_COMMAND_PACKAGES) {
    if (commandPackage.pattern.test(script)) {
      for (const packageName of commandPackage.packages) {
        setAngularPackageRef(
          allImports,
          allExports,
          src,
          file,
          packageName,
          undefined,
        );
      }
    }
  }
};

const parseAngularPackageJsonScripts = (
  src,
  allImports,
  allExports,
  evidenceFiles,
) => {
  for (const evidenceFile of evidenceFiles) {
    if (basename(evidenceFile) !== "package.json") {
      continue;
    }
    const packageJson = parseAngularJsonFile(evidenceFile);
    if (!packageJson?.scripts || typeof packageJson.scripts !== "object") {
      continue;
    }
    for (const scriptValue of Object.values(packageJson.scripts)) {
      addAngularScriptPackageRefs(
        allImports,
        allExports,
        src,
        evidenceFile,
        scriptValue,
      );
    }
  }
};

const addAngularConfigPatternPackageRefs = (
  allImports,
  allExports,
  src,
  file,
  content,
  configPatterns,
) => {
  for (const configPattern of configPatterns) {
    const candidates = configPattern.list
      ? Array.from(content.matchAll(configPattern.list), (match) => match[1])
      : [content];
    if (candidates.some((candidate) => configPattern.pattern.test(candidate))) {
      for (const packageName of configPattern.packages) {
        setAngularPackageRef(
          allImports,
          allExports,
          src,
          file,
          packageName,
          undefined,
        );
      }
    }
  }
};

const parseAngularToolConfigFiles = (
  src,
  allImports,
  allExports,
  evidenceFiles,
) => {
  for (const evidenceFile of evidenceFiles) {
    const evidenceFileName = basename(evidenceFile);
    if (!ANGULAR_CONFIG_EVIDENCE_FILE_NAMES.has(evidenceFileName)) {
      continue;
    }
    let content;
    try {
      content = readFileSync(evidenceFile, "utf-8");
    } catch {
      continue;
    }
    setAngularPackageRef(
      allImports,
      allExports,
      src,
      evidenceFile,
      evidenceFileName.startsWith("karma.") ? "karma" : "protractor",
      undefined,
    );
    for (const requiredPackage of content.matchAll(
      /require\(["']([^"']+)["']\)/g,
    )) {
      setAngularPackageRef(
        allImports,
        allExports,
        src,
        evidenceFile,
        requiredPackage[1],
        undefined,
      );
    }
    if (evidenceFileName.startsWith("karma.")) {
      addAngularConfigPatternPackageRefs(
        allImports,
        allExports,
        src,
        evidenceFile,
        content,
        ANGULAR_KARMA_CONFIG_PATTERNS,
      );
      continue;
    }
    addAngularConfigPatternPackageRefs(
      allImports,
      allExports,
      src,
      evidenceFile,
      content,
      ANGULAR_PROTRACTOR_CONFIG_PATTERNS,
    );
  }
};

const parseAngularTsconfigFiles = (
  src,
  allImports,
  allExports,
  evidenceFiles,
) => {
  for (const evidenceFile of evidenceFiles) {
    if (!isAngularTsconfigFileName(basename(evidenceFile))) {
      continue;
    }
    const tsconfig = parseAngularJsonLikeFile(evidenceFile);
    const compilerOptions = tsconfig?.compilerOptions;
    if (!compilerOptions || typeof compilerOptions !== "object") {
      continue;
    }
    if (compilerOptions.importHelpers === true) {
      setAngularPackageRef(
        allImports,
        allExports,
        src,
        evidenceFile,
        "tslib",
        undefined,
      );
    }
    if (Array.isArray(compilerOptions.types)) {
      for (const typeName of compilerOptions.types) {
        if (typeof typeName !== "string" || !typeName) {
          continue;
        }
        const typePackageName = typeName.startsWith("@")
          ? typeName
          : `@types/${typeName}`;
        setAngularPackageRef(
          allImports,
          allExports,
          src,
          evidenceFile,
          typePackageName,
          undefined,
        );
      }
    }
    if (Array.isArray(compilerOptions.plugins)) {
      for (const plugin of compilerOptions.plugins) {
        const pluginReference =
          plugin?.transform || plugin?.name || plugin?.import;
        if (typeof pluginReference === "string") {
          setAngularPackageRef(
            allImports,
            allExports,
            src,
            evidenceFile,
            pluginReference,
            undefined,
          );
        }
      }
    }
  }
};
/**
 * Capability categories analyzed in Chromium browser-extension sources, such
 * as file access, device access, network, bluetooth, and fingerprinting.
 */
export const CHROMIUM_EXTENSION_CAPABILITY_CATEGORIES = [
  "fileAccess",
  "deviceAccess",
  "network",
  "bluetooth",
  "accessibility",
  "codeInjection",
  "fingerprinting",
];

const EXTENSION_CAPABILITY_CHAIN_PATTERNS = {
  fileAccess: [
    /^(chrome|browser)\.(downloads|fileSystem|fileBrowserHandler|fileManagerPrivate)\b/i,
    /^(window\.)?show(Open|Save|Directory)FilePicker$/i,
  ],
  deviceAccess: [
    /^(chrome|browser)\.(usb|hid|serial|nfc|mediaGalleries|gcdPrivate|bluetooth|bluetoothPrivate)\b/i,
  ],
  network: [
    /^(chrome|browser)\.(webRequest|declarativeNetRequest|proxy|webNavigation|socket)\b/i,
    /^(window\.)?(fetch|WebSocket|EventSource)$/i,
    /^(XMLHttpRequest)\b/i,
    /^navigator\.sendBeacon$/i,
  ],
  bluetooth: [/^(chrome|browser)\.(bluetooth|bluetoothPrivate)\b/i],
  accessibility: [
    /^(chrome|browser)\.(accessibilityFeatures|accessibilityPrivate|automation)\b/i,
  ],
  codeInjection: [
    /^(chrome|browser)\.(scripting\.executeScript|tabs\.executeScript|userScripts|debugger)\b/i,
    /^(window\.)?(eval|Function)$/i,
    /^document\.write$/i,
  ],
  fingerprinting: [
    /^navigator\.(userAgent|platform|languages|language|hardwareConcurrency|deviceMemory|plugins|userAgentData)\b/i,
    /^(screen\.)?(width|height|availWidth|availHeight|colorDepth|pixelDepth)$/i,
    /^(window\.)?(AudioContext|OfflineAudioContext|RTCPeerConnection)$/i,
    /^(canvas|[a-zA-Z_$][a-zA-Z0-9_$]*\.(getImageData|toDataURL|measureText))$/i,
  ],
};

const EXTENSION_CAPABILITY_IDENTIFIER_PATTERNS = {
  network: /^(fetch|WebSocket|EventSource|XMLHttpRequest)$/i,
  codeInjection: /^(eval|Function)$/i,
  fingerprinting: /^(AudioContext|OfflineAudioContext|RTCPeerConnection)$/i,
};

const SUSPICIOUS_JS_PROCESS_MODULES = new Set([
  "child_process",
  "node:child_process",
]);

const SUSPICIOUS_JS_NETWORK_MODULES = new Set([
  "axios",
  "got",
  "http",
  "https",
  "net",
  "node-fetch",
  "node:http",
  "node:https",
  "node:net",
  "node:tls",
  "tls",
  "undici",
]);

const JS_FILE_ACCESS_MODULES = new Set([
  "fs",
  "fs/promises",
  "graceful-fs",
  "node:fs",
  "node:fs/promises",
  "original-fs",
]);
const JS_NETWORK_MODULES = new Set([
  ...SUSPICIOUS_JS_NETWORK_MODULES,
  "engine.io-client",
  "node:dgram",
  "socket.io-client",
  "sse.js",
  "ws",
]);
const JS_HARDWARE_MODULES = new Set([
  "@abandonware/noble",
  "bluetooth-serial-port",
  "electron-hid",
  "i2c-bus",
  "node-hid",
  "noble",
  "onoff",
  "pigpio",
  "raspi-io",
  "serialport",
  "spi-device",
  "usb",
  "webbluetooth",
]);
const JS_FILE_ACCESS_MEMBERS = new Set([
  "access",
  "appendFile",
  "chmod",
  "chown",
  "copyFile",
  "cp",
  "createReadStream",
  "createWriteStream",
  "lstat",
  "mkdir",
  "mkdtemp",
  "open",
  "opendir",
  "readFile",
  "readdir",
  "readlink",
  "realpath",
  "rename",
  "rm",
  "rmdir",
  "stat",
  "symlink",
  "truncate",
  "unlink",
  "utimes",
  "watch",
  "watchFile",
  "writeFile",
]);
const JS_NETWORK_MEMBERS = new Set([
  "connect",
  "createConnection",
  "createSocket",
  "fetch",
  "get",
  "patch",
  "post",
  "put",
  "request",
  "send",
  "subscribe",
]);
const JS_HARDWARE_MEMBERS = new Set([
  "getDevices",
  "open",
  "requestDevice",
  "requestPort",
]);
const JS_CODE_GENERATION_MEMBERS = new Set([
  "compileFunction",
  "runInContext",
  "runInNewContext",
  "runInThisContext",
]);
const JS_HARDWARE_CHAIN_PATTERNS = [
  /^navigator\.(bluetooth|hid|serial|usb)\b/i,
  /^(chrome|browser)\.(bluetooth|hid|serial|usb|nfc)\b/i,
];
const JS_FILE_ACCESS_CHAIN_PATTERNS = [
  /^(window\.)?show(Open|Save|Directory)FilePicker$/i,
];
const JS_NETWORK_CHAIN_PATTERNS = [
  /^navigator\.sendBeacon$/i,
  /^(window\.)?(EventSource|WebSocket|XMLHttpRequest)$/i,
];
/**
 * Capability categories analyzed in plain JavaScript/TypeScript sources, such
 * as child-process execution, code generation, dynamic fetch, and dynamic import.
 */
export const JS_CAPABILITY_CATEGORIES = [
  "fileAccess",
  "network",
  "hardware",
  "childProcess",
  "codeGeneration",
  "dynamicFetch",
  "dynamicImport",
];

const SUSPICIOUS_JS_EXECUTION_MEMBERS = new Set([
  "exec",
  "execFile",
  "execFileSync",
  "execSync",
  "fork",
  "spawn",
  "spawnSync",
]);

const SUSPICIOUS_JS_NETWORK_MEMBERS = new Set([
  "fetch",
  "get",
  "post",
  "put",
  "patch",
  "request",
]);

const WASM_LOAD_MEMBERS = new Set([
  "Module",
  "compile",
  "compileStreaming",
  "instantiate",
  "instantiateStreaming",
]);
// Largest distance, in characters, between a decryption call and a
// WebAssembly load for the two to count as one step. Bundles join unrelated
// packages into one file, so both merely being present says little.
const DECRYPT_TO_WASM_MAX_DISTANCE = 8192;
const SUSPICIOUS_JS_LONG_BASE64_PATTERN = /\b[A-Za-z0-9+/]{80,}={0,2}\b/;

const getLiteralStringValue = (node) => {
  if (!node) {
    return undefined;
  }
  if (node.type === "StringLiteral") {
    return node.value;
  }
  if (node.type === "TemplateLiteral" && node.expressions?.length === 0) {
    return node.quasis.map((quasi) => quasi.value.cooked || "").join("");
  }
  return undefined;
};

const addSuspiciousLiteralIndicators = (obfuscationIndicators, rawValue) => {
  if (!rawValue || typeof rawValue !== "string") {
    return;
  }
  if (SUSPICIOUS_JS_LONG_BASE64_PATTERN.test(rawValue)) {
    obfuscationIndicators.add("long-base64-literal");
  }
};

const trackSuspiciousModuleReference = (
  moduleName,
  localName,
  executionIndicators,
  networkIndicators,
  processAliases,
  networkAliases,
) => {
  if (!moduleName || typeof moduleName !== "string") {
    return;
  }
  if (SUSPICIOUS_JS_PROCESS_MODULES.has(moduleName)) {
    executionIndicators.add("child-process-import");
    if (localName) {
      processAliases.add(localName);
    }
  }
  if (SUSPICIOUS_JS_NETWORK_MODULES.has(moduleName)) {
    networkIndicators.add("network-module-import");
    if (localName) {
      networkAliases.add(localName);
    }
  }
};

const trackJsCapabilityModuleReference = (
  moduleName,
  localName,
  capabilityIndicators,
  aliasMaps,
) => {
  if (!moduleName || typeof moduleName !== "string") {
    return;
  }
  if (JS_FILE_ACCESS_MODULES.has(moduleName)) {
    capabilityIndicators.fileAccess.add(`import:${moduleName}`);
    if (localName) {
      aliasMaps.fileAccess.add(localName);
    }
  }
  if (JS_NETWORK_MODULES.has(moduleName)) {
    capabilityIndicators.network.add(`import:${moduleName}`);
    if (localName) {
      aliasMaps.network.add(localName);
    }
  }
  if (JS_HARDWARE_MODULES.has(moduleName)) {
    capabilityIndicators.hardware.add(`import:${moduleName}`);
    if (localName) {
      aliasMaps.hardware.add(localName);
    }
  }
  if (SUSPICIOUS_JS_PROCESS_MODULES.has(moduleName)) {
    capabilityIndicators.childProcess.add(`import:${moduleName}`);
    if (localName) {
      aliasMaps.childProcess.add(localName);
    }
  }
};

const isStaticStringNode = (node) =>
  node?.type === "StringLiteral" ||
  (node?.type === "TemplateLiteral" && node.expressions?.length === 0);

const isStaticUrlNode = (node) => {
  if (isStaticStringNode(node)) {
    return true;
  }
  return (
    node?.type === "NewExpression" &&
    getMemberChainString(node.callee) === "URL" &&
    node.arguments?.length &&
    node.arguments.every((arg) => isStaticStringNode(arg))
  );
};

const getMemberChainString = (node) => {
  if (!node) {
    return "";
  }
  if (node.type === "Identifier") {
    return node.name;
  }
  if (node.type === "ThisExpression") {
    return "this";
  }
  if (node.type === "StringLiteral") {
    return node.value;
  }
  if (node.type === "MetaProperty") {
    const metaName = node.meta?.name || "";
    const propertyName = node.property?.name || "";
    return [metaName, propertyName].filter(Boolean).join(".");
  }
  if (node.type === "CallExpression") {
    return getMemberChainString(node.callee);
  }
  if (node.type === "OptionalCallExpression") {
    return getMemberChainString(node.callee);
  }
  if (
    node.type !== "MemberExpression" &&
    node.type !== "OptionalMemberExpression"
  ) {
    return "";
  }
  const objectChain = getMemberChainString(node.object);
  const propertyChain = getMemberChainString(node.property);
  if (objectChain && propertyChain) {
    return `${objectChain}.${propertyChain}`;
  }
  return objectChain || propertyChain || "";
};

const MAX_MEMBER_CHAIN_SIGNAL_LENGTH = 256;

// Every level of a member chain is visited as its own node, so the short
// prefixes of an overlong chain are still reported. Recording the overlong
// levels as well would retain (chain depth x chain length) bytes, e.g. for
// chrome.downloads["<long key>"].a.a.a... The length is checked before any
// trim or regex test flattens the concatenated string.
const getMemberChainSignal = (node) => {
  const memberChain = getMemberChainString(node);
  return memberChain.length > MAX_MEMBER_CHAIN_SIGNAL_LENGTH ? "" : memberChain;
};

/**
 * Whether any position of one list lies within a distance of any position of
 * the other.
 *
 * @param {number[]} left Source positions, in any order.
 * @param {number[]} right Source positions, in any order.
 * @param {number} maxDistance Largest distance that counts as near.
 * @returns {boolean} True when two positions are near each other.
 */
const hasNearbyPositions = (left, right, maxDistance) => {
  const a = left.toSorted((x, y) => x - y);
  const b = right.toSorted((x, y) => x - y);
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if (Math.abs(a[i] - b[j]) <= maxDistance) {
      return true;
    }
    if (a[i] < b[j]) {
      i += 1;
    } else {
      j += 1;
    }
  }
  return false;
};

/**
 * Babel-parse a JavaScript source and flag suspicious execution, network, and
 * obfuscation indicators such as child-process calls, fetch usage, and long
 * base64 strings.
 *
 * @param {string} source JavaScript source code to analyze.
 * @returns {{executionIndicators: string[], networkIndicators: string[], obfuscationIndicators: string[], indicators: string[]}} Suspicious indicator findings (empty arrays when the source cannot be parsed).
 */
export function analyzeSuspiciousJsSource(source) {
  const executionIndicators = new Set();
  const networkIndicators = new Set();
  const obfuscationIndicators = new Set();
  const processAliases = new Set();
  const networkAliases = new Set();
  const decryptPositions = [];
  const wasmLoadPositions = [];
  let ast;
  try {
    ast = parse(source, babelParserOptions);
  } catch {
    return {
      executionIndicators: [],
      indicators: [],
      networkIndicators: [],
      obfuscationIndicators: [],
    };
  }
  traverse(ast, {
    noScope: true,
    ImportDeclaration: (path) => {
      const moduleName = getLiteralStringValue(path?.node?.source);
      path.node.specifiers.forEach((specifier) => {
        trackSuspiciousModuleReference(
          moduleName,
          specifier?.local?.name,
          executionIndicators,
          networkIndicators,
          processAliases,
          networkAliases,
        );
      });
      if (!path.node.specifiers?.length) {
        trackSuspiciousModuleReference(
          moduleName,
          undefined,
          executionIndicators,
          networkIndicators,
          processAliases,
          networkAliases,
        );
      }
    },
    VariableDeclarator: (path) => {
      const init = path?.node?.init;
      if (
        init?.type === "CallExpression" &&
        init.callee?.type === "Identifier" &&
        init.callee.name === "require"
      ) {
        const moduleName = getLiteralStringValue(init.arguments?.[0]);
        const localName =
          path?.node?.id?.type === "Identifier" ? path.node.id.name : undefined;
        trackSuspiciousModuleReference(
          moduleName,
          localName,
          executionIndicators,
          networkIndicators,
          processAliases,
          networkAliases,
        );
      }
    },
    CallExpression: (path) => {
      const callee = path?.node?.callee;
      const calleeChain = getMemberChainString(callee);
      if (callee?.type === "Identifier") {
        if (callee.name === "createDecipheriv") {
          decryptPositions.push(path.node.start);
        }
        if (callee.name === "eval") {
          executionIndicators.add("eval");
        }
        if (callee.name === "atob") {
          obfuscationIndicators.add("atob");
        }
        if (["fetch", "axios", "got"].includes(callee.name)) {
          networkIndicators.add("network-request");
        }
      }
      if (calleeChain === "Buffer.from") {
        const encodingValue = getLiteralStringValue(path.node.arguments?.[1]);
        if (encodingValue?.toLowerCase() === "base64") {
          obfuscationIndicators.add("buffer-base64");
        }
      }
      if (calleeChain === "String.fromCharCode") {
        obfuscationIndicators.add("string-from-char-code");
      }
      if (calleeChain === "vm.runInNewContext") {
        executionIndicators.add("vm-run-context");
        obfuscationIndicators.add("vm-run-context");
      }
      if (calleeChain === "vm.runInThisContext") {
        executionIndicators.add("vm-run-context");
        obfuscationIndicators.add("vm-run-context");
      }
      if (callee?.type === "MemberExpression") {
        const objectName = getMemberChainString(callee.object);
        const propertyName = getMemberChainString(callee.property);
        if (
          objectName &&
          processAliases.has(objectName) &&
          SUSPICIOUS_JS_EXECUTION_MEMBERS.has(propertyName)
        ) {
          executionIndicators.add("child-process");
        }
        if (
          objectName &&
          networkAliases.has(objectName) &&
          SUSPICIOUS_JS_NETWORK_MEMBERS.has(propertyName)
        ) {
          networkIndicators.add("network-request");
        }
      }
      if (
        callee?.type === "Identifier" &&
        callee.name === "require" &&
        path.node.arguments?.length
      ) {
        const moduleName = getLiteralStringValue(path.node.arguments[0]);
        trackSuspiciousModuleReference(
          moduleName,
          undefined,
          executionIndicators,
          networkIndicators,
          processAliases,
          networkAliases,
        );
      }
    },
    // Minifiers call an imported function as (0, crypto.createDecipheriv)(...),
    // so the member is matched wherever it appears, not only as a callee.
    MemberExpression: (path) => {
      const { object, property, computed, start } = path.node;
      if (computed || property?.type !== "Identifier") {
        return;
      }
      if (
        property.name === "createDecipheriv" ||
        (property.name === "decrypt" &&
          (object?.name === "subtle" || object?.property?.name === "subtle"))
      ) {
        decryptPositions.push(start);
      } else if (
        object?.type === "Identifier" &&
        object.name === "WebAssembly" &&
        WASM_LOAD_MEMBERS.has(property.name)
      ) {
        wasmLoadPositions.push(start);
      }
    },
    NewExpression: (path) => {
      const calleeChain = getMemberChainString(path?.node?.callee);
      if (calleeChain === "Function") {
        executionIndicators.add("function-constructor");
      }
    },
    StringLiteral: (path) => {
      addSuspiciousLiteralIndicators(obfuscationIndicators, path?.node?.value);
    },
    TemplateElement: (path) => {
      addSuspiciousLiteralIndicators(
        obfuscationIndicators,
        path?.node?.value?.raw,
      );
    },
  });
  if (
    hasNearbyPositions(
      decryptPositions,
      wasmLoadPositions,
      DECRYPT_TO_WASM_MAX_DISTANCE,
    )
  ) {
    executionIndicators.add("decrypt-near-wasm-load");
  }
  const indicators = [
    ...obfuscationIndicators,
    ...executionIndicators,
    ...networkIndicators,
  ].sort();
  return {
    executionIndicators: Array.from(executionIndicators).sort(),
    indicators,
    networkIndicators: Array.from(networkIndicators).sort(),
    obfuscationIndicators: Array.from(obfuscationIndicators).sort(),
  };
}

const getVueConfigFiles = (
  dir,
  deep,
  result = [],
  rootDir = dir,
  excludePatterns = [],
  noIgnore = false,
) => {
  let files;
  try {
    files = listDirSorted(dir);
  } catch {
    return result;
  }
  for (const entry of files) {
    if (!noIgnore && entry.startsWith(".")) {
      continue;
    }
    const file = join(dir, entry);
    let fileStat;
    try {
      fileStat = lstatSync(file);
    } catch {
      continue;
    }
    if (fileStat.isSymbolicLink()) {
      continue;
    }
    if (shouldExcludeAnalyzerPath(rootDir, file, excludePatterns)) {
      continue;
    }
    if (fileStat.isDirectory()) {
      const dirName = basename(file);
      if (
        !noIgnore &&
        (dirName.startsWith("__") ||
          IGNORE_DIRS.includes(dirName.toLowerCase()) ||
          dirName === "node_modules")
      ) {
        continue;
      }
      if (deep) {
        getVueConfigFiles(
          file,
          deep,
          result,
          rootDir,
          excludePatterns,
          noIgnore,
        );
      }
      continue;
    }
    if (fileStat.isFile() && VUE_CONFIG_FILE_NAMES.has(entry)) {
      result.push(file);
    }
  }
  return result;
};

const parseVueConfigFiles = (
  src,
  allImports,
  allExports,
  deep,
  excludePatterns,
  noIgnore = false,
) => {
  const configFiles = getVueConfigFiles(
    src,
    deep,
    [],
    src,
    excludePatterns,
    noIgnore,
  );
  for (const configFile of configFiles) {
    let content;
    try {
      content = readFileSync(configFile, "utf-8");
    } catch {
      continue;
    }
    // Extract package references from CSS preprocessor additionalData strings.
    // additionalData is used to globally inject SCSS/Less imports into every
    // processed style file, so packages referenced there may not appear anywhere
    // else in the project source, causing false-positive optional scope.
    const additionalDataRegex =
      /additionalData\s*:\s*(?:`([^`]*)`|"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')/g;
    for (const additionalDataMatch of content.matchAll(additionalDataRegex)) {
      const dataValue =
        additionalDataMatch[1] ??
        additionalDataMatch[2] ??
        additionalDataMatch[3];
      if (!dataValue) {
        continue;
      }
      for (const referencePattern of STYLE_PACKAGE_REFERENCE_PATTERNS) {
        referencePattern.lastIndex = 0;
        for (const styleMatch of dataValue.matchAll(referencePattern)) {
          const reference = styleMatch[1];
          if (!reference) {
            continue;
          }
          if (
            styleMatch[0]?.trim().startsWith("url") &&
            !isPackageStyleUrlReference(reference)
          ) {
            continue;
          }
          setAngularPackageRef(
            allImports,
            allExports,
            src,
            configFile,
            reference,
            undefined,
          );
        }
      }
    }
  }
};

// ---------------------------------------------------------------------------
// Svelte / SvelteKit evidence
// ---------------------------------------------------------------------------

const SVELTE_CONFIG_FILE_NAMES = new Set([
  "svelte.config.cjs",
  "svelte.config.js",
  "svelte.config.mjs",
  "svelte.config.mts",
  "svelte.config.ts",
]);

const SVELTE_RUNE_MODULE_EXTENSIONS = [".svelte.js", ".svelte.ts"];

const getFilesByBaseNames = (
  dir,
  fileNames,
  deep,
  result = [],
  rootDir = dir,
  excludePatterns = [],
  noIgnore = false,
) => {
  let files;
  try {
    files = listDirSorted(dir);
  } catch {
    return result;
  }
  for (const entry of files) {
    if (!noIgnore && entry.startsWith(".")) {
      continue;
    }
    const file = join(dir, entry);
    let fileStat;
    try {
      fileStat = lstatSync(file);
    } catch {
      continue;
    }
    if (fileStat.isSymbolicLink()) {
      continue;
    }
    if (shouldExcludeAnalyzerPath(rootDir, file, excludePatterns)) {
      continue;
    }
    if (fileStat.isDirectory()) {
      const dirName = basename(file);
      if (
        !noIgnore &&
        (dirName.startsWith("__") ||
          IGNORE_DIRS.includes(dirName.toLowerCase()) ||
          dirName === "node_modules")
      ) {
        continue;
      }
      if (deep) {
        getFilesByBaseNames(
          file,
          fileNames,
          deep,
          result,
          rootDir,
          excludePatterns,
          noIgnore,
        );
      }
      continue;
    }
    if (fileStat.isFile() && fileNames.has(entry)) {
      result.push(file);
    }
  }
  return result;
};

/**
 * Build a lookup from an offset in the text to its 0-based column and 1-based
 * line. The line starts are collected once, so each lookup is a binary search
 * and a file with many matches is not re-split for every one of them.
 *
 * @param {string} text Source text
 * @returns {(a: number) => {column: number, line: number}} Position of an offset, clamped to the text
 */
const createLineColumnLookup = (text) => {
  const content = String(text);
  const lineStarts = [0];
  let newline = content.indexOf("\n");
  while (newline !== -1) {
    lineStarts.push(newline + 1);
    newline = content.indexOf("\n", newline + 1);
  }
  return (index) => {
    const clampedIndex = Math.max(
      0,
      Math.min(Number(index) || 0, content.length),
    );
    let low = 0;
    let high = lineStarts.length - 1;
    while (high > low) {
      const middle = (low + high + 1) >> 1;
      if (lineStarts[middle] <= clampedIndex) {
        low = middle;
      } else {
        high = middle - 1;
      }
    }
    return { column: clampedIndex - lineStarts[low], line: low + 1 };
  };
};

const hasSvelteComponentEvidence = (allImports) =>
  Object.keys(allImports).some(
    (importName) =>
      importName === "svelte" ||
      importName.startsWith("svelte/") ||
      importName.startsWith("@sveltejs/"),
  );

/**
 * Attribute framework usage recorded inside a Svelte component: the Svelte
 * compiler itself (component presence plus rune usage), the CSS
 * preprocessor required by `<style lang="…">`, packages referenced from
 * style-block `@use`/`@import`/`url()` rules, and `typescript` for
 * `<script lang="ts">`.
 */
const addSvelteComponentRefs = (allImports, allExports, src, file, content) => {
  const lineColumnForIndex = createLineColumnLookup(content);
  setSyntheticImportRef(allImports, allExports, src, file, "svelte", [], {
    column: 0,
    line: 1,
  });
  for (const styleBlock of extractSvelteStyleReferences(content)) {
    const stylePackage = SVELTE_STYLE_LANG_PACKAGES[styleBlock.lang || ""];
    if (stylePackage) {
      setSyntheticImportRef(
        allImports,
        allExports,
        src,
        file,
        stylePackage,
        [],
        lineColumnForIndex(styleBlock.start),
      );
    }
    for (const styleReference of styleBlock.references) {
      setAngularPackageRef(
        allImports,
        allExports,
        src,
        file,
        styleReference.reference,
        lineColumnForIndex(styleReference.index),
      );
    }
  }
  for (const scriptLang of extractSvelteScriptLanguages(content)) {
    if (scriptLang === "ts" || scriptLang === "typescript") {
      setSyntheticImportRef(
        allImports,
        allExports,
        src,
        file,
        "typescript",
        [],
        { column: 0, line: 1 },
      );
    }
  }
  for (const rune of findSvelteRunes(content, true)) {
    setSyntheticImportRef(
      allImports,
      allExports,
      src,
      file,
      "svelte",
      [],
      lineColumnForIndex(rune.index),
    );
  }
};

const addSvelteConfigRefs = (allImports, allExports, src, file, facts) => {
  // `adapter: "netlify"` names an adapter package without importing it; the
  // imported form (`import adapter from "@sveltejs/adapter-node"`) is already
  // collected by the regular config-file parse.
  const adapterName = facts.adapterName;
  if (adapterName) {
    const packageName = adapterName.startsWith("@")
      ? adapterName
      : `@sveltejs/adapter-${adapterName}`;
    setSyntheticImportRef(allImports, allExports, src, file, packageName, [], {
      column: 0,
      line: 1,
    });
  }
};

const normalizeSvelteAliasTarget = (aliasTarget) =>
  stripTrailingSlashes(
    String(aliasTarget || "")
      .replaceAll("\\", "/")
      .replace(/^\.\//, ""),
  );

/**
 * Re-key SvelteKit virtual modules and path aliases so they never surface as
 * junk package names: `$app/*`, `$env/*`, and `$service-worker` become
 * `@sveltejs/kit` evidence (the package that provides those modules), and
 * `$lib/*` plus any configured `$alias/*` become relative file references.
 * Original occurrences are kept, so file and line evidence survives.
 */
const reattributeSvelteKitModules = (allImports, _allExports, kitAliases) => {
  const aliasEntries = Object.entries(kitAliases || {}).filter(([aliasKey]) =>
    aliasKey.startsWith("$"),
  );
  for (const importKey of Object.keys(allImports)) {
    const isVirtualModule = SVELTE_KIT_VIRTUAL_MODULE_PREFIXES.some(
      (prefix) => importKey === prefix || importKey.startsWith(`${prefix}/`),
    );
    const aliasEntry = aliasEntries.find(
      ([aliasKey]) =>
        importKey === aliasKey || importKey.startsWith(`${aliasKey}/`),
    );
    if (!isVirtualModule && !aliasEntry) {
      continue;
    }
    const occurrences = allImports[importKey] || [];
    const targetKey = isVirtualModule
      ? "@sveltejs/kit"
      : aliasEntry
        ? importKey === aliasEntry[0]
          ? normalizeSvelteAliasTarget(aliasEntry[1])
          : `${normalizeSvelteAliasTarget(aliasEntry[1])}/${importKey.slice(aliasEntry[0].length + 1)}`
        : undefined;
    // Detach the source key before filling the target: an alias may resolve
    // to its own key (`$lib: "$lib"`), and copying into the Set that is being
    // iterated would never end.
    delete allImports[importKey];
    if (!targetKey) {
      continue;
    }
    allImports[targetKey] = allImports[targetKey] || new Set();
    for (const occurrence of occurrences) {
      if (isVirtualModule) {
        allImports[targetKey].add(occurrence);
      } else {
        // A path alias resolves inside the project, never to a package.
        allImports[targetKey].add({
          ...occurrence,
          importedAs: importKey,
          isExternal: false,
        });
      }
    }
  }
};

/**
 * Collect Svelte framework evidence after the main parse fan-out: component
 * facts (runes, style/script languages, style package references),
 * `svelte.config.*` facts (string-form adapter, `kit.alias`), npm script
 * executables (`svelte-kit sync`, `svelte-check`, ...), and re-attribution
 * of SvelteKit virtual modules. Returns the resolved alias map (or undefined
 * when the project shows no Svelte evidence at all).
 *
 * `srcFiles` is the file list the parse fan-out already walked, so the Svelte
 * pass costs no extra directory traversal on projects that turn out not to be
 * Svelte projects at all.
 */
const parseSvelteEvidenceFiles = (
  src,
  allImports,
  allExports,
  searchOptions,
  srcFiles,
) => {
  const componentFiles = [];
  const runeModuleFiles = [];
  for (const srcFile of srcFiles || []) {
    if (srcFile.endsWith(".svelte")) {
      componentFiles.push(srcFile);
    } else if (
      SVELTE_RUNE_MODULE_EXTENSIONS.some((extension) =>
        srcFile.endsWith(extension),
      )
    ) {
      runeModuleFiles.push(srcFile);
    }
  }
  if (
    !componentFiles.length &&
    !runeModuleFiles.length &&
    !hasSvelteComponentEvidence(allImports)
  ) {
    return undefined;
  }
  for (const componentFile of componentFiles) {
    let content;
    try {
      content = readFileSync(componentFile, "utf-8");
    } catch {
      continue;
    }
    addSvelteComponentRefs(allImports, allExports, src, componentFile, content);
  }
  for (const runeModuleFile of runeModuleFiles) {
    let content;
    try {
      content = readFileSync(runeModuleFile, "utf-8");
    } catch {
      continue;
    }
    const lineColumnForIndex = createLineColumnLookup(content);
    for (const rune of findSvelteRunes(content, false)) {
      setSyntheticImportRef(
        allImports,
        allExports,
        src,
        runeModuleFile,
        "svelte",
        [],
        lineColumnForIndex(rune.index),
      );
    }
  }
  const configAndManifestFiles = getFilesByBaseNames(
    src,
    new Set([...SVELTE_CONFIG_FILE_NAMES, "package.json"]),
    searchOptions.deep,
    [],
    src,
    searchOptions.exclude,
    searchOptions.noIgnore,
  );
  const kitAliases = {};
  for (const evidenceFile of configAndManifestFiles) {
    const evidenceFileName = basename(evidenceFile);
    let content;
    try {
      content = readFileSync(evidenceFile, "utf-8");
    } catch {
      continue;
    }
    if (SVELTE_CONFIG_FILE_NAMES.has(evidenceFileName)) {
      const facts = parseSvelteConfigSource(content);
      addSvelteConfigRefs(allImports, allExports, src, evidenceFile, facts);
      Object.assign(kitAliases, facts.aliases);
    } else {
      let packageJson;
      try {
        packageJson = JSON.parse(content);
      } catch {
        continue;
      }
      if (!packageJson?.scripts || typeof packageJson.scripts !== "object") {
        continue;
      }
      for (const scriptValue of Object.values(packageJson.scripts)) {
        addScriptExecutableSegmentRefs(
          allImports,
          allExports,
          src,
          evidenceFile,
          scriptValue,
          SVELTE_SCRIPT_EXECUTABLE_PACKAGE_MAP,
        );
      }
    }
  }
  if (!kitAliases.$lib) {
    kitAliases.$lib = SVELTE_DEFAULT_LIB_ALIAS;
  }
  reattributeSvelteKitModules(allImports, allExports, kitAliases);
  return kitAliases;
};

/**
 * Total source volume, in bytes, below which the file walk stays on the calling
 * thread even when the file count would allow threads.
 *
 * Parse cost tracks bytes far better than it tracks file count. Measured on a
 * 14-core machine: 400 one-line files total 17 KiB and parse in 23 ms serially,
 * while starting the pool costs about 85 ms, so threading that tree is a pure
 * loss. The same machine parses 3.7 MiB of cdxgen's own sources in 1036 ms
 * serially and 507 ms across 8 workers. Gating on volume keeps the win on trees
 * that have work to divide and keeps the startup cost off trees that do not.
 */
const MIN_PARALLEL_PARSE_BYTES = 1024 * 1024;

/**
 * Total size of the given files, skipping any that cannot be stat'ed.
 *
 * @param {Array<string>} files Absolute file paths.
 * @returns {number} Sum of sizes in bytes.
 */
const totalSourceBytes = (files) => {
  let bytes = 0;
  for (const file of files) {
    try {
      bytes += statSync(file).size;
    } catch (_err) {
      // A file that disappeared between the walk and here contributes nothing.
    }
  }
  return bytes;
};

/**
 * Merge per-file collected results into shared objects in a deterministic order.
 * Iterates source keys in insertion order and appends to target Sets.
 */
const mergeCollectedResults = (target, source) => {
  for (const key of Object.keys(source)) {
    const srcSet = source[key];
    if (srcSet === undefined) continue;
    if (!target[key]) {
      target[key] = new Set(srcSet);
    } else {
      for (const occ of srcSet) {
        target[key].add(occ);
      }
    }
  }
};

/**
 * Find all imports and exports
 */
export const findJSImportsExports = async (src, deep) => {
  const allImports = {};
  const allExports = {};
  try {
    const searchOptions = normalizeAnalyzerSearchOptions(deep);
    // Resolve the optional Svelte template parser before the fan-out so the
    // inline path can use it; worker threads resolve it lazily at module
    // scope of astWorker.js. Absence is silent — tier 1 covers all scope
    // evidence.
    await primeSvelteParser();
    const srcFiles = getAllSrcJSAndTSFiles(src, deep);
    const tasks = srcFiles.map((file) => ({ src, file }));
    const parallelWorthwhile =
      totalSourceBytes(srcFiles) >= MIN_PARALLEL_PARSE_BYTES;
    const fileResults = await mapInWorkers(
      _astWorkerUrl,
      tasks,
      (task) => parseFileASTTreeCollected(task.src, task.file),
      {
        swallowErrors: true,
        errorResult: null,
        threshold: parallelWorthwhile ? undefined : Number.POSITIVE_INFINITY,
      },
    );
    for (const result of fileResults) {
      if (!result) {
        continue;
      }
      mergeCollectedResults(allImports, result.imports);
      mergeCollectedResults(allExports, result.exports);
    }
    const angularManifestFiles = parseAngularWorkspaceManifests(
      src,
      allImports,
      allExports,
      searchOptions.deep,
      searchOptions.exclude,
      searchOptions.noIgnore,
    );
    if (hasAngularImportEvidence(allImports, angularManifestFiles)) {
      const angularEvidenceFiles = getAngularEvidenceFiles(
        src,
        searchOptions.deep,
        [],
        src,
        searchOptions.exclude,
        searchOptions.noIgnore,
      );
      parseAngularPackageJsonScripts(
        src,
        allImports,
        allExports,
        angularEvidenceFiles,
      );
      parseAngularToolConfigFiles(
        src,
        allImports,
        allExports,
        angularEvidenceFiles,
      );
      parseAngularTsconfigFiles(
        src,
        allImports,
        allExports,
        angularEvidenceFiles,
      );
      parseAngularTemplateFiles(
        src,
        allImports,
        allExports,
        searchOptions.deep,
        searchOptions.exclude,
        searchOptions.noIgnore,
      );
      parseAngularStyleFiles(
        src,
        allImports,
        allExports,
        searchOptions.deep,
        searchOptions.exclude,
        searchOptions.noIgnore,
      );
    }
    parseVueConfigFiles(
      src,
      allImports,
      allExports,
      searchOptions.deep,
      searchOptions.exclude,
      searchOptions.noIgnore,
    );
    parseSvelteEvidenceFiles(
      src,
      allImports,
      allExports,
      searchOptions,
      srcFiles,
    );
    return { allImports, allExports };
  } catch (_err) {
    return { allImports, allExports };
  }
};

// Lifecycle scripts are small. A larger file is not parsed: it is reported
// with the `oversized-file` obfuscation indicator instead, so that size alone
// cannot hide a script from review.
const MAX_SUSPICIOUS_JS_FILE_BYTES = 4 * 1024 * 1024;

/**
 * Detect suspicious obfuscation, execution, and network indicators in a single
 * JavaScript/TypeScript source file using Babel AST analysis. A file larger
 * than 4 MiB is not parsed and yields only the `oversized-file` obfuscation
 * indicator.
 *
 * @param {string} filePath Source file path
 * @returns {{executionIndicators: string[], indicators: string[], networkIndicators: string[], obfuscationIndicators: string[]}}
 */
export const analyzeSuspiciousJsFile = (filePath) => {
  let source;
  try {
    if (statSync(filePath).size > MAX_SUSPICIOUS_JS_FILE_BYTES) {
      return {
        executionIndicators: [],
        indicators: ["oversized-file"],
        networkIndicators: [],
        obfuscationIndicators: ["oversized-file"],
      };
    }
    source = fileToParseableCode(filePath);
  } catch {
    return {
      executionIndicators: [],
      indicators: [],
      networkIndicators: [],
      obfuscationIndicators: [],
    };
  }
  return analyzeSuspiciousJsSource(source);
};

/**
 * AST-scan JavaScript source for runtime capability usage including child
 * process execution, eval/code generation, dynamic fetch, and dynamic import.
 *
 * @param {string} source JavaScript source code to analyze.
 * @returns {{capabilities: string[], hasDynamicFetch: boolean, hasDynamicImport: boolean, hasEval: boolean, indicatorMap: Object<string, string[]>}} Capability analysis result (empty when the source cannot be parsed).
 */
export function analyzeJsCapabilitiesSource(source) {
  const capabilityIndicators = {
    childProcess: new Set(),
    codeGeneration: new Set(),
    dynamicFetch: new Set(),
    dynamicImport: new Set(),
    fileAccess: new Set(),
    hardware: new Set(),
    network: new Set(),
  };
  const aliasMaps = {
    childProcess: new Set(),
    fileAccess: new Set(),
    hardware: new Set(),
    network: new Set(),
  };
  let ast;
  try {
    ast = parse(source, babelParserOptions);
  } catch {
    return {
      capabilities: [],
      hasDynamicFetch: false,
      hasDynamicImport: false,
      hasEval: false,
      indicatorMap: {},
    };
  }
  const addIndicator = (category, rawIndicator) => {
    const indicator = String(rawIndicator || "").trim();
    if (!indicator) {
      return;
    }
    capabilityIndicators[category].add(indicator);
  };
  traverse(ast, {
    noScope: true,
    ImportDeclaration: (path) => {
      const moduleName = getLiteralStringValue(path?.node?.source);
      path.node.specifiers.forEach((specifier) => {
        trackJsCapabilityModuleReference(
          moduleName,
          specifier?.local?.name,
          capabilityIndicators,
          aliasMaps,
        );
      });
      if (!path.node.specifiers?.length) {
        trackJsCapabilityModuleReference(
          moduleName,
          undefined,
          capabilityIndicators,
          aliasMaps,
        );
      }
    },
    VariableDeclarator: (path) => {
      const init = path?.node?.init;
      if (
        init?.type === "CallExpression" &&
        init.callee?.type === "Identifier" &&
        init.callee.name === "require"
      ) {
        const moduleName = getLiteralStringValue(init.arguments?.[0]);
        const localName =
          path?.node?.id?.type === "Identifier" ? path.node.id.name : undefined;
        trackJsCapabilityModuleReference(
          moduleName,
          localName,
          capabilityIndicators,
          aliasMaps,
        );
      }
    },
    ImportExpression: (path) => {
      if (!isStaticStringNode(path?.node?.source)) {
        addIndicator("dynamicImport", "import(dynamic)");
      }
    },
    MemberExpression: (path) => {
      const memberChain = getMemberChainSignal(path?.node);
      if (
        JS_HARDWARE_CHAIN_PATTERNS.some((pattern) => pattern.test(memberChain))
      ) {
        addIndicator("hardware", memberChain);
      }
      if (
        JS_FILE_ACCESS_CHAIN_PATTERNS.some((pattern) =>
          pattern.test(memberChain),
        )
      ) {
        addIndicator("fileAccess", memberChain);
      }
      if (
        JS_NETWORK_CHAIN_PATTERNS.some((pattern) => pattern.test(memberChain))
      ) {
        addIndicator("network", memberChain);
      }
    },
    OptionalMemberExpression: (path) => {
      const memberChain = getMemberChainSignal(path?.node);
      if (
        JS_HARDWARE_CHAIN_PATTERNS.some((pattern) => pattern.test(memberChain))
      ) {
        addIndicator("hardware", memberChain);
      }
      if (
        JS_FILE_ACCESS_CHAIN_PATTERNS.some((pattern) =>
          pattern.test(memberChain),
        )
      ) {
        addIndicator("fileAccess", memberChain);
      }
      if (
        JS_NETWORK_CHAIN_PATTERNS.some((pattern) => pattern.test(memberChain))
      ) {
        addIndicator("network", memberChain);
      }
    },
    CallExpression: (path) => {
      const callee = path?.node?.callee;
      const calleeChain = getMemberChainString(callee);
      if (callee?.type === "Identifier") {
        if (callee.name === "fetch") {
          addIndicator("network", "fetch");
          if (!isStaticUrlNode(path.node.arguments?.[0])) {
            addIndicator("dynamicFetch", "fetch(dynamic)");
          }
        }
        if (callee.name === "eval") {
          addIndicator("codeGeneration", "eval");
        }
        if (
          aliasMaps.network.has(callee.name) &&
          ["axios", "got", "fetch"].includes(callee.name)
        ) {
          addIndicator("network", callee.name);
          if (!isStaticUrlNode(path.node.arguments?.[0])) {
            addIndicator("dynamicFetch", `${callee.name}(dynamic)`);
          }
        }
      }
      if (calleeChain === "Buffer.from") {
        const encodingValue = getLiteralStringValue(path.node.arguments?.[1]);
        if (encodingValue?.toLowerCase() === "base64") {
          addIndicator("codeGeneration", "buffer-base64");
        }
      }
      if (calleeChain.startsWith("vm.")) {
        const vmMethod = calleeChain.split(".").slice(1).join(".");
        if (JS_CODE_GENERATION_MEMBERS.has(vmMethod)) {
          addIndicator("codeGeneration", calleeChain);
        }
      }
      if (callee?.type === "MemberExpression") {
        const objectName = getMemberChainString(callee.object);
        const propertyName = getMemberChainString(callee.property);
        if (
          objectName &&
          aliasMaps.fileAccess.has(objectName) &&
          JS_FILE_ACCESS_MEMBERS.has(propertyName)
        ) {
          addIndicator("fileAccess", `${objectName}.${propertyName}`);
        }
        if (
          objectName &&
          aliasMaps.network.has(objectName) &&
          JS_NETWORK_MEMBERS.has(propertyName)
        ) {
          addIndicator("network", `${objectName}.${propertyName}`);
          if (!isStaticUrlNode(path.node.arguments?.[0])) {
            addIndicator(
              "dynamicFetch",
              `${objectName}.${propertyName}(dynamic)`,
            );
          }
        }
        if (
          objectName &&
          aliasMaps.hardware.has(objectName) &&
          JS_HARDWARE_MEMBERS.has(propertyName)
        ) {
          addIndicator("hardware", `${objectName}.${propertyName}`);
        }
        if (
          objectName &&
          aliasMaps.childProcess.has(objectName) &&
          SUSPICIOUS_JS_EXECUTION_MEMBERS.has(propertyName)
        ) {
          addIndicator("childProcess", `${objectName}.${propertyName}`);
        }
      }
      if (
        callee?.type === "Identifier" &&
        callee.name === "require" &&
        !isStaticStringNode(path.node.arguments?.[0])
      ) {
        addIndicator("dynamicImport", "require(dynamic)");
      }
    },
    NewExpression: (path) => {
      const calleeChain = getMemberChainString(path?.node?.callee);
      if (calleeChain === "Function") {
        addIndicator("codeGeneration", "Function");
      }
      if (
        ["WebSocket", "EventSource", "XMLHttpRequest"].includes(calleeChain)
      ) {
        addIndicator("network", calleeChain);
      }
    },
  });
  const indicatorMap = {};
  const capabilities = [];
  for (const category of JS_CAPABILITY_CATEGORIES) {
    const indicators = Array.from(capabilityIndicators[category]).sort();
    if (indicators.length) {
      indicatorMap[category] = indicators;
      capabilities.push(category);
    }
  }
  return {
    capabilities,
    hasDynamicFetch: capabilityIndicators.dynamicFetch.size > 0,
    hasDynamicImport: capabilityIndicators.dynamicImport.size > 0,
    hasEval: capabilityIndicators.codeGeneration.has("eval"),
    indicatorMap,
  };
}

/**
 * Read a JavaScript/TypeScript file from disk and return its capability
 * analysis, converting it to parseable code first.
 *
 * @param {string} filePath Path to the JS/TS file to analyze.
 * @returns {{capabilities: string[], hasDynamicFetch: boolean, hasDynamicImport: boolean, hasEval: boolean, indicatorMap: Object<string, string[]>}|undefined} Capability analysis result, or undefined when the file cannot be read.
 */
export const analyzeJsCapabilitiesFile = (filePath) => {
  let source;
  try {
    source = fileToParseableCode(filePath);
  } catch {
    return {
      capabilities: [],
      hasDynamicFetch: false,
      hasDynamicImport: false,
      hasEval: false,
      indicatorMap: {},
    };
  }
  return analyzeJsCapabilitiesSource(source);
};

const CRYPTO_IMPORT_SOURCES = new Set([
  "crypto",
  "jose",
  "jsonwebtoken",
  "node:crypto",
  "node:tls",
  "openpgp",
  "sshpk",
  "tls",
]);
const NODE_CRYPTO_MODULE_SOURCES = new Set(["crypto", "node:crypto"]);
const JWT_IMPORT_SOURCES = new Set(["jsonwebtoken"]);
const JOSE_IMPORT_SOURCES = new Set(["jose"]);
const JWS_ALGORITHM_LITERAL_PATTERN =
  /^(?:ES|HS|PS|RS)(?:256|384|512)$|^Ed(?:25519|448)$/;
// The operation of each Node.js crypto call, in the CycloneDX 1.7
// cryptoFunctions vocabulary. The primitive is never decided here: the
// algorithm identity decides it (resolveAlgorithmPrimitive), and what the
// call adds is only what the code does with the algorithm.
const NODE_CRYPTO_CALL_OPERATIONS = new Map([
  ["argon2", "keyderive"],
  ["argon2Sync", "keyderive"],
  ["createCipheriv", "encrypt"],
  ["createDecipheriv", "decrypt"],
  ["createDiffieHellman", "keygen"],
  ["createDiffieHellmanGroup", "keygen"],
  ["createECDH", "keygen"],
  ["createHash", "digest"],
  ["createHmac", "tag"],
  ["createSign", "sign"],
  ["createVerify", "verify"],
  ["generateKey", "keygen"],
  ["generateKeyPair", "keygen"],
  ["generateKeyPairSync", "keygen"],
  ["generateKeySync", "keygen"],
  ["getDiffieHellman", "keygen"],
  ["hash", "digest"],
  ["hkdf", "keyderive"],
  ["hkdfSync", "keyderive"],
  ["pbkdf2", "keyderive"],
  ["pbkdf2Sync", "keyderive"],
  ["scrypt", "keyderive"],
  ["scryptSync", "keyderive"],
  ["sign", "sign"],
  ["verify", "verify"],
  ["publicEncrypt", "encrypt"],
  ["privateDecrypt", "decrypt"],
  ["privateEncrypt", "sign"],
  ["publicDecrypt", "verify"],
  ["createSecretKey", undefined],
  ["createPrivateKey", undefined],
  ["createPublicKey", undefined],
  ["diffieHellman", "keyderive"],
  ["encapsulate", "encapsulate"],
  ["decapsulate", "decapsulate"],
]);
const WEBCRYPTO_METHOD_OPERATIONS = new Map([
  ["decrypt", "decrypt"],
  ["deriveBits", "keyderive"],
  ["deriveKey", "keyderive"],
  ["digest", "digest"],
  ["encrypt", "encrypt"],
  ["generateKey", "keygen"],
  ["importKey", undefined],
  ["sign", "sign"],
  ["unwrapKey", "decrypt"],
  ["verify", "verify"],
  ["wrapKey", "encrypt"],
  ["encapsulateBits", "encapsulate"],
  ["encapsulateKey", "encapsulate"],
  ["decapsulateBits", "decapsulate"],
  ["decapsulateKey", "decapsulate"],
]);
// The argument that holds the algorithm, for methods where it is not the
// first: importKey(format, keyData, algorithm), wrapKey(format, key,
// wrappingKey, wrapAlgorithm), unwrapKey(format, wrappedKey, unwrappingKey,
// unwrapAlgorithm, unwrappedKeyAlgorithm).
const WEBCRYPTO_ALGORITHM_ARGUMENT_INDEX = new Map([
  ["importKey", 2],
  ["unwrapKey", 3],
  ["wrapKey", 3],
]);
// The key usages array of generateKey, deriveKey, importKey and unwrapKey,
// and the argument that holds it.
const WEBCRYPTO_USAGES_ARGUMENT_INDEX = new Map([
  ["generateKey", 2],
  ["deriveKey", 4],
  ["importKey", 4],
  ["unwrapKey", 6],
]);
const WEB_CRYPTO_USAGE_OPERATIONS = new Map([
  ["encrypt", "encrypt"],
  ["decrypt", "decrypt"],
  ["sign", "sign"],
  ["verify", "verify"],
  ["deriveKey", "keyderive"],
  ["deriveBits", "keyderive"],
  ["wrapKey", "encrypt"],
  ["unwrapKey", "decrypt"],
  ["encapsulateBits", "encapsulate"],
  ["encapsulateKey", "encapsulate"],
  ["decapsulateBits", "decapsulate"],
  ["decapsulateKey", "decapsulate"],
]);
const JWT_METHOD_NAMES = new Set([
  "sign",
  "verify",
  "decode",
  "encrypt",
  "decrypt",
]);
// jose functions whose name maps a key or an algorithm on its own.
const JOSE_FUNCTION_NAMES = new Set([
  "SignJWT",
  "CompactSign",
  "FlattenedSign",
  "GeneralSign",
  "EncryptJWT",
  "CompactEncrypt",
  "FlattenedEncrypt",
  "GeneralEncrypt",
  "jwtVerify",
  "compactVerify",
  "jwtDecrypt",
  "importPKCS8",
  "importSPKI",
  "importX509",
  "importJWK",
  "generateKeyPair",
  "generateSecret",
]);
// Roles a usage record can take. `algorithm` is the call's main algorithm;
// `hash` a digest given as a parameter; `derived` the algorithm of a key that
// deriveKey produces; `unwrapped` the algorithm of a key unwrapKey produces;
// `key-type` the key type of a generate or import call. Only `algorithm`
// contributes its operation; parameter roles name the algorithm alone.
const CRYPTO_USAGE_ROLES = new Set([
  "algorithm",
  "hash",
  "derived",
  "unwrapped",
  "key-type",
]);
// The properties of an algorithm object that carry an algorithm, with the
// role and the operation they record. The operation a method implies
// (sign, verify, …) overrides the neutral ones at the call site; enc always
// encrypts and hash never operates.
const CRYPTO_OBJECT_PROPERTY_KEYS = new Map([
  ["alg", { operation: "sign", role: "algorithm" }],
  ["algorithm", { role: "algorithm" }],
  ["algorithms", { role: "algorithm" }],
  ["enc", { operation: "encrypt", role: "algorithm" }],
  ["hash", { role: "hash" }],
  ["name", { role: "algorithm" }],
]);

// The JOSE algorithm labels data/jose-algorithms.json maps: the JWS and JWE
// names of RFC 7518 and RFC 8037, the curve labels the jose library accepts,
// and the PBES2 composites. The table decides where a label may be read and
// what it stands for; a label it does not know falls through like any other
// name. `dir` states no algorithm, so it is not a label here.
const JOSE_TABLE = JSON.parse(
  readFileSync(join(dirNameStr, "data", "jose-algorithms.json"), "utf-8"),
).algorithms;
const JOSE_LABELS = new Set(Object.keys(JOSE_TABLE));

// The composite CBC-HS content-encryption labels: their entries build the
// algorithm object with the combined content-encryption key length, which is
// neither part's key size, so only the label's own mapping records them. The
// labels of the table are upper-case, the form a lookup by name uses.
export const JOSE_COMPOSITE_LABELS = new Set(
  Object.entries(JOSE_TABLE)
    .filter(([, entry]) => entry.composite)
    .map(([label]) => label),
);

// The upper-cased algorithm names an algorithm object may carry for a JOSE
// label: the WebCrypto or registry names of the family the label belongs to.
// An object whose name falls outside the set is not the algorithm the label
// selects, whatever else the object states.
const joseLabelAlgorithmNames = (label) => {
  const upper = label.toUpperCase();
  if (upper.startsWith("HS")) {
    return ["HMAC"];
  }
  if (upper.startsWith("ECDH-ES")) {
    return upper.includes("+A") ? ["ECDH", "AES-KW"] : ["ECDH"];
  }
  if (upper.startsWith("ES")) {
    return ["ECDSA"];
  }
  if (upper.startsWith("RSA1_5") || upper.startsWith("RSA-OAEP")) {
    return ["RSA-OAEP", "RSAES-PKCS1-V1_5", "RSA1_5", "RSA"];
  }
  if (upper.startsWith("RS")) {
    return ["RSASSA-PKCS1-V1_5", "RSA"];
  }
  if (upper.startsWith("PS")) {
    return ["RSA-PSS", "RSASSA-PSS", "RSA"];
  }
  if (upper === "EDDSA" || upper === "ED25519") {
    return ["EDDSA", "ED25519", "ED448"];
  }
  if (upper.startsWith("ML-DSA-")) {
    return [upper];
  }
  if (upper.startsWith("PBES2-")) {
    return ["PBKDF2", "HMAC", "AES-KW"];
  }
  if (upper.includes("CBC-HS")) {
    return ["AES-CBC", "HMAC"];
  }
  if (upper.endsWith("GCMKW") || upper.endsWith("GCM")) {
    return ["AES-GCM"];
  }
  if (upper.endsWith("KW")) {
    return ["AES-KW"];
  }
  return [];
};

// Whether an algorithm object's name is one the label selects.
const joseLabelAgreesWithName = (label, name) =>
  typeof name === "string" &&
  joseLabelAlgorithmNames(label).includes(name.toUpperCase());

// The names an algorithm object states, as the algorithm recorder reads them.
const algorithmObjectNames = (value) =>
  toResolvedValueArray(value)
    .flatMap((entry) =>
      entry && typeof entry === "object" && !Array.isArray(entry)
        ? [
            ...toResolvedValueArray(entry.name),
            ...toResolvedValueArray(entry.algorithm),
          ]
        : [],
    )
    .filter((name) => typeof name === "string");

// Detection sources of the sites that state a JOSE label with the algorithm
// it selects: an algorithm table entry keyed by the label, and an algorithm
// object built inside the case of a switch over the labels.
const JOSE_TABLE_SOURCE = "jose-algorithm-table";
const JOSE_LABEL_SOURCE = "jose-algorithm-label";

// The crypto calls of third-party libraries, from
// data/js-crypto-libraries.json, by module specifier.
const JS_CRYPTO_MODULES = new Map(
  JSON.parse(
    readFileSync(join(dirNameStr, "data", "js-crypto-libraries.json"), "utf-8"),
  ).libraries.flatMap((library) => {
    const members = new Map(Object.entries(library.members));
    return Object.entries(library.modules).map(([specifier, entry]) => [
      specifier,
      {
        members,
        optionalJsExtension: library.optionalJsExtension === true,
        package: specifier
          .split("/")
          .slice(0, specifier.startsWith("@") ? 2 : 1)
          .join("/"),
        // A string names the member the module's root stands for, a list
        // the exports a subpath has.
        prefix: typeof entry === "string" ? entry : "",
        exports: Array.isArray(entry) ? new Set(entry) : undefined,
      },
    ]);
  }),
);
const jsCryptoModuleOf = (specifier) => {
  const exact = JS_CRYPTO_MODULES.get(specifier);
  if (exact || !specifier?.endsWith(".js")) {
    return exact;
  }
  const stripped = JS_CRYPTO_MODULES.get(specifier.slice(0, -3));
  return stripped?.optionalJsExtension ? stripped : undefined;
};
// A library reference is a module and a member path; `()` marks a call.
// `default` is the module itself, as a default import or interop reads it.
const libraryMemberRef = (ref, name) => ({
  module: ref.module,
  path:
    name === "default" && ref.path === ref.module.prefix
      ? ref.path
      : ref.path
        ? `${ref.path}.${name}`
        : name,
});
const libraryExportAllowed = (ref) =>
  !ref.module.exports || ref.module.exports.has(ref.path.split(/[.(]/)[0]);
// Whether a reference is a row of the table or leads to one.
const libraryRefLeadsToRow = (ref) =>
  (!ref.path || libraryExportAllowed(ref)) &&
  [...ref.module.members.keys()].some(
    (member) =>
      !ref.path ||
      member === ref.path ||
      member.startsWith(`${ref.path}.`) ||
      member.startsWith(`${ref.path}(`),
  );
// The Argon2 variants crypto.argon2 takes.
const NODE_ARGON2_NAMES = new Map([
  ["argon2d", "Argon2d"],
  ["argon2i", "Argon2i"],
  ["argon2id", "Argon2id"],
]);
// Bounds the imported calls with literal arguments one file hands on.
const MAX_IMPORTED_LITERAL_CALLS = 256;

// The names one table entry's algorithm objects state, without those that
// contradict the label when another stated name agrees with it: a helper
// that picks RSA-PSS or RSASSA-PKCS1-v1_5 by an argument states both, and
// the label says which one runs. ECDH-ES also runs over X25519 and X448.
const joseEntryPartValues = (label, parts) => {
  const agrees = (name) =>
    joseLabelAgreesWithName(label, name) ||
    (label.toUpperCase().startsWith("ECDH-ES") &&
      /^X(?:25519|448)$/i.test(name));
  if (
    !parts.some((part) =>
      algorithmObjectNames(part.value).some((name) => agrees(name)),
    )
  ) {
    return undefined;
  }
  return parts.map((part) => {
    const values = toResolvedValueArray(part.value).flatMap((entry) => {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        return [entry];
      }
      const filtered = { ...entry };
      for (const key of ["name", "algorithm"]) {
        const names = toResolvedValueArray(entry[key]);
        if (!names.length) {
          continue;
        }
        const kept = names.filter(
          (name) => typeof name !== "string" || agrees(name),
        );
        if (!kept.length) {
          return [];
        }
        if (kept.length < names.length) {
          filtered[key] = kept.length === 1 ? kept[0] : kept;
        }
      }
      return [filtered];
    });
    return { ...part, value: Array.isArray(part.value) ? values : values[0] };
  });
};

// The longest algorithm name in data/crypto-oid.json has 33 characters.
const MAX_CRYPTO_ALGORITHM_NAME_LENGTH = 256;

// Member chains whose value is read from the environment at run time.
const ENVIRONMENT_MEMBER_CHAINS = [
  "process.env",
  "import.meta.env",
  "Deno.env",
];
// Bounds the walk of one expression looking for an environment read.
const MAX_ENVIRONMENT_SCAN_NODES = 256;
// Bounds the call sites kept per function for parameter-passed algorithms.
const MAX_CALL_SITES_PER_FUNCTION = 64;
// A JSON settings file larger than this is not read for name resolution.
const MAX_JSON_SETTINGS_BYTES = 1024 * 1024;
const AST_POSITION_KEYS = new Set([
  "end",
  "extra",
  "innerComments",
  "leadingComments",
  "loc",
  "start",
  "trailingComments",
]);
const FUNCTION_NODE_TYPES = new Set([
  "ArrowFunctionExpression",
  "FunctionDeclaration",
  "FunctionExpression",
]);

// Nodes that open a block scope for `let`, `const` and `class`; functions and
// the program also hold `var`, function declarations and parameters.
const BLOCK_SCOPE_NODE_TYPES = new Set([
  "BlockStatement",
  "CatchClause",
  "ForInStatement",
  "ForOfStatement",
  "ForStatement",
  "StaticBlock",
  "SwitchStatement",
]);
const SKIPPED_NODE_KEYS = new Set([
  "loc",
  "start",
  "end",
  "extra",
  "leadingComments",
  "trailingComments",
  "innerComments",
  "comments",
  "tokens",
]);

const isScopeNodeType = (nodeType) =>
  nodeType === "Program" ||
  FUNCTION_NODE_TYPES.has(nodeType) ||
  BLOCK_SCOPE_NODE_TYPES.has(nodeType) ||
  nodeType === "ClassMethod" ||
  nodeType === "ClassPrivateMethod" ||
  nodeType === "ObjectMethod";

const collectPatternNames = (patternNode, names) => {
  if (!patternNode) {
    return names;
  }
  switch (patternNode.type) {
    case "Identifier":
      names.push(patternNode.name);
      break;
    case "ObjectPattern":
      for (const property of patternNode.properties || []) {
        collectPatternNames(
          property.type === "RestElement" ? property.argument : property.value,
          names,
        );
      }
      break;
    case "ArrayPattern":
      for (const element of patternNode.elements || []) {
        collectPatternNames(element, names);
      }
      break;
    case "AssignmentPattern":
      collectPatternNames(patternNode.left, names);
      break;
    case "RestElement":
      collectPatternNames(patternNode.argument, names);
      break;
    case "TSParameterProperty":
      collectPatternNames(patternNode.parameter, names);
      break;
    default:
      break;
  }
  return names;
};

/**
 * The names each scope node of a program declares: `var`, function
 * declarations and parameters on the enclosing function (or the program),
 * `let`, `const`, `class` and catch parameters on the nearest block, and
 * imports on the program. A linear walk, without Babel's scope crawl.
 *
 * @param {Object} programNode The Program node
 * @returns {Map<Object, Set<string>>} Declared names by scope node
 */
const buildLexicalScopeIndex = (programNode) => {
  const declarations = new Map();
  const declare = (scopeNode, name) => {
    if (!scopeNode || !name) {
      return;
    }
    let names = declarations.get(scopeNode);
    if (!names) {
      names = new Set();
      declarations.set(scopeNode, names);
    }
    names.add(name);
  };
  // Each stack entry is [node, nearest scope node, nearest function scope].
  const stack = [[programNode, programNode, programNode]];
  while (stack.length) {
    const [node, blockScope, functionScope] = stack.pop();
    let childBlockScope = blockScope;
    let childFunctionScope = functionScope;
    const nodeType = node.type;
    if (isScopeNodeType(nodeType) && node !== programNode) {
      childBlockScope = node;
      if (!BLOCK_SCOPE_NODE_TYPES.has(nodeType)) {
        childFunctionScope = node;
        for (const param of node.params || []) {
          for (const name of collectPatternNames(param, [])) {
            declare(node, name);
          }
        }
        // A named function expression sees its own name.
        if (nodeType === "FunctionExpression" && node.id?.name) {
          declare(node, node.id.name);
        }
      }
    }
    switch (nodeType) {
      case "VariableDeclaration": {
        const owner = node.kind === "var" ? functionScope : blockScope;
        for (const declarator of node.declarations || []) {
          for (const name of collectPatternNames(declarator.id, [])) {
            declare(owner, name);
          }
        }
        break;
      }
      case "FunctionDeclaration":
      case "ClassDeclaration":
        declare(blockScope, node.id?.name);
        break;
      case "CatchClause":
        for (const name of collectPatternNames(node.param, [])) {
          declare(node, name);
        }
        break;
      case "ImportDeclaration":
        for (const specifier of node.specifiers || []) {
          declare(programNode, specifier.local?.name);
        }
        break;
      case "TSImportEqualsDeclaration":
        declare(programNode, node.id?.name);
        break;
      case "TSEnumDeclaration":
        declare(blockScope, node.id?.name);
        break;
      default:
        break;
    }
    for (const key of Object.keys(node)) {
      if (SKIPPED_NODE_KEYS.has(key)) {
        continue;
      }
      const value = node[key];
      if (Array.isArray(value)) {
        for (let index = value.length - 1; index >= 0; index--) {
          const child = value[index];
          if (child && typeof child.type === "string") {
            stack.push([child, childBlockScope, childFunctionScope]);
          }
        }
      } else if (value && typeof value.type === "string") {
        stack.push([value, childBlockScope, childFunctionScope]);
      }
    }
  }
  return declarations;
};

const isEnvironmentChain = (chain) =>
  ENVIRONMENT_MEMBER_CHAINS.some(
    (prefix) => chain === prefix || chain.startsWith(`${prefix}.`),
  );

/**
 * Whether an expression reads the environment, directly
 * (`process.env.DIGEST || "sha1"`) or through a variable that was assigned
 * from it. Nested functions are not entered.
 *
 * @param {Object} rootNode Expression to inspect
 * @param {Set<string>} environmentNames Variables assigned from the environment
 * @returns {boolean} True when the value can change with the environment
 */
const nodeReadsEnvironment = (rootNode, environmentNames) => {
  const pending = [rootNode];
  let visited = 0;
  while (pending.length && visited < MAX_ENVIRONMENT_SCAN_NODES) {
    const node = pending.pop();
    visited++;
    if (!node || typeof node.type !== "string") {
      continue;
    }
    if (node.type === "Identifier") {
      if (environmentNames.has(node.name)) {
        return true;
      }
      continue;
    }
    if (FUNCTION_NODE_TYPES.has(node.type)) {
      continue;
    }
    if (
      node.type === "MemberExpression" ||
      node.type === "OptionalMemberExpression"
    ) {
      if (isEnvironmentChain(getMemberChainString(node))) {
        return true;
      }
      pending.push(node.object);
      if (node.computed) {
        pending.push(node.property);
      }
      continue;
    }
    if (node.type === "ObjectProperty") {
      pending.push(node.value);
      if (node.computed) {
        pending.push(node.key);
      }
      continue;
    }
    for (const [key, child] of Object.entries(node)) {
      if (AST_POSITION_KEYS.has(key)) {
        continue;
      }
      if (Array.isArray(child)) {
        pending.push(...child);
      } else if (child && typeof child === "object") {
        pending.push(child);
      }
    }
  }
  return false;
};

const functionNodeName = (functionPath) => {
  const node = functionPath.node;
  if (node.type === "FunctionDeclaration") {
    return node.id?.name;
  }
  const parent = functionPath.parent;
  if (parent?.type === "VariableDeclarator" && parent.init === node) {
    return parent.id?.type === "Identifier" ? parent.id.name : undefined;
  }
  if (parent?.type === "AssignmentExpression" && parent.right === node) {
    return parent.left?.type === "Identifier" ? parent.left.name : undefined;
  }
  return undefined;
};

/**
 * The named function whose parameter `name` is, with the parameter's index,
 * so the values its callers pass can stand in for the parameter.
 *
 * @param {Object} path Babel path inside the function
 * @param {string} name Identifier name
 * @returns {{functionName: string, index: number, functionPath: Object}|undefined} The parameter
 */
const enclosingFunctionParameter = (path, name) => {
  for (let current = path.parentPath; current; current = current.parentPath) {
    if (!FUNCTION_NODE_TYPES.has(current.node?.type)) {
      continue;
    }
    const index = (current.node.params || []).findIndex((param) => {
      const target = param.type === "AssignmentPattern" ? param.left : param;
      return target?.type === "Identifier" && target.name === name;
    });
    if (index === -1) {
      continue;
    }
    const functionName = functionNodeName(current);
    return functionName
      ? { functionName, index, functionPath: current }
      : undefined;
  }
  return undefined;
};

// The one string every caller of a parameter agrees on, if there is one.
const onlyStringValue = (resolved) => {
  const values = new Set((resolved?.values ?? []).map((entry) => entry?.value));
  const [value] = values;
  return values.size === 1 && typeof value === "string" ? value : undefined;
};

/**
 * The parameter of the enclosing function an argument names, resolved the
 * way the keygen calls read it (issue 5015): each caller decides for its
 * own call. A caller that passes the argument contributes the value it
 * passes (labeled `parameter`); a caller that omits it runs the written
 * default (labeled `default`); a caller whose argument is a spread could
 * do either and contributes nothing. The union of those is what the CBOM
 * states, one entry per distinct value, so the issue's
 * `makeKey("x25519")` against a default of "ed448" yields X25519 and no
 * Ed448, while a bare `makeKey()` keeps the default.
 *
 * Neither provenance is `constant`, so the agility view never reads a
 * chosen-at-runtime name as a fixed one.
 *
 * @param {Object} argumentNode The argument expression
 * @param {Function} callSitesOfParameter The caller's call-site tracker
 * @param {Function} resolveScopedValue The caller's static value resolver
 * @param {Object} path Babel path of the call
 * @returns {{values: {value: string, nameSource: string}|undefined[]}|undefined} The distinct values, or undefined when the argument names no parameter
 */
const enclosingFunctionParameterValuesOf = (
  argumentNode,
  callSitesOfParameter,
  resolveScopedValue,
  path,
) => {
  if (argumentNode?.type !== "Identifier") {
    return undefined;
  }
  const parameter = enclosingFunctionParameter(path, argumentNode.name);
  if (!parameter) {
    return undefined;
  }
  const paramNode = parameter.functionPath.node?.params?.[parameter.index];
  const defaultNode =
    paramNode?.type === "AssignmentPattern" ? paramNode.right : undefined;
  const defaultOf = () => {
    const value = defaultNode ? resolveScopedValue(defaultNode) : undefined;
    return typeof value === "string" && value
      ? { value, nameSource: "default" }
      : undefined;
  };
  const callSites = callSitesOfParameter(parameter);
  const values = [];
  const addValue = (entry) => {
    if (
      entry &&
      !values.some(
        (candidate) =>
          candidate.value === entry.value &&
          candidate.nameSource === entry.nameSource,
      )
    ) {
      values.push(entry);
    }
  };
  if (!callSites.length) {
    // No caller in this file: the written default is what a call would
    // use, and it is all the use proves.
    addValue(defaultOf());
    return { values };
  }
  for (const callSite of callSites) {
    const callArgument = callSite.args[parameter.index];
    if (callArgument?.type === "SpreadElement") {
      // What a spread passes is unknown; the default may or may not run.
      continue;
    }
    if (!callArgument) {
      // The caller omits the argument, so the written default runs.
      addValue(defaultOf());
      continue;
    }
    const value = callSite.resolveScopedValue(callArgument);
    addValue(
      typeof value === "string" && value
        ? { value, nameSource: "parameter" }
        : undefined,
    );
  }
  return { values };
};

// The identifier positions that never read the binding: a declaration's own
// name, a function or class name, a parameter, and the property key of a
// non-computed member or object pattern. The grandparent is needed to tell a
// local export specifier from a re-export one.
const isBindingDeclarationPosition = (node, parent, grandparent) => {
  if (!parent) {
    return true;
  }
  if (
    (parent.type === "VariableDeclarator" ||
      parent.type === "FunctionDeclaration" ||
      parent.type === "FunctionExpression" ||
      parent.type === "ClassDeclaration" ||
      parent.type === "ClassExpression" ||
      parent.type === "CatchClause") &&
    parent.id === node
  ) {
    return true;
  }
  if (
    (parent.type === "FunctionDeclaration" ||
      parent.type === "FunctionExpression" ||
      parent.type === "ArrowFunctionExpression" ||
      parent.type === "ClassMethod") &&
    ((parent.params || []).includes(node) || parent.returnType === node)
  ) {
    return true;
  }
  if (
    (parent.type === "MemberExpression" ||
      parent.type === "OptionalMemberExpression") &&
    !parent.computed &&
    parent.property === node
  ) {
    return true;
  }
  if (
    (parent.type === "ObjectProperty" ||
      parent.type === "ObjectMethod" ||
      parent.type === "ObjectPattern") &&
    !parent.computed &&
    parent.key === node
  ) {
    return true;
  }
  // The bound and the imported name of an import or export specifier bind,
  // they do not read. The local name of an export specifier that names this
  // module's own export is the exception (issue 5015): the specifier hands
  // the binding to every importer, so writing it there reads it. A specifier
  // with a source (`export { SIG } from './names.js'`) names another
  // module's export and binds nothing here, and neither does an export
  // namespace specifier.
  if (
    (parent.type === "ImportDefaultSpecifier" ||
      parent.type === "ImportNamespaceSpecifier" ||
      parent.type === "ImportSpecifier" ||
      parent.type === "ExportSpecifier" ||
      parent.type === "ExportNamespaceSpecifier") &&
    (parent.local === node ||
      parent.imported === node ||
      parent.exported === node)
  ) {
    if (
      parent.type === "ExportSpecifier" &&
      parent.local === node &&
      grandparent?.type === "ExportNamedDeclaration" &&
      !grandparent.source
    ) {
      return false;
    }
    return true;
  }
  if (
    (parent.type === "LabeledStatement" || parent.type === "BreakStatement") &&
    parent.label === node
  ) {
    return true;
  }
  return false;
};

// The chain a member expression reads, from its root identifier down: the
// property name of every step, or `all` when a computed step the resolver
// cannot read stands anywhere in the chain. A chain rooted at anything but
// an identifier names no binding, unless thisRootName names the class the
// chain's `this` stands for, as a write through `this` in the class's own
// static context does.
const memberReadChainOf = (node, thisRootName, seen = new Set()) => {
  if (!node || seen.has(node)) {
    return undefined;
  }
  seen.add(node);
  if (node.type === "Identifier") {
    return { rootName: node.name, segments: [], all: false };
  }
  if (node.type === "ThisExpression") {
    if (typeof thisRootName === "string" && thisRootName) {
      return { rootName: thisRootName, segments: [], all: false };
    }
    return undefined;
  }
  if (
    node.type !== "MemberExpression" &&
    node.type !== "OptionalMemberExpression"
  ) {
    return undefined;
  }
  const base = memberReadChainOf(node.object, thisRootName, seen);
  if (!base?.rootName) {
    return base;
  }
  if (base.all) {
    return { rootName: base.rootName, segments: [], all: true };
  }
  if (node.computed) {
    const literalName = getLiteralStringValue(node.property);
    const numberValue =
      literalName === undefined
        ? getStaticNumberValue(node.property)
        : undefined;
    if (typeof literalName === "string") {
      return {
        rootName: base.rootName,
        segments: [...base.segments, literalName],
        all: false,
      };
    }
    if (typeof numberValue === "number") {
      return {
        rootName: base.rootName,
        segments: [...base.segments, String(numberValue)],
        all: false,
      };
    }
    return { rootName: base.rootName, segments: [], all: true };
  }
  const propertyName = getMemberExpressionPropertyName(node.property);
  if (!propertyName) {
    return { rootName: base.rootName, segments: [], all: true };
  }
  return {
    rootName: base.rootName,
    segments: [...base.segments, propertyName],
    all: false,
  };
};

// The initializer literals that cannot gain members: a string, number,
// boolean, null or bigint literal. Exporting a binding initialized to one of
// these hands the importer no object it could reach into.
const isPrimitiveLiteralInit = (initNode) =>
  [
    "StringLiteral",
    "NumericLiteral",
    "BooleanLiteral",
    "NullLiteral",
    "BigIntLiteral",
  ].includes(initNode?.type);

// The containers of string literals a file declares, by name and declaring
// scope (issue 5053): `const` arrays and objects, and string enums. Two enum
// declarations of one name merge, so neither is read, and a container the file
// exports may be written by whoever imports it unless it is frozen or an enum.
const collectStringContainers = (programNode, declaringScopeOf, canFreeze) => {
  const containers = new Map();
  const add = (name, path, container) => {
    if (!container) {
      return;
    }
    const scope = declaringScopeOf(path, name);
    const byScope = containers.get(name) ?? new Map();
    containers.set(name, byScope);
    byScope.set(scope, byScope.has(scope) ? null : container);
  };
  traverse(programNode, {
    noScope: true,
    VariableDeclarator: (path) => {
      const { id, init } = path.node;
      const declaration = path.parentPath?.node;
      if (id?.type !== "Identifier" || declaration?.kind !== "const") {
        return;
      }
      const container = stringContainerOfInit(init, canFreeze);
      if (container && !container.frozen) {
        container.unsafe =
          path.parentPath.parentPath?.node?.type === "ExportNamedDeclaration";
      }
      add(id.name, path, container);
    },
    TSEnumDeclaration: (path) => {
      add(path.node.id?.name, path, stringContainerOfEnum(path.node));
    },
  });
  return containers;
};

/**
 * Collect, for the whole file, the facts a member read is judged by (issue
 * 5015): how many times each name is bound, which member paths of it the
 * file writes, whether the file hands the object onward, and which
 * subobject paths a chain read has handed to a receiver. The walk runs
 * before the analysis, so a read seen before the write that undoes it is
 * still judged by the whole file.
 *
 * A write through `this` counts for the class it sits in when the class
 * writes itself in its own static context, a `this` the class itself uses
 * as a value in that context counts as handed onward, and a binding the
 * file exports counts as handed onward when its value may be an object.
 *
 * A member chain rooted at a name is sound to read when the chain's binding
 * is written once (its initializer), no write targets the path, an unknown
 * path, or an object the path reads through, and no object of the path was
 * handed out: a chain read used as a value gives the receiver the object
 * the path names, and a write through the receiver is recorded under the
 * receiver's own name, where the read never looks. A chain that is a method
 * call's callee hands the object itself onward, and a bare identifier used
 * as a value hands the whole binding onward. When any doubt exists the read
 * stays unresolved, and the key keeps the algorithm-less entry.
 *
 * @param {object} programNode The parsed program
 * @returns {{containerRefs: WeakMap<object, object>, reassignedNames: Set<string>, bindingWriteCounts: Map<string, number>, bindingInitNodes: Map<string, object>, memberWrites: Map<string, {all: boolean, paths: Set<string>}>, handedOut: Map<string, Map<string, {aliasName: string | undefined}[]>>, escapedNames: Set<string>}} The soundness facts
 */
const collectMemberReadFacts = (programNode) => {
  const facts = {
    bindingWriteCounts: new Map(),
    bindingInitNodes: new Map(),
    memberWrites: new Map(),
    handedOut: new Map(),
    escapedNames: new Set(),
    // The identifiers that refer to a container of string literals, and the
    // names the file assigns or updates after their declaration.
    containerRefs: new WeakMap(),
    reassignedNames: new Set(),
  };
  if (!programNode) {
    return facts;
  }
  let declarations;
  const declaringScopeOf = (path, name) => {
    declarations ??= buildLexicalScopeIndex(programNode);
    for (let current = path; current; current = current.parentPath) {
      if (declarations.get(current.node)?.has(name)) {
        return current.node;
      }
    }
    return programNode;
  };
  const containers = collectStringContainers(
    programNode,
    declaringScopeOf,
    () => {
      declarations ??= buildLexicalScopeIndex(programNode);
      return ![...declarations.values()].some((names) => names.has("Object"));
    },
  );
  facts.hasContainers = containers.size > 0;
  const countBindingWrite = (name, initNode) => {
    if (!name) {
      return;
    }
    facts.bindingWriteCounts.set(
      name,
      (facts.bindingWriteCounts.get(name) || 0) + 1,
    );
    if (initNode) {
      facts.bindingInitNodes.set(name, initNode);
    }
  };
  const recordMemberWrite = (chain) => {
    if (!chain?.rootName) {
      return;
    }
    let entry = facts.memberWrites.get(chain.rootName);
    if (!entry) {
      entry = { all: false, paths: new Set() };
      facts.memberWrites.set(chain.rootName, entry);
    }
    if (chain.all || !chain.segments.length) {
      entry.all = true;
    } else {
      entry.paths.add(chain.segments.join("."));
    }
  };
  // A handout of one of a binding's subobjects, remembered per path (issue
  // 5015): a chain read used as a value gives whoever receives it the object
  // the path names, and a write through the receiver lands under the
  // receiver's own name, where a read of the handed-out path never looks.
  // An unknown computed step records under `all`, because the object it
  // names is unknown. The one entry an alias's own initializer makes
  // remembers the alias's name, which lets a single alias stay judged by
  // its own facts.
  const recordHandout = (chain, aliasName) => {
    if (!chain?.rootName || (!chain.all && !chain.segments.length)) {
      return;
    }
    let handoutsByPath = facts.handedOut.get(chain.rootName);
    if (!handoutsByPath) {
      handoutsByPath = new Map();
      facts.handedOut.set(chain.rootName, handoutsByPath);
    }
    const path = chain.all ? "all" : chain.segments.join(".");
    const entries = handoutsByPath.get(path) || [];
    entries.push(aliasName ? { aliasName } : {});
    handoutsByPath.set(path, entries);
  };
  // Whether the end of a member chain sits in a position that writes it: the
  // left of an assignment, a delete or an update, the left of a for-of or
  // for-in, the target Object.assign writes into, or a destructuring
  // assignment target. Such a chain is the write rule's business, not a
  // handout.
  const isWriteTargetChainEnd = (memberPath) => {
    const chainEnd = memberPath.node;
    const parent = memberPath.parentPath?.node;
    if (!parent) {
      return false;
    }
    if (
      (parent.type === "AssignmentExpression" && parent.left === chainEnd) ||
      (parent.type === "UnaryExpression" &&
        parent.operator === "delete" &&
        parent.argument === chainEnd) ||
      (parent.type === "UpdateExpression" && parent.argument === chainEnd) ||
      ((parent.type === "ForOfStatement" || parent.type === "ForInStatement") &&
        parent.left === chainEnd)
    ) {
      return true;
    }
    if (
      parent.type === "CallExpression" &&
      getMemberChainString(parent.callee) === "Object.assign" &&
      parent.arguments?.[0] === chainEnd
    ) {
      return true;
    }
    if (
      parent.type === "ArrayPattern" ||
      parent.type === "RestElement" ||
      (parent.type === "AssignmentPattern" && parent.left === chainEnd)
    ) {
      return true;
    }
    return (
      parent.type === "ObjectProperty" &&
      parent.value === chainEnd &&
      memberPath.parentPath?.parentPath?.node?.type === "ObjectPattern"
    );
  };
  // Whether `outer` sits on the object side of `inner`, so a write to inner
  // replaces the object the outer chain reads from.
  const memberContains = (outer, inner) => {
    let current = inner;
    while (current) {
      if (current === outer) {
        return true;
      }
      current =
        current.type === "MemberExpression" ||
        current.type === "OptionalMemberExpression"
          ? current.object
          : undefined;
    }
    return false;
  };
  // The name the facts know a class by: its own id, or, for an anonymous
  // class expression, the name of the binding it initializes (the
  // initializer of a variable declarator, or the right side of an assignment
  // to an identifier). With neither, no write through `this` can be
  // recorded against it.
  const classNameOf = (classNode, classParent) => {
    if (
      classNode?.type !== "ClassDeclaration" &&
      classNode?.type !== "ClassExpression"
    ) {
      return undefined;
    }
    if (classNode.id?.type === "Identifier") {
      return classNode.id.name;
    }
    if (
      classNode.type === "ClassExpression" &&
      classParent?.type === "VariableDeclarator" &&
      classParent.init === classNode &&
      classParent.id?.type === "Identifier"
    ) {
      return classParent.id.name;
    }
    if (
      classNode.type === "ClassExpression" &&
      classParent?.type === "AssignmentExpression" &&
      classParent.right === classNode &&
      classParent.left?.type === "Identifier"
    ) {
      return classParent.left.name;
    }
    return undefined;
  };
  // The name of the class a write rooted at `this` reaches, judged by where
  // the write sits: `this` is the class itself in a static block, in the
  // initializer of a static field, and in the body of a static method,
  // getter or setter, directly or through arrow functions only. A function
  // or class between the write and the class owns its own `this`, and in an
  // instance member or a constructor `this` reaches only the instance, so
  // such a write counts for no class.
  const staticThisClassName = (startPath) => {
    let childNode = startPath.node;
    for (
      let currentPath = startPath.parentPath;
      currentPath;
      currentPath = currentPath.parentPath
    ) {
      const node = currentPath.node;
      switch (node.type) {
        case "ArrowFunctionExpression":
          // An arrow keeps the `this` of the context it sits in.
          childNode = node;
          continue;
        case "StaticBlock": {
          const classPath = currentPath.parentPath?.parentPath;
          return classNameOf(classPath?.node, classPath?.parentPath?.node);
        }
        case "ClassProperty":
        case "PropertyDefinition":
        case "ClassPrivateProperty":
          // `this` is the class in a static field's initializer only.
          if (node.static && node.value === childNode) {
            const classPath = currentPath.parentPath?.parentPath;
            return classNameOf(classPath?.node, classPath?.parentPath?.node);
          }
          return undefined;
        case "ClassMethod":
        case "ClassPrivateMethod":
          // `this` is the class in a static method body; in an instance
          // member or a constructor it reaches only the instance.
          if (node.static && node.body === childNode) {
            const classPath = currentPath.parentPath?.parentPath;
            return classNameOf(classPath?.node, classPath?.parentPath?.node);
          }
          return undefined;
        default:
          // Any other function between the write and the class owns its own
          // `this`, and so does a class reached before one of its members.
          if (
            node.type === "FunctionDeclaration" ||
            node.type === "FunctionExpression" ||
            node.type === "ObjectMethod" ||
            node.type === "ClassDeclaration" ||
            node.type === "ClassExpression"
          ) {
            return undefined;
          }
          childNode = node;
      }
    }
    return undefined;
  };
  // The member write targets of an assignment left side, a delete, or an
  // update: the longest chain of each family, since `settings.a.b = x`
  // writes the path a.b and does not replace the object a. thisRootName
  // names the class a `this`-rooted chain writes through.
  const recordAssignmentLeft = (leftNode, thisRootName) => {
    const targets = [];
    const walk = (node) => {
      if (!node || typeof node.type !== "string") {
        return;
      }
      if (
        node.type === "MemberExpression" ||
        node.type === "OptionalMemberExpression"
      ) {
        targets.push(node);
        walk(node.property);
        return;
      }
      for (const key of Object.keys(node)) {
        if (key === "loc" || key === "start" || key === "end") {
          continue;
        }
        const value = node[key];
        if (Array.isArray(value)) {
          for (const item of value) {
            if (item && typeof item.type === "string") {
              walk(item);
            }
          }
        } else if (value && typeof value.type === "string") {
          walk(value);
        }
      }
    };
    walk(leftNode);
    for (const target of targets) {
      // A chain that sits on the object side of another collected chain is
      // that chain's base, not a write target of its own.
      const isBaseOfAnother = targets.some(
        (other) => other !== target && memberContains(target, other),
      );
      if (!isBaseOfAnother) {
        recordMemberWrite(memberReadChainOf(target, thisRootName));
      }
    }
  };
  const recordForLeft = (left, forPath) => {
    if (left?.type === "Identifier") {
      facts.reassignedNames.add(left.name);
      countBindingWrite(left.name);
    } else if (left?.type === "VariableDeclaration") {
      for (const declarator of left.declarations || []) {
        if (declarator.id?.type === "Identifier") {
          countBindingWrite(declarator.id.name);
        } else {
          recordAssignmentLeft(declarator.id);
        }
      }
    } else {
      recordAssignmentLeft(
        left,
        forPath ? staticThisClassName(forPath) : undefined,
      );
    }
  };
  traverse(programNode, {
    noScope: true,
    VariableDeclarator: (declaratorPath) => {
      const declarator = declaratorPath.node;
      if (declarator.id?.type === "Identifier" && declarator.init) {
        countBindingWrite(declarator.id.name, declarator.init);
      }
    },
    ClassDeclaration: (classPath) => {
      if (classPath.node.id?.name) {
        countBindingWrite(classPath.node.id.name, classPath.node);
      }
    },
    ExportNamedDeclaration: (exportPath) => {
      const declaration = exportPath.node.declaration;
      // A binding the file exports and whose value may be an object is
      // handed to every importer, and a live import binding lets one of them
      // change a field of it (issue 5015), so the file's own member reads of
      // the binding are no longer sound. A string, number, boolean, null or
      // bigint literal cannot gain members, so exporting one stays sound.
      if (declaration?.type === "VariableDeclaration") {
        for (const declarator of declaration.declarations || []) {
          if (
            declarator.id?.type === "Identifier" &&
            !isPrimitiveLiteralInit(declarator.init)
          ) {
            facts.escapedNames.add(declarator.id.name);
          }
        }
        return;
      }
      // An exported class and its statics belong to every importer.
      if (declaration?.type === "ClassDeclaration" && declaration.id?.name) {
        facts.escapedNames.add(declaration.id.name);
      }
    },
    ExportDefaultDeclaration: (exportPath) => {
      const declaration = exportPath.node.declaration;
      // `export default class Names` hands the class to the importer the
      // same way a named export does.
      if (declaration?.type === "ClassDeclaration" && declaration.id?.name) {
        facts.escapedNames.add(declaration.id.name);
      }
    },
    ImportDeclaration: (importPath) => {
      for (const specifier of importPath.node.specifiers || []) {
        if (
          (specifier.type === "ImportDefaultSpecifier" ||
            specifier.type === "ImportNamespaceSpecifier") &&
          specifier.local?.name
        ) {
          countBindingWrite(specifier.local.name, importPath.node.source);
        }
      }
    },
    AssignmentExpression: (assignmentPath) => {
      const assignment = assignmentPath.node;
      if (assignment.left?.type === "Identifier") {
        facts.reassignedNames.add(assignment.left.name);
        // A compound operator reads the old value as well, so only `=`
        // states the value the binding holds from now on.
        countBindingWrite(
          assignment.left.name,
          assignment.operator === "=" ? assignment.right : undefined,
        );
      } else {
        // A write through `this` in a class's own static context reaches the
        // class object the same way a write through the class's name does.
        recordAssignmentLeft(
          assignment.left,
          staticThisClassName(assignmentPath),
        );
      }
    },
    UpdateExpression: (updatePath) => {
      if (updatePath.node.argument?.type === "Identifier") {
        facts.reassignedNames.add(updatePath.node.argument.name);
      }
      recordAssignmentLeft(
        updatePath.node.argument,
        staticThisClassName(updatePath),
      );
    },
    UnaryExpression: (unaryPath) => {
      if (unaryPath.node.operator === "delete") {
        recordAssignmentLeft(
          unaryPath.node.argument,
          staticThisClassName(unaryPath),
        );
      }
    },
    ForOfStatement: (forPath) => {
      recordForLeft(forPath.node.left, forPath);
    },
    ForInStatement: (forPath) => {
      recordForLeft(forPath.node.left, forPath);
    },
    "CallExpression|OptionalCallExpression": (callPath) => {
      const callNode = callPath.node;
      // Object.assign(target, ...) may write every property of the target.
      if (
        getMemberChainString(callNode.callee) === "Object.assign" &&
        callNode.arguments?.[0]
      ) {
        const chain = memberReadChainOf(callNode.arguments[0]);
        if (chain?.rootName) {
          recordMemberWrite({
            rootName: chain.rootName,
            segments: [],
            all: true,
          });
        } else if (callNode.arguments[0].type === "ThisExpression") {
          // `Object.assign(this, ...)` in a class's own static context may
          // write every property of the class.
          const className = staticThisClassName(callPath);
          if (className) {
            recordMemberWrite({
              rootName: className,
              segments: [],
              all: true,
            });
          }
        }
      }
    },
    Identifier: (identifierPath) => {
      const node = identifierPath.node;
      const parentNode = identifierPath.parent;
      const parentPath = identifierPath.parentPath;
      if (
        isBindingDeclarationPosition(
          node,
          parentNode,
          parentPath?.parentPath?.node,
        )
      ) {
        return;
      }
      const byScope = containers.get(node.name);
      const container = byScope?.get(
        declaringScopeOf(identifierPath, node.name),
      );
      if (container) {
        facts.containerRefs.set(node, container);
        container.unsafe ||= !isReadOnlyContainerReference(
          identifierPath,
          container,
          isWriteTargetChainEnd,
        );
      }
      // A reference that hands the object onward: anything that is not the
      // object side of a pure property-read chain. A chain read hands out
      // the property value, which cannot change the object when it is a
      // primitive; a method call on the chain hands the object itself, and
      // a chain read of a nested object hands that object to whoever
      // receives it.
      if (
        (parentNode.type === "MemberExpression" ||
          parentNode.type === "OptionalMemberExpression") &&
        parentNode.object === node
      ) {
        let memberPath = parentPath;
        while (
          (memberPath.parentPath?.node?.type === "MemberExpression" ||
            memberPath.parentPath?.node?.type === "OptionalMemberExpression") &&
          memberPath.parentPath.node.object === memberPath.node
        ) {
          memberPath = memberPath.parentPath;
        }
        const chainEnd = memberPath.node;
        const chainParent = memberPath.parentPath?.node;
        if (
          (chainParent?.type === "CallExpression" ||
            chainParent?.type === "NewExpression") &&
          chainParent.callee === chainEnd
        ) {
          // A method call on the chain hands the object itself onward.
          facts.escapedNames.add(node.name);
          return;
        }
        if (isWriteTargetChainEnd(memberPath)) {
          return;
        }
        const chain = memberReadChainOf(chainEnd);
        if (
          chain?.rootName === node.name &&
          (chain.all || chain.segments.length)
        ) {
          const aliasName =
            chainParent?.type === "VariableDeclarator" &&
            chainParent.init === chainEnd &&
            chainParent.id?.type === "Identifier"
              ? chainParent.id.name
              : undefined;
          recordHandout(chain, aliasName);
        }
        return;
      }
      facts.escapedNames.add(node.name);
    },
    ThisExpression: (thisPath) => {
      const node = thisPath.node;
      const parentNode = thisPath.parent;
      // A `this` that is the object side of a pure property-read chain
      // hands out the property value, which cannot change the class, the
      // way it does for a binding; a method call on such a chain hands the
      // class itself onward. A write through `this` is the write rule's
      // business, and its left side records it, so this position neither
      // reads the class as a value nor escapes it.
      if (
        (parentNode.type === "MemberExpression" ||
          parentNode.type === "OptionalMemberExpression") &&
        parentNode.object === node
      ) {
        let memberPath = thisPath;
        while (
          (memberPath.parentPath?.node?.type === "MemberExpression" ||
            memberPath.parentPath?.node?.type === "OptionalMemberExpression") &&
          memberPath.parentPath.node.object === memberPath.node
        ) {
          memberPath = memberPath.parentPath;
        }
        const memberParent = memberPath.parentPath?.node;
        if (
          (memberParent?.type === "CallExpression" ||
            memberParent?.type === "NewExpression") &&
          memberParent.callee === memberPath.node
        ) {
          const className = staticThisClassName(thisPath);
          if (className) {
            facts.escapedNames.add(className);
          }
        }
        return;
      }
      // A `this` used as any other value hands the class onward when the
      // class itself uses it in its own static context, exactly as a
      // reference to a binding hands the binding onward: a call that
      // receives it, an object literal that holds it, an assignment that
      // stores it, and Object.defineProperty or Reflect.set with it as
      // the target. In an instance member `this` is the instance, so the
      // class walk answers nothing there.
      const className = staticThisClassName(thisPath);
      if (className) {
        facts.escapedNames.add(className);
      }
    },
  });
  return facts;
};

/**
 * Whether a member read of a resolved object is sound in its file (issue
 * 5015). The facts come from collectMemberReadFacts(). The read stays
 * unresolved when an object of its path was handed out to a receiver, when
 * a write targets the path, an unknown path, or an object of the path the
 * file replaced or filled, when the binding it names is rebinded or handed
 * onward, or when the binding's single initializer is another unsound
 * binding, or a nested object with a handout of its own beyond the alias.
 *
 * @param {object} memberNode The member expression node being read
 * @param {object} facts The collected soundness facts
 * @returns {boolean} True when the read may resolve
 */
const memberReadIsSound = (memberNode, facts) => {
  const chain = memberReadChainOf(memberNode);
  if (!chain?.rootName) {
    return true;
  }
  const unsoundNames = new Set();
  // Rule 2: an object the path reads through may have been handed out, so a
  // write through the receiver could change what the read names. A handout
  // of a strict prefix of the path refuses the read, and so does a handout
  // of an unknown step when the read passes two or more steps past its
  // root. A handout of the read's own full path is harmless: it hands out
  // the value the read names, and the resolver only answers for primitives.
  const isHandedOutPath = (readChain) => {
    const handouts = facts.handedOut.get(readChain.rootName);
    if (!handouts?.size) {
      return false;
    }
    if (readChain.all) {
      // The path is unknown, so any handout may sit on it.
      return true;
    }
    const { segments } = readChain;
    if (segments.length >= 2 && (handouts.get("all") || []).length) {
      return true;
    }
    for (let count = 1; count < segments.length; count++) {
      if ((handouts.get(segments.slice(0, count).join(".")) || []).length) {
        return true;
      }
    }
    return false;
  };
  // Rule 3: a write to an object of the path is a write to the read. A
  // replacement of the object at a step of the path, an Object.assign on it,
  // or a write to the path itself or an unknown path all refuse the read.
  const isWrittenPath = (readChain) => {
    const writes = facts.memberWrites.get(readChain.rootName);
    if (!writes) {
      return false;
    }
    if (writes.all) {
      return true;
    }
    if (readChain.all) {
      return false;
    }
    const { segments } = readChain;
    for (let count = 1; count <= segments.length; count++) {
      if (writes.paths.has(segments.slice(0, count).join("."))) {
        return true;
      }
    }
    return false;
  };
  if (isHandedOutPath(chain) || isWrittenPath(chain)) {
    return false;
  }
  const isSoundBinding = (name, depth = 0) => {
    if (depth > 6 || unsoundNames.has(name)) {
      return false;
    }
    if (facts.bindingWriteCounts.get(name) !== 1) {
      unsoundNames.add(name);
      return false;
    }
    const writes = facts.memberWrites.get(name);
    if (
      writes &&
      (writes.all ||
        (chain.segments.length && writes.paths.has(chain.segments.join("."))))
    ) {
      unsoundNames.add(name);
      return false;
    }
    if (facts.escapedNames.has(name)) {
      unsoundNames.add(name);
      return false;
    }
    // A binding whose single initializer is another name reads that name's
    // object, so the same rule decides for it.
    const initNode = facts.bindingInitNodes.get(name);
    if (initNode?.type === "Identifier") {
      return isSoundBinding(initNode.name, depth + 1);
    }
    // Rule 4: an alias of a nested object is sound only while it is the one
    // handout of the path it aliases. The alias reads the object through
    // its initializer's chain, so that chain must satisfy rules 2 and 3 for
    // the root it reads from, and no other handout may sit on the path: a
    // second alias or a call that received the same object may write it
    // where this binding's facts never look. When the declarator made the
    // one entry, the alias is judged by its own facts.
    if (
      initNode &&
      (initNode.type === "MemberExpression" ||
        initNode.type === "OptionalMemberExpression")
    ) {
      const initChain = memberReadChainOf(initNode);
      if (initChain?.rootName) {
        if (isHandedOutPath(initChain) || isWrittenPath(initChain)) {
          unsoundNames.add(name);
          return false;
        }
        const entries =
          facts.handedOut
            .get(initChain.rootName)
            ?.get(initChain.all ? "all" : initChain.segments.join(".")) || [];
        if (entries.length !== 1 || entries[0].aliasName !== name) {
          unsoundNames.add(name);
          return false;
        }
      }
    }
    return true;
  };
  return isSoundBinding(chain.rootName);
};

/**
 * The values two parameters of one function take at the function's call
 * sites, resolved together, so a keygen call whose type and namedCurve both
 * read from the enclosing function's parameters pairs the values its callers
 * state (issue 5015). A caller that passes an argument contributes the value
 * it passes (labeled `parameter`); a caller that omits it runs the written
 * default (labeled `default`); a spread or an unreadable argument
 * contributes nothing, so a curve only a default could name is not claimed
 * by a call that passes something the resolver cannot read. One pair per
 * distinct combination, in call-site order.
 *
 * @param {Object} typeParameter The parameter the type argument names
 * @param {Object} curveParameter The parameter the namedCurve option names
 * @param {Function} callSitesOfParameter The caller's call-site tracker
 * @param {Function} resolveScopedValue The caller's static value resolver
 * @returns {Object[]} `{typeValue, typeNameSource, curveValue, curveNameSource}` pairs, either value possibly absent
 */
const enclosingFunctionParameterPairValuesOf = (
  typeParameter,
  curveParameter,
  callSitesOfParameter,
  resolveScopedValue,
) => {
  const writtenDefaultOf = (parameter) => {
    const paramNode = parameter.functionPath.node?.params?.[parameter.index];
    const defaultNode =
      paramNode?.type === "AssignmentPattern" ? paramNode.right : undefined;
    const value = defaultNode ? resolveScopedValue(defaultNode) : undefined;
    return typeof value === "string" && value ? value : undefined;
  };
  const pairs = [];
  const addPair = (pair) => {
    if (pair.typeValue === undefined && pair.curveValue === undefined) {
      return;
    }
    if (
      !pairs.some(
        (candidate) =>
          candidate.typeValue === pair.typeValue &&
          candidate.typeNameSource === pair.typeNameSource &&
          candidate.curveValue === pair.curveValue &&
          candidate.curveNameSource === pair.curveNameSource,
      )
    ) {
      pairs.push(pair);
    }
  };
  const callSites = callSitesOfParameter(typeParameter);
  if (!callSites.length) {
    // No caller in this file: the written defaults are what a call would
    // use, and they are all the use proves.
    const typeDefault = writtenDefaultOf(typeParameter);
    const curveDefault = writtenDefaultOf(curveParameter);
    addPair({
      ...(typeof typeDefault === "string"
        ? { typeValue: typeDefault, typeNameSource: "default" }
        : {}),
      ...(typeof curveDefault === "string"
        ? { curveValue: curveDefault, curveNameSource: "default" }
        : {}),
    });
    return pairs;
  }
  for (const callSite of callSites) {
    const typeArgument = callSite.args[typeParameter.index];
    const curveArgument = callSite.args[curveParameter.index];
    if (typeArgument?.type === "SpreadElement") {
      // What a spread passes is unknown for either parameter.
      continue;
    }
    if (curveArgument?.type === "SpreadElement") {
      continue;
    }
    const typeValue = typeArgument
      ? callSite.resolveScopedValue(typeArgument)
      : writtenDefaultOf(typeParameter);
    const curveValue = curveArgument
      ? callSite.resolveScopedValue(curveArgument)
      : writtenDefaultOf(curveParameter);
    addPair({
      ...(typeof typeValue === "string" && typeValue
        ? {
            typeValue,
            typeNameSource: typeArgument ? "parameter" : "default",
          }
        : {}),
      ...(typeof curveValue === "string" && curveValue
        ? {
            curveValue,
            curveNameSource: curveArgument ? "parameter" : "default",
          }
        : {}),
    });
  }
  return pairs;
};

/**
 * Whether a jsonwebtoken `sign` call falls back to the library's default
 * algorithm (HS256): it passes no options, a callback in their place, or an
 * options object that sets neither `algorithm` nor `header`. The options
 * object may stand behind a name or a spread, so the properties come in
 * resolved rather than read off one literal.
 *
 * @param {Object} optionsNode Third argument of the call
 * @param {Object} optionsProperties Resolved properties of the options object
 * @returns {boolean} True when the default algorithm applies
 */
const usesJwtDefaultAlgorithm = (optionsNode, optionsProperties) => {
  if (!optionsNode || FUNCTION_NODE_TYPES.has(optionsNode.type)) {
    return true;
  }
  if (!optionsProperties) {
    return false;
  }
  // A spread the resolver cannot read may set the algorithm behind its
  // base; the entries of a resolved spread are checked like any others.
  if (optionsProperties.lastUnresolvedSpreadPosition >= 0) {
    return false;
  }
  return optionsProperties.entries.every(
    (entry) => !["algorithm", "header"].includes(entry.name),
  );
};

const recordCryptoAlgorithm = (
  algorithms,
  rawName,
  role,
  operation,
  source,
  loc,
  extra = {},
) => {
  // The name may be any string constant of the scanned file, and the same one
  // at every call that passes it. The de-duplication, the sort and the name
  // normalization that follow build strings from it per call site, so a value
  // too long to be an algorithm name is dropped here.
  if (
    typeof rawName !== "string" ||
    rawName.length > MAX_CRYPTO_ALGORITHM_NAME_LENGTH
  ) {
    return;
  }
  const algorithmName = rawName.trim();
  if (!algorithmName || !CRYPTO_USAGE_ROLES.has(role)) {
    return;
  }
  algorithms.push({
    columnNumber: loc?.column ?? undefined,
    keyLength:
      typeof extra.keyLength === "number" ? extra.keyLength : undefined,
    lineNumber: loc?.line ?? undefined,
    modulusLength:
      typeof extra.modulusLength === "number" ? extra.modulusLength : undefined,
    name: algorithmName,
    namedCurve:
      typeof extra.namedCurve === "string" && extra.namedCurve.trim()
        ? extra.namedCurve.trim()
        : undefined,
    ...(Array.isArray(extra.usageOperations) && extra.usageOperations.length
      ? { usageOperations: [...new Set(extra.usageOperations)] }
      : {}),
    role,
    ...(extra.scheme ? { scheme: extra.scheme } : {}),
    source,
    ...(typeof operation === "string" ? { operation } : {}),
    ...(typeof extra.hash === "string" && extra.hash.trim()
      ? { hash: extra.hash.trim() }
      : {}),
    ...(typeof extra.padding === "string" ? { padding: extra.padding } : {}),
    ...(typeof extra.parameterSetIdentifier === "string" &&
    extra.parameterSetIdentifier.trim()
      ? { parameterSetIdentifier: extra.parameterSetIdentifier.trim() }
      : {}),
    ...(extra.runtimeConfigurable === true
      ? { runtimeConfigurable: true }
      : {}),
    // A JOSE label the site pairs with the algorithm: the label carries the
    // size, digest and curve the data table reads.
    ...(extra.joseLabel === true ? { joseLabel: true } : {}),
    ...(extra.nameSource ? { nameSource: extra.nameSource } : {}),
    ...(extra.nameSourceDetail
      ? { nameSourceDetail: extra.nameSourceDetail }
      : {}),
  });
};

// The values a JWK `use` member takes (RFC 7517 section 4.3): a key-use
// constraint, never an algorithm. They reach an algorithm argument only when
// a binding that holds one is read where the algorithm goes, and no
// WebCrypto or JOSE algorithm carries either name.
const JWK_USE_VALUE_NAMES = new Set(["enc", "sig"]);

const recordCryptoAlgorithmsFromValue = (
  algorithms,
  value,
  role,
  operation,
  source,
  loc,
  extra = {},
) => {
  if (!value) {
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((entry) => {
      recordCryptoAlgorithmsFromValue(
        algorithms,
        entry,
        role,
        operation,
        source,
        loc,
        extra,
      );
    });
    return;
  }
  if (typeof value === "string") {
    if (JWK_USE_VALUE_NAMES.has(value)) {
      return;
    }
    recordCryptoAlgorithm(
      algorithms,
      value,
      role,
      operation,
      source,
      loc,
      extra,
    );
    return;
  }
  if (typeof value !== "object") {
    return;
  }
  // A conditional the code could not decide resolves its branches as
  // alternatives, so `name: gcm ? "AES-GCM" : "AES-KW"` carries both names
  // and each is recorded. A name that is a JWK use value stays
  // out here too: an algorithm object whose name the code copies from a key
  // use names no algorithm either way.
  const algorithmNames = [
    ...toResolvedValueArray(value.name),
    ...toResolvedValueArray(value.algorithm),
  ].filter(
    (entry) =>
      typeof entry === "string" && entry && !JWK_USE_VALUE_NAMES.has(entry),
  );
  // A curve or a digest the code can pick several of is recorded once each.
  const namedCurves = toResolvedValueArray(value.namedCurve);
  for (const algorithmName of [...new Set(algorithmNames)]) {
    for (const namedCurve of namedCurves.length ? namedCurves : [undefined]) {
      recordCryptoAlgorithm(
        algorithms,
        algorithmName,
        role,
        operation,
        source,
        loc,
        {
          ...extra,
          hash: typeof value.hash === "string" ? value.hash : value.hash?.name,
          keyLength:
            typeof value.length === "number"
              ? value.length
              : typeof value.modulusLength === "number"
                ? value.modulusLength
                : undefined,
          modulusLength: value.modulusLength,
          namedCurve,
        },
      );
    }
  }
  for (const hash of toResolvedValueArray(value.hash)) {
    for (const hashName of toResolvedValueArray(hash?.name ?? hash)) {
      recordCryptoAlgorithm(
        algorithms,
        hashName,
        "hash",
        undefined,
        `${source}:hash`,
        loc,
      );
    }
  }
  if (typeof value.alg === "string") {
    recordCryptoAlgorithm(
      algorithms,
      value.alg,
      "algorithm",
      "sign",
      `${source}:alg`,
      loc,
    );
  }
  if (typeof value.enc === "string") {
    recordCryptoAlgorithm(
      algorithms,
      value.enc,
      "algorithm",
      "encrypt",
      `${source}:enc`,
      loc,
    );
  }
};

const uniqueCryptoAlgorithms = (algorithms) => {
  const seen = new Set();
  const uniqueAlgorithms = [];
  for (const algorithm of algorithms || []) {
    const key = [
      algorithm.fileName || "",
      algorithm.name || "",
      algorithm.role || "",
      algorithm.operation || "",
      algorithm.source || "",
      algorithm.lineNumber || "",
      algorithm.columnNumber || "",
      // The curve names the parameter set, part of the identity the CBOM
      // builds (issue 5015): one keygen call whose callers state two
      // curves holds two uses.
      algorithm.namedCurve || "",
      // The digest is what tells two PBKDF2 uses of one call apart.
      algorithm.name === "PBKDF2" ? algorithm.hash || "" : "",
    ].join("\u0000");
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    uniqueAlgorithms.push(algorithm);
  }
  // Locale-independent: file, then line and column as numbers, then the
  // remaining fields, so the order never depends on how files were found.
  return uniqueAlgorithms.sort(
    (left, right) =>
      compareCodeUnits(left.fileName || "", right.fileName || "") ||
      (left.lineNumber || 0) - (right.lineNumber || 0) ||
      (left.columnNumber || 0) - (right.columnNumber || 0) ||
      compareCodeUnits(left.name || "", right.name || "") ||
      compareCodeUnits(left.role || "", right.role || "") ||
      compareCodeUnits(left.operation || "", right.operation || "") ||
      compareCodeUnits(left.source || "", right.source || ""),
  );
};

/**
 * The literal fields a class's instances always carry: `this.curve =
 * 'prime256v1'` in its constructor (or a literal class field), where no
 * other assignment in the class states a different or unknown value for
 * the same property. A read of `new Settings().curve` then resolves to
 * the literal (#5015). Bounded like the other pre-walk collectors.
 *
 * Classes are keyed by the scope that declares them, so a nested class
 * that shadows an outer class of the same name keeps its own fields.
 *
 * @param {Object} rootNode Program AST
 * @returns {Map<Object, Map<string, Map<string, string>>>} Declaring scope node to class name to field values
 */
const collectClassConstructorFields = (rootNode) => {
  const fieldsByScope = new Map();
  const literalOf = (node) => {
    if (node?.type === "StringLiteral") {
      return node.value;
    }
    if (node?.type === "TemplateLiteral" && !(node.expressions || []).length) {
      return node.quasis?.[0]?.value?.cooked;
    }
    return undefined;
  };
  // Each stack entry is [node, nearest enclosing scope node].
  const stack = [[rootNode, rootNode]];
  const seen = new Set();
  let visited = 0;
  while (stack.length && visited < 50000) {
    const [node, enclosingScope] = stack.pop();
    if (!node || typeof node !== "object" || seen.has(node)) {
      continue;
    }
    seen.add(node);
    visited++;
    if (node.type === "ClassDeclaration" && node.id?.name) {
      const fields = new Map();
      const poisoned = new Set();
      const record = (prop, valueNode) => {
        const literal = literalOf(valueNode);
        if (literal === undefined) {
          poisoned.add(prop);
          fields.delete(prop);
        } else if (fields.has(prop) && fields.get(prop) !== literal) {
          poisoned.add(prop);
          fields.delete(prop);
        } else if (!poisoned.has(prop)) {
          fields.set(prop, literal);
        }
      };
      for (const member of node.body?.body || []) {
        if (
          (member.type === "ClassProperty" ||
            member.type === "PropertyDefinition") &&
          !member.static &&
          member.key?.type === "Identifier" &&
          member.value
        ) {
          record(member.key.name, member.value);
        }
        // Every method body is scanned for `this.<prop> = ...`: the
        // constructor sets the initial value, and any later assignment
        // that disagrees (or is not a literal) poisons the field.
        const pending = [member.value?.body || member];
        const seenMember = new Set();
        let memberVisited = 0;
        while (pending.length && memberVisited < 5000) {
          const current = pending.pop();
          if (
            !current ||
            typeof current !== "object" ||
            seenMember.has(current)
          ) {
            continue;
          }
          seenMember.add(current);
          memberVisited++;
          // A nested class's `this` is its own: its assignments say
          // nothing about this class's fields and must not poison them.
          if (
            current !== member &&
            (current.type === "ClassDeclaration" ||
              current.type === "ClassExpression")
          ) {
            continue;
          }
          if (
            current.type === "AssignmentExpression" &&
            current.left?.type === "MemberExpression" &&
            current.left.object?.type === "ThisExpression" &&
            current.left.property?.type === "Identifier"
          ) {
            record(current.left.property.name, current.right);
          }
          for (const value of Object.values(current)) {
            if (Array.isArray(value)) {
              for (const entry of value) {
                if (entry && typeof entry === "object") pending.push(entry);
              }
            } else if (value && typeof value === "object") {
              pending.push(value);
            }
          }
        }
      }
      if (fields.size) {
        let classesInScope = fieldsByScope.get(enclosingScope);
        if (!classesInScope) {
          classesInScope = new Map();
          fieldsByScope.set(enclosingScope, classesInScope);
        }
        classesInScope.set(node.id.name, fields);
      }
    }
    const childScope =
      node.type && isScopeNodeType(node.type) ? node : enclosingScope;
    for (const value of Object.values(node)) {
      if (Array.isArray(value)) {
        for (const entry of value) {
          if (entry && typeof entry === "object") {
            stack.push([entry, childScope]);
          }
        }
      } else if (value && typeof value === "object") {
        stack.push([value, childScope]);
      }
    }
  }
  return fieldsByScope;
};

const createScopedStaticValueResolver = (
  path,
  staticValueByName,
  staticFunctionReturns,
  memberReadGuard = undefined,
  bindingNameFollowable = undefined,
  staticHelperReturns = undefined,
  classFieldValues = undefined,
) => {
  const scopedStaticValueByName = getScopedStaticValueByName(
    path,
    staticValueByName,
    getLiteralStringValue,
    getMemberExpressionPropertyName,
    memberReadGuard,
  );
  // A helper answers a call only where the call's name still means the
  // program-level function: a parameter, a local or a catch binding of the
  // same name at the call site is another value.
  const scopedHelperReturns = staticHelperReturns && {
    has: (name) =>
      staticHelperReturns.has(name) &&
      staticHelperReturns.visibleAt(name, path),
    get: (name) => staticHelperReturns.get(name),
  };
  return (astNode) => {
    const resolvedValue = resolveStaticValue(
      astNode,
      scopedStaticValueByName,
      getLiteralStringValue,
      getMemberExpressionPropertyName,
      0,
      memberReadGuard,
      bindingNameFollowable,
      scopedHelperReturns,
    );
    if (resolvedValue !== undefined) {
      return resolvedValue;
    }
    // `new Settings().curve` where the constructor fixes the field to a
    // literal (issue 5015): the class's own collected fields answer.
    if (
      classFieldValues &&
      astNode?.type === "MemberExpression" &&
      astNode.object?.type === "NewExpression" &&
      astNode.object.callee?.type === "Identifier"
    ) {
      const propName = getMemberExpressionPropertyName(astNode.property);
      const fieldValue =
        propName !== undefined
          ? classFieldValues
              .fieldsAt(astNode.object.callee.name, path)
              ?.get(propName)
          : undefined;
      if (fieldValue !== undefined) {
        return fieldValue;
      }
    }
    if (!staticFunctionReturns?.size) {
      return undefined;
    }
    // A zero-argument function whose one return is a literal resolves to
    // that literal at a call, so `function kexName() { return "x25519"; }`
    // names the key the call makes (issue 5015).
    if (
      astNode?.type === "CallExpression" &&
      astNode.callee?.type === "Identifier" &&
      !(astNode.arguments || []).length
    ) {
      return staticFunctionReturns.get(astNode.callee.name);
    }
    return undefined;
  };
};

const recordCryptoObjectPropertiesFromValue = (
  algorithms,
  optionsValue,
  source,
  loc,
  methodOperation,
) => {
  if (!optionsValue || typeof optionsValue !== "object") {
    return;
  }
  for (const [propertyName, descriptor] of CRYPTO_OBJECT_PROPERTY_KEYS) {
    const propertyValue = getStaticObjectProperty(optionsValue, propertyName);
    if (propertyValue === undefined) {
      continue;
    }
    // The method decides what the algorithm properties do (sign, verify, …);
    // enc always encrypts and a hash never operates.
    const operation = descriptor.operation
      ? descriptor.operation
      : descriptor.role === "hash"
        ? undefined
        : methodOperation;
    recordCryptoAlgorithmsFromValue(
      algorithms,
      propertyValue,
      descriptor.role,
      operation,
      source,
      loc,
    );
  }
};

const normalizeCryptoLibraryName = (moduleName) => {
  return String(moduleName || "").trim();
};

const getDirectCallInfo = (callee) => {
  if (!callee) {
    return {};
  }
  if (callee.type === "Identifier") {
    return {
      calleeName: callee.name,
    };
  }
  if (
    (callee.type === "MemberExpression" ||
      callee.type === "OptionalMemberExpression") &&
    callee.object?.type === "Identifier"
  ) {
    return {
      methodName: getMemberExpressionPropertyName(callee.property),
      rootAlias: callee.object.name,
    };
  }
  return {};
};

// Member chains whose value is a WebCrypto holder: the whole `crypto` object
// of a global scope, or a `webcrypto` import binding.
const WEB_CRYPTO_HOLDER_CHAINS = new Set([
  "globalThis.crypto",
  "window.crypto",
  "self.crypto",
  "globalThis.crypto.subtle",
  "window.crypto.subtle",
  "self.crypto.subtle",
]);

// A member chain that starts at the node:crypto module (a live namespace
// alias, or a require of node:crypto in place) and continues with the given
// suffix: crypto.webcrypto.subtle, require('node:crypto').webcrypto.
const isNodeCryptoWebcryptoChain = (
  node,
  chain,
  suffix,
  cryptoModuleAliases,
  path,
  isLiveAliasFn,
) => {
  if (!chain) {
    return false;
  }
  const parts = chain.split(".");
  const suffixParts = suffix.split(".");
  const rest = parts.slice(1).join(".");
  if (rest !== suffix || parts.length !== suffixParts.length + 1) {
    return false;
  }
  if (cryptoModuleAliases.has(parts[0])) {
    return isLiveAliasFn ? isLiveAliasFn(parts[0], path) : true;
  }
  if (parts[0] !== "require") {
    return false;
  }
  let current = node;
  while (
    current &&
    (current.type === "MemberExpression" ||
      current.type === "OptionalMemberExpression")
  ) {
    current = current.object;
  }
  return (
    current?.type === "CallExpression" &&
    current.callee?.type === "Identifier" &&
    current.callee.name === "require" &&
    NODE_CRYPTO_MODULE_SOURCES.has(
      getLiteralStringValue(current.arguments?.[0]) || "",
    )
  );
};

const isWebCryptoHolder = (node, webcryptoAliases) => {
  const chain = getMemberChainString(node);
  if (!chain) {
    return false;
  }
  if (WEB_CRYPTO_HOLDER_CHAINS.has(chain)) {
    return true;
  }
  return webcryptoAliases.has(chain);
};

// File reads whose value is key material.
const KEY_FILE_READ_PATTERN = /(?:^|\.)(?:readFile|readFileSync)$/;
// Depth and node bounds of the in-file key following.
const MAX_KEY_RESOLUTION_DEPTH = 12;
const MAX_FUNCTION_RETURNS = 8;
// The key origins kept for one binding; generated code that assigns the
// same name thousands of times would otherwise link every use to every site.
const MAX_KEY_DESCRIPTORS_PER_BINDING = 16;

/**
 * The origins a key argument was read from: a file read, an environment
 * read, or a literal. Both sides of a fallback (`process.env.K || "dev"`)
 * count, and a string built from literal parts is a literal origin, since a
 * partly hard-coded secret is still hard-coded. No value is ever kept, only
 * the place. Bounded like the other expression walks.
 *
 * @param {Object} argumentNode The key argument expression
 * @param {Function} resolvePath Resolver of the fixed string a file path argument holds
 * @param {Set<string>} environmentNames Variables assigned from the environment
 * @returns {Object[]} `{ kind, line, column, path?, envVar? }` descriptors
 */
const resolveKeyOriginDescriptors = (
  argumentNode,
  resolvePath,
  environmentNames,
) => {
  const origins = [];
  if (!argumentNode || typeof argumentNode.type !== "string") {
    return origins;
  }
  const at = (kind, node, extra = {}) =>
    origins.push({
      kind,
      line: node.loc?.start?.line,
      column: node.loc?.start?.column,
      ...extra,
    });
  const pending = [argumentNode];
  let visited = 0;
  while (pending.length && visited < MAX_KEY_RESOLUTION_DEPTH) {
    const node = pending.shift();
    visited++;
    if (!node || typeof node.type !== "string") {
      continue;
    }
    switch (node.type) {
      case "StringLiteral":
        at("literal", node);
        break;
      case "TemplateLiteral":
        if (
          !(node.expressions || []).length ||
          (node.quasis || []).some((quasi) => quasi.value?.raw)
        ) {
          at("literal", node);
        }
        pending.push(...(node.expressions || []));
        break;
      case "BinaryExpression":
        if (node.operator === "+") {
          pending.push(node.left, node.right);
        }
        break;
      case "LogicalExpression":
        pending.push(node.left, node.right);
        break;
      case "ConditionalExpression":
        pending.push(node.consequent, node.alternate);
        break;
      case "ParenthesizedExpression":
      case "TSAsExpression":
      case "TSSatisfiesExpression":
      case "TSNonNullExpression":
      case "AwaitExpression":
        pending.push(node.expression ?? node.argument);
        break;
      case "ObjectExpression":
        // createPrivateKey({ key, passphrase }), importJWK({ kty, k })
        for (const property of node.properties || []) {
          if (
            property.type === "ObjectProperty" &&
            ["key", "k", "d"].includes(
              getMemberExpressionPropertyName(property.key),
            )
          ) {
            pending.push(property.value);
          }
        }
        break;
      case "NewExpression":
      case "CallExpression": {
        const chain = getMemberChainString(node.callee);
        if (
          chain === "Buffer.from" ||
          chain.endsWith(".encode") ||
          chain === "encode"
        ) {
          pending.push(node.arguments?.[0]);
          break;
        }
        if (KEY_FILE_READ_PATTERN.test(chain)) {
          const pathValue = resolvePath(node.arguments?.[0]);
          at(
            "file",
            node,
            typeof pathValue === "string" && pathValue.trim()
              ? { path: pathValue }
              : {},
          );
        }
        break;
      }
      case "MemberExpression":
      case "OptionalMemberExpression": {
        const chain = getMemberChainString(node);
        if (isEnvironmentChain(chain)) {
          const envVar = chain.split(".").pop();
          at("environment", node, envVar && envVar !== "env" ? { envVar } : {});
          break;
        }
        pending.push(node.object);
        if (node.computed) {
          pending.push(node.property);
        }
        break;
      }
      case "Identifier":
        if (node !== argumentNode && environmentNames.has(node.name)) {
          at("environment", node);
        }
        break;
      default:
        break;
    }
  }
  if (!origins.length && argumentNode.type === "Identifier") {
    if (environmentNames.has(argumentNode.name)) {
      at("environment", argumentNode);
    }
  }
  return origins;
};

/**
 * Key references `{ site, part }`, each once, in site order.
 *
 * @param {Object[]} refs Key references
 * @returns {Object[]} Unique references
 */
const uniqueKeyRefs = (refs) => {
  const unique = new Map();
  for (const ref of refs) {
    const key = `${ref.site}|${ref.part ?? ""}`;
    if (!unique.has(key)) {
      unique.set(key, {
        site: ref.site,
        ...(ref.part ? { part: ref.part } : {}),
      });
    }
  }
  return [...unique.values()].sort(
    (left, right) =>
      left.site - right.site ||
      compareCodeUnits(left.part ?? "", right.part ?? ""),
  );
};

/**
 * Origins in a stable order, each place once.
 *
 * @param {Object[]} origins Origin descriptors
 * @returns {Object[]} Unique origins sorted by place
 */
const dedupeOrigins = (origins) => {
  const unique = new Map();
  for (const origin of origins) {
    const key = [
      origin.kind,
      origin.line,
      origin.column,
      origin.path,
      origin.envVar,
    ].join("|");
    if (!unique.has(key)) {
      unique.set(key, origin);
    }
  }
  return [...unique.values()].sort(
    (left, right) =>
      (left.line ?? 0) - (right.line ?? 0) ||
      (left.column ?? 0) - (right.column ?? 0) ||
      compareCodeUnits(left.kind, right.kind),
  );
};

// Symmetric algorithms, in WebCrypto and JOSE spelling: their keys are
// secret keys. Every other algorithm a key is generated for yields a
// public/private pair.
const SYMMETRIC_KEY_ALGORITHM_PATTERN =
  /^AES|^HMAC$|^ChaCha20-Poly1305|^HS\d|^A\d+(KW|GCM|GCMKW|CBC-HS\d+)$|^dir$|^PBES2/i;

/**
 * The key material types a generate or import call states, from the format it
 * names (importKey) or the algorithm it generates.
 *
 * @param {string} algorithmName Raw algorithm name (WebCrypto or JOSE spelling)
 * @param {string|undefined} format importKey format (`pkcs8`, `spki`, `jwk`, `raw`, `raw-public`, …)
 * @param {boolean} [generated] The call generates the key rather than loading it
 * @returns {string[]} material types, never empty
 */
const keyMaterialTypesForAlgorithm = (algorithmName, format, generated) => {
  const isSymmetric = SYMMETRIC_KEY_ALGORITHM_PATTERN.test(algorithmName || "");
  if (generated) {
    return isSymmetric ? ["secret-key"] : ["private-key", "public-key"];
  }
  switch (String(format || "").toLowerCase()) {
    case "pkcs8":
    case "raw-private":
    case "raw-seed":
      return ["private-key"];
    case "spki":
    case "x509":
    case "raw-public":
      return ["public-key"];
    case "raw-secret":
      return ["secret-key"];
    case "raw":
      // A raw import is the secret of a symmetric algorithm and the public
      // key of an asymmetric one (EC point, Ed25519, X25519).
      return [isSymmetric ? "secret-key" : "public-key"];
    default:
      break;
  }
  // A JWK, or a format the source does not state, holds a secret key for a
  // symmetric algorithm and either half of a pair otherwise.
  return [isSymmetric ? "secret-key" : "key"];
};

/**
 * Walk a call chain built of CallExpression and MemberExpression nodes and
 * return the first call whose method is one of the given names, with the
 * whole chain string. `createSign('sha256').update(d).sign(key)` is found
 * through its `sign` step.
 *
 * @param {Object} node The outermost node
 * @param {Set<string>} methodNames The method names to look for
 * @returns {{node: Object, methodName: string, chain: string}|undefined} The innermost match
 */
const findChainCall = (node, methodNames) => {
  let current = node;
  let depth = 0;
  while (current && depth < MAX_KEY_RESOLUTION_DEPTH) {
    depth++;
    if (
      current.type === "MemberExpression" ||
      current.type === "OptionalMemberExpression"
    ) {
      const methodName = getMemberExpressionPropertyName(current.property);
      if (methodName && methodNames.has(methodName)) {
        return {
          node: current,
          methodName,
          chain: getMemberChainString(current),
        };
      }
      current = current.object;
      continue;
    }
    if (current.type === "CallExpression" || current.type === "NewExpression") {
      current = current.callee;
      continue;
    }
    return undefined;
  }
  return undefined;
};

// Walk a call chain for the innermost call whose method is one of the given
// names: the `createSign` call of a `createSign(d).update(x).sign(k)` chain.
const findChainFactory = (node, methodNames) => {
  let current = node;
  let depth = 0;
  while (current && depth < MAX_KEY_RESOLUTION_DEPTH) {
    depth++;
    if (
      current.type === "MemberExpression" ||
      current.type === "OptionalMemberExpression"
    ) {
      current = current.object;
      continue;
    }
    if (current.type === "CallExpression" || current.type === "NewExpression") {
      const methodName = getMemberExpressionPropertyName(
        current.callee?.property,
      );
      if (methodName && methodNames.includes(methodName)) {
        return { node: current, methodName };
      }
      current = current.callee;
      continue;
    }
    return undefined;
  }
  return undefined;
};

const JWT_METHOD_OPERATIONS = new Map([
  ["sign", "sign"],
  ["verify", "verify"],
  ["encrypt", "encrypt"],
  ["decrypt", "decrypt"],
]);

// importKey formats, in the spelling the schema's format field uses.
const KEY_FORMATS = new Map([
  ["pkcs8", "PKCS8"],
  ["spki", "SPKI"],
  ["jwk", "JWK"],
]);

// Trailing chain steps whose first argument is key material:
// createSign(d).update(x).sign(privateKey).
const CHAINED_KEY_STEP_NAMES = new Set(["sign", "verify"]);

// The WebCrypto calls that act on a CryptoKey, and the argument that holds it.
// How the call wrote the algorithm name, for the provenance property
// (issue 4930): a literal or a no-substitution template is `literal`, a
// name the resolver followed to a declaration is `constant`, the right
// side of `||` or `??` whose left side reads the environment is `default`
// (with the environment chain recorded), a ternary or a composed value is
// `conditional`. The runtime-rejected class is decided where the runtime's
// own acceptance is known (the PQ table in lib/inventory/cryptoIdentity.js).
const algorithmNameSourceOf = (node, resolvedValue, runtimeConfiguredNames) => {
  if (!node) {
    return undefined;
  }
  const envChain = nodeReadsEnvironment(node, runtimeConfiguredNames)
    ? environmentChainOf(node)
    : undefined;
  switch (node.type) {
    case "StringLiteral":
      return { nameSource: "literal" };
    case "TemplateLiteral":
      return envChain
        ? { nameSource: "default", nameSourceDetail: envChain }
        : { nameSource: "conditional" };
    case "LogicalExpression": {
      if (envChain && (node.operator === "||" || node.operator === "??")) {
        return { nameSource: "default", nameSourceDetail: envChain };
      }
      return { nameSource: "conditional" };
    }
    case "ConditionalExpression":
      return { nameSource: "conditional" };
    case "BinaryExpression":
      return { nameSource: "conditional" };
    case "Identifier":
    case "MemberExpression":
    case "OptionalMemberExpression": {
      if (envChain) {
        return { nameSource: "default", nameSourceDetail: envChain };
      }
      if (resolvedValue !== undefined) {
        return { nameSource: "constant" };
      }
      return undefined;
    }
    default:
      return undefined;
  }
};

// The first environment chain an expression reads, as text.
function environmentChainOf(node) {
  let queue = [node];
  const seen = new Set();
  while (queue.length) {
    const current = queue.shift();
    if (!current || typeof current.type !== "string" || seen.has(current)) {
      continue;
    }
    seen.add(current);
    const chain = getMemberChainString(current);
    for (const holder of ENVIRONMENT_MEMBER_CHAINS) {
      if (chain === holder || chain.startsWith(`${holder}.`)) {
        return chain;
      }
    }
    queue = [
      ...queue,
      current.left,
      current.right,
      current.consequent,
      current.alternate,
      current.argument,
      current.object,
      current.callee,
      current.test,
    ].filter(Boolean);
  }
  return undefined;
}

const WEB_CRYPTO_KEY_USE_ARGUMENTS = new Map([
  ["sign", [[1, "sign"]]],
  ["verify", [[1, "verify"]]],
  ["encrypt", [[1, "encrypt"]]],
  ["decrypt", [[1, "decrypt"]]],
  ["deriveBits", [[1, "keyderive"]]],
  [
    "wrapKey",
    [
      [1, "encrypt"],
      [2, "encrypt"],
    ],
  ],
  ["encapsulateBits", [[1, "encapsulate"]]],
  ["encapsulateKey", [[1, "encapsulate"]]],
  ["decapsulateBits", [[1, "decapsulate"]]],
  ["decapsulateKey", [[1, "decapsulate"]]],
]);

// The callback parameters of generateKeyPair that hold the pair halves.
const CALLBACK_KEY_PARTS = ["public", "private"];

// jose functions that load key material, with the format they state.
const IMPORT_JOSE_FUNCTIONS = new Set([
  "importPKCS8",
  "importSPKI",
  "importX509",
  "importJWK",
]);
const IMPORT_JOSE_FORMATS = new Map([
  ["importPKCS8", "PKCS8"],
  ["importSPKI", "SPKI"],
  ["importX509", "X509"],
  ["importJWK", "JWK"],
]);

/**
 * The operations a WebCrypto key usages array asks for, mapped onto the
 * cryptoFunctions enum; an unknown entry is ignored.
 *
 * @param {string|string[]} resolvedValue The resolved usages value
 * @returns {string[]|undefined} Operations, or undefined when none resolve
 */
const usageOperationsFromValue = (resolvedValue) => {
  const entries = Array.isArray(resolvedValue)
    ? resolvedValue
    : [resolvedValue];
  const operations = [];
  for (const entry of entries) {
    if (typeof entry !== "string") {
      continue;
    }
    const operation = WEB_CRYPTO_USAGE_OPERATIONS.get(entry);
    if (operation && !operations.includes(operation)) {
      operations.push(operation);
    }
  }
  return operations.length ? operations : undefined;
};

// Parentheses and TypeScript wrappers that do not change what an expression
// denotes.
const OPTION_EXPRESSION_WRAPPER_TYPES = new Set([
  "ParenthesizedExpression",
  "TSAsExpression",
  "TSSatisfiesExpression",
  "TSNonNullExpression",
  "TSTypeAssertion",
]);

const unwrapOptionExpression = (node) => {
  let current = node;
  for (let depth = 0; current && depth < 8; depth++) {
    if (!OPTION_EXPRESSION_WRAPPER_TYPES.has(current.type)) {
      return current;
    }
    current = current.expression;
  }
  return current;
};

// The RSA padding constants of node:crypto and their numeric values. The
// numbers are what Node.js exports, so a literal in the source matches them.
const RSA_PADDING_CONSTANTS = new Map([
  ["RSA_NO_PADDING", 3],
  ["RSA_PKCS1_PADDING", 1],
  ["RSA_PKCS1_OAEP_PADDING", 4],
  ["RSA_PKCS1_PSS_PADDING", 6],
]);
// What each padding value means to the calls that take it, in the enum the
// padding is recorded with. publicEncrypt and privateDecrypt default to OAEP
// and take OAEP, PKCS #1 v1.5 and raw; crypto.sign and crypto.verify take
// PKCS #1 v1.5 and PSS, and reject the other values.
const RSA_ENCRYPT_PADDING_BY_VALUE = new Map([
  [1, "pkcs1v15"],
  [3, "raw"],
  [4, "oaep"],
]);
const RSA_SIGN_CALL_PADDING_BY_VALUE = new Map([
  [1, "pkcs1v15"],
  [3, "raw"],
]);
const RSA_SIGN_PADDING_BY_VALUE = new Map([
  [1, "pkcs1v15"],
  [6, "pss"],
]);

// The key types crypto.generateKey accepts; both yield a secret key.
const SYMMETRIC_NODE_KEY_TYPES = new Set(["aes", "hmac"]);

// The parameters of a generated Diffie-Hellman pair: the group it names
// (`modp15`), or the length of the prime Node is asked to generate.
function diffieHellmanKeyParameters(keyType, options) {
  if (keyType.toLowerCase() !== "dh") {
    return {};
  }
  if (typeof options?.group === "string") {
    return { parameterSetIdentifier: options.group };
  }
  return typeof options?.primeLength === "number"
    ? { modulusLength: options.primeLength }
    : {};
}

// The keygen type spellings that produce an EC key: the `namedCurve` option
// is documented for EC keys only (Node.js crypto.generateKeyPairSync,
// `namedCurve`: "Name of the curve to use (EC)", with the supported
// asymmetric key types spelling the EC type `ec`), and Node rejects every
// other spelling of the family, so a key of any other type states no curve
// whatever the option holds (issue 5015).
const EC_NODE_KEY_TYPES = new Set(["ec"]);
const isEcKeyType = (typeValue) => EC_NODE_KEY_TYPES.has(String(typeValue));

/**
 * The material types of a Node.js generateKey call result: the aes and hmac
 * types make a secret key, anything else a private key.
 *
 * @param {string} typeValue Key type as written in the call
 * @returns {string[]} material types, never empty
 */
// The key size of an ECDH or DiffieHellman object: the prime length of a
// finite-field group created with one; a curve or a named group states none.
const agreementKeySize = (agreementObject) =>
  agreementObject.recordName === "DH" &&
  typeof agreementObject.algorithm?.modulusLength === "number"
    ? { size: agreementObject.algorithm.modulusLength }
    : {};

const keyMaterialTypesForGeneratedType = (typeValue) =>
  SYMMETRIC_NODE_KEY_TYPES.has(String(typeValue || "").toLowerCase())
    ? ["secret-key"]
    : ["private-key"];

/**
 * AST-scan JavaScript source for cryptographic algorithm and library usage,
 * detecting calls to Node.js `crypto`, WebCrypto, JWT/JOSE libraries, and
 * literal algorithm references. Files that use one of those libraries also
 * get their key material followed: the calls that make or load a key become
 * key sites, and the calls a tracked key flows into record the key's
 * algorithm.
 *
 * @param {string} source JavaScript source code to analyze.
 * @param {string} [contextDir] Directory relative specifiers resolve against,
 *   the analyzed file's own directory. A `require` or import of a relative
 *   `.json` file is read from here, so a setting a JSON file names is
 *   resolved like a constant (issue 5015). No value of the file is recorded,
 *   only the algorithm names the code reads from it.
 * @returns {{algorithms: Object[], libraries: string[], keys?: {sites: Object[], uses: Object[]}, keyExports?: Object[]}} Detected crypto algorithms, library names, and, for files with a crypto library or a `subtle` alias, the key sites and uses found.
 */
export function analyzeJsCryptoSource(
  source,
  contextDir = undefined,
  scanRoot = undefined,
  { filePath, projectImports } = {},
) {
  // The scanned tree the reads stay inside: the file's own directory when
  // no root is named, which keeps a caller that names no root working the
  // way it always has.
  const rootDir = scanRoot || contextDir;
  const algorithms = [];
  // The algorithm records a scheme-bearing RSA digest name made (`RSA-SHA256`
  // recorded as sha256WithRSAEncryption), kept with the call that named it so
  // the post-traversal pass can take them back when the key of the call
  // decides the scheme itself.
  const rsaSchemeRecordRanges = [];
  const libraries = new Set();
  const cryptoFunctionAliases = new Map();
  const cryptoModuleAliases = new Set();
  const jwtFunctionAliases = new Map();
  const jwtModuleAliases = new Set();
  const joseModuleAliases = new Set();
  const joseFunctionAliases = new Map();
  // Values bound inside a function are scoped to it: a parameter of the same
  // name in another function does not read them.
  const staticValueByName = new ScopedBindingValues((name, path) =>
    owningScopeOf(name, scopeChainOf(path)),
  );
  // A zero-argument function whose one return is a literal, to its literal:
  // the issue's `function kexName() { return "x25519"; }` form, which names
  // a key at the calls that read it (issue 5015). Anything the return does
  // not state as a literal stays out, so an unsound answer is never given.
  const staticFunctionReturns = new Map();
  // The JSON settings files a require or import of this file resolved, by
  // specifier, so a setting read from one resolves like a constant (issue
  // 5015). The read is capped and never throws: a file that cannot be read
  // or parsed leaves the names it holds unresolved, exactly as before.
  const jsonModuleValues = new Map();
  const jsonModuleValueOf = (spec) => {
    if (!contextDir || !spec?.startsWith(".") || !/\.json$/i.test(spec)) {
      return undefined;
    }
    if (jsonModuleValues.has(spec)) {
      return jsonModuleValues.get(spec);
    }
    let value;
    try {
      const settingsFile = resolve(contextDir, spec);
      // The file must sit inside the scanned tree once links resolve: a
      // settings path that leaves it, directly or through a link, reads
      // nothing (issue 5015).
      const fromRoot = relative(
        realpathSync(rootDir),
        realpathSync(settingsFile),
      );
      if (fromRoot && !fromRoot.startsWith("..") && !isAbsolute(fromRoot)) {
        const stats = statSync(settingsFile, { throwIfNoEntry: false });
        if (stats?.isFile() && stats.size <= MAX_JSON_SETTINGS_BYTES) {
          value = JSON.parse(readFileSync(settingsFile, "utf-8"));
        }
      }
    } catch {
      value = undefined;
    }
    jsonModuleValues.set(spec, value);
    return value;
  };
  // A project-local JavaScript module whose named exports are string
  // literals, by specifier, resolved the way the JSON settings modules
  // are (issue 5015). `export const NAME = "value"` counts, and so do the
  // CommonJS forms the module states at its top level in source order:
  // exports.NAME and module.exports.NAME set one name each, and a
  // module.exports object literal replaces the names read before it.
  // Anything else that touches exports or module.exports anywhere in the
  // file leaves no name the reader may answer, the file must sit inside
  // the scanned tree, and the read is capped.
  const localModuleExports = new Map();
  const localModuleExportsOf = (spec) => {
    if (!contextDir || !spec?.startsWith(".")) {
      return undefined;
    }
    if (localModuleExports.has(spec)) {
      return localModuleExports.get(spec);
    }
    let exportsValue;
    try {
      // The path must name a place inside the scanned tree before any file is
      // looked for, and again once the links of the file it names resolve: a
      // path that leaves the tree reads nothing (issue 5015).
      const root = realpathSync(rootDir);
      const requested = resolve(realpathSync(contextDir), spec);
      const insideRoot = (file) => {
        const fromRoot = relative(root, file);
        return !fromRoot.startsWith("..") && !isAbsolute(fromRoot);
      };
      if (!insideRoot(requested)) {
        localModuleExports.set(spec, undefined);
        return undefined;
      }
      // A require may leave the extension, or the index file, to Node.
      const moduleFile =
        [
          ...["", ".js", ".cjs", ".mjs", ".ts"].map((ext) => requested + ext),
          join(requested, "index.js"),
        ].find((file) => statSync(file, { throwIfNoEntry: false })?.isFile()) ??
        requested;
      if (!insideRoot(realpathSync(moduleFile))) {
        localModuleExports.set(spec, undefined);
        return undefined;
      }
      const stats = statSync(moduleFile, { throwIfNoEntry: false });
      if (stats?.isFile() && stats.size <= MAX_JSON_SETTINGS_BYTES) {
        const moduleAst = parse(
          readFileSync(moduleFile, "utf-8"),
          babelParserOptions,
        );
        // The module's exported string names are read the way Node exposes
        // them (issue 5015): the module's top-level statements apply in
        // source order, and anything else that touches exports or
        // module.exports anywhere in the file makes it export no readable
        // name. The ESM named exports and the CommonJS exports object are
        // different surfaces Node reads differently, so they are read into
        // separate maps and a replacement of the CommonJS object replaces
        // only the names that object held.
        const esmNames = {};
        let cjsNames = {};
        let replaced = false;
        let poisoned = false;
        // The reference nodes the allowed assignments read on their left
        // sides; every other reference to exports or module.exports
        // unsounds the module.
        const appliedNodes = new Set();
        for (const statement of (moduleAst.program ?? moduleAst)?.body || []) {
          // A `return` that fires at the module's top level (CommonJS allows
          // one, directly or guarded by a top-level conditional) makes every
          // statement after it conditional (issue 5015), so no name read
          // past it is sound. A return inside a function body is the
          // function's own and does not stop the module.
          if (topLevelReturnOf(statement)) {
            poisoned = true;
            break;
          }
          // `export const NAME = "value"`: the ESM form keeps resolving the
          // way it always has.
          if (statement?.type === "ExportNamedDeclaration") {
            const declaration = statement.declaration;
            if (
              declaration?.type === "VariableDeclaration" &&
              declaration.kind === "const"
            ) {
              for (const declarator of declaration.declarations || []) {
                if (
                  declarator.id?.type === "Identifier" &&
                  declarator.init?.type === "StringLiteral"
                ) {
                  esmNames[declarator.id.name] = declarator.init.value;
                }
              }
            }
            continue;
          }
          const assignment =
            statement?.type === "ExpressionStatement" &&
            statement.expression?.type === "AssignmentExpression"
              ? statement.expression
              : undefined;
          const left = assignment?.left;
          if (left?.type !== "MemberExpression") {
            continue;
          }
          const propertyName = staticExportKeyName(
            left.property,
            left.computed,
          );
          const objectNode = left.object;
          // `exports.NAME = "literal"` sets one name, but only while Node
          // still exports the object the exports alias points at: after a
          // replacement of module.exports the alias writes an object Node
          // no longer exports, and the write is ignored.
          if (
            objectNode?.type === "Identifier" &&
            objectNode.name === "exports"
          ) {
            appliedNodes.add(objectNode);
            if (
              propertyName &&
              propertyName !== "exports" &&
              assignment.operator === "=" &&
              assignment.right?.type === "StringLiteral"
            ) {
              if (!replaced) {
                cjsNames[propertyName] = assignment.right.value;
              }
            } else {
              poisoned = true;
            }
            continue;
          }
          // `module.exports = ...` replaces every name read before it, and
          // only an object literal whose every property is a static key
          // with a string-literal value keeps the module readable.
          if (
            objectNode?.type === "Identifier" &&
            objectNode.name === "module"
          ) {
            if (propertyName !== "exports") {
              // Another member of the module object (module.children)
              // never touches the exports.
              continue;
            }
            appliedNodes.add(left);
            if (
              assignment.operator === "=" &&
              assignment.right?.type === "ObjectExpression" &&
              (assignment.right.properties || []).every(
                (property) =>
                  property?.type === "ObjectProperty" &&
                  typeof staticExportKeyName(
                    property.key,
                    property.computed,
                  ) === "string" &&
                  property.value?.type === "StringLiteral",
              )
            ) {
              const replacement = {};
              for (const property of assignment.right.properties || []) {
                replacement[
                  staticExportKeyName(property.key, property.computed)
                ] = property.value.value;
              }
              cjsNames = replacement;
              replaced = true;
            } else {
              poisoned = true;
            }
            continue;
          }
          // `module.exports.NAME = "literal"` writes the object Node
          // exports now, before or after a replacement.
          if (
            objectNode?.type === "MemberExpression" &&
            objectNode.object?.type === "Identifier" &&
            objectNode.object.name === "module" &&
            staticExportKeyName(objectNode.property, objectNode.computed) ===
              "exports"
          ) {
            appliedNodes.add(objectNode);
            if (
              propertyName &&
              assignment.operator === "=" &&
              assignment.right?.type === "StringLiteral"
            ) {
              cjsNames[propertyName] = assignment.right.value;
            } else {
              poisoned = true;
            }
          }
        }
        // Anything else that touches exports or module.exports, anywhere in
        // the file: a use as a value (Object.assign(exports, ...), a call
        // that receives it, an alias), a delete, an update, a compound
        // operator, or one of the allowed assignments guarded by a
        // conditional or nested in a function. The module then exports no
        // readable name, the way the escape rule answers nothing for a
        // settings object another statement can change.
        if (!poisoned) {
          traverse(moduleAst, {
            noScope: true,
            Identifier: (identifierPath) => {
              const identifierNode = identifierPath.node;
              if (
                identifierNode.name === "exports" &&
                !appliedNodes.has(identifierNode) &&
                !isBindingDeclarationPosition(
                  identifierNode,
                  identifierPath.parent,
                )
              ) {
                poisoned = true;
                identifierPath.stop();
              }
            },
            "MemberExpression|OptionalMemberExpression": (memberPath) => {
              const memberNode = memberPath.node;
              if (
                !appliedNodes.has(memberNode) &&
                memberNode.object?.type === "Identifier" &&
                memberNode.object.name === "module" &&
                staticExportKeyName(
                  memberNode.property,
                  memberNode.computed,
                ) === "exports"
              ) {
                poisoned = true;
                memberPath.stop();
              }
            },
          });
        }
        exportsValue =
          !poisoned &&
          (Object.keys(esmNames).length || Object.keys(cjsNames).length)
            ? { ...esmNames, ...cjsNames }
            : undefined;
      }
    } catch {
      exportsValue = undefined;
    }
    localModuleExports.set(spec, exportsValue);
    return exportsValue;
  };
  const subtleAliases = new Set();
  const webcryptoAliases = new Set();
  // Variables assigned from the environment, and calls of named functions
  // whose parameter carries an algorithm name to a crypto call.
  const runtimeConfiguredNames = new Set();
  const parameterAlgorithmUses = [];
  // createHmac calls whose digest is no plain literal or constant: a call
  // that ends without a record is still an HMAC.
  const unreadHmacCalls = [];
  // A keygen call whose type or curve reads from a parameter of its
  // enclosing function (issue 5015); resolved once every call site of the
  // file is known.
  const parameterKeygenUses = [];
  const callSitesByFunction = new Map();
  // How the call at a path wrote a name. A name whose only assignment reads
  // the environment or picks between values is described by that assignment;
  // any other followed name is a constant.
  const nameSourceAt = (node, resolvedValue, path) => {
    let written = node;
    if (node?.type === "Identifier") {
      const chain = scopeChainOf(path);
      const seen = new Set();
      while (
        written?.type === "Identifier" &&
        !seen.has(written) &&
        seen.size < MAX_KEY_RESOLUTION_DEPTH
      ) {
        seen.add(written);
        const inits = bindingInitsOf(written.name, chain);
        written = inits.length === 1 ? unwrapTypeWrappers(inits[0]) : undefined;
      }
    }
    const isChoice =
      ["ConditionalExpression", "LogicalExpression"].includes(written?.type) ||
      (["TemplateLiteral", "BinaryExpression"].includes(written?.type) &&
        nodeReadsEnvironment(written, runtimeConfiguredNames));
    return algorithmNameSourceOf(
      isChoice ? written : node,
      resolvedValue,
      runtimeConfiguredNames,
    );
  };
  const environmentExtra = (node) =>
    nodeReadsEnvironment(node, runtimeConfiguredNames)
      ? { runtimeConfigurable: true }
      : {};
  const trackRuntimeConfiguredName = (name, valueNode) => {
    if (nodeReadsEnvironment(valueNode, runtimeConfiguredNames)) {
      runtimeConfiguredNames.add(name);
    } else {
      runtimeConfiguredNames.delete(name);
    }
  };
  const recordAlgorithmArgument = (
    path,
    resolveScopedValue,
    argumentNode,
    role,
    operation,
    source,
    loc,
    extra = {},
  ) => {
    const value = resolveScopedValue(argumentNode);
    if (value !== undefined) {
      recordCryptoAlgorithmsFromValue(
        algorithms,
        value,
        role,
        operation,
        source,
        loc,
        {
          ...extra,
          ...environmentExtra(argumentNode),
          // How this call wrote the name, for every crypto call and not
          // only key generation (#4968): a literal, a followed constant, an
          // environment default or a conditional, on the occurrence.
          ...(nameSourceAt(argumentNode, value, path) ?? {}),
        },
      );
      return;
    }
    if (argumentNode?.type === "Identifier") {
      const parameter = enclosingFunctionParameter(path, argumentNode.name);
      if (parameter) {
        parameterAlgorithmUses.push({
          ...parameter,
          role,
          operation,
          source,
          loc,
          scheme: extra.scheme,
        });
      }
    }
  };
  let ast;
  try {
    ast = parse(source, babelParserOptions);
  } catch {
    return { algorithms: [], libraries: [] };
  }
  // A member read of a resolved object is judged by the whole file (issue
  // 5015): the facts are collected before the walk, so a read the file
  // writes to, rebinds, or hands onward anywhere stays unresolved.
  const memberReadFacts = collectMemberReadFacts(ast.program ?? ast);
  const memberReadGuard = (memberNode) =>
    memberReadIsSound(memberNode, memberReadFacts);
  // What a read of a container of string literals yields (issue 5053). The
  // references are judged by the walk that collected the facts, which is
  // stricter than the member guard, so such a read does not consult it. An
  // index the file reassigns or updates holds no one value.
  memberReadGuard.containerRead = (memberNode, resolveIndex) =>
    readStringContainer(
      memberNode,
      (identifier) => {
        const container = memberReadFacts.containerRefs.get(identifier);
        return container?.unsafe ? undefined : container;
      },
      (indexNode) =>
        nodeReadsEnvironment(indexNode, memberReadFacts.reassignedNames)
          ? undefined
          : resolveIndex(indexNode),
    );
  // The strings the arguments of a call pick from a container at run time,
  // followed through the expressions that hand a value on unchanged and the
  // single initializer of a name.
  const computedNamesIn = (nodes, path, resolveScopedValue) => {
    const names = new Set();
    if (!memberReadFacts.hasContainers) {
      return names;
    }
    const seen = new Set();
    const pending = [...nodes];
    let chain;
    while (pending.length && seen.size < MAX_ENVIRONMENT_SCAN_NODES) {
      const node = unwrapTypeWrappers(pending.pop());
      if (!node || seen.has(node)) {
        continue;
      }
      seen.add(node);
      switch (node.type) {
        case "MemberExpression":
        case "OptionalMemberExpression": {
          const read = memberReadGuard.containerRead(node, resolveScopedValue);
          if (read?.chosen) {
            for (const value of read.values) {
              names.add(value.trim());
            }
          } else {
            pending.push(node.object);
          }
          break;
        }
        case "Identifier": {
          chain ??= scopeChainOf(path);
          const inits = bindingInitsOf(node.name, chain);
          if (inits.length === 1) {
            pending.push(inits[0]);
          }
          break;
        }
        case "CallExpression":
        case "OptionalCallExpression":
          pending.push(node.callee?.object);
          break;
        case "LogicalExpression":
          pending.push(node.left, node.right);
          break;
        case "ConditionalExpression":
          pending.push(node.consequent, node.alternate);
          break;
        case "ObjectExpression":
          for (const property of node.properties.slice(
            0,
            MAX_COMPUTED_MEMBER_VALUES,
          )) {
            pending.push(property.value ?? property.argument);
          }
          break;
        case "ArrayExpression":
          pending.push(...node.elements.slice(0, MAX_COMPUTED_MEMBER_VALUES));
          break;
        default:
          break;
      }
    }
    return names;
  };
  // Those strings by the position of the call that takes them; every record
  // made there for one of them states `computed-member`.
  const computedNamesByPosition = new Map();
  const noteComputedNames = (loc, names) => {
    if (!loc || !names.size) {
      return;
    }
    const position = `${loc.line}:${loc.column}`;
    const known = computedNamesByPosition.get(position);
    computedNamesByPosition.set(
      position,
      known ? new Set([...known, ...names]) : names,
    );
  };
  // The same-module helpers whose returned value a constant call reads: an
  // algorithm object a helper builds reaches the call site with the names it
  // carries. Collected before the walk, once per file.
  const helperBodies = collectStaticHelperBodies(ast.program ?? ast);
  const classFieldsByScope = collectClassConstructorFields(ast.program ?? ast);
  // The fields of the class a name refers to where it is read: the class
  // declared in the nearest scope that declares the name.
  const classFieldValues = {
    fieldsAt: (className, path) =>
      classFieldsByScope
        .get(scopeDeclaringName(className, scopeChainOf(path)))
        ?.get(className),
  };
  const staticHelperReturns = {
    has: (name) => helperBodies.has(name),
    get: (name) => helperBodies.get(name),
    // The program-level binding is the one a call site reads when no
    // enclosing scope declares the name again.
    visibleAt: (name, path) =>
      scopeDeclaringName(name, scopeChainOf(path)) === programScope(),
  };
  // A literal position may follow a binding's name only when the binding is
  // written once and its value is a primitive: such a name holds no object
  // a second path could reach into and cannot be rebound, while any other
  // name may have its object written through a path the literal never
  // consults.
  const isPrimitiveResolvedValue = (value) =>
    ["boolean", "number", "string"].includes(typeof value) || value === null;
  const followableBindingName = (name) => {
    if (memberReadFacts.bindingWriteCounts.get(name) !== 1) {
      return false;
    }
    const value = staticValueByName.get(name);
    return (
      value !== undefined &&
      hasOnlyResolvedValues(value, isPrimitiveResolvedValue)
    );
  };
  // The JOSE labels the enclosing switch cases or comparisons fix for a
  // path: inside `case "HS256":` the label is the value the branch runs
  // with, so an algorithm object the branch builds is the algorithm that
  // label selects.
  const joseLabelsInScope = (path) => {
    const scopedValues = getScopedStaticValueByName(
      path,
      staticValueByName,
      getLiteralStringValue,
      getMemberExpressionPropertyName,
      memberReadGuard,
    );
    const labels = [];
    for (const value of scopedValues.narrowedValueByName.values()) {
      for (const entry of toResolvedValueArray(value)) {
        if (typeof entry === "string" && JOSE_LABELS.has(entry)) {
          labels.push(entry);
        }
      }
    }
    return [...new Set(labels)];
  };
  // One JOSE table entry. The label travels as a joseLabel record whose
  // mapping in data/jose-algorithms.json carries the sizes and companions,
  // and the algorithm objects the entry states under `subtle`, `signing`
  // and `resolve` travel as their own records with the parameters they
  // name. An entry whose value names no algorithm object (a string, a
  // boolean, or anything this file cannot resolve to one) records nothing:
  // the label alone states no algorithm, so a label-shaped key without a
  // WebCrypto shape beside it stays out of the inventory.
  const recordJoseTableEntry = (keyName, resolvedValue, loc) => {
    const parts = [];
    for (const partName of ["subtle", "signing", "resolve"]) {
      const part = getStaticObjectProperty(resolvedValue, partName);
      if (part !== undefined) {
        parts.push({ name: partName, value: part });
      }
    }
    // The label is recorded only where an object the entry builds names an
    // algorithm of the label's family: an object named for something else
    // is configuration the label does not select.
    const agreedParts = joseEntryPartValues(keyName, parts);
    if (!agreedParts) {
      return;
    }
    recordCryptoAlgorithm(
      algorithms,
      keyName,
      "algorithm",
      undefined,
      JOSE_TABLE_SOURCE,
      loc,
      { joseLabel: true },
    );
    if (JOSE_COMPOSITE_LABELS.has(keyName)) {
      return;
    }
    for (const part of agreedParts) {
      recordCryptoAlgorithmsFromValue(
        algorithms,
        part.value,
        "algorithm",
        undefined,
        `${JOSE_TABLE_SOURCE}:${part.name}`,
        loc,
      );
    }
  };
  // The labels a switch case fixes paired with the algorithm object the
  // case's body assigns: the object travels to the call below the switch,
  // and the label is the only record that names it exactly.
  const recordJoseSwitchLabels = (path, loc, resolvedValue) => {
    if (
      !resolvedValue ||
      Array.isArray(resolvedValue) ||
      typeof resolvedValue !== "object" ||
      typeof resolvedValue.name !== "string" ||
      !resolvedValue.name
    ) {
      return;
    }
    for (const label of joseLabelsInScope(path)) {
      if (!joseLabelAgreesWithName(label, resolvedValue.name)) {
        continue;
      }
      recordCryptoAlgorithm(
        algorithms,
        label,
        "algorithm",
        undefined,
        JOSE_LABEL_SOURCE,
        loc,
        { joseLabel: true },
      );
    }
  };
  // ---- Key material tracking ----
  // One site per call that makes or loads key material; uses are the calls a
  // tracked key flows into. Everything is file-local here; the one cross-file
  // step (a relative import of an exported key) resolves in
  // detectJsCryptoInventory once every file has been analyzed.
  const keySites = [];
  const keyUses = [];
  const keyExports = [];
  const pendingUses = [];
  const keySiteByNode = new Map();
  // Key bindings live per lexical scope: two functions that both declare
  // `keys` hold different key material, and a use resolves the innermost
  // declaration first. The chain always ends at the Program node.
  const keyBindings = new Map();
  const keyAgreementObjects = new Map();
  const returnsByFunction = new Map();
  const functionReturnDescriptors = new Map();
  const relativeImportBindings = new Map();
  // The expressions a binding was assigned from, by declaring scope and name,
  // for one step of origin following.
  const bindingInitNodes = new Map();
  // The names whose object is written after its declaration: the property
  // names a member assignment sets, or every property when a computed write
  // or Object.assign makes the written names unreadable.
  const optionMutations = new Map();
  const programScope = () => ast.program ?? ast;
  let scopeDeclarations;
  const declaredNamesOf = (scopeNode) => {
    scopeDeclarations ??= buildLexicalScopeIndex(programScope());
    return scopeDeclarations.get(scopeNode);
  };
  // The scope nodes from a path outwards, innermost first; always ends at the
  // Program node.
  const scopeChainOf = (path) => {
    const chain = [];
    for (let current = path; current; current = current.parentPath) {
      const nodeType = current.node?.type;
      if (nodeType === "Program") {
        chain.push(current.node);
        return chain;
      }
      if (isScopeNodeType(nodeType)) {
        chain.push(current.node);
      }
    }
    chain.push(programScope());
    return chain;
  };
  // The scope that declares a name as seen from a chain, or undefined for a
  // global or undeclared name.
  const scopeDeclaringName = (name, chain) => {
    if (!name) {
      return undefined;
    }
    for (const scopeNode of chain) {
      if (declaredNamesOf(scopeNode)?.has(name)) {
        return scopeNode;
      }
    }
    return undefined;
  };
  // The scope a binding of a name lives in: its declaration, else the program
  // for an implicit global.
  const owningScopeOf = (name, chain) =>
    scopeDeclaringName(name, chain) ?? programScope();
  // The scopes each library alias was declared in. A parameter or a local
  // declaration with the same name shadows the alias: `function f(jwt) {
  // jwt.sign(..) }` is not jsonwebtoken.
  const aliasScopes = new Map();
  const registerAlias = (collection, name, path, value) => {
    if (!name) {
      return;
    }
    if (collection instanceof Map) {
      collection.set(name, value);
    } else {
      collection.add(name);
    }
    const owner = owningScopeOf(name, scopeChainOf(path));
    const owners = aliasScopes.get(name) || new Set();
    owners.add(owner);
    aliasScopes.set(name, owners);
  };
  // The node:crypto function an argument of promisify names: an imported
  // function, or a property of the module or of a require of it.
  const promisifiedCryptoFunctionOf = (node, path) => {
    if (node?.type === "Identifier") {
      return isLiveAlias(node.name, path)
        ? cryptoFunctionAliases.get(node.name)
        : undefined;
    }
    if (node?.type !== "MemberExpression") {
      return undefined;
    }
    const holder = node.object;
    const isCryptoModule =
      (holder?.type === "Identifier" &&
        cryptoModuleAliases.has(holder.name) &&
        isLiveAlias(holder.name, path)) ||
      (holder?.callee?.name === "require" &&
        NODE_CRYPTO_MODULE_SOURCES.has(
          getLiteralStringValue(holder.arguments?.[0]) || "",
        ));
    return isCryptoModule
      ? getMemberExpressionPropertyName(node.property)
      : undefined;
  };
  // A name declared in the code that was never bound to a library: a local
  // `crypto` object is not the WebCrypto global.
  const isShadowedName = (name, path) => {
    const owner = scopeDeclaringName(name, scopeChainOf(path));
    return owner !== undefined && !aliasScopes.get(name)?.has(owner);
  };
  const isLiveAlias = (name, path) => {
    const owners = aliasScopes.get(name);
    return !owners || owners.has(owningScopeOf(name, scopeChainOf(path)));
  };
  // Whether a call goes to the node crypto module: `crypto.createSign(..)`
  // through a live module alias, or an imported function such as
  // `createSign(..)` or `KeyObject.from(..)`.
  const isNodeCryptoCall = (callNode, path) => {
    const info = getDirectCallInfo(callNode?.callee);
    const rootName =
      info.calleeName ?? getMemberChainString(callNode?.callee).split(".")[0];
    if (!rootName || !isLiveAlias(rootName, path)) {
      return false;
    }
    return (
      cryptoModuleAliases.has(rootName) || cryptoFunctionAliases.has(rootName)
    );
  };
  // The calls of a named function, keyed by the declaration the callee name
  // refers to, so two same-named functions in different scopes stay apart.
  const callSitesOf = (owner, name, create = false) => {
    let byName = callSitesByFunction.get(owner);
    if (!byName) {
      if (!create) {
        return [];
      }
      byName = new Map();
      callSitesByFunction.set(owner, byName);
    }
    let sites = byName.get(name);
    if (!sites) {
      sites = [];
      if (create) {
        byName.set(name, sites);
      }
    }
    return sites;
  };
  const callSitesOfParameter = ({ functionName, functionPath }) =>
    callSitesOf(
      owningScopeOf(functionName, scopeChainOf(functionPath.parentPath)),
      functionName,
    );
  const nameMapOf = (scopeNode, create = false) => {
    let nameMap = keyBindings.get(scopeNode);
    if (!nameMap && create) {
      nameMap = new Map();
      keyBindings.set(scopeNode, nameMap);
    }
    return nameMap;
  };
  const trackBindingInit = (name, valueNode, chain) => {
    if (!name || !valueNode) {
      return;
    }
    const owner = owningScopeOf(name, chain);
    let initsByName = bindingInitNodes.get(owner);
    if (!initsByName) {
      initsByName = new Map();
      bindingInitNodes.set(owner, initsByName);
    }
    const inits = initsByName.get(name) || [];
    if (!inits.includes(valueNode)) {
      inits.push(valueNode);
    }
    initsByName.set(name, inits);
  };
  const bindingInitsOf = (name, chain) =>
    bindingInitNodes.get(owningScopeOf(name, chain))?.get(name) || [];
  const trackOptionMutation = (name, propertyName, chain) => {
    if (!name) {
      return;
    }
    const owner = owningScopeOf(name, chain);
    let mutationsByName = optionMutations.get(owner);
    if (!mutationsByName) {
      mutationsByName = new Map();
      optionMutations.set(owner, mutationsByName);
    }
    const mutation = mutationsByName.get(name) || {
      all: false,
      names: new Set(),
    };
    if (propertyName) {
      mutation.names.add(propertyName);
    } else {
      mutation.all = true;
    }
    mutationsByName.set(name, mutation);
  };
  const optionMutationOf = (name, chain) =>
    optionMutations.get(owningScopeOf(name, chain))?.get(name);
  // The properties of the options object a call argument denotes: an object
  // literal, a name whose single assignment in its declaring scope is an
  // object literal, or a spread of either, with parentheses and TypeScript
  // wrappers unwrapped. The entries keep their source order, so a later
  // property overrides an earlier one, and the source order also decides
  // whether an unresolvable spread or relative import can still override a
  // property that is set explicitly. Everything else (a parameter, a call
  // result, a name assigned more than once) denotes no object here.
  const optionsObjectPropertiesOf = (argumentNode, scopeChain, depth = 0) => {
    if (!argumentNode || depth > MAX_KEY_RESOLUTION_DEPTH) {
      return undefined;
    }
    const unwrapped = unwrapOptionExpression(argumentNode);
    if (unwrapped?.type === "ObjectExpression") {
      const entries = [];
      let lastUnresolvedSpreadPosition = -1;
      let position = 0;
      for (const property of unwrapped.properties || []) {
        if (property.type === "ObjectProperty") {
          const propertyName = getMemberExpressionPropertyName(property.key);
          if (propertyName) {
            entries.push({
              name: propertyName,
              node: property.value,
              position,
            });
            position++;
          }
          continue;
        }
        if (property.type === "SpreadElement") {
          const spreadProperties = optionsObjectPropertiesOf(
            property.argument,
            scopeChain,
            depth + 1,
          );
          if (spreadProperties) {
            for (const entry of spreadProperties.entries) {
              entries.push({ ...entry, position });
              position++;
            }
          } else {
            // A spread the resolver cannot read may still decide every
            // property that follows it.
            lastUnresolvedSpreadPosition = position;
            position++;
          }
        }
      }
      return { entries, lastUnresolvedSpreadPosition };
    }
    if (unwrapped?.type === "Identifier" && scopeChain) {
      const inits = bindingInitsOf(unwrapped.name, scopeChain);
      const objectInits = inits
        .map((init) => optionsObjectPropertiesOf(init, scopeChain, depth + 1))
        .filter(Boolean);
      if (!objectInits.length) {
        return undefined;
      }
      const mutation = optionMutationOf(unwrapped.name, scopeChain);
      if (inits.length === 1 && !mutation?.all) {
        const [properties] = objectInits;
        return mutation?.names.size
          ? {
              ...properties,
              unknownNames: new Set([
                ...(properties.unknownNames || []),
                ...mutation.names,
              ]),
            }
          : properties;
      }
      // An object name assigned more than once, or written through a
      // computed member or Object.assign: every property is unknown, though
      // the key of the first assignment still names the key material.
      return {
        entries: objectInits[0].entries,
        lastUnresolvedSpreadPosition:
          objectInits[0].lastUnresolvedSpreadPosition,
        allUnknown: true,
      };
    }
    return undefined;
  };
  // One property of a resolved options object, with the three states the
  // callers must tell apart: absent (the object does not set it), resolved
  // (the property node is known) and unknown (the object sets it, but only
  // an unresolvable spread or import decides what it is).
  const optionPropertyStateOf = (optionsProperties, propertyName) => {
    if (!optionsProperties) {
      return { state: "absent" };
    }
    let entry;
    for (const candidate of optionsProperties.entries) {
      if (candidate.name === propertyName) {
        entry = candidate;
      }
    }
    if (
      optionsProperties.allUnknown ||
      optionsProperties.unknownNames?.has(propertyName)
    ) {
      return { state: "unknown", node: entry?.node };
    }
    if (entry) {
      if (optionsProperties.lastUnresolvedSpreadPosition > entry.position) {
        return { state: "unknown" };
      }
      return { state: "resolved", node: entry.node };
    }
    if (optionsProperties.lastUnresolvedSpreadPosition >= 0) {
      return { state: "unknown" };
    }
    return { state: "absent" };
  };
  // The padding value one `padding` property states: a constant chain
  // (`crypto.constants.RSA_PKCS1_PADDING`, reached through any import
  // shape), its number, or a name whose single assignment in the declaring
  // scope is either. Returns undefined when the value is set but cannot be
  // read, so the caller keeps present and absent apart.
  const rsaPaddingValueOf = (valueNode, scopeChain, depth = 0) => {
    if (!valueNode || depth > MAX_KEY_RESOLUTION_DEPTH) {
      return undefined;
    }
    const unwrapped = unwrapOptionExpression(valueNode);
    const numberValue = getStaticNumberValue(unwrapped);
    if (typeof numberValue === "number") {
      return [...RSA_PADDING_CONSTANTS.values()].includes(numberValue)
        ? numberValue
        : undefined;
    }
    const chainString = getMemberChainString(unwrapped);
    for (const [constantName, constantValue] of RSA_PADDING_CONSTANTS) {
      if (
        chainString === constantName ||
        chainString.endsWith(`.${constantName}`)
      ) {
        return constantValue;
      }
    }
    if (unwrapped?.type === "Identifier" && scopeChain) {
      const inits = bindingInitsOf(unwrapped.name, scopeChain);
      if (inits.length === 1) {
        return rsaPaddingValueOf(inits[0], scopeChain, depth + 1);
      }
    }
    return undefined;
  };
  // The `padding` option of a call, with the three states apart: absent (the
  // Node.js default applies), resolved (the constant or number it states),
  // unknown (present, but a parameter, a call result or an unresolved spread
  // or import decides it).
  const rsaPaddingDecisionOf = (optionsProperties, scopeChain) => {
    const paddingState = optionPropertyStateOf(optionsProperties, "padding");
    if (paddingState.state !== "resolved") {
      return paddingState;
    }
    const paddingValue = rsaPaddingValueOf(paddingState.node, scopeChain);
    return paddingValue === undefined
      ? { state: "unknown" }
      : { state: "resolved", value: paddingValue };
  };
  // The value nodes of a resolved options object as one plain object, for
  // the callers that read the object as a value.
  const optionsValueOf = (optionsProperties, resolveValue) => {
    if (!optionsProperties) {
      return undefined;
    }
    const objectValue = {};
    for (const entry of optionsProperties.entries) {
      const resolvedValue = resolveValue(entry.node);
      if (resolvedValue !== undefined) {
        objectValue[entry.name] = resolvedValue;
      }
    }
    return Object.keys(objectValue).length ? objectValue : undefined;
  };
  // The value of an algorithm or options argument: an object behind a name
  // or a spread resolves through its properties, any other node (a literal
  // string, a call) through the static resolver alone.
  const optionsOrValueOf = (argumentNode, scopeChain, resolveValue) => {
    const objectValue = optionsValueOf(
      optionsObjectPropertiesOf(argumentNode, scopeChain),
      resolveValue,
    );
    return objectValue ?? resolveValue(argumentNode);
  };
  const pathScope = (path) => {
    for (let current = path; current; current = current.parentPath) {
      const nodeType = current.node?.type;
      if (FUNCTION_NODE_TYPES.has(nodeType)) {
        return "call";
      }
      if (nodeType === "Program") {
        return "module";
      }
    }
    return "unknown";
  };
  // Bind a key descriptor to the declaration of a name as seen from a chain.
  // A binding assigned over and over keeps its first few origins, so the
  // output stays bounded on generated code.
  const bindKeyDescriptor = (name, descriptor, chain) => {
    if (!name || !chain?.length) {
      return;
    }
    const owner = owningScopeOf(name, chain);
    const holderScope = owner === programScope() ? "module" : "call";
    if (holderScope === "module" && descriptor.site !== undefined) {
      keySites[descriptor.site].scope = "module";
    }
    const nameMap = nameMapOf(owner, true);
    const descriptors = nameMap.get(name) || [];
    if (descriptors.length >= MAX_KEY_DESCRIPTORS_PER_BINDING) {
      return;
    }
    descriptors.push({ ...descriptor, holderScope });
    nameMap.set(name, descriptors);
  };
  const bindPatternKeys = (patternNode, descriptor, chain) => {
    if (!patternNode) {
      return;
    }
    if (patternNode.type === "Identifier") {
      bindKeyDescriptor(patternNode.name, descriptor, chain);
    } else if (patternNode.type === "ObjectPattern") {
      for (const property of patternNode.properties || []) {
        if (property.type !== "ObjectProperty") {
          continue;
        }
        const propertyName = getMemberExpressionPropertyName(property.key);
        if (propertyName !== "privateKey" && propertyName !== "publicKey") {
          continue;
        }
        // `{ publicKey: pub = null }` binds `pub`.
        const valueNode =
          property.value?.type === "AssignmentPattern"
            ? property.value.left
            : property.value;
        if (valueNode?.type === "Identifier") {
          bindKeyDescriptor(
            valueNode.name,
            {
              ...descriptor,
              part: propertyName === "publicKey" ? "public" : "private",
            },
            chain,
          );
        }
      }
    } else if (patternNode.type === "AssignmentPattern") {
      bindPatternKeys(patternNode.left, descriptor, chain);
    }
  };
  const bindCallbackParameters = (parentNode, siteIndex) => {
    const directInfo = getDirectCallInfo(parentNode.callee);
    const calleeName =
      directInfo.calleeName !== undefined
        ? cryptoFunctionAliases.get(directInfo.calleeName) ||
          directInfo.calleeName
        : directInfo.rootAlias !== undefined &&
            cryptoModuleAliases.has(directInfo.rootAlias)
          ? directInfo.methodName
          : undefined;
    if (calleeName !== "generateKeyPair") {
      return;
    }
    const callback = (parentNode.arguments || []).find((argument) =>
      FUNCTION_NODE_TYPES.has(argument?.type),
    );
    if (!callback) {
      return;
    }
    let partIndex = 0;
    for (const param of callback.params || []) {
      if (param?.type !== "Identifier") {
        continue;
      }
      if (param.name === "err") {
        continue;
      }
      const part = CALLBACK_KEY_PARTS[partIndex++];
      if (!part) {
        break;
      }
      bindKeyDescriptor(param.name, { site: siteIndex, part }, [callback]);
    }
  };
  // Bind the result of a key-site call to the names that hold it, following
  // member parts such as `.privateKey` on the way up.
  const bindKeyResult = (path, siteIndex) => {
    let current = path.parentPath;
    let part;
    while (current) {
      const node = current.node;
      if (!node) {
        return;
      }
      if (node.type === "VariableDeclarator") {
        bindPatternKeys(
          node.id,
          { site: siteIndex, part },
          scopeChainOf(current),
        );
        return;
      }
      if (node.type === "AssignmentExpression" && node.operator === "=") {
        bindPatternKeys(
          node.left,
          { site: siteIndex, part },
          scopeChainOf(current),
        );
        return;
      }
      if (
        node.type === "MemberExpression" ||
        node.type === "OptionalMemberExpression"
      ) {
        const propertyName = getMemberExpressionPropertyName(node.property);
        if (propertyName === "privateKey") {
          part = "private";
        } else if (propertyName === "publicKey") {
          part = "public";
        }
        current = current.parentPath;
        continue;
      }
      if (
        node.type === "AwaitExpression" ||
        node.type === "ParenthesizedExpression" ||
        node.type === "TSAsExpression" ||
        node.type === "TSSatisfiesExpression" ||
        node.type === "TSTypeAssertion" ||
        node.type === "TSNonNullExpression"
      ) {
        current = current.parentPath;
        continue;
      }
      if (node.type === "CallExpression") {
        bindCallbackParameters(node, siteIndex);
        return;
      }
      return;
    }
  };
  const createKeySite = (details) => {
    keySites.push(details);
    return keySites.length - 1;
  };
  const trackKeyAgreementObject = (
    path,
    kind,
    recordName,
    algorithm,
    sites,
  ) => {
    // const ecdh = crypto.createECDH('prime256v1'): the calls on the object
    // carry its key material and its algorithm.
    let current = path.parentPath;
    while (current) {
      const node = current.node;
      if (!node) {
        return;
      }
      if (
        node.type === "VariableDeclarator" &&
        node.id?.type === "Identifier"
      ) {
        const scopeNode = owningScopeOf(node.id.name, scopeChainOf(current));
        const nameMap = keyAgreementObjects.get(scopeNode) || new Map();
        nameMap.set(node.id.name, { kind, recordName, algorithm, sites });
        keyAgreementObjects.set(scopeNode, nameMap);
        return;
      }
      if (
        node.type === "AssignmentExpression" &&
        node.operator === "=" &&
        node.left?.type === "Identifier"
      ) {
        const ownerScope = owningScopeOf(node.left.name, scopeChainOf(current));
        const nameMap = keyAgreementObjects.get(ownerScope) || new Map();
        nameMap.set(node.left.name, { kind, recordName, algorithm, sites });
        keyAgreementObjects.set(ownerScope, nameMap);
        return;
      }
      // crypto.createECDH(curve).generateKeys(): the object has no name.
      if (
        node.type === "MemberExpression" &&
        getMemberExpressionPropertyName(node.property) === "generateKeys" &&
        current.parentPath?.node?.type === "CallExpression" &&
        current.parentPath.node.callee === node
      ) {
        recordAgreementKeyPair(
          current.parentPath,
          { kind, recordName, algorithm, sites },
          current.parentPath.node.loc?.start,
        );
        return;
      }
      if (
        node.type === "MemberExpression" ||
        node.type === "AwaitExpression" ||
        node.type === "ParenthesizedExpression"
      ) {
        current = current.parentPath;
        continue;
      }
      return;
    }
  };
  // The key pair a generateKeys call on an ECDH or DH object makes. A curve
  // that waits for the call sites of a parameter is filled in later through
  // the sites the object lists.
  const recordAgreementKeyPair = (path, agreementObject, loc) => {
    const siteIndex = createKeySite({
      source: `node:crypto.${agreementObject.kind}.generateKeys`,
      line: loc?.line,
      column: loc?.column,
      materialTypes: ["private-key", "public-key"],
      origins: [{ kind: "generated" }],
      scope: pathScope(path),
      ...agreementKeySize(agreementObject),
      algorithm: {
        name: agreementObject.recordName,
        ...agreementObject.algorithm,
      },
    });
    agreementObject.sites?.push(siteIndex);
    bindKeyResult(path, siteIndex);
  };
  const lookupKeyAgreementObject = (path, name) => {
    if (!name) {
      return undefined;
    }
    return keyAgreementObjects
      .get(owningScopeOf(name, scopeChainOf(path)))
      ?.get(name);
  };
  // Sign and Verify objects bound to names: the calls on the object carry
  // the digest the factory call named and the key the trailing step takes.
  // Shadowing and block scope resolve through the owning scope, and a name
  // reassigned to something else stops being a Sign or Verify object.
  const signObjectsByScope = new Map();
  const trackSignObject = (path, kind, factoryNode) => {
    let current = path.parentPath;
    while (current) {
      const node = current.node;
      if (!node) {
        return;
      }
      if (
        (node.type === "VariableDeclarator" &&
          node.id?.type === "Identifier") ||
        (node.type === "AssignmentExpression" &&
          node.operator === "=" &&
          node.left?.type === "Identifier")
      ) {
        const boundName =
          node.type === "VariableDeclarator" ? node.id.name : node.left.name;
        const scopeNode = owningScopeOf(boundName, scopeChainOf(current));
        const nameMap = signObjectsByScope.get(scopeNode) || new Map();
        nameMap.set(boundName, { kind, factoryNode });
        signObjectsByScope.set(scopeNode, nameMap);
        return;
      }
      if (
        node.type === "MemberExpression" ||
        node.type === "AwaitExpression" ||
        node.type === "ParenthesizedExpression"
      ) {
        current = current.parentPath;
        continue;
      }
      return;
    }
  };
  const lookupSignObject = (path, name) => {
    if (!name) {
      return undefined;
    }
    return signObjectsByScope
      .get(owningScopeOf(name, scopeChainOf(path)))
      ?.get(name);
  };
  // The trailing sign or verify step of a createSign or createVerify
  // factory, whether it ends the chain or runs on the object under a name.
  const recordSignFactoryStep = ({
    path: stepPath,
    loc: stepLoc,
    factoryNode,
    methodName,
    stepMethodName,
    resolveScopedValue: resolveValue,
    schemeRecordNode,
  }) => {
    const digestValue = resolveValue(factoryNode.arguments?.[0]);
    const digestString =
      typeof digestValue === "string" && digestValue.trim()
        ? digestValue.trim()
        : undefined;
    const schemeDigest =
      digestString && /^RSA-/i.test(digestString)
        ? canonicalDigestName(digestString)
        : undefined;
    // The key argument of the trailing step is an options object when the
    // argument denotes one, else the key itself.
    const keyArgumentNode = stepPath.node.arguments?.[0];
    const stepChain = scopeChainOf(stepPath);
    const keyOptionsProperties = optionsObjectPropertiesOf(
      keyArgumentNode,
      stepChain,
    );
    const keyNode = keyOptionsProperties
      ? optionPropertyStateOf(keyOptionsProperties, "key").node
      : keyArgumentNode;
    const paddingDecision = rsaPaddingDecisionOf(
      keyOptionsProperties,
      stepChain,
    );
    const usePadding =
      paddingDecision.state === "resolved"
        ? RSA_SIGN_PADDING_BY_VALUE.get(paddingDecision.value)
        : paddingDecision.state === "unknown"
          ? "unknown"
          : undefined;
    const operation = stepMethodName === "sign" ? "sign" : "verify";
    let pssRecordMarker;
    if (schemeDigest && usePadding === "pss") {
      // PSS padding with a name that states an RSA scheme is RSASSA-PSS with
      // the digest while the key is unknown; a tracked key decides instead.
      pssRecordMarker = {};
      const rangeStart = algorithms.length;
      recordCryptoAlgorithm(
        algorithms,
        "rsassa-pss",
        "algorithm",
        operation,
        `node:crypto.${methodName}`,
        stepLoc,
      );
      recordCryptoAlgorithm(
        algorithms,
        schemeDigest,
        "hash",
        undefined,
        `node:crypto.${methodName}:hash`,
        stepLoc,
      );
      rsaSchemeRecordRanges.push({
        node: pssRecordMarker,
        start: rangeStart,
        end: algorithms.length,
      });
    }
    recordPendingUse({
      path: stepPath,
      loc: stepLoc,
      operation,
      callName: `node:crypto.${methodName}`,
      algorithmName: undefined,
      hash: schemeDigest ?? digestString,
      keyNode,
      ...(usePadding ? { padding: usePadding } : {}),
      ...(schemeDigest && schemeRecordNode ? { schemeRecordNode } : {}),
      ...(pssRecordMarker ? { pssRecordMarker } : {}),
      resolveScopedValue: resolveValue,
      synthesizeSecret: false,
    });
  };
  const resolveParameterKeyDescriptors = (
    paramOf,
    callerChain,
    depth = 0,
    seen = new Set(),
  ) => {
    const resolved = [];
    for (const callSite of callSitesOfParameter(paramOf)) {
      const argumentNode = callSite.args[paramOf.index];
      if (!argumentNode || argumentNode.type === "SpreadElement") {
        continue;
      }
      resolved.push(
        ...resolveKeyDescriptors(
          argumentNode,
          callSite.scopeChain || callerChain,
          depth + 1,
          seen,
        ),
      );
    }
    return resolved;
  };
  const resolveKeyDescriptors = (
    node,
    scopeChain,
    depth = 0,
    seen = new Set(),
  ) => {
    if (
      !node ||
      typeof node.type !== "string" ||
      depth > MAX_KEY_RESOLUTION_DEPTH
    ) {
      return [];
    }
    if (seen.has(node)) {
      return [];
    }
    seen.add(node);
    const chain = scopeChain || [programScope()];
    switch (node.type) {
      case "AwaitExpression":
        return resolveKeyDescriptors(node.argument, chain, depth + 1, seen);
      case "ParenthesizedExpression":
      case "TSAsExpression":
      case "TSSatisfiesExpression":
      case "TSNonNullExpression":
      case "TSTypeAssertion":
        return resolveKeyDescriptors(node.expression, chain, depth + 1, seen);
      case "Identifier": {
        // Only the declaration the name refers to from here: a parameter or
        // a block-scoped name shadows an outer key binding.
        const owner = owningScopeOf(node.name, chain);
        const resolved = [...(nameMapOf(owner)?.get(node.name) || [])];
        if (!resolved.length && owner === programScope()) {
          const imported = relativeImportBindings.get(node.name);
          if (imported) {
            resolved.push({ import: imported });
          }
        }
        if (!resolved.length) {
          // A name whose single assignment in its declaring scope is an
          // object literal: the key sits in its key or privateKey property
          // (`const options = { key: privateKey }; sign(d, options)`).
          const inits = bindingInitsOf(node.name, chain);
          if (inits.length === 1) {
            resolved.push(
              ...resolveKeyDescriptors(inits[0], chain, depth + 1, seen),
            );
          }
        }
        return resolved;
      }
      case "MemberExpression":
      case "OptionalMemberExpression": {
        const propertyName = getMemberExpressionPropertyName(node.property);
        if (!propertyName) {
          return [];
        }
        const base = resolveKeyDescriptors(node.object, chain, depth + 1, seen);
        // A namespace import, a CommonJS module object, or the default
        // import of one: the property names an export.
        const importedNamespace = base.find(
          (descriptor) =>
            descriptor.import?.exportName === "*" ||
            descriptor.import?.exportName === "default",
        );
        if (importedNamespace) {
          return [
            {
              import: { ...importedNamespace.import, exportName: propertyName },
            },
          ];
        }
        if (
          propertyName === "privateKey" ||
          propertyName === "publicKey" ||
          propertyName === "key"
        ) {
          if (base.length) {
            return base.map((descriptor) => ({
              ...descriptor,
              part:
                propertyName === "publicKey"
                  ? "public"
                  : propertyName === "privateKey"
                    ? "private"
                    : descriptor.part,
            }));
          }
          // require('./keys').issuerKey
          if (
            node.object.type === "CallExpression" &&
            node.object.callee?.type === "Identifier" &&
            node.object.callee.name === "require"
          ) {
            const spec = getLiteralStringValue(node.object.arguments?.[0]);
            if (typeof spec === "string" && spec.startsWith(".")) {
              return [{ import: { spec, exportName: propertyName } }];
            }
          }
        }
        return [];
      }
      case "CallExpression":
      case "NewExpression": {
        const siteIndex = keySiteByNode.get(node);
        if (siteIndex !== undefined) {
          return [{ site: siteIndex }];
        }
        if (
          node.type === "CallExpression" &&
          node.callee?.type === "Identifier" &&
          functionReturnDescriptors.has(node.callee.name)
        ) {
          return functionReturnDescriptors.get(node.callee.name);
        }
        if (
          node.type === "CallExpression" &&
          node.callee?.type === "Identifier" &&
          node.callee.name === "require"
        ) {
          const spec = getLiteralStringValue(node.arguments?.[0]);
          if (typeof spec === "string" && spec.startsWith(".")) {
            return [{ import: { spec, exportName: "*" } }];
          }
        }
        return [];
      }
      case "ObjectExpression": {
        for (const property of node.properties || []) {
          if (property.type !== "ObjectProperty") {
            continue;
          }
          const propertyName = getMemberExpressionPropertyName(property.key);
          if (propertyName === "key" || propertyName === "privateKey") {
            return resolveKeyDescriptors(
              property.value,
              chain,
              depth + 1,
              seen,
            );
          }
        }
        return [];
      }
      default:
        return [];
    }
  };
  // The function whose parameter a name is, as seen from a path: only when
  // the parameter is the declaration the name refers to there.
  const parameterOf = (path, name) => {
    if (!name) {
      return undefined;
    }
    const owner = scopeDeclaringName(name, scopeChainOf(path));
    if (!owner || !FUNCTION_NODE_TYPES.has(owner.type)) {
      return undefined;
    }
    const parameter = enclosingFunctionParameter(path, name);
    return parameter?.functionPath.node === owner ? parameter : undefined;
  };
  // A call a key flows into, resolved once the whole file is read. A key that
  // is a parameter of the enclosing function is followed to its callers.
  const recordPendingUse = ({ path, ...use }) => {
    const paramOf =
      use.keyNode?.type === "Identifier"
        ? parameterOf(path, use.keyNode.name)
        : undefined;
    pendingUses.push({
      scopeChain: scopeChainOf(path),
      scope: pathScope(path),
      ...use,
      paramOf,
      parameterKey: Boolean(paramOf),
      line: use.loc?.line ?? use.line,
      column: use.loc?.column ?? use.column,
    });
  };
  // The origins of a key argument, following bindings one step so
  // `const pem = fs.readFileSync(p); createPrivateKey(pem)` reports the file.
  // A string a key expression is fixed to: a literal, or a name whose one
  // assignment in the declaring scope is one. A parameter or a reassigned
  // name has no fixed value.
  const resolveFixedString = (node, chain, depth = 0) => {
    if (!node || depth > 4) {
      return undefined;
    }
    if (node.type === "StringLiteral") {
      return node.value;
    }
    if (node.type === "TemplateLiteral" && !(node.expressions || []).length) {
      return node.quasis?.[0]?.value?.cooked;
    }
    if (node.type !== "Identifier") {
      return undefined;
    }
    const inits = bindingInitsOf(node.name, chain);
    return inits.length === 1
      ? resolveFixedString(inits[0], chain, depth + 1)
      : undefined;
  };
  // The origins of a key argument, following bindings one step so
  // `const pem = fs.readFileSync(p); createPrivateKey(pem)` reports the file.
  const resolveOriginForArgument = (argumentNode, chain) => {
    const scopeChain = chain || [programScope()];
    const resolvePath = (node) => resolveFixedString(node, scopeChain);
    const origins = [];
    // A name follows every assignment in its declaring scope, so both sides
    // of `const k = process.env.K || "dev-key"` are origins.
    const pending = [argumentNode];
    const seen = new Set();
    while (pending.length && seen.size < MAX_KEY_RESOLUTION_DEPTH) {
      const current = pending.shift();
      if (!current || seen.has(current)) {
        continue;
      }
      seen.add(current);
      const initNodes =
        current.type === "Identifier"
          ? bindingInitsOf(current.name, scopeChain)
          : [];
      if (initNodes.length) {
        pending.push(...initNodes);
        continue;
      }
      origins.push(
        ...resolveKeyOriginDescriptors(
          current,
          resolvePath,
          runtimeConfiguredNames,
        ),
      );
    }
    return dedupeOrigins(origins);
  };
  // The post-traversal passes: function returns, then uses, then exports.
  const resolveFunctionReturns = () => {
    for (const [functionName, trackedReturns] of returnsByFunction) {
      const returnNodes = trackedReturns.nodes || [];
      if (!returnNodes.length) {
        continue;
      }
      const resolvedSets = returnNodes.map((node) =>
        resolveKeyDescriptors(node, trackedReturns.scopeChain, 0, new Set()),
      );
      if (resolvedSets.some((set) => !set.length)) {
        continue;
      }
      const first = JSON.stringify(resolvedSets[0]);
      if (resolvedSets.some((set) => JSON.stringify(set) !== first)) {
        continue;
      }
      functionReturnDescriptors.set(functionName, resolvedSets[0]);
    }
  };
  const resolvePendingKeyUses = () => {
    for (const use of pendingUses) {
      if (!use.keyNode) {
        continue;
      }
      let descriptors = resolveKeyDescriptors(
        use.keyNode,
        use.scopeChain,
        0,
        new Set(),
      );
      if (!descriptors.length && use.paramOf) {
        // A key that reaches the call through a parameter: the callers in
        // this file decide what the parameter holds.
        descriptors = resolveParameterKeyDescriptors(
          use.paramOf,
          use.scopeChain,
          0,
          new Set(),
        );
      }
      // Tracked means the key resolves to a site whose type is known: only
      // then can the key decide the scheme over the digest name.
      use.resolvedTracked = descriptors.some(
        (descriptor) =>
          descriptor.site !== undefined &&
          Boolean(keySites[descriptor.site]?.algorithm?.name),
      );
      if (!descriptors.length && use.synthesizeSecret) {
        // A secret handed straight to a MAC or HMAC JWS: the literal, the
        // environment read or the parameter it came from becomes the origin of
        // a secret key at this call.
        const origins = use.parameterKey
          ? [
              {
                kind: "parameter",
                line: use.keyNode.loc?.start?.line,
                column: use.keyNode.loc?.start?.column,
              },
            ]
          : resolveOriginForArgument(use.keyNode, use.scopeChain);
        if (origins.length) {
          const siteIndex = createKeySite({
            source: use.callName,
            line: use.line,
            column: use.column,
            materialTypes: ["secret-key"],
            origins,
            scope: use.scope,
            algorithm: use.algorithmName
              ? {
                  name: use.algorithmName,
                  ...(use.scheme ? { scheme: use.scheme } : {}),
                }
              : undefined,
          });
          descriptors = [{ site: siteIndex }];
        }
      }
      if (!descriptors.length) {
        continue;
      }
      keyUses.push({
        line: use.line,
        column: use.column,
        operation: use.operation,
        callName: use.callName,
        ...(use.algorithmName ? { algorithmName: use.algorithmName } : {}),
        ...(use.scheme ? { scheme: use.scheme } : {}),
        ...(use.hash ? { hash: use.hash } : {}),
        ...(use.padding ? { padding: use.padding } : {}),
        refs: descriptors.map((descriptor) => ({
          ...(descriptor.site !== undefined ? { site: descriptor.site } : {}),
          ...(descriptor.import ? { import: descriptor.import } : {}),
          part: descriptor.part,
        })),
      });
    }
  };
  const resolveKeyExports = () => {
    const resolvedExports = [];
    const programChain = [programScope()];
    for (const keyExport of keyExports) {
      const descriptors = keyExport.binding
        ? nameMapOf(programScope())?.get(keyExport.binding) || []
        : resolveKeyDescriptors(keyExport.node, programChain, 0, new Set());
      const refs = uniqueKeyRefs(
        descriptors.filter((descriptor) => descriptor.site !== undefined),
      );
      if (refs.length) {
        resolvedExports.push({ name: keyExport.name, refs });
      }
    }
    return resolvedExports;
  };
  // jsonwebtoken: the key argument of sign/verify, with the secret a HS
  // algorithm implies.
  const recordJwtKeyUse = ({
    path,
    method,
    callNode,
    loc,
    resolveScopedValue,
    source,
    callerChain,
  }) => {
    const optionsIndex = 2;
    const optionsNode = callNode.arguments?.[optionsIndex];
    const optionsProperties = optionsObjectPropertiesOf(
      optionsNode,
      callerChain,
    );
    // An object literal behind a name resolves through its properties;
    // anything else (a conditional of candidates, a parameter) keeps the
    // static value resolution.
    const optionsValue =
      optionsValueOf(optionsProperties, resolveScopedValue) ??
      resolveScopedValue(optionsNode);
    let algorithmName;
    let synthesizeSecret = false;
    if (method === "sign") {
      if (typeof optionsValue?.algorithm === "string") {
        algorithmName = optionsValue.algorithm;
        synthesizeSecret = /^HS(256|384|512)$/.test(algorithmName);
      } else if (usesJwtDefaultAlgorithm(optionsNode, optionsProperties)) {
        algorithmName = "HS256";
        synthesizeSecret = true;
      }
    } else if (method === "verify") {
      const algorithmsValue = toResolvedValueArray(optionsValue?.algorithms);
      if (algorithmsValue.length) {
        algorithmName = algorithmsValue[0];
        synthesizeSecret =
          algorithmsValue.length === 1 &&
          /^HS(256|384|512)$/.test(algorithmName);
      } else if (typeof optionsValue?.algorithm === "string") {
        algorithmName = optionsValue.algorithm;
        synthesizeSecret = /^HS(256|384|512)$/.test(algorithmName);
      }
    }
    if (!algorithmName && !synthesizeSecret) {
      return;
    }
    recordPendingUse({
      path,
      loc,
      operation: method === "verify" ? "verify" : "sign",
      callName: `${source}.${method}`,
      algorithmName,
      hash: undefined,
      keyNode: callNode.arguments?.[1],
      resolveScopedValue,
      synthesizeSecret,
    });
  };
  // jsonwebtoken sign, verify and decode: the algorithm comes from the
  // options argument alone, never from the payload or the key.
  const recordJsonWebTokenCall = (
    path,
    method,
    callNode,
    loc,
    resolveScopedValue,
    callerChain,
  ) => {
    const optionsNode = callNode.arguments?.[2];
    const optionsProperties = optionsObjectPropertiesOf(
      optionsNode,
      callerChain,
    );
    if (
      method === "sign" &&
      usesJwtDefaultAlgorithm(optionsNode, optionsProperties)
    ) {
      recordCryptoAlgorithm(
        algorithms,
        "HS256",
        "algorithm",
        "sign",
        "jsonwebtoken.sign:default",
        loc,
      );
    }
    recordCryptoObjectPropertiesFromValue(
      algorithms,
      optionsValueOf(optionsProperties, resolveScopedValue) ??
        resolveScopedValue(optionsNode),
      `jsonwebtoken.${method}`,
      loc,
      JWT_METHOD_OPERATIONS.get(method),
    );
    recordJwtKeyUse({
      path,
      method,
      callNode,
      loc,
      resolveScopedValue,
      source: "jsonwebtoken",
      callerChain,
    });
  };
  // jose: the import, generation and verify functions, and the key argument
  // of the sign step of a SignJWT chain (handled with setProtectedHeader).
  const recordJoseFunctionUse = ({
    path,
    method,
    callNode,
    loc,
    resolveScopedValue,
    callerChain,
  }) => {
    const joseSource = `jose.${method}`;
    if (IMPORT_JOSE_FUNCTIONS.has(method)) {
      const algorithmValue = resolveScopedValue(callNode.arguments?.[1]);
      if (typeof algorithmValue === "string" && algorithmValue.trim()) {
        recordCryptoAlgorithm(
          algorithms,
          algorithmValue,
          "key-type",
          undefined,
          joseSource,
          loc,
        );
      }
      const format = IMPORT_JOSE_FORMATS.get(method);
      const siteIndex = createKeySite({
        source: joseSource,
        line: loc?.line,
        column: loc?.column,
        materialTypes: keyMaterialTypesForAlgorithm(algorithmValue, format),
        origins: resolveOriginForArgument(
          callNode.arguments?.[0],
          scopeChainOf(path),
        ),
        scope: pathScope(path),
        format,
        algorithm:
          typeof algorithmValue === "string" && algorithmValue.trim()
            ? { name: algorithmValue }
            : undefined,
      });
      keySiteByNode.set(callNode, siteIndex);
      bindKeyResult(path, siteIndex);
      return;
    }
    if (method === "generateKeyPair" || method === "generateSecret") {
      const algorithmValue = resolveScopedValue(callNode.arguments?.[0]);
      if (typeof algorithmValue === "string" && algorithmValue.trim()) {
        recordCryptoAlgorithm(
          algorithms,
          algorithmValue,
          "key-type",
          "keygen",
          joseSource,
          loc,
        );
      }
      const materialTypes =
        method === "generateSecret"
          ? ["secret-key"]
          : keyMaterialTypesForAlgorithm(algorithmValue, undefined, true);
      const siteIndex = createKeySite({
        source: joseSource,
        line: loc?.line,
        column: loc?.column,
        materialTypes,
        origins: [{ kind: "generated" }],
        scope: pathScope(path),
        algorithm:
          typeof algorithmValue === "string" && algorithmValue.trim()
            ? { name: algorithmValue }
            : undefined,
      });
      keySiteByNode.set(callNode, siteIndex);
      bindKeyResult(path, siteIndex);
      return;
    }
    if (
      method === "jwtVerify" ||
      method === "compactVerify" ||
      method === "jwtDecrypt"
    ) {
      const optionsValue =
        optionsValueOf(
          optionsObjectPropertiesOf(callNode.arguments?.[2], callerChain),
          resolveScopedValue,
        ) ?? resolveScopedValue(callNode.arguments?.[2]);
      // A one-name allow-list resolves to the scalar; both shapes name the
      // schemes the verification accepts.
      const algorithmsValue = toResolvedValueArray(optionsValue?.algorithms);
      if (algorithmsValue.length) {
        // The allow-list names every scheme the verification accepts.
        recordCryptoAlgorithmsFromValue(
          algorithms,
          algorithmsValue,
          "algorithm",
          method === "jwtDecrypt" ? "decrypt" : "verify",
          joseSource,
          loc,
        );
      }
      if (
        algorithmsValue.length === 1 &&
        /^HS(256|384|512)$/.test(algorithmsValue[0])
      ) {
        recordPendingUse({
          path,
          loc,
          operation: "verify",
          callName: joseSource,
          algorithmName: algorithmsValue[0],
          hash: undefined,
          keyNode: callNode.arguments?.[1],
          resolveScopedValue,
          synthesizeSecret: true,
        });
        return;
      }
      recordPendingUse({
        path,
        loc,
        operation: method === "jwtDecrypt" ? "decrypt" : "verify",
        callName: joseSource,
        algorithmName: undefined,
        hash: undefined,
        keyNode: callNode.arguments?.[1],
        resolveScopedValue,
        synthesizeSecret: false,
      });
    }
  };
  // WebCrypto calls that make or load a CryptoKey.
  const recordWebCryptoKeyMaterialSite = ({
    path,
    callNode,
    loc,
    source,
    algorithmValue,
    format,
    origins,
    origin,
  }) => {
    const algorithmName =
      algorithmValue && typeof algorithmValue === "object"
        ? algorithmValue.name
        : undefined;
    if (!algorithmName) {
      return;
    }
    const keyLength =
      typeof algorithmValue?.length === "number"
        ? algorithmValue.length
        : undefined;
    // A symmetric key states its length when generated, derived or
    // unwrapped; an RSA key its modulus length when generated. Other
    // asymmetric keys (EC, EdDSA, ML-*) state no size.
    const isSymmetric = SYMMETRIC_KEY_ALGORITHM_PATTERN.test(algorithmName);
    const size =
      isSymmetric &&
      ["generated", "derived", "unwrapped"].includes(origin) &&
      typeof keyLength === "number"
        ? keyLength
        : origin === "generated" &&
            /^RSA/i.test(algorithmName) &&
            typeof algorithmValue?.modulusLength === "number"
          ? algorithmValue.modulusLength
          : undefined;
    const siteIndex = createKeySite({
      source,
      line: loc?.line,
      column: loc?.column,
      materialTypes: keyMaterialTypesForAlgorithm(
        algorithmName,
        format,
        origin === "generated",
      ),
      origins: origin ? [{ kind: origin }] : origins,
      scope: pathScope(path),
      format,
      ...(size !== undefined ? { size } : {}),
      algorithm: {
        name: algorithmName,
        ...(typeof keyLength === "number" ? { keyLength } : {}),
        hash:
          typeof algorithmValue?.hash === "string"
            ? algorithmValue.hash
            : undefined,
        namedCurve:
          typeof algorithmValue?.namedCurve === "string"
            ? algorithmValue.namedCurve
            : undefined,
        modulusLength:
          typeof algorithmValue?.modulusLength === "number"
            ? algorithmValue.modulusLength
            : undefined,
      },
    });
    keySiteByNode.set(callNode, siteIndex);
    bindKeyResult(path, siteIndex);
  };
  // new jose.SignJWT(payload).setProtectedHeader({ alg }).sign(key): the
  // chained step and its algorithm, read from the header the chain sets.
  // Whether a builder chain starts at a jose class:
  // `new jose.SignJWT(..)` or `new CompactEncrypt(..)` imported from jose.
  const isJoseChain = (callNode, path) => {
    let current = callNode;
    for (let depth = 0; current && depth < MAX_KEY_RESOLUTION_DEPTH; depth++) {
      if (current.type === "NewExpression") {
        const info = getDirectCallInfo(current.callee);
        const rootName = info.calleeName ?? info.rootAlias;
        return Boolean(
          rootName &&
            isLiveAlias(rootName, path) &&
            (joseModuleAliases.has(rootName) ||
              joseFunctionAliases.has(rootName)),
        );
      }
      current =
        current.type === "CallExpression" ? current.callee?.object : undefined;
    }
    return false;
  };
  // ---- Library calls (data/js-crypto-libraries.json) ----
  // The names bound to a library or one of its members, by declaring scope.
  const libraryAliases = new Map();
  const libraryRootRef = (specifier) => {
    const module = jsCryptoModuleOf(specifier);
    if (!module) {
      return undefined;
    }
    libraries.add(module.package);
    return { module, path: module.prefix };
  };
  const libraryRefOf = (node, path, depth = 0) => {
    const target = unwrapTypeWrappers(node);
    if (!target || depth > MAX_KEY_RESOLUTION_DEPTH) {
      return undefined;
    }
    switch (target.type) {
      case "Identifier": {
        const byOwner = libraryAliases.get(target.name);
        return byOwner?.get(owningScopeOf(target.name, scopeChainOf(path)));
      }
      case "AwaitExpression":
        return libraryRefOf(target.argument, path, depth + 1);
      case "MemberExpression":
      case "OptionalMemberExpression": {
        const object = libraryRefOf(target.object, path, depth + 1);
        const name = target.computed
          ? getLiteralStringValue(target.property)
          : target.property?.name;
        return object && name ? libraryMemberRef(object, name) : undefined;
      }
      case "ImportExpression":
        return libraryRootRef(getLiteralStringValue(target.source));
      case "CallExpression":
      case "OptionalCallExpression": {
        if (
          target.callee?.type === "Import" ||
          (target.callee?.type === "Identifier" &&
            target.callee.name === "require")
        ) {
          return libraryRootRef(getLiteralStringValue(target.arguments?.[0]));
        }
        const callee = libraryRefOf(target.callee, path, depth + 1);
        return callee
          ? { module: callee.module, path: `${callee.path}()` }
          : undefined;
      }
      default:
        return undefined;
    }
  };
  const bindLibraryPattern = (patternNode, ref, path) => {
    const target =
      patternNode?.type === "AssignmentPattern"
        ? patternNode.left
        : patternNode;
    if (!ref || !target) {
      return;
    }
    if (target.type === "ObjectPattern") {
      for (const property of target.properties || []) {
        const name = property.computed
          ? undefined
          : getMemberExpressionPropertyName(property.key);
        if (property.type === "ObjectProperty" && name) {
          bindLibraryPattern(property.value, libraryMemberRef(ref, name), path);
        }
      }
    } else if (target.type === "Identifier" && libraryRefLeadsToRow(ref)) {
      const byOwner = libraryAliases.get(target.name) || new Map();
      byOwner.set(owningScopeOf(target.name, scopeChainOf(path)), ref);
      registerAlias(libraryAliases, target.name, path, byOwner);
    }
  };
  // const h = require("bcrypt").hash; const h = promisify(bcrypt.hash).
  const bindLibraryValue = (patternNode, valueNode, path) => {
    const value = unwrapTypeWrappers(valueNode);
    const isPromisify =
      value?.type === "CallExpression" &&
      (value.callee?.name === "promisify" ||
        value.callee?.property?.name === "promisify");
    bindLibraryPattern(
      patternNode,
      libraryRefOf(isPromisify ? value.arguments?.[0] : value, path),
      path,
    );
  };
  const libraryRowOf = (ref, member = ref.path) =>
    libraryExportAllowed({ module: ref.module, path: member })
      ? ref.module.members.get(member)
      : undefined;
  // The digest a library value passed as an argument stands for:
  // hmac(sha256, ..), pbkdf2(.., forge.md.sha1.create()).
  const libraryDigestOf = (node, path) => {
    const ref = libraryRefOf(node, path);
    if (!ref) {
      return undefined;
    }
    const uncalled = ref.path.replace(/\(\)$/, "");
    const row =
      libraryRowOf(ref, uncalled) ??
      libraryRowOf(ref, uncalled.replace(/\.create$/, ""));
    return row?.operation === "digest" ? row.algorithm : undefined;
  };
  // The entry of a values table a constant states: a literal, a followed
  // name, or a library constant such as argon2.argon2i or CryptoJS.mode.ECB.
  const libraryConstantOf = (
    node,
    values,
    resolveValue,
    scopeChain,
    depth = 0,
  ) => {
    const target = unwrapOptionExpression(node);
    if (!target || depth > MAX_KEY_RESOLUTION_DEPTH) {
      return undefined;
    }
    const value = getStaticNumberValue(target) ?? resolveValue(target);
    if (typeof value === "string" || typeof value === "number") {
      return Object.hasOwn(values, value) ? values[value] : undefined;
    }
    const chain = getMemberChainString(target);
    const key = Object.keys(values).find(
      (name) => chain === name || chain.endsWith(`.${name}`),
    );
    if (key !== undefined) {
      return values[key];
    }
    const inits =
      target.type === "Identifier"
        ? bindingInitsOf(target.name, scopeChain)
        : [];
    return inits.length === 1
      ? libraryConstantOf(inits[0], values, resolveValue, scopeChain, depth + 1)
      : undefined;
  };
  // What an options property states: the default when the call leaves it
  // out, the fallback when the file cannot tell.
  const libraryOptionOf = (option, args, resolveValue, scopeChain) => {
    const argumentNode = args[option.index];
    if (!argumentNode) {
      return { name: option.default };
    }
    const properties = optionsObjectPropertiesOf(argumentNode, scopeChain);
    const state = optionPropertyStateOf(properties, option.property);
    if (properties && state.state === "absent") {
      return { name: option.default };
    }
    if (state.state === "resolved") {
      const literal = option.passthrough ? resolveValue(state.node) : undefined;
      const name =
        typeof literal === "string"
          ? literal
          : option.values &&
            libraryConstantOf(
              state.node,
              option.values,
              resolveValue,
              scopeChain,
            );
      if (name) {
        return { name, node: state.node };
      }
    }
    return { name: option.fallback, unknown: true };
  };
  const recordLibraryCall = (path, resolveValue) => {
    const callNode = path.node;
    const ref = libraryRefOf(callNode.callee, path);
    const row = ref && libraryRowOf(ref);
    if (!row) {
      return;
    }
    const loc = callNode.loc?.start;
    const args = callNode.arguments || [];
    const scopeChain = scopeChainOf(path);
    const source = ref.path
      ? `${ref.module.package}.${ref.path}`
      : ref.module.package;
    const role = row.role ?? "algorithm";
    const extra = {
      ...(row.namedCurve ? { namedCurve: row.namedCurve } : {}),
    };
    let names = toResolvedValueArray(row.algorithm);
    let certain = true;
    if (row.argument) {
      const argumentNode = args[row.argument.index];
      const value = resolveValue(argumentNode);
      const stated = toResolvedValueArray(value).map((name) =>
        typeof name !== "string"
          ? undefined
          : row.argument.values
            ? Object.hasOwn(row.argument.values, name)
              ? row.argument.values[name]
              : undefined
            : name,
      );
      if (stated.length && stated.every(Boolean)) {
        names = stated;
        Object.assign(
          extra,
          environmentExtra(argumentNode),
          nameSourceAt(argumentNode, value, path),
        );
      } else if (
        !row.argument.values &&
        !row.scheme &&
        argumentNode?.type === "Identifier"
      ) {
        recordAlgorithmArgument(
          path,
          resolveValue,
          argumentNode,
          role,
          row.operation,
          source,
          loc,
        );
        return;
      } else {
        names = toResolvedValueArray(row.argument.fallback);
        certain = false;
      }
    } else if (row.option) {
      const stated = libraryOptionOf(
        row.option,
        args,
        resolveValue,
        scopeChain,
      );
      names = toResolvedValueArray(stated.name);
      certain = !stated.unknown;
      if (stated.node) {
        Object.assign(
          extra,
          nameSourceAt(stated.node, stated.name, path),
          environmentExtra(stated.node),
        );
      }
    } else if (row.library) {
      const digest = libraryDigestOf(args[row.library.index], path);
      names = [digest ?? row.library.fallback];
      certain = digest !== undefined;
    }
    if (row.modulus) {
      const value = resolveValue(args[row.modulus.index]);
      const length =
        typeof value === "number" ? value : value?.[row.modulus.property];
      if (typeof length === "number") {
        extra.modulusLength = length;
      }
    }
    let digest;
    // Whether the call states the digest, or leaves it to the library.
    let digestKnown = false;
    if (row.hash) {
      const { index, property, values, reference } = row.hash;
      let node = args[index];
      if (property) {
        const state = optionPropertyStateOf(
          optionsObjectPropertiesOf(node, scopeChain),
          property,
        );
        node = state.state === "resolved" ? state.node : undefined;
        digestKnown = state.state !== "unknown";
      } else {
        digestKnown = true;
      }
      if (node && !FUNCTION_NODE_TYPES.has(node.type)) {
        digest =
          (reference ? libraryDigestOf(node, path) : undefined) ??
          libraryConstantOf(node, values, resolveValue, scopeChain);
      } else {
        // Left out, or a callback in its place: the library's default.
        digest = row.hash.default;
      }
    }
    for (const name of names) {
      recordCryptoAlgorithm(
        algorithms,
        name,
        role,
        row.operation,
        source,
        loc,
        // A fallback names the construction itself, so no digest scheme
        // applies to it.
        row.scheme && certain
          ? { ...extra, scheme: row.scheme }
          : name === "PBKDF2" && digestKnown
            ? { ...extra, hash: digest }
            : extra,
      );
    }
    if (row.hash) {
      recordCryptoAlgorithm(
        algorithms,
        digest,
        "hash",
        undefined,
        `${source}:hash`,
        loc,
      );
    }
  };
  // ---- Calls an importing file makes with a literal algorithm ----
  const importedLiteralCalls = [];
  const noteImportedLiteralCall = (path, resolveValue) => {
    const callee = path.node.callee;
    if (
      callee?.type !== "Identifier" ||
      importedLiteralCalls.length >= MAX_IMPORTED_LITERAL_CALLS ||
      owningScopeOf(callee.name, scopeChainOf(path)) !== programScope()
    ) {
      return;
    }
    const imported = relativeImportBindings.get(callee.name);
    if (!imported) {
      return;
    }
    const args = (path.node.arguments || []).map((argumentNode) => {
      const value =
        argumentNode.type === "SpreadElement"
          ? undefined
          : resolveValue(argumentNode);
      return typeof value === "string" ? value : undefined;
    });
    if (args.some((value) => value !== undefined)) {
      importedLiteralCalls.push({ ...imported, args });
    }
  };
  const chainedJoseSignStep = (path, resolveScopedValue) => {
    const callNode = path.node;
    let current = callNode.callee?.object;
    let depth = 0;
    while (
      current?.type === "CallExpression" &&
      depth < MAX_KEY_RESOLUTION_DEPTH
    ) {
      depth++;
      const methodName = getMemberExpressionPropertyName(
        current.callee?.property,
      );
      if (methodName === "setProtectedHeader" && isJoseChain(current, path)) {
        const headerValue = resolveScopedValue(current.arguments?.[0]);
        const alg =
          typeof headerValue?.alg === "string" ? headerValue.alg : undefined;
        const stepMethodName = getMemberExpressionPropertyName(
          callNode.callee?.property,
        );
        const isHmac = /^HS(256|384|512)$/.test(alg || "");
        return {
          loc: callNode.loc?.start,
          operation:
            stepMethodName === "encrypt"
              ? "encrypt"
              : stepMethodName === "decrypt"
                ? "decrypt"
                : isHmac
                  ? "tag"
                  : "sign",
          callName: `jose.${stepMethodName}`,
          algorithmName: alg,
          keyNode: callNode.arguments?.[0],
          synthesizeSecret: isHmac,
        };
      }
      current = current.callee?.object;
    }
    return undefined;
  };
  traverse(ast, {
    noScope: true,
    ImportDeclaration: (path) => {
      const sourceValue = getLiteralStringValue(path?.node?.source);
      if (!sourceValue) {
        return;
      }
      if (CRYPTO_IMPORT_SOURCES.has(sourceValue)) {
        libraries.add(normalizeCryptoLibraryName(sourceValue));
      }
      const libraryRoot =
        path.node.importKind === "type"
          ? undefined
          : libraryRootRef(sourceValue);
      if (libraryRoot) {
        for (const specifier of path.node.specifiers || []) {
          if (specifier.importKind === "type") {
            continue;
          }
          const importedName =
            specifier.type === "ImportSpecifier"
              ? (specifier.imported?.name ?? specifier.imported?.value)
              : "default";
          bindLibraryPattern(
            specifier.local,
            libraryMemberRef(libraryRoot, importedName),
            path,
          );
        }
      }
      // import settings from "./settings.json": the settings object resolves
      // like a constant, so a name read from it is not a use that disappears
      // (issue 5015). Only the names the code reads are recorded.
      if (
        sourceValue.startsWith(".") &&
        /\.json$/i.test(sourceValue) &&
        contextDir
      ) {
        const settingsValue = jsonModuleValueOf(sourceValue);
        if (settingsValue !== undefined && typeof settingsValue === "object") {
          for (const specifier of path.node.specifiers || []) {
            if (
              (specifier.type === "ImportDefaultSpecifier" ||
                specifier.type === "ImportNamespaceSpecifier") &&
              specifier.local?.name
            ) {
              staticValueByName.set(specifier.local.name, settingsValue);
            }
          }
        }
      } else if (sourceValue.startsWith(".") && contextDir) {
        // A named import from a project-local module resolves when the
        // module exports the name as a literal, so a name another file of
        // the project states is not a use that disappears (issue 5015).
        const moduleExports = localModuleExportsOf(sourceValue);
        if (moduleExports) {
          for (const specifier of path.node.specifiers || []) {
            const importedName = specifier.imported?.name;
            const localName = specifier.local?.name;
            if (
              specifier.type === "ImportSpecifier" &&
              importedName &&
              localName &&
              typeof moduleExports[importedName] === "string"
            ) {
              staticValueByName.set(localName, moduleExports[importedName]);
            }
          }
        }
      }
      for (const specifier of path.node.specifiers || []) {
        if (NODE_CRYPTO_MODULE_SOURCES.has(sourceValue)) {
          if (
            specifier.type === "ImportDefaultSpecifier" ||
            specifier.type === "ImportNamespaceSpecifier"
          ) {
            registerAlias(cryptoModuleAliases, specifier.local.name, path);
          }
          if (specifier.type === "ImportSpecifier") {
            const importedName = specifier.imported?.name;
            if (!importedName) {
              continue;
            }
            if (importedName === "webcrypto") {
              registerAlias(webcryptoAliases, specifier.local.name, path);
              continue;
            }
            if (importedName === "subtle") {
              registerAlias(subtleAliases, specifier.local.name, path);
              continue;
            }
            registerAlias(
              cryptoFunctionAliases,
              specifier.local.name,
              path,
              importedName,
            );
          }
        }
        if (JWT_IMPORT_SOURCES.has(sourceValue)) {
          if (
            specifier.type === "ImportDefaultSpecifier" ||
            specifier.type === "ImportNamespaceSpecifier"
          ) {
            registerAlias(jwtModuleAliases, specifier.local.name, path);
          }
          if (specifier.type === "ImportSpecifier") {
            const importedName = specifier.imported?.name;
            if (importedName) {
              registerAlias(
                jwtFunctionAliases,
                specifier.local.name,
                path,
                importedName,
              );
            }
          }
        }
        if (JOSE_IMPORT_SOURCES.has(sourceValue)) {
          if (
            specifier.type === "ImportDefaultSpecifier" ||
            specifier.type === "ImportNamespaceSpecifier"
          ) {
            registerAlias(joseModuleAliases, specifier.local.name, path);
          }
          if (specifier.type === "ImportSpecifier") {
            const importedName = specifier.imported?.name;
            if (importedName && JOSE_FUNCTION_NAMES.has(importedName)) {
              registerAlias(
                joseFunctionAliases,
                specifier.local.name,
                path,
                importedName,
              );
            }
          }
        }
        // A relative import of a key another module exports is followed one
        // step; the export has to resolve to a key site there.
        if (sourceValue.startsWith(".")) {
          if (specifier.type === "ImportSpecifier") {
            relativeImportBindings.set(specifier.local.name, {
              spec: sourceValue,
              exportName: specifier.imported?.name || "default",
            });
          } else if (specifier.type === "ImportDefaultSpecifier") {
            relativeImportBindings.set(specifier.local.name, {
              spec: sourceValue,
              exportName: "default",
            });
          } else if (specifier.type === "ImportNamespaceSpecifier") {
            relativeImportBindings.set(specifier.local.name, {
              spec: sourceValue,
              exportName: "*",
            });
          }
        }
      }
    },
    ExportDefaultDeclaration: (path) => {
      const declaration = path?.node?.declaration;
      if (declaration?.type === "Identifier") {
        keyExports.push({ name: "default", binding: declaration.name });
      } else if (declaration && !declaration.type.endsWith("Declaration")) {
        keyExports.push({ name: "default", node: declaration });
      }
    },
    ExportNamedDeclaration: (path) => {
      const node = path?.node;
      if (node?.declaration?.type === "VariableDeclaration") {
        for (const declarator of node.declaration.declarations || []) {
          if (declarator.id?.type === "Identifier") {
            keyExports.push({
              name: declarator.id.name,
              binding: declarator.id.name,
            });
          }
        }
      }
      for (const specifier of node?.specifiers || []) {
        if (
          specifier.type === "ExportSpecifier" &&
          specifier.local?.name &&
          specifier.exported?.name
        ) {
          keyExports.push({
            name: specifier.exported.name,
            binding: specifier.local.name,
          });
        }
      }
    },
    FunctionDeclaration: (path) => {
      // `function kexName() { return "x25519"; }` (issue 5015): only a
      // function with no parameters whose body is exactly one return of a
      // string literal is recorded, so the call-site answer is the literal
      // the code states and nothing else.
      const node = path?.node;
      const name = node?.id?.name;
      if (!name || (node.params || []).length || node.generator) {
        return;
      }
      const body = node.body;
      if (
        body?.type !== "BlockStatement" ||
        body.body?.length !== 1 ||
        body.body[0]?.type !== "ReturnStatement" ||
        body.body[0]?.argument?.type !== "StringLiteral"
      ) {
        return;
      }
      staticFunctionReturns.set(name, body.body[0].argument.value);
    },
    ClassDeclaration: (path) => {
      // `class Names { static KEX = "x25519"; }` resolves a member read of
      // the class the way a const object does (issue 5015). Only literal
      // static fields are recorded, under the class's own name.
      const node = path?.node;
      const className = node?.id?.name;
      if (!className) {
        return;
      }
      const fields = {};
      for (const member of node.body?.body || []) {
        if (
          ["ClassProperty", "PropertyDefinition"].includes(member.type) &&
          member.static &&
          member.key?.type === "Identifier" &&
          member.value?.type === "StringLiteral"
        ) {
          fields[member.key.name] = member.value.value;
        }
      }
      if (Object.keys(fields).length) {
        staticValueByName.set(className, fields);
      }
    },
    ReturnStatement: (path) => {
      const argumentNode = path?.node?.argument;
      if (!argumentNode) {
        return;
      }
      for (
        let current = path.parentPath;
        current;
        current = current.parentPath
      ) {
        if (!FUNCTION_NODE_TYPES.has(current.node?.type)) {
          continue;
        }
        const functionName = functionNodeName(current);
        if (!functionName) {
          return;
        }
        const tracked = returnsByFunction.get(functionName) || {
          scopeChain: [current.node, ...scopeChainOf(path)],
          nodes: [],
        };
        if (tracked.nodes.length < MAX_FUNCTION_RETURNS) {
          tracked.nodes.push(argumentNode);
        }
        returnsByFunction.set(functionName, tracked);
        return;
      }
    },
    VariableDeclarator: (path) => {
      const idNode = path?.node?.id;
      const initNode = path?.node?.init;
      if (!idNode || !initNode) {
        return;
      }
      bindLibraryValue(idNode, initNode, path);
      const resolveScopedValue = createScopedStaticValueResolver(
        path,
        staticValueByName,
        staticFunctionReturns,
        memberReadGuard,
        followableBindingName,
        staticHelperReturns,
        classFieldValues,
      );
      // `const kexName = () => "x25519";` is the arrow form of the
      // single-literal-return function (issue 5015). Only an empty
      // parameter list and a literal answer are recorded.
      if (
        idNode.type === "Identifier" &&
        (initNode.type === "ArrowFunctionExpression" ||
          initNode.type === "FunctionExpression") &&
        !(initNode.params || []).length &&
        !initNode.generator
      ) {
        const returned =
          initNode.body?.type === "StringLiteral"
            ? initNode.body.value
            : initNode.body?.type === "BlockStatement" &&
                initNode.body.body?.length === 1 &&
                initNode.body.body[0]?.type === "ReturnStatement" &&
                initNode.body.body[0]?.argument?.type === "StringLiteral"
              ? initNode.body.body[0].argument.value
              : undefined;
        if (returned) {
          staticFunctionReturns.set(idNode.name, returned);
        }
      }
      const resolvedValue = resolveScopedValue(initNode);
      if (idNode.type === "Identifier") {
        trackRuntimeConfiguredName(idNode.name, initNode);
        const declarationChain = scopeChainOf(path);
        trackBindingInit(idNode.name, initNode, declarationChain);
        if (resolvedValue !== undefined) {
          staticValueByName.setScoped(
            idNode.name,
            resolvedValue,
            owningScopeOf(idNode.name, declarationChain),
          );
        }
        // A declaration inside a switch case whose labels are JOSE names
        // pairs the label with the algorithm object it selects.
        recordJoseSwitchLabels(path, initNode.loc?.start, resolvedValue);
        const initChain = getMemberChainString(initNode);
        if (
          initChain === "crypto.subtle" ||
          initChain === "globalThis.crypto.subtle" ||
          initChain === "window.crypto.subtle" ||
          initChain === "self.crypto.subtle" ||
          initChain.startsWith("webcrypto.subtle") ||
          isNodeCryptoWebcryptoChain(
            initNode,
            initChain,
            "webcrypto.subtle",
            cryptoModuleAliases,
          ) ||
          (initNode.type === "MemberExpression" &&
            webcryptoAliases.has(getMemberChainString(initNode.object)) &&
            getMemberExpressionPropertyName(initNode.property) === "subtle")
        ) {
          registerAlias(subtleAliases, idNode.name, path);
        }
        // A name bound to the WebCrypto object itself (globalThis.crypto,
        // webcrypto) is a holder whose `.subtle` is the SubtleCrypto.
        if (
          isWebCryptoHolder(initNode, webcryptoAliases) ||
          isNodeCryptoWebcryptoChain(
            initNode,
            initChain,
            "webcrypto",
            cryptoModuleAliases,
          )
        ) {
          registerAlias(webcryptoAliases, idNode.name, path);
        }
      }
      // Destructured bindings resolve elementwise when the initializer
      // fixes them (`const [alg] = ['x25519']`, `const { curve } = opts`)
      // so a name read from one resolves like a plain declaration (#5015).
      if (
        idNode.type === "ArrayPattern" &&
        initNode.type === "ArrayExpression"
      ) {
        (idNode.elements || []).forEach((element, elementIndex) => {
          const target =
            element?.type === "AssignmentPattern" ? element.left : element;
          if (target?.type !== "Identifier") {
            return;
          }
          const elementNode = initNode.elements?.[elementIndex];
          const elementValue = elementNode
            ? resolveScopedValue(elementNode)
            : undefined;
          if (typeof elementValue === "string" && elementValue) {
            const elementChain = scopeChainOf(path);
            trackBindingInit(target.name, elementNode, elementChain);
            staticValueByName.setScoped(
              target.name,
              elementValue,
              owningScopeOf(target.name, elementChain),
            );
          }
        });
      }
      if (
        idNode.type === "ObjectPattern" &&
        resolvedValue &&
        typeof resolvedValue === "object" &&
        !Array.isArray(resolvedValue)
      ) {
        for (const property of idNode.properties || []) {
          if (property.type !== "ObjectProperty") {
            continue;
          }
          const target =
            property.value?.type === "AssignmentPattern"
              ? property.value.left
              : property.value;
          const propName = getMemberExpressionPropertyName(property.key);
          if (target?.type !== "Identifier" || propName === undefined) {
            continue;
          }
          const propValue = resolvedValue[propName];
          if (typeof propValue === "string" && propValue) {
            const propertyChain = scopeChainOf(path);
            const propertyNode =
              initNode.type === "ObjectExpression"
                ? (initNode.properties || []).findLast(
                    (candidate) =>
                      candidate.type === "ObjectProperty" &&
                      !candidate.computed &&
                      getMemberExpressionPropertyName(candidate.key) ===
                        propName,
                  )?.value
                : undefined;
            trackBindingInit(target.name, propertyNode, propertyChain);
            staticValueByName.setScoped(
              target.name,
              propValue,
              owningScopeOf(target.name, propertyChain),
            );
          }
        }
      }
      if (idNode.type === "ObjectPattern") {
        // const { subtle } = globalThis.crypto; const { subtle } = webcrypto;
        if (isWebCryptoHolder(initNode, webcryptoAliases)) {
          for (const property of idNode.properties || []) {
            if (property.type !== "ObjectProperty") {
              continue;
            }
            const importedName = getMemberExpressionPropertyName(property.key);
            const localName =
              property.value?.type === "Identifier"
                ? property.value.name
                : undefined;
            if (importedName === "subtle" && localName) {
              registerAlias(subtleAliases, localName, path);
            } else if (importedName === "webcrypto" && localName) {
              registerAlias(webcryptoAliases, localName, path);
            }
          }
        }
      }
      // const { subtle } = require('node:crypto').webcrypto; the require is
      // wrapped in a member expression whose property names the holder.
      // const { subtle } = require('node:crypto').webcrypto; the require is
      // wrapped in a member expression whose property names the holder.
      let webcryptoHolderInit;
      if (
        (initNode.type === "MemberExpression" ||
          initNode.type === "OptionalMemberExpression") &&
        initNode.object?.type === "CallExpression" &&
        initNode.object?.callee?.type === "Identifier" &&
        initNode.object?.callee?.name === "require" &&
        NODE_CRYPTO_MODULE_SOURCES.has(
          getLiteralStringValue(initNode.object.arguments?.[0]) || "",
        ) &&
        getMemberExpressionPropertyName(initNode.property) === "webcrypto"
      ) {
        if (idNode.type === "Identifier") {
          registerAlias(webcryptoAliases, idNode.name, path);
          return;
        }
        // Destructuring the holder: `const { subtle } = ...webcrypto` then
        // registers the same way a destructure of the holder would.
        webcryptoHolderInit = true;
      }
      const handledRequireInit =
        initNode.type === "CallExpression" &&
        initNode.callee?.type === "Identifier" &&
        initNode.callee.name === "require";
      // const make = promisify(crypto.generateKeyPair): the promisified
      // binding is the crypto function itself, however promisify and the
      // function are reached.
      if (
        !handledRequireInit &&
        !webcryptoHolderInit &&
        idNode.type === "Identifier" &&
        (initNode.callee?.name === "promisify" ||
          getMemberExpressionPropertyName(initNode.callee?.property) ===
            "promisify")
      ) {
        const importedName = promisifiedCryptoFunctionOf(
          initNode.arguments?.[0],
          path,
        );
        if (importedName) {
          registerAlias(cryptoFunctionAliases, idNode.name, path, importedName);
        }
      }
      if (handledRequireInit || webcryptoHolderInit) {
        const moduleName = getLiteralStringValue(
          (webcryptoHolderInit
            ? initNode.object?.arguments
            : initNode.arguments)?.[0],
        );
        if (!moduleName) {
          return;
        }
        const holderInitArgs = webcryptoHolderInit
          ? initNode.object
          : undefined;
        void holderInitArgs;
        if (CRYPTO_IMPORT_SOURCES.has(moduleName)) {
          libraries.add(normalizeCryptoLibraryName(moduleName));
        }
        // const settings = require("./settings.json"): the settings object
        // resolves like a constant, whatever shape the code destructures it
        // into (issue 5015). Only the names the code reads are recorded.
        if (
          handledRequireInit &&
          moduleName.startsWith(".") &&
          /\.json$/i.test(moduleName) &&
          contextDir
        ) {
          const settingsValue = jsonModuleValueOf(moduleName);
          if (
            settingsValue !== undefined &&
            typeof settingsValue === "object"
          ) {
            if (idNode.type === "Identifier" && idNode.name) {
              staticValueByName.set(idNode.name, settingsValue);
            } else if (idNode.type === "ObjectPattern") {
              for (const property of idNode.properties || []) {
                if (property.type !== "ObjectProperty") {
                  continue;
                }
                const settingName = getMemberExpressionPropertyName(
                  property.key,
                );
                const localName =
                  property.value?.type === "Identifier"
                    ? property.value.name
                    : undefined;
                if (
                  settingName &&
                  localName &&
                  settingsValue[settingName] !== undefined
                ) {
                  staticValueByName.set(localName, settingsValue[settingName]);
                }
              }
            }
          }
        } else if (
          handledRequireInit &&
          moduleName.startsWith(".") &&
          contextDir
        ) {
          // A require of a project-local module resolves the names it
          // exports as literals, the same as a named import (issue 5015).
          const moduleExports = localModuleExportsOf(moduleName);
          if (moduleExports && idNode.type === "Identifier" && idNode.name) {
            // `const names = require("./algs.js")` reads its properties
            // through the member resolver, so the exports object stands in.
            staticValueByName.set(idNode.name, moduleExports);
          } else if (moduleExports && idNode.type === "ObjectPattern") {
            // `const { SIG } = require("./x.js")` reads the names the
            // module exports as string literals, the way a named import
            // does (issue 5015). A name the module does not export as a
            // literal stays unresolved, and a binding whose key the
            // consumer computes (`const { [key]: local }`) reads nothing:
            // the source text of a computed key names no export the reader
            // may pin.
            for (const property of idNode.properties || []) {
              if (property.type !== "ObjectProperty") {
                continue;
              }
              const exportName = staticExportKeyName(
                property.key,
                property.computed,
              );
              const localName =
                property.value?.type === "Identifier"
                  ? property.value.name
                  : undefined;
              if (
                exportName &&
                localName &&
                typeof moduleExports[exportName] === "string"
              ) {
                staticValueByName.set(localName, moduleExports[exportName]);
              }
            }
          }
        }
        // A relative require of a key another module exports is followed one
        // step, the same as a relative import.
        if (moduleName.startsWith(".") && idNode.type === "ObjectPattern") {
          for (const property of idNode.properties || []) {
            if (property.type !== "ObjectProperty") {
              continue;
            }
            const exportName = getMemberExpressionPropertyName(property.key);
            const localName =
              property.value?.type === "Identifier"
                ? property.value.name
                : undefined;
            if (exportName && localName) {
              relativeImportBindings.set(localName, {
                spec: moduleName,
                exportName,
              });
            }
          }
        } else if (moduleName.startsWith(".") && idNode.type === "Identifier") {
          // The whole module.exports object: `keys.signingKey` names an export.
          relativeImportBindings.set(idNode.name, {
            spec: moduleName,
            exportName: "*",
          });
        }
        if (NODE_CRYPTO_MODULE_SOURCES.has(moduleName)) {
          if (idNode.type === "Identifier") {
            registerAlias(cryptoModuleAliases, idNode.name, path);
          }
          if (idNode.type === "ObjectPattern") {
            for (const property of idNode.properties || []) {
              if (property.type !== "ObjectProperty") {
                continue;
              }
              const importedName = getMemberExpressionPropertyName(
                property.key,
              );
              const localName =
                property.value?.type === "Identifier"
                  ? property.value.name
                  : undefined;
              // A nested pattern ({ webcrypto: { subtle } }) has no local
              // name of its own; the nested properties are read below.
              if (
                !importedName ||
                (!localName && property.value?.type !== "ObjectPattern")
              ) {
                continue;
              }
              if (importedName === "webcrypto") {
                registerAlias(webcryptoAliases, localName, path);
                // const { webcrypto: { subtle } } = require("node:crypto"):
                // the nested pattern destructures the holder.
                if (property.value?.type === "ObjectPattern") {
                  for (const nested of property.value.properties || []) {
                    if (nested.type !== "ObjectProperty") {
                      continue;
                    }
                    const nestedName = getMemberExpressionPropertyName(
                      nested.key,
                    );
                    const nestedLocal =
                      nested.value?.type === "Identifier"
                        ? nested.value.name
                        : undefined;
                    if (nestedName === "subtle" && nestedLocal) {
                      registerAlias(subtleAliases, nestedLocal, path);
                    }
                  }
                }
              } else if (importedName === "subtle") {
                registerAlias(subtleAliases, localName, path);
              } else {
                registerAlias(
                  cryptoFunctionAliases,
                  localName,
                  path,
                  importedName,
                );
              }
            }
          }
        }
        if (JWT_IMPORT_SOURCES.has(moduleName)) {
          if (idNode.type === "Identifier") {
            registerAlias(jwtModuleAliases, idNode.name, path);
          }
          if (idNode.type === "ObjectPattern") {
            for (const property of idNode.properties || []) {
              if (property.type !== "ObjectProperty") {
                continue;
              }
              const importedName = getMemberExpressionPropertyName(
                property.key,
              );
              const localName =
                property.value?.type === "Identifier"
                  ? property.value.name
                  : undefined;
              if (importedName && localName) {
                registerAlias(
                  jwtFunctionAliases,
                  localName,
                  path,
                  importedName,
                );
              }
            }
          }
        }
        if (JOSE_IMPORT_SOURCES.has(moduleName)) {
          if (idNode.type === "Identifier") {
            registerAlias(joseModuleAliases, idNode.name, path);
          }
          if (idNode.type === "ObjectPattern") {
            for (const property of idNode.properties || []) {
              if (property.type !== "ObjectProperty") {
                continue;
              }
              const importedName = getMemberExpressionPropertyName(
                property.key,
              );
              const localName =
                property.value?.type === "Identifier"
                  ? property.value.name
                  : undefined;
              if (importedName && localName) {
                if (JOSE_FUNCTION_NAMES.has(importedName)) {
                  registerAlias(
                    joseFunctionAliases,
                    localName,
                    path,
                    importedName,
                  );
                }
              }
            }
          }
        }
      }
    },
    ObjectExpression: (path) => {
      const node = path?.node;
      if (!node) {
        return;
      }
      const joseProperties = (node.properties || []).filter(
        (property) =>
          property.type === "ObjectProperty" &&
          !property.computed &&
          JOSE_LABELS.has(getMemberExpressionPropertyName(property.key) || ""),
      );
      if (!joseProperties.length) {
        return;
      }
      // A JOSE algorithm table: the label keys select the algorithm objects
      // their values build, so the label and the object's names are recorded
      // together.
      const resolveScopedValue = createScopedStaticValueResolver(
        path,
        staticValueByName,
        staticFunctionReturns,
        memberReadGuard,
        followableBindingName,
        staticHelperReturns,
        classFieldValues,
      );
      for (const property of joseProperties) {
        const keyName = getMemberExpressionPropertyName(property.key);
        recordJoseTableEntry(
          keyName,
          resolveScopedValue(property.value),
          property.key.loc?.start ?? property.value?.loc?.start,
        );
      }
    },
    AssignmentExpression: (path) => {
      const leftNode = path?.node?.left;
      const rightNode = path?.node?.right;
      if (!leftNode || !rightNode) {
        return;
      }
      const resolveScopedValue = createScopedStaticValueResolver(
        path,
        staticValueByName,
        staticFunctionReturns,
        memberReadGuard,
        followableBindingName,
        staticHelperReturns,
        classFieldValues,
      );
      if (leftNode.type === "Identifier") {
        bindLibraryValue(leftNode, rightNode, path);
        trackRuntimeConfiguredName(leftNode.name, rightNode);
        const assignmentChain = scopeChainOf(path);
        trackBindingInit(leftNode.name, rightNode, assignmentChain);
        const resolvedValue = resolveScopedValue(rightNode);
        if (resolvedValue === undefined) {
          staticValueByName.delete(leftNode.name);
        } else {
          staticValueByName.setScoped(
            leftNode.name,
            resolvedValue,
            owningScopeOf(leftNode.name, assignmentChain),
          );
        }
        // An assignment inside a switch case whose labels are JOSE names
        // pairs the label with the algorithm object it selects.
        recordJoseSwitchLabels(path, rightNode.loc?.start, resolvedValue);
        // A Sign or Verify object reassigned to something that makes no new
        // one stops being followed.
        const signObjectMap = signObjectsByScope.get(
          owningScopeOf(leftNode.name, scopeChainOf(path)),
        );
        if (signObjectMap?.has(leftNode.name)) {
          const isSignFactoryCall =
            rightNode.type === "CallExpression" &&
            ["createSign", "createVerify"].includes(
              getMemberExpressionPropertyName(rightNode.callee?.property),
            ) &&
            isNodeCryptoCall(rightNode, path);
          if (!isSignFactoryCall) {
            signObjectMap.delete(leftNode.name);
          }
        }
        return;
      }
      if (
        leftNode.type === "MemberExpression" &&
        leftNode.object?.type === "Identifier"
      ) {
        trackOptionMutation(
          leftNode.object.name,
          leftNode.computed && leftNode.property?.type !== "StringLiteral"
            ? undefined
            : getMemberExpressionPropertyName(leftNode.property),
          scopeChainOf(path),
        );
      }
      // module.exports = { issuerKey } and exports.issuerKey = issuerKey name
      // the key material a relative import can follow (one step, k10).
      if (leftNode.type === "MemberExpression") {
        const leftChain = getMemberChainString(leftNode);
        if (leftChain === "module.exports") {
          if (rightNode.type === "ObjectExpression") {
            for (const property of rightNode.properties || []) {
              if (property.type !== "ObjectProperty") {
                continue;
              }
              const exportName = getMemberExpressionPropertyName(property.key);
              if (!exportName) {
                continue;
              }
              if (property.value?.type === "Identifier") {
                keyExports.push({
                  name: exportName,
                  binding: property.value.name,
                });
              } else if (property.value?.type === "CallExpression") {
                keyExports.push({ name: exportName, node: property.value });
              }
            }
          } else if (rightNode.type === "Identifier") {
            keyExports.push({ name: "default", binding: rightNode.name });
          } else if (rightNode.type === "CallExpression") {
            keyExports.push({ name: "default", node: rightNode });
          }
        } else {
          // exports.k = .. and module.exports.k = ..
          const exportName = /^(?:module\.)?exports\.([^.]+)$/.exec(
            leftChain,
          )?.[1];
          if (exportName) {
            keyExports.push(
              rightNode.type === "Identifier"
                ? { name: exportName, binding: rightNode.name }
                : { name: exportName, node: rightNode },
            );
          }
        }
      }
    },
    NewExpression: (path) => {
      // new shajs.sha256(): a library constructor is a call of the table.
      recordLibraryCall(
        path,
        createScopedStaticValueResolver(
          path,
          staticValueByName,
          staticFunctionReturns,
          memberReadGuard,
          followableBindingName,
          staticHelperReturns,
          classFieldValues,
        ),
      );
    },
    "CallExpression|OptionalCallExpression": (path) => {
      // Object.assign(options, ...) writes properties of its target that the
      // source may not show.
      if (
        getMemberChainString(path.node?.callee) === "Object.assign" &&
        path.node.arguments?.[0]?.type === "Identifier"
      ) {
        trackOptionMutation(
          path.node.arguments[0].name,
          undefined,
          scopeChainOf(path),
        );
      }
      const callNode = path?.node;
      const loc = callNode?.loc?.start;
      const callee = callNode?.callee;
      const calleeChain = getMemberChainString(callee);
      const directCallInfo = getDirectCallInfo(callee);
      const resolveScopedValue = createScopedStaticValueResolver(
        path,
        staticValueByName,
        staticFunctionReturns,
        memberReadGuard,
        followableBindingName,
        staticHelperReturns,
        classFieldValues,
      );
      const callerChain = scopeChainOf(path);
      noteComputedNames(
        loc,
        computedNamesIn(callNode.arguments || [], path, resolveScopedValue),
      );
      recordLibraryCall(path, resolveScopedValue);
      noteImportedLiteralCall(path, resolveScopedValue);
      let nodeCryptoMethod;
      if (callee?.type === "Identifier") {
        const callSites = callSitesOf(
          owningScopeOf(callee.name, callerChain),
          callee.name,
          true,
        );
        if (callSites.length < MAX_CALL_SITES_PER_FUNCTION) {
          callSites.push({
            args: callNode.arguments || [],
            resolveScopedValue,
            scopeChain: callerChain,
            path,
          });
        }
        const calleeIsAlias = isLiveAlias(callee.name, path);
        nodeCryptoMethod = calleeIsAlias
          ? cryptoFunctionAliases.get(callee.name)
          : undefined;
        const jwtMethod = calleeIsAlias
          ? jwtFunctionAliases.get(callee.name)
          : undefined;
        if (jwtMethod && JWT_METHOD_NAMES.has(jwtMethod)) {
          recordJsonWebTokenCall(
            path,
            jwtMethod,
            callNode,
            loc,
            resolveScopedValue,
            callerChain,
          );
        }
        const joseMethod = calleeIsAlias
          ? joseFunctionAliases.get(callee.name)
          : undefined;
        if (joseMethod) {
          recordJoseFunctionUse({
            path,
            method: joseMethod,
            callNode,
            loc,
            resolveScopedValue,
            callerChain,
          });
        }
      } else if (calleeChain) {
        const calleeParts = calleeChain.split(".");
        const rootAlias =
          directCallInfo.rootAlias &&
          isLiveAlias(directCallInfo.rootAlias, path)
            ? directCallInfo.rootAlias
            : undefined;
        const directMethodName = directCallInfo.methodName;
        if (
          rootAlias &&
          cryptoModuleAliases.has(rootAlias) &&
          directMethodName
        ) {
          nodeCryptoMethod = directMethodName;
        }
        // require('node:crypto').publicEncrypt(..): the module object used
        // in place, without a variable.
        const inlineRequireMethodName =
          callee?.object?.type === "CallExpression" &&
          callee.object.callee?.type === "Identifier" &&
          callee.object.callee.name === "require"
            ? getMemberExpressionPropertyName(callee.property)
            : undefined;
        const inlineRequireModule =
          inlineRequireMethodName !== undefined
            ? getLiteralStringValue(callee.object.arguments?.[0])
            : undefined;
        if (
          inlineRequireModule &&
          NODE_CRYPTO_MODULE_SOURCES.has(inlineRequireModule)
        ) {
          nodeCryptoMethod = inlineRequireMethodName;
          if (CRYPTO_IMPORT_SOURCES.has(inlineRequireModule)) {
            libraries.add(normalizeCryptoLibraryName(inlineRequireModule));
          }
        }
        if (
          rootAlias &&
          joseModuleAliases.has(rootAlias) &&
          JOSE_FUNCTION_NAMES.has(directMethodName)
        ) {
          recordJoseFunctionUse({
            path,
            method: directMethodName,
            callNode,
            loc,
            resolveScopedValue,
            callerChain,
          });
        }
        if (
          rootAlias &&
          jwtModuleAliases.has(rootAlias) &&
          directMethodName &&
          JWT_METHOD_NAMES.has(directMethodName)
        ) {
          recordJsonWebTokenCall(
            path,
            directMethodName,
            callNode,
            loc,
            resolveScopedValue,
            callerChain,
          );
        }
        if (
          calleeParts[calleeParts.length - 1] === "setProtectedHeader" &&
          isJoseChain(callNode, path)
        ) {
          const headerValue = resolveScopedValue(callNode.arguments?.[0]);
          if (headerValue && typeof headerValue === "object") {
            if (typeof headerValue.alg === "string") {
              recordCryptoAlgorithm(
                algorithms,
                headerValue.alg,
                "algorithm",
                "sign",
                "jose.setProtectedHeader",
                loc,
              );
            }
            if (typeof headerValue.enc === "string") {
              recordCryptoAlgorithm(
                algorithms,
                headerValue.enc,
                "algorithm",
                "encrypt",
                "jose.setProtectedHeader",
                loc,
              );
            }
          }
        }
        // createSign('sha256').update(d).sign(privateKey): the key argument of
        // the trailing step is the signing key.
        const trailingStep = findChainCall(callee, CHAINED_KEY_STEP_NAMES);
        if (trailingStep && trailingStep.node === callee) {
          const factoryNode = findChainFactory(callee, [
            "createSign",
            "createVerify",
          ]);
          if (factoryNode && isNodeCryptoCall(factoryNode.node, path)) {
            recordSignFactoryStep({
              path,
              loc,
              factoryNode: factoryNode.node,
              methodName: factoryNode.methodName,
              stepMethodName: trailingStep.methodName,
              resolveScopedValue,
              schemeRecordNode: factoryNode.node,
            });
          } else {
            const chainedStep = chainedJoseSignStep(path, resolveScopedValue);
            if (chainedStep) {
              // new jose.SignJWT(payload).setProtectedHeader({ alg }).sign(key):
              // the key argument of the trailing step, an HS secret when the
              // header says so.
              recordPendingUse({
                path,
                loc: chainedStep.loc,
                operation: chainedStep.operation,
                callName: chainedStep.callName,
                algorithmName: chainedStep.algorithmName,
                hash: undefined,
                keyNode: chainedStep.keyNode,
                resolveScopedValue,
                synthesizeSecret: chainedStep.synthesizeSecret,
              });
            } else {
              // signer.sign(k) on the Sign object of a createSign call under
              // a name: the same trailing step, with the digest the factory
              // call named.
              const signObject = lookupSignObject(path, rootAlias);
              if (
                signObject &&
                CHAINED_KEY_STEP_NAMES.has(trailingStep.methodName)
              ) {
                recordSignFactoryStep({
                  path,
                  loc,
                  factoryNode: signObject.factoryNode,
                  methodName: signObject.kind,
                  stepMethodName: trailingStep.methodName,
                  resolveScopedValue,
                  schemeRecordNode: signObject.factoryNode,
                });
              }
            }
          }
        }
        // ECDH and DiffieHellman objects: the calls that make, load and use
        // their key material.
        const agreementObject = lookupKeyAgreementObject(path, rootAlias);
        if (agreementObject) {
          const agreementSource = `node:crypto.${agreementObject.kind}`;
          if (directMethodName === "generateKeys") {
            recordAgreementKeyPair(path, agreementObject, loc);
          } else if (directMethodName === "setPrivateKey") {
            const siteIndex = createKeySite({
              source: `${agreementSource}.setPrivateKey`,
              line: loc?.line,
              column: loc?.column,
              materialTypes: ["private-key"],
              origins: resolveOriginForArgument(
                callNode.arguments?.[0],
                scopeChainOf(path),
              ),
              scope: pathScope(path),
              ...agreementKeySize(agreementObject),
              algorithm: {
                name: agreementObject.recordName,
                ...agreementObject.algorithm,
              },
            });
            bindKeyResult(path, siteIndex);
          } else if (directMethodName === "computeSecret") {
            recordCryptoAlgorithm(
              algorithms,
              agreementObject.recordName,
              "algorithm",
              "keyderive",
              `${agreementSource}.computeSecret`,
              loc,
              { ...agreementObject.algorithm },
            );
          }
        }
      }
      if (
        nodeCryptoMethod &&
        NODE_CRYPTO_CALL_OPERATIONS.has(nodeCryptoMethod)
      ) {
        const operation = NODE_CRYPTO_CALL_OPERATIONS.get(nodeCryptoMethod);
        const callSource = `node:crypto.${nodeCryptoMethod}`;
        if (["createSign", "createVerify"].includes(nodeCryptoMethod)) {
          // const signer = crypto.createSign('SHA256'): the update, end and
          // trailing sign calls on the name carry its digest and its key.
          trackSignObject(path, nodeCryptoMethod, callNode);
        }
        if (
          [
            "createHash",
            "createHmac",
            "createCipheriv",
            "createDecipheriv",
            "createSign",
            "createVerify",
            "hash",
            "hkdf",
            "hkdfSync",
            "sign",
            "verify",
          ].includes(nodeCryptoMethod)
        ) {
          if (nodeCryptoMethod === "createHmac") {
            // HMAC construction: the digest names the MAC (hmacWithSHA256,
            // id-hmacWithSHA3-256); the digest itself stays a hash.
            const digestValue = resolveScopedValue(callNode.arguments?.[0]);
            if (typeof digestValue === "string" && digestValue.trim()) {
              recordCryptoAlgorithm(
                algorithms,
                digestValue,
                "algorithm",
                "tag",
                callSource,
                loc,
                {
                  scheme: "hmac",
                  ...environmentExtra(callNode.arguments?.[0]),
                  ...(nameSourceAt(
                    callNode.arguments?.[0],
                    digestValue,
                    path,
                  ) ?? {}),
                },
              );
              recordPendingUse({
                path,
                loc,
                operation: "tag",
                callName: callSource,
                algorithmName: digestValue,
                scheme: "hmac",
                hash: undefined,
                keyNode: callNode.arguments?.[1],
                resolveScopedValue,
                synthesizeSecret: true,
              });
            } else {
              // Each digest a branch, a container read or a caller picks is an
              // HMAC the call can compute.
              const digestArgument = callNode.arguments?.[0];
              recordAlgorithmArgument(
                path,
                resolveScopedValue,
                digestArgument,
                "algorithm",
                "tag",
                callSource,
                loc,
                { scheme: "hmac" },
              );
              unreadHmacCalls.push({ source: callSource, loc });
            }
          } else if (["hkdf", "hkdfSync"].includes(nodeCryptoMethod)) {
            const digestValue = resolveScopedValue(callNode.arguments?.[0]);
            if (typeof digestValue === "string" && digestValue.trim()) {
              recordCryptoAlgorithm(
                algorithms,
                digestValue,
                "algorithm",
                "keyderive",
                callSource,
                loc,
                {
                  scheme: "hkdf",
                  ...environmentExtra(callNode.arguments?.[0]),
                  ...(nameSourceAt(
                    callNode.arguments?.[0],
                    digestValue,
                    path,
                  ) ?? {}),
                },
              );
            } else {
              recordAlgorithmArgument(
                path,
                resolveScopedValue,
                callNode.arguments?.[0],
                "algorithm",
                "keyderive",
                callSource,
                loc,
                { scheme: "hkdf" },
              );
            }
          } else {
            const digestValue = resolveScopedValue(callNode.arguments?.[0]);
            const digestString =
              typeof digestValue === "string" ? digestValue.trim() : undefined;
            if (digestString && /^RSA-/i.test(digestString)) {
              // A name that states the RSA scheme (RSA-SHA256) is recorded
              // like any other digest; when the key of the call decides the
              // scheme itself, the post-traversal pass takes the record back.
              const rangeStart = algorithms.length;
              recordCryptoAlgorithm(
                algorithms,
                digestString,
                "algorithm",
                operation,
                callSource,
                loc,
                {
                  ...(nameSourceAt(
                    callNode.arguments?.[0],
                    digestString,
                    path,
                  ) ?? {}),
                },
              );
              const namedDigest = canonicalDigestName(digestString);
              if (namedDigest) {
                recordCryptoAlgorithm(
                  algorithms,
                  namedDigest,
                  "hash",
                  undefined,
                  `${callSource}:hash`,
                  loc,
                );
              }
              if (algorithms.length > rangeStart) {
                rsaSchemeRecordRanges.push({
                  node: callNode,
                  start: rangeStart,
                  end: algorithms.length,
                });
              }
            } else {
              // A digest given to sign/verify/createSign names only the hash
              // when it is a bare digest; the collector decides once the name
              // is normalized against the OID table.
              recordAlgorithmArgument(
                path,
                resolveScopedValue,
                callNode.arguments?.[0],
                "algorithm",
                operation,
                callSource,
                loc,
              );
            }
          }
        }
        if (["argon2", "argon2Sync"].includes(nodeCryptoMethod)) {
          const variantArgument = callNode.arguments?.[0];
          const variant = resolveScopedValue(variantArgument);
          const names = toResolvedValueArray(variant).map((name) =>
            NODE_ARGON2_NAMES.get(name),
          );
          if (names.length && names.every(Boolean)) {
            for (const name of names) {
              recordCryptoAlgorithm(
                algorithms,
                name,
                "algorithm",
                "keyderive",
                callSource,
                loc,
                {
                  ...environmentExtra(variantArgument),
                  ...(nameSourceAt(variantArgument, variant, path) ?? {}),
                },
              );
            }
          } else if (
            variantArgument?.type === "Identifier" &&
            enclosingFunctionParameter(path, variantArgument.name)
          ) {
            recordAlgorithmArgument(
              path,
              resolveScopedValue,
              variantArgument,
              "algorithm",
              "keyderive",
              callSource,
              loc,
            );
          } else {
            recordCryptoAlgorithm(
              algorithms,
              "Argon2",
              "algorithm",
              "keyderive",
              callSource,
              loc,
            );
          }
        }
        if (["pbkdf2", "pbkdf2Sync"].includes(nodeCryptoMethod)) {
          // One record per digest the call can be given, because the digest
          // is part of what PBKDF2 is. A digest that cannot be read leaves
          // one record without it.
          const digests = toResolvedValueArray(
            resolveScopedValue(callNode.arguments?.[4]),
          ).filter((digest) => typeof digest === "string");
          for (const hash of digests.length ? digests : [undefined]) {
            recordCryptoAlgorithm(
              algorithms,
              "PBKDF2",
              "algorithm",
              "keyderive",
              callSource,
              loc,
              { hash },
            );
          }
          recordAlgorithmArgument(
            path,
            resolveScopedValue,
            callNode.arguments?.[4],
            "hash",
            undefined,
            `${callSource}:hash`,
            loc,
          );
        }
        if (nodeCryptoMethod === "createECDH") {
          const curveArgument = callNode.arguments?.[0];
          const directCurve = resolveScopedValue(curveArgument);
          if (directCurve !== undefined) {
            // One record per curve the call can be given.
            const curves = toResolvedValueArray(directCurve);
            for (const curve of curves) {
              recordCryptoAlgorithm(
                algorithms,
                "ECDH",
                "algorithm",
                "keygen",
                callSource,
                loc,
                {
                  namedCurve: curve,
                  // The curve is the parameter set of the ECDH identity, so
                  // how the call wrote it is the agility fact (issue 5015).
                  ...(nameSourceAt(curveArgument, curve, path) ?? {}),
                  ...environmentExtra(curveArgument),
                },
              );
            }
            trackKeyAgreementObject(path, "createECDH", "ECDH", {
              namedCurve: curves.length === 1 ? curves[0] : undefined,
            });
          } else {
            // A curve the call reads from a parameter of its enclosing
            // function holds what the callers pass (issue 5015). The
            // callers may be declared after this call, so the resolution
            // waits for the post-traversal pass, when every call site of
            // the file is known: one record per distinct call-site value,
            // and the written default only for a parameter no caller ever
            // passes.
            const sites = [];
            trackKeyAgreementObject(path, "createECDH", "ECDH", {}, sites);
            parameterKeygenUses.push({
              kind: "ecdh",
              argumentNode: curveArgument,
              path,
              callSource,
              loc,
              sites,
            });
          }
        }
        if (
          [
            "createDiffieHellman",
            "createDiffieHellmanGroup",
            "getDiffieHellman",
          ].includes(nodeCryptoMethod)
        ) {
          // A group name (`modp14`) or a prime length in bits; a prime passed
          // as a buffer or string states no parameter set.
          const groupValue = resolveScopedValue(callNode.arguments?.[0]);
          recordCryptoAlgorithm(
            algorithms,
            "DH",
            "algorithm",
            "keygen",
            callSource,
            loc,
            nodeCryptoMethod === "createDiffieHellman"
              ? { modulusLength: groupValue }
              : { parameterSetIdentifier: groupValue },
          );
          trackKeyAgreementObject(
            path,
            nodeCryptoMethod,
            "DH",
            nodeCryptoMethod === "createDiffieHellman"
              ? { modulusLength: groupValue }
              : { parameterSetIdentifier: groupValue },
          );
        }
        if (["scrypt", "scryptSync"].includes(nodeCryptoMethod)) {
          recordCryptoAlgorithm(
            algorithms,
            "scrypt",
            "algorithm",
            "keyderive",
            callSource,
            loc,
          );
        }
        if (
          [
            "generateKey",
            "generateKeySync",
            "generateKeyPair",
            "generateKeyPairSync",
          ].includes(nodeCryptoMethod)
        ) {
          const typeArgument = callNode.arguments?.[0];
          const directType = resolveScopedValue(typeArgument);
          // A branch the resolver cannot decide between (a ternary, a
          // logical expression) states every branch as an alternative,
          // one record each with the conditional provenance (issue 5015).
          const directTypes = toResolvedValueArray(directType).filter(
            (candidate) => typeof candidate === "string" && candidate,
          );
          // The key material below states one algorithm, so the type
          // resolves for it only when the call states one name outright; a
          // type read from a parameter holds what the callers pass (issue
          // 5015), and the resolution waits for the post-traversal pass,
          // when every call site of the file is known.
          const typeValue =
            directTypes.length === 1 ? directTypes[0] : undefined;
          let parameterKeygenUseForSite;
          const optionsProperties = optionsObjectPropertiesOf(
            callNode.arguments?.[1],
            callerChain,
          );
          const optionsValue = optionsValueOf(
            optionsProperties,
            resolveScopedValue,
          );
          const namedCurveValue = getStaticObjectProperty(
            optionsValue,
            "namedCurve",
          );
          const keyLength =
            typeof optionsValue?.length === "number"
              ? optionsValue.length
              : typeof optionsValue?.modulusLength === "number"
                ? optionsValue.modulusLength
                : undefined;
          const namedCurveState = optionPropertyStateOf(
            optionsProperties,
            "namedCurve",
          );
          // A namedCurve the call reads from a parameter of its enclosing
          // function is a name the call sites decide, exactly like the type
          // argument and the createECDH curve (issue 5015): the resolution
          // waits for the post-traversal pass, when every call site of the
          // file is known. A curve the resolver reads as it is written keeps
          // the direct record.
          const curveParameter =
            namedCurveState.state === "resolved" &&
            namedCurveState.node?.type === "Identifier" &&
            typeof namedCurveValue !== "string"
              ? enclosingFunctionParameter(path, namedCurveState.node.name)
              : undefined;
          if (directTypes.length) {
            const curveProvenance =
              typeof namedCurveValue === "string"
                ? nameSourceAt(namedCurveState.node, namedCurveValue, path)
                : undefined;
            // One literal type and a curve the callers decide: the record
            // waits for the call sites with the curve. Only an EC key takes
            // a namedCurve at all (issue 5015), so any other literal
            // type keeps the direct record, without a curve.
            if (
              directTypes.length === 1 &&
              curveParameter &&
              isEcKeyType(directTypes[0])
            ) {
              const pendingUse = {
                kind: "keygenCurve",
                directType: directTypes[0],
                argumentNode: namedCurveState.node,
                curveParameter,
                path,
                callSource,
                loc,
                keyLength,
                modulusLength: optionsValue?.modulusLength,
                isPair: nodeCryptoMethod.includes("KeyPair"),
              };
              parameterKeygenUses.push(pendingUse);
              parameterKeygenUseForSite = pendingUse;
            } else {
              for (const directTypeName of directTypes) {
                // The provenance of the curve stands in when the type is a
                // literal but the curve is the part the code reads from a
                // setting or a branch: the parameter set decides the
                // identity, so how it was written is the agility fact of the
                // call. A branch states the conditional provenance. A
                // non-EC type takes no curve: namedCurve is an EC option
                // (issue 5015), so the record states the key alone
                // and the provenance describes the type.
                const typeIsEc = isEcKeyType(directTypeName);
                const typeProvenance = nameSourceAt(
                  typeArgument,
                  directTypeName,
                  path,
                );
                // A namedCurve the code branches on (`FLAG ? 'P-256' :
                // 'P-384'`, the flag itself a parameter) resolves to the
                // merged set of alternatives: one record per curve the
                // call can make, each with the conditional provenance
                // (#5015), never a bare EC record beside them.
                const curveAlternatives = typeIsEc
                  ? toResolvedValueArray(namedCurveValue).filter(
                      (candidate) => typeof candidate === "string" && candidate,
                    )
                  : [];
                const branchCurveProvenance =
                  curveAlternatives.length > 1
                    ? nameSourceAt(namedCurveState.node, namedCurveValue, path)
                    : undefined;
                for (const curveAlternative of curveAlternatives.length
                  ? curveAlternatives
                  : [undefined]) {
                  recordCryptoAlgorithm(
                    algorithms,
                    directTypeName,
                    "key-type",
                    "keygen",
                    callSource,
                    loc,
                    {
                      keyLength,
                      modulusLength: optionsValue?.modulusLength,
                      namedCurve: curveAlternative,
                      ...diffieHellmanKeyParameters(
                        directTypeName,
                        optionsValue,
                      ),
                      ...(typeIsEc &&
                      (branchCurveProvenance || curveProvenance) &&
                      (!typeProvenance ||
                        typeProvenance.nameSource === "literal")
                        ? (branchCurveProvenance ?? curveProvenance)
                        : typeProvenance),
                    },
                  );
                }
              }
            }
          } else {
            // A type the call reads from a parameter of its enclosing
            // function holds what the callers pass (issue 5015). The
            // post-traversal pass states one record per distinct call-site
            // value, and the written default only for a parameter no
            // caller ever passes, labeled `parameter` or `default`, never
            // `constant`.
            const pendingUse = {
              kind: "keygenType",
              argumentNode: typeArgument,
              path,
              callSource,
              loc,
              keyLength,
              modulusLength: optionsValue?.modulusLength,
              namedCurve: namedCurveValue,
              isPair: nodeCryptoMethod.includes("KeyPair"),
              ...(curveParameter
                ? { curveNode: namedCurveState.node, curveParameter }
                : {}),
            };
            parameterKeygenUses.push(pendingUse);
            parameterKeygenUseForSite = pendingUse;
          }
          // The key material is recorded whatever the type resolves to: a
          // pair makes both halves and a generateKey makes a key, so a type
          // the resolver cannot read still leaves the material in the BOM,
          // without an algorithm (issue 5015).
          const isPair = nodeCryptoMethod.includes("KeyPair");
          const materialTypes = isPair
            ? ["private-key", "public-key"]
            : typeof typeValue === "string"
              ? keyMaterialTypesForGeneratedType(typeValue)
              : ["key"];
          // The modulus length of an RSA, DSA or finite-field DH key and the
          // length of a symmetric key are the key size; the size of an EC,
          // EdDSA, X25519/X448 or ML key means something else and stays
          // unset, so a weak-key rule never misreads it.
          const isSymmetric = materialTypes.includes("secret-key");
          const lowerType =
            typeof typeValue === "string" ? typeValue.toLowerCase() : undefined;
          const size = isSymmetric
            ? keyLength
            : /^(rsa|rsa-pss|dsa)$/.test(lowerType || "")
              ? optionsValue?.modulusLength
              : lowerType === "dh"
                ? optionsValue?.primeLength
                : undefined;
          // The parameters of an rsa-pss key state the digest its null
          // digest signs with.
          const pssKeyOptions =
            lowerType === "rsa-pss"
              ? {
                  ...(typeof optionsValue?.hashAlgorithm === "string"
                    ? { hashAlgorithm: optionsValue.hashAlgorithm }
                    : {}),
                  ...(typeof optionsValue?.mgf1HashAlgorithm === "string"
                    ? { mgf1HashAlgorithm: optionsValue.mgf1HashAlgorithm }
                    : {}),
                  ...(typeof optionsValue?.saltLength === "number"
                    ? { saltLength: optionsValue.saltLength }
                    : {}),
                }
              : {};
          const siteIndex = createKeySite({
            source: callSource,
            line: loc?.line,
            column: loc?.column,
            materialTypes,
            origins: [{ kind: "generated" }],
            scope: pathScope(path),
            ...(typeof size === "number" ? { size } : {}),
            ...(typeof typeValue === "string"
              ? {
                  algorithm: {
                    name: typeValue,
                    keyLength,
                    modulusLength: optionsValue?.modulusLength,
                    namedCurve: namedCurveValue,
                    ...diffieHellmanKeyParameters(typeValue, optionsValue),
                    ...pssKeyOptions,
                  },
                }
              : {}),
          });
          // The parameterized type of this call resolves once every call
          // site of the file is known; the resolved type then names the key
          // site too (issue 5015).
          if (parameterKeygenUseForSite) {
            parameterKeygenUseForSite.siteIndex = siteIndex;
            parameterKeygenUseForSite = undefined;
          }
          keySiteByNode.set(callNode, siteIndex);
          bindKeyResult(path, siteIndex);
          // The callback form of generateKeyPair hands the halves to its
          // (err, publicKey, privateKey) parameters.
          if (nodeCryptoMethod === "generateKeyPair") {
            bindCallbackParameters(callNode, siteIndex);
          }
        }
        if (["sign", "verify"].includes(nodeCryptoMethod)) {
          const digestValue = resolveScopedValue(callNode.arguments?.[0]);
          const digestString =
            typeof digestValue === "string" && digestValue.trim()
              ? digestValue.trim()
              : undefined;
          // An RSA- prefixed digest name states the digest, not the scheme;
          // the key of the call decides the scheme, so the use carries the
          // digest alone.
          const schemeDigest =
            digestString && /^RSA-/i.test(digestString)
              ? canonicalDigestName(digestString)
              : undefined;
          // The key argument is an options object when the argument denotes
          // one, else the key itself.
          const keyArgumentNode = callNode.arguments?.[2];
          const keyOptionsProperties = optionsObjectPropertiesOf(
            keyArgumentNode,
            callerChain,
          );
          const keyNode = keyOptionsProperties
            ? optionPropertyStateOf(keyOptionsProperties, "key").node
            : keyArgumentNode;
          // crypto.sign and crypto.verify take PKCS #1 v1.5 or PSS; the
          // padding of the options object is carried for the scheme the key
          // decides.
          const paddingDecision = rsaPaddingDecisionOf(
            keyOptionsProperties,
            callerChain,
          );
          const usePadding =
            paddingDecision.state === "resolved"
              ? RSA_SIGN_PADDING_BY_VALUE.get(paddingDecision.value)
              : paddingDecision.state === "unknown"
                ? "unknown"
                : undefined;
          let pssRecordMarker;
          if (schemeDigest && usePadding === "pss") {
            // PSS padding with a name that states an RSA scheme is RSASSA-PSS
            // with the digest while the key is unknown; a tracked key decides
            // instead.
            pssRecordMarker = {};
            const rangeStart = algorithms.length;
            recordCryptoAlgorithm(
              algorithms,
              "rsassa-pss",
              "algorithm",
              operation,
              callSource,
              loc,
            );
            recordCryptoAlgorithm(
              algorithms,
              schemeDigest,
              "hash",
              undefined,
              `${callSource}:hash`,
              loc,
            );
            rsaSchemeRecordRanges.push({
              node: pssRecordMarker,
              start: rangeStart,
              end: algorithms.length,
            });
          }
          recordPendingUse({
            path,
            loc,
            operation,
            callName: callSource,
            algorithmName: undefined,
            hash: schemeDigest ?? digestString,
            keyNode,
            ...(usePadding ? { padding: usePadding } : {}),
            ...(schemeDigest ? { schemeRecordNode: callNode } : {}),
            ...(pssRecordMarker ? { pssRecordMarker } : {}),
            resolveScopedValue,
            synthesizeSecret: false,
          });
        }
        if (
          ["diffieHellman", "encapsulate", "decapsulate"].includes(
            nodeCryptoMethod,
          )
        ) {
          const keyArgumentNode = callNode.arguments?.[0];
          const keyNode =
            nodeCryptoMethod === "diffieHellman"
              ? optionPropertyStateOf(
                  optionsObjectPropertiesOf(keyArgumentNode, callerChain),
                  "privateKey",
                ).node
              : keyArgumentNode;
          recordPendingUse({
            path,
            loc,
            operation,
            callName: callSource,
            algorithmName: undefined,
            hash: undefined,
            keyNode,
            resolveScopedValue,
            synthesizeSecret: false,
          });
        }
        if (
          [
            "publicEncrypt",
            "privateDecrypt",
            "privateEncrypt",
            "publicDecrypt",
          ].includes(nodeCryptoMethod)
        ) {
          // The options argument is followed through names, spreads and
          // TypeScript wrappers; a first argument that denotes no object is
          // the key itself.
          const firstArgumentNode = callNode.arguments?.[0];
          const optionsProperties = optionsObjectPropertiesOf(
            firstArgumentNode,
            callerChain,
          );
          // All four raw RSA calls say RSA whatever their key argument is.
          // An absent padding option means the Node.js default, OAEP for
          // publicEncrypt and privateDecrypt and PKCS #1 v1.5 for
          // privateEncrypt and publicDecrypt; a padding the source states is
          // that padding; a present padding the source does not decide is
          // unknown, and then only the call itself says RSA. A value the
          // call rejects is unknown too.
          const privateSignCall = ["privateEncrypt", "publicDecrypt"].includes(
            nodeCryptoMethod,
          );
          const paddingDecision = rsaPaddingDecisionOf(
            optionsProperties,
            callerChain,
          );
          const paddingByValue = privateSignCall
            ? RSA_SIGN_CALL_PADDING_BY_VALUE
            : RSA_ENCRYPT_PADDING_BY_VALUE;
          const paddingName =
            paddingDecision.state === "resolved"
              ? paddingByValue.get(paddingDecision.value)
              : paddingDecision.state === "absent"
                ? privateSignCall
                  ? "pkcs1v15"
                  : "oaep"
                : "unknown";
          recordCryptoAlgorithm(
            algorithms,
            paddingName === "oaep" ? "id-RSAES-OAEP" : "rsaEncryption",
            "algorithm",
            operation,
            callSource,
            loc,
            { padding: paddingName },
          );
          if (paddingName === "oaep") {
            const oaepHashState = optionPropertyStateOf(
              optionsProperties,
              "oaepHash",
            );
            const oaepHash =
              oaepHashState.state === "resolved"
                ? resolveScopedValue(oaepHashState.node)
                : undefined;
            if (typeof oaepHash === "string" && oaepHash.trim()) {
              recordCryptoAlgorithm(
                algorithms,
                oaepHash,
                "hash",
                undefined,
                `${callSource}:hash`,
                loc,
              );
            } else if (oaepHashState.state === "absent") {
              // With no oaepHash the call runs OAEP with SHA-1, a digest no
              // line of the source names.
              recordCryptoAlgorithm(
                algorithms,
                "sha-1",
                "hash",
                undefined,
                `${callSource}:hash:default`,
                loc,
              );
            }
          }
          const keyNode = optionsProperties
            ? optionPropertyStateOf(optionsProperties, "key").node
            : firstArgumentNode;
          recordPendingUse({
            path,
            loc,
            operation,
            callName: callSource,
            algorithmName: undefined,
            hash: undefined,
            keyNode,
            ...(paddingName ? { padding: paddingName } : {}),
            resolveScopedValue,
            synthesizeSecret: false,
          });
        }
        if (
          ["createSecretKey", "createPrivateKey", "createPublicKey"].includes(
            nodeCryptoMethod,
          )
        ) {
          const materialType =
            nodeCryptoMethod === "createSecretKey"
              ? "secret-key"
              : nodeCryptoMethod === "createPrivateKey"
                ? "private-key"
                : "public-key";
          // The key the call imports can name its algorithm itself: the
          // Node-only raw-seed format carries asymmetricKeyType, and a JWK
          // whose kty is AKP names the algorithm in alg (Node docs,
          // createPrivateKey). The algorithm is recorded like a key-type
          // record, and the key site carries it.
          const keyInput = resolveScopedValue(callNode.arguments?.[0]);
          let statedAlgorithm;
          if (
            keyInput &&
            typeof keyInput === "object" &&
            nodeCryptoMethod !== "createSecretKey"
          ) {
            const format =
              typeof keyInput.format === "string"
                ? keyInput.format.toLowerCase()
                : undefined;
            const asymmetricKeyType =
              typeof keyInput.asymmetricKeyType === "string"
                ? keyInput.asymmetricKeyType
                : undefined;
            if (asymmetricKeyType) {
              statedAlgorithm = asymmetricKeyType;
            } else if (format === "jwk" || keyInput.kty) {
              const jwk =
                typeof keyInput.key === "object" && keyInput.key
                  ? keyInput.key
                  : keyInput;
              if (
                String(jwk.kty || "").toUpperCase() === "AKP" &&
                typeof jwk.alg === "string"
              ) {
                statedAlgorithm = jwk.alg.toLowerCase();
              }
            }
            if (statedAlgorithm) {
              recordCryptoAlgorithm(
                algorithms,
                statedAlgorithm,
                "key-type",
                undefined,
                `${callSource}:key-type`,
                loc,
              );
            }
          }
          const siteIndex = createKeySite({
            source: callSource,
            line: loc?.line,
            column: loc?.column,
            materialTypes: [materialType],
            ...(statedAlgorithm
              ? { algorithm: { name: statedAlgorithm } }
              : {}),
            origins: resolveOriginForArgument(
              callNode.arguments?.[0],
              scopeChainOf(path),
            ),
            scope: pathScope(path),
          });
          keySiteByNode.set(callNode, siteIndex);
          bindKeyResult(path, siteIndex);
        }
      }
      // KeyObject.from(cryptoKey) turns a WebCrypto key into a node KeyObject.
      if (
        calleeChain.endsWith("KeyObject.from") &&
        isNodeCryptoCall(callNode, path)
      ) {
        const siteIndex = createKeySite({
          source: "node:crypto.KeyObject.from",
          line: loc?.line,
          column: loc?.column,
          materialTypes: ["key"],
          origins: resolveOriginForArgument(
            callNode.arguments?.[0],
            scopeChainOf(path),
          ),
          scope: pathScope(path),
        });
        keySiteByNode.set(callNode, siteIndex);
        bindKeyResult(path, siteIndex);
      }
      let webcryptoMethod;
      if (/^(?:globalThis|window|self)\.crypto\.subtle\./.test(calleeChain)) {
        webcryptoMethod = calleeChain.split(".").slice(3).join(".");
      } else if (
        calleeChain.startsWith("crypto.subtle.") &&
        !isShadowedName("crypto", path)
      ) {
        webcryptoMethod = calleeChain.split(".").slice(2).join(".");
      } else {
        const calleeParts = calleeChain.split(".");
        const isAlias = isLiveAlias(calleeParts[0], path);
        if (isAlias && subtleAliases.has(calleeParts[0])) {
          webcryptoMethod = calleeParts.slice(1).join(".");
        } else if (
          isAlias &&
          webcryptoAliases.has(calleeParts[0]) &&
          calleeParts[1] === "subtle"
        ) {
          webcryptoMethod = calleeParts.slice(2).join(".");
        } else if (
          calleeParts[1] === "webcrypto" &&
          calleeParts[2] === "subtle" &&
          isNodeCryptoWebcryptoChain(
            callee,
            calleeChain.split(".").slice(0, 3).join("."),
            "webcrypto.subtle",
            cryptoModuleAliases,
            path,
            isLiveAlias,
          )
        ) {
          // crypto.webcrypto.subtle.generateKey(...) and
          // require('node:crypto').webcrypto.subtle.generateKey(...).
          webcryptoMethod = calleeParts.slice(3).join(".");
        }
      }
      if (webcryptoMethod && WEBCRYPTO_METHOD_OPERATIONS.has(webcryptoMethod)) {
        const operation = WEBCRYPTO_METHOD_OPERATIONS.get(webcryptoMethod);
        const webcryptoSource = `webcrypto.${webcryptoMethod}`;
        const algorithmIndex =
          WEBCRYPTO_ALGORITHM_ARGUMENT_INDEX.get(webcryptoMethod) ?? 0;
        const algorithmValue = optionsOrValueOf(
          callNode.arguments?.[algorithmIndex],
          callerChain,
          resolveScopedValue,
        );
        const usagesIndex =
          WEBCRYPTO_USAGES_ARGUMENT_INDEX.get(webcryptoMethod);
        const usageOperations =
          usagesIndex === undefined
            ? undefined
            : usageOperationsFromValue(
                resolveScopedValue(callNode.arguments?.[usagesIndex]),
              );
        if (
          webcryptoMethod === "generateKey" ||
          webcryptoMethod === "importKey"
        ) {
          // The key type the call states; importKey operates through its
          // usages array, generateKey also generates. A namedCurve the
          // call reads from a parameter of its enclosing function waits
          // for the post-traversal resolution, exactly like the
          // generateKeyPairSync curve (#5015): a bare ECDSA record beside
          // the curve-specific ones would state a key with no curve.
          const webcryptoProperties =
            webcryptoMethod === "generateKey"
              ? optionsObjectPropertiesOf(
                  callNode.arguments?.[algorithmIndex],
                  callerChain,
                )
              : undefined;
          const parameterNodeOf = (propertyName) => {
            const state = optionPropertyStateOf(
              webcryptoProperties,
              propertyName,
            );
            return state?.state === "resolved" &&
              state.node?.type === "Identifier" &&
              typeof algorithmValue?.[propertyName] !== "string" &&
              enclosingFunctionParameter(path, state.node.name)
              ? state.node
              : undefined;
          };
          const curveNode = webcryptoProperties
            ? parameterNodeOf("namedCurve")
            : undefined;
          const nameNode = webcryptoProperties
            ? parameterNodeOf("name")
            : undefined;
          const webcryptoPending =
            curveNode && typeof algorithmValue?.name === "string"
              ? {
                  kind: "webcryptoCurve",
                  argumentNode: curveNode,
                  algorithmName: algorithmValue.name,
                }
              : nameNode
                ? { kind: "webcryptoName", argumentNode: nameNode }
                : undefined;
          if (webcryptoPending) {
            Object.assign(webcryptoPending, {
              path,
              callSource: webcryptoSource,
              loc,
            });
            parameterKeygenUses.push(webcryptoPending);
          } else {
            recordCryptoAlgorithmsFromValue(
              algorithms,
              algorithmValue,
              "key-type",
              webcryptoMethod === "generateKey" ? "keygen" : undefined,
              webcryptoSource,
              loc,
              { usageOperations },
            );
          }
          const formatValue =
            webcryptoMethod === "importKey"
              ? resolveScopedValue(callNode.arguments?.[0])
              : undefined;
          recordWebCryptoKeyMaterialSite({
            path,
            callNode,
            loc,
            source: webcryptoSource,
            algorithmValue,
            format:
              typeof formatValue === "string"
                ? KEY_FORMATS.get(formatValue) || formatValue
                : undefined,
            origins:
              webcryptoMethod === "importKey"
                ? resolveOriginForArgument(
                    callNode.arguments?.[1],
                    scopeChainOf(path),
                  )
                : [],
            origin: webcryptoMethod === "generateKey" ? "generated" : undefined,
          });
          if (webcryptoPending) {
            if (webcryptoPending.kind === "webcryptoName") {
              webcryptoPending.siteIndex = createKeySite({
                source: webcryptoSource,
                line: loc?.line,
                column: loc?.column,
                materialTypes: [],
                origins: [{ kind: "generated" }],
                scope: pathScope(path),
              });
              keySiteByNode.set(callNode, webcryptoPending.siteIndex);
              bindKeyResult(path, webcryptoPending.siteIndex);
            } else {
              webcryptoPending.siteIndex = keySiteByNode.get(callNode);
            }
          }
        } else if (algorithmValue === undefined) {
          // A parameter of the enclosing function: its callers, in this file
          // or in one that imports it, state the algorithm.
          recordAlgorithmArgument(
            path,
            resolveScopedValue,
            callNode.arguments?.[algorithmIndex],
            "algorithm",
            operation,
            webcryptoSource,
            loc,
          );
        } else {
          recordCryptoAlgorithmsFromValue(
            algorithms,
            algorithmValue,
            "algorithm",
            operation,
            webcryptoSource,
            loc,
          );
        }
        if (webcryptoMethod === "deriveKey") {
          const derivedAlgorithmValue = optionsOrValueOf(
            callNode.arguments?.[2],
            callerChain,
            resolveScopedValue,
          );
          const derivedUsages = usageOperationsFromValue(
            resolveScopedValue(callNode.arguments?.[4]),
          );
          recordCryptoAlgorithmsFromValue(
            algorithms,
            derivedAlgorithmValue,
            "derived",
            undefined,
            `${webcryptoSource}:derived`,
            loc,
            { usageOperations: derivedUsages },
          );
          recordWebCryptoKeyMaterialSite({
            path,
            callNode,
            loc,
            source: webcryptoSource,
            algorithmValue: derivedAlgorithmValue,
            origins: [],
            origin: "derived",
          });
          recordPendingUse({
            path,
            loc,
            operation: "keyderive",
            callName: webcryptoSource,
            algorithmName: undefined,
            hash: undefined,
            keyNode: callNode.arguments?.[1],
            resolveScopedValue,
            synthesizeSecret: false,
          });
        }
        if (webcryptoMethod === "unwrapKey") {
          const unwrappedAlgorithmValue = optionsOrValueOf(
            callNode.arguments?.[4],
            callerChain,
            resolveScopedValue,
          );
          recordCryptoAlgorithmsFromValue(
            algorithms,
            unwrappedAlgorithmValue,
            "unwrapped",
            undefined,
            `${webcryptoSource}:unwrapped`,
            loc,
            { usageOperations },
          );
          recordWebCryptoKeyMaterialSite({
            path,
            callNode,
            loc,
            source: webcryptoSource,
            algorithmValue: unwrappedAlgorithmValue,
            format:
              typeof resolveScopedValue(callNode.arguments?.[0]) === "string"
                ? resolveScopedValue(callNode.arguments?.[0])
                : undefined,
            origins: [],
            origin: "unwrapped",
          });
          recordPendingUse({
            path,
            loc,
            operation: "decrypt",
            callName: webcryptoSource,
            algorithmName: undefined,
            hash: undefined,
            keyNode: callNode.arguments?.[2],
            resolveScopedValue,
            synthesizeSecret: false,
          });
        }
        // The calls that take a CryptoKey and act on it.
        const webCryptoKeyUse =
          WEB_CRYPTO_KEY_USE_ARGUMENTS.get(webcryptoMethod);
        if (webCryptoKeyUse) {
          for (const [argumentIndex, useOperation] of webCryptoKeyUse) {
            recordPendingUse({
              path,
              loc,
              operation: useOperation,
              callName: webcryptoSource,
              algorithmName: undefined,
              hash: undefined,
              keyNode: callNode.arguments?.[argumentIndex],
              resolveScopedValue,
              synthesizeSecret: false,
            });
          }
        }
      }
    },
    StringLiteral: (path) => {
      if (
        !libraries.has("node:crypto") &&
        !libraries.has("jose") &&
        !libraries.has("jsonwebtoken")
      ) {
        return;
      }
      const literalValue = String(path?.node?.value || "").trim();
      if (!JWS_ALGORITHM_LITERAL_PATTERN.test(literalValue)) {
        return;
      }
      const parentNode = path.parent;
      const grandParentNode = path.parentPath?.parent;
      const isRelevantContext =
        (parentNode?.type === "AssignmentPattern" &&
          parentNode.right === path.node) ||
        (parentNode?.type === "VariableDeclarator" &&
          parentNode.init === path.node) ||
        (parentNode?.type === "BinaryExpression" &&
          ["===", "=="].includes(parentNode.operator)) ||
        (parentNode?.type === "LogicalExpression" &&
          ["||", "??"].includes(parentNode.operator) &&
          ["AssignmentExpression", "VariableDeclarator"].includes(
            grandParentNode?.type,
          ));
      if (!isRelevantContext) {
        return;
      }
      recordCryptoAlgorithm(
        algorithms,
        literalValue,
        "algorithm",
        undefined,
        "source-literal:jws-algorithm",
        path.node.loc?.start,
      );
    },
  });
  for (const use of parameterAlgorithmUses) {
    for (const callSite of callSitesOfParameter(use)) {
      const argumentNode = callSite.args[use.index];
      if (!argumentNode || argumentNode.type === "SpreadElement") {
        continue;
      }
      noteComputedNames(
        use.loc,
        computedNamesIn(
          [argumentNode],
          callSite.path,
          callSite.resolveScopedValue,
        ),
      );
      recordCryptoAlgorithmsFromValue(
        algorithms,
        callSite.resolveScopedValue(argumentNode),
        use.role,
        use.operation,
        use.source,
        use.loc,
        {
          nameSource: "parameter",
          ...(use.scheme ? { scheme: use.scheme } : {}),
          ...environmentExtra(argumentNode),
        },
      );
    }
  }
  for (const { source: callSource, loc } of unreadHmacCalls) {
    if (
      !algorithms.some(
        (record) =>
          record.source === callSource &&
          record.lineNumber === loc?.line &&
          record.columnNumber === loc?.column,
      )
    ) {
      recordCryptoAlgorithm(
        algorithms,
        "HMAC",
        "algorithm",
        "tag",
        callSource,
        loc,
      );
    }
  }
  // A keygen call whose type or curve reads from a parameter of its
  // enclosing function resolves now that every call site of the file is
  // known (issue 5015): the distinct values the callers pass, one record
  // each, and the written default only for a parameter no caller ever
  // passes, labeled `parameter` or `default`, never `constant`.
  for (const use of parameterKeygenUses) {
    const resolveScopedValue = createScopedStaticValueResolver(
      use.path,
      staticValueByName,
      staticFunctionReturns,
      memberReadGuard,
      followableBindingName,
      staticHelperReturns,
      classFieldValues,
    );
    // kind: keygenCurve. The type is a literal and the namedCurve option
    // reads from a parameter of the enclosing function, so the callers
    // decide the curve the way they decide a parameterized type (issue
    // 5015): one record per distinct call-site value, labeled `parameter`
    // or `default`, and the plain literal-type record only when no caller
    // states a curve.
    if (use.kind === "webcryptoCurve") {
      // A WebCrypto namedCurve a caller decides, like keygenCurve below:
      // one record per distinct call-site value (or the written default),
      // labeled parameter/default.
      const resolved = enclosingFunctionParameterValuesOf(
        use.argumentNode,
        callSitesOfParameter,
        resolveScopedValue,
        use.path,
      );
      const entries = resolved?.values ?? [];
      const records = entries.length ? entries : [{ nameSource: "literal" }];
      for (const entry of records) {
        const { value, nameSource } = entry ?? {};
        if (value !== undefined && typeof value !== "string") {
          continue;
        }
        recordCryptoAlgorithm(
          algorithms,
          use.algorithmName,
          "key-type",
          "keygen",
          use.callSource,
          use.loc,
          {
            ...(value ? { namedCurve: value } : {}),
            ...(nameSource ? { nameSource } : {}),
          },
        );
      }
      const curve = onlyStringValue(resolved);
      const site = keySites[use.siteIndex];
      if (site && curve) {
        site.algorithm = { ...site.algorithm, namedCurve: curve };
      }
      continue;
    }
    if (use.kind === "webcryptoName") {
      const resolved = enclosingFunctionParameterValuesOf(
        use.argumentNode,
        callSitesOfParameter,
        resolveScopedValue,
        use.path,
      );
      for (const { value, nameSource } of resolved?.values ?? []) {
        if (typeof value === "string") {
          recordCryptoAlgorithm(
            algorithms,
            value,
            "key-type",
            "keygen",
            use.callSource,
            use.loc,
            nameSource ? { nameSource } : {},
          );
        }
      }
      const name = onlyStringValue(resolved);
      const site = keySites[use.siteIndex];
      if (site && name) {
        site.materialTypes = keyMaterialTypesForAlgorithm(
          name,
          undefined,
          true,
        );
        site.algorithm = { name };
      }
      continue;
    }
    if (use.kind === "keygenCurve") {
      const resolved = enclosingFunctionParameterValuesOf(
        use.argumentNode,
        callSitesOfParameter,
        resolveScopedValue,
        use.path,
      );
      const entries = resolved?.values ?? [];
      const records = entries.length ? entries : [{ nameSource: "literal" }];
      for (const entry of records) {
        const { value, nameSource } = entry ?? {};
        if (value !== undefined && typeof value !== "string") {
          continue;
        }
        recordCryptoAlgorithm(
          algorithms,
          use.directType,
          "key-type",
          "keygen",
          use.callSource,
          use.loc,
          {
            keyLength: use.keyLength,
            modulusLength: use.modulusLength,
            ...(value ? { namedCurve: value } : {}),
            ...(nameSource ? { nameSource } : {}),
          },
        );
        const site = keySites[use.siteIndex];
        if (site && value) {
          site.algorithm = { ...site.algorithm, namedCurve: value };
        }
      }
      continue;
    }
    // A type and a namedCurve that both read from parameters of the same
    // function pair per call site, so the curve a caller states is never
    // read against a type another caller chose (issue 5015).
    if (
      use.kind === "keygenType" &&
      use.curveParameter &&
      use.curveParameter.functionPath ===
        enclosingFunctionParameter(use.path, use.argumentNode?.name)
          ?.functionPath
    ) {
      const pairs = enclosingFunctionParameterPairValuesOf(
        enclosingFunctionParameter(use.path, use.argumentNode?.name),
        use.curveParameter,
        callSitesOfParameter,
        resolveScopedValue,
      );
      for (const pair of pairs) {
        if (typeof pair.typeValue !== "string") {
          continue;
        }
        // namedCurve is an EC option (issue 5015), so the curve a
        // caller states pairs only with a call site whose type is EC: an
        // RSA or another non-EC call records its key without a curve, the
        // way the base did.
        const pairTypeIsEc = isEcKeyType(pair.typeValue);
        recordCryptoAlgorithm(
          algorithms,
          pair.typeValue,
          "key-type",
          "keygen",
          use.callSource,
          use.loc,
          {
            keyLength: use.keyLength,
            modulusLength: use.modulusLength,
            ...(pairTypeIsEc && pair.curveValue
              ? { namedCurve: pair.curveValue }
              : {}),
            ...(pair.typeNameSource ? { nameSource: pair.typeNameSource } : {}),
          },
        );
        const site = keySites[use.siteIndex];
        if (site && pairTypeIsEc && pair.curveValue) {
          site.algorithm = { ...site.algorithm, namedCurve: pair.curveValue };
        }
        if (site && !use.isPair) {
          const materialTypes = keyMaterialTypesForGeneratedType(
            pair.typeValue,
          );
          site.materialTypes = materialTypes;
          if (materialTypes.includes("secret-key")) {
            site.size = use.keyLength;
          }
        }
      }
      continue;
    }
    const resolved = enclosingFunctionParameterValuesOf(
      use.argumentNode,
      callSitesOfParameter,
      resolveScopedValue,
      use.path,
    );
    if (use.kind === "ecdh") {
      // A key states one curve, so it takes one only when every caller
      // agrees on it.
      const curve = onlyStringValue(resolved);
      for (const index of curve ? use.sites : []) {
        keySites[index].algorithm = {
          ...keySites[index].algorithm,
          namedCurve: curve,
        };
      }
    }
    for (const entry of resolved?.values ?? []) {
      const { value, nameSource } = entry ?? {};
      if (typeof value !== "string") {
        continue;
      }
      if (use.kind === "ecdh") {
        recordCryptoAlgorithm(
          algorithms,
          "ECDH",
          "algorithm",
          "keygen",
          use.callSource,
          use.loc,
          {
            namedCurve: value,
            ...(nameSource ? { nameSource } : {}),
            ...environmentExtra(use.argumentNode),
          },
        );
        continue;
      }
      // kind: keygenType. The provenance of the curve stands in when the
      // type is a literal but the curve is the part the code reads from a
      // setting or a branch, the way the direct record does. A non-EC type
      // takes no curve: namedCurve is an EC option (issue 5015), so
      // the record and the key site state the key alone.
      const typeIsEc = isEcKeyType(value);
      const typeProvenance = nameSource ? { nameSource } : undefined;
      const curveProvenance =
        typeIsEc && typeof use.namedCurve === "string"
          ? { nameSource: "literal" }
          : undefined;
      recordCryptoAlgorithm(
        algorithms,
        value,
        "key-type",
        "keygen",
        use.callSource,
        use.loc,
        {
          keyLength: use.keyLength,
          modulusLength: use.modulusLength,
          namedCurve: typeIsEc ? use.namedCurve : undefined,
          ...(curveProvenance && !typeProvenance
            ? curveProvenance
            : typeProvenance),
        },
      );
      const site = keySites[use.siteIndex];
      if (site) {
        site.algorithm = {
          name: value,
          ...(typeof use.keyLength === "number"
            ? { keyLength: use.keyLength }
            : {}),
          ...(typeof use.modulusLength === "number"
            ? { modulusLength: use.modulusLength }
            : {}),
          ...(typeIsEc && use.namedCurve !== undefined
            ? { namedCurve: use.namedCurve }
            : {}),
        };
        // A generateKey call states its material kind from the type, so
        // the resolution narrows it the way the direct form would have.
        if (!use.isPair) {
          const materialTypes = keyMaterialTypesForGeneratedType(value);
          site.materialTypes = materialTypes;
          if (materialTypes.includes("secret-key")) {
            site.size = use.keyLength;
          }
        }
      }
    }
  }
  // The scheme records a scheme-bearing RSA digest name made (`RSA-SHA256`
  // as sha256WithRSAEncryption) are taken back for the calls whose key
  // decides the scheme itself: a tracked key of any type, or PSS padding
  // anywhere. Only a call whose key never resolves keeps the name's scheme,
  // which is all that call proves.
  const removeConsumedRsaSchemeRecords = () => {
    if (!rsaSchemeRecordRanges.length) {
      return;
    }
    const removableNodes = new Set();
    for (const use of pendingUses) {
      if (
        use.schemeRecordNode &&
        (use.resolvedTracked || use.padding === "pss")
      ) {
        removableNodes.add(use.schemeRecordNode);
      }
      if (use.pssRecordMarker && use.resolvedTracked) {
        removableNodes.add(use.pssRecordMarker);
      }
    }
    const removeIndexes = new Set();
    for (const range of rsaSchemeRecordRanges) {
      if (!removableNodes.has(range.node)) {
        continue;
      }
      for (let index = range.start; index < range.end; index++) {
        removeIndexes.add(index);
      }
    }
    if (!removeIndexes.size) {
      return;
    }
    let writeIndex = 0;
    for (let index = 0; index < algorithms.length; index++) {
      if (!removeIndexes.has(index)) {
        algorithms[writeIndex++] = algorithms[index];
      }
    }
    algorithms.length = writeIndex;
  };
  // The key passes run once the whole file has been walked: the calls a key
  // flows into may sit above the call that makes it.
  resolveFunctionReturns();
  resolvePendingKeyUses();
  removeConsumedRsaSchemeRecords();
  // A name a call picks from a container states so, and a curve among them
  // that no registry knows is no curve.
  const computedNameOf = (record) => {
    const names = computedNamesByPosition.get(
      `${record.lineNumber}:${record.columnNumber}`,
    );
    return names?.has(record.namedCurve)
      ? record.namedCurve
      : names?.has(record.name)
        ? record.name
        : undefined;
  };
  const namedAlgorithms = algorithms.flatMap((record) => {
    const picked = computedNameOf(record);
    if (picked === undefined) {
      return [record];
    }
    if (
      picked === record.namedCurve &&
      !resolveEllipticCurve(picked).ellipticCurve
    ) {
      return [];
    }
    const { nameSourceDetail: _detail, ...rest } = record;
    return [{ ...rest, nameSource: "computed-member" }];
  });
  const resolvedKeyExports = resolveKeyExports();
  // An exported function that hands one of its parameters to a crypto call:
  // the files that import it decide the algorithm, so the scan joins their
  // literal arguments to this site.
  const parameterSinks = [];
  if (parameterAlgorithmUses.length) {
    const exportedNames = exportedBindingNamesOf(programScope(), keyExports);
    for (const {
      functionName,
      functionPath,
      ...use
    } of parameterAlgorithmUses) {
      const exported = exportedNames.get(functionName);
      if (
        exported &&
        owningScopeOf(functionName, scopeChainOf(functionPath.parentPath)) ===
          programScope()
      ) {
        for (const exportName of exported) {
          parameterSinks.push({
            exportName,
            index: use.index,
            role: use.role,
            operation: use.operation,
            source: use.source,
            scheme: use.scheme,
            line: use.loc?.line,
            column: use.loc?.column,
          });
        }
      }
    }
  }
  const tlsGroups = analyzeTlsSourceSettings(ast, source, {
    contextDir,
    rootDir,
    parserOptions: babelParserOptions,
    filePath,
    projectImports,
  });
  return {
    algorithms: uniqueCryptoAlgorithms(namedAlgorithms),
    libraries: Array.from(libraries).sort(),
    ...(tlsGroups.length ? { tlsGroups } : {}),
    ...(parameterSinks.length ? { parameterSinks } : {}),
    ...(importedLiteralCalls.length ? { importedLiteralCalls } : {}),
    ...(keySites.length || keyUses.length
      ? {
          keys: { sites: keySites, uses: keyUses },
          keyExports: resolvedKeyExports,
        }
      : {}),
  };
}

/**
 * The names a module exports for its own top-level bindings.
 *
 * @param {Object} programNode The Program node
 * @param {Object[]} commonJsExports The module.exports entries of the file
 * @returns {Map<string, string[]>} Export names by local binding name
 */
const exportedBindingNamesOf = (programNode, commonJsExports) => {
  const exported = new Map();
  const add = (localName, exportName) => {
    if (localName && exportName) {
      const names = exported.get(localName) || [];
      if (!names.includes(exportName)) {
        names.push(exportName);
      }
      exported.set(localName, names);
    }
  };
  for (const statement of programNode.body || []) {
    const declaration = statement.declaration;
    if (statement.type === "ExportNamedDeclaration") {
      if (declaration?.id) {
        add(declaration.id.name, declaration.id.name);
      }
      for (const declarator of declaration?.declarations || []) {
        add(declarator.id?.name, declarator.id?.name);
      }
      for (const specifier of statement.source
        ? []
        : statement.specifiers || []) {
        add(specifier.local?.name, specifier.exported?.name);
      }
    } else if (statement.type === "ExportDefaultDeclaration") {
      add(declaration?.id?.name ?? declaration?.name, "default");
    }
  }
  for (const { name, binding } of commonJsExports) {
    add(binding, name);
  }
  return exported;
};

/**
 * Read a JavaScript/TypeScript file from disk and return detected
 * cryptographic algorithms and libraries.
 *
 * @param {string} filePath Path to the JS/TS file to analyze.
 * @param {string} [scanRoot] Directory of the scanned project
 * @param {Object} [projectImports] The import index of the scan, from
 *   createProjectImports
 * @returns {{algorithms: Object[], libraries: string[]}|undefined} Crypto analysis result, or undefined when the file cannot be read.
 */
export const analyzeJsCryptoFile = (
  filePath,
  scanRoot = undefined,
  projectImports = undefined,
) => {
  let source;
  try {
    source = fileToParseableCode(filePath);
  } catch {
    return { algorithms: [], libraries: [] };
  }
  return analyzeJsCryptoSource(source, dirname(filePath), scanRoot, {
    filePath: resolve(filePath),
    projectImports,
  });
};

// Specifier forms a relative import can resolve to in the scanned tree.
const JS_MODULE_EXTENSIONS = [
  "",
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".mts",
  ".cts",
  ".tsx",
  ".jsx",
];

/**
 * Resolve a relative import specifier to a file of the scanned tree, direct
 * file or directory index first.
 *
 * @param {string} fromFile The importing file
 * @param {string} specifier The relative specifier (`./lib/keys`)
 * @param {Set<string>} scannedFiles Absolute paths of the scanned files
 * @returns {string|undefined} The resolved file path
 */
const resolveRelativeImportFile = (fromFile, specifier, scannedFiles) => {
  const base = resolve(dirname(fromFile), specifier);
  for (const extension of JS_MODULE_EXTENSIONS) {
    const candidate = `${base}${extension}`;
    if (scannedFiles.has(candidate)) {
      return candidate;
    }
  }
  // TypeScript imports name the emitted file: ./util.js is util.ts.
  const emitted = /\.([mc]?)js(x?)$/.exec(base);
  if (emitted) {
    const stem = base.slice(0, emitted.index);
    const candidates = [`${stem}.${emitted[1]}ts${emitted[2]}`];
    if (!emitted[1] && !emitted[2]) {
      candidates.push(`${stem}.tsx`);
    }
    for (const candidate of candidates) {
      if (scannedFiles.has(candidate)) {
        return candidate;
      }
    }
  }
  for (const extension of [".js", ".mjs", ".cjs", ".ts", ".tsx"]) {
    const candidate = `${base}/index${extension}`;
    if (scannedFiles.has(candidate)) {
      return candidate;
    }
  }
  return undefined;
};

// The algorithms a file passes, as literals, to a function it imports from
// a sibling module that hands them to a crypto call: recorded at that call,
// one import step, the way a same-file caller is (nameSource `parameter`).
const importedParameterAlgorithms = (src, fileAnalyses, scannedFiles) => {
  const sinksByFile = new Map(
    fileAnalyses
      .filter(({ analysis }) => analysis.parameterSinks)
      .map(({ file, analysis }) => [resolve(file), analysis.parameterSinks]),
  );
  const records = [];
  if (!sinksByFile.size) {
    return records;
  }
  const callCounts = new Map();
  for (const { file, analysis } of fileAnalyses) {
    for (const call of analysis.importedLiteralCalls || []) {
      const target = resolveRelativeImportFile(
        resolve(file),
        call.spec,
        scannedFiles,
      );
      // A whole module called as a function is its default export.
      const exportName = call.exportName === "*" ? "default" : call.exportName;
      for (const sink of sinksByFile.get(target) || []) {
        const name = call.args[sink.index];
        if (sink.exportName !== exportName || name === undefined) {
          continue;
        }
        const count = callCounts.get(sink) || 0;
        if (count >= MAX_CALL_SITES_PER_FUNCTION) {
          continue;
        }
        callCounts.set(sink, count + 1);
        const found = [];
        recordCryptoAlgorithmsFromValue(
          found,
          name,
          sink.role,
          sink.operation,
          sink.source,
          { line: sink.line, column: sink.column },
          {
            nameSource: "parameter",
            ...(sink.scheme ? { scheme: sink.scheme } : {}),
          },
        );
        records.push(
          ...found.map((record) => ({
            ...record,
            fileName: sourceRelativePath(src, target),
          })),
        );
      }
    }
  }
  return records;
};

/**
 * Walk a source tree aggregating cryptographic inventory (algorithms,
 * libraries, and the key sites of the files that use a crypto library) across
 * all JavaScript/TypeScript files found. The one cross-file step of the key
 * analysis resolves here, after every file has been analyzed: a use whose key
 * comes from a relative import links to the key site the module exports.
 *
 * The project's own files are the scope: a dependency's internals belong to
 * that dependency's component, not to the application (issue 4963), so
 * `node_modules` is scanned only when the caller passes
 * `includeNodeModules: true`, and the caller attributes what it finds to the
 * package then. `deep` widens the walk to nested directories, never into the
 * installed libraries.
 *
 * @param {string} src Path to the source directory to scan.
 * @param {boolean|Object} [deep=false] When true, includes nested directories. An object `{ deep, exclude, noIgnore, includeNodeModules }` names the rest.
 * @returns {Promise<{algorithms: Object[], libraries: string[], keys?: {sites: Object[], uses: Object[]}}>} Aggregated crypto inventory (empty arrays when no files are found).
 */
// The path of a scanned file relative to the scan root, with forward slashes
// on every platform, so locations and key bom-refs do not depend on the OS.
const sourceRelativePath = (src, file) =>
  relative(src, file).split(sep).join("/");

// Whether a path relative to the scan root sits inside an installed
// library. Any node_modules segment counts: the innermost one names the
// package that owns the file.
const isNodeModulesPath = (relativePath) =>
  String(relativePath || "")
    .split("/")
    .includes("node_modules");

// A JWK file (RFC 7517) holds key material: kty names the key type and crv
// the curve, so the file yields the key component a code-generated key
// yields (issue 5015). Only the facts are read; a key value of the file is
// never recorded, and an oct key contributes its length in bytes alone.
const MAX_JWK_KEYS_PER_FILE = 64;
// One scan reads at most this many JWK file bytes in total (issue 5015).
const MAX_JWK_TOTAL_BYTES = 8 * 1024 * 1024;
// The JSON files every JavaScript tree carries name no key material, so
// the JWK read skips them by name (issue 5015).
const JWK_SKIPPED_FILE_NAMES = new Set([
  "package.json",
  "package-lock.json",
  "npm-shrinkwrap.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "bun.lock",
  "bun.lockb",
  "deno.json",
  "deno.jsonc",
  "deno.lock",
  "composer.json",
  "composer.lock",
  "gemfile.lock",
  "pnpm-workspace.yaml",
]);
const KEY_FILE_EXTENSIONS = /\.(?:json|jwk|jwks)$/i;
const JWK_OKP_CURVE_NAMES = new Set(["Ed25519", "Ed448", "X25519", "X448"]);
// Curve names RFC 7518 section 6.2.1.1 and the SECG and brainpool families
// name; anything else leaves the key unnamed rather than guessed.
const JWK_EC_CURVE_NAMES = new Set([
  "P-256",
  "P-384",
  "P-521",
  "prime256v1",
  "secp256k1",
  "secp224r1",
  "secp256r1",
  "secp384r1",
  "secp521r1",
  "brainpoolP256r1",
  "brainpoolP384r1",
  "brainpoolP512r1",
]);

// The base64url length of an unpadded JWK value decodes to three quarters of
// its written length (RFC 7515 appendix C); the minimum-octet encoding of
// RFC 7518 makes that the exact byte length.
const jwkValueBytes = (value) =>
  typeof value === "string" ? Math.floor((value.length * 3) / 4) : undefined;

// The ECDH and ECDSA algorithm identifiers JWK files state (RFC 7518
// sections 6.1 and 6.2), so the use a file declares decides the family
// the way a call site would (issue 5015).
const JWK_ECDH_ALGS = /^ECDH-ES(?:\+HKDF-(?:256|512))?$|^ECDH-ES-WRAP-/;
const JWK_ECDSA_ALGS = /^ES(?:256|384|512|256K)$/;

const jwkRecordOf = (value, keyLine, keyIndex) => {
  const kty =
    typeof value?.kty === "string" ? value.kty.toUpperCase() : undefined;
  if (!kty) {
    return undefined;
  }
  const crv = typeof value?.crv === "string" ? value.crv : undefined;
  const use = typeof value?.use === "string" ? value.use : undefined;
  const alg = typeof value?.alg === "string" ? value.alg : undefined;
  let name;
  let namedCurve;
  let keyLength;
  let modulusLength;
  if (kty === "OKP" && JWK_OKP_CURVE_NAMES.has(crv)) {
    name = crv;
  } else if (kty === "EC" && JWK_EC_CURVE_NAMES.has(crv)) {
    name = "ec";
    namedCurve = crv;
    // The file's own use and alg state what the key is for; a key whose
    // file states neither stays in the generic EC family a call site
    // decides.
    if (use === "enc" || JWK_ECDH_ALGS.test(alg ?? "")) {
      name = "ECDH";
    } else if (use === "sig" || JWK_ECDSA_ALGS.test(alg ?? "")) {
      name = "ECDSA";
    }
  } else if (kty === "RSA") {
    name = "rsa";
    // The modulus is encoded in the minimum number of octets (RFC 7518
    // Base64urlUInt), so its written length is the modulus length in bits.
    const modulusBits = jwkValueBytes(value.n) * 8;
    if (modulusBits) {
      keyLength = modulusBits;
      modulusLength = modulusBits;
    }
  }
  return {
    name,
    namedCurve,
    keyLength,
    modulusLength,
    line: keyLine,
    keyIndex,
    materialType:
      kty === "OCT" ? "secret-key" : value.d ? "private-key" : "public-key",
    ...(kty === "OCT" ? { size: jwkValueBytes(value.k) } : {}),
  };
};

const jwkInventoryFromJsonText = (text) => {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return [];
  }
  const jwkValues = [];
  if (Array.isArray(parsed)) {
    for (const entry of parsed) {
      if (entry && typeof entry === "object" && typeof entry.kty === "string") {
        jwkValues.push(entry);
      }
    }
  } else if (parsed && typeof parsed === "object") {
    if (typeof parsed.kty === "string") {
      jwkValues.push(parsed);
    } else if (Array.isArray(parsed.keys)) {
      for (const entry of parsed.keys) {
        if (
          entry &&
          typeof entry === "object" &&
          typeof entry.kty === "string"
        ) {
          jwkValues.push(entry);
        }
      }
    }
  }
  const records = [];
  let cursor = 0;
  for (const [index, value] of jwkValues
    .slice(0, MAX_JWK_KEYS_PER_FILE)
    .entries()) {
    const ktyPosition = text.indexOf('"kty"', cursor);
    const keyLine =
      ktyPosition >= 0
        ? text.slice(0, ktyPosition).split("\n").length
        : undefined;
    if (ktyPosition >= 0) {
      cursor = ktyPosition + 1;
    }
    const record = jwkRecordOf(value, keyLine, index);
    if (record) {
      records.push(record);
    }
  }
  return records;
};

export const detectJsCryptoInventory = async (src, deep = false) => {
  const searchOptions = normalizeAnalyzerSearchOptions(deep);
  // The walk itself stays out of the installed libraries unless the caller
  // turned the library-internals option on, whatever the deep flag does
  // (issue 4963).
  searchOptions.excludeNodeModules = !searchOptions.includeNodeModules;
  let srcFiles = [];
  let jwkFiles = [];
  try {
    // One walk gives the source files and the JSON files whose keys are read
    // as JWK material (issue 5015). The walk groups by extension in list
    // order, so the source files keep the order a source-only walk gives.
    const walkedFiles = getAllFilesByExtensions(
      src,
      // The key-file extensions a JWK (RFC 7517) and JWKS travel under
      // beside .json (issue 5015).
      [...JS_TS_SOURCE_EXTENSIONS, ".json", ".jwk", ".jwks"],
      searchOptions,
    );
    // A pnpm package is reached twice when the walk follows its top-level
    // link, once at the stable path and once through the store: one
    // analysis per real file, and the first path walked (the stable one)
    // names the locations.
    const seenRealPaths = new Set();
    const firstWalkOf = (file) => {
      let key = file;
      try {
        key = realpathSync(file);
      } catch {
        // A file that cannot resolve is still walked.
      }
      if (seenRealPaths.has(key)) {
        return false;
      }
      seenRealPaths.add(key);
      return true;
    };
    srcFiles = walkedFiles
      .filter((file) => !KEY_FILE_EXTENSIONS.test(file))
      .filter(firstWalkOf)
      .sort(compareCodeUnits);
    jwkFiles = walkedFiles
      .filter((file) => KEY_FILE_EXTENSIONS.test(file))
      .filter(firstWalkOf)
      .sort(compareCodeUnits);
    if (!searchOptions.includeNodeModules) {
      const inScope = (file) => {
        const relativePath = sourceRelativePath(src, file);
        return (
          !relativePath.startsWith("../") && !isNodeModulesPath(relativePath)
        );
      };
      srcFiles = srcFiles.filter(inScope);
      jwkFiles = jwkFiles.filter(inScope);
    }
  } catch {
    return { algorithms: [], libraries: [] };
  }
  const algorithms = [];
  const libraries = new Set();
  const tlsGroups = [];
  const fileAnalyses = [];
  // Which files import a module is asked only for an exported function that
  // receives TLS options, and the files are read once for the scan.
  const projectImports = createProjectImports(src);
  for (const file of srcFiles) {
    let analysis;
    try {
      analysis = analyzeJsCryptoFile(file, src, projectImports);
    } catch {
      continue;
    }
    fileAnalyses.push({ file, analysis });
    for (const library of analysis.libraries || []) {
      libraries.add(library);
    }
    for (const algorithm of analysis.algorithms || []) {
      algorithms.push({
        ...algorithm,
        fileName: sourceRelativePath(src, file),
      });
    }
    for (const setting of analysis.tlsGroups || []) {
      tlsGroups.push({
        ...setting,
        fileName: sourceRelativePath(src, file),
      });
    }
  }
  // Export index of the scanned tree: module path → export name → global
  // site indexes, for the one relative-import step a use can take.
  const keys = { sites: [], uses: [] };
  // JWK files (RFC 7517) are read with the same scope rules as the source
  // files: a key stored as JSON is key material the project holds, named by
  // kty and crv (issue 5015). The algorithm each key names is recorded the
  // way a key-type record from a generate call is, so the key component
  // links to it, and a JWK-only algorithm gains its own component.
  let jwkBytesRead = 0;
  for (const jwkFile of jwkFiles) {
    // A manifest or lock file names no key material; skipping it by name
    // keeps the read out of the files every JavaScript tree carries. The
    // reads share one budget, so a tree of large JSON files cannot make
    // the scan crawl (issue 5015).
    if (JWK_SKIPPED_FILE_NAMES.has(basename(jwkFile).toLowerCase())) {
      continue;
    }
    let text;
    try {
      const stats = statSync(jwkFile, { throwIfNoEntry: false });
      if (!stats?.isFile() || stats.size > MAX_JSON_SETTINGS_BYTES) {
        continue;
      }
      if (jwkBytesRead + stats.size > MAX_JWK_TOTAL_BYTES) {
        break;
      }
      jwkBytesRead += stats.size;
      text = readFileSync(jwkFile, "utf-8");
    } catch {
      continue;
    }
    const fileName = sourceRelativePath(src, jwkFile);
    for (const record of jwkInventoryFromJsonText(text)) {
      if (record.name) {
        algorithms.push({
          name: record.name,
          role: "key-type",
          source: "jwk-file",
          fileName,
          lineNumber: record.line,
          ...(record.namedCurve ? { namedCurve: record.namedCurve } : {}),
          ...(record.keyLength !== undefined
            ? { keyLength: record.keyLength }
            : {}),
          ...(record.modulusLength !== undefined
            ? { modulusLength: record.modulusLength }
            : {}),
        });
      }
      keys.sites.push({
        source: "jwk-file",
        line: record.line,
        keyIndex: record.keyIndex,
        fileName,
        materialTypes: [record.materialType],
        origins: [{ kind: "file", path: fileName }],
        scope: "module",
        ...(typeof record.size === "number" ? { size: record.size } : {}),
        ...(record.name
          ? {
              algorithm: {
                name: record.name,
                ...(record.namedCurve ? { namedCurve: record.namedCurve } : {}),
                ...(record.modulusLength !== undefined
                  ? { modulusLength: record.modulusLength }
                  : {}),
              },
            }
          : {}),
      });
    }
  }
  const scannedFiles = new Set(srcFiles.map((file) => resolve(file)));
  algorithms.push(
    ...importedParameterAlgorithms(src, fileAnalyses, scannedFiles),
  );
  const exportsByModulePath = new Map();
  const fileSiteOffsets = new Map();
  for (const { file, analysis } of fileAnalyses) {
    if (!analysis.keys?.sites?.length) {
      continue;
    }
    fileSiteOffsets.set(file, keys.sites.length);
    for (const site of analysis.keys.sites) {
      keys.sites.push({ ...site, fileName: sourceRelativePath(src, file) });
    }
    for (const keyExport of analysis.keyExports || []) {
      const moduleExports = exportsByModulePath.get(resolve(file)) || [];
      moduleExports.push({
        name: keyExport.name,
        refs: keyExport.refs.map((ref) => ({
          ...ref,
          site: ref.site + fileSiteOffsets.get(file),
        })),
      });
      exportsByModulePath.set(resolve(file), moduleExports);
    }
  }
  for (const { file, analysis } of fileAnalyses) {
    // A file that only uses keys (k10 imports its signing key) has no site
    // offset; its uses resolve through the export index alone.
    const offset = fileSiteOffsets.get(file);
    for (const use of analysis.keys?.uses || []) {
      const resolvedRefs = (use.refs || []).map((ref) =>
        ref.import
          ? (() => {
              const targetFile = resolveRelativeImportFile(
                resolve(file),
                ref.import.spec,
                scannedFiles,
              );
              const moduleExports = targetFile
                ? exportsByModulePath.get(targetFile)
                : undefined;
              // A module object used as a key is its default export.
              const exportName =
                ref.import.exportName === "*"
                  ? "default"
                  : ref.import.exportName;
              const keyExport = moduleExports?.find(
                (candidate) => candidate.name === exportName,
              );
              // The half the importer selects, else the one exported.
              return (keyExport?.refs || []).map((exported) => ({
                site: exported.site,
                part: ref.part ?? exported.part,
              }));
            })()
          : [{ site: ref.site + offset, part: ref.part }],
      );
      const validRefs = uniqueKeyRefs(
        resolvedRefs.flat().filter((ref) => ref && ref.site !== undefined),
      );
      if (!validRefs.length) {
        // Anything further than the one step stays unresolved.
        continue;
      }
      keys.uses.push({
        ...use,
        refs: validRefs,
        fileName: sourceRelativePath(src, file),
      });
    }
  }
  return {
    algorithms: uniqueCryptoAlgorithms(algorithms),
    libraries: Array.from(libraries).sort(),
    ...(tlsGroups.length
      ? {
          tlsGroups: tlsGroups.map((setting) => ({
            ...setting,
            groups: [...setting.groups],
          })),
        }
      : {}),
    ...(keys.sites.length || keys.uses.length ? { keys } : {}),
  };
};

/**
 * Detect browser-extension capability signals from source code using Babel AST analysis.
 *
 * @param {string} src Path to the extension source directory
 * @param {boolean} deep When true, includes node_modules and nested directories
 * @returns {{capabilities: string[], indicators: Object<string, string[]>}}
 * `indicators` is keyed by capability category name and contains arrays of
 * detected signal strings (for example property chains and call names).
 */
export const detectExtensionCapabilities = (src, deep = false) => {
  const indicators = {};
  for (const category of CHROMIUM_EXTENSION_CAPABILITY_CATEGORIES) {
    indicators[category] = new Set();
  }
  let srcFiles = [];
  try {
    srcFiles = getAllSrcJSAndTSFiles(src, deep);
  } catch (_err) {
    return { capabilities: [], indicators: {} };
  }
  const addSignalByPatterns = (rawSignal, patternMap) => {
    const signal = String(rawSignal || "").trim();
    if (!signal) {
      return;
    }
    for (const category of Object.keys(patternMap)) {
      const categoryPatterns = patternMap[category];
      const safePatterns = Array.isArray(categoryPatterns)
        ? categoryPatterns
        : [categoryPatterns];
      if (safePatterns.some((pattern) => pattern?.test(signal))) {
        indicators[category].add(signal);
      }
    }
  };
  const addSignal = (rawSignal) => {
    addSignalByPatterns(rawSignal, EXTENSION_CAPABILITY_CHAIN_PATTERNS);
  };
  const addIdentifierSignal = (rawSignal) => {
    addSignalByPatterns(rawSignal, EXTENSION_CAPABILITY_IDENTIFIER_PATTERNS);
  };
  for (const file of srcFiles) {
    try {
      const ast = parseSourceFileAST(file);
      traverse(ast, {
        noScope: true,
        MemberExpression: (path) => {
          addSignal(getMemberChainSignal(path?.node));
        },
        OptionalMemberExpression: (path) => {
          addSignal(getMemberChainSignal(path?.node));
        },
        CallExpression: (path) => {
          addSignal(getMemberChainSignal(path?.node?.callee));
          if (path?.node?.callee?.type === "Identifier") {
            addIdentifierSignal(path.node.callee.name);
          }
        },
        OptionalCallExpression: (path) => {
          addSignal(getMemberChainSignal(path?.node?.callee));
          if (path?.node?.callee?.type === "Identifier") {
            addIdentifierSignal(path.node.callee.name);
          }
        },
        NewExpression: (path) => {
          addSignal(getMemberChainSignal(path?.node?.callee));
          if (path?.node?.callee?.type === "Identifier") {
            addIdentifierSignal(path.node.callee.name);
          }
        },
      });
    } catch (_err) {
      // Skip parse failures and continue scanning
    }
  }
  const capabilityList = [];
  const indicatorMap = {};
  for (const category of CHROMIUM_EXTENSION_CAPABILITY_CATEGORIES) {
    const sortedSignals = Array.from(indicators[category]).sort();
    if (sortedSignals.length) {
      capabilityList.push(category);
      indicatorMap[category] = sortedSignals;
    }
  }
  return { capabilities: capabilityList, indicators: indicatorMap };
};

const MCP_STDIO_TRANSPORT_NAMES = new Set(["StdioServerTransport"]);
const MCP_HTTP_TRANSPORT_NAMES = new Set([
  "NodeStreamableHTTPServerTransport",
  "StreamableHTTPServerTransport",
  "WebStandardsStreamableHTTPServerTransport",
]);
const MCP_STDIO_CLIENT_TRANSPORT_NAMES = new Set(["StdioClientTransport"]);
const MCP_HTTP_CLIENT_TRANSPORT_NAMES = new Set([
  "NodeStreamableHTTPClientTransport",
  "StreamableHTTPClientTransport",
  "SSEClientTransport",
]);
const MCP_AUTH_HELPERS = new Set([
  "requireBearerAuth",
  "mcpAuthMetadataRouter",
  "createProtectedResourceMetadataRouter",
  "setupAuthServer",
]);
const MCP_APP_FACTORIES = new Set(["createMcpExpressApp", "createMcpHandler"]);
const MCP_CLIENT_CONSTRUCTOR_NAMES = new Set([
  "Client",
  "MCPClient",
  "McpClient",
]);
const MCP_ROUTE_METHODS = new Set([
  "all",
  "delete",
  "get",
  "patch",
  "post",
  "put",
  "use",
]);
const MCP_CAPABILITY_FLAGS = new Set(["listChanged", "subscribe"]);
const MCP_CLIENT_USAGE_METHODS = new Set([
  "callTool",
  "complete",
  "connect",
  "getPrompt",
  "listPrompts",
  "listResources",
  "listTools",
  "readResource",
  "subscribe",
]);
const MCP_NETWORK_METHODS = new Set([
  "fetch",
  "get",
  "patch",
  "post",
  "put",
  "request",
]);
const MCP_PROVIDER_IMPORT_PATTERNS = [
  ["anthropic", /^(?:@anthropic-ai\/sdk|anthropic)$/i],
  ["openai", /^(?:openai|@openai\/agents)$/i],
  [
    "google",
    /^(?:@google\/genai|@google\/generative-ai|google-generativeai)$/i,
  ],
  ["mistral", /^@mistralai\/mistralai$/i],
  ["deepseek", /^deepseek$/i],
  ["ollama", /^ollama$/i],
  ["groq", /^groq-sdk$/i],
];
const MCP_PROVIDER_HOST_PATTERNS = [
  ["anthropic", /(?:^|\.)anthropic\.com$/i],
  ["openai", /(?:^|\.)openai\.com$/i],
  ["google", /(?:^|\.)googleapis\.com$/i],
  ["google", /(?:^|\.)generativelanguage\.googleapis\.com$/i],
  ["mistral", /(?:^|\.)mistral\.ai$/i],
  ["deepseek", /(?:^|\.)deepseek\.com$/i],
  ["ollama", /(?:^|\.)ollama\.com$/i],
  ["groq", /(?:^|\.)groq\.com$/i],
  ["xai", /(?:^|\.)x\.ai$/i],
  [
    "aws-bedrock",
    /(?:^|\.)bedrock(?:-runtime)?(?:\.[a-z0-9-]+)?\.amazonaws\.com$/i,
  ],
  ["openrouter", /(?:^|\.)openrouter\.ai$/i],
  ["cerebras", /(?:^|\.)api\.cerebras\.ai$/i],
  ["dashscope", /(?:^|\.)dashscope(?:-intl)?\.aliyuncs\.com$/i],
  ["nvidia-nim", /(?:^|\.)integrate\.api\.nvidia\.com$/i],
];

const providerFamilyFromImportSource = (sourceValue) => {
  if (!sourceValue) {
    return undefined;
  }
  return MCP_PROVIDER_IMPORT_PATTERNS.find(([, pattern]) =>
    pattern.test(sourceValue),
  )?.[0];
};

const providerFamilyFromHost = (hostname) => {
  if (!hostname) {
    return undefined;
  }
  return MCP_PROVIDER_HOST_PATTERNS.find(([, pattern]) =>
    pattern.test(hostname),
  )?.[0];
};

const modelFamilyFromModelName = (modelName) => {
  const normalized = String(modelName || "").toLowerCase();
  if (!normalized) {
    return undefined;
  }
  if (normalized.includes("claude")) {
    return "claude";
  }
  if (normalized.includes("gpt") || /^o[13](?:$|[-:])/u.test(normalized)) {
    return "gpt";
  }
  if (normalized.includes("gemini")) {
    return "gemini";
  }
  if (normalized.includes("llama")) {
    return "llama";
  }
  if (normalized.includes("mistral")) {
    return "mistral";
  }
  if (normalized.includes("command")) {
    return "command";
  }
  if (normalized.includes("deepseek")) {
    return "deepseek";
  }
  if (normalized.includes("qwen")) {
    return "qwen";
  }
  return normalized.split(/[:/,-]/u)[0] || undefined;
};

const providerFamilyFromModelName = (modelName) => {
  const normalized = String(modelName || "").toLowerCase();
  if (normalized.includes("claude")) {
    return "anthropic";
  }
  if (normalized.includes("gpt") || /^o[13](?:$|[-:])/u.test(normalized)) {
    return "openai";
  }
  if (normalized.includes("gemini")) {
    return "google";
  }
  if (normalized.includes("mistral")) {
    return "mistral";
  }
  if (normalized.includes("deepseek")) {
    return "deepseek";
  }
  if (normalized.includes("llama")) {
    return "meta";
  }
  return undefined;
};

const addUniqueProperty = (properties, name, value) => {
  const sanitizedValue = sanitizeBomPropertyValue(name, value);
  if (
    sanitizedValue === undefined ||
    sanitizedValue === null ||
    sanitizedValue === ""
  ) {
    return;
  }
  const normalizedValue =
    typeof sanitizedValue === "string"
      ? sanitizedValue
      : String(sanitizedValue);
  if (
    properties.some(
      (prop) => prop.name === name && prop.value === normalizedValue,
    )
  ) {
    return;
  }
  properties.push({ name, value: normalizedValue });
};

const rootMemberName = (value) => String(value || "").split(".")[0];

const classifyUrlValue = (urlValue) => {
  if (!urlValue || typeof urlValue !== "string") {
    return undefined;
  }
  if (urlValue.startsWith("/")) {
    return {
      exposureType: "local-only",
      hostname: undefined,
      isMcpEndpoint: urlValue.toLowerCase().includes("/mcp"),
      isPublic: false,
      normalized: urlValue,
      providerFamily: undefined,
    };
  }
  try {
    const parsed = new URL(urlValue);
    const hostname = parsed.hostname.toLowerCase();
    const isPublic = !isLocalHost(hostname);
    return {
      exposureType: isPublic ? "networked-public" : "local-only",
      hostname,
      isMcpEndpoint:
        parsed.pathname.toLowerCase().includes("/mcp") ||
        hostname.includes("modelcontextprotocol"),
      isPublic,
      normalized: parsed.toString(),
      providerFamily: providerFamilyFromHost(hostname),
    };
  } catch {
    return undefined;
  }
};

const getUrlStringValue = (node, urlLiteralByAlias) => {
  const literalValue = getLiteralStringValue(node);
  if (literalValue) {
    return literalValue;
  }
  if (node?.type === "Identifier") {
    return urlLiteralByAlias.get(node.name);
  }
  if (
    node?.type === "NewExpression" &&
    node.callee?.type === "Identifier" &&
    node.callee.name === "URL"
  ) {
    return getLiteralStringValue(node.arguments?.[0]);
  }
  return undefined;
};

const recordMcpProvider = (serviceInfo, providerName) => {
  if (!providerName) {
    return;
  }
  serviceInfo.providerNames.add(providerName);
  serviceInfo.providerFamilies.add(providerName);
};

const recordMcpModel = (serviceInfo, modelName) => {
  if (!modelName) {
    return;
  }
  serviceInfo.modelNames.add(modelName);
  const modelFamily = modelFamilyFromModelName(modelName);
  if (modelFamily) {
    serviceInfo.modelFamilies.add(modelFamily);
  }
  const providerFamily = providerFamilyFromModelName(modelName);
  if (providerFamily) {
    serviceInfo.providerFamilies.add(providerFamily);
  }
};

// A URL held in a variable is looked at once per use of the variable. What is
// derived from its text is therefore computed once per distinct URL of a
// service, so that a use costs the same however long the URL is.
const getServiceUrlFacts = (serviceInfo, urlValue) => {
  let urlFacts = serviceInfo.urlFacts.get(urlValue);
  if (!urlFacts) {
    urlFacts = {
      classified: classifyUrlValue(urlValue),
      mentionsMcp: typeof urlValue === "string" && urlValue.includes("/mcp"),
    };
    serviceInfo.urlFacts.set(urlValue, urlFacts);
  }
  return urlFacts;
};

const recordUrlUsage = (
  serviceInfo,
  urlValue,
  usageSignal,
  trackEndpoint = false,
) => {
  const classified = getServiceUrlFacts(serviceInfo, urlValue).classified;
  if (!classified) {
    return;
  }
  if (trackEndpoint || classified.isMcpEndpoint) {
    serviceInfo.endpoints.add(classified.normalized);
  }
  if (classified.hostname) {
    serviceInfo.outboundHosts.add(classified.hostname);
    if (classified.providerFamily) {
      serviceInfo.providerFamilies.add(classified.providerFamily);
    }
  }
  if (classified.isMcpEndpoint) {
    serviceInfo.serviceKinds.add("client");
  }
  if (classified.isPublic) {
    serviceInfo.publicNetwork = true;
  }
  if (classified.exposureType === "local-only") {
    serviceInfo.localOnlySignals += 1;
  }
  if (usageSignal) {
    serviceInfo.usageSignals.add(usageSignal);
  }
};

const mcpFileBaseName = (fileRelativeLoc) =>
  basename(fileRelativeLoc).replace(
    /\.(js|jsx|cjs|mjs|ts|tsx|vue|svelte)$/i,
    "",
  );

const objectExpressionProperty = (astNode, propertyName) => {
  if (astNode?.type !== "ObjectExpression") {
    return undefined;
  }
  return (astNode.properties || []).find((prop) => {
    if (prop.type !== "ObjectProperty") {
      return false;
    }
    return getMemberExpressionPropertyName(prop.key) === propertyName;
  });
};

const objectExpressionStringValue = (astNode, propertyName) =>
  getLiteralStringValue(objectExpressionProperty(astNode, propertyName)?.value);

const ensureMcpService = (servicesByKey, file, fileRelativeLoc) => {
  if (!servicesByKey.has(fileRelativeLoc)) {
    servicesByKey.set(fileRelativeLoc, {
      file,
      fileRelativeLoc,
      name: `${mcpFileBaseName(fileRelativeLoc)}-mcp-server`,
      version: "latest",
      description: undefined,
      endpoints: new Set(),
      transports: new Set(),
      capabilities: new Set(),
      capabilityFlags: new Map(),
      sdkImports: new Set(),
      officialSdk: undefined,
      authenticated: undefined,
      xTrustBoundary: undefined,
      modelNames: new Set(),
      modelFamilies: new Set(),
      providerNames: new Set(),
      providerFamilies: new Set(),
      outboundHosts: new Set(),
      usageSignals: new Set(),
      serviceKinds: new Set(),
      authModes: new Set(),
      publicNetwork: false,
      localOnlySignals: 0,
      authMetadata: new Map(),
      urlFacts: new Map(),
      primitives: [],
      sourceLine: undefined,
    });
  }
  return servicesByKey.get(fileRelativeLoc);
};

const registerCapabilityObject = (serviceInfo, capabilitiesNode) => {
  if (capabilitiesNode?.type !== "ObjectExpression") {
    return;
  }
  for (const prop of capabilitiesNode.properties || []) {
    if (prop.type !== "ObjectProperty") {
      continue;
    }
    const capabilityName = getMemberExpressionPropertyName(prop.key);
    if (!capabilityName) {
      continue;
    }
    serviceInfo.capabilities.add(capabilityName);
    if (prop.value?.type !== "ObjectExpression") {
      continue;
    }
    for (const nestedProp of prop.value.properties || []) {
      if (nestedProp.type !== "ObjectProperty") {
        continue;
      }
      const nestedName = getMemberExpressionPropertyName(nestedProp.key);
      if (!nestedName || !MCP_CAPABILITY_FLAGS.has(nestedName)) {
        continue;
      }
      if (nestedProp.value?.type === "BooleanLiteral") {
        serviceInfo.capabilityFlags.set(
          `${capabilityName}.${nestedName}`,
          String(nestedProp.value.value),
        );
      }
    }
  }
};

const recordMcpSdkImport = (serviceInfo, sourceValue) => {
  const classification = classifyMcpReference(sourceValue);
  if (!classification.isMcp) {
    return;
  }
  serviceInfo.sdkImports.add(sourceValue);
  serviceInfo.usageSignals.add("mcp-sdk-import");
  if (classification.isOfficial) {
    serviceInfo.officialSdk = true;
  } else if (typeof serviceInfo.officialSdk === "undefined") {
    serviceInfo.officialSdk = false;
  }
};

const recordMcpModelProperty = (serviceInfo, propertyNode) => {
  const propertyName = getMemberExpressionPropertyName(propertyNode?.key);
  if (!propertyName) {
    return;
  }
  if (["model", "modelName"].includes(propertyName)) {
    const modelValue = getLiteralStringValue(propertyNode.value);
    recordMcpModel(serviceInfo, modelValue);
  }
  if (["provider", "providerName"].includes(propertyName)) {
    const providerValue = getLiteralStringValue(propertyNode.value);
    recordMcpProvider(serviceInfo, providerValue);
  }
  if (
    ["endpoint", "baseUrl", "baseURL", "resourceServerUrl", "url"].includes(
      propertyName,
    )
  ) {
    const urlValue = getLiteralStringValue(propertyNode.value);
    if (urlValue) {
      recordUrlUsage(serviceInfo, urlValue, "configured-url");
    }
  }
};

const extractAuthMetadata = (astNode) => {
  if (astNode?.type !== "ObjectExpression") {
    return {};
  }
  return {
    authorizationEndpoint: objectExpressionStringValue(
      astNode,
      "authorization_endpoint",
    ),
    issuer: objectExpressionStringValue(astNode, "issuer"),
    tokenEndpoint: objectExpressionStringValue(astNode, "token_endpoint"),
  };
};

const extractServerDefinition = (astNode) => {
  const name = objectExpressionStringValue(astNode, "name");
  const version = objectExpressionStringValue(astNode, "version");
  const description =
    objectExpressionStringValue(astNode, "instructions") ||
    objectExpressionStringValue(astNode, "description");
  return { description, name, version };
};

const recordAuthMetadata = (serviceInfo, metadata) => {
  if (!metadata || typeof metadata !== "object") {
    return;
  }
  if (metadata.authorizationEndpoint) {
    serviceInfo.authMetadata.set(
      "authorization_endpoint",
      metadata.authorizationEndpoint,
    );
  }
  if (metadata.issuer) {
    serviceInfo.authMetadata.set("issuer", metadata.issuer);
  }
  if (metadata.tokenEndpoint) {
    serviceInfo.authMetadata.set("token_endpoint", metadata.tokenEndpoint);
  }
};

const primitiveComponentForMcp = (serviceInfo, primitive) => {
  // The name falls back to the resource URI and also feeds the bom-ref, so it
  // is sanitized like cdx:mcp:resourceUri.
  const rawPrimitiveName = primitive.name || primitive.uri || primitive.role;
  const primitiveName = rawPrimitiveName
    ? String(sanitizeBomPropertyValue("cdx:mcp:resourceUri", rawPrimitiveName))
    : rawPrimitiveName;
  const serviceToken = sanitizeMcpRefToken(serviceInfo.name);
  const primitiveToken = sanitizeMcpRefToken(primitiveName);
  const primitiveRef = `urn:mcp:${primitive.role}:${serviceToken}:${primitiveToken}`;
  const properties = [
    { name: "internal:SrcFile", value: serviceInfo.file },
    { name: "cdx:mcp:role", value: primitive.role },
    { name: "cdx:mcp:serviceRef", value: serviceInfo["bom-ref"] },
  ];
  if (primitive.description) {
    addUniqueProperty(properties, "cdx:mcp:description", primitive.description);
  }
  if (primitive.uri) {
    addUniqueProperty(properties, "cdx:mcp:resourceUri", primitive.uri);
  }
  if (primitive.sourceLine) {
    addUniqueProperty(
      properties,
      "cdx:mcp:sourceLine",
      String(primitive.sourceLine),
    );
  }
  if (primitive.annotations) {
    addUniqueProperty(
      properties,
      "cdx:mcp:toolAnnotations",
      primitive.annotations,
    );
  }
  return {
    "bom-ref": primitiveRef,
    description: String(
      sanitizeBomPropertyValue(
        "cdx:mcp:description",
        primitive.description ||
          `${primitive.role} exposed by ${serviceInfo.name || "mcp-server"}`,
      ) || "",
    ),
    name: primitiveName,
    properties,
    scope: "required",
    tags: ["mcp", `mcp-${primitive.role}`],
    type: "application",
    version: serviceInfo.version || "latest",
  };
};

const inferMcpServiceType = (serviceInfo) => {
  const hasServerSignals =
    serviceInfo.serviceKinds.has("server") ||
    serviceInfo.primitives.length > 0 ||
    serviceInfo.capabilities.size > 0;
  const hasClientSignals =
    serviceInfo.serviceKinds.has("client") ||
    serviceInfo.outboundHosts.size > 0 ||
    serviceInfo.usageSignals.has("client-constructor");
  if (hasServerSignals && hasClientSignals) {
    return "gateway";
  }
  if (hasServerSignals) {
    return "server";
  }
  if (hasClientSignals) {
    return "client";
  }
  return "endpoint";
};

const inferMcpUsageConfidence = (serviceInfo) => {
  if (
    serviceInfo.usageSignals.has("server-constructor") ||
    serviceInfo.usageSignals.has("client-constructor") ||
    serviceInfo.usageSignals.has("registered-tool") ||
    serviceInfo.usageSignals.has("registered-resource")
  ) {
    return "high";
  }
  if (
    serviceInfo.outboundHosts.size ||
    serviceInfo.providerFamilies.size ||
    serviceInfo.modelNames.size
  ) {
    return "medium";
  }
  return "low";
};

const inferMcpExposureType = (serviceInfo) => {
  if (serviceInfo.publicNetwork) {
    return "networked-public";
  }
  if (serviceInfo.endpoints.size) {
    return "local-only";
  }
  if (serviceInfo.outboundHosts.size) {
    return "outbound-only";
  }
  return "code-only";
};

const inferMcpAuthMode = (serviceInfo) => {
  const authModes = new Set(serviceInfo.authModes);
  if (serviceInfo.authMetadata.size) {
    authModes.add("oauth-metadata");
  }
  if (serviceInfo.authenticated === true && !authModes.size) {
    authModes.add("authenticated");
  }
  if (
    serviceInfo.authenticated === false &&
    serviceInfo.transports.has("streamable-http")
  ) {
    authModes.add("none");
  }
  return Array.from(authModes).sort().join(",");
};

const inferMcpReviewNeeded = (serviceInfo, serviceType, exposureType) =>
  serviceInfo.officialSdk === false ||
  exposureType === "networked-public" ||
  serviceType === "gateway" ||
  (serviceType === "client" && serviceInfo.outboundHosts.size > 0);

const serviceObjectForMcp = (serviceInfo) => {
  const serviceName = serviceInfo.name || "mcp-server";
  const serviceVersion = serviceInfo.version || "latest";
  const serviceRef = `urn:service:mcp:${sanitizeMcpRefToken(serviceName)}:${sanitizeMcpRefToken(serviceVersion)}`;
  const properties = [{ name: "internal:SrcFile", value: serviceInfo.file }];
  const serviceType = inferMcpServiceType(serviceInfo);
  const usageConfidence = inferMcpUsageConfidence(serviceInfo);
  const exposureType = inferMcpExposureType(serviceInfo);
  const authMode = inferMcpAuthMode(serviceInfo);
  const reviewNeeded = inferMcpReviewNeeded(
    serviceInfo,
    serviceType,
    exposureType,
  );
  addUniqueProperty(properties, "cdx:mcp:serviceType", serviceType);
  addUniqueProperty(
    properties,
    "cdx:mcp:inventorySource",
    "source-code-analysis",
  );
  addUniqueProperty(properties, "cdx:mcp:usageConfidence", usageConfidence);
  addUniqueProperty(properties, "cdx:mcp:exposureType", exposureType);
  if (serviceInfo.transports.size) {
    addUniqueProperty(
      properties,
      "cdx:mcp:transport",
      Array.from(serviceInfo.transports).sort().join(","),
    );
  }
  addUniqueProperty(
    properties,
    "cdx:mcp:officialSdk",
    serviceInfo.officialSdk === true ? "true" : "false",
  );
  for (const capability of Array.from(serviceInfo.capabilities).sort()) {
    addUniqueProperty(properties, `cdx:mcp:capabilities:${capability}`, "true");
  }
  for (const [flagName, flagValue] of Array.from(
    serviceInfo.capabilityFlags.entries(),
  ).sort((a, b) => a[0].localeCompare(b[0]))) {
    addUniqueProperty(
      properties,
      `cdx:mcp:capabilities:${flagName}`,
      flagValue,
    );
  }
  if (serviceInfo.sdkImports.size) {
    addUniqueProperty(
      properties,
      "cdx:mcp:sdkImports",
      Array.from(serviceInfo.sdkImports).sort().join(","),
    );
  }
  if (serviceInfo.modelNames.size) {
    addUniqueProperty(
      properties,
      "cdx:mcp:modelNames",
      Array.from(serviceInfo.modelNames).sort().join(","),
    );
  }
  if (serviceInfo.modelFamilies.size) {
    addUniqueProperty(
      properties,
      "cdx:mcp:modelFamilies",
      Array.from(serviceInfo.modelFamilies).sort().join(","),
    );
  }
  if (serviceInfo.providerNames.size) {
    addUniqueProperty(
      properties,
      "cdx:mcp:providerNames",
      Array.from(serviceInfo.providerNames).sort().join(","),
    );
  }
  if (serviceInfo.providerFamilies.size) {
    addUniqueProperty(
      properties,
      "cdx:mcp:providerFamilies",
      Array.from(serviceInfo.providerFamilies).sort().join(","),
    );
  }
  if (serviceInfo.outboundHosts.size) {
    addUniqueProperty(
      properties,
      "cdx:mcp:outboundHosts",
      Array.from(serviceInfo.outboundHosts).sort().join(","),
    );
  }
  if (serviceInfo.usageSignals.size) {
    addUniqueProperty(
      properties,
      "cdx:mcp:usageSignals",
      Array.from(serviceInfo.usageSignals).sort().join(","),
    );
  }
  if (authMode) {
    addUniqueProperty(properties, "cdx:mcp:authMode", authMode);
  }
  if (reviewNeeded) {
    addUniqueProperty(properties, "cdx:mcp:reviewNeeded", "true");
  }
  for (const [metadataKey, metadataValue] of Array.from(
    serviceInfo.authMetadata.entries(),
  ).sort((a, b) => a[0].localeCompare(b[0]))) {
    addUniqueProperty(properties, `cdx:mcp:auth:${metadataKey}`, metadataValue);
  }
  addUniqueProperty(
    properties,
    "cdx:mcp:toolCount",
    String(
      serviceInfo.primitives.filter((item) => item.role === "tool").length,
    ),
  );
  addUniqueProperty(
    properties,
    "cdx:mcp:promptCount",
    String(
      serviceInfo.primitives.filter((item) => item.role === "prompt").length,
    ),
  );
  addUniqueProperty(
    properties,
    "cdx:mcp:resourceCount",
    String(
      serviceInfo.primitives.filter((item) =>
        ["resource", "resource-template"].includes(item.role),
      ).length,
    ),
  );
  if (serviceInfo.sourceLine) {
    addUniqueProperty(
      properties,
      "cdx:mcp:sourceLine",
      String(serviceInfo.sourceLine),
    );
  }
  serviceInfo["bom-ref"] = serviceRef;
  return {
    "bom-ref": serviceRef,
    authenticated: serviceInfo.authenticated,
    description: String(
      sanitizeBomPropertyValue(
        "cdx:mcp:description",
        serviceInfo.description || "",
      ) || "",
    ),
    endpoints: Array.from(serviceInfo.endpoints)
      .map((endpoint) => sanitizeBomEndpointUrl(endpoint))
      .filter(Boolean)
      .sort(),
    group: "mcp",
    name: serviceName,
    properties,
    version: serviceVersion,
    "x-trust-boundary": serviceInfo.xTrustBoundary,
  };
};

// Longest MCP server name or version kept from a scanned source. Both are
// source-controlled and repeated in the component of every tool, prompt, and
// resource the server registers.
const MAX_MCP_SERVICE_TEXT_LENGTH = 256;

const limitMcpServiceText = (value) =>
  typeof value === "string" && value.length > MAX_MCP_SERVICE_TEXT_LENGTH
    ? value.slice(0, MAX_MCP_SERVICE_TEXT_LENGTH)
    : value;

const buildMcpInventoryFromServices = (servicesByKey) => {
  const services = [];
  const components = [];
  const dependencies = [];
  for (const serviceInfo of servicesByKey.values()) {
    if (
      !serviceInfo.primitives.length &&
      !serviceInfo.transports.size &&
      !serviceInfo.endpoints.size &&
      !serviceInfo.capabilities.size &&
      !serviceInfo.sourceLine &&
      !serviceInfo.outboundHosts.size &&
      !serviceInfo.usageSignals.size
    ) {
      continue;
    }
    if (
      serviceInfo.endpoints.size &&
      !serviceInfo.transports.has("stdio") &&
      !serviceInfo.transports.size
    ) {
      serviceInfo.transports.add("streamable-http");
    }
    if (
      serviceInfo.transports.has("streamable-http") &&
      typeof serviceInfo.authenticated === "undefined"
    ) {
      serviceInfo.authenticated = false;
    }
    serviceInfo.name = limitMcpServiceText(serviceInfo.name);
    serviceInfo.version = limitMcpServiceText(serviceInfo.version);
    const service = serviceObjectForMcp(serviceInfo);
    services.push(service);
    const providedRefs = [];
    for (const primitive of serviceInfo.primitives) {
      const component = primitiveComponentForMcp(serviceInfo, primitive);
      components.push(component);
      providedRefs.push(component["bom-ref"]);
    }
    if (providedRefs.length) {
      dependencies.push({
        ref: service["bom-ref"],
        dependsOn: [],
        provides: [...new Set(providedRefs)].sort(),
      });
    }
  }
  return { components, dependencies, services };
};

// Capture groups:
// 1 = module path in `from x import y`
// 2 = imported symbols in `from x import y`
// 3 = imported modules in `import x, y`
const PYTHON_IMPORT_PATTERN =
  /^[^\S\n]*(?:from\s+([a-zA-Z0-9_.]+)\s+import\s+([^\n#]+)|import\s+([^\n#]+))/gmu;
// `name = Callee(`, the shape of a server constructor call. The leading \b
// keeps an attempt from starting inside a word, so one pass is linear.
const PYTHON_ASSIGNED_CALL_PATTERN = /\b(\w+)\s*=\s*(\w+)\s*\(/gu;
const PYTHON_DECORATOR_PATTERN = /@([a-zA-Z_][a-zA-Z0-9_]*)\.(\w+)\s*\(/gmu;
const PYTHON_STDIO_PATTERN = /\bstdio_server\s*\(/u;
const PYTHON_HTTP_TRANSPORT_PATTERN = /\b(streamable|sse|http)\b/iu;

const PYTHON_DECORATOR_ROLE_MAP = new Map([
  ["call_tool", "tool"],
  ["get_prompt", "prompt"],
  ["list_prompts", "prompt"],
  ["list_resources", "resource"],
  ["list_tools", "tool"],
  ["prompt", "prompt"],
  ["read_resource", "resource"],
  ["resource", "resource"],
  ["resource_template", "resource-template"],
  ["tool", "tool"],
]);

/**
 * Build a lookup from an offset in the text to its 1-based line number. The
 * line starts are collected once, so each lookup is a binary search.
 *
 * @param {string} text Source text
 * @returns {(a: number) => number} Line number of an offset
 */
const createLineNumberLookup = (text) => {
  const lineStarts = [0];
  let newline = text.indexOf("\n");
  while (newline !== -1) {
    lineStarts.push(newline + 1);
    newline = text.indexOf("\n", newline + 1);
  }
  return (index) => {
    let low = 0;
    let high = lineStarts.length - 1;
    while (low < high) {
      const middle = (low + high + 1) >> 1;
      if (lineStarts[middle] <= index) {
        low = middle;
      } else {
        high = middle - 1;
      }
    }
    return low + 1;
  };
};

/**
 * Find the end of the Python string literal whose opening quote is at index.
 * A single-quoted literal also ends at a newline, where Python would reject
 * it.
 *
 * @param {string} raw Python source
 * @param {number} index Offset of the opening quote
 * @returns {number} Offset just after the literal
 */
const pythonStringEnd = (raw, index) => {
  const quote = raw[index];
  const delimiter = raw.startsWith(quote.repeat(3), index)
    ? quote.repeat(3)
    : quote;
  let cursor = index + delimiter.length;
  while (cursor < raw.length) {
    if (raw[cursor] === "\\") {
      cursor += 2;
      continue;
    }
    if (raw.startsWith(delimiter, cursor)) {
      return cursor + delimiter.length;
    }
    if (delimiter.length === 1 && raw[cursor] === "\n") {
      return cursor;
    }
    cursor += 1;
  }
  return raw.length;
};

/**
 * Pair every "(" of Python source with the ")" that closes it, in one pass.
 * Parentheses inside string literals and comments are skipped, so a "(" in a
 * description does not move the end of the call around it.
 *
 * @param {string} raw Python source
 * @returns {Map<number, number>} Offset of each closing parenthesis by the
 *   offset of its opening one
 */
const matchPythonParentheses = (raw) => {
  const closeByOpen = new Map();
  const openStack = [];
  let index = 0;
  while (index < raw.length) {
    const character = raw[index];
    if (character === "#") {
      const newline = raw.indexOf("\n", index);
      index = newline === -1 ? raw.length : newline;
      continue;
    }
    if (character === '"' || character === "'") {
      index = pythonStringEnd(raw, index);
      continue;
    }
    if (character === "(") {
      openStack.push(index);
    } else if (character === ")" && openStack.length) {
      closeByOpen.set(openStack.pop(), index);
    }
    index += 1;
  }
  return closeByOpen;
};

/**
 * Collect the MCP decorator roles applied to each variable, such as `tool`
 * for `@server.call_tool(...)`, in one pass over the file.
 *
 * @param {string} raw Python source
 * @returns {Map<string, Set<string>>} Roles by decorated variable name
 */
const pythonDecoratorRolesByVarName = (raw) => {
  const rolesByVarName = new Map();
  for (const decoratorMatch of raw.matchAll(PYTHON_DECORATOR_PATTERN)) {
    const primitiveRole = PYTHON_DECORATOR_ROLE_MAP.get(decoratorMatch[2]);
    if (!primitiveRole) {
      continue;
    }
    if (!rolesByVarName.has(decoratorMatch[1])) {
      rolesByVarName.set(decoratorMatch[1], new Set());
    }
    rolesByVarName.get(decoratorMatch[1]).add(primitiveRole);
  }
  return rolesByVarName;
};

const extractPythonNamedString = (argumentText, key) => {
  const directPattern = new RegExp(`${key}\\s*=\\s*["']([^"'\\n]+)["']`, "u");
  const directMatch = argumentText.match(directPattern);
  if (directMatch?.[1]) {
    return directMatch[1];
  }
  const wrappedPattern = new RegExp(
    `${key}\\s*=\\s*[a-zA-Z_][a-zA-Z0-9_.]*\\(\\s*["']([^"'\\n]+)["']`,
    "u",
  );
  return argumentText.match(wrappedPattern)?.[1];
};

const extractFirstPythonString = (argumentText) =>
  argumentText.match(/^\s*["']([^"'\n]+)["']/u)?.[1];

/**
 * Find the `name = Alias(...)` calls of every server constructor alias in
 * one pass. A call that starts inside the arguments of the previous call
 * taken is skipped, so the argument texts taken from one file never add up
 * to more than the file.
 *
 * @param {string} raw Python source
 * @param {Set<string>} aliases Server constructor names
 * @param {Map<number, number>} closeByOpen Parenthesis pairs of the source
 * @returns {Map<string, {argumentText: string, index: number, serviceVarName: string}[]>}
 *   Calls by alias, in file order
 */
const extractPythonCallArguments = (raw, aliases, closeByOpen) => {
  const callsByAlias = new Map();
  let previousCallEnd = -1;
  for (const match of raw.matchAll(PYTHON_ASSIGNED_CALL_PATTERN)) {
    if (!aliases.has(match[2])) {
      continue;
    }
    const callStart = match.index + match[0].length - 1;
    const callEnd = closeByOpen.get(callStart);
    if (callEnd === undefined || callStart < previousCallEnd) {
      continue;
    }
    previousCallEnd = callEnd;
    if (!callsByAlias.has(match[2])) {
      callsByAlias.set(match[2], []);
    }
    callsByAlias.get(match[2]).push({
      argumentText: raw.slice(callStart + 1, callEnd),
      index: match.index,
      serviceVarName: match[1],
    });
  }
  return callsByAlias;
};

/**
 * Find the calls of one function in file order. A call that starts inside
 * the arguments of the previous call taken is skipped, as in
 * extractPythonCallArguments().
 *
 * @param {string} raw Python source
 * @param {string} callName Function name, such as `mtypes.Tool`
 * @param {Map<number, number>} closeByOpen Parenthesis pairs of the source
 * @returns {{argumentText: string, index: number}[]} Calls in file order
 */
const extractPythonFunctionCalls = (raw, callName, closeByOpen) => {
  const callPattern = new RegExp(
    `${callName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*\\(`,
    "gmu",
  );
  const calls = [];
  let previousCallEnd = -1;
  for (const match of raw.matchAll(callPattern)) {
    const callStart = match.index + match[0].length - 1;
    const callEnd = closeByOpen.get(callStart);
    if (callEnd === undefined || callStart < previousCallEnd) {
      continue;
    }
    previousCallEnd = callEnd;
    calls.push({
      argumentText: raw.slice(callStart + 1, callEnd),
      index: match.index,
    });
  }
  return calls;
};

const parsePythonImports = (raw) => {
  const imports = [];
  for (const match of raw.matchAll(PYTHON_IMPORT_PATTERN)) {
    const fromSource = match[1];
    const fromImports = match[2];
    const directImports = match[3];
    if (fromSource && fromImports) {
      for (const importEntry of fromImports.split(",")) {
        const [importedName, localName] = importEntry
          .trim()
          .split(/\sas\s/u)
          .map((value) => value?.trim());
        if (importedName) {
          imports.push({
            importedName,
            localName: localName || importedName,
            sourceValue: fromSource,
          });
        }
      }
      continue;
    }
    for (const importEntry of (directImports || "").split(",")) {
      const [sourceValue, localName] = importEntry
        .trim()
        .split(/\sas\s/u)
        .map((value) => value?.trim());
      if (sourceValue) {
        imports.push({
          importedName: sourceValue.split(".").pop(),
          localName: localName || sourceValue.split(".").pop(),
          sourceValue,
        });
      }
    }
  }
  return imports;
};

// Number of Python primitives registered per role on each service, so an
// unnamed primitive is numbered without recounting the list.
const pythonPrimitiveRoleCounts = new WeakMap();

const registerPythonPrimitive = (
  serviceInfo,
  role,
  name,
  description,
  uri,
  sourceLine,
) => {
  if (!role) {
    return;
  }
  let roleCounts = pythonPrimitiveRoleCounts.get(serviceInfo);
  if (!roleCounts) {
    roleCounts = new Map();
    pythonPrimitiveRoleCounts.set(serviceInfo, roleCounts);
  }
  const roleIndex = (roleCounts.get(role) || 0) + 1;
  roleCounts.set(role, roleIndex);
  const primitiveName = name || uri || `${role}-${roleIndex}`;
  serviceInfo.primitives.push({
    description,
    name: primitiveName,
    role,
    sourceLine,
    uri,
  });
  if (role === "tool") {
    serviceInfo.usageSignals.add("registered-tool");
  }
  if (["resource", "resource-template"].includes(role)) {
    serviceInfo.usageSignals.add("registered-resource");
  }
};

/**
 * Detect MCP server inventory from Python source using import and decorator heuristics.
 *
 * @param {string} src Absolute or relative path to the project source directory
 * @param {boolean} deep When true, also scans nested paths more aggressively
 * @returns {{components: Object[], dependencies: Object[], services: Object[]}}
 */
export const detectPythonMcpInventory = (src, deep = false) => {
  const searchOptions = normalizeAnalyzerSearchOptions(deep);
  const servicesByKey = new Map();
  let srcFiles = [];
  try {
    srcFiles = getAllFiles(
      searchOptions.deep,
      src,
      ".py",
      undefined,
      undefined,
      undefined,
      src,
      searchOptions.exclude,
      searchOptions.noIgnore,
    );
  } catch {
    return { components: [], dependencies: [], services: [] };
  }
  for (const file of srcFiles) {
    let raw;
    try {
      raw = readFileSync(file, "utf-8");
    } catch {
      continue;
    }
    const fileRelativeLoc = relative(src, file);
    const serverConstructorAliases = new Set(["Server", "FastMCP"]);
    const importEntries = parsePythonImports(raw);
    let fileHasMcpImports = false;
    for (const importEntry of importEntries) {
      const sourceValue = importEntry.sourceValue;
      const classification = classifyMcpReference(sourceValue);
      if (!classification.isMcp && !sourceValue.startsWith("mcp")) {
        continue;
      }
      fileHasMcpImports = true;
      const serviceInfo = ensureMcpService(
        servicesByKey,
        file,
        fileRelativeLoc,
      );
      if (sourceValue.startsWith("mcp")) {
        serviceInfo.sdkImports.add(sourceValue);
        serviceInfo.usageSignals.add("mcp-sdk-import");
        serviceInfo.officialSdk = true;
      } else {
        recordMcpSdkImport(serviceInfo, sourceValue);
      }
      if (
        sourceValue.startsWith("mcp.server") ||
        sourceValue === "fastmcp" ||
        /server/i.test(importEntry.importedName || "") ||
        /server/i.test(importEntry.localName || "")
      ) {
        serverConstructorAliases.add(importEntry.localName);
      }
    }
    // Parenthesis pairs, line starts and decorator roles are computed once
    // per file and looked up for each call.
    const closeByOpen = matchPythonParentheses(raw);
    const lineNumberForIndex = createLineNumberLookup(raw);
    const decoratorRolesByVarName = pythonDecoratorRolesByVarName(raw);
    const callsByAlias = extractPythonCallArguments(
      raw,
      serverConstructorAliases,
      closeByOpen,
    );
    for (const alias of serverConstructorAliases) {
      for (const match of callsByAlias.get(alias) || []) {
        const serviceVarName = match.serviceVarName;
        const argumentText = match.argumentText || "";
        const serviceInfo = ensureMcpService(
          servicesByKey,
          file,
          fileRelativeLoc,
        );
        serviceInfo.name =
          extractPythonNamedString(argumentText, "name") ||
          extractFirstPythonString(argumentText) ||
          serviceInfo.name;
        serviceInfo.version =
          extractPythonNamedString(argumentText, "version") ||
          serviceInfo.version;
        serviceInfo.description =
          extractPythonNamedString(argumentText, "instructions") ||
          extractPythonNamedString(argumentText, "description") ||
          serviceInfo.description;
        serviceInfo.serviceKinds.add("server");
        serviceInfo.usageSignals.add("server-constructor");
        serviceInfo.sourceLine = lineNumberForIndex(match.index);
        for (const primitiveRole of decoratorRolesByVarName.get(
          serviceVarName,
        ) || []) {
          if (primitiveRole === "tool") {
            serviceInfo.capabilities.add("tools");
          } else if (primitiveRole === "prompt") {
            serviceInfo.capabilities.add("prompts");
          } else {
            serviceInfo.capabilities.add("resources");
          }
        }
      }
    }
    if (PYTHON_STDIO_PATTERN.test(raw)) {
      const serviceInfo = ensureMcpService(
        servicesByKey,
        file,
        fileRelativeLoc,
      );
      serviceInfo.transports.add("stdio");
    } else if (fileHasMcpImports && PYTHON_HTTP_TRANSPORT_PATTERN.test(raw)) {
      const serviceInfo = ensureMcpService(
        servicesByKey,
        file,
        fileRelativeLoc,
      );
      serviceInfo.transports.add("streamable-http");
    }
    const primitivePatterns = [
      ["mtypes.Tool", "tool"],
      ["mtypes.Prompt", "prompt"],
      ["mtypes.Resource", "resource"],
    ];
    for (const [callName, role] of primitivePatterns) {
      for (const match of extractPythonFunctionCalls(
        raw,
        callName,
        closeByOpen,
      )) {
        const serviceInfo = ensureMcpService(
          servicesByKey,
          file,
          fileRelativeLoc,
        );
        registerPythonPrimitive(
          serviceInfo,
          role,
          extractPythonNamedString(match.argumentText || "", "name"),
          extractPythonNamedString(match.argumentText || "", "description"),
          extractPythonNamedString(match.argumentText || "", "uri"),
          lineNumberForIndex(match.index),
        );
      }
    }
    if (fileHasMcpImports) {
      ensureMcpService(servicesByKey, file, fileRelativeLoc);
    }
  }
  return buildMcpInventoryFromServices(servicesByKey);
};

/**
 * Detect MCP server inventory from JavaScript/TypeScript source using AST analysis.
 *
 * @param {string} src Absolute or relative path to the project source directory
 * @param {boolean} deep When true, also scans nested paths more aggressively
 * @returns {{components: Object[], dependencies: Object[], services: Object[]}}
 */
export const detectMcpInventory = (src, deep = false) => {
  const servicesByKey = new Map();
  let srcFiles = [];
  try {
    srcFiles = getAllSrcJSAndTSFiles(src, deep);
  } catch {
    return { components: [], dependencies: [], services: [] };
  }
  for (const file of srcFiles) {
    const fileRelativeLoc = relative(src, file);
    const serverConstructorAliases = new Set(["McpServer", "MCPServer"]);
    const clientConstructorAliases = new Set(MCP_CLIENT_CONSTRUCTOR_NAMES);
    const authHelperAliases = new Set(MCP_AUTH_HELPERS);
    const httpTransportAliases = new Set(MCP_HTTP_TRANSPORT_NAMES);
    const stdioTransportAliases = new Set(MCP_STDIO_TRANSPORT_NAMES);
    const httpClientTransportAliases = new Set(MCP_HTTP_CLIENT_TRANSPORT_NAMES);
    const stdioClientTransportAliases = new Set(
      MCP_STDIO_CLIENT_TRANSPORT_NAMES,
    );
    const appFactoryAliases = new Set(MCP_APP_FACTORIES);
    const appAliases = new Set();
    const clientAliases = new Set();
    const providerAliases = new Map();
    const transportAliasKinds = new Map();
    const urlLiteralByAlias = new Map();
    const authMetadataByAlias = new Map();
    let fileHasMcpImports = false;
    try {
      const ast = parseSourceFileAST(file);
      traverse(ast, {
        noScope: true,
        ImportDeclaration: (path) => {
          const sourceValue = getLiteralStringValue(path?.node?.source);
          const classification = classifyMcpReference(sourceValue);
          const providerFamily = providerFamilyFromImportSource(sourceValue);
          if (classification.isMcp) {
            fileHasMcpImports = true;
            const serviceInfo = ensureMcpService(
              servicesByKey,
              file,
              fileRelativeLoc,
            );
            recordMcpSdkImport(serviceInfo, sourceValue);
          }
          for (const specifier of path.node.specifiers || []) {
            const localName = specifier.local?.name;
            if (!localName) {
              continue;
            }
            const importedName =
              specifier.type === "ImportSpecifier"
                ? specifier.imported?.name
                : localName;
            if (
              classification.isMcp &&
              (sourceValue?.includes("/server") ||
                /server/i.test(localName) ||
                importedName === "McpServer" ||
                importedName === "Server")
            ) {
              serverConstructorAliases.add(localName);
            }
            if (
              classification.isMcp &&
              (sourceValue?.includes("/client") ||
                /client/i.test(localName) ||
                importedName === "Client")
            ) {
              clientConstructorAliases.add(localName);
            }
            if (MCP_AUTH_HELPERS.has(importedName)) {
              authHelperAliases.add(localName);
            }
            if (MCP_HTTP_TRANSPORT_NAMES.has(importedName)) {
              httpTransportAliases.add(localName);
            }
            if (MCP_STDIO_TRANSPORT_NAMES.has(importedName)) {
              stdioTransportAliases.add(localName);
            }
            if (MCP_HTTP_CLIENT_TRANSPORT_NAMES.has(importedName)) {
              httpClientTransportAliases.add(localName);
            }
            if (MCP_STDIO_CLIENT_TRANSPORT_NAMES.has(importedName)) {
              stdioClientTransportAliases.add(localName);
            }
            if (MCP_APP_FACTORIES.has(importedName)) {
              appFactoryAliases.add(localName);
            }
            if (sourceValue === "express") {
              appFactoryAliases.add(localName);
            }
            if (providerFamily) {
              providerAliases.set(localName, providerFamily);
              const serviceInfo = servicesByKey.get(fileRelativeLoc);
              if (serviceInfo) {
                recordMcpProvider(serviceInfo, providerFamily);
                serviceInfo.usageSignals.add("provider-sdk-import");
              }
            }
          }
        },
        VariableDeclarator: (path) => {
          const idNode = path?.node?.id;
          const initNode = unwrapAwait(path?.node?.init);
          if (!idNode || !initNode) {
            return;
          }
          if (
            initNode.type === "CallExpression" &&
            initNode.callee?.type === "Identifier" &&
            initNode.callee.name === "require"
          ) {
            const sourceValue = getLiteralStringValue(initNode.arguments?.[0]);
            const classification = classifyMcpReference(sourceValue);
            const providerFamily = providerFamilyFromImportSource(sourceValue);
            if (classification.isMcp) {
              fileHasMcpImports = true;
              const serviceInfo = ensureMcpService(
                servicesByKey,
                file,
                fileRelativeLoc,
              );
              recordMcpSdkImport(serviceInfo, sourceValue);
              if (idNode.type === "Identifier") {
                if (
                  sourceValue?.includes("/server") ||
                  /server/i.test(idNode.name)
                ) {
                  serverConstructorAliases.add(idNode.name);
                }
                if (
                  sourceValue?.includes("/client") ||
                  /client/i.test(idNode.name)
                ) {
                  clientConstructorAliases.add(idNode.name);
                }
              }
              for (const moduleName of getNamedImportsFromObjectPattern(
                idNode,
              )) {
                if (MCP_AUTH_HELPERS.has(moduleName)) {
                  authHelperAliases.add(moduleName);
                }
                if (MCP_HTTP_TRANSPORT_NAMES.has(moduleName)) {
                  httpTransportAliases.add(moduleName);
                }
                if (MCP_STDIO_TRANSPORT_NAMES.has(moduleName)) {
                  stdioTransportAliases.add(moduleName);
                }
                if (MCP_HTTP_CLIENT_TRANSPORT_NAMES.has(moduleName)) {
                  httpClientTransportAliases.add(moduleName);
                }
                if (MCP_STDIO_CLIENT_TRANSPORT_NAMES.has(moduleName)) {
                  stdioClientTransportAliases.add(moduleName);
                }
                if (MCP_APP_FACTORIES.has(moduleName)) {
                  appFactoryAliases.add(moduleName);
                }
                if (sourceValue === "express") {
                  appFactoryAliases.add(moduleName);
                }
                if (
                  sourceValue?.includes("/server") ||
                  /server/i.test(moduleName) ||
                  moduleName === "McpServer"
                ) {
                  serverConstructorAliases.add(moduleName);
                }
                if (
                  sourceValue?.includes("/client") ||
                  /client/i.test(moduleName) ||
                  moduleName === "Client"
                ) {
                  clientConstructorAliases.add(moduleName);
                }
              }
            }
            if (providerFamily && idNode.type === "Identifier") {
              providerAliases.set(idNode.name, providerFamily);
              const serviceInfo = servicesByKey.get(fileRelativeLoc);
              if (serviceInfo) {
                recordMcpProvider(serviceInfo, providerFamily);
                serviceInfo.usageSignals.add("provider-sdk-import");
              }
            }
          }
          if (
            idNode.type === "Identifier" &&
            initNode.type === "NewExpression" &&
            initNode.callee?.type === "Identifier" &&
            serverConstructorAliases.has(initNode.callee.name)
          ) {
            const serviceInfo = ensureMcpService(
              servicesByKey,
              file,
              fileRelativeLoc,
            );
            const serverDefinition = extractServerDefinition(
              initNode.arguments?.[0],
            );
            serviceInfo.name = serverDefinition.name || serviceInfo.name;
            serviceInfo.version =
              serverDefinition.version || serviceInfo.version;
            serviceInfo.description =
              serverDefinition.description || serviceInfo.description;
            serviceInfo.sourceLine =
              serviceInfo.sourceLine || path.node.loc?.start?.line;
            serviceInfo.serviceKinds.add("server");
            serviceInfo.usageSignals.add("server-constructor");
            const capabilityNode =
              objectExpressionProperty(initNode.arguments?.[1], "capabilities")
                ?.value ||
              (initNode.arguments?.[1]?.type === "ObjectExpression"
                ? initNode.arguments[1]
                : undefined);
            registerCapabilityObject(serviceInfo, capabilityNode);
          }
          if (
            idNode.type === "Identifier" &&
            initNode.type === "CallExpression" &&
            initNode.callee?.type === "Identifier" &&
            appFactoryAliases.has(initNode.callee.name)
          ) {
            appAliases.add(idNode.name);
          }
          if (
            idNode.type === "Identifier" &&
            initNode.type === "NewExpression" &&
            initNode.callee?.type === "Identifier" &&
            clientConstructorAliases.has(initNode.callee.name)
          ) {
            const serviceInfo = ensureMcpService(
              servicesByKey,
              file,
              fileRelativeLoc,
            );
            clientAliases.add(idNode.name);
            serviceInfo.serviceKinds.add("client");
            serviceInfo.sourceLine =
              serviceInfo.sourceLine || path.node.loc?.start?.line;
            serviceInfo.usageSignals.add("client-constructor");
          }
          if (
            idNode.type === "Identifier" &&
            initNode.type === "NewExpression" &&
            initNode.callee?.type === "Identifier" &&
            providerAliases.has(initNode.callee.name) &&
            servicesByKey.has(fileRelativeLoc)
          ) {
            const serviceInfo = ensureMcpService(
              servicesByKey,
              file,
              fileRelativeLoc,
            );
            recordMcpProvider(
              serviceInfo,
              providerAliases.get(initNode.callee.name),
            );
            serviceInfo.serviceKinds.add("client");
            serviceInfo.usageSignals.add("provider-sdk-client");
          }
          if (
            idNode.type === "Identifier" &&
            initNode.type === "NewExpression" &&
            initNode.callee?.type === "Identifier"
          ) {
            if (httpTransportAliases.has(initNode.callee.name)) {
              transportAliasKinds.set(idNode.name, "streamable-http");
            }
            if (stdioTransportAliases.has(initNode.callee.name)) {
              transportAliasKinds.set(idNode.name, "stdio");
            }
            if (httpClientTransportAliases.has(initNode.callee.name)) {
              transportAliasKinds.set(idNode.name, "streamable-http");
              const serviceInfo = ensureMcpService(
                servicesByKey,
                file,
                fileRelativeLoc,
              );
              serviceInfo.serviceKinds.add("client");
              serviceInfo.usageSignals.add("client-http-transport");
              recordUrlUsage(
                serviceInfo,
                getUrlStringValue(initNode.arguments?.[0], urlLiteralByAlias),
                "outbound-mcp-endpoint",
              );
            }
            if (stdioClientTransportAliases.has(initNode.callee.name)) {
              transportAliasKinds.set(idNode.name, "stdio");
              const serviceInfo = ensureMcpService(
                servicesByKey,
                file,
                fileRelativeLoc,
              );
              serviceInfo.serviceKinds.add("client");
              serviceInfo.usageSignals.add("client-stdio-transport");
            }
            if (initNode.callee.name === "URL") {
              const urlValue = getLiteralStringValue(initNode.arguments?.[0]);
              if (urlValue) {
                urlLiteralByAlias.set(idNode.name, urlValue);
                const classifiedUrl = classifyUrlValue(urlValue);
                if (
                  servicesByKey.has(fileRelativeLoc) ||
                  classifiedUrl?.isMcpEndpoint ||
                  classifiedUrl?.providerFamily
                ) {
                  const serviceInfo = ensureMcpService(
                    servicesByKey,
                    file,
                    fileRelativeLoc,
                  );
                  recordUrlUsage(serviceInfo, urlValue, "configured-url", true);
                  if (urlValue.includes("/mcp")) {
                    serviceInfo.transports.add("streamable-http");
                  }
                }
              }
            }
          }
          if (
            idNode.type === "Identifier" &&
            initNode.type === "ObjectExpression" &&
            (objectExpressionProperty(initNode, "authorization_endpoint") ||
              objectExpressionProperty(initNode, "token_endpoint") ||
              objectExpressionProperty(initNode, "issuer"))
          ) {
            authMetadataByAlias.set(idNode.name, extractAuthMetadata(initNode));
          }
          if (idNode.type === "Identifier") {
            const literalValue = getLiteralStringValue(initNode);
            const serviceInfo = servicesByKey.get(fileRelativeLoc);
            if (literalValue && serviceInfo) {
              if (["model", "modelName"].includes(idNode.name)) {
                recordMcpModel(serviceInfo, literalValue);
              }
              if (["provider", "providerName"].includes(idNode.name)) {
                recordMcpProvider(serviceInfo, literalValue);
              }
              if (
                [
                  "endpoint",
                  "mcpEndpoint",
                  "resourceServerUrl",
                  "url",
                ].includes(idNode.name)
              ) {
                recordUrlUsage(serviceInfo, literalValue, "configured-url");
              }
            }
            if (
              providerAliases.has(idNode.name) &&
              servicesByKey.has(fileRelativeLoc)
            ) {
              const serviceInfo = ensureMcpService(
                servicesByKey,
                file,
                fileRelativeLoc,
              );
              recordMcpProvider(serviceInfo, providerAliases.get(idNode.name));
            }
          }
        },
        ObjectProperty: (path) => {
          const serviceInfo = servicesByKey.get(fileRelativeLoc);
          if (!serviceInfo) {
            return;
          }
          recordMcpModelProperty(serviceInfo, path.node);
        },
        NewExpression: (path) => {
          if (path?.node?.callee?.type !== "Identifier") {
            return;
          }
          const serviceInfo = servicesByKey.get(fileRelativeLoc);
          if (!serviceInfo) {
            return;
          }
          if (httpTransportAliases.has(path.node.callee.name)) {
            serviceInfo.transports.add("streamable-http");
          }
          if (stdioTransportAliases.has(path.node.callee.name)) {
            serviceInfo.transports.add("stdio");
          }
          if (httpClientTransportAliases.has(path.node.callee.name)) {
            serviceInfo.serviceKinds.add("client");
            serviceInfo.usageSignals.add("client-http-transport");
            recordUrlUsage(
              serviceInfo,
              getUrlStringValue(path.node.arguments?.[0], urlLiteralByAlias),
              "outbound-mcp-endpoint",
            );
          }
          if (stdioClientTransportAliases.has(path.node.callee.name)) {
            serviceInfo.serviceKinds.add("client");
            serviceInfo.usageSignals.add("client-stdio-transport");
          }
        },
        CallExpression: (path) => {
          const callNode = path?.node;
          if (!callNode) {
            return;
          }
          const serviceInfo = servicesByKey.get(fileRelativeLoc);
          const callee = callNode.callee;
          if (
            callee.type === "Identifier" &&
            authHelperAliases.has(callee.name)
          ) {
            const ensuredService = ensureMcpService(
              servicesByKey,
              file,
              fileRelativeLoc,
            );
            ensuredService.authenticated = true;
            ensuredService.xTrustBoundary = true;
            ensuredService.usageSignals.add("auth-helper");
            if (callee.name === "requireBearerAuth") {
              ensuredService.authModes.add("bearer");
            }
            if (callee.name === "mcpAuthMetadataRouter") {
              ensuredService.authModes.add("oauth-metadata");
            }
            if (callee.name === "createProtectedResourceMetadataRouter") {
              ensuredService.authModes.add("protected-resource-metadata");
            }
            if (
              callNode.arguments?.[0]?.type === "ObjectExpression" &&
              callee.name === "mcpAuthMetadataRouter"
            ) {
              const authMetadataNode = objectExpressionProperty(
                callNode.arguments[0],
                "oauthMetadata",
              )?.value;
              if (authMetadataNode?.type === "Identifier") {
                recordAuthMetadata(
                  ensuredService,
                  authMetadataByAlias.get(authMetadataNode.name),
                );
              } else {
                recordAuthMetadata(
                  ensuredService,
                  extractAuthMetadata(authMetadataNode),
                );
              }
              const resourceServerNode = objectExpressionProperty(
                callNode.arguments[0],
                "resourceServerUrl",
              )?.value;
              if (
                resourceServerNode?.type === "Identifier" &&
                urlLiteralByAlias.has(resourceServerNode.name)
              ) {
                recordUrlUsage(
                  ensuredService,
                  urlLiteralByAlias.get(resourceServerNode.name),
                  "configured-url",
                  true,
                );
              }
            }
            return;
          }
          if (callee.type === "Identifier") {
            if (serviceInfo && MCP_NETWORK_METHODS.has(callee.name)) {
              recordUrlUsage(
                serviceInfo,
                getUrlStringValue(callNode.arguments?.[0], urlLiteralByAlias),
                "outbound-network",
              );
            }
            return;
          }
          if (callee.type !== "MemberExpression") {
            return;
          }
          const objectName = getMemberChainString(callee.object);
          const methodName = getMemberExpressionPropertyName(callee.property);
          if (!methodName) {
            return;
          }
          if (methodName === "connect" && serviceInfo) {
            const transportArg = callNode.arguments?.[0];
            if (clientAliases.has(objectName)) {
              serviceInfo.serviceKinds.add("client");
              serviceInfo.usageSignals.add("client-connect");
            }
            if (transportArg?.type === "Identifier") {
              const transportKind = transportAliasKinds.get(transportArg.name);
              if (transportKind) {
                serviceInfo.transports.add(transportKind);
              }
            } else if (
              transportArg?.type === "NewExpression" &&
              transportArg.callee?.type === "Identifier"
            ) {
              if (httpTransportAliases.has(transportArg.callee.name)) {
                serviceInfo.transports.add("streamable-http");
              }
              if (stdioTransportAliases.has(transportArg.callee.name)) {
                serviceInfo.transports.add("stdio");
              }
              if (httpClientTransportAliases.has(transportArg.callee.name)) {
                serviceInfo.serviceKinds.add("client");
                serviceInfo.usageSignals.add("client-connect");
                recordUrlUsage(
                  serviceInfo,
                  getUrlStringValue(
                    transportArg.arguments?.[0],
                    urlLiteralByAlias,
                  ),
                  "outbound-mcp-endpoint",
                );
              }
            }
          }
          if (
            serviceInfo &&
            ["registerPrompt", "registerResource", "registerTool"].includes(
              methodName,
            )
          ) {
            const primitive = {
              annotations: undefined,
              description: undefined,
              name: undefined,
              role:
                methodName === "registerTool"
                  ? "tool"
                  : methodName === "registerPrompt"
                    ? "prompt"
                    : "resource",
              sourceLine: callNode.loc?.start?.line,
              uri: undefined,
            };
            primitive.name = getLiteralStringValue(callNode.arguments?.[0]);
            if (methodName === "registerTool") {
              primitive.description = objectExpressionStringValue(
                callNode.arguments?.[1],
                "description",
              );
              const annotationsNode = objectExpressionProperty(
                callNode.arguments?.[1],
                "annotations",
              )?.value;
              if (annotationsNode?.type === "ObjectExpression") {
                const annotations = {};
                for (const prop of annotationsNode.properties || []) {
                  if (prop.type !== "ObjectProperty") {
                    continue;
                  }
                  const keyName = getMemberExpressionPropertyName(prop.key);
                  const boolValue =
                    prop.value?.type === "BooleanLiteral"
                      ? prop.value.value
                      : undefined;
                  const stringValue = getLiteralStringValue(prop.value);
                  if (keyName && typeof boolValue === "boolean") {
                    annotations[keyName] = boolValue;
                  } else if (keyName && stringValue) {
                    annotations[keyName] = stringValue;
                  }
                }
                if (Object.keys(annotations).length) {
                  primitive.annotations = annotations;
                }
              }
              serviceInfo.capabilities.add("tools");
            } else if (methodName === "registerPrompt") {
              primitive.description = objectExpressionStringValue(
                callNode.arguments?.[1],
                "description",
              );
              serviceInfo.capabilities.add("prompts");
            } else if (methodName === "registerResource") {
              primitive.uri = getLiteralStringValue(callNode.arguments?.[1]);
              primitive.description = objectExpressionStringValue(
                callNode.arguments?.[2],
                "description",
              );
              if (
                primitive.uri?.includes("{") ||
                primitive.uri?.includes("}")
              ) {
                primitive.role = "resource-template";
              }
              serviceInfo.capabilities.add("resources");
            }
            if (primitive.name || primitive.uri) {
              serviceInfo.primitives.push(primitive);
            }
            serviceInfo.serviceKinds.add("server");
            serviceInfo.usageSignals.add(`registered-${primitive.role}`);
            return;
          }
          if (serviceInfo && MCP_CLIENT_USAGE_METHODS.has(methodName)) {
            serviceInfo.serviceKinds.add("client");
            serviceInfo.usageSignals.add(`client-${methodName}`);
          }
          if (
            serviceInfo &&
            appAliases.has(objectName) &&
            MCP_ROUTE_METHODS.has(methodName)
          ) {
            const routePath = getLiteralStringValue(callNode.arguments?.[0]);
            if (routePath?.includes("/mcp")) {
              recordUrlUsage(serviceInfo, routePath, "route-endpoint", true);
              serviceInfo.transports.add("streamable-http");
              serviceInfo.serviceKinds.add("server");
            }
            if (
              routePath?.includes("/.well-known/oauth-authorization-server") ||
              routePath?.includes("/.well-known/oauth-protected-resource")
            ) {
              serviceInfo.authenticated = true;
              serviceInfo.xTrustBoundary = true;
              serviceInfo.authModes.add("oauth-metadata");
              recordUrlUsage(serviceInfo, routePath, "auth-discovery", true);
            }
            for (const arg of callNode.arguments || []) {
              if (
                arg?.type === "Identifier" &&
                authHelperAliases.has(arg.name)
              ) {
                serviceInfo.authenticated = true;
                serviceInfo.xTrustBoundary = true;
                serviceInfo.authModes.add("bearer");
              }
              if (
                arg?.type === "CallExpression" &&
                arg.callee?.type === "Identifier" &&
                authHelperAliases.has(arg.callee.name)
              ) {
                serviceInfo.authenticated = true;
                serviceInfo.xTrustBoundary = true;
                serviceInfo.authModes.add("bearer");
              }
            }
          }
          if (!serviceInfo) {
            return;
          }
          const outboundUrl = getUrlStringValue(
            callNode.arguments?.[0],
            urlLiteralByAlias,
          );
          const objectRootName = rootMemberName(objectName);
          if (providerAliases.has(objectRootName)) {
            recordMcpProvider(serviceInfo, providerAliases.get(objectRootName));
            serviceInfo.serviceKinds.add("client");
            serviceInfo.usageSignals.add("provider-sdk-call");
          }
          if (outboundUrl && MCP_NETWORK_METHODS.has(methodName)) {
            recordUrlUsage(serviceInfo, outboundUrl, "outbound-network");
          }
          if (
            outboundUrl &&
            getServiceUrlFacts(serviceInfo, outboundUrl).mentionsMcp
          ) {
            recordUrlUsage(serviceInfo, outboundUrl, "outbound-mcp-endpoint");
          }
        },
      });
    } catch {
      // Skip parse failures and continue scanning
    }
    if (fileHasMcpImports && !servicesByKey.has(fileRelativeLoc)) {
      ensureMcpService(servicesByKey, file, fileRelativeLoc);
    }
  }
  return buildMcpInventoryFromServices(servicesByKey);
};
