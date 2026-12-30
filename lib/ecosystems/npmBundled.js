// Third-party code inside installed npm packages.
//
// Some npm packages ship compiled programs and Java archives, and the lockfile
// says nothing about the modules those were built from. This collector walks
// the installed packages of a scan and reads what the files themselves state:
// the build information of Go programs, the deps.json of .NET bundles, the
// dependency list of cargo-auditable, the coordinates of Java archives, and
// CycloneDX documents shipped beside them.
//
// The installed tree is untrusted. No file is run and no symbolic link is
// followed out of the scanned directory. A file is recognised by its name or
// its first bytes, and only the headers and the sections that hold a list are
// read, each under a size bound. A file that cannot be read is left out, and
// the others are still reported. The directories visited and the bytes read are
// bounded for the whole scan as well.

import "../core/directoryOrder.js";

import {
  closeSync,
  constants,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
} from "node:fs";
import { basename, join, relative, sep } from "node:path";

import {
  openRegularFile,
  readRegularTextFile,
  realPathWithin,
} from "../core/boundedFile.js";
import {
  getTmpDir,
  isDiscoverableFile,
  safeMkdtempSync,
  safeRmSync,
} from "../core/fs.js";
import { ui } from "../core/ui.js";
import {
  BUNDLED_IN_PROPERTY,
  PACKED_EXECUTABLES_PROPERTY,
  scopeOfOwners,
} from "../inventory/bundledComponents.js";
import { readAuditableCrates } from "../inventory/cargoAuditable.js";
import { flattenComponents } from "../inventory/componentTree.js";
import {
  copyZipEntry,
  isDocumentationJar,
  readJarIdentity,
} from "../inventory/deps.js";
import {
  componentsFromDepsJson,
  readBundledDepsJson,
} from "../inventory/dotnetRuntime.js";
import { readEmbeddedSbomFile } from "../inventory/embeddedSbom.js";
import {
  DECLARATION_OCCURRENCES_PROPERTY,
  pathListProperties,
} from "../inventory/evidenceUtils.js";
import {
  executableFormat,
  readExecutableImages,
  readFileRange,
} from "../inventory/executableSections.js";
import { readGoBuildModules } from "../inventory/goBuildInfo.js";
import { goStdlibComponent } from "../inventory/goToolchain.js";
import {
  fallbackBomRef,
  goModulePurl,
  goStdlibPurl,
  npmPurl,
  tryBuildPurl,
} from "../inventory/purl.js";
import {
  chargeSbomElementBudgets,
  createSbomElementBudget,
  MAX_EMBEDDED_ELEMENTS,
  MAX_EMBEDDED_ELEMENTS_PER_PACKAGE,
  markSbomDocumentComponents,
} from "../inventory/sbomDocument.js";
import { isUpxPacked } from "../inventory/upxHeader.js";
import { inferJarCoordinates } from "./ecosystems.js";

const MAX_PACKAGE_JSON_BYTES = 5 * 1024 * 1024;
const MAX_DEPS_JSON_BYTES = 8 * 1024 * 1024;
const MAX_NESTED_JAR_BYTES = 64 * 1024 * 1024;
const MAX_NESTED_JARS_BYTES = 1024 * 1024 * 1024;
// One npm package may use this part of it, so that the others keep a share.
const NESTED_JARS_SHARE = 1 / 4;
// The directories of a large monorepo with all its packages installed stay
// below this. The bounds count work and not time, so that a slow machine lists
// the same components as a fast one.
const MAX_DIRECTORIES = 500_000;
// What the headers and data sections of one program may add up to, and what is
// read from all files together.
const MAX_BYTES_PER_PROGRAM = 128 * 1024 * 1024;
const MAX_BYTES = 4 * 1024 * 1024 * 1024;

// The directories below node_modules where pnpm, Yarn, Bun and Deno keep the
// packages when node_modules itself holds links to them. Each package has a
// directory of its own there, with the package below its node_modules.
const STORE_DIRECTORIES = new Set([".pnpm", ".store", ".bun", ".deno"]);

// Files that are text or media by their name are never opened. Everything else
// is recognised by its first bytes.
const IGNORED_EXTENSIONS = new Set(
  (
    "js cjs mjs jsx ts cts mts tsx map json json5 jsonc md mdx markdown txt css " +
    "scss sass less styl html htm xml svg png jpg jpeg gif webp ico woff woff2 " +
    "ttf otf eot yml yaml toml lock flow vue svelte graphql proto d snap log " +
    "coffee ls c cc cpp cxx h hh hpp hxx m mm py pyc rb rbi rbs php java kt " +
    "scala go rs cs swift lua sh bash zsh fish bat cmd ps1 gyp gypi mk cmake " +
    "class wasm zip gz tgz bz2 xz br zst pdf csv tsv sha256 sha512 sig asc pem " +
    "crt applescript editorconfig npmignore eslintrc prettierrc nycrc gitignore"
  ).split(" "),
);

// Directories whose CycloneDX documents are samples and describe something
// other than the package that holds them.
const SAMPLE_DIRECTORIES = new Set([
  "__fixtures__",
  "__tests__",
  "doc",
  "docs",
  "example",
  "examples",
  "fixtures",
  "sample",
  "samples",
  "spec",
  "test",
  "testdata",
  "tests",
]);

// The component types of a shipped CycloneDX document that name software.
const SOFTWARE_TYPES = new Set([
  "application",
  "framework",
  "library",
  "operating-system",
  "platform",
]);

const OPEN_FLAGS =
  constants.O_RDONLY |
  (constants.O_NOFOLLOW || 0) |
  (constants.O_NONBLOCK || 0);

function listDirectory(dir) {
  try {
    return readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
}

function extensionOf(name) {
  const dot = name.lastIndexOf(".");
  return dot === -1 ? "" : name.slice(dot + 1);
}

/**
 * Tell from its name what a file may hold.
 *
 * @param {string} name File name
 * @returns {"jar"|"sbom"|"deps"|"program"|undefined} `program` stands for a
 *   file whose first bytes decide
 */
function kindOfFile(name) {
  const lower = name.toLowerCase();
  if (lower.endsWith(".cdx.json") || lower === "bom.json") {
    return "sbom";
  }
  if (lower.endsWith(".deps.json")) {
    return "deps";
  }
  const extension = extensionOf(lower);
  if (extension === "jar" || extension === "war" || extension === "ear") {
    return "jar";
  }
  return IGNORED_EXTENSIONS.has(extension) ? undefined : "program";
}

function hasExecutableHeader(file, head) {
  let fd;
  try {
    fd = openSync(file, OPEN_FLAGS);
    return (
      readSync(fd, head, 0, head.length, 0) === head.length &&
      executableFormat(head) !== undefined
    );
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      closeSync(fd);
    }
  }
}

/**
 * Find the real path of a directory whose parent is a real path itself.
 *
 * @param {string} path Path of the directory
 * @param {string} scanRoot Directory being scanned
 * @returns {string|undefined} undefined when there is no such directory, or
 *   when a link leads out of the scanned directory
 */
function realDirectory(path, scanRoot) {
  try {
    const stats = lstatSync(path);
    if (stats.isDirectory()) {
      return path;
    }
    const real = stats.isSymbolicLink()
      ? realPathWithin(path, scanRoot)
      : undefined;
    return real && lstatSync(real).isDirectory() ? real : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Find the files of installed npm packages that can hold a list of components.
 *
 * Every package directory is visited once, by its real path. The links that a
 * package manager makes inside node_modules are followed as long as they stay
 * inside the scanned directory. Links inside a package are not followed.
 *
 * @param {string} scanRoot Directory being scanned
 * @param {string[]} projectDirs Directories whose node_modules are searched
 * @param {{left: number}} [directoryBudget] How many directories may be read.
 *   The search ends when they are used up
 * @returns {{dir: string, enclosing: Object|undefined, files: {path: string, kind: string}[]}[]}
 *   the packages with such files. `enclosing` is the package whose own
 *   node_modules holds this one.
 */
export function findBundledFiles(
  scanRoot,
  projectDirs,
  directoryBudget = { left: MAX_DIRECTORIES },
) {
  const packages = [];
  const seenModuleDirs = new Set();
  const seenPackages = new Set();
  // Directories named node_modules that are still to be read.
  const pending = [];
  const head = Buffer.alloc(8);

  const list = (dir) => {
    directoryBudget.left -= 1;
    return directoryBudget.left < 0 ? [] : listDirectory(dir);
  };

  // Both take real paths only, so a directory is read once however many links
  // lead to it, and a circle of links ends.
  const queueModules = (dir, enclosing, isStore = false) => {
    if (dir && !seenModuleDirs.has(dir)) {
      seenModuleDirs.add(dir);
      pending.push({ dir, enclosing, isStore });
    }
  };

  const visitPackage = (dir, enclosing) => {
    if (!dir || seenPackages.has(dir)) {
      return;
    }
    seenPackages.add(dir);
    const found = { dir, enclosing, files: [] };
    const directories = [{ path: dir, isSample: false }];
    while (directories.length) {
      const { path, isSample } = directories.pop();
      for (const entry of list(path)) {
        const entryPath = join(path, entry.name);
        if (entry.isDirectory()) {
          if (entry.name === "node_modules") {
            queueModules(entryPath, found);
          } else if (entry.name !== ".git") {
            directories.push({
              path: entryPath,
              isSample: isSample || SAMPLE_DIRECTORIES.has(entry.name),
            });
          }
          continue;
        }
        const kind = entry.isFile() ? kindOfFile(entry.name) : undefined;
        if (
          !kind ||
          (kind === "sbom" && isSample) ||
          (kind === "program" && !hasExecutableHeader(entryPath, head))
        ) {
          continue;
        }
        found.files.push({ path: entryPath, kind });
      }
    }
    if (found.files.length) {
      packages.push(found);
    }
  };

  const visitEntry = (path, entry, enclosing, isStore) => {
    if (entry.isDirectory()) {
      visitPackage(path, enclosing);
      return;
    }
    // The links of a store lead to its other directories, which are all read.
    if (isStore || !entry.isSymbolicLink()) {
      return;
    }
    const real = realPathWithin(path, scanRoot);
    if (!real) {
      return;
    }
    const segments = relative(scanRoot, real).split(sep);
    const at = segments.lastIndexOf("node_modules");
    if (at === -1 || at === segments.length - 1) {
      // The link leads to a member of the workspace, which is no installed
      // package.
      return;
    }
    visitPackage(real, undefined);
    // The packages this one needs are linked beside it.
    queueModules(join(scanRoot, ...segments.slice(0, at + 1)), undefined);
  };

  for (const projectDir of projectDirs) {
    const modules = realPathWithin(join(projectDir, "node_modules"), scanRoot);
    if (modules) {
      queueModules(modules, undefined);
    }
    // Yarn Plug'n'Play unpacks the packages that hold programs here.
    const unplugged = realPathWithin(
      join(projectDir, ".yarn", "unplugged"),
      scanRoot,
    );
    for (const entry of unplugged ? list(unplugged) : []) {
      if (entry.isDirectory()) {
        queueModules(
          realDirectory(join(unplugged, entry.name, "node_modules"), scanRoot),
          undefined,
        );
      }
    }
  }
  while (pending.length) {
    const { dir, enclosing, isStore } = pending.pop();
    for (const entry of list(dir)) {
      const path = join(dir, entry.name);
      if (STORE_DIRECTORIES.has(entry.name) && entry.isDirectory()) {
        for (const stored of list(path)) {
          if (stored.isDirectory() && stored.name !== "node_modules") {
            queueModules(
              realDirectory(join(path, stored.name, "node_modules"), scanRoot),
              undefined,
              true,
            );
            if (entry.name === ".store") {
              visitPackage(
                realDirectory(join(path, stored.name, "package"), scanRoot),
                undefined,
              );
            }
          }
        }
      } else if (entry.name.startsWith("@")) {
        if (entry.isDirectory()) {
          for (const scoped of list(path)) {
            visitEntry(join(path, scoped.name), scoped, enclosing, isStore);
          }
        }
      } else if (!entry.name.startsWith(".")) {
        visitEntry(path, entry, enclosing, isStore);
      }
    }
  }
  return packages;
}

/**
 * Whether a package is published with another one inside it.
 *
 * @param {Object} manifest package.json of the outer package
 * @param {string} name Name of the directory of the inner one below the
 *   node_modules of the outer one
 * @returns {boolean} True when the manifest names it as a bundled dependency
 */
function shipsDependency(manifest, name) {
  const bundled = manifest?.bundledDependencies ?? manifest?.bundleDependencies;
  return Array.isArray(bundled)
    ? bundled.includes(name)
    : bundled === true && Object.hasOwn(manifest.dependencies || {}, name);
}

function withoutQualifiers(purl) {
  return purl.split(/[?#]/)[0];
}

/**
 * Create the lookup from a package directory to the npm component of the BOM
 * that describes it.
 *
 * @param {Object[]} components Components of the BOM
 * @param {string} scanRoot Directory being scanned
 * @returns {(pkg: Object|undefined) => {component: Object, manifest: Object}|undefined}
 */
function createOwnerLookup(components, scanRoot) {
  const byPurl = new Map();
  for (const component of components) {
    if (component?.purl?.startsWith("pkg:npm/")) {
      const key = withoutQualifiers(component.purl);
      if (!byPurl.has(key)) {
        byPurl.set(key, component);
      }
    }
  }
  const manifests = new Map();
  const readManifest = (dir) => {
    if (!manifests.has(dir)) {
      let manifest;
      try {
        manifest = JSON.parse(
          readRegularTextFile(
            join(dir, "package.json"),
            MAX_PACKAGE_JSON_BYTES,
            scanRoot,
          ),
        );
      } catch {
        // A package without a readable manifest belongs to no component.
      }
      manifests.set(dir, manifest);
    }
    return manifests.get(dir);
  };
  return (pkg) => {
    let current = pkg;
    while (current) {
      const manifest = readManifest(current.dir);
      if (
        typeof manifest?.name === "string" &&
        typeof manifest.version === "string"
      ) {
        let component;
        try {
          component = byPurl.get(npmPurl(manifest.name, manifest.version));
        } catch {
          // The name cannot be the one of an npm package.
        }
        if (component) {
          return { component, manifest };
        }
      }
      // A package that is published with its dependencies inside it ships
      // them. Any other package in a nested node_modules was installed there.
      if (
        !current.enclosing ||
        !shipsDependency(
          readManifest(current.enclosing.dir),
          relative(join(current.enclosing.dir, "node_modules"), current.dir)
            .split(sep)
            .join("/"),
        )
      ) {
        return undefined;
      }
      current = current.enclosing;
    }
    return undefined;
  };
}

const evidenceOf = (technique, confidence) => ({ technique, confidence });

/**
 * List what an ELF, Mach-O or PE file states about its contents.
 *
 * @param {string} path Path of the file
 * @param {string} location Path relative to the scanned directory
 * @param {string} scanRoot Directory being scanned
 * @param {{left: number}} byteBudget Bytes that may still be read
 * @returns {{components: Object[], isPacked: boolean, isGo: boolean, hasGoModules: boolean}}
 *   `isPacked` tells that the program was packed with UPX and states nothing
 */
function readProgram(path, location, scanRoot, byteBudget) {
  const result = {
    components: [],
    isPacked: false,
    isGo: false,
    hasGoModules: false,
  };
  const opened = openRegularFile(path, scanRoot);
  if (!opened) {
    return result;
  }
  const allowance = Math.min(MAX_BYTES_PER_PROGRAM, byteBudget.left);
  opened.budget = { left: allowance };
  try {
    if (isUpxPacked(opened, executableFormat(readFileRange(opened, 0, 8)))) {
      result.isPacked = true;
      return result;
    }
    const images = readExecutableImages(opened);
    const programs = readGoBuildModules(opened, images);
    result.isGo = programs.length > 0;
    result.hasGoModules =
      result.isGo && programs.every((program) => program.modules);
    for (const program of programs) {
      const stdlib = goStdlibPurl(program.goVersion);
      if (stdlib) {
        result.components.push({
          type: "library",
          name: "stdlib",
          version: stdlib.slice(stdlib.indexOf("@") + 1),
          purl: stdlib,
          cpe: goStdlibComponent(program.goVersion).cpe,
          licenses: [{ license: { id: "BSD-3-Clause" } }],
        });
      }
      for (const module of program.modules || []) {
        const purl = goModulePurl(module.path, module.version);
        if (purl) {
          result.components.push({
            name: module.path,
            version: module.version,
            purl,
            _integrity: module.sum?.startsWith("h1:")
              ? `sha256-${module.sum.slice(3)}`
              : undefined,
          });
        }
      }
    }
    if (!result.isGo) {
      for (const crate of readAuditableCrates(opened, images)) {
        const { name, version, isPublic } = crate;
        // A purl without a repository names a crate of crates.io.
        const purl = isPublic
          ? tryBuildPurl({ type: "cargo", name, version })
          : undefined;
        if (purl || !isPublic) {
          result.components.push({
            type: "library",
            name,
            version,
            ...(purl ? { purl } : {}),
          });
        }
      }
      result.components.push(
        ...dotnetPackages(readBundledDepsJson(opened, images), location),
      );
    }
    return result;
  } finally {
    byteBudget.left -= allowance - Math.max(0, opened.budget.left);
    closeSync(opened.fd);
  }
}

function dotnetPackages(depsJson, location) {
  return depsJson
    ? componentsFromDepsJson(depsJson, location).map((component) => ({
        type: component.type,
        name: component.name,
        version: component.version,
        purl: component.purl,
        cpe: component.cpe,
        properties: (component.properties || []).filter((property) =>
          property.name.startsWith("cdx:dotnet:"),
        ),
      }))
    : [];
}

/**
 * Split a file name such as `org.msgpack.msgpack-core-0.9.10.jar`, which
 * sbt-native-packager and similar tools write, into Maven coordinates.
 *
 * Where the group ends is not marked in the name. The manifest usually tells:
 * it states the group, or the name of the bundle. When it does not, the last
 * part is taken for the name.
 *
 * @param {string} jarName File name
 * @param {Object} manifest Parsed manifest
 * @returns {{group: string, name: string, version: string, fromFileName: boolean}|undefined}
 *   undefined when the file name does not start with a dotted group
 */
export function coordinatesFromJarName(jarName, manifest) {
  const stem = jarName.replace(/\.[jwe]ar$/i, "");
  const stated = [
    manifest["Implementation-Version"],
    manifest["Bundle-Version"],
    manifest["Specification-Version"],
  ].find((version) => version && stem.endsWith(`-${version}`));
  const at = stated ? stem.length - stated.length - 1 : stem.search(/-\d/);
  const id = at > 0 ? stem.slice(0, at) : "";
  if (id.split(".").length < 2) {
    return undefined;
  }
  const version = stem.slice(at + 1);
  const symbolicName = manifest["Bundle-SymbolicName"]?.split(/[;,]/)[0].trim();
  const fromFileName = !stated;
  for (const group of [
    manifest["Implementation-Vendor-Id"],
    manifest["Implementation-Vendor"],
    symbolicName,
  ]) {
    if (group && id.startsWith(`${group}.`)) {
      return { group, name: id.slice(group.length + 1), version, fromFileName };
    }
  }
  for (const name of [symbolicName, manifest["Bundle-Name"]]) {
    if (name && id.endsWith(`.${name}`)) {
      const group = id.slice(0, -name.length - 1);
      return { group, name, version, fromFileName };
    }
  }
  const dot = id.lastIndexOf(".");
  // `foo.bar-1.0.jar` is as likely an artifact named `foo.bar`.
  return id.indexOf(".") === dot && id !== symbolicName
    ? undefined
    : {
        group: id.slice(0, dot),
        name: id.slice(dot + 1),
        version,
        fromFileName,
      };
}

/**
 * List the Maven packages of a Java archive: the archive itself, the libraries
 * folded into it, and the archives inside it.
 *
 * @param {string} path Path of the archive
 * @param {string} jarName File name of the archive
 * @param {{left: number}[]} nestedBudgets Bytes that may still be unpacked,
 *   for the npm package and for the whole scan
 * @param {boolean} isNested Whether the archive came out of another one
 * @returns {Promise<Object[]>} Components, each with its `_evidence`
 */
async function readJarPackages(path, jarName, nestedBudgets, isNested = false) {
  if (
    isDocumentationJar(jarName) ||
    jarName.endsWith("-tests.jar") ||
    jarName.endsWith("-test-sources.jar")
  ) {
    return [];
  }
  const identity = await readJarIdentity(path, jarName);
  if (!identity) {
    return [];
  }
  const components = [];
  const add = ({ group, name, version }, evidence, properties) => {
    // A descriptor written by hand can still hold unresolved placeholders.
    const isResolved = [group, name, version].every(
      (part) => part && !part.includes("${"),
    );
    const purl = isResolved
      ? tryBuildPurl({
          type: "maven",
          namespace: group,
          name,
          version,
          qualifiers: { type: "jar" },
        })
      : null;
    if (purl) {
      components.push({
        type: "library",
        group,
        name,
        version,
        purl,
        properties,
        _evidence: evidence,
      });
    }
  };
  const fromDescriptor = ({ groupId, artifactId, version }) => ({
    group: groupId,
    name: artifactId,
    version,
  });
  if (identity.own) {
    add(
      fromDescriptor(identity.own),
      evidenceOf("manifest-analysis", 0.5),
      undefined,
    );
  } else {
    const named = coordinatesFromJarName(jarName, identity.manifest);
    if (named) {
      // Without a version in the manifest only the file name speaks for the
      // coordinates, which is not enough for an archive that holds no code.
      if (!named.fromFileName || identity.hasClasses) {
        add(
          named,
          named.fromFileName
            ? evidenceOf("filename", 0.3)
            : evidenceOf("manifest-analysis", 0.4),
          undefined,
        );
      }
    } else if (
      Object.keys(identity.manifest).length &&
      !identity.nestedJars.length
    ) {
      const inferred = inferJarCoordinates(identity.manifest, jarName);
      add(
        inferred,
        evidenceOf(inferred.technique || "manifest-analysis", 0.3),
        undefined,
      );
    }
  }
  for (const properties of identity.embedded) {
    add(fromDescriptor(properties), evidenceOf("manifest-analysis", 0.5), [
      { name: "cdx:maven:shadedInto", value: jarName },
    ]);
  }
  if (identity.nestedJars.length && !isNested) {
    // A dry run writes nothing, and the nested archives stay unread.
    const tempDir = safeMkdtempSync(join(getTmpDir(), "cdxgen-nested-jars-"));
    if (tempDir) {
      try {
        for (const entry of identity.nestedJars) {
          const target = join(tempDir, "nested.jar");
          const limit = Math.min(
            MAX_NESTED_JAR_BYTES,
            ...nestedBudgets.map((budget) => budget.left),
          );
          if (limit <= 0) {
            break;
          }
          const { copied, read } = await copyZipEntry(
            path,
            entry,
            target,
            limit,
          );
          for (const budget of nestedBudgets) {
            budget.left -= read;
          }
          if (copied) {
            components.push(
              ...(await readJarPackages(
                target,
                basename(entry),
                nestedBudgets,
                true,
              )),
            );
          }
        }
      } finally {
        safeRmSync(tempDir, { recursive: true, force: true });
      }
    }
  }
  return components;
}

// The name of a licence without its text, which can run to many lines and
// would be repeated for every module of a program.
function licenseNames(licenses) {
  const names = [];
  for (const entry of Array.isArray(licenses) ? licenses : []) {
    if (entry?.expression) {
      return [{ expression: entry.expression }];
    }
    const { id, name, url } = entry?.license || {};
    if (id) {
      names.push({ license: { id } });
    } else if (name && name !== "CUSTOM") {
      names.push({ license: { name, ...(url ? { url } : {}) } });
    }
  }
  return names.length ? names : undefined;
}

/**
 * Choose the components of a shipped CycloneDX document that the package may
 * be said to contain.
 *
 * The document is a statement by whoever built the package. What the programs
 * beside it state is closer to the truth, so once every Go program of the
 * package has named its modules, a Go module that none of them has is left
 * out. The document may list npm packages because it describes the
 * dependencies of the package rather than its contents. Those are installed on
 * their own and are in the BOM already, so when it lists a declared
 * dependency, its npm packages are left out.
 *
 * @param {Object[]} components Cleaned components of the document
 * @param {{manifest: Object}} owner npm package that ships the document
 * @param {Set<string>|undefined} goPurls Purls the Go programs state, when
 *   they state all of them
 * @returns {Object[]} Components to report
 */
function selectSbomComponents(components, owner, goPurls) {
  const declared = new Set(
    ["dependencies", "optionalDependencies", "peerDependencies"].flatMap(
      (field) => Object.keys(owner.manifest[field] || {}),
    ),
  );
  const npmNameOf = (component) =>
    component.group ? `${component.group}/${component.name}` : component.name;
  const isNpm = (component) => component.purl?.startsWith("pkg:npm/");
  const describesDependencies = components.some(
    (component) => isNpm(component) && declared.has(npmNameOf(component)),
  );
  const selected = [];
  for (const component of components) {
    if (
      !SOFTWARE_TYPES.has(component.type) ||
      component.scope === "excluded" ||
      !component.version ||
      (isNpm(component) &&
        (describesDependencies || component.scope === "optional"))
    ) {
      continue;
    }
    let { purl } = component;
    const ref = component["bom-ref"] || "";
    if (!purl && ref.startsWith("pkg:golang/stdlib@")) {
      purl = goStdlibPurl(`go${component.version.replace(/^(?:v|go)/, "")}`);
    }
    if (
      goPurls &&
      (purl || ref).startsWith("pkg:golang/") &&
      !goPurls.has(purl)
    ) {
      continue;
    }
    selected.push({
      type: component.type,
      group: component.group,
      name: component.name,
      version: purl?.startsWith("pkg:golang/stdlib@")
        ? purl.slice(purl.indexOf("@") + 1)
        : component.version,
      purl,
      cpe: component.cpe,
      description: component.description,
      licenses: licenseNames(component.licenses),
      hashes: component.hashes,
      externalReferences: component.externalReferences,
    });
  }
  return selected;
}

// What a CycloneDX document may add to a component a program already names.
const DESCRIPTIVE_FIELDS = ["description", "licenses", "externalReferences"];

/**
 * Collect the third-party components that the installed npm packages of a scan
 * carry inside them.
 *
 * @param {string} scanPath Directory being scanned
 * @param {Object} context What is known about the scan
 * @param {string[]} context.projectDirs Directories that may have a node_modules
 * @param {Object[]} context.components Components of the BOM. One that an npm
 *   package also carries gains the `cdx:npm:bundledIn` property in place, and
 *   an npm package that ships packed programs the
 *   `cdx:npm:packedExecutables` property
 * @param {Object} [context.options] CLI options, for `exclude`
 * @param {{directories?: number, bytes?: number, nestedJarBytes?: number}} [context.limits] Bounds on
 *   the work of the whole collection
 * @returns {Promise<{components: Object[], dependencies: Object[], stoppedBy: string|undefined}>}
 *   package list entries to add, the edges from the npm packages to them, and
 *   the bound that ended the collection early, if one did
 */
export async function collectBundledComponents(
  scanPath,
  { projectDirs, components, options = {}, limits = {} },
) {
  const result = { components: [], dependencies: [], stoppedBy: undefined };
  const scanRoot = realPathWithin(scanPath, scanPath);
  if (!scanRoot) {
    return result;
  }
  const maxDirectories = limits.directories ?? MAX_DIRECTORIES;
  const directoryBudget = { left: maxDirectories };
  const packages = findBundledFiles(scanRoot, projectDirs, directoryBudget);
  if (directoryBudget.left < 0) {
    result.stoppedBy = `they have more than ${maxDirectories} directories`;
  }
  if (!packages.length) {
    return result;
  }
  const ownerOf = createOwnerLookup(components, scanRoot);
  const excludeOptions = options.exclude?.length && {
    exclude: options.exclude,
    includeNodeModulesDir: true,
  };
  const maxBytes = limits.bytes ?? MAX_BYTES;
  const byteBudget = { left: maxBytes };
  const elementBudget = createSbomElementBudget(
    MAX_EMBEDDED_ELEMENTS,
    "from the installed npm packages",
  );
  const maxNestedBytes = limits.nestedJarBytes ?? MAX_NESTED_JARS_BYTES;
  const nestedBudget = { left: maxNestedBytes };
  // Every bundled component by its purl, with the files that hold it and the
  // npm packages that ship those.
  const bundled = new Map();
  // The packed programs of each npm component.
  const packedFiles = new Map();

  const collectPackage = async (pkg) => {
    const files = pkg.files
      .filter(
        ({ path }) =>
          !excludeOptions || isDiscoverableFile(scanRoot, path, excludeOptions),
      )
      .map((file) => ({
        ...file,
        location: relative(scanRoot, file.path).split(sep).join("/"),
      }));
    const owner = files.length ? ownerOf(pkg) : undefined;
    if (!owner) {
      return;
    }
    const packageElementBudget = createSbomElementBudget(
      MAX_EMBEDDED_ELEMENTS_PER_PACKAGE,
      "from one npm package",
    );
    const nestedBudgets = [
      { left: maxNestedBytes * NESTED_JARS_SHARE },
      nestedBudget,
    ];
    const add = (found, location, evidence) => {
      if (
        !chargeSbomElementBudgets(
          { components: found },
          [elementBudget, packageElementBudget],
          location,
        )
      ) {
        return;
      }
      for (const component of found) {
        const key = component.purl || fallbackBomRef(component);
        if (component.purl === owner.component.purl) {
          continue;
        }
        let entry = bundled.get(key);
        if (!entry) {
          entry = { component, owners: new Map(), files: new Map() };
          bundled.set(key, entry);
        }
        for (const field of DESCRIPTIVE_FIELDS) {
          entry.component[field] ??= component[field];
        }
        if (!entry.component._integrity && !entry.component.hashes?.length) {
          entry.component.hashes = component.hashes;
        }
        entry.owners.set(owner.component.purl, owner.component);
        if (!entry.files.has(location)) {
          entry.files.set(location, component._evidence || evidence);
        }
      }
    };

    const goPurls = new Set();
    let goProgramCount = 0;
    let areGoModulesKnown = true;
    const readFile = async ({ path, kind, location }) => {
      if (kind === "program") {
        // Unknown until the program was read: a damaged or packed one can be
        // the Go program that has a module.
        const knownBefore = areGoModulesKnown;
        areGoModulesKnown = false;
        const program = readProgram(path, location, scanRoot, byteBudget);
        if (program.isPacked) {
          if (!packedFiles.has(owner.component)) {
            packedFiles.set(owner.component, []);
          }
          packedFiles.get(owner.component).push(location);
          return;
        }
        add(program.components, location, evidenceOf("binary-analysis", 1));
        areGoModulesKnown =
          knownBefore && (!program.isGo || program.hasGoModules);
        if (program.isGo) {
          goProgramCount += 1;
          for (const { purl } of program.components) {
            goPurls.add(purl);
          }
        }
        return;
      }
      // An archive counts with its whole size, although less of it is read.
      byteBudget.left -= Math.min(MAX_BYTES_PER_PROGRAM, lstatSync(path).size);
      if (kind === "jar") {
        add(
          await readJarPackages(path, basename(path), nestedBudgets),
          location,
        );
      } else if (kind === "deps") {
        const text = readRegularTextFile(path, MAX_DEPS_JSON_BYTES, scanRoot);
        add(
          text ? dotnetPackages(JSON.parse(text), location) : [],
          location,
          evidenceOf("manifest-analysis", 1),
        );
      } else {
        const document = readEmbeddedSbomFile(path);
        add(
          document
            ? selectSbomComponents(
                flattenComponents(document.components),
                owner,
                goProgramCount && areGoModulesKnown ? goPurls : undefined,
              )
            : [],
          location,
          evidenceOf("manifest-analysis", 0.8),
        );
      }
    };
    // The documents come last, as the programs decide what is taken from them.
    for (const file of [
      ...files.filter(({ kind }) => kind !== "sbom"),
      ...files.filter(({ kind }) => kind === "sbom"),
    ]) {
      if (byteBudget.left <= 0) {
        return;
      }
      try {
        await readFile(file);
      } catch (err) {
        reportSkipped(file.location, err);
      }
    }
  };

  for (const pkg of packages) {
    if (byteBudget.left <= 0) {
      break;
    }
    try {
      await collectPackage(pkg);
    } catch (err) {
      reportSkipped(relative(scanRoot, pkg.dir), err);
    }
  }
  if (byteBudget.left <= 0) {
    result.stoppedBy ??= `more than ${maxBytes} bytes had to be read`;
  }

  for (const [component, locations] of packedFiles) {
    component.properties = [
      ...(component.properties || []),
      ...pathListProperties(
        PACKED_EXECUTABLES_PROPERTY,
        [...new Set(locations)].sort(),
      ),
    ];
  }
  const known = new Map(
    components
      .filter((component) => component?.purl)
      .map((component) => [component.purl, component]),
  );
  const dependsOn = new Map();
  for (const [key, entry] of bundled) {
    try {
      const existing = known.get(key);
      const ref = existing
        ? existing["bom-ref"]
        : addPackageEntry(result.components, key, entry);
      if (existing) {
        existing.properties = [
          ...(existing.properties || []),
          ...ownerProperties(entry.owners),
        ];
      }
      for (const owner of entry.owners.values()) {
        const ownerRef = owner["bom-ref"];
        if (ownerRef !== ref) {
          if (!dependsOn.has(ownerRef)) {
            dependsOn.set(ownerRef, new Set());
          }
          dependsOn.get(ownerRef).add(ref);
        }
      }
    } catch (err) {
      reportSkipped(key, err);
    }
  }
  markSbomDocumentComponents(result.components);
  result.dependencies = [
    ...[...dependsOn].map(([ref, refs]) => ({
      ref,
      dependsOn: [...refs].sort(),
    })),
    ...result.components.map((component) => ({
      ref: component["bom-ref"],
      dependsOn: [],
    })),
  ];
  return result;
}

function reportSkipped(what, err) {
  const message = `The contents of ${what} are not listed: ${err?.message || err}`;
  // Both parts can hold text of the scanned tree, such as a file name with
  // terminal escape codes.
  ui.log.debug(message.replace(/\p{C}/gu, "?"));
}

function ownerProperties(owners) {
  return [...owners.keys()]
    .sort()
    .map((value) => ({ name: BUNDLED_IN_PROPERTY, value }));
}

/**
 * Add the package list entry of one bundled component.
 *
 * @param {Object[]} entries Entries, extended in place
 * @param {string} key Purl of the component, or a bom-ref when it has none
 * @param {{component: Object, owners: Map<string, Object>, files: Map<string, Object>}} bundled
 *   The component, the npm packages that ship it by purl, and the evidence of
 *   the files that hold it by location
 * @returns {string} bom-ref of the entry
 */
function addPackageEntry(entries, key, { component, owners, files }) {
  const locations = [...files.keys()].sort();
  const { _evidence, ...fields } = component;
  const ref = component.purl ? decodeURIComponent(component.purl) : key;
  let confidence = 0;
  for (const evidence of files.values()) {
    confidence = Math.max(confidence, evidence.confidence);
  }
  entries.push({
    ...fields,
    "bom-ref": ref,
    scope: scopeOfOwners([...owners.values()]),
    properties: [
      ...(component.properties || []),
      ...ownerProperties(owners),
      ...pathListProperties(DECLARATION_OCCURRENCES_PROPERTY, locations),
    ],
    evidence: {
      identity: [
        {
          field: component.purl ? "purl" : "name",
          confidence,
          methods: locations.map((location) => ({
            ...files.get(location),
            value: location,
          })),
        },
      ],
      occurrences: locations.map((location) => ({ location })),
    },
  });
  return ref;
}
