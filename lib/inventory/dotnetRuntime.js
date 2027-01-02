// Bounded reader for the .NET shared frameworks installed in a root file
// system.
//
// The .NET Docker images, dotnet-install.sh and the tarballs put the runtime
// under <dotnet root>/shared/<framework>/<version>/ without a package manager,
// so a BOM sees only its files. Each framework directory carries a
// <framework>.deps.json whose runtime target names the runtime pack it was
// built from, e.g. `Microsoft.NETCore.App.Runtime.linux-arm64/8.0.32`. That pack
// is a NuGet package, and it is the identity .NET security advisories list, so
// it becomes the component's purl.
// https://learn.microsoft.com/dotnet/core/dependency-loading/default-probing#how-are-the-properties-populated

import "../core/directoryOrder.js";

import { closeSync, lstatSync, readSync } from "node:fs";
import { basename, dirname, isAbsolute, join, posix } from "node:path";

import { globSync } from "glob";

import { openRegularFile, scanFileMarkers } from "../core/boundedFile.js";
import { listRootfsFiles } from "../core/rootfsFiles.js";
import { ui } from "../core/ui.js";
import {
  MAX_DEPS_JSON_BYTES,
  MIN_BUNDLE_BYTES,
  parseDepsJson,
  readDotnetBundle,
} from "./dotnetBundle.js";
import { applyPurl, tryBuildPurl } from "./purl.js";

const MAX_FRAMEWORKS = 64;
const FRAMEWORKS = new Set([
  "Microsoft.NETCore.App",
  "Microsoft.AspNetCore.App",
  "Microsoft.WindowsDesktop.App",
]);
// Where the .NET images, dotnet-install.sh, the tarballs and the distro
// packages put the dotnet root.
const DOTNET_ROOTS = [
  "usr/share/dotnet",
  "usr/lib/dotnet",
  "usr/lib64/dotnet",
  "usr/local/share/dotnet",
  "opt/dotnet",
  "root/.dotnet",
  "home/*/.dotnet",
];
// The runtime identifier of a runtime pack key, `<framework>.Runtime.<rid>`.
// The key is split on its `/` and each part checked on its own, which keeps
// the cost linear in the length of a key read from the scanned image.
const RUNTIME_PACK_RID_RE = /^[A-Za-z0-9.-]+$/;
// The version shape a runtime pack names, anchored for runtime pack keys and
// for the versions a line of `dotnet --list-runtimes` reports.
const RUNTIME_VERSION_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
// The pre-release label a CPE can name: `rc` or `preview` with its number,
// written with or without a dot between the label and the number.
const PRERELEASE_LABEL_RE = /^(rc|preview)\.?(\d+)(?:[.-]|$)/;

function readJsonBounded(absPath, rootDir) {
  const opened = openRegularFile(absPath, rootDir);
  if (!opened) {
    return undefined;
  }
  try {
    if (opened.size <= 0 || opened.size > MAX_DEPS_JSON_BYTES) {
      return undefined;
    }
    const buffer = Buffer.allocUnsafe(opened.size);
    const read = readSync(opened.fd, buffer, 0, opened.size, 0);
    return parseDepsJson(buffer.subarray(0, read));
  } catch {
    return undefined;
  } finally {
    try {
      closeSync(opened.fd);
    } catch {
      // already closed
    }
  }
}

/**
 * Read the runtime pack a shared framework's deps.json was built from.
 *
 * @param {Object} depsJson parsed <framework>.deps.json
 * @param {string} framework framework directory name
 * @returns {{pack: string, version: string, rid: string}|undefined}
 */
export function runtimePackFromDepsJson(depsJson, framework) {
  const targetName = depsJson?.runtimeTarget?.name;
  if (typeof targetName !== "string") {
    return undefined;
  }
  const target = depsJson?.targets?.[targetName];
  if (!target || typeof target !== "object") {
    return undefined;
  }
  const prefix = `${framework}.Runtime.`;
  for (const key of Object.keys(target)) {
    if (!key.startsWith(prefix)) {
      continue;
    }
    const slash = key.indexOf("/", prefix.length);
    if (slash === -1) {
      continue;
    }
    const rid = key.slice(prefix.length, slash);
    const version = key.slice(slash + 1);
    if (!RUNTIME_PACK_RID_RE.test(rid) || !RUNTIME_VERSION_RE.test(version)) {
      continue;
    }
    return { pack: key.slice(0, slash), version, rid };
  }
  return undefined;
}

/**
 * The .NET majors whose previews NVD names `preview.<N>`. NVD names the
 * previews of every other .NET major, of ASP.NET Core and of .NET Core
 * `preview<N>`.
 */
const DOTTED_PREVIEW_MAJORS = new Set([7, 8, 10]);

/**
 * Read the pre-release tag of a runtime version.
 *
 * @param {string} version runtime version
 * @returns {{label: string, number: string}|null|undefined} the `rc` or
 *   `preview` tag and its number; undefined for a release; null for a
 *   pre-release of any other kind
 */
function dotnetPrerelease(version) {
  const dashAt = version.indexOf("-");
  if (dashAt < 0) {
    return undefined;
  }
  const tag = PRERELEASE_LABEL_RE.exec(version.slice(dashAt + 1));
  return tag ? { label: tag[1], number: tag[2] } : null;
}

/**
 * The CPE NVD uses for a shared framework version, with the version and update
 * fields spelled the way the NVD CPE dictionary spells them.
 *
 * The product is `.net` from 5.0 on, `.net_core` before it, and `asp.net_core`
 * for ASP.NET Core. NVD names a .NET Core x.y.0 release and its pre-releases
 * with two version parts (`.net_core:3.1`, `.net_core:3.0:preview9`), and the
 * .NET 5.0 pre-releases the same way (`.net:5.0:rc1`); every other version
 * keeps three. A release candidate is `rc<N>`, and a preview is
 * `preview.<N>` for .NET 7, 8 and 10 and `preview<N>` otherwise. A release
 * keeps the `*` update, which is the only one NVD lists for some releases. A
 * pre-release of any other kind names no version NVD has, so it gets no CPE.
 *
 * @param {string} framework framework directory name
 * @param {string} version runtime version
 * @returns {string|undefined} CPE 2.3 string
 */
export function dotnetCpe(framework, version) {
  const base = /^(\d+)\.(\d+)\.(\d+)/.exec(version || "");
  if (!base) {
    return undefined;
  }
  const major = Number(base[1]);
  let product;
  if (framework === "Microsoft.AspNetCore.App") {
    product = "asp.net_core";
  } else if (framework === "Microsoft.NETCore.App") {
    product = major >= 5 ? ".net" : ".net_core";
  } else {
    return undefined;
  }
  const prerelease = dotnetPrerelease(version);
  if (prerelease === null) {
    return undefined;
  }
  let update = "*";
  if (prerelease?.label === "rc") {
    update = `rc${prerelease.number}`;
  } else if (prerelease) {
    update =
      product === ".net" && DOTTED_PREVIEW_MAJORS.has(major)
        ? `preview.${prerelease.number}`
        : `preview${prerelease.number}`;
  }
  const twoPart =
    base[3] === "0" &&
    (product === ".net_core" ||
      (product === ".net" && major === 5 && prerelease !== undefined));
  const cpeVersion = twoPart ? `${base[1]}.${base[2]}` : base[0];
  return `cpe:2.3:a:microsoft:${product}:${cpeVersion}:${update}:*:*:*:*:*:*`;
}

/**
 * Create the platform component for one installed shared framework.
 *
 * @param {string} framework framework directory name
 * @param {{pack: string, version: string, rid: string}} runtime runtime pack
 * @param {string} [location] root-relative path of the deps.json. A runtime
 *   found on the scanning host gets none, since host paths can name the user's
 *   home directory.
 * @returns {Object|undefined} component, or undefined when no purl can be built
 */
export function createDotnetRuntimeComponent(framework, runtime, location) {
  const component = {
    type: "platform",
    name: runtime.pack,
    version: runtime.version,
    properties: [
      { name: "cdx:dotnet:sharedFramework", value: framework },
      { name: "cdx:dotnet:runtimeIdentifier", value: runtime.rid },
    ],
  };
  if (location) {
    component.evidence = {
      occurrences: [{ location: `/${location.replace(/^\/+/, "")}` }],
    };
  }
  const cpe = dotnetCpe(framework, runtime.version);
  if (cpe) {
    component.cpe = cpe;
  }
  const purl = tryBuildPurl({
    type: "nuget",
    name: runtime.pack,
    version: runtime.version,
  });
  if (!purl) {
    return undefined;
  }
  return applyPurl(component, purl);
}

/**
 * Parse the output of `dotnet --list-runtimes`, one `<framework> <version>
 * [<directory>]` line per installed runtime. Warnings, update notices, blank
 * lines, unknown frameworks and versions of a shape no runtime pack names are
 * left out, and no more than MAX_FRAMEWORKS runtimes are kept.
 *
 * https://learn.microsoft.com/dotnet/core/install/how-to-detect-installed-versions
 *
 * @param {string} output output of `dotnet --list-runtimes`
 * @returns {{framework: string, version: string, frameworkDir: string}[]} one
 *   entry per installed runtime
 */
export function parseDotnetListRuntimes(output) {
  const entries = [];
  if (!output) {
    return entries;
  }
  for (const rawLine of `${output}`.split(/\r?\n/)) {
    if (entries.length >= MAX_FRAMEWORKS) {
      break;
    }
    const line = rawLine.trim();
    // The directory is the text between ` [` and the trailing `]`, and can
    // contain spaces, as in `C:\Program Files\dotnet\shared\Microsoft.NETCore.App`.
    const bracketAt = line.indexOf(" [");
    if (bracketAt <= 0 || !line.endsWith("]")) {
      continue;
    }
    const head = line.slice(0, bracketAt);
    const spaceAt = head.indexOf(" ");
    if (spaceAt <= 0) {
      continue;
    }
    const framework = head.slice(0, spaceAt);
    const version = head.slice(spaceAt + 1);
    if (!FRAMEWORKS.has(framework) || !RUNTIME_VERSION_RE.test(version)) {
      continue;
    }
    const frameworkDir = line.slice(bracketAt + 2, line.length - 1);
    entries.push({ framework, version, frameworkDir });
  }
  return entries;
}

/**
 * Create the platform component for one runtime the host install reports.
 *
 * The identity comes from the deps.json in the runtime's own directory, read
 * with the directory as the root so the read cannot leave it and a symlink is
 * not followed. Only an absolute directory is read, which is what the dotnet
 * host prints. A runtime whose deps.json is missing, unreadable or names
 * another version keeps its name, its version and its CPE, without a purl:
 * without the runtime identifier of the pack there is no correct nuget purl.
 *
 * @param {{framework: string, version: string, frameworkDir: string}} entry
 *   one entry of parseDotnetListRuntimes
 * @returns {Object} platform component
 */
export function createHostDotnetRuntimeComponent(entry) {
  const depsJson = isAbsolute(entry.frameworkDir)
    ? readJsonBounded(
        join(entry.frameworkDir, entry.version, `${entry.framework}.deps.json`),
        entry.frameworkDir,
      )
    : undefined;
  const runtime = runtimePackFromDepsJson(depsJson, entry.framework);
  // The directory a runtime lives in is named after its version.
  if (runtime && runtime.version === entry.version) {
    const component = createDotnetRuntimeComponent(entry.framework, runtime);
    if (component) {
      return component;
    }
  }
  const component = {
    type: "platform",
    name: entry.framework,
    version: entry.version,
    properties: [
      { name: "cdx:dotnet:sharedFramework", value: entry.framework },
    ],
  };
  const cpe = dotnetCpe(entry.framework, entry.version);
  if (cpe) {
    component.cpe = cpe;
  }
  return component;
}

/**
 * Find the .NET shared frameworks installed under a root, and return one
 * platform component per runtime pack. Those an OS package installed are listed
 * too, since no distro names the runtime pack; the caller marks them with their
 * package (see markOsInstalledOccurrences).
 *
 * @param {string} rootDir extracted root file system
 * @returns {Object[]} platform components
 */
export function collectDotnetRuntimes(rootDir) {
  if (!rootDir) {
    return [];
  }
  let depsFiles = [];
  try {
    depsFiles = globSync(
      DOTNET_ROOTS.map((root) => `${root}/shared/*/*/*.deps.json`),
      {
        cwd: rootDir,
        absolute: false,
        nodir: true,
        dot: true,
        follow: false,
      },
    )
      .map((file) => file.replaceAll("\\", "/"))
      .sort();
  } catch {
    return [];
  }
  const byRef = new Map();
  for (const file of depsFiles.slice(0, MAX_FRAMEWORKS)) {
    const parts = file.split("/");
    const framework = parts[parts.length - 3];
    if (
      !FRAMEWORKS.has(framework) ||
      parts.at(-1) !== `${framework}.deps.json`
    ) {
      continue;
    }
    const runtime = runtimePackFromDepsJson(
      readJsonBounded(join(rootDir, file), rootDir),
      framework,
    );
    // The directory a runtime lives in is named after its version.
    if (!runtime || runtime.version !== parts[parts.length - 2]) {
      continue;
    }
    const component = createDotnetRuntimeComponent(framework, runtime, file);
    const known = byRef.get(component?.["bom-ref"]);
    if (known) {
      known.evidence.occurrences.push(...component.evidence.occurrences);
    } else if (component) {
      byRef.set(component["bom-ref"], component);
    }
  }
  return [...byRef.values()];
}

// Directories without a published application: the shared frameworks, which
// collectDotnetRuntimes() lists, what a build refers to, and the package cache.
// The programs of the SDK, such as MSBuild and dotnet-format, are published
// applications with NuGet packages of their own.
const NO_APPLICATION_DIR =
  /(?:^|\/)(?:dotnet\/(?:shared|packs|sdk-manifests|templates)|\.nuget\/packages)\//;
const MAX_APP_DEPS_FILES = 512;
const MAX_BUNDLES = 512;
// What is read from the executables of one image to find bundles. Few bytes of
// an ordinary executable are, so 4,200 executables of 8 GB together take 0.8 GB.
const MAX_BUNDLE_BYTES = 4 * 1024 * 1024 * 1024;

/**
 * The files a library of a deps.json target puts in the application directory,
 * relative to that directory. NuGet's `_._` marks an empty folder and is not
 * published.
 *
 * @param {Object} assets entry of the library in the runtime target
 * @returns {string[]} relative paths
 */
function publishedFiles(assets) {
  return [
    ...["runtime", "native"].flatMap((kind) =>
      Object.keys(assets?.[kind] || {}).map((file) => basename(file)),
    ),
    ...Object.keys(assets?.runtimeTargets || {}),
    ...Object.entries(assets?.resources || {}).map(
      ([file, asset]) =>
        `${typeof asset?.locale === "string" ? asset.locale : ""}/${basename(file)}`,
    ),
  ].filter((file) => basename(file) !== "_._");
}

// What a Windows file has before its version: the signature of its
// VS_FIXEDFILEINFO structure and version 1.0 of that structure
const FILE_INFO = Buffer.from("bd04effe00000100", "hex");

/**
 * Read the file version of a .dll, as a deps.json states it.
 *
 * @param {string} path absolute path
 * @param {string} rootDir directory the file must be in
 * @returns {string|undefined} version of four numbers
 */
function readFileVersion(path, rootDir) {
  const info = scanFileMarkers(path, rootDir, [FILE_INFO], {
    contextBytes: 8,
    maxHits: 2,
  })?.hits?.[0];
  const after = info?.length === 1 ? info[0].after : undefined;
  return after?.length === 8
    ? [2, 0, 6, 4].map((offset) => after.readUInt16LE(offset)).join(".")
    : undefined;
}

/**
 * The entry of `targets` that lists what an application runs with.
 *
 * @param {Object|undefined} depsJson parsed deps.json
 * @returns {Object|undefined} the target, or undefined when none is named
 */
export function runtimeTargetOf(depsJson) {
  const name = depsJson?.runtimeTarget?.name;
  if (
    typeof name !== "string" ||
    !Object.hasOwn(depsJson.targets ?? {}, name)
  ) {
    return undefined;
  }
  const target = depsJson.targets[name];
  return target && typeof target === "object" ? target : undefined;
}

/**
 * List the NuGet packages and the runtime packs one deps.json names.
 *
 * @param {Object} depsJson parsed deps.json
 * @param {string} file path of the deps.json, or of the file that holds it,
 *   relative to the scanned root
 * @param {Set<string>} [claimed] files other deps.json documents of the same
 *   directory already account for. A package that only names such files is
 *   left out, and the files of this document are added.
 * @param {(published: string) => boolean} [isShipped] whether a file of the
 *   application is there. A package without any such file is left out
 * @param {(published: string, fileVersion: string) => string|undefined} [findCopy]
 *   where another directory has a file with the same name and file version
 * @returns {Object[]} library and platform components
 */
export function componentsFromDepsJson(
  depsJson,
  file,
  claimed = new Set(),
  isShipped = () => true,
  findCopy = () => undefined,
) {
  const target = runtimeTargetOf(depsJson);
  if (!target) {
    return [];
  }
  const components = [];
  const claimedHere = [];
  const location = `/${file}`;
  for (const [key, library] of Object.entries(depsJson.libraries || {})) {
    const slash = key.indexOf("/");
    if (slash <= 0) {
      continue;
    }
    const name = key.slice(0, slash);
    const version = key.slice(slash + 1);
    const files = publishedFiles(target[key]);
    claimedHere.push(...files);
    if (library?.type === "runtimepack") {
      const pack = name.replace(/^runtimepack\./, "");
      const framework = [...FRAMEWORKS].find((f) =>
        pack.startsWith(`${f}.Runtime.`),
      );
      const rid = pack.slice(`${framework}.Runtime.`.length);
      if (
        framework &&
        RUNTIME_PACK_RID_RE.test(rid) &&
        RUNTIME_VERSION_RE.test(version)
      ) {
        const component = createDotnetRuntimeComponent(
          framework,
          { pack, version, rid },
          file,
        );
        if (component) {
          components.push(component);
        }
      }
      continue;
    }
    if (library?.type !== "package") {
      continue;
    }
    const isBeside = files.some(
      (published) => !claimed.has(published) && isShipped(published),
    );
    const copy = isBeside
      ? undefined
      : Object.entries(target[key]?.runtime || {})
          .map(
            ([path, asset]) =>
              typeof asset?.fileVersion === "string" &&
              findCopy(basename(path), asset.fileVersion),
          )
          .find(Boolean);
    if (!isBeside && !copy) {
      continue;
    }
    const purl = tryBuildPurl({ type: "nuget", name, version });
    if (purl) {
      components.push(
        applyPurl(
          {
            type: "library",
            name,
            version,
            scope: "required",
            properties: [{ name: "SrcFile", value: location }],
            evidence: {
              identity: [
                {
                  field: "purl",
                  confidence: 1,
                  methods: [
                    {
                      technique: "manifest-analysis",
                      confidence: 1,
                      value: location,
                    },
                  ],
                  concludedValue: location,
                },
              ],
              occurrences: [
                { location },
                ...(copy ? [{ location: `/${copy}` }] : []),
              ],
            },
          },
          purl,
        ),
      );
    }
  }
  for (const published of claimedHere) {
    claimed.add(published);
  }
  return components;
}

/**
 * What each package of a deps.json depends on.
 *
 * @param {Object} depsJson parsed deps.json
 * @returns {{name: string, version: string, needs: string[]}[]} packages, with
 *   the names in lower case, since NuGet ignores their case
 */
function packageDependencies(depsJson) {
  const target = runtimeTargetOf(depsJson) || {};
  const packages = [];
  for (const [key, library] of Object.entries(depsJson.libraries || {})) {
    const slash = key.indexOf("/");
    const needs = target[key]?.dependencies;
    if (slash > 0 && library?.type === "package" && needs) {
      packages.push({
        name: key.slice(0, slash).toLowerCase(),
        version: key.slice(slash + 1),
        needs: Object.keys(needs).map((name) => name.toLowerCase()),
      });
    }
  }
  return packages;
}

// The path is a name of the scanned tree, which can hold terminal escape codes.
function reportUnlisted(file, problem) {
  ui.log.debug(
    `The NuGet packages of ${file} are not listed: ${problem}`.replace(
      /\p{C}/gu,
      "?",
    ),
  );
}

// Most files are too small to be a bundle, which costs less to find out than
// opening them.
function readBundleOf(rootDir, file, budget) {
  const absPath = join(rootDir, file);
  try {
    const stats = lstatSync(absPath);
    if (!stats.isFile() || stats.size < MIN_BUNDLE_BYTES) {
      return undefined;
    }
  } catch {
    return undefined;
  }
  return readDotnetBundle(absPath, rootDir, budget);
}

/**
 * List the NuGet packages and the runtime a published .NET application ships.
 *
 * `dotnet publish` writes <app>.deps.json beside the application. Its runtime
 * target lists the files each package contributes. A package without files was
 * replaced by the runtime and is not in the image, so it is left out, and so
 * is one whose files are not beside the deps.json. The .NET SDK keeps some of
 * them in another directory: a file with the name and the file version that the
 * deps.json states is proof of the package as well. A self-contained application
 * also names the runtime packs it carries.
 *
 * A directory can also hold the deps.json of class libraries, which name the
 * versions those were built against. The directory has one file of each name,
 * and it is the application's, so a library's deps.json only adds a package
 * whose files the application does not list.
 *
 * An application published as a single file keeps its deps.json inside the
 * executable, so every regular file large enough is checked for one, whatever
 * its name, its folder and its mode: an image can hold a program for another
 * system, or one that lost its mode when it was copied.
 *
 * @param {string} rootDir extracted root file system
 * @param {string[]} [ownedPaths] root-relative paths a package database owns.
 *   Executables among them are not searched for a bundle
 * @param {Object} [run] what else the caller needs
 * @param {(bundle: {file: string, files: import("./dotnetBundle.js").BundledFile[]}) => void} [run.onBundle]
 *   called with each single-file application, by its path relative to the root.
 *   The list of its files can be long and is not kept here
 * @param {{left: number}} [run.budget] bytes that may be read from executables,
 *   reduced by those that were
 * @param {string[]} [run.files] listRootfsFiles() of the root
 * @param {(ref: string, dependsOn: string[]) => void} [run.onDependencies]
 *   called with each package that needs others of its application
 * @returns {Object[]} library and platform components
 */
export function collectDotnetAppPackages(
  rootDir,
  ownedPaths = [],
  {
    onBundle,
    onDependencies,
    budget = { left: MAX_BUNDLE_BYTES },
    files = listRootfsFiles(rootDir),
  } = {},
) {
  if (!rootDir) {
    return [];
  }
  const owned = new Set(
    (ownedPaths || []).map((p) => p.replace(/^\/+/, "").replaceAll("\\", "/")),
  );
  const found = new Set();
  const depsFiles = [];
  const candidates = [];
  for (const file of files) {
    if (NO_APPLICATION_DIR.test(file)) {
      continue;
    }
    found.add(file);
    if (/\.(?:deps|runtimeconfig)\.json$/.test(file)) {
      depsFiles.push(file);
    } else if (!owned.has(file)) {
      candidates.push(file);
    }
  }
  // Windows finds a file whatever the case of its name.
  const foundInAnyCase = new Set();
  for (const file of depsFiles.length ? found : []) {
    foundInAnyCase.add(file.toLowerCase());
  }
  const byRef = new Map();
  const add = (component, location) => {
    if (!component) {
      return;
    }
    const known = byRef.get(component["bom-ref"]);
    if (!known) {
      byRef.set(component["bom-ref"], component);
    } else if (
      !known.evidence.occurrences.some((o) => o.location === location)
    ) {
      known.evidence.occurrences.push({ location });
    }
  };
  const isApp = (file) =>
    found.has(file.replace(/\.deps\.json$/, ".runtimeconfig.json"));
  const appDepsFiles = depsFiles
    .filter((file) => file.endsWith(".deps.json"))
    .sort((a, b) => isApp(b) - isApp(a));
  const claimedByDir = new Map();
  const claimedIn = (dir) => {
    if (!claimedByDir.has(dir)) {
      claimedByDir.set(dir, new Set());
    }
    return claimedByDir.get(dir);
  };
  // The package of each name that an application ships, by the directory or the
  // bundle it is in, and what the packages of its documents need.
  const shippedIn = new Map();
  const needed = [];
  const copies = new Map();
  for (const file of depsFiles.length ? found : []) {
    if (/\.dll$/i.test(file)) {
      const name = basename(file).toLowerCase();
      copies.set(name, [...(copies.get(name) || []), { file }].slice(0, 64));
    }
  }
  const findCopy = (published, fileVersion) =>
    copies.get(published.toLowerCase())?.find((copy) => {
      if (!("version" in copy)) {
        copy.version = readFileVersion(join(rootDir, copy.file), rootDir);
      }
      return copy.version === fileVersion;
    })?.file;
  const addDocument = (
    place,
    file,
    depsJson,
    claimed,
    isShipped,
    findElsewhere,
  ) => {
    if (!shippedIn.has(place)) {
      shippedIn.set(place, new Map());
    }
    const shipped = shippedIn.get(place);
    for (const component of componentsFromDepsJson(
      depsJson,
      file,
      claimed,
      isShipped,
      findElsewhere,
    )) {
      add(component, `/${file}`);
      const name = component.name.toLowerCase();
      if (component.type === "library" && !shipped.has(name)) {
        shipped.set(name, component);
      }
    }
    needed.push({ shipped, packages: packageDependencies(depsJson) });
  };
  const addDepsFiles = (deps) => {
    for (const file of deps) {
      const depsJson = readJsonBounded(join(rootDir, file), rootDir);
      if (!runtimeTargetOf(depsJson)) {
        reportUnlisted(file, "deps.json cannot be read or names no target");
        continue;
      }
      const dir = dirname(file);
      addDocument(
        dir,
        file,
        depsJson,
        claimedIn(dir),
        (published) =>
          foundInAnyCase.has(posix.join(dir, published).toLowerCase()),
        findCopy,
      );
    }
  };
  const readable = appDepsFiles.slice(0, MAX_APP_DEPS_FILES);
  addDepsFiles(readable.filter(isApp));
  // The files of a bundle are not those of the directory, so what another
  // application there lists does not hide them. A class library beside the
  // executable loses the files the bundle lists, as it does beside any
  // application, except one that the directory holds as well as the bundle:
  // that is a second copy, and it can be the library's.
  // One bundle is held at a time, since its lists can be large.
  let bundleCount = 0;
  for (const file of candidates) {
    if (budget.left <= 0 || bundleCount === MAX_BUNDLES) {
      reportUnlisted(
        `any single-file application from ${file} on`,
        budget.left <= 0
          ? "too many bytes had to be read"
          : `the limit of ${MAX_BUNDLES} was reached`,
      );
      break;
    }
    const bundle = readBundleOf(rootDir, file, budget);
    if (!bundle) {
      continue;
    }
    bundleCount += 1;
    const { depsJson, files: bundledFiles, problem } = bundle;
    onBundle?.({ file, files: bundledFiles });
    if (!runtimeTargetOf(depsJson)) {
      reportUnlisted(file, problem ?? "deps.json names no target");
      continue;
    }
    const dir = dirname(file);
    const listed = new Set();
    addDocument(file, file, depsJson, listed);
    const bundled = new Set(bundledFiles.map(({ path }) => path));
    for (const published of listed) {
      if (!bundled.has(published) || !found.has(posix.join(dir, published))) {
        claimedIn(dir).add(published);
      }
    }
  }
  addDepsFiles(readable.filter((file) => !isApp(file)));
  if (onDependencies) {
    const edges = new Map();
    for (const { shipped, packages } of needed) {
      for (const { name, version, needs } of packages) {
        const component = shipped.get(name);
        if (component?.version !== version) {
          continue;
        }
        const ref = component["bom-ref"];
        for (const need of needs) {
          const target = shipped.get(need)?.["bom-ref"];
          if (target && target !== ref) {
            if (!edges.has(ref)) {
              edges.set(ref, new Set());
            }
            edges.get(ref).add(target);
          }
        }
      }
    }
    for (const [ref, dependsOn] of edges) {
      onDependencies(ref, [...dependsOn].sort());
    }
  }
  return [...byRef.values()];
}
