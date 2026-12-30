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

import { closeSync, readSync } from "node:fs";
import { basename, dirname, isAbsolute, join } from "node:path";

import { globSync } from "glob";

import { openRegularFile } from "../core/boundedFile.js";
import { distinctRanges, readFileRange } from "./executableSections.js";
import { applyPurl, tryBuildPurl } from "./purl.js";

const MAX_DEPS_JSON_BYTES = 8 * 1024 * 1024;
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
    return JSON.parse(buffer.toString("utf8", 0, read));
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
 * Find the .NET shared frameworks installed under a root that no package
 * manager owns, and return one platform component per runtime pack.
 *
 * @param {string} rootDir extracted root file system
 * @param {string[]} [ownedPaths] root-relative paths a package database owns
 * @returns {Object[]} platform components
 */
export function collectDotnetRuntimes(rootDir, ownedPaths = []) {
  if (!rootDir) {
    return [];
  }
  const owned = new Set(
    (ownedPaths || []).map((p) => p.replace(/^\/+/, "").replaceAll("\\", "/")),
  );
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
  const components = [];
  const seen = new Set();
  for (const file of depsFiles.slice(0, MAX_FRAMEWORKS)) {
    if (owned.has(file)) {
      continue;
    }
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
    if (!component || seen.has(component["bom-ref"])) {
      continue;
    }
    seen.add(component["bom-ref"]);
    components.push(component);
  }
  return components;
}

// Where a package database, a virtual file system or a build cache keeps files
// that are not a published application.
const DEPS_JSON_IGNORE = [
  "dev/**",
  "proc/**",
  "sys/**",
  "**/dotnet/{shared,sdk,packs,sdk-manifests,templates}/**",
  "**/.nuget/packages/**",
];
const MAX_APP_DEPS_FILES = 512;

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
      ([file, asset]) => `${asset?.locale}/${basename(file)}`,
    ),
  ].filter((file) => basename(file) !== "_._");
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
 * @returns {Object[]} library and platform components
 */
export function componentsFromDepsJson(depsJson, file, claimed = new Set()) {
  const targetName = depsJson?.runtimeTarget?.name;
  const target = Object.hasOwn(depsJson?.targets ?? {}, targetName ?? "")
    ? depsJson.targets[targetName]
    : undefined;
  if (!target || typeof target !== "object") {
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
    if (
      library?.type !== "package" ||
      !files.some((published) => !claimed.has(published))
    ) {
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
              occurrences: [{ location }],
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
 * List the NuGet packages and the runtime a published .NET application ships.
 *
 * `dotnet publish` writes <app>.deps.json beside the application. Its runtime
 * target lists the files each package contributes. A package without files was
 * replaced by the runtime and is not in the image, so it is left out. A
 * self-contained application also names the runtime packs it carries.
 *
 * A directory can also hold the deps.json of class libraries, which name the
 * versions those were built against. The directory has one file of each name,
 * and it is the application's, so a library's deps.json only adds a package
 * whose files the application does not list.
 *
 * @param {string} rootDir extracted root file system
 * @param {string[]} [ownedPaths] root-relative paths a package database owns
 * @returns {Object[]} library and platform components
 */
export function collectDotnetAppPackages(rootDir, ownedPaths = []) {
  if (!rootDir) {
    return [];
  }
  const owned = new Set(
    (ownedPaths || []).map((p) => p.replace(/^\/+/, "").replaceAll("\\", "/")),
  );
  let depsFiles = [];
  try {
    depsFiles = globSync("**/*.{deps,runtimeconfig}.json", {
      cwd: rootDir,
      absolute: false,
      nodir: true,
      dot: true,
      follow: false,
      ignore: DEPS_JSON_IGNORE,
    })
      .map((file) => file.replaceAll("\\", "/"))
      .sort();
  } catch {
    return [];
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
  const found = new Set(depsFiles);
  const isApp = (file) =>
    found.has(file.replace(/\.deps\.json$/, ".runtimeconfig.json"));
  const appDepsFiles = depsFiles
    .filter((file) => file.endsWith(".deps.json"))
    .sort((a, b) => isApp(b) - isApp(a));
  const claimedByDir = new Map();
  for (const file of appDepsFiles.slice(0, MAX_APP_DEPS_FILES)) {
    if (owned.has(file)) {
      continue;
    }
    const depsJson = readJsonBounded(join(rootDir, file), rootDir);
    const target = depsJson?.targets?.[depsJson?.runtimeTarget?.name];
    if (!target || typeof target !== "object") {
      continue;
    }
    const dir = dirname(file);
    if (!claimedByDir.has(dir)) {
      claimedByDir.set(dir, new Set());
    }
    const claimed = claimedByDir.get(dir);
    for (const component of componentsFromDepsJson(depsJson, file, claimed)) {
      add(component, `/${file}`);
    }
  }
  return [...byRef.values()];
}

// The .NET host finds its application bundle through a marker in its data
// section: the position of the bundle header, then the SHA-256 digest of
// ".net core bundle\n". The position is zero in a host without a bundle.
// https://github.com/dotnet/runtime/blob/main/src/native/corehost/apphost/bundle_marker.cpp
const BUNDLE_SIGNATURE = Buffer.from(
  "8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae",
  "hex",
);
const DATA_SECTIONS = new Set([".data", "__data"]);
const MAX_DATA_SECTION_BYTES = 32 * 1024 * 1024;
const DATA_CHUNK_BYTES = 1024 * 1024;
const MAX_BUNDLE_FILES = 65536;
const MAX_BUNDLE_PATH_BYTES = 4096;
const BUNDLE_FILE_TYPE_DEPS_JSON = 3;

function findBundleHeader(file, images) {
  for (const image of images) {
    const sections = image.sections.filter(
      (section) =>
        DATA_SECTIONS.has(section.name) &&
        section.size <= MAX_DATA_SECTION_BYTES,
    );
    for (const section of distinctRanges(sections)) {
      const end = section.offset + section.size;
      for (
        let position = section.offset;
        position < end;
        position += DATA_CHUNK_BYTES
      ) {
        // The overlap keeps a marker whole that crosses the end of a chunk.
        const chunk = readFileRange(
          file,
          position,
          Math.min(
            DATA_CHUNK_BYTES + BUNDLE_SIGNATURE.length + 8,
            end - position,
          ),
        );
        if (!chunk) {
          return undefined;
        }
        const at = chunk.indexOf(BUNDLE_SIGNATURE, 8);
        if (at !== -1) {
          return Number(chunk.readBigInt64LE(at - 8));
        }
      }
    }
  }
  return undefined;
}

// Read a string of the bundle header, which .NET's BinaryWriter writes as a
// length in groups of seven bits followed by the bytes.
function readBundleString(file, position) {
  let length = 0;
  for (let i = 0; i < 3; i++) {
    const byte = readFileRange(file, position + i, 1)?.[0];
    if (byte === undefined) {
      return undefined;
    }
    length += (byte & 0x7f) * 2 ** (7 * i);
    if (!(byte & 0x80)) {
      return length <= MAX_BUNDLE_PATH_BYTES
        ? { next: position + i + 1 + length }
        : undefined;
    }
  }
  return undefined;
}

// Place of the deps.json in the bundle. Bundles of .NET 5 and later name it in
// the header. Those of .NET Core 3 only list it among the files.
function findBundledDepsJson(file, headerOffset) {
  const header = readFileRange(file, headerOffset, 12);
  if (!header) {
    return undefined;
  }
  const major = header.readUInt32LE(0);
  const fileCount = header.readInt32LE(8);
  const id = readBundleString(file, headerOffset + 12);
  if (!id || major < 1 || fileCount < 1 || fileCount > MAX_BUNDLE_FILES) {
    return undefined;
  }
  if (major >= 2) {
    const place = readFileRange(file, id.next, 16);
    return (
      place && {
        offset: Number(place.readBigInt64LE(0)),
        size: Number(place.readBigInt64LE(8)),
      }
    );
  }
  let position = id.next;
  for (let i = 0; i < fileCount; i++) {
    const entry = readFileRange(file, position, 17);
    const path = entry && readBundleString(file, position + 17);
    if (!path) {
      return undefined;
    }
    if (entry[16] === BUNDLE_FILE_TYPE_DEPS_JSON) {
      return {
        offset: Number(entry.readBigInt64LE(0)),
        size: Number(entry.readBigInt64LE(8)),
      };
    }
    position = path.next;
  }
  return undefined;
}

/**
 * Read the deps.json out of a .NET single-file executable.
 *
 * @param {{fd: number, size: number}} file Open file and its size
 * @param {Object[]} images Images from readExecutableImages
 * @returns {Object|undefined} the parsed deps.json, or undefined when the file
 *   is not a single-file executable or its bundle cannot be read
 */
export function readBundledDepsJson(file, images) {
  const headerOffset = findBundleHeader(file, images);
  if (!headerOffset || headerOffset < 0) {
    return undefined;
  }
  const place = findBundledDepsJson(file, headerOffset);
  if (!place || place.size > MAX_DEPS_JSON_BYTES) {
    return undefined;
  }
  const text = readFileRange(file, place.offset, place.size)?.toString("utf8");
  try {
    return text ? JSON.parse(text.replace(/^\ufeff/, "")) : undefined;
  } catch {
    return undefined;
  }
}
