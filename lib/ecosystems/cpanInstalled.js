// The distributions that CPAN clients installed into a Perl library directory.
//
// - cpanm and cpm keep `.meta/<distribution>/install.json`, which names the
//   distribution, its version, its author and its modules, next to the
//   MYMETA.json that states what it requires.
//   https://metacpan.org/dist/App-cpanminus/view/lib/App/cpanminus.pod
// - Every installer leaves `auto/<Module>/.packlist`, the list of the files it
//   put in place. It has no version. ExtUtils::MakeMaker notes that in
//   perllocal.pod, and the module itself has it in `$VERSION`.
//   https://perldoc.perl.org/ExtUtils::Packlist
//
// The modules that come with Perl are in one `.packlist` of their own, outside
// of `auto`. Everything is read as text, with limits, and no Perl is run.

import { join, posix } from "node:path";

import { readRegularTextFile } from "../core/boundedFile.js";
import { sanitizeBomText } from "../core/propertySanitizer.js";
import { createRootfsPathResolver } from "../core/rootfsLinks.js";
import { applyPurl, cpanPurl } from "../inventory/purl.js";

const DISTRIBUTION = /^[A-Za-z0-9][\w.+-]{0,199}$/;
const MODULE = /^[A-Za-z_]\w*(?:(?:::|')\w+)*$/;
const VERSION = /^v?\d[\w.+-]{0,63}$/;
const AUTHOR = /^[A-Z][A-Z0-9-]{1,31}$/;

const MAX_METADATA_BYTES = 8 * 1024 * 1024;
const MAX_MODULE_BYTES = 1024 * 1024;
const MAX_LINE = 1024;
const MAX_MODULE_NAME = 256;
const MAX_RECORDS = 20_000;

// MakeMaker writes the packlist for the module that a Makefile.PL gives as
// NAME. These give another name as DISTNAME, the one on CPAN.
const DISTRIBUTION_OF_MODULE = new Map([
  ["Date::Parse", "TimeDate"],
  ["LWP", "libwww-perl"],
  ["Template", "Template-Toolkit"],
]);

// https://metacpan.org/pod/CPAN::Meta::Spec#license
const LICENSES = new Map([
  ["agpl_3", "AGPL-3.0-only"],
  ["apache_1_1", "Apache-1.1"],
  ["apache_2_0", "Apache-2.0"],
  ["artistic_1", "Artistic-1.0"],
  ["artistic_2", "Artistic-2.0"],
  ["bsd", "BSD-3-Clause"],
  ["freebsd", "BSD-2-Clause"],
  ["gfdl_1_2", "GFDL-1.2-only"],
  ["gfdl_1_3", "GFDL-1.3-only"],
  ["gpl_1", "GPL-1.0-only"],
  ["gpl_2", "GPL-2.0-only"],
  ["gpl_3", "GPL-3.0-only"],
  ["lgpl_2_1", "LGPL-2.1-only"],
  ["lgpl_3_0", "LGPL-3.0-only"],
  ["mit", "MIT"],
  ["mozilla_1_0", "MPL-1.0"],
  ["mozilla_1_1", "MPL-1.1"],
  ["openssl", "OpenSSL"],
  ["perl_5", "Artistic-1.0-Perl OR GPL-1.0-or-later"],
  ["qpl_1_0", "QPL-1.0"],
  ["zlib", "Zlib"],
]);

const isModuleName = (name) =>
  typeof name === "string" &&
  name.length <= MAX_MODULE_NAME &&
  MODULE.test(name);

const matching = (value, pattern) =>
  typeof value === "string" && pattern.test(value) ? value : undefined;

const objectOf = (value) =>
  value && typeof value === "object" && !Array.isArray(value) ? value : {};

// The library directory of an install.json that cpanm wrote
function installJsonTree(file) {
  const parts = file.split("/");
  return parts.length > 3 &&
    parts.at(-1) === "install.json" &&
    parts.at(-3) === ".meta"
    ? parts.slice(0, -3).join("/")
    : undefined;
}

// The library directory and the module of a packlist
function packlistOwner(file) {
  const end = file.lastIndexOf("/.packlist");
  const at = file.indexOf("/auto/");
  return end > at && at > 0 && file.endsWith("/.packlist")
    ? {
        tree: file.slice(0, at),
        main: file.slice(at + 6, end).replaceAll("/", "::"),
      }
    : undefined;
}

const modulePath = (name) => `${name.replaceAll(/::|'/g, "/")}.pm`;

/**
 * Read the version that the source of a Perl module assigns to `$VERSION`, or
 * states in its `package` line. Only a literal counts: a version that is
 * computed is not known without running the module.
 *
 * @param {string} source Source of the module
 * @returns {string|undefined} Version as it is written
 */
export function readPerlModuleVersion(source) {
  let inPod = false;
  for (const line of source.split("\n")) {
    if (/^=[a-zA-Z]/.test(line)) {
      inPod = !line.startsWith("=cut");
      continue;
    }
    if (inPod || line.length > MAX_LINE) {
      continue;
    }
    if (/^__(?:END|DATA)__\b/.test(line)) {
      return undefined;
    }
    const inPackage = /^\s*package\s+[\w:']+\s+(v?\d[\d._]*)\s*[;{]/.exec(line);
    if (inPackage) {
      return inPackage[1];
    }
    const assigned =
      /^\s*(?:BEGIN\s*)?(?:\{\s*)?(?:our\s+)?\$([\w:]+)\s*=(?![=~])(.*)$/.exec(
        line,
      );
    const variable = assigned?.[1];
    if (variable !== "VERSION" && !variable?.endsWith("::VERSION")) {
      continue;
    }
    return /^(?:(?:version->(?:declare|new|parse)|(?:version::)?qv)\(?)?(['"]?)(v?\d[\d._]*)\1\)?(?:[;}#]|$)/.exec(
      assigned[2].replaceAll(/\s/g, ""),
    )?.[2];
  }
  return undefined;
}

// Perl reads 1.10 as the decimal number it looks like, which is less than 1.9,
// and only a version with a `v` or two dots as a list of numbers.
function versionParts(version) {
  const parts = version.replace(/^v/, "").replaceAll("_", "").split(".");
  if (version.startsWith("v") || parts.length > 2) {
    return parts.map((part) => Number.parseInt(part, 10) || 0);
  }
  const decimals = (parts[1] || "").padEnd(18, "0");
  return [
    Number.parseInt(parts[0], 10) || 0,
    ...[0, 3, 6, 9, 12, 15].map(
      (at) => Number(decimals.slice(at, at + 3)) || 0,
    ),
  ];
}

function compareVersions(left, right) {
  const a = versionParts(left);
  const b = versionParts(right);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const difference = (a[i] || 0) - (b[i] || 0);
    if (difference) {
      return difference;
    }
  }
  return 0;
}

// The installations perllocal.pod notes, newest last: the module that was
// given as NAME, the library directory, and the version
function readPerllocal(text) {
  const entries = [];
  let entry;
  const fieldOf = (line, label) =>
    line.startsWith(`C<${label}: `) && line.endsWith(">")
      ? line.slice(label.length + 4, -1)
      : undefined;
  for (const raw of text.split("\n")) {
    if (raw.length > MAX_LINE) {
      continue;
    }
    const line = raw.trim();
    if (line.startsWith("=head2 ")) {
      const start = line.indexOf("C<Module> L<");
      const name = line
        .slice(start + "C<Module> L<".length)
        .split(/[|>]/, 1)[0];
      entry = start > 0 && isModuleName(name) ? { name } : undefined;
      if (entry && entries.length < MAX_RECORDS) {
        entries.push(entry);
      }
    } else if (entry) {
      entry.directory ??= fieldOf(line, "installed into");
      entry.version ??= matching(fieldOf(line, "VERSION"), VERSION);
    }
  }
  return entries.filter(({ directory, version }) => directory && version);
}

/**
 * List the distributions installed into the Perl library directories of a root
 * file system, with the dependencies between them that their metadata states.
 *
 * @param {string} rootDir Root file system
 * @param {string[]} files listRootfsFiles() of it
 * @returns {{components: Object[], dependencies: Object[]}} Components, and a
 *   dependency entry for each
 */
export function collectCpanPackages(rootDir, files) {
  const records = files
    .filter((file) => installJsonTree(file) || packlistOwner(file))
    .slice(0, MAX_RECORDS);
  if (!records.length) {
    return { components: [], dependencies: [] };
  }
  const known = new Set(files);
  const realPath = createRootfsPathResolver(rootDir);
  const existing = (path) => {
    const real = realPath(path);
    return real && known.has(real) ? real : undefined;
  };
  const read = (file, maxBytes = MAX_METADATA_BYTES) =>
    readRegularTextFile(join(rootDir, file), maxBytes, rootDir);
  const readJson = (file) => {
    try {
      return objectOf(JSON.parse(read(file) ?? "{}"));
    } catch {
      return {};
    }
  };
  // Compiled distributions go to the directory of the architecture, and the
  // others to the one above it. The metadata of both is in the former.
  const moduleFile = (tree, name) =>
    existing(`${tree}/${modulePath(name)}`) ??
    existing(`${posix.dirname(tree)}/${modulePath(name)}`);
  const versionIn = (file) => {
    const source = file && read(file, MAX_MODULE_BYTES);
    return source && matching(readPerlModuleVersion(source), VERSION);
  };

  // What cpanm recorded, by library directory and distribution. The records of
  // earlier versions stay behind when a distribution is upgraded.
  const recorded = new Map();
  for (const file of records) {
    const tree = installJsonTree(file);
    if (!tree) {
      continue;
    }
    const install = readJson(file);
    const meta = readJson(file.replace(/install\.json$/, "MYMETA.json"));
    const main = isModuleName(install.name) ? install.name : undefined;
    const dist = matching(install.dist, DISTRIBUTION);
    const split = dist && /^(.+?)-(v?\d[^-]*(?:-TRIAL)?)$/.exec(dist);
    const name = matching(meta.name, DISTRIBUTION) ?? split?.[1];
    const version =
      (name && dist?.startsWith(`${name}-`)
        ? matching(dist.slice(name.length + 1), VERSION)
        : undefined) ??
      matching(meta.version, VERSION) ??
      matching(install.version, VERSION);
    if (!name || !version) {
      continue;
    }
    const provides = objectOf(install.provides);
    const modules = Object.keys(provides).filter(isModuleName);
    if (main && !modules.includes(main)) {
      modules.push(main);
    }
    const packlist = `${tree}/auto/${modulePath(main ?? name.replaceAll("-", "::")).slice(0, -3)}/.packlist`;
    const isInstalled =
      modules.some((module) => moduleFile(tree, module)) || existing(packlist);
    if (!isInstalled) {
      continue;
    }
    const mainFile = main && moduleFile(tree, main);
    const author =
      typeof install.pathname === "string"
        ? matching(install.pathname.split("/").filter(Boolean)[2], AUTHOR)
        : undefined;
    const requires = objectOf(
      objectOf(objectOf(meta.prereqs).runtime).requires,
    );
    const entry = {
      tree,
      name,
      version,
      author,
      modules,
      requires: Object.keys(requires).filter(isModuleName),
      licenses: (Array.isArray(meta.license) ? meta.license : [meta.license])
        .map((license) => LICENSES.get(license))
        .filter(Boolean),
      description:
        typeof meta.abstract === "string" &&
        !["", "unknown"].includes(meta.abstract.trim())
          ? sanitizeBomText(meta.abstract.trim().slice(0, 1024))
          : undefined,
      location: file,
      // Whether the installed module has the version this record has for it
      isCurrent:
        !!mainFile &&
        matching(objectOf(provides[main]).version ?? version, VERSION) ===
          versionIn(mainFile),
      confidence: 1,
    };
    const key = `${tree}\n${name}`;
    const other = recorded.get(key);
    if (
      !other ||
      (entry.isCurrent === other.isCurrent
        ? compareVersions(version, other.version) > 0
        : entry.isCurrent)
    ) {
      recorded.set(key, entry);
    }
  }
  const found = [...recorded.values()];
  const recordedModules = new Set(
    found.flatMap(({ tree, name, modules }) =>
      [...modules, name.replaceAll("-", "::")].map(
        (module) => `${tree}\n${module}`,
      ),
    ),
  );

  let perllocal;
  for (const file of records) {
    const { tree, main } = packlistOwner(file) ?? {};
    if (!isModuleName(main) || recordedModules.has(`${tree}\n${main}`)) {
      continue;
    }
    const listed = (read(file) ?? "")
      .split("\n")
      .map((line) => line.split(/ type=|\r/, 1)[0])
      .filter((line) => line.startsWith("/") && line.length <= MAX_LINE);
    const installed = [
      ...new Set(
        listed
          .filter((line) => line.endsWith(".pm") || !line.includes("/man/"))
          .map(existing)
          .filter(Boolean),
      ),
    ];
    if (!installed.length) {
      continue;
    }
    perllocal ??= files
      .filter((name) => name.endsWith("/perllocal.pod"))
      .flatMap((name) => readPerllocal(read(name) ?? ""));
    const noted = perllocal.findLast(
      ({ name, directory }) =>
        name === main &&
        `/${tree}/`.startsWith(posix.normalize(`${directory}/`)),
    );
    const version =
      noted?.version ??
      versionIn(
        installed.find((name) => name.endsWith(`/${modulePath(main)}`)),
      );
    if (!version) {
      continue;
    }
    const roots = [`${tree}/`, `${posix.dirname(tree)}/`];
    found.push({
      tree,
      name: DISTRIBUTION_OF_MODULE.get(main) ?? main.replaceAll("::", "-"),
      version,
      modules: installed
        .filter((name) => name.endsWith(".pm"))
        .map((name) => {
          const root = roots.find((directory) => name.startsWith(directory));
          return root && name.slice(root.length, -3).replaceAll("/", "::");
        })
        .filter(isModuleName),
      requires: [],
      licenses: [],
      location: file,
      // The packlist gives the name of a module and not of the distribution
      confidence: 0.8,
    });
  }
  return describeDistributions(found);
}

function describeDistributions(found) {
  const components = new Map();
  const edges = new Map();
  // The distributions that hold each module, in one library directory and in all
  const inTree = new Map();
  const anywhere = new Map();
  for (const entry of found) {
    const { name, version, author, licenses, description, confidence } = entry;
    const purl = cpanPurl(name, version, author);
    if (!purl) {
      continue;
    }
    const location = `/${entry.location}`;
    const component = applyPurl(
      {
        type: "library",
        name,
        version,
        description,
        license: licenses.length ? licenses : undefined,
        scope: "required",
        properties: [{ name: "internal:SrcFile", value: location }],
        evidence: {
          identity: [
            {
              field: "purl",
              confidence,
              methods: [
                {
                  technique: "manifest-analysis",
                  confidence,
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
    );
    const ref = component["bom-ref"];
    entry.ref = ref;
    if (components.has(ref)) {
      components.get(ref).evidence.occurrences.push({ location });
    } else {
      components.set(ref, component);
      edges.set(ref, new Set());
    }
    for (const module of entry.modules) {
      inTree.set(`${entry.tree}\n${module}`, ref);
      if (!anywhere.has(module)) {
        anywhere.set(module, new Set());
      }
      anywhere.get(module).add(ref);
    }
  }
  for (const { ref, tree, requires } of found) {
    for (const module of ref ? requires : []) {
      const others = anywhere.get(module);
      const target =
        inTree.get(`${tree}\n${module}`) ??
        (others?.size === 1 ? [...others][0] : undefined);
      if (target && target !== ref) {
        edges.get(ref).add(target);
      }
    }
  }
  return {
    components: [...components.values()],
    dependencies: [...edges].map(([ref, dependsOn]) => ({
      ref,
      dependsOn: [...dependsOn].sort(),
    })),
  };
}
