// The packages that the package managers of several languages installed into a
// root file system. Each one has a directory with a small record of every
// package. Only packages whose files are there are listed, never those that a
// manifest or a lockfile merely declares. Records are read as text, with limits,
// and every field is checked, because the content of an image can be anything.

import { join } from "node:path";

import { readRegularTextFile } from "../core/boundedFile.js";
import { parseToml } from "../core/toml.js";
import { parse as parseYaml } from "../core/yaml.js";
import { applyPurl, npmPurl, tryBuildPurl } from "../inventory/purl.js";
import { findLicenseId } from "../inventory/spdx.js";
import { xml2js } from "../parsers/xml.js";
import { describeInstalledPackages } from "./installedPackages.js";

const MAX_RECORD_BYTES = 1024 * 1024;
const MAX_RECORDS = 20_000;
const MAX_FIELD_LENGTH = 65_536;
const VERSION = /^v?\d[\w.+~-]{0,99}$/;

const textOf = (value) => (typeof value === "string" ? value : undefined);
const objectOf = (value) =>
  value && typeof value === "object" && !Array.isArray(value) ? value : {};
const versionOf = (value) =>
  typeof value === "string" && VERSION.test(value) ? value : undefined;

// The fields of a record with one `Name: value` in a line, and lines that start
// with white space to continue a value
function parseFields(text) {
  const fields = new Map();
  let key;
  for (const line of text.split("\n")) {
    if (key && /^\s/.test(line)) {
      const value = `${fields.get(key)} ${line.trim()}`;
      if (value.length <= MAX_FIELD_LENGTH) {
        fields.set(key, value);
      }
      continue;
    }
    const colon = line.indexOf(":");
    key = colon > 0 && colon < 64 ? line.slice(0, colon).toLowerCase() : "";
    if (key && !fields.has(key)) {
      fields.set(key, line.slice(colon + 1).trim());
    } else {
      key = undefined;
    }
  }
  return fields;
}

// How R names licences that SPDX has another name for
// https://cran.r-project.org/doc/manuals/r-release/R-exts.html#Licensing
const R_LICENSES = new Map([
  ["apache license (== 2.0)", "Apache-2.0"],
  ["apache license 2.0", "Apache-2.0"],
  ["bsd_2_clause", "BSD-2-Clause"],
  ["bsd_3_clause", "BSD-3-Clause"],
  ["cc0", "CC0-1.0"],
]);

function licensesOfR(text) {
  return text
    .split("|")
    .slice(0, 8)
    .map((part) => part.split(/\+ ?file /i, 1)[0].trim())
    .filter(Boolean)
    .map((name) => {
      const [, family, later, number] =
        /^(A?GPL|LGPL)(?: \((>=) |-)(\d(?:\.\d)?)\)?$/.exec(name) || [];
      if (family) {
        return `${family}-${number.includes(".") ? number : `${number}.0`}-${later ? "or-later" : "only"}`;
      }
      return R_LICENSES.get(name.toLowerCase()) ?? findLicenseId(name);
    });
}

/**
 * An installed R package has the DESCRIPTION of its source, in which R noted
 * when it was built. The base packages are part of R and have its version. The
 * recommended ones, such as Matrix, are released on CRAN and listed.
 */
function readRPackage(file, { read }) {
  const [, tree, directory] = /^(.+)\/([^/]+)\/DESCRIPTION$/.exec(file) || [];
  const fields = directory && parseFields(read(file) ?? "");
  const name = fields?.get("package");
  const version = versionOf(fields?.get("version"));
  if (
    !version ||
    name !== directory ||
    !fields.has("built") ||
    fields.get("priority") === "base"
  ) {
    return undefined;
  }
  return {
    purl: tryBuildPurl({ type: "cran", name, version }),
    name,
    version,
    description: fields.get("title"),
    license: licensesOfR(fields.get("license") ?? ""),
    tree,
    needs: `${fields.get("depends") ?? ""},${fields.get("imports") ?? ""}`
      .split(",")
      .map((need) => need.split("(", 1)[0].trim()),
  };
}

// The strings of a list in a Lua or an opam file that starts at a position. An
// opam file adds a condition in `{}` to a name, whose strings are no names.
// Names that are only needed for tests or documentation, or only have to be
// installed at some time (`post`), are left out.
function listedStrings(text, start, open, close) {
  const found = [];
  let depth = 0;
  let condition = 0;
  let isOptional = false;
  for (const [token, double, single] of text
    .slice(start, start + MAX_FIELD_LENGTH)
    .matchAll(
      /"([^"\\\n]*)"|'([^'\\\n]*)'|[[\]{}]|\b(?:post|with-(?:test|doc|dev-setup))\b/g,
    )) {
    const string = double ?? single;
    if (string !== undefined) {
      if (!condition) {
        found.push(string);
      }
    } else if (token === open) {
      depth += 1;
    } else if (token === close) {
      depth -= 1;
      if (depth <= 0) {
        break;
      }
    } else if (token === "{") {
      condition += 1;
      isOptional = false;
    } else if (token === "}") {
      condition -= 1;
    } else if (condition && !isOptional) {
      isOptional = true;
      found.pop();
    }
  }
  return found;
}

// A string, which may hold two hyphens, or a comment of Lua
const LUA_STRING_OR_COMMENT =
  /("(?:[^"\\\n]|\\.)*"?|'(?:[^'\\\n]|\\.)*'?)|--\[\[[\s\S]*?(?:\]\]|$)|--[^\n]*/g;

/**
 * LuaRocks keeps the rockspec and the list of installed files of each rock in
 * `<tree>/rocks-5.4/<name>/<version>-<revision>`.
 */
function readRock(file, { read }) {
  const [, tree, name, version] =
    /^(.+\/rocks(?:-5\.\d)?)\/([^/]+)\/([^/]+)\/rock_manifest$/.exec(file) ||
    [];
  if (!versionOf(version)) {
    return undefined;
  }
  const directory = `${tree}/${name}/${version}`;
  const spec = (read(`${directory}/${name}-${version}.rockspec`) ?? "").replace(
    LUA_STRING_OR_COMMENT,
    "$1",
  );
  const field = (key) =>
    new RegExp(
      `^[ \\t]{0,16}${key}[ \\t]{0,8}=[ \\t]{0,8}["']([^"'\\n]{1,1024})["']`,
      "m",
    ).exec(spec)?.[1];
  const license = field("license");
  const dependencies = /^[ \t]{0,16}dependencies[ \t]{0,8}=[ \t]{0,8}\{/m.exec(
    spec,
  );
  return {
    purl: tryBuildPurl({
      type: "luarocks",
      namespace: read(`${directory}/rock_namespace`)?.trim() || undefined,
      name,
      version,
    }),
    name,
    version,
    description: field("summary"),
    license: license === "MIT/X11" ? "MIT" : findLicenseId(license),
    tree,
    provides: [name.toLowerCase()],
    needs:
      dependencies &&
      listedStrings(spec, dependencies.index, "{", "}").map((need) =>
        need
          .trim()
          .split(/[\s<>=~]/, 1)[0]
          .toLowerCase(),
      ),
  };
}

/**
 * Julia unpacks each release of a package into a directory of its own below
 * `<depot>/packages`. The standard library is elsewhere, with Julia itself.
 */
function readJuliaPackage(file, { read }) {
  // A depot, or the standard library, whose packages have versions of their own
  const [, tree, directory] =
    /^(.*\/packages)\/([^/]+)\/[A-Za-z0-9]{4,8}\/(?:Julia)?Project\.toml$/.exec(
      file,
    ) ||
    /^(.*\/julia\/stdlib\/v[\d.]+)\/([^/]+)\/Project\.toml$/.exec(file) ||
    [];
  const project = directory && objectOf(parseToml(read(file) ?? ""));
  const uuid = textOf(project?.uuid);
  const version = versionOf(project?.version);
  if (
    project?.name !== directory ||
    !version ||
    !/^[0-9a-f-]{36}$/i.test(uuid ?? "")
  ) {
    return undefined;
  }
  return {
    purl: tryBuildPurl({
      type: "julia",
      name: directory,
      version,
      qualifiers: { uuid },
    }),
    name: directory,
    version,
    properties: [{ name: "cdx:julia:uuid", value: uuid }],
    tree,
    provides: [uuid],
    needs: Object.values(objectOf(project.deps)).filter(textOf),
  };
}

const rangedNeeds = (...groups) =>
  groups.flatMap((group) =>
    Object.entries(objectOf(group)).map(([name, range]) => [
      name,
      textOf(range),
    ]),
  );

/**
 * pub keeps the packages it downloaded in `hosted/<registry>` of its cache, for
 * the tools that `dart pub global activate` installed and for projects.
 */
function readPubPackage(file, { read }) {
  const [, tree, registry, directory] =
    /^(.+\/hosted\/([^/]+))\/([^/]+)\/pubspec\.yaml$/.exec(file) || [];
  if (!directory || !/^pub\.dev$|^pub\.dartlang\.org$/.test(registry)) {
    return undefined;
  }
  const spec = objectOf(parseYaml(read(file) ?? ""));
  const name = textOf(spec.name);
  const version = versionOf(String(textOf(spec.version) ?? ""));
  if (!version || directory !== `${name}-${version}`) {
    return undefined;
  }
  return {
    purl: tryBuildPurl({ type: "pub", name, version }),
    name,
    version,
    description: spec.description,
    tree,
    needs: rangedNeeds(spec.dependencies),
  };
}

// Parts of the GHC runtime that only its package database knows as packages
const GHC_INTERNAL = new Set(["rts", "system-cxx-std-lib"]);

/**
 * GHC registers each installed library in a package database, by an id that
 * others depend on: `package.conf.d` of GHC itself, and `package.db` of the
 * store of cabal. A library inside a package names the package it is part of.
 */
function readHaskellPackage(file, { read }) {
  const [, tree] =
    /^(.+\/package\.(?:conf\.d|db))\/[^/]+\.conf$/.exec(file) || [];
  const fields = tree && parseFields(read(file) ?? "");
  const name = fields && (fields.get("package-name") || fields.get("name"));
  const version = versionOf(fields?.get("version"));
  const id = fields?.get("id");
  if (!name || !version || !id || GHC_INTERNAL.has(name)) {
    return undefined;
  }
  const license = fields.get("license");
  return {
    purl: tryBuildPurl({ type: "hackage", name, version }),
    name,
    version,
    description: fields.get("synopsis"),
    license: license === "BSD3" ? "BSD-3-Clause" : findLicenseId(license),
    tree,
    provides: [id],
    needs: (fields.get("depends") ?? "").split(/\s+/),
  };
}

/**
 * An opam switch lists what is installed in its state, and has the opam file of
 * each package. Packages without a source only stand for a choice or for
 * something the system has, such as `base-unix` and `conf-gmp`.
 */
function readOpamSwitch(file, { read }) {
  const tree = file.slice(0, file.lastIndexOf("/"));
  const state = read(file) ?? "";
  const installed = /^installed:/m.exec(state);
  return (installed ? listedStrings(state, installed.index, "[", "]") : [])
    .slice(0, MAX_RECORDS)
    .map((id) => {
      const dot = id.indexOf(".");
      const name = id.slice(0, dot);
      const version = id.slice(dot + 1);
      if (!/^[\w+-]+$/.test(name) || !/^[\w.+~-]{1,100}$/.test(version)) {
        return undefined;
      }
      const location = `${tree}/packages/${id}/opam`;
      const spec = read(location) ?? "";
      if (!/^(?:url[ \t]{0,8}\{|dev-repo:)/m.test(spec)) {
        return undefined;
      }
      const field = (key) =>
        new RegExp(`^${key}:[ \\t\\n]{0,16}"([^"\\n]{1,1024})"`, "m").exec(
          spec,
        )?.[1];
      const depends = /^depends:/m.exec(spec);
      return {
        purl: tryBuildPurl({ type: "opam", name, version }),
        name,
        version,
        description: field("synopsis"),
        license: findLicenseId(field("license")),
        location,
        tree,
        // `ocaml` has no files and stands for the compiler.
        provides: /^ocaml-(?:base-compiler|variants)$/.test(name)
          ? [name, "ocaml"]
          : [name],
        needs: depends && listedStrings(spec, depends.index, "[", "]"),
      };
    });
}

/**
 * Deno unpacks npm packages into `npm/registry.npmjs.org/<name>/<version>` of
 * its cache. A package that is used with several sets of peer dependencies has
 * copies with `_1` after the version.
 */
function readDenoNpmPackage(file, { read }) {
  const [, tree, name, directory] =
    /^(.*\/npm\/registry\.npmjs\.org)\/((?:@[^/]+\/)?[^/@]+)\/(\d[^/]*)\/package\.json$/.exec(
      file,
    ) || [];
  const manifest = name && objectOf(JSON.parse(read(file) ?? "{}"));
  const version = versionOf(manifest?.version);
  if (
    !version ||
    manifest.name !== name ||
    directory.split("_")[0] !== version
  ) {
    return undefined;
  }
  const slash = name.indexOf("/");
  const group = slash > 0 ? name.slice(0, slash) : undefined;
  return {
    purl: npmPurl(name, version),
    group,
    name: name.slice(slash + 1),
    version,
    description: manifest.description,
    license: findLicenseId(
      textOf(manifest.license) ?? textOf(objectOf(manifest.license).type),
    ),
    tree,
    provides: [name],
    needs: rangedNeeds(
      manifest.dependencies,
      manifest.optionalDependencies,
      manifest.peerDependencies,
    ),
  };
}

/**
 * The compiler that owns a package database, by the package `ghc` in it. It
 * brings the other packages there, as Ruby brings its default gems.
 */
function describeGhc(found, { components, dependencies }) {
  for (const { name, version, tree, location } of found) {
    if (name !== "ghc") {
      continue;
    }
    const ghc = applyPurl(
      {
        type: "platform",
        name,
        version,
        properties: [{ name: "internal:SrcFile", value: `/${location}` }],
        evidence: { occurrences: [{ location: `/${location}` }] },
      },
      tryBuildPurl({ type: "generic", name, version }),
    );
    if (components.some((known) => known["bom-ref"] === ghc["bom-ref"])) {
      continue;
    }
    const own = components.filter(({ evidence }) =>
      evidence.occurrences.some((occurrence) =>
        occurrence.location.startsWith(`/${tree}/`),
      ),
    );
    components.push(ghc);
    dependencies.push({
      ref: ghc["bom-ref"],
      dependsOn: own.map((component) => component["bom-ref"]).sort(),
    });
  }
}

/**
 * MediaWiki and its extensions ship copies of JavaScript libraries, each in a
 * directory beside the file that names them with their purls.
 * https://www.mediawiki.org/wiki/Foreign_resources
 */
function readMediaWikiResources(file, { read, hasFiles }) {
  const tree = file.slice(0, file.lastIndexOf("/"));
  return Object.entries(objectOf(parseYaml(read(file) ?? ""))).map(
    ([directory, resource]) => {
      const [, scope, name, stated] =
        /^pkg:npm\/(?:(?:%40|@)([\w.-]{1,214})\/)?([\w.-]{1,214})@([^?#@]{1,100})$/i.exec(
          textOf(resource?.purl) ?? "",
        ) || [];
      const version = versionOf(stated);
      if (
        !version ||
        !/^(?:@?\w[\w.-]*\/)?\w[\w.-]*$/.test(directory) ||
        !hasFiles(`${tree}/${directory}`)
      ) {
        return undefined;
      }
      const group = scope ? `@${scope}` : undefined;
      return {
        purl: tryBuildPurl({ type: "npm", namespace: group, name, version }),
        group,
        name,
        version,
        license: findLicenseId(textOf(resource.license)),
        tree,
      };
    },
  );
}

// What a ROS package needs when it runs. `depend` stands for the dependencies
// to build and to run, and the first format of the file has `run_depend`.
const ROS_NEEDS = ["depend", "exec_depend", "run_depend"];
const ROS_NAME = /^[A-Za-z][\w-]{0,127}$/;

/**
 * ROS installs the description of each package as `share/<name>/package.xml`.
 * An installation of ROS 2 has an index of its packages, to which those that
 * only use CMake are not added, and the build tool colcon has one of its own.
 * ROS 1 has a marker file. A description without any of these is source code.
 * https://ros.org/reps/rep-0149.html
 */
function readRosPackage(file, { read, hasFile, hasFiles }) {
  const [, tree, directory] =
    /^(.+)\/share\/([^/]+)\/package\.xml$/.exec(file) || [];
  if (
    !ROS_NAME.test(directory ?? "") ||
    !(
      hasFiles(`${tree}/share/ament_index/resource_index/packages`) ||
      hasFile(`${tree}/share/colcon-core/packages/${directory}`) ||
      hasFile(`${tree}/.catkin`)
    )
  ) {
    return undefined;
  }
  const manifest = objectOf(
    xml2js(read(file) ?? "", { compact: true, ignoreComment: true }).package,
  );
  // An element is an object, and a list if there are several. Its text is a list
  // if a comment or another element divides it.
  const textsOf = (key) =>
    [manifest[key] ?? []]
      .flat()
      .map((element) =>
        [element?._text ?? []].flat().join(" ").replace(/\s+/g, " ").trim(),
      )
      .filter(Boolean);
  const [name] = textsOf("name");
  const version = versionOf(textsOf("version")[0]);
  if (name !== directory || !version) {
    return undefined;
  }
  return {
    purl: tryBuildPurl({ type: "generic", namespace: "ros", name, version }),
    group: "ros",
    name,
    version,
    description: textsOf("description")[0],
    license: textsOf("license").slice(0, 8).map(findLicenseId),
    properties: [{ name: "cdx:purl:proposedType", value: "ros" }],
    tree,
    needs: ROS_NEEDS.flatMap(textsOf),
  };
}

// The name that ends the path of each record, and its reader
const STORES = [
  ["/DESCRIPTION", readRPackage],
  ["/rock_manifest", readRock],
  ["Project.toml", readJuliaPackage],
  ["/pubspec.yaml", readPubPackage],
  [".conf", readHaskellPackage],
  ["/.opam-switch/switch-state", readOpamSwitch],
  ["/package.json", readDenoNpmPackage],
  ["/foreign-resources.yaml", readMediaWikiResources],
  ["/package.xml", readRosPackage],
];

// Every directory that has a file in it or below it
function directoriesOf(files) {
  const directories = new Set();
  for (const file of files) {
    let end = file.lastIndexOf("/");
    while (end > 0 && !directories.has(file.slice(0, end))) {
      directories.add(file.slice(0, end));
      end = file.lastIndexOf("/", end - 1);
    }
  }
  return directories;
}

/**
 * List the packages in the stores of R, LuaRocks, Julia, Dart, Haskell, opam,
 * Deno and ROS, and the JavaScript libraries of MediaWiki, in a root file system.
 *
 * @param {string} rootDir Root file system
 * @param {string[]} files listRootfsFiles() of it
 * @returns {{components: Object[], dependencies: Object[]}} Components, and a
 *   dependency entry for each
 */
export function collectLanguageStores(rootDir, files) {
  let directories;
  let paths;
  const context = {
    read: (file) =>
      readRegularTextFile(join(rootDir, file), MAX_RECORD_BYTES, rootDir),
    hasFiles: (directory) => {
      directories ??= directoriesOf(files);
      return directories.has(directory);
    },
    hasFile: (file) => {
      paths ??= new Set(files);
      return paths.has(file);
    },
  };
  const packages = new Map(STORES.map(([, reader]) => [reader, []]));
  for (const file of files) {
    for (const [suffix, reader] of STORES) {
      const found = packages.get(reader);
      if (!file.endsWith(suffix) || found.length >= MAX_RECORDS) {
        continue;
      }
      try {
        for (const entry of [reader(file, context)].flat()) {
          if (entry) {
            found.push({ location: file, ...entry });
          }
        }
      } catch {
        // A record that is not in its own format describes no package
      }
    }
  }
  const described = [...packages].map(([reader, found]) => {
    const inventory = describeInstalledPackages(found);
    if (reader === readHaskellPackage) {
      describeGhc(found, inventory);
    }
    return inventory;
  });
  return {
    components: described.flatMap(({ components }) => components),
    dependencies: described.flatMap(({ dependencies }) => dependencies),
  };
}
