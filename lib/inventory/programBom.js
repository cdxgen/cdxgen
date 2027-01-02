// What a BOM that blint wrote for one or more programs says about the contents
// of the programs.
//
// Such a BOM also lists what the program only refers to: the libraries the
// system loads for it, the assemblies a .NET file references, and the
// cryptographic algorithms in its code. Those are not part of the file and are
// left out here. The names in the BOM come from the program, so the whole
// document is treated like one from a third party.

import { goStdlibComponent } from "./goToolchain.js";
import {
  canonicalPurlFromLooseString,
  fallbackBomRef,
  goStdlibPurl,
} from "./purl.js";
import { cleanSbomDocument } from "./sbomDocument.js";

const isRecord = (value) =>
  !!value && typeof value === "object" && !Array.isArray(value);
const listOf = (value) => (Array.isArray(value) ? value.filter(isRecord) : []);

// Bounds the search for crates behind those that are left out. The list of
// crates comes from the program, which can make it as tangled as it wants.
const MAX_EDGE_STEPS = 1_000_000;

function blintProperty(component, name) {
  const value = (
    Array.isArray(component.properties) ? component.properties : []
  ).find((property) => property?.name === `internal:${name}`)?.value;
  return typeof value === "string" ? value : undefined;
}

// A crate from git or from a registry other than crates.io. blint gives it no
// purl, because an unrelated crate there may have the same name. The name of a
// crate from a local directory need not be the one of a published crate.
function isForeignCrate({ "bom-ref": ref }) {
  return (
    typeof ref === "string" &&
    ref.startsWith("cargo-") &&
    !ref.startsWith("cargo-local/")
  );
}

/**
 * Whether blint found a component inside the program.
 *
 * @param {Object} component Component of the BOM as blint wrote it
 * @returns {boolean}
 */
function isInsideProgram(component) {
  const { purl, version } = component;
  if (
    typeof version !== "string" ||
    !version ||
    component.type === "cryptographic-asset" ||
    // A crate that only ran while the program was built
    blintProperty(component, "rust_dependency_kind") === "build"
  ) {
    return false;
  }
  if (typeof purl !== "string") {
    return isForeignCrate(component);
  }
  if (purl.startsWith("pkg:golang/")) {
    // The modules built from a checkout have the version `(devel)`.
    return /^v\d[\w.+-]*$/.test(version);
  }
  if (purl.startsWith("pkg:nuget/")) {
    // Any other version is the one of an assembly, which is not the version of
    // a package.
    return blintProperty(component, "version_source") === "package_version";
  }
  return (
    // A library that is loaded when the program starts.
    !purl.startsWith("pkg:file/") &&
    blintProperty(component, "libPath") === undefined &&
    // The program itself.
    blintProperty(component, "binary_type") === undefined &&
    // Older versions of blint name the source of a crate in the purl.
    !(purl.startsWith("pkg:cargo/") && purl.includes("?repository=local"))
  );
}

// A purl without a repository names a crate of crates.io. Older versions of blint
// add the kind of source of any other crate to its purl.
function withoutForeignPurl(component) {
  const hasForeignPurl =
    component.purl?.startsWith("pkg:cargo/") && component.purl.includes("?");
  return hasForeignPurl ? { ...component, purl: undefined } : component;
}

function evidenceOf(component) {
  const identity = [component.evidence?.identity].flat()[0];
  const confidence = identity?.confidence;
  // A list that the build wrote into the program, such as that of cargo auditable
  const isListed = [identity?.methods]
    .flat()
    .some((method) => method?.technique === "manifest-analysis");
  return {
    technique: isListed ? "manifest-analysis" : "binary-analysis",
    confidence: confidence > 0 && confidence <= 1 ? confidence : 0.5,
  };
}

/**
 * Whether blint could look into a program, as far as its BOM shows.
 *
 * blint does not say in a BOM that a program is packed. A packed ELF or Mach-O
 * file shows none of the libraries it loads. A packed PE file still does.
 *
 * @param {Object[]} programs Entries of the BOM for the program itself
 * @param {Object[]} listed Components of the BOM
 * @returns {boolean} False when nothing tells
 */
function showsLoadedLibraries(programs, listed) {
  return (
    programs.some((program) =>
      ["ELF", "MachO"].includes(blintProperty(program, "binary_type")),
    ) &&
    listed.some(
      ({ purl }) => typeof purl === "string" && purl.startsWith("pkg:file/"),
    )
  );
}

const isCrateRef = (ref) =>
  typeof ref === "string" && /^(?:pkg:cargo\/|cargo-)/.test(ref);

/**
 * Create a function that follows the edges blint states to the crates that are
 * kept. A crate from a local directory is part of the program's own source and
 * is left out, so the edges lead through it to the crates it uses. The ones of
 * a crate that only ran while the program was built lead nowhere.
 *
 * @param {Object[]} listed Components of the BOM as blint wrote them
 * @param {Object[]} dependencies Dependency entries of the BOM
 * @param {Map<string, string>} keptRefs Keys of the kept crates by blint's ref
 * @returns {(ref: string) => string[]} Returns the sorted keys of the crates
 *   that the component with a ref of blint needs
 */
function createCrateLookup(listed, dependencies, keptRefs) {
  const edges = new Map();
  for (const { ref, dependsOn } of dependencies) {
    const needed = edges.get(ref) ?? [];
    edges.set(ref, needed);
    for (const neededRef of dependsOn ?? []) {
      needed.push(neededRef);
    }
  }
  const passedRefs = new Set(
    listed
      .filter(
        (component) =>
          isCrateRef(component["bom-ref"]) &&
          !keptRefs.has(component["bom-ref"]) &&
          blintProperty(component, "rust_dependency_kind") !== "build",
      )
      .map((component) => component["bom-ref"]),
  );
  let stepsLeft = MAX_EDGE_STEPS;
  return (start) => {
    const found = new Set();
    const seen = new Set([start]);
    const pending = [start];
    while (pending.length) {
      for (const ref of edges.get(pending.pop()) ?? []) {
        if (--stepsLeft < 0) {
          return [...found].sort();
        }
        if (seen.has(ref)) {
          continue;
        }
        seen.add(ref);
        if (keptRefs.has(ref)) {
          found.add(keptRefs.get(ref));
        } else if (passedRefs.has(ref)) {
          pending.push(ref);
        }
      }
    }
    found.delete(keptRefs.get(start));
    return [...found].sort();
  };
}

/**
 * Clean the components that are inside the programs of a BOM, and find the
 * edges between the crates among them.
 *
 * @param {Object|undefined} bom Parsed BOM. It is changed
 * @returns {{components: Object[], keptRefs: Map<string, string>, cratesOf: (ref: string) => string[]}}
 *   The components, the keys of the crates by blint's ref, and the lookup from
 *   `createCrateLookup`
 */
function readContents(bom) {
  const listed = listOf(bom?.components);
  const { components, dependencies } = cleanSbomDocument({
    components: listed.filter(isInsideProgram).map(withoutForeignPurl),
    dependencies: listOf(bom?.dependencies),
  });
  const keptRefs = new Map(
    components
      .filter((component) => isCrateRef(component["bom-ref"]))
      .map((component) => [
        component["bom-ref"],
        component.purl || fallbackBomRef(component),
      ]),
  );
  return {
    components,
    keptRefs,
    cratesOf: createCrateLookup(listed, dependencies, keptRefs),
  };
}

/**
 * Read which crates are in which program from the BOM of one blint run over a
 * directory of Rust programs.
 *
 * @param {Object|undefined} bom Parsed BOM. It is changed
 * @returns {{programs: Map<string, {crateList: string|undefined, dependsOn: string[]}>, crates: Object[]}}
 *   `programs` has the programs by file name. `crateList` is `embedded` when
 *   cargo auditable wrote the list into the program, `partial` when blint
 *   recognised the crates by the paths of their source files, and undefined
 *   when it does not say. `dependsOn` has the keys of the crates that the program
 *   uses itself. Each crate has its `key`, the `programs` it is in, the keys it
 *   depends on, and its evidence. Its `crateList` is undefined when nothing
 *   tells how it is known
 */
export function readRustPrograms(bom) {
  const facts = new Map(
    listOf(bom?.components).map((component) => [
      component["bom-ref"],
      {
        isPartial: blintProperty(component, "rust_crate_list") === "partial",
        source: blintProperty(component, "rust_crate_source"),
      },
    ]),
  );
  // The only program of a run is the root itself. Several are listed below it.
  const root = bom?.metadata?.component;
  const described = listOf([root, ...listOf(root?.components)]).filter(
    ({ name }) => typeof name === "string",
  );
  const { components, keptRefs, cratesOf } = readContents(bom);
  const programs = new Map(
    described.map((program) => {
      const crateList = blintProperty(program, "rust_crate_list");
      return [
        program.name,
        {
          crateList: ["embedded", "partial"].includes(crateList)
            ? crateList
            : undefined,
          dependsOn: cratesOf(program["bom-ref"]),
        },
      ];
    }),
  );
  const programsByCrate = new Map();
  for (const [name, { dependsOn }] of programs) {
    for (const key of dependsOn) {
      const names = programsByCrate.get(key) ?? [];
      programsByCrate.set(key, names);
      names.push(name);
    }
  }
  const crates = new Map();
  for (const component of components) {
    const ref = component["bom-ref"];
    const key = keptRefs.get(ref);
    if (!key || crates.has(key)) {
      continue;
    }
    const occurrences = listOf(component.evidence?.occurrences)
      .map(({ location }) => location)
      .filter((location) => programs.has(location));
    // The edges name the programs of a crate without occurrences.
    const files = occurrences.length
      ? occurrences
      : (programsByCrate.get(key) ?? []);
    const { isPartial, source } = facts.get(ref) ?? {};
    const isEmbedded = files.some(
      (file) => programs.get(file).crateList === "embedded",
    );
    const { type, name, version, purl } = component;
    crates.set(key, {
      key,
      component: { type, name, version, purl },
      programs: [...new Set(files)].sort(),
      dependsOn: cratesOf(ref),
      evidence: evidenceOf(component),
      source,
      crateList: isPartial ? "partial" : isEmbedded ? "embedded" : undefined,
    });
  }
  return {
    programs,
    crates: [...crates.values()].sort((a, b) => (a.key < b.key ? -1 : 1)),
  };
}

/**
 * Read the contents of a program from the BOM blint wrote for it.
 *
 * @param {Object|undefined} bom Parsed BOM. It is changed
 * @returns {{components: Object[], dependencies: Map<string, string[]>, isReadable: boolean, isGo: boolean, goModules: Set<string>|undefined}}
 *   `components` has what was built into the program, each with its
 *   `_evidence`. `dependencies` has the crates that each crate depends on, by
 *   the purl, or the fallback reference of a crate without one. `isReadable` is false when the program may hold more than
 *   blint could see, as a packed one does. `goModules` has the purls of the
 *   modules of a Go program, and the purl without a version of its main module,
 *   for which blint gives none. It is undefined when the program does not name
 *   its modules
 */
export function readProgramBom(bom) {
  const root = isRecord(bom?.metadata?.component)
    ? bom.metadata.component
    : undefined;
  const listed = listOf(bom?.components);
  const described = [
    ...(root ? [root, ...listOf(root.components)] : []),
    ...listed,
  ];
  const goPrograms = described.filter((component) =>
    blintProperty(component, "go_version"),
  );
  const isLinked = showsLoadedLibraries(described, listed);

  const components = [];
  for (const program of goPrograms) {
    const goVersion = blintProperty(program, "go_version");
    const purl = goStdlibPurl(goVersion);
    if (purl) {
      components.push({
        type: "library",
        name: "stdlib",
        version: purl.slice(purl.indexOf("@") + 1),
        purl,
        cpe: goStdlibComponent(goVersion).cpe,
        licenses: [{ license: { id: "BSD-3-Clause" } }],
        _evidence: { technique: "binary-analysis", confidence: 1 },
      });
    }
  }
  const mainModules = goPrograms.map((program) =>
    blintProperty(program, "module"),
  );
  const contents = readContents(bom);
  const dependencies = new Map();
  for (const [ref, key] of contents.keptRefs) {
    const crates = contents.cratesOf(ref);
    if (crates.length) {
      dependencies.set(key, crates);
    }
  }
  for (const component of contents.components) {
    const { type, group, name, version, purl, cpe, hashes } = component;
    components.push({
      type,
      group,
      name,
      version,
      purl,
      cpe,
      hashes,
      _evidence: evidenceOf(component),
    });
  }

  const goPurls = components
    .map(({ purl }) => purl)
    .filter((purl) => purl?.startsWith("pkg:golang/"));
  const isGo = goPrograms.length > 0 || goPurls.length > 0;
  return {
    components,
    dependencies,
    isReadable: isGo || isLinked || components.length > 0,
    isGo,
    goModules:
      isGo && mainModules.length && mainModules.every(Boolean)
        ? new Set([
            ...goPurls,
            ...mainModules
              .map((path) => canonicalPurlFromLooseString(`pkg:golang/${path}`))
              .filter(Boolean),
          ])
        : undefined,
  };
}
