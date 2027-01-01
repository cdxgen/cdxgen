// What a BOM that blint wrote for one program says about the contents of the
// program.
//
// Such a BOM also lists what the program only refers to: the libraries the
// system loads for it, the assemblies a .NET file references, and the
// cryptographic algorithms in its code. Those are not part of the file and are
// left out here. The names in the BOM come from the program, so the whole
// document is treated like one from a third party.

import { goStdlibComponent } from "./goToolchain.js";
import { canonicalPurlFromLooseString, goStdlibPurl } from "./purl.js";
import { cleanSbomDocument } from "./sbomDocument.js";

const isRecord = (value) =>
  !!value && typeof value === "object" && !Array.isArray(value);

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

/**
 * Read the contents of a program from the BOM blint wrote for it.
 *
 * @param {Object|undefined} bom Parsed BOM. It is changed
 * @returns {{components: Object[], isReadable: boolean, isGo: boolean, goModules: Set<string>|undefined}}
 *   `components` has what was built into the program, each with its
 *   `_evidence`. `isReadable` is false when the program may hold more than
 *   blint could see, as a packed one does. `goModules` has the purls of the
 *   modules of a Go program, and the purl without a version of its main module,
 *   for which blint gives none. It is undefined when the program does not name
 *   its modules
 */
export function readProgramBom(bom) {
  const listOf = (value) =>
    Array.isArray(value) ? value.filter(isRecord) : [];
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
  const cleaned = cleanSbomDocument({
    components: listed.filter(isInsideProgram).map(withoutForeignPurl),
    dependencies: [],
  });
  for (const component of cleaned.components) {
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
