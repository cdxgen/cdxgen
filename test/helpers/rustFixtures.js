// What blint writes for a directory of Rust programs, reduced to the fields
// that cdxgen reads.

const property = (name, value) => ({ name: `internal:${name}`, value });

/**
 * Describe a crate the way blint does.
 *
 * @param {string} identity Name and version, such as `serde@1.0.0`
 * @param {string[]} programs File names of the programs it is in
 * @param {{partial?: boolean, kind?: string, source?: string}} [facts] Whether
 *   only source paths name it, its dependency kind, and where it comes from
 * @returns {Object} CycloneDX component
 */
export function rustCrate(identity, programs, { partial, kind, source } = {}) {
  const [name, version] = identity.split("@");
  const isPublished = !source || source === "standard-library";
  const confidence = partial ? 0.6 : 0.9;
  return {
    type: "library",
    "bom-ref": isPublished
      ? `pkg:cargo/${identity}`
      : `cargo-${source}/${identity}`,
    name,
    version,
    ...(isPublished ? { purl: `pkg:cargo/${identity}` } : {}),
    scope: kind === "build" ? "excluded" : "required",
    evidence: {
      identity: {
        field: isPublished ? "purl" : "name",
        confidence,
        methods: [
          partial
            ? {
                technique: "binary-analysis",
                confidence,
                value: `/home/build/.cargo/registry/src/index.crates.io-0000000000000000/${name}-${version}`,
              }
            : {
                technique: "manifest-analysis",
                confidence,
                value: ".dep-v0",
              },
        ],
      },
      occurrences: programs.map((location) => ({ location })),
    },
    properties: [
      ...(partial ? [property("rust_crate_list", "partial")] : []),
      ...(source ? [property("rust_crate_source", source)] : []),
      ...(kind ? [property("rust_dependency_kind", kind)] : []),
    ],
  };
}

/**
 * Describe a run of blint over several programs.
 *
 * @param {Object<string, string|undefined>} programs How the crates of each
 *   program are known, by its file name
 * @param {Object[]} components Crates from `rustCrate`
 * @param {Object<string, string[]>} edges Refs that each ref depends on
 * @returns {Object} CycloneDX document
 */
export function rustBom(programs, components, edges) {
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.7",
    metadata: {
      component: {
        type: "application",
        name: "programs",
        "bom-ref": "pkg:generic/programs",
        components: Object.entries(programs).map(([name, crateList]) => ({
          type: "application",
          name,
          "bom-ref": `pkg:generic/${name}`,
          properties: [
            property("binary_type", "ELF"),
            ...(crateList ? [property("rust_crate_list", crateList)] : []),
          ],
        })),
      },
    },
    components,
    dependencies: Object.entries(edges).map(([ref, dependsOn]) => ({
      ref,
      dependsOn,
    })),
  };
}

/**
 * Two programs that share a crate. The first has the list of cargo auditable,
 * with a crate of its own source, a build script's crate and one from git. The
 * second has source paths only.
 *
 * @returns {Object} CycloneDX document
 */
export function twoRustPrograms() {
  return rustBom(
    { p0: "embedded", p1: "partial" },
    [
      rustCrate("serde@1.0.228", ["p0"]),
      rustCrate("memchr@2.7.6", ["p0", "p1"]),
      rustCrate("itoa@1.0.15", ["p1"], { partial: true }),
      rustCrate("gimli@0.32.3", ["p1"], {
        partial: true,
        source: "standard-library",
      }),
      rustCrate("server-core@0.1.0", ["p0"], { source: "local" }),
      rustCrate("fork@2.0.0", ["p0"], { source: "git" }),
      rustCrate("cc@1.2.0", ["p0"], { kind: "build" }),
      rustCrate("shlex@1.3.0", ["p0"], { kind: "build" }),
    ],
    {
      "pkg:generic/p0": ["cargo-local/server-core@0.1.0", "pkg:cargo/cc@1.2.0"],
      "pkg:generic/p1": ["pkg:cargo/itoa@1.0.15", "pkg:cargo/memchr@2.7.6"],
      "cargo-local/server-core@0.1.0": [
        "pkg:cargo/serde@1.0.228",
        "cargo-git/fork@2.0.0",
      ],
      "cargo-git/fork@2.0.0": ["pkg:cargo/memchr@2.7.6"],
      "pkg:cargo/serde@1.0.228": ["pkg:cargo/cc@1.2.0"],
      "pkg:cargo/cc@1.2.0": ["pkg:cargo/shlex@1.3.0"],
    },
  );
}
