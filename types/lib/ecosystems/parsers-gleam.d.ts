/**
 * Parse a Gleam project from its `gleam.toml` manifest and optional
 * `manifest.toml` lock.
 *
 * @param {string} gleamTomlFile Path to `gleam.toml`
 * @param {string} [manifestTomlFile] Path to `manifest.toml`, if present
 * @returns {{ pkgList: object[], dependencies: object[], rootInputs?: string[], localPackages?: Map<string, string>, parentComponent: object }}
 *   The packages, the edges between them, the bom-refs of the direct
 *   dependencies, the bom-ref of each local package by its directory, and the
 *   component of the project
 */
export declare function parseGleamProject(gleamTomlFile: string, manifestTomlFile?: string): {
    pkgList: object[];
    dependencies: object[];
    rootInputs?: string[];
    localPackages?: Map<string, string>;
    parentComponent: object;
};
//# sourceMappingURL=parsers-gleam.d.ts.map