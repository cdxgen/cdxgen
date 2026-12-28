/**
 * Collect the native runtime files linked into the binaries of a Rust project,
 * from the reports `cargo portable build --sbom` left in its target directory.
 *
 * @param {string} scanPath Directory being scanned
 * @param {Object} options CLI options
 * @returns {Object[]} One `file` component per binary, with the runtime files
 *   nested in it
 */
export declare function collectCargoPortableRuntime(scanPath: string, options?: Object): Object[];
//# sourceMappingURL=cargoPortable.d.ts.map