/**
 * Read which crates are in which program from the BOM of one blint run over a
 * directory of Rust programs.
 *
 * @param {Object|undefined} bom Parsed BOM. It is changed
 * @returns {{isTooOld: boolean, programs: Map<string, {crateList: string|undefined, dependsOn: string[]}>, crates: Object[]}}
 *   `programs` has the programs by file name. `crateList` is `embedded` when
 *   cargo auditable wrote the list into the program, `partial` when blint
 *   recognised the crates by the paths of their source files, and undefined
 *   when it found none. `dependsOn` has the keys of the crates that the program
 *   uses itself. Each crate has its `key`, the `programs` it is in, the keys it
 *   depends on, and its evidence. `isTooOld` is true when blint does not tell
 *   how it knows the crates
 */
export declare function readRustPrograms(bom: Object | undefined): {
    isTooOld: boolean;
    programs: Map<string, {
        crateList: string | undefined;
        dependsOn: string[];
    }>;
    crates: Object[];
};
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
export declare function readProgramBom(bom: Object | undefined): {
    components: Object[];
    dependencies: Map<string, string[]>;
    isReadable: boolean;
    isGo: boolean;
    goModules: Set<string> | undefined;
};
//# sourceMappingURL=programBom.d.ts.map