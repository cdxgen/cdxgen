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
export declare function readProgramBom(bom: Object | undefined): {
    components: Object[];
    isReadable: boolean;
    isGo: boolean;
    goModules: Set<string> | undefined;
};
//# sourceMappingURL=programBom.d.ts.map