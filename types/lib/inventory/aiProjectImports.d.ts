/**
 * Create the lookup of project files for one scan.
 *
 * @param {string[]} filePaths Source files of the scan
 * @param {(filePath: string) => { bindings: Map<string, Object>, filePath: string, structure: Object }|undefined} loadSource
 *   Reads and indexes one of these files
 * @returns {{ importerOf: (filePath: string, language: string) => (binding: Object) => Object|undefined }}
 *   `importerOf` returns the function that finds the file a binding of
 *   `filePath` comes from, with the resolver of that file and the name it
 *   exports; `name` is undefined when the binding is the module itself
 */
export declare const createProjectImports: (filePaths: string[], loadSource: (filePath: string) => {
    bindings: Map<string, Object>;
    filePath: string;
    structure: Object;
} | undefined) => {
    importerOf: (filePath: string, language: string) => (binding: Object) => Object | undefined;
};
//# sourceMappingURL=aiProjectImports.d.ts.map