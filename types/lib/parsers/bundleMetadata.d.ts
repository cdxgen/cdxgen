/**
 * Readers for the metadata JavaScript bundlers write about a build: Webpack
 * and Rspack stats, and the esbuild metafile. Each becomes a BundleModel that
 * says which modules ship, which imports stay external, and who imports whom.
 *
 * What a file leaves out is recorded as a gap on the model and never guessed.
 */
export type BundleModule = {
    /**
     * File path as written; undefined for modules that are no file, such as context modules
     */
    path: string | undefined;
    /**
     * Whether the output holds code of the module
     */
    ships: boolean;
    /**
     * Output files that hold it
     */
    files: Set<string>;
};
export type BundleExternal = {
    /**
     * What is loaded at run time; undefined when it is a global or a URL
     */
    request: string | undefined;
    /**
     * Text that names the external in a message
     */
    label: string;
    /**
     * Whether every import of it may fail
     */
    optional: boolean;
    /**
     * Whether the output still loads it
     */
    ships: boolean;
    /**
     * Output files that load it
     */
    files: Set<string>;
};
export type BundleGap = {
    /**
     * How often the gap was met
     */
    count: number;
    /**
     * The first few cases
     */
    samples: string[];
};
export type BundleModel = {
    bundler: "webpack" | "rspack" | "esbuild";
    version: string | undefined;
    /**
     * Output directory, when the file names it
     */
    outputPath: string | undefined;
    modules: Map<string, BundleModule>;
    externals: Map<string, BundleExternal>;
    /**
     * Importer id to target ids, without the imports tree shaking removed
     */
    imports: Map<string, Set<string>>;
    gaps: Map<string, BundleGap>;
};
/**
 * Text from a metadata file in a form that is safe to print and to store.
 *
 * @param {*} value Text from the file
 * @returns {string} The text without control characters, cut to a fixed length
 */
export declare function bundleText(value: any): string;
/**
 * Record something the metadata does not tell.
 *
 * @param {Map<string, BundleGap>} gaps Gaps to add to
 * @param {string} kind Kind of gap
 * @param {number} count How many cases
 * @param {string} [sample] One case, for the message
 */
export declare function addBundleGap(gaps: Map<string, BundleGap>, kind: string, count: number, sample?: string): void;
/**
 * Read a JSON file as bundler metadata.
 *
 * @param {string} file JSON file
 * @returns {BundleModel[]|undefined} One model for each build in the file, or undefined when no bundler wrote it
 * @throws {Error} When a file that looks like bundler metadata cannot be read
 */
export declare function readBundleMetadata(file: string): BundleModel[] | undefined;
//# sourceMappingURL=bundleMetadata.d.ts.map