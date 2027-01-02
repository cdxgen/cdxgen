/** The feature flag that lists the crates of the Rust programs in an image. */
export declare const RUST_CRATES_FLAG = "image-rust-crates";
/** Property that tells how the crates of a program are known. */
export declare const CRATE_LIST_PROPERTY = "cdx:cargo:crateList";
/**
 * Find the compiled Rust programs and libraries of a root file system. Every
 * file is read to its end at most once, and two names of one file count as one
 * program.
 *
 * @param {string} rootDir Directory holding the root file system
 * @param {string[]} files Paths of its files from `listRootfsFiles`
 * @param {Set<string>} [knownPrograms] Paths of files that are programs
 *   whatever their name and mode
 * @param {{bytes?: number, programs?: number, hasModes?: boolean}} [limits]
 *   Bounds on the bytes that are searched and the programs that are returned,
 *   and whether this host keeps the execute permission. On Windows, which does
 *   not, every file without an extension can be a program
 * @returns {{programs: {file: string, paths: string[]}[], unread: Map<string, number>}}
 *   The path of each program on this host and its paths in the image, and the
 *   number of files that were not searched by the reason
 */
export declare function findRustPrograms(rootDir: string, files: string[], knownPrograms?: Set<string>, limits?: {
    bytes?: number;
    programs?: number;
    hasModes?: boolean;
}): {
    programs: {
        file: string;
        paths: string[];
    }[];
    unread: Map<string, number>;
};
/**
 * Describe the crates of Rust programs from the BOM that blint wrote for them.
 *
 * @param {{paths: string[]}[]} programs Programs from
 *   `findRustPrograms`
 * @param {Object|undefined} bom Parsed BOM of the run. It is changed
 * @param {(program: Object, index: number) => string} nameOf Returns the file
 *   name under which blint saw a program
 * @returns {{unreadCount: number, components: Object[], dependencies: {ref: string, dependsOn: string[]}[], programs: {path: string, crateList: string, dependsOn: string[]}[]}}
 *   The crates with the edges between them, and for every path of a program how
 *   its crates are known and the refs of those it uses itself. `unreadCount` is
 *   the number of programs that the BOM does not have
 */
export declare function describeRustPrograms(programs: {
    paths: string[];
}[], bom: Object | undefined, nameOf: (program: Object, index: number) => string): {
    unreadCount: number;
    components: Object[];
    dependencies: {
        ref: string;
        dependsOn: string[];
    }[];
    programs: {
        path: string;
        crateList: string;
        dependsOn: string[];
    }[];
};
//# sourceMappingURL=rustPrograms.d.ts.map