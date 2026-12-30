/**
 * List the crates that were compiled into a Rust program.
 *
 * Crates that only ran during the build are left out. So are crates from a
 * local directory, since their name need not be the one of a published crate.
 * Of a crate from a git repository or another registry the list says no more
 * than that, so it may share its name with an unrelated crate of crates.io.
 *
 * @param {{fd: number, size: number}} file Open file and its size
 * @param {Object[]} images Images from readExecutableImages
 * @returns {{name: string, version: string, isPublic: boolean}[]} name and
 *   version of each crate, and whether it came from crates.io
 */
export declare function readAuditableCrates(file: {
    fd: number;
    size: number;
}, images: Object[]): {
    name: string;
    version: string;
    isPublic: boolean;
}[];
//# sourceMappingURL=cargoAuditable.d.ts.map