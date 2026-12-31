/**
 * Remember the Cargo.lock files that cargo can write to while it works on the
 * given manifests, so that a scan leaves the project's lock files as they were.
 *
 * `cargo check` and `cargo metadata` rewrite a lock file that is out of date
 * with its manifest and create one that is missing. `--locked` prevents that by
 * refusing to run, which would cost the scan what the compiler and the resolver
 * report. The scan therefore reads what cargo resolved, and the files are put
 * back when it is done.
 *
 * The lock file belongs to the workspace root, which can be any directory above
 * a manifest, also above the scanned directory.
 *
 * @param {string[]} cargoFiles Cargo.toml paths of the scan
 *
 * @returns {{restore: (options?: {removeCreated?: boolean}) => void}} The
 *   function that puts the files back. With `removeCreated`, lock files that did
 *   not exist before are removed.
 */
export declare function rememberCargoLockFiles(cargoFiles: string[]): {
    restore: (options?: {
        removeCreated?: boolean;
    }) => void;
};
//# sourceMappingURL=cargoLockFiles.d.ts.map