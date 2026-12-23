/**
 * Pre-flight of `cargo` and rusi.
 *
 * A dependency without `registry =` is looked up on crates.io, and `[patch]`
 * does not stop cargo from asking about the name. What a git crate or a patch
 * of the configuration depends on is not read. The check reads the manifests
 * of the workspace, its path dependencies and Cargo.lock, and
 * follows source replacement in the configuration files cargo would read: the
 * working directory and its parents, then CARGO_HOME. When an internal crate
 * would be asked of an untrusted registry, a run with a lock file goes on
 * offline.
 */
export {};
//# sourceMappingURL=cargo.d.ts.map