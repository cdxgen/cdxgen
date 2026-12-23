/**
 * Pre-flight of `composer`.
 *
 * A composer repository is asked about every package, unless its `only` and
 * `exclude` lists rule the name out. A canonical repository with `only` does
 * not keep a name from the repositories after it: composer asks them when the
 * canonical one does not have the package. Repositories of other types are
 * asked about their own package alone.
 *
 * The security audit and the dependency policies of composer send every
 * package name to each repository that offers them, so they are off whenever
 * an untrusted repository is configured. Plugins can add repositories and
 * scripts can start composer again, so neither runs.
 */
export {};
//# sourceMappingURL=php.d.ts.map