/**
 * Pre-flight of SwiftPM and sourcekitten.
 *
 * A git dependency is fetched from the address that names it. A registry
 * dependency is asked of the registry configured for its scope, and SwiftPM
 * has none unless a configuration names it. With an untrusted registry, a
 * project whose lock file holds no internal registry package is resolved from
 * that file alone.
 *
 * SwiftPM reads one of several user configuration directories, depending on
 * the platform and on links between them, so a registry any of them names
 * counts. What the project names for a scope replaces the user's.
 */
export {};
//# sourceMappingURL=swift.d.ts.map