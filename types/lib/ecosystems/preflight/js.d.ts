/**
 * Pre-flight checks of the JavaScript package managers. Each reads the
 * configuration its tool would use for this invocation and shows that internal
 * names go only to trusted registries.
 *
 * npm registries are chosen by scope. An internal scope needs its own registry,
 * or the default one, to be trusted. An unscoped internal name needs the
 * default registry to be trusted. Lockfiles and manifests may also name a
 * download URL directly.
 */
export {};
//# sourceMappingURL=js.d.ts.map