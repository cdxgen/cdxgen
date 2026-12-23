/**
 * Pre-flight of `go` and golem.
 *
 * The framework gives every Go tool `policy.childEnv`, which appends the
 * internal patterns to GOPRIVATE, GONOPROXY and GONOSUMDB as it finds them in
 * the environment. A value written by `go env -w` lives in a file that those
 * variables would override, so it is read here and merged in. The other
 * settings of the file, such as GOPROXY and GOFLAGS, are not set on the child
 * and stay in force.
 *
 * Patterns the policy took from Go's own settings are covered as long as the
 * child's variables hold those globs, which is why the values of all three are
 * carried into each other.
 *
 * GONOPROXY is only widened when GOPROXY has an entry that is not trusted. An
 * organization whose proxy serves its internal modules keeps using it.
 */
export {};
//# sourceMappingURL=go.d.ts.map