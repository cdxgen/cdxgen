/**
 * Pre-flight of container tools.
 *
 * An image whose reference names a registry is fetched from that registry. A
 * reference without one goes to Docker Hub with docker and nerdctl, and to the
 * `unqualified-search-registries` with podman, so an internal name written
 * that way is refused unless those hosts are trusted, or the operator typed
 * that image as what to scan. A registry mirror is told the name too.
 */
export {};
//# sourceMappingURL=containers.d.ts.map