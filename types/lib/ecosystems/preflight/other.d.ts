/**
 * Pre-flight of conan, mix, rebar3, cabal, stack, dart, flutter, elm, helm,
 * terraform and tofu.
 *
 * cdxgen starts none of them but helm, to render a chart it copied, and helm
 * downloads nothing to render a chart that is a directory. The others are safe
 * only for commands that read local files, or with their own offline switch.
 */
export {};
//# sourceMappingURL=other.d.ts.map