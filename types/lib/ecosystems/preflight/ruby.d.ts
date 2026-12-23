/**
 * Pre-flight of `bundle` and `gem`.
 *
 * Bundler asks its global source about a gem outside a `source` block, and
 * about what a path gem or the project's gemspec depends on. A gem inside a
 * block, and its dependencies, are looked up in that block's source first, and
 * a dependency that source does not have is asked of the global one. A lock
 * file that lists every declared gem leaves nothing to look up. A mirror
 * redirects a source, and the application's `.bundle/config` wins over the
 * environment.
 *
 * A Gemfile is a Ruby program. It is read only in its static form, and
 * anything else cannot be shown, unless every source is mirrored to a trusted
 * host.
 */
export {};
//# sourceMappingURL=ruby.d.ts.map