/**
 * TLS key-exchange defaults for the libraries that bundle a TLS stack
 * (cdxgen/cdxgen). The facts come from data/tls-key-exchange-defaults.json,
 * whose every entry cites the upstream release note, changelog, commit or
 * source file that states the default; this module adds no fact of its own.
 *
 * applyTlsKeyExchangeDefaults runs once per BOM from postProcess. It makes
 * one pass over the components: a component that is one of the versioned
 * libraries in the data file, with a version that can be compared, gains the
 * cdx:crypto:tls:defaultKeyExchange, cdx:crypto:tls:defaultGroups and
 * cdx:crypto:tls:defaultSource properties, plus cdx:crypto:tls:defaultOverride
 * when a GODEBUG-style override entry matched. When a version is unknown, out
 * of range, or not comparable, or when a rustls component does not say which
 * crypto provider it uses, the component gains nothing: the BOM never
 * guesses.
 *
 * How each library is recognised:
 *
 * - Go: the main module of a source scan (the component with
 *   cdx:go:goDirective, usually metadata.component) and Go binaries
 *   (cdx:go:buildVersion). Go turns a hybrid group on per release, but the
 *   main module's go line sets the GODEBUG defaults: a go line older than the
 *   release that turned a group on keeps it off (tlsmlkem=0 below go 1.24)
 *   whatever toolchain builds the module. The go.mod godebug block, and for a
 *   binary the DefaultGODEBUG line the linker recorded, travel as
 *   cdx:go:godebug. Dependency modules decide nothing.
 * - OpenSSL: an OS package called openssl, libssl3, libssl3t64, libssl1.1,
 *   libssl1.0.0, libcrypto3, openssl-libs or the SUSE libopenssl3 and
 *   libopenssl1_1 (the upstream version inside the
 *   distro version string decides: backports do not change the default
 *   groups), or a traced crypto library with the cdx:dynamic:cryptoLibrary
 *   property naming OpenSSL.
 * - rustls: pkg:cargo/rustls whose crypto provider is known, from its own
 *   cdx:cargo:resolvedFeatures or from the aws-lc-rs or ring crate the
 *   dependency graph lists under it; with both providers or neither, nothing
 *   is claimed.
 * - Chromium: an OS package called chromium, chromium-browser, chrome,
 *   google-chrome, google-chrome-stable or google-chrome-beta. Electron:
 *   pkg:npm/electron, whose version is the Electron release.
 * - Node.js: the runtime component the container scan builds (name node,
 *   pkg:generic/node, cdx:node:buildVersion) or a NodeSource nodejs OS
 *   package, both of which bundle OpenSSL.
 * - JDK: the platform component named java, or an OS package or process row
 *   carrying cdx:java:version or cdx:java:runtimeVersion.
 *
 * Runtimes that use the operating system's TLS library (Python, .NET, Ruby,
 * PHP, including versioned package names such as python3.12 or php8.2-cli)
 * are deliberately absent: they inherit the entry of the system OpenSSL or
 * LibreSSL package (a deb, rpm or apk component). The package the runtime
 * depends on in the BOM dependency graph decides; without that link the
 * system packages decide only when they all give the same default. A
 * distribution nodejs package inherits only through the dependency graph.
 * A distribution haproxy package inherits only from a package it depends on
 * directly; the haproxy entry of the data file is for AWS-LC builds.
 */
/**
 * Whether a toolchain carries the crypto/tls change the Go team shipped in
 * Go 1.26.12, Go 1.27.5 and Go 1.28: P-384 and P-521 ahead of X25519 and
 * P-256, the narrowed key-share list, and the tlskex and tlsauth settings.
 * go.dev/doc/godebug names only the 1.27.5 backport, but
 * src/crypto/tls/defaults.go at the go1.26.12 tag carries the same change
 * (diffed against go1.26.11), and the internal/godebugs table there lists
 * tlskex and tlsauth.
 *
 * @param {number[]} toolchain comparableVersion of the toolchain
 * @returns {boolean}
 */
export declare function hasTlsPqcBackport(toolchain: number[]): boolean;
/**
 * The leading numeric segments of a version string, so comparisons ignore a
 * distro suffix, an epoch ("1:3.5.8-1.el9_8"), a build ("25.0.5+12") or an
 * update level ("1.8.0_392"), and accept the "go" prefix of Go build
 * versions. A string that starts with anything else ("unknown-pre-1.18")
 * yields undefined: the version cannot be compared, so nothing is claimed.
 *
 * @param {string} text Raw version string
 * @returns {number[]|undefined} Numeric segments, or undefined
 */
export declare function comparableVersion(text: string): number[] | undefined;
/**
 * Orders two comparableVersion results, a missing segment reading as 0.
 *
 * @param {number[]} left
 * @param {number[]} right
 * @returns {number} -1, 0 or 1
 */
export declare function compareSegments(left: number[], right: number[]): number;
export declare function purlVersion(component: any): string | undefined;
/**
 * The data file entry that decides a component's default key exchange, or
 * undefined when the BOM says nothing that decides one. Entries are matched
 * in file order, so a condition entry precedes the broader entry it refines.
 *
 * @param {Object} component
 * @param {Object} context Pre-collected facts of the whole BOM
 * @returns {Object|undefined}
 */
export declare function matchTlsKeyExchangeEntry(component: Object, context: Object): Object | undefined;
/**
 * The cdx:crypto:tls:* properties a matched entry adds to the component, or
 * undefined when no entry matched. defaultGroups is left out when the entry
 * records no group list.
 *
 * @param {Object} component
 * @param {Object} context Pre-collected facts of the whole BOM
 * @returns {Object[]|undefined}
 */
export declare function tlsKeyExchangeProperties(component: Object, context: Object): Object[] | undefined;
/**
 * Enriches every component the data file decides, once per BOM, in one pass
 * over the components. Returns the BOM unchanged when it has no components.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with the default key-exchange properties added
 */
export declare function applyTlsKeyExchangeDefaults(bomJson: Object): Object;
/**
 * Resolves one effective key exchange per role (#5009), as BOM facts:
 * `cdx:crypto:tls:effectiveKeyExchange` with `effectiveSource` of
 * `observed`, `configured` or `default`. Precedence is role-scoped, because
 * the three facts decide different ends of a connection: a traced client's
 * observed negotiation decides its own (client) services and never a
 * server's configured list, and a server configuration decides its protocol
 * component and never a client's default. Within a role, observed beats
 * configured beats default, and a configured-or-observed class that differs
 * from the unambiguous default of the library concerned is reported with
 * `effectiveConflict=true`. With several different defaults present no
 * default is guessed between them. How a TLS configuration component takes a
 * list from another file is resolveTlsKeyExchange's; `effectiveFrom` then
 * names that file.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with effective properties added
 */
export declare function applyEffectiveKeyExchange(bomJson: Object): Object;
//# sourceMappingURL=tlsKeyExchange.d.ts.map