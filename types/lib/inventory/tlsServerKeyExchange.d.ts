/**
 * The key exchange of a TLS configuration component (cdxgen/cdxgen#5231). A
 * server that uses the system's OpenSSL takes the first of these that is
 * set: a TLS version ceiling below 1.3, its own group list, a list it
 * inherits from another file of the same server, the list of the image's
 * openssl.cnf, and the default of the library. Where the BOM does not show
 * which of them applies, nothing is claimed.
 */
/**
 * Collects the facts of a BOM that resolving its TLS configuration
 * components needs, once, before any of them is changed.
 *
 * @param {Object[]} components Flattened BOM components
 * @param {Object} libraries
 * @param {Set<string>} libraries.all Default classes of every component
 * @param {Set<string>} libraries.systemTls Default classes of the system
 *   OpenSSL and LibreSSL packages
 * @param {Set<string>} libraries.jdk Default classes of the JDKs
 * @param {number[][]} libraries.opensslVersions Releases of the system OpenSSL
 * @param {Function} libraries.opensslDefaultClass Default class of a release
 * @returns {Object}
 */
export declare function createTlsResolutionContext(components: Object[], libraries: {
    all: Set<string>;
    systemTls: Set<string>;
    jdk: Set<string>;
    opensslVersions: number[][];
    opensslDefaultClass: Function;
}): Object;
/**
 * The effective key exchange of one TLS protocol component, and on an
 * openssl.cnf component the record of a list OpenSSL drops.
 *
 * @param {Object} component TLS protocol component
 * @param {boolean} servedLocally Whether a stack of this BOM serves it
 * @param {Object} context Result of createTlsResolutionContext
 * @returns {{klass: string, source: string, from: (string|undefined), stackDefault: (string|undefined)}|undefined}
 *   undefined when the BOM does not show which key exchange applies
 */
export declare function resolveTlsKeyExchange(component: Object, servedLocally: boolean, context: Object): {
    klass: string;
    source: string;
    from: (string | undefined);
    stackDefault: (string | undefined);
} | undefined;
//# sourceMappingURL=tlsServerKeyExchange.d.ts.map