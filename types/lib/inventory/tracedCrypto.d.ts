/**
 * The hybrid TLS key-exchange groups that pair a classical curve with
 * ML-KEM, by IANA name, with the two halves each one combines. A component
 * named after one of these is a combiner, whatever primitive a foreign BOM
 * gave it.
 */
export declare const HYBRID_GROUP_HALVES: Readonly<{
    [k: string]: string[];
}>;
/**
 * The bom-ref of the combiner component a hybrid group becomes. The pair
 * has no OID, so the ref carries the IANA name and `combiner` in the place
 * of the OID.
 *
 * @param {string} groupName IANA group name, such as X25519MLKEM768
 * @returns {string} The combiner's bom-ref
 */
export declare function hybridCombinerBomRef(groupName: string): string;
/**
 * Names the bulk cipher of a TLS cipher suite as a crypto-oid.json key, from
 * either its IANA name (TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) or its OpenSSL
 * name (ECDHE-RSA-AES128-GCM-SHA256).
 *
 * @param {string} suiteName Cipher suite name
 * @returns {{name: string, bits: number, mode: string|undefined}|undefined} The cipher, when it has an OID
 */
export declare function suiteCipher(suiteName: string): {
    name: string;
    bits: number;
    mode: string | undefined;
} | undefined;
/**
 * Turns the CBOM safer-exec writes for a traced command into components that
 * cdxgen can merge and validate:
 *
 * - every asset gets a bom-ref, without which the assets merge into one
 * - algorithms carry their OID, and those without one are left out
 * - hybrid key-exchange groups become their classical and ML-KEM halves
 *   and a combiner component named after the group
 * - cipher suites become their bulk cipher, which the protocol's suites refer
 *   to by bom-ref
 * - algorithm properties keep only values the schema allows
 * - crypto libraries are left out: they are the traced library components,
 *   marked with cdx:dynamic:cryptoLibrary
 *
 * @param {Object[]} cbomComponents Components of the safer-exec CBOM
 * @returns {Object[]} Normalized cryptographic-asset components
 */
export declare function normalizeTracedCryptoComponents(cbomComponents: Object[]): Object[];
/**
 * Builds the shared certificate model for the chains servers presented in TLS
 * ≤ 1.2 handshakes, from the `chain` arrays of safer-exec's crypto result
 * (report channel, safer-exec ≥ 1.2.0; earlier releases and TLS 1.3 entries
 * carry no chain and yield nothing). The records go through the shared
 * certificate collector, so bom-refs, properties and dedup match certificates
 * found on disk. A presented chain is untrusted server input: no issuer edges
 * are inferred from it, and the certificate and public-key components link
 * through the collector as every producer's do. Each TLS protocol component
 * provides the certificates and keys presented under it — the edge safer-
 * exec's own CBOM records — which answers which servers presented a key.
 * Each protocol also depends on the key-exchange group it negotiated (the
 * combiner of a hybrid group, which depends on its two halves, or the
 * classical algorithm of a plain group), for every cipher entry that names
 * a protocol, whether or not it carries a chain.
 *
 * @param {Object} cryptoResult safer-exec CRYPTO result (`result.crypto`)
 * @param {Set<string>} protocolRefs bom-refs of the protocol components in the BOM;
 *   a provides edge is only emitted for a protocol that is actually present
 * @returns {{components: Object[], dependencies: Object[]}} certificate,
 *   public-key and algorithm components, the protocol provides edges and
 *   the key-exchange group edges
 */
export declare function observedChainComponents(cryptoResult: Object, protocolRefs?: Set<string>): {
    components: Object[];
    dependencies: Object[];
};
/**
 * Maps the crypto libraries safer-exec reported to the paths they were loaded
 * from.
 *
 * @param {Object[]} cryptoEntries safer-exec crypto-library and crypto-cipher audit entries
 * @returns {Map<string, {name: string, version: string}>} Crypto libraries by path
 */
export declare function cryptoLibrariesByPath(cryptoEntries: Object[]): Map<string, {
    name: string;
    version: string;
}>;
/**
 * Normalises a proxy target to the "host:port" key the egress services use:
 * the host lower-cased and without IPv6 brackets, the port 443 when the
 * target names none.
 *
 * @param {string} target A "host:port" target, as safer-exec reports it
 * @returns {string|undefined} The key, or undefined for an empty target
 */
export declare function egressTargetKey(target: string): string | undefined;
/**
 * The handshake facts a traced run's proxy observed, per egress target, as
 * the cdx:crypto:tls:* properties of the matching dynamic-<host>-<port>
 * service: what the client offered, what was negotiated, the outcome of the
 * post-quantum negotiation, the size of the largest first ClientHello and whether a
 * HelloRetryRequest preceded the handshake. Older safer-exec releases do not
 * report these fields, and a value the report channel cannot vouch for (a
 * group name that is neither an IANA name nor a hex code point, an outcome
 * outside the closed set) adds nothing.
 *
 * When several connections to one target differ, every distinct value is
 * recorded once, sorted, so the properties never depend on the connection
 * order the engine happened to report.
 *
 * @param {Object} cryptoResult safer-exec CRYPTO result (`result.crypto`)
 * @returns {Map<string, Object[]>} Properties per "host:port" target
 */
export declare function observedHandshakePropertiesByHost(cryptoResult: Object): Map<string, Object[]>;
//# sourceMappingURL=tracedCrypto.d.ts.map