/**
 * A budget of signature checks, shared by the self-signed checks made while
 * records are built and by {@link linkFallbackIssuers}, so one collection
 * spends at most ISSUER_VERIFY_LIMIT checks in all.
 *
 * @returns {{left: number}} a fresh budget
 */
export declare function createVerifyBudget(): {
    left: number;
};
export declare function toLowerHex(value: any): any;
export declare function normalizeSerialHex(value: any): string | undefined;
export declare function serialDecimalToHex(value: any): string | undefined;
/**
 * Split PEM text into labelled blocks without decoding them. Only the label
 * line and the matching END line matter; the caller decides which labels to
 * parse. Bounded by block count and total decoded size.
 *
 * @param {string} text file contents
 * @returns {{label: string, body: string}[]} blocks in file order
 */
export declare function splitPemBlocks(text: string): {
    label: string;
    body: string;
}[];
/**
 * Decode the certificates of a PEM bundle (RFC 7468) into DER buffers: the
 * `CERTIFICATE`, `X509 CERTIFICATE` and `TRUSTED CERTIFICATE` blocks and the
 * certificates of PKCS#7 blocks. A block whose base64 is invalid is not
 * decoded (see {@link pemEntries} for the entries that keep it as unreadable).
 *
 * @param {string} text PEM file contents
 * @returns {Buffer[]} DER buffers in file order
 */
export declare function pemCertificateDerBlocks(text: string): Buffer[];
export declare function privateKeyPemFormat(text: any): "DSA" | "EC" | "ENCRYPTED-PKCS8" | "OPENSSH" | "PKCS8" | "RSA" | undefined;
/**
 * A PEM public key (RFC 7468 PUBLIC KEY label) also classifies a matched
 * file as key material rather than a certificate.
 *
 * @param {string} text file contents
 * @returns {boolean} true when a PUBLIC KEY block is present
 */
export declare function hasPemPublicKey(text: string): boolean;
/**
 * Walk a certificate DER far enough to learn what the platform parsers may
 * not report: the SubjectPublicKeyInfo (for the SPKI hash and key algorithm
 * OID), the outer signature algorithm OID, the X.509 version, the subject and
 * issuer name DER (byte equality = self-issued), and the SKI/AKI key
 * identifiers (RFC 5280 sections 4.1, 4.2.1.1, 4.2.1.2). Malformed input
 * yields undefined; nothing throws.
 *
 * @param {Buffer} der certificate DER, at most MAX_CERT_DER_BYTES
 * @returns {object|undefined} parsed fields
 */
export declare function parseCertificateDer(der: Buffer): object | undefined;
/**
 * Name a key algorithm the way the BOM model requires: the post-quantum table
 * first, then classical names derived from the SPKI OID and key size, never
 * the platform's own name for an algorithm it may not know. Names agree with
 * trustinspector's (`RSA-2048`, `ECDSA-P256`, `Ed25519`, `ML-DSA-65`);
 * unknown algorithms keep their dotted OID.
 *
 * @param {object} context `{oid, curveOid, bits}` from the DER walk or report
 * @returns {string|undefined} key name such as `ML-DSA-65`, `RSA-2048`, `ECDSA-P256`
 */
/**
 * The family name for a key algorithm component: like
 * {@link keyAlgorithmName} but without the key-size suffix, so every key
 * size sharing an OID (RSA-1024 and RSA-2048, ECDSA P-256 and P-384)
 * references the same single algorithm component. Post-quantum names are
 * already family names (`ML-DSA-65`).
 *
 * @param {string} oid SPKI algorithm OID
 * @returns {string|undefined} family name such as `RSA`, `ECDSA`, `ML-DSA-65`
 */
export declare function keyAlgorithmFamilyName(oid: string): string | undefined;
export declare function keyAlgorithmName(context: any): any;
/**
 * Name a signature algorithm: the post-quantum table, then Go's classical
 * names, then the dotted OID. Never "0" or "unknown".
 *
 * @param {object} context `{oid}` or a trusted producer name
 * @returns {string|undefined} signature name such as `ML-DSA-65`, `SHA256-RSA`
 */
export declare function signatureAlgorithmName(context: object): string | undefined;
/**
 * Metadata for an algorithm component: primitive, parameter set and NIST
 * quantum security level from the post-quantum table; classical algorithms
 * carry level 0, which is a fact, not a policy.
 *
 * @param {string} oid dotted algorithm OID
 * @param {string} kind `"signature"` or `"kem"`/key use
 * @returns {object} `{primitive, parameterSetIdentifier, nistQuantumSecurityLevel}` when known
 */
export declare function algorithmComponentMetadata(oid: string): object;
export declare function commonNameFromDn(dn: any): string | undefined;
/**
 * Normalise a trustinspector material (report-1 or report-2) into a
 * certificate record. Returns undefined for non-certificate kinds.
 *
 * @param {object} material trustinspector material
 * @param {object} [context] `{locationRoot}` to relativise container paths;
 *   `certificatesInFile` (a Map of path to the number of certificate
 *   materials in that file) decides whether file digests are kept
 * @returns {object|undefined} record
 */
export declare function certRecordFromTrustInspector(material: object, context?: object): object | undefined;
/**
 * Build the record of a certificate entry that no reader could parse: not
 * even the structural walk succeeded (corrupt base64, truncated DER, a
 * SEQUENCE that is not shaped like a certificate). The component still
 * exists so the inventory shows that the file holds something.
 *
 * @param {string} certSha256 SHA-256 of the entry (the PEM block text, or
 *   the entry's bytes in a binary container)
 * @param {object} [context] `{location, sourceType, fileBase, index, fileExtension}`
 * @returns {object} record with `readable: false`
 */
export declare function certRecordUnreadable(certSha256: string, context?: object): object;
/**
 * Build a certificate record from certificate DER (Node fallback path). The
 * structural walk supplies every identity field, so a certificate Node
 * refuses is still described; `parseIssues` lists why a strict parser
 * refuses it. Each Node getter is read on its own guard, because one
 * certificate Node cannot format (an empty subjectAltName, say) must not
 * stop the run. Fields the platform cannot provide (key usage bits) stay
 * unset and are documented as fallback limits. Never throws: bytes the walk
 * cannot read give an unreadable record.
 *
 * @param {Buffer} der certificate DER
 * @param {object} [context] `{location, sourceType, trailing, fileBase, index}`;
 *   `trailing` marks bytes after the certificate inside one PEM block
 * @returns {object} record
 */
export declare function certRecordFromDer(der: Buffer, context?: object): object;
/**
 * Build the records of the entries a file or container holds (see
 * {@link classifyCryptoFile}): one record per entry, in file order. An entry
 * the structural walk could not read becomes an unreadable record named
 * `<file name>#<position>`.
 *
 * @param {object[]} entries certificate entries
 * @param {object} context `{location, sourceType, fileBase, fileExtension,
 *   verifyBudget}`, the budget being a {@link createVerifyBudget} result
 * @returns {object[]} records
 */
export declare function recordsFromEntries(entries: object[], context?: object): object[];
export declare function toWellFormedText(value: any): string | undefined;
/**
 * Normalise one certificate of the chain a server presented in a TLS ≤ 1.2
 * handshake, as safer-exec's crypto result relays it (leaf first). The entry
 * carries no DER: identity is the two SHA-256 digests, and the server's
 * ordering is untrusted input, so the record carries no issuer edges and no
 * SKI/AKI. Fields safer-exec already classified per PLAN section 2.5
 * (selfSigned, keyName, signatureAlgorithm) are taken as given; `role` is
 * re-derived from them with the same rule as the DER path.
 *
 * @param {object} entry safer-exec CertChainEntry
 * @param {object} [context] `{host}` the safer-exec `host:port` the chain was
 *   presented to; the occurrence `tls://<host>` is omitted without it
 * @returns {object|undefined} record, or undefined when the entry has no
 *   usable certificate hash
 */
export declare function certRecordFromObservedChainEntry(entry: object, context?: object): object | undefined;
/**
 * Pairwise issuer linking over records parsed in one collection
 * (`certRecordFromDer` output). A verified edge needs the signature to check;
 * an uncheckable signature over chained names and key identifiers goes to
 * issuersUnverified. A certificate seen more than once is linked once and
 * its other sightings get the same result. Capped at ISSUER_LINK_LIMIT
 * certificates and ISSUER_VERIFY_LIMIT signature checks; past either cap the
 * remaining records stay unlinked.
 *
 * @param {object[]} records records from certRecordFromDer
 * @param {{left: number}} [budget] checks left for this collection
 */
export declare function linkFallbackIssuers(records: object[], budget?: {
    left: number;
}): void;
/**
 * Relativise a host path against a scan root so producers agree on
 * locations: `/tmp/x/rootfs/etc/ssl` with root `/tmp/x/rootfs` becomes
 * `/etc/ssl` (PLAN section 4.4, G18).
 *
 * @param {string} location host or already-relative path
 * @param {string} [root] scan root to strip
 * @returns {string} normalised container-style path
 */
export declare function containerRelativePath(location: string, root?: string): string;
/**
 * Collects certificate records from any producer, deduplicates them by
 * certificate SHA-256 and builds the shared component model: one certificate
 * component per certificate, one public-key component per SPKI, algorithm
 * components, and verified issuer `dependsOn` edges.
 */
export declare class CertificateCollector {
    recordsBySha: Map<any, any>;
    locationsBySha: Map<any, any>;
    pins: any[];
    publicKeys: any[];
    constructor();
    addRecord(record: any): void;
    addRecords(records: any): void;
    addTrustInspectorMaterials(materials: any, context: any): void;
    /**
     * Add a key found in a public key file (see {@link publicKeyRecordsFromEntries}).
     * It becomes the same public-key component a certificate's key becomes, so
     * a key seen in both places is one component with every occurrence.
     *
     * @param {object} keyRecord one record from publicKeyRecordsFromEntries
     */
    addPublicKey(keyRecord: object): void;
    addPin({ spkiSha256, location }: {
        location: any;
        spkiSha256: any;
    }): void;
    /**
     * Build the shared model. Deterministic: components and dependency lists
     * are sorted, and no map iteration order reaches the output.
     *
     * @returns {{components: object[], dependencies: object[]}}
     */
    build(): {
        components: object[];
        dependencies: object[];
    };
}
/**
 * The file a certificate occurrence lives in. A Kubernetes secret occurrence
 * is `<file>#data.tls.crt` (or `#stringData.ca.crt`); the file path is what
 * internal:SrcFile records.
 *
 * @param {string} location occurrence location
 * @returns {string} file path without the secret key fragment
 */
export declare function srcFileOfLocation(location: string): string;
/**
 * Index built certificate components by occurrence location, so a keystore
 * file can be linked to the certificates it holds with one lookup. A scan of
 * every component per keystore would be quadratic in a root filesystem made
 * of thousands of one-certificate keystore files.
 *
 * @param {object[]} components built components, certificates included
 * @param {(location: string) => string} [normalizeLocation] location normaliser, applied to every occurrence
 * @returns {Map<string, string[]>} sorted certificate bom-refs per location
 */
export declare function certificateRefsByLocation(components: object[], normalizeLocation?: (location: string) => string): Map<string, string[]>;
/**
 * Fold a component into one that describes the same asset: the union of
 * their occurrences (sorted, one per location), the properties the first
 * does not have, and the first's source file kept in step with its evidence.
 * File digests describe one file, so a certificate found in several files no
 * longer has them.
 *
 * @param {object} existing component that stays in the BOM; it is changed
 * @param {object} component component whose evidence and properties are added
 * @returns {object} existing
 */
export declare function mergeCryptoComponentInto(existing: object, component: object): object;
/**
 * Merge already-built certificate/public-key components that describe the
 * same asset (same bom-ref), unioning occurrences and properties. Used at the
 * final assembly step where producer component lists meet.
 *
 * @param {object[]} components component list, possibly with crypto duplicates
 * @returns {object[]} component list with certificate duplicates merged
 */
export declare function mergeDuplicateCryptoComponents(components: object[]): object[];
export declare function kubernetesTlsSecretRecords(yamlText: any, { file }?: {}): object[];
export declare function androidNetworkSecurityConfigPins(xmlText: any, { file }?: {}): any[];
/**
 * Classify a matched file by its content: certificates (PEM bundle or DER),
 * a PEM private-key header, a GPG key, a PEM public key, or a keystore
 * container the fallback cannot read. Nothing is decoded beyond what the
 * header lines and a bounded DER walk reveal.
 *
 * @param {Buffer} bytes file contents (already size-capped by the caller)
 * @returns {object} one of `{kind:"certificates", ders}`,
 *   `{kind:"private-key", format}`, `{kind:"gpg"}`, `{kind:"public-key"}`,
 *   `{kind:"keystore", format}` or `{kind:"unknown"}`
 */
export declare function classifyCryptoFile(bytes: Buffer): object;
/**
 * Build the public-key records of the keys a file holds (see
 * {@link classifyCryptoFile}, `publicKeys`): one record per key, in file
 * order, for {@link CertificateCollector#addPublicKey}. The key is named, sized
 * and checked from its SubjectPublicKeyInfo exactly as the key of a
 * certificate is, and a key that is not shaped like one is left out.
 *
 * @param {object[]} entries `publicKeys` of a classification
 * @param {object} context `{location}` of the file
 * @returns {object[]} key records
 */
export declare function publicKeyRecordsFromEntries(entries: object[], context?: object): object[];
/**
 * What a reader could tell about a keystore, as the `keystoreReadable`
 * value: `undefined` when every certificate was read and the store holds no
 * private key, `"true"` when every certificate was read and the store holds
 * private-key entries, `"partial"` when some were read and `"false"` when
 * none were. The Node reader reads JKS and JCEKS; any other container is
 * unreadable to it.
 *
 * @param {object} classification result of {@link classifyCryptoFile} for a keystore
 * @returns {{state: string|undefined, privateKeyEntries: number}} state and key entry count
 */
export declare function keystoreReadability(classification: object): {
    state: string | undefined;
    privateKeyEntries: number;
};
/**
 * The properties a keystore component carries besides `internal:SrcFile`.
 *
 * @param {object} material `{sourceType, state, privateKeyEntries}`; an
 *   undefined `state` means the keystore was read completely
 * @returns {{name: string, value: string}[]} properties
 */
export declare function keystoreProperties(material: object): {
    name: string;
    value: string;
}[];
//# sourceMappingURL=certificates.d.ts.map