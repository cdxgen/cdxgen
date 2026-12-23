import { splitPemBlocks } from "./pemBlocks.js";
export { splitPemBlocks };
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
 * Decode the certificates of a PEM bundle (RFC 7468) into DER buffers: the
 * `CERTIFICATE`, `X509 CERTIFICATE` and `TRUSTED CERTIFICATE` blocks and the
 * certificates of PKCS#7 blocks. A block whose base64 is invalid is not
 * decoded (see {@link pemEntries} for the entries that keep it as unreadable).
 *
 * @param {string} text PEM file contents
 * @returns {Buffer[]} DER buffers in file order
 */
export declare function pemCertificateDerBlocks(text: string): Buffer[];
export declare function privateKeyPemFormat(text: any): "ENCRYPTED-PKCS8" | "OpenSSH" | "PKCS1" | "PKCS8" | "SEC1" | undefined;
/**
 * The `size` a private-key component states, or undefined when the
 * classification names no algorithm with a size: a key the walk could not
 * read states none, and is never given one. The modulus of an RSA or DSA
 * key and the curve of an EC key come from the DER or container walk
 * (keyBits), Ed25519 is 256 and Ed448 is 456 (RFC 8032), X25519 is 256 and
 * X448 is 448 (RFC 7748), and a
 * post-quantum key gets the length of its public key encoding in bits
 * (FIPS 204 Table 2, FIPS 203 Table 3, FIPS 205 section 9.1). CycloneDX
 * defines the size of a key as its length, "which correlates to its
 * cryptographic strength" (cyclonedx.org/use-cases/cryptographic-key), and
 * trustinspector states the same number for the same key: both read the
 * platform Size() of the key and multiply by eight. The security strength
 * of a post-quantum key stays where the identity keeps it
 * (nistQuantumSecurityLevel on the algorithm component); it never travels
 * as the size.
 *
 * @param {object} classification a {@link classifyCryptoFile} result with
 *   `kind: "private-key"`
 * @returns {number|undefined} size in bits
 */
export declare function privateKeyMaterialSize(classification: object): number | undefined;
/**
 * Every private key of a PEM text, in file order: the container format and
 * the algorithm facts each block states (algorithm OID, curve, size,
 * encryption header). A bundle may carry several keys, and each is its own
 * fact. No key bytes are returned.
 *
 * @param {string} pemText PEM text
 * @returns {object[]} One `{format, ...facts}` per private-key block
 */
export declare function pemPrivateKeys(pemText: string): object[];
/**
 * The canonical identity a private-key classification names: the same
 * identity the public key and the certificate of the same key carry, so a
 * PEM private key links to one algorithm component with them.
 *
 * @param {object} classificationOrMaterial a result of
 *   {@link classifyCryptoFile} with `kind: "private-key"`, or the material
 *   a producer passes to the private-key component builder
 * @returns {object|undefined} The identity, or undefined when the facts
 *   name no known algorithm
 */
export declare function privateKeyFileIdentity(classificationOrMaterial: object): object | undefined;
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
export declare function commonNameFromDn(dn: any): string | undefined;
/**
 * Normalise a trustinspector material (report-1 or report-2) into a
 * certificate record. Returns undefined for non-certificate kinds.
 *
 * @param {object} material trustinspector material
 * @param {object} [context] `{locationRoot}` to relativise container paths,
 *   or `{mapLocation}` to relativise a source-scan path to the scan root;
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
 * stop the run. Never throws: bytes the walk cannot read give an unreadable
 * record.
 *
 * @param {Buffer} der certificate DER
 * @param {object} [context] `{location, sourceType, trailing, fileBase, index}`;
 *   `trailing` marks bytes after the certificate inside one PEM block
 * @returns {object} record
 */
export declare function certRecordFromDer(der: Buffer, context?: object): object;
/**
 * Build the components of the keys an OpenPGP file holds: one per primary
 * key and per subkey of an armoured or binary key or keyring. The key id
 * names a component and its fingerprint keys the bom-ref, so the binary and
 * the armoured copy of one key are one component with every path it was read
 * from. A secret key is a private-key component described from its public
 * part. A file whose packets name no key that can be read stays one
 * component keyed on the digest of the file.
 *
 * @param {Buffer} bytes file contents
 * @param {object} [context] `{location, sourceType, trustDomain}`
 * @returns {{component: object, identity: object|undefined}[]} components,
 *   each with the algorithm identity its algorithmRef names
 */
export declare function openPgpKeyComponents(bytes: Buffer, context?: object): {
    component: object;
    identity: object | undefined;
}[];
/**
 * The component of the first key of an OpenPGP file (see
 * {@link openPgpKeyComponents}).
 *
 * @param {Buffer} bytes file contents
 * @param {object} [context] `{location, sourceType, trustDomain}`
 * @returns {object} component
 */
export declare function openPgpKeyComponent(bytes: Buffer, context?: object): object;
/**
 * The format name a private-key component states: the report label mapped
 * onto the shared vocabulary, or the label itself when it already is one.
 *
 * @param {string|undefined} format a format label from a report or a reader
 * @returns {string|undefined} the vocabulary name
 */
export declare function privateKeyFormatName(format: string | undefined): string | undefined;
export declare function privateKeyContainerProperties(material: any): {
    name: any;
    value: string;
}[];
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
 * SKI/AKI. Fields safer-exec already classified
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
 * `/etc/ssl`.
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
    privateKeyIdentities: any[];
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
    /**
     * Add the algorithm identity of a private-key file (see
     * {@link privateKeyFileIdentity}). It becomes the same algorithm component
     * the key's certificate and public key name, so a private key links to the
     * algorithm it holds even when no public half of the key was read.
     *
     * @param {object} identity a canonicalAlgorithm identity
     * @param {string} location the file the key was read from
     */
    addPrivateKeyIdentity(identity: object, location: string): void;
    /**
     * Add the algorithm identity a key file names, whatever kind of key it
     * holds: a private key (addPrivateKeyIdentity) or a public key such as an
     * OpenPGP one, whose algorithmRef must resolve to the component this
     * collector builds.
     *
     * @param {object} identity a canonicalAlgorithm identity
     * @param {string} location the file the key was read from
     */
    addAlgorithmIdentity(identity: object, location: string): void;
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
 * Link every private key of a BOM to the certificates and the public key
 * component that carry the same public key. The link is a dependency of the
 * private key, as a keystore depends on the certificates it holds, so every
 * spec version states it. Keys and certificates match by the SHA-256 of the
 * SubjectPublicKeyInfo, wherever in the scan each was read; a private key
 * whose file does not state its public key has no hash and gets no link.
 * Running it again adds nothing.
 *
 * @param {object} bomJson BOM whose components are final
 * @returns {object} the same BOM
 */
export declare function linkPrivateKeysToCertificates(bomJson: object): object;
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
/**
 * The certificate records of the kubernetes.io/tls Secrets in a manifest.
 *
 * @param {string} text manifest text, YAML or, for a `.json` file, JSON
 * @param {object} [options] `{file?: string}` location of the manifest
 * @returns {object[]} certificate records with their `k8sSecretName`
 */
export declare function kubernetesTlsSecretRecords(text: string, { file }?: object): object[];
/**
 * Whether a file is to be read for Kubernetes TLS Secrets: any YAML file, and
 * a JSON file whose first bytes look like a Kubernetes object, as JSON files
 * are many and large.
 *
 * @param {string} file path of the file
 * @param {object} [options] `{knownRegular?: boolean}` when the caller has
 *   seen from the directory entry that the file is a regular one
 * @returns {boolean} whether to read the file
 */
export declare function isKubernetesManifestFile(file: string, { knownRegular }?: object): boolean;
/**
 * {@link kubernetesTlsSecretRecords} of the bytes of a manifest, in UTF-8 or
 * UTF-16.
 *
 * @param {Buffer} bytes file content, left unchanged
 * @param {object} [options] `{file?: string}` location of the manifest
 * @returns {object[]} certificate records
 */
export declare function kubernetesTlsSecretRecordsFromBytes(bytes: Buffer, options?: object): object[];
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
 * Each private-key entry is described by the SHA-256 of the certificate it is
 * paired with (by alias in a JKS, by localKeyId in a PKCS#12), and a
 * secret-key entry through its count, algorithm and size.
 *
 * @param {object} material `{sourceType, state, privateKeyEntries,
 *   secretKeyEntries, secretKeyAlgorithm, secretKeySize, keyPairings}`; an
 *   undefined `state` means the keystore was read completely
 * @returns {{name: string, value: string}[]} properties
 */
export declare function keystoreProperties(material: object): {
    name: string;
    value: string;
}[];
//# sourceMappingURL=certificates.d.ts.map