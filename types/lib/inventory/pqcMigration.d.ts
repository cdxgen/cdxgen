/**
 * Post-quantum migration risk for cryptographic assets (cdxgen/cdxgen#4592).
 *
 * The facts come from data/pqc-migration.json: the classes of NIST IR 8547
 * (final, October 2026) Tables 2, 4 and 8 and section 4.1.3, plus FIPS 186-5
 * for DSA, each with its members (algorithm families, OIDs and normalised
 * names), the transition the source states and the rationale text. This
 * module classifies a component and builds the risk entry; it adds no fact of
 * its own.
 *
 * Classification of an algorithm asset (cryptoProperties.assetType
 * `algorithm`), first match wins. A hybrid combiner (primitive `combiner`) is
 * not classified: IR 8547 section 3.2.1 approves a composite scheme with one
 * approved input, so the OID of one input does not decide it.
 *
 * 1. `algorithmProperties.algorithmFamily`. A quantum-safe family (SHA-2,
 *    SHA-3, AES, ML-KEM, …) is safe, except its 112-bit members (SHA-224,
 *    SHA-512/224, SHA3-224), which are recognised by OID or name.
 * 2. `cryptoProperties.oid` (rsaEncryption, id-ecPublicKey, the RSA, ECDSA,
 *    EdDSA and DSA signature OIDs, X25519/X448, DH, …).
 * 3. The component name, lower case with only letters and digits kept
 *    ("SHA-512/224" is `sha512224`), then resolveAlgorithmFamily(name). A
 *    name that resolves to a hash family but names a DSA, RSA or ECDSA
 *    signature ("SHA256withDSA", "dsa-with-sha256", "RSA-SHA-512") is that
 *    signature algorithm, not its digest.
 *
 * A class whose members have a key family (rsa, ff, ec) is checked against
 * the minimum key size of IR 8547 Tables 2 and 4 (112 bits of classical
 * strength: RSA and finite-field 2048, elliptic curve 224). An algorithm with
 * a known smaller key, and a public or private key asset
 * (`related-crypto-material`) whose size is smaller, is classed
 * `below-minimum-strength` instead. The key size of an algorithm comes from
 * the first of these that gives a plausible key size (at least 512 for rsa
 * and ff, 160 to 571 for ec): a trailing number in its name ("RSA-1024")
 * unless it follows a hash token ("RSASSA-PSS-SHA-512",
 * "sha512WithRSAEncryption-512"), an RFC 7919 group name ("ffdhe2048"), its
 * `parameterSetIdentifier` (a digest size such as "256" on an RSA signature
 * is not a key size) or the bit size in its curve name. A key asset is
 * checked with its own size against the base class of its algorithm, so a
 * 4096-bit key of an algorithm named "RSA-1024" is not reported again.
 *
 * The likelihood and impact levels are the fixed per-class rating the data
 * file records. No confidence is emitted (the rating is not a measurement)
 * and no organisational fact is invented: no owner, status or responses.
 */
/** Prefix of every risk refId this module derives. */
export declare const PQC_RISK_REF_ID_PREFIX = "risk-pqc-";
/**
 * The key size of an RFC 7919 group name ("ffdhe2048"), as
 * data/pqc-migration.json records it.
 *
 * @param {string} name Group or algorithm name
 * @returns {number|undefined} The group's key size in bits
 */
export declare function namedGroupKeySize(name: string): number | undefined;
/**
 * Whether an algorithm asset is post-quantum or otherwise quantum-safe by
 * design: a post-quantum OID (FIPS 203/204/205, a composite, LMS or XMSS),
 * or a family data/pqc-migration.json lists as quantum-safe (ML-KEM,
 * ML-DSA, SLH-DSA, AES, SHA-2, ...), read from algorithmFamily or resolved
 * from the name. Such an asset carries no IR 8547 class.
 *
 * @param {Object} component An algorithm component
 * @returns {boolean} true for a quantum-safe algorithm
 */
export declare function isQuantumSafeAlgorithm(component: Object): boolean;
/**
 * A name in lower case with only ASCII letters and digits kept, the form the
 * `names` tables of data/pqc-migration.json use.
 *
 * @param {string} name Algorithm or key name
 * @returns {string} The compact name, empty for no name
 */
export declare function compactAlgorithmName(name: string): string;
/**
 * The key size a name states: a trailing number ("RSA-2048") or an RFC 7919
 * group ("ffdhe2048"), undefined otherwise.
 *
 * @param {string} name Algorithm or key name
 * @returns {number|undefined} The key size in bits
 */
export declare function namedKeySize(name: string): number | undefined;
/**
 * The key size of an algorithm component for a key family, from the first of
 * a trailing number in its name, its parameterSetIdentifier (a digest size
 * is not a key size and does not pass) or its curve name that gives a
 * plausible size for the family.
 *
 * @param {object} component A component with cryptoProperties
 * @param {string} keyFamily rsa, ff or ec
 * @returns {number|undefined} The key size in bits
 */
export declare function algorithmKeySize(component: object, keyFamily: string): number | undefined;
/**
 * Classify one cryptographic-asset component. Algorithm assets get their
 * IR 8547 class; key assets are classified only when their size is below the
 * IR 8547 minimum (the algorithm asset carries the quantum risk).
 *
 * @param {object} component A component with cryptoProperties
 * @param {Map<string, object>} [algorithmsByRef] Components by bom-ref, to
 *   resolve a key's `algorithmRef`
 * @param {Map<object, object|undefined>} [baseClasses] The base class of each
 *   algorithm a key referred to so far. Pass the same map for every asset of
 *   one BOM so that an algorithm is classified once, however many keys refer
 *   to it
 * @returns {{className: string, keyFamily?: string, keySize?: number, minimumKeySize?: number}|undefined}
 *   The class, or undefined when the asset is quantum-safe or unclassified
 */
export declare function classifyPqcCryptoAsset(component: object, algorithmsByRef?: Map<string, object>, baseClasses?: Map<object, object | undefined>): {
    className: string;
    keyFamily?: string;
    keySize?: number;
    minimumKeySize?: number;
} | undefined;
/**
 * Every component of a components array and of the `components` nested in
 * them, depth first, parents before their children.
 *
 * @param {Object[]} components A components array; anything else is empty
 * @param {Object[]} [into] The array to append to
 * @returns {Object[]} The flattened components
 */
export declare function flattenComponents(components: Object[], into?: Object[]): Object[];
/**
 * The cryptographic-asset components of a BOM, nested ones included.
 *
 * @param {Object} bomJson A BOM
 * @returns {Object[]} The cryptographic-asset components
 */
export declare function cryptoAssetComponents(bomJson: Object): Object[];
/**
 * Build the risks.risks[] entries for the quantum-vulnerable and weak
 * cryptographic assets of a 1.x-shaped internal BOM: one per asset with a
 * bom-ref (an asset without one could not be referenced from `affects`), in
 * component order, unique by refId.
 *
 * @param {object} internalBom The internal model
 * @returns {object[]} Risk entries shaped for the draft's
 *   #/$defs/cyclonedx-risk-2.0/$defs/risk; empty when nothing is at risk
 */
export declare function collectPqcRisks(internalBom: object): object[];
/**
 * The language a component's evidence names: the source location the
 * analysers attach and the analyser's own source-type marker (node for the
 * JavaScript sources, go for Go), or undefined when the evidence names
 * neither.
 *
 * @param {object} component A component with evidence or properties
 * @returns {string|undefined} node, go, or undefined
 */
export declare function componentLanguage(component: object): string | undefined;
/**
 * Write the migration target of every quantum-vulnerable asset: the
 * replacement algorithm its IR 8547 class calls for, and, when the
 * component's language is known, the replacement API and the first runtime
 * version that provides it (cdxgen/cdxgen#4958). Runs once per BOM from
 * postProcess, after applyPqcComponentProperties, and again when evinse
 * writes the enriched BOM; a second run replaces the replacement properties
 * it wrote the first time instead of adding them again. A component without
 * the class property gains nothing.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with the replacement properties added
 */
export declare function applyPqcReplacementProperties(bomJson: Object): Object;
/**
 * Write the IR 8547 classification of every classified asset onto the asset
 * itself, as the cdx:crypto:pqc:* properties the 2.0 risk entries carry
 * (cdxgen/cdxgen#4950). Runs once per BOM from postProcess, so a CycloneDX
 * 1.5 to 1.7 document says which IR 8547 table applies and when the
 * algorithm is deprecated and disallowed, and an audit rule that reads
 * `cdx:crypto:pqc:class` works on every spec version. Quantum-safe and
 * unclassified assets gain nothing, matching the risks section.
 *
 * The properties repeat the risk entry's, so both outputs stay one fact set.
 * Classification properties a component already carries (the class, its
 * dates, source and transition, and the hybrid-constituent mark) are
 * removed and computed again, so a foreign BOM cannot hand-write its own
 * exemption and a second run gives the same result as the first. The
 * hybrid-constituent marks are then written by
 * applyHybridConstituentProperties.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM with the classification properties added
 */
export declare function applyPqcComponentProperties(bomJson: Object): Object;
/**
 * The bom-refs a cryptographic asset names in its cryptoProperties: the
 * algorithms of its cipher suites and IKEv2 transforms, its algorithmRef and
 * other `*Ref` fields, and its relatedCryptographicAssets entries.
 *
 * @param {Object} component A component
 * @returns {string[]} The referenced bom-refs, in document order
 */
export declare function cryptoReferences(component: Object): string[];
/**
 * Whether a component is a hybrid combiner: an algorithm whose primitive is
 * `combiner`, or one named after a hybrid TLS group (X25519MLKEM768,
 * SecP256r1MLKEM768, SecP384r1MLKEM1024) that a foreign BOM described with
 * another primitive.
 *
 * @param {Object} component A component
 * @returns {boolean} true for a combiner
 */
export declare function isHybridCombiner(component: Object): boolean;
/**
 * Marks the classical half of a hybrid combiner (#5051): a
 * quantum-vulnerable key-establishment algorithm whose every use in the BOM
 * is as a half of a combiner with a post-quantum partner (the x25519 of an
 * X25519MLKEM768 combiner a TLS protocol then depends on) gains
 * `cdx:crypto:pqc:hybridConstituent=<partner OID or name>`. IR 8547 section
 * 3.2.1 approves a composite scheme with one approved input, so that half is
 * not a quantum-vulnerable key establishment on its own; the migration rules
 * read the mark and stay silent on it.
 *
 * A use is a `dependsOn` entry of the dependency graph, a cipher suite's
 * algorithms or IKEv2 transform, an `algorithmRef` or other `*Ref` field, a
 * relatedCryptographicAssets entry, and a classical group a protocol states
 * in its cipher suites' tlsGroups, which uses the component of that group.
 * A `provides` entry is not a use: CycloneDX 1.7 states that a component
 * which implements another component does not imply that the implementation
 * is in use, so a library that
 * provides x25519, or that provides the combiner, does not by that edge
 * alone count as using either one (#5057). One use from anything but a
 * qualifying combiner (a TLS 1.2 protocol that depends on x25519 directly)
 * leaves the algorithm unmarked, so it keeps its findings. A combiner's
 * halves are its `dependsOn` row; a combiner named after a hybrid TLS
 * group with no row of its own takes the halves its group name states,
 * matched by name.
 *
 * @param {Object} bomJson The BOM model
 * @param {Map<string, Object>} [byRef] bom-ref to component, rebuilt when omitted
 * @returns {Object} The same BOM
 */
export declare function applyHybridConstituentProperties(bomJson: Object, byRef?: Map<string, Object>): Object;
//# sourceMappingURL=pqcMigration.d.ts.map