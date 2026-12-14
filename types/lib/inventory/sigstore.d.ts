/**
 * Sigstore bundle signature inventory (#4965). A `*.sigstore.json`
 * bundle (the format cosign, npm and PyPI attestations, and GitHub
 * artifacts use) becomes the signing certificate with its public key and
 * its issuer's signature algorithm (built by the shared certificate
 * collector), plus the artifact signature algorithm, which the leaf key and
 * the bundle's message digest decide. The artifact signature is linked by
 * `cdx:crypto:signs` to the bundle's subject digest, or to the bundle file
 * when the bundle names none, and the certificate carries the
 * transparency-log facts. Bundles without a parseable certificate
 * (including bare DSSE envelopes and public-key bundles) yield nothing
 * here; no algorithm is guessed.
 *
 * Extraction is deliberately lenient about bundle versions (v0.1 to v0.3
 * spell the certificate and message signature in different places) and
 * strict about what it emits: malformed base64 or an unparseable
 * certificate yields nothing for that bundle rather than a guessed fact.
 * Signature bytes, payloads and key material values are never copied.
 */
/**
 * Reads one Sigstore bundle JSON text into signature inventory components.
 *
 * @param {string} text Bundle file content
 * @param {string} location Bundle file path as the BOM reports it
 * @returns {Object[]} Certificate, public key and algorithm components
 */
export declare function sigstoreBundleComponents(text: string, location: string): Object[];
/**
 * Links npm/PyPI provenance facts a library component already carries
 * (`cdx:npm:provenanceUrl`) to the signature algorithm every registry
 * provenance attestation uses (Sigstore Fulcio ECDSA P-256): one shared
 * signature component, and `cdx:crypto:signs` naming each covered package
 * purl on it. Runs once per BOM from postProcess.
 *
 * @param {Object} bomJson The BOM model postProcess works on
 * @returns {Object} The same BOM
 */
export declare function applyProvenanceSignatureFacts(bomJson: Object): Object;
//# sourceMappingURL=sigstore.d.ts.map