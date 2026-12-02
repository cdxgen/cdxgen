# Post-quantum mixed fixtures (issue 4930)

Every parameter set of ML-KEM, ML-DSA and SLH-DSA appears four ways: as a
source call (`keys.js`), as a certificate of the same set, as a certificate
of a different set of the same family (ML-KEM sets; the SLH-DSA and ML-DSA
sets get a standalone key instead), and as a standalone public key in PEM
(ML-KEM sets add DER). Folders combine the call with each kind of trust
material: `code-only`, `same-cert`, `other-cert`, `standalone-key` and
`everything`. The `classical/` controls pair an RSA-2048/3072/4096, EC
P-256/P-384/P-521, Ed25519 or X25519 call with its certificate.

`certs/` holds the plain trust material, scanned alone as the
certificate-only control.

Regenerate with `gen.sh` (OpenSSL 3.5 or later; the committed fixtures used
3.5.9). No private key is committed: generation happens in a temporary
directory that is deleted on exit. `manifest.json` is written by
`oracle.mjs`, never by hand: it executes every call under Node 26, reads
every certificate with `openssl x509 -text`, checks both against the
shared table (`data/crypto-pq-algorithms.json`), and only then records the
expected canonical component of each folder. The poku test
`lib/cli/cryptoPqMixed.poku.js` compares every folder against the manifest
and runs the invariant checker over each scan.

ML-KEM certificates are issued by an ML-DSA-87 issuer, because an ML-KEM
key cannot sign.
