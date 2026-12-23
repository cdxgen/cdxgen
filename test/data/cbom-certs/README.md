# CBOM certificate test fixtures

Everything under `generated/` plus the `report-*.json` files is
produced by `gen.sh` — do not edit by hand. Regenerate with:

```bash
TRUSTINSPECTOR_R1=<path to a report-1 trustinspector build> \
TRUSTINSPECTOR_R2=<path to a report-2 trustinspector build> \
TRUSTINSPECTOR_STATEFUL=<path to a 4.7.0-or-newer trustinspector> \
OPENSSL_BIN=/opt/homebrew/bin/openssl \
  test/data/cbom-certs/gen.sh
```

`gen.sh` needs OpenSSL >= 3.5 (ML-DSA, SLH-DSA and ML-KEM support),
`keytool` (a JDK-style PKCS#12 truststore), a JDK with `javac` and `java`
for the issue 5040 certificates, and, only for the JSON captures, rebuilt
trustinspector binaries. Private keys are generated in a temporary
directory that the script deletes; the repository holds public certificates
only.

## The issue 5040 certificates (Bouncy Castle)

No OpenSSL release signs the stateful hash-based signatures (HSS/LMS,
XMSS, XMSS^MT) or the pre-hash forms (HashSLH-DSA, HashML-DSA), so
`gen.sh` issues them with Bouncy Castle. `GenStatefulPqCerts.java` in this
directory drives the BC JCA (LMS, ML-DSA, SLH-DSA and their pre-hash
forms) and the lightweight XMSS API for XMSS and XMSS^MT, laying the XMSS
and XMSS^MT public keys out the way RFC 9802 section 5 requires. Before a
certificate is written, its signature is verified with the issuer's public
key parsed back from the SubjectPublicKeyInfo encoding that goes into the
certificate, so a key layout a verifier cannot read fails the generator.
Private keys stay in memory. The stateful keys sign more than one
certificate, and the generator checks that each signature carries the next
unused one-time index: XMSS and XMSS^MT advance the index through
`getUpdatedPrivateKey`, and the LMS key keeps its index in its own
parameters, which the JCA signer advances in place.

The jars are read from `BC_VERSION` (default 1.85) of
`bcprov-jdk18on`, `bcpkix-jdk18on` and `bcutil-jdk18on` in the local Maven
repository (`~/.m2/repository/org/bouncycastle/<artifact>/<version>/`), or
from the explicit classpath `BC_CP`. To fetch them into that layout, run
this in a directory without a `pom.xml`:

```bash
for a in bcprov bcpkix bcutil; do
  mvn org.apache.maven.plugins:maven-dependency-plugin:3.9.0:get \
      -Dartifact=org.bouncycastle:$a-jdk18on:1.85
done
```

The committed certificates (`hss-lms-root.pem`, `xmss-root.pem`,
`xmssmt-root.pem`, `hashslhdsa-root.pem`, `hashmldsa65-root.pem`,
`sm2-root.pem`, `sm3rsa-root.pem`, `ecdsa-p384-root.pem` as the classical
control, the six `*-mldsa65-leaf.pem` leaves under them, and the three
same-scheme leaves `lms-lms-leaf.pem`, `xmss-xmss-leaf.pem`,
`xmssmt-xmssmt-leaf.pem`, plus the SM2 leaf `sm2-leaf.pem`) were
issued with bcprov-jdk18on, bcpkix-jdk18on and bcutil-jdk18on 1.85 on
Temurin 27 on macOS ARM64. The SM2 keys are `sm2p256v1` EC keys; the
SM2 certificates are signed with the BC JCA `SM3withSM2` and the
SM3-with-RSA root with the lightweight `RSADigestSigner` over SM3,
since BC registers no JCA name for it. Roots are notBefore 2026-12-10,
notAfter 2040-06-30; leaves notAfter 2032-12-31.

`hashmldsa65-root.pem` and `hashmldsa65-mldsa65-leaf.pem` are negative
fixtures. RFC 9881 section 8.3 forbids HashML-DSA keys in certificates, so no
conforming authority issues these two. They check that cdxgen still
inventories such a certificate, that the root carries the parse issue
`hash-ml-dsa-key-in-certificate` and is reported by CBC-010, and that no
reader reports its signature as verified. No test or corpus case treats them
as valid certificates.

Provenance of the committed JSON:

- `report-2-rootfs.json`, `report-2-certs.json`: trustinspector `rootfs` and
  `certs` modes, built from cdxgen/cdxgen-plugins-bin `main` @ `96dbca37`
  (PR #132, schema `trustinspector/report-2`), run over a scratch rootfs the
  script assembles from the generated certificates.
- `report-1-rootfs.json`: the pre-change trustinspector (schema
  `trustinspector/report-1`), built from commit `bc4d5b27`, over the same
  rootfs.
- `report-stateful-certs.json`: the `certs` mode of the trustinspector of
  cdxgen-plugins-bin 4.7.0 (schema `trustinspector/report-2`,
  toolVersion 4.7.0, #5047) over the eighteen committed issue 5040 and 5043
  certificates in a scratch rootfs; it is the capture that carries the
  signature verdicts and the stateful key parameter sets the certificate
  tests assert on. The HashML-DSA root reports `selfSignedUnverified` and its
  leaf `issuersUnverified` by design (RFC 9881 section 8.3 forbids
  HashML-DSA in certificates); every other root verifies. Recapture without
  regenerating certificates by running the `certs` command of gen.sh over
  `generated/`.

The generated certificates are re-created with fresh keys and serials on
every run, so tests must compute the expected hashes from the committed
certificates at test time rather than hard-coding them; the JSON fixtures are
only valid for the certificates committed beside them.

`generated/mutated-oid-leaf.pem` (when present) is derived at test time by
flipping OIDs in a committed certificate; see the tests. It is not from a
real issuer.

`rootfs/` is assembled from `generated/` by `mk-rootfs.sh` (a CA bundle, a
Kubernetes TLS secret and an Android pin); it feeds the pure-JS rootfs
fallback tests. `oci-whiteout/build.sh` builds the two-layer OCI archive the
layer-whiteout tests scan.
