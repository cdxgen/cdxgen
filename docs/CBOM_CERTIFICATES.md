# Certificates in the CBOM

A CBOM can answer three questions about the certificate estate that no SBOM
could:

- **Q1, Go exposure:** which Go binaries still trust the intermediates Go
  1.27.3/1.26.10 distrust (CVE-2026-111943)?
- **Q2, presence:** where do those keys, or certificates issued under them,
  exist?
- **Q3, impact:** which servers present chains through them?

Generate the BOM with:

```bash
cdxgen -t docker <image> --include-crypto --bom-audit --bom-audit-categories cbom -o bom.json
cdxi bom.json   # then: .certs   .certchain <spki-prefix>
```

## The model

- One **certificate** is one component, wherever it appears: the bom-ref is
  `crypto/certificate/<name>@sha256:<whole-DER SHA-256>` and every location
  (CA bundle, server chain file, Java truststore, Kubernetes secret) is an
  `evidence.occurrences` entry.
- One **public key** is one component keyed by the SHA-256 of the DER
  `SubjectPublicKeyInfo` (`crypto/public-key/<alg-bits>@spki-sha256:<hash>`).
  Cross-signed and re-issued copies of one key share it, and Go's distrust
  list matches on exactly this hash.
- **Issuer edges** are `dependsOn` entries, and only exist where the
  signature actually verifies. A leaf issued under a cross-signed key depends
  on both twins.
- **Algorithm components** carry the OID, primitive, parameter set and
  `nistQuantumSecurityLevel`, which follows the rules under "Quantum
  security levels" below.

Roles (`cdx:crypto:certRole`) are `root`, `intermediate` and `leaf`.
Self-signed means the signature was verified; when the runtime cannot check
the algorithm, a self-issued certificate still counts and carries
`cdx:crypto:selfSignedUnverified`.

The algorithm, the size and the public key of a private key are read from its
file; the private value is skipped by its length and never reported.
Keystore passwords are never tried beyond the JDK defaults, and unreadable
keystores appear as `cdx:crypto:keystoreReadable=false`/`partial`. The one
exception is the list in `CDXGEN_KEYSTORE_PASSWORDS`, which the `trustinspector`
helper from cdxgen-plugins-bin 4.6.0 or later tries on keystores it could not
otherwise open (earlier helpers ignore it). The variable is part of the
environment of every child process cdxgen starts, so set it only for runs
that scan material those passwords belong to.

## Certificate states and parse issues

Every certificate entry in a file becomes one component, whichever reader
finds it, in one of three states. An entry is a `CERTIFICATE`, `X509
CERTIFICATE` or `TRUSTED CERTIFICATE` PEM block, a top-level element of a DER
file, an element of a PKCS#7 certificate set, a trusted entry or a private-key
entry's chain in a JKS or JCEKS store, or a PKCS#12 certificate bag.

- **Parsed:** a strict parser (Go's `crypto/x509` is the reference both
  readers follow) accepts the certificate. It has no parse issue unless its
  public key has a defect the strict parser does not look for (see below).
- **Lenient:** the strict parser refuses it, but a structural walk of
  `Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }`
  (RFC 5280 section 4.1) reads it. The component carries every identity field
  the walk reached and `cdx:crypto:parseIssues`. The walk accepts BER lengths
  and indefinite-length encodings, which OpenSSL reads too. A DER file yields
  only elements shaped like a certificate (a certificate prefix check on the
  element headers, never on a key body): the walk stops at the first element
  that is a private key, a CSR or any other SEQUENCE, so the bytes of a key
  that follows a certificate are neither read nor hashed.
- **Unreadable:** not even the walk reads it (corrupt base64, truncated DER,
  a SEQUENCE that is not shaped like a certificate). The component has
  `cdx:crypto:certificateReadable=false` and the parse issue
  `malformed-encoding`, takes its name from the file (`<file name>#<n>`, the
  1-based position among the certificate entries of that file) and keeps the
  SHA-256 of the entry in `hashes`. A PEM block counts as unreadable when its
  base64 is invalid by the rules of RFC 7468: Node's own decoder would drop the
  invalid characters and read the rest.

The identity of an entry is the same in both readers. `certSha256` is the
SHA-256 of the outer `Certificate` TLV as stored (not re-encoded, and without
bytes after it); for an unreadable PEM block it is the SHA-256 of the block text
from the first `-` of `-----BEGIN` through the last `-` of `-----END ...-----`,
and for an unreadable entry in a binary container the SHA-256 of the entry's
bytes. A certificate is named by its last common name, else its first non-blank
subject value, else the file name.

`cdx:crypto:parseIssues` holds fixed codes, sorted and comma-separated. A code
is never a parser message, because messages embed certificate content (a URI
with credentials, for one).

| Code                           | Meaning                                                                                                       |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------- |
| `rsa-parameters-not-null`      | the rsaEncryption parameters are absent or not NULL (RFC 8017 appendix A.1; golang/go#30205)                  |
| `rsa-exponent-out-of-range`    | a positive public exponent the strict parser cannot hold (Go reads it into an `int`)                          |
| `rsa-exponent-not-positive`    | the public exponent is zero or negative                                                                       |
| `rsa-modulus-not-positive`     | the modulus is zero or negative                                                                               |
| `invalid-public-key`           | the key does not decode: a missing or malformed BIT STRING or one with unused bits, a non-minimal RSA or DSA INTEGER, DSA parameters absent or not positive, EC parameters that are neither a curve OID nor ECParameters, parameters or a wrong length on a key of a fixed length, an ML-KEM coefficient of 3329 or more, an Ed25519 or Ed448 key that is no point of the curve |
| `ec-unsupported-curve`         | a named curve the strict parser does not implement (brainpool, secp256k1, SM2, P-192, unknown OIDs)           |
| `ec-explicit-parameters`       | ECParameters instead of a named curve (RFC 5480 section 2.1.1 forbids them in PKIX)                           |
| `ec-compressed-point`          | the EC point starts with 02 or 03 and has the length of a compressed point; it is not decompressed            |
| `ec-invalid-point`             | any other EC point that is not the uncompressed form of a point on the curve: the wrong length, the hybrid form, the point at infinity, a coordinate not below the field prime |
| `invalid-name-string`          | a subject or issuer value is not valid for its string type, or an attribute type is not an OID                |
| `duplicate-extension:<oid>`    | the extension appears twice                                                                                   |
| `invalid-extension:<oid>`      | the extension with that OID does not parse                                                                    |
| `malformed-extension-critical` | the criticality BOOLEAN of an extension entry is not one octet of 0x00 or 0xff                                 |
| `malformed-serial`             | the serial number is not a minimal INTEGER                                                                    |
| `invalid-version`              | the version is not v1, v2 or v3, or is not a minimal INTEGER                                                  |
| `malformed-validity`           | a validity time is not in a format RFC 5280 allows                                                            |
| `signature-algorithm-mismatch` | the inner and outer signature algorithm identifiers differ                                                    |
| `invalid-signature`            | the CA signature of an OpenSSH certificate does not verify                                                    |
| `trailing-data`                | bytes follow the certificate inside one PEM block                                                             |
| `non-der-encoding`             | BER lengths (a non-minimal length, an indefinite length) at any depth, a Name or the value of a modelled extension included; a public key, a signature or an unknown extension's value is not read |
| `malformed-encoding`           | unreadable (see above)                                                                                        |
| `low-order-public-key`         | an X25519, X448, Ed25519 or Ed448 key that is a point of small order                                          |
| `zero-public-key`              | an ML-DSA key whose `t1` is zero, or an ML-KEM key whose `t` is zero                                          |
| `rejected`                     | refused for a reason not in this table, such as a damaged algorithm identifier, extension OID or signature BIT STRING |

A certificate gets one code for the first thing Go refuses, in the order it
reads the fields. `low-order-public-key`, `zero-public-key`,
`hash-ml-dsa-key-in-certificate` and `trailing-data` are added to it when they
apply. What Go ignores is no issue: elements after the signature,
after the extensions, after an extension's value, after the named curve or after
the key.

Go checks the encoding of RSA, EC, DSA, Ed25519 and ML-DSA keys and ignores the
rest. The Node reader also checks the keys Go does not, in a certificate Go
accepts and in a key file, so a certificate with one of these three codes may
be one a strict parser accepts:

- `invalid-public-key` for an X25519, X448, Ed25519, Ed448, ML-DSA, ML-KEM or
  SLH-DSA key with parameters or the wrong length (RFC 8410, RFC 9881, RFC
  9935, RFC 9909), an ML-KEM key that fails the modulus check of FIPS 203
  section 7.2, and an Ed25519 or Ed448 key that RFC 8032 sections 5.1.3 and
  5.2.3 do not decode.
- `low-order-public-key` for a point of small order, whichever encoding of it
  the key holds. An X25519 or X448 exchange with it gives a secret anyone can
  compute (RFC 7748 section 7), and an Ed25519 or Ed448 signature under it can be
  written without a private key.
- `zero-public-key` for an ML-DSA or ML-KEM key whose polynomial vector is
  zero. Such a key passes every input check of FIPS 203 and FIPS 204, but
  anyone can forge its signatures or read the secrets encapsulated to it.

An X25519 or X448 value that is not reduced or lies on the twist is no issue,
because RFC 7748 section 5 says to accept it, and neither is an Ed25519 point
with a small-order component. A certificate read by the `trustinspector` helper
has the codes that build of the helper writes.

Names are printed as Go's `pkix.Name.String()` prints them: only the nine
attribute types Go knows get a short name (a `DC` or `UID` attribute prints as
its dotted OID), a value that is not one of the six string types Go parses
prints as `#` and the hex of its DER element, and a NUL is not escaped.

A `.der` file followed by bytes outside the certificate keeps its old behaviour:
the certificate is accepted and the bytes are ignored, because they are not part
of it. A negative serial number is a valid INTEGER and the plugin's Go build
accepts it, so it is not an issue.

Both readers also record the **public exponent** of every RSA and RSA-PSS key
whose exponent is a positive INTEGER, as a decimal string in
`cdx:crypto:rsaPublicExponent` on the public-key component (`oversized` above
4096 bits). CBC-008 reads it.

## Key names

Both readers name a key from its SubjectPublicKeyInfo, never from its size.

| SubjectPublicKeyInfo                                             | Name                                                                                                                 | Size                                                                                          |
| ---------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| rsaEncryption                                                    | `RSA-<modulus bits>`; `RSA` without a positive modulus or a decodable key                                            | modulus bits                                                                                  |
| id-RSASSA-PSS                                                    | `RSA-PSS-<modulus bits>`                                                                                             | modulus bits                                                                                  |
| id-dsa                                                           | `DSA-<p bits>`                                                                                                       | p bits                                                                                        |
| id-ecPublicKey, P-192, P-224, P-256, P-384, P-521                | `ECDSA-P192` to `ECDSA-P521`                                                                                         | curve size                                                                                    |
| id-ecPublicKey, SM2 (`1.2.156.10197.1.301`)                      | `SM2`                                                                                                                | 256                                                                                           |
| id-ecPublicKey, any other curve of `data/cryptography-defs.json` | `ECDSA-<first registry name>`, such as `ECDSA-brainpoolP256r1`, `ECDSA-secp256k1`, `ECDSA-prime239v1`, `ECDSA-K-163` | the digits of the name (163 for `c2pnb163v1`, 256 for FRP256v1; the WTLS curves have none)    |
| id-ecPublicKey, unknown curve OID or explicit parameters         | `ECDSA`                                                                                                              | explicit: the prime field's bits; unknown OID: the length of an uncompressed point, else none |
| dhKeyAgreement (PKCS#3), dhpublicnumber (X9.42)                  | `FFDH`                                                                                                               | p bits                                                                                        |
| Ed25519, Ed448, X25519, X448                                     | the same names                                                                                                       | 256, 448, 256, 448                                                                            |
| post-quantum algorithms                                          | `ML-DSA-65`, `SLH-DSA-SHA2-128s`, `ML-KEM-768`...                                                                    | none                                                                                          |
| anything else                                                    | the dotted OID                                                                                                       | none                                                                                          |

This changes the bom-ref of public-key components for RSA-PSS, DSA and non-NIST
EC keys, and the name of the algorithm component for RSA-PSS keys. The old names
were wrong: every EC key was `ECDSA-P<bits>`, so a secp256k1 or SM2 key looked
like NIST P-256 to a policy keyed on that name, and an RSA-PSS key was named
`RSA-2048`. A BOM compared with one from an older cdxgen differs in those refs.

### Algorithm component identity

The key name and the algorithm component are two different things, through the
identity every producer shares. An **algorithm component** is one per (OID,
parameter set), in every producer: `RSA-2048` and `RSA-3072` are separate
components (`crypto/algorithm/RSA-2048@1.2.840.113549.1.1.1-2048`), as are
`ECDSA-P256` and `ECDSA-P384`, and `FFDH-1024` and `FFDH-2048` for the length of
a Diffie-Hellman prime; the OID stays in `cryptoProperties.oid` and the
parameter set is the `parameterSetIdentifier`, or the curve for EC keys
(`ellipticCurve`). An id-ecPublicKey key is one component whether the code
signs or agrees with it: the ref names the key
(`crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256`), and the name and
`algorithmFamily` follow the use, `ECDH-P256` when key agreement is the only
use seen and `ECDSA-P256` otherwise. For a post-quantum algorithm the OID already names the
parameter set, so the ref carries none. A key whose size or curve the
producer never saw keeps the family-level component (`RSA@1.2.840.113549.1.1.1`,
`EC@1.2.840.10045.2.1`), and the size is never guessed. Signature
algorithms are one component per signature OID, named the way Go prints them
(`SHA256-RSA`, `ECDSA-SHA256`), which is also what a JOSE `RS256` resolves to.
RSASSA-PSS is one component whatever the key size, because its OID names both
the key type and the scheme; the key component keeps `RSA-PSS-<bits>`. The
RSASSA-PSS and signature components state no key size and no
`classicalSecurityLevel`, since keys of any size share them: the `size` of the
key component is what tells a weak key. An EC key with explicit parameters is
judged the same way, by the size of its field.

A BOM compared with one from an older cdxgen differs in algorithm refs for
consumers that pin refs: the certificate path used to emit one component per
OID (`crypto/algorithm/RSA@1.2.840.113549.1.1.1`) and the code path spelled
the same algorithm `rsaEncryption@...-2048` or
`sha256WithRSAEncryption@1.2.840.113549.1.1.11`. The old spellings no longer
appear; references to them break.

### Component names

Component names follow the variant patterns of the CycloneDX cryptography
registry (`data/cryptography-defs.json`), not the spelling of the OID table:
`SHA-256`, `SHA3-256`, `AES-256-GCM`, `HMAC-SHA-256`, `RSA-OAEP`,
`ChaCha20-Poly1305`, `FFDH-2048`, `ECDH-P256` and `x25519` (the registry
writes the Montgomery groups in lower case, as IANA does). A name no rule
recognises keeps the OID table's spelling instead of a guessed one. The
signature algorithms keep the names Go prints (`SHA256-RSA`,
`ECDSA-SHA256`). A bare curve OID found on its own (`prime256v1`) resolves
to the EC public key with the curve set, and the X.500 `rsa` algorithm
(`2.5.8.1.1`) resolves to the RSA key.

### Order sizes

Every algorithm asset that names a curve or a named finite-field group
carries `cdx:crypto:orderBits`, the bit length of the prime order n of the
subgroup the base point or generator spans. That is the modulus of signature
scalar arithmetic. For a curve with a cofactor h it is smaller than the
whole group, whose order is h times n, so Ed25519 and Curve25519 are 253 and
Ed448 and Curve448 are 446. For the ffdhe and MODP safe-prime groups q is
(p - 1) / 2, one bit shorter than the prime, and for the RFC 5114 groups it
is the 160, 224 or 256 bits the RFC states. A group that only has a size,
such as `FFDH-2048`, names no published group and carries no property.

The sizes are in `data/cryptography-order-bits.json`, keyed by the registry's
`ellipticCurve` value, with the source document of each entry. The file lies
beside `data/cryptography-defs.json`, which stays a verbatim copy of the
upstream registry, and a test fails when a refresh of the registry adds a
curve that has no entry. Each entry lists how its value was checked
(`verified`): read from OpenSSL, stated by the cited document, proven by
multiplying a point of the curve by n, or evaluated from the BN or BLS family
polynomial. Each source says whether the document was read.

### Curve names

`ellipticCurve` is filled from any spelling the registry has for a curve: the
`category/name` value, the name, an alias or the OID, with or without
punctuation (`P256`, `nistp256`, `sect571k1`, `1.3.132.0.38`). A curve's own
name wins over another curve's alias of it, and curves that share an OID are
named by the first one the registry lists (`nist/P-256` for
1.2.840.10045.3.1.7). The bare names `gost256` and `gost512` stay free text:
they are the registry's names for two test-example curves of GOST R 34.10 and
read as any GOST algorithm of that size. A name outside the registry, such as
OpenSSL's `c2pnb176v1`, stays in the free-text `curve`. At CycloneDX 1.6 the
enum value is written to `curve` without its category.

`wap-wsg-idm-ecid-wtls7` is kept as its own curve. WAP-261 gives curve 7 the
parameters and the OID of secp160r1, while OpenSSL reads the name as
secp160r2; both orders are 161 bits.

### The vendored cryptography defs

The three vendored files do not agree with each other, because upstream
does not agree with itself, and the commit that refreshed them overstated
the agreement, so the verified state is recorded here. The 1.7
cryptography defs (`data/cryptography-defs.schema.json`, whose
`algorithmFamiliesEnum` is the set the family resolver writes) list 99
families. The registry (`data/cryptography-defs.json`) names 104 distinct
families for its algorithms. The five registry families the 1.7 enum
lacks are ANSI-KDF, SSH-KDF, TLS-PRF, SP800-56C and RSA-X931; the 2.0
cryptography defs do list them. A name whose only family is one of the
five resolves to no family at all, because a family the 1.7 schema would
reject is worse than none; SSH-KDF would otherwise match the HKDF rule
through its HKDF substring.

The pinned 2.0 cryptography defs
(`data/cyclonedx-2.0-cryptography-defs.schema.json`, the enum both the
2.0 renderer and the 2.0 validator read) had the reverse gap: they
carried the five and lacked Composite-ML-DSA, BIKE, Classic-McEliece,
Falcon, FrodoKEM and HQC, all of which cdxgen writes. Those six are
added locally with a `$comment` in the file; without them the 2.0
renderer would drop the family of every composite signature and every
round-4 KEM it detected, and the 2.0 validator would reject the BOM.

The registry folded KMAC into SHA-3 (CycloneDX/specification#824), so
`quantumSafeFamilies` in `data/pqc-migration.json` no longer lists KMAC
and a bare KMAC name resolves through the SHA-3 rules. SHA-3 names
follow the registry spelling without the family hyphen, so HMAC over
SHA-3 writes `HMAC-SHA3-256`, not `HMAC-SHA-3-256`. A signature name
that pairs a ShangMi digest with a ShangMi scheme (`SM3withSM2`) takes
the family of the scheme, SM2, the way `sha256WithRSAEncryption` takes
RSA. The drift test at the end of
`lib/inventory/cryptoAlgorithmFamily.poku.js` fails when the resolver's
rules or the migration tables name a family that either enum lacks.

### Quantum security levels

`nistQuantumSecurityLevel` follows NIST's post-quantum call for proposals
(section 4.A.5). AES, and the ciphers that state a key size in the name, take
1, 3 or 5 for 128, 192 or 256 bits whatever the mode. SHA-256 and SHA3-256
take 2, SHA-384 and SHA3-384 take 4. SHA-512 and SHA3-512 take 5 by the same
collision-cost argument; NIST's text does not name them, so that last pair is
the one assignment that is a derived reading rather than a quotation. HMAC,
the key derivation functions and the extendable-output functions carry no
level. Level 0 is stated for what a quantum computer breaks outright (RSA,
DSA, finite-field and elliptic-curve algorithms and the signature OIDs that
pair them with a digest) and for the primitives already broken classically
(MD2, MD4, MD5, SHA-1, DES, 3DES, RC2 and RC4). An algorithm cdxgen does not
recognise has no level: the field is left out, never defaulted to 0.

### Stateful hash-based signatures and composite names

HSS-LMS, XMSS and XMSSMT (NIST SP 800-208) carry no NIST category: the
publication defines none, so neither the scheme rows nor any of their 80
approved parameter sets, the sixteen LM-OTS sets included, state a
level. The OID of such a signature names the scheme and the set travels
in the signature, so a detected set name (`XMSS-SHA2_10_256`,
`LMOTS_SHA256_N32_W8`) refines the identity: the set goes into
`parameterSetIdentifier` and the bom-ref, and the identity is keyed
`oid|set`, so two sets of one scheme stay two components while a
sighting that names no set keeps the scheme-level component. The
toolchain names the rows record are only those a primary source
registers: BouncyCastle registers the JCA names `LMS`, `XMSS` and
`XMSSMT` (bc-java, prov `LMS.java` and `XMSS.java`), and OpenSSL 3.6
documents the `LMS` keytype (signature verification only); `XMSSMT` has
no OpenSSL keytype, so its `openSslName` stays absent, as the `$comment`
of each row in `data/crypto-pq-algorithms.json` records.

A composite ML-DSA signature (RFC 10073:
`ML-DSA-65-ECDSA-secp384r1-SHA-512` and its siblings) resolves to the
`Composite-ML-DSA` family, never plain ML-DSA, and carries no parameter
set and no NIST category: a combination is not one of the categories
NIST assigns.

### Which family an EC key belongs to

`id-ecPublicKey` names the key, not its use. The family is ECDH when the
only operation seen on the key is key agreement (`createECDH`, or
`diffieHellman` with EC keys), and ECDSA otherwise. `createECDH` itself
resolves to the `id-ecDH` OID and the name `ECDH-<curve>`. When a key found
by one scan is later seen to agree keys, the family and the `key-agree`
primitive change but the name stays that of the OID.

The public-key component's bom-ref follows the name, so an EC key whose
every sighting states key agreement reads
`crypto/public-key/ECDH-<curve>@spki-sha256:<digest>` in a cdxgen BOM.
safer-exec, which observes the key on the wire and knows no keyUsage
facts, keeps the table name in the same ref shape
(`crypto/public-key/ECDSA-<curve>@spki-sha256:<digest>`): the two tools
deliberately name one key differently, and a consumer that matches key
components across the two BOMs matches on the `spki-sha256` digest, not
on the ref.

### Occurrences and locations

Every algorithm component written from source carries
`evidence.occurrences[]`: the `location` relative to the scanned directory,
the `line`, the `offset` (column), the `symbol` of the call and an
`additionalContext` string with the name source and primitive of that call.
The same entries are merged across producers, so an algorithm used in code
and named by a certificate lists both. A scan of a mounted root filesystem
keeps the path inside the image. TLS group settings are one `protocol`
component per setting site (`crypto/protocol/tls-config/js:<file>:<line>:<col>`),
with the groups in the order the code wrote them.

The JavaScript and TypeScript scan reads the project's own files. The
`--include-crypto-node-modules` option adds the installed libraries: the
walk enters `node_modules` and pnpm's `node_modules/.pnpm` store, follows
pnpm's top-level links when their target stays inside the scanned
directory, and attributes what it finds to the purl of the package that
owns the file, which the dependencies carry as a `provides` row. `--deep`
widens the walk inside the project and never enters the installed
libraries; see [ADVANCED.md](ADVANCED.md).

The crypto found in the subject's own files is linked the same way: the
`dependencies` entry of the subject (the `metadata.component`) lists the
crypto assets it provides. On CycloneDX versions below 1.6, where the
`provides` field does not exist, no row is built. When the same crypto
material occurs both in the subject's tree and under an installed
library, one asset lists the occurrences of both and is linked to the
library alone, so an asset has one owner.

The subject provides every cryptographic asset of the BOM that no other
dependency row provides, whichever route built the BOM (a single project
type, a multi-type scan or the evidence phase), and an unset spec version
counts as the default version. For a container image or root filesystem
the subject is the image, so its row lists every cryptographic asset
the scan reports that no installed library provides, the trust-store
certificates among them.

#### Files an OS package installed

In a container or rootfs scan, the occurrence of a crypto asset in a file
that a dpkg, rpm or apk package owns names the package in its
`additionalContext`, as `installedBy=<bom-ref>`. A CA certificate in the
bundle of python3-botocore and in a copy under `/opt` is one component with
an owner on the first location and none on the second. The component itself
gets `cdx:os:installedBy` only when a package owns every location. The
package is named even when `--component-type cryptographic-asset` leaves the
package's own component out of the BOM. To list the files of an asset with
their packages:

```bash
jq -r '.components[] | select(.type == "cryptographic-asset") | .name as $n
  | .evidence.occurrences[]? | [$n, .location, (.additionalContext // "" | capture("installedBy=(?<p>[^;]+)").p) // "no package"] | @tsv' bom.json
```

Some files have no owner although the package manager names one, because
their content does not come from the package:

- The bundles `update-ca-trust` writes under `/etc/pki/ca-trust/extracted`,
  `/etc/ca-certificates/extracted` and `/var/lib/ca-certificates` hold the
  administrator's own CAs next to those of the distribution. The same goes
  for `/etc/ssl/certs/ca-certificates.crt` and `/etc/ssl/cert.pem` on Alpine
  and Wolfi once the ca-certificates package, which rewrites them, is
  installed next to ca-certificates-bundle.
- An rpm `%ghost` path is a name a package reserves for a file that is
  written on the machine, such as the keys `unbound-control-setup` creates in
  `/etc/unbound`. cdxgen knows these paths when the trivy plugin marks them,
  which it does from cdxgen-plugins-bin 4.8.0. With an older plugin such a
  file still names the package, unless it is one of the bundles above.
- Debian configuration files (dpkg conffiles) are not in the package file
  list cdxgen reads, and a package update keeps the administrator's changes
  to them.

An owner says which package put the file there, not that the file is
unchanged: cdxgen does not compare it with the digest the package recorded.

### Merging and reference integrity

Wherever two sightings of one identity meet, the crypto assets are merged on
purpose: the occurrences, properties and `cryptoFunctions` are the union, and
a field two sightings state differently keeps the canonical value with the
other recorded in a `cdx:crypto:divergence` property. A bom-ref that only
differs in case is the same identity. Every reference to a ref that did not
survive the merge is rewritten (`relatedCryptographicAssets`, `algorithmRef`,
`signatureAlgorithmRef`, `securedBy`, the protocol cipher suites, the IKEv2
transforms, the dependency edges), in nested components too.
Deep validation rejects a BOM whose crypto references do not resolve, and
`contrib/check-cbom-invariants.mjs` checks the whole set of invariants over
a BOM file.


### JWK key files

A file of JWK key material, as `.json`, `.jwk` or `.jwks` (RFC 7517), is
read the way a key site is: `kty` and `crv` name the key, `use` and `alg`
decide the family of an EC key the way a call site would (`ES*` or
`use: "sig"` reads ECDSA, `ECDH-ES` or `use: "enc"` reads ECDH, and a key
whose file states neither stays in the generic EC family), and an `oct`
key states its length in bytes alone. No value of the file is ever
recorded. The keys of a JWKS stay separate components: a key that shares
its line with others carries its index in the bom-ref. The reads are
bounded: the manifest and lock files a JavaScript tree carries are
skipped by name, the files read share a total byte budget, and a
settings or module path a scanned file references reads nothing once it
resolves, through a link included, outside the scanned tree.

Every key joins the shared algorithm component with an occurrence. Where
the link itself is written depends on how the key was read: a key from a
PEM file, a certificate or a standalone key file of the system walk links
through `relatedCryptoMaterialProperties.algorithmRef`, while a key a
key-making call makes, or a JWK file holds, links through
`relatedCryptoMaterialProperties.relatedCryptographicAssets`, the
generation algorithm first, then the algorithms of the operations the
half flows into, then the other half of a pair. A CycloneDX 1.6 BOM folds
that list into `algorithmRef`, which carries the first algorithm link.

A private key read from a file depends on every certificate and on the
public-key component with the same `cdx:crypto:spkiSha256`, wherever in the
scan each was read, so the BOM shows which certificates a key belongs to. At
most 100 certificates are listed for one key; the public-key component links
the rest. RSA, DSA and OpenSSH files always state the public key and EC files
usually do. An Ed25519, Ed448, X25519 or X448 key as OpenSSL writes it (RFC
5208) does not, nor does an encrypted PKCS#8 file, and such a key has no hash
and no link, because the public key would have to be computed from the private
one.

A component from a JWK file names where it came from the way the source
analysis does, with `cdx:crypto:sourceType=jwk-file` and the file and
line in `cdx:crypto:sourceLocation`; a JWK file is a file the scan read,
not source the parser read, so the value carries no `js-ast:` prefix.

## Q2: where is a key?

```bash
# every certificate and pin carrying a distrusted SPKI
jq -r '.components[]
  | select((.properties // [])[] | select(.name=="cdx:crypto:spkiSha256" and .value=="<spki-hex>"))
  | ."bom-ref"' bom.json

# cross-signed twins: certificates sharing one SPKI
jq -r '[.components[] | select(.cryptoProperties.assetType=="certificate")
  | {spki: ([.properties[] | select(.name=="cdx:crypto:spkiSha256")][0].value // ""), ref: ."bom-ref"}]
  | group_by(.spki) | .[] | select(length > 1)' bom.json

# certificates issued under a given SPKI (one hop over the verified edges;
# .certchain <spki-prefix> walks the whole chain interactively)
jq -r --arg spki "<spki-hex>" '.components[]
  | select((.properties // [])[] | select(.name=="cdx:crypto:issuerSpkiSha256" and .value==$spki))
  | ."bom-ref"' bom.json
```

Simpler with cdxi: `.certs` lists every certificate with its role, issuer,
expiry and SPKI prefix; `.certchain <spki-prefix>` walks the chain above a
certificate and lists the certificates issued under it.

## Q1: which Go binaries are exposed?

Each executable `file` component carries `cdx:go:buildVersion` read from the
binary's buildinfo header, and depends on its
`pkg:golang/stdlib@v<toolchain>` component.

```bash
jq -r '.components[] | select((.properties // [])[] | select(.name=="cdx:go:buildVersion"))
  | [.name, ([.properties[] | select(.name=="cdx:go:buildVersion")][0].value)] | @tsv' bom.json
```

Flag anything below `go1.26.10`, any `go1.27.0`–`go1.27.2`, and every older
line (`go1.25.x` and earlier never receive the fix). The `GO-TLS-001` audit
rule does this comparison for you (see `docs/BOM_AUDIT.md`).

## Q3: observed chains

`tracebom` records the certificate chain each server presents (TLS ≤ 1.2);
those certificates enter the same model with
`cdx:crypto:sourceType=observed-tls` and an occurrence of
`tls://<host>:<port>`. TLS 1.3 encrypts its Certificate message, so those
connections record no chain, see the limitations below.

```bash
node bin/tracebom.js --cmd 'curl -sk https://api.example.test/' \
  --proxy-egress --allow-host api.example.test --trace-crypto -o cbom.json
```

What the run records, and what it deliberately does not:

- **TLS ≤ 1.2 only.** The observer reads the cleartext handshake; a TLS 1.3
  Certificate message is encrypted and yields nothing.
- **A presented chain is untrusted server input.** The certificates and their
  order are the server's own claim. cdxgen records each certificate's
  identity (hashes, subject, validity, key) and where it was presented, but
  never turns the order into issuer edges: no `dependsOn` and no
  `issuerSpkiSha256` come from an observed chain alone. `CBC-004` therefore
  needs the same certificate found on disk (whose issuer signature a producer
  could verify) merged with the observation, then the flagged leaf carries
  both the file path and the `tls://` server.
- **The proxy must see the connection.** The egress proxy sets `NO_PROXY` to
  cover loopback, so a loopback fixture server must be reached with
  `curl --noproxy ""` (or an equivalent override), and by a host name listed
  in `--allow-host`, not an IP literal; the proxy pins hostnames.
- **Identity is the certificate hash, but the name is the server's too.** The
  bom-ref embeds the certificate's name (PLAN §2.1). A server that presents a
  certificate under a different subject than the copy on disk therefore
  produces two components with the same `@sha256:` and different names; this
  is the contract, and it never hides a certificate from the `spkiSha256`
  deny-list queries above.

Each TLS protocol component `provides` the certificates and keys presented
under it, so the graph leads from `crypto/protocol/tls@<version>` to the
chain a server used.

Which servers presented a denylisted SPKI:

```bash
jq -r --arg spki "<spki-hex>" '.components[]
  | select((.properties // [])[] | select(.name=="cdx:crypto:spkiSha256" and .value==$spki))
  | ."bom-ref", (.evidence.occurrences // [] | map(.location) | .[])' bom.json
```

or with cdxi: `.certs` lists every certificate with its occurrence count;
`.certchain <spki-prefix>` walks the verified chain above a certificate.

## Where certificates are found

| Producer                                            | Covers                                                                                                                                        | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| --------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Source scan (`createCryptoCertsBom`)                | certificate, key and keystore files under the scanned paths, Kubernetes TLS secrets, Android `network_security_config.xml` pins               | The Node reader classifies every candidate file. With the trustinspector plugin (report-2) the plugin's certificates come first and the Node reader adds each certificate (by SHA-256) the plugin did not list for that file, so a 4.4.0 plugin, which drops what Go refuses, still gives a complete inventory; with a plugin that reports `certificate-parse-issues` it adds nothing                                                                                                                                                             |
| trustinspector `rootfs`                             | CA stores, blocklists, server configs, Java truststores, language bundles of a rootfs or container                                            | Plugin only. It lists the certificates of the directories in its own table, so cdxgen always runs the Node reader beside it                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Rootfs Node reader (`lib/inventory/rootfsCerts.js`) | the plugin's locations, and certificates, keys and keystores in the rest of the tree, plus Kubernetes secrets and Android pins anywhere in it, except `proc` and `sys` at the root | Runs for every `-t rootfs` and container scan, with or without the plugin, and its findings are merged into the plugin's. Symlinks are skipped and only regular files are opened. Files over 16 MiB are skipped. A walk stops at 500,000 entries, at depth 12 below a listed directory and at depth 64 in the walk of the whole tree. At most 20,000 certificate and key files are read, and at most 20,000 YAML and Android XML files. A scan that reaches a limit may be incomplete. Does not read `etc/ca-certificates.conf` (`ca-deselected`) |
| Observed TLS (tracebom)                             | chains a server presented                                                                                                                     | see Q3                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |

A certificate read from a CA store carries
`cdx:crypto:sourceType=ca-store` (or `cdx:crypto:trustDomain=ca-store`
from the plugin). ca-store means a system CA store location, the
directories update-ca-trust(8) and update-ca-certificates(8) maintain, the
same locations the rootfs producer covers; a project's own
`deploy/ca-certificates` directory is not one and keeps the plain
`generic` source type.

The p11-kit trust sources (`etc/pki/ca-trust/source`,
`usr/share/pki/ca-trust-source`, `etc/pki/trust`, `usr/share/pki/trust`,
`etc/ca-certificates/trust-source` and `usr/share/ca-certificates/trust-source`)
hold trusted and distrusted certificates side by side. A certificate in
`anchors` is trusted. One in `blocklist` or `blacklist` carries
`cdx:crypto:sourceType=ca-blocklist` and `cdx:crypto:trustDomain=ca-distrusted`.
A plain certificate file directly in the source is listed by p11-kit but not
trusted, and carries `cdx:crypto:sourceType=ca-deselected`. The `*.p11-kit`
files state the trust of each certificate in their own format, which only the
plugin reads. Where the plugin calls a certificate distrusted or deselected and
names every store file it is in, its answer stands over the location.

**Package signing keys.** The trust domain of a key names the package manager
that trusts it, by the location of its file, never by a project directory:

| Trust domain | Locations |
| ------------ | --------- |
| `apt`        | `etc/apt/trusted.gpg`, `etc/apt/trusted.gpg.d`, `etc/apt/keyrings`, `etc/apt/sources.list.d`, `usr/share/keyrings` |
| `rpm`        | `etc/pki/rpm-gpg`, `usr/share/pki/rpm-gpg`, `usr/share/distribution-gpg-keys`, `usr/lib/rpm/gnupg/keys`, `usr/lib/rpm/pqkeys`, `usr/lib/alt-gpgkeys` |
| `apk`        | `etc/apk/keys`, `usr/share/apk/keys`, `usr/lib/apk/keys` |
| `pacman`     | `usr/share/pacman/keyrings`, `etc/pacman.d/gnupg/pubring.gpg` |
| `xbps`       | `var/db/xbps/keys` |
| `portage`    | `usr/share/openpgp-keys/gentoo-release.asc` |

cdxgen writes `generic` for a value of the plugin that the scanned tree does
not confirm. A key is one component however many files hold it and whichever
reader found it: an OpenPGP key is named by its fingerprint, and any other key
by the SHA-256 digest of its SubjectPublicKeyInfo. The property lists of xbps
are read by the plugin only.

**Container layers.** Whiteouts are applied while the layers are extracted:
`.wh.<name>` removes `<name>` and `.wh..wh..opq` empties a directory, both for
content from earlier layers only. A CA removed in a later layer is therefore
not inventoried. A whiteout path with `..` segments is ignored, and a symlink
in the way stops a removal, so a hostile layer cannot delete anything outside
the extraction directory. Package databases follow the same rule: a replaced
`var/lib/dpkg/status` is read at its final content and a removed one is absent.

**Keystores.** A keystore (JKS, PKCS#12, JCEKS) always gets a
`related-crypto-material` component, wherever it is read, and the component
depends on every certificate read from its location. `cdx:crypto:keystoreReadable`
says how much was read: no property means every certificate was read and the
store holds no private key, `true` means every certificate was read and the
store holds private-key entries (their number is `cdx:crypto:privateKeyEntries`,
and the keys themselves are skipped by length and never read), `partial` means
some certificates were read, and `false` means none were. A private-key entry's
certificate chain is read like any other certificate. A rootfs scan and a
directory scan describe a store the same way: both link it to the certificates
the helper lists for it. Which private-key entry holds which certificate
(`cdx:crypto:privateKeyEntry`) comes from the Node reader for a JKS or JCEKS
store and from the trustinspector helper for a PKCS#12 store; a helper that
does not report the pairing (cdxgen-plugins-bin 4.5.0 and older) leaves a
PKCS#12 store with `cdx:crypto:privateKeyEntries` only, in both kinds of scan.
Passwords and keystore contents are never written to the BOM.

**OpenPGP keys.** Every primary key and subkey of a version 4 key file or
keyring is one component, with its algorithm, size, key id, fingerprint,
creation time and the expiry its self-signatures state. A subkey
names its primary key in `cdx:crypto:primaryKeyId`. A secret key export is
read as private keys, from the public part of each packet and the octet that
says whether the rest is encrypted. An apt source that carries its key
inline in `Signed-By` depends on the key read from that field, and a source
that names a keyring depends on every primary key in it. Version 5 and 6
keys are not decoded by the Node reader.

**Kubernetes secrets.** `kubernetes.io/tls` secrets are read from YAML files
and from `.json` files that start like a Kubernetes object, in UTF-8 or in
UTF-16 with a byte order mark. A secret can be a document of its own or an
item of a `List` or `SecretList`, as `kubectl get -o yaml` and `-o json` write
them. Certificates come from `data` (base64) and `stringData` (plain PEM);
`stringData` wins when both define a key, as in Kubernetes. Each key has its
own occurrence (`<file>#data.tls.crt`, `<file>#stringData.ca.crt`);
`internal:SrcFile` keeps the file path, and `cdx:crypto:k8sSecretName` is
repeated, once for the name of each secret that holds the certificate.
`tls.key` is never read. A malformed document in a multi-document file does not
hide the others. A file over 16 MiB is not read: a rootfs scan warns about it,
and a directory scan names it in debug mode.

**The Node reader.** It reads PEM bundles with `CERTIFICATE`, `X509 CERTIFICATE`
and `TRUSTED CERTIFICATE` blocks (the trust and reject purposes of the latter
are kept as `cdx:crypto:trustAcceptedPurposes` and `trustRejectedPurposes`),
PKCS#7 SignedData in DER and in PEM (`PKCS7`, `CMS`), every certificate of a DER
file that holds several, and the trusted entries and private-key chains of JKS
and JCEKS keystores. A DER private key (PKCS#1, SEC 1, PKCS#8, encrypted PKCS#8)
is classified as a `private-key` from the tags of its outer elements, with the
same format names as the PEM path. A private key gets the
`cdx:crypto:spkiSha256` of its public key when the file states that key. The
keyUsage and extendedKeyUsage of a
certificate are read from the walk itself (RFC 5280 sections 4.2.1.3 and
4.2.1.12), so a certificate a strict parser refuses, a secp256k1 key for
instance, keeps them. PKCS#12 stays unreadable to it
(`keystoreReadable=false`): the plugin reads those. Container scans of
distributions that keep trust stores as `TRUSTED CERTIFICATE` files
(`/var/lib/ca-certificates/openssl/*.pem` on openSUSE,
`/etc/pki/ca-trust/extracted/openssl/ca-bundle.trust.crt` on UBI) are read in
full.

**Merging the two readers.** For a file given to the plugin in a source scan,
the Node reader's certificate is added when its `certSha256` is not among the
plugin's certificate materials for that location, and its keystore or
private-key component is added when the plugin reported none for the file. The
collector keys on `certSha256`, so a certificate both readers list is one
component.

A rootfs or container scan runs both readers over the tree and lists with the
plugin whatever it lists without it. An asset both readers found is one
component with the locations of both: a certificate is known by its
`certSha256`, a public key by its SPKI hash and anything else by its bom-ref,
the shared algorithm components included. The component keeps every fact the
plugin gave and gains those it lacks, such as the size and algorithm of a
private key. The plugin's answer about a keystore it read stands, so a PKCS#12
store whose certificates it lists has no `keystoreReadable=false` from the Node
reader. The dependency edges of the Node reader (a keystore to its
certificates, a certificate to its issuer) are merged into the plugin's
entries.

With `DEBUG_MODE` cdxgen prints the plugin's warnings. A source scan also prints
each candidate file that gave no component from either reader and each
certificate the Node reader added; these two also appear as thought-log lines
without debug mode. A rootfs or container scan prints the Node reader's
warnings, which name the limit that was reached, and writes a thought-log line
saying that the certificate inventory may be incomplete. Control characters in
the file names of a warning are escaped.

**Standalone public keys.** The Node reader recognises a public key file by its
content, whatever its name: PEM `PUBLIC KEY` (SPKI) and `RSA PUBLIC KEY`
(PKCS #1, RFC 8017 appendix A.1.1), DER SPKI and DER `RSAPublicKey`, OpenSSH
public keys one per line as in `.pub` and `authorized_keys` files (`ssh-rsa`,
`ssh-dss`, `ecdsa-sha2-nistp256`, `-nistp384`, `-nistp521`, `ssh-ed25519`, and
the security keys `sk-ssh-ed25519@openssh.com` and
`sk-ecdsa-sha2-nistp256@openssh.com`; RFC 4253 section 6.6, RFC 5656, RFC 8709,
and the post-quantum `ssh-mldsa-44`, `-65`, `-87` and `ssh-mldsa44-ed25519`),
with the options an `authorized_keys` line may carry, and RFC 4716
`---- BEGIN SSH2 PUBLIC KEY ----` blocks. `authorized_keys` and
`authorized_keys2` are read only under a `.ssh` directory and under `etc/ssh`;
a rootfs scan reads them for root, for each user under `/home` and in
`/etc/ssh`, with the `.pub` host keys. In a container or rootfs BOM the
occurrence of such a file is its real path, `/home/<user>/.ssh/authorized_keys`
as every other occurrence is, because which account a file grants access to is
what a reviewer needs; the account name is the one thing in a key file's path
that an operator may want to keep out of a published BOM, and a BOM built from
an image with real accounts should be treated accordingly. Comments, options
and RFC 4716 headers are never copied into the BOM. On an `authorized_keys`
line the key type is read as sshd reads it, as the first word or the second
after one options word, so a key in a comment is not read. Each key becomes the same public-key component a
certificate's key becomes, with `crypto/public-key/<keyName>@spki-sha256:<hash>`
as its bom-ref, its size, algorithm reference, `cdx:crypto:rsaPublicExponent`,
`cdx:crypto:parseIssues` from the checks applied to a certificate's key,
`relatedCryptoMaterialProperties.format` (`SPKI`, `PKCS1`, `OpenSSH` or `SSH2`)
and one occurrence per file. For PKCS #1 and OpenSSH keys cdxgen builds the SPKI
the key has in a certificate (rsaEncryption with NULL parameters,
id-ecPublicKey with the named curve and the point, Ed25519 without parameters,
DSA with its parameters), so a key found in a certificate and in a key file, or
in an SPKI file and an OpenSSH file, is one component with every occurrence.
OpenSSH security keys have no SPKI equivalent: their bom-ref uses the SHA-256 of
the key blob in place of the SPKI hash, their names are `sk-ssh-ed25519` and
`sk-ecdsa-P256`, and their `algorithmRef` is that of Ed25519 or ECDSA on P-256.
The point inside them is checked like that of an Ed25519 or P-256 key.

An OpenSSH private key file names its algorithm in its unencrypted public
section, so an encrypted file is described too. The types are those above,
`ssh-mldsa-44`, `-65`, `-87`, `ssh-mldsa44-ed25519` and the two security-key
types included. The private section is never read. A private key depends on the
public-key component of the same SPKI hash, or of the same
`cdx:crypto:keyBlobSha256` for a key that has no SPKI. A standalone ML-DSA,
composite or security-key file names an algorithm only when its public key blob
decodes whole. OpenSSH 10.6 does not write standalone ML-DSA private files.

### OpenSSH certificates

A certificate of `PROTOCOL.certkeys` is read from `*-cert.pub` files,
`authorized_keys` and `known_hosts` lines, and from any file that starts with a
certificate type name, so a `HostCertificate` path of any name is found. The
types are `ssh-rsa`, `ssh-dss`, `ecdsa-sha2-nistp256`, `-nistp384`,
`-nistp521`, `ssh-ed25519` and the two `sk-` types with
`-cert-v01@openssh.com`, `ssh-mldsa44-ed25519-cert`, and the
`ssh-mldsa-44`, `-65` and `-87` `-cert-v01@golang.org` names that
golang.org/x/crypto writes, which no specification defines.

It is a `certificate` asset with `certificateFormat` `OpenSSH`, named by its
type, whose SHA-256 is that of the certificate blob. It states the certified
key (linked as its public key), the CA key (a public-key component, which the
certificate depends on when its signature verifies), the signature algorithm,
`cdx:crypto:ssh:certificateType` (`user` or `host`), and the validity. A start
of zero states no `notValidBefore`; an end of 2^64 - 1 states no
`notValidAfter` and sets `cdx:crypto:ssh:certificateNeverExpires`. It has no
subject or issuer name. The critical options, extensions and serial number are
never read.

The key ID is in `cdx:crypto:ssh:keyId` and each principal in a
`cdx:crypto:ssh:principal` property, so the BOM holds the names of the people
and hosts the certificate was issued to. Treat it accordingly when you share
it. The first 50 distinct principals are listed, and
`cdx:crypto:ssh:principalCount` states how many there are. The CA chooses these
bytes, so a name longer than 256 characters is cut and ends in
`... (truncated)`, credentials are redacted, and characters that are invisible
or change how text is displayed are written as escapes.

A `principalCount` of `0` states only that the list is empty. What that allows
depends on the software that checks the certificate. `PROTOCOL.certkeys` of
OpenSSH 9.9 says that such a certificate is valid for any principal of its
type. OpenSSH 10.3 and later refuse it, for users and for hosts, and earlier
versions of sshd already refused it for a CA of `TrustedUserCAKeys` while they
accepted it for a CA of `authorized_keys`.

The audit rules `CBC-001` and `CBC-002` name such a certificate by its kind,
key ID (or its type when the key ID is empty), first three principals and file,
and `CBC-011`, `CBC-012` and `CBC-013` leave it out, because Chrome never
validates it.

The CA signature is checked with `node:crypto`. A signature that verifies gives
`cdx:crypto:issuerSpkiSha256` (`cdx:crypto:issuerKeyBlobSha256` when the CA key
has no SPKI). One that cannot be checked, such as a composite signature, gives
`cdx:crypto:unverifiedIssuerSpkiSha256` or
`cdx:crypto:unverifiedIssuerKeyBlobSha256`. One that does not verify gives no
issuer link and the parse issue `invalid-signature`. A certificate that is
truncated, has bytes left over, has a malformed principal list, or names a
certificate as its CA key is one OpenSSH refuses to load, and gives nothing. A key revocation list is binary and
is not read.

A standalone ML-DSA key has the SPKI of RFC 9881, so it is the same component
as the key in a certificate. The `ssh-mldsa44-ed25519` composite
(draft-ietf-sshm-composite-sigs) has no single SPKI and is handled like a
security key: its name is the key type, its hash is that of the blob, and its
`algorithmRef` points at `MLDSA44-Ed25519-SHA512`, the composite signature the
draft maps to SSH, which marks it post-quantum.

`known_hosts`, `known_hosts2`, `ssh_known_hosts` and `ssh_known_hosts2` are
read wherever they are in a rootfs, image or source directory. Only the key
type and the key are read: host names, addresses, ports and hashed host fields
never reach the BOM or the logs. A key of a `@cert-authority` or `@revoked`
line carries `cdx:crypto:ssh:knownHostsMarker`. So does every key and
certificate of a revoked-key file, marked `revoked`: a file named
`revoked_keys`, or one that `RevokedKeys` in an `sshd_config` or
`RevokedHostKeys` in an `ssh_config` names. A key that is also trusted
elsewhere stays one component, with both places as occurrences and the marker.
A binary key revocation list is not read. Certificate lines such as
`ssh-ed25519-cert-v01@openssh.com` are not read.

The reader walks a file line by line and stops at 20,000
lines, 1,000 keys, 32 KiB per line and 16 KiB per key blob; an RFC 4716 block
larger than any key can be is skipped without being copied. Such a key
component has `cdx:crypto:sourceType=public-key-file` (alone, or with
`certificate` when a certificate carries the same key). A DER file with no PEM
label is read as a PKCS #1 key only when its modulus is odd and at least 512 bits
and its exponent is odd and at least 3, so DH and DSA parameter files and pairs
of integers such as a signature give no key. PKCS #1 and OpenSSH keys are
rebuilt as an SPKI with minimal integers, so the numbers as written are
checked first: a number that is not a minimal INTEGER (X.690 8.3.2), or an
OpenSSH mpint with an unnecessary leading byte (RFC 4251 section 5), gives
`invalid-public-key`, and a modulus or exponent that is not positive gives
`rsa-modulus-not-positive` or `rsa-exponent-not-positive`, as in a
certificate. A file or key that does not parse as a key gives no component
(a PEM `PUBLIC KEY` block that does not parse stays a file-level component).
This changes the bom-ref of a standalone public key from
`crypto/related-crypto-material/public-key/<file>@sha256:<file hash>` to the
shared form above. OpenPGP keys are unchanged.

**Issuer links.** The Node reader links a certificate to its issuer by checking
the certificate's signature value over its raw `tbsCertificate` bytes with the
issuer's SubjectPublicKeyInfo, so the answer does not depend on which
algorithms the runtime's `X509Certificate` supports or on whether it parsed the
certificate at all: parsed and lenient certificates link alike. The signature
algorithm OID selects the digest and padding (PKCS #1 v1.5 with MD5, SHA-1,
SHA-2 and SHA-3; RSASSA-PSS with its parameters; ECDSA with SHA-1, SHA-2 and
SHA-3; Ed25519; Ed448; DSA; the pure ML-DSA and SLH-DSA signatures of RFC 9881
and RFC 9909). Only a signature the runtime cannot check lands in
`cdx:crypto:unverifiedIssuerSpkiSha256`. Before a runtime's answer is trusted,
a signature made once with Node.js is verified for the same key family and
digest; a runtime that fails it (Bun returns false for a valid RSA signature
with SHA-3) gives "cannot check" instead of "not signed". A key that costs
milliseconds per check is left unchecked: an RSA key with an exponent above
2^64 or a modulus above 16,384 bits, and a DSA key with a p above 3,072 bits.
The stateful signatures (HSS/LMS, XMSS, XMSS^MT), the pre-hash forms and SM2
stay unchecked here: Node has no verifier for the first two, and it imports an
SM2 key from DER as an opaque key whose verify always returns false.
The self-signed checks made while records are read and the issuer checks share
one budget of 5,000 checks per scan. Over `test/data/cbom-nonconformant`,
Node, Deno and Bun link the same certificates to the same issuers as the
plugin.

**File digests.** The plugin reports the SHA-1 and SHA-256 of a file on the
certificates found in it. cdxgen puts them in the component's `hashes` only for
a certificate that is in one file and is the only certificate entry the plugin
lists for that file; a bundle, a PKCS#7 file or a keystore with several
certificates would otherwise give each of them the digest of the whole file. A
certificate in several files has no file digest, and the Node reader records
none. An unreadable entry always has the SHA-256 of its own bytes.

**One certificate, several producers.** A certificate found by more than one
producer (disk, observed TLS, container) is one component whose
`cdx:crypto:sourceType` property is repeated, one entry per producer, sorted
and deduplicated. `$hasProp($, 'cdx:crypto:sourceType', 'observed-tls')` and
`$propValues($, 'cdx:crypto:sourceType')` see every value; `$prop` returns the
first.

## Audit rules

`--bom-audit --bom-audit-categories cbom` runs:

| Rule                | Fires when                                                                                                                                                                      |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CBC-001`/`CBC-002` | a certificate expired, or expires within 30 days. A date-only `notValidAfter` (`2026-01-31`) is valid through the end of that day in UTC; values that do not parse are skipped  |
| `CBC-003`           | a certificate or key's SPKI SHA-256 is one of the eight Go-distrusted hashes                                                                                                    |
| `CBC-004`           | a certificate was issued under a Go-distrusted key (`issuerSpkiSha256` or `authorityKeyId` match)                                                                               |
| `CBC-005`           | a CA certificate whose key and signature are both classical stays valid past 2032, after which NIST plans to disallow quantum-vulnerable algorithms (a `notValidAfter` of 2033-01-01T00:00:00Z or later) |
| `CBC-006`           | a post-quantum key certified with a classical signature                                                                                                                         |
| `CBC-007`           | an algorithm named only by its dotted OID (composite or pre-standard)                                                                                                           |
| `CBC-008`           | an RSA public exponent FIPS 186-5 does not allow for signature keys: even, 2^16 or below, or 2^256 or above (it reads `cdx:crypto:rsaPublicExponent`)                           |
| `CBC-009`           | a certificate with `cdx:crypto:parseIssues` or `cdx:crypto:certificateReadable=false`: strict TLS stacks (Go, rustls, BoringSSL-based clients) refuse it, or its key does not decode. The two codes of `CBC-014` alone do not count |
| `CBC-010`           | a certificate carrying a HashML-DSA public key, which RFC 9881 section 8.3 forbids in X.509                                                                                    |
| `CBC-011`           | a CA certificate whose key is ECDSA P-256, which Chrome stops trusting on 15 March 2027                                                                                        |
| `CBC-012`           | a host trust store holding a CA certificate whose key is ECDSA P-256                                                                                                           |
| `CBC-013`           | an X.509 certificate issued under an ECDSA P-256 CA key, matched by `issuerSpkiSha256` or `authorityKeyId`                                                                            |
| `CBC-014`           | a public key with `low-order-public-key` or `zero-public-key`, reported on the public-key component when a key file holds the key and else on the certificate                   |

The source-analysis rules `CBS-001` to `CBS-006` and the TLS, SSH, IPsec, and
Secure Boot configuration rules `CBS-007` to `CBS-013` fire from the same
scans; their conditions are listed in
[BOM_AUDIT.md](BOM_AUDIT.md#cbom-security).

`GO-TLS-001` (category `go-security`) flags Go binaries built with unpatched
toolchains. Bring your own deny list with
`--bom-audit-rules-dir <dir>`: copy `data/rules/cbom-security.yaml`, append
your SPKI hashes to the `$deny` arrays, and see
`docs/cbom-custom-spki-denylist.yaml` for a documented example.

At `--spec-version 2.0` the certificate, key and signature algorithms of these
scans also get post-quantum migration risks in `risks.risks[]`, with the
dates of NIST's Cryptographic Algorithm Transitions page, and an RSA key under 2048 bits or an EC key under 224 bits
gets a `below-minimum-strength` risk; see
[CDX_CONVERT.md](CDX_CONVERT.md#post-quantum-migration-risks).

The PHP counterpart is `PHP-RCE-001`/`PHP-RCE-002` (category
`php-security`). Each source-built `php`, `php-fpm`, `php-cgi`, `phpdbg`,
`libphp*.so` or `frankenphp` file component that no package manager owns
carries `cdx:php:buildVersion`, `cdx:php:buildVersionSource` and
`cdx:php:sapi` in container, rootfs and OS (`obom`) scans, and depends on a
`pkg:generic/php@<version>` platform component with a CPE. PHP that a package
manager owns is identified by its package and carries none of these:

```bash
jq -r '.components[] | select((.properties // [])[] | select(.name=="cdx:php:buildVersion"))
  | [.name, ([.properties[] | select(.name=="cdx:php:buildVersion")][0].value)] | @tsv' bom.json
```

See `docs/BOM_AUDIT.md` for the fixed releases and the CLI/web split.

## Post-quantum certificates

ML-DSA (RFC 9881), SLH-DSA (RFC 9909) and ML-KEM (RFC 9935) keys and
signatures are named from their OIDs, `ML-DSA-65`, `SLH-DSA-SHA2-128s`,
`ML-KEM-768`: never from what the local toolchain happens to print for an
algorithm it may not know. The names, families, primitives, parameter sets
and NIST quantum security categories come from one shared table,
`data/crypto-pq-algorithms.json`, which every producer reads:
a code call, a certificate, a key file, a traced handshake and a Go or
Scala finding land on the same component. The table also records the Node,
WebCrypto, OpenSSL, Java and .NET names, so `ml-dsa-65` in a call and
`ML-DSA-65` on a certificate are one identity.

The pre-hash forms are in the table too. An SPKI that carries HashSLH-DSA
(RFC 9909 allows these keys in certificates) is inventoried like any other
key. An SPKI that carries HashML-DSA gets the parse issue code
`hash-ml-dsa-key-in-certificate`, because RFC 9881 section 8.3 forbids
these keys in X.509 certificates; the certificate is still inventoried and
the issue states the fact.

The stateful hash-based signatures have rows in the same table: HSS/LMS
(RFC 8554, with the X.509 algorithm identifier 1.2.840.113549.1.9.16.3.17
of RFC 9708), XMSS and XMSS^MT (RFC 8391, with 1.3.6.1.5.5.7.6.34 and .35
of RFC 9802). A certificate keyed or signed with one of them is inventoried
like any other, and the audit rules CBC-005, CBC-006, PQC-006 and PQC-007
read the scheme as quantum-resistant through the same table.
`test/data/cbom-certs/generated` carries real
certificates for these schemes and the pre-hash forms, issued by the
Bouncy Castle generator `GenStatefulPqCerts.java` that
`test/data/cbom-certs/gen.sh` drives (OpenSSL issues none of these
algorithms), and `test/data/cbom-certs/report-stateful-certs.json` is the
trustinspector 4.7.0 capture over them; the fixture README records the
provenance.

### Signature verification

The plugin verifies the certificate signatures Go's `crypto/x509` cannot: pure
SLH-DSA and HashSLH-DSA through CIRCL, HSS/LMS (RFC 8554 with the SP 800-208
and RFC 9858 parameter sets), XMSS and XMSS^MT (RFC 8391 with the SP 800-208
type codes), and SM2withSM3 and SM3withRSA through `emmansun/gmsm`. HashML-DSA
stays unchecked, because RFC 9881 section 8.3 forbids it in certificates. A
signature that fails one of these checks is a checked failure, except SM2: the
certificate does not state the signer's distinguishing ID, so a failure under
the default ID reads as cannot-check. A certificate whose signature verifies
links to its issuer, so a stateful chain is verified end to end. The committed
fixtures were issued by Bouncy Castle, which checked each signature as it
signed.

Both producers read the stateful parameter set from the key body, not the OID:
the LMS type code of an HSS/LMS key and the type code of an XMSS or XMSS^MT key
name the set (`LMS_SHA256_M32_H5`, `XMSS-SHA2_10_256`,
`XMSSMT-SHA2_20/2_256`), which lands in `cdx:crypto:parameterSet`, spelled as
the `parameterSets` keys of `data/crypto-pq-algorithms.json`.

Composite ML-DSA is named from RFC 10073, the X.509 specification (RFC
10082, its CMS companion, repeats the OIDs): `MLDSA65-RSA3072-PSS-SHA512` and
the rest. No NIST quantum security category is assigned to a combination, so
a composite component carries none. It also carries no
`parameterSetIdentifier`: a reader who checks that field alone, without the
family, would take `44` for plain ML-DSA-44 although the key is a pair. The
ML-DSA part of each composite is in its registered name.
Pre-standard names (Kyber, Dilithium, SPHINCS+)
and TLS hybrid group names (`X25519MLKEM768` and friends) resolve to no
`algorithmFamily`: an algorithm the FIPS standards did not name carries no
FIPS family, and a group name is not an algorithm. CBC-007 still reports
unknown-algorithm keys by their dotted OID.

## Will this service offer a post-quantum key exchange?

Whether a TLS client offers a hybrid ML-KEM group is decided almost entirely
by which TLS library it uses and that library's version, not by anything
visible in the application code. cdxgen answers the question from three
sources: library defaults, explicit configuration and observed handshakes.

**Library defaults.** `data/tls-key-exchange-defaults.json` records, per
library, the groups each version range offers by default (Go `crypto/tls`,
OpenSSL, rustls, Chromium and the Electron releases that pin it, Node.js
through the OpenSSL it bundles, and the JDK), each entry citing the upstream
release note or changelog that states the default. One pass over the finished
BOM adds `cdx:crypto:tls:defaultKeyExchange` (`hybrid-pq`,
`pre-standard-hybrid` or `classical`), `cdx:crypto:tls:defaultGroups` and
`cdx:crypto:tls:defaultSource` to every component the data decides: the Go
main module of a source scan and Go binaries, OS packages named
`libssl3`/`openssl-libs` and the like, `pkg:cargo/rustls` when its crypto
provider is known from its resolved features or its dependencies, `pkg:npm/electron`,
Node.js runtime components, JDK components and OS packages carrying
`cdx:java:version`. When a version is unknown, out of range or not
comparable, the component gains nothing: the BOM never guesses. Runtimes
that use the operating system's TLS library (Python, .NET, Ruby, PHP) are
answered by the system OpenSSL entry instead.

Go needs two facts, not one. A Go release turns a hybrid group on, but the
main module's `go` line sets the GODEBUG defaults the program runs with: a
module whose go line is older than 1.24 runs with `tlsmlkem=0`, and so
offers no hybrid group, even when Go 1.26 builds it. For a source scan cdxgen
reads the go line, the go.mod `godebug` block (carried as `cdx:go:godebug`)
and the resolved toolchain; when go list did not run, it claims a default
only if every toolchain the module allows gives the same answer. For a
binary it reads the toolchain from the build info and the TLS settings of the
`DefaultGODEBUG` line the linker recorded. `cdx:crypto:tls:defaultOverride`
names the setting that turned the default off, as `godebug:tlsmlkem=0` or
`go-directive:go1.22`. In workspace mode the go line of the go.work that
applies to the module decides instead, as the go command does, and the reason
reads `go-work-directive:go1.22`. A dependency module's own go line decides
nothing.

**Explicit configuration.** The cbom scan reads key-exchange group settings
from nginx (`ssl_ecdh_curve`), Apache (`SSLOpenSSLConfCmd Groups` and
`Curves`), the `system_default` chain of `openssl.cnf`, and
`jdk.tls.namedGroups` in `java.security`. Each file with an explicit setting
becomes one `protocol` component carrying `cdx:crypto:tls:configuredGroups`,
`cdx:crypto:tls:configuredHybridPq` and `cdx:crypto:tls:configSource`, and
rule CBS-007 reports a list that leaves the hybrid groups out: an explicit
list replaces the library default, so a pre-hybrid list disables
post-quantum key exchange even on an upgraded library. Comments, `auto`
values and sections nothing refers to are not read. A container or rootfs
scan reads the image's own files next to its other trust material:
everything under `/etc/nginx`, `/etc/apache2` and `/etc/httpd` (sites-enabled
files carry no `.conf` suffix), `openssl.cnf` under `/etc/ssl`,
`/etc/pki/tls`, `/usr/lib/ssl` and `/usr/local/ssl`, and
`conf/security/java.security` in the JDK homes under `/usr/lib/jvm` and
`/opt`. There an absolute `.include` in `openssl.cnf` is followed inside the image,
which is how a distribution's system-wide crypto policy is read: on RHEL 9
and UBI 9 the DEFAULT policy sets `Groups` without any ML-KEM group, so
OpenSSL 3.5 there offers no hybrid group even though its own default would.
Container image layers are unpacked without their symbolic links, and
the RHEL back-end file is a link to
`/usr/share/crypto-policies/<POLICY>/opensslcnf.txt`, so when the link is
missing cdxgen reads the policy named in `/etc/crypto-policies/config` and
the file under `/usr/share/crypto-policies` it would point to. A policy with
subpolicies (`DEFAULT:PQ`) writes its back-ends as regular files, which the
image keeps. Every file under `/etc/nginx` is read, so a site in
`sites-available` that no enabled site links to is reported too.
The library component still records the library default; the protocol
component and CBS-007 show the policy that replaces it. A source scan does
not follow includes, because an absolute path there names the scanning
host's own files.

The `effectiveKeyExchange` of a server file follows what the server loads.
A version ceiling below TLS 1.3 is classical. Otherwise the file's own group
list decides, then a list it inherits from another file, then the list of
`openssl.cnf`, then the default of the system OpenSSL or LibreSSL package.
nginx inherits `ssl_ecdh_curve` and `ssl_conf_command Groups` from the `http`
block, or from the top level of a file under `conf.d`, `http.d` or
`sites-enabled`; a list of one `server`, `stream` or `mail` block is not
inherited. Apache inherits `SSLOpenSSLConfCmd Groups` set outside every
`<VirtualHost>`, and HAProxy `ssl-default-bind-curves` and
`ssl-default-server-curves`. Lists are inherited only within one server's
configuration directory.

OpenSSL drops an `openssl.cnf` list as a whole for one name it does not know
(`P256` for `P-256`), and keeps its default. From 3.3 a name with `?` in
front is only skipped. Which names exist depends on the release: the ML-KEM
groups, `*`, `-`, `/`, `DEFAULT` and case-insensitive names exist from 3.5.
The component of a dropped list carries
`cdx:crypto:tls:configuredGroupsIgnored` and is not reported by CBS-007.
Groups an external provider such as oqsprovider adds are not known to
cdxgen.

Nothing is claimed for a server when inherited lists or `openssl.cnf` files
disagree, when a file of an `*-available` directory that no link enables
would change the answer, when `openssl.cnf` sets `MaxProtocol` below TLS 1.3
and the server file states no versions, or when the OpenSSL release is
unknown and matters. In a BOM of several images (several operating systems,
distributions or container images) nothing is inherited across files, and a
library default is claimed only when the libraries agree and no
`openssl.cnf` has a list.

A distribution's `haproxy` package inherits the default of the OpenSSL
package it depends on directly. The `haproxy` row of the default table
applies to `haproxy-awslc` and to a package that depends on AWS-LC.

**Observed handshakes.** A traced run's egress proxy reads the cleartext
hellos of each tunnel, so the `dynamic-<host>-<port>` service carries what
the client actually offered (`cdx:crypto:tls:offeredGroups`,
`cdx:crypto:tls:keyShareGroups`), what was negotiated
(`cdx:crypto:tls:negotiatedGroup`) and the outcome
(`cdx:crypto:tls:pqOutcome`): `negotiated` when the connection used a hybrid
or pure ML-KEM group, `server-declined` when the client offered one and the
server chose classical, `not-offered` when the client offered none. Rule
CBS-008 reports `not-offered` services; `server-declined` stays a property,
because the server is usually outside the BOM owner's control. A connection
that negotiated the draft X25519Kyber768 hybrid marks its protocol component
`cdx:crypto:tls:preStandardHybrid`, since the draft KEM has no OID and the
hybrid would otherwise be invisible beyond its curve.

What cdxgen does not read: application code that picks groups at runtime
(Go `tls.Config.CurvePreferences`, Node.js `tls.connect`'s `ecdhCurve`, Java
`SSLParameters.setNamedGroups`) when the list is computed rather than
written out, environment variables, and cipher suites or protocol versions
beyond what was already recorded. A site whose list golem reads as
constants or literals is recorded as `cdx:crypto:tls:configuredGroups`,
and the audit reads it. The static claim and the observed facts are
produced independently, which is what makes agreement between them
meaningful: a Go 1.24 component says `hybrid-pq`, and a traced run of a
Go 1.24 client says `pqOutcome` `negotiated`, for the same reason.

One deployment note belongs with every change in this area: a hybrid key
share makes the ClientHello larger than one 1,500-byte packet, and middleboxes that cannot reassemble a
ClientHello split across packets drop or truncate such connections, which is
why CBS-007's mitigation asks for reassembly testing before a classical-only
list is widened.

## Limitations

- **TLS 1.3 chains cannot be observed passively.** The Certificate message is
  encrypted. Observed chains come from TLS ≤ 1.2 connections only.
- **DER-embedded certificates are out of scope.** PEM blocks embedded in
  binaries are found by trustinspector's opt-in `--embedded` scan; raw DER
  blobs are not.
- **The Node reader** (which supplies whatever the trustinspector plugin does
  not list) derives subject, issuer,
  validity, serial, SPKI hash, signature/key OIDs, SKI/AKI, basic constraints and
  DNS names from a bounded structural walk, but does not emit key-usage bits or
  EKU names, and cannot open PKCS#12 stores (they appear as
  `keystoreReadable=false`, and the plugin's certificates for them are kept).
  Both readers list the DNS names of a certificate that a strict parser
  refused only when the strict parser accepts its subjectAltName extension,
  whatever else is wrong with the certificate, and only 7-bit values. When a
  certificate has more than one defect, both readers report the first one in
  Go's parse order (version, serial, signature algorithm match, names,
  validity, key, extensions).
- **The parse issue codes follow Go's `crypto/x509`.** The Node reader decides
  them with its own checks, which reproduce Go 1.27's refusals for the classes
  above (including `net/url` for URI names in a subjectAltName). A Go upgrade
  that refuses more can make the readers disagree until the table is updated;
  the fixture tests under `test/data/cbom-nonconformant` catch the drift.
- **An unreadable entry has no identity beyond its bytes.** Two corrupt blocks
  with the same text are one component.
- **JKS integrity is not verified.** trustinspector reads trusted-certificate
  entries without checking the store digest; the docs of the helper say so.
