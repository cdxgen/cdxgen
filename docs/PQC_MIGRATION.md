# Post-quantum migration with cdxgen

This guide walks the six actions of the NSA advisory *Immediate Actions to
Push Toward Post-Quantum* (2 December 2026, PP-26-4956) [1] with cdxgen
commands. The dates come from NIST's *Cryptographic Algorithm Transitions*
page (last updated 30 December 2026) [2], which supersedes the transition
dates of NIST IR 8547 and SP 800-131A. Elliptic curves under 384 bits,
including P-256 and Ed25519, are deprecated now and disallowed after 2027; the
other quantum-vulnerable public-key algorithms are deprecated after 2028 and
planned to be disallowed after 2032. Every command below was run as written against
the fixtures in `test/data/cbom-infra`, `test/data/cbom-protocol-config`
and `test/data/cbom-key-material`.

Terms, briefly: **harvest now, decrypt later** is an adversary recording
today's TLS traffic to decrypt when a quantum computer exists, which is
why key establishment migrates before signatures. A **hybrid key exchange**
(X25519MLKEM768) combines a classical curve with ML-KEM so the session is
safe if either half holds. **ML-KEM** (FIPS 203) replaces key transport and
finite-field DH; **ML-DSA** (FIPS 204) and **SLH-DSA** (FIPS 205) replace
RSA/ECDSA/EdDSA signatures. **CNSA 2.0** allows fewer algorithms than NIST does (ML-KEM-1024,
ML-DSA-87, AES-256, SHA-384/512 only); cdxgen records both
(`cdx:crypto:pqc:*` for the NIST transition, `cdx:crypto:cnsa:status` for CNSA).

## The NIST schedules

cdxgen writes the schedule of each classified asset as
`cdx:crypto:pqc:status`, `cdx:crypto:pqc:deprecatedAfter` and
`cdx:crypto:pqc:disallowedAfter`. A year means "after 31 December" of that
year. When more than one row applies, the first one in the table wins.

| Algorithms | Status now | Deprecated after | Disallowed after |
| --- | --- | --- | --- |
| RSA and finite-field keys under 2048 bits, curves under 224 bits, DSA and ANS X9.31 signing, SHA-1 signatures, finite-field groups with FIPS 186-type parameters (IKE groups 22 to 24), RSA key transport with PKCS #1 v1.5 or no padding; X25519 and X448 key establishment outside a hybrid | disallowed | | |
| Curves under 384 bits: P-224, P-256, K-233, B-233, K-283, B-283, Ed25519; by inference secp256k1, SM2 and brainpool curves of 224 to 320 bits | deprecated | | 2027 |
| SHA-1 outside signatures; SHA-224, SHA-512/224 and SHA3-224, and signatures over them; HMAC, key derivation and random bit generators built on any of the four | deprecated | | 2030 |
| K-409, B-409, K-571, B-571 | deprecated | | 2032 (planned) |
| RSA, and finite-field DH and MQV with safe-prime groups, at 2048 bits or more; P-384, P-521, Ed448; by inference brainpool curves of 384 and 512 bits | acceptable | 2028 | 2032 (planned) |

NIST describes the 2032 date as planned: after it, quantum-vulnerable
public-key algorithms "are planned to be generally disallowed". Every status
is the one for new protection, such as signing, encrypting or agreeing on a
key. Legacy use remains after an algorithm is disallowed: old signatures may
still be verified, old keys recomputed and old data decrypted, when the
protection was applied while the algorithm was allowed. An algorithm can also
stay as one half of a hybrid.

The curves marked "by inference" are not named on the NIST page. cdxgen places
them by size, following the page's statement that a non-NIST ECDSA curve it
permits takes the status of its security strength. MD2, MD4 and MD5 signatures
are not named there either, and cdxgen treats them like SHA-1 signatures.

X25519 and X448 key establishment is disallowed although the page does not name
it: the page disallows elliptic-curve Diffie-Hellman that does not conform to
SP 800-56A, and NIST's FIPS 140-3 guidance says in IG C.K that X25519 and X448
do not conform [6]. IG D.S allows them inside a hybrid with an approved ML-KEM,
such as X25519MLKEM768. The catalog's data file quotes Edwards25519 and
Edwards448 as examples in its rows for elliptic-curve Diffie-Hellman, with the
end dates 2027 and 2032. cdxgen follows the explicit statement of the guidance.
Ed25519 signatures are approved, and keep the 2027 date.

An
asset that states no curve or key size gets the last row; for an elliptic-curve
asset, `cdx:crypto:pqc:transition` then says that a curve under 384 bits is
deprecated now and disallowed after 2027. The page also dates HMAC and KMAC keys shorter than 128 bits,
which cdxgen does not assess.

The audit profile that follows these dates is still named `nist-ir-8547`, so
that existing commands and policies keep working. IR 8547 [3] remains the
reference for what the page does not cover, such as the approval of hybrid key
establishment (section 3.2.1) and the collision strength of hash functions.

## 1. Inventory everything

```bash
cbom -o cbom.json .                     # source tree: code, config, keys
cbom -t rootfs -o rootfs-cbom.json .    # unpacked rootfs / image contents
cdxgen -t java --include-crypto -o app.json .   # any language, with evidence
cdxi cbom.json
cdxi> .pqc
cdxi> .pqc tls
```

The BOM carries one `cryptographic-asset` component per algorithm,
certificate, protocol and key, each with its occurrences. `.pqc` in the
REPL (`cdxi`) groups the inventory by the actions below and prints the
step each group calls for; `.pqc <action>` (`inventory`, `tls`, `ca`,
`resign`, `update`, `triage` or `unassessed`) lists every item of one action. A BOM
another tool wrote is classified on read, as a direct audit does. "Not assessed" is stated, never implied: a
document with no `cdx:crypto:coverage:*` fact and no evidence status may
simply not have looked (see action 6).

Inputs the inventory reads, by producer:

| Producer | Reads |
| --- | --- |
| Source scan (JS/TS) | Node and WebCrypto calls, JOSE/JWT, key generation, TLS options in code |
| atom flows (Java, Python, C/C++, PHP, Ruby) | Algorithm names parsed whole at the tagged node, with size/mode hints from sibling nodes; Python calls are also read by class (see [EVINSE](EVINSE.md#python-crypto-from-atom-flows)) |
| golem / kosi / rusi / dosai | Go, Kotlin/Java, Rust and .NET crypto records with occurrences |
| trustinspector | Certificates, keystores (PKCS#12/JKS/JCEKS), OpenPGP and package-signing keys in rootfs/container scans |
| Configuration readers | nginx/Apache/OpenSSL protocols, ciphers and groups; `java.security`; OpenSSH; IPsec; HAProxy; OpenVPN; WireGuard |
| Infrastructure readers | Terraform key/TLS resources and named cloud policies; Kubernetes ingress/cert-manager; Envoy/Istio TLS leaves |
| Swift semantics slice | CryptoKit and CommonCrypto uses by compiler-resolved USR |
| Sigstore reader | `*.sigstore.json` bundles; npm/PyPI provenance links |

## 2. TLS 1.3 with hybrid key establishment

```bash
cdx-audit --bom cbom.json --direct-bom-audit --categories cbom-pqc \
  --policy nist-ir-8547 --report markdown -o migration.md
```

Direct audit classifies a foreign CBOM on read, so the `cbom-pqc` pack
works on BOMs cdxgen did not write; the report's coverage block states how
many components were classified. TLS facts come from four places, resolved
per role into one effective fact (`cdx:crypto:tls:effectiveKeyExchange`
with `effectiveSource` = `observed` | `configured` | `default`): the
library default table (`data/tls-key-exchange-defaults.json`, OpenSSL 3.5,
Go 1.24, Node 22.20/24.5, NSS 3.118 and more negotiate X25519MLKEM768 by
default), the configured group list, and a traced handshake
(`tracebom --trace-crypto`). A classical key inside a hybrid combiner does
not fire PQC-001, PQC-013 or PQC-015: IR 8547 section 3.2.1 approves a composite with one
approved input, and the constituent is marked
`cdx:crypto:pqc:hybridConstituent`. The mark also covers a classical signature
that is only used beside ML-DSA, SLH-DSA or a stateful hash-based signature, and
an IKE proposal that always adds ML-KEM: `x25519-ke1_mlkem768` is recorded as a
combiner of that name with its two halves.

For a server that uses the system's OpenSSL (nginx, Apache, HAProxy,
OpenVPN) the effective fact of its configuration file is the first of these
that applies: a TLS version ceiling below 1.3, the file's own group list, a
list it inherits from another file of the same server, the list of the
image's `openssl.cnf`, and the default of the system library.
`cdx:crypto:tls:effectiveFrom` names the file an inherited answer came from,
and a server with no `effectiveKeyExchange` is one the BOM cannot decide, not
a post-quantum one. The rules are in
[CBOM_CERTIFICATES.md](CBOM_CERTIFICATES.md).

A BOM from another tool may name its key exchange only as strings in
`protocolProperties.cipherSuites[].tlsGroups`, with no component for the
group. Those groups are classified on read too, for `tls`, `dtls` and `quic`
protocols alike. A classical group that no algorithm component stands for is
reported by PQC-001 on the protocol
(`cdx:crypto:pqc:vulnerableGroups`), a protocol whose stated groups are all
classical is listed by `.pqc tls`, and PQC-004, PQC-005 and PQC-010 read the
list as well. A stated classical group also counts as a use of the matching
algorithm component, so the classical half of a hybrid is not exempt when the
protocol offers it on its own. A name no table recognises is not guessed at:
the report lists it as not assessed. PQC-003 reads configuration files only
and does not use `tlsGroups`.

## 3. Post-quantum CAs

Certificates are inventoried with subject, issuer, validity, signature
algorithm and public-key algorithm. Transitional and composite
certificates (ML-DSA-signed classical keys, LMS/XMSS roots) are classified
from the shared table on both the Node reader and trustinspector paths.

The `.pqc` view's third group lists the certificates whose migration is
actionable: classical-signed certificates to re-issue under a post-quantum
or composite signer, and post-quantum-signed certificates that bind a
classical public key to re-key. A certificate whose signature OID neither
algorithm table classifies (such as id-alg-mtcProof of the Merkle tree
certificate draft), one that states it carries no signature
(id-alg-unsigned, RFC 9925), and one for which the BOM names no signature
algorithm are not called classical: they are listed in the seventh group,
"Certificates the algorithm tables cannot assess", with a note that says
which case applies.

```bash
cdxi> .certs
cdxi> .certchain <bom-ref>
```

## 4. Re-issue certificates and re-sign software

Signing keys are inventoried wherever they sit: PKCS#12/JKS/PKCS#8/OpenSSH
private keys (algorithm and size from the public part, never the private
value), OpenPGP package keys with their trust domain, apt/rpm repository
keys linked to the repositories they sign, and Sigstore bundles with their
transparency-log entry. `CDXGEN_KEYSTORE_PASSWORDS` (comma separated,
environment only, never logged or written to the BOM) opens keystores the
default passwords do not. PQC-008 reports repository keys that must rotate;
PQC-006 and PQC-007 report certificates and keys that outlive their NIST date:
those still valid in 2028 when the key they hold, or the known issuer key, is on
a curve under 384 bits, and those still valid in 2029 otherwise. A key NIST
disallows today, such as RSA-1024 or P-192, is reported as long as its
certificate is valid. CBC-005
reports a classical CA certificate still valid in 2033.

## 5. Update software and remove classical defaults

`cdx:crypto:pqc:libraryReadyFrom` names the first version of a crypto
library that offers a post-quantum API beside the library component
itself: Bouncy Castle 1.79, the first release with the FIPS-named ML-KEM and
ML-DSA (`bcprov-jdk15on` stopped at 1.70, so the step there is a move to
`bcprov-jdk18on` 1.79 or later, named in the BOM as
`cdx:crypto:pqc:librarySuccessorPurl`); pyca/cryptography 48.0.0, the first release
whose PyPI wheels expose ML-KEM and ML-DSA (47.0.0 had them only in builds
against AWS-LC or BoringSSL); and Go 1.24 (`pkg:golang/stdlib`, or the
toolchain as `pkg:golang/go` or `pkg:generic/go`). A prerelease of the first
version (`1.79-SNAPSHOT`, `48.0.0rc1`, `go1.24rc1`) does not count as having
the API. The Go standard library's readiness reads the version of the stdlib
component itself, which a source scan takes from the toolchain the project
declares (the go.work that applies first, then go.mod, the `toolchain` line
before the `go` line) and from the scanner's own `go env GOVERSION` only when
nothing is declared. The scanner host's Go never decides it, so a `go 1.22`
module is not ready on any machine and one with `toolchain go1.24.0` is.
`cdx:crypto:pqc:libraryVersionSource` names where the version came from
(`toolchain-directive`, `go-directive`, `go-env`, or `component-version` for a
stdlib no module derived, such as a Go binary in an image).
`cdx:crypto:tls:hybridPqFrom` does the same for TLS stacks, and
`cdx:crypto:ssh:hybridPqFrom` for SSH implementations: an OpenSSH below 9.0
moves to 9.0, the first release whose default key exchange is the hybrid
sntrup761x25519-sha512@openssh.com. NIST has approved neither half of that
hybrid, so an organisation that follows NIST should configure
mlkem768x25519-sha256 instead; PQC-009 accepts both. An OpenSSH package inside a container
moves the base image, and the view's step says so: "move the base image
openssl-fixture:3.0 to one that ships openssl 3.5.0 or later" for a classical
OpenSSL 3.0, or the same shape for an OpenSSH 8.9 image with openssh-server
9.0, followed by the release notes the version comes from in parentheses
(`cdx:crypto:ssh:hybridPqSourceUrl`, or `cdx:crypto:tls:hybridPqSourceUrl`
for a TLS stack) when the scan recorded them. A Go module is named by its
module path (`golang.org/x/crypto/ssh` for the SSH package inside
`golang.org/x/crypto`), and a Homebrew, MacPorts, snap or flatpak package
never moves a base image: only deb, rpm, apk and alpm packages do. The
image is named by the reference the scan recorded in
`oci:image:RepoTag` (an image archive's manifest supplies it), and by the
container subject's name when none was recorded. An SSH implementation with a classical default joins the update action
of the `.pqc` view beside the libraries that are not ready, and
`cdx-audit --report markdown` groups the `cbom-pqc` findings under
the same actions.
Three rules of the update action report algorithms rather than libraries.
PQC-013 (medium) reports a curve under 384 bits, which is deprecated now and
disallowed after 2027. P-384 is only an interim step, because it is deprecated
after 2028, so prefer ML-KEM-768 for key establishment and ML-DSA-65 for
signatures where the peers support them. PQC-014 (low) reports hashes, MACs and
key derivation that lose NIST approval after 2030, such as SHA-224 and
HMAC-SHA-1; plain SHA-1 is reported by CBS-001. PQC-015 (medium) reports the
algorithms NIST disallows today, such as RSA-1024, P-192, DSA, IKE groups 22 to
24, and X25519 outside a hybrid. PQC-013 and PQC-015 leave out key establishment in a project that uses
TLS, DTLS or QUIC, which PQC-001 reports. When the `cbom` category runs as well,
one component may have a finding from PQC-015 and one from CBS-001, CBS-003,
CBS-005 or CBS-006.

The audit
mitigations render the concrete step: the version to move to, the
configuration line to change, or the replacement API and runtime.

### Go programs

Since Go 1.26.12, Go 1.27.5 and Go 1.28, all clients and TLS 1.3
servers prefer P-384 and P-521 over X25519 and P-256, and TLS 1.3 clients
send key shares for X25519MLKEM768 and P-384 only, or P-384 alone when
post-quantum key exchange is off; the change applies whatever go line the
main module declares, and GODEBUG `tlsdemote256ecc=0` restores the
previous order. The Go team published the reasoning and the numbers in
*Go, 256-bit ECC, and Post-Quantum Cryptography* (17 December 2026)
[5]. A cdxgen BOM shows the order a binary or module runs with as
`cdx:crypto:tls:defaultGroups` and names the setting that moved it in
`cdx:crypto:tls:defaultOverride` (`godebug:tlsdemote256ecc=0`), decided
from the toolchain (`cdx:go:buildVersion` on a binary,
`cdx:go:resolvedToolchain` on a source module), the main module's go line
and its `cdx:go:godebug` settings.

The same three releases added the `tlskex` and `tlsauth` GODEBUG
settings, which restrict crypto/tls regardless of `crypto/tls.Config`:
`tlskex=no256ecc` drops the standalone X25519 and P-256 key exchanges
(the hybrids that contain them stay), `tlskex=pq` allows only
post-quantum key exchange and disables TLS 1.2 and earlier,
`tlsauth=no256ecc` rejects P-256 and Ed25519 authentication keys, and
`tlsauth=pq` allows only ML-DSA keys across the verified chain. Any other
value panics the program at startup, and `tlsauth=pq` panics on the Go
1.26 line, which does not support the setting, and on builds linked with
the v1.0.0 FIPS 140-3 module, which has no ML-DSA. The BOM carries the
settings in `cdx:go:godebug` and the restriction in
`cdx:crypto:tls:defaultOverride` (`godebug:tlskex=pq`,
`godebug:tlskex=no256ecc`); a build that cannot honour `tlsauth=pq` is
the audit rule GO-TLSAUTH-001 on a binary and PQC-012 on a source module,
both severity high because the program does not start.

Three pitfalls keep post-quantum key exchange off a Go program that never
asked for it. An explicit `tls.Config.CurvePreferences` replaces the
default group list with whatever it names, so a list written before Go
1.24 keeps the connection classical. A go.mod whose go line is older than
go 1.24 defaults `tlsmlkem` to 0 whatever toolchain builds it, so the
module runs classical until the line moves; the BOM shows this as a
`classical` default with `cdx:crypto:tls:defaultOverride` of
`go-directive:go1.22`, and PQC-002 names the version to move to from
`cdx:crypto:tls:hybridPqFrom`. A toolchain older than the 17 December 2026
releases keeps X25519 and P-256 ahead of P-384 and P-521 even when the
module is current.

The go command itself is part of the update: from go1.26.12, go1.27.5 and
go1.28 it checks the ML-DSA-44 signature that sum.golang.org now carries
beside the Ed25519 one. PQC-011 flags a source module resolved by an older
toolchain, and GO-SUM-001 flags an older toolchain installed in an image or
on a host.

The FIPS 140-3 module is part of the same update. Go 1.26.12, 1.27.5 and
1.28 ship the validated Go Cryptographic Module v1.26.0, CMVP certificate
#5581, the first version with ML-DSA; `GOFIPS140=certified` still selects
v1.0.0 until Go 1.28, so a FIPS build needs `GOFIPS140=v1.26.0` before it
can run `tlsauth=pq`. The BOM records
the linked module as `cdx:go:fips140Module` on the binary's component
(`v1.0.0`, `v1.26.0`), from the `GOFIPS140` build line the linker keeps.

## 6. Triage what cannot be upgraded

What remains after the upgrades is the triage list, and the BOM says so in
two places: the `.pqc` view's sixth group, and the completeness benchmark,
which distinguishes "assessed, none found" from "not assessed":

```bash
cdx-validate -i cbom.json --benchmark cbom-completeness
```

CBOM-1.1..1.9 check, per asset: OID, primitive, parameter set, crypto
functions, a located use, a providing component, protocol version/groups,
stated coverage, and PQC class - each rule naming the producer or flag
that fills the field. This is an interim benchmark; when CISA publishes
the CBOM minimum elements (due around March 2027 under EO 14412), a
`cisa-cbom` profile will map each element to its CycloneDX field.

Progress between releases is a diff, not a new inventory:

```bash
cdxi> .pqcdiff old-cbom.json
cdxi> .cryptocsv
```

The diff matches assets by identity and reports changed migration facts,
including the stated TLS groups, signature schemes, cipher suite names and
IKEv2 key-exchange group numbers of a protocol.

## 7. Certificates the algorithm tables cannot assess

A certificate is listed here, and not in the re-issue list, when its
signature cannot be called classical: its signature OID is in neither the
post-quantum nor the classical table (a Merkle tree certificate proof,
id-alg-mtcProof of draft-ietf-plants-merkle-tree-certs, or a pre-standard
scheme), it states that it carries no signature (id-alg-unsigned, RFC 9925),
or the BOM names no signature algorithm for it. The audit reports a
signature OID that has no name as CBC-007 (unrecognised algorithm).

## References

1. NSA, *Immediate Actions to Push Toward Post-Quantum*, PP-26-4956,
   2 December 2026.
   <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>
2. NIST, *Cryptographic Algorithm Transitions*, last updated 30 December 2026.
   <https://csrc.nist.gov/projects/crypto-transitions/timelines>
3. NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*,
   final 27 October 2026.
   <https://csrc.nist.gov/pubs/ir/8547/final>
4. IETF RFC 10024 (hybrid ML-KEM TLS key establishment), RFC 9881
   (HashML-DSA restrictions), FIPS 203/204/205.
5. Filippo Valsorda and Neal Patel, *Go, 256-bit ECC, and Post-Quantum
   Cryptography*, The Go Blog, 17 December 2026.
   <https://go.dev/blog/go-256ecc-pqc>
6. NIST, *Implementation Guidance for FIPS 140-3 and the Cryptographic Module
   Validation Program*, 3 December 2026, sections C.K and D.S.
   <https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf>
