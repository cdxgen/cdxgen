# Lesson 35 - The post-quantum CBOM: from crypto inventory to a migration plan

A cryptography BOM (CBOM) answers the question every regulator, auditor, and
migration planner now asks: what cryptography does this system use, where, and
how soon does it need to change? Lessons 16 and 34 traced running processes to
observe what cryptography they negotiate. This lesson works one level higher.
It shows how to read a project the way a cryptographer would, how cdxgen turns
source, configuration, certificates, and infrastructure manifests into one
classified inventory, and how to turn that inventory into the six actions of
the NSA post-quantum advisory. Prerequisites: cdxgen 13.10 or newer with the
`cbom` command and the `cdxi` REPL available, and any small Java or JavaScript
project that uses TLS or crypto libraries to practice on.

By the end of this lesson you should be able to:

1. Generate a CBOM for a source project and read the cryptographic assets,
   certificates, and key material it records.
2. Explain why every algorithm keeps one identity across producers, and how
   post-quantum parameter sets and security levels attach to that identity.
3. Read the protocol and infrastructure inventory that cdxgen derives from
   nginx, OpenSSH, Terraform, Kubernetes, and similar configuration.
4. Produce the post-quantum migration view, run the `cbom-pqc` audit pack,
   and grade a CBOM with the `cbom-completeness` benchmark.
5. Compare two CBOMs of the same project over time and export the inventory
   for a migration ticket.

## Step 1: The first inventory

The `cbom` command is `cdxgen` with crypto defaults switched on: it enables
`--include-crypto`, evidence, deep scanning, and the formulation section,
unless you override them. Run it on a Java project that ships a keystore, or a
JavaScript project that calls `node:crypto` or WebCrypto:

```bash
cbom -o cbom.json /absolute/path/to/project
```

Two combinations are refused rather than silently changed: `--component-type`
filtering (use `cdxgen --include-crypto` for that) and `-t os`, because the
source analysis is meaningless against an operating-system inventory. For an
OS-scale crypto view, scan the host with `obom` or a container image with
`cdxgen -t docker --include-crypto` instead; the container and rootfs
pipelines list keyring and CA-store material as `cryptographic-asset`
components of their own.

Open the result in the REPL and start with the full asset list:

```bash
cdxi cbom.json
```

`.cryptos` prints every cryptographic asset: algorithms, certificates, keys,
protocol suites, and certificate-bundle files, each with the evidence that
produced it. `.sourcecryptos` narrows the list to the algorithms the source
analysis found, which is the part most likely to surprise you, because it
follows constant propagation through `node:crypto`, WebCrypto, and JWT call
sites in JavaScript and TypeScript, and Java call sites through the atom
companion. `.certs` prints the certificates with role, issuer, expiry, and the
SPKI prefix that identifies the public key, and `.certchain <selector>` walks
the issuer chain above one certificate. A certificate a parser cannot fully
understand still appears in the BOM: it is listed with the fields that were
read and a property naming the refusal, so an inventory never loses an entry
to a strict parser.

One reading habit matters from the first minute. A CBOM records public facts
about key material: the algorithm, the key size, the public-key digest, the
certificate chain. It must never carry private keys, tokens, or secret
material. If you ever see a private key in a property value, treat the BOM
itself as the incident and file it.

## Step 2: One identity per algorithm

The same algorithm arrives in a BOM under many names. `SHA1withRSA` from a
Java call and `sha1WithRSAEncryption` from a certificate both resolve to the
same OID, so they are one identity. cdxgen folds such spellings into one
component identity per algorithm use, and records the callstack and
operations of each sighting as evidence. This matters more than it looks: a
migration plan that counts `SHA1withRSA` and `sha1WithRSAEncryption` as two
problems fixes half of each and ships neither.

Mode and key-size hints apply only to the family the call implies, so an
`RSA/ECB` string keeps its padding without inventing an ECB block mode for
RSA, and Triple DES keeps its keying option. When a traced TLS handshake
reports a named group such as `secp256r1`, the key exchange is recorded as
ECDH, not as the ECDSA signature algorithm the same curve also supports.

For the post-quantum families, the identity carries the parameter set and the
security level: `ml-kem-768` is ML-KEM at category 3, and the hybrid
`X25519MLKEM768` group appears as both `x25519` and `ml-kem-768`, joined as a
combiner. Ask the REPL for the identity of an asset by loading the BOM and
using `.cryptos`; the same identity logic drives the migration view in
step 4.

## Step 3: Protocols, infrastructure, and signatures

Most cryptography in a real system is configured, not coded. Since 13.10,
cdxgen reads the configuration layer directly, and a migration plan that
skips it covers only half the system.

Protocol readers parse server and library configuration: nginx and Apache
virtual hosts, OpenSSL configuration, `java.security` provider settings, and
OpenSSH with its `Host` and `Match` scoping plus the `+`, `-`, and `^` list
modifiers. Forward secrecy is computed only from concrete suite names, so a
keyword list such as `HIGH:!aNULL` claims nothing, while
`TLS_RSA_WITH_*` is reported as the static-RSA risk it is. Infrastructure
readers parse deployment manifests: Terraform (including nested blocks),
Kubernetes, cert-manager, ingress-nginx, Envoy, Istio, HAProxy, OpenVPN, and
WireGuard. Where a manifest names a cloud policy such as an AWS ELB security
policy, cdxgen expands it from a cited table of versions, suites, and groups,
and a policy it has no row for expands to its name only, because guessing
suites would poison the inventory. Client-side transport settings found in
properties files, YAML, environment files, and connection strings are
classified as TLS, opportunistic, or cleartext, and no value from them is
copied into the BOM.

Signing inventory comes from provenance. Sigstore bundles (versions 0.1
through 0.3) yield the signing certificate and the leaf key's signature
algorithm, and npm and PyPI provenance statements are linked to the package
they sign, so the BOM can answer "who signed this dependency, with what" for
an upstream review.

```mermaid
flowchart TD
    proj[Project sources] --> src[Source analysis: algorithms, key material, callstacks]
    cfg[Server config: nginx, sshd, OpenSSL, java.security] --> proto[Protocol components: versions, suites, groups]
    infra[Terraform, Kubernetes, Envoy, Istio, HAProxy, WireGuard] --> proto
    certs[Keystores, PEM bundles, CA stores] --> assets[Certificates and keys]
    prov[Sigstore bundles, npm and PyPI provenance] --> sign[Signing inventory]
    src --> cbom[One CBOM]
    proto --> cbom
    assets --> cbom
    sign --> cbom
```

## Step 4: The migration view and the audit pack

`.pqc` in the REPL prints the post-quantum migration view: the six actions of
the NSA advisory of 2 December 2026, in its order, with every classified
asset filed under one of them, plus a seventh group for certificates whose
signature algorithm the tables cannot assess.

| Action   | Meaning                                                            |
| -------- | ------------------------------------------------------------------ |
| `inventory` | what is used, where, and what was not assessed                   |
| `tls`    | TLS stacks and configurations whose key exchange is classical      |
| `ca`     | certificates signed or keyed with quantum-vulnerable algorithms    |
| `resign` | long-lived signing keys and certificates to renew before their NIST date |
| `update` | libraries below their first post-quantum version                   |
| `triage` | remaining quantum-vulnerable key establishment outside TLS         |

`.pqc <action>` lists the items of one action with the step each needs. A
library below its first post-quantum version is flagged from a cited table:
Bouncy Castle 1.79 is the first release with the FIPS-named ML-KEM, ML-DSA,
and SLH-DSA APIs, and `bcprov-jdk15on` stopped at 1.70, so a project on it
moves to `bcprov-jdk18on`. Facts a component does not carry are reported as
not assessed, which is the honest answer when classification cannot run.

The same classification powers an audit pack. Run it on a saved CBOM:

```bash
cdx-audit --bom cbom.json --direct-bom-audit --categories cbom-pqc
```

The pack is opt-in: a default audit never mixes migration findings into
misuse findings. Two policy profiles select which rules apply,
`nist-ir-8547` (the default) and `cnsa-2.0`, chosen with `--policy` in
`cdx-audit` or `--bom-audit-policy` during generation. The first follows NIST's
algorithm transitions page and keeps its older name for compatibility: curves
under 384 bits, such as P-256 and Ed25519, are disallowed after 2027, and other
quantum-vulnerable algorithms are deprecated after 2028 and planned to be
disallowed after 2032 (see [the schedules](PQC_MIGRATION.md#the-nist-schedules)). Each finding names the
advisory action it belongs to, so the report can be attached to a migration
ticket as is. A CBOM written by another tool is classified on read, both by
the audit and by `.pqc`, so the migration view works on documents cdxgen did
not produce.

## Step 5: Tracking the migration over time

A migration is measured by comparing inventories. Keep the CBOM of each
release, then diff:

```bash
cdxi cbom-v2.json
```

```
.pqcdiff cbom-v1.json
```

The output lists assets added, removed, and changed since the earlier
document, with the exact facts that moved (for an nginx configuration that
moved to a hybrid group, `configuredGroups secp256r1 -> X25519MLKEM768` and
`effectiveKeyExchange classical -> hybrid-pq`). Both sides are classified on read, so a
foreign CBOM that carries no classification does not show every asset as
changed. For a ticket system or a spreadsheet, `.cryptocsv` prints one row
per algorithm use, which is the granularity a migration plan is executed at.

## Step 6: Grading the CBOM

An inventory that misses half the system is worse than none, because it reads
as authority. Grade every CBOM before you plan on it:

```bash
cdx-validate -i cbom.json --benchmark cbom-completeness
```

The benchmark checks that the document answers the questions a migration
plan depends on: assets carry algorithms and parameter sets, certificates
carry validity and purpose, key material is identified by digest, protocol
components carry versions and suites, and unassessed material says so
explicitly. It is an interim benchmark, pending CISA's CBOM minimum
elements, so treat a clean result as necessary rather than sufficient.

## Recap

A CBOM worth planning on is one document with four layers: source-derived
algorithms with their callstacks, certificates and key material identified by
digest, protocol and infrastructure configuration expanded from cited tables,
and signing provenance linked to the packages it covers. One identity per
algorithm use keeps the count honest, and the post-quantum classification
turns that inventory into the six actions of the advisory: inventory, TLS,
CAs, re-signing, updates, and triage, with an unassessed group beside them
for the certificates the algorithm tables cannot classify. The `cbom-pqc` pack and the
`cbom-completeness` benchmark grade the result, and `.pqcdiff` measures the
only thing that matters to a program: what changed since last time. When a
document fails the grading, trust the failing check over the document; when
it passes, spot-check one certificate and one suite by hand before you
present the plan.
