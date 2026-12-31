---
name: pqc-migration
description: Plans a post-quantum cryptography migration from a CycloneDX CBOM with cdxgen, following the six actions of the December 2026 NSA advisory (inventory, TLS 1.3 with hybrid key establishment, post-quantum CAs, re-issuing certificates and re-signing, updating software, triage). Runs cbom, cdx-audit --categories cbom-pqc and the cdxi .pqc view, and proposes version bumps, configuration lines and replacement APIs as a plan. Use when asked which TLS stacks are still classical, which signing keys or certificates to re-issue first, how ready a project or image is for ML-KEM and ML-DSA, NIST (IR 8547 and the algorithm transitions page) or CNSA 2.0 deadlines, or to compare two CBOMs for migration progress.
---

# Post-quantum migration

Use this skill when the user wants a migration plan, not only an inventory.
The guide this skill follows is
<https://cdxgen.github.io/cdxgen/#/PQC_MIGRATION>; the CBOM itself comes from
the `crypto-bom` skill.

Read [reference/safety.md](../../reference/safety.md) first. Every scan runs
with the user's consent, after a `--dry-run` preview.

**Never edit, generate, move or print key material.** Private keys,
keystores, certificates and signing keys are inventoried by their algorithm,
size and location only. Re-issuing a key or certificate is the owner's
action: propose it as a step in the plan, with the file and the replacement
algorithm, and leave the change to the user.

## 1. Inventory

```bash
cbom -o /absolute/path/to/cbom.json /absolute/path/to/project
cbom -t rootfs -o /absolute/path/to/rootfs-cbom.json /absolute/path/to/rootfs
```

For a container image use the `container-sbom` skill with `--include-crypto`.
Every algorithm, certificate, protocol and key becomes a
`cryptographic-asset` component carrying `cdx:crypto:pqc:class`,
`cdx:crypto:pqc:status` and the transition years (NIST), and
`cdx:crypto:cnsa:status` (CNSA 2.0). "Not assessed" is not the
same as "none found": say which languages or areas had no producer.

## 2. Read the migration view

```bash
cdxi /absolute/path/to/cbom.json
```

```text
.pqc            the six actions, with counts and the step for each item
.pqc tls        TLS stacks and configurations whose key exchange is classical
.pqc ca         certificates signed or keyed with quantum-vulnerable algorithms
.pqc resign     signing keys and certificates to renew before their NIST date
.pqc update     libraries below their first post-quantum version
.pqc triage     classical key establishment outside TLS
.pqcdiff /absolute/path/to/old-cbom.json   progress since an earlier CBOM
.cryptocsv      one row per algorithm use, for an inventory spreadsheet
```

A CBOM another tool wrote is classified on read, so the view works on it too.

## 3. Audit and report

```bash
cdx-audit --bom /absolute/path/to/cbom.json --direct-bom-audit \
  --categories cbom-pqc --policy nist-ir-8547 \
  --report markdown --report-file /absolute/path/to/migration.md
```

The `nist-ir-8547` policy follows NIST's algorithm transitions page, which
supersedes the IR 8547 dates. Curves under 384 bits (P-256, Ed25519, X25519)
are deprecated now and disallowed after 2027. RSA from 2048 bits, P-384 and
P-521 are deprecated after 2028 and planned to be disallowed after 2032. Quote
the years the BOM states, not remembered ones.

Use `--policy cnsa-2.0` for a National Security System. The Markdown report
groups the `cbom-pqc` findings under the six actions. `cdx-validate -i
/absolute/path/to/cbom.json --benchmark cbom-completeness` says which fields
the CBOM is missing before the plan can be trusted.

## 4. Propose the plan

Order the plan the way the advisory does: key establishment first (harvest
now, decrypt later), then certificates and signatures. Within each group, put
`cdx:crypto:pqc:status=disallowed` first, then the earliest
`cdx:crypto:pqc:disallowedAfter`. For each item, give
the fact the BOM states and the step it implies:

| Fact in the BOM | Step to propose |
| --- | --- |
| `cdx:crypto:tls:hybridPqFrom` on a TLS library | Upgrade to that version; its default includes X25519MLKEM768 |
| `cdx:crypto:tls:configuredHybridPq=false` on a configuration protocol | Add X25519MLKEM768 to the group line in the file `cdx:crypto:sourceLocation` names |
| `cdx:crypto:pqc:libraryHasPqApi=false` | Move to the `cdx:crypto:pqc:libraryReadyFrom` version |
| `cdx:crypto:pqc:replacement`, `replacementApi`, `replacementMinRuntime` | Replace the call with that API on that runtime |
| A certificate or key in `.pqc resign` | Re-issue under ML-DSA or a composite signer, by its owner |
| `cdx:crypto:pqc:disallowedAfter=2027` on a signing or agreement algorithm | Replace it first; P-384 is only an interim step, and ML-DSA or ML-KEM is the target |
| `cdx:crypto:pqc:class=key-transport-not-approved` | Move to ML-KEM-768; RSA-OAEP is the interim step |
| `cdx:crypto:pqc:hybridConstituent` | No action: the classical half of a hybrid group |

Present the plan as text for the user to review. Do not edit configuration
files, dependency manifests or key material unless the user asks for a
specific change, and then change only that.

## Reference

- Guide: <https://cdxgen.github.io/cdxgen/#/PQC_MIGRATION>
- Audit rules: <https://cdxgen.github.io/cdxgen/#/BOM_AUDIT>
- Custom properties: <https://cdxgen.github.io/cdxgen/#/CUSTOM_PROPERTIES>
