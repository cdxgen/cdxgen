# Multi-Signing and Signature Chaining for SBOMs

## Learning Objective

In this lesson, we will learn how to apply multiple signatures (co-signing) and signature chains (sequential signing) to a CycloneDX SBOM.

- **Multi-Signature (`signers`)**: Parallel signatures. For example, a build system and a QA system both independently assert the integrity of the SBOM.
- **Signature Chain (`chain`)**: Sequential signatures. For example, a downstream consumer signs the SBOM _and_ the original vendor's signature to create an unbroken chain of custody.

## Pre-requisites

Ensure the following tools are installed:

- Node.js >= 24
- OpenSSL (to generate cryptographic keys)
- `@cdxgen/cdxgen` installed globally (provides `cdxgen`, `cdx-sign`, and `cdx-verify`)

## Getting started

In a real-world supply chain, multiple entities touch an artifact. Let's represent them as **Builder** and **Auditor**.

### Step 1: Generate cryptographic keys

We will create two sets of private/public keys.

```shell
# 1. Keys for the Builder (RSA)
openssl genpkey -algorithm RSA -out builder_private.pem -pkeyopt rsa_keygen_bits:4096
openssl rsa -pubout -in builder_private.pem -out builder_public.pem

# 2. Keys for the Auditor (EC / P-256)
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out auditor_private.pem
openssl pkey -pubout -in auditor_private.pem -out auditor_public.pem
```

### Step 2: Generate and Sign the initial SBOM (Builder)

The **Builder** generates the SBOM from the source code and explicitly signs it using the new `cdx-sign` utility.

```shell
# Generate the raw SBOM
cdxgen -t nodejs -o bom.json .

# Optional: also export a protobuf sidecar for transport or archival
cdxgen -t nodejs -o bom.json --export-proto --proto-bin-file bom.cdx .

# Builder signs the SBOM (signs both root and granular components)
cdx-sign -i bom.json -k builder_private.pem -a RS512 --key-id "builder-system"

# Signed bom.json: JSF RS512, key id builder-system, mode replace, written to bom.json
```

Verify that the Builder's signature is valid:

```shell
cdx-verify -i bom.json --public-key builder_public.pem
# ✓ Signature is valid! (Matched KeyId: 'builder-system')
```

> Keep the signed `bom.json` for JSF verification workflows. The protobuf sidecar (`bom.cdx`) is useful for transport and downstream processing, but `cdx-proto` does not currently preserve JSF signature blocks in protobuf form.

### Step 3: Append a Multi-Signature or Chain (Auditor)

The **Auditor** receives the SBOM, verifies it, and wants to co-sign it.

To append a signature to an _existing_ BOM without wiping out the Builder's signature, the Auditor uses `cdx-sign` with the `--mode signers` flag. `cdx-sign` first checks the Builder's signature with the Builder's public key (`--verify-existing-with`), and refuses to co-sign content that no longer matches it.

> **Crucial Concept:** When appending, `cdx-sign` signs only the root BOM. If the Auditor re-signed the inner components, it would alter the cryptographic payload of the document, instantly invalidating the Builder's original signature, so `cdx-sign` skips nested elements by default and refuses `--sign-components` in this situation.

```shell
# Auditor appends their signature
cdx-sign -i bom.json \
  -k auditor_private.pem \
  -a ES256 \
  --key-id "auditor-system" \
  --mode signers \
  --verify-existing-with builder_public.pem

# Signed bom.json: JSF ES256, key id auditor-system, mode signers, written to bom.json
```

If you open `bom.json` now, you will see the `signature` object has changed from a flat object into a `"signers": [ ... ]` array containing both the Builder and Auditor signatures.

_(Note: To create a sequence chain where the Auditor explicitly signs the Builder's signature, change `--mode signers` to `--mode chain` and add `--verify-existing-with builder_public.pem`. Because the Auditor's chain entry vouches for the Builder's entry, `cdx-sign` refuses to append until the existing entry verifies with the Builder's public key. Each chain entry covers the entries before it, so reordering the chain or removing the Builder's entry invalidates the Auditor's signature.)_

Each signature also covers its own `algorithm` and `keyId`, and the algorithm must match the signer's key type: the Builder's RSA key can only sign `RS*` or `PS*`, and the Auditor's P-256 key only `ES256`.

### Step 4: Verify the Multi-Signed SBOM

Each entry in a JSF multi-signature is verified on its own, so `cdx-verify` can independently verify either party's signature without them interfering with one another. It lists the entries that the given key did not verify, so a signature that nobody can verify never passes unnoticed; pass every expected signer's key with `--require-all` to require all of them.

```shell
# Verify Builder's signature
cdx-verify -i bom.json --public-key builder_public.pem
# ✓ Signature is valid! (Matched KeyId: 'builder-system')
# Warning: 1 of 2 signers entries did not verify with the given key(s). Pass --require-all to fail in that case.
#   - signers[1] (ES256, keyId 'auditor-system'): Algorithm ES256 requires an ec (prime256v1) key, but the key is rsa.

# Verify Auditor's signature
cdx-verify -i bom.json --public-key auditor_public.pem --no-deep
# ✓ Signature is valid! (Matched KeyId: 'auditor-system')
# Warning: 1 of 2 signers entries did not verify with the given key(s). Pass --require-all to fail in that case.
#   - signers[0] (RS512, keyId 'builder-system'): Algorithm RS512 requires an rsa key, but the key is ec (prime256v1).

# Require both signatures
cdx-verify -i bom.json --public-key builder_public.pem --public-key auditor_public.pem --require-all
# ✓ Signature is valid! (Matched KeyId: 'builder-system')
```
