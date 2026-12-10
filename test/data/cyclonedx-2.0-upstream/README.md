# Upstream CycloneDX 2.0 example documents

Every `valid-*.json` and `invalid-*.json` file in this directory is copied
verbatim from the CycloneDX specification repository's test resources:

- Source: https://github.com/CycloneDX/specification
- Branch: `2.0-dev`
- Commit: `589d4c57add9bd3428b9574343c7c33813702827`
- Path: `tools/src/test/resources/2.0/`

The four prototype documents under `prototypes/` upstream are copied under
their file names.

This is the draft pinned for cdxgen's CycloneDX 2.0 work (cdxgen/cdxgen#4589);
the same commit supplies `data/cyclonedx-2.0-bundled.schema.json` and
`data/behavior-taxonomy.schema.json`, both verbatim. The 2.0 cryptography
definitions in `data/cyclonedx-2.0-cryptography-defs.schema.json` are the ones
of the previous pin (`ea8c3605829d1da13339a0790b6da73548e42a6b`, unchanged
upstream since) with six algorithm families added locally; the `$comment` on
`algorithmFamiliesEnum` in that file says which and why.
When the pinned draft moves, refresh the schemas, regenerate the validators
(`node contrib/gen-validators.mjs`) and re-copy this directory in one change.
The examples do not all satisfy rules the schema cannot express: several
`valid-*` documents reference `refId`s they never declare, and the signature
values of the `valid-jss-signature-*` documents are not signatures of those
documents.

The licence is Apache-2.0 (see `LICENSE`, the upstream repository's licence
file at that commit).
