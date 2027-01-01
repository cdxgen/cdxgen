# Releasing cdxgen

Three repositories publish artefacts that reference each other. Releasing them
in the wrong order produces a version of cdxgen that resolves a plugins-bin it
was never tested against, so the order below is not a suggestion.

## Repositories and what each publishes

| Repository | Publishes | Registry |
| ---------- | --------- | -------- |
| `cdxgen/cdxgen-plugins-bin` | `@cdxgen/cdxgen-plugins-bin` (bundles the `cdxrs` binary and the other plugin binaries) | npm |
| `cdxgen/cdxgen` | `@cdxgen/cdxgen` | npm |
| `cdxgen/cdxgen` | ~30 container images | `ghcr.io/cdxgen/*` |
| `cyclonedx/cdxgen-packages` | mirrors of those images | `ghcr.io/cyclonedx/*` |

## Release order

1. **`cdxgen-plugins-bin`** — publish a non-prerelease version first. cdxgen
   resolves it at install time; releasing cdxgen first leaves a window where
   `pnpm install` fails or silently picks an older binary.
2. **`cdxgen`** — tag `v<version>`. The `npm-release.yml` workflow publishes to
   npm and builds every container image from the same tag.
3. **Mirror** — the `cyclonedx/cdxgen-packages` schedule picks the new images up
   within 12 hours, or run its workflow by hand.

## The plugins-bin version contract

`lib/inventory/cdxrs.js` pins a **major** version:

```js
const CDXRS_VERSION_MAJOR = "3";
```

The bridge probes `cdxrs --version` before every use. A major mismatch is not
an error: it logs once and returns `CDXRS_FALLBACK`, and the JS implementation
runs instead. The same is true when the binary is missing, the probe fails, or
`CDXGEN_RS_DISABLE` names the subcommand.

That means a version mismatch is **quiet by design**. Two consequences worth
knowing before a release:

- A user with a mismatched plugins-bin gets correct output, just without the
  Rust path. Nothing fails, so nothing tells you the pairing is wrong.
- `contrib/rs-disable-golden-test.js` asserts `CDXGEN_RS_DISABLE=all` is
  byte-identical to the default path, which is what makes the fallback safe to
  take silently. If that gate ever fails, the fallback is no longer transparent
  and a mismatch stops being harmless.

Only `fetch` and `validate` currently route through `cdxrs`.

When bumping `CDXRS_VERSION_MAJOR`, release plugins-bin first and widen the
accepted range only after the new binary is published — otherwise every
existing install silently drops to the JS path on upgrade.

## Trusted publishing

npm authenticates the release workflow with the GitHub Actions OIDC token. No
npm token is stored in this repository. The trusted publisher is registered
against `@cdxgen/cdxgen` for repository `cdxgen/cdxgen` and workflow
`npm-release.yml`. The workflow filename must keep matching; a rename surfaces
as a 403 that does not say which field is wrong.

Version 14 and later are not published to JSR. The 13.x releases still are, by
the workflow on the `release/13.x` branch.

Two things in `npm-release.yml` exist specifically to keep this working, and
both look removable if you do not know why they are there:

- The `setup-node` step sets **no `registry-url` and no `scope`**. Either one
  makes `setup-node` write an `.npmrc` containing `_authToken`, and a
  credential in that file competes with the OIDC exchange.
- `id-token: write` is on the `pkg` job. Without it there is no token to
  exchange.

OIDC publishing needs **npm >= 11.5.1**, which is newer than the npm bundled
with most Node 24 images. pnpm reaches the OIDC path only via
`pnpm/action-setup` >= 6.0.6 (pnpm 11 shipped with it broken).

## Verifying a release actually used trusted publishing

A successful OIDC publish attaches a provenance attestation:

```bash
npm view @cdxgen/cdxgen dist.attestations
```

If that is empty, the publish used a token and the trusted-publisher path was
never exercised, whatever the workflow logs suggest.

## Container images

Images are built from the release tag and published to `ghcr.io/cdxgen/*`.
Tags come from `docker/metadata-action`:

| Pattern | Produces |
| ------- | -------- |
| `type=semver,pattern={{version}}` | `14.0.0` |
| `type=semver,pattern=v{{major}}.{{minor}}` | `v14.0` |
| `type=semver,pattern=v{{major}}` | `v14` |
| `type=raw,value=latest` | `latest` on any tag push |
| `type=ref,event=branch` | `master` on the default branch |
| `type=raw,value=${{ env.MASTER_TAG }}` | `v14` on the default branch |

`latest` moves on **any** tag push, so publishing a v13 patch after v14 would
move `latest` backwards. Release the older series with
`rebuild-images-only`, or repoint `latest` afterwards.

A run with `rebuild-images-only`, or with a `tag` input, never rebuilds or
republishes `cdxgen-ruby-builder:master`. It builds on top of the published
master builder, so the rebuilt tag carries that builder's Ruby instead of the
version its own Dockerfile pinned, and `:master` always reflects a master
checkout.

The language images are also built every night from master and on every push to
a release branch. Those builds publish the major version tag set as `TAG` in
`image-build.yml`, so `TAG` has to name the major version of its branch. Change
it on master as soon as a release branch is made for the previous major version.
Otherwise the nightly build puts the code of the new version under the old tag.

`npm-release.yml` builds the main image and its variants from master every
Wednesday, as `master` and as the tag set in `MASTER_TAG`, and publishes no
package. Change `MASTER_TAG` together with `TAG`. Builds of a branch never
publish `latest`. Once a major version is released, its major tag holds the
release until the next weekly build of master replaces it. To keep it on
releases only, remove the `MASTER_TAG` rules.

The image catalogue is in [images/README.md](images/README.md).

## Before tagging

- [ ] No run started by `rebuild-release-images.yml` is still building. It starts
      on Saturdays at 16:00 UTC and rebuilds the last release, including its
      major version tag and `latest`. If it finishes after the new release, it
      moves those tags back.
- [ ] `@cdxgen/cdxgen-plugins-bin` released and the version in `package.json`
      points at it.
- [ ] `CDXRS_VERSION_MAJOR` matches the released binary's major.
- [ ] `pnpm test`, the golden corpus, `rs-disable-golden-test` and
      `purl-sweep` all green.
- [ ] `node ci/diff-v12-v13.js` clean, with every delta justified in
      `expected-deltas.yaml`.
- [ ] The packed tarball installs and runs on Linux, macOS and Windows — a real
      `npm pack` install, not just CI green.
- [ ] The Deno workflow is green. It compacts the data files with
      `ci/compact-data-files.js`, as the release job does. To repeat it locally, use a separate checkout,
      because the script changes the files in place.
- [ ] `MIGRATING-TO-V14.md` covers anything that changes component counts,
      purls, licences or audit scores.

## After releasing

- [ ] `npm view @cdxgen/cdxgen dist-tags` shows the new version as `latest`.
- [ ] `npm view @cdxgen/cdxgen dist.attestations` is non-empty.
- [ ] `ghcr.io/cdxgen/cdxgen:v14` resolves and runs.
- [ ] The mirror ran, or was triggered by hand.
- [ ] For the first release under a new name, drop any bootstrap dist-tag:
      `npm dist-tag rm @cdxgen/cdxgen placeholder`.
