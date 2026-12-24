# Hermetic tests of internal package protection

These tests run cdxgen and the real package tools in a container that has no network. A DNS server and an HTTPS recorder inside the container answer every name, so the recordings show everything a tool tried to send. A case fails when a fixture name (all of them contain `cdxcanary`) reaches a host that is not trusted.

## Running

Docker with BuildKit is required. The image is about 7 GB and is built on the first run.

```shell
node test/internal-packages/hermetic/run.js                  # every case
node test/internal-packages/hermetic/run.js js maven-3.9-no-mirror
node test/internal-packages/hermetic/run.js --list
node test/internal-packages/hermetic/run.js --jobs 5 --out /tmp/hermetic
```

The case `container-scan-installed-monorepo` also builds the image in `test/internal-packages/monorepo-image`, which holds the mixed monorepo with its dependencies installed and no registry configuration, and scans the archive `docker save` writes of it. `CDXGEN_HERMETIC_MONOREPO_IMAGE` names one that is already built.

The `publish-images` job of `.github/workflows/internal-packages.yml` pushes both images to ghcr.io and writes their digests to the run summary. It runs only when the workflow is started by hand on `master` with `publish-images` set.

`--build` rebuilds the image, and `CDXGEN_HERMETIC_IMAGE` names one that is already built. Each case leaves `cdxgen.log`, `bom.json`, `records.jsonl` and `leaks.txt` under the output directory, once for the protected run and once for the control.

## Adding a case

Add an entry to `cases.js`. `written(family, name, projectType, files, settings)` is enough for a project of a few files. `run.js` explains the two runs: the protected run has the patterns and trusted hosts of the case, and the control has detection turned off.

A case must be able to fail. Give it one of these, or both:

- `control`: requests carrying a fixture name that the control run has to make. Without them the case is blind and fails.
- `routed`: requests carrying a fixture name that the protected run has to make to a trusted host.

`reached` names any other request the protected run has to make, to show that a path ran. Where cdxgen protects even without patterns, `controlCommands` runs the tool alone as the control. A tool that is not in the image is added to the `Dockerfile`, pinned by version, or stubbed there if only the attempt to start it matters.

## Not covered

- `gem install`: cdxgen runs it only to add Bundler, a public package it names itself, to a Ruby that it installed with rbenv.
- Deno, conda and the tools of `lib/ecosystems/preflight/other.js`, apart from helm: cdxgen never starts them.
- `helm template`: it renders a copied chart and downloads nothing, and the image has no helm.
- `nuget restore` and `msbuild`: cdxgen uses them for `packages.config` projects on Windows.
- `-t node<version>` uses a stand-in for nvm, not nvm itself.
- macOS and Windows, which only get the in-process tests.
- sbt 2 and its server.
