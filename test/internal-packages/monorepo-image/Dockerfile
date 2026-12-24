# syntax=docker/dockerfile:1
# The mixed monorepo of the fixtures as a container image, with its application
# dependencies installed and no registry configuration: no .npmrc, no uv index,
# no settings.xml and no Go variables. A scan of it has only the operator's
# patterns to tell which names are internal. No registry is contacted to build
# it: the internal packages are made here, and their names are canaries.
FROM node:24.24.0-bookworm@sha256:94e2ee3f505eff24c7ce2b866a6df9285f9652c42c9beefd1070ec3effc13e1f AS tree
WORKDIR /build
COPY test/internal-packages/monorepo-image/install.js test/internal-packages/hermetic/archives.js test/data/internal-packages/monorepo/mixed/web/package.json test/data/internal-packages/monorepo/mixed/web/package-lock.json ./
RUN node install.js /tree

FROM golang:1.27.0-bookworm@sha256:ded31c68586d2e49e760acc2e65a884b23d032e9bbbed0ae0c55abd3fcaf4452 AS worker
COPY --from=tree /tree/app/worker /build/worker
WORKDIR /build/worker
RUN GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -trimpath -buildvcs=false -o /out/worker .

FROM scratch
COPY --from=tree /tree /
COPY --from=worker /out/worker /app/worker/worker
CMD ["/app/worker/worker"]
