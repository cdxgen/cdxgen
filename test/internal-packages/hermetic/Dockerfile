# syntax=docker/dockerfile:1
# The package tools of cdxgen's pre-flight checks, for the hermetic egress
# tests. Containers of this image run without a network; see run.js.
FROM maven:3.8.8-eclipse-temurin-17@sha256:40fcff4c4043d6adc90286c2e38ec70950f34f6dd5784f7e524866c66520cc23 AS maven38
FROM maven:3.9.12-eclipse-temurin-21@sha256:c3c9d3ac4ce8431a3995c0318b8d390f448e693dd4fabc16e9b68d2e1f3d7b46 AS maven39
FROM maven:3.10.2-eclipse-temurin-21@sha256:3bce97b722c0337326c80e8ffa3661190fe4dfb9c66a44dd17b95ab1d7ce1712 AS maven310
FROM maven:4.0.0-rc-7-eclipse-temurin-21@sha256:e4fe5907a295bc3879293f02285111728b33a7881051c7b3bb812bec968e5cc8 AS maven40
FROM gradle:8.14.8-jdk21@sha256:0e135e8bed414358490af1b62ebc251d9608e8824798e40118cbc47f0f3dc016 AS gradle8
FROM gradle:9.9.3-jdk21@sha256:6ff88c00498d0330eb2b2c23087cbcff90b12a2c5ac07c80ad55c1fe4de0d36a AS gradle9
FROM eclipse-temurin:21-jdk@sha256:a23dfdaf46f0fed2a5332565fe504fc02cfe0149ca68f6a58722ab96020cf68d AS jdk
FROM golang:1.27.0-bookworm@sha256:ded31c68586d2e49e760acc2e65a884b23d032e9bbbed0ae0c55abd3fcaf4452 AS golang
FROM rust:1.93-slim-bookworm@sha256:5b9332190bb3b9ece73b810cd1f1e9f06343b294ce184bcb067f0747d7d333ea AS rust
FROM mcr.microsoft.com/dotnet/sdk:9.0-bookworm-slim@sha256:1dfdb27e9c2c345cb598925ccf6b13719ecfebea8467bd4745c23a3c108cdf84 AS dotnet
FROM composer:2.9@sha256:b09bccd91a78fe8a9ab4b33d707b862e8fe54fec17782e32683ad2a69c46867d AS composer
FROM sbtscala/scala-sbt:eclipse-temurin-21.0.8_9_1.11.7_3.7.3@sha256:fcdd8b9bfed60398f0d190c17f8032f55a56e4041bb23c2c18bde1512b8e3c72 AS sbt
FROM oven/bun:1.5.0@sha256:01967713f1169462f5d7a800801b3371a1061262bb44b9425a9049cee5d8eed8 AS bun
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM node:24.24.0-bookworm@sha256:94e2ee3f505eff24c7ce2b866a6df9285f9652c42c9beefd1070ec3effc13e1f
ARG PNPM_VERSION=12.29.0
ARG YARN_CLASSIC_VERSION=1.22.22
ARG YARN_BERRY_VERSION=4.19.0
ARG PIP_VERSION=26.3.1
ARG POETRY_VERSION=2.5.3
ARG PDM_VERSION=2.30.0
ARG PIPENV_VERSION=2026.14.5
ARG BUNDLER_VERSION=2.6.9
ARG COCOAPODS_VERSION=1.17.0

ENV JAVA_HOME=/opt/java \
    RUSTUP_HOME=/usr/local/rustup \
    DOTNET_ROOT=/usr/share/dotnet \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1 \
    DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
    COREPACK_HOME=/opt/corepack \
    COREPACK_ENABLE_DOWNLOAD_PROMPT=0

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl git libicu72 openssl unzip zip \
        php-cli php-curl php-mbstring php-xml php-zip \
        python3-venv ruby-full \
    && rm -rf /var/lib/apt/lists/*

COPY --from=jdk /opt/java/openjdk /opt/java
COPY --from=maven38 /usr/share/maven /opt/maven-3.8
COPY --from=maven39 /usr/share/maven /opt/maven-3.9
COPY --from=maven310 /usr/share/maven /opt/maven-3.10
COPY --from=maven40 /usr/share/maven /opt/maven-4.0
COPY --from=gradle8 /opt/gradle /opt/gradle-8
COPY --from=gradle9 /opt/gradle /opt/gradle-9
COPY --from=sbt /usr/share/sbt /opt/sbt
COPY --from=golang /usr/local/go /usr/local/go
COPY --from=rust /usr/local/rustup /usr/local/rustup
COPY --from=rust /usr/local/cargo/bin /usr/local/cargo/bin
COPY --from=dotnet /usr/share/dotnet /usr/share/dotnet
COPY --from=composer /usr/bin/composer /usr/local/bin/composer
COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun
COPY --from=uv /uv /uvx /usr/local/bin/

ENV PATH=/opt/py/bin:/opt/maven-3.9/bin:/opt/gradle-8/bin:/opt/sbt/bin:/opt/java/bin:/usr/local/go/bin:/usr/local/cargo/bin:/usr/share/dotnet:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/stubs

RUN ln -s bun /usr/local/bin/bunx \
    && npm install -g "pnpm@${PNPM_VERSION}" \
    && corepack enable yarn \
    && corepack install -g "yarn@${YARN_BERRY_VERSION}" \
    && corepack install -g "yarn@${YARN_CLASSIC_VERSION}" \
    && chmod -R a+rwX /opt/corepack \
    && npm cache clean --force

RUN python3 -m venv /opt/py \
    && /opt/py/bin/pip install --no-cache-dir "pip==${PIP_VERSION}" \
    && for tool in "poetry==${POETRY_VERSION}" "pdm==${PDM_VERSION}" "pipenv==${PIPENV_VERSION}"; do \
        name="${tool%%=*}"; \
        python3 -m venv "/opt/venvs/$name" \
        && "/opt/venvs/$name/bin/pip" install --no-cache-dir "$tool" \
        && ln -s "/opt/venvs/$name/bin/$name" "/usr/local/bin/$name" || exit 1; \
    done

RUN gem install --no-document "bundler:${BUNDLER_VERSION}" "cocoapods:${COCOAPODS_VERSION}" \
    && rm -rf /root/.gem /var/lib/gems/*/cache

# Maven resolves its own plugins from Central, which a run without a network
# cannot reach, so each version fetches what cdxgen's commands need here. The
# lists of what Central publishes are removed again: with them Maven 4 does not
# ask Central for other groups, and a control would see nothing.
USER node
RUN mkdir -p /tmp/prewarm/maven && cd /tmp/prewarm/maven \
    && printf '%s' '<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>prewarm</artifactId><version>1</version></project>' > pom.xml \
    && for home in /opt/maven-3.8 /opt/maven-3.9 /opt/maven-3.10 /opt/maven-4.0; do \
        "$home/bin/mvn" -B -q org.cyclonedx:cyclonedx-maven-plugin:2.9.1:makeAggregateBom \
        && "$home/bin/mvn" -B -q dependency:tree -DoutputFile=tree.txt \
        && "$home/bin/mvn" -B -q dependency:copy-dependencies \
        && "$home/bin/mvn" -B -q package || exit 1; \
    done \
    && rm -rf /home/node/.m2/repository/.meta
RUN mkdir -p /tmp/prewarm/sbt/project && cd /tmp/prewarm/sbt \
    && echo 'sbt.version=1.11.7' > project/build.properties \
    && echo 'scalaVersion := "3.7.3"' > build.sbt \
    && sbt -batch dependencyTree \
    && rm -rf /tmp/prewarm /tmp/.sbt* /tmp/sbt*

USER root
WORKDIR /opt/cdxgen
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .pnpmfile.cjs ./
RUN pnpm install --prod --frozen-lockfile --ignore-scripts \
    && rm -rf /root/.local/share/pnpm /root/.cache

# Tools that are too large for the image, or that need a daemon. A stub sends
# its name and arguments when it is run, so a control shows that cdxgen ran it
# and a protected run shows that it did not. Probes and commands that only
# touch local files send nothing.
RUN mkdir -p /opt/stubs \
    && printf '%s\n' '#!/bin/sh' \
        'case "$*" in ""|*--version*|*-version*|*--help*|*dump-package*|*-print-target-info*|"package clean") echo "stub 1.0.0"; exit 0;; esac' \
        'curl -s -o /dev/null -G --data-urlencode "args=$*" "https://stub.example.com/cdxcanary-$(basename "$0")"' \
        'exit 1' > /opt/stubs/.stub \
    && chmod 755 /opt/stubs/.stub \
    && for tool in bazel clj clojure docker lein mill nerdctl pixi podman rush rye scala-cli swift; do ln -s .stub "/opt/stubs/$tool"; done
