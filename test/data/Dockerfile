# Build arguments used by FROM instructions are declared before the first
# FROM, which is where Docker makes them available to FROM lines.
ARG BASE_IMAGE=docker.io/hello-world@sha256:1234567890abcdef
ARG BASE_IMAGE_LATEST=docker.io/hello-world:latest@sha256:1234567890abcdef
ARG IMAGE_REGISTRY=docker.io
ARG IMAGE_NAME=hello-world
ARG IMAGE_TAG="latest"
ARG IMAGE_PATH=$IMAGE_NAME:$IMAGE_TAG
ARG BASE_IMAGE_WITHOUT_DEFAULT

# image statement
FROM hello-world

# image statement with build stage name
FROM hello-world AS HELLO

# image statement with tag
FROM hello-world:latest

# image statement with sha only
FROM hello-world@sha256:1234567890abcdef

# image statement with tag and sha
FROM hello-world:latest@sha256:1234567890abcdef

# reusing previous build stage as new stage
FROM HELLO as WORLD

# image statement with base image name from build arg
FROM $BASE_IMAGE

# image statement with base image name from build arg with curly braces
FROM ${BASE_IMAGE_LATEST}

# image statement with multiple build args
FROM $IMAGE_REGISTRY/$IMAGE_PATH

# image statement with base image name from build arg without default
FROM $BASE_IMAGE_WITHOUT_DEFAULT

# Commented out image statement
# FROM hello-world
