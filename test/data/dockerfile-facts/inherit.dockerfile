FROM alpine:3.20 AS builder
USER root
RUN apk add --no-cache build-base
FROM builder
RUN echo final-stage
