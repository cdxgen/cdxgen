ARG TAG=1.0
FROM alpine:$TAG AS build
ARG TAG=2.0
FROM alpine:$TAG
USER app
