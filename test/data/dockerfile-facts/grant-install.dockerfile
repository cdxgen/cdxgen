FROM alpine:3.20
USER app
RUN install -m 2755 /build/app /usr/bin/app
