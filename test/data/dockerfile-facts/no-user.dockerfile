FROM alpine:3.20 AS builder
USER root
FROM alpine:3.20
COPY --from=builder /builder-tool /usr/bin/tool
RUN echo no-user-in-final-stage
