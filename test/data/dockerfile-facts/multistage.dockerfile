FROM alpine:3.20 AS builder
USER root
RUN chmod u+s /builder-tool
FROM alpine:3.20
USER 1000
RUN setcap cap_net_raw+ep /usr/bin/app
