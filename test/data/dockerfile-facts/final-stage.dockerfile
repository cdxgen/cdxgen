FROM scratch AS builder
USER root
FROM builder
USER 1000
RUN --mount=type=cache,target=/root/.cache --security=insecure setcap cap_net_raw+ep /usr/bin/app
