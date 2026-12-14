FROM alpine:3.20
RUN <<EOF
setcap cap_net_raw+ep /usr/bin/app
EOF
USER app
