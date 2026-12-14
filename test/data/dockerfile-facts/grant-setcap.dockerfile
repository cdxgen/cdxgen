FROM alpine:3.20
USER app
RUN setcap cap_net_raw,cap_sys_admin+ep /usr/bin/app
