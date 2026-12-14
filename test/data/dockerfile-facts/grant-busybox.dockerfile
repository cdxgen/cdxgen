FROM alpine:3.20
USER app
RUN busybox setcap cap_net_raw+ep /usr/bin/app
RUN toybox chmod u+s /usr/bin/helper
