FROM alpine:3.20
USER app
RUN echo 'setcap cap_net_raw+ep /usr/bin/app' | sh
