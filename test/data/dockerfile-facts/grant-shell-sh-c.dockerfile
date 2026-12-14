FROM alpine:3.20
USER app
RUN sh -c 'setcap cap_net_raw+ep /usr/bin/app'
RUN bash -c "chmod u+s /usr/bin/helper"
