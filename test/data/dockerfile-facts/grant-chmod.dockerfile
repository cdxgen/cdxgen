FROM alpine:3.20
USER app
RUN chmod 4755 /usr/bin/app
RUN chmod g+s /usr/bin/helper
