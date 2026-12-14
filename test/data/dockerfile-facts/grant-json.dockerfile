FROM alpine:3.20
USER app
RUN ["chmod", "u+s", "/usr/bin/app"]
