# escape=`
FROM alpine:3.20
USER app
RUN echo one `
    && chmod g+s /usr/bin/app
