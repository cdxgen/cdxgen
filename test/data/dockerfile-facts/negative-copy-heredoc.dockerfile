FROM alpine:3.20
USER app
COPY <<EOF /tmp/notes.txt
chmod u+s /usr/bin/app
EOF
