FROM alpine:3.20
USER app
RUN echo "setcap cap_net_raw+ep /usr/bin/app"
RUN cat > /tmp/notes.txt <<EOF
chmod u+s /usr/bin/app
EOF
# RUN setcap cap_net_raw+ep /usr/bin/app
RUN apt-get install -y libcap2-bin
RUN chmod 755 /usr/bin/app
RUN echo done # chmod u+s /usr/bin/app
