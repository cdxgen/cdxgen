FROM alpine:3.20
USER app
RUN --mount=type=cache,target=/root/.cache \
    --mount type=bind,source=/build,target=/build \
    --security=insecure \
    --network host \
    --device=/dev/fuse \
    echo flags
RUN --security sandbox --network=none echo second
