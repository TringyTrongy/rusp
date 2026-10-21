# syntax=docker/dockerfile:1
#
# The rusp relay as a small static image:
#
#   docker build -t rusp-relay .
#   docker run -d -p 9009:9009 -e RUSP_RELAY_PASS=secret rusp-relay
#
# The binary is cross-compiled for the target platform (with zig as the C
# toolchain), so multi-platform builds need no emulation.

FROM --platform=$BUILDPLATFORM rust:1-bookworm AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3-pip \
    && pip3 install --no-cache-dir --break-system-packages cargo-zigbuild \
    && rm -rf /var/lib/apt/lists/*
ARG TARGETARCH
RUN case "$TARGETARCH" in \
        amd64) echo x86_64-unknown-linux-musl ;; \
        arm64) echo aarch64-unknown-linux-musl ;; \
        *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac > /rust-target \
    && rustup target add "$(cat /rust-target)"
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=rusp-target-$TARGETARCH \
    cargo zigbuild --release --locked -p rusp-cli --target "$(cat /rust-target)" \
    && cp "target/$(cat /rust-target)/release/rusp" /rusp

FROM scratch
COPY --from=build /rusp /rusp
USER 65534:65534
EXPOSE 9009
# Listens on 0.0.0.0:9009; RUSP_RELAY_PASS, if set, is the relay's password.
ENTRYPOINT ["/rusp", "relay"]
