# The image of i3cm-start: one static program and its trust anchors, nothing else.
#
#   podman build -t i3cm-start -f Containerfile .
#   podman build --platform linux/amd64,linux/arm64 --manifest i3cm-start -f Containerfile .
#
# The build context must hold the trust anchors of the list of i3cm-org in `trust/`:
# `root.json`, `registries` and `wasm-keys`. The release workflow puts them there; the
# repository does not carry them.
#
# Each platform is built natively (under emulation for the other one): the build stage runs
# on the target platform, so its host target is `x86_64-unknown-linux-musl` or
# `aarch64-unknown-linux-musl`. The result is a static binary.

# Official Rust image (Alpine, musl), pinned by the digest of its multi-platform index.
FROM docker.io/library/rust:1.99.1-alpine3.22@sha256:9a744dc47d1ac2a7d17fc3cedfc8b4928b1696dfcba3274ab25bfb40988a9ff0 AS build

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN set -eu; \
    target="$(uname -m)-unknown-linux-musl"; \
    case "$target" in \
      x86_64-unknown-linux-musl|aarch64-unknown-linux-musl) ;; \
      *) echo "unsupported platform: $target" >&2; exit 1 ;; \
    esac; \
    RUSTFLAGS="-C target-feature=+crt-static" \
      cargo build --release --locked -p i3cm-start --target "$target"; \
    mkdir -p /rootfs/usr/bin /rootfs/etc /rootfs/run /rootfs/tmp \
             /rootfs/var/lib/i3cm-start /rootfs/i3cm/trust; \
    install -m 0755 "target/$target/release/i3cm-start" /rootfs/usr/bin/i3cm-start; \
    chmod 0755 /rootfs/usr /rootfs/usr/bin /rootfs/etc /rootfs/run /rootfs/var \
               /rootfs/var/lib /rootfs/var/lib/i3cm-start /rootfs/i3cm /rootfs/i3cm/trust; \
    chmod 1777 /rootfs/tmp

COPY trust/root.json trust/registries trust/wasm-keys /rootfs/i3cm/trust/
RUN chmod 0444 /rootfs/i3cm/trust/root.json /rootfs/i3cm/trust/registries \
               /rootfs/i3cm/trust/wasm-keys

FROM scratch

ARG VERSION=0.0.0-dev
ARG REVISION=unknown
ARG CREATED=unknown

LABEL org.opencontainers.image.title="i3cm-start" \
      org.opencontainers.image.description="Starts and keeps an i3cm instance: the one container with access to the container runtime socket" \
      org.opencontainers.image.source="https://github.com/i3cm-org/i3cm-start" \
      org.opencontainers.image.url="https://github.com/i3cm-org/i3cm-start" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"

COPY --from=build /rootfs/ /

# PID 1 runs as user 0 and starts the proxy (user 0, no capabilities) and the controller
# (user 10001). The image needs no writable layer: state goes to the volume at
# /var/lib/i3cm-start, sockets to the tmpfs at /run. No VOLUME: the start command names
# the volume.
ENV PATH=/usr/bin
USER 0:0
WORKDIR /
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/bin/i3cm-start"]
