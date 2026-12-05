# The image of i3cm-start: one static program and its trust anchors, nothing else.
#
# The trust anchors live in this repository under `trust/` (`root.json`, `registries`,
# `wasm-keys`), pinned in `trust/SHA256SUMS`. The build checks them against that file and
# against the three build arguments below, refuses links and stops if anything is missing:
#
#   sum() { awk -v f="$1" '!/^#/ && $2 == f { print $1 }' trust/SHA256SUMS; }
#   podman build -f Containerfile \
#     --build-arg TRUST_ROOT_SHA256="$(sum root.json)" \
#     --build-arg TRUST_REGISTRIES_SHA256="$(sum registries)" \
#     --build-arg TRUST_WASM_KEYS_SHA256="$(sum wasm-keys)" \
#     --build-arg SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" \
#     --build-arg REVISION="$(git rev-parse HEAD)" \
#     --platform linux/amd64,linux/arm64 --manifest i3cm-start .
#
# Each platform is built natively (under emulation for the other one): the build stage runs
# on the target platform, so its host target is `x86_64-unknown-linux-musl` or
# `aarch64-unknown-linux-musl`. The result is a static binary.

# Official Rust image (Alpine, musl), pinned by the digest of its multi-platform index.
FROM docker.io/library/rust:1.99.1-alpine3.22@sha256:9a744dc47d1ac2a7d17fc3cedfc8b4928b1696dfcba3274ab25bfb40988a9ff0 AS build

ARG TRUST_ROOT_SHA256
ARG TRUST_REGISTRIES_SHA256
ARG TRUST_WASM_KEYS_SHA256
ARG SOURCE_DATE_EPOCH=0

# The trust anchors first: a build without pinned anchors stops before compiling.
COPY trust/ /trust/
RUN set -eu; \
    cd /trust; \
    grep -v -e '^#' -e '^[[:space:]]*$' SHA256SUMS > /tmp/sums || true; \
    if [ "$(wc -l < /tmp/sums)" -ne 3 ]; then \
      echo "trust/SHA256SUMS does not pin root.json, registries and wasm-keys: no image without a real root" >&2; \
      exit 1; \
    fi; \
    [ "$(awk '{ print $2 }' /tmp/sums | sort | tr '\n' ' ')" = "registries root.json wasm-keys " ] || \
      { echo "trust/SHA256SUMS must name exactly root.json, registries and wasm-keys" >&2; exit 1; }; \
    for f in root.json registries wasm-keys; do \
      if [ -L "$f" ] || [ ! -f "$f" ]; then echo "trust/$f is missing or not a plain file" >&2; exit 1; fi; \
      [ "$(wc -c < "$f")" -le 1048576 ] || { echo "trust/$f is larger than 1 MiB" >&2; exit 1; }; \
    done; \
    sha256sum -c /tmp/sums; \
    want() { awk -v f="$1" '$2 == f { print $1 }' /tmp/sums; }; \
    [ "$(want root.json)" = "${TRUST_ROOT_SHA256:-}" ] && \
    [ "$(want registries)" = "${TRUST_REGISTRIES_SHA256:-}" ] && \
    [ "$(want wasm-keys)" = "${TRUST_WASM_KEYS_SHA256:-}" ] || \
      { echo "the TRUST_*_SHA256 build arguments do not match trust/SHA256SUMS" >&2; exit 1; }

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo fetch --locked
# `ctl/` (10001, 0700) and `proxy/` (0, 0700) are copied into a fresh named volume on its
# first mount, with owner and mode, so that PID 1 does not have to create them (it has no
# CAP_CHOWN).
RUN set -eu; \
    target="$(uname -m)-unknown-linux-musl"; \
    case "$target" in \
      x86_64-unknown-linux-musl|aarch64-unknown-linux-musl) ;; \
      *) echo "unsupported platform: $target" >&2; exit 1 ;; \
    esac; \
    RUSTFLAGS="-C target-feature=+crt-static --remap-path-prefix=/src=/build --remap-path-prefix=/usr/local/cargo=/cargo" \
      cargo build --release --frozen -p i3cm-start --target "$target"; \
    mkdir -p /rootfs/usr/bin /rootfs/etc /rootfs/run /rootfs/tmp /rootfs/i3cm/trust \
             /rootfs/var/lib/i3cm-start/ctl /rootfs/var/lib/i3cm-start/proxy; \
    install -m 0755 "target/$target/release/i3cm-start" /rootfs/usr/bin/i3cm-start; \
    for f in root.json registries wasm-keys; do install -m 0444 "/trust/$f" "/rootfs/i3cm/trust/$f"; done; \
    chmod 0755 /rootfs/usr /rootfs/usr/bin /rootfs/etc /rootfs/run /rootfs/var /rootfs/var/lib \
               /rootfs/var/lib/i3cm-start /rootfs/i3cm /rootfs/i3cm/trust; \
    chmod 1777 /rootfs/tmp; \
    chown 10001:10001 /rootfs/var/lib/i3cm-start/ctl; \
    chmod 0700 /rootfs/var/lib/i3cm-start/ctl /rootfs/var/lib/i3cm-start/proxy; \
    find /rootfs -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

FROM scratch

ARG VERSION=0.0.0-dev
ARG REVISION
ARG CREATED
ARG TRUST_ROOT_SHA256
ARG TRUST_REGISTRIES_SHA256
ARG TRUST_WASM_KEYS_SHA256

LABEL org.opencontainers.image.title="i3cm-start" \
      org.opencontainers.image.description="Starts and keeps an i3cm instance: the one container with access to the container runtime socket" \
      org.opencontainers.image.source="https://github.com/i3cm-org/i3cm-start" \
      org.opencontainers.image.url="https://github.com/i3cm-org/i3cm-start" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}" \
      org.opencontainers.image.base.name="scratch" \
      org.i3cm.trust.root-sha256="${TRUST_ROOT_SHA256}" \
      org.i3cm.trust.registries-sha256="${TRUST_REGISTRIES_SHA256}" \
      org.i3cm.trust.wasm-keys-sha256="${TRUST_WASM_KEYS_SHA256}"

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
