# The image of i3cm-start: one static program and its trust anchors, nothing else.
#
# The trust anchors live in this repository under `trust/` (`root.json`, `registries`,
# `wasm-keys`), pinned in `trust/SHA256SUMS`. A stage of its own checks them with
# `tools/check-anchors.sh`: each file's SHA-256 against its line in `SHA256SUMS` and against
# the build argument `TRUST_ROOT_SHA256`, `TRUST_REGISTRIES_SHA256` or
# `TRUST_WASM_KEYS_SHA256`; strict lines, no links, no other files. Without pinned anchors
# the build stops.
#
# The three build arguments are the independent evidence: a release build takes them from
# a second source (the repository of the list, or values set in the protected release
# environment), never from `trust/SHA256SUMS` of the same checkout. Only for a local build
# may they be read from there:
#
#   sum() { awk -v f="$1" '!/^#/ && $2 == f { print $1 }' trust/SHA256SUMS; }   # local only
#   epoch=$(git log -1 --format=%ct)
#   podman build -f Containerfile --timestamp "$epoch" \
#     --build-arg SOURCE_DATE_EPOCH="$epoch" \
#     --build-arg CREATED="$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ)" \
#     --build-arg REVISION="$(git rev-parse HEAD)" \
#     --build-arg TRUST_ROOT_SHA256="$(sum root.json)" \
#     --build-arg TRUST_REGISTRIES_SHA256="$(sum registries)" \
#     --build-arg TRUST_WASM_KEYS_SHA256="$(sum wasm-keys)" \
#     --platform linux/amd64,linux/arm64 --manifest i3cm-start .
#
# Meant to be repeatable: file times follow SOURCE_DATE_EPOCH, `created` is derived from it,
# and `--timestamp` (podman, buildah) sets the times of the image configuration and history;
# with Docker BuildKit use `--build-arg SOURCE_DATE_EPOCH=…` together with
# `rewrite-timestamp=true` on the output (the release workflow does). Shown so far: two podman
# builds for one platform give the same image (workflow image-test); for the release build of
# both platforms it is not shown yet. The labels are information given by whoever builds
# (`--label` can override them); the evidence is the files themselves. The release job checks
# the files of the tagged commit against the second source before the build; reading them back
# from the finished image is planned, not done.
#
# Each platform is built natively (under emulation for the other one): the build stage runs
# on the target platform, so its host target is `x86_64-unknown-linux-musl` or
# `aarch64-unknown-linux-musl`. The result is a static binary.

# Official Rust image (Alpine, musl), pinned by the digest of its multi-platform index.
ARG RUST_IMAGE=docker.io/library/rust:1.99.1-alpine3.22@sha256:9a744dc47d1ac2a7d17fc3cedfc8b4928b1696dfcba3274ab25bfb40988a9ff0

# Checking the anchors, apart from compiling (no build script of a dependency sees them).
FROM ${RUST_IMAGE} AS anchors
ARG TRUST_ROOT_SHA256
ARG TRUST_REGISTRIES_SHA256
ARG TRUST_WASM_KEYS_SHA256
ARG SOURCE_DATE_EPOCH=0
COPY tools/check-anchors.sh /check-anchors.sh
COPY trust/ /trust/
RUN set -eu; \
    sh /check-anchors.sh /trust; \
    mkdir -p /out; \
    for f in root.json registries wasm-keys; do install -m 0444 "/trust/$f" "/out/$f"; done; \
    chmod 0755 /out; \
    touch -h -d "@${SOURCE_DATE_EPOCH}" /out /out/*

FROM ${RUST_IMAGE} AS build
ARG SOURCE_DATE_EPOCH=0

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
    mkdir -p /rootfs/usr/bin /rootfs/etc /rootfs/run /rootfs/tmp /rootfs/i3cm \
             /rootfs/var/lib/i3cm-start/ctl /rootfs/var/lib/i3cm-start/proxy; \
    install -m 0755 "target/$target/release/i3cm-start" /rootfs/usr/bin/i3cm-start; \
    chmod 0755 /rootfs/usr /rootfs/usr/bin /rootfs/etc /rootfs/run /rootfs/var /rootfs/var/lib \
               /rootfs/var/lib/i3cm-start /rootfs/i3cm; \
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
COPY --from=anchors /out/ /i3cm/trust/

# PID 1 runs as user 0 and starts the proxy (user 0, no capabilities) and the controller
# (user 10001). The image needs no writable layer: state goes to the volume at
# /var/lib/i3cm-start, sockets to the tmpfs at /run. No VOLUME: the start command names
# the volume.
ENV PATH=/usr/bin
USER 0:0
WORKDIR /
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/bin/i3cm-start"]
