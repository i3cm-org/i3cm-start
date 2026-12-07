# 0010 — Podman rootless is recommended; Docker works with stated drawbacks

- Status: proposed
- Date: 2026-12-06
- Updated: 2026-12-07 (open questions restated)

## Context

The container that holds the runtime socket can do what the runtime's account can do
([0001](0001-one-container-holds-the-runtime-socket.md)). With rootless Podman that account is
the person's own. With Docker the socket usually equals root on the machine, unless Docker runs
rootless, and Docker cannot enforce image signatures in the runtime, so the check rests on
`i3cm-start` alone.

## Decision

1. Podman rootless is the recommended runtime; the instructions and the start prompts lead with
   it.
2. Docker works on a single seat. The documentation names its two drawbacks: a root-equal socket
   (unless rootless) and no signature enforcement by the runtime.
3. Minimum versions: Podman 5.0, Docker 25.0 (API 1.44). The proxy speaks the fixed API prefix
   `/v1.44/`; below the minimum the start waits with `runtime.too_old`.
4. macOS and Windows work through Podman machine or Docker Desktop. They, and hosts with
   SELinux, stay in the documentation marked "not tested yet" until they are tested on real
   hardware. Tools without a Docker-compatible socket are not supported.

## Alternatives considered

- **Podman only:** excludes many laptops.
- **Docker only:** the common case would hand root to the container.

## Consequences

- People on Docker have to verify the image themselves (README, "Check before you run").
- The recommendation is easy to state and to test.
- The minimum versions follow from creating the kernel with several networks at once.

## Open questions

- Working assumption, open: one floor for both profiles. Rootless Podman or rootless Docker;
  Docker with a root daemon is refused in both profiles, with a pointer to rootless Docker. A
  user of its own and a start through systemd are recommended, with a warning, not required.
  This would replace point 2: today this build accepts Docker with a root daemon on a single
  seat and does not check whether a runtime is rootless.
- Whether Podman 5.0 stays the minimum; it is checked at start today.
