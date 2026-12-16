# 0010 — Podman rootless is recommended; Docker only rootless, with stated drawbacks

- Status: proposed
- Date: 2026-12-06
- Updated: 2026-12-07 (containers without root in every profile; built; Docker Desktop still open)

## Context

The container that holds the runtime socket can do what the runtime's account can do
([0001](0001-one-container-holds-the-runtime-socket.md)). With rootless Podman that account is
the person's own. With Docker the socket usually equals root on the machine, unless Docker runs
rootless, and Docker cannot enforce image signatures in the runtime, so the check rests on
`i3cm-start` alone.

## Decision

1. Podman rootless is the recommended runtime; the instructions and the start prompts lead with
   it.
2. Containers without root, in every profile. The runtime must report itself as rootless in
   the compatible `/info` (`SecurityOptions` lists `name=rootless`); otherwise the start waits
   with `runtime.root_socket` and creates nothing. Docker with a root daemon and Podman in
   rootful mode are refused, on the machine and in a VM. Docker rootless works, Linux only,
   with one drawback the start names (`notice runtime.no_signature_check`): the runtime enforces
   no image signatures.
3. Minimum versions: Podman 5.0, Docker 25.0 (API 1.44). Both report `name=rootless` in the
   compatible `/info` when they run without root (Podman from 5.0 on). The proxy speaks the fixed API prefix
   `/v1.44/`; below the minimum the start waits with `runtime.too_old`.
4. macOS and Windows work through `podman machine` (on Windows also through Podman Desktop),
   rootless, its default. They, and hosts with SELinux, stay in the documentation marked "not
   tested yet" until they are tested on real hardware. Tools without a Docker-compatible socket
   are not supported.
5. Working assumption, open: Docker Desktop is refused like any Docker with a root daemon. Its
   daemon is root only inside its VM, but that VM holds the volumes of the instance and every
   other container of the person; the VM separates from the computer, not from these data.
   One rule is one check: an exception would rest on what the runtime says about itself. The
   price: Docker Desktop drops out entirely. Whoever has only Docker Desktop on macOS or Windows
   needs `podman machine` beside it, not tested yet; on Windows the way is Podman Desktop or
   `podman machine` until a distribution of its own exists (*planned*). The other reading,
   still open: Docker Desktop as a named exception that starts with a notice.

## Alternatives considered

- **Podman only:** excludes many laptops.
- **Docker only:** the common case would hand root to the container.
- **Docker with a root daemon on a single seat:** the earlier state; the socket equals root on
  the machine, which the rule "containers without root" excludes.
- **Reading whether rootless from the libpod info of Podman:** that branch is closed by the
  proxy; the compatible `/info` serves Podman and Docker alike.

## Consequences

- People on Docker have to verify the image themselves (README, "Check before you run").
- The recommendation is easy to state and to test.
- The minimum versions follow from creating the kernel with several networks at once.

## Open questions

- Docker Desktop: refused (point 5) or a named exception with a notice.
- Whether Podman 5.0 stays the minimum; it is checked at start today.
- A user of its own and a start through systemd are recommended, with a warning, not
  required.
