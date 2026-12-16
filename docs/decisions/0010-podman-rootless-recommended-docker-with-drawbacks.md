# 0010 — Podman rootless is recommended; Docker rootless or Docker Desktop, with stated drawbacks

- Status: proposed
- Date: 2026-12-06
- Updated: 2026-12-07 (containers without root in every profile; built); 2026-12-16 (root
  only inside the VM of Docker Desktop or of a `podman machine` is accepted)

## Context

The container that holds the runtime socket can do what the runtime's account can do
([0001](0001-one-container-holds-the-runtime-socket.md)). With rootless Podman that account is
the person's own. With Docker the socket usually equals root on the machine, unless Docker runs
rootless, and Docker cannot enforce image signatures in the runtime, so the check rests on
`i3cm-start` alone.

## Decision

1. Podman rootless is the recommended runtime; the instructions and the start prompts lead with
   it.
2. Containers without root, or root only inside a VM, in every profile. The runtime must report
   itself as rootless in the compatible `/info` (`SecurityOptions` lists `name=rootless`), or
   identify itself as Docker Desktop or as a `podman machine` (point 5); otherwise the start
   waits with `runtime.root_socket` and creates nothing. Docker with a root daemon and Podman
   in rootful mode directly on a Linux computer are refused. Docker rootless works, Linux only,
   with one drawback the start names (`notice runtime.no_signature_check`): the runtime enforces
   no image signatures.
3. Minimum versions: Podman 5.0, Docker 25.0 (API 1.44). Both report `name=rootless` in the
   compatible `/info` when they run without root (Podman from 5.0 on). The proxy speaks the fixed API prefix
   `/v1.44/`; below the minimum the start waits with `runtime.too_old`.
4. macOS and Windows work through `podman machine` (on Windows also through Podman Desktop),
   rootless, its default, or through Docker Desktop (point 5). They, and hosts with SELinux,
   stay in the documentation marked "not tested yet" until they are tested on real hardware.
   Tools without a Docker-compatible socket are not supported.
5. Changed on 2026-12-16: Docker Desktop and Podman in rootful mode inside a `podman machine`
   are accepted, because there root holds only inside the VM, not on the person's computer.
   Both start with `notice runtime.root_in_vm`, which says what the VM does not separate: the
   volumes of the instance, every other container in the same VM and every folder shared with
   it. Docker Desktop also says `notice runtime.no_signature_check`. They are recognised by
   what the runtime says about itself, and every value must match exactly:
   - Docker Desktop: `/info` says `OperatingSystem: "Docker Desktop"`, `Name:
     "docker-desktop"` and `OSType: "linux"` (the same on macOS, Windows and Linux, where
     Docker Desktop runs in a VM as well).
   - `podman machine`: `host.distribution` of the libpod info says `distribution: "fedora"` and
     `variant: "podman-machine-os"`; the machine image sets this variant, older images do not.
     The proxy reads this one answer itself; the libpod API stays closed to the controller.

   Every answer that is half, contradictory or unreadable is refused like root on the
   computer, and the line names the field and its value. There is no switch to accept a
   refused runtime: a statement of the person would not be better founded than the runtime's
   answer, and it would let through exactly the one case that stays refused. Other runtimes in
   a VM (Colima, Lima, Rancher Desktop, OrbStack) are not recognised and start only without
   root. The check protects the computer from a mistake, not from a runtime that lies.

## Alternatives considered

- **Podman only:** excludes many laptops.
- **Docker only:** the common case would hand root to the container.
- **Docker with a root daemon on a single seat:** the earlier state; the socket equals root on
  the machine, which the rule "containers without root" excludes.
- **Reading whether rootless from the libpod info of Podman:** that branch is closed by the
  proxy; the compatible `/info` serves Podman and Docker alike. Only the distribution of a
  Podman in rootful mode is read there, by the proxy itself.
- **One rule without an exception for a VM (until 2026-12-16):** refused Docker Desktop
  entirely, so that whoever had only Docker Desktop on macOS or Windows needed Podman beside
  it.
- **A switch of the person ("this is a VM"):** would let through root on the computer.

## Consequences

- People on Docker have to verify the image themselves (README, "Check before you run").
- The recommendation is easy to state and to test.
- The minimum versions follow from creating the kernel with several networks at once.

## Open questions

- Docker Desktop and `podman machine` in rootful mode are recognised from public output of
  `docker info` and `podman info`, not yet on real hardware; Docker Desktop with Hyper-V has no
  recorded output. Which first machine image of `podman machine` sets the variant is not
  checked.
- Under Podman in rootful mode in a VM, the UID blocks of deployments would count in the UIDs
  of the VM; until a test shows what holds there, only the base set gets a block.
- Whether Podman 5.0 stays the minimum; it is checked at start today.
- A user of its own and a start through systemd are recommended, with a warning, not
  required.
