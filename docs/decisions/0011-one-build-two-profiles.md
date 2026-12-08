# 0011 — One build, two profiles: single seat and backend

- Status: proposed
- Date: 2026-12-06
- Updated: 2026-12-07 (open questions partly settled)

## Context

A single person on a laptop and a team on a server need the same system. Two products would
double what must be built, reviewed and kept secure.

## Decision

1. One program and one set of stages; the profile is configuration. `single`: reachable on
   `127.0.0.1` only, without TLS. `backend`: reachable from the network, with TLS.
2. In both profiles the person who starts the instance is its operator.
3. `--development` exists for `single` only: sign-in without TLS, unsigned packages; such an
   instance never becomes a backend ([0020](0020-development-instance.md)).
4. A single seat is bound by the port binding; other programs on the same machine can reach it.
5. The web entrance (reverse proxy) runs in every instance. The profiles differ only in its
   configuration: on a single seat without TLS and bound to `127.0.0.1`, in a backend reachable
   from the network with TLS.
6. The single-seat profile is called `single`, everywhere, also in the stored state, without an
   alias.

## Alternatives considered

- **Two separate builds:** twice the work to build, review and secure.
- **One profile with switches for everything:** too many combinations that nobody tests.

## Consequences

- What runs is the same in both profiles.
- Built today: `single` with `--development`. `backend` is planned.
- Planned, not built: the entrance on a single seat. Today the entrance exists only in a
  backend, and on a single seat the UI container publishes the port itself.
- One name: `single` in the command, the messages and the stored state, without an alias. A
  state written by an earlier build with `solo` is read strictly and halts (`state.invalid`);
  there is no migration, since no instance of the first build stage is carried over.

## Open questions

- Working assumption, open: the host has to meet one floor in both profiles, not a stricter one
  for a backend. Decided and built in that floor: containers without root, in both profiles
  (rootless Podman or rootless Docker; a runtime with root waits with `runtime.root_socket`).
  Open: Docker Desktop, refused as a working assumption. A user of its own and a start through
  systemd are recommended, not required. See
  [0010](0010-podman-rootless-recommended-docker-with-drawbacks.md).
