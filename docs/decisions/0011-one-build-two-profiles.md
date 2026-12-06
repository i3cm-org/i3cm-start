# 0011 — One build, two profiles: single seat and backend

- Status: proposed
- Date: 2026-12-06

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

## Alternatives considered

- **Two separate builds:** twice the work to build, review and secure.
- **One profile with switches for everything:** too many combinations that nobody tests.

## Consequences

- What runs is the same in both profiles, except where an open question below is decided
  otherwise.
- Built today: `single` with `--development`. `backend` is planned.

## Open questions

- Whether the web entrance runs in every instance, or only where TLS ends in the instance.
- Whether a backend may require more of the host than a single seat (for example only Podman
  rootless, or rootless Docker with a notice).
- The final name of the single-seat profile: `single` (as the command says) or `solo` (as the
  stored state says), and whether one is an alias of the other.
