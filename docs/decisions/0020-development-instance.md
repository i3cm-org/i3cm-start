# 0020 — A development instance accepts unsigned packages and never becomes a backend

- Status: proposed
- Date: 2026-12-06

## Context

Module authors need to try a package they just built, without signing it.

## Decision

1. `up single --development` creates an instance that accepts unsigned packages (`dev-install`)
   and signs in without TLS on `localhost`.
2. The setting is fixed at the first start, and such an instance cannot be switched to a backend.
3. `dev-install` needs a one-time approval from the person at the machine
   ([0007](0007-approvals-only-from-the-person.md)).

## Alternatives considered

- **A switch on a running instance:** a production instance could be made to accept anything.

## Consequences

- A development instance is for trying, not for real data.

## Open questions

- Whether a person may switch an instance to development mode later (never back).
