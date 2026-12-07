# 0020 — A development instance accepts unsigned packages and never becomes a backend

- Status: accepted
- Date: 2026-12-06
- Updated: 2026-12-07 (open question settled)

## Context

Module authors need to try a package they just built, without signing it. Some of them already
keep their data in a running instance and want to try their module there.

## Decision

1. `up single --development` creates an instance that accepts unsigned packages (`dev-install`)
   and signs in without TLS on `localhost`.
2. A running instance can also be switched to development mode later. The switch is made by the
   person at the machine or by the operator's administrator through the API. There is no way
   back: from then on the instance is a development instance.
3. A development instance cannot be switched to a backend.
4. `dev-install` needs a one-time approval from the person at the machine
   ([0007](0007-approvals-only-from-the-person.md)).

## Alternatives considered

- **Only at the first start:** an author with data in a running instance would have to sign the
  module or set up a second instance just to try it.
- **A switch that can be undone:** an instance that once accepted unsigned code would look like
  any other.

## Consequences

- A development instance is for trying, not for real data. The mode applies to all tenants of
  the instance.
- Planned, not built: the later switch. Today the setting is fixed at the first start.
