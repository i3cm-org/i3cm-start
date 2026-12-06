# 0007 — Approvals come only from the person at the machine

- Status: accepted
- Date: 2026-12-06

## Context

Some steps widen what the proxy allows: an invitation for another account, an unsigned package on
a development instance, a list of one's own, a reset. If the controller could ask for them, a
taken-over controller could invite itself into a tenant or install its own package.

## Decision

1. These steps go through a second socket of the proxy (`proxy-admin.sock`) that only user 0
   reaches. That is the exec side of a command a person runs with `<runtime> exec`.
2. The exec side sends the values from the person's call, never values the controller names. If
   the controller's answer names other values, the command stops (exit 7 `admin.mismatch`).
3. The proxy checks every precondition it can see itself (data volumes, the pair, prefixes against
   all lists).
4. One-time approvals have an id, expire after 10 minutes, at most 8 are open per kind, and they
   are struck before the call that uses them reaches the runtime. A failed command revokes its
   approval.
5. Before each changing step the controller checks the proxy's state instead of assuming it.

## Alternatives considered

- **Approvals in the kernel's UI:** the kernel is reached through the controller.
- **A token for the controller with more rights:** a token can be taken along with the
  controller.

## Consequences

- Inviting another account, trusting a list and installing a local package need a person with
  access to the runtime.
- Agents with a terminal on the machine are such a person. The start prompts forbid them these
  commands.
- Where the exec side only asks the controller (that it rests, or that it has ended), a
  taken-over controller can answer falsely. The command then reports a success that did not
  happen; the proxy's own checks still hold, so nothing is gained at the proxy. A later version
  lets PID 1 end the controller itself.
