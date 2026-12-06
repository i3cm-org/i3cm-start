# 0021 — A drone reaches the kernel through a relay over plain HTTP; `i3cm-start` shares one internal network with the kernel

- Status: proposed
- Date: 2026-12-06

## Context

A single seat has no TLS, and behind a NAT a backend cannot reach its own public name. The
controller must also reach the kernel without the runtime's help.

## Decision

1. Each deployment has a relay in a network shared with the kernel; the drone talks plain HTTP
   to the relay and never leaves the inner network.
2. The kernel and the `i3cm-start` container share the internal network `P-ctl`. The proxy
   connects its own container to it once at each start and nothing else (`networks/connect`
   stays refused for other containers).

## Alternatives considered

- **HTTPS through the egress container:** breaks without TLS or behind NAT.
- **A published port for the controller:** a new exposed surface.

## Consequences

- Traffic between drone and kernel is unencrypted on the host.

## Open questions

- Whether the maintainers accept this deviation from the first design: the shared network and
  plain HTTP between a drone and the kernel on the same host.
