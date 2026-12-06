# 0022 — The one-line command is a starter that hands over to a lasting container

- Status: proposed
- Date: 2026-12-06

## Context

One command should start an instance, but the container that manages it must be lasting,
hardened and restarted by the runtime.

## Decision

1. The foreground run is a *starter*: it creates the state volume and the lasting container with
   a fixed template (the image it runs as, `--restart always`, read-only, all capabilities
   dropped but two), starts it, drops to user 10001 and reads its output until `ready` or a halt.
   It never runs a changing call afterwards.
2. The long form stays and gives the same container.
3. A newer `i3cm-start` replaces an older one only with `--replace`, run by the person.

## Alternatives considered

- **The foreground run is the instance:** nothing lasts, no autostart.
- **The starter asks first:** a question breaks the one-line start.

## Consequences

- The line leaves something behind; its first output line says what and how to remove it.
- Planned, not built.

## Open questions

- Whether the one line leaves a lasting container behind at all, or stays in the foreground and
  is the container itself.
- Whether `--replace` names the new image by tag or by digest.
- The names used above are not final.
