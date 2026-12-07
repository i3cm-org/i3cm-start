# 0022 — The one-line command is a starter that hands over to a lasting container

- Status: accepted
- Date: 2026-12-06
- Updated: 2026-12-07 (open questions settled)

## Context

One command should start an instance, but the container that manages it must be lasting,
hardened and restarted by the runtime.

## Decision

1. The foreground run is a *starter*: it creates the state volume and the lasting container with
   a fixed template (the image it runs as, `--restart always`, read-only, all capabilities
   dropped but two), starts it, drops to user 10001 and reads its output until `ready` or a halt.
   It never runs a changing call afterwards.
2. The line leaves the lasting container behind, with autostart: the person starts only
   `i3cm-start`, and `i3cm-start` fetches and keeps everything else. The first output line of
   the starter says what stays behind and how to remove it.
3. Until the hand-over the starter talks to the runtime socket directly, but only with a fixed
   list of calls (`launch`); anything else is refused before it reaches the socket.
4. The starter asks no question: it carries out the whole order or refuses it.
5. The long form stays and gives the same container.
6. The first start names the image by its version tag, as the one line does. A newer
   `i3cm-start` replaces an older one only with `--replace`, run by the person at the machine,
   and that command names the new image by digest (`@sha256:…`). In both cases the started
   image is still compared with the digests of the signed list.

## Alternatives considered

- **The foreground run is the instance:** nothing lasts, no autostart, and a line run with
  `--rm` would take the instance with it.
- **The starter asks first:** a question breaks the one-line start.
- **The starter talks to the socket without a list:** before the hand-over it would hold the
  full reach of the runtime.
- **`--replace` by tag:** what replaces a running instance would depend on what a tag points
  to at that moment.

## Consequences

- The line leaves something behind, and says so.
- Planned, not built: the template of the lasting container and the list `launch` exist in the
  code, but the starter itself is not wired yet. Today the person creates the lasting container
  with the long form, and `--replace` on it halts with `call.invalid`.
