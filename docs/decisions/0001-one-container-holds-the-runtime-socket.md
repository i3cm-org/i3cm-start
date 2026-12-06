# 0001 — One container holds the runtime socket, and it starts everything else

- Status: accepted
- Date: 2026-12-06

## Context

An i3cm instance is several containers: database, kernel, UI, short-lived helpers, and later
drones with their tools. Someone has to create them, start them in order, restart them and keep
them in the form the release requires. Whoever can create containers through the runtime socket
can do anything the runtime's account can do. People should be able to start an instance with
one command, on a laptop as on a server, with Podman or Docker.

## Decision

1. Exactly one container, `i3cm-start`, gets the runtime socket. It creates and keeps all other
   containers of its instance; no other container ever sees the socket.
2. Inside it, three processes with separate rights:
   - PID 1 supervises and never talks to the runtime;
   - the socket proxy (`proxyd`, user 0 without capabilities) alone opens the socket;
   - the controller (`controld`, user 10001) decides what should run and can only ask the proxy.
3. The image is `FROM scratch` with one static binary and the trust anchors. The container runs
   read-only with all capabilities dropped except the two needed to switch users.
4. One `i3cm-start` manages exactly one instance; several instances on one runtime are separated
   by their name and the labels of their objects.

## Alternatives considered

- **Compose files:** a person or an agent would edit them, the containers would drift from the
  release, and nothing would check what is mounted.
- **A program on the host:** different on every system, and it would need rights on the host
  that a container does not.
- **Proxy and controller as two containers:** two images to keep in step and a network or volume
  between them; the separation by users inside one container gives the same split with less to
  get wrong.

## Consequences

- One command starts an instance, and the instance repairs itself after restarts.
- The proxy is the part that must be right. It is small, has no network access, and is tested on
  its own.
- The container is as powerful as the runtime's account. That is why the image must be checked
  before it runs, and why Podman rootless is recommended.
