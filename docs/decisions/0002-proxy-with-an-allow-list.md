# 0002 — The socket proxy lets through only what an allow list names

- Status: accepted
- Date: 2026-12-06

## Context

The controller fetches lists from the internet, talks to the kernel and parses their answers.
Code like that can be taken over. If it held the runtime socket, a takeover would mean full
control of the host account: bind mounts of the home directory, privileged containers, the
socket itself mounted into another container.

## Decision

1. The proxy accepts only the endpoints, query keys, headers and body fields that are listed. All
   else is refused, including calls the runtime would consider harmless.
2. Every container has a role, and every role has a fixed template: user, capabilities,
   read-only root file system, security options, mounts, networks, ports, environment, log
   driver, ulimits, user namespace. A create must match the template exactly.
3. Only objects with the label of the own instance are shown or changed. List calls get the label
   filter of the proxy, whatever filter the caller sent.
4. Images only by digest and only from a trusted list, with a role the list allows.
5. Never: a bind mount from the host, the runtime socket in a container, `networks/connect`,
   reading archives out of containers, deleting data volumes or finished backups, `force` on
   delete.
6. The proxy depends on no async runtime and no TLS library and has no network access. Its rules
   live in their own crate (`policy`) with tests per role and per rule.

## Alternatives considered

- **A deny list of dangerous options:** the runtime API is large and grows; whatever the list
  forgets would be allowed.
- **Rely on rootless runtimes alone:** rootless limits the damage to one account, but that
  account still holds the user's data.

## Consequences

- A taken-over controller can stop the instance, but it cannot reach the host or data of other
  instances, and it cannot make the proxy trust new images.
- The limit is the own instance: a taken-over controller holds the database password, the start
  tokens and the `kernel-cli` helper, so it can read and change the data of its own instance.
- Every new need of the instance (a new role, a new endpoint) is a change to `policy` with its
  tests, not a configuration switch.
