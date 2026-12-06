# 0018 — Modules and drones are ordered as objects in the kernel, not by a command

- Status: accepted
- Date: 2026-12-06

## Context

Installing something should work the same for a person in the UI, an agent through the API and a
script through the file system, and it must be recorded and checked by rights.

## Decision

1. The catalog of what can be had is a set of objects in the kernel; an order is an object
   ("module X in version Y for tenant Z"), also by moving an entry in the file system view.
2. A hook in the kernel checks the right and the signature. A tenant administrator may order
   modules; only the operator level orders containers.
3. `i3cm-start` listens over an outgoing connection, carries the order out and reports its state
   as an object.
4. There is no `install` command at the machine, except `dev-install` on a development instance.

## Alternatives considered

- **An install command in `i3cm-start`:** a second path with its own rights.

## Consequences

- One path for every caller, with one audit.
- Planned: this build installs the modules of the chosen release and offers `catalog`; ordering
  is not built yet.
