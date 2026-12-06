# 0004 — The proxy's choice of the release is the only source

- Status: accepted
- Date: 2026-12-06

## Context

The controller renders containers from a release: images per role, kernel features, packages.
The list changes over time; a release can get a higher serial, be withdrawn, or disappear. If
the controller rendered from whatever the list says today, a restart could silently move a
running instance to new images. If it rendered from its own memory, a taken-over controller
could choose images the proxy never agreed to.

## Decision

1. The proxy holds the chosen release and the previous one, each with set, serial, features, the
   image per role and the version per role.
2. The controller always reads the choice back from the proxy and renders only from it. It never
   uses its own memory of the choice.
3. Images of the choice and of the previous choice stay valid on their own, even when the list
   withdraws them or expires.
4. Before ready, the start asks for the release that matches the version of `i3cm-start`. Once
   something exists, it asks only for the existing choice. After ready, any other choice needs an
   approval from the person at the machine (part of `upgrade`, planned).
5. A newer release is reported (`notice release.newer`), never applied on its own.

## Open questions

- Point 4 applies to every role, also to a higher serial of the same set. Whether images of the
  entrance, the UI or drones may follow a corrected release of the same set without the person's
  approval (only kernel and database needing it), or whether a set should be unchangeable once
  published, is not settled. Until `upgrade` exists, no correction reaches a ready instance.

## Alternatives considered

- **Always the newest release of the list:** an instance would change under its users at any
  restart.
- **The choice in the controller's state:** the controller is the part the proxy protects
  against.

## Consequences

- A restart never changes what runs.
- A release that disappears from the list does not take running instances down with it.
- Moving to a new release is a deliberate act by a person, with a backup before it.
