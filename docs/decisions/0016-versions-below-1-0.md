# 0016 — Versions below 1.0 carry no compatibility promise; release tags are never moved

- Status: accepted
- Date: 2026-12-06

## Context

The project moves fast. Interfaces, data formats and module contracts change until 1.0, and
people and agents need to refer to a stable text.

## Decision

1. Below 1.0, interfaces, data formats and contracts may change in any release. Users pin exact
   versions and read the release notes.
2. Releases below 1.0 are cut by the maintainers after review, without a separate approval for
   each one.
3. A release tag is never moved or reused. Documents that must stay stable (the start prompts)
   are addressed by tag.
4. Images are named by digest, never by tag, when they run (README, "Start").

## Alternatives considered

- **A stability promise from 0.x:** it could not be kept.
- **Moving tags:** the text a person verified could change.

## Consequences

- Breaking changes are normal until 1.0 and are visible in the list of releases.
- From 1.0 on, this record is superseded by a compatibility rule.
