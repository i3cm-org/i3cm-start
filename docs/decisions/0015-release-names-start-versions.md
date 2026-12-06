# 0015 — A release names the versions of `i3cm-start` that may choose it

- Status: accepted
- Date: 2026-12-06

## Context

The release says which images run; the program that renders and checks them is `i3cm-start`. An
old program must not apply a release it cannot render, and a new release must not be taken up by
programs that predate its needs.

## Decision

1. Each release carries `start.min` and `start.max`, both inclusive, compared by SemVer
   precedence (pre-releases included). Both must be valid versions with `min` ≤ `max`; otherwise
   the list is refused.
2. A start chooses, among releases that are not withdrawn and admit its own version, the one with
   the highest `serial`. Controller and proxy use the same function and the same reading of
   versions.
3. No matching release: the start waits with `start.no_release`.
4. The image of `i3cm-start` itself is in the list with the role `start` and in no release.

## Alternatives considered

- **Always the newest release:** an old program could apply what it does not understand.
- **A range in the program:** needs a new program for every release.

## Consequences

- Publishers must check that the range admits a published `i3cm-start`.
- An instance is never moved by a release that does not name its program
  ([0004](0004-the-proxy-holds-the-choice-of-the-release.md)).
