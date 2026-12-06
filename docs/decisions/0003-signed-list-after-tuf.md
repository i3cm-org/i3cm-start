# 0003 — Only what a signed list names, verified after TUF

- Status: accepted
- Date: 2026-12-06

## Context

`i3cm-start` pulls images and module packages from the internet and runs them with the rights
of the instance. A tag can be moved, a registry can be compromised, and an attacker can serve an
old but valid version with known flaws. The list must survive a lost key, and it must not need
an online service of its own.

## Decision

1. Everything `i3cm-start` fetches is named in a signed list: images by digest, packages by URL,
   SHA-256 and length, releases as a set of those.
2. The list is a TUF repository (consistent snapshots, root chain, timestamp, snapshot, targets,
   delegations). The client protects against rollback and freeze. The root of the list of
   i3cm-org is built into the image.
3. The controller runs the client, and the proxy verifies the same documents again with the same
   crate (`trustcheck`) before it takes over anything they name.
4. Image signatures made with a fixed key (cosign without a transparency log) are verified where
   the list names a key; module packages carry signatures the kernel checks.
5. Operators can trust lists of their own, limited to their own registry and module prefixes,
   in two steps: note, then confirm at a terminal.

## Alternatives considered

- **Tags and the registry's word:** a tag says nothing about who made the image.
- **Signatures on images only:** they do not tell which versions belong together or which are
  withdrawn.
- **A transparency log:** stronger against stolen keys, but an online dependency for a start from
  nothing. It may come later.

## Consequences

- A start from nothing needs only public, anonymous reads.
- Withdrawing an image or a release is a change to the list, and every instance sees it.
- A list that was rebuilt with lower versions is refused until the operator runs `trust-reset`
  for it.
- The proxy checks delegated roles one level deep and does not track the version of a delegated
  role; the list of i3cm-org uses no delegation today, and version tracking is needed before the
  first one is introduced.
- Controller and proxy share one implementation of the checks (`trustcheck`, `cosign`) instead of
  general-purpose libraries ([0019](0019-own-checks-of-list-and-signatures.md)). A defect there
  would affect both; known-answer vectors from independent tools are part of the tests.
