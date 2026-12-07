# 0012 — Images are signed with a fixed key, without a transparency log

- Status: proposed
- Date: 2026-12-06
- Updated: 2026-12-07 (open questions partly settled)

## Context

An image runs with the reach of the runtime's account, so it must be checked before it runs.
Keyless signing (short-lived certificates tied to an identity, entries in a public log) needs
online services at verification time; a start from nothing should need only anonymous reads.

## Decision

1. Images are signed with cosign using a long-lived key pair and no log entry. The public key is
   published in this repository (`cosign.pub`, checksum in the README) and named in the signed
   list.
2. The keys of the signed list (TUF) and of the images are separate. The signed list has one key
   per role: root, targets, snapshot and timestamp. The private halves of all of them, the root
   key included, exist only as secrets of the CI, kept apart from the image key; there is no
   root key outside the CI. The image key is used only by the tag job on a GitHub-hosted runner
   ([0013](0013-build-on-push-sign-on-tag.md)).
3. The instructions verify with `--insecure-ignore-tlog=true` and say plainly that the key alone
   protects.

## Alternatives considered

- **Keyless signing:** an online dependency and trust in the identity provider.
- **A transparency log:** stronger against stolen keys; it may come later
  ([0003](0003-signed-list-after-tuf.md)).
- **A root key kept offline, outside the CI:** better against a compromised CI, but a second
  place to keep safe and a manual step for every new root.

## Consequences

- There is no public log that would show a signature made with a stolen key, and a lost key is
  replaced only by a new release with a new key.
- Everything depends on keeping the private keys in the CI.

## Open questions

- The lifetimes of the roles of the signed list.
