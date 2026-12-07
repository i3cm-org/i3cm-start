# 0023 — The list of i3cm-org is signed with python-tuf, in the workflows of the list

- Status: proposed
- Date: 2026-12-07

## Context

`i3cm-start` verifies the signed list with its own code
([0019](0019-own-checks-of-list-and-signatures.md)). Signatures are made over canonical JSON,
so the signing side and the verifying side must agree byte for byte, and the client must be
tested against a tool it did not write. The private keys of the list may never leave the CI.

## Decision

1. The workflows of the list's repository (`tuf-root`, `tuf-publish`, `tuf-timestamp`) sign with
   one small tool built on python-tuf and securesystemslib. The libraries are pinned by version
   and hash; the actions by commit.
2. The tool reads the private keys only from the environment of the workflow and refuses a key
   whose public key is not named in the list's configuration. The root is signed in a job that
   holds only the root keys; the other three roles are signed in another job.
3. Before the first release of `i3cm-start`, and again after every change of a signing workflow,
   of the tool or of its configuration, the client is tested against a list made by exactly this
   tool with throwaway keys (X8). The release fails while the recorded SHA-256 differ from those
   on `main` of the list.
4. Canonical JSON is tested against the output of securesystemslib, and the client against a
   repository made with python-tuf directly.

## Alternatives considered

- **A signing tool of our own in Rust:** the same code would sign and verify; a shared mistake
  would go unnoticed.
- **`go-tuf` or `tough` as signing tools:** fine as well; python-tuf is the reference
  implementation, and its library also serves to make the test vectors.

## Consequences

- The workflows check entries with rules written again in Python; the proxy's own check
  (`trustcheck`) does not run there yet. The two are kept in step by a test vector
  (`trust-vectors/entries.json`, made with the tool): every set of entries the tool accepts must
  be taken by the proxy's reader, and the cases both must refuse are refused by both. Where the
  tool is stricter, the vector names it.
- A new version of python-tuf is a change of a signing workflow and needs a new X8.

## Open questions

- Whether `trustcheck` itself should check a new state in the workflow before it is signed.
- Whether the root key should leave the CI for a key held offline.
