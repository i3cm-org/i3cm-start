# 0019 — The checks of the signed list and of image signatures are our own code

- Status: proposed
- Date: 2026-12-06
- Updated: 2026-12-07

## Context

The proxy and the controller must verify the same documents, and the proxy runs next to the
socket. General-purpose TUF and sigstore libraries pull in an asynchronous runtime and much code,
and sigstore's keyless parts are not used ([0012](0012-images-signed-with-a-fixed-key.md)).

## Decision

1. One implementation of the TUF workflow and of the cosign check with a fixed key, on small
   primitives (`ed25519-dalek`, `p256`, SHA-256), in the crates `trustcheck`, `tuf` and `cosign`.
2. The proxy uses the offline part only.
3. Tests use known-answer vectors from independent tools (RFC 8032, Wycheproof, OpenSSL, the real
   cosign tool, securesystemslib, python-tuf, and the signing tool of the list:
   [0023](0023-the-list-is-signed-with-python-tuf.md)).

## Alternatives considered

- **`tough` and `sigstore`:** more code at the socket, and two code bases to review.

## Consequences

- One review covers both sides, but a defect would hit both.
- Revisit when the libraries fit the proxy's constraints.

## Open questions

- Confirmation of this choice by the maintainers.
