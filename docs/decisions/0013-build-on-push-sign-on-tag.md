# 0013 — Pushes build without secrets; the tag signs and publishes on GitHub

- Status: accepted
- Date: 2026-12-06

## Context

Agents commit every step and need fast feedback; building Rust on every push on shared hosted
runners is slow. Signing keys must never sit where a pull request can reach them.

## Decision

1. Every push is built, tested and linted (format, clippy, tests).
2. Pushes to non-public repositories run on a self-hosted runner that holds no secrets. Public
   repositories, including this one, run on GitHub-hosted runners, because a foreign pull request
   must never run on the self-hosted machine.
3. A tag starts one short job on a GitHub-hosted runner that holds the signing keys and signs and
   publishes the image, the packages and the signed list.
4. Shared workflows live in one repository of the organization.

## Alternatives considered

- **Build and sign on one runner:** the keys would be exposed to every push.
- **Hosted runners only:** slow feedback for every step.

## Consequences

- Signing is reproducible from the tag and independent of any person's machine.
- A build on the self-hosted runner proves nothing about the signed artifact; only the tag job
  does.
- Container tests need a container runtime, which that runner does not offer today.
