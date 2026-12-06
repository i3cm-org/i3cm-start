# 0017 — Start prompts for agents live in this repository and are addressed by release tag

- Status: accepted
- Date: 2026-12-06

## Context

Many people start with an agent. A prompt is an instruction an agent carries out with the
person's rights, so it must be stable, reviewable and safe by default.

## Decision

1. Seven prompts (workshop, start, dock an agent, chaos to wiki, import a wiki, wiki to
   application, develop a module) are files in `prompts/` of this repository; the README is
   their index.
2. They are addressed by an address with a release tag, never `main`.
3. They ask their questions at the start in one message, ask again only before a step that
   changes something, keep secrets in files, take approvals only from the person, and stop
   instead of improvising.
4. Prompt 2 starts the image by digest, checks the signature and compares the key with a second
   source.

## Alternatives considered

- **Instructions only in prose:** agents improvise.
- **One long prompt:** too much to review.

## Consequences

- An agent with a terminal counts as the person at the machine and is bound by the rules of the
  prompt ([0007](0007-approvals-only-from-the-person.md)).
- Prompts change only with a release.
