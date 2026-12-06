# 0009 — No silent fallback; every stop names the next step

- Status: accepted
- Date: 2026-12-06

## Context

A start that quietly skips a step, takes a default for a value it could not read, or reports
"ok" for something it did not check, looks healthy while it is not. People and agents read the
output of `i3cm-start` to decide what to do next.

## Decision

1. When a prerequisite is missing, the start waits and says so (`waiting <code>`). When a person
   has to decide, it halts (`halted <code>`). It never carries on with a guess.
2. Every `halted` and `waiting` line, and every error of a command, names the next step.
3. Defaults apply only when a value is absent, never when it is unreadable.
4. A point that this build does not check is reported as open, not as `ok`.
5. A command this build does not have answers `command.not_implemented`. It does not do a part of
   the work.
6. Output lines and command answers have fixed forms with stable codes, so programs can read
   them.

## Alternatives considered

- **Log a warning and carry on:** warnings are overlooked, and the next step builds on a state
  that is not there.

## Consequences

- An instance can wait for a long time on a missing image or list. The line says what to do.
- New features first appear as planned commands that refuse visibly.
- **Known exception, a defect to be fixed:** the start switch `--restore <volume>` is accepted
  but not carried out. The start runs as without it and creates an empty instance, without a
  warning. This breaks point 5 and is not a design; until it is fixed, the operator
  documentation warns against the switch.
