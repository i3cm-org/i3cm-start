# 0005 — Never delete what cannot be recreated

- Status: accepted
- Date: 2026-12-06

## Context

Containers, networks and images can be recreated from the release at any time. Data volumes,
backups and the controller's state (with the database password) cannot. A program that cleans up
on its own will sooner or later delete the one copy of something.

## Decision

1. `i3cm-start` never deletes a data volume or a finished backup, and the proxy refuses to.
2. There is no command that deletes data. Whoever removes an instance does it with the runtime,
   after `status --resources` lists what belongs to it.
3. `i3cm-start` never overwrites what it finds. It continues where it stood, or it halts with a
   named case and the next step.
4. Starting over (`reset-state`) renames the controller's state instead of deleting it, and it
   works only when no data volume exists.
5. An object without the label of the instance is never touched, even if it has the expected
   name.

## Alternatives considered

- **A `down` command with a confirmation:** confirmations are clicked through, by people and by
  agents.

## Consequences

- Removing an instance takes a few runtime commands.
- Old backups and set-aside states accumulate until a person removes them.
- Every unexpected state ends in a halt with a way out, not in a guess.
- **Known limit, a defect to be fixed:** the check for missing data volumes
  (`state.state_without_data`) relies on the recorded stages. If the controller's state file
  `stage.json` is lost while the proxy still holds "ready", this build creates empty data volumes
  instead of halting. The correction is planned. Until then, do not delete or restore files in the
  state volume by hand.
