# 0006 — Backups are one-way: a closed backup is never opened again

- Status: accepted
- Date: 2026-12-06

## Context

A backup is only worth something if nothing can change it later. The controller writes the
backup, so a taken-over controller must not be able to rewrite or delete an old one. A failed run
must not leave a half volume that looks like a backup.

## Decision

1. Each backup is a new volume `P-backup-<UTC time>`. The proxy creates it only if the runtime
   does not know the name, the name is later than every backup it has closed, and no other backup
   is open.
2. The proxy keeps the name of the one open backup. Only that volume may be deleted (after a
   failed run) or mounted writable.
3. Writing `manifest.json` with `complete: true` closes the backup, exactly once. From then on the
   proxy refuses to write into it, to mount it writable, or to delete it.
4. A volume without `complete` is never read.

## Alternatives considered

- **Backups as files on the host:** would need a bind mount, which the proxy never allows.
- **Trust the controller to leave old backups alone:** it is the side the proxy protects against.

## Consequences

- An old backup survives a takeover of the controller.
- If the host clock is set back, `backup` refuses until the clock has passed the last closed
  backup.
- Old backups are removed only by a person, with the runtime.
