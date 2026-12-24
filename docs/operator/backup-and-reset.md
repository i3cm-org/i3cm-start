# Backup, reset and trust reset

## `backup`

```sh
podman exec i3cm-start i3cm-start backup
```

`backup` writes the whole instance into a new volume `P-backup-<UTC time>`, for example
`i3cm-backup-20261206T101500Z`. Nothing is stopped while it runs.

1. A dump of the database (`pg_dump -Fc`) as `db.dump`, then the files (`blobs.tar`), then the
   modules (`modules.tar`). Each step runs in a `db-cli` one-shot.
2. Read back: `pg_restore --list` and the checksums of the three files.
3. `manifest.json` with `complete: true`. With this file the proxy closes the volume for good.

`manifest.json` names the instance, the time, the profile, the version of `i3cm-start`, the
chosen release with its `serial`, the kernel version and digest, the database digest and its
major version (`postgresMajor`), and the files with their SHA-256. A volume without
`complete: true` is never read.

| Result | Exit |
|---|---|
| done; the answer names the volume and the checksums | 0 |
| the run failed; the half-written volume is deleted at once | 1 `backup.failed` |
| a backup with this name exists, or a closed one is later than the clock (two runs in one second, a clock set back) | 5 `backup.exists`; nothing changed |
| a backup of an earlier run is still open and must be cleaned up first | 3 `backup.cleanup_pending` |

- **Ending the `exec` does not abort the backup.** The controller finishes it. Only after a
  crash does the next start find the open backup and delete its volume (it has no `complete`).
- **Free space** is not checked in this build (`notice backup.space_unchecked`); make sure the
  volume fits.
- **Not included:** the state volume of `i3cm-start`, tokens, and the volumes of deployments.
- **Not encrypted.** A backup is as sensitive as the database. Encrypt it when you copy it off the
  machine.
- **A closed backup is never opened again.** The proxy refuses to delete it, to write into it, or
  to mount it writable. There is no automatic retention: remove old backups yourself with your
  runtime, after `status --resources`.
- **Restoring** (`restore <volume> --confirm`, `up --restore <volume>`) is *planned*. Until it is
  built, a start with `--restore` halts with `start.restore_unavailable`: PID 1 starts neither the
  proxy nor the controller and creates nothing. Start without the switch to get an empty
  instance.

## `reset-state`

`reset-state --confirm` sets the controller's state aside and lets the start begin again. It
never touches data, and it works only where there is no data to lose:

| Allowed when | Typical cause |
|---|---|
| halted with `state.state_without_data` | the data volumes were removed, the state remains |
| halted with `state.ready_without_data` or `state.ready_mismatch` | the data are gone for good, or the state volume is from two states; only without data volumes and containers |
| halted with `state.reset_incomplete` | an earlier `reset-state` stopped halfway; this finishes it |
| waiting with `release.withdrawn` or `release.gone`, before the instance was ready | the release of a first start is no longer offered |
| waiting with `reset.finishing` | the state was set aside, the reset is not ended yet |

In any other state it ends with exit 3 `reset.not_applicable`. If a data volume (`P_pgdata`,
`P_modules`, `P_data`) exists, the proxy refuses on its own: exit 3 `reset.data_present`. If any
container with the label of the instance still exists (the base set, the entrance, deployments,
relays, one-shot containers), it refuses as well: exit 3 `reset.containers_present`, the message
names them, nothing is changed. So first remove the containers and data volumes the line names;
removing them discards their content, whatever it is.

What happens:

1. The command takes `/run/i3cm/reset.lock`; a second `reset-state` at the same time gets exit 5
   `reset.busy`. The controller stops its passes and rests under an id for this reset.
2. The proxy checks itself that no data volume and no container of the instance is left,
   records its state (`ready`, persons, host, release choice and previous choice), sets "before
   ready", empties persons, host and the release choice, and opens the reset window. The serial of
   the choice stays as a lower bound (`serialFloor`): the new start chooses freely by the rule
   for its own version, but never a release with a lower serial. In the window the proxy takes no
   changing call of the controller except short `stop` calls.
3. The command renames `ctl/` to `ctl.discarded-<UTC time>-<id>/`, as user 0.
4. The controller ends. PID 1 creates a new `ctl/` and starts it again; it waits with
   `waiting reset.finishing`.
5. The proxy checks data volumes and containers once more and closes the window. The
   controller begins again at stage 0.

Lists of your own and the versions of all lists stay with the proxy. The set-aside directory
contains secrets (the database password, tokens, invitation links). Remove it yourself when you
no longer need it. Nothing in the container may do it (user 0 has no right to look into a folder
of the controller there), so do it from the host. With Podman rootless:

```sh
podman unshare sh -c 'rm -r "$1"/ctl.discarded-<time>-<id>' sh \
  "$(podman volume inspect --format '{{.Mountpoint}}' i3cm-start-state)"
```

`ctl.unused-<time>-<id>`, which `--abort` may leave behind, goes the same way. With `--instance
<name>` the volume is `i3cm-start-<name>-state`, if you kept to the documented names. With another
runtime, mount the volume `i3cm-start-state` into a container of your own that runs as
root and remove the folder there.

If the command is interrupted, run it again: it continues the same reset with the same id.

**The command may wait up to 10 minutes and 30 s.** The proxy lets step 2 (and the end of the
window, or of an abort) wait at most 30 s for calls of the controller that are still under way.
If they take longer, the proxy turns new changing calls away (`409 reset.busy`), and the command
tries again by itself, with one line per minute, until the calls under way are done. It begins
new tries for up to 10 minutes; each try waits up to 30 s. Before each try it renews the rest of
the controller, so the controller does not begin its passes again meanwhile. After 10 minutes
the command ends with exit 5 `reset.busy`, takes the rest of the controller back and nothing
changes; run it again. The longest call that can hold this up is a `stop` with its grace of up to
600 s. If you interrupt the command while it waits, the proxy keeps turning changing calls of the
controller away until its 10 minutes are over (the controller tries again in its next pass;
reading, `status` and the running containers are not affected). Commands that need an approval
of the proxy (`invite`, `dev-install`, `add-cert`, `confirm-cert`, `remove-cert`,
`trust-reset`) end meanwhile with exit 5 `reset.busy`; run `reset-state` again, or wait. The
same holds when the command ends because it could not renew the rest of the controller. A second `reset-state` while the
first one runs ends at once with exit 5, without trying again. If the controller does not end after the rename, the command ends
with exit 1 `reset.controller_alive`; run it again or restart the container.

### `reset-state --abort`

`--abort` undoes a begun reset as long as the proxy still holds it. It needs no `--confirm` and
touches no data. It works even when data volumes have appeared meanwhile, and then it is the only
way out.

- The proxy restores `ready`, persons, host, the release choice and the previous choice from its
  own record, and closes the window. The lower bound of the serial stays; it never falls.
- A set-aside `ctl.discarded-…-<id>/` is moved back to `ctl/`. A newer `ctl/` created meanwhile
  is moved to `ctl.unused-…/`, and the restored `ctl/` gets a note about it in
  `host-actions.jsonl`.
- The controller ends only if it rests, halts or waits. If it is running normally, the answer
  says so (`lifted: false`) and the command ends with exit 3.

## `trust-reset`

```sh
podman exec i3cm-start i3cm-start trust-reset --list <name> --confirm
```

The proxy remembers, for each list, the highest version of `targets` it accepted, and never goes
back. If a list was rebuilt and now offers a lower version, every update is refused with
`trust.stale`. `trust-reset` is the only way out: the proxy forgets the version of this one list
(`org` for the list of i3cm-org, otherwise the short name of a list of your own).

- After it, the proxy accepts any valid version of that list that has not expired, even an older
  one. That is why it needs `--confirm`.
- The chain of roots and the highest time seen stay. A version signed under an older root, or an
  expired one, is still refused.
- `ready`, persons and everything else stay; it works on a running instance with data.
- For `org` an older version can undo withdrawals until the next fetch brings the newest one.
- Twice: 0.
