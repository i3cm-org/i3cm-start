# Halts and waits, and the way out

`i3cm-start` never overwrites or deletes what it finds. When something does not fit, it does
one of two things:

- **`halted <code>`**: a named case that a person has to decide. The controller starts no
  further pass and keeps answering commands. Commands end with exit 4 and the code, except
  `status --json`, `help`, `version` and the commands the case names as its way out.
- **`waiting <code>`**: a prerequisite is missing. The controller tries again every minute and
  goes on by itself once it is there. Commands that need it end with exit 3.

The line names the next step. `status` shows the case with its detail.

## Named cases (exit 4)

| Code | What was found | Way out |
|---|---|---|
| `state.bad_permissions` | an owner or mode in the state volume or below `/run/i3cm/` is not as required, or a file cannot be written | restore owner and mode as listed in [../architecture.md](../architecture.md#sockets-and-directories); `i3cm-start` never changes permissions it finds |
| `state.foreign_container` | a name the instance uses is taken by an object without the label of this instance (or, for the `i3cm-start` container and its volume, without `i3cm.start=<instance>`) | remove or rename the foreign object with your runtime, or add the label to your own `i3cm-start` container; nothing is touched |
| `state.second_controller` | the lock of the controller is held by another one | end the other one |
| `state.unknown_format` | a state file carries a `format` this build does not know | use the image that wrote it |
| `state.data_without_state` | the data volume `P_pgdata` exists, but the controller's state (`start.yaml`, or the database password) is missing | restore the state volume; or start beside it with `--instance <other name>`. Taking over existing data (`adopt`) is *planned* |
| `state.state_without_data` | the start had reached the database stage, but all data volumes are missing | `reset-state --confirm` (begin again without data); restoring a backup is *planned* |
| `state.partial_data` | only some of the data volumes are there | restore the missing ones, or remove the others with your runtime; no command removes data. Then the case becomes `state.state_without_data` |
| `state.reset_incomplete` | a `reset-state` stopped after the proxy was set back, before the state was set aside | `reset-state --confirm` finishes it; `reset-state --abort` undoes it and always works, even with data volumes present |
| `state.reset_pending` | a `reset-state` is under way and the controller rests for it | let the command finish; it ends by itself after 10 minutes if the command died before the proxy recorded it |
| `state.reset` | the state was set aside; the controller begins again | wait for the next start of the controller |
| `start.args_differ` | the start switches differ from those stored at the first start | start with the stored switches (`status` shows them); changing the profile (`mode`) is *planned* |
| `start.no_mode` | a start without a profile, but there is no state of an earlier start | start with a profile: `up single --development` |
| `start.no_tenant` | this build needs a working tenant | start with `up single --development` (tenant `dev` by default) or name one with `--tenant` |
| `start.profile_unavailable` | `up backend`: this build does not bring up the backend profile | use `up single --development` |
| `start.no_solo_http` | the kernel of the chosen release cannot serve a single seat without `--development` | start with `--development` |
| `clock.backwards` | the clock of the host lags more than 24 hours behind the highest time seen | set the clock of the host; running containers keep running |
| `trust.anchor_missing` | a trust anchor is missing in the image | use an image built with its anchors |
| `ctl.socket` | the controller cannot create its command socket | restore owner 10001 and mode 0700 of `/run/i3cm/ctl/`; restart the container |
| `child.crash_loop` (PID 1) | a child ended three times in its first second, or its pause reached 60 s | read the lines before it (`podman logs`); the child is tried again every 60 s |
| `child.stopped` (PID 1) | a child stopped on a named case (exit 4); `state.json` names it and its code | follow the way out of that code, then restart the container |

## Waiting (exit 3 for commands that need it)

| Code | What is missing | What you do |
|---|---|---|
| `runtime.socket_missing` (PID 1) | no runtime socket mounted | mount it at `/run/i3cm/runtime.sock`; on Podman, `systemctl --user enable --now podman.socket` |
| `runtime.unreachable` | the runtime does not answer through the proxy | start the runtime; check the socket |
| `runtime.too_old` | Podman below 5.0, or Docker API below 1.44 | update the runtime |
| `start.args_missing` | the start arguments from PID 1 are missing | restart the container |
| `start.no_release` | the list names no release for this version of `i3cm-start`, or a reset left the proxy without a choice the list still offers | use an `i3cm-start` image whose version a release of the list admits |
| `image.not_available` | an image of the choice is neither present nor to be pulled; the line names role, name and digest | load it yourself, `podman pull <name>@sha256:<digest>`, and wait for the next pass |
| `release.withdrawn` | the chosen release was withdrawn before the instance was ready | `reset-state --confirm` (only possible without data; see [backup-and-reset.md](backup-and-reset.md)) |
| `release.gone` | the packages of the chosen release are no longer in the list, before the instance was ready | `reset-state --confirm`, as above. Once `up --restore` is built (*planned*), restored data would be lost with it, and the line will say so |
| `reset.finishing` | the state was set aside; the reset is not ended yet | run the same `reset-state --confirm` again; it finishes the reset |
| `repair.incomplete` | a container could not be created anew during a repair | read the reason in the line; the reconcile tries again in every pass, or run `repair --confirm` |

## Notices worth acting on

| Code | Meaning |
|---|---|
| `start.self_unlisted` | the running image of `i3cm-start` is not in the signed list. Stop the container unless you know why |
| `start.self_unverifiable` | the running image could not be compared with the list (for example a locally built image without a repository digest) |
| `release.newer` | the list offers a newer release than the choice; a ready instance does not move by itself (`upgrade` is *planned*) |
| `list.expired`, `list.unreachable` | the list could not be refreshed; the last verified state and the images of the choice stay valid |
| `backup.space_unchecked` | `backup` did not check the free space of the host; it is not readable through the proxy in this build |
