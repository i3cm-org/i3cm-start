# Halts and waits, and the way out

`i3cm-start` never overwrites or deletes what it finds. When something does not fit, it does
one of two things:

- **`halted <code>`**: a named case that a person has to decide. The controller starts no
  further pass and keeps answering commands. Commands end with exit 4 and the code, except
  `status --json`, `help`, `version` and the commands the case names as its way out.
- **`waiting <code>`**: a prerequisite is missing. The controller tries again every minute and
  goes on by itself once it is there. While the start waits (before `ready`), `check` lists
  this code as missing (not `proxy.unavailable` and `runtime.socket_missing`: then `check`
  cannot run and ends with exit 3 and the code), and `status` and the commands that are refused end with exit 3 and
  name it (not `version`, `help`, `reset-state`, `trust-reset`; `reset.finishing` differs, see
  its row). After you fixed the cause they may still name it until the next try has passed the
  stage that waited; follow the `stage` lines in the log.

The line names the next step. `status` shows the case with its detail.

## Named cases (exit 4)

| Code | What was found | Way out |
|---|---|---|
| `state.bad_permissions` | an owner or mode in the state volume or below `/run/i3cm/` is not as required, or a file cannot be written. Also: an entry below `/run/i3cm` that `i3cm-start` writes itself (`proxyd.json`, `start-args.json`, `state.json`, `proxy.sock`, `proxy-admin.sock`) stands there before the start (the line says "<name> stands in /run/i3cm before the start"), or an entry there appeared, disappeared or was replaced while PID 1 created `ctl/` (or `/run/i3cm` could not be closed again afterwards). That last case means a process ran in the container before PID 1 started its children: it holds until the container restarts and does not go on by itself | restore owner and mode as listed in [../architecture.md](../architecture.md#sockets-and-directories); `i3cm-start` never changes permissions it finds. For an entry below `/run/i3cm`: mount nothing below /run/i3cm except the runtime socket at /run/i3cm/runtime.sock. For an entry that appeared, disappeared or was replaced: find out what ran in the container before the start, then restart the container |
| `state.foreign_container` | a name the instance uses is taken by an object without the label of this instance (or, for the `i3cm-start` container and its volume, without `i3cm.start=<instance>`) | remove or rename the foreign object with your runtime, or add the label to your own `i3cm-start` container; nothing is touched |
| `state.second_controller` | the lock of the controller is held by another one | end the other one |
| `state.unknown_format` | a state file carries a `format` this build does not know | use the image that wrote it |
| `state.invalid` | a state file cannot be read as this build reads it; among others, it names a profile other than `single` or `backend` (an earlier build stored `solo`). It is not migrated. In the proxy this ends the proxy (exit 4, `halted child.stopped`) | use the image that wrote it; for a state with `solo`, set the test instance up anew |
| `state.data_without_state` | the data volume `P_pgdata` exists, but the controller's state (`start.yaml`, or the database password) is missing | restore the state volume; or start beside it with `--instance <other name>`. Taking over existing data (`adopt`) is *planned* |
| `state.state_without_data` | the start had reached the database stage, but all data volumes are missing; the line names the containers of the instance that are still there | restore the data volumes (the next start goes on); or remove every container of the instance with your runtime and run `reset-state --confirm` (begin again without data); restoring a backup is *planned*. On a ready instance no state file is written (see `state.ready_without_data` below) |
| `state.ready_without_data` | the proxy holds the instance as ready, all data volumes are missing, and `stage.json` does not record the database stage (it is missing, older, or changed). The controller cannot tell where the data went: removed, in another storage of the runtime, or this state volume belongs to another machine. It creates nothing, and the line advises no command; no state file is written (neither `start.yaml` nor `stage.json` nor `clock.json`): on a ready instance the data volumes are checked before `start.yaml` is created. The same holds for `state.state_without_data` and `state.partial_data` on a ready instance | restore the data volumes or the matching state volume; the next start goes on by itself. If the data is gone for good: remove the containers of the instance and run `reset-state --confirm` |
| `state.ready_mismatch` | `stage.json` holds the instance as ready, the proxy does not, and no reset is begun: a state volume from two states (an older proxy state beside a newer controller state). No stage after 0 runs, since it would run as a first start against an instance with data | restore the matching state volume. Without data volumes and containers, `reset-state --confirm` begins anew; with data there is no command in this build |
| `state.partial_data` | only some of the data volumes are there; on a ready instance no state file is written (see `state.ready_without_data` above) | restore the missing ones, or remove the others with your runtime; no command removes data. Then restart the container: the halt does not move by itself, and only the next start sees `state.state_without_data` (its way out is `reset-state --confirm`) |
| `state.reset_incomplete` | a `reset-state` stopped after the proxy was set back, before the state was set aside | `reset-state --confirm` finishes it; `reset-state --abort` undoes it and always works, even with data volumes present |
| `state.reset_pending` | a `reset-state` is under way and the controller rests for it | let the command finish; it ends by itself after 10 minutes if the command died before the proxy recorded it |
| `state.reset` | the state was set aside; the controller begins again | wait for the next start of the controller |
| `start.args_differ` | the start switches differ from those stored at the first start | start with the stored switches (`status` shows them); changing the profile (`mode`) is *planned* |
| `start.no_mode` | a start without a profile, but there is no state of an earlier start | start with a profile: `up single --development` |
| `start.no_tenant` | this build needs a working tenant | start with `up single --development` (tenant `dev` by default) or name one with `--tenant` |
| `start.profile_unavailable` | `up backend`: this build does not bring up the backend profile | use `up single --development` |
| `start.restore_unavailable` (PID 1) | `up … --restore <volume>`: this build cannot start from a backup. Neither the proxy nor the controller is started, nothing is created | start with the same command without `--restore`; an empty instance comes into being then |
| `start.no_solo_http` | the kernel of the chosen release cannot serve a single seat without `--development` | start with `--development` |
| `clock.backwards` | the clock of the host lags more than 24 hours behind the highest time seen | set the clock of the host; running containers keep running |
| `trust.anchor_missing` | a trust anchor is missing in the image | use an image built with its anchors |
| `ctl.socket` | the controller cannot create its command socket | restore owner 10001 and mode 0700 of `/run/i3cm/ctl/`; restart the container |
| `child.crash_loop` (PID 1, a `notice` line, not a halt: the child is tried again every 60 s) | a child ended three times in its first second, or its pause reached 60 s, or the controller ended with exit 0 more than twelve times within 60 s | read the lines before it (`podman logs`); the child is tried again every 60 s |
| `child.stopped` (PID 1) | a child stopped on a named case (exit 4); `state.json` names it and its code | follow the way out of that code, then restart the container |

## Waiting (exit 3 for commands that need it)

| Code | What is missing | What you do |
|---|---|---|
| `runtime.socket_missing` (PID 1) | no runtime socket mounted | mount it at `/run/i3cm/runtime.sock`; on Podman, `systemctl --user enable --now podman.socket` |
| `runtime.unreachable` | the runtime does not answer through the proxy | start the runtime; check the socket |
| `proxy.unavailable` | the proxy of `i3cm-start` gives no answer that says whether the instance is ready (not up yet, socket missing, no answer in time, an invalid answer). The state is unknown, so no stage runs and nothing is created. The controller asks again after 1 s, doubling up to 30 s. In the first 10 s after the controller starts (the proxy starts beside it) the line is not shown; commands end with exit 3 and this code all the same | wait. If the proxy keeps ending, PID 1 reports `child.crash_loop`; if it runs and does not answer, restart the container |
| `runtime.too_old` | Podman below 5.0, or Docker API below 1.44 | update the runtime |
| `runtime.root_socket` | the runtime runs as root on the computer, or it does not identify itself as Docker Desktop or as a `podman machine` (with a machine image that says variant `podman-machine-os`): Docker with a root daemon on Linux, Podman in rootful mode on Linux, in an older machine or in your own WSL distribution, Colima, Lima, Rancher Desktop, OrbStack with root, or an answer that is half, contradictory or unreadable. The line names the field and the value that decided. Nothing is created; `check` lists it as missing | **Podman:** a `podman machine`: `podman machine set --rootful=false` and restart it, or recreate it with a current image; Podman in your own WSL distribution or on Linux: Podman rootless under a normal user with that user's socket (`$XDG_RUNTIME_DIR/podman/podman.sock`); or Docker Desktop. **Docker:** on Linux Docker rootless or Podman rootless; Docker Desktop (on Linux with its own socket `~/.docker/desktop/docker.sock`); on macOS and Windows Docker Desktop or `podman machine`. **`OSType "windows"`:** if this is Docker Desktop, switch it to Linux containers. Colima, Lima, Rancher Desktop and OrbStack are not recognised and start only without root. **Then start again:** every way out is another socket or another runtime, and the waiting container cannot follow, because its socket is fixed when it is created; it does not go on by itself. In the lasting container (the `i3cm-start` container that stays and runs the instance, as opposed to a starter that ends) the line names this way back itself, at the end of its next step (`check` as well); the order stays: before anything about the runtime changes, remove it on the refused runtime (`<runtime> rm -f i3cm-start`) and its state volume as well (`<runtime> volume rm i3cm-start-state`): the volume holds no instance, only the start arguments recorded at the first start and empty folders, and it stays in the storage of the refused runtime. Then run the start command again with the new socket, on the runtime you moved to. macOS and Windows are not tested yet |
| `start.args_missing` | the start arguments from PID 1 are missing | restart the container |
| `start.no_release` | the list names no release for this version of `i3cm-start`; after a `reset-state` none with a serial at or above the lower bound the proxy keeps (the line names the bound and the highest serial on offer) | use an `i3cm-start` image whose version a release of the list admits. The lower bound is a dead end when the list offers nothing at or above it: then only a new release in the list, or a new state volume, helps; no command lowers it |
| `image.not_available` | an image of the choice is neither present nor to be pulled; the line names role, name and digest | load it yourself, `podman pull <name>@sha256:<digest>`, and wait for the next pass |
| `basis.drift` (waiting, before ready) | a container of the base set carries an image the chosen release does not name for its role. Stages 6 to 10 do not run, so the instance never becomes ready in a mixed state. The line names role, image of the container and image of the choice. The wait holds until `reset-state --confirm`: from the first such line on, no stage from 3 on runs and nothing is created, also after a restart and also when the container is gone, so the instance never gets a container of the choice on the old data volumes. After ready, drift stays a notice | remove the containers and data volumes the line names, then `reset-state --confirm`. `repair` does not help here: it replaces only images of the choice or the previous one, and before ready there is no previous one |
| `release.withdrawn` | the chosen release was withdrawn before the instance was ready, and objects of the instance exist (without any, the start chooses anew) | remove the containers and data volumes the line names, then `reset-state --confirm` (see [backup-and-reset.md](backup-and-reset.md)) |
| `release.gone` | before the instance was ready: the packages of the chosen release are no longer in the list, or the proxy keeps the choice because objects exist (`release.fixed`) | as above. The line names what is there and says that removing it discards its content, whatever it is; it says nothing about what the volumes hold. On an instance the proxy holds as ready, no line advises removing data volumes |
| `reset.finishing` | the state was set aside; the reset is not ended yet. `status` ends with 4, `status --json` with 0, every other command with 3, except `version`, `help`, `reset-state` and `trust-reset`; `check` does not run | run the same `reset-state --confirm` again; it finishes the reset |
| `repair.incomplete` | a container could not be created anew during a repair | read the reason in the line; the reconcile tries again in every pass, or run `repair --confirm` |

## Notices worth acting on

| Code | Meaning |
|---|---|
| `start.self_unlisted` | the running image of `i3cm-start` is not in the signed list. Stop the container unless you know why |
| `start.self_unverifiable` | the running image could not be compared with the list (for example a locally built image without a repository digest) |
| `release.newer` | the list offers a newer release than the choice; a ready instance does not move by itself (`upgrade` is *planned*) |
| `list.expired`, `list.unreachable` | the list could not be refreshed; the last verified state and the images of the choice stay valid |
| `backup.space_unchecked` | `backup` did not check the free space of the host; it is not readable through the proxy in this build |
