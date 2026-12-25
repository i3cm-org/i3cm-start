# Output lines and command answers

`i3cm-start` reports to people and programs in two fixed forms. The first is the lines on the
container's stdout, which you see with `podman logs -f i3cm-start`. The second is the answer of
a command with `--json`. Launchers, the start prompts and scripts read these forms. Secrets
never appear in either; the one exception is the link that `invite --print` prints to a terminal.

## Lines on stdout

```
i3cm-start: <event> <code>[ <rest>]
```

- `<event>` is one of five words.
- `<code>` is a dotted id such as `state.bad_permissions`, or for `stage` the progress `<n>/10`,
  or for `ready` the address.
- `<rest>` is free text on the same line. Control characters are replaced by spaces,
  marks that change the direction of the text are written as `\u` and their number, and the
  code never contains a space.

| Event | Code | Rest | Meaning |
|---|---|---|---|
| `stage` | `<n>/10` | name of the stage, sometimes with a detail (`Images: kernel`, `Packages: <name> <version>`) | progress of the start; stages are listed in [../architecture.md](../architecture.md#stages-of-the-start) |
| `ready` | the address, e.g. `http://localhost:8090` | — | the instance runs; the proxy was told "ready" |
| `halted` | id of a named case | the next step | a person has to decide; nothing goes on until then (exit 4 of commands) |
| `waiting` | id of a missing prerequisite | the next step | the controller tries again every minute and goes on by itself once the prerequisite is there |
| `notice` | id | text | a hint; the start goes on |

Lines from the controller carry only the next step after the code; the detail goes to stderr,
prefixed with `controller:`. Every line on stderr (`controller:`, `proxy:`, `pid1:`) is one
line: control characters, line breaks and marks that change the direction of the text are
written as `\u` and their number. Lines from PID 1 have the form
`i3cm-start: <event> <code> <detail>; next: <next step>`.
One line of PID 1 has no code and goes to stderr: `pid1: signal <n> to <child> not delivered:
<error>`, when PID 1 could not pass `SIGHUP`, `SIGUSR1` or `SIGUSR2` on to a child. It is a
diagnostic line only; the children ignore these signals in this build. A crash of one of the
three processes is also one line, `<process>: panicked at <file>:<line>:<column>: <text>` (at
the proxy no JSON); it carries no backtrace, whatever `RUST_BACKTRACE` says.

Codes you will meet most often:

| Code | From | Event |
|---|---|---|
| `runtime.socket_missing` | PID 1 | `waiting`: no runtime socket at `/run/i3cm/runtime.sock`, `/run/podman.sock` or `/run/docker.sock` |
| `state.bad_permissions` | PID 1 or controller | `halted` |
| `child.crash_loop` | PID 1 | `notice`: a child ended three times in its first second, or its pause reached 60 s, or the controller ended with exit 0 more than twelve times within 60 s; tried again every 60 s |
| `child.killed` | PID 1 | `notice`, when the container stops: a child did not end within its time after `SIGTERM` and is killed. If the signal could not be delivered, PID 1 does not wait: the line says `did not end at once` and adds why, `(SIGTERM not delivered: <error>)` |
| `child.left` | PID 1 | `notice`, when the container stops: a child did not end within 1 s after `SIGKILL`; PID 1 stops waiting for it. With `(SIGKILL not delivered: <error>)` when the signal could not be delivered |
| `start.unsupervised` | PID 1 | `notice`, the last line when the container ends: the containers of the instance run on without supervision; `stop-all` stops them in order |
| `child.stopped` | PID 1 | `halted`: a child ended with exit 4; the line names its last code |
| `start.not_hardened` | controller | `notice`: the container of `i3cm-start` runs without part of the documented hardening. Measured by its effect, not by how the start command spelled it: a read-only root, not privileged, no new privileges, and no capability beyond SETUID and SETGID. The last two are what PID 1 found on itself when it started |
| `start.self_unlisted`, `start.self_unverifiable` | controller | `notice`: the running image is not in the signed list, or could not be compared |
| `release.newer` | controller | `notice`: the list offers a newer release than the choice; nothing changes |
| `runtime.root_socket` | controller | `waiting`: the runtime runs as root on the computer, or does not identify itself as Docker Desktop or a `podman machine` (also a half, contradictory or unreadable answer); the line names the field and its value (cut to 64 characters, characters outside `[A-Za-z0-9 ._()/-]` as `?`); nothing is created. In the lasting container the next step ends with the way back: "First, before you change the runtime, remove this container on the runtime it runs on: it keeps the socket it was created with and does not go on by itself. Afterwards run the start command again with the new socket" (the starter, which leaves no container, gives the step without it) |
| `runtime.subordinate_ids` | controller | `waiting`, only before ready: the user of a rootless Podman has fewer than 65536 subordinate UIDs or GIDs; the line names both numbers, nothing is created |
| `runtime.root_in_vm` | controller | `notice`, once per process of the controller: the runtime runs as root, but only inside the VM of Docker Desktop or of a `podman machine`; names which, and what the VM does not separate |
| `runtime.no_signature_check` | controller | `notice`, once per process of the controller: the runtime is Docker (rootless or Docker Desktop) and enforces no image signatures |
| `proxy.unavailable` | controller | `waiting`: the proxy gives no answer about ready; not shown in the first 10 s after the controller starts |
| `start.recovered` | controller | `notice`: `stage.json` lagged behind a ready proxy and was caught up; exactly once per loss of `stage.json`. A halt later in stage 0 of the same pass (the clock, for one) leaves the caught-up entries `ok` and causes no second line |
| `basis.drift` | controller | `notice` after ready (a container differs from its template or the choice); before ready, a container with an image the choice does not name makes the start wait (`waiting`) |
| `ui.restarted` | controller | `notice`: the UI was restarted because the kernel was started after it. The UI looks up the kernel's address only when it starts, and the runtime may have given the kernel a new one |
| `network.no_subnet` | controller | `notice`, or the answer of a command: the runtime names no IPv4 subnet of the base network, which the kernel of a single-user instance needs; the kernel is not created or compared until it does |
| `repair.incomplete` | controller | `waiting`: a container could not be created anew; tried again in every pass |

All named cases with their way out are in [../operator/halts.md](../operator/halts.md).

## Answers of commands

Commands write text for people to stdout and errors to stderr:

```
i3cm-start: <detail> (<id>); next: <next step>
```

With `--json`, every command writes exactly one JSON object to stdout:

```json
{"ok": true, "code": 0, "error": null, "data": { … }}
{"ok": false, "code": 3, "error": {"id": "instance.stopped", "detail": "…", "next": "…"}, "data": null}
```

- `code` is the exit code of the command ([../operator/commands.md](../operator/commands.md#exit-codes)).
- `error.id` is the id, `error.detail` the text, and `error.next` only the next step.
- `status --json` ends with 0 even when a named case is open; the case is in `data`.
- `invite --print` and `--json` together are refused (exit 2 `call.invalid`).
- A command this build does not have answers with exit 1 and `command.not_implemented`.

When the controller does not answer, commands read `/run/i3cm/state.json`, the state PID 1
writes, and answer from it: exit 4 when PID 1 records a halt (with the child's last code as
`reason`), exit 3 when it records `waiting`, otherwise exit 1 `ctl.unavailable`. `status --json`
then shows the content of that file as `data`.

## `/run/i3cm/state.json`

Written by PID 1 before it starts its children and after every change, always by writing a file
beside it and renaming it. It never holds a secret.

```json
{"format": 1, "halted": null, "waiting": null,
 "children": {"proxyd": "running", "controld": "restarting"}}
```

`halted` and `waiting` hold a code or `null`. With `halted: "child.stopped"` the file also
names `child` (`proxyd` or `controld`) and `reason`, the code of that child's last `halted` line
(only `[a-z0-9._]`, at most 64 characters).
