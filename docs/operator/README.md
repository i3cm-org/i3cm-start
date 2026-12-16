# Operator guide

You are the operator if you start the `i3cm-start` container. Starting it makes you the first
person of the instance. This guide covers running the instance after the first start. How to
start, and how to check the image before you do, is in the [README](../../README.md#quickstart).

| Page | What it covers |
|---|---|
| [commands.md](commands.md) | every command, its switches and exit codes |
| [halts.md](halts.md) | the `halted` and `waiting` lines, and the way out of each |
| [configuration.md](configuration.md) | the start switches, `start.yaml`, files in the state volume, time limits |
| [backup-and-reset.md](backup-and-reset.md) | `backup`, `reset-state`, `trust-reset` |
| [lists-and-packages.md](lists-and-packages.md) | lists of your own, `dev-install`, the catalog |
| [releases.md](releases.md) | how a release is made, checking an image by digest with `cosign`, the trust anchors |

## What this build does

| Area | State |
|---|---|
| profile `single` with `--development` (reachable on `127.0.0.1` only, without TLS) | built |
| profile `single` without `--development` | *planned*: needs a kernel that serves a single seat without TLS (`start.no_solo_http`) |
| profile `backend` (reachable from the network, TLS) | *planned*: a start with `up backend` halts with `start.profile_unavailable`. The host has to meet the same floor as a single seat: a runtime without root |
| the starter (the one-line `podman run --rm … up single`) and `--replace` | *planned*; today you create the lasting container yourself. The one line will leave the lasting container behind, with autostart, and `--replace` will name the new image by digest. Its lines `start.replace_needs_digest` and `notice start.durable` come with it |
| `--restore <volume>`, `restore` | *planned*. A start with `--restore` halts with `start.restore_unavailable` and creates nothing; start without it for an empty instance |
| commands `status`, `check`, `catalog`, `invite`, `stop-all`, `start-all`, `repair`, `backup`, `reset-state`, `trust-reset`, `add-cert`, `confirm-cert`, `list-certs`, `remove-cert`, `dev-install` | built |
| commands `upgrade`, `mode`, `adopt`, `rejoin`, `secret` | *planned*; they answer `command.not_implemented` |
| ordering modules and drones as objects in the kernel, deployments, the entrance (in every instance, on a single seat without TLS) | *planned*; today `ui` publishes the port of a single seat |
| one profile name `single` | built: command, messages and stored state say `single`; there is no alias. A state an earlier build stored as `solo` is not taken over (`state.invalid`): set that test instance up anew |
| switching a running instance to development mode later (no way back) | *planned* |

## Reading what the instance does

```sh
podman logs -f i3cm-start           # the output lines: stage, ready, halted, waiting, notice
podman exec i3cm-start i3cm-start status
podman exec i3cm-start i3cm-start check
```

`status` shows the profile, the stage, the runtime, the chosen release (as the proxy holds it),
the trusted lists with their expiry, the base set, an open operation, and the messages of the
last runs. It also gives the paths of the files that hold secrets, never their content.
`status --resources` lists every container, network and volume of the instance. Use that list
if you ever want to remove an instance by hand. No command of `i3cm-start` deletes data.

`check` lists what the host and the runtime provide, point by point: `ok`, missing with the next
step, or open (not checked by this build). It covers the runtime and its version, whether the
`i3cm-start` container is durable (`--restart always`) and hardened, the port, left-over backups,
and the points not checked yet (`host.autostart`, `host.limits`, `host.isolation`,
`host.free_space`). Exit 3 if something is missing.

The line formats and the JSON form of answers are in
[../developer/output-lines.md](../developer/output-lines.md).

## Runtime: Podman or Docker

| Runtime | Use |
|---|---|
| Podman, rootless | recommended. The socket belongs to your user; the instance can do what your user can do. Minimum version 5.0 (checked at start) |
| Docker, rootless | works, in both profiles, Linux only. Docker cannot enforce image signatures in the runtime: the start says `notice runtime.no_signature_check`, and `check` lists it |
| Docker with a root daemon | refused: `waiting runtime.root_socket`, nothing is created. The socket would be equal to root on the machine |
| Podman in rootful mode (on the machine, or `podman machine --rootful`) | refused, the same way |
| Docker Desktop | refused, the same way (*working assumption, open*): its daemon runs as root inside its VM, and the VM holds the volumes of the instance and all other containers. The price: on macOS and Windows Docker Desktop alone is not enough; use `podman machine` (on Windows also through Podman Desktop), not tested yet |

The proxy needs Docker API version 1.44 or newer (it creates the kernel with four networks at
once). Below the minimum, the start waits with `runtime.too_old`. If the socket is not mounted,
PID 1 waits with `runtime.socket_missing`. It looks for the socket at `/run/i3cm/runtime.sock`,
`/run/podman.sock` and `/run/docker.sock`.

**How "without root" is recognised:** the compatible `GET /info` of the runtime lists
`name=rootless` in `SecurityOptions`; rootless Podman (from 5.0 on) and rootless Docker both do. An
answer without that entry counts as a runtime with root. There is no exception for a runtime
inside a VM, and the check does not ask whether there is one. The controller checks this at the
begin of every start (stage 0) and in `check`; the starter of the one-line command will check
it too (*planned*, with the starter). The line names the next step for every platform, since
`i3cm-start` sees only the runtime, not your operating system: on Linux Podman rootless or
Docker rootless; on macOS `podman machine` without `--rootful`; on Windows Podman Desktop or
`podman machine` without `--rootful`. The last two are not tested yet.

A user of its own and a start through systemd are recommended, not required.

macOS and Windows (`podman machine`) and SELinux hosts are not tested yet; the README has the
notes for them.

## Restarts

- **Of the container:** `--restart always` keeps it while the runtime runs. After a reboot, the
  runtime must start again; see the README, "After a restart of the machine". A new start
  checks and starts the base set without repeating the stages, and continues or cleans up an
  open operation (a kernel restart, a repair, a backup) first.
- **Of the processes inside:** PID 1 restarts the proxy and the controller after a crash, with a
  pause of 1 s that doubles up to 60 s. Three crashes within the first second, or a pause of 60 s,
  give `notice child.crash_loop`; the child is then tried every 60 s. The controller may end
  with exit 0 on purpose (after a `reset-state`); that starts it again at once, keeps the pause,
  and more than twelve such ends within 60 s are `child.crash_loop` too. A child that stops on a
  named case (exit 4) stays stopped until the container restarts.
- **Of the base set:** every 5 minutes the controller compares the base set with the choice
  (reconcile). It starts what is stopped (unless `stop-all` is in force) and creates what is
  missing. Drift (a container with another template or image) is reported; it is replaced only
  with `repair --confirm`.
- **Stopping:** `podman stop i3cm-start` (or `docker stop`) sends `SIGTERM`. The controller
  revokes its start tokens and ends; the containers of the instance keep running, now without
  supervision: no proxy, no reconcile, no restarts of the base set. The last line of the
  container says so: `notice start.unsupervised`. The next start of `i3cm-start` takes the
  running containers up again by label and hash. To stop the whole instance,
  run `podman exec i3cm-start i3cm-start stop-all` first and stop the container afterwards. Give
  the container `--stop-timeout 30`.

## What `i3cm-start` never does

- It never deletes a data volume (`P_pgdata`, `P_modules`, `P_data`) or a finished backup.
- It never overwrites what it finds. It continues, or it halts and names the case
  ([halts.md](halts.md)).
- It never touches an object without the label of its instance (`state.foreign_container`).
- It never prints a secret. The exception is `invite --print`, and only to a terminal.
- It never chooses another release for a ready instance on its own (`notice release.newer`).
