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
| profile `backend` (reachable from the network, TLS) | *planned*: a start with `up backend` halts with `start.profile_unavailable`. *Working assumption, open:* the host has to meet the same floor as a single seat |
| the starter (the one-line `podman run --rm … up single`) and `--replace` | *planned*; today you create the lasting container yourself. The one line will leave the lasting container behind, with autostart, and `--replace` will name the new image by digest |
| `--restore <volume>`, `restore` | *planned*. `--restore` is accepted but ignored by this build: the start runs as without it and creates an empty instance, without a warning. Do not use it |
| commands `status`, `check`, `catalog`, `invite`, `stop-all`, `start-all`, `repair`, `backup`, `reset-state`, `trust-reset`, `add-cert`, `confirm-cert`, `list-certs`, `remove-cert`, `dev-install` | built |
| commands `upgrade`, `mode`, `adopt`, `rejoin`, `secret` | *planned*; they answer `command.not_implemented` |
| ordering modules and drones as objects in the kernel, deployments, the entrance (in every instance, on a single seat without TLS) | *planned*; today `ui` publishes the port of a single seat |
| one profile name `single` | *planned*; today the stored state says `solo`, and `up solo` is accepted as well |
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
| Docker, rootless | works on a single seat. Docker cannot enforce image signatures in the runtime |
| Docker with a root daemon | works on a single seat in this build. The socket is equal to root on the machine. *Working assumption, open:* refused in both profiles |

The proxy needs Docker API version 1.44 or newer (it creates the kernel with four networks at
once). Below the minimum, the start waits with `runtime.too_old`. If the socket is not mounted,
PID 1 waits with `runtime.socket_missing`. It looks for the socket at `/run/i3cm/runtime.sock`,
`/run/podman.sock` and `/run/docker.sock`.

*Working assumption, open:* one floor for the host in both profiles: rootless Podman or rootless
Docker, Docker with a root daemon refused with a pointer to rootless Docker; a user of its own
and a start through systemd recommended, with a warning when they are missing. This build does
not check whether the runtime is rootless.

macOS and Windows (Podman machine, Docker Desktop) and SELinux hosts are not tested yet; the
README has the notes for them.

## Restarts

- **Of the container:** `--restart always` keeps it while the runtime runs. After a reboot, the
  runtime must start again; see the README, "After a restart of the machine". A new start
  checks and starts the base set without repeating the stages, and continues or cleans up an
  open operation (a kernel restart, a repair, a backup) first.
- **Of the processes inside:** PID 1 restarts the proxy and the controller after a crash, with a
  pause of 1 s that doubles up to 60 s. Three crashes within the first second, or a pause of 60 s,
  give `halted child.crash_loop`; the child is then tried every 60 s. A child that stops on a
  named case (exit 4) stays stopped until the container restarts.
- **Of the base set:** every 5 minutes the controller compares the base set with the choice
  (reconcile). It starts what is stopped (unless `stop-all` is in force) and creates what is
  missing. Drift (a container with another template or image) is reported; it is replaced only
  with `repair --confirm`.
- **Stopping:** `podman stop i3cm-start` (or `docker stop`) sends `SIGTERM`. The controller
  revokes its start tokens and ends; the containers of the instance keep running, now without
  supervision: no proxy, no reconcile, no restarts of the base set. To stop the whole instance,
  run `podman exec i3cm-start i3cm-start stop-all` first and stop the container afterwards. Give
  the container `--stop-timeout 30`.

## What `i3cm-start` never does

- It never deletes a data volume (`P_pgdata`, `P_modules`, `P_data`) or a finished backup.
- It never overwrites what it finds. It continues, or it halts and names the case
  ([halts.md](halts.md)).
- It never touches an object without the label of its instance (`state.foreign_container`).
- It never prints a secret. The exception is `invite --print`, and only to a terminal.
- It never chooses another release for a ready instance on its own (`notice release.newer`).
