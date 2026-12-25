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
| Docker Desktop (macOS, Windows, Linux) | works, not tested yet. Its daemon runs as root, but only inside the VM of Docker Desktop, not on your computer. The start says `notice runtime.root_in_vm` and `notice runtime.no_signature_check`; `check` lists both. No helper role `tool` |
| Podman in rootful mode inside a `podman machine` whose machine image says variant `podman-machine-os` | works, not tested yet. The start says `notice runtime.root_in_vm`; rootless stays the recommended mode of the machine. At most the base set and its fillers get a UID block; no deployments and no role `tool` until a test on a real machine shows where the blocks lie |
| Docker with a root daemon on a Linux computer | refused: `waiting runtime.root_socket`, nothing is created. The socket would be equal to root on the computer. The waiting container does not go on by itself: remove it and start again with another socket (below) |
| Podman in rootful mode on a Linux computer, in a `podman machine` with an older machine image (no variant `podman-machine-os`), or in your own WSL distribution | refused, the same way. From outside these cases look alike, so the line names every way out |
| Other runtimes in a VM with a root daemon (Colima, Lima, Rancher Desktop, OrbStack) | refused, the same way: they do not identify themselves as Docker Desktop or a `podman machine`. Without root they start like any rootless runtime (not tested) |
| An answer of the runtime that is half, contradictory or unreadable | refused, the same way; the line names the field and its value |

The proxy needs Docker API version 1.44 or newer (it creates the kernel with four networks at
once). Below the minimum, the start waits with `runtime.too_old`. If the socket is not mounted,
PID 1 waits with `runtime.socket_missing`. It looks for the socket at `/run/i3cm/runtime.sock`,
`/run/podman.sock` and `/run/docker.sock`.

**How the runtime is recognised.** `i3cm-start` sees only the runtime's socket and what the
runtime says there about itself, not your operating system. It decides in this order, with one
function in the controller (stage 0 and `check`) and, *planned*, in the starter of the one-line
command:

1. **Without root:** the compatible `GET /info` lists `name=rootless` in `SecurityOptions`.
   Rootless Podman (from 5.0 on) and rootless Docker both do. Nothing else is read.
2. **Docker Desktop:** the runtime is Docker, and `/info` says exactly `OperatingSystem: "Docker
   Desktop"`, `Name: "docker-desktop"` and `OSType: "linux"`.
3. **A `podman machine`:** the runtime is Podman, and `host.distribution` of the libpod info
   says exactly `distribution: "fedora"` and `variant: "podman-machine-os"`. The controller
   does not reach the libpod API; the proxy reads this one answer itself and hands on only
   these two values.
4. **Anything else** counts as root on the computer: `runtime.root_socket`.

Every value of the runtime in a line is cut to 64 characters, and every character outside
letters, digits, space and `._()/-` becomes `?`. The label Docker Desktop sets in `/info` holds a
path with your user name; it is never read into a line, a file or a report. The check relies
on what the runtime says about itself: it protects your computer from a mistake, not from a
runtime that lies about itself. There is no switch to accept a refused runtime.

The next step of the refusal names every way out for the kind of runtime it found:

- **Podman:** if this is a `podman machine`, `podman machine set --rootful=false` and restart
  it (rootless is its default), or recreate it with a current image; if this is Podman in your
  own WSL distribution or on a Linux computer, Podman rootless under a normal user with that
  user's socket (`$XDG_RUNTIME_DIR/podman/podman.sock`); or Docker Desktop.
- **Docker:** on Linux Docker rootless or Podman rootless; Docker Desktop on Linux with its own
  socket `~/.docker/desktop/docker.sock`; on macOS and Windows Docker Desktop or
  `podman machine`. Colima, Lima, Rancher Desktop and OrbStack are not recognised and start
  only without root.
- **Docker with `OSType: "windows"`:** it runs Windows containers; i3cm needs Linux containers.
  If this is Docker Desktop, switch it to Linux containers.

**Then start again.** Every way out is another socket or another runtime, and the waiting
container cannot follow: its socket is fixed when it is created, so it does not go on by
itself. Before anything about the runtime changes, remove it on the refused runtime
(`<runtime> rm -f i3cm-start`), and its state volume as well
(`<runtime> volume rm i3cm-start-state`): nothing was created, the volume holds only the start
arguments recorded at the first start and empty folders, and it stays in the storage of the
refused runtime. Then run the start command again with the new socket, on the runtime you
moved to.

macOS and Windows are not tested yet.

A user of its own and a start through systemd are recommended, not required.

**Rootless Podman needs 65536 subordinate UIDs and GIDs for that user**, the usual default. The
containers of the base set share one fixed block of that size; with deployments it takes 65536 ×
(deployments + 2). With fewer than 65536 no container of the base set starts (the runtime says
`write file /proc/…/gid_map: Operation not permitted`), so the first start waits with
`runtime.subordinate_ids` and creates nothing; `check` names it as well. See the ranges with
`grep "^<user>:" /etc/subuid /etc/subgid` (the last number is the size). Root adds a second range
with `usermod --add-subuids <first>-<last> --add-subgids <first>-<last> <user>`; it must not
overlap the range of any other user. Then, as the user, run `podman system migrate`,
which stops the user's containers, restart the service behind the socket, which may still hold the
old range (`systemctl --user restart podman.socket podman.service`), and start `i3cm-start` again. Inside an LXC container the range the host
hands in must be large enough as well: its default of 65536 IDs in total is too small.

macOS and Windows (`podman machine`, Docker Desktop) and SELinux hosts are not tested yet; the
README has the notes for them.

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
  missing. If the kernel was started after the UI, it restarts the UI, which otherwise answers
  502 (`notice ui.restarted`); after a restart of the kernel by hand that can take 5 minutes.
  Drift (a container with another template or image) is reported; it is replaced only
  with `repair --confirm`.
- **Stopping:** `podman stop i3cm-start` (or `docker stop`) sends `SIGTERM`. The controller
  has 15 s to revoke its start tokens and ends right after; without a token to revoke it ends
  within 2 s. The containers of the instance keep running, now without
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
