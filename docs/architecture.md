# Architecture

`i3cm-start` is one image with one program. Started as a container with the socket of the
container runtime mounted, it creates and keeps every other container of an i3cm instance. It
is also the only container that ever sees that socket. Whoever holds a runtime socket can do
anything the runtime's account can do, so the design has one aim: the socket stays behind a
small process that lets through only the calls the instance needs, in the exact form it needs
them.

```mermaid
flowchart LR
  person["Person at the machine<br/>podman/docker exec"]
  subgraph start["Container i3cm-start (read-only, FROM scratch)"]
    pid1["PID 1<br/>supervisor, uid 0<br/>keeps SETUID/SETGID only"]
    proxyd["proxyd<br/>uid 0, no capabilities<br/>holds the runtime socket"]
    controld["controld<br/>uid 10001<br/>stages, reconcile, commands"]
    exec["exec side of a command<br/>uid 0 (admin socket),<br/>child as uid 10001"]
  end
  rt[("runtime socket<br/>Podman or Docker")]
  list["signed list (TUF)<br/>and image registries"]
  subgraph inst["Containers of the instance"]
    db["P-basis-db<br/>PostgreSQL"]
    kernel["P-basis-kernel<br/>i3cm server"]
    ui["P-basis-ui"]
    oneshot["one-shots<br/>kernel-cli, db-cli, pkg, secret"]
  end
  person --> exec
  exec -- "proxy-admin.sock" --> proxyd
  exec -- "ctl/ctl.sock" --> controld
  pid1 --> proxyd
  pid1 --> controld
  controld -- "proxy.sock" --> proxyd
  proxyd --> rt
  rt --> inst
  controld -- "HTTPS" --> list
  controld -- "HTTP on P-ctl" --> kernel
```

The controller reaches the kernel over plain HTTP in the internal network `P-ctl`, which the
kernel and the `i3cm-start` container share. *Open question:* whether this shared network, and
plain HTTP between a drone and the kernel on the same host, are accepted as they are is not
settled yet ([decisions/0021](decisions/0021-drone-relay-and-shared-network.md)).

## The image

- `FROM scratch`: one static binary `/usr/bin/i3cm-start` (musl, `linux/amd64` and
  `linux/arm64`) and the trust anchors under `/i3cm/trust/` (`root.json` of the list of
  i3cm-org, `registries`, `wasm-keys`). Nothing else: no shell, no package manager.
- The anchors are pinned in `trust/SHA256SUMS` in this repository and checked during the image
  build (`tools/check-anchors.sh`); the build stops if one is missing or differs.
- The container runs read-only, with `/run` and `/tmp` as tmpfs, `--cap-drop ALL --cap-add
  SETUID --cap-add SETGID` and `no-new-privileges`. The two capabilities are only for switching
  to user 10001.

## Three processes

| Process | User | What it does | Reaches |
|---|---|---|---|
| `i3cm-start` as PID 1 (supervisor) | 0, keeps `SETUID`/`SETGID` | creates and checks directories and modes, writes the handovers for its children, starts them, restarts them after a crash, passes signals on, ends them in order | nothing on the network, never the runtime |
| `i3cm-start proxyd` (socket proxy) | 0, drops all capabilities | holds `/run/i3cm/runtime.sock`; checks every call against the rules in the `policy` crate and against its own state; answers its own operations itself | the runtime socket; `/var/lib/i3cm-start/proxy/` |
| `i3cm-start controld` (controller) | 10001, drops all capabilities | runs the start in stages, reconciles the instance with the choice, fetches and checks the signed list, talks to the kernel, serves the commands | the proxy through `/run/i3cm/proxy.sock`; outgoing HTTPS; `/var/lib/i3cm-start/ctl/` |

The controller cannot open the runtime socket: with a rootless runtime the socket belongs to
the runtime's user, which is user 0 inside the container. That is why the proxy runs as 0 and
the controller as 10001. The proxy also checks the caller of each socket itself
(`SO_PEERCRED`): only 10001 at `proxy.sock`, only 0 at `proxy-admin.sock`.

A command you run with `podman exec i3cm-start i3cm-start <command>` starts a fourth, short
process, the *exec side*. It runs as user 0. Calls to the admin socket of the proxy it makes
itself; everything it asks the controller, and every file it writes below `ctl/`, goes through
a child that has switched to 10001 for good.

### Restarts

PID 1 restarts a child that ends, with a pause of 1 s that doubles up to 60 s. The pause starts
over after a run of 60 s. Three ends within the first second of a run, or a pause that has
reached 60 s, give `notice child.crash_loop`, and the child is then tried every 60 s. An
intended end of the controller (exit 0 after at least 2 s) starts it again at once, but it is
bounded, not trusted: it does not reset the pause, and more than twelve of them within 60 s give
`child.crash_loop` as well. A child that ends with exit 4 (a named case a person must decide) is not restarted
until the container restarts. The controller ends with exit 0 on purpose only after a run of at
least 2 s (for example at the end of a `reset-state`); an exit 0 of the proxy always counts as a
crash. On `SIGTERM` PID 1 gives the controller 20 s (of which it uses 15 s to revoke its start
tokens) and the proxy 5 s, which is why the container needs `--stop-timeout 30`. Without a start
token to revoke the controller ends within 2 s, in every state, also while it waits. The
controller runs as another user than PID 1, and PID 1 holds no capability to signal other users:
it signals the controller through a short-lived helper process that takes the controller's user,
and a signal that could not be delivered is named in the log line, never dropped. The containers of
the instance are not stopped: they keep running without supervision (no proxy, no reconcile)
until the container starts again, and PID 1 says so in its last line, `notice
start.unsupervised`. This is on purpose: replacing `i3cm-start` must not take kernel and database
down, an orderly stop of the instance does not fit into 27 s, and at shutdown of the host the
runtime stops the containers itself. To stop everything, run `stop-all` first
([operator/README.md](operator/README.md#restarts)).

## Sockets and directories

| Path | Owner, mode | Purpose |
|---|---|---|
| `/var/lib/i3cm-start` (root of the state volume) | 0, 0755 | the controller cannot create or rename anything here |
| `/var/lib/i3cm-start/ctl/` | 10001, 0700 | the controller's state: `start.yaml`, `stage.json`, `op.json`, secrets, lists |
| `/var/lib/i3cm-start/proxy/` | 0, 0700 | the proxy's state: `latch.json`, `trust.json` |
| `/run/i3cm/` (tmpfs) | 0, 0755 | the controller cannot create, replace or rename anything here. What is mounted here before the start (the runtime socket) stays as it is. PID 1 opens the directory for a moment to create `ctl/`; it halts if anything else changes meanwhile, or if an entry already carries one of the names PID 1 or the proxy writes here itself |
| `/run/i3cm/runtime.sock` | as mounted | the runtime socket; only the proxy opens it |
| `/run/i3cm/proxy.sock` | 0, group 10001, 0660 | calls of the controller to the proxy |
| `/run/i3cm/proxy-admin.sock` | 0, 0600 | calls that change what the proxy trusts or allows; only the exec side of a command reaches it |
| `/run/i3cm/ctl/` | 10001, 0700 | the one directory below `/run/i3cm/` where the controller may create things; PID 1 creates it before every start of the controller |
| `/run/i3cm/ctl/ctl.sock` | 10001, 0600 | commands to the controller |
| `/run/i3cm/proxyd.json` | 0, 0600 | settings PID 1 hands to the proxy; with `container`, what PID 1 read about itself before it limited itself (`noNewPrivs`, `capBnd`), for `hardened` |
| `/run/i3cm/start-args.json` | 0, group 10001, 0640 | the start arguments PID 1 hands to the controller |
| `/run/i3cm/state.json` | 0, 0644 | the state of PID 1 (halted, waiting, children); commands read it when the controller does not answer |

PID 1 creates what is missing and checks what is there. It never changes the owner or mode of
something it finds; a mismatch is the named case `state.bad_permissions`.

## Objects of an instance

Every container, network and volume the instance creates carries labels, set at creation and
never changed: `i3cm.instance` (the instance name), `i3cm.deployment` (`basis` for the base
set), `i3cm.role`, `i3cm.spec` (SHA-256 of the filled-in template), `i3cm.host` and, for
deployments, `i3cm.block`. The proxy shows and changes only objects whose `i3cm.instance` label
names its own instance. Names are never parsed to decide what belongs to whom; labels decide.

| Kind | Names |
|---|---|
| networks | `P-db` (internal: database, kernel, `kernel-cli`, `db-cli`), `P-basis` (kernel, UI; publishes the port), `P-ctl` (internal: kernel and the `i3cm-start` container), `P-relay` (internal; for deployments) |
| data volumes | `P_pgdata`, `P_modules`, `P_data` |
| other volumes | `P_pkg` (packages and keys of the kernel), `P-basis-secret` (secrets of the base set), `P-backup-<UTC time>` (backups) |
| containers of the base set | `P-basis-db`, `P-basis-kernel`, `P-basis-ui` |
| one-shots and helpers | `P-basis-<role>-<8 hex>` |

Images carry no labels; several instances on one runtime share the image store.

## Roles and templates

Every container has a role, and every role has a fixed template in the `policy` crate: user,
capabilities, read-only root file system, security options, mounts, networks, ports,
environment, log driver, ulimits and user namespace. The controller fills in a template, and
the proxy compares the request with the same template. Anything a template does not provide is
refused.

| Group | Roles | State in this build |
|---|---|---|
| base set | `db`, `kernel`, `ui`, `proxy` (entrance) | `db`, `kernel` and `ui` are started; the entrance `proxy` runs in every instance, on a single seat without TLS; that is *planned* (today it exists only in a backend, and on a single seat `ui` publishes the port) |
| helpers and one-shots | `kernel-cli`, `db-cli`, `pkg`, `secret`, `runner`, `assets` | `kernel-cli`, `db-cli`, `pkg` and `secret` are used; `runner` and `assets` have templates, but what they are for (*open question:* tool models as a volume or an image) is not settled |
| deployments | `drone`, `tool`, `egress`, `relay` | templates and checks exist; starting deployments is *planned* |

## Stages of the start

The controller brings an instance up in stages. Each stage checks its precondition, reads what
is already there, does only what is missing and checks its postcondition; then it is written
to `ctl/stage.json`. A stage that breaks off is not recorded, and the next run takes it up again
from its postcondition. Progress appears as `i3cm-start: stage <n>/10 <name>`.

| Stage | Name | What happens |
|---|---|---|
| 0 | Checks | permissions, lock, runtime reachable through the proxy and recent enough, `start.yaml` created or compared (on a ready instance only after the data volumes are checked, so a halt there writes no state file), inventory of the instance, named cases (see [operator/halts.md](operator/halts.md)) |
| 1 | List | fetch and verify the signed list; choose the release at the proxy and read the choice back |
| 2 | Images | each image of the choice: found in the list by name and digest, present locally, or pulled by `name@digest`; image signatures checked with cosign where the list names a key |
| 3 | Database password | generated once, kept in `ctl/secrets/` |
| 4 | Database | networks, volumes, the password through the `secret` helper, `trusted-keys` for the kernel, `db` started and healthy |
| 5 | Kernel | `kernel` (and `ui`) started; wait for `/health` |
| 6 | Packages | modules and workers of the chosen release: fetched, checked against length and SHA-256 of the list, placed through `pkg`, installed with `kernel-cli`; then one restart of the kernel |
| 7 | Tenant and person | the persons named to the proxy; the working tenant with the first person as admin; a start token |
| 8 | — | *planned*: first desired state through the kernel API (catalog, host object, orders as objects) |
| 9 | Clean-up | every start token revokes itself |
| 10 | Invitation | an invitation link for the first person; the proxy is told "ready"; `i3cm-start: ready <address>` |

After `ready`, a new start of the container checks and starts the base set without repeating
the stages; an open multi-step operation in `op.json` (a kernel restart, a repair, a backup) is
continued or cleaned up first.

## Signed list, TUF and cosign

`i3cm-start` fetches nothing it has not found in a signed list. The list of i3cm-org is a TUF
repository with consistent snapshots, at a base address built into the image. The controller
runs the TUF client workflow itself (root chain, timestamp, snapshot, targets, one level of
delegations, versions never backwards, expiry, lengths and hashes). Every signature and format
check is done by the `trustcheck` crate, the same crate the proxy uses. The controller hands
the verified documents to the proxy (`POST /i3cm/trust-update`), and the proxy checks them again
before it takes over the images, packages and releases they name. A controller that was taken
over therefore cannot make the proxy trust anything the list does not sign. Limits: delegated
roles are checked one level deep and without tracking their version (the list of i3cm-org uses
no delegation today), and controller and proxy share one implementation of the checks
([decisions/0019](decisions/0019-own-checks-of-list-and-signatures.md)).

Image signatures made with a fixed key (cosign, without a transparency log) are verified by the
`cosign` crate when an image target names a key. Module packages carry their own signatures,
which the kernel checks against `trusted-keys`; the proxy writes that file, not the controller.

Operators can trust lists of their own beside the list of i3cm-org, for their own registries
and module prefixes ([operator/lists-and-packages.md](operator/lists-and-packages.md)). Format
of targets and releases: [developer/signed-list.md](developer/signed-list.md).

## The choice of the release

The proxy holds the chosen release (`release`) and the one before it (`previousRelease`), each
with its set name, serial, kernel features, image per role and version per role. This choice is
the only source the controller renders containers from. After every start it reads the choice
back (`GET /i3cm/trust`); it never trusts its own memory of what was chosen.

- **Before the instance is ready**, the controller asks for the release that matches its own
  version (the highest `serial` among releases that are not withdrawn and whose `start.min` ≤
  version ≤ `start.max`). Once something has been created (a container of the base set or a
  data volume), the start only asks for the existing choice again.
- **After ready**, the proxy takes no other choice, not even a higher serial of the same set,
  without an approval from the person at the machine. That approval belongs to `upgrade`, which
  is *planned*; until then a newer release only shows as `notice release.newer`. The rule
  applies to every role and to every other serial: nothing in an instance is updated on its
  own. Until `upgrade` exists, no correction reaches a ready instance.
- **Images of the choice and of the previous choice stay valid on their own**, even when the
  list withdraws them or expires. A running instance is never left without images it may use.

## The admin socket and approvals

The controller is the side the admin socket protects against. Calls that widen what the proxy
allows (a one-time invitation for another account, a package for a development instance, a
list of one's own, a reset) come only from the exec side of a command, which a person started
at the machine, and they carry the values from that person's call, never values the controller
names. The commands follow four steps: the controller prepares and checks; the exec side grants
the approval at the admin socket; the controller carries it out, after checking the proxy's
state; on failure the exec side takes the approval back (`POST /admin/revoke-once`). One-time
approvals have an id, expire after 10 minutes, at most 8 are open per kind, and the proxy
strikes an approval before it forwards the call that uses it.

## The gate and the reset window

`reset-state` sets the controller's state aside and lets the instance begin again, without
data. While it runs, the proxy is frozen for the controller: only `GET` calls and short `stop`
calls (for containers of the instance, never its own, with `t` ≤ 10 or without `t`) pass;
everything else gets `409 reset.in_progress`. The window opens at the proxy and closes only at
the admin socket.

To make the window hold, every changing call takes the read side of a lock, the *gate*, from the
end of reading its body until its effect is decided and forwarded. The reset calls take the
write side. When the proxy has answered the start of a reset, no older decision is still on its
way to the runtime. Details and time limits:
[developer/proxy-interface.md](developer/proxy-interface.md#the-reset-window-and-the-gate).

## Backups

`backup` writes a dump of the database, the files and the modules into a new volume
`P-backup-<UTC time>`, reads it back and closes it with `manifest.json`. The proxy keeps the
name of the one open backup volume. Only that volume may be deleted (after a failed run), and a
closed backup is never opened, written or deleted through `i3cm-start` again. Restoring a backup
is *planned*. See [operator/backup-and-reset.md](operator/backup-and-reset.md).

## The crates

| Crate | Purpose |
|---|---|
| `i3cm-start` | the program: PID 1, the roles `proxyd` and `controld`, the exec side of the commands |
| `controld` | the controller: stages, reconcile, commands, client of the proxy and the kernel |
| `proxyd` | the socket proxy (threads and Unix sockets from the standard library; no async runtime) |
| `policy` | the rules: templates per role, names, labels, images, the allowed endpoints |
| `trustcheck` | offline verification of signed lists (canonical JSON, ed25519, target formats) |
| `tuf` | the controller's TUF client |
| `cosign` | verification of image signatures made with a fixed key |

The proxy depends on `policy`, `trustcheck`, `serde`, `serde_json` and `sha2`. It has no async
runtime, no TLS library and no network access.
