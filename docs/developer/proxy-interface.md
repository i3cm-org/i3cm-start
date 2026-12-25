# The proxy interface

`proxyd` holds the runtime socket and exposes two sockets of its own. Both speak HTTP/1.1 over a
Unix socket. This page lists every call the proxy accepts, how it answers, and the codes it
uses. The rules themselves (templates per role, names, labels, images) live in the `policy`
crate; its tests pin the set of allowed paths.

| Socket | Caller (checked with `SO_PEERCRED`) | Purpose |
|---|---|---|
| `/run/i3cm/proxy.sock` | user 10001 only: the controller | runtime calls under `/v1.44/`, filtered by `policy`, and the proxy's own operations under `/i3cm/` |
| `/run/i3cm/proxy-admin.sock` | user 0 only: the exec side of a command | calls that change what the proxy trusts or allows, under `/admin/` |

Anything not listed here is refused with `403 endpoint.not_allowed`, including every path below
`/admin/` at `proxy.sock`.

## General rules

- **Headers:** only `Host`, `User-Agent`, `Accept`, `Accept-Encoding`, `Content-Type`,
  `Content-Length` and `Connection`. A body needs a `Content-Length` within the limit of the call.
- **Paths:** one API version, `/v1.44/`. Path segments may hold only `[A-Za-z0-9._:@-]`; a `%`
  anywhere in the path is refused. There is no normalization the caller could use to reach
  another path.
- **Query:** only the keys a call names. A key given twice and a broken percent-encoding are
  refused. Values are judged after decoding. The proxy's own operations take no query at all.
- **Bodies:** strict JSON. Unknown fields, duplicate keys and fields that differ only in case
  are refused (`400 body.invalid` for the proxy's own operations). A call without a body must
  send none.
- **Errors** of the proxy have the form
  `{"code": "<id>", "message": "<id>: <text>"}`, with the status from the table at the end of
  this page. Answers of the runtime are passed on after filtering.
- **Time limits:** each request has 60 s from its first byte to its complete body, and the
  caller has 60 s to take each write of an answer.

## Runtime calls at `proxy.sock`

Every call names an object of this instance: a container, network or volume whose
`i3cm.instance` label names the proxy's instance. A container id is forwarded as the full id
the proxy resolved.

| Call | Allowed query | Rule |
|---|---|---|
| `GET /_ping`, `/version`, `/info` | — | as is |
| `GET /containers/json` | `all`, `filters` | the proxy replaces `filters` with the label of the instance and filters the answer too |
| `POST /containers/create` | `name` (required) | the body must match the template of the container's role exactly; see [Create](#create) |
| `GET /containers/{id}/json` | — | own containers only |
| `GET /containers/{id}/logs` | `stdout`, `stderr`, `timestamps`, `tail` (required, ≤ 10000), `since`, `until` | never `follow`; logs of a `kernel-cli` one-shot can be read only once |
| `GET /containers/{id}/stats` | `stream=false` (required), `one-shot` | |
| `GET /containers/{id}/top` | `ps_args=-eo huser,hgroup,pid` exactly | |
| `POST /containers/{id}/start` | — | never for helpers that are only written into (`pkg`, `secret`); one-shots start once (`start.once`), and the checks of the create are repeated against the current state |
| `POST /containers/{id}/stop` | `t` ≤ 600: one to four decimal digits after decoding, nothing else (no sign, no space) | |
| `DELETE /containers/{id}` | — | never `force` or `v` |
| `PUT /containers/{id}/archive` | `path` (fixed per target) | only into a never-started helper: `pkg` (packages), `secret` (secrets), or `db-cli` carrying the open backup volume (`manifest.json`, exactly once); the archive itself is checked (one regular file, owner, mode, size) |
| `GET`/`HEAD /containers/{id}/archive` | — | never; the proxy reads one result file itself (`take-file`) |
| `POST /images/create` | `fromImage` only | only images of a trusted list, by digest, from a registry the list allows; spellings of a registry are normalized before the check |
| `GET /images/json`, `GET /images/{name}/json` | `all`, `filters`, `digests` / — | |
| `DELETE /images/{ref}` | `force=false`, `noprune=false` at most | only by digest (`sha256:<hex>` or `<name>@sha256:<hex>`) of an image the proxy knows from a list or from a pull |
| `POST /networks/create` | — | names and options from the fixed set; subnets must be private, /24 to /29, and must not overlap the routes of the host or `--avoid-subnet` |
| `GET /networks`, `GET /volumes` | `filters` | filter replaced with the label of the instance |
| `GET /networks/{id}`, `GET /volumes/{name}` | — | an object without the label of the instance answers `404` |
| `DELETE /networks/{id}` | — | own networks only |
| `POST /networks/{id}/connect`, `…/disconnect` | — | never; the proxy connects only its own container (`self-connect`) |
| `POST /volumes/create` | — | names, labels and drivers from the fixed set; a new backup volume only under the backup rule; a data volume (`P_pgdata`, `P_modules`, `P_data`) only before ready (`volume.after_ready`) |
| `DELETE /volumes/{name}` | — | never a data volume (`P_pgdata`, `P_modules`, `P_data`) and never a closed backup; the open backup volume only under the backup lock |

### Create

`POST /containers/create` is checked against the template of the role named in the
`i3cm.role` label:

- **Name** after the scheme of its role, and **labels** exactly as the template sets them,
  with `i3cm.spec` equal to the template's hash.
- **Image:** pinned by digest. It must be the image of the choice for base-set roles and for the
  helpers bound to them (`kernel-cli` and `pkg` to the kernel image, `db-cli` to the database
  image; `secret`, `relay` and `egress` to the drone image). Otherwise the image must be in a
  trusted list with that role (`image.not_in_release`).
- **User, capabilities, `ReadonlyRootfs`, `SecurityOpt`** (`no-new-privileges`,
  `label=disable`, never a relabel suffix such as `:z`).
- **Mounts:** only volumes of this instance and of the role's deployment, never a bind mount
  from the host, never the runtime socket.
- **Networks, ports:** ports only on `127.0.0.1`, and only from the configured selection.
- **Environment:** fixed or from rules, never `I3CM_OPERATOR_TOKEN`.
- **`LogConfig`:** never `journald`.
- **Sysctls:** only `net.ipv4.ip_unprivileged_port_start=443`, and only for `egress`.
- **`UsernsMode`:** the UID block of the deployment.
- **Ulimits:** fixed per role.
- **Foreign objects:** before creating, the proxy looks the name up without a label filter. If
  an object without the label of the instance holds the name, it answers
  `409 state.foreign_container` itself and touches nothing.

## The proxy's own operations at `proxy.sock`

These never reach the runtime as such.

| Call | Body | Answer and rules |
|---|---|---|
| `GET /i3cm/trust` | — | `highestTime`; per list `rootVersion`, `targetsVersion`, `targetsExpires`; `release` and `previousRelease`, each `{"set", "serial", "features": […], "images": {"<role>": "<name>@sha256:<hex>"}, "versions": {"<role>": "<version>"}}` or `null`; `serialFloor`, the lowest serial a choice may have (the serial of the choice, or after a `reset-state` the serial the emptied choice had; it never falls). No documents and no keys |
| `GET /i3cm/runtime-distribution` | — | `{"distribution": "fedora", "variant": "podman-machine-os"}`: the two values of `host.distribution` in `GET /v1.44/libpod/info`, which the proxy reads itself at the runtime's socket (only this form, with the version prefix; without it the path does not exist on Podman), with the same size limit as `/info`. Each value at most 64 characters; a missing `variant` is `""`. Read strictly by type: `host.distribution` an object, `distribution` a string, `variant` a string or absent; anything else is unreadable. Nothing else of that answer leaves the proxy. On a runtime that is not Podman `409 runtime.not_podman`, without asking the runtime; no readable answer `502 runtime.distribution_unreadable`. Only reading, also in the window of a `reset-state`. Held as long as the probe of the runtime (one minute) and expires with it, and with every `GET /info` the controller reads, so the controller never judges a fresh `/info` together with an older distribution; an unreadable answer is not held. If the runtime cannot be reached at its socket, the proxy says `502 runtime.unavailable`, which the controller treats as an unreachable runtime, not as a refusal. Only `GET`, without query or body; not at `proxy-admin.sock`. Used by the controller's check of the runtime (rootless, or root only inside the VM of a `podman machine`). The libpod API itself stays closed to the controller (`403 path.libpod`), with or without the prefix |
| `GET /i3cm/runtime-ids` | — | `{"uids": 65536, "gids": 65536}`: how many subordinate UIDs and GIDs a Podman can map, the sizes of `host.idMappings.uidmap` and `gidmap` in `GET /v1.44/libpod/info` without container id 0. The ranges themselves do not leave the proxy. On a runtime that is not Podman `409 runtime.not_podman`, without asking the runtime; no readable answer `502 runtime.ids_unreadable`, which the controller treats as "not known", not as too few. If the runtime cannot be reached at its socket, `502 runtime.unavailable`. Only reading, also in the window of a `reset-state`. Read anew each time. Only `GET`, without query or body; not at `proxy-admin.sock` |
| `GET /i3cm/self` | — | `{"ready", "reset", "imageId", "repoDigests", "listed": "yes"\|"no"\|"unverifiable", "version", "durable", "hardened"}`. Every answer of this call, errors included (`403 self.not_self`, `502`), carries `ready` and `reset`. `hardened` is judged by the effect: what PID 1 read about itself when it started, before it limited itself (no capability in the bounding set beyond SETUID and SETGID, no new privileges; handed over as `container` in `proxyd.json`), and two fields of `inspect` of the own container (`ReadonlyRootfs`, `Privileged`). How the start command spelled it (`CapDrop`, `CapAdd`, `SecurityOpt`) is not read; a value that is missing gives `false` |
| `POST /i3cm/trust-update` | the verified documents of one list | `{"list", "rootVersion", "targetsVersion", "images", "packages", "dropped": […]}`; the proxy verifies everything again (`trust.*`) |
| `POST /i3cm/release` | `{"set", "dropPrevious": false, "keepPrevious": false}` | `{"set", "serial", "features"}`; see [Release choice](#release-choice) |
| `POST /i3cm/ready` | empty | `{"ready": true}`; one way, repeatable |
| `POST /i3cm/persons` | `{"persons": [{"tenant", "login"}]}`, at most 8 | only before ready (`persons.after_ready`); replaces the list |
| `POST /i3cm/host` | `{"host": "<id>"}` | once, while empty (`host.set`) |
| `POST /i3cm/deployment` | `{"id", "block"}` | announces a deployment with its UID block (block 2 or higher; `block.in_use`) |
| `POST /i3cm/self-connect` | empty | connects the proxy's own container to `P-ctl`; repeatable |
| `POST /i3cm/take-file` | empty | the one result file of a `kernel-cli` one-shot, at most 16 KiB, once |
| `POST /i3cm/check-create` | query and body as `containers/create` | a dry run: the same checks as the create, without effect and without logging the body; `200 {"allowed": true}` or the refusal the create would get. The container of the same name does not count against the number per role. Base-set roles only |

### Release choice

- After ready, a higher `serial` of the chosen set (with an approval, *planned*) moves the current
  choice to `previousRelease`. With `keepPrevious: true` the current previous release stays and
  the replaced choice is dropped.
- `dropPrevious: true` with the set of the choice drops the previous release and needs no
  approval. With another set it is refused (`release.drop_other`). Both switches together give
  `400 body.invalid`.
- Before ready, the proxy takes the choice the controller asks for, if a matching release exists,
  as long as nothing of the instance is created: no container of the roles `db`, `kernel`, `ui`
  of the base set and no data volume, each with the label of the instance. Otherwise another
  set or a higher serial gets `409 release.fixed`, and the controller waits with
  `release.gone`. The proxy reads the runtime for this under the gate, within 10 s; without an
  answer `502 runtime.unavailable`, nothing changed. With no choice yet, the first one is always
  taken. Before ready a replaced choice never becomes the previous one.
- After ready it takes only the existing choice again (`200`). Any other set, or the same set
  with a higher serial, needs a one-time approval (`release.not_approved`); the approval belongs
  to `upgrade`, which is *planned*. If no choice was made yet, the first one is taken once without
  approval. This applies to every role.
- Asking for the existing choice decides on the proxy's state: if the list has struck or
  withdrawn the set meanwhile, the answer is still `200` with the choice, and nothing changes.

## Admin calls at `proxy-admin.sock`

Every change writes `latch.json` anew and a line `proxy: admin <call>` to stderr.

| Call | Body | Effect | Used by |
|---|---|---|---|
| `GET /admin/state` | — | the proxy's state (`latch.json` without its checksum); no secrets | `list-certs`, `confirm-cert`, `reset-state` |
| `POST /admin/invite` | `{"tenant", "login"}` | one-time approval of a `kernel-cli invite` for this pair; `{"id"}` | `invite` for another account |
| `POST /admin/dev-install` | `{"file", "sha256"}` | one-time approval of this file for `pkg`; development instances only (`admin.not_development`); not under a reserved module prefix | `dev-install` |
| `POST /admin/revoke-once` | `{"kind": "invite"\|"dev", "id"}` | strikes exactly this approval; `200` if it is gone already | after a failed command |
| `POST /admin/cert-add` | `{"name", "url", "registries", "modulePrefix", "moduleKeys", "root"}` | notes a list of one's own as pending, after the offline checks; prefixes are checked against all other lists, pending ones included; the answer names `rootSha256` | `add-cert` |
| `POST /admin/cert-confirm` | `{"name", "url", "registries", "modulePrefix", "moduleKeys", "rootSha256"}`, all required | pending → trusted, only if the entry under the name holds exactly these values (lists in their order; compared under the lock that is held until the list is in force); the offline checks run again against the state at that moment. Other values: `409 cert.name_taken`, nothing changed. The same values already trusted: `200` with `unchanged` | `confirm-cert` |
| `POST /admin/cert-remove` | `{"name"}` | strikes the list, its prefixes, keys and tables | `remove-cert` |
| `POST /admin/reset-state` | `{"id"}`, exactly 32 lowercase hex digits | begins a reset; see below | `reset-state` |
| `POST /admin/reset-abort` | `{"id"}` | restores what the proxy recorded before the reset and closes the window | `reset-state --abort` |
| `POST /admin/reset-done` | `{"id"}` | checks the data volumes again and closes the window; the state is "before ready" | `reset-state` |
| `POST /admin/forget-list-versions` | `{"list"}` | sets the targets version of this one list back to 0 (`trust.unknown_list`) | `trust-reset` |
| `POST /admin/persons`, `/admin/mode`, `/admin/release-approve`, `/admin/rejoin` | — | refused with `403 admin.not_built` until the commands that use them are built (*planned*) | — |

**One-time approvals** (`invite`, `dev-install`) have a 128-bit id, expire after 10 minutes, and
at most 8 are open per kind (`admin.too_many`). Age is measured against the later of the clock
and the highest time the proxy has seen, and against a boot-time clock; both must allow the
approval. The proxy strikes an approval under its lock before it forwards the call that uses it,
and never puts it back.

## The reset window and the gate

`POST /admin/reset-state` (the second step of `reset-state`):

1. The proxy checks itself whether a data volume (`P_pgdata`, `P_modules`, `P_data`) of the
   instance exists: then `403 reset.data_present` and nothing changes. Then whether any
   container with the label of the instance exists: then `403 reset.containers_present`, the
   message names them, and nothing changes. If the runtime does not answer both listings within
   10 s: `502 runtime.unavailable`.
2. A reset with another id under way: `409 reset.in_progress`. The same id again: `200`, no
   change.
3. Otherwise it records `ready`, `persons`, `host`, `release` and `previousRelease` as they
   were, sets "before ready", empties `persons`, the approvals, `host`, `release` and
   `previousRelease`, keeps the serial of the emptied choice as `serialFloor`, and opens the
   window. Lists of one's own and the list versions stay. `reset-abort` restores what was
   recorded; `serialFloor` stays.

**While the window is open**, `proxy.sock` takes only `GET` calls and
`POST /v1.44/containers/{id}/stop` for containers of the instance (never the proxy's own),
with `t` ≤ 10 or without `t`. Everything else gets `409 reset.in_progress`. At the admin socket
only `GET /admin/state` and the three `reset-*` calls pass. Only `reset-done` and `reset-abort`
close the window.

**The gate** makes the window hold for calls that were already under way:

- Every changing call (at both sockets) takes the read side of the gate after its body is read
  and holds it until its answer is decided: through the decision, the write of the state and
  the forward to the runtime, up to the runtime's answer (for `images/create`, up to the head of
  the answer). It checks `reset` again under the gate. A body held back does not hold the gate,
  and neither does an answer nobody reads.
- `reset-state`, `reset-abort` and `reset-done` take the write side. They wait at most 30 s;
  otherwise `409 reset.busy` and nothing changes. The command on the exec side tries again by
  itself for up to 10 minutes.
- While a writer waits, new changing calls get `409 reset.busy` at once. After a writer gave up,
  this refusal goes on until a `reset-*` call gets the gate, or until `gate_refuse_max` (10
  minutes from the first writer that gave up; a later one does not lengthen it) is over. It
  does not end when the last holder is done: so the repeated command finds the gate empty.
- Order of a changing call: check the refusal, take the read side, set it free at the end on
  every exit (also when the call fails or its connection breaks). A call whose client went
  away holds the gate until the runtime has answered it, and not longer.
- Lock order: gate, then the backup lock, then the state. The check of the data volumes under
  the gate has a deadline of 10 s (`502` if the runtime does not answer).

The time limits are fields of the proxy's configuration (`gate_wait`, `gate_refuse_max`,
`gate_runtime_deadline`, `answer_timeout`), so tests can shorten them; there is no switch for
them on the command line.

## Backups at the proxy

- The proxy keeps the name of the one open backup volume (`backupOpen`) and the highest name it
  ever closed (`backupClosedUpTo`).
- A new backup volume is accepted only if all three hold, under one lock: the runtime does not
  know the name (`409 backup.exists`); the name is later than `backupClosedUpTo`; and no backup
  is open (`backup.open`).
- The name must not lie more than 60 s ahead of the proxy's clock (`backup.name_invalid`).
- The proxy sets `i3cm.role=backup` on the volume itself.
- The proxy checks `manifest.json` against its state and the images of the base containers: `format` 1 and
  `complete` true; `instance` and `start` of this instance and build; `kernelDigest` and
  `dbDigest` equal to the images of the containers `kernel` and `db` of the base set (running or
  stopped), as `inspect` names them (read under the gate, within 10 s, else `502 runtime.unavailable`); those images
  belong to the choice or the previous choice, and `release`, `serial`, `kernel` and
  `postgresMajor` are those of the same one. Otherwise `403 archive.content`, and the backup stays
  open. Without a choice no manifest is taken. The proxy cannot check `mode`, `development`,
  `created` and the checksums in `files`.
- Writing `manifest.json` into the open volume closes it, exactly once. A second write gets
  `403 archive.backup`. While a backup writer runs, closing is refused
  (`409 backup.writer_running`).

## Status per code

| Status | Codes |
|---|---|
| `400` | `body.invalid` |
| `403` | every refusal by a rule: `endpoint.not_allowed`, `query.*`, `admin.*`, `persons.after_ready`, `release.*`, `trust.*`, `reset.data_present`, `reset.containers_present`, `backup.open`, `backup.name_invalid`, `start.once`, `image.not_in_release`, `self.not_self`, `volume.*`, `archive.*` |
| `404` | `cert.unknown`, `cert.not_pending`; an object of another instance at inspect |
| `409` | `cert.name_taken`, `reset.in_progress`, `reset.busy`, `release.fixed`, `backup.exists`, `backup.writer_running`, `state.foreign_container`, `runtime.not_podman` |
| `500`, `502` | the state could not be written; the runtime does not answer, or answers wrongly; always `502`: `runtime.distribution_unreadable` |

`runtime.not_podman` is `409`, not `403`: the call is allowed and breaks no rule, it only does
not fit the state, here the kind of runtime. Unlike the other `409` codes it is no conflict about
a name or a running operation, and trying again changes nothing. The controller does not call
it on Docker; if it gets `409` anyway, it counts the runtime as root on the computer, as for
`502`.
