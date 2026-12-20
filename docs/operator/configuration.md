# Configuration

`i3cm-start` reads no configuration file you write. Its settings are the switches of the first
start, which it stores and compares at every later start (except `--avoid-subnet` and
`--restore`, see below). Everything else is state it keeps
itself.

## Start switches

The full table is in the [README](../../README.md#switches). Built in this release:

| Switch | Meaning | Default |
|---|---|---|
| `up single --development` | single seat, development instance: `127.0.0.1` only, no TLS, unsigned module packages accepted. Required for `single` for now | — |
| `--tenant <name>` | working tenant the start creates | `dev` with `--development`, otherwise `main` |
| `--login <login>` | login of the first person, who becomes the operator | `admin` |
| `--port <n>` | port of the UI at `127.0.0.1` | 8090 |
| `--instance <name>` | name of the instance (`[a-z][a-z0-9]{0,11}`; not `start`, `basis`, `runner`, `assets`, `backup`) | `i3cm` |
| `--avoid-subnet <CIDR>` | an IPv4 network of the host that no network of the instance may overlap (LAN, VPN); up to eight times | none |
| `up` without a profile | continue an instance that already has a state, in its stored profile | — |

*Planned:*

- `up backend` with `--name`, `--operator`, `--behind-proxy`, `--http-port`, `--https-port` and
  `--tls-cert`: the switches are parsed, and the start halts with `start.profile_unavailable`.
- `--replace` belongs to the starter; on the lasting container it halts with `call.invalid`.
- `--restore <volume>` is not built yet: a start with it halts with
  `start.restore_unavailable` and creates nothing. Start without it for an empty instance.

The command takes no secret as an argument and asks no question. At the first start the
switches are written to `ctl/start.yaml`. A later start with other switches halts with
`start.args_differ` and changes nothing. `--avoid-subnet` and `--restore` are not stored in
`start.yaml` and are not part of this comparison: `--avoid-subnet` applies to the start it is
given to.

## `ctl/start.yaml`

One key per line, each value in JSON notation (valid YAML). It holds no secrets.

| Key | Meaning |
|---|---|
| `format` | always 1 |
| `instance`, `mode`, `development` | name, profile (`single` or `backend`; any other value, such as `solo` from an earlier build, halts with `state.invalid`), development instance |
| `listen`, `tls` | `loopback` or `public`; `none`, `acme`, `cert` or `external` |
| `port`, `publicName`, `behindProxy`, `httpPort`, `httpsPort`, `tlsCert` | how the instance is reached |
| `tenant`, `login`, `operator`, `operatorTenant` | the working tenant and the first person (no operator tenant in this build: `null`) |
| `release`, `previousRelease` | what the controller last chose; for display only, the proxy's choice decides |
| `stopped` | `stop-all` is in force |
| `timeZone` | time zone of the kernel (`UTC`) |
| `limits` | size classes of the base set: database `M`, kernel `L`, entrance `S`, UI `S` |

Do not edit the file. A change is either refused at the next start or takes no effect.

## The state volume

`/var/lib/i3cm-start`, the volume `i3cm-start-state` (or `i3cm-start-<name>-state`). Create it
with the label `i3cm.start=<instance>`; a volume without the label is treated as foreign.

| Path | Owner | Content |
|---|---|---|
| `ctl/start.yaml` | controller | the start switches (above) |
| `ctl/stage.json` | controller | finished stages, `ready`, packages installed for the choice |
| `ctl/op.json` | controller | an open multi-step operation (kernel restart, repair, backup) and its step |
| `ctl/secrets/` | controller | `db-password`, start tokens, `invite-<tenant>-<login>.txt` (mode 0600) |
| `ctl/trust/lists/<name>/` | controller | lists of your own and their TUF cache |
| `ctl/log/host-actions.jsonl` | controller | one line per changing command (a record of what was done, not an audit) |
| `ctl/incoming/` | controller | input of `add-cert` and `dev-install`, copied from stdin |
| `ctl/clock.json`, `images.json`, `dev-installed.json`, `issued.json` | controller | highest time seen, images this instance pulled, packages from `dev-install`, marks of start tokens |
| `proxy/latch.json` | proxy | what the proxy holds: instance, modes, `ready`, persons, the choice of the release, approvals, lists of your own, list versions, backup state, a begun reset; with a checksum |
| `proxy/trust.json` | proxy | the verified tables of the trusted lists |
| `ctl.discarded-<UTC time>-<id>/` | — | a state set aside by `reset-state`. It contains secrets; remove it yourself when you no longer need it |

`ctl/` has mode 0700 and belongs to user 10001; `proxy/` has mode 0700 and belongs to user 0.
The volume is not part of a backup.

## Time limits

None of these can be changed from the command line.

| What | Limit |
|---|---|
| a database or kernel becoming healthy | 120 s |
| a one-shot container (`kernel-cli`, `db-cli`) | 600 s |
| retry after `waiting` or a failed pass | 60 s |
| refresh of the signed lists (of i3cm-org and your own) | every hour |
| reconcile of the base set after ready | every 300 s |
| one-time approval at the proxy | 10 minutes, at most 8 open per kind |
| invitation link | `--ttl`, 1 to 72 hours, default 72 |
| request at the proxy, head and body | 60 s; 30 s per read |
| a caller taking an answer of the proxy | 60 s |
| the reset gate | 30 s for a reset call to get it; 10 s for the runtime to list the data volumes; refusal of new calls for at most 10 minutes after a writer gave up |
| stop of the container | 20 s for the controller (15 s of them to revoke start tokens; without a start token to revoke it ends within 2 s, in every state, also while it waits), 5 s for the proxy: use `--stop-timeout 30` |
| restart of a crashed process | 1 s doubling to 60 s; `child.crash_loop` after three ends in the first second, at a 60 s pause, or after more than twelve ends of the controller with exit 0 within 60 s |
| `reset-state` waiting for calls under way | up to 10 minutes of new tries, each waiting up to 30 s at the proxy |
| clock of the host | a lag of more than 24 hours behind the highest time seen halts with `clock.backwards` |

## Sizes

| Input | Limit |
|---|---|
| `root.json` for `add-cert` | 1 MiB |
| package for `dev-install` | 256 MiB |
| persons the proxy knows | 8 |
| tenant and login in file names | 56 bytes each |
| file names | `[A-Za-z0-9._-]`, no leading dot, at most 128 bytes |
| short names of lists | `[a-z][a-z0-9]{1,11}` |
| instance names | `[a-z][a-z0-9]{0,11}`, see `--instance` |
