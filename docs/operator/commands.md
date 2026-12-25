# Commands

All commands run inside the container:

```sh
podman exec i3cm-start i3cm-start <command> [switches]       # or: docker exec …
podman exec -it i3cm-start i3cm-start <command> …            # for commands that need a terminal
```

With `--instance <name>` the container is `i3cm-start-<name>`. Every command takes `--json`
(one JSON object on stdout, see [../developer/output-lines.md](../developer/output-lines.md)).
`help` lists all commands, including the ones this build does not have yet;
`help <command>` shows one usage line.
Characters that would move the cursor or hide text are printed as `\u` and their number.

Commands marked **A** talk to the proxy's admin socket. They work only as user 0 in the
container, which is the default of `exec`; otherwise they end with exit 3. Their values come from
your call, never from the controller ([../architecture.md](../architecture.md#the-admin-socket-and-approvals)).
Commands marked **T** need a terminal at stdin and stdout (`exec -it`); without one they end
with exit 2 `terminal.missing`.

## Reading

| Command | What it does |
|---|---|
| `status [--resources] [--json]` | profile, stage, runtime, chosen and running release, trusted lists with expiry, base set, open operation, messages, paths of files with secrets (only the paths). `--resources`: every container, network and volume of the instance. During the start: exit 10 with the full output; while the start waits, exit 3 with the code of the wait, the full output and a line `waiting` with the reason and the next step (`waiting` in the data). With a named case open: exit 4 in text form, 0 with `--json` |
| `check [--json]` | the prerequisites of the host and the runtime, each `ok`, `notice`, missing (with the next step) or open; exit 3 if something is missing. The item `runtime.rootless` is `ok` for Podman rootless; `notice` with code `runtime.no_signature_check` for Docker rootless; `notice` with code `runtime.root_in_vm` for Docker Desktop and for Podman in rootful mode inside a `podman machine` (Docker Desktop adds an item `runtime.no_signature_check`); a runtime with root on the computer is the missing item `runtime.root_socket`, whose next step ends, in the text and in `--json`, with the way back: remove this container on the runtime it runs on before you change the runtime, then run the start command again with the new socket. For Podman rootless the item `runtime.subordinate_ids` says whether the user has the 65536 subordinate UIDs and GIDs the base set needs (`notice` if the runtime does not name them). A notice does not change the exit. `check` also runs before `ready`; while the start waits, the code it waits with is listed as a missing item |
| `catalog [--json]` | what the verified list of i3cm-org offers (lists of your own are not shown in this build): per module its name, version, short text and whether it is part of the release; with `--json` also the `imageBytes` field of the images, as it stands. Only the `summary` and `imageBytes` fields of the list are read; nothing is fetched |
| A `list-certs [--json]` | the lists the proxy trusts or has noted, each `trusted`, `pending`, `trusted by the proxy, unknown to the controller` or `known to the controller only` |
| `version [--json]`, `help [<command>]` | always work, also while a case is open |

## Changing

| Command | What it does |
|---|---|
| A `invite [<login>] [--tenant <t>] [--ttl <h>] [--print]` | a new invitation link. Without `<login>` and `--tenant`: the first person in the working tenant of the start. Another account needs both. The link goes into `ctl/secrets/invite-<tenant>-<login>.txt`; the answer names the file and the expiry. **T** with `--print`: the link itself, on your terminal only. Valid once, for `--ttl` hours (1 to 72, default 72) |
| `stop-all` | stops all containers of the instance in order; the reconcile starts nothing until `start-all`. Twice: 0 |
| `start-all` | lifts `stop-all` and starts the base set in order (database, kernel, UI); finishes an open kernel restart first. Twice: 0 |
| `repair [--confirm]` | shows, per container of the base set, how it differs from the choice (exit 0). With `--confirm` it replaces the containers that drifted; see below |
| `backup` | a checked backup into a new volume `P-backup-<UTC time>`; see [backup-and-reset.md](backup-and-reset.md) |
| A `reset-state --confirm` \| `reset-state --abort` | sets the controller's state aside and begins again, without data; or aborts a begun reset. Only in the cases that name it, and only when no container and no data volume of the instance is left (exit 3 `reset.containers_present`, `reset.data_present`). It may wait up to 10 minutes and 30 s for calls under way, with one line per minute; see [backup-and-reset.md](backup-and-reset.md#reset-state) |
| A `trust-reset --list <name> --confirm` | the proxy forgets the version of one list; the way out of `trust.stale`; see [backup-and-reset.md](backup-and-reset.md#trust-reset) |
| A `add-cert --name <k> --url <u> --registry <p>… [--module-prefix <m>] [--module-key <hex>]… --expect-sha256 <hex>` | notes a list of your own; its `root.json` comes on stdin (at most 1 MiB) |
| A T `confirm-cert --name <k>` | puts a noted list into force after you type its name again. It asks the controller before it shows anything and again after you typed; if the controller refuses then, nothing was changed. Exit 10: the proxy trusts the list already, but the controller did not finish; run the same command again, it does not ask again (with `confirm.mismatch` instead: remove the list and add it again). Only what was shown is put in force: if the list was changed while you typed, exit 8 `confirm.mismatch`, and this command put nothing in force; look at `list-certs --json`, then run the command again, or `remove-cert` if the values are not yours. The same exit if the controller holds other values than the proxy shows: remove the list and add it again (exit 10 if the proxy trusted the list before this was found) |
| A `remove-cert --name <k> [--confirm]` | removes a list of your own; with images or packages still depending on it only with `--confirm` |
| A `dev-install <name>-<version>.tar.gz` | development instances only: installs a module package you built; the package comes on stdin (at most 256 MiB) |

Lists of your own and `dev-install` are described in
[lists-and-packages.md](lists-and-packages.md).

## Planned

`upgrade <set> --confirm`, `mode backend …` / `mode single --confirm`, `restore <volume>
--confirm`, `adopt`, `rejoin`, `secret <deployment> <name>` and `secret --basis tls` exist in
`help` and answer exit 1 `command.not_implemented`.

There is deliberately no command that deletes data. To remove an instance or old backups, list
them with `status --resources` and remove them with your runtime.

## `invite` in detail

- **The first person** (the one named at the start with `--login`) can always get a new link in
  the working tenant of the start (`--tenant` of the start, default `dev` on a development
  instance).
- **Another account** needs the login and `--tenant`, also in the tenant of the start; tenant
  and login are letters, digits and `-`, starting with a letter or digit, at most 56 bytes each.
  `invite` then grants the proxy a one-time approval for exactly this pair: valid 10 minutes,
  struck when used or when the command fails.
- `--operator` (the first person in an operator tenant) answers exit 3
  `invite.no_operator_tenant`: this build creates no operator tenant yet. *Planned:* with the
  operator tenant, `invite` without `--tenant` will mean the operator tenant, and `--tenant` the
  working tenant.
- **An older link stays valid** until it expires. The kernel of this release cannot revoke an
  open invitation, and there is no command for it. The answer says so, with the latest expiry of
  the older link. Treat links like passwords.
- After `stop-all`: exit 3 `instance.stopped`.
- `invite` invites people only. Agents join a running instance through the invitation dialog of
  the kernel's UI.

## `repair` in detail

`repair` compares each container of the base set with what the choice renders. Without
`--confirm` it only shows:

- one row per container, with its image;
- `replaceable: false` and the code `image.not_in_release` for a container whose image is
  neither in the choice nor in the previous choice.

`repair --confirm` checks everything before it stops anything:

1. For every container to replace: the old image is in the choice or the previous choice, the
   new image is present locally, and the proxy would allow the create (`POST /i3cm/check-create`).
2. If any check fails: exit 3, nothing stopped, nothing deleted. A container outside both
   choices is never replaced (exit 3 `image.not_in_release`).
3. Only then are the containers replaced, one by one, with the intent written to `op.json`.

If the runtime refuses a create halfway, `repair` ends with exit 1 `repair.incomplete`.
`op.json` stays open and the start shows `waiting repair.incomplete` with the container and the
reason. The reconcile and another `repair --confirm` continue it with the names already in
`op.json`; drift found meanwhile is taken by the next call. Before the choice and its images are
taken in this process, `repair` ends with exit 3 (`start.no_release` or `image.not_available`).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | done, or nothing to do |
| 1 | error without a class of its own (also `command.not_implemented`) |
| 2 | wrong call: command, switch, form of a value; a command that needs a terminal without one |
| 3 | a prerequisite is missing; nothing was changed (also `reset.containers_present` and `proxy.unavailable`). While the start waits with a code: `status` and the commands that are refused, with that code (not `version`, `help`, `reset-state`, `trust-reset`; `check` runs and lists the code as missing) |
| 4 | halted: a named case is open and a person has to decide ([halts.md](halts.md)) |
| 5 | busy: another operation runs, the start still runs and does not wait, or a reset is under way |
| 6 | the kernel is not reachable for the moment |
| 7 | the list, a signature, a digest or a checksum was refused; also `admin.mismatch` |
| 8 | `--confirm` is missing, or what you typed at the terminal does not match, or the list is no longer the one `confirm-cert` showed |
| 9 | failed and rolled back: the state from before holds again |
| 10 | `status` while the start is still running and does not wait (`start.in_stage`) or a multi-step operation is open (`operation.running`); `confirm-cert` when the proxy trusts the list but the controller did not finish (run the same command again; with `confirm.mismatch` remove the list and add it again) |

The first rule that applies decides:

1. The controller does not answer: the code follows `/run/i3cm/state.json` (4 for a halt, 3 for
   waiting, otherwise 1 `ctl.unavailable`).
2. A named case is open: 4 for every command except `status --json`, `help`, `version` and the
   commands the case names as its way out.
3. The proxy gives no answer: 3 `proxy.unavailable`.
4. The start waits with a code: `check` runs, `status` and the other commands give 3 with the
   code of the wait and its next step (not `version`, `help`, `reset-state`, `trust-reset`).
   This holds until the stage that waited has passed.
5. The start is still running: `check` runs, `status` gives 10, other commands 5
   `start.in_stage`.
6. A multi-step operation is open: `status` gives 10, the same command continues it, and other
   changing commands give 5 `ctl.busy`. An open kernel restart is continued only by `dev-install`, `repair --confirm`
   and `start-all`.

A command that changes something without its required `--confirm` ends with 8
`confirm.missing`, after the named cases are checked. Every changing command writes a line to
`ctl/log/host-actions.jsonl`. If `confirm-cert` ends with an error while the proxy may
trust the list already, the controller writes one more line, also for a repeated refusal, with the
exit code you saw and `proxyTrusts`: whether the proxy trusts the list (`null`: the proxy did not
answer). If the controller does not answer at all, there is no line.
