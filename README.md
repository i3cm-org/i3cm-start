# i3cm-start

Due to limitations in my Claude plan, work on the next milestone is paused: this repo contains the current implementation plus the spec and decisions for the next milestone; its implementation will be delivered soon.

**i3cm brings agentic work to systems of record.** AI agents are fast, flexible and productive. Business software has to be traceable, true to its data and reliable. i3cm joins the two. Every change is a transaction and creates a new version, nothing is overwritten, and every state can be traced and restored. That makes it safe to let agents work directly on the data a business depends on. The same base scales from one person's knowledge store to replacing an ERP.

**Agents work the way they already do.** Today's agents are at home with Unix tools and file systems: `ls`, `cat`, `grep`, `find`, editors and pipes. i3cm meets them there instead of inventing a protocol of their own. The data appears as a file system, and Unix tools read and write it, with the same rights and the same versioning as the API. Agents need no adapter and no training on a new interface, so they work at full speed; our current tests confirm this.

**From notes to an application — if you want one.** Agents like to work in plain Markdown files: notes, decisions, task lists. In i3cm such a working folder is data from the first line — every file is an object with a type and a history — and it can stay that way: flexible, changed by agents and people as the work requires. When a way of working has proven itself, it can be turned into an application with rights, checks and a user interface, while the files remain the same objects. An existing wiki is brought in with one tool, and a mere pile of documents is first turned into such a wiki the way agents already do well.

**Quickstart.** One command starts i3cm on your machine: `podman run --rm -it -v $XDG_RUNTIME_DIR/podman/podman.sock:/run/podman.sock ghcr.io/i3cm-org/i3cm-start:<version> up single`. Details, Docker, macOS and Windows, and the start prompts for agents are in [i3cm-start](https://github.com/i3cm-org/i3cm-start) ([start prompts](https://github.com/i3cm-org/i3cm-start/tree/main/prompts)).

**Under heavy development.** i3cm is young and moves fast. Interfaces, data formats and module contracts are not stable yet, and by design they will change until 1.0. Pin exact versions and expect breaking changes.

**Built with agentic software engineering.** Agents write most of the code, tests and documentation. People set the direction, make the decisions and are responsible for the result. Agents built on other models than the one that wrote a change review it, and every design decision is recorded.

**Free as a base, open for business.** We believe that base software like this should be free: it opens up many possibilities and leaves users in control of their own systems. That is why i3cm is open source under Apache-2.0. We invite everyone to contribute general-purpose modules as open source too, and we also want specialised software on top of i3cm to be offered under commercial licenses. Apache-2.0 allows both, and its explicit patent grant protects everyone who uses or contributes to i3cm.

**Contributions welcome.** Ideas, questions, bug reports and code are all welcome. Topics where help is especially wanted are collected in the [Discussions](https://github.com/i3cm-org/i3cm-base/discussions). The [documentation](https://github.com/i3cm-org/i3cm-base/tree/main/docs) explains the concepts.

**This repository** is how you start i3cm: the i3cm-start container, the trust anchors of the signed list it checks (the list itself is published from `i3cm-org/i3cm-registry`), and the start prompts for agents.

**Documentation** for operators and developers of `i3cm-start` is in [docs/](docs/README.md): architecture, commands, named cases, the proxy interface, the format of the signed list, and the decisions behind them.

## Quickstart

> **Status:** the commands on this page describe the target interface. What is marked "not yet
> available" is not built yet; what is not marked is built (switches marked "`backend` only"
> belong to the profile `backend`, which is not yet available). The short command of the
> introduction is not yet available; today the form below is the way to start, and `up single`
> needs `--development`.

### Words used here

| Word | Meaning |
|---|---|
| `i3cm-start` | the one container you start yourself. It starts, checks and restarts all others; you need it to bring an instance up and to keep it running |
| instance | one running i3cm: database, kernel, browser UI and modules |
| kernel, module | the kernel is the i3cm server; modules add types, rules and pages to it |
| signed list | the list of images and packages that `i3cm-start` trusts; it fetches nothing else |
| tenant | a separate space with its own data and accounts inside one instance. The start creates one working tenant: `main`, or `dev` on a development instance |
| operator | the person who runs the instance: the one who starts it |
| single seat, backend | the two profiles: reachable only on this machine, or from the network with TLS |
| drone | a container that works for a tenant on its own, started by `i3cm-start` on order |
| state volume | the volume `i3cm-start-state`, where `i3cm-start` keeps its state and secrets |
| starter | the short command (not yet available): a run that creates the lasting `i3cm-start` container for you |

### Start

```sh
podman volume create --label i3cm.start=i3cm i3cm-start-state
podman run -d --name i3cm-start --restart always --stop-timeout 30 \
  --label i3cm.start=i3cm \
  --network podman \
  --read-only --tmpfs /run --tmpfs /tmp \
  --cap-drop ALL --cap-add SETUID --cap-add SETGID \
  --security-opt no-new-privileges --security-opt label=disable \
  -v "$XDG_RUNTIME_DIR/podman/podman.sock:/run/i3cm/runtime.sock" \
  -v i3cm-start-state:/var/lib/i3cm-start \
  ghcr.io/i3cm-org/i3cm-start@sha256:<digest> \
  up single --development --tenant dev --login admin --port 8090
```

`<digest>` is on the [release page](https://github.com/i3cm-org/i3cm-start/releases/latest).
Verify the image first; see "Check before you run" below. The command names the image by its
digest, so what you verified is what runs.

That one container starts everything else: PostgreSQL, the i3cm kernel with its browser UI,
and the modules of the signed release list. Follow it with `podman logs -f i3cm-start`.
Progress comes as lines `i3cm-start: stage <n>/10 …`. When you see

```
i3cm-start: ready http://localhost:8090
```

the instance runs. `i3cm-start: halted <id> …` and `i3cm-start: waiting <id> …` name what is
wrong and the next step; `i3cm-start: notice <id> …` is a hint. Take the notices
`start.self_unlisted` (the running image is not in the signed list) and
`start.self_unverifiable` seriously: stop the container unless you know why they appear.

Then get your sign-in link in your own terminal and open it in the browser; it takes you to
the UI of the working tenant, signed in as the first person:

```sh
podman exec -it i3cm-start i3cm-start invite --print --tenant dev
```

The link works once and is valid for 72 hours. A new link does not cancel an older one that
is still open, and there is no command to revoke a link yet: an older one stays valid until
it expires. Treat a link like a password.

**`--development` is for trying, not for real data.** It lets you sign in without TLS on
`localhost`, and the instance also accepts module packages without a trusted signature. It
cannot become a backend later. Switching a running instance to development mode later, with no
way back, is planned; today the mode is fixed at the first start. `up single` without `--development` is not yet available: it
needs a kernel that offers a single seat without TLS.

**Podman is recommended**, rootless, version 5.0 or newer (checked at start). If its socket is off:
`systemctl --user enable --now podman.socket`.

**Containers without root, or root only inside a VM.** `i3cm-start` asks the runtime (`/info`)
before it creates anything and starts only if the runtime runs rootless, or runs as root only
inside the VM of Docker Desktop or of a `podman machine`. Root directly on a Linux computer
(Docker with a root daemon, Podman in rootful mode) waits with `runtime.root_socket`, and
nothing is created. There is no switch to allow it anyway. The waiting container cannot move
to another socket and does not go on by itself: before you change the runtime, remove it and
its volume on the refused runtime (`docker rm -f i3cm-start`,
`docker volume rm i3cm-start-state`, or the same with `podman`; the volume holds no instance,
only the start arguments of the first start), then run the start command again with the
socket of the runtime you move to. The line names the ways out.

**Docker rootless works**, with a drawback: Docker cannot enforce image signatures, so the start
says `notice runtime.no_signature_check`. Use the same commands with `docker`, without
`--network podman` and without `--security-opt label=disable`, and with the socket
`$XDG_RUNTIME_DIR/docker.sock`. Docker rootless runs on Linux only.

**macOS and Windows (not tested yet): Podman or Docker Desktop.**

- **`podman machine`** (on Windows also through Podman Desktop), rootless, which is its
  default. The socket path is the one inside the machine:
  `podman info --format '{{.Host.RemoteSocket.Path}}'`, not the forwarded socket on your
  computer. A machine in rootful mode is accepted if its machine image says variant
  `podman-machine-os` (`podman info --format '{{.Host.Distribution.Variant}}'`); older machine
  images do not, and then the start waits with `runtime.root_socket`: switch the machine with
  `podman machine set --rootful=false`, or recreate it with a current image. The start says
  `notice runtime.root_in_vm`.
- **Docker Desktop.** Its daemon runs as root, but only inside the VM of Docker Desktop, not on
  your computer. Use the same commands with `docker`, without `--network podman` and without
  `--security-opt label=disable`, and mount `/var/run/docker.sock`:
  `-v /var/run/docker.sock:/run/i3cm/runtime.sock`. The start says two notices:
  `runtime.root_in_vm` and `runtime.no_signature_check` (Docker cannot enforce image
  signatures).

What the VM does not separate, with Docker Desktop and with a rootful `podman machine`: whoever
holds the runtime's socket is root in that VM. It reaches the volumes of the instance, every
other container you run in the same VM, and every folder of your computer shared with the VM
(with Docker Desktop usually your home folder). The VM separates your computer's operating
system, not these. With a rootful `podman machine`, at most the base set and its fillers run;
there are no deployments and no helper role `tool` until a test on a real machine shows where
the UID blocks lie. Docker Desktop gets no role `tool` either.

**Docker Desktop on Linux** runs in a VM as well and is accepted the same way (not tested
yet). Mount its own
socket, `~/.docker/desktop/docker.sock`; `/var/run/docker.sock` there belongs to a Docker Engine
installed next to it, which runs as root on the computer and is refused.

Other runtimes that run in a VM (Colima, Lima, Rancher Desktop, OrbStack) are not recognised:
they start only if they run without root. Apple's `container` tool and the container tool
built into WSL are not supported.

**SELinux** (Fedora, RHEL, CentOS Stream; not tested yet): `label=disable` in the command
lets this one container open your socket. Never relabel the socket (`:z`, `:Z`, `chcon`) and
never switch SELinux off for it.

| Part of the command | Why |
|---|---|
| `--label i3cm.start=i3cm` | volume and container carry the name of the instance (`i3cm` unless you set `--instance`); without the label `i3cm-start` treats them as foreign and does not touch them |
| `--network podman` | the container must start in a bridge network; the default of rootless Podman does not work |
| `--security-opt label=disable` | SELinux hosts only; see above |
| `--stop-timeout 30` | on shutdown `i3cm-start` revokes its start tokens; the default of 10 s is too short |
| `--restart always` | keeps the container while the runtime runs; see "After a restart of the machine" |
| `@sha256:<digest>` | always a digest, never a tag |

With `--instance <name>` the container is `i3cm-start-<name>` and the volume
`i3cm-start-<name>-state`; use those names in every command of this page.

### The short command (not yet available)

With a later release one line will do the same:
`podman run --rm -it -v $XDG_RUNTIME_DIR/podman/podman.sock:/run/podman.sock ghcr.io/i3cm-org/i3cm-start:<version> up single`
(rootless Docker: `$XDG_RUNTIME_DIR/docker.sock:/run/docker.sock`). That run will be a starter: it creates
the state volume and the lasting container shown above, hardened and with
`--restart always`, hands over to it, reads its output until the line `ready` and ends. The lasting container
stays, with autostart; the first line the starter prints says what stays behind and how to
remove it. Until the hand-over the starter passes only a fixed list of calls to your socket,
and it asks no question. Because that line names a version tag, compare the image it pulled
with the digest you verified before you rely on it.

A newer `i3cm-start` will replace an older one with the same line, naming the new image by its
digest instead of the tag (`ghcr.io/i3cm-org/i3cm-start@sha256:<digest> up single --replace`),
run by you at the machine; without `--replace` an existing container is never replaced.

Until the short command is available, use the long form above.

## Check before you run

`i3cm-start` gets the socket of your container runtime, so it is as powerful as the account
that runs it. Verify the image with the release key [`cosign.pub`](cosign.pub) from this repository:

```sh
curl -fsSLO https://raw.githubusercontent.com/i3cm-org/i3cm-start/main/cosign.pub
sha256sum cosign.pub
# 8838b4e2f29b68a294bb1a9dd23726758dac33780a323ddd84c1cdd96cf757ef
cosign verify --key cosign.pub --insecure-ignore-tlog=true \
  ghcr.io/i3cm-org/i3cm-start@sha256:<digest>
```

The images are signed with this fixed key and without a transparency log entry, hence
`--insecure-ignore-tlog=true`. That means the key alone protects you: there is no public log
that would show a signature made with a stolen key, and a lost key cannot be called back
except by a new release with a new key. Compare the checksum with a second source before
you trust it (the release page names it as well).

Start the image by the digest you verified, as the command above does. If you skip the
check, the image runs unchecked with the reach of your account; with Docker nothing else
checks it either, because Docker cannot enforce image signatures. After the start,
`i3cm-start` compares its own image with the digests its signed list names and reports a
mismatch as `start.self_unlisted`; on a single seat that is a notice and does not stop the
start, so it does not replace your own check.

Prompt 2 below does the check for you and compares the key with a second source.

## Switches

A single seat and a backend are one build with two profiles; they differ in configuration:
how the instance is reached and whether TLS is on. In both, the person who starts the instance
is its operator. The web entrance (reverse proxy) runs in every instance; on a single seat
without TLS and bound to `127.0.0.1`. That is *planned*: today the entrance exists only in a
backend, and on a single seat the UI container publishes the port. The single-seat profile is
called `single` everywhere: in the command, the messages and the stored state. There is no
alias; `up solo` and the forms without `up` are wrong calls (`call.invalid`). Both profiles
require the same of the host: a runtime without root (see the runtime notes above).

| Profile and switch | Meaning | Default |
|---|---|---|
| `up single` | single seat: reachable only on this machine (`http://localhost:<port>`), without TLS | — |
| `up backend` (not yet available) | backend: reachable from the network (`https://<name>`); needs `--name <public name>` and `--operator <login>` | — |
| `--development` (`single` only) | development instance: sign-in without TLS, unsigned packages accepted, cannot become a backend. Required for `single` for now | off |
| `--tenant <name>` | name of a working tenant the start creates | `single`: `main`, with `--development`: `dev`; `backend`: none |
| `--login <login>` (`backend`: `--operator <login>`) | login of the first person, who becomes the operator of the instance | `single`: `admin`; `backend`: required |
| `--port <n>` | port of the UI at `127.0.0.1` (`single`; `backend --behind-proxy`) | 8090 |
| `--name <public name>` (`backend` only) | DNS name of the instance | — |
| `--behind-proxy [--port <n>]` (`backend` only) | TLS ends at a web server you already run on the host; the instance listens only at `127.0.0.1:<n>` | port 8090 |
| `--http-port <n> --https-port <m>` (`backend` only) | publish these ports instead of 80 and 443 | 80, 443 |
| `--replace` (short command only; not yet available) | replace an existing `i3cm-start` container that has another image or other switches; the command names the new image by digest. *Planned* with it: `start.replace_needs_digest` when the image is not named by digest, and `notice start.durable` for the lasting container it leaves behind | off |
| `--instance <name>` | name of the instance, for a second one beside the first | `i3cm` |
| `--avoid-subnet <CIDR>` (up to eight times) | networks of the host that no network of the instance may overlap (LAN, VPN); IPv4 only | none |
| `--restore <volume>` (not yet available) | start from a backup. This build halts with `start.restore_unavailable` and creates nothing; start without it for an empty instance | — |
| `up` without a profile | continue an instance that already has a state, in its stored profile | — |

The command asks no question and takes no secret as an argument. At the first run the
switches are stored; a later run with other switches halts with `start.args_differ` instead
of overwriting them. A single seat is bound to `127.0.0.1`; other programs on the same
machine can reach it, other machines cannot.

A backend needs a preparation of the host as root; the guide (`docs/backend.md`) is planned
together with the profile `backend`.

## After a restart of the machine

`--restart always` holds the container only while the runtime runs. Once, do:

| Runtime | What you do |
|---|---|
| Podman rootless, Linux | `systemctl --user enable podman-restart.service`; to start without your login as well: `loginctl enable-linger <user>` (as root) |
| Docker rootless | `systemctl --user enable docker`, and linger as above |
| macOS, Windows (not tested yet) | start the machine: `podman machine start` |

`podman exec i3cm-start i3cm-start check` tells you what is missing on the host. Its point
`host.autostart` is listed as open in this release ("not checked by this build"); that
`check` finds a missing autostart itself and reports `host.no_autostart` is not yet
available. Until then, go by the table above.

## Commands for later

All as `podman exec i3cm-start i3cm-start <command>` (or `docker exec …`). Every command
takes `--json`, except together with `--print`. `help` also lists commands this release
does not have yet; they answer `command.not_implemented`. All commands, their switches and
the named cases are in [docs/operator/](docs/operator/README.md).

| Command | What it does |
|---|---|
| `status`, `check`, `version` | state (with the chosen release), what is missing on the host, the version of this program |
| `catalog` | what can be had from the signed list of i3cm-org: name, version and short text of each entry and whether it is part of the release |
| `invite --print [--tenant <name>]` (with `exec -it`) | a new sign-in link for the first person, on your terminal; without `--print` only the path of its file. For another account: `invite <login> --tenant <name>`. *Planned:* with the operator tenant, `invite` without `--tenant` will mean the operator tenant |
| `stop-all`, `start-all` | stop and start the whole instance; data stays |
| `repair [--confirm]` | show what differs from the release in the base containers; with `--confirm` create them anew, after checking all of them first |
| `list-certs` | the signed lists this instance trusts or has noted |
| `backup` | a checked backup into a new volume; it holds all data of the instance, unencrypted. Restoring it is not yet available |
| `upgrade <release> --confirm` (not yet available) | move kernel and database to another release of the list, after a backup, by a person at the machine |
| `dev-install <name>-<version>.tar.gz` | development instance only: install a module package you built; the package comes on stdin |
| `add-cert`, `confirm-cert`, `remove-cert` | trust a signed list of your own, or stop trusting it |
| `reset-state --confirm`, `reset-state --abort` | begin again without data, in the cases that name it; or undo a begun reset |
| `trust-reset --list <name> --confirm` | let the proxy forget the version of one list (the way out of `trust.stale`) |

Exit codes are the same for all commands:

| Code | Meaning |
|---|---|
| 0 | done |
| 1 | error |
| 2 | wrong call |
| 3 | a prerequisite is missing |
| 4 | halted on a named case that needs you |
| 5 | busy: another change or the start is running |
| 6 | the kernel cannot be reached |
| 7 | the list, a signature or a digest was refused |
| 8 | `--confirm` is missing |
| 9 | rolled back |
| 10 | the start is still running, or an operation is not finished; see [commands.md](docs/operator/commands.md) |

Modules and drones are not installed by a command here: they are ordered as objects in the instance, by
an account with the right to do so.

There is no command that deletes data. To remove an instance, list what belongs to it with
`status --resources` and remove those containers, networks and volumes with your runtime.

## Start prompts for coding agents

Each prompt is a file a coding agent reads and carries out. Tell your agent:

> Read `https://raw.githubusercontent.com/i3cm-org/i3cm-start/<tag>/prompts/<file>` and carry
> it out.

`<tag>` is the tag of the release you installed; the first release is still to come. The
address names a release tag; release tags of this repository are never moved. The prompts
work with any agent harness. They ask their questions in one message at the start and ask
again only before a step that changes something. They keep secrets in files, take approvals
only from you, and stop instead of improvising when something is missing.

| # | Prompt | When | Needs | Afterwards |
|---|---|---|---|---|
| 1 | [Workshop](prompts/1-workshop.md) | you want to develop modules, with a private repository for notes, decisions and pinned sources | Git, GitHub CLI (signed in) | 2, 3, then 7 |
| 2 | [Start i3cm](prompts/2-start.md) | you want a running instance; the agent checks the image, asks you, starts it and proposes modules and containers from the catalogue | Podman or Docker; GitHub CLI, `cosign` | 3 |
| 3 | [Dock an agent](prompts/3-dock-agent.md) | an agent shall work in a running instance under an account of its own | a running instance; an invitation from its browser UI, for which your account needs the profile `base:agentInviter` | 4, 5 or 7 |
| 4 | [Chaos to wiki](prompts/4-chaos-to-wiki.md) | you have a pile of documents and no structure | 3, invited "with my rights", with the file system mounted | 6 |
| 5 | [Import a wiki](prompts/5-import-wiki.md) | you have a wiki in Markdown and want it in i3cm as it is | as 4 | 6 |
| 6 | [Wiki to application](prompts/6-wiki-to-application.md) | a way of working has proven itself and shall become a module with rights, checks and a UI | 4 or 5, in a development tenant | 7 |
| 7 | [Develop a module](prompts/7-develop-module.md) | you write or extend a module | 2 as a development instance, 3; Rust, Node.js; the handover of 6 or the example module | — |

## Three ways through

- **Try it and work with it:** 2 → 3
- **From knowledge to an application:** 2 → 3 → 4 or 5 → 6 → 7
- **Develop:** 1 → 2 → 3 → 7

Nothing forces the second way to its end: a wiki in i3cm can stay a wiki. Every file in it is
an object with a type and a history from the first line.

## Building

The source is a Cargo workspace with seven crates so far: `i3cm-start` (`crates/i3cm-start`), the
one program of the image (PID 1, the roles `proxyd` and `controld`, and the commands; the
starter is not yet available); `controld` (`crates/controld`), the controller that brings the instance up in
stages and serves the commands; `policy`
(`crates/policy`), the rules the socket proxy applies to every runtime call; `trustcheck`
(`crates/trustcheck`), the offline verification of signed lists (no network, no TLS); `proxyd`
(`crates/proxyd`), the socket proxy itself (Unix sockets and threads, no async runtime, no TLS); `tuf`
(`crates/tuf`), the controller's TUF client; and `cosign` (`crates/cosign`), the check of image
signatures made with a fixed key. The HTTPS transports of the last two sit behind the feature
`https`. With Rust 1.99 or newer: `cargo build`, `cargo test --all-features`, `cargo
clippy --all-features -- -D warnings` and `cargo fmt --check`. Besides their own signing
helpers, the tests check against independent vectors: RFC 8032 and Wycheproof (ed25519, ECDSA
P-256), an OpenSSL signature, a signature object written by the real `cosign` tool, canonical JSON
from securesystemslib, a repository made with python-tuf, and a list made by the signing tool of
the list of i3cm-org (`trust-vectors/`, see
[docs/developer/signed-list.md](docs/developer/signed-list.md#test-vectors)).

The image is built from `Containerfile` (`FROM scratch`, one static musl binary for
`linux/amd64` and `linux/arm64`; the build command is at its top). The trust anchors
`root.json`, `registries` and `wasm-keys` live in `trust/` and are pinned in
`trust/SHA256SUMS`; `root.json` is the first root of the signed list of i3cm-org. Without pinned
anchors the image build stops on purpose.
`tools/check-anchors.sh` checks each anchor against its line and against a build argument
that a release takes from a second source, and `tools/test-check-anchors.sh` holds its cases.
The workflow `image-test` builds the image twice with throwaway test anchors in a copy of the
context and never publishes it. A local `cargo build` needs no musl target. How a release is
built, signed and checked is in [docs/operator/releases.md](docs/operator/releases.md).

## License

Apache License 2.0, see `LICENSE`.
