# i3cm-start — Quickstart

```sh
podman run -d --name i3cm-start --restart always --stop-timeout 30 \
  --network podman \
  --read-only --tmpfs /run --tmpfs /tmp \
  --cap-drop ALL --cap-add SETUID --cap-add SETGID \
  --security-opt no-new-privileges --security-opt label=disable \
  -v "$XDG_RUNTIME_DIR/podman/podman.sock:/run/i3cm/runtime.sock" \
  -v i3cm-start-state:/var/lib/i3cm-start \
  ghcr.io/i3cm-org/i3cm-start@sha256:<digest> \
  solo --development --tenant dev --login admin --port 8090
```

> **Status:** pre-release. The image is not published yet; the commands on this page describe
> the target interface. Do not run them until a release exists.

Verify the image first; see "Check before you run" below. `<digest>` is on the
[release page](https://github.com/i3cm-org/i3cm-start/releases/latest).

That one container starts everything else: PostgreSQL, the i3cm kernel with its browser UI at
`http://localhost:8090`, and the modules of the signed release list. When
`podman logs i3cm-start` says "ready", get your sign-in link in your own terminal:

```sh
podman exec -it i3cm-start i3cm-start invite --print
```

**`--development` is for trying, not for real data.** It lets you sign in without TLS on
`localhost`, and the instance then also accepts module packages without a trusted signature.
Until the kernel offers a single seat without it, `solo` needs this switch to sign in at all.

**Podman is recommended**, rootless. If its socket is off:
`systemctl --user enable --now podman.socket`.

**Docker works as well.** The same command with `docker`, without `--network podman` and
without `--security-opt label=disable`, and with the socket of your Docker:
`/var/run/docker.sock` (Docker Desktop: always this path), or with rootless Docker
`$XDG_RUNTIME_DIR/docker.sock`. Two drawbacks: the Docker socket is usually equal to root on
the machine (unless Docker runs rootless), and Docker cannot enforce image signatures, so the
check rests on `i3cm-start` alone.

**macOS and Windows:** Podman Desktop (`podman machine`) or Docker Desktop. The socket path is
the one inside the machine: `podman info --format '{{.Host.RemoteSocket.Path}}'`, not the
forwarded socket on your computer. Apple's `container` tool and the container tool built into
WSL are not supported yet.

**SELinux** (Fedora, RHEL, CentOS Stream): `label=disable` in the command lets this one
container open your socket. Never relabel the socket (`:z`, `:Z`, `chcon`) and never switch
SELinux off for it.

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
`--insecure-ignore-tlog=true`. Compare the checksum with a second source before you trust it
(the release page names it as well).

Prompt 2 below does this for you and compares the key with a second source.

## Switches

| Mode and switch | Meaning | Default |
|---|---|---|
| `solo` | single seat on this machine | — |
| `--development` (`solo` only) | development instance: sign-in without TLS, unsigned packages accepted, cannot become a backend | off |
| `--tenant <name>` (`solo` only) | name of the working tenant | `main`; with `--development`: `dev` |
| `--login <login>` (`solo` only) | login of the first person | `admin` |
| `--port <n>` (`solo` only) | port of the UI at `127.0.0.1` | 8090 |
| `backend --name <public name> --operator <login>` | backend with TLS for several people | — |
| `--instance <name>` | name of the instance, for a second one beside the first | `i3cm` |

A backend needs a preparation of the host as root, and has further switches for its ports:
`docs/backend.md` (written with the first release).

## After a restart of the machine

`--restart always` holds the container only while the runtime runs. Once, do:

| Runtime | What you do |
|---|---|
| Podman rootless, Linux | `systemctl --user enable podman-restart.service`; to start without your login as well: `loginctl enable-linger <user>` (as root) |
| Docker rootless | `systemctl --user enable docker`, and linger as above |
| Docker with a root daemon | nothing |
| macOS, Windows | start the machine: `podman machine start`, or Docker Desktop |

`podman exec i3cm-start i3cm-start check` tells you what is missing.

## Commands for later

All as `podman exec i3cm-start i3cm-start <command>` (or `docker exec …`); `help` lists them.

| Command | What it does |
|---|---|
| `status`, `check`, `version` | state, what is missing on the host, versions and digests of the release |
| `catalog` | what can be had from the signed list: modules with purpose, needs, containers, reach and disk space |
| `invite [<login>] --print` (with `exec -it`) | a new sign-in link on your terminal; without `--print` only the path of its file |
| `stop-all`, `start-all` | stop and start the whole instance; data stays |
| `backup` | a checked backup into a new volume; it holds the instance's secrets |
| `dev-install <name>-<version>.tar.gz` | development instance only: install a module package you built; the package comes on stdin (`podman exec -i i3cm-start i3cm-start dev-install <file> < <file>`) |
| `add-cert`, `confirm-cert` | trust a signed list of your own |

There is no command that deletes data. To remove an instance, list what belongs to it with
`status --resources` and remove those containers, networks and volumes with your runtime.

## Start prompts for coding agents

Each prompt is a file a coding agent reads and carries out. Tell your agent:

> Read `https://raw.githubusercontent.com/i3cm-org/i3cm-start/v1.0.0/prompts/<file>` and carry
> it out.

The address names a release tag; release tags of this repository are never moved. The prompts
work with any agent harness. They ask their questions in one message at the start and ask
again only before a step that changes something. They keep secrets in files, take approvals
only from you, and stop instead of improvising when something is missing.

| # | Prompt | When | Needs | Afterwards |
|---|---|---|---|---|
| 1 | [Workshop](prompts/1-workshop.md) | you want to develop modules, with a private repository for notes, decisions and pinned sources | Git, GitHub CLI (signed in) | 2, 3, then 7 |
| 2 | [Start i3cm](prompts/2-start.md) | you want a running instance; the agent checks the image, starts it and proposes modules and containers from the catalogue | Podman or Docker; GitHub CLI, `cosign` | 3 |
| 3 | [Dock an agent](prompts/3-dock-agent.md) | an agent shall work in a running instance under an account of its own | a running instance; an invitation from its browser UI | 4, 5 or 7 |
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

The source is a Cargo workspace with five crates so far: `policy` (`crates/policy`), the rules
the socket proxy applies to every runtime call; `trustcheck` (`crates/trustcheck`), the offline
verification of signed lists (no network, no TLS); `proxyd` (`crates/proxyd`), the socket proxy
itself (standard library only, Unix sockets); `tuf` (`crates/tuf`), the controller's TUF client;
and `cosign` (`crates/cosign`), the check of image signatures made with a fixed key. The HTTPS
transports of the last two sit behind the feature `https`. With a current Rust toolchain:
`cargo build`, `cargo test --all-features`, `cargo clippy --all-features -- -D warnings` and
`cargo fmt --check`. Besides their own signing helpers, the tests check against independent
vectors: RFC 8032 and Wycheproof (ed25519, ECDSA P-256), an OpenSSL signature and a signature
object written by the real `cosign` tool.

## License

Apache License 2.0, see `LICENSE`.
