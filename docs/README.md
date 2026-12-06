# Documentation

`i3cm-start` is the one container you start yourself. It holds the socket of your container
runtime, brings an i3cm instance up from nothing, and keeps it running. These pages are its
reference. The kernel and its modules (the i3cm server, the API, tenants, rights) have their own
documentation in [i3cm-base](https://github.com/i3cm-org/i3cm-base/tree/main/docs).

**State of this documentation:** it describes what is built on `main`. Anything marked
*planned* or *in progress* is specified but not built yet, and calling it gives
`command.not_implemented` or a refusal with a code that says so. There is no published image
yet; see the [README](../README.md) for the status of releases.

| You want to | Read |
|---|---|
| Understand how the container is built and why | [architecture.md](architecture.md), then [decisions/](decisions/README.md) |
| Start an instance and keep it running | [../README.md](../README.md#quickstart), then [operator/README.md](operator/README.md) |
| Look up a command, a switch or an exit code | [operator/commands.md](operator/commands.md) |
| Understand a `halted` or `waiting` line and get out of it | [operator/halts.md](operator/halts.md) |
| See what is stored where and which time limits apply | [operator/configuration.md](operator/configuration.md) |
| Back up an instance, or begin again without data | [operator/backup-and-reset.md](operator/backup-and-reset.md) |
| Trust a signed list of your own, or install a module you built | [operator/lists-and-packages.md](operator/lists-and-packages.md) |
| Invite people, as the first person of a tenant | [tenant-admin/README.md](tenant-admin/README.md) |
| Read the output lines from a program | [developer/output-lines.md](developer/output-lines.md) |
| Know which runtime calls the proxy lets through | [developer/proxy-interface.md](developer/proxy-interface.md) |
| Publish a signed list or a release | [developer/signed-list.md](developer/signed-list.md) |
| Write a drone for a module | [developer/drones.md](developer/drones.md) (*planned*: the base set only in this build) |

## Words used here

| Word | Meaning |
|---|---|
| instance | one running i3cm: database, kernel, browser UI and modules. One `i3cm-start` manages exactly one instance |
| prefix `P` | the start of every name the instance uses: `i3cm` for the default instance, `i3cm-<name>` with `--instance <name>` |
| base set | the containers every instance has: `db`, `kernel`, `ui` (and later the entrance `proxy`) |
| helper, one-shot | a short-lived container of the base set (`kernel-cli`, `db-cli`, `pkg`, `secret`) that runs one command and is removed |
| deployment, drone | a group of containers that works for a tenant on its own (*planned*) |
| signed list | the list of images, packages and releases that `i3cm-start` trusts, published as a TUF repository |
| release | one entry of the signed list: the images of the base set, the kernel's features, and the modules and workers that go with it |
| choice | the release the proxy holds as chosen for this instance; everything is rendered from it |
| proxy, `proxyd` | the process in the container that holds the runtime socket and lets only allowed calls through |
| controller, `controld` | the process that decides what should run and asks the proxy for it |
| exec side | the process of a command you run with `<runtime> exec`, as user 0 inside the container |
| named case | a situation in which the start halts and waits for a person: a `halted <code>` line that names the case and the next step ([operator/halts.md](operator/halts.md)) |
| reconcile | the controller's regular pass that compares what runs with the choice and starts or creates what is missing |
| TUF | The Update Framework: the scheme by which the signed list is published and verified, with roles, expiry and protection against rollback |
| cosign | the tool and format with which images are signed; `i3cm-start` checks the signature of an image against a key the list names |
| `pkg` helper | a one-shot container from the kernel image that places module packages and the `trusted-keys` file in the kernel's volumes |
| `secret` helper | a one-shot container that writes a secret (such as the database password) into a volume with the right owner and mode, so that it never appears in a command line or the environment |
| state volume | `i3cm-start-state` (or `i3cm-start-<name>-state`), mounted at `/var/lib/i3cm-start` |
