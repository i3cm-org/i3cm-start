# Lists of your own and local packages

By default an instance trusts only the signed list of i3cm-org, which is built into the image.
You can add lists of your own for your own images and module packages, and on a development
instance you can install a package you built yourself.

## Trusting a list of your own

A list of your own is a TUF repository ([../developer/signed-list.md](../developer/signed-list.md#lists-of-ones-own)).
Trusting it takes two steps, so that a mistyped or swapped root is caught before it counts.

**1. Note it** with its root document on stdin:

```sh
sha256sum root.json        # compare with a second source
podman exec -i i3cm-start i3cm-start add-cert \
  --name acme --url https://lists.example.org/acme/ \
  --registry ghcr.io/acme --module-prefix acme- \
  --module-key <ed25519 public key in hex> \
  --expect-sha256 <sha256 of root.json> < root.json
```

| Switch | Meaning |
|---|---|
| `--name <k>` | short name of the list, `[a-z][a-z0-9]{1,11}`; not a name reserved by i3cm-org |
| `--url <u>` | base address of the TUF repository; a DNS name, ending with `/` |
| `--registry <p>` | a registry prefix the list may name images under; repeatable |
| `--module-prefix <m>` | the prefix of the module names the list may carry; default `<name>-` |
| `--module-key <hex>` | an ed25519 key whose package signatures the kernel accepts for this list; repeatable, up to 16. Without one, no package of this list can be installed |
| `--expect-sha256 <hex>` | the SHA-256 of `root.json` you checked. The command computes its own and compares it with yours and with the proxy's; on any mismatch it removes the noted list again and ends with exit 7 |

The proxy checks what it can without the network: the form of the root, that it has not expired,
and that the prefixes overlap neither the prefixes of i3cm-org nor those of any other list,
noted ones included. The list is then *pending*: it is not in force yet.

- The same call again: exit 0, no change.
- Other values under the same name: exit 3 `cert.name_taken`, next step
  `remove-cert --name <k>`.

**2. Confirm it** at a terminal:

```sh
podman exec -it i3cm-start i3cm-start confirm-cert --name acme
```

The command shows everything again: address, registry prefixes, module
prefix, SHA-256 of the root, module keys. You type the short name to confirm (wrong: exit 8
`confirm.mismatch`). Only what was shown is put in force: if the list was changed while you typed,
the command ends with the same exit and puts nothing in force. Look at `list-certs --json`, then run
it again, or `remove-cert` if the values are not yours. The proxy repeats its offline checks
against the state at that moment, then trusts the list. If the controller refuses before
that, nothing was changed; if it ends with exit 10, the proxy trusts the list already and the same
command, run again, finishes without asking. The exception is `confirm.mismatch` from the
controller (exit 8, or 10 if the proxy trusted the list before this was found): the controller
holds other values than the proxy shows. Then remove the list with `remove-cert` and add it again. The kernel is not restarted at once. The
proxy writes the module keys of your own lists into the kernel's `trusted-keys` file at once, on
`confirm-cert` and on `remove-cert`, and again at every start of the controller. The file holds
only keys of lists of your own, never those of i3cm-org. The kernel reads it when it starts, so a
running kernel does not know a new key until it restarts.

`list-certs` shows every list with its state. `remove-cert --name <k>` removes a list. If the
last verified state of the list still names images or packages that are not withdrawn, it shows
them (name and version) and needs `--confirm`.

What a list of your own may carry:

- images under its registry prefixes and modules under its module prefix;
- no releases. The base set always comes from the list of i3cm-org.

> **In this build** a list of your own is noted, confirmed and checked by the proxy, and its keys
> reach `trusted-keys`, but nothing uses its images or packages yet: ordering modules and drones
> and deployments are *planned*, and the start installs only the modules of the chosen release.
> `add-cert` and `--module-key` do not yet make anything installable. `catalog` shows only the
> list of i3cm-org.

A target outside its namespace, or one that i3cm-org also names, is dropped with a notice
(`list.out_of_namespace`, `list.shadowed`).

## Installing a package you built (`dev-install`)

Only on a development instance (`up single --development`):

```sh
podman exec -i i3cm-start i3cm-start dev-install mymod-0.1.0.tar.gz < target/mymod-0.1.0.tar.gz
```

- The file name is `<name>-<version>.tar.gz`. The name must not lie under a module prefix
  reserved for i3cm-org.
- The package comes on stdin, at most 256 MiB. The command computes its SHA-256 while copying it
  and grants the proxy a one-time approval for exactly this file and checksum.
- The controller places the package through the `pkg` helper, installs it with `kernel-cli`
  and restarts the kernel. `ctl/dev-installed.json` records it, with `kernelRestarted: false`
  before the restart.
- The same package again (same SHA-256): exit 0, no change. The same name with another SHA-256
  replaces the old content; the line in `host-actions.jsonl` names both checksums.
- After `stop-all`: exit 3 `instance.stopped`.
- On an instance without `--development`: refused (`admin.not_development`).

A development instance accepts unsigned packages. That is why it can never become a backend.

*Planned:* switching a running instance to development mode later, by the person at the machine
or by the operator's administrator through the API. There is no way back. Today the mode is
fixed at the first start
([decisions/0020](../decisions/0020-development-instance.md)).

## What can be had (`catalog`)

```sh
podman exec i3cm-start i3cm-start catalog [--json]
```

`catalog` lists what the verified list of i3cm-org offers, without asking the kernel and without
fetching anything. Lists of your own are not shown in this build. Per module it shows its name,
version, short text and whether it is part of the release; with `--json` it also passes on the
`imageBytes` field of the images as it stands in the list. A target without a `summary`
appears only with name, version and source.

Ordering a module or a drone for a tenant is done as an object in the instance, by an account
with the right to do so. That path is *planned*. In this build the start installs the modules of
the chosen release, and `dev-install` adds your own on a development instance.
