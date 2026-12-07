# The signed list and its releases

`i3cm-start` uses only images, packages and releases it has found in a signed list. The list of
i3cm-org is built into every image. An operator can trust further lists of their own
([../operator/lists-and-packages.md](../operator/lists-and-packages.md)). This page describes
the format, for anyone who publishes a list or reads one.

## The repository

A list is a [TUF](https://theupdateframework.io/) repository with `consistent_snapshot`
switched on:

```
metadata/   1.root.json, 2.root.json, …   <n>.targets.json   <n>.snapshot.json   timestamp.json
targets/    images/<registry>/<path>/<sha256>.<version>.json
            modules/<name>/<sha256>.<version>.json
            workers/<name>/<sha256>.<version>.json
            releases/<sha256>.<set>.json
            reserved.json                (list of i3cm-org only)
```

- The base address of the list of i3cm-org is built into the image:
  `https://raw.githubusercontent.com/i3cm-org/i3cm-registry/tuf/`. The address of a list of
  one's own is given with `add-cert --url`. It must be a DNS name and end with `/`, and every
  name must resolve to public addresses only.
- The client follows the TUF workflow: root chain, `timestamp`, `snapshot`, `targets`, delegated
  roles one level deep, versions never backwards, expiry, lengths and hashes. Signatures are
  ed25519 over canonical JSON.
- Targets are small JSON files. Images and packages themselves are not in the repository: a
  target names an image by digest, and a package by URL, SHA-256 and length. For a start from
  nothing, images, packages and the repository must be readable without signing in.

Every target file is read strictly. It is JSON with `format` and `kind`, unknown fields and
duplicate keys are errors, and name and version inside the file must match its path
(`trust.target_invalid`).

## The list of i3cm-org

The list of i3cm-org lives in the repository
[`i3cm-org/i3cm-registry`](https://github.com/i3cm-org/i3cm-registry):

- **`main`** holds the entries, one file per target under `entries/` (`images/`, `modules/`,
  `workers/`, `releases/`, `keys/`, `reserved.json`), the public keys and expiry periods of the
  four roles (`tuf-config.json`), and the signing tool. Entries come by pull request; the
  workflow `entries-check` checks each pull request without any key.
- **`tuf`** holds the signed state: `metadata/` and `targets/` as above. Only the workflows
  write it, one commit per state.
- The signing tool is [python-tuf](https://github.com/theupdateframework/python-tuf) with
  securesystemslib, pinned by hash ([0023](../decisions/0023-the-list-is-signed-with-python-tuf.md)).
  It checks every entry before it signs: the strict form of each kind, names and versions
  against the path, `roles: ["start"]` alone and only for the image of `i3cm-start`, every
  reference of a release, serials unique and rising over the published state, no valid release
  pointing to a withdrawn target, `start.min` ≤ `start.max`; at publication also the cosign
  signature of own images and the SHA-256, length and signature of packages.

| Workflow | When | Signs |
|---|---|---|
| `tuf-publish` | after a merge into `main` that changes `entries/` | `targets`, `snapshot`, `timestamp` |
| `tuf-timestamp` | daily | `timestamp`; `snapshot` when less than 10 days are left, `targets` when less than 60 are left; opens an issue when the root expires within 90 days or the workflow fails twice in a row |
| `tuf-root` | by hand | the next root, signed by the old and the new root key, then `targets`, `snapshot`, `timestamp` again |

| Role | Expires after | Key |
|---|---|---|
| `root` | 365 days | one ed25519 key, threshold 1 |
| `targets` | 180 days | one ed25519 key, threshold 1 |
| `snapshot` | 30 days | one ed25519 key, threshold 1 |
| `timestamp` | 7 days | one ed25519 key, threshold 1 |

The four keys are secrets of the list's repository, apart from the key that signs images. A new
key for `targets`, `snapshot` or `timestamp` needs a new root, not a new image of `i3cm-start`.
`targets` signs every path itself; the client also follows delegated roles, so `images/` and
`modules/` can be delegated later.

## Test vectors

The client is tested against repositories it did not make itself. The files are in
[`trust-vectors/`](../../trust-vectors/), with the scripts that made them and the pinned Python
libraries (`trust-vectors/gen/`); the tests need no Python.

| Vectors | Made by | Test |
|---|---|---|
| `canonical.json`: canonical JSON of NUL and control characters, characters outside the BMP, key order, integers at the 64-bit limits, refused floats | securesystemslib `encode_canonical` | `trustcheck`, `canonical_vectors` |
| `python-tuf/`: root chain over two versions, a delegated role, consistent snapshots; variants with one changed byte in metadata and in a target, an expired timestamp, a missing signature for the threshold, an older state after a newer one | python-tuf | `tuf`, `trust_vectors` |
| `x8/` and `x8.json` (X8): a list made by the signing tool of the list of i3cm-org, called as its workflows call it, in six stages with a change of the root key and the timestamp key, and the renewal of expiring roles | the signing tool, with throwaway keys | `tuf`, `trust_vectors` |

`x8.json` names the commit of the list's repository and the SHA-256 of its three signing
workflows and of the tool. The release check `trust-vectors` compares them with `main` of the
list: a changed workflow needs a new X8 before the next release.

## Image targets

`images/<registry>/<path>/<version>.json`:

```json
{
  "format": 1, "kind": "image",
  "name": "ghcr.io/i3cm-org/i3cm-server",
  "version": "0.12.0",
  "digest": "sha256:<64 hex>",
  "roles": ["kernel", "kernel-cli", "pkg"],
  "source": "own",
  "cosignKey": "cosign-1",
  "imageBytes": {"linux/amd64": 41234567},
  "withdrawn": false
}
```

| Field | Meaning |
|---|---|
| `name` | canonical image name, without tag or digest |
| `digest` | `sha256:` and 64 lowercase hex digits; containers are created only by this digest |
| `roles` | the roles the image may take. Kernel image: `kernel`, `kernel-cli`, `pkg`. PostgreSQL: `db`, `db-cli`. Drone image: `drone`, `secret`, `relay`, `egress`. Entrance: `proxy`. UI: `ui`. The image of `i3cm-start` itself has exactly `roles: ["start"]` and appears in no release |
| `source` | `own`, `foreign` or `mirror` (with `origin`) |
| `cosignKey` | name of a key under `keys/` with which the image is signed, or `null` |
| `asset` | for role `assets` only: the name of the asset volume (*open question:* tool models as a volume or as an image; nothing uses this role yet) |
| `platforms`, `imageBytes` | information only. `imageBytes` may be any JSON value and is not checked; `catalog --json` passes it on as it is, the text form does not show it. The form in the example (bytes per platform) is a convention, not a rule |
| `withdrawn` | a withdrawn image is not pulled for new containers |

## Module and worker targets

`modules/<name>/<version>.json` and `workers/<name>/<version>.json`:

```json
{
  "format": 1, "kind": "module",
  "name": "tasks", "version": "0.4.1",
  "package": {"url": "https://…/tasks-0.4.1.tar.gz", "sha256": "<64 hex>", "length": 123456},
  "sig":     {"url": "https://…/tasks-0.4.1.tar.gz.sig", "sha256": "<64 hex>", "length": 64},
  "requires": ["base"],
  "summary": {"…": "…"},
  "withdrawn": false
}
```

The controller fetches the package and its signature and checks both lengths and SHA-256
against the target. The kernel checks the package signature against `trusted-keys` when it
installs the package. `summary` is the only source of `catalog`; no package is fetched for it.

## Release targets

`releases/<set>.json`, list of i3cm-org only:

```json
{
  "format": 2, "kind": "release",
  "set": "base",
  "serial": 7,
  "start": {"min": "0.1.0", "max": "0.1.99"},
  "images": {
    "db":     {"name": "docker.io/library/postgres", "version": "17.2"},
    "kernel": {"name": "ghcr.io/i3cm-org/i3cm-server", "version": "0.12.0"},
    "ui":     {"name": "ghcr.io/i3cm-org/i3cm-ui", "version": "0.12.0"}
  },
  "kernel": {"features": ["…"], "upgradesFrom": ["…"]},
  "modules": {"tasks": "0.4.1", "dms": "0.3.0"},
  "workers": {},
  "withdrawn": false
}
```

| Field | Meaning |
|---|---|
| `set` | name of the release set; equals the path. Each version of `targets` has one file per set |
| `serial` | grows with every change of the set and never decreases. Two releases with the same serial in one version of `targets` are refused |
| `start.min`, `start.max` | the versions of `i3cm-start` that may choose this release, both included, compared by SemVer precedence (pre-releases included). Both must be valid versions and `min` ≤ `max`, otherwise the list is refused (`trust.target_invalid`) |
| `images` | per role of the base set, the name and version of an image target in the same list |
| `kernel.features` | what the kernel of this release can do; the proxy and the controller derive settings from it |
| `kernel.upgradesFrom` | the sets the kernel can be upgraded from (for `upgrade`, *planned*) |
| `modules`, `workers` | the packages that belong to the release, by name and version |
| `withdrawn` | a withdrawn release is not chosen anew |

**Withdrawn targets.** A release with `withdrawn: false` must not point to a withdrawn image,
module or worker. A release that is itself withdrawn may, so a publisher can withdraw an image
together with the releases that name it. The proxy drops an invalid release and keeps the rest of
the list.

**How a release is chosen.** Among the releases that are not withdrawn and whose start range
admits the running version of `i3cm-start`, the one with the highest `serial` wins. The
controller and the proxy use the same function. When no release matches, the start waits with
`start.no_release`. What the proxy then holds as the choice, and why the choice outlives later
changes of the list, is described in [../architecture.md](../architecture.md#the-choice-of-the-release).

## `reserved.json`

List of i3cm-org only. It names the short names and module prefixes that lists of one's own may
not use. An update of the list of i3cm-org whose `targets` names this file but does not carry it
is refused (`trust.reserved_missing`).

## Lists of one's own

A list of one's own is a TUF repository of the same form. It may carry image and package
targets; releases and `reserved.json` in it are dropped (`list.out_of_namespace`). It is limited to the registry prefixes and
the module prefix given at `add-cert`:

- An image outside its registry prefixes, or a module outside its module prefix, is dropped
  (`list.out_of_namespace`).
- A name the list of i3cm-org also carries is dropped (`list.shadowed`); the prefixes of
  i3cm-org always win.
- Module keys (`--module-key`) are the ed25519 keys whose package signatures the kernel accepts
  for this list. With no module keys, packages of the list cannot be installed.

## Freshness and the codes you may see

| Code | Meaning |
|---|---|
| `list.expiring`, `list.root_expiring` | a role or the root expires soon (notice) |
| `list.expired` | a role expired and no new state could be fetched. Running containers go on, and images of the choice stay valid |
| `list.unreachable`, `list.offline` | the list could not be fetched; the last verified state applies |
| `list.root_replaced` | the stored root differs from the built-in one; the built-in root applies |
| `trust.rollback` | a version went backwards; the update is refused |
| `trust.stale` | the proxy holds a higher targets version of this list than the list now offers (for example after the list was rebuilt); the way out is `trust-reset --list <name> --confirm` |
| `trust.signature`, `trust.hash`, `trust.length`, `trust.canonical` | a document or file failed verification |
| `trust.target_invalid` | a target file does not follow its format |
