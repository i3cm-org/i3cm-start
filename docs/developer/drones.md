# Drones: manifest, container and token file

> **Planned.** This build of `i3cm-start` starts the base set only. Starting deployments (drones,
> their tools, relay and egress) is specified and partly prepared: the templates of their roles,
> the checks in the proxy, the UID blocks and the restart rule for token files exist. Ordering a
> deployment as an object in the kernel is not built yet. This page is the contract for module
> authors who write drones now. Fields may still change until the first release that runs
> deployments.

A drone is a container that works for one tenant on its own, under an account of its own. A
module declares the kinds of drones it brings in a manifest. Everything else about the
containers is fixed by `i3cm-start` and cannot be requested: user, capabilities, mounts, ports,
entry point, networks and environment.

## The manifest

Schema: [`schema/drone-manifest.schema.json`](../../schema/drone-manifest.schema.json)
(`format: 2`).

```json
{
  "format": 2,
  "drones": {
    "mail": {
      "description": "Sends and fetches mail for one tenant",
      "image": "ghcr.io/i3cm-org/i3cm-drone",
      "size": "S",
      "egressDynamic": [{"port": 465, "max": 5}, {"port": 993, "max": 5}],
      "data": "optional",
      "secrets": ["smtp-credentials", "imap-credentials"],
      "stopGrace": 30,
      "profiles": ["mail:sender"]
    }
  }
}
```

| Field | Meaning |
|---|---|
| `drones` | drone kinds by name (`[a-z][a-z0-9-]{0,31}`) |
| `image` | full image name with registry, without tag or digest. The digest always comes from the signed list, never from a manifest, and the image must be in the list with role `drone` |
| `size` | `S`, `M` or `L`: the size class (memory, CPU, processes) |
| `tools` | at most 4 entries `{name, image, size, count, …}`: tool containers in the inner network, reachable under their logical name on ports 8700 (HTTP) and 8701 (files). The counts of all tools add up to at most 4. `kern`, `egress`, `drone` and `relay` are not tool names |
| `egress` | fixed outbound targets, at most 10 `{host, port}`; TLS with SNI to these names and ports only. Ports: 443, 465 or 993 (STARTTLS is not available). The operator may shorten the list for a deployment, never extend it |
| `egressDynamic` | a frame for outbound targets whose names are tenant data (for example the mail servers of mailboxes): at most one entry per port, and the `max` values add up to at most 20. The names take effect only after an operator granted them for the deployment (*open question:* who grants such names is not settled) |
| `data` | `none`, `optional` or `required`: a volume for the drone only, at `/data` |
| `dataMb` | size of that volume |
| `hostSecret` | a random value created on the host that never leaves it |
| `secrets` | names of credentials the drone needs, at most 8; values are never part of a manifest |
| `stopGrace` | seconds between `SIGTERM` and `SIGKILL`, 0 to 600 |
| `profiles` | profiles the drone's account needs; shown when the deployment is created |

## What a drone finds in its container

| What | Fixed as |
|---|---|
| user, file system | UID 10001, read-only root file system, `/tmp` as tmpfs of 8 MiB |
| entry point of role `drone` | `/i3cm/i3cm-drone --server http://kern:8480 --token-file /run/secrets/token` |
| the kernel | `http://kern:8480`, plain HTTP through the relay of the deployment in the inner network (*open question:* whether plain HTTP between a drone and the kernel on the same host is accepted; see [0021](../decisions/0021-drone-relay-and-shared-network.md)) |
| token | `/run/secrets/token`, owner 10001, mode 0400 (below) |
| trusted keys for worker packages | `/run/secrets/trusted-keys`: one ed25519 key in hex per line, `#` for comments, mode 0444; present in every drone, not a secret; written by the proxy |
| host secret (`hostSecret`) | `/run/secrets/host-secret`, 32 random bytes in hex |
| credentials (`secrets`) | `/run/secrets/secret.<name>`, owner 10001, mode 0400, at most 64 KiB, content exactly as the operator gave it with `i3cm-start secret <deployment> <name>` (*planned*). If one is missing, the deployment does not start (`deployment.secret_missing`) |
| data (`data`) | volume at `/data`, writable, only in role `drone` |
| outbound connections | only through the deployment's `egress` container; allowed names point to it |
| end | `SIGTERM`, then `stopGrace`, then `SIGKILL` |

Everything else a drone reads from the kernel API (`GET /v1/drones/me`, its configuration
object).

## The token file

The drone reads its bearer token from `/run/secrets/token`.

- The file is never empty, holds no white space and no control characters, and ends without a
  newline.
- **Read it again** at once after every `401`, and otherwise every 60 s.
- **It is not replaced atomically.** Between two tokens a drone may find the file missing,
  unreadable, empty, or holding a prefix of the new token. In all these cases it keeps using its
  previous token. The previous token stays valid until the new one is acknowledged, so the
  window interrupts nothing.
- **Exit 4:** the token was rejected and no new file appeared within 120 s. The controller does
  not restart such a drone until it has written a new token file, because every new token counts
  against the budget of the deployment (6 per day). It counts the files it writes and remembers
  the count at which the drone ended.
- **Exit 3:** the login was refused without a grace period. Such a drone is not restarted in a
  loop either: only after a new token file, or on `repair --confirm`.

## Names and labels

A deployment `E` (`d` and ten characters `[a-z0-9]`) gets the containers `P-E-<role>`, tools
`P-E-tool-<name>[-<n>]`, the networks `P-E-innen` (inner network) and `P-E-aussen` (outer network; the names are fixed
identifiers), and the volumes
`P-E-secret` and `P-E-data`. Every object carries `i3cm.deployment=E` and `i3cm.block=<n>`: the
UID block of the deployment, so that file owners are the same in the drone and in its `secret`
helper. The proxy enforces the block for every container of the deployment.
