# Start prompts

Start i3cm with Podman:

```sh
podman run --rm -it -v $XDG_RUNTIME_DIR/podman/podman.sock:/run/podman.sock ghcr.io/i3cm-org/i3cm-start:<version> up single
```

With Docker:

```sh
docker run --rm -it -v /var/run/docker.sock:/run/docker.sock ghcr.io/i3cm-org/i3cm-start:<version> up single
```

> **Status:** pre-release. The image is not published yet; check the
> [release page](https://github.com/i3cm-org/i3cm-start/releases) for `<version>`.

The command is a starter: it creates a lasting container `i3cm-start`, hands over to it and
ends at the line `i3cm-start: ready <address>`. For now add `--development` to it (a
development instance, for trying, not for real data); a single seat without it is not yet
available. Then get your sign-in link in your own terminal:
`podman exec -it i3cm-start i3cm-start invite --print --tenant <tenant>`.

## What these prompts are

Each file here is a prompt for a coding agent: a task it reads and carries out on your machine,
in any agent harness. Tell your agent:

> Read `https://raw.githubusercontent.com/i3cm-org/i3cm-start/<tag>/prompts/<file>` and carry
> it out.

Always use an address with a release tag, never `main`: release tags of this repository are
never moved, so the prompt your agent reads is the one that was released.

The prompts ask their questions in one message at the start and ask again only before a step
that changes something. They keep secrets in files, take approvals only from you, and stop
instead of improvising when something is missing.

## The seven prompts

| # | Prompt | What it does |
|---|---|---|
| 1 | [Workshop](1-workshop.md) | Sets up a private repository for developing modules: notes, decisions and pinned sources. |
| 2 | [Start i3cm](2-start.md) | Checks the image, starts an instance and proposes modules and containers from the catalogue. |
| 3 | [Dock an agent](3-dock-agent.md) | Lets an agent work in a running instance under an account of its own. |
| 4 | [Chaos to wiki](4-chaos-to-wiki.md) | Turns a pile of documents into a structured wiki in i3cm. |
| 5 | [Import a wiki](5-import-wiki.md) | Brings an existing Markdown wiki into i3cm as it is. |
| 6 | [Wiki to application](6-wiki-to-application.md) | Turns a proven way of working into a module with rights, checks and a user interface. |
| 7 | [Develop a module](7-develop-module.md) | Writes or extends a module against a development instance. |

## Three ways through

- **Try it and work with it:** 2 → 3
- **From knowledge to an application:** 2 → 3 → 4 or 5 → 6 → 7
- **Develop:** 1 → 2 → 3 → 7

What each prompt needs and what comes after it, and the full start command with its switches:
[README of this repository](../README.md).
