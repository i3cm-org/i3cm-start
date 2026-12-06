# Tenant administrator guide

Almost everything a tenant administrator does happens in the instance itself: accounts, groups,
profiles and rights, modules, agents. That is documented with the kernel, in the
[tenant administrator guide of i3cm-base](https://github.com/i3cm-org/i3cm-base/tree/main/docs/tenant-admin).
This page covers only the points where `i3cm-start` is involved.

## The first person

The start creates the working tenant (`--tenant`, default `dev` on a development instance) and
in it the first person (`--login`, default `admin`) as its administrator. That person is also the
operator of the instance. `i3cm-start` gives them an invitation link, valid once for 72 hours:

```sh
podman exec -it i3cm-start i3cm-start invite --print --tenant dev
```

Open the link in the browser to set your sign-in. Treat it like a password. The kernel of this
release cannot revoke an open invitation, so a link that leaked stays valid until it expires.

## Inviting further people

Within the instance, invite people through the UI of the kernel, as described in its
documentation. That is the usual way.

From the machine, the operator can also issue a link for another account:

```sh
podman exec -it i3cm-start i3cm-start invite <login> --tenant <tenant> --print
```

This needs the person at the machine. The command grants the proxy a one-time approval for
exactly this pair of tenant and login. See [../operator/commands.md](../operator/commands.md#invite-in-detail).

## Agents

`i3cm-start` does not invite agents. A person with the right to do so invites an agent through
the invitation dialog in the kernel's UI, with their own rights or read-only, and gets the
finished prompt with the invitation. Start prompt 3 in this repository describes that step.

## Persons the proxy knows

The proxy lets the controller run `kernel-cli` commands only for a fixed list of persons: the
pairs of tenant and login named at the start, at most 8. A tenant administrator cannot change
that list. Changing it from the machine (`POST /admin/persons`, used by `mode`, `adopt` and
`rejoin`) is *planned*.

## Lists of one's own and modules

Trusting a signed list of your own and installing packages are operator tasks at the machine
([../operator/lists-and-packages.md](../operator/lists-and-packages.md)). Ordering modules and
drones for a tenant as objects in the instance is *planned*.
