# Architecture decisions

The decisions that shape `i3cm-start`, in the MADR format (Markdown Architectural Decision
Records). Each record gives its context, the decision, the alternatives considered and the
consequences. A record is never rewritten in substance: a later decision supersedes it, and the
old record points to its successor.

New records start from [the template](0000-template.md).

Records 0001 to 0022 were written down on 2026-12-06 for decisions taken while building; their
date is the day of the record, not of the decision. A record whose content is partly open has the
status `proposed` and a section "Open questions"; it becomes `accepted` when they are settled.
A record that settles its open questions later keeps its date and adds a line "Updated".

| Record | Decision | Status |
|---|---|---|
| [0001](0001-one-container-holds-the-runtime-socket.md) | One container holds the runtime socket and starts everything else | accepted |
| [0002](0002-proxy-with-an-allow-list.md) | The socket proxy lets through only what an allow list names | accepted |
| [0003](0003-signed-list-after-tuf.md) | Only what a signed list names, verified after TUF | accepted |
| [0004](0004-the-proxy-holds-the-choice-of-the-release.md) | The proxy's choice of the release is the only source | accepted |
| [0005](0005-never-delete-what-cannot-be-recreated.md) | Never delete what cannot be recreated | accepted |
| [0006](0006-one-way-backups.md) | Backups are one-way: a closed backup is never opened again | accepted |
| [0007](0007-approvals-only-from-the-person.md) | Approvals come only from the person at the machine | accepted |
| [0008](0008-reset-window.md) | A reset freezes the proxy for the controller | accepted |
| [0009](0009-no-silent-fallback.md) | No silent fallback; every stop names the next step | accepted |
| [0010](0010-podman-rootless-recommended-docker-with-drawbacks.md) | Podman rootless is recommended; Docker rootless or Docker Desktop, with stated drawbacks | proposed |
| [0011](0011-one-build-two-profiles.md) | One build, two profiles: single seat and backend | proposed |
| [0012](0012-images-signed-with-a-fixed-key.md) | Images are signed with a fixed key, without a transparency log | proposed |
| [0013](0013-build-on-push-sign-on-tag.md) | Pushes build without secrets; the tag signs and publishes | accepted |
| [0014](0014-drones-module-declares-start-fixes.md) | Drones: the module declares kinds, `i3cm-start` fixes the container | proposed |
| [0015](0015-release-names-start-versions.md) | A release names the versions of `i3cm-start` that may choose it | accepted |
| [0016](0016-versions-below-1-0.md) | Below 1.0 no compatibility promise; release tags are never moved | accepted |
| [0017](0017-start-prompts-in-this-repository.md) | Start prompts live in this repository, addressed by release tag | accepted |
| [0018](0018-modules-and-drones-ordered-as-objects.md) | Modules and drones are ordered as objects in the kernel (planned) | accepted |
| [0019](0019-own-checks-of-list-and-signatures.md) | The checks of the list and of image signatures are our own code | proposed |
| [0020](0020-development-instance.md) | A development instance accepts unsigned packages, never becomes a backend | accepted |
| [0021](0021-drone-relay-and-shared-network.md) | Drone to kernel through a relay over plain HTTP; one shared internal network | proposed |
| [0022](0022-one-line-command-is-a-starter.md) | The one-line command is a starter that hands over (planned) | accepted |
| [0023](0023-the-list-is-signed-with-python-tuf.md) | The list of i3cm-org is signed with python-tuf, in the workflows of the list | proposed |
