# Architecture decisions

The decisions that shape `i3cm-start`, in the MADR format (Markdown Architectural Decision
Records). Each record gives its context, the decision, the alternatives considered and the
consequences. A record is never rewritten in substance: a later decision supersedes it, and the
old record points to its successor.

New records start from [the template](0000-template.md).

Records 0001 to 0009 were written down on 2026-12-06 for decisions taken while building; their
date is the day of the record, not of the decision.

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
