# 0008 — A reset freezes the proxy for the controller

- Status: accepted
- Date: 2026-12-06

## Context

`reset-state` sets the controller's state aside and starts over, for the cases where the data
volumes are gone or a first start cannot continue. While it runs, the proxy's state goes back
to "before ready". A controller that kept acting during that time could create containers or
volumes that the new start would then find as unexplained objects, or the proxy's restored state
could overwrite what a command did meanwhile.

## Decision

1. The reset is a process with an id, kept by the proxy, in fixed steps: the controller rests;
   the proxy records its state and opens the window; the exec side renames `ctl/` as user 0;
   the controller ends and PID 1 starts a new one; the proxy checks again and closes the window.
2. While the window is open, the proxy takes from the controller only reads and short `stop`
   calls for the instance's containers. At the admin socket it takes only its state and the
   reset calls.
3. The check sits where a call takes effect: every changing call holds the read side of a gate
   from its body to its effect, and the reset calls take the write side. Once the reset has begun,
   no older decision is still on its way to the runtime.
4. `--abort` restores what the proxy recorded and moves the set-aside state back. It always
   works, also when data volumes appeared meanwhile.
5. A reset begins only without data volumes, and the proxy checks this itself, at the start and
   again at the end.

## Alternatives considered

- **Stop the controller during the reset:** it is restarted by PID 1 and is the only process
  that knows how to wait for the end.
- **Check the window only when a request arrives:** a call that began before the reset would
  still act after it.

## Consequences

- An interrupted reset can always be finished or undone with the same command.
- During a reset the instance can be stopped but not changed.
- The gate's time limits (30 s to get it, 10 s for the runtime to answer inside it) are part of
  the proxy's configuration and tested.
