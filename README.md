# i3cm-start

`i3cm-start` brings up i3cm from nothing. It is the only container that gets
access to the container socket. You start it, and it pulls PostgreSQL, the
i3cm core and everything else, verified against a signed list (The Update
Framework, TUF).

It covers two modes of operation:

- **Single seat:** one machine, a few containers.
- **Backend:** the same core with more drones.

Further installs (modules, drones) are requested as objects in the core
(catalog under `/_registry/`, installs under `/_installed/`); `i3cm-start`
watches over an outgoing connection, applies them and reports the state back
as objects.

Recommended runtime: rootless Podman. Docker works with drawbacks (its
socket is usually root-equivalent, and it does not enforce image
signatures). On macOS and Windows use Podman Desktop / `podman machine` or
Docker Desktop.

This repository will hold the program, the container image and the start
prompts for agents. Status: specification in progress.

## License

Apache License 2.0, see `LICENSE`.
