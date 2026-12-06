# 0014 — Drones: the module declares kinds, `i3cm-start` fixes the container

- Status: proposed
- Date: 2026-12-06

## Context

A drone is a container that works for one tenant, and a module author must be able to bring one.
An author must not be able to widen what a container may do.

## Decision

1. A module declares the kinds of drones it brings in a manifest (schema `drone-manifest`,
   format 2; see [../developer/drones.md](../developer/drones.md)).
2. User, capabilities, mounts, ports, entry point, networks and environment are fixed by
   `i3cm-start` from a template per role; a manifest cannot request them.
3. Images come only from the signed list, by digest, with the role `drone`; the manifest names no
   digest.
4. Outbound connections go only through the deployment's egress container, to fixed names and
   ports.
5. Credentials are files with fixed owner and mode; the token file follows the rules in
   [../developer/drones.md](../developer/drones.md).

## Alternatives considered

- **Free manifests with a review by the operator:** does not scale and hides risk.
- **Drones as ordinary containers outside `i3cm-start`:** no uniform limits.

## Consequences

- Authors can rely on a stable container; they cannot do anything the template lacks, and a new
  need is a change to the templates.
- Planned: this build starts the base set only.

## Open questions

- Tool models: delivered as a volume or as an image.
- An input for a scanner.
- Who grants outbound names that are taken from tenant data.
- Plain HTTP between a drone and the kernel ([0021](0021-drone-relay-and-shared-network.md)).
