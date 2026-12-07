# Releases and the image

The image of `i3cm-start` is `ghcr.io/i3cm-org/i3cm-start`. A release is a tag `v<x.y.z>` of this
repository. The first release is still to come; this page describes how every release is made
and how you check one.

## How a release is made

1. A tag `v<x.y.z>` is set on a commit of `main`. Below 1.0 tags are never moved
   ([0016](../decisions/0016-versions-below-1-0.md)).
2. The workflow `ci` checks the commit as on every push, and at the tag also:
   - **anchors**: `trust/root.json` must equal `metadata/1.root.json` of the signed list of
     i3cm-org, `trust/wasm-keys` its keys `keys/wasm-<n>.pub`, and `trust/registries` the
     prefixes named in the workflow. Their SHA-256 are the build arguments of the image; the
     image build stops on any other value.
   - **trust-vectors**: the client against repositories it did not make itself
     ([../developer/signed-list.md](../developer/signed-list.md#test-vectors)). A skipped test
     counts as failed.
   - **tag-probe**: tag, version of the source and the version the built program names are the
     same.
3. The image is built once for `linux/amd64` and `linux/arm64` on a GitHub-hosted runner, pushed
   to `ghcr.io` by digest under the tag, signed by digest with `cosign` (fixed key, no
   transparency log, [0012](../decisions/0012-images-signed-with-a-fixed-key.md)) and checked
   against [`cosign.pub`](../../cosign.pub). Nothing is rebuilt between these steps.
4. The release page names the image by digest.
5. The image is entered into the signed list of i3cm-org by pull request, as
   `images/ghcr.io/i3cm-org/i3cm-start/<x.y.z>.json` with exactly `roles: ["start"]`, `source:
   own` and the cosign key. That entry is not a container role: it lets an instance compare its
   own image with the list (`GET /i3cm/self`). Today the pull request is written by hand; that
   the release workflow proposes it is *planned*. The list checks the cosign signature of the
   digest before it signs the entry.

If the signed list cannot be read without signing in, step 2 fails at the tag and nothing is
built or signed.

## Checking an image

Take the digest from the release page and check the signature before you start the image (as in
the [README](../../README.md#check-before-you-run)):

```sh
cosign verify --key cosign.pub --insecure-ignore-tlog=true \
  ghcr.io/i3cm-org/i3cm-start@sha256:<digest>
```

`--insecure-ignore-tlog=true` is needed because the image is signed without an entry in a
transparency log; the key is what you trust. Start the image by that digest, never by tag.

The trust anchors built into the image are named by three labels:

```sh
podman image inspect --format '{{ index .Labels "org.i3cm.trust.root-sha256" }}' \
  ghcr.io/i3cm-org/i3cm-start@sha256:<digest>
```

`org.i3cm.trust.root-sha256`, `org.i3cm.trust.registries-sha256` and
`org.i3cm.trust.wasm-keys-sha256` must equal the lines of [`trust/SHA256SUMS`](../../trust/SHA256SUMS)
at the tag; `i3cm-start version` names them as well. Labels are written by whoever builds; the
evidence is the files themselves. The release workflow compares the files of the tagged commit
with the signed list before it builds, and the build stops if a file differs from the sum it was
given. *Planned:* reading the files back from the finished image in the release workflow; today
nothing checks the files in the published image against the list.

Repeatable builds are the aim (`SOURCE_DATE_EPOCH`, fixed file times, `rewrite-timestamp` in
the release build). Shown so far is only that two builds with podman for one platform give the
same image; that a rebuild of a release gives the same digest for both platforms is not shown
yet.

## The trust anchors

| File | Content |
|---|---|
| `trust/root.json` | version 1 of the root of the signed list of i3cm-org (four ed25519 keys, one per role) |
| `trust/registries` | `ghcr.io/i3cm-org/` and `docker.io/library/`: the registries from which the list of i3cm-org may name images (by digest only) |
| `trust/wasm-keys` | the ed25519 key that signs the module and worker packages of i3cm-org |

A change of any of them needs a new image. A new root of the list does not: the client follows
the root chain from the built-in version.

## What this does and does not protect

- **An image you start by digest and check with `cosign.pub`** is the one the release workflow
  signed. The key is what you trust; there is no transparency log to compare against.
- **The signed list** is what an instance takes images, packages and releases from. A taken-over
  repository that builds images, or a taken-over list repository alone, does not bring a
  foreign image onto a host: the image must be signed with the cosign key, and the list must be
  signed with the list's keys, which live in another repository.
- **All keys live in one GitHub organisation:** the keys of the list, the cosign key for images
  and the key for module packages. Whoever takes over an owner account of that organisation has
  all of them. The separation protects against a taken-over repository or workflow, not
  against a taken-over owner account.
- **The second source of the anchors is not independent of GitHub:** `root.json` and
  `wasm-keys` are compared with the list's repository in the same organisation, and
  `registries` with a text in the release workflow of this repository. The comparison catches
  a mistake or a change in one repository, not a change made in both.
- **The root key of the list is kept in the CI** of the list's repository, used only in a job of
  its own. A root key held offline is an open question
  ([0023](../decisions/0023-the-list-is-signed-with-python-tuf.md)).
