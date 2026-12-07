#!/usr/bin/env python3
"""Writes trust-vectors/x8/ and trust-vectors/x8.json: a test list made by the signing tool of
the list of i3cm-org, exactly as its workflows run it, with throwaway keys.

    python3 -I trust-vectors/gen/x8.py <clean checkout of i3cm-org/i3cm-registry> trust-vectors

The workflows tuf-root.yml, tuf-publish.yml and tuf-timestamp.yml of that repository call
`tools/tufrepo.py root --repo <branch tuf> --config tuf-config.json` (with the root keys only)
followed by `resign` (with the other three keys only), `publish` and `timestamp`. This script
makes the same calls in six stages, each call with only the keys its job holds, with keys made
from fixed seeds here (they sign only this test data, never a published list) and with
--offline (the images named here do not exist). Stage 4 changes the root key (signed by the old
and the new one, TUF_ROOT_KEY and TUF_ROOT_KEY_NEXT) and the timestamp key. Each stage is kept as
it is under x8/<stage>/.

x8.json names the commit of the checkout, the SHA-256 of the three workflows, of the tool, its
pinned libraries and of tuf-config.json, the date, the stages with their clock, a digest of the
tree x8/ and the cases of the test `x8` in crates/tuf (each "passed": write it only after that
test passed).
The check `trust-vectors` of the CI compares the SHA-256 with the files on main of the list.
"""

import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

PINNED = [
    ".github/workflows/tuf-root.yml",
    ".github/workflows/tuf-publish.yml",
    ".github/workflows/tuf-timestamp.yml",
    "tools/tufrepo.py",
    "tools/requirements.txt",
    "tuf-config.json",
]
CASES = ["chain", "fresh-client", "proxy-update", "rollback", "root-needs-old-signature", "renewal"]
START = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=dt.timezone.utc)


def key(seed: int) -> tuple[str, str]:
    k = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    pem = k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()
    pub = k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()
    return pem, pub


ROOT, ROOT2, TARGETS, SNAPSHOT, TIMESTAMP, TIMESTAMP2 = (key(n) for n in range(201, 207))


def image(name, version, byte, roles, source="own"):
    e = {"format": 1, "kind": "image", "name": name, "version": version, "digest": "sha256:" + byte * 32,
         "roles": roles, "source": source, "cosignKey": "cosign-1" if source == "own" else None, "withdrawn": False}
    return json.dumps(e, indent=1) + "\n"


def release(serial):
    return json.dumps({
        "format": 2, "kind": "release", "set": "base", "serial": serial,
        "start": {"min": "0.1.0", "max": "0.1.99"},
        "images": {r: {"name": n, "version": v} for r, (n, v) in {
            "db": ("docker.io/library/postgres", "17.2"), "kernel": ("ghcr.io/i3cm-org/i3cm-base", "0.12.0"),
            "proxy": ("ghcr.io/i3cm-org/i3cm-base", "0.12.0"), "drone": ("ghcr.io/i3cm-org/i3cm-drone", "0.2.0"),
            "runner": ("ghcr.io/i3cm-org/i3cm-drone", "0.2.0")}.items()},
        "kernel": {"features": ["ui-in-kernel"]}, "withdrawn": False}, indent=1) + "\n"


def write(entries: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        p = entries / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def tree_digest(d: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(x for x in d.rglob("*") if x.is_file()):
        h.update(f"{p.relative_to(d).as_posix()}\0{sha(p)}\n".encode())
    return h.hexdigest()


def main(registry: Path, out: Path) -> None:
    status = subprocess.run(["git", "-C", str(registry), "status", "--porcelain"], capture_output=True, text=True, check=True)
    if status.stdout.strip():
        sys.exit("the checkout of the list is not clean")
    commit = subprocess.run(["git", "-C", str(registry), "rev-parse", "HEAD"], capture_output=True, text=True,
                            check=True).stdout.strip()
    tool = registry / "tools/tufrepo.py"
    work = Path(tempfile.mkdtemp())
    repo, entries = work / "tuf", work / "entries"
    shutil.copytree(registry / "entries", entries)
    cfg = json.loads((registry / "tuf-config.json").read_text())
    cfg["keys"] = {"root": [ROOT[1]], "targets": [TARGETS[1]], "snapshot": [SNAPSHOT[1]], "timestamp": [TIMESTAMP[1]]}
    (work / "c1.json").write_text(json.dumps(cfg))
    cfg["keys"]["root"], cfg["keys"]["timestamp"] = [ROOT2[1]], [TIMESTAMP2[1]]
    (work / "c2.json").write_text(json.dumps(cfg))

    x8 = out / "x8"
    if x8.exists():
        shutil.rmtree(x8)
    stages = []

    def stage(name, when, *calls):
        """One stage: the calls of one workflow run, each (args, keys of its job)."""
        now = when.strftime("%Y-%m-%dT%H:%M:%SZ")
        for args, env in calls:
            e = {k: v for k, v in os.environ.items() if not k.startswith("TUF_")}
            e.update(env)
            e["TUFREPO_NOW"] = now
            subprocess.run([sys.executable, "-I", str(tool), *args], env=e, check=True)
        subprocess.run([sys.executable, "-I", str(tool), "verify", "--repo", str(repo)], check=True)
        shutil.copytree(repo, x8 / name)
        stages.append({"name": name, "time": now})

    def root(cfg, root_keys, other_keys):
        """tuf-root: job root (root keys only), then job resign (the other three only)."""
        return ((["root", "--repo", str(repo), "--config", str(work / cfg)], root_keys),
                (["resign", "--repo", str(repo), "--entries", str(entries), "--config", str(work / cfg),
                  "--offline"], other_keys))

    keys1 = {"TUF_TARGETS_KEY": TARGETS[0], "TUF_SNAPSHOT_KEY": SNAPSHOT[0], "TUF_TIMESTAMP_KEY": TIMESTAMP[0]}
    keys2 = dict(keys1, TUF_TIMESTAMP_KEY=TIMESTAMP2[0])
    write(entries, {"images/ghcr.io/i3cm-org/i3cm-start/0.1.0.json":
                    image("ghcr.io/i3cm-org/i3cm-start", "0.1.0", "a1", ["start"])})
    stage("1-root", START, *root("c1.json", {"TUF_ROOT_KEY": ROOT[0]}, keys1))

    write(entries, {
        "images/docker.io/library/postgres/17.2.json": image("docker.io/library/postgres", "17.2", "b2", ["db", "db-cli"], "foreign"),
        "images/ghcr.io/i3cm-org/i3cm-base/0.12.0.json": image("ghcr.io/i3cm-org/i3cm-base", "0.12.0", "c3", ["kernel", "kernel-cli", "pkg", "proxy"]),
        "images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json": image("ghcr.io/i3cm-org/i3cm-drone", "0.2.0", "d4", ["drone", "runner", "secret", "relay", "egress"]),
        "releases/base.json": release(1),
    })
    t = START + dt.timedelta(hours=2)
    stage("2-publish", t, (["publish", "--repo", str(repo), "--entries", str(entries), "--config", str(work / "c1.json"), "--offline"], keys1))

    t += dt.timedelta(days=1)
    stage("3-timestamp", t, (["timestamp", "--repo", str(repo), "--config", str(work / "c1.json")], keys1))

    t += dt.timedelta(hours=2)
    stage("4-root", t, *root("c2.json", {"TUF_ROOT_KEY": ROOT[0], "TUF_ROOT_KEY_NEXT": ROOT2[0]}, keys2))

    write(entries, {"images/ghcr.io/i3cm-org/i3cm-start/0.1.1.json": image("ghcr.io/i3cm-org/i3cm-start", "0.1.1", "e5", ["start"]),
                    "releases/base.json": release(2)})
    t += dt.timedelta(hours=2)
    stage("5-publish", t, (["publish", "--repo", str(repo), "--entries", str(entries), "--config", str(work / "c2.json"), "--offline"], keys2))

    t += dt.timedelta(days=130)
    stage("6-renew", t, (["timestamp", "--repo", str(repo), "--config", str(work / "c2.json")], keys2))
    shutil.rmtree(work)

    doc = {
        "registry": "i3cm-org/i3cm-registry",
        "commit": commit,
        "files": {f: sha(registry / f) for f in PINNED},
        "date": dt.date.today().isoformat(),
        "stages": stages,
        "tree": tree_digest(x8),
        "cases": {c: "passed" for c in CASES},
    }
    (out / "x8.json").write_text(json.dumps(doc, indent=1) + "\n")
    print(f"wrote {x8} and x8.json for {commit}")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
