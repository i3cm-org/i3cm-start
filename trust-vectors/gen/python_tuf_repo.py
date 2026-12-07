#!/usr/bin/env python3
"""Writes trust-vectors/python-tuf/: a small TUF repository made with python-tuf, and variants.

    python3 -I trust-vectors/gen/python_tuf_repo.py trust-vectors/python-tuf

The repository uses consistent_snapshot, a root chain over two versions (the root key changes
from version 1 to 2) and one delegated role. Every key is made from a fixed seed here and signs
only this test data; nothing of it is ever published or built into an image.

    good/            the client accepts it, anchored in good/metadata/1.root.json
    old/             an earlier state of good/ (lower timestamp, snapshot and targets versions);
                     after good/ the client refuses it as a rollback
    byte-metadata/   good/ with one byte of the signed part of targets changed
    byte-target/     good/ with one byte of a target file changed
    expired/         good/ with a timestamp that expired before the test time
    threshold/       root 2 asks for two targets signatures; targets carries one

The test time is 2026-12-07T12:00:00Z (also in the tests). Libraries pinned in requirements.txt.
"""

import hashlib
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from securesystemslib.signer import CryptoSigner, SSlibKey
from tuf.api.metadata import (
    DelegatedRole,
    Delegations,
    Metadata,
    MetaFile,
    Role,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.api.serialization.json import JSONSerializer

FAR = datetime(2036, 1, 1, tzinfo=timezone.utc)
PAST = datetime(2026, 12, 1, tzinfo=timezone.utc)
WASM_KEY = "5a" * 32
DELEGATE = "drones"
DELEGATE_PATHS = ["images/ghcr.io/i3cm-org/*/*.json"]


def signer(seed: int) -> CryptoSigner:
    k = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    return CryptoSigner(k, SSlibKey.from_crypto(k.public_key(), scheme="ed25519"))


ROOT1, ROOT2, TARGETS, TARGETS2, SNAPSHOT, TIMESTAMP, DELEGATED = (signer(n) for n in range(101, 108))


def image(name: str, version: str, digest_byte: str, roles: list[str]) -> bytes:
    return (json.dumps({"format": 1, "kind": "image", "name": name, "version": version,
                        "digest": "sha256:" + digest_byte * 32, "roles": roles, "source": "own",
                        "cosignKey": "cosign-1", "withdrawn": False}, indent=1) + "\n").encode()


TOP_FILES = {
    "reserved.json": (json.dumps({"format": 1, "kind": "reserved", "shortNames": ["i3cm"],
                                  "modulePrefixes": ["base"]}, indent=1) + "\n").encode(),
    "keys/wasm-1.pub": (WASM_KEY + "\n").encode(),
    "images/ghcr.io/i3cm-org/i3cm-start/0.1.0.json": image("ghcr.io/i3cm-org/i3cm-start", "0.1.0", "aa", ["start"]),
}
DELEGATED_FILES = {
    "images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json": image("ghcr.io/i3cm-org/i3cm-drone", "0.2.0", "ab", ["drone"]),
}


def root(version: int, root_signer: CryptoSigner, targets_signers: list[CryptoSigner], targets_threshold: int) -> Root:
    r = Root(version=version, expires=FAR, consistent_snapshot=True)
    r.roles = {n: Role([], 1) for n in ("root", "targets", "snapshot", "timestamp")}
    r.add_key(root_signer.public_key, "root")
    for s in targets_signers:
        r.add_key(s.public_key, "targets")
    r.roles["targets"].threshold = targets_threshold
    r.add_key(SNAPSHOT.public_key, "snapshot")
    r.add_key(TIMESTAMP.public_key, "timestamp")
    return r


def dump(md: Metadata) -> bytes:
    return md.to_bytes(JSONSerializer(compact=False)) + b"\n"


def write_target(out: Path, path: str, data: bytes) -> None:
    d, _, base = path.rpartition("/")
    p = out / "targets" / d / f"{hashlib.sha256(data).hexdigest()}.{base}"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def state(out: Path, version: int, roots: list[bytes], targets_signers=(TARGETS,), expires_ts=FAR) -> None:
    """Writes one complete state: the roots, targets (with delegation), snapshot, timestamp."""
    meta = out / "metadata"
    meta.mkdir(parents=True, exist_ok=True)
    for i, r in enumerate(roots, 1):
        (meta / f"{i}.root.json").write_bytes(r)
    files = dict(TOP_FILES)
    t = Targets(version=version, expires=FAR)
    for p, data in files.items():
        t.targets[p] = TargetFile.from_data(p, data, ["sha256"])
        write_target(out, p, data)
    t.delegations = Delegations(keys={DELEGATED.public_key.keyid: DELEGATED.public_key}, roles={
        DELEGATE: DelegatedRole(name=DELEGATE, keyids=[DELEGATED.public_key.keyid], threshold=1,
                                terminating=True, paths=DELEGATE_PATHS)})
    tmd = Metadata(t)
    for s in targets_signers:
        tmd.sign(s, append=True)
    (meta / f"{version}.targets.json").write_bytes(dump(tmd))
    d = Targets(version=version, expires=FAR)
    for p, data in DELEGATED_FILES.items():
        d.targets[p] = TargetFile.from_data(p, data, ["sha256"])
        write_target(out, p, data)
    dmd = Metadata(d)
    dmd.sign(DELEGATED)
    (meta / f"{version}.{DELEGATE}.json").write_bytes(dump(dmd))
    snap = Snapshot(version=version, expires=FAR, meta={"targets.json": MetaFile(version), f"{DELEGATE}.json": MetaFile(version)})
    smd = Metadata(snap)
    smd.sign(SNAPSHOT)
    sb = dump(smd)
    (meta / f"{version}.snapshot.json").write_bytes(sb)
    ts = Timestamp(version=version, expires=expires_ts,
                   snapshot_meta=MetaFile(version, length=len(sb), hashes={"sha256": hashlib.sha256(sb).hexdigest()}))
    tsmd = Metadata(ts)
    tsmd.sign(TIMESTAMP)
    (meta / "timestamp.json").write_bytes(dump(tsmd))


def main(out: Path) -> None:
    if out.exists():
        shutil.rmtree(out)
    r1 = Metadata(root(1, ROOT1, [TARGETS], 1))
    r1.sign(ROOT1)
    r2 = Metadata(root(2, ROOT2, [TARGETS], 1))
    r2.sign(ROOT1)
    r2.sign(ROOT2, append=True)
    r1.verify_delegate("root", r2)
    r2.verify_delegate("root", r2)
    roots = [dump(r1), dump(r2)]

    state(out / "old", 1, roots)
    state(out / "good", 2, roots)

    shutil.copytree(out / "good", out / "byte-metadata")
    p = out / "byte-metadata/metadata/2.targets.json"
    b = p.read_bytes()
    i = b.index(b'"version": 2')
    p.write_bytes(b[:i] + b'"version": 3' + b[i + len(b'"version": 2'):])

    shutil.copytree(out / "good", out / "byte-target")
    tgt = next((out / "byte-target/targets").glob("*.reserved.json"))
    b = bytearray(tgt.read_bytes())
    b[b.index(b"i3cm")] = ord("j")
    tgt.write_bytes(bytes(b))

    state(out / "expired", 2, roots, expires_ts=PAST)

    r2t = Metadata(root(2, ROOT2, [TARGETS, TARGETS2], 2))
    r2t.sign(ROOT1)
    r2t.sign(ROOT2, append=True)
    state(out / "threshold", 2, [dump(r1), dump(r2t)])

    # python-tuf itself accepts good/ and old/, and refuses the variants.
    from tuf.ngclient import Updater
    from tuf.ngclient.fetcher import FetcherInterface
    from tuf.api.exceptions import DownloadHTTPError
    import tempfile

    def accepts(base: Path) -> bool:
        class Local(FetcherInterface):
            def _fetch(self, url):
                f = base / url.removeprefix("local:/")
                if not f.is_file():
                    raise DownloadHTTPError("not found", 404)
                return iter([f.read_bytes()])
        with tempfile.TemporaryDirectory() as d:
            try:
                u = Updater(metadata_dir=d, metadata_base_url="local:/metadata/", target_base_url="local:/targets/",
                            target_dir=d, fetcher=Local(), bootstrap=(base / "metadata/1.root.json").read_bytes())
                u.refresh()
                for path in list(TOP_FILES) + list(DELEGATED_FILES):
                    info = u.get_targetinfo(path)
                    assert info is not None, path
                    u.download_target(info, str(Path(d) / "x"))
                return True
            except Exception:
                return False

    for name, want in [("good", True), ("old", True), ("byte-metadata", False), ("byte-target", False),
                       ("threshold", False)]:
        got = accepts(out / name)
        assert got == want, f"python-tuf: {name} accepted={got}"
    print("python-tuf: good and old accepted; byte-metadata, byte-target, threshold refused "
          "(expired is refused at the test time only)")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
