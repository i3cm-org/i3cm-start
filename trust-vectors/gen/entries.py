#!/usr/bin/env python3
"""Writes trust-vectors/entries.json: the same entries checked by the signing tool of the list of
i3cm-org and by the reader of i3cm-start (test `entries_are_read_alike` in crates/tuf).

    python3 -I trust-vectors/gen/entries.py <clean checkout of i3cm-org/i3cm-registry> trust-vectors

Each case is a complete set of entries (a valid base with one change) and says what is expected:

- "accept": the tool accepts it, and so must i3cm-start;
- "both": the tool refuses it, and so must i3cm-start;
- "tool-only": the tool refuses it, i3cm-start would accept it (the tool is stricter on
  purpose; never the other way round).

The script runs `tufrepo.py check --offline` on every case and stops if the tool does not give
the expected answer; the Rust test checks the other side. entries.json names the commit of the
checkout and the SHA-256 of the tool, which must be the tool X8 was made with.
"""

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

D = "sha256:" + "ab" * 32
U64 = 2**64 - 1


def image(name, version, roles, source="own", **kw):
    e = {"format": 1, "kind": "image", "name": name, "version": version, "digest": D, "roles": roles,
         "source": source, "cosignKey": "cosign-1" if source == "own" else None, "withdrawn": False}
    e.update(kw)
    return e


def module(name="example", version="0.6.0", **kw):
    ref = {"url": "https://example.invalid/p.tar.gz", "sha256": "cd" * 32, "length": 1000}
    e = {"format": 1, "kind": "module", "name": name, "version": version, "package": ref,
         "sig": dict(ref, url="https://example.invalid/p.tar.gz.sig", length=129), "requires": ["base"],
         "withdrawn": False}
    e.update(kw)
    return e


def base() -> dict:
    return {
        "images/docker.io/library/postgres/17.2.json": image("docker.io/library/postgres", "17.2", ["db", "db-cli"],
                                                             "foreign"),
        "images/ghcr.io/i3cm-org/i3cm-base/0.12.0.json": image("ghcr.io/i3cm-org/i3cm-base", "0.12.0",
                                                                ["kernel", "kernel-cli", "pkg", "proxy"]),
        "images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json": image("ghcr.io/i3cm-org/i3cm-drone", "0.2.0",
                                                                ["drone", "runner", "secret", "relay", "egress"]),
        "images/ghcr.io/i3cm-org/i3cm-start/0.1.0.json": image("ghcr.io/i3cm-org/i3cm-start", "0.1.0", ["start"]),
        "modules/example/0.6.0.json": module(),
        "releases/base.json": {
            "format": 2, "kind": "release", "set": "base", "serial": 1, "start": {"min": "0.1.0", "max": "0.1.99"},
            "images": {"db": {"name": "docker.io/library/postgres", "version": "17.2"},
                       "kernel": {"name": "ghcr.io/i3cm-org/i3cm-base", "version": "0.12.0"},
                       "proxy": {"name": "ghcr.io/i3cm-org/i3cm-base", "version": "0.12.0"},
                       "drone": {"name": "ghcr.io/i3cm-org/i3cm-drone", "version": "0.2.0"},
                       "runner": {"name": "ghcr.io/i3cm-org/i3cm-drone", "version": "0.2.0"}},
            "kernel": {"features": ["ui-in-kernel"]}, "modules": {"example": "0.6.0"}, "withdrawn": False},
    }


REL = "releases/base.json"
IMG = "images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json"
MOD = "modules/example/0.6.0.json"


def with_(path, **kw):
    def f(e):
        e[path].update(kw)
    return f


def text(path, s):
    def f(e):
        e[path] = s
    return f


def rename_image(name, version="1.0", roles=("drone",)):
    def f(e):
        e[f"images/{name}/{version}.json"] = image(name, version, list(roles))
    return f


def two(*fs):
    def f(e):
        for x in fs:
            x(e)
    return f


def release_text(**kw):
    def f(e):
        r = copy.deepcopy(e[REL])
        r.update(kw)
        e[REL] = json.dumps(r)
    return f


CASES = [
    # accepted by both
    ("base", "accept", lambda e: None),
    ("serial-u64-max", "accept", with_(REL, serial=U64)),
    ("features-64", "accept", with_(REL, kernel={"features": ["ui-in-kernel"] + [f"f{i}" for i in range(63)]})),
    ("withdrawn-release-names-withdrawn-image", "accept",
     two(with_(IMG, withdrawn=True), with_(REL, withdrawn=True))),
    ("second-set", "accept", lambda e: e.update({"releases/next.json": dict(copy.deepcopy(e[REL]), set="next",
                                                                              serial=2)})),
    ("egress-of-its-own", "accept", lambda e: e[REL]["images"].update(
        egress={"name": "ghcr.io/i3cm-org/i3cm-drone", "version": "0.2.0"})),
    ("ui-image", "accept", two(lambda e: e.update({"images/ghcr.io/i3cm-org/i3cm-ui/0.12.0.json": image(
        "ghcr.io/i3cm-org/i3cm-ui", "0.12.0", ["ui"])}), with_(REL, kernel={"features": []}),
        lambda e: e[REL]["images"].update(ui={"name": "ghcr.io/i3cm-org/i3cm-ui", "version": "0.12.0"}))),
    ("prerelease-range", "accept", with_(REL, start={"min": "0.1.0-rc.1", "max": "0.1.0"})),
    ("mirror", "accept", lambda e: e.update({"images/ghcr.io/i3cm-org/mirror/postgres/17.2.json": image(
        "ghcr.io/i3cm-org/mirror/postgres", "17.2", ["db"], "mirror",
        origin="docker.io/library/postgres")})),
    # refused by both
    ("serial-above-u64", "both", with_(REL, serial=U64 + 1)),
    ("serial-zero", "both", with_(REL, serial=0)),
    ("serial-twice", "both", lambda e: e.update({"releases/next.json": dict(copy.deepcopy(e[REL]), set="next")})),
    ("features-65", "both", with_(REL, kernel={"features": ["ui-in-kernel"] + [f"f{i}" for i in range(64)]})),
    ("feature-not-a-name", "both", with_(REL, kernel={"features": ["ui-in-kernel", "Not a name"]})),
    ("format-true", "both", with_(IMG, format=True)),
    ("format-2-image", "both", with_(IMG, format=2)),
    ("release-format-1", "both", with_(REL, format=1)),
    ("set-not-path", "both", with_(REL, set="other")),
    ("lone-surrogate", "both", text(IMG, json.dumps(dict(base()[IMG], platforms="linux/amd64"))
                                     .replace('"linux/amd64"', '"linux/amd64\\ud800"'))),
    ("duplicate-key", "both", text(IMG, json.dumps(base()[IMG])
                                     .replace('"withdrawn": false', '"withdrawn": false, "withdrawn": false'))),
    ("float", "both", text(MOD, json.dumps(base()[MOD]).replace('"length": 1000', '"length": 1000.0'))),
    ("unknown-field", "both", with_(IMG, extra=1)),
    ("name-not-path", "both", with_(IMG, name="ghcr.io/i3cm-org/other")),
    ("digest-upper", "both", with_(IMG, digest="sha256:" + "AB" * 32)),
    ("roles-empty", "both", with_(IMG, roles=[])),
    ("source-unknown", "both", with_(IMG, source="third")),
    ("origin-not-string", "both", lambda e: e.update({"images/ghcr.io/i3cm-org/mirror/postgres/17.2.json": image(
        "ghcr.io/i3cm-org/mirror/postgres", "17.2", ["db"], "mirror", origin=5)})),
    ("name-index-docker-io", "both", rename_image("index.docker.io/library/busybox")),
    ("name-docker-io-short", "both", rename_image("docker.io/busybox")),
    ("name-port-443", "both", rename_image("ghcr.io:443/i3cm-org/x")),
    ("name-without-registry", "both", rename_image("i3cm-org/x")),
    ("name-double-dash", "both", rename_image("ghcr.io/i3cm-org/a--b")),
    ("name-longer-than-255", "both", rename_image("ghcr.io/i3cm-org/" + "a" * 120 + "/" + "b" * 120)),
    ("version-not-in-grammar", "both", lambda e: e.update({"images/ghcr.io/i3cm-org/x/v1.json": image(
        "ghcr.io/i3cm-org/x", "v1", ["drone"])})),
    ("length-zero", "both", lambda e: e[MOD]["package"].update(length=0)),
    ("length-above-u64", "both", lambda e: e[MOD]["package"].update(length=U64 + 1)),
    ("sha256-short", "both", lambda e: e[MOD]["sig"].update(sha256="cd" * 31)),
    ("release-lacks-runner", "both", lambda e: e[REL]["images"].pop("runner")),
    ("release-unknown-role", "both", lambda e: e[REL]["images"].update(
        tool={"name": "ghcr.io/i3cm-org/i3cm-drone", "version": "0.2.0"})),
    ("release-ui-twice", "both", lambda e: e[REL]["images"].update(
        ui={"name": "ghcr.io/i3cm-org/i3cm-drone", "version": "0.2.0"})),
    ("release-role-not-carried", "both", lambda e: e[REL]["images"].update(
        db={"name": "ghcr.io/i3cm-org/i3cm-drone", "version": "0.2.0"})),
    ("release-names-missing-image", "both", lambda e: e[REL]["images"].update(
        db={"name": "docker.io/library/postgres", "version": "18.0"})),
    ("release-version-not-string", "both", lambda e: e[REL]["images"].update(
        db={"name": "docker.io/library/postgres", "version": 17})),
    ("release-names-withdrawn-image", "both", with_(IMG, withdrawn=True)),
    ("release-names-withdrawn-module", "both", with_(MOD, withdrawn=True)),
    ("release-names-missing-module", "both", with_(REL, modules={"example": "0.7.0"})),
    ("start-min-above-max", "both", with_(REL, start={"min": "0.2.0", "max": "0.1.0"})),
    ("start-not-a-version", "both", with_(REL, start={"min": "0.1", "max": "0.1.99"})),
    ("start-above-u64", "both", with_(REL, start={"min": "0.1.0", "max": "18446744073709551616.0.0"})),
    ("worker-with-summary", "both", lambda e: e.update({"workers/example/1.0.json": dict(
        module(version="1.0", kind="worker"), summary={})})),
    ("module-kind-worker", "both", with_(MOD, kind="worker")),
    # refused by the tool only (stricter on purpose)
    ("start-foreign", "tool-only", with_("images/ghcr.io/i3cm-org/i3cm-start/0.1.0.json", source="foreign",
                                         cosignKey=None)),
    ("start-with-other-role", "tool-only", with_("images/ghcr.io/i3cm-org/i3cm-start/0.1.0.json",
                                                 roles=["start", "drone"])),
    ("image-bytes-by-hand", "tool-only", with_(IMG, imageBytes={"linux/amd64": 1})),
    ("summary-by-hand", "tool-only", with_(MOD, summary={"description": "x"})),
    ("own-without-cosign-key", "tool-only", with_(IMG, cosignKey=None)),
    ("cosign-key-not-in-list", "tool-only", with_(IMG, cosignKey="cosign-7")),
    ("withdrawn-missing", "tool-only", lambda e: e[IMG].pop("withdrawn")),
    ("module-outside-reserved-prefixes", "tool-only", lambda e: e.update({"modules/zzz/1.0.json": module(
        "zzz", "1.0")})),
    ("length-above-1-gib", "tool-only", lambda e: e[MOD]["package"].update(length=2**30 + 1)),
    ("url-not-https", "tool-only", lambda e: e[MOD]["package"].update(url="http://example.invalid/p")),
    ("name-triple-underscore", "tool-only", rename_image("ghcr.io/i3cm-org/a___b")),
    ("unknown-image-role", "tool-only", with_(IMG, roles=["drone", "runner", "secret", "relay", "egress", "painter"])),
    ("start-prerelease-leading-zero", "tool-only", with_(REL, start={"min": "0.1.0-01", "max": "0.1.99"})),
    ("asset-without-role", "tool-only", with_(IMG, asset="models")),
]


def files_of(case_fn, registry: Path) -> dict[str, str]:
    e = base()
    case_fn(e)
    out = {rel: v if isinstance(v, str) else json.dumps(v, indent=1) + "\n" for rel, v in e.items()}
    out["reserved.json"] = (registry / "entries/reserved.json").read_text()
    for k in sorted((registry / "entries/keys").iterdir()):
        out[f"keys/{k.name}"] = k.read_text()
    return dict(sorted(out.items()))


def main(registry: Path, out: Path) -> None:
    if subprocess.run(["git", "-C", str(registry), "status", "--porcelain"], capture_output=True, text=True,
                      check=True).stdout.strip():
        sys.exit("the checkout of the list is not clean")
    commit = subprocess.run(["git", "-C", str(registry), "rev-parse", "HEAD"], capture_output=True, text=True,
                            check=True).stdout.strip()
    tool = registry / "tools/tufrepo.py"
    cases = []
    for name, expect, fn in CASES:
        files = files_of(fn, registry)
        with tempfile.TemporaryDirectory() as d:
            for rel, t in files.items():
                p = Path(d) / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(t)
            r = subprocess.run([sys.executable, "-I", str(tool), "check", "--entries", d, "--offline"],
                               capture_output=True, text=True)
        accepted = r.returncode == 0
        if accepted != (expect == "accept"):
            sys.exit(f"{name}: the tool {'accepts' if accepted else 'refuses'} it, expected {expect}: {r.stderr}")
        cases.append({"name": name, "expect": expect, "tool": r.stderr.strip().removeprefix("error: ") or "valid",
                      "files": files})
    doc = {"registry": "i3cm-org/i3cm-registry", "commit": commit,
           "tool": hashlib.sha256(tool.read_bytes()).hexdigest(), "cases": cases}
    (out / "entries.json").write_text(json.dumps(doc, indent=1, ensure_ascii=True) + "\n")
    print(f"wrote {len(cases)} cases to {out / 'entries.json'} for {commit}")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
