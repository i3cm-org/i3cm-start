#!/usr/bin/env python3
"""Writes trust-vectors/canonical.json: inputs and the canonical form securesystemslib makes of them.

    python3 -I trust-vectors/gen/canonical.py > trust-vectors/canonical.json

Each case has `input` (JSON text), `canonical` (hex of the bytes that
securesystemslib.formats.encode_canonical returns for the parsed input, absent when it refuses
the input) and `refuse` (true when i3cm-start must refuse the input: securesystemslib refuses it,
or it is an integer outside the 64-bit range that i3cm-start reads exactly).
Libraries pinned in requirements.txt (hashes).
"""

import json
import sys

import securesystemslib
from securesystemslib.formats import encode_canonical

cases = []


def case(name, value, *, ascii_input=True, out_of_range=False):
    text = json.dumps(value, ensure_ascii=ascii_input)
    c = {"name": name, "input": text}
    refuse = out_of_range
    try:
        c["canonical"] = encode_canonical(json.loads(text)).encode("utf-8").hex()
    except Exception:
        refuse = True
    c["refuse"] = refuse
    cases.append(c)


case("empty object", {})
case("empty array", [])
case("literals", [True, False, None])
case("nested", {"b": [1, {"d": [], "c": {}}], "a": "x"})
case("nul", "\u0000")
case("nul in key", {"\u0000": 1, "": 2, "a\u0000b": 3})
case("all control characters", "".join(chr(i) for i in range(0x20)))
case("quote and backslash", "\"\\\"\\\\")
case("slash and del", "/\x7f")
case("latin-1", "äöüß é")
case("bmp edges", "߿ࠀ퟿﻿�￿")
case("line separators", "  ")
case("astral", "\U0001f600\U00010000\U0010ffff")
case("astral raw input", "\U0001f600 \U0010ffff", ascii_input=False)
case("key order by code point (bytes in UTF-8)",
     {"b": 1, "B": 2, "a": 3, "é": 4, "￿": 5, "\U0001f600": 6, "\U00010000": 7, "~": 8, "": 9, "aa": 10})
case("key order raw input", {"z": 0, "ä": 1, "\U0001f600": 2, "A": 3}, ascii_input=False)
case("zero", 0)
case("small integers", [1, -1, 10, -10, 255, -256])
case("2^31 edges", [2**31 - 1, 2**31, -(2**31), -(2**31) - 1])
case("2^53 edges", [2**53 - 1, 2**53, 2**53 + 1, -(2**53) - 1])
case("i64 edges", [2**63 - 1, -(2**63)])
case("u64 edges", [2**63, 2**64 - 1])
case("above u64", 2**64, out_of_range=True)
case("below i64", -(2**63) - 1, out_of_range=True)
case("float", 1.5)
case("float zero", 0.0)
case("exponent", 1e3)
case("float in object", {"a": [1, 2.5]})
case("deep", {"a": {"b": {"c": {"d": {"e": [[[[["x"]]]]]}}}}})

json.dump({"source": f"securesystemslib {securesystemslib.__version__} formats.encode_canonical",
           "cases": cases}, sys.stdout, indent=1, ensure_ascii=True)
sys.stdout.write("\n")
