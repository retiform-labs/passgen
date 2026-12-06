#!/usr/bin/env python3
"""Regenerate test/vectors/rfc7914.json from the published RFC.

WHY THIS EXISTS
The RFC 7914 test vectors are 128-character hex strings. Transcribing one by
hand is a silent-failure hazard: the first version of this suite carried a §12
vector that had dropped a single `f`, and the resulting failure was
indistinguishable from a broken implementation. It cost an hour and a false
accusation against correct code. Extracting them mechanically removes the class.

USAGE
    curl -sS https://www.rfc-editor.org/rfc/rfc7914.txt -o /tmp/rfc7914.txt
    python3 tools/extract-rfc7914.py /tmp/rfc7914.txt test/vectors/rfc7914.json

The line-count asserts are load-bearing. If the RFC's formatting ever differs
from what this parser expects, it fails loudly instead of emitting a short or
misaligned vector that would then be treated as ground truth.
"""
import json
import re
import sys


def find_last(lines, prefix):
    """Index of the LAST line starting with `prefix`.

    The RFC's table of contents also lists every section heading, so the FIRST
    match is the TOC entry; the LAST is the section body.
    """
    hits = [i for i, l in enumerate(lines) if l.startswith(prefix)]
    if not hits:
        raise SystemExit(f"header not found: {prefix!r}")
    return hits[-1]


def main(src, dst):
    lines = open(src, encoding="utf-8").read().split("\n")

    heads = {
        "s8": find_last(lines, "8.  Test Vectors for Salsa20/8 Core"),
        "s9": find_last(lines, "9.  Test Vectors for scryptBlockMix"),
        "s10": find_last(lines, "10.  Test Vectors for scryptROMix"),
        "s11": find_last(lines, "11.  Test Vectors for PBKDF2 with HMAC-SHA-256"),
        "s12": find_last(lines, "12.  Test Vectors for scrypt"),
        "pkcs8": find_last(lines, "13.  Test Vectors for PKCS#8"),
    }
    order = ["s8", "s9", "s10", "s11", "s12"]

    # Match the TRAILING run of 2-char hex tokens. This ignores any label the
    # RFC puts in front of the data ("B[0] = ", "B = ", "P=…") without having
    # to enumerate the label shapes -- enumerating them silently dropped two
    # lines of section 10 on an earlier attempt.
    tail = re.compile(r"((?:[0-9a-f]{2}\s+)+[0-9a-f]{2})\s*$")

    def runs(lo, hi):
        out = []
        for line in lines[lo:hi]:
            m = tail.search(line)
            if m and len(m.group(1).split()) >= 4:
                out.append("".join(m.group(1).split()))
        return out

    r = {}
    for i, key in enumerate(order):
        nxt = heads[order[i + 1]] if i + 1 < len(order) else heads["pkcs8"]
        r[key] = runs(heads[key], nxt)

    # Expected hex-line counts, read off the RFC's own layout.
    want = {"s8": 8, "s9": 16, "s10": 16, "s11": 8, "s12": 16}
    for key, n in want.items():
        if len(r[key]) != n:
            raise SystemExit(f"{key}: expected {n} hex lines, got {len(r[key])}")

    vectors = {
        # §8: one 64-octet in / out pair.
        "salsa": {"in": "".join(r["s8"][0:4]), "out": "".join(r["s8"][4:8])},
        # §9: B[0]||B[1] in, B'[0]||B'[1] out — 128 octets each at r=1.
        "blockmix": {"in": "".join(r["s9"][0:8]), "out": "".join(r["s9"][8:16])},
        # §10: 128 octets in, 128 octets out — 256 hex chars, 8 lines each.
        "romix": {"in": "".join(r["s10"][0:8]), "out": "".join(r["s10"][8:16])},
        # §11: two 64-octet PBKDF2-HMAC-SHA256 outputs.
        "pbkdf2": {"c1": "".join(r["s11"][0:4]), "c80000": "".join(r["s11"][4:8])},
        # §12: four 64-octet scrypt outputs.
        "scrypt": ["".join(r["s12"][i * 4:(i + 1) * 4]) for i in range(4)],
    }

    # Every entry must land at an exact expected byte length, or the extraction
    # slipped a boundary and the file would be authoritative-looking nonsense.
    sizes = {
        ("salsa", "in"): 64, ("salsa", "out"): 64,
        ("blockmix", "in"): 128, ("blockmix", "out"): 128,
        ("romix", "in"): 128, ("romix", "out"): 128,
        ("pbkdf2", "c1"): 64, ("pbkdf2", "c80000"): 64,
    }
    for (a, b), n in sizes.items():
        got = len(vectors[a][b]) // 2
        if got != n:
            raise SystemExit(f"{a}.{b}: expected {n} bytes, got {got}")
    for i, v in enumerate(vectors["scrypt"]):
        if len(v) // 2 != 64:
            raise SystemExit(f"scrypt[{i}]: expected 64 bytes, got {len(v) // 2}")

    with open(dst, "w", encoding="utf-8") as f:
        json.dump(vectors, f, indent=2)
        f.write("\n")
    print(f"wrote {dst}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    main(sys.argv[1], sys.argv[2])
