#!/usr/bin/env python3
"""Compares the crate's modular exponentiation with Python's pow(s, e, n).

    cargo build --release --features internals --example modexp
    python3 tests/check_modexp.py [COUNT] [PUBLIC_KEY.pem ...]

Moduli: those of the given RSA public keys, random odd 3072-bit ones, the extremes 2^3072-1 and 2^3071+1,
shorter odd ones and 1, 3. Bases include 0, 1, n-1, n, n+1, 2^3072-1 and random values above n.
"""

import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(HERE, "..", "target", "release", "examples", "modexp")
TOP = 1 << 3072


def moduli(pems):
    out = []
    for p in pems:
        from cryptography.hazmat.primitives import serialization

        key = serialization.load_pem_public_key(open(p, "rb").read())
        out.append(key.public_numbers().n)
    for _ in range(4):
        out.append(random.getrandbits(3072) | 1 | (1 << 3071))
    out += [TOP - 1, (1 << 3071) + 1, random.getrandbits(2048) | 1, random.getrandbits(100) | 1,
            65537 * 3, 3, 1]
    out.append(random.getrandbits(3072) & ~1)  # even: must be refused
    return out


def bases(n):
    fixed = [0, 1, n - 1, n, n + 1, TOP - 1, 2, n // 2]
    return [b for b in fixed if 0 <= b < TOP]


def exponents():
    return [65537, 65537, 65537, 3, 0, 1, 2, 0xFFFFFFFF, random.getrandbits(32), random.getrandbits(17)]


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 100000
    ns = moduli(sys.argv[2:])
    lines, want = [], []
    i = 0
    while len(lines) < count:
        n = ns[i % len(ns)]
        i += 1
        edge = bases(n)
        r = random.random()
        if r < 0.15:
            b = random.choice(edge)
        elif r < 0.3:
            b = random.randrange(min(n, TOP - 1), TOP)
        else:
            b = random.randrange(0, max(n, 1))
        e = random.choice(exponents())
        lines.append(f"{b:0768x} {e} {n:0768x}")
        want.append("none" if n % 2 == 0 else f"{pow(b, e, n):0768x}")
    bad = 0
    for start in range(0, count, 10000):
        batch = "\n".join(lines[start : start + 10000]) + "\n"
        got = subprocess.run([EXE], input=batch, capture_output=True, text=True, check=True).stdout.split()
        for j, g in enumerate(got):
            if g != want[start + j]:
                bad += 1
                if bad <= 5:
                    print("MISMATCH:", lines[start + j][:80], "...", file=sys.stderr)
        if len(got) != len(lines[start : start + 10000]):
            print("short output", file=sys.stderr)
            bad += 1
    print(f"{count} inputs over {len(ns)} moduli: {bad} mismatches")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
