#!/usr/bin/env python3
"""Regenerates the synthetic test vectors in this directory, signed with fresh throwaway RSA-3072 keys.

Needs ESP-IDF's environment for espsecure and the cryptography package:
    . ~/esp/esp-idf-v6.1.1/export.sh && python tests/data/gen.py [--extra DIR]
The keys live in a temporary directory and are deleted. --extra DIR also writes the public keys and each
case as a whole signed file, for comparing with `espsecure verify-signature`.
"""

import argparse
import hashlib
import os
import struct
import subprocess
import tempfile
import zlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, utils

HERE = os.path.dirname(os.path.abspath(__file__))
PAYLOAD_LEN = 12345
SECTOR = 4096
BLOCK = 1216
SIG_AT = 812
CRC_AT = 1196
MDASH_AT = 808
KEY_AT, KEY_END = 36, 812


def espsecure(*args):
    subprocess.run(["espsecure", *args], check=True, stdout=subprocess.DEVNULL)


def fix_crc(block):
    block[CRC_AT : CRC_AT + 4] = struct.pack("<I", zlib.crc32(bytes(block[:CRC_AT])))


def with_sig(block, sig):
    b = bytearray(block)
    b[SIG_AT:CRC_AT] = sig.to_bytes(384, "little")
    fix_crc(b)
    return bytes(b)


def mgf1(seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def pss_encode(m_hash, salt, trailer=0xBC, top_bit=False, ps_set=None, sep=0x01, flip_h=False):
    """EMSA-PSS-ENCODE for emLen 384, emBits 3071, with optional deliberate defects."""
    h = hashlib.sha256(b"\0" * 8 + m_hash + salt).digest()
    ps = bytearray(384 - len(salt) - 32 - 2)
    if ps_set is not None:
        ps[ps_set[0]] = ps_set[1]
    db = bytes(ps) + bytes([sep]) + salt
    masked = bytearray(x ^ y for x, y in zip(db, mgf1(h, len(db))))
    masked[0] &= 0x7F
    if top_bit:
        masked[0] |= 0x80
    if flip_h:
        h = bytes([h[0] ^ 1]) + h[1:]
    return bytes(masked) + h + bytes([trailer])


def raw_sign(priv, em):
    nums = priv.private_numbers()
    n, d = nums.public_numbers.n, nums.d
    m = int.from_bytes(em, "big")
    if m >= n:
        return None
    return pow(m, d, n)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--extra")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        key_a, key_b = os.path.join(tmp, "a.pem"), os.path.join(tmp, "b.pem")
        for k in (key_a, key_b):
            espsecure("generate-signing-key", "--version", "2", "--scheme", "rsa3072", k)
        payload = os.path.join(tmp, "payload")
        with open(payload, "wb") as f:
            f.write(os.urandom(PAYLOAD_LEN))
        signed_a, signed_b = os.path.join(tmp, "sa"), os.path.join(tmp, "sb")
        espsecure("sign-data", "--version", "2", "--keyfile", key_a, "--output", signed_a, payload)
        espsecure("sign-data", "--version", "2", "--keyfile", key_b, "--output", signed_b, payload)
        multi_ab, multi_ba = os.path.join(tmp, "ab"), os.path.join(tmp, "ba")
        espsecure("sign-data", "--version", "2", "--keyfile", key_b, "--append-signatures",
                  "--output", multi_ab, signed_a)
        espsecure("sign-data", "--version", "2", "--keyfile", key_a, "--append-signatures",
                  "--output", multi_ba, signed_b)
        digests = {}
        for name, k in (("a", key_a), ("b", key_b)):
            out = os.path.join(tmp, name + ".digest")
            espsecure("digest-sbv2-public-key", "--keyfile", k, "--output", out)
            digests[name] = open(out, "rb").read()
            if args.extra:
                espsecure("extract-public-key", "--version", "2", "--keyfile", k,
                          os.path.join(args.extra, f"pub_{name}.pem"))
        priv = serialization.load_pem_private_key(open(key_a, "rb").read(), None)
        synth = open(signed_a, "rb").read()
        sb = open(signed_b, "rb").read()
        ab = open(multi_ab, "rb").read()
        ba = open(multi_ba, "rb").read()

    assert len(synth) == 5 * SECTOR and synth[:-SECTOR] == sb[:-SECTOR]
    image = synth[:-SECTOR]
    m_hash = hashlib.sha256(image).digest()
    block_a = synth[-SECTOR:][:BLOCK]
    block_b = sb[-SECTOR:][:BLOCK]
    assert block_a[4:36] == m_hash
    n = priv.public_key().public_numbers().n

    forged = {}
    for slen in (0, 20, 31, 33, 64, 318):
        sig = priv.sign(m_hash, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=slen),
                        utils.Prehashed(hashes.SHA256()))
        forged[f"salt{slen}"] = with_sig(block_a, int.from_bytes(sig, "big"))
    cases = {
        "raw_ok": {},
        "trailer": {"trailer": 0xBD},
        "trailer0": {"trailer": 0x00},
        "topbit": {"top_bit": True},
        "ps_first": {"ps_set": (0, 0x01)},
        "ps_mid": {"ps_set": (150, 0x80)},
        "ps_last": {"ps_set": (317, 0x01)},
        "sep02": {"sep": 0x02},
        "sep00": {"sep": 0x00},
        "flip_h": {"flip_h": True},
    }
    for name, kw in cases.items():
        for _ in range(10000):
            s = raw_sign(priv, pss_encode(m_hash, os.urandom(32), **kw))
            if s is not None:
                break
        assert s is not None, name
        forged[name] = with_sig(block_a, s)
    other = hashlib.sha256(image + b"x").digest()
    forged["other_hash"] = with_sig(block_a, raw_sign(priv, pss_encode(other, os.urandom(32))))
    for name, value in (("sig0", 0), ("sig1", 1), ("sig_nm1", n - 1), ("sig_n", n),
                        ("sig_np1", n + 1), ("sig_max", (1 << 3072) - 1)):
        forged[name] = with_sig(block_a, value)
    # A valid signature plus n: the same value mod n, so only the s < n check refuses it.
    for _ in range(10000):
        s = raw_sign(priv, pss_encode(m_hash, os.urandom(32)))
        if s + n < 1 << 3072:
            break
    assert s + n < 1 << 3072
    forged["sig_plus_n"] = with_sig(block_a, s + n)

    # Key B, signed validly, with its unused mdash ground until its key digest shares 3 bytes with key A's.
    prefix_b = bytearray(block_b)
    base = hashlib.sha256(bytes(prefix_b[KEY_AT:MDASH_AT]))
    for mdash in range(1 << 32):
        h = base.copy()
        h.update(struct.pack("<I", mdash))
        if h.digest()[:3] == digests["a"][:3]:
            break
    prefix_b[MDASH_AT : MDASH_AT + 4] = struct.pack("<I", mdash)
    fix_crc(prefix_b)
    assert hashlib.sha256(bytes(prefix_b[KEY_AT:KEY_END])).digest()[:3] == digests["a"][:3]

    def put(name, data):
        with open(os.path.join(HERE, name), "wb") as f:
            f.write(data)

    for old in os.listdir(HERE):
        if old.endswith(".dat"):
            os.remove(os.path.join(HERE, old))
    put("synth.dat", synth)
    put("key_a.dat", digests["a"])
    put("key_b.dat", digests["b"])
    put("block_b.dat", block_b)
    put("prefix_b.dat", bytes(prefix_b))
    put("sector_ab.dat", ab[-SECTOR:])
    put("sector_ba.dat", ba[-SECTOR:])
    for name, block in forged.items():
        put(f"forge_{name}.dat", block)

    if args.extra:
        def whole(name, sector):
            with open(os.path.join(args.extra, name), "wb") as f:
                f.write(image + sector)

        whole("synth.signed", synth[-SECTOR:])
        whole("signed_b.signed", sb[-SECTOR:])
        whole("multi_ab.signed", ab[-SECTOR:])
        whole("multi_ba.signed", ba[-SECTOR:])
        whole("prefix_b.signed", bytes(prefix_b) + synth[-SECTOR:][BLOCK:])
        for name, block in forged.items():
            whole(f"forge_{name}.signed", block + synth[-SECTOR:][BLOCK:])


if __name__ == "__main__":
    main()
