#!/usr/bin/env python3
"""Regenerates the update images in this directory with fresh throwaway RSA-3072 keys (never the real update key).

    . ~/esp/esp-idf-v6.1.1/export.sh && python tests/data/gen.py

update_good.dat is signed with key A and update_other_key.dat with key B; key_digest.dat is key A's digest, what the
simulated board reports as the key of the running image. Both images are 69632 bytes: 65536 of payload and the
signature sector.
"""

import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PAYLOAD_LEN = 65_000


def espsecure(*args):
    subprocess.run(["espsecure", *args], check=True, stdout=subprocess.DEVNULL)


with tempfile.TemporaryDirectory() as tmp:
    payload = os.path.join(tmp, "payload")
    with open(payload, "wb") as f:
        f.write(os.urandom(PAYLOAD_LEN))
    for name in ("a", "b"):
        key = os.path.join(tmp, name + ".pem")
        espsecure("generate-signing-key", "--version", "2", "--scheme", "rsa3072", key)
        out = os.path.join(tmp, name + ".signed")
        espsecure("sign-data", "--version", "2", "--keyfile", key, "--output", out, payload)
        digest = os.path.join(tmp, name + ".digest")
        espsecure("digest-sbv2-public-key", "--keyfile", key, "--output", digest)
        for src, dst in ((out, "update_good.dat" if name == "a" else "update_other_key.dat"),
                         (digest, "key_digest.dat" if name == "a" else None)):
            if dst:
                with open(src, "rb") as s, open(os.path.join(HERE, dst), "wb") as d:
                    d.write(s.read())
