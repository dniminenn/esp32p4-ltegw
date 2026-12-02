#!/usr/bin/env python3
"""Writes src/tests/kat_vectors.rs: a full handshake and transport exchange computed with
Python's hashlib/hmac and the cryptography package, independent of the RustCrypto crates.

Run: python3 -I tests/kat_gen.py > src/tests/kat_vectors.rs
"""

import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization

RAW = serialization.Encoding.Raw


def h(*parts):
    return hashlib.blake2s(b"".join(parts)).digest()


def mac(key, data):
    return hashlib.blake2s(data, key=key, digest_size=16).digest()


def hm(key, data):
    return hmac.new(key, data, hashlib.blake2s).digest()


def kdf(n, key, data):
    t0 = hm(key, data)
    out, prev = [], b""
    for i in range(1, n + 1):
        prev = hm(t0, prev + bytes([i]))
        out.append(prev)
    return out


def pub(priv):
    return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(RAW, serialization.PublicFormat.Raw)


def dh(priv, peer):
    return X25519PrivateKey.from_private_bytes(priv).exchange(X25519PublicKey.from_public_bytes(peer))


def aead(key, counter, pt, aad):
    return ChaCha20Poly1305(key).encrypt(b"\0" * 4 + struct.pack("<Q", counter), pt, aad)


def rotl(v, c):
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def hchacha20(key, nonce16):
    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    s += list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))

    def qr(a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 7)

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def xaead(key, nonce24, pt, aad):
    sub = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(sub).encrypt(b"\0" * 4 + nonce24[16:], pt, aad)


def seq(start, n):
    return bytes((start + i) & 0xFF for i in range(n))


I_PRIV = seq(0x10, 32)
R_PRIV = seq(0x40, 32)
PSK = seq(0x70, 32)
I_EPH = seq(0x90, 32)
R_EPH = seq(0xB0, 32)
TAI = bytes.fromhex("400000006a5f3c1b0001e240")
I_INDEX = 0x11223344
R_INDEX = 0xA1B2C3D4
COOKIE = seq(0xD0, 16)
COOKIE_NONCE = seq(0xE0, 24)
TAI2 = bytes.fromhex("400000006a5f3c1c0001e240")
I_INDEX2 = 0x55667788

I_PUB, R_PUB = pub(I_PRIV), pub(R_PRIV)

# Initiation (initiator side).
C = h(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
H = h(C, b"WireGuard v1 zx2c4 Jason@zx2c4.com")
H = h(H, R_PUB)
e_pub = pub(I_EPH)
(C,) = kdf(1, C, e_pub)
H = h(H, e_pub)
C, k = kdf(2, C, dh(I_EPH, R_PUB))
enc_static = aead(k, 0, I_PUB, H)
H = h(H, enc_static)
C, k = kdf(2, C, dh(I_PRIV, R_PUB))
enc_time = aead(k, 0, TAI, H)
H = h(H, enc_time)
body = struct.pack("<II", 1, I_INDEX) + e_pub + enc_static + enc_time
mac1 = mac(h(b"mac1----", R_PUB), body)
initiation = body + mac1 + b"\0" * 16

# Response (responder side, continuing from the same transcript).
er_pub = pub(R_EPH)
(C,) = kdf(1, C, er_pub)
H = h(H, er_pub)
(C,) = kdf(1, C, dh(R_EPH, e_pub))
(C,) = kdf(1, C, dh(R_EPH, I_PUB))
C, tau, k = kdf(3, C, PSK)
H = h(H, tau)
enc_empty = aead(k, 0, b"", H)
rbody = struct.pack("<III", 2, R_INDEX, I_INDEX) + er_pub + enc_empty
response = rbody + mac(h(b"mac1----", I_PUB), rbody) + b"\0" * 16
i_send, i_recv = kdf(2, C, b"")


def data(key, receiver, counter, pt):
    padded = pt + b"\0" * (-len(pt) % 16)
    return struct.pack("<IIQ", 4, receiver, counter) + aead(key, counter, padded, b"")


INNER_OUT = bytes.fromhex("450000190001000040110000ac1ffe02ac1ffe01") + b"hello"
INNER_IN = bytes.fromhex("450000150002000040110000ac1ffe01ac1ffe02") + b"x"
keepalive = data(i_send, R_INDEX, 0, b"")
data_out = data(i_send, R_INDEX, 1, INNER_OUT)
data_in = data(i_recv, I_INDEX, 0, INNER_IN)

# Cookie reply to the first initiation, then the second initiation's mac2.
cookie_reply = struct.pack("<II", 3, I_INDEX) + COOKIE_NONCE + xaead(h(b"cookie--", R_PUB), COOKIE_NONCE, COOKIE, mac1)


def rust(name, b):
    lines = ", ".join(f"0x{x:02x}" for x in b)
    return f"pub const {name}: [u8; {len(b)}] = [{lines}];"


consts = {
    "I_PRIV": I_PRIV, "R_PRIV": R_PRIV, "PSK": PSK, "I_EPH": I_EPH, "R_EPH": R_EPH, "TAI": TAI,
    "COOKIE": COOKIE, "COOKIE_NONCE": COOKIE_NONCE, "TAI2": TAI2,
    "INITIATION": initiation, "RESPONSE": response, "KEEPALIVE": keepalive,
    "INNER_OUT": INNER_OUT, "DATA_OUT": data_out, "INNER_IN": INNER_IN, "DATA_IN": data_in,
    "COOKIE_REPLY": cookie_reply,
    "INITIAL_CHAIN": h(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"),
    "INITIAL_HASH": h(h(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"), b"WireGuard v1 zx2c4 Jason@zx2c4.com"),
}
print("// Generated by tests/kat_gen.py; do not edit.")
print("#![allow(dead_code)]")
print(f"pub const I_INDEX: u32 = 0x{I_INDEX:08x};")
print(f"pub const R_INDEX: u32 = 0x{R_INDEX:08x};")
print(f"pub const I_INDEX2: u32 = 0x{I_INDEX2:08x};")
for k, v in consts.items():
    print(rust(k, v))
# The second initiation is built from the same ephemeral and a later timestamp, with the cookie.
C = h(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
H = h(h(C, b"WireGuard v1 zx2c4 Jason@zx2c4.com"), R_PUB)
(C,) = kdf(1, C, e_pub)
H = h(H, e_pub)
C, k = kdf(2, C, dh(I_EPH, R_PUB))
es = aead(k, 0, I_PUB, H)
H = h(H, es)
C, k = kdf(2, C, dh(I_PRIV, R_PUB))
et = aead(k, 0, TAI2, H)
body2 = struct.pack("<II", 1, I_INDEX2) + e_pub + es + et
m1 = mac(h(b"mac1----", R_PUB), body2)
initiation2 = body2 + m1 + mac(COOKIE, body2 + m1)
print(rust("INITIATION2", initiation2))
