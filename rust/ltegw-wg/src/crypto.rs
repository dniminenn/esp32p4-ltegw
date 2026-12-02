//! The Noise primitives WireGuard uses, on fixed-size arrays.

use blake2::digest::{Digest, FixedOutput, KeyInit, Update, consts::U16};
use blake2::{Blake2s256, Blake2sMac};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::AeadInOut;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::aead;

pub(crate) const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub(crate) const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
pub(crate) const LABEL_MAC1: &[u8] = b"mac1----";
pub(crate) const LABEL_COOKIE: &[u8] = b"cookie--";

const BLOCK: usize = 64;

pub(crate) fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    let mut out = [0u8; 32];
    Digest::finalize_into(h, (&mut out).into());
    out
}

/// Keyed BLAKE2s with a 16-byte output. Keys are 16 or 32 bytes, so it cannot fail in practice.
pub(crate) fn mac(key: &[u8], data: &[u8]) -> Option<[u8; 16]> {
    let mut m = <Blake2sMac<U16> as KeyInit>::new_from_slice(key).ok()?;
    Update::update(&mut m, data);
    let mut out = [0u8; 16];
    m.finalize_into((&mut out).into());
    Some(out)
}

pub(crate) fn ct_eq16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    a.ct_eq(b).into()
}

/// HMAC-BLAKE2s as in RFC 2104, keyed with a 32-byte key.
pub(crate) fn hmac(key: &[u8; 32], parts: &[&[u8]], out: &mut [u8; 32]) {
    let mut ipad = Zeroizing::new([0x36u8; BLOCK]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK]);
    for ((i, o), k) in ipad.iter_mut().zip(opad.iter_mut()).zip(key.iter()) {
        *i ^= k;
        *o ^= k;
    }
    let mut h = Blake2s256::new();
    Digest::update(&mut h, &ipad[..]);
    for p in parts {
        Digest::update(&mut h, p);
    }
    let mut inner = Zeroizing::new([0u8; 32]);
    Digest::finalize_into(h, (&mut *inner).into());
    let mut h = Blake2s256::new();
    Digest::update(&mut h, &opad[..]);
    Digest::update(&mut h, &inner[..]);
    Digest::finalize_into(h, out.into());
}

/// The paper's Kdf with one, two or three outputs, written in place.
pub(crate) fn kdf(
    key: &[u8; 32],
    input: &[u8],
    t1: &mut [u8; 32],
    t2: Option<&mut [u8; 32]>,
    t3: Option<&mut [u8; 32]>,
) {
    let mut t0 = Zeroizing::new([0u8; 32]);
    hmac(key, &[input], &mut t0);
    hmac(&t0, &[&[1]], t1);
    if let Some(t2) = t2 {
        hmac(&t0, &[&t1[..], &[2]], t2);
        if let Some(t3) = t3 {
            hmac(&t0, &[&t2[..], &[3]], t3);
        }
    }
}

/// Replaces the chaining key with Kdf(chain, input)'s first output.
pub(crate) fn mix(
    chain: &mut [u8; 32],
    input: &[u8],
    t2: Option<&mut [u8; 32]>,
    t3: Option<&mut [u8; 32]>,
) {
    let old = Zeroizing::new(*chain);
    kdf(&old, input, chain, t2, t3);
}

pub(crate) fn nonce(counter: u64) -> [u8; 12] {
    let c = counter.to_le_bytes();
    [0, 0, 0, 0, c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]
}

/// The handshake's fields are at most this long.
const FIELD: usize = 32;

/// ChaCha20-Poly1305 of a handshake field in place; returns the tag.
pub(crate) fn seal(key: &[u8; 32], counter: u64, aad: &[u8], buf: &mut [u8]) -> Option<[u8; 16]> {
    let mut out = Zeroizing::new([0u8; FIELD + 16]);
    let n = aead::seal(
        key,
        &nonce(counter),
        aad,
        buf,
        out.get_mut(..buf.len() + 16)?,
    )?;
    let (ct, tag) = out.get(..n)?.split_last_chunk::<16>()?;
    buf.copy_from_slice(ct);
    Some(*tag)
}

/// Verifies the tag and then decrypts a handshake field in place. On failure `buf` is left as it was.
pub(crate) fn open(
    key: &[u8; 32],
    counter: u64,
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    let mut sealed = [0u8; FIELD + 16];
    let mut plain = Zeroizing::new([0u8; FIELD]);
    let n = buf.len();
    let (Some(s), Some(p)) = (sealed.get_mut(..n + 16), plain.get_mut(..n)) else {
        return false;
    };
    let (ct, t) = s.split_at_mut(n);
    ct.copy_from_slice(buf);
    t.copy_from_slice(tag);
    if aead::open(key, &nonce(counter), aad, s, p) != Some(n) {
        return false;
    }
    buf.copy_from_slice(p);
    true
}

pub(crate) fn xopen(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt_inout_detached(nonce.into(), aad, buf.into(), tag.into())
        .is_ok()
}

pub(crate) fn public_key(private: &[u8; 32]) -> [u8; 32] {
    let s = StaticSecret::from(*private);
    PublicKey::from(&s).to_bytes()
}

/// X25519; None when the result is all zero (a low-order point), as the kernel refuses those.
pub(crate) fn dh(private: &[u8; 32], public: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
    let s = StaticSecret::from(*private);
    let shared = s.diffie_hellman(&PublicKey::from(*public));
    if !shared.was_contributory() {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(shared.as_bytes());
    Some(out)
}
