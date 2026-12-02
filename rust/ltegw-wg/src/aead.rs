//! ChaCha20-Poly1305 with separate input and output, the only place the crate calls it. The cipher is the one in
//! `ltegw-aead`, written for the chip's instruction set and checked against the RustCrypto implementation.

use ltegw_aead::Keystream;

/// out receives ciphertext followed by the 16-byte tag; returns its length (plain.len() + 16), None if out is too small.
pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    ltegw_aead::seal(key, nonce, aad, plain, out)
}

/// sealed is ciphertext followed by the tag; on success out receives the plaintext and its length is returned. On
/// failure out holds no plaintext.
pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    ltegw_aead::open(key, nonce, aad, sealed, out)
}

/// [`seal`] with the keystream from `ks`.
pub fn seal_with<K: Keystream + ?Sized>(
    ks: &mut K,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    ltegw_aead::seal_with(ks, key, nonce, aad, plain, out)
}

/// [`open`] with the keystream from `ks`.
pub fn open_with<K: Keystream + ?Sized>(
    ks: &mut K,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    ltegw_aead::open_with(ks, key, nonce, aad, sealed, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8439 section 2.8.2.
    const KEY: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
        0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
        0x9e, 0x9f,
    ];
    const NONCE: [u8; 12] = [
        0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    const AAD: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    const PLAIN: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const TAG_VEC: [u8; 16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06,
        0x91,
    ];
    const CT_START: [u8; 8] = [0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb];

    #[test]
    fn rfc8439_vector() {
        let mut out = [0u8; 200];
        let n = seal(&KEY, &NONCE, &AAD, PLAIN, &mut out).unwrap();
        assert_eq!(n, PLAIN.len() + 16);
        assert_eq!(out[..8], CT_START);
        assert_eq!(out[n - 16..n], TAG_VEC);
        let mut back = [0u8; 200];
        assert_eq!(
            open(&KEY, &NONCE, &AAD, &out[..n], &mut back),
            Some(PLAIN.len())
        );
        assert_eq!(&back[..PLAIN.len()], PLAIN);
    }

    #[test]
    fn sizes_and_failures() {
        let mut out = [0u8; 200];
        assert_eq!(
            seal(&KEY, &NONCE, &[], PLAIN, &mut out[..PLAIN.len() + 15]),
            None
        );
        assert_eq!(seal(&KEY, &NONCE, &[], &[], &mut out[..16]), Some(16));
        let n = seal(&KEY, &NONCE, &[], PLAIN, &mut out).unwrap();
        let mut back = [0xaau8; 200];
        assert_eq!(
            open(&KEY, &NONCE, &[], &out[..n], &mut back[..n - 17]),
            None
        );
        assert_eq!(open(&KEY, &NONCE, &[], &out[..15], &mut back), None);
        out[3] ^= 1;
        assert_eq!(open(&KEY, &NONCE, &[], &out[..n], &mut back), None);
        assert!(
            back[..n - 16].iter().all(|&b| b == 0),
            "no plaintext after a failure"
        );
        out[3] ^= 1;
        assert_eq!(open(&KEY, &NONCE, &[1], &out[..n], &mut back), None);
        assert_eq!(open(&KEY, &NONCE, &[], &out[..n], &mut back), Some(n - 16));
    }
}
