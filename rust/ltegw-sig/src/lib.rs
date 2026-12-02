//! Checks an ESP-IDF Secure Boot V2 RSA-3072 signed app image as it streams in, before any C code parses it.
//! The format and the rules are those of ESP-IDF v6.1.1 `bootloader_support` with
//! `CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT`: only signature block 0 of the new image counts.
#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic
    )
)]

mod bignum;
mod rsa;

use sha2::{Digest, Sha256};

/// Flash sector; the signature sector starts on one and is one long.
pub const SECTOR: u32 = 4096;
/// One signature block (`ets_secure_boot_sig_block_t`).
pub const BLOCK_LEN: usize = 1216;

const MAGIC: u8 = 0xE7;
const VERSION_RSA: u8 = 2;
const CRC_LEN: usize = 1196;
const KEY_AT: usize = 36;
const KEY_LEN: usize = 776;
const BLOCKS_PER_SECTOR: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accepted,
    Rejected(Reason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Shorter than one image sector plus the signature sector.
    TooShort,
    /// The length is not a multiple of [`SECTOR`], or the bytes fed differ from it.
    BadLength,
    /// Block 0 does not start with the signature magic.
    NoSignatureBlock,
    /// Block 0 has the magic but a wrong version or CRC, or its key is not an RSA-3072 key with e = 65537.
    BadBlock,
    /// The image digest stored in block 0 is not the digest of the image.
    DigestMismatch,
    /// Block 0 carries a key other than the trusted one.
    UntrustedKey,
    /// The RSA-PSS signature does not verify.
    BadSignature,
}

/// Streaming verifier: hashes the image as it passes and keeps only signature block 0.
pub struct Verifier {
    total: u32,
    seen: u64,
    trusted: [u8; 32],
    // Created by the first `update`, so that `new` can be const.
    sha: Option<Sha256>,
    block: [u8; BLOCK_LEN],
}

impl Verifier {
    /// `total_len` is the whole upload: image, sector padding and the signature sector.
    pub const fn new(total_len: u32, trusted_key_digest: [u8; 32]) -> Self {
        Self {
            total: total_len,
            seen: 0,
            trusted: trusted_key_digest,
            sha: None,
            block: [0; BLOCK_LEN],
        }
    }

    /// Feeds the next bytes, in order, in chunks of any size.
    pub fn update(&mut self, chunk: &[u8]) {
        let start = self.seen;
        let len = chunk.len() as u64;
        self.seen = start.saturating_add(len);
        let Some(image_end) = self.image_len() else {
            return;
        };
        let end = start.saturating_add(len);

        if start < image_end {
            let n = (image_end - start).min(len) as usize;
            if let Some(part) = chunk.get(..n) {
                self.sha.get_or_insert_with(Sha256::new).update(part);
            }
        }

        let block_end = image_end + BLOCK_LEN as u64;
        let lo = start.max(image_end);
        let hi = end.min(block_end);
        if lo < hi {
            let src = chunk.get((lo - start) as usize..(hi - start) as usize);
            let dst = self
                .block
                .get_mut((lo - image_end) as usize..(hi - image_end) as usize);
            // A zip, not copy_from_slice, so that no panic path is compiled in.
            for (d, s) in dst.into_iter().flatten().zip(src.into_iter().flatten()) {
                *d = *s;
            }
        }
    }

    /// The verdict, once exactly `total_len` bytes have been fed.
    pub fn finish(self) -> Verdict {
        match self.check() {
            Ok(()) => Verdict::Accepted,
            Err(r) => Verdict::Rejected(r),
        }
    }

    fn check(self) -> Result<(), Reason> {
        if self.total < 2 * SECTOR {
            return Err(Reason::TooShort);
        }
        if !self.total.is_multiple_of(SECTOR) || self.seen != u64::from(self.total) {
            return Err(Reason::BadLength);
        }
        let b = Fields::parse(&self.block).ok_or(Reason::BadBlock)?;
        if b.magic != MAGIC {
            return Err(Reason::NoSignatureBlock);
        }
        if !b.valid() {
            return Err(Reason::BadBlock);
        }
        if Sha256::digest(b.key).as_slice() != self.trusted.as_slice() {
            return Err(Reason::UntrustedKey);
        }
        let digest: [u8; 32] = self.sha.unwrap_or_default().finalize().into();
        if &digest != b.image_digest {
            return Err(Reason::DigestMismatch);
        }
        rsa::verify(b.n, b.e, b.signature, &digest)
    }

    fn image_len(&self) -> Option<u64> {
        if self.total >= 2 * SECTOR && self.total.is_multiple_of(SECTOR) {
            Some(u64::from(self.total - SECTOR))
        } else {
            None
        }
    }
}

/// The digest ESP-IDF trusts a block's key by: SHA-256 of its `ets_rsa_pubkey_t` (n, e, rinv, mdash as stored).
/// `None` unless `block` is one [`BLOCK_LEN`] block that ESP-IDF counts as valid (magic, version 2, CRC).
pub fn key_digest(block: &[u8]) -> Option<[u8; 32]> {
    let block: &[u8; BLOCK_LEN] = block.try_into().ok()?;
    let b = Fields::parse(block)?;
    if b.magic != MAGIC || !b.valid() {
        return None;
    }
    Some(Sha256::digest(b.key).into())
}

/// The digest ESP-IDF trusts for updates when it runs the image whose signature sector this is:
/// that of the first valid of its three blocks.
pub fn running_key_digest(sector: &[u8]) -> Option<[u8; 32]> {
    sector
        .as_chunks::<BLOCK_LEN>()
        .0
        .iter()
        .take(BLOCKS_PER_SECTOR)
        .find_map(|b| key_digest(b))
}

struct Fields<'a> {
    magic: u8,
    version: u8,
    image_digest: &'a [u8; 32],
    key: &'a [u8; KEY_LEN],
    n: &'a [u8; 384],
    e: u32,
    signature: &'a [u8; 384],
    crc: u32,
    covered: &'a [u8; CRC_LEN],
}

impl<'a> Fields<'a> {
    // Layout of ets_secure_boot_sig_block_t with the RSA scheme; multi-byte fields are little-endian.
    fn parse(b: &'a [u8; BLOCK_LEN]) -> Option<Self> {
        let (head, rest) = b.split_first_chunk::<4>()?;
        let (image_digest, rest) = rest.split_first_chunk::<32>()?;
        let (n, rest) = rest.split_first_chunk::<384>()?;
        let (e, rest) = rest.split_first_chunk::<4>()?;
        let (_rinv, rest) = rest.split_first_chunk::<384>()?;
        let (_mdash, rest) = rest.split_first_chunk::<4>()?;
        let (signature, rest) = rest.split_first_chunk::<384>()?;
        let (crc, _padding) = rest.split_first_chunk::<4>()?;
        let [magic, version, _, _] = *head;
        Some(Self {
            magic,
            version,
            image_digest,
            key: b.get(KEY_AT..KEY_AT + KEY_LEN)?.try_into().ok()?,
            n,
            e: u32::from_le_bytes(*e),
            signature,
            crc: u32::from_le_bytes(*crc),
            covered: b.split_first_chunk::<CRC_LEN>()?.0,
        })
    }

    fn valid(&self) -> bool {
        self.magic == MAGIC && self.version == VERSION_RSA && crc32(self.covered) == self.crc
    }
}

/// CRC-32 as zlib and `esp_rom_crc32_le(0, ..)` compute it.
fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &byte in data {
        c ^= u32::from(byte);
        for _ in 0..8 {
            c = (c >> 1) ^ (0xEDB8_8320 & (c & 1).wrapping_neg());
        }
    }
    !c
}

#[cfg(feature = "internals")]
#[doc(hidden)]
pub mod internals {
    /// `base^e mod n` on 384-byte big-endian numbers; `None` for an even modulus.
    pub fn pow_mod_be(base: &[u8; 384], e: u32, n: &[u8; 384]) -> Option<[u8; 384]> {
        let mut b = *base;
        let mut m = *n;
        b.reverse();
        m.reverse();
        let r = crate::bignum::pow_mod(
            &crate::bignum::from_le_bytes(&b),
            e,
            &crate::bignum::from_le_bytes(&m),
        )?;
        Some(crate::bignum::to_be_bytes(&r))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_matches_zlib() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn layout_offsets() {
        let mut b = [0u8; BLOCK_LEN];
        for (i, x) in b.iter_mut().enumerate() {
            *x = i as u8;
        }
        let f = Fields::parse(&b).unwrap();
        assert_eq!(f.image_digest[0], 4);
        assert_eq!(f.n[0], 36);
        assert_eq!(f.e, u32::from_le_bytes([164, 165, 166, 167]));
        assert_eq!(f.signature[0], (812 % 256) as u8);
        assert_eq!(f.crc, u32::from_le_bytes([172, 173, 174, 175]));
        assert_eq!(f.key[0], 36);
        assert_eq!(f.key[KEY_LEN - 1], ((KEY_AT + KEY_LEN - 1) % 256) as u8);
        assert_eq!(f.covered.len(), 1196);
    }

    #[test]
    fn size_is_small() {
        assert!(core::mem::size_of::<Verifier>() < 2048);
    }
}
