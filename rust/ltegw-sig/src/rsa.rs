//! RSASSA-PSS verification (RFC 8017 8.1.2 and 9.1.2) with SHA-256, MGF1-SHA-256 and a 32-byte salt, the
//! parameters espsecure signs with and ESP-IDF's PSA_ALG_RSA_PSS(PSA_ALG_SHA_256) check requires.

use crate::Reason;
use crate::bignum::{self, LIMBS};
use sha2::{Digest, Sha256};

const EXPONENT: u32 = 65_537;
const EM_LEN: usize = LIMBS * 4;
const H_LEN: usize = 32;
const S_LEN: usize = 32;
const DB_LEN: usize = EM_LEN - H_LEN - 1;
const PS_LEN: usize = EM_LEN - H_LEN - S_LEN - 2;

/// `n` and `signature` little-endian as the signature block stores them.
pub(crate) fn verify(
    n: &[u8; EM_LEN],
    e: u32,
    signature: &[u8; EM_LEN],
    m_hash: &[u8; H_LEN],
) -> Result<(), Reason> {
    let n = bignum::from_le_bytes(n);
    // Exactly 3072 bits and odd; emBits is then 3071 and emLen 384.
    if e != EXPONENT || n[0] & 1 == 0 || n[LIMBS - 1] >> 31 == 0 {
        return Err(Reason::BadBlock);
    }
    let s = bignum::from_le_bytes(signature);
    if !bignum::lt(&s, &n) {
        return Err(Reason::BadSignature);
    }
    let m = bignum::pow_mod(&s, e, &n).ok_or(Reason::BadBlock)?;
    if emsa_pss_verify(&bignum::to_be_bytes(&m), m_hash) {
        Ok(())
    } else {
        Err(Reason::BadSignature)
    }
}

// EMSA-PSS-VERIFY for emBits = 8 * emLen - 1, numbered as in RFC 8017 9.1.2.
fn emsa_pss_verify(em: &[u8; EM_LEN], m_hash: &[u8; H_LEN]) -> bool {
    // 4, 5
    let Some((masked_db, rest)) = em.split_first_chunk::<DB_LEN>() else {
        return false;
    };
    let Some((h, trailer)) = rest.split_first_chunk::<H_LEN>() else {
        return false;
    };
    if trailer != [0xBC] {
        return false;
    }
    // 6
    if masked_db.first().is_none_or(|&b| b & 0x80 != 0) {
        return false;
    }
    // 7, 8
    let mut db = *masked_db;
    for (counter, part) in (0u32..).zip(db.chunks_mut(H_LEN)) {
        let mask = Sha256::new()
            .chain_update(h)
            .chain_update(counter.to_be_bytes())
            .finalize();
        for (d, m) in part.iter_mut().zip(mask.iter()) {
            *d ^= m;
        }
    }
    // 9
    if let Some(first) = db.first_mut() {
        *first &= 0x7F;
    }
    // 10
    let Some((ps, rest)) = db.split_first_chunk::<PS_LEN>() else {
        return false;
    };
    let Some((separator, salt)) = rest.split_first_chunk::<1>() else {
        return false;
    };
    if ps.iter().any(|&b| b != 0) || *separator != [0x01] || salt.len() != S_LEN {
        return false;
    }
    // 11 to 14
    let h2 = Sha256::new()
        .chain_update([0u8; 8])
        .chain_update(m_hash)
        .chain_update(salt)
        .finalize();
    h2.as_slice() == h.as_slice()
}
