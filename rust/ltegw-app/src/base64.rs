//! Standard-alphabet base64 with padding, for 32-byte keys. The decoder accepts what wireguard_base64_decode accepts.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn sextet(c: u8) -> Option<u8> {
    ALPHABET.iter().position(|a| *a == c).map(|i| i as u8)
}

/// Decodes into out. Returns the length, None on a bad character, bad padding, a missing tail or an output that does
/// not fit. Trailing bits under padding are not checked.
pub fn decode(s: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut accum: u32 = 0;
    let mut count = 0u8;
    let mut want = 3usize;
    let mut len = 0usize;
    for &c in s {
        let bits = if c == b'=' {
            want -= 1;
            if want < 1 {
                return None;
            }
            0
        } else {
            if want != 3 {
                return None;
            }
            sextet(c)?
        };
        accum = (accum << 6) | u32::from(bits);
        count += 1;
        if count == 4 {
            let dst = out.get_mut(len..len + want)?;
            for (i, d) in dst.iter_mut().enumerate() {
                *d = (accum >> (16 - 8 * i)) as u8;
            }
            len += want;
            count = 0;
            accum = 0;
        }
    }
    (count == 0).then_some(len)
}

/// Exactly 32 bytes, or None.
pub fn decode32(s: &str) -> Option<[u8; 32]> {
    let mut buf = [0u8; 33];
    let n = decode(s.as_bytes(), &mut buf);
    let mut key = [0u8; 32];
    let ok = n == Some(32);
    if ok {
        key.copy_from_slice(buf.get(..32)?);
    }
    buf.fill(0);
    ok.then_some(key)
}

/// The 44 characters of a 32-byte value.
pub fn encode32(v: &[u8; 32]) -> [u8; 44] {
    let mut out = [b'='; 44];
    for (i, chunk) in v.chunks(3).enumerate() {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let t = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let cs = [t >> 18, t >> 12, t >> 6, t];
        for (j, c) in cs.iter().enumerate() {
            // Characters past the data are padding.
            if j <= chunk.len()
                && let (Some(d), Some(a)) =
                    (out.get_mut(i * 4 + j), ALPHABET.get((*c & 63) as usize))
            {
                *d = *a;
            }
        }
    }
    out
}
