//! The ChaCha20 block function of RFC 8439 section 2.3.

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

macro_rules! quarter {
    ($a:ident, $b:ident, $c:ident, $d:ident) => {
        $a = $a.wrapping_add($b);
        $d = ($d ^ $a).rotate_left(16);
        $c = $c.wrapping_add($d);
        $b = ($b ^ $c).rotate_left(12);
        $a = $a.wrapping_add($b);
        $d = ($d ^ $a).rotate_left(8);
        $c = $c.wrapping_add($d);
        $b = ($b ^ $c).rotate_left(7);
    };
}

/// Writes one keystream block to `out` as sixteen words; serialised little-endian they are the 64
/// keystream bytes. The state lives in locals so that all twenty rounds run in registers.
#[inline(never)]
pub(crate) fn block(out: &mut [u32; 16], key: &[u32; 8], counter: u32, nonce: &[u32; 3]) {
    block_inline(out, key, counter, nonce);
}

/// [`block`] for inlining into the hot loop.
#[inline(always)]
pub(crate) fn block_inline(out: &mut [u32; 16], key: &[u32; 8], counter: u32, nonce: &[u32; 3]) {
    let [s0, s1, s2, s3] = SIGMA;
    let [k0, k1, k2, k3, k4, k5, k6, k7] = *key;
    let [n0, n1, n2] = *nonce;
    let (mut x0, mut x1, mut x2, mut x3) = (s0, s1, s2, s3);
    let (mut x4, mut x5, mut x6, mut x7) = (k0, k1, k2, k3);
    let (mut x8, mut x9, mut x10, mut x11) = (k4, k5, k6, k7);
    let (mut x12, mut x13, mut x14, mut x15) = (counter, n0, n1, n2);
    for _ in 0..10 {
        quarter!(x0, x4, x8, x12);
        quarter!(x1, x5, x9, x13);
        quarter!(x2, x6, x10, x14);
        quarter!(x3, x7, x11, x15);
        quarter!(x0, x5, x10, x15);
        quarter!(x1, x6, x11, x12);
        quarter!(x2, x7, x8, x13);
        quarter!(x3, x4, x9, x14);
    }
    *out = [
        x0.wrapping_add(s0),
        x1.wrapping_add(s1),
        x2.wrapping_add(s2),
        x3.wrapping_add(s3),
        x4.wrapping_add(k0),
        x5.wrapping_add(k1),
        x6.wrapping_add(k2),
        x7.wrapping_add(k3),
        x8.wrapping_add(k4),
        x9.wrapping_add(k5),
        x10.wrapping_add(k6),
        x11.wrapping_add(k7),
        x12.wrapping_add(counter),
        x13.wrapping_add(n0),
        x14.wrapping_add(n1),
        x15.wrapping_add(n2),
    ];
}
