//! 3072-bit unsigned integers as 96 little-endian u32 limbs, and `x^e mod n` for an odd n by Montgomery
//! multiplication. The Montgomery constants come from n alone. Not constant time: only public values pass here.

pub(crate) const LIMBS: usize = 96;
pub(crate) type Num = [u32; LIMBS];

pub(crate) fn from_le_bytes(b: &[u8; LIMBS * 4]) -> Num {
    let mut x = [0u32; LIMBS];
    let (words, _) = b.as_chunks::<4>();
    for (limb, w) in x.iter_mut().zip(words) {
        *limb = u32::from_le_bytes(*w);
    }
    x
}

pub(crate) fn to_be_bytes(x: &Num) -> [u8; LIMBS * 4] {
    let mut out = [0u8; LIMBS * 4];
    let (words, _) = out.as_chunks_mut::<4>();
    for (w, limb) in words.iter_mut().zip(x.iter().rev()) {
        *w = limb.to_be_bytes();
    }
    out
}

pub(crate) fn lt(a: &Num, b: &Num) -> bool {
    for (x, y) in a.iter().rev().zip(b.iter().rev()) {
        if x != y {
            return x < y;
        }
    }
    false
}

// a -= b, wrapping; the caller ensures a >= b in value (counting any carry it holds outside a).
fn sub_assign(a: &mut Num, b: &Num) {
    let mut borrow = 0u64;
    for (x, y) in a.iter_mut().zip(b) {
        let d = u64::from(*x)
            .wrapping_sub(u64::from(*y))
            .wrapping_sub(borrow);
        *x = d as u32;
        borrow = d >> 63;
    }
}

// x = 2x mod n, for x < n.
fn double_mod(x: &mut Num, n: &Num) {
    let mut carry = 0u32;
    for limb in x.iter_mut() {
        let next = *limb >> 31;
        *limb = (*limb << 1) | carry;
        carry = next;
    }
    if carry != 0 || !lt(x, n) {
        sub_assign(x, n);
    }
}

// -n^-1 mod 2^32 for odd n0, by Newton's iteration: 3, 6, 12, 24, 48 correct bits.
fn neg_inv(n0: u32) -> u32 {
    let mut inv = n0;
    for _ in 0..4 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

// a * b / 2^3072 mod n (CIOS). Needs a < 2^3072 and b < n; the result is < n.
fn mont_mul(a: &Num, b: &Num, n: &Num, minv: u32) -> Num {
    // t < a + n < 2^3073 after each step, so one extra limb holds it.
    let mut t = [0u32; LIMBS + 1];
    for &bi in b {
        let mut u = [0u32; LIMBS + 1];
        let x0 = u64::from(t[0]) + u64::from(a[0]) * u64::from(bi);
        let lo = x0 as u32;
        let m = lo.wrapping_mul(minv);
        let mut c1 = x0 >> 32;
        let mut c2 = (u64::from(lo) + u64::from(m) * u64::from(n[0])) >> 32;
        for (uj, (&tj, (&aj, &nj))) in u
            .iter_mut()
            .zip(t.iter().skip(1).zip(a.iter().zip(n.iter()).skip(1)))
        {
            let x = u64::from(tj) + u64::from(aj) * u64::from(bi) + c1;
            c1 = x >> 32;
            let y = (x & 0xFFFF_FFFF) + u64::from(m) * u64::from(nj) + c2;
            c2 = y >> 32;
            *uj = y as u32;
        }
        let top = u64::from(t[LIMBS]) + c1 + c2;
        u[LIMBS - 1] = top as u32;
        u[LIMBS] = (top >> 32) as u32;
        t = u;
    }
    let mut r = [0u32; LIMBS];
    for (ri, &ti) in r.iter_mut().zip(t.iter()) {
        *ri = ti;
    }
    if t[LIMBS] != 0 || !lt(&r, n) {
        sub_assign(&mut r, n);
    }
    r
}

/// `base^e mod n` for any base < 2^3072; `None` when n is even.
pub(crate) fn pow_mod(base: &Num, e: u32, n: &Num) -> Option<Num> {
    if n[0] & 1 == 0 {
        return None;
    }
    let minv = neg_inv(n[0]);

    // R^2 mod n with R = 2^3072, by doubling 1 that many times.
    let mut rr = [0u32; LIMBS];
    rr[0] = 1;
    if !lt(&rr, n) {
        sub_assign(&mut rr, n);
    }
    for _ in 0..2 * 32 * LIMBS {
        double_mod(&mut rr, n);
    }

    let mut one = [0u32; LIMBS];
    one[0] = 1;
    if !lt(&one, n) {
        one = [0; LIMBS];
    }
    let base_m = mont_mul(base, &rr, n, minv);
    let mut x = mont_mul(&rr, &one, n, minv);
    for i in (0..32 - e.leading_zeros()).rev() {
        x = mont_mul(&x, &x, n, minv);
        if (e >> i) & 1 == 1 {
            x = mont_mul(&x, &base_m, n, minv);
        }
    }
    Some(mont_mul(&x, &one, n, minv))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn rng(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    fn small(v: u64) -> Num {
        let mut x = [0u32; LIMBS];
        x[0] = v as u32;
        x[1] = (v >> 32) as u32;
        x
    }

    fn reference(b: u64, e: u32, n: u64) -> u64 {
        let n = u128::from(n);
        let mut r = 1u128 % n;
        let mut b = u128::from(b) % n;
        let mut e = e;
        while e > 0 {
            if e & 1 == 1 {
                r = r * b % n;
            }
            b = b * b % n;
            e >>= 1;
        }
        r as u64
    }

    #[test]
    fn inverse() {
        let mut s = 0x1234_5678_9abc_def1u64;
        for n0 in (1..=u32::MAX).step_by(65_537).chain([1, 3, u32::MAX]) {
            let n0 = n0 | 1;
            assert_eq!(n0.wrapping_mul(neg_inv(n0)), u32::MAX, "{n0}");
        }
        for _ in 0..100_000 {
            let n0 = rng(&mut s) as u32 | 1;
            assert_eq!(n0.wrapping_mul(neg_inv(n0)).wrapping_add(1), 0);
        }
    }

    #[test]
    fn small_moduli_match_u128() {
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        for i in 0..3000 {
            let n = match i % 4 {
                0 => rng(&mut s) | 1,
                1 => (rng(&mut s) >> 40) | 1,
                2 => 3,
                _ => u64::MAX,
            };
            let b = match i % 5 {
                0 => 0,
                1 => 1,
                2 => n - 1,
                3 => n,
                _ => rng(&mut s),
            };
            let e = match i % 3 {
                0 => 65_537,
                1 => rng(&mut s) as u32,
                _ => (rng(&mut s) % 4) as u32,
            };
            let got = pow_mod(&small(b), e, &small(n)).unwrap();
            assert_eq!(got, small(reference(b, e, n)), "b={b} e={e} n={n}");
        }
    }

    #[test]
    fn even_modulus_refused() {
        assert!(pow_mod(&small(2), 3, &small(10)).is_none());
        assert!(pow_mod(&small(2), 3, &small(0)).is_none());
    }

    #[test]
    fn byte_order() {
        let mut b = [0u8; 384];
        b[0] = 0x11;
        b[383] = 0x22;
        let x = from_le_bytes(&b);
        assert_eq!(x[0], 0x11);
        assert_eq!(x[95], 0x2200_0000);
        let be = to_be_bytes(&x);
        assert_eq!(be[0], 0x22);
        assert_eq!(be[383], 0x11);
    }
}
