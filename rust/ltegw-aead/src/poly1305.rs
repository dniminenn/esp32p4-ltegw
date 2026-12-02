//! Poly1305 (RFC 8439 section 2.5) in radix 2^32: four full limbs and a small fifth one, sixteen
//! 32x32->64 products per block. The structure follows OpenSSL's 32-bit `poly1305_blocks`.

/// Accumulator `h` and the clamped key half `r`. The `s` half is only needed by [`Poly1305::finish`].
#[derive(Default)]
pub(crate) struct Poly1305 {
    h0: u32,
    h1: u32,
    h2: u32,
    h3: u32,
    h4: u32,
    r0: u32,
    r1: u32,
    r2: u32,
    r3: u32,
}

#[inline(always)]
fn mul(a: u32, b: u32) -> u64 {
    u64::from(a).wrapping_mul(u64::from(b))
}

/// Four little-endian words of a 16-byte block.
#[inline(always)]
pub(crate) fn words(b: &[u8; 16]) -> [u32; 4] {
    let mut w = [0u32; 4];
    for (w, c) in w.iter_mut().zip(b.as_chunks::<4>().0) {
        *w = u32::from_le_bytes(*c);
    }
    w
}

impl Poly1305 {
    /// `r` is the first half of the one-time key as little-endian words, before clamping.
    #[inline(always)]
    pub(crate) fn new(r: [u32; 4]) -> Self {
        let [r0, r1, r2, r3] = r;
        Self {
            r0: r0 & 0x0fff_ffff,
            r1: r1 & 0x0fff_fffc,
            r2: r2 & 0x0fff_fffc,
            r3: r3 & 0x0fff_fffc,
            ..Self::default()
        }
    }

    /// Absorbs one 16-byte block `m`; `pad` is the 2^128 bit, 1 for every block the AEAD feeds in.
    ///
    /// Bounds: clamping leaves r < 2^28 and r1..r3 multiples of 4, so s_i = 5 * r_i / 4 < 2^29 and
    /// every product is below 2^61; h4 stays at most 6 here, so each column sum fits in 64 bits.
    #[inline(always)]
    pub(crate) fn block(&mut self, m: [u32; 4], pad: u32) {
        let [m0, m1, m2, m3] = m;
        let (r0, r1, r2, r3) = (self.r0, self.r1, self.r2, self.r3);
        let s1 = r1.wrapping_add(r1 >> 2);
        let s2 = r2.wrapping_add(r2 >> 2);
        let s3 = r3.wrapping_add(r3 >> 2);

        // h += m
        let d0 = u64::from(self.h0).wrapping_add(u64::from(m0));
        let d1 = u64::from(self.h1)
            .wrapping_add(d0 >> 32)
            .wrapping_add(u64::from(m1));
        let d2 = u64::from(self.h2)
            .wrapping_add(d1 >> 32)
            .wrapping_add(u64::from(m2));
        let d3 = u64::from(self.h3)
            .wrapping_add(d2 >> 32)
            .wrapping_add(u64::from(m3));
        let (h0, h1, h2, h3) = (d0 as u32, d1 as u32, d2 as u32, d3 as u32);
        let h4 = self.h4.wrapping_add((d3 >> 32) as u32).wrapping_add(pad);

        // h *= r, partially reduced: 2^130 = 5 mod p folds the high columns back with s_i.
        let d0 = mul(h0, r0)
            .wrapping_add(mul(h1, s3))
            .wrapping_add(mul(h2, s2))
            .wrapping_add(mul(h3, s1));
        let d1 = mul(h0, r1)
            .wrapping_add(mul(h1, r0))
            .wrapping_add(mul(h2, s3))
            .wrapping_add(mul(h3, s2))
            .wrapping_add(u64::from(h4.wrapping_mul(s1)));
        let d2 = mul(h0, r2)
            .wrapping_add(mul(h1, r1))
            .wrapping_add(mul(h2, r0))
            .wrapping_add(mul(h3, s3))
            .wrapping_add(u64::from(h4.wrapping_mul(s2)));
        let d3 = mul(h0, r3)
            .wrapping_add(mul(h1, r2))
            .wrapping_add(mul(h2, r1))
            .wrapping_add(mul(h3, r0))
            .wrapping_add(u64::from(h4.wrapping_mul(s3)));
        let h4 = h4.wrapping_mul(r0);

        let d1 = d1.wrapping_add(d0 >> 32);
        let d2 = d2.wrapping_add(d1 >> 32);
        let d3 = d3.wrapping_add(d2 >> 32);
        let h4 = h4.wrapping_add((d3 >> 32) as u32);

        // Fold bits 130 and up back in as 5 * (h >> 130); h4 may end at 4, which finish handles.
        let c = (h4 >> 2).wrapping_add(h4 & !3);
        let (h0, c) = (d0 as u32).overflowing_add(c);
        let (h1, c) = (d1 as u32).overflowing_add(u32::from(c));
        let (h2, c) = (d2 as u32).overflowing_add(u32::from(c));
        let (h3, c) = (d3 as u32).overflowing_add(u32::from(c));
        self.h0 = h0;
        self.h1 = h1;
        self.h2 = h2;
        self.h3 = h3;
        self.h4 = (h4 & 3).wrapping_add(u32::from(c));
    }

    /// The accumulator, for a unit that absorbs four blocks at a time.
    #[cfg_attr(not(feature = "unaligned"), allow(dead_code))]
    pub(crate) fn h(&self) -> [u32; 5] {
        [self.h0, self.h1, self.h2, self.h3, self.h4]
    }

    #[cfg_attr(not(feature = "unaligned"), allow(dead_code))]
    pub(crate) fn set_h(&mut self, h: [u32; 5]) {
        [self.h0, self.h1, self.h2, self.h3, self.h4] = h;
    }

    /// r^4, r^3, r^2 and r, each as the accumulator would hold it.
    #[inline(never)]
    pub(crate) fn powers(&self) -> [[u32; 5]; 4] {
        let mut x = Poly1305 {
            h0: self.r0,
            h1: self.r1,
            h2: self.r2,
            h3: self.r3,
            h4: 0,
            r0: self.r0,
            r1: self.r1,
            r2: self.r2,
            r3: self.r3,
        };
        let r1 = x.h();
        // An empty block without its 2^128 bit: the accumulator times r.
        x.block([0; 4], 0);
        let r2 = x.h();
        x.block([0; 4], 0);
        let r3 = x.h();
        x.block([0; 4], 0);
        let r4 = x.h();
        x = Poly1305::default();
        core::hint::black_box(&mut x);
        [r4, r3, r2, r1]
    }

    /// [`Poly1305::block`] out of line, for the blocks outside the hot loop.
    #[inline(never)]
    pub(crate) fn absorb(&mut self, m: [u32; 4]) {
        self.block(m, 1);
    }

    /// Absorbs `data` zero-padded to a multiple of 16 bytes, as the AEAD does for the aad.
    #[inline(never)]
    pub(crate) fn padded(&mut self, data: &[u8]) {
        let (blocks, tail) = data.as_chunks::<16>();
        for b in blocks {
            self.absorb(words(b));
        }
        if !tail.is_empty() {
            let mut buf = [0u8; 16];
            for (b, t) in buf.iter_mut().zip(tail) {
                *b = *t;
            }
            self.absorb(words(&buf));
        }
    }

    /// The tag: (h mod p) + s mod 2^128, as little-endian words. Branch-free.
    #[inline(always)]
    pub(crate) fn finish(&self, s: [u32; 4]) -> [u32; 4] {
        let (h0, h1, h2, h3, h4) = (self.h0, self.h1, self.h2, self.h3, self.h4);
        // g = h + 5 - 2^130; h >= p exactly when g reaches bit 130.
        let (g0, c) = h0.overflowing_add(5);
        let (g1, c) = h1.overflowing_add(u32::from(c));
        let (g2, c) = h2.overflowing_add(u32::from(c));
        let (g3, c) = h3.overflowing_add(u32::from(c));
        let g4 = h4.wrapping_add(u32::from(c));
        // The black box keeps LLVM from turning the masked choice back into a branch.
        let take_g = core::hint::black_box(0u32.wrapping_sub(g4 >> 2));
        let keep_h = !take_g;
        let h0 = (h0 & keep_h) | (g0 & take_g);
        let h1 = (h1 & keep_h) | (g1 & take_g);
        let h2 = (h2 & keep_h) | (g2 & take_g);
        let h3 = (h3 & keep_h) | (g3 & take_g);

        let [s0, s1, s2, s3] = s;
        let (t0, c) = h0.overflowing_add(s0);
        let (t1, c1) = h1.overflowing_add(s1);
        let (t1, c2) = t1.overflowing_add(u32::from(c));
        let (t2, c3) = h2.overflowing_add(s2);
        let (t2, c4) = t2.overflowing_add(u32::from(c1 | c2));
        let t3 = h3.wrapping_add(s3).wrapping_add(u32::from(c3 | c4));
        [t0, t1, t2, t3]
    }
}
