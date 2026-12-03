//! Poly1305 four blocks at a time, for a unit that multiplies 16-bit lanes and adds the products up, such as the
//! ESP32-P4's vector unit.
//!
//! With h the accumulator and m1..m4 the next four blocks (each with its 2^128 bit),
//!
//! ```text
//! h' = (h + m1) r^4 + m2 r^3 + m3 r^2 + m4 r     (mod 2^130 - 5)
//! ```
//!
//! Every number on the right is cut into 16-bit lanes, so a 128-bit block is eight lanes as it lies in the packet.
//! Lane i of a number stands for 2^(16 i), and multiplying by it is multiplying by the constant r^k 2^(16 i), which
//! [`Table`] holds for the four powers: its low 128 bits as eight lanes again, and the few bits above. A unit then
//! only adds up lane products, and one carry pass at the end of the four blocks brings h' back to five words.
//!
//! [`chunks`] is that computation written out. It is the reference for a unit's implementation and what the tests
//! put in a unit's place.

/// A number modulo 2^130 - 5 as five little-endian words, not fully reduced: the fifth holds the bits from 2^128 up
/// and stays small.
type N = [u32; 5];

/// The multiples of the key that four blocks at a time need. 624 bytes, in the order a unit walks them.
#[repr(C, align(16))]
#[derive(Clone)]
pub struct Table {
    /// For r^4, r^3, r^2 and r in that order: the low 128 bits of r^k 2^(16 i) for i = 0..8, as eight lanes.
    pub rows: [[[u16; 8]; 8]; 4],
    /// The bits from 2^128 up of the same numbers, lane i for multiple i.
    pub tops: [[u16; 8]; 4],
    /// The low 128 bits of r^4 2^128, for the accumulator's own bits from 2^128 up.
    pub row8: [u16; 8],
    /// The sum of r^k 2^128 over the four powers: what the 2^128 bits of four blocks add up to.
    pub add: [u32; 5],
    /// The bits from 2^128 up of r^4 2^128.
    pub top8: u32,
    _pad: [u32; 2],
}

const _: () = assert!(core::mem::size_of::<Table>() == 624 && core::mem::align_of::<Table>() == 16);

/// x 2^16 modulo 2^130 - 5, for x below 2^131: below 2^130 + 2^20, so its fifth word is at most 4.
fn shl16(x: &N) -> N {
    let [x0, x1, x2, x3, x4] = *x;
    let y4 = (x4 << 16) | (x3 >> 16);
    // The bits from 2^130 up come back in five times over.
    let c = (y4 >> 2).wrapping_mul(5);
    let (y0, c) = (x0 << 16).overflowing_add(c);
    let (y1, c) = ((x1 << 16) | (x0 >> 16)).overflowing_add(u32::from(c));
    let (y2, c) = ((x2 << 16) | (x1 >> 16)).overflowing_add(u32::from(c));
    let (y3, c) = ((x3 << 16) | (x2 >> 16)).overflowing_add(u32::from(c));
    [y0, y1, y2, y3, (y4 & 3).wrapping_add(u32::from(c))]
}

fn lanes(x: &N) -> [u16; 8] {
    let mut l = [0u16; 8];
    for (l, w) in l.as_chunks_mut::<2>().0.iter_mut().zip(x) {
        *l = [*w as u16, (*w >> 16) as u16];
    }
    l
}

impl Table {
    pub const ZERO: Table = Table {
        rows: [[[0; 8]; 8]; 4],
        tops: [[0; 8]; 4],
        row8: [0; 8],
        add: [0; 5],
        top8: 0,
        _pad: [0; 2],
    };

    /// From r^4, r^3, r^2 and r, each below 2^131.
    pub(crate) fn new(powers: &[N; 4]) -> Table {
        let mut t = Table::ZERO;
        t.set_powers(powers);
        t
    }

    /// Builds in the caller's storage, avoiding a 624-byte return-value copy on the firmware target.
    #[inline(never)]
    pub(crate) fn set_powers(&mut self, powers: &[N; 4]) {
        let mut add = [0u32; 5];
        for (k, (rows, tops)) in self.rows.iter_mut().zip(self.tops.iter_mut()).enumerate() {
            let mut x = powers.get(k).copied().unwrap_or([0; 5]);
            for (row, top) in rows.iter_mut().zip(tops.iter_mut()) {
                *row = lanes(&x);
                *top = x[4] as u16;
                x = shl16(&x);
            }
            // x is now r^k 2^128.
            if k == 0 {
                self.row8 = lanes(&x);
                self.top8 = x[4];
            }
            // Sum in radix 2^32 as we go: only five live words, instead of five u64 sums.
            // Each shifted power is below 2^131, so their sum fits comfortably in five words.
            let mut carry = false;
            for (a, w) in add.iter_mut().zip(x) {
                let (v, c0) = a.overflowing_add(w);
                let (v, c1) = v.overflowing_add(u32::from(carry));
                *a = v;
                carry = c0 || c1;
            }
        }
        self.add = add;
        self._pad = [0; 2];
    }

    /// For the key half `r` as it comes out of the keystream, before clamping. A unit's test uses this.
    pub fn for_r(r: &[u8; 16]) -> Table {
        Table::new(&crate::poly1305::Poly1305::new(crate::poly1305::words(r)).powers())
    }

    /// Zeroes the key material.
    pub fn wipe(&mut self) {
        *self = Table::ZERO;
        core::hint::black_box(self);
    }
}

/// Absorbs whole 64-byte chunks from the start of `data` into the accumulator `h`, each as four blocks with their
/// 2^128 bit, and returns how many it took: all that leave at least sixteen bytes of `data` after them, because a
/// unit may read that far ahead. `h` comes and goes with its fifth word at most 4.
pub fn chunks(h: &mut [u32; 5], t: &Table, data: &[u8]) -> usize {
    let n = data.len().saturating_sub(16) / 64;
    for c in data.as_chunks::<64>().0.iter().take(n) {
        // The lane sums, and the sum of what belongs from 2^128 up.
        let mut sum = [0u64; 8];
        let mut top = 0u64;
        let mut mac = |x: &[u16; 8], power: usize| {
            let (Some(rows), Some(tops)) = (t.rows.get(power), t.tops.get(power)) else {
                return;
            };
            for ((x, row), t) in x.iter().zip(rows).zip(tops) {
                for (s, r) in sum.iter_mut().zip(row) {
                    *s += u64::from(*x) * u64::from(*r);
                }
                top += u64::from(*x) * u64::from(*t);
            }
        };
        mac(&lanes(h), 0);
        for (i, m) in c.as_chunks::<16>().0.iter().enumerate() {
            let mut x = [0u16; 8];
            for (x, b) in x.iter_mut().zip(m.as_chunks::<2>().0) {
                *x = u16::from_le_bytes(*b);
            }
            mac(&x, i);
        }
        let h4 = u64::from(h[4]);
        for (s, r) in sum.iter_mut().zip(t.row8) {
            *s += h4 * u64::from(r);
        }
        top += h4 * u64::from(t.top8);

        // One carry pass: two lanes make a word.
        let mut carry = 0u64;
        let mut out = [0u32; 4];
        for ((o, s), a) in out.iter_mut().zip(sum.as_chunks::<2>().0).zip(t.add) {
            let v = s[0] + (s[1] << 16) + u64::from(a) + carry;
            *o = v as u32;
            carry = v >> 32;
        }
        let top = carry + top + u64::from(t.add[4]);
        // The bits from 2^130 up come back in five times over.
        let c = ((top >> 2) as u32).wrapping_mul(5);
        let (h0, c) = out[0].overflowing_add(c);
        let (h1, c) = out[1].overflowing_add(u32::from(c));
        let (h2, c) = out[2].overflowing_add(u32::from(c));
        let (h3, c) = out[3].overflowing_add(u32::from(c));
        *h = [h0, h1, h2, h3, (top as u32 & 3).wrapping_add(u32::from(c))];
    }
    n
}
