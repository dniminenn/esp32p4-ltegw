//! A vector unit for the host: the ChaCha20 block function written out plainly here (not the crate's code), and
//! ways to make it go wrong.

use ltegw_aead::Block;
use ltegw_aead::poly4::{self, Table};
use ltegw_fw::vector::VectorUnit;

/// What the unit's Poly1305 does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mac {
    /// None, as the fake units of the keystream tests have.
    Absent,
    Good,
    /// One bit of the accumulator wrong when the data starts this far into its sixteen bytes.
    WrongAt(usize),
    /// Right for this many calls, wrong after.
    GoodFor(usize),
}

/// What the unit's ChaCha20 over a packet in one call does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Xor {
    /// None.
    Absent,
    Good,
    /// One bit of the output wrong when the input starts this far into its sixteen bytes.
    WrongAt(usize),
    /// Right for this many calls, wrong after.
    GoodFor(usize),
    /// Never writes the block after the data.
    NoTail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Good,
    /// No vector code, as on a chip revision the image was not built for.
    Absent,
    /// One bit wrong in every block whose counter is this one.
    WrongAt(u32),
    /// One bit wrong in the last block of every run this long.
    WrongRun(usize),
    /// Right for this many calls, wrong after.
    GoodFor(usize),
    /// Right for this many calls, then refuses.
    RefuseAfter(usize),
    /// Carries the block counter into the nonce word when it wraps, as a 64-bit counter would.
    Carry,
}

pub struct FakeUnit {
    pub mode: Mode,
    pub calls: usize,
    pub blocks: usize,
    pub mac: Mac,
    pub mac_calls: usize,
    pub mac_chunks: usize,
    pub xor: Xor,
    pub xor_calls: usize,
    /// One-call runs whose output was not at a 16-byte aligned address, which the board's unit refuses.
    pub xor_unaligned: usize,
    pub xor_input_unaligned: usize,
}

impl Default for FakeUnit {
    fn default() -> Self {
        FakeUnit {
            mode: Mode::Good,
            calls: 0,
            blocks: 0,
            mac: Mac::Absent,
            mac_calls: 0,
            mac_chunks: 0,
            xor: Xor::Absent,
            xor_calls: 0,
            xor_unaligned: 0,
            xor_input_unaligned: 0,
        }
    }
}

/// RFC 8439 section 2.3, as the RFC writes it.
pub fn chacha_block(input: &[u32; 16]) -> [u32; 16] {
    fn qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(16);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(12);
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(8);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(7);
    }
    let mut x = *input;
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 1, 5, 9, 13);
        qr(&mut x, 2, 6, 10, 14);
        qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15);
        qr(&mut x, 1, 6, 11, 12);
        qr(&mut x, 2, 7, 8, 13);
        qr(&mut x, 3, 4, 9, 14);
    }
    for (o, i) in x.iter_mut().zip(input) {
        *o = o.wrapping_add(*i);
    }
    x
}

impl VectorUnit for FakeUnit {
    fn poly1305_chunks(&mut self, h: &mut [u32; 5], table: &Table, data: &[u8]) -> usize {
        if self.mac == Mac::Absent {
            return 0;
        }
        let call = self.mac_calls;
        self.mac_calls += 1;
        let n = poly4::chunks(h, table, data);
        self.mac_chunks += n;
        let wrong = match self.mac {
            Mac::WrongAt(skew) => data.as_ptr() as usize % 16 == skew,
            Mac::GoodFor(good) => call >= good,
            _ => false,
        };
        if wrong {
            h[2] ^= 0x100;
        }
        n
    }

    fn chacha20_xor(
        &mut self,
        state: &Block,
        input: &[u8],
        out: &mut [u8],
        edge: &mut [Block; 2],
        tail: bool,
    ) -> bool {
        if self.xor == Xor::Absent || self.mode == Mode::Absent {
            return false;
        }
        assert!(!out.is_empty() && out.len().is_multiple_of(64) && input.len() >= out.len() + 16);
        let call = self.xor_calls;
        self.xor_calls += 1;
        self.xor_unaligned += usize::from(!(out.as_ptr() as usize).is_multiple_of(16));
        self.xor_input_unaligned += usize::from(!(input.as_ptr() as usize).is_multiple_of(16));
        let n = out.len() / 64;
        let ks: Vec<[u32; 16]> = (0..n + 2)
            .map(|i| {
                let mut s = state.0;
                s[12] = s[12].wrapping_add(i as u32);
                chacha_block(&s)
            })
            .collect();
        edge[0].0 = ks[0];
        if tail && self.xor != Xor::NoTail {
            edge[1].0 = ks[n + 1];
        }
        for (i, (o, x)) in out.iter_mut().zip(input).enumerate() {
            *o = x ^ ks[1 + i / 64][i % 64 / 4].to_le_bytes()[i % 4];
        }
        let wrong = match self.xor {
            Xor::WrongAt(skew) => input.as_ptr() as usize % 16 == skew,
            Xor::GoodFor(good) => call >= good,
            _ => false,
        };
        if wrong {
            out[out.len() - 1] ^= 0x40;
        }
        true
    }

    fn chacha20_blocks(&mut self, state: &Block, out: &mut [Block]) -> bool {
        let call = self.calls;
        self.calls += 1;
        match self.mode {
            Mode::Absent => return false,
            Mode::RefuseAfter(n) if call >= n => return false,
            _ => {}
        }
        self.blocks += out.len();
        let n = out.len();
        for (i, b) in out.iter_mut().enumerate() {
            let mut s = state.0;
            let (c, over) = s[12].overflowing_add(i as u32);
            s[12] = c;
            if over && self.mode == Mode::Carry {
                s[13] = s[13].wrapping_add(1);
            }
            b.0 = chacha_block(&s);
            let wrong = match self.mode {
                Mode::WrongAt(c) => s[12] == c,
                Mode::WrongRun(len) => n == len && i == n - 1,
                Mode::GoodFor(k) => call >= k,
                _ => false,
            };
            if wrong {
                b.0[5] ^= 1 << 9;
            }
        }
        true
    }
}
