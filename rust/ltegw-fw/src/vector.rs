//! The chip's vector unit as the cipher's keystream source, never trusted blindly. Each task (the gateway on core 1,
//! the worker on core 0) has its own [`Engine`]: it compares the unit with the scalar code when the task starts and
//! again at least every minute while it is in use, and the first difference turns it off for the rest of the boot.
//! Until a test has passed, and after one fails, the keystream is the scalar code's.
#![forbid(unsafe_code)]

use ltegw_aead::poly4::{self, Table};
use ltegw_aead::{BATCH, Block, Keystream, Scalar};

/// The vector unit's ChaCha20 and Poly1305, implemented over the board (`sys`) and by fakes in the host tests.
pub trait VectorUnit {
    /// The keystream blocks for `state` (sixteen words: constants, key, block counter, nonce) and the counters after
    /// it, wrapping, into `out`. False when there is no vector code for this chip; nothing is written then.
    fn chacha20_blocks(&mut self, state: &Block, out: &mut [Block]) -> bool;

    /// Absorbs whole 64-byte chunks of `data` into the Poly1305 accumulator `h` as `ltegw_aead::poly4::chunks`
    /// does, and returns how many. 0 when there is no vector code for it; nothing is changed then.
    fn poly1305_chunks(&mut self, _h: &mut [u32; 5], _table: &Table, _data: &[u8]) -> usize {
        0
    }

    /// ChaCha20 over a packet in one call: the keystream block for `state` into `edge[0]`, the blocks after it
    /// XORed with the first `out.len()` bytes of `input` into `out` (whole 64-byte blocks; `input` is sixteen bytes
    /// longer at least), and if `tail` the block after those into `edge[1]`. False when there is no vector code for
    /// it or `out` is not 16-byte aligned; nothing is written then.
    fn chacha20_xor(
        &mut self,
        _state: &Block,
        _input: &[u8],
        _out: &mut [u8],
        _edge: &mut [Block; 2],
        _tail: bool,
    ) -> bool {
        false
    }
}

/// Bytes at a 16-byte aligned address, as the unit's stores need.
#[repr(C, align(16))]
struct Aligned<const N: usize>([u8; N]);

/// Blocks in the longest one-call run of the tests.
const XOR_BLOCKS: usize = 3;

/// Runs shorter than this stay scalar. Measured on the board: a block takes the unit 1108 cycles against 1882 for the
/// scalar code, but its first use after a task switch costs about 400 more, so a lone block gains little.
pub const MIN_BLOCKS: usize = 2;
/// A key and nonce whose words are the ends of the signed range and their neighbours. The unit adds through a
/// saturating subtract, and these are the operands a subtract gets wrong if it gets any wrong: the first add of the
/// first round and the last add of every block take key words as they are.
const EDGES: ([u32; 8], [u32; 3]) = (
    [
        0x8000_0000,
        0x7fff_ffff,
        0xffff_ffff,
        0,
        0x8000_0001,
        1,
        0x8000_0000,
        0xffff_fffe,
    ],
    [0x8000_0000, 0x7fff_ffff, 0x8000_0000],
);
/// A key and nonce that put the two hardest pairs into one add: the second add of the first round takes key word
/// 4 + j and the first rotation's result, which the nonce here makes 0x8000_0000 in lanes 1 to 3. With key words
/// of all ones and of 0x8000_0000 the subtract inside the add gets the lowest number less itself, and minus one
/// less the lowest number.
const EDGE_PAIRS: ([u32; 8], [u32; 3]) = {
    const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
    let key = [
        0x0123_4567,
        0x89ab_cdef,
        0x7654_3210,
        0xfedc_ba98,
        0,
        0xffff_ffff,
        0x8000_0000,
        0xffff_ffff,
    ];
    (
        key,
        [
            SIGMA[1].wrapping_add(key[1]) ^ 0x8000,
            SIGMA[2].wrapping_add(key[2]) ^ 0x8000,
            SIGMA[3].wrapping_add(key[3]) ^ 0x8000,
        ],
    )
};
/// Chunks in the longest Poly1305 run of the tests.
const MAC_CHUNKS: usize = 4;
/// The longest a task uses the unit without a fresh comparison.
pub const RETEST_MS: u64 = 60_000;

const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
/// Block counters of the full test: the ends of the range, its middle, and runs that wrap past 2^32 - 1.
const COUNTERS: [u32; 6] = [0, 1, 0x7fff_ffff, 0x8000_0000, 0xffff_fffd, 0xffff_ffff];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    /// No test has run yet: scalar.
    Untested,
    /// Agreed with the scalar code at the last test: the vector unit is used.
    On,
    /// Disagreed once: scalar for the rest of the boot.
    Failed,
    /// The image has no vector code for this chip: scalar.
    Absent,
}

impl Health {
    pub fn code(self) -> u32 {
        match self {
            Health::Untested => 0,
            Health::On => 1,
            Health::Failed => 2,
            Health::Absent => 3,
        }
    }

    fn from_code(c: u32) -> Health {
        match c {
            1 => Health::On,
            2 => Health::Failed,
            3 => Health::Absent,
            _ => Health::Untested,
        }
    }
}

/// What a test found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every comparison agreed; the number of runs compared.
    Passed(u32),
    /// The first run that differed.
    Mismatch {
        counter: u32,
        blocks: usize,
    },
    /// The first Poly1305 run that differed: where the data started in its sixteen bytes, and how many chunks.
    MacMismatch {
        skew: usize,
        chunks: usize,
    },
    /// The first one-call run that differed: where the input started in its sixteen bytes, and how many blocks.
    XorMismatch {
        skew: usize,
        blocks: usize,
    },
    Absent,
}

#[derive(Clone, Copy, Debug)]
pub struct Engine {
    health: Health,
    /// The unit's Poly1305 agreed too and is used.
    mac: bool,
    /// So did its ChaCha20 over a packet in one call.
    xor: bool,
    mismatches: u32,
    tests: u32,
    next_ms: u64,
    seed: u32,
    reported: Health,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    pub const fn new() -> Engine {
        Engine {
            health: Health::Untested,
            mac: false,
            xor: false,
            mismatches: 0,
            tests: 0,
            next_ms: 0,
            seed: 0x2545_f491,
            reported: Health::Untested,
        }
    }

    pub fn health(&self) -> Health {
        self.health
    }

    /// Comparisons that found a difference, and runs the unit refused after passing.
    pub fn mismatches(&self) -> u32 {
        self.mismatches
    }

    pub fn tests(&self) -> u32 {
        self.tests
    }

    /// The full test, when the task starts: every counter of `COUNTERS` with runs of 1 to `BATCH` blocks under six
    /// keys, all compared with the scalar code.
    pub fn start<V: VectorUnit>(&mut self, v: &mut V, now_ms: u64) -> Verdict {
        let mut runs = 0;
        for k in 0..6u32 {
            let (key, nonce) = match k {
                0 => ([0; 8], [0; 3]),
                1 => ([u32::MAX; 8], [u32::MAX; 3]),
                2 => EDGES,
                3 => EDGE_PAIRS,
                _ => self.material(),
            };
            for &c in &COUNTERS {
                for n in 1..=BATCH {
                    match compare(v, &key, &nonce, c, n) {
                        Some(true) => runs += 1,
                        Some(false) => {
                            return self.judge(
                                Verdict::Mismatch {
                                    counter: c,
                                    blocks: n,
                                },
                                now_ms,
                            );
                        }
                        None => return self.judge(Verdict::Absent, now_ms),
                    }
                }
            }
        }
        // Poly1305 four blocks at a time: every alignment of the data, one to four chunks, the largest key and
        // data there are and random ones, against the computation written out in ltegw-aead.
        let mut mac = true;
        'mac: for k in 0..4u32 {
            for skew in 0..16usize {
                for chunks in 1..=MAC_CHUNKS {
                    let hard = k < 2;
                    match self.compare_mac(v, hard, k % 2 == 0, skew, chunks) {
                        Some(true) => runs += 1,
                        Some(false) => {
                            return self.judge(Verdict::MacMismatch { skew, chunks }, now_ms);
                        }
                        None => {
                            mac = false;
                            break 'mac;
                        }
                    }
                }
            }
        }
        // ChaCha20 over a packet in one call: every alignment of the input, one to three blocks, with and without
        // the last block, from counter 0 and across the counter's wrap.
        let mut xor = true;
        'xor: for k in 0..3u32 {
            let (key, nonce) = if k == 0 { EDGES } else { self.material() };
            for skew in 0..16usize {
                for blocks in 1..=XOR_BLOCKS {
                    for tail in [true, false] {
                        let counter = if tail { 0 } else { 0xffff_fffe };
                        match self.compare_xor(v, &key, &nonce, counter, skew, blocks, tail) {
                            Some(true) => runs += 1,
                            Some(false) => {
                                return self.judge(Verdict::XorMismatch { skew, blocks }, now_ms);
                            }
                            None => {
                                xor = false;
                                break 'xor;
                            }
                        }
                    }
                }
            }
        }
        let verdict = self.judge(Verdict::Passed(runs), now_ms);
        self.mac = mac && self.health == Health::On;
        self.xor = xor && self.mac;
        verdict
    }

    /// Whether the unit's ChaCha20 over a packet in one call is in use. It is used only together with its
    /// Poly1305.
    pub fn xor(&self) -> bool {
        self.xor && self.mac()
    }

    // One one-call run from the unit against the scalar keystream: the two edge blocks, every output byte, and
    // that nothing past the output was written.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn compare_xor<V: VectorUnit>(
        &mut self,
        v: &mut V,
        key: &[u32; 8],
        nonce: &[u32; 3],
        counter: u32,
        skew: usize,
        blocks: usize,
        tail: bool,
    ) -> Option<bool> {
        const GUARD: Block = Block([0x5a5a_5a5a; 16]);
        let mut input = [0u8; XOR_BLOCKS * 64 + 32];
        for b in input.iter_mut() {
            *b = self.next_seed() as u8;
        }
        let data = input.get(skew..skew + blocks * 64 + 16)?;
        let mut ks = [Block::ZERO; XOR_BLOCKS + 2];
        Scalar.blocks(key, nonce, counter, ks.get_mut(..blocks + 2)?);
        let mut out = Aligned([0x5au8; XOR_BLOCKS * 64 + 16]);
        let mut edge = [GUARD; 2];
        let mut s = state(key, nonce, counter);
        let done = v.chacha20_xor(&s, data, out.0.get_mut(..blocks * 64)?, &mut edge, tail);
        s = Block::ZERO;
        core::hint::black_box(&mut s);
        if !done {
            return None;
        }
        let [first, last] = &edge;
        let mut ok = ks.first() == Some(first);
        ok &= if tail {
            ks.get(blocks + 1) == Some(last)
        } else {
            *last == GUARD
        };
        let stream = ks
            .iter()
            .skip(1)
            .flat_map(|b| b.0)
            .flat_map(u32::to_le_bytes);
        let (written, after) = out.0.split_at_checked(blocks * 64)?;
        for ((o, d), k) in written.iter().zip(data).zip(stream) {
            ok &= *o == *d ^ k;
        }
        ok &= after.iter().all(|b| *b == 0x5a);
        ks = [Block::ZERO; XOR_BLOCKS + 2];
        core::hint::black_box(&mut ks);
        Some(ok)
    }

    /// Whether the unit's Poly1305 is in use.
    pub fn mac(&self) -> bool {
        self.mac && self.health == Health::On
    }

    // One Poly1305 run from the unit and from the written-out computation. `hard` takes the key and the accumulator
    // with every bit set, and data of all ones on every other call.
    #[inline(never)]
    fn compare_mac<V: VectorUnit>(
        &mut self,
        v: &mut V,
        hard: bool,
        ones: bool,
        skew: usize,
        chunks: usize,
    ) -> Option<bool> {
        let mut r = [0xffu8; 16];
        let mut buf = [0xffu8; MAC_CHUNKS * 64 + 32];
        let mut h = [u32::MAX, u32::MAX, u32::MAX, u32::MAX, 4];
        if !hard {
            for b in r.iter_mut() {
                *b = self.next_seed() as u8;
            }
            for w in h.iter_mut().take(4) {
                *w = self.next_seed();
            }
            h[4] = self.next_seed() % 5;
        }
        if !(hard && ones) {
            for b in buf.iter_mut() {
                *b = self.next_seed() as u8;
            }
        }
        let mut t = Table::for_r(&r);
        let data = buf.get(skew..skew + chunks * 64 + 16)?;
        let (mut a, mut b) = (h, h);
        let want = poly4::chunks(&mut a, &t, data);
        let got = v.poly1305_chunks(&mut b, &t, data);
        t.wipe();
        (got != 0).then_some(got == want && a == b)
    }

    /// A small test when the unit is on and the last one is `RETEST_MS` old: a fresh key, a run that wraps the
    /// counter and one at a random counter. None when none was due.
    pub fn check<V: VectorUnit>(&mut self, v: &mut V, now_ms: u64) -> Option<Verdict> {
        if self.health != Health::On || now_ms < self.next_ms {
            return None;
        }
        let (key, nonce) = self.material();
        let c = self.next_seed();
        let n = MIN_BLOCKS + (c as usize) % (BATCH - MIN_BLOCKS + 1);
        if self.mac {
            let (skew, chunks) = (c as usize % 16, 1 + (c as usize >> 4) % MAC_CHUNKS);
            if self.compare_mac(v, false, false, skew, chunks) != Some(true) {
                return Some(self.judge(Verdict::MacMismatch { skew, chunks }, now_ms));
            }
        }
        if self.xor {
            let (skew, blocks) = (c as usize >> 8 & 15, 1 + (c as usize >> 12) % XOR_BLOCKS);
            if self.compare_xor(v, &key, &nonce, 0, skew, blocks, true) != Some(true) {
                return Some(self.judge(Verdict::XorMismatch { skew, blocks }, now_ms));
            }
        }
        let mut verdict = Verdict::Passed(2);
        for (counter, blocks) in [(0xffff_fffe, BATCH), (c, n)] {
            match compare(v, &key, &nonce, counter, blocks) {
                Some(true) => {}
                Some(false) => {
                    verdict = Verdict::Mismatch { counter, blocks };
                    break;
                }
                None => {
                    verdict = Verdict::Absent;
                    break;
                }
            }
        }
        Some(self.judge(verdict, now_ms))
    }

    fn judge(&mut self, v: Verdict, now_ms: u64) -> Verdict {
        self.tests = self.tests.wrapping_add(1);
        self.next_ms = now_ms.saturating_add(RETEST_MS);
        match v {
            Verdict::Passed(_) => {
                if self.health == Health::Untested {
                    self.health = Health::On;
                }
            }
            Verdict::Mismatch { .. }
            | Verdict::MacMismatch { .. }
            | Verdict::XorMismatch { .. } => {
                self.mismatches = self.mismatches.saturating_add(1);
                self.health = Health::Failed;
            }
            Verdict::Absent => {
                if self.health == Health::On {
                    self.refused();
                } else if self.health == Health::Untested {
                    self.health = Health::Absent;
                }
            }
        }
        v
    }

    /// The unit passed a test and then refused a run: counted like a difference, scalar from here on.
    fn refused(&mut self) {
        self.mismatches = self.mismatches.saturating_add(1);
        self.health = Health::Failed;
    }

    /// The health, when it changed since the last call: for the task to log.
    pub fn news(&mut self) -> Option<Health> {
        (self.health != self.reported).then(|| {
            self.reported = self.health;
            self.health
        })
    }

    /// The keystream source for one cipher step.
    pub fn source<'a, V: VectorUnit>(&'a mut self, v: &'a mut V) -> Source<'a, V> {
        Source { e: self, v }
    }

    /// Health, mismatches and tests in one word, for the worker to hand to the gateway: health in bits 0-1,
    /// mismatches (at most 0x3fff) in bits 2-15, tests (wrapping) in bits 16-31.
    pub fn word(&self) -> u32 {
        self.health.code() | self.mismatches.min(0x3fff) << 2 | (self.tests & 0xffff) << 16
    }

    /// The parts of a `word`.
    pub fn read_word(w: u32) -> (Health, u32, u32) {
        (Health::from_code(w & 3), (w >> 2) & 0x3fff, w >> 16)
    }

    fn next_seed(&mut self) -> u32 {
        let mut x = self.seed;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.seed = x;
        x
    }

    fn material(&mut self) -> ([u32; 8], [u32; 3]) {
        let mut key = [0u32; 8];
        let mut nonce = [0u32; 3];
        for w in key.iter_mut().chain(nonce.iter_mut()) {
            *w = self.next_seed();
        }
        (key, nonce)
    }
}

/// The input block of the block function.
pub(crate) fn state(key: &[u32; 8], nonce: &[u32; 3], counter: u32) -> Block {
    let mut s = Block::ZERO;
    for (d, w) in
        s.0.iter_mut()
            .zip(SIGMA.iter().chain(key).chain(&[counter]).chain(nonce))
    {
        *d = *w;
    }
    s
}

/// One run of `n` blocks from the unit and from the scalar code: whether they agree, None when the unit refused.
/// Kept out of line so that its buffers take stack only while a test runs.
#[inline(never)]
fn compare<V: VectorUnit>(
    v: &mut V,
    key: &[u32; 8],
    nonce: &[u32; 3],
    counter: u32,
    n: usize,
) -> Option<bool> {
    let mut a = [Block::ZERO; BATCH];
    let mut b = [Block::ZERO; BATCH];
    let mut s = state(key, nonce, counter);
    let (va, vb) = (a.get_mut(..n)?, b.get_mut(..n)?);
    let done = v.chacha20_blocks(&s, va);
    Scalar.blocks(key, nonce, counter, vb);
    let same = va == vb;
    a = [Block::ZERO; BATCH];
    b = [Block::ZERO; BATCH];
    s = Block::ZERO;
    core::hint::black_box((&mut a, &mut b, &mut s));
    done.then_some(same)
}

/// The keystream of one cipher step: the vector unit's while it is on and the run is long enough, else the scalar
/// code's.
pub struct Source<'a, V: VectorUnit> {
    e: &'a mut Engine,
    v: &'a mut V,
}

impl<V: VectorUnit> Keystream for Source<'_, V> {
    fn blocks(&mut self, key: &[u32; 8], nonce: &[u32; 3], counter: u32, out: &mut [Block]) {
        if self.e.health == Health::On && out.len() >= MIN_BLOCKS {
            let mut s = state(key, nonce, counter);
            let done = self.v.chacha20_blocks(&s, out);
            s = Block::ZERO;
            core::hint::black_box(&mut s);
            if done {
                return;
            }
            self.e.refused();
        }
        Scalar.blocks(key, nonce, counter, out);
    }

    fn has_poly(&self) -> bool {
        self.e.mac()
    }

    fn has_xor(&self) -> bool {
        self.e.xor()
    }

    fn xor(
        &mut self,
        key: &[u32; 8],
        nonce: &[u32; 3],
        input: &[u8],
        output: &mut [u8],
        edge: &mut [Block; 2],
        tail: bool,
    ) -> bool {
        if !self.e.xor() {
            return false;
        }
        let mut s = state(key, nonce, 0);
        let done = self.v.chacha20_xor(&s, input, output, edge, tail);
        s = Block::ZERO;
        core::hint::black_box(&mut s);
        done
    }

    fn poly_chunks(&mut self, h: &mut [u32; 5], table: &Table, data: &[u8]) -> usize {
        if !self.e.mac() {
            return 0;
        }
        let n = self.v.poly1305_chunks(h, table, data);
        if n == 0 && data.len() >= 80 {
            self.e.refused();
        }
        n
    }
}
