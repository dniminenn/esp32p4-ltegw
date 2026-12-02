//! Where the ChaCha20 keystream comes from. The cipher asks a [`Keystream`] for whole 64-byte blocks, a few at a
//! time; [`Scalar`] computes them here, and a user may supply another source (the firmware's vector unit). Such a
//! unit may also take Poly1305 four blocks at a time.

use crate::chacha;
use crate::poly4::Table;

/// One keystream block as sixteen words (little-endian, they are the 64 bytes). Aligned to 16 bytes so that a
/// vector unit can load and store it whole.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block(pub [u32; 16]);

impl Block {
    pub const ZERO: Block = Block([0; 16]);
}

const _: () = assert!(core::mem::size_of::<Block>() == 64 && core::mem::align_of::<Block>() == 16);

/// Blocks asked for in one call, at most. On the board the 22 blocks of a 1300-byte packet took the
/// vector unit 76 us in runs of 4 and 72 us in runs of 8.
pub const BATCH: usize = 8;

/// A source of ChaCha20 keystream (RFC 8439 section 2.3).
pub trait Keystream {
    /// Fills `out` with the blocks for `counter`, `counter + 1`, ... (wrapping), under `key` and `nonce` as
    /// little-endian words. `out` is never longer than [`BATCH`].
    fn blocks(&mut self, key: &[u32; 8], nonce: &[u32; 3], counter: u32, out: &mut [Block]);

    /// Whether [`Keystream::poly_chunks`] does anything. The cipher builds the table only if so.
    fn has_poly(&self) -> bool {
        false
    }

    /// Absorbs whole 64-byte chunks from the start of `data` into the Poly1305 accumulator `h` and returns how
    /// many, exactly as [`crate::poly4::chunks`] does, or none at all and 0. The cipher absorbs whatever is left
    /// itself. It may read up to sixteen bytes past the chunks it takes, never past `data`.
    fn poly_chunks(&mut self, _h: &mut [u32; 5], _table: &Table, _data: &[u8]) -> usize {
        0
    }

    /// Whether [`Keystream::xor`] does anything.
    fn has_xor(&self) -> bool {
        false
    }

    /// ChaCha20 over a message in one go, with no keystream handed back. The block for counter 0 goes to `edge[0]`;
    /// the blocks from counter 1 on are XORed with the first `output.len()` bytes of `input` and written to
    /// `output`, a whole number of 64-byte blocks; and if `tail`, the block after those goes to `edge[1]`. `input`
    /// is at least sixteen bytes longer than `output`, and those bytes may be read. False when it was not done, with
    /// `output` and `edge` in any state: the caller then does all of it the ordinary way.
    fn xor(
        &mut self,
        _key: &[u32; 8],
        _nonce: &[u32; 3],
        _input: &[u8],
        _output: &mut [u8],
        _edge: &mut [Block; 2],
        _tail: bool,
    ) -> bool {
        false
    }
}

/// The block function of this crate, one block at a time.
#[derive(Clone, Copy, Debug, Default)]
pub struct Scalar;

impl Keystream for Scalar {
    fn blocks(&mut self, key: &[u32; 8], nonce: &[u32; 3], counter: u32, out: &mut [Block]) {
        let mut n = counter;
        for b in out {
            chacha::block(&mut b.0, key, n, nonce);
            n = n.wrapping_add(1);
        }
    }
}

/// The blocks one message needs, in order, fetched from the source a batch at a time.
pub(crate) struct Stream<'a, K: Keystream + ?Sized> {
    src: &'a mut K,
    key: &'a [u32; 8],
    nonce: &'a [u32; 3],
    buf: [Block; BATCH],
    at: usize,
    len: usize,
    counter: u32,
    left: usize,
}

impl<'a, K: Keystream + ?Sized> Stream<'a, K> {
    /// `total` blocks from counter 0 on.
    pub(crate) fn new(
        src: &'a mut K,
        key: &'a [u32; 8],
        nonce: &'a [u32; 3],
        total: usize,
    ) -> Self {
        Stream {
            src,
            key,
            nonce,
            buf: [Block::ZERO; BATCH],
            at: 0,
            len: 0,
            counter: 0,
            left: total,
        }
    }

    #[cfg(feature = "unaligned")]
    pub(crate) fn src(&mut self) -> &mut K {
        self.src
    }

    /// The next block; zeros once `total` have been taken.
    #[inline(always)]
    pub(crate) fn next(&mut self) -> &Block {
        if self.at >= self.len {
            self.refill();
        }
        let i = self.at;
        self.at += 1;
        self.buf.get(i).unwrap_or(&Block::ZERO)
    }

    #[inline(never)]
    fn refill(&mut self) {
        // Never leaves a single block for a call of its own when more than one is due: a vector source does a lone
        // block no faster than the scalar code.
        let take = if self.left > BATCH && self.left < BATCH + 2 {
            self.left - 2
        } else {
            self.left.min(BATCH)
        };
        if let Some(out) = self.buf.get_mut(..take) {
            self.src.blocks(self.key, self.nonce, self.counter, out);
        }
        self.at = 0;
        self.len = take;
        self.left -= take;
        self.counter = self.counter.wrapping_add(take as u32);
    }

    /// Zeroes the keystream still held.
    pub(crate) fn wipe(&mut self) {
        self.buf = [Block::ZERO; BATCH];
        core::hint::black_box(&mut self.buf);
    }
}
