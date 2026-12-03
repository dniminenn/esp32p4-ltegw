//! ChaCha20-Poly1305 AEAD (RFC 8439) tuned for the ESP32-P4 (rv32imafc, no bit-manipulation).
//!
//! One pass per 64-byte stretch: each word is loaded once, XORed with the keystream, stored, and
//! the ciphertext word goes straight into Poly1305. `open` decrypts while it authenticates and
//! zeroes the plaintext it wrote if the tag does not match. The keystream comes from a
//! [`Keystream`]: `seal` and `open` use the [`Scalar`] one here, `seal_with` and `open_with` take
//! the caller's.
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

mod chacha;
mod keystream;
mod poly1305;
pub mod poly4;
#[cfg(test)]
mod tests;

use keystream::Stream;
pub use keystream::{BATCH, Block, Keystream, Scalar};
use poly1305::{Poly1305, words};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

/// RFC 8439 limit on the plaintext: 2^32 - 1 blocks of 64 bytes (the first block keys Poly1305).
const MAX_LEN: u64 = ((1 << 32) - 1) * 64;

/// Bytes of stack zeroed after each call. It must exceed the deepest stack that `seal_inner` /
/// `open_inner` and their callees use, keystream source included (1264 bytes in the RISC-V
/// firmware build).
const SCRUB_LEN: usize = 1408;
/// The same for a message that Poly1305 took four blocks at a time: the table of key multiples and what builds
/// it lie on the stack as well.
#[cfg(feature = "unaligned")]
const SCRUB_WIDE: usize = 2304;

/// out receives ciphertext followed by the 16-byte tag; returns its length (plain.len() + 16), None if out is too small.
pub fn seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plain: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    seal_with(&mut Scalar, key, nonce, aad, plain, out)
}

/// sealed is ciphertext followed by the tag; on success out receives the plaintext and its length is returned. On failure (bad tag, sealed shorter than a tag, out too small) None, and out holds no plaintext.
pub fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    open_with(&mut Scalar, key, nonce, aad, sealed, out)
}

/// [`seal`] with the keystream from `ks`.
pub fn seal_with<K: Keystream + ?Sized>(
    ks: &mut K,
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plain: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let len = plain.len().checked_add(TAG_LEN)?;
    if plain.len() as u64 > MAX_LEN {
        return None;
    }
    let (ct, rest) = out.split_at_mut_checked(plain.len())?;
    let (tag, _) = rest.split_first_chunk_mut::<TAG_LEN>()?;
    seal_inner(ks, key, nonce, aad, plain, ct, tag);
    scrub(plain.len());
    Some(len)
}

/// [`open`] with the keystream from `ks`.
pub fn open_with<K: Keystream + ?Sized>(
    ks: &mut K,
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let len = sealed.len().checked_sub(TAG_LEN)?;
    if len as u64 > MAX_LEN {
        return None;
    }
    let (ct, tag) = sealed.split_at_checked(len)?;
    let tag: &[u8; TAG_LEN] = tag.try_into().ok()?;
    let pt = out.get_mut(..len)?;
    let ok = open_inner(ks, key, nonce, aad, ct, tag, pt);
    scrub(len);
    ok.then_some(len)
}

#[inline(never)]
fn seal_inner<K: Keystream + ?Sized>(
    ks: &mut K,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
    ct: &mut [u8],
    tag: &mut [u8; 16],
) {
    let t = run(ks, true, key, nonce, aad, plain, ct);
    for (o, w) in tag.as_chunks_mut::<4>().0.iter_mut().zip(t) {
        *o = w.to_le_bytes();
    }
}

#[inline(never)]
fn open_inner<K: Keystream + ?Sized>(
    ks: &mut K,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
    tag: &[u8; 16],
    pt: &mut [u8],
) -> bool {
    let t = run(ks, false, key, nonce, aad, ct, pt);
    let mut diff = 0;
    for (a, b) in t.iter().zip(words(tag)) {
        diff |= a ^ b;
    }
    // Only the verdict is public; the black box keeps the comparison from ending early.
    let ok = core::hint::black_box(diff) == 0;
    if !ok {
        pt.fill(0);
    }
    ok
}

/// Zeroes the stack below the caller, where `seal_inner` / `open_inner` and their callees had their
/// frames and spills. One fill: the black box makes the compiler write the zeroes out, and on the gateway a fill
/// of this size runs on the vector unit.
#[inline(never)]
fn scrub_stack() {
    let z = [0u32; SCRUB_LEN / 4];
    core::hint::black_box(&z);
}

/// Deeper, after a message long enough for four blocks at a time.
#[cfg(feature = "unaligned")]
#[inline(never)]
fn scrub_wide() {
    let z = [0u32; SCRUB_WIDE / 4];
    core::hint::black_box(&z);
}

#[inline(always)]
fn scrub(len: usize) {
    #[cfg(feature = "unaligned")]
    if len >= WIDE_MIN {
        return scrub_wide();
    }
    let _ = len;
    scrub_stack();
}

/// Key and nonce as little-endian words.
struct Key {
    key: [u32; 8],
    nonce: [u32; 3],
}

/// Encrypts (`seal`) or decrypts `input` into `output` (same length) and returns the tag words.
///
/// Block 0 keys Poly1305; the data uses blocks 1.., one per 64 bytes. All of them come from `src`
/// in order, a batch at a time.
#[inline(never)]
fn run<K: Keystream + ?Sized>(
    src: &mut K,
    seal: bool,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    input: &[u8],
    output: &mut [u8],
) -> [u32; 4] {
    let mut k = Key {
        key: [0; 8],
        nonce: [0; 3],
    };
    for (w, b) in k.key.iter_mut().zip(key.as_chunks::<4>().0) {
        *w = u32::from_le_bytes(*b);
    }
    for (w, b) in k.nonce.iter_mut().zip(nonce.as_chunks::<4>().0) {
        *w = u32::from_le_bytes(*b);
    }
    #[cfg(feature = "unaligned")]
    if let Some(t) = whole(src, seal, &k, aad, input, output) {
        k.key = [0; 8];
        core::hint::black_box(&mut k);
        return t;
    }
    let total = input.len().div_ceil(BLOCK).saturating_add(1);
    let mut s = Stream::new(src, &k.key, &k.nonce, total);
    let [r0, r1, r2, r3, s0, s1, s2, s3, ..] = s.next().0;
    let mut p = Poly1305::new([r0, r1, r2, r3]);
    p.padded(aad);

    let sel = 0u32.wrapping_sub(u32::from(seal));
    let whole = input.len() - input.len() % BLOCK;
    #[cfg(feature = "unaligned")]
    let wide = wide(seal, &mut s, &mut p, input, output, whole);
    #[cfg(not(feature = "unaligned"))]
    let wide = false;
    if let (Some((iw, ir)), Some((ow, or))) = (
        input.split_at_checked(whole),
        output.split_at_mut_checked(whole),
    ) {
        if !wide {
            blocks(sel, &mut s, &mut p, iw, ow);
        }
        if !ir.is_empty() {
            rest(seal, sel, s.next(), &mut p, ir, or);
        }
    }
    s.wipe();
    let a = aad.len() as u64;
    let c = input.len() as u64;
    p.absorb([a as u32, (a >> 32) as u32, c as u32, (c >> 32) as u32]);
    let t = p.finish([s0, s1, s2, s3]);

    k.key = [0; 8];
    p = Poly1305::default();
    core::hint::black_box((&mut k, &mut p));
    t
}

/// Bytes of keystream in a block.
const BLOCK: usize = 64;

/// 64 bytes the compiler knows to be 4-byte aligned, so it reads and writes them a word at a time.
/// Unless told otherwise (feature `unaligned`) the compiler splits a word at an unknown address
/// into bytes, and packet data sits at any offset: each block is copied in and out with `memcpy`.
#[cfg(not(feature = "unaligned"))]
#[repr(C, align(4))]
struct Words([u8; BLOCK]);

/// The whole 64-byte blocks: each word is loaded once, XORed with the keystream, stored, and the
/// ciphertext word goes straight into Poly1305. `sel` is all ones to seal (Poly1305 takes the
/// output word) and 0 to open (it takes the input word).
///
/// One copy serves both directions: the mask costs two instructions a word, a second copy of this
/// loop about 1.8 KB of flash and cache.
#[cfg(not(feature = "unaligned"))]
#[inline(never)]
fn blocks<K: Keystream + ?Sized>(
    sel: u32,
    s: &mut Stream<'_, K>,
    poly: &mut Poly1305,
    input: &[u8],
    output: &mut [u8],
) {
    // Locals do not escape, so the Poly1305 state can stay in registers.
    let mut p = core::mem::take(poly);
    // Keeps LLVM from specialising the loop into two copies again.
    let sel = core::hint::black_box(sel);
    let mut w = Words([0; BLOCK]);
    for (i, o) in input
        .as_chunks::<BLOCK>()
        .0
        .iter()
        .zip(output.as_chunks_mut::<BLOCK>().0)
    {
        let ks = s.next();
        w.0 = *i;
        for (q, k) in
            w.0.as_chunks_mut::<16>()
                .0
                .iter_mut()
                .zip(ks.0.as_chunks::<4>().0)
        {
            let mut m = [0u32; 4];
            for ((b, k), m) in q.as_chunks_mut::<4>().0.iter_mut().zip(k).zip(m.iter_mut()) {
                let x = u32::from_le_bytes(*b);
                *b = (x ^ k).to_le_bytes();
                *m = x ^ (k & sel);
            }
            p.block(m, 1);
        }
        *o = w.0;
    }
    w.0 = [0; BLOCK];
    core::hint::black_box(&mut w);
    *poly = p;
}

/// The same with the words taken from the packet and put back in place: no copies.
#[cfg(feature = "unaligned")]
#[inline(never)]
fn blocks<K: Keystream + ?Sized>(
    sel: u32,
    s: &mut Stream<'_, K>,
    poly: &mut Poly1305,
    input: &[u8],
    output: &mut [u8],
) {
    let mut p = core::mem::take(poly);
    let sel = core::hint::black_box(sel);
    for (i, o) in input
        .as_chunks::<BLOCK>()
        .0
        .iter()
        .zip(output.as_chunks_mut::<BLOCK>().0)
    {
        let ks = s.next();
        for ((i, o), k) in i
            .as_chunks::<16>()
            .0
            .iter()
            .zip(o.as_chunks_mut::<16>().0)
            .zip(ks.0.as_chunks::<4>().0)
        {
            let mut m = [0u32; 4];
            for (((i, o), k), m) in i
                .as_chunks::<4>()
                .0
                .iter()
                .zip(o.as_chunks_mut::<4>().0)
                .zip(k)
                .zip(m.iter_mut())
            {
                let x = u32::from_le_bytes(*i);
                *o = (x ^ k).to_le_bytes();
                *m = x ^ (k & sel);
            }
            p.block(m, 1);
        }
    }
    *poly = p;
}

/// Whole blocks from here up are worth the table that four blocks at a time need.
#[cfg(feature = "unaligned")]
const WIDE_MIN: usize = 6 * BLOCK;

/// The first `whole` bytes with Poly1305 taken four blocks at a time by the source's unit, when it has one and the
/// message is long enough. False when nothing was done. The unit takes the ciphertext as it lies in the packet: the
/// output after it is written when sealing, the input before it is read when opening.
#[cfg(feature = "unaligned")]
#[inline(never)]
fn wide<K: Keystream + ?Sized>(
    seal: bool,
    s: &mut Stream<'_, K>,
    p: &mut Poly1305,
    input: &[u8],
    output: &mut [u8],
    whole: usize,
) -> bool {
    if whole < WIDE_MIN || !s.src().has_poly() {
        return false;
    }
    let (Some(iw), true) = (input.get(..whole), output.len() >= whole) else {
        return false;
    };
    let mut t = poly4::Table::ZERO;
    t.set_powers(&p.powers());
    let mut h = p.h();
    if seal && let Some(ow) = output.get_mut(..whole) {
        xor_blocks(s, iw, ow);
    }
    let ct: &[u8] = if seal { output } else { input };
    let n = s.src().poly_chunks(&mut h, &t, ct).min(whole / BLOCK);
    p.set_h(h);
    t.wipe();
    if let Some(left) = ct.get(n * BLOCK..whole) {
        for b in left.as_chunks::<16>().0 {
            p.absorb(words(b));
        }
    }
    if !seal && let Some(ow) = output.get_mut(..whole) {
        xor_blocks(s, iw, ow);
    }
    true
}

/// The message through a source that does ChaCha20 over a packet in one call and Poly1305 four blocks at a time: no
/// keystream buffer and no word loop. None when the source or the message does not allow it, with nothing in
/// `output` to rely on; the caller then starts over the ordinary way.
#[cfg(feature = "unaligned")]
#[inline(never)]
fn whole<K: Keystream + ?Sized>(
    src: &mut K,
    seal: bool,
    k: &Key,
    aad: &[u8],
    input: &[u8],
    output: &mut [u8],
) -> Option<[u32; 4]> {
    let len = input.len();
    // The source reads sixteen bytes past the blocks it takes, so with nothing after the last block that one is
    // left for `rest`, which takes up to a whole block.
    let n = match len % BLOCK {
        0 => (len / BLOCK).checked_sub(1)?,
        16.. => len / BLOCK,
        _ => return None,
    };
    if n * BLOCK < WIDE_MIN || output.len() < len || !src.has_xor() || !src.has_poly() {
        return None;
    }
    let mut edge = [Block::ZERO; 2];
    if !src.xor(
        &k.key,
        &k.nonce,
        input,
        output.get_mut(..n * BLOCK)?,
        &mut edge,
        true,
    ) {
        edge = [Block::ZERO; 2];
        core::hint::black_box(&mut edge);
        return None;
    }
    let [first, last] = &edge;
    let [r0, r1, r2, r3, s0, s1, s2, s3, ..] = first.0;
    let mut p = Poly1305::new([r0, r1, r2, r3]);
    p.padded(aad);
    let mut t = poly4::Table::ZERO;
    t.set_powers(&p.powers());
    let mut h = p.h();
    // The ciphertext as it lies: what was just written when sealing, what came in when opening. The unit reads
    // sixteen bytes past its chunks, which are there in either.
    let ct: &[u8] = if seal { output } else { input };
    let ct = ct.get(..len)?;
    let c = src.poly_chunks(&mut h, &t, ct).min(n);
    p.set_h(h);
    t.wipe();
    for b in ct.get(c * BLOCK..n * BLOCK)?.as_chunks::<16>().0 {
        p.absorb(words(b));
    }
    let sel = 0u32.wrapping_sub(u32::from(seal));
    rest(
        seal,
        sel,
        last,
        &mut p,
        input.get(n * BLOCK..)?,
        output.get_mut(n * BLOCK..len)?,
    );
    let a = aad.len() as u64;
    let l = len as u64;
    p.absorb([a as u32, (a >> 32) as u32, l as u32, (l >> 32) as u32]);
    let tag = p.finish([s0, s1, s2, s3]);
    edge = [Block::ZERO; 2];
    p = Poly1305::default();
    core::hint::black_box((&mut edge, &mut p));
    Some(tag)
}

/// Whole 64-byte blocks XORed with the keystream, a word at a time in place.
#[cfg(feature = "unaligned")]
#[inline(never)]
fn xor_blocks<K: Keystream + ?Sized>(s: &mut Stream<'_, K>, input: &[u8], output: &mut [u8]) {
    for (i, o) in input
        .as_chunks::<BLOCK>()
        .0
        .iter()
        .zip(output.as_chunks_mut::<BLOCK>().0)
    {
        let ks = s.next();
        for ((i, o), k) in i
            .as_chunks::<4>()
            .0
            .iter()
            .zip(o.as_chunks_mut::<4>().0)
            .zip(&ks.0)
        {
            *o = (u32::from_le_bytes(*i) ^ k).to_le_bytes();
        }
    }
}

/// The last partial block (1 to 63 bytes) with keystream block `ks`: whole 16-byte quarters, then
/// the tail.
#[inline(never)]
fn rest(seal: bool, sel: u32, ks: &Block, p: &mut Poly1305, input: &[u8], output: &mut [u8]) {
    let (iq, it) = input.as_chunks::<16>();
    let (oq, ot) = output.as_chunks_mut::<16>();
    let mut kq = ks.0.as_chunks::<4>().0.iter();
    for ((i, o), k) in iq.iter().zip(oq).zip(&mut kq) {
        let mut m = [0u32; 4];
        for (((i, o), k), m) in i
            .as_chunks::<4>()
            .0
            .iter()
            .zip(o.as_chunks_mut::<4>().0)
            .zip(k)
            .zip(m.iter_mut())
        {
            let x = u32::from_le_bytes(*i);
            *o = (x ^ k).to_le_bytes();
            *m = x ^ (k & sel);
        }
        p.block(m, 1);
    }
    if !it.is_empty()
        && let Some(k) = kq.next()
    {
        p.absorb(tail(seal, k, it, ot));
    }
}

/// The last partial 16-byte piece: XORs `input` with `k` into `output` and returns the zero-padded
/// ciphertext words.
#[inline(never)]
fn tail(seal: bool, k: &[u32; 4], input: &[u8], output: &mut [u8]) -> [u32; 4] {
    let mut buf = [0u8; 16];
    for (b, x) in buf.iter_mut().zip(input) {
        *b = *x;
    }
    let w = words(&buf);
    let mut x = [0u8; 16];
    for ((x, w), k) in x.as_chunks_mut::<4>().0.iter_mut().zip(w).zip(k) {
        *x = (w ^ k).to_le_bytes();
    }
    for (o, x) in output.iter_mut().zip(x) {
        *o = x;
    }
    if seal {
        for (b, x) in buf.iter_mut().zip(x).take(input.len()) {
            *b = x;
        }
    }
    let c = words(&buf);
    buf = [0; 16];
    x = [0; 16];
    core::hint::black_box((&mut buf, &mut x));
    c
}
