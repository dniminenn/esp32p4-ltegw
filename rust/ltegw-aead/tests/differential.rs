//! Differential tests against RustCrypto `chacha20poly1305` 0.11.0, plus a no-panic fuzz run.
//! Run with `cargo test --release`; the debug build runs a reduced sample. Every `seal` and `open`
//! is also done through `seal_with` / `open_with` with a keystream source built on RustCrypto's
//! `chacha20`, and the two must agree.
#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit};
use ltegw_aead::{Block, Keystream, TAG_LEN, open, open_with, seal, seal_with};
use std::sync::atomic::{AtomicU64, Ordering};

/// SplitMix64: deterministic, seeded per test and per worker.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn fill(&mut self, b: &mut [u8]) {
        for c in b.chunks_mut(8) {
            let r = self.next().to_le_bytes();
            c.copy_from_slice(&r[..c.len()]);
        }
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0u8; N];
        self.fill(&mut b);
        b
    }
    fn vec(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.fill(&mut v);
        v
    }
}

fn ref_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut buf = plain.to_vec();
    let tag = ChaCha20Poly1305::new(key.into())
        .encrypt_inout_detached(nonce.into(), aad, buf.as_mut_slice().into())
        .unwrap();
    buf.extend_from_slice(&tag);
    buf
}

fn ref_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let (ct, tag) = sealed.split_at(sealed.len().checked_sub(TAG_LEN)?);
    let mut buf = ct.to_vec();
    let tag: [u8; 16] = tag.try_into().unwrap();
    ChaCha20Poly1305::new(key.into())
        .decrypt_inout_detached(nonce.into(), aad, buf.as_mut_slice().into(), (&tag).into())
        .ok()?;
    Some(buf)
}

/// Keystream from RustCrypto's `chacha20`: the blocks this crate's own code would compute, made
/// another way.
struct Reference;

impl Keystream for Reference {
    fn blocks(&mut self, key: &[u32; 8], nonce: &[u32; 3], counter: u32, out: &mut [Block]) {
        let k: Vec<u8> = key.iter().flat_map(|w| w.to_le_bytes()).collect();
        let n: Vec<u8> = nonce.iter().flat_map(|w| w.to_le_bytes()).collect();
        let k: [u8; 32] = k.try_into().unwrap();
        let n: [u8; 12] = n.try_into().unwrap();
        let mut c = chacha20::ChaCha20::new(&k.into(), &n.into());
        c.seek(u64::from(counter) * 64);
        let mut bytes = vec![0u8; 64 * out.len()];
        c.apply_keystream(&mut bytes);
        for (b, chunk) in out.iter_mut().zip(bytes.chunks(64)) {
            for (w, c) in b.0.iter_mut().zip(chunk.chunks(4)) {
                *w = u32::from_le_bytes(c.try_into().unwrap());
            }
        }
    }
}

fn my_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; plain.len() + TAG_LEN];
    assert_eq!(
        seal(key, nonce, aad, plain, &mut out),
        Some(plain.len() + TAG_LEN)
    );
    let mut other = vec![0u8; plain.len() + TAG_LEN];
    assert_eq!(
        seal_with(&mut Reference, key, nonce, aad, plain, &mut other),
        Some(plain.len() + TAG_LEN)
    );
    assert_eq!(out, other, "seal_with(Reference) differs");
    out
}

/// Opens with `open`, checking that a failure leaves no plaintext: `out` starts as 0xa5 and must
/// end either untouched or zero.
fn my_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let n = sealed.len().saturating_sub(TAG_LEN);
    let mut out = vec![0xa5u8; n];
    let mut other = vec![0xa5u8; n];
    let r = open(key, nonce, aad, sealed, &mut out);
    assert_eq!(
        open_with(&mut Reference, key, nonce, aad, sealed, &mut other),
        r,
        "open_with(Reference) differs"
    );
    assert_eq!(out, other, "open_with(Reference) left other bytes");
    match r {
        Some(len) => {
            assert_eq!(len, n);
            Some(out)
        }
        None => {
            assert!(
                out.iter().all(|&b| b == 0) || out.iter().all(|&b| b == 0xa5),
                "failed open left data in out"
            );
            None
        }
    }
}

/// Keystream from block counter 1, to build plaintexts with a chosen ciphertext.
fn keystream(key: &[u8; 32], nonce: &[u8; 12], n: usize) -> Vec<u8> {
    let mut c = chacha20::ChaCha20::new(key.into(), nonce.into());
    c.seek(64u64);
    let mut v = vec![0u8; n];
    c.apply_keystream(&mut v);
    v
}

/// Runs `f(seed, index)` for `0..n` on all cores.
fn parallel(n: u64, f: impl Fn(&mut Rng, u64) + Sync) {
    let next = AtomicU64::new(0);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= n {
                        break;
                    }
                    let mut rng = Rng(i.wrapping_mul(0x2545_f491_4f6c_dd1d) ^ 0x1234_5678);
                    f(&mut rng, i);
                }
            });
        }
    });
}

const MAX_PLAIN: usize = 2048;
const MAX_AAD: usize = 64;
const COMBOS: u64 = ((MAX_PLAIN + 1) * (MAX_AAD + 1)) as u64;

/// Cases per (plaintext length, aad length) pair: 16 in release (2,131,264 cases), 1 in debug.
fn reps() -> u64 {
    if cfg!(debug_assertions) { 1 } else { 16 }
}

static CASES: AtomicU64 = AtomicU64::new(0);

/// Every plaintext length 0..=2048 with every aad length 0..=64, random keys, nonces and data:
/// `seal` is byte-identical to the reference and `open` returns the reference plaintext.
#[test]
fn all_lengths_match_reference() {
    let reps = reps();
    parallel(COMBOS * reps, |rng, i| {
        let combo = i / reps;
        let pl = (combo % (MAX_PLAIN as u64 + 1)) as usize;
        let al = (combo / (MAX_PLAIN as u64 + 1)) as usize;
        let key = rng.bytes::<32>();
        let nonce = rng.bytes::<12>();
        let aad = rng.vec(al);
        let plain = rng.vec(pl);
        let sealed = ref_seal(&key, &nonce, &aad, &plain);
        assert_eq!(
            my_seal(&key, &nonce, &aad, &plain),
            sealed,
            "seal pl={pl} al={al}"
        );
        assert_eq!(
            my_open(&key, &nonce, &aad, &sealed).as_deref(),
            Some(&plain[..]),
            "open pl={pl} al={al}"
        );
        CASES.fetch_add(1, Ordering::Relaxed);
    });
    let n = CASES.load(Ordering::Relaxed);
    println!("all_lengths_match_reference: {n} cases");
    assert_eq!(n, COMBOS * reps);
}

/// For every length pair: every single-bit flip of the tag where the aad length is one of a few
/// values, and on every pair a sample of flips in ciphertext, aad, nonce and key. Both
/// implementations must reject each one.
#[test]
fn tampering_is_rejected() {
    let checked = AtomicU64::new(0);
    parallel(COMBOS, |rng, combo| {
        let pl = (combo % (MAX_PLAIN as u64 + 1)) as usize;
        let al = (combo / (MAX_PLAIN as u64 + 1)) as usize;
        let key = rng.bytes::<32>();
        let nonce = rng.bytes::<12>();
        let aad = rng.vec(al);
        let plain = rng.vec(pl);
        let sealed = my_seal(&key, &nonce, &aad, &plain);
        let reject = |k: &[u8; 32], n: &[u8; 12], a: &[u8], s: &[u8]| {
            assert!(my_open(k, n, a, s).is_none(), "accepted pl={pl} al={al}");
            assert!(ref_open(k, n, a, s).is_none(), "reference accepted");
            checked.fetch_add(1, Ordering::Relaxed);
        };
        let all_tag_bits =
            matches!(al, 0 | 1 | 12 | 15 | 16 | 17 | 32 | 64) || pl.is_multiple_of(61);
        if all_tag_bits && !cfg!(debug_assertions) {
            for bit in 0..128 {
                let mut s = sealed.clone();
                s[pl + bit / 8] ^= 1 << (bit % 8);
                reject(&key, &nonce, &aad, &s);
            }
        } else {
            let bit = rng.below(128);
            let mut s = sealed.clone();
            s[pl + bit / 8] ^= 1 << (bit % 8);
            reject(&key, &nonce, &aad, &s);
        }
        for _ in 0..if pl > 0 { 4 } else { 0 } {
            let mut s = sealed.clone();
            s[rng.below(pl)] ^= 1 << rng.below(8);
            reject(&key, &nonce, &aad, &s);
        }
        if al > 0 {
            let mut a = aad.clone();
            a[rng.below(al)] ^= 1 << rng.below(8);
            reject(&key, &nonce, &a, &sealed);
        }
        let mut n = nonce;
        n[rng.below(12)] ^= 1 << rng.below(8);
        reject(&key, &n, &aad, &sealed);
        let mut k = key;
        k[rng.below(32)] ^= 1 << rng.below(8);
        reject(&k, &nonce, &aad, &sealed);
        // aad moved into the ciphertext or dropped: different lengths must not verify.
        if al > 0 {
            reject(&key, &nonce, &aad[..al - 1], &sealed);
        }
    });
    println!(
        "tampering_is_rejected: {} rejected forgeries",
        checked.load(Ordering::Relaxed)
    );
}

/// Truncated and extended inputs, and output buffers one byte too small, on lengths around the
/// 16- and 64-byte boundaries.
#[test]
fn truncation_and_buffer_sizes() {
    let mut rng = Rng(7);
    let lens: Vec<usize> = (0..=200)
        .chain([
            255, 256, 257, 1299, 1300, 1301, 1419, 1420, 1421, 2047, 2048,
        ])
        .collect();
    for &pl in &lens {
        for al in [0, 1, 32] {
            let key = rng.bytes::<32>();
            let nonce = rng.bytes::<12>();
            let aad = rng.vec(al);
            let plain = rng.vec(pl);
            let sealed = my_seal(&key, &nonce, &aad, &plain);
            for cut in 1..=sealed.len().min(40) {
                let s = &sealed[..sealed.len() - cut];
                assert!(my_open(&key, &nonce, &aad, s).is_none());
                assert!(ref_open(&key, &nonce, &aad, s).is_none());
            }
            let mut longer = sealed.clone();
            longer.push(0);
            assert!(my_open(&key, &nonce, &aad, &longer).is_none());

            // seal: out one byte short is refused and untouched; longer out keeps its tail.
            let mut out = vec![0x5au8; pl + TAG_LEN - 1];
            assert_eq!(seal(&key, &nonce, &aad, &plain, &mut out), None);
            assert!(out.iter().all(|&b| b == 0x5a));
            let mut out = vec![0x5au8; pl + TAG_LEN + 3];
            assert_eq!(
                seal(&key, &nonce, &aad, &plain, &mut out),
                Some(pl + TAG_LEN)
            );
            assert_eq!(out[..pl + TAG_LEN], sealed[..]);
            assert_eq!(out[pl + TAG_LEN..], [0x5a; 3]);

            // open: out one byte short is refused and untouched; longer out keeps its tail.
            if pl > 0 {
                let mut out = vec![0x5au8; pl - 1];
                assert_eq!(open(&key, &nonce, &aad, &sealed, &mut out), None);
                assert!(out.iter().all(|&b| b == 0x5a));
            }
            let mut out = vec![0x5au8; pl + 3];
            assert_eq!(open(&key, &nonce, &aad, &sealed, &mut out), Some(pl));
            assert_eq!(out[..pl], plain[..]);
            assert_eq!(out[pl..], [0x5a; 3]);
            // A bad tag with a longer out: the plaintext part is zeroed, the rest untouched.
            let mut bad = sealed.clone();
            *bad.last_mut().unwrap() ^= 0x80;
            let mut out = vec![0x5au8; pl + 3];
            assert_eq!(open(&key, &nonce, &aad, &bad, &mut out), None);
            assert!(out[..pl].iter().all(|&b| b == 0));
            assert_eq!(out[pl..], [0x5a; 3]);
        }
    }
    for n in 0..TAG_LEN {
        let mut out = [0x5au8; 4];
        assert_eq!(open(&[0; 32], &[0; 12], &[], &vec![0; n], &mut out), None);
        assert_eq!(out, [0x5a; 4]);
    }
}

/// Data patterns that stress Poly1305: ciphertext blocks of all 0xff, all 0x00 and near
/// 2^128 - 1, and plaintexts of all 0xff / 0x00, under random keys.
#[test]
fn extreme_ciphertext_patterns() {
    let blocks: [[u8; 16]; 6] = [
        [0xff; 16],
        [0; 16],
        {
            let mut b = [0xff; 16];
            b[0] = 0xfb;
            b
        },
        {
            let mut b = [0; 16];
            b[0] = 5;
            b
        },
        {
            let mut b = [0xff; 16];
            b[15] = 0x7f;
            b
        },
        {
            let mut b = [0; 16];
            b[15] = 0x80;
            b
        },
    ];
    let mut rng = Rng(99);
    let mut n = 0;
    for round in 0..3000 {
        let key = rng.bytes::<32>();
        let nonce = rng.bytes::<12>();
        let len = [16, 32, 64, 80, 1296, 1300, 1420, 2048][round % 8];
        let al = [0, 32, 16, 5][round % 4];
        let aad = if round % 3 == 0 {
            vec![0xff; al]
        } else {
            rng.vec(al)
        };
        // Ciphertext made of chosen blocks: plaintext = chosen XOR keystream.
        let ks = keystream(&key, &nonce, len);
        let mut ct = Vec::with_capacity(len);
        while ct.len() < len {
            let b = if round % 2 == 0 {
                blocks[round / 2 % 6]
            } else {
                blocks[rng.below(6)]
            };
            ct.extend_from_slice(&b[..16.min(len - ct.len())]);
        }
        let plain: Vec<u8> = ct.iter().zip(&ks).map(|(c, k)| c ^ k).collect();
        for p in [plain, vec![0xff; len], vec![0; len]] {
            let sealed = ref_seal(&key, &nonce, &aad, &p);
            assert_eq!(my_seal(&key, &nonce, &aad, &p), sealed);
            assert_eq!(
                my_open(&key, &nonce, &aad, &sealed).as_deref(),
                Some(&p[..])
            );
            n += 1;
        }
    }
    println!("extreme_ciphertext_patterns: {n} cases");
}

/// 1,000,000 calls (release; 20,000 in debug) with arbitrary keys, nonces and slice lengths,
/// including garbage `sealed` input: nothing panics, results have the documented lengths, and a
/// failed `open` leaves no plaintext behind.
#[test]
fn fuzz_no_panic() {
    let n = if cfg!(debug_assertions) {
        20_000
    } else {
        1_000_000
    };
    let accepted = AtomicU64::new(0);
    parallel(n, |rng, i| {
        let key = rng.bytes::<32>();
        let nonce = rng.bytes::<12>();
        let al = if rng.below(4) == 0 {
            rng.below(300)
        } else {
            rng.below(40)
        };
        let aad = rng.vec(al);
        let il = match rng.below(4) {
            0 => rng.below(20),
            1 => rng.below(200),
            _ => rng.below(3000),
        };
        let input = rng.vec(il);
        let ol = match rng.below(3) {
            0 => rng.below(il + 40),
            1 => il + TAG_LEN,
            _ => il.saturating_sub(TAG_LEN),
        };
        let mut out = vec![0xa5u8; ol];
        let r = seal(&key, &nonce, &aad, &input, &mut out);
        if ol >= il + TAG_LEN {
            assert_eq!(r, Some(il + TAG_LEN));
            if i % 64 == 0 {
                assert_eq!(
                    out[..il + TAG_LEN],
                    ref_seal(&key, &nonce, &aad, &input)[..]
                );
            }
            // Round trip through open with an arbitrary out size.
            let sealed = out[..il + TAG_LEN].to_vec();
            let ol2 = if rng.below(2) == 0 {
                il
            } else {
                rng.below(il + 20)
            };
            let mut back = vec![0xa5u8; ol2];
            let r2 = open(&key, &nonce, &aad, &sealed, &mut back);
            if ol2 >= il {
                assert_eq!(r2, Some(il));
                assert_eq!(back[..il], input[..]);
                accepted.fetch_add(1, Ordering::Relaxed);
            } else {
                assert_eq!(r2, None);
                assert!(back.iter().all(|&b| b == 0xa5));
            }
        } else {
            assert_eq!(r, None);
            assert!(out.iter().all(|&b| b == 0xa5));
        }
        // Garbage in: random bytes as a sealed message almost never verify.
        let mut out = vec![0xa5u8; ol];
        let r = open(&key, &nonce, &aad, &input, &mut out);
        if let Some(len) = r {
            assert_eq!(
                Some(&out[..len]),
                ref_open(&key, &nonce, &aad, &input).as_deref()
            );
        } else if il >= TAG_LEN && ol >= il - TAG_LEN {
            // Checked and rejected: the plaintext part is zeroed, the rest untouched.
            assert!(out[..il - TAG_LEN].iter().all(|&b| b == 0));
            assert!(out[il - TAG_LEN..].iter().all(|&b| b == 0xa5));
        } else {
            assert!(out.iter().all(|&b| b == 0xa5));
        }
    });
    println!(
        "fuzz_no_panic: {n} iterations, {} round trips",
        accepted.load(Ordering::Relaxed)
    );
}
