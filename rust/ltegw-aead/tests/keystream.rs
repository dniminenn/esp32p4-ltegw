//! The keystream source: what the cipher asks of it, and that what it gives is what gets used.
#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use ltegw_aead::{BATCH, Block, Keystream, Scalar, TAG_LEN, open, open_with, seal, seal_with};

/// Scalar keystream, with every call written down.
#[derive(Default)]
struct Recorder {
    calls: Vec<(u32, usize)>,
}

impl Keystream for Recorder {
    fn blocks(&mut self, key: &[u32; 8], nonce: &[u32; 3], counter: u32, out: &mut [Block]) {
        self.calls.push((counter, out.len()));
        Scalar.blocks(key, nonce, counter, out);
    }
}

/// Keystream that is all zeros: whatever uses it shows.
struct Zeros;

impl Keystream for Zeros {
    fn blocks(&mut self, _: &[u32; 8], _: &[u32; 3], _: u32, out: &mut [Block]) {
        out.fill(Block::ZERO);
    }
}

#[test]
fn blocks_are_asked_for_in_order_in_batches_never_alone() {
    let key = [7u8; 32];
    let nonce = [9u8; 12];
    for len in 0..=1500 {
        let plain = vec![0x3cu8; len];
        let mut out = vec![0u8; len + TAG_LEN];
        for open_too in [false, true] {
            let mut r = Recorder::default();
            if open_too {
                let sealed = {
                    let mut s = vec![0u8; len + TAG_LEN];
                    seal(&key, &nonce, &[], &plain, &mut s).unwrap();
                    s
                };
                let mut back = vec![0u8; len];
                assert_eq!(
                    open_with(&mut r, &key, &nonce, &[], &sealed, &mut back),
                    Some(len)
                );
                assert_eq!(back, plain);
            } else {
                seal_with(&mut r, &key, &nonce, &[1, 2, 3], &plain, &mut out).unwrap();
            }
            let total = 1 + len.div_ceil(64);
            let mut next = 0u32;
            for &(c, n) in &r.calls {
                assert_eq!(c, next, "len {len}: counters in order from 0");
                assert!((1..=BATCH).contains(&n), "len {len}: batch of {n}");
                assert!(n > 1 || total == 1, "len {len}: a lone block of {total}");
                next += n as u32;
            }
            assert_eq!(next as usize, total, "len {len}: every block, once");
        }
    }
}

#[test]
fn the_given_keystream_is_the_one_used() {
    let key = [1u8; 32];
    let nonce = [2u8; 12];
    let plain: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
    let mut a = vec![0u8; plain.len() + TAG_LEN];
    let mut b = vec![0u8; plain.len() + TAG_LEN];
    seal(&key, &nonce, &[], &plain, &mut a).unwrap();
    seal_with(&mut Zeros, &key, &nonce, &[], &plain, &mut b).unwrap();
    // A zero keystream leaves the plaintext as it was, and the tag differs.
    assert_eq!(b[..plain.len()], plain[..]);
    assert_ne!(a[plain.len()..], b[plain.len()..]);
    let mut back = vec![0u8; plain.len()];
    assert_eq!(open(&key, &nonce, &[], &b, &mut back), None);
    assert_eq!(
        open_with(&mut Zeros, &key, &nonce, &[], &b, &mut back),
        Some(plain.len())
    );
    assert_eq!(back, plain);
    // Through a trait object as well.
    let dynamic: &mut dyn Keystream = &mut Scalar;
    assert_eq!(
        open_with(dynamic, &key, &nonce, &[], &a, &mut back),
        Some(plain.len())
    );
    assert_eq!(back, plain);
}

#[test]
fn scalar_wraps_the_block_counter() {
    let key = [5u32; 8];
    let nonce = [6u32; 3];
    let mut run = [Block::ZERO; 4];
    Scalar.blocks(&key, &nonce, 0xffff_fffe, &mut run);
    for (i, c) in [0xffff_fffe, 0xffff_ffff, 0, 1].into_iter().enumerate() {
        let mut one = [Block::ZERO; 1];
        Scalar.blocks(&key, &nonce, c, &mut one);
        assert_eq!(run[i], one[0], "block {i}");
    }
}

#[test]
fn a_block_is_sixteen_aligned_words() {
    assert_eq!(core::mem::size_of::<Block>(), 64);
    assert_eq!(core::mem::align_of::<Block>(), 16);
    let v = [Block::ZERO; 3];
    for b in &v {
        assert_eq!(std::ptr::from_ref(b).addr() % 16, 0);
    }
}
