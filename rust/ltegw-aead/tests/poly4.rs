//! Poly1305 four blocks at a time: the written-out computation against the reference, and the cipher with a unit
//! that does it.
#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]
#![cfg(feature = "unaligned")]

use ltegw_aead::poly4::{self, Table};
use ltegw_aead::{Block, Keystream, Scalar, TAG_LEN, open, open_with, seal, seal_with};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn fill(&mut self, b: &mut [u8]) {
        for x in b {
            *x = self.next() as u8;
        }
    }
}

/// A unit that does what [`poly4::chunks`] says, and counts.
#[derive(Default)]
struct Unit {
    calls: usize,
    chunks: usize,
    /// Takes no chunk at all, as a unit that has failed does.
    refuses: bool,
    /// Returns a wrong accumulator.
    lies: bool,
}

impl Keystream for Unit {
    fn blocks(&mut self, key: &[u32; 8], nonce: &[u32; 3], counter: u32, out: &mut [Block]) {
        Scalar.blocks(key, nonce, counter, out);
    }
    fn has_poly(&self) -> bool {
        true
    }
    fn poly_chunks(&mut self, h: &mut [u32; 5], table: &Table, data: &[u8]) -> usize {
        self.calls += 1;
        if self.refuses {
            return 0;
        }
        let n = poly4::chunks(h, table, data);
        self.chunks += n;
        if self.lies {
            h[0] ^= 1;
        }
        n
    }
}

#[test]
fn every_length_seals_and_opens_as_without_the_unit() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for len in 0..=2100usize {
        let (mut key, mut nonce) = ([0u8; 32], [0u8; 12]);
        rng.fill(&mut key);
        rng.fill(&mut nonce);
        let mut plain = vec![0u8; len];
        rng.fill(&mut plain);
        let aad = &plain[..len % 5];
        let mut want = vec![0u8; len + TAG_LEN];
        seal(&key, &nonce, aad, &plain, &mut want).unwrap();

        let mut u = Unit::default();
        let mut got = vec![0u8; len + TAG_LEN];
        seal_with(&mut u, &key, &nonce, aad, &plain, &mut got).unwrap();
        assert_eq!(got, want, "seal, {len} bytes");
        // Six whole blocks or more go to the unit, all of them but perhaps the last.
        let whole = len / 64;
        if whole >= 6 {
            assert_eq!(u.calls, 1, "{len}");
            assert_eq!(u.chunks, (len - 16) / 64, "{len}");
        } else {
            assert_eq!(u.calls, 0, "{len}");
        }

        let mut u = Unit::default();
        let mut back = vec![0u8; len];
        assert_eq!(
            open_with(&mut u, &key, &nonce, aad, &want, &mut back),
            Some(len),
            "open, {len} bytes"
        );
        assert_eq!(back, plain);
        if whole >= 6 {
            assert_eq!(u.chunks, (len - 16) / 64, "{len}");
        }
    }
}

#[test]
fn hard_keys_and_data_match_too() {
    // Keys with every bit of r set before clamping, and data of all ones: the largest lane products and carries.
    let mut rng = Rng(42);
    for round in 0..3000usize {
        let mut key = [0u8; 32];
        rng.fill(&mut key);
        if round % 3 == 0 {
            key[..16].fill(0xff);
        }
        let chunks = 6 + round % 23;
        let mut data = vec![0u8; chunks * 64 + round % 80];
        rng.fill(&mut data);
        if round % 5 == 0 {
            data.fill(0xff);
        }
        let nonce = [round as u8; 12];
        let mut reference = vec![0u8; data.len() + TAG_LEN];
        seal(&key, &nonce, &[], &data, &mut reference).unwrap();
        let mut u = Unit::default();
        let mut sealed = vec![0u8; data.len() + TAG_LEN];
        seal_with(&mut u, &key, &nonce, &[], &data, &mut sealed).unwrap();
        assert_eq!(sealed, reference, "round {round}");
        assert_eq!(u.chunks, (data.len() - 16) / 64);
        let mut u = Unit::default();
        let mut back = vec![0u8; data.len()];
        assert_eq!(
            open_with(&mut u, &key, &nonce, &[], &reference, &mut back),
            Some(data.len())
        );
        assert_eq!(back, data);
    }
}

#[test]
fn a_unit_that_refuses_or_lies_cannot_pass_a_forgery() {
    let (key, nonce) = ([3u8; 32], [5u8; 12]);
    let plain = vec![0x5au8; 1300];
    let mut sealed = vec![0u8; plain.len() + TAG_LEN];
    seal(&key, &nonce, &[], &plain, &mut sealed).unwrap();

    // Refusing costs nothing but time.
    let mut u = Unit {
        refuses: true,
        ..Unit::default()
    };
    let mut out = vec![0u8; plain.len() + TAG_LEN];
    seal_with(&mut u, &key, &nonce, &[], &plain, &mut out).unwrap();
    assert_eq!(out, sealed);
    assert_eq!((u.calls, u.chunks), (1, 0));
    let mut back = vec![0u8; plain.len()];
    let mut u = Unit {
        refuses: true,
        ..Unit::default()
    };
    assert_eq!(
        open_with(&mut u, &key, &nonce, &[], &sealed, &mut back),
        Some(plain.len())
    );
    assert_eq!(back, plain);

    // A wrong accumulator rejects a good message and leaves no plaintext.
    let mut u = Unit {
        lies: true,
        ..Unit::default()
    };
    let mut back = vec![0x77u8; plain.len()];
    assert_eq!(
        open_with(&mut u, &key, &nonce, &[], &sealed, &mut back),
        None
    );
    assert!(back.iter().all(|b| *b == 0));
    // And what it seals, the real code rejects.
    let mut u = Unit {
        lies: true,
        ..Unit::default()
    };
    let mut bad = vec![0u8; plain.len() + TAG_LEN];
    seal_with(&mut u, &key, &nonce, &[], &plain, &mut bad).unwrap();
    let mut back = vec![0u8; plain.len()];
    assert_eq!(open(&key, &nonce, &[], &bad, &mut back), None);
}

#[test]
fn the_table_is_laid_out_for_a_unit() {
    assert_eq!(core::mem::size_of::<Table>(), 624);
    assert_eq!(core::mem::align_of::<Table>(), 16);
    let t = Table::ZERO;
    let base = &t as *const Table as usize;
    assert_eq!(&t.rows as *const _ as usize - base, 0);
    assert_eq!(&t.tops as *const _ as usize - base, 512);
    assert_eq!(&t.row8 as *const _ as usize - base, 576);
    assert_eq!(&t.add as *const _ as usize - base, 592);
    assert_eq!(&t.top8 as *const _ as usize - base, 612);
}
