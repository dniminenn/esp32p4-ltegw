//! The cipher with a source that does ChaCha20 over a message in one call.
#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]
#![cfg(feature = "unaligned")]

use ltegw_aead::poly4::{self, Table};
use ltegw_aead::{Block, Keystream, Scalar, TAG_LEN, open_with, seal_with};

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

/// A source that does what the trait says in plain code, and counts.
#[derive(Default)]
struct Unit {
    xors: usize,
    blocks: usize,
    /// Says it can and then does not, as a unit that has just failed does. It spoils the output first.
    refuses: bool,
    /// Asserts what the trait promises a source about its arguments.
    saw: Vec<(usize, usize)>,
}

impl Keystream for Unit {
    fn blocks(&mut self, key: &[u32; 8], nonce: &[u32; 3], counter: u32, out: &mut [Block]) {
        self.blocks += out.len();
        Scalar.blocks(key, nonce, counter, out);
    }
    fn has_poly(&self) -> bool {
        true
    }
    fn poly_chunks(&mut self, h: &mut [u32; 5], table: &Table, data: &[u8]) -> usize {
        poly4::chunks(h, table, data)
    }
    fn has_xor(&self) -> bool {
        true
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
        self.xors += 1;
        assert!(!output.is_empty() && output.len().is_multiple_of(64));
        assert!(input.len() >= output.len() + 16);
        self.saw.push((input.len(), output.len()));
        if self.refuses {
            output.fill(0xee);
            return false;
        }
        let n = output.len() / 64;
        let mut ks = vec![Block::ZERO; n + 2];
        Scalar.blocks(key, nonce, 0, &mut ks);
        edge[0] = ks[0];
        if tail {
            edge[1] = ks[n + 1];
        }
        for (i, (o, x)) in output.iter_mut().zip(input).enumerate() {
            *o = x ^ ks[1 + i / 64].0[i % 64 / 4].to_le_bytes()[i % 4];
        }
        true
    }
}

/// Every length around the block boundaries and the sizes packets have, sealed and opened through the one-call
/// source and through the scalar code: the same bytes, and the one-call path is the one taken where it can be.
#[test]
fn seals_and_opens_as_the_scalar_code() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let mut lens: Vec<usize> = (0..=200).collect();
    lens.extend((368..=470).step_by(1));
    lens.extend([
        1264, 1280, 1296, 1312, 1328, 1344, 1360, 1408, 1424, 1440, 1456, 1472,
    ]);
    for len in lens {
        let (mut key, mut nonce, mut aad) = ([0u8; 32], [0u8; 12], [0u8; 13]);
        r.fill(&mut key);
        r.fill(&mut nonce);
        r.fill(&mut aad);
        let aad = &aad[..len % 14];
        let mut plain = vec![0u8; len];
        r.fill(&mut plain);
        let mut want = vec![0u8; len + TAG_LEN];
        seal_with(&mut Scalar, &key, &nonce, aad, &plain, &mut want).unwrap();
        let mut u = Unit::default();
        let mut got = vec![0u8; len + TAG_LEN];
        seal_with(&mut u, &key, &nonce, aad, &plain, &mut got).unwrap();
        assert_eq!(got, want, "seal {len}");
        // Taken when at least six whole blocks can go through the source with sixteen bytes after them.
        let n = match len % 64 {
            0 => (len / 64).saturating_sub(1),
            16.. => len / 64,
            _ => 0,
        };
        let taken = n >= 6;
        assert_eq!(u.xors, usize::from(taken), "seal {len}");
        if taken {
            assert_eq!(
                u.blocks, 0,
                "seal {len}: no keystream fetched beside the one call"
            );
            assert_eq!(u.saw, [(len, n * 64)]);
        }
        let mut u = Unit::default();
        let mut back = vec![0u8; len];
        open_with(&mut u, &key, &nonce, aad, &want, &mut back).unwrap();
        assert_eq!(back, plain, "open {len}");
        assert_eq!(u.xors, usize::from(taken), "open {len}");
        // A changed byte anywhere is refused.
        if len > 0 {
            let mut bad = want.clone();
            bad[(r.next() as usize) % (len + TAG_LEN)] ^= 0x10;
            let mut u = Unit::default();
            assert!(
                open_with(&mut u, &key, &nonce, aad, &bad, &mut back).is_none(),
                "tamper {len}"
            );
        }
    }
}

/// A source that gives up in the middle leaves no trace: the ordinary way does the whole message over.
#[test]
fn a_refusal_falls_back() {
    let mut r = Rng(77);
    for len in [448usize, 1328, 1424] {
        let (mut key, mut nonce) = ([0u8; 32], [0u8; 12]);
        r.fill(&mut key);
        r.fill(&mut nonce);
        let mut plain = vec![0u8; len];
        r.fill(&mut plain);
        let mut want = vec![0u8; len + TAG_LEN];
        seal_with(&mut Scalar, &key, &nonce, &[], &plain, &mut want).unwrap();
        let mut u = Unit {
            refuses: true,
            ..Unit::default()
        };
        let mut got = vec![0u8; len + TAG_LEN];
        seal_with(&mut u, &key, &nonce, &[], &plain, &mut got).unwrap();
        assert_eq!(got, want);
        assert_eq!(u.xors, 1);
        assert!(u.blocks > 0);
        let mut back = vec![0u8; len];
        let mut u = Unit {
            refuses: true,
            ..Unit::default()
        };
        open_with(&mut u, &key, &nonce, &[], &want, &mut back).unwrap();
        assert_eq!(back, plain);
    }
}
