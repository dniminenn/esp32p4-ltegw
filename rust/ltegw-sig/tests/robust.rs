//! Random and mutated inputs with random chunking: no panic, and Accepted only for a file whose image,
//! block fields and key are those of a validly signed base file (ESP-IDF leaves the rest unchecked too).
//! LTEGW_SIG_ROBUST_N sets the iteration count; LTEGW_SIG_ROBUST_REAL names an extra signed file (for example
//! the synthetic payload signed with the real key) with LTEGW_SIG_TRUSTED as its key digest.

mod common;

use common::*;
use ltegw_sig::{BLOCK_LEN, Reason, SECTOR, Verdict, Verifier, key_digest};
use std::collections::BTreeMap;

const SYNTH: &[u8] = include_bytes!("data/synth.dat");
const KEY_A: [u8; 32] = *include_bytes!("data/key_a.dat");

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn fill(&mut self, b: &mut [u8]) {
        for x in b {
            *x = self.next() as u8;
        }
    }
}

// The fields ESP-IDF's check depends on: magic, version, stored digest, n, e, signature.
fn authenticated_equal(a: &[u8], b: &[u8]) -> bool {
    let (ia, ib) = (a.len() - SECTOR_LEN, b.len() - SECTOR_LEN);
    a[..ia] == b[..ib]
        && a[ia..ia + 2] == b[ib..ib + 2]
        && a[ia + DIGEST_AT..ia + RINV_AT] == b[ib + DIGEST_AT..ib + RINV_AT]
        && a[ia + SIG_AT..ia + CRC_AT] == b[ib + SIG_AT..ib + CRC_AT]
}

fn may_accept(data: &[u8], total: u32, trusted: [u8; 32], base: &[u8]) -> bool {
    data.len() == base.len()
        && total as usize == data.len()
        && authenticated_equal(data, base)
        && key_digest(block0(data)) == Some(trusted)
}

fn feed(rng: &mut Rng, data: &[u8], total: u32, trusted: [u8; 32]) -> Verdict {
    let mut v = Verifier::new(total, trusted);
    let mut at = 0;
    while at < data.len() {
        let max = [1, 13, 512, 1460, 4096, 70000][rng.below(6)];
        let n = rng.below(max + 1).min(data.len() - at);
        v.update(&data[at..at + n]);
        at += n;
    }
    v.finish()
}

fn mutate(rng: &mut Rng, base: &[u8], trusted: [u8; 32]) -> (Vec<u8>, u32, [u8; 32]) {
    let sig = base.len() - SECTOR_LEN;
    let mut d = base.to_vec();
    let mut t = trusted;
    match rng.below(10) {
        0 => {
            let mut r = vec![0u8; rng.below(4 * SECTOR_LEN)];
            rng.fill(&mut r);
            if rng.below(2) == 0 && r.len() >= SECTOR_LEN {
                r.truncate(r.len() / SECTOR_LEN * SECTOR_LEN);
            }
            let total = if rng.below(2) == 0 {
                r.len() as u32
            } else {
                rng.next() as u32
            };
            return (r, total, t);
        }
        1..=3 => {
            for _ in 0..1 + rng.below(8) {
                let at = if rng.below(2) == 0 {
                    sig + rng.below(BLOCK_LEN)
                } else {
                    rng.below(d.len())
                };
                d[at] ^= 1 << rng.below(8);
            }
            if rng.below(2) == 0 {
                fix_crc(&mut d);
            }
            if rng.below(2) == 0 {
                t = key_digest(block0(&d)).unwrap_or(t);
            }
        }
        4 => {
            // Random key and signature in an otherwise well-formed block, trusted as is.
            let mut b = [0u8; BLOCK_LEN];
            rng.fill(&mut b);
            b[0] = 0xE7;
            b[1] = 2;
            b[DIGEST_AT..N_AT].copy_from_slice(&block0(base)[DIGEST_AT..N_AT]);
            if rng.below(2) == 0 {
                b[E_AT..E_AT + 4].copy_from_slice(&65537u32.to_le_bytes());
                b[N_AT] |= 1;
                b[N_AT + 383] |= 0x80;
            }
            d = with_block0(base, &b);
            fix_crc(&mut d);
            t = key_digest(block0(&d)).unwrap_or(t);
        }
        5 => {
            // Random signature under the base key.
            rng.fill(&mut d[sig + SIG_AT..sig + CRC_AT]);
            if rng.below(2) == 0 {
                d[sig + SIG_AT + 383] &= 0x7F;
            }
            fix_crc(&mut d);
        }
        6 => {
            let cut = rng.below(d.len() + 1);
            d.truncate(cut);
        }
        7 => {
            let mut extra = vec![0u8; rng.below(2 * SECTOR_LEN)];
            rng.fill(&mut extra);
            d.extend_from_slice(&extra);
        }
        8 => {
            // Bytes that no check covers: block padding, blocks 1 and 2, reserved, rinv, mdash.
            let spans = [
                (1200, BLOCK_LEN),
                (BLOCK_LEN, SECTOR_LEN),
                (2, 4),
                (RINV_AT, SIG_AT),
            ];
            let (lo, hi) = spans[rng.below(spans.len())];
            let at = sig + lo + rng.below(hi - lo);
            d[at] ^= 1 << rng.below(8);
            fix_crc(&mut d);
            if lo == RINV_AT {
                t = key_digest(block0(&d)).unwrap_or(t);
            }
        }
        _ => {
            let at = rng.below(d.len());
            let len = rng.below(64).min(d.len() - at);
            rng.fill(&mut d[at..at + len]);
            if rng.below(2) == 0 {
                fix_crc(&mut d);
            }
        }
    }
    let total = match rng.below(20) {
        0 => rng.next() as u32,
        1 => (d.len() as u32).wrapping_add(SECTOR),
        _ => d.len() as u32,
    };
    (d, total, t)
}

#[test]
fn random_and_mutated() {
    let n: u64 = std::env::var("LTEGW_SIG_ROBUST_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(if cfg!(debug_assertions) {
            3_000
        } else {
            30_000
        });
    let mut bases: Vec<(String, Vec<u8>, [u8; 32])> =
        vec![("synthetic".into(), SYNTH.to_vec(), KEY_A)];
    if let Ok(p) = std::env::var("LTEGW_SIG_ROBUST_REAL") {
        let hex = std::env::var("LTEGW_SIG_TRUSTED").expect("LTEGW_SIG_TRUSTED");
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        bases.push((p.clone(), std::fs::read(&p).unwrap(), k));
    }
    let seed = std::env::var("LTEGW_SIG_ROBUST_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x5EED_1234_ABCDu64);
    let mut rng = Rng(seed | 1);
    let mut tally: BTreeMap<String, u64> = BTreeMap::new();
    for (name, base, trusted) in &bases {
        assert_eq!(verify(base, *trusted), Verdict::Accepted, "{name}");
        for i in 0..n {
            let (d, total, t) = mutate(&mut rng, base, *trusted);
            let got = feed(&mut rng, &d, total, t);
            if got == Verdict::Accepted {
                assert!(
                    may_accept(&d, total, t, base),
                    "{name}: iteration {i} accepted a forged file"
                );
            }
            if got == Verdict::Rejected(Reason::BadSignature) || got == Verdict::Accepted {
                // Reached the RSA check: the same bytes in one piece must agree.
                assert_eq!(
                    verify_chunked(&d, total, t, d.len().max(1)),
                    got,
                    "{name}: iteration {i}"
                );
            }
            *tally.entry(format!("{got:?}")).or_default() += 1;
        }
    }
    eprintln!("{} inputs per base, seed {seed}: {tally:?}", n);
}
