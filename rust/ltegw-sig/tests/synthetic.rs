//! Vectors made by tests/data/gen.py with throwaway keys: a 12345-byte payload signed by espsecure with key A.

mod common;

use common::*;
use ltegw_sig::{BLOCK_LEN, Reason, Verdict, Verifier, key_digest, running_key_digest};

const SYNTH: &[u8] = include_bytes!("data/synth.dat");
const PAYLOAD_LEN: usize = 12345;
const KEY_A: [u8; 32] = *include_bytes!("data/key_a.dat");
const KEY_B: [u8; 32] = *include_bytes!("data/key_b.dat");
const BLOCK_B: &[u8] = include_bytes!("data/block_b.dat");
const PREFIX_B: &[u8] = include_bytes!("data/prefix_b.dat");
const SECTOR_AB: &[u8] = include_bytes!("data/sector_ab.dat");
const SECTOR_BA: &[u8] = include_bytes!("data/sector_ba.dat");

macro_rules! forged {
    ($($name:literal => $expect:expr,)*) => {
        [$(($name, &include_bytes!(concat!("data/forge_", $name, ".dat"))[..], $expect),)*]
    };
}

fn with_sector(sector: &[u8]) -> Vec<u8> {
    let mut f = SYNTH[..SYNTH.len() - SECTOR_LEN].to_vec();
    f.extend_from_slice(sector);
    f
}

#[test]
fn key_digest_matches_espsecure() {
    assert_eq!(key_digest(block0(SYNTH)), Some(KEY_A));
    assert_eq!(key_digest(BLOCK_B), Some(KEY_B));
    assert_eq!(
        running_key_digest(&SYNTH[SYNTH.len() - SECTOR_LEN..]),
        Some(KEY_A)
    );
    assert_eq!(running_key_digest(SECTOR_BA), Some(KEY_B));
    assert_eq!(running_key_digest(SECTOR_AB), Some(KEY_A));
    let mut invalid0 = SECTOR_BA.to_vec();
    invalid0[0] = 0;
    assert_eq!(
        running_key_digest(&invalid0),
        key_digest(&SECTOR_BA[BLOCK_LEN..2 * BLOCK_LEN])
    );
    assert_eq!(running_key_digest(&[0xFF; 4096]), None);
    assert_eq!(key_digest(&block0(SYNTH)[..BLOCK_LEN - 1]), None);
    assert_eq!(key_digest(&[0; 0]), None);
    let mut bad_crc = block0(SYNTH).to_vec();
    bad_crc[CRC_AT] ^= 1;
    assert_eq!(key_digest(&bad_crc), None);
}

#[test]
fn matrix() {
    assert_eq!(SYNTH.len(), 5 * SECTOR_LEN);
    check_matrix(SYNTH, PAYLOAD_LEN, KEY_A);
}

#[test]
fn pss_forgeries() {
    use Reason::*;
    let bad = Verdict::Rejected(BadSignature);
    let cases = forged![
        "raw_ok" => Verdict::Accepted,
        "salt0" => bad,
        "salt20" => bad,
        "salt31" => bad,
        "salt33" => bad,
        "salt64" => bad,
        "salt318" => bad,
        "trailer" => bad,
        "trailer0" => bad,
        "topbit" => bad,
        "ps_first" => bad,
        "ps_mid" => bad,
        "ps_last" => bad,
        "sep02" => bad,
        "sep00" => bad,
        "flip_h" => bad,
        "other_hash" => bad,
        "sig0" => bad,
        "sig1" => bad,
        "sig_nm1" => bad,
        "sig_n" => bad,
        "sig_np1" => bad,
        "sig_max" => bad,
        "sig_plus_n" => bad,
    ];
    for (name, block, expect) in cases {
        let f = with_block0(SYNTH, block);
        assert_eq!(verify(&f, KEY_A), expect, "{name}");
    }
}

#[test]
fn other_keys() {
    let b = with_block0(SYNTH, BLOCK_B);
    assert_eq!(verify(&b, KEY_A), Verdict::Rejected(Reason::UntrustedKey));
    assert_eq!(verify(&b, KEY_B), Verdict::Accepted);
    assert_eq!(
        verify(SYNTH, KEY_B),
        Verdict::Rejected(Reason::UntrustedKey)
    );

    // Key B with a valid signature, its digest ground to share the first 3 bytes with key A's.
    let p = with_block0(SYNTH, PREFIX_B);
    let own = key_digest(PREFIX_B).unwrap();
    assert_eq!(own[..3], KEY_A[..3]);
    assert_ne!(own, KEY_A);
    assert_eq!(verify(&p, KEY_A), Verdict::Rejected(Reason::UntrustedKey));
    assert_eq!(verify(&p, own), Verdict::Accepted);

    // Several blocks: only block 0 counts.
    let ab = with_sector(SECTOR_AB);
    assert_eq!(verify(&ab, KEY_A), Verdict::Accepted);
    assert_eq!(verify(&ab, KEY_B), Verdict::Rejected(Reason::UntrustedKey));
    let ba = with_sector(SECTOR_BA);
    assert_eq!(verify(&ba, KEY_B), Verdict::Accepted);
    assert_eq!(verify(&ba, KEY_A), Verdict::Rejected(Reason::UntrustedKey));
}

#[test]
fn every_split() {
    let want = verify(SYNTH, KEY_A);
    assert_eq!(want, Verdict::Accepted);
    let bad = with_block0(SYNTH, include_bytes!("data/forge_salt20.dat"));
    let total = SYNTH.len() as u32;
    // Debug builds do every offset near a sector or block edge and every 17th elsewhere.
    let near_edge = |at: usize| {
        let r = at % SECTOR_LEN;
        !(8..=SECTOR_LEN - 8).contains(&r) || (BLOCK_LEN - 8..BLOCK_LEN + 8).contains(&r)
    };
    let mut runs = 0;
    for at in 0..=SYNTH.len() {
        if cfg!(debug_assertions) && !near_edge(at) && at % 17 != 0 {
            continue;
        }
        for (data, expect) in [
            (SYNTH, want),
            (&bad[..], Verdict::Rejected(Reason::BadSignature)),
        ] {
            let mut v = Verifier::new(total, KEY_A);
            v.update(&data[..at]);
            v.update(&data[at..]);
            assert_eq!(v.finish(), expect, "split at {at}");
        }
        runs += 1;
    }
    eprintln!("{runs} split offsets, each with an accepted and a rejected file");
}

#[test]
fn random_chunks() {
    let mut s = 0x2545_f491_4f6c_dd1du64;
    let mut next = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    let total = SYNTH.len() as u32;
    let rounds = if cfg!(debug_assertions) { 200 } else { 3000 };
    for round in 0..rounds {
        let mut v = Verifier::new(total, KEY_A);
        let mut at = 0;
        while at < SYNTH.len() {
            let max = [1, 7, 64, 1460, 5000, 25000][(next() % 6) as usize];
            let n = ((next() % max as u64) as usize).min(SYNTH.len() - at);
            v.update(&SYNTH[at..at + n]);
            at += n;
        }
        assert_eq!(v.finish(), Verdict::Accepted, "round {round}");
    }
    assert_eq!(verify_chunked(SYNTH, total, KEY_A, 1), Verdict::Accepted);
    assert_eq!(
        verify_chunked(SYNTH, total, KEY_A, SYNTH.len()),
        Verdict::Accepted
    );
    let mut v = Verifier::new(total, KEY_A);
    for _ in 0..1000 {
        v.update(&[]);
    }
    v.update(SYNTH);
    v.update(&[]);
    assert_eq!(v.finish(), Verdict::Accepted);
}

#[test]
fn sizes() {
    eprintln!(
        "size_of::<Verifier>() = {}",
        core::mem::size_of::<Verifier>()
    );
}
