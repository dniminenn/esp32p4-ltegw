//! Arbitrary and mutated datagrams in every state: no panic, and nothing that fails to
//! authenticate changes the protocol state.

use std::vec::Vec;

use super::*;
use crate::{RecvError, Stats};

struct Case {
    name: &'static str,
    p: Pair,
    now: u64,
    /// Valid datagrams for this state; only altered copies are delivered.
    valid: Vec<Vec<u8>>,
}

fn authenticated(e: RecvError) -> bool {
    matches!(
        e,
        RecvError::NotIpv4 | RecvError::BadLength | RecvError::BadSource
    )
}

fn cases(seed: u64) -> Vec<Case> {
    let mut out = Vec::new();

    let mut other = Pair::up(seed + 100, 0, 0);
    let foreign = std::vec![
        other.send(1, &ipv4(OUR_ADDR, PEER_ADDR, 40)).unwrap(),
        other.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 40)),
    ];

    out.push(Case {
        name: "fresh",
        p: Pair::new(seed, 25, None),
        now: 0,
        valid: foreign.clone(),
    });

    let mut p = Pair::new(seed + 1, 25, None);
    let init = p.tick(0).unwrap();
    let sender = u32::from_le_bytes(init[4..8].try_into().unwrap());
    let resp = p.respond(&init);
    let cookie = p.r.cookie_reply(sender, [4; 16], [5; 24]);
    let mut valid = std::vec![resp, cookie, init];
    valid.extend(foreign.iter().cloned());
    out.push(Case {
        name: "initiating",
        p,
        now: 1,
        valid,
    });

    let mut p = Pair::up(seed + 2, 25, 0);
    for i in 0..5 {
        let d = p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, i * 30));
        assert!(matches!(p.receive(1, &d), Received::Packet(_)));
        p.send(1, &ipv4(OUR_ADDR, PEER_ADDR, i * 30)).unwrap();
    }
    let mut valid = std::vec![
        p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 100)),
        p.r.seal_data(&[]),
        p.r.seal_data(&ipv4([1, 2, 3, 4], OUR_ADDR, 10)),
    ];
    valid.extend(foreign.iter().cloned());
    out.push(Case {
        name: "established",
        p,
        now: 2,
        valid,
    });

    // Current and previous sessions, a rekey in flight and a cookie held.
    let mut p = Pair::up(seed + 3, 25, 0);
    let old = p.r.clone();
    p.t.want_handshake = true;
    let init = p.tick(6_000).unwrap();
    p.complete(6_000, &init);
    p.t.want_handshake = true;
    let init = p.tick(12_000).unwrap();
    let sender = u32::from_le_bytes(init[4..8].try_into().unwrap());
    let mut r2 = p.r.clone();
    r2.consume_initiation(&init).unwrap();
    let cookie = r2.cookie_reply(sender, [6; 16], [7; 24]);
    assert_eq!(p.receive(12_001, &cookie), Received::Nothing);
    let resp = r2.respond([8; 32], 0x1234);
    let mut valid = std::vec![
        resp,
        old.seal_data_at(50, &ipv4(PEER_ADDR, OUR_ADDR, 64)),
        p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 1200)),
        p.r.seal_data(&[]),
    ];
    valid.extend(foreign.iter().cloned());
    out.push(Case {
        name: "rekeying",
        p,
        now: 12_002,
        valid,
    });
    out
}

/// Delivers `d` and checks that an unauthenticated error changed only the stats.
fn deliver(c: &mut Case, d: &[u8], out_len: usize) -> Received {
    let before = snapshot(&c.p.t);
    let stats_before: Stats = c.p.t.stats();
    let mut out = std::vec![0u8; out_len];
    let r = c.p.t.receive(c.now, d, &mut out);
    match r {
        Received::Error(e) if !authenticated(e) => {
            assert!(
                snapshot(&c.p.t) == before,
                "{}: {e:?} changed state",
                c.name
            );
            assert_ne!(c.p.t.stats(), stats_before, "{}: {e:?} not counted", c.name);
        }
        Received::Packet(n) | Received::Reply(n) => assert!(n <= out_len),
        _ => {}
    }
    r
}

#[test]
fn every_truncation_of_every_message() {
    for mut c in cases(40) {
        for v in c.valid.clone() {
            for len in 0..v.len() {
                let r = deliver(&mut c, &v[..len], 2048);
                assert!(matches!(r, Received::Error(_)), "{}: {len}: {r:?}", c.name);
            }
            let mut longer = v.clone();
            longer.push(0);
            let r = deliver(&mut c, &longer, 2048);
            assert!(matches!(r, Received::Error(_)), "{}: +1: {r:?}", c.name);
            for t in (0..=255u8).filter(|&t| t != v[0]) {
                let mut retyped = v.clone();
                retyped[0] = t;
                let r = deliver(&mut c, &retyped, 2048);
                assert!(
                    matches!(r, Received::Error(_)),
                    "{}: type {t}: {r:?}",
                    c.name
                );
            }
        }
    }
}

/// The response's mac2 is not checked by an initiator, so changes confined to it are not errors.
fn only_mac2_differs(base: &[u8], m: &[u8]) -> bool {
    base.len() == 92 && base[0] == 2 && m.len() == 92 && m[..76] == base[..76]
}

#[test]
fn random_and_mutated_datagrams() {
    let per_case: u64 = if cfg!(debug_assertions) {
        50_000
    } else {
        1_000_000
    };
    let mut rng = TestEnv::new(0xfeed);
    let mut total = 0u64;
    for mut c in cases(50) {
        let sizes = [0usize, 16, 31, 32, 64, 2048];
        let indices: Vec<[u8; 4]> = c
            .valid
            .iter()
            .filter(|v| v.len() >= 8)
            .map(|v| v[4..8].try_into().unwrap())
            .collect();
        for i in 0..per_case {
            let out_len = sizes[(rng.next_u64() % sizes.len() as u64) as usize];
            let d = if i % 2 == 0 {
                random_datagram(&mut rng, &indices)
            } else {
                let base = &c.valid[(rng.next_u64() % c.valid.len() as u64) as usize];
                let m = mutate(&mut rng, base);
                if m == *base || only_mac2_differs(base, &m) {
                    continue;
                }
                m
            };
            let r = deliver(&mut c, &d, out_len);
            assert!(
                matches!(r, Received::Error(_)),
                "{}: {r:?} from {d:02x?}",
                c.name
            );
            total += 1;
        }
        std::println!("{}: {:?}", c.name, c.p.t.stats());
    }
    std::println!("{total} datagrams");
    assert!(total > per_case * 3);
}

fn random_datagram(rng: &mut TestEnv, indices: &[[u8; 4]]) -> Vec<u8> {
    let len = match rng.next_u64() % 6 {
        0 => 148,
        1 => 92,
        2 => 64,
        3 => 32 + (rng.next_u64() % 100) as usize * 16,
        4 => (rng.next_u64() % 64) as usize,
        _ => (rng.next_u64() % 1600) as usize,
    };
    let mut d = std::vec![0u8; len];
    rng.random(&mut d);
    if len >= 4 && !rng.next_u64().is_multiple_of(4) {
        d[..4].copy_from_slice(&((rng.next_u64() % 5) as u32).to_le_bytes());
    }
    if len >= 12 && !indices.is_empty() && rng.next_u64().is_multiple_of(2) {
        let at = if d[0] == 2 { 8 } else { 4 };
        let idx = indices[(rng.next_u64() % indices.len() as u64) as usize];
        d[at..at + 4].copy_from_slice(&idx);
    }
    d
}

fn mutate(rng: &mut TestEnv, base: &[u8]) -> Vec<u8> {
    let mut d = base.to_vec();
    for _ in 0..1 + rng.next_u64() % 4 {
        let r = rng.next_u64();
        match r % 6 {
            0 | 1 if !d.is_empty() => {
                let i = (r >> 8) as usize % d.len();
                d[i] ^= 1 << ((r >> 4) % 8);
            }
            2 if !d.is_empty() => {
                let i = (r >> 8) as usize % d.len();
                d[i] = (r >> 32) as u8;
            }
            3 => d.truncate((r >> 8) as usize % (d.len() + 1)),
            4 => d.push((r >> 8) as u8),
            _ if d.len() > 16 => {
                // The index and counter fields of a transport message.
                let i = 4 + (r >> 8) as usize % 12;
                d[i] = (r >> 16) as u8;
            }
            _ => {}
        }
    }
    d
}
