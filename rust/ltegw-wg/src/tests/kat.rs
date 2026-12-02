//! Byte-exact checks against vectors computed in Python (tests/kat_gen.py).

use std::collections::VecDeque;
use std::vec::Vec;

use super::kat_vectors::*;
use super::pubkey;
use crate::{Config, Env, REKEY_TIMEOUT_MS, Received, Tunnel, crypto};

struct QueueEnv {
    random: VecDeque<Vec<u8>>,
    tai: VecDeque<[u8; 12]>,
}

impl Env for QueueEnv {
    fn random(&mut self, out: &mut [u8]) {
        let next = self.random.pop_front().expect("random queue empty");
        assert_eq!(next.len(), out.len());
        out.copy_from_slice(&next);
    }

    fn tai64n(&mut self) -> [u8; 12] {
        self.tai.pop_front().expect("tai queue empty")
    }
}

fn initiation_env(index: u32, tai: [u8; 12]) -> QueueEnv {
    QueueEnv {
        random: [
            I_EPH.to_vec(),
            index.to_le_bytes().to_vec(),
            std::vec![0, 0],
        ]
        .into(),
        tai: [tai].into(),
    }
}

fn tunnel() -> Tunnel {
    Tunnel::new(&Config {
        private_key: I_PRIV,
        peer_public: pubkey(&R_PRIV),
        preshared: Some(PSK),
        allowed_src: [172, 31, 254, 1],
        keepalive_s: 0,
    })
    .unwrap()
}

#[test]
fn construction_strings() {
    assert_eq!(crypto::hash(&[crypto::CONSTRUCTION]), INITIAL_CHAIN);
    assert_eq!(
        crypto::hash(&[&INITIAL_CHAIN, crypto::IDENTIFIER]),
        INITIAL_HASH
    );
    // The values every WireGuard implementation precomputes.
    assert_eq!(INITIAL_CHAIN[..4], [0x60, 0xe2, 0x6d, 0xae]);
    assert_eq!(INITIAL_HASH[..4], [0x22, 0x11, 0xb3, 0x61]);
}

#[test]
fn full_exchange_is_byte_exact() {
    let mut t = tunnel();
    let mut env = initiation_env(I_INDEX, TAI);
    let mut out = [0u8; 256];
    let n = t.tick(0, &mut env, &mut out).unwrap();
    assert_eq!(out[..n], INITIATION);

    assert_eq!(t.receive(10, &RESPONSE, &mut out), Received::Reply(32));
    assert_eq!(out[..32], KEEPALIVE);

    let n = t.send(20, &INNER_OUT, &mut out).unwrap();
    assert_eq!(out[..n], DATA_OUT);

    assert_eq!(
        t.receive(30, &DATA_IN, &mut out),
        Received::Packet(INNER_IN.len())
    );
    assert_eq!(out[..INNER_IN.len()], INNER_IN);
}

#[test]
fn cookie_gives_mac2() {
    let mut t = tunnel();
    let mut env = initiation_env(I_INDEX, TAI);
    let mut out = [0u8; 256];
    let n = t.tick(0, &mut env, &mut out).unwrap();
    assert_eq!(out[..n], INITIATION);
    assert_eq!(t.receive(10, &COOKIE_REPLY, &mut out), Received::Nothing);
    assert_eq!(t.stats().cookies_received, 1);

    let mut env = initiation_env(I_INDEX2, TAI2);
    assert_eq!(t.tick(REKEY_TIMEOUT_MS - 1, &mut env, &mut out), None);
    let n = t.tick(REKEY_TIMEOUT_MS, &mut env, &mut out).unwrap();
    assert_eq!(out[..n], INITIATION2);
}

#[test]
fn public_key_matches() {
    assert_eq!(Tunnel::public_key(&I_PRIV), pubkey(&I_PRIV));
}
