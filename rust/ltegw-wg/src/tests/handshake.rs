//! Handshake, transport and counters against the independent responder.

use std::vec::Vec;

use super::*;
use crate::{
    ConfigError, REJECT_AFTER_MESSAGES, REKEY_AFTER_MESSAGES, REKEY_TIMEOUT_MS, RecvError,
    SendError, data_len,
};

fn assert_unchanged(p: &mut Pair, d: &[u8], want: RecvError) {
    let before = snapshot(&p.t);
    assert_eq!(p.receive(1, d), Received::Error(want));
    assert_eq!(snapshot(&p.t), before);
}

#[test]
fn data_both_ways() {
    for psk in [None, Some([7u8; 32])] {
        let mut p = Pair::new(1, 0, psk);
        let init = p.tick(0).unwrap();
        let ka = p.complete(0, &init);
        assert_eq!(p.r.open_data(&ka).unwrap(), (0, Vec::new()));
        assert_eq!(p.t.last_handshake_ms(), Some(0));

        for len in [1usize, 15, 16, 17, 100, 1300] {
            let inner = ipv4(OUR_ADDR, PEER_ADDR, len);
            let d = p.send(5, &inner).unwrap();
            assert_eq!(d.len(), data_len(inner.len()));
            assert_eq!(d.len() % 16, 0);
            let (_, plain) = p.r.open_data(&d).unwrap();
            assert_eq!(plain[..inner.len()], inner[..]);
            assert!(plain[inner.len()..].iter().all(|&b| b == 0));

            let back = ipv4(PEER_ADDR, OUR_ADDR, len);
            let d = p.r.seal_data(&back);
            assert_eq!(p.receive(6, &d), Received::Packet(back.len()));
            assert_eq!(p.buf[..back.len()], back[..]);
        }
        let s = p.t.stats();
        assert_eq!((s.tx_packets, s.rx_packets, s.tx_keepalives), (6, 6, 1));
    }
}

#[test]
fn preshared_key_mismatch_fails() {
    let mut p = Pair::new(2, 0, Some([1; 32]));
    p.r.psk = [2; 32];
    let init = p.tick(0).unwrap();
    let resp = p.respond(&init);
    assert_unchanged(&mut p, &resp, RecvError::AuthFailed);
    assert!(!p.t.is_up());
}

#[test]
fn config_errors() {
    let mut env = TestEnv::new(3);
    let k = env.key();
    let cfg = |private_key, peer_public| Config {
        private_key,
        peer_public,
        preshared: None,
        allowed_src: PEER_ADDR,
        keepalive_s: 0,
    };
    assert_eq!(
        Tunnel::new(&cfg([0; 32], pubkey(&k))).err(),
        Some(ConfigError::ZeroPrivateKey)
    );
    assert_eq!(
        Tunnel::new(&cfg(k, pubkey(&k))).err(),
        Some(ConfigError::BadPeerKey)
    );
    assert_eq!(
        Tunnel::new(&cfg(k, [0; 32])).err(),
        Some(ConfigError::BadPeerKey)
    );
    let mut one = [0u8; 32];
    one[0] = 1;
    assert_eq!(
        Tunnel::new(&cfg(k, one)).err(),
        Some(ConfigError::BadPeerKey)
    );
}

#[test]
fn initiation_from_network_is_ignored() {
    let mut p = Pair::up(4, 0, 0);
    // The peer acting as an initiator towards us, which this side never answers.
    let mut other = Tunnel::new(&Config {
        private_key: p.r.private,
        peer_public: p.r.peer,
        preshared: None,
        allowed_src: OUR_ADDR,
        keepalive_s: 0,
    })
    .unwrap();
    let mut out = [0u8; 200];
    let n = other.tick(0, &mut p.env, &mut out).unwrap();
    let init = out[..n].to_vec();
    let before = snapshot(&p.t);
    p.buf.fill(0xaa);
    assert_eq!(p.receive(1, &init), Received::Error(RecvError::Initiation));
    assert_eq!(snapshot(&p.t), before);
    assert!(p.buf.iter().all(|&b| b == 0xaa));
}

#[test]
fn bad_responses_change_nothing() {
    let mut p = Pair::new(5, 0, None);
    let init = p.tick(0).unwrap();
    let resp = p.respond(&init);

    let mut bad = resp.clone();
    bad[60] ^= 1;
    assert_unchanged(&mut p, &bad, RecvError::BadMac);

    // A tampered ephemeral with a correct mac1 fails authentication.
    let mut bad = resp.clone();
    bad[20] ^= 1;
    let m = r_mac(&r_hash(&[b"mac1----", &p.r.peer]), &bad[..60]);
    bad[60..76].copy_from_slice(&m);
    assert_unchanged(&mut p, &bad, RecvError::AuthFailed);

    let mut bad = resp.clone();
    bad[8] ^= 1;
    let m = r_mac(&r_hash(&[b"mac1----", &p.r.peer]), &bad[..60]);
    bad[60..76].copy_from_slice(&m);
    assert_unchanged(&mut p, &bad, RecvError::UnknownIndex);

    let mut bad = resp.clone();
    bad[1] = 1;
    assert_unchanged(&mut p, &bad, RecvError::Malformed);

    assert!(matches!(p.receive(2, &resp), Received::Reply(32)));
    assert_unchanged(&mut p, &resp, RecvError::UnknownIndex);
}

#[test]
fn response_to_a_retransmitted_initiation_is_refused() {
    let mut p = Pair::new(6, 0, None);
    let first = p.tick(0).unwrap();
    let old = p.respond(&first);
    let second = p.tick(REKEY_TIMEOUT_MS + 400).unwrap();
    assert_ne!(first[4..8], second[4..8]);
    assert_unchanged(&mut p, &old, RecvError::UnknownIndex);
    p.complete(REKEY_TIMEOUT_MS + 500, &second);
    assert!(p.t.is_up());
    let s = p.t.stats();
    assert_eq!(
        (
            s.handshakes_started,
            s.initiations_sent,
            s.handshakes_completed
        ),
        (1, 2, 1)
    );
}

#[test]
fn previous_session_still_receives() {
    let mut p = Pair::up(7, 0, 0);
    let old = p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 10));
    let old_index = p.r.remote_index;

    p.t.want_handshake = true;
    let init = p.tick(6_000).unwrap();
    let mut r_old = Responder::new(p.r.private, p.r.peer, None);
    r_old.send_key = p.r.send_key;
    r_old.remote_index = p.r.remote_index;
    let ka = p.complete(6_000, &init);
    assert_eq!(p.r.open_data(&ka).unwrap().0, 0);
    assert_ne!(p.r.remote_index, old_index);

    assert_eq!(p.receive(6_001, &old), Received::Packet(30));
    let later = r_old.seal_data_at(5, &ipv4(PEER_ADDR, OUR_ADDR, 1));
    assert_eq!(p.receive(6_002, &later), Received::Packet(21));
    // Sending uses the new session only.
    let d = p.send(6_003, &ipv4(OUR_ADDR, PEER_ADDR, 3)).unwrap();
    assert!(p.r.open_data(&d).is_some());

    // A second rekey drops the oldest session.
    p.t.want_handshake = true;
    let init = p.tick(12_000).unwrap();
    p.complete(12_000, &init);
    let oldest = r_old.seal_data_at(6, &ipv4(PEER_ADDR, OUR_ADDR, 1));
    assert_unchanged(&mut p, &oldest, RecvError::UnknownIndex);
}

#[test]
fn inner_packet_checks() {
    let mut p = Pair::up(8, 0, 0);
    let good = ipv4(PEER_ADDR, OUR_ADDR, 1);
    let d = p.r.seal_data(&good);
    assert_eq!(p.receive(1, &d), Received::Packet(21));

    let mut v6 = good.clone();
    v6[0] = 0x60;
    let d = p.r.seal_data(&v6);
    assert_eq!(p.receive(1, &d), Received::Error(RecvError::NotIpv4));

    let d = p.r.seal_data(&good[..16]);
    assert_eq!(p.receive(1, &d), Received::Error(RecvError::NotIpv4));

    let mut long = good.clone();
    long[2..4].copy_from_slice(&33u16.to_be_bytes());
    // Padding to 32 bytes makes 32 the most the header may claim.
    let d = p.r.seal_data(&long);
    assert_eq!(p.receive(1, &d), Received::Error(RecvError::BadLength));
    long[2..4].copy_from_slice(&32u16.to_be_bytes());
    let d = p.r.seal_data(&long);
    assert_eq!(p.receive(1, &d), Received::Packet(32));

    let mut short = good.clone();
    short[2..4].copy_from_slice(&19u16.to_be_bytes());
    let d = p.r.seal_data(&short);
    assert_eq!(p.receive(1, &d), Received::Error(RecvError::BadLength));

    let mut ihl = ipv4(PEER_ADDR, OUR_ADDR, 4);
    ihl[0] = 0x46;
    let d = p.r.seal_data(&ihl);
    assert_eq!(p.receive(1, &d), Received::Packet(24));
    ihl[0] = 0x44;
    let d = p.r.seal_data(&ihl);
    assert_eq!(p.receive(1, &d), Received::Error(RecvError::BadLength));

    let d = p.r.seal_data(&ipv4([172, 31, 254, 3], OUR_ADDR, 1));
    assert_eq!(p.receive(1, &d), Received::Error(RecvError::BadSource));
    assert_eq!(p.t.stats().bad_source, 1);

    let ka = p.r.seal_data(&[]);
    assert_eq!(p.receive(1, &ka), Received::Keepalive);
}

#[test]
fn replayed_data_is_refused() {
    let mut p = Pair::up(9, 0, 0);
    let a = p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 1));
    let b = p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 2));
    assert_eq!(p.receive(1, &b), Received::Packet(22));
    assert_eq!(p.receive(1, &a), Received::Packet(21));
    assert_unchanged(&mut p, &a, RecvError::Replay);
    assert_unchanged(&mut p, &b, RecvError::Replay);
    let too_old_base = p.r.seal_data_at(crate::REPLAY_WINDOW + 10, &[]);
    assert_eq!(p.receive(1, &too_old_base), Received::Keepalive);
    let old = p.r.seal_data_at(5, &[]);
    assert_unchanged(&mut p, &old, RecvError::Replay);
    assert_eq!(p.t.stats().replays, 3);
}

#[test]
fn counter_limits() {
    let mut p = Pair::up(10, 0, 0);
    let inner = ipv4(OUR_ADDR, PEER_ADDR, 1);

    p.t.current_mut().send_counter = REKEY_AFTER_MESSAGES - 2;
    p.send(1, &inner).unwrap();
    assert!(p.tick(5_001).is_none(), "no rekey below the limit");
    p.send(5_002, &inner).unwrap();
    let init = p.tick(5_003).unwrap();
    assert_eq!(init[0], 1, "rekey after REKEY_AFTER_MESSAGES");

    let mut p = Pair::up(11, 0, 0);
    p.t.current_mut().send_counter = REJECT_AFTER_MESSAGES - 1;
    let d = p.send(1, &inner).unwrap();
    assert_eq!(
        u64::from_le_bytes(d[8..16].try_into().unwrap()),
        REJECT_AFTER_MESSAGES - 1
    );
    assert_eq!(p.send(2, &inner), Err(SendError::NoSession));
    assert_eq!(
        p.tick(3).map(|d| d[0]),
        None,
        "rate limited after the last handshake"
    );
    assert!(!p.t.is_up());
    assert_eq!(p.tick(REKEY_TIMEOUT_MS).map(|d| d[0]), Some(1));

    let mut p = Pair::up(12, 0, 0);
    let at_limit = p.r.seal_data_at(REJECT_AFTER_MESSAGES, &[]);
    assert_unchanged(&mut p, &at_limit, RecvError::CounterLimit);
    let max = p.r.seal_data_at(u64::MAX, &[]);
    assert_unchanged(&mut p, &max, RecvError::CounterLimit);
    let below = p.r.seal_data_at(REJECT_AFTER_MESSAGES - 1, &[]);
    assert_eq!(p.receive(1, &below), Received::Keepalive);
}

#[test]
fn cookie_flow() {
    let mut p = Pair::new(13, 0, None);
    let cookie = [0x5a; 16];
    p.r.require_cookie = Some(cookie);
    let init = p.tick(0).unwrap();
    let sender = u32::from_le_bytes(init[4..8].try_into().unwrap());
    assert_eq!(init[132..], [0; 16]);
    assert_eq!(p.r.consume_initiation(&init), Err("mac2"));

    let reply = p.r.cookie_reply(sender ^ 1, cookie, [3; 24]);
    assert_unchanged(&mut p, &reply, RecvError::UnknownIndex);
    let mut reply = p.r.cookie_reply(sender, cookie, [3; 24]);
    reply[40] ^= 1;
    assert_unchanged(&mut p, &reply, RecvError::AuthFailed);
    let reply = p.r.cookie_reply(sender, cookie, [3; 24]);
    assert_eq!(p.receive(1, &reply), Received::Nothing);
    assert_unchanged(&mut p, &reply, RecvError::UnknownIndex);

    let again = p.tick(REKEY_TIMEOUT_MS + 333).unwrap();
    assert_ne!(again[132..], [0; 16]);
    let ka = p.complete(REKEY_TIMEOUT_MS + 400, &again);
    assert!(p.r.open_data(&ka).is_some());
}

#[test]
fn small_buffers() {
    let mut p = Pair::new(14, 0, None);
    let init = p.tick(0).unwrap();
    let resp = p.respond(&init);
    let mut small = [0u8; 16];
    assert_eq!(p.t.receive(1, &resp, &mut small), Received::Nothing);
    assert!(p.t.is_up());
    let ka = p.tick(2).unwrap();
    assert_eq!(p.r.open_data(&ka).unwrap(), (0, Vec::new()));
    assert!(p.tick(3).is_none());

    let d = p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 30));
    let before = snapshot(&p.t);
    assert_eq!(
        p.t.receive(4, &d, &mut [0u8; 63]),
        Received::Error(RecvError::BufferTooSmall)
    );
    assert_eq!(snapshot(&p.t), before);
    assert_eq!(p.t.receive(4, &d, &mut [0u8; 64]), Received::Packet(50));
    // The passive keepalive is due but does not fit.
    let before = snapshot(&p.t);
    assert!(p.t.tick(10_004, &mut p.env, &mut [0u8; 31]).is_none());
    assert_eq!(snapshot(&p.t), before);
    assert_eq!(p.tick(10_004).map(|d| d.len()), Some(32));

    let inner = ipv4(OUR_ADDR, PEER_ADDR, 30);
    let before = snapshot(&p.t);
    assert_eq!(
        p.t.send(5, &inner, &mut [0u8; 95]),
        Err(SendError::BufferTooSmall)
    );
    assert_eq!(snapshot(&p.t), before);
    assert_eq!(p.t.send(5, &inner, &mut [0u8; 96]), Ok(96));
    assert_eq!(p.t.send(5, &[], &mut [0u8; 96]), Err(SendError::Empty));
}
