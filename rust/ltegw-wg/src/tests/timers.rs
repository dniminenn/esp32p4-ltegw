//! Timer rules against a fake clock.

use std::vec::Vec;

use super::*;
use crate::{
    DEAD_SESSION_MS, KEEPALIVE_TIMEOUT_MS, REJECT_AFTER_TIME_MS, REKEY_AFTER_TIME_MS,
    REKEY_JITTER_MAX_MS, REKEY_ON_RECEIVE_MS, REKEY_TIMEOUT_MS, RecvError, SendError,
};

const STEP: u64 = 100;

/// Ticks every STEP ms over [from, to) and returns (time, message type) of everything sent.
fn run(p: &mut Pair, from: u64, to: u64) -> Vec<(u64, u8)> {
    let mut sent = Vec::new();
    let mut now = from;
    while now < to {
        if let Some(d) = p.tick(now) {
            sent.push((now, d[0]));
        }
        now += STEP;
    }
    sent
}

fn initiations(sent: &[(u64, u8)]) -> Vec<u64> {
    sent.iter().filter(|s| s.1 == 1).map(|s| s.0).collect()
}

fn keepalives(sent: &[(u64, u8)]) -> Vec<u64> {
    sent.iter().filter(|s| s.1 == 4).map(|s| s.0).collect()
}

#[test]
fn retransmits_forever_with_jitter() {
    let mut p = Pair::new(20, 25, None);
    let sent = run(&mut p, 0, 30 * 60 * 1000);
    let times = initiations(&sent);
    assert_eq!(sent.len(), times.len());
    assert_eq!(times[0], 0);
    let gaps: Vec<u64> = times.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(
        gaps.iter().all(
            |&g| (REKEY_TIMEOUT_MS..=REKEY_TIMEOUT_MS + REKEY_JITTER_MAX_MS + STEP).contains(&g)
        )
    );
    assert!(gaps.iter().any(|&g| g != gaps[0]), "jitter varies");
    assert!(
        *times.last().unwrap() > 30 * 60 * 1000 - 6000,
        "never gives up"
    );
    let s = p.t.stats();
    assert_eq!(s.handshakes_started, 1);
    assert_eq!(s.initiations_sent, times.len() as u64);
    assert!(times.len() > 330);
}

#[test]
fn persistent_keepalive_counts_from_last_send() {
    let mut p = Pair::up(21, 25, 0);
    let sent = run(&mut p, STEP, 30_000);
    assert_eq!(keepalives(&sent), [25_000]);
    p.send(30_000, &ipv4(OUR_ADDR, PEER_ADDR, 1)).unwrap();
    let ka = p.r.seal_data(&[]);
    assert_eq!(p.receive(31_000, &ka), Received::Keepalive);
    let sent = run(&mut p, 30_100, 100_000);
    assert_eq!(keepalives(&sent), [55_000, 80_000]);
    assert!(initiations(&sent).is_empty());

    let mut p = Pair::up(22, 0, 0);
    assert!(run(&mut p, 1, 119_000).is_empty(), "keepalive 0 is off");
}

#[test]
fn rekey_after_time_on_send() {
    let mut p = Pair::up(23, 0, 0);
    let inner = ipv4(OUR_ADDR, PEER_ADDR, 1);
    p.send(REKEY_AFTER_TIME_MS - 1, &inner).unwrap();
    assert!(p.tick(REKEY_AFTER_TIME_MS - 1).is_none());
    p.send(REKEY_AFTER_TIME_MS, &inner).unwrap();
    assert_eq!(p.tick(REKEY_AFTER_TIME_MS).unwrap()[0], 1);
    assert!(p.t.is_up(), "old session stays usable while rekeying");
    assert!(p.send(REKEY_AFTER_TIME_MS + 1, &inner).is_ok());

    // Keepalives are sends too, so an idle tunnel rekeys on the first one after 120 s.
    let mut p = Pair::up(24, 25, 0);
    let sent = run(&mut p, STEP, 130_000);
    assert_eq!(
        keepalives(&sent),
        [25_000, 50_000, 75_000, 100_000, 125_000]
    );
    assert_eq!(initiations(&sent), [125_100]);
}

#[test]
fn rekey_on_receive_after_165s() {
    let mut p = Pair::up(25, 0, 0);
    let d = p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 1));
    assert_eq!(p.receive(REKEY_ON_RECEIVE_MS - 1, &d), Received::Packet(21));
    assert!(p.tick(REKEY_ON_RECEIVE_MS - 1).is_none());
    let d = p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 1));
    assert_eq!(p.receive(REKEY_ON_RECEIVE_MS, &d), Received::Packet(21));
    assert_eq!(p.tick(REKEY_ON_RECEIVE_MS).unwrap()[0], 1);
}

#[test]
fn reject_after_time() {
    let mut p = Pair::up(26, 0, 0);
    let late = p.r.seal_data(&[]);
    assert!(p.tick(REJECT_AFTER_TIME_MS - 1).is_none());
    assert!(p.t.is_up());
    let before = snapshot(&p.t);
    assert_eq!(
        p.receive(REJECT_AFTER_TIME_MS, &late),
        Received::Error(RecvError::Expired)
    );
    assert_eq!(snapshot(&p.t), before);
    assert_eq!(
        p.send(REJECT_AFTER_TIME_MS, &ipv4(OUR_ADDR, PEER_ADDR, 1)),
        Err(SendError::NoSession)
    );
    assert_eq!(p.tick(REJECT_AFTER_TIME_MS).unwrap()[0], 1);
    assert!(!p.t.is_up());
    assert_eq!(
        p.receive(REJECT_AFTER_TIME_MS, &late),
        Received::Error(RecvError::UnknownIndex)
    );
}

#[test]
fn dead_session_rule() {
    let inner = ipv4(OUR_ADDR, PEER_ADDR, 1);
    let mut p = Pair::up(27, 0, 0);
    p.send(1_000, &inner).unwrap();
    p.send(10_000, &inner).unwrap();
    assert!(p.tick(1_000 + DEAD_SESSION_MS - 1).is_none());
    assert_eq!(p.tick(1_000 + DEAD_SESSION_MS).unwrap()[0], 1);

    // Anything authenticated from the peer disarms it; the next send arms it again.
    let mut p = Pair::up(28, 0, 0);
    p.send(1_000, &inner).unwrap();
    let ka = p.r.seal_data(&[]);
    assert_eq!(p.receive(10_000, &ka), Received::Keepalive);
    assert!(run(&mut p, 10_000, 20_000).is_empty());
    p.send(20_000, &inner).unwrap();
    let sent = run(&mut p, 20_000, 40_000);
    assert_eq!(initiations(&sent), [20_000 + DEAD_SESSION_MS]);

    // Keepalives alone never trigger it: the first handshake is the 120 s rekey.
    let mut p = Pair::up(29, 1, 0);
    let sent = run(&mut p, STEP, 121_000);
    assert!(keepalives(&sent).len() >= 118);
    assert_eq!(initiations(&sent), [REKEY_AFTER_TIME_MS + STEP]);
}

#[test]
fn passive_keepalive_after_receiving_data() {
    let mut p = Pair::up(30, 0, 0);
    let d = p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 1));
    assert_eq!(p.receive(1_000, &d), Received::Packet(21));
    assert!(run(&mut p, 1_000, 1_000 + KEEPALIVE_TIMEOUT_MS).is_empty());
    let ka = p.tick(1_000 + KEEPALIVE_TIMEOUT_MS).unwrap();
    assert_eq!(p.r.open_data(&ka).unwrap().1, Vec::<u8>::new());
    assert!(run(&mut p, 11_001, 60_000).is_empty());

    let mut p = Pair::up(31, 0, 0);
    let d = p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 1));
    assert_eq!(p.receive(1_000, &d), Received::Packet(21));
    p.send(5_000, &ipv4(OUR_ADDR, PEER_ADDR, 1)).unwrap();
    assert!(run(&mut p, 5_000, 12_000).is_empty());
}

#[test]
fn cookie_used_for_120s() {
    let mut p = Pair::new(32, 0, None);
    let init = p.tick(0).unwrap();
    let sender = u32::from_le_bytes(init[4..8].try_into().unwrap());
    p.r.consume_initiation(&init).unwrap();
    let reply = p.r.cookie_reply(sender, [9; 16], [1; 24]);
    assert_eq!(p.receive(1, &reply), Received::Nothing);
    let mut now = 2;
    let mut with = 0;
    let mut without = 0;
    while now < 200_000 {
        if let Some(d) = p.tick(now) {
            if d[132..] == [0; 16] {
                assert!(now >= 120_001);
                without += 1;
            } else {
                assert_eq!(d[132..], r_mac(&[9; 16], &d[..132]));
                assert!(now < 120_001);
                with += 1;
            }
        }
        now += STEP;
    }
    assert!(with > 20 && without > 10);
}

#[test]
fn handshake_waits_for_the_rate_limit() {
    let mut p = Pair::up(33, 0, 0);
    p.t.want_handshake = true;
    assert!(run(&mut p, 0, REKEY_TIMEOUT_MS).is_empty());
    assert_eq!(p.tick(REKEY_TIMEOUT_MS).unwrap()[0], 1);
}
