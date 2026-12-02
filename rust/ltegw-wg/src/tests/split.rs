//! Transport data in three steps: prepare on the owner, the cipher step (here or through the messages another core
//! would get), commit on the owner.

use std::vec::Vec;

use super::*;
use crate::job::{JOB_HEADER, JOB_MAX, MAX_BODY, RESULT_HEADER, RESULT_MAX};
use crate::{
    DATA_HEADER, Incoming, Job, Kind, Outcome, REJECT_AFTER_TIME_MS, REPLAY_WINDOW, RecvError,
    RecvTicket, SendError, run, work,
};

/// The cipher step as the worker core runs it: job message in, result message out.
fn via_messages(seq: u32, job: &Job, input: &[u8]) -> Option<Vec<u8>> {
    let mut msg = std::vec![0u8; JOB_MAX];
    let n = job.encode(seq, input, &mut msg).expect("encode");
    let mut res = std::vec![0u8; RESULT_MAX];
    let m = work(&msg[..n], &mut res).expect("work");
    let o = Outcome::decode(&res[..m]).expect("result decodes");
    assert_eq!((o.seq, o.kind), (seq, job.kind()));
    o.len
        .map(|l| res[RESULT_HEADER..RESULT_HEADER + l].to_vec())
}

fn local(job: &Job, input: &[u8]) -> Option<Vec<u8>> {
    let mut padded = input.to_vec();
    padded.resize(job.input_len(), 0);
    let mut out = std::vec![0u8; job.output_len()];
    let n = run(job, &padded, &mut out)?;
    assert_eq!(n, job.output_len());
    Some(out)
}

fn prepare(p: &mut Pair, now: u64, d: &[u8]) -> (Job, RecvTicket) {
    let mut out = [0u8; 64];
    match p.t.prepare_receive(now, d, &mut out) {
        Incoming::Open(job, t) => (job, t),
        Incoming::Done(r) => panic!("not transport data: {r:?}"),
    }
}

/// `receive` in separate steps; the plaintext lands in `p.buf` as the one call leaves it.
fn split_receive(p: &mut Pair, now: u64, d: &[u8], seq: u32) -> Received {
    let mut out = std::vec![0u8; 2048];
    let r = match p.t.prepare_receive(now, d, &mut out) {
        Incoming::Done(r) => r,
        Incoming::Open(job, t) => {
            let opened = via_messages(seq, &job, &d[DATA_HEADER..]);
            drop(job);
            if let Some(o) = &opened {
                out[..o.len()].copy_from_slice(o);
            }
            p.t.commit_receive(now, t, opened.as_deref())
        }
    };
    if let Received::Packet(n) | Received::Reply(n) = r {
        p.buf[..n].copy_from_slice(&out[..n]);
    }
    r
}

fn split_send(p: &mut Pair, now: u64, inner: &[u8], seq: u32) -> Result<Vec<u8>, SendError> {
    let (job, t) = p.t.prepare_send(now, inner.len())?;
    let d = via_messages(seq, &job, inner);
    p.t.commit_send(now, t, d.is_some())?;
    Ok(d.expect("sealed"))
}

#[test]
fn steps_match_the_one_call_path() {
    let mut a = Pair::new(60, 25, Some([3; 32]));
    let mut b = Pair::new(60, 25, Some([3; 32]));
    let mut now = 0;
    let mut seq = 0u32;
    let check = |a: &Pair, b: &Pair| {
        assert!(snapshot(&a.t) == snapshot(&b.t));
        assert_eq!(a.t.stats(), b.t.stats());
    };
    for round in 0..3u64 {
        let init = a.tick(now).expect("initiation");
        assert_eq!(b.tick(now).as_deref(), Some(&init[..]));
        let resp = a.respond(&init);
        assert_eq!(b.respond(&init), resp);
        let ra = a.receive(now, &resp);
        let rb = split_receive(&mut b, now, &resp, 0);
        assert_eq!(ra, rb);
        let Received::Reply(n) = ra else {
            panic!("{ra:?}")
        };
        assert_eq!(a.buf[..n], b.buf[..n]);
        check(&a, &b);

        for (i, len) in [1usize, 15, 16, 17, 100, 1300, 1440]
            .into_iter()
            .enumerate()
        {
            now += 7;
            seq += 1;
            let inner = ipv4(OUR_ADDR, PEER_ADDR, len);
            let da = a.send(now, &inner).unwrap();
            let db = split_send(&mut b, now, &inner, seq).unwrap();
            assert_eq!(da, db, "round {round} len {len}");
            assert_eq!(a.r.open_data(&da).unwrap().1[..inner.len()], inner[..]);

            let back = a.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, len));
            let mut forged = back.clone();
            forged[20 + i] ^= 1;
            let ka = a.r.seal_data(&[]);
            let bad_src = a.r.seal_data(&ipv4([9, 9, 9, 9], OUR_ADDR, len));
            for d in [&forged, &back, &back, &ka, &bad_src, &init, &resp] {
                let ra = a.receive(now, d);
                let rb = split_receive(&mut b, now, d, seq);
                assert_eq!(ra, rb, "round {round} len {len}");
                if let Received::Packet(n) = ra {
                    assert_eq!(a.buf[..n], b.buf[..n]);
                }
                check(&a, &b);
            }
        }
        // Keepalives from the timers, then the next handshake.
        now += 30_000;
        assert_eq!(a.tick(now), b.tick(now));
        a.t.want_handshake = true;
        b.t.want_handshake = true;
        check(&a, &b);
    }
    assert!(a.t.stats().rx_packets >= 21);
}

#[test]
fn commits_out_of_counter_order_follow_the_replay_window() {
    let mut p = Pair::up(61, 0, 0);
    let datagrams: Vec<Vec<u8>> = (0..64)
        .map(|i| p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 20 + i)))
        .collect();
    let mut jobs: Vec<_> = datagrams.iter().map(|d| prepare(&mut p, 1, d)).collect();
    let opened: Vec<_> = jobs
        .iter()
        .zip(&datagrams)
        .map(|((j, _), d)| local(j, &d[DATA_HEADER..]))
        .collect();
    // A fixed shuffle: odd counters backwards, then even ones forwards.
    let mut order: Vec<usize> = (0..64).filter(|i| i % 2 == 1).rev().collect();
    order.extend((0..64).filter(|i| i % 2 == 0));
    for &i in &order {
        let t = jobs[i].1;
        assert_eq!(t.counter(), i as u64);
        let r = p.t.commit_receive(2, t, opened[i].as_deref());
        assert_eq!(r, Received::Packet(40 + i), "counter {i}");
    }
    for &i in &order {
        let r = p.t.commit_receive(2, jobs[i].1, opened[i].as_deref());
        assert_eq!(r, Received::Error(RecvError::Replay), "counter {i}");
    }
    jobs.clear();

    // Far ahead first, then the oldest counter still inside the window, then one just outside it.
    let top = 64 + REPLAY_WINDOW + 100;
    let mk = |p: &mut Pair, c: u64| {
        let d = p.r.seal_data_at(c, &[]);
        let (job, t) = prepare(p, 3, &d);
        (t, local(&job, &d[DATA_HEADER..]))
    };
    let (t_top, o_top) = mk(&mut p, top);
    let (t_in, o_in) = mk(&mut p, top - REPLAY_WINDOW);
    let (t_out, o_out) = mk(&mut p, top - REPLAY_WINDOW - 1);
    let (t_mid, o_mid) = mk(&mut p, top - 5);
    assert_eq!(
        p.t.commit_receive(3, t_top, o_top.as_deref()),
        Received::Keepalive
    );
    assert_eq!(
        p.t.commit_receive(3, t_mid, o_mid.as_deref()),
        Received::Keepalive
    );
    assert_eq!(
        p.t.commit_receive(3, t_in, o_in.as_deref()),
        Received::Keepalive
    );
    let before = snapshot(&p.t);
    assert_eq!(
        p.t.commit_receive(3, t_out, o_out.as_deref()),
        Received::Error(RecvError::Replay)
    );
    assert!(snapshot(&p.t) == before);
    assert_eq!(p.t.stats().replays, 65);
}

#[test]
fn jobs_of_a_replaced_session_are_dropped() {
    let mut p = Pair::up(62, 0, 0);
    let first = p.r.clone();
    let inner = ipv4(OUR_ADDR, PEER_ADDR, 200);
    let d1 = p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 1));
    let (rj1, rt1) = prepare(&mut p, 1, &d1);
    let (sj1, st1) = p.t.prepare_send(1, inner.len()).unwrap();

    // One rekey, its confirmation left to the next tick: the first session becomes the previous one and its jobs
    // still commit.
    p.t.want_handshake = true;
    let init = p.tick(6_000).unwrap();
    let resp = p.respond(&init);
    assert_eq!(p.t.receive(6_000, &resp, &mut [0u8; 16]), Received::Nothing);
    let o = local(&rj1, &d1[DATA_HEADER..]);
    assert_eq!(
        p.t.commit_receive(6_001, rt1, o.as_deref()),
        Received::Packet(21)
    );
    let sealed = local(&sj1, &inner).unwrap();
    assert_eq!(p.t.commit_send(6_001, st1, true), Ok(()));
    assert_eq!(
        first.open_data(&sealed).unwrap().1[..inner.len()],
        inner[..]
    );
    // That commit was on the old session, so the new one still waits for its confirmation.
    let ka = p.tick(6_002).expect("confirmation");
    assert_eq!(p.r.open_data(&ka).unwrap(), (0, Vec::new()));

    // Jobs on the first session in flight across a second rekey, which clears it.
    let d2 = first.seal_data_at(7, &ipv4(PEER_ADDR, OUR_ADDR, 2));
    let (rj2, rt2) = prepare(&mut p, 6_003, &d2);
    let o2 = local(&rj2, &d2[DATA_HEADER..]);
    p.t.want_handshake = true;
    let init = p.tick(12_000).unwrap();
    p.complete(12_000, &init);
    let before = snapshot(&p.t);
    let replaced = p.t.stats().replaced;
    assert_eq!(
        p.t.commit_receive(12_001, rt2, o2.as_deref()),
        Received::Error(RecvError::Replaced)
    );
    assert_eq!(p.t.commit_send(12_001, st1, true), Err(SendError::Replaced));
    assert!(snapshot(&p.t) == before);
    assert_eq!(p.t.stats().replaced, replaced + 2);

    // A session that expires while its job is out is dropped the same way.
    let mut p = Pair::up(63, 0, 0);
    let d = p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 3));
    let (j, t) = prepare(&mut p, REJECT_AFTER_TIME_MS - 1, &d);
    let (_, st) = p.t.prepare_send(REJECT_AFTER_TIME_MS - 1, 20).unwrap();
    let o = local(&j, &d[DATA_HEADER..]);
    assert_eq!(
        p.t.commit_receive(REJECT_AFTER_TIME_MS, t, o.as_deref()),
        Received::Error(RecvError::Replaced)
    );
    p.tick(REJECT_AFTER_TIME_MS);
    assert_eq!(
        p.t.commit_send(REJECT_AFTER_TIME_MS, st, true),
        Err(SendError::Replaced)
    );
    assert_eq!(p.t.stats().replaced, 2);
}

#[test]
fn a_failed_cipher_step_changes_nothing() {
    let mut p = Pair::up(64, 0, 0);
    let d = p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 50));
    let (job, t) = prepare(&mut p, 1, &d);
    let mut tampered = d[DATA_HEADER..].to_vec();
    tampered[9] ^= 0x40;
    let mut out = std::vec![0xaau8; 2048];
    assert_eq!(run(&job, &tampered, &mut out), None);
    assert!(
        out[..tampered.len() - 16].iter().all(|&b| b == 0),
        "no plaintext"
    );
    assert_eq!(via_messages(5, &job, &tampered), None);
    assert_eq!(run(&job, &tampered[1..], &mut out), None, "wrong length");

    let before = snapshot(&p.t);
    assert_eq!(
        p.t.commit_receive(1, t, None),
        Received::Error(RecvError::AuthFailed)
    );
    // A plaintext of the wrong length is not taken either.
    assert_eq!(
        p.t.commit_receive(1, t, Some(&[0u8; 7])),
        Received::Error(RecvError::AuthFailed)
    );
    assert!(snapshot(&p.t) == before);
    assert_eq!(p.t.stats().auth_failures, 2);
    // The counter was not used up: the genuine datagram still goes through.
    let o = local(&job, &d[DATA_HEADER..]);
    assert_eq!(p.t.commit_receive(1, t, o.as_deref()), Received::Packet(70));

    let (_, st) = p.t.prepare_send(2, 30).unwrap();
    let before = snapshot(&p.t);
    let dropped = p.t.stats().dropped;
    assert_eq!(
        p.t.commit_send(2, st, false),
        Err(SendError::BufferTooSmall)
    );
    assert!(snapshot(&p.t) == before);
    assert_eq!(p.t.stats().dropped, dropped + 1);
}

#[test]
fn a_job_committed_twice_is_a_replay() {
    let mut p = Pair::up(65, 0, 0);
    let d = p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, 10));
    let (j1, t1) = prepare(&mut p, 1, &d);
    let (j2, t2) = prepare(&mut p, 1, &d);
    assert_eq!(t1, t2);
    let o1 = local(&j1, &d[DATA_HEADER..]);
    let o2 = via_messages(1, &j2, &d[DATA_HEADER..]);
    assert_eq!(o1, o2);
    assert_eq!(
        p.t.commit_receive(1, t1, o1.as_deref()),
        Received::Packet(30)
    );
    let before = snapshot(&p.t);
    assert_eq!(
        p.t.commit_receive(1, t2, o2.as_deref()),
        Received::Error(RecvError::Replay)
    );
    assert_eq!(
        p.t.commit_receive(1, t1, o1.as_deref()),
        Received::Error(RecvError::Replay)
    );
    assert!(snapshot(&p.t) == before);
    assert_eq!(p.t.stats().replays, 2);
}

#[test]
fn sends_prepared_in_order_may_commit_in_order_after_running_anywhere() {
    let mut p = Pair::up(66, 0, 0);
    let inners: Vec<Vec<u8>> = (0..8)
        .map(|i| ipv4(OUR_ADDR, PEER_ADDR, 100 * i + 3))
        .collect();
    let jobs: Vec<_> = inners
        .iter()
        .map(|x| p.t.prepare_send(1, x.len()).unwrap())
        .collect();
    // Odd ones through messages, even ones here, finished in reverse.
    let mut outs: Vec<Option<Vec<u8>>> = std::vec![None; 8];
    for i in (0..8).rev() {
        outs[i] = if i % 2 == 1 {
            via_messages(i as u32, &jobs[i].0, &inners[i])
        } else {
            local(&jobs[i].0, &inners[i])
        };
    }
    for (i, (_, t)) in jobs.iter().enumerate() {
        assert_eq!(t.counter(), i as u64 + 1);
        assert_eq!(p.t.commit_send(1, *t, true), Ok(()));
        let d = outs[i].as_ref().unwrap();
        assert_eq!(d.len(), t.datagram_len());
        let (c, plain) = p.r.open_data(d).unwrap();
        assert_eq!(c, i as u64 + 1);
        assert_eq!(plain[..inners[i].len()], inners[i][..]);
    }
    assert_eq!(p.t.stats().tx_packets, 8);

    assert_eq!(p.t.prepare_send(1, 0).err(), Some(SendError::Empty));
    assert_eq!(
        p.t.prepare_send(1, MAX_BODY + 1).err(),
        Some(SendError::TooLong)
    );
    let before = snapshot(&p.t);
    assert_eq!(
        p.send(1, &std::vec![0x45u8; MAX_BODY + 1]),
        Err(SendError::TooLong)
    );
    assert!(snapshot(&p.t) == before);
    assert!(p.send(1, &std::vec![0x45u8; MAX_BODY]).is_ok());
}

/// Every job and result message `cases` makes, valid ones.
fn valid_messages(seed: u64) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut p = Pair::up(seed, 0, 0);
    let mut jobs = Vec::new();
    let mut results = Vec::new();
    let add =
        |job: &Job, input: &[u8], seq: u32, jobs: &mut Vec<Vec<u8>>, results: &mut Vec<Vec<u8>>| {
            let mut m = std::vec![0u8; JOB_MAX];
            let n = job.encode(seq, input, &mut m).unwrap();
            m.truncate(n);
            let mut r = std::vec![0u8; RESULT_MAX];
            let k = work(&m, &mut r).unwrap();
            r.truncate(k);
            jobs.push(m);
            results.push(r);
        };
    for (i, len) in [0usize, 1, 16, 33, 1300].into_iter().enumerate() {
        let d = p.r.seal_data(&ipv4(PEER_ADDR, OUR_ADDR, len));
        let (j, _) = prepare(&mut p, 1, &d);
        add(&j, &d[DATA_HEADER..], i as u32, &mut jobs, &mut results);
        let mut bad = d.clone();
        bad[20] ^= 1;
        add(
            &j,
            &bad[DATA_HEADER..],
            u32::MAX - i as u32,
            &mut jobs,
            &mut results,
        );
        let (s, _) = p.t.prepare_send(1, len + 1).unwrap();
        add(
            &s,
            &ipv4(OUR_ADDR, PEER_ADDR, len)[..len + 1],
            1000 + i as u32,
            &mut jobs,
            &mut results,
        );
    }
    (jobs, results)
}

/// A decoded job message, written again.
fn reencode_job(m: &[u8]) -> Option<Vec<u8>> {
    let (seq, job, input) = Job::decode(m)?;
    let mut out = std::vec![0u8; JOB_MAX];
    let n = job
        .encode(seq, input, &mut out)
        .expect("a decoded job encodes");
    out.truncate(n);
    Some(out)
}

fn reencode_result(m: &[u8]) -> Option<Vec<u8>> {
    let o = Outcome::decode(m)?;
    let mut out = o.header().to_vec();
    out.extend_from_slice(&m[RESULT_HEADER..]);
    Some(out)
}

#[test]
fn messages_round_trip_exactly() {
    let (jobs, results) = valid_messages(67);
    let mut p = Pair::up(67, 0, 0);
    for (m, r) in jobs.iter().zip(&results) {
        assert_eq!(reencode_job(m).as_deref(), Some(&m[..]));
        assert_eq!(reencode_result(r).as_deref(), Some(&r[..]));
        // The worker's answer is the local cipher step's.
        let (seq, job, input) = Job::decode(m).unwrap();
        let o = Outcome::decode(r).unwrap();
        assert_eq!((o.seq, o.kind), (seq, job.kind()));
        let mut out = std::vec![0u8; job.output_len()];
        assert_eq!(run(&job, input, &mut out), o.len);
        if let Some(l) = o.len {
            assert_eq!(out[..l], r[RESULT_HEADER..]);
        }
        if job.kind() == Kind::Seal {
            assert_eq!(input.len() % 16, 0);
        }
    }
    // Failed opens come back as failures without output.
    assert!(
        results
            .iter()
            .any(|r| Outcome::decode(r).unwrap().len.is_none())
    );
    // A job whose input does not match its kind cannot be written.
    let d = p.r.seal_data(&[]);
    let (j, _) = prepare(&mut p, 1, &d);
    let mut buf = std::vec![0u8; JOB_MAX];
    assert_eq!(j.encode(1, &d[DATA_HEADER + 1..], &mut buf), None);
    assert_eq!(
        j.encode(1, &d[DATA_HEADER..], &mut buf[..JOB_HEADER + 15]),
        None
    );
}

#[test]
fn malformed_messages_are_refused() {
    let (jobs, results) = valid_messages(68);
    for (m, r) in jobs.iter().zip(&results) {
        for len in 0..m.len() {
            assert!(Job::decode(&m[..len]).is_none(), "job cut to {len}");
        }
        for len in 0..r.len() {
            assert!(Outcome::decode(&r[..len]).is_none(), "result cut to {len}");
        }
        let mut longer = m.clone();
        longer.push(0);
        assert!(Job::decode(&longer).is_none());
        let mut longer = r.clone();
        longer.push(0);
        assert!(Outcome::decode(&longer).is_none());
        // Every header byte: refused, or a different message that is still exactly what its fields say.
        for i in 0..JOB_HEADER {
            for bit in 0..8 {
                let mut x = m.clone();
                x[i] ^= 1 << bit;
                if let Some(again) = reencode_job(&x) {
                    assert_eq!(again, x);
                    assert!(
                        (4..8).contains(&i) || (8..20).contains(&i) || i >= 24,
                        "byte {i} accepted"
                    );
                }
            }
        }
        for i in 0..RESULT_HEADER {
            for bit in 0..8 {
                let mut x = r.clone();
                x[i] ^= 1 << bit;
                if let Some(again) = reencode_result(&x) {
                    assert_eq!(again, x);
                    assert!((4..8).contains(&i), "byte {i} accepted");
                }
            }
        }
    }
}

#[test]
fn fuzz_message_decoding() {
    let rounds: u64 = if cfg!(debug_assertions) {
        50_000
    } else {
        1_000_000
    };
    let (jobs, results) = valid_messages(69);
    let mut rng = TestEnv::new(0xdec0de);
    let (mut job_ok, mut result_ok) = (0u64, 0u64);
    for i in 0..rounds {
        let base = if i % 2 == 0 {
            &jobs[(rng.next_u64() % jobs.len() as u64) as usize]
        } else {
            &results[(rng.next_u64() % results.len() as u64) as usize]
        };
        let m = if rng.next_u64().is_multiple_of(4) {
            let mut m = std::vec![0u8; (rng.next_u64() % 1700) as usize];
            rng.random(&mut m);
            if m.len() > 1 && rng.next_u64().is_multiple_of(2) {
                m[0] = if i % 2 == 0 { 0x4a } else { 0x52 };
                m[1] = (rng.next_u64() % 3) as u8;
            }
            m
        } else {
            let mut m = base.clone();
            for _ in 0..1 + rng.next_u64() % 3 {
                let r = rng.next_u64();
                match r % 4 {
                    0 if !m.is_empty() => {
                        let at = (r >> 8) as usize % m.len().min(JOB_HEADER);
                        m[at] ^= 1 << ((r >> 4) % 8);
                    }
                    1 => m.truncate((r >> 8) as usize % (m.len() + 1)),
                    2 => m.push((r >> 8) as u8),
                    _ if m.len() >= 24 => {
                        // A length field set to something near the truth.
                        let at = if m[0] == 0x4a { 20 } else { 8 };
                        let v = (m.len() as u32)
                            .wrapping_add((r >> 8) as u32 % 64)
                            .wrapping_sub(32);
                        m[at..at + 4].copy_from_slice(&v.to_le_bytes());
                    }
                    _ => {}
                }
            }
            m
        };
        if let Some(again) = reencode_job(&m) {
            assert_eq!(again, m);
            job_ok += 1;
            let mut out = std::vec![0u8; RESULT_MAX];
            let n = work(&m, &mut out).expect("a job message works");
            assert!(Outcome::decode(&out[..n]).is_some());
        }
        if let Some(again) = reencode_result(&m) {
            assert_eq!(again, m);
            result_ok += 1;
        }
        assert!(Job::decode(&m).is_none() || Outcome::decode(&m).is_none());
    }
    std::println!("{rounds} messages, {job_ok} jobs and {result_ok} results accepted");
    assert!(job_ok > 0 && result_ok > 0);
}

/// Scalar keystream, counting the blocks asked for.
struct Counting(usize);

impl ltegw_aead::Keystream for Counting {
    fn blocks(
        &mut self,
        key: &[u32; 8],
        nonce: &[u32; 3],
        counter: u32,
        out: &mut [ltegw_aead::Block],
    ) {
        self.0 += out.len();
        ltegw_aead::Keystream::blocks(&mut ltegw_aead::Scalar, key, nonce, counter, out);
    }
}

#[test]
fn a_supplied_keystream_reaches_the_cipher_step() {
    let mut p = Pair::up(67, 0, 0);
    let inner = ipv4(OUR_ADDR, PEER_ADDR, 1300);
    let (job, t) = p.t.prepare_send(1, inner.len()).unwrap();
    let mut padded = inner.clone();
    padded.resize(job.input_len(), 0);
    let mut out = std::vec![0u8; job.output_len()];
    let mut c = Counting(0);
    assert_eq!(
        crate::run_with(&mut c, &job, &padded, &mut out),
        Some(job.output_len())
    );
    assert_eq!(c.0, 1 + padded.len().div_ceil(64));
    assert_eq!(Some(out.clone()), local(&job, &inner));

    let mut msg = std::vec![0u8; JOB_MAX];
    let n = job.encode(5, &inner, &mut msg).unwrap();
    let mut res = std::vec![0u8; RESULT_MAX];
    let mut c = Counting(0);
    let m = crate::work_with(&mut c, &msg[..n], &mut res).unwrap();
    assert_eq!(c.0, 1 + padded.len().div_ceil(64));
    assert_eq!(res[RESULT_HEADER..m], out[..]);
    assert_eq!(p.t.commit_send(1, t, true), Ok(()));
    assert_eq!(p.r.open_data(&out).unwrap().1[..inner.len()], inner[..]);
}
