mod common;

use common::*;
use ltegw_usb::*;

const STATUSES: [Status; 5] = [
    Status::Completed,
    Status::Stall,
    Status::Error,
    Status::Canceled,
    Status::NoDevice,
];

fn status(rng: &mut Rng) -> Status {
    if rng.chance(500) {
        Status::Completed
    } else {
        STATUSES[rng.below(5) as usize]
    }
}

// Data that is sometimes noise and sometimes a message of the protocol with a few bytes damaged.
fn blob(rng: &mut Rng) -> Vec<u8> {
    let f = frame(3, 14 + rng.below(200) as usize);
    let mut b = match rng.below(14) {
        0 => {
            let n = rng.below(70) as usize;
            rng.bytes(n)
        }
        1 => {
            let n = rng.below(2200) as usize;
            rng.bytes(n)
        }
        2 => {
            let (id, st) = (rng.below(6) as u32, rng.next() as u32);
            init_cmplt(id, if rng.chance(800) { 0 } else { st })
        }
        3 => {
            let id = rng.below(6) as u32;
            let n = rng.below(9) as usize;
            query_cmplt(id, &rng.bytes(n))
        }
        4 => set_cmplt(rng.below(6) as u32, 0),
        5 => keepalive(rng.next() as u32),
        6 => {
            let v = rng.next() as u32;
            indicate(if rng.chance(500) { 0x4001_000c } else { v })
        }
        7 => rndis_wrap(&[&f, &f]),
        8 => resp_available(),
        9 => ncm_params_bytes(),
        10 => ncm_string(),
        11 => {
            let mut b = vec![0u8; 2048];
            let n = ltegw_core::ncm::build(
                &mut b,
                &Phone::new(Kind::Ncm).ncm,
                rng.next() as u16,
                512,
                &f,
            );
            b.truncate(n);
            b
        }
        12 => {
            let cmd = [
                0x4e58_4e43,
                0x4854_5541,
                0x4e45_504f,
                0x5941_4b4f,
                0x4554_5257,
                0x4553_4c43,
            ][rng.below(6) as usize];
            let len = rng.below(600) as usize;
            let (a0, a1) = (rng.below(3) as u32, rng.below(3) as u32);
            ltegw_core::adbmsg::build(cmd, a0, a1, &vec![0; len]).to_vec()
        }
        _ => vec![0; rng.below(60) as usize],
    };
    for _ in 0..rng.below(4) {
        if !b.is_empty() && rng.chance(300) {
            let i = rng.below(b.len() as u64) as usize;
            b[i] = rng.next() as u8;
        }
    }
    if rng.chance(100) {
        let n = rng.below(b.len() as u64 + 1) as usize;
        b.truncate(n);
    }
    b
}

fn jump(r: &mut Rig, us: u64) {
    r.t += us;
    r.d.step(&mut r.p, &mut r.s, r.t);
}

fn garbage_completion(r: &mut Rig, rng: &mut Rng) {
    let st = status(rng);
    let data = blob(rng);
    // Pick one of the outstanding transfers; none outstanding means a spurious completion of a random kind.
    let mut cands: Vec<u8> = Vec::new();
    if r.p.ctrl.is_some() {
        cands.push(0);
    }
    if r.p.bin_n[0] > 0 {
        cands.push(1);
    }
    if r.p.bin_n[1] > 0 {
        cands.push(2);
    }
    if !r.p.bout[0].is_empty() {
        cands.push(3);
    }
    if !r.p.bout[1].is_empty() {
        cands.push(4);
    }
    if r.p.intr.is_some() {
        cands.push(5);
    }
    if cands.is_empty() || rng.chance(100) {
        // Spurious: only for kinds with nothing outstanding.
        match rng.below(6) {
            0 if r.p.ctrl.is_none() => r.ev(Event::ControlDone {
                status: st,
                data: &data,
            }),
            1 if r.p.bin_n[0] == 0 => r.ev(Event::BulkIn {
                pipe: Pipe::Data,
                status: st,
                data: &data,
            }),
            2 if r.p.bin_n[1] == 0 => r.ev(Event::BulkIn {
                pipe: Pipe::Adb,
                status: st,
                data: &data,
            }),
            3 if r.p.bout[0].is_empty() => r.ev(Event::BulkOutDone {
                pipe: Pipe::Data,
                status: st,
            }),
            4 if r.p.bout[1].is_empty() => r.ev(Event::BulkOutDone {
                pipe: Pipe::Adb,
                status: st,
            }),
            5 if r.p.intr.is_none() => r.ev(Event::InterruptIn {
                status: st,
                data: &data,
            }),
            _ => {}
        }
        return;
    }
    match cands[rng.below(cands.len() as u64) as usize] {
        0 => {
            r.p.ctrl = None;
            r.ev(Event::ControlDone {
                status: st,
                data: &data,
            });
        }
        1 => {
            r.p.take_in(0);
            r.ev(Event::BulkIn {
                pipe: Pipe::Data,
                status: st,
                data: &data,
            });
        }
        2 => {
            r.p.take_in(1);
            r.ev(Event::BulkIn {
                pipe: Pipe::Adb,
                status: st,
                data: &data,
            });
        }
        3 => {
            r.p.bout[0].pop_front();
            r.ev(Event::BulkOutDone {
                pipe: Pipe::Data,
                status: st,
            });
        }
        4 => {
            r.p.bout[1].pop_front();
            r.ev(Event::BulkOutDone {
                pipe: Pipe::Adb,
                status: st,
            });
        }
        _ => {
            r.p.intr = None;
            r.ev(Event::InterruptIn {
                status: st,
                data: &data,
            });
        }
    }
}

fn faults(r: &mut Rig, rng: &mut Rng) {
    r.p.refuse_open = rng.chance(100);
    r.p.refuse_ctrl = rng.chance(60);
    r.p.refuse_bout = [rng.chance(60), rng.chance(60)];
    r.p.refuse_off = rng.chance(100);
    r.p.refuse_on = rng.chance(100);
    r.p.refuse_claim = if rng.chance(100) {
        vec![rng.below(3) as u8]
    } else {
        vec![]
    };
    r.p.refuse_pipes = [rng.chance(60), rng.chance(60)];
    r.p.refuse_intr = rng.chance(60);
    r.p.refuse_bin = [rng.chance(60), rng.chance(60)];
    r.p.refuse_sign = rng.chance(100);
    r.ph.fault = [
        Fault::None,
        Fault::None,
        Fault::None,
        Fault::RefuseInit,
        Fault::BadMac,
        Fault::RefuseFilter,
        Fault::Silent,
        Fault::AlwaysStall,
        Fault::HangCtrl,
    ][rng.below(9) as usize];
    r.ph.hold_out = rng.chance(200);
    r.ph.hold_in = rng.chance(100);
    r.ph.adb_deaf = rng.chance(100);
    r.ph.adb_mode = [
        AdbMode::Normal,
        AdbMode::NoAuth,
        AdbMode::Untrusted,
        AdbMode::Malformed,
        AdbMode::Oversize,
        AdbMode::Silent,
        AdbMode::Empty,
        AdbMode::Refuse,
        AdbMode::ShortPayload,
        AdbMode::ConnectOnly,
    ][rng.below(10) as usize];
    r.ph.after_reset =
        [Kind::Rndis, Kind::Ncm, Kind::Charging, Kind::Garbage][rng.below(4) as usize];
    r.ph.stall_polls = rng.below(3) as usize;
    r.ph.empty_polls = rng.below(3) as usize;
}

fn limits_hold(r: &Rig) {
    assert!(r.p.bout[0].len() <= OUT_LIMIT && r.p.bout[1].len() <= 1);
    let state = r.d.stats().state;
    if state == 0 || state == 6 {
        assert!(
            r.clean(),
            "state {state} but open {} claimed {:?} outstanding {}",
            r.p.open,
            r.p.claimed,
            r.p.outstanding()
        );
    }
    assert!(r.d.stats().up == (state == 4));
}

fn one_sequence(seed: u64, actions: usize, cov: &mut [u64; 8]) -> u64 {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let kind = [
        Kind::Rndis,
        Kind::Ncm,
        Kind::Rndis,
        Kind::Ncm,
        Kind::Charging,
        Kind::Garbage,
    ][rng.below(6) as usize];
    let mut r = if rng.chance(700) {
        Rig::with_adb(kind, AdbMode::Normal)
    } else {
        Rig::new(kind)
    };
    let mut events = 0u64;
    r.ph.adb_strict = false;
    r.plug();
    for _ in 0..actions {
        events += 1;
        let before = r.p.reqs.len();
        let state_before = r.d.stats().state;
        match rng.below(100) {
            0..=24 => r.service(),
            25..=49 => garbage_completion(&mut r, &mut rng),
            50..=59 => jump(&mut r, 10_000 * (1 + rng.below(30))),
            60..=62 => jump(&mut r, rng.below(120_000_000)),
            63..=67 => {
                if r.p.power {
                    r.ev(Event::NewDevice(rng.below(256) as u8));
                }
            }
            68..=70 => r.ev(Event::DeviceGone),
            71..=78 => {
                let n = rng.below(1700) as usize;
                let f = frame(rng.next() as u8, n);
                r.send(&f);
            }
            79..=82 => faults(&mut r, &mut rng),
            83..=88 => {
                let m = blob(&mut rng);
                r.phone_says(m);
            }
            89..=92 => {
                for _ in 0..rng.below(4) {
                    let b = blob(&mut rng);
                    r.ph.rx.push_back(b);
                }
                r.service();
            }
            93..=95 => {
                for _ in 0..rng.below(4) {
                    let b = blob(&mut rng);
                    r.ph.adb_rx.push_back(b);
                }
                r.service();
            }
            96..=97 => r.unplug(rng.chance(500)),
            _ => {
                r.ph.kind = [Kind::Rndis, Kind::Ncm, Kind::Charging][rng.below(3) as usize];
                r.ph.has_adb = rng.chance(500);
                r.plug();
            }
        }
        if state_before == 5
            && r.d.stats().state == 5
            && !r.p.reqs[before..].iter().any(|q| matches!(q, Req::Open(_)))
        {
            assert!(
                r.p.reqs[before..]
                    .iter()
                    .all(|q| matches!(q, Req::Power(false) | Req::Release(_) | Req::Close)),
                "a torn-down session asked for {:?}",
                &r.p.reqs[before..]
            );
        }
        limits_hold(&r);
    }

    let st = r.d.stats();
    for (c, v) in cov.iter_mut().zip([
        st.attaches,
        st.restarts,
        st.rejected,
        st.rx_bad,
        st.rx_errors,
        st.tx_errors,
        st.adb_ok,
        st.adb_fail,
    ]) {
        *c += u64::from(v);
    }

    // Wind down: every transfer comes back, the faults go away, the phone no longer tethers.
    r.p.refuse_open = false;
    r.p.refuse_ctrl = false;
    r.p.refuse_bout = [false; 2];
    r.p.refuse_off = false;
    r.p.refuse_on = false;
    r.p.refuse_claim.clear();
    r.p.refuse_pipes = [false; 2];
    r.p.refuse_intr = false;
    r.p.refuse_bin = [false; 2];
    r.ph.after_reset = Kind::Charging;
    r.ph.fault = Fault::None;
    for _ in 0..40 {
        r.complete_all(Status::NoDevice);
        r.ev(Event::DeviceGone);
        r.run(5000);
    }
    assert_eq!(
        r.d.stats().state,
        0,
        "seed {seed}: not idle, log {:?}",
        r.p.logs.iter().rev().take(5).collect::<Vec<_>>()
    );
    assert!(r.clean() && r.p.power, "seed {seed}");

    // And it still works: a good phone comes up.
    r.ph.kind = Kind::Rndis;
    r.ph.after_reset = Kind::Rndis;
    r.ph.has_adb = false;
    r.ph.hold_out = false;
    r.ph.hold_in = false;
    r.ph.adb_deaf = false;
    r.plug();
    assert!(
        r.run_until(130_000, |r| r.is_up()),
        "seed {seed}: no recovery, state {}",
        r.state()
    );
    events
}

#[test]
fn arbitrary_events_never_panic_and_never_exceed_the_limits() {
    let seqs: u64 = std::env::var("FUZZ_SEQS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000);
    let mut events = 0u64;
    let mut cov = [0u64; 8];
    for seed in 1..=seqs {
        events += one_sequence(seed, 250, &mut cov);
    }
    eprintln!(
        "{seqs} sequences, {events} actions; attaches, restarts, rejected, rx_bad, rx_errors, tx_errors, adb_ok, adb_fail: {cov:?}"
    );
    if seqs >= 4000 {
        assert!(
            cov.iter().all(|c| *c > 100),
            "the sequences did not reach everything: {cov:?}"
        );
    }
    assert!(events >= 1_000_000 || seqs < 4000);
}
