//! The vector unit as a keystream source, with a fake unit: when it is used, that it is compared with the scalar code
//! first and again every minute, and that any difference sends both tasks back to the scalar code for good. The
//! assembly itself runs only on the board; its self-test there is what proves it.
mod common;

use common::unit::{FakeUnit, Mode, chacha_block};
#[cfg(feature = "unaligned")]
use common::unit::{Mac, Xor};
use common::*;
use ltegw_aead::{BATCH, Block, TAG_LEN, open_with, seal, seal_with};
use ltegw_fw::pipe::Offload;
use ltegw_fw::vector::{Engine, Health, MIN_BLOCKS, RETEST_MS, VectorUnit, Verdict};
use ltegw_fw::worker::{Worker, WorkerIo};
use std::collections::VecDeque;
use std::fmt;

const KEY: [u8; 32] = [0x11; 32];
const NONCE: [u8; 12] = [0x22; 12];

/// Runs of the full test: six keys, six counters, every length up to BATCH.
const FULL: u32 = 6 * 6 * BATCH as u32;

fn unit(mode: Mode) -> FakeUnit {
    FakeUnit {
        mode,
        ..Default::default()
    }
}

fn started(mode: Mode) -> (Engine, FakeUnit, Verdict) {
    let mut e = Engine::new();
    let mut u = unit(mode);
    let v = e.start(&mut u, 0);
    (e, u, v)
}

fn sealed_with(e: &mut Engine, u: &mut FakeUnit, len: usize) -> Vec<u8> {
    let plain: Vec<u8> = (0..len).map(|i| i as u8).collect();
    let mut out = vec![0u8; len + TAG_LEN];
    seal_with(&mut e.source(u), &KEY, &NONCE, &[], &plain, &mut out).unwrap();
    out
}

fn sealed(len: usize) -> Vec<u8> {
    let plain: Vec<u8> = (0..len).map(|i| i as u8).collect();
    let mut out = vec![0u8; len + TAG_LEN];
    seal(&KEY, &NONCE, &[], &plain, &mut out).unwrap();
    out
}

#[test]
fn the_fake_unit_is_rfc_8439() {
    // Section 2.3.2.
    let mut s = [0u32; 16];
    s[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    for i in 0..8 {
        s[4 + i] = u32::from_le_bytes([
            4 * i as u8,
            4 * i as u8 + 1,
            4 * i as u8 + 2,
            4 * i as u8 + 3,
        ]);
    }
    s[12..].copy_from_slice(&[1, 0x0900_0000, 0x4a00_0000, 0]);
    let b = chacha_block(&s);
    assert_eq!((b[0], b[15]), (0xe4e7_f110, 0x4e3c_50a2));
}

#[test]
fn a_good_unit_passes_and_carries_runs_of_two_or_more() {
    let (mut e, mut u, v) = started(Mode::Good);
    assert_eq!(v, Verdict::Passed(FULL));
    assert_eq!((e.health(), e.tests(), e.mismatches()), (Health::On, 1, 0));
    assert_eq!(e.news(), Some(Health::On));
    assert_eq!(e.news(), None);
    for len in [0usize, 1, 63, 64, 65, 300, 1300, 1420] {
        let (calls, blocks) = (u.calls, u.blocks);
        assert_eq!(sealed_with(&mut e, &mut u, len), sealed(len), "len {len}");
        let total = 1 + len.div_ceil(64);
        let used = u.blocks - blocks;
        if total < MIN_BLOCKS {
            assert_eq!(u.calls, calls, "len {len}: a lone block stays scalar");
        } else {
            assert_eq!(used, total, "len {len}: every block from the unit");
        }
        // And back.
        let s = sealed(len);
        let mut back = vec![0u8; len];
        assert_eq!(
            open_with(&mut e.source(&mut u), &KEY, &NONCE, &[], &s, &mut back),
            Some(len)
        );
    }
    assert_eq!(e.health(), Health::On);
}

/// Poly1305 runs of the full test: four kinds of key and data, sixteen alignments, one to four chunks.
#[cfg(feature = "unaligned")]
const FULL_MAC: u32 = 4 * 16 * 4;

#[cfg(feature = "unaligned")]
fn with_mac(mac: Mac) -> (Engine, FakeUnit, Verdict) {
    let mut e = Engine::new();
    let mut u = FakeUnit {
        mac,
        ..Default::default()
    };
    let v = e.start(&mut u, 0);
    (e, u, v)
}

#[cfg(feature = "unaligned")]
#[test]
fn a_unit_with_poly1305_is_tested_and_then_takes_the_long_packets() {
    let (mut e, mut u, v) = with_mac(Mac::Good);
    assert_eq!(v, Verdict::Passed(FULL + FULL_MAC));
    assert!(e.mac() && e.health() == Health::On);
    assert_eq!(u.mac_calls as u32, FULL_MAC);
    for len in [0usize, 64, 383, 384, 399, 400, 1300, 1420] {
        let (calls, chunks) = (u.mac_calls, u.mac_chunks);
        assert_eq!(sealed_with(&mut e, &mut u, len), sealed(len), "len {len}");
        if len >= 384 {
            assert_eq!(u.mac_calls, calls + 1, "len {len}");
            assert_eq!(u.mac_chunks - chunks, (len - 16) / 64, "len {len}");
        } else {
            assert_eq!(
                u.mac_calls, calls,
                "len {len}: short packets stay with the scalar code"
            );
        }
        let s = sealed(len);
        let mut back = vec![0u8; len];
        assert_eq!(
            open_with(&mut e.source(&mut u), &KEY, &NONCE, &[], &s, &mut back),
            Some(len)
        );
        assert_eq!(back, (0..len).map(|i| i as u8).collect::<Vec<u8>>());
    }
    // A unit without it is used for the keystream alone.
    let (mut e, mut u, v) = with_mac(Mac::Absent);
    assert_eq!(v, Verdict::Passed(FULL));
    assert!(!e.mac() && e.health() == Health::On);
    assert_eq!(sealed_with(&mut e, &mut u, 1300), sealed(1300));
    assert_eq!(u.mac_calls, 0);
}

/// Runs of the one-call test: three keys, sixteen alignments, one to three blocks, with and without the last
/// block.
#[cfg(feature = "unaligned")]
const FULL_XOR: u32 = 3 * 16 * 3 * 2;

#[cfg(feature = "unaligned")]
fn with_xor(mac: Mac, xor: Xor) -> (Engine, FakeUnit, Verdict) {
    let mut e = Engine::new();
    let mut u = FakeUnit {
        mac,
        xor,
        ..Default::default()
    };
    let v = e.start(&mut u, 0);
    (e, u, v)
}

#[cfg(feature = "unaligned")]
#[test]
fn a_unit_with_the_one_call_path_is_tested_and_then_takes_the_long_packets() {
    let (mut e, mut u, v) = with_xor(Mac::Good, Xor::Good);
    assert_eq!(v, Verdict::Passed(FULL + FULL_MAC + FULL_XOR));
    assert!(e.xor() && e.mac() && e.health() == Health::On);
    assert_eq!(u.xor_calls as u32, FULL_XOR);
    for len in [0usize, 64, 383, 400, 464, 1280, 1296, 1300, 1328, 1424] {
        let (xors, calls) = (u.xor_calls, u.calls);
        assert_eq!(sealed_with(&mut e, &mut u, len), sealed(len), "len {len}");
        // Six blocks or more through the unit, with sixteen bytes after them.
        let n = match len % 64 {
            0 => (len / 64).saturating_sub(1),
            16.. => len / 64,
            _ => 0,
        };
        if n >= 6 {
            assert_eq!(u.xor_calls, xors + 1, "len {len}");
            assert_eq!(u.calls, calls, "len {len}: no keystream fetched beside it");
        } else {
            assert_eq!(u.xor_calls, xors, "len {len}");
        }
        let s = sealed(len);
        let mut back = vec![0u8; len];
        assert_eq!(
            open_with(&mut e.source(&mut u), &KEY, &NONCE, &[], &s, &mut back),
            Some(len)
        );
        assert_eq!(back, (0..len).map(|i| i as u8).collect::<Vec<u8>>());
    }
    // It is used only together with the unit's Poly1305, and not tested without.
    let (mut e, mut u, v) = with_xor(Mac::Absent, Xor::Good);
    assert_eq!(v, Verdict::Passed(FULL + FULL_XOR));
    assert!(!e.xor());
    let xors = u.xor_calls;
    assert_eq!(sealed_with(&mut e, &mut u, 1328), sealed(1328));
    assert_eq!(u.xor_calls, xors);
    // A unit without it carries on as before.
    let (e, _, v) = with_xor(Mac::Good, Xor::Absent);
    assert_eq!(v, Verdict::Passed(FULL + FULL_MAC));
    assert!(!e.xor() && e.mac());
}

#[cfg(feature = "unaligned")]
#[test]
fn a_wrong_one_call_path_turns_the_whole_unit_off() {
    for xor in [Xor::WrongAt(0), Xor::WrongAt(9), Xor::NoTail] {
        let (mut e, mut u, v) = with_xor(Mac::Good, xor);
        assert!(matches!(v, Verdict::XorMismatch { .. }), "{xor:?}: {v:?}");
        assert_eq!(
            (e.health(), e.xor(), e.mac(), e.mismatches()),
            (Health::Failed, false, false, 1)
        );
        let (calls, xors) = (u.calls, u.xor_calls);
        assert_eq!(sealed_with(&mut e, &mut u, 1328), sealed(1328));
        assert_eq!(
            (u.calls, u.xor_calls),
            (calls, xors),
            "nothing of the unit is used again"
        );
    }
    // Wrong only later: the test a minute on finds it, and until then what it seals does not open.
    let (mut e, mut u, v) = with_xor(Mac::Good, Xor::GoodFor(FULL_XOR as usize + 1));
    assert_eq!(v, Verdict::Passed(FULL + FULL_MAC + FULL_XOR));
    assert_eq!(sealed_with(&mut e, &mut u, 1328), sealed(1328));
    assert_ne!(sealed_with(&mut e, &mut u, 1328), sealed(1328));
    let v = e.check(&mut u, RETEST_MS);
    assert!(matches!(v, Some(Verdict::XorMismatch { .. })), "{v:?}");
    assert_eq!(e.health(), Health::Failed);
    assert_eq!(sealed_with(&mut e, &mut u, 1328), sealed(1328));
}

#[cfg(feature = "unaligned")]
#[test]
fn a_wrong_poly1305_turns_the_whole_unit_off() {
    // Wrong at one alignment only: the start test tries them all.
    for skew in [0usize, 5, 15] {
        let (mut e, mut u, v) = with_mac(Mac::WrongAt(skew));
        assert!(matches!(v, Verdict::MacMismatch { .. }), "{v:?}");
        assert_eq!(
            (e.health(), e.mac(), e.mismatches()),
            (Health::Failed, false, 1)
        );
        let (calls, mac_calls) = (u.calls, u.mac_calls);
        assert_eq!(sealed_with(&mut e, &mut u, 1300), sealed(1300));
        assert_eq!(
            (u.calls, u.mac_calls),
            (calls, mac_calls),
            "nothing of the unit is used again"
        );
    }
    // Wrong only later: the test a minute on finds it.
    let (mut e, mut u, v) = with_mac(Mac::GoodFor(FULL_MAC as usize + 3));
    assert_eq!(v, Verdict::Passed(FULL + FULL_MAC));
    assert_eq!(sealed_with(&mut e, &mut u, 1300), sealed(1300));
    assert_eq!(e.check(&mut u, RETEST_MS - 1), None);
    assert_eq!(e.check(&mut u, RETEST_MS), Some(Verdict::Passed(2)));
    assert_eq!(sealed_with(&mut e, &mut u, 1300), sealed(1300));
    // From here on its accumulators are wrong: what it seals does not open, and the next test says why.
    let bad = sealed_with(&mut e, &mut u, 1300);
    assert_ne!(bad, sealed(1300));
    let v = e.check(&mut u, 2 * RETEST_MS);
    assert!(matches!(v, Some(Verdict::MacMismatch { .. })), "{v:?}");
    assert_eq!(e.health(), Health::Failed);
    assert_eq!(sealed_with(&mut e, &mut u, 1300), sealed(1300));
}

#[test]
fn untested_means_scalar() {
    let mut e = Engine::new();
    let mut u = unit(Mode::Good);
    assert_eq!(sealed_with(&mut e, &mut u, 1300), sealed(1300));
    assert_eq!(u.calls, 0);
}

#[test]
fn every_kind_of_fault_is_caught_by_the_start_test() {
    for (mode, counter, blocks) in [
        (Mode::WrongAt(0), 0, 1),
        // Runs from 0x7fffffff reach 0x80000000 at their second block.
        (Mode::WrongAt(0x8000_0000), 0x7fff_ffff, 2),
        (Mode::WrongAt(0xffff_ffff), 0xffff_fffd, 3),
        // Only the run that wraps past 0xffffffff shows a carry out of the counter.
        (Mode::Carry, 0xffff_fffd, 4),
        (Mode::WrongRun(3), 0, 3),
        (Mode::WrongRun(BATCH), 0, BATCH),
        (Mode::GoodFor(50), 0, 2),
    ] {
        let (mut e, mut u, v) = started(mode);
        match v {
            Verdict::Mismatch {
                counter: c,
                blocks: n,
            } if mode != Mode::GoodFor(50) => {
                assert_eq!((c, n), (counter, blocks), "{mode:?}");
            }
            Verdict::Mismatch { .. } => {}
            other => panic!("{mode:?}: {other:?}"),
        }
        assert_eq!(
            (e.health(), e.mismatches()),
            (Health::Failed, 1),
            "{mode:?}"
        );
        // Scalar for good: the unit is never asked again, and no further test runs.
        let calls = u.calls;
        assert_eq!(sealed_with(&mut e, &mut u, 1300), sealed(1300));
        assert_eq!(e.check(&mut u, 10 * RETEST_MS), None);
        assert_eq!(u.calls, calls, "{mode:?}");
    }
}

#[test]
fn no_unit_means_scalar() {
    let (mut e, mut u, v) = started(Mode::Absent);
    assert_eq!(v, Verdict::Absent);
    assert_eq!((e.health(), e.mismatches()), (Health::Absent, 0));
    assert_eq!(sealed_with(&mut e, &mut u, 1300), sealed(1300));
    assert_eq!(u.calls, 1);
}

#[test]
fn the_unit_is_tested_again_every_minute_while_on() {
    let (mut e, mut u, _) = started(Mode::Good);
    assert_eq!(e.check(&mut u, RETEST_MS - 1), None);
    assert_eq!(e.check(&mut u, RETEST_MS), Some(Verdict::Passed(2)));
    assert_eq!(e.tests(), 2);
    assert_eq!(e.check(&mut u, RETEST_MS + 1), None);
    // It goes bad: the next test catches it and the scalar code takes over.
    u.mode = Mode::GoodFor(u.calls);
    let v = e.check(&mut u, 2 * RETEST_MS);
    assert!(matches!(v, Some(Verdict::Mismatch { .. })), "{v:?}");
    assert_eq!(
        (e.health(), e.mismatches(), e.tests()),
        (Health::Failed, 1, 3)
    );
    let calls = u.calls;
    assert_eq!(sealed_with(&mut e, &mut u, 1300), sealed(1300));
    assert_eq!(u.calls, calls);
}

#[test]
fn a_unit_that_refuses_after_passing_is_dropped_without_a_wrong_byte() {
    let (mut e, mut u, _) = started(Mode::RefuseAfter(FULL as usize));
    assert_eq!(e.news(), Some(Health::On));
    assert_eq!(sealed_with(&mut e, &mut u, 1300), sealed(1300));
    assert_eq!((e.health(), e.mismatches()), (Health::Failed, 1));
    assert_eq!(e.news(), Some(Health::Failed));
}

#[test]
fn the_status_word_carries_health_mismatches_and_tests() {
    for (mode, h) in [
        (Mode::Good, Health::On),
        (Mode::WrongRun(2), Health::Failed),
        (Mode::Absent, Health::Absent),
    ] {
        let (e, _, _) = started(mode);
        assert_eq!(Engine::read_word(e.word()), (h, e.mismatches(), e.tests()));
    }
    assert_eq!(Engine::read_word(0), (Health::Untested, 0, 0));
}

/// The worker task's side of the board, with a fake unit.
struct Io {
    jobs: VecDeque<Vec<u8>>,
    results: Vec<Vec<u8>>,
    unit: FakeUnit,
    now_us: u64,
    log: Vec<String>,
    word: u32,
}

impl VectorUnit for Io {
    fn chacha20_blocks(&mut self, state: &Block, out: &mut [Block]) -> bool {
        self.unit.chacha20_blocks(state, out)
    }
    fn poly1305_chunks(
        &mut self,
        h: &mut [u32; 5],
        table: &ltegw_aead::poly4::Table,
        data: &[u8],
    ) -> usize {
        self.unit.poly1305_chunks(h, table, data)
    }
    fn chacha20_xor(
        &mut self,
        state: &Block,
        input: &[u8],
        out: &mut [u8],
        edge: &mut [Block; 2],
        tail: bool,
    ) -> bool {
        self.unit.chacha20_xor(state, input, out, edge, tail)
    }
}

impl WorkerIo for Io {
    fn take(&mut self, out: &mut [u8]) -> usize {
        let Some(j) = self.jobs.pop_front() else {
            return 0;
        };
        out[..j.len()].copy_from_slice(&j);
        j.len()
    }
    fn give(&mut self, msg: &[u8]) -> bool {
        self.results.push(msg.to_vec());
        true
    }
    fn now_us(&mut self) -> u64 {
        self.now_us
    }
    fn log(&mut self, error: bool, msg: fmt::Arguments<'_>) {
        self.log
            .push(format!("{} {msg}", if error { 'E' } else { 'I' }));
    }
    fn note(&mut self, word: u32) {
        self.word = word;
    }
}

/// Job messages as the gateway sends them, both directions, from a simulated burst.
fn job_messages() -> Vec<Vec<u8>> {
    let mut b = Board::provisioned();
    b.worker.present = true;
    let mut r = Rig::boot(b);
    r.gw().f.pipe.offload = Offload::Always;
    r.bring_up();
    for s in 0..12u32 {
        let mut payload = s.to_be_bytes().to_vec();
        payload.resize(40 + s as usize * 110, 7);
        let f = r.router.send(&ip_packet(
            WG_PEER,
            [9, 9, 9, 9],
            17,
            &udp(7000, 7, &payload),
        ));
        r.b.eth_in.push_back(f);
    }
    r.run_ms(500);
    let seen = r.b.worker.seen.clone();
    assert!(seen.len() >= 12, "{} jobs", seen.len());
    seen
}

/// The board's unit writes a packet's cipher output only to a 16-byte aligned address. The worker's result buffer
/// and the gateway's slots are laid out so that it always is one.
#[cfg(feature = "unaligned")]
#[test]
fn the_one_call_path_is_always_given_aligned_output() {
    let jobs = job_messages();
    let want: Vec<Vec<u8>> = jobs
        .iter()
        .map(|j| {
            let mut out = vec![0u8; 4096];
            let n = ltegw_wg::work(j, &mut out).unwrap();
            out.truncate(n);
            out
        })
        .collect();
    let mut io = Io {
        jobs: jobs.iter().cloned().collect(),
        results: Vec::new(),
        unit: FakeUnit {
            mac: Mac::Good,
            xor: Xor::Good,
            ..Default::default()
        },
        now_us: 5_000_000,
        log: Vec::new(),
        word: 0,
    };
    let mut w = Box::new(Worker::new());
    w.start(&mut io);
    let tested = io.unit.xor_calls;
    // Startup deliberately tests skewed inputs; actual worker jobs should use the aligned fast path.
    io.unit.xor_input_unaligned = 0;
    while w.step(&mut io) {}
    assert_eq!(io.results, want);
    assert!(
        io.unit.xor_calls >= tested + 8,
        "{} one-call runs",
        io.unit.xor_calls - tested
    );
    assert_eq!(io.unit.xor_unaligned, 0);
    assert_eq!(io.unit.xor_input_unaligned, 0);

    // The gateway doing the cipher itself, both ways.
    let mut b = Board::provisioned();
    b.unit.mac = Mac::Good;
    b.unit.xor = Xor::Good;
    let mut r = Rig::boot(b);
    r.gw().f.pipe.offload = Offload::Never;
    r.bring_up();
    let tested = r.b.unit.xor_calls;
    traffic(&mut r, 0, 12);
    assert!(
        r.b.unit.xor_calls >= tested + 8,
        "{} one-call runs",
        r.b.unit.xor_calls - tested
    );
    assert_eq!(r.b.unit.xor_unaligned, 0);
}

#[test]
fn the_worker_tests_its_unit_and_gives_the_scalar_results_either_way() {
    let jobs = job_messages();
    let want: Vec<Vec<u8>> = jobs
        .iter()
        .map(|j| {
            let mut out = vec![0u8; 4096];
            let n = ltegw_wg::work(j, &mut out).unwrap();
            out.truncate(n);
            out
        })
        .collect();
    for (mode, health) in [
        (Mode::Good, Health::On),
        (Mode::WrongAt(1), Health::Failed),
        (Mode::Absent, Health::Absent),
    ] {
        let mut io = Io {
            jobs: jobs.iter().cloned().collect(),
            results: Vec::new(),
            unit: unit(mode),
            now_us: 5_000_000,
            log: Vec::new(),
            word: 0,
        };
        let mut w = Box::new(Worker::new());
        w.start(&mut io);
        assert_eq!(Engine::read_word(io.word).0, health, "{mode:?}");
        let tested = io.unit.calls;
        while w.step(&mut io) {}
        assert_eq!(io.results, want, "{mode:?}");
        match health {
            Health::On => {
                assert!(
                    io.log
                        .iter()
                        .any(|l| l.starts_with("I ") && l.contains("agrees"))
                );
                assert!(io.unit.calls > tested, "the unit did the work");
            }
            Health::Failed => {
                assert!(
                    io.log
                        .iter()
                        .any(|l| l.starts_with("E ") && l.contains("differs"))
                );
                assert_eq!(io.unit.calls, tested, "never used after failing");
            }
            _ => assert!(io.log.iter().any(|l| l.contains("not available"))),
        }
        // A minute later the next job is preceded by a test.
        if health == Health::On {
            io.now_us += RETEST_MS * 1000;
            io.jobs.push_back(jobs[0].clone());
            io.unit.mode = Mode::GoodFor(io.unit.calls);
            w.step(&mut io);
            assert_eq!(Engine::read_word(io.word).0, Health::Failed);
            assert_eq!(io.results.last(), want.first());
            assert!(
                io.log
                    .iter()
                    .any(|l| l.starts_with("E ") && l.contains("differs"))
            );
        }
    }
}

fn rig_with(unit_mode: Mode, offload: Offload) -> Rig {
    let mut b = Board::provisioned();
    b.unit.mode = unit_mode;
    let mut r = Rig::boot(b);
    r.gw().f.pipe.offload = offload;
    r.bring_up();
    r
}

const NET: [u8; 4] = [9, 9, 9, 9];

fn count(pkts: &[Vec<u8>], at: std::ops::Range<usize>) -> usize {
    pkts.iter()
        .filter(|p| p.len() >= 20 && p[at.clone()] == NET)
        .count()
}

/// Sends `n` packets each way through the tunnel and checks they all arrive.
fn traffic(r: &mut Rig, from: u32, n: u32) {
    for s in from..from + n {
        let mut payload = s.to_be_bytes().to_vec();
        payload.resize(1200, (s % 251) as u8);
        let f = r
            .router
            .send(&ip_packet(WG_PEER, NET, 17, &udp(7000, 7, &payload)));
        r.b.eth_in.push_back(f);
    }
    let want = (from + n) as usize;
    let ok = r.until(10_000, |r| {
        count(&r.b.phone.net.seen, 16..20) >= want && count(&r.router.got, 12..16) >= want
    });
    assert!(
        ok,
        "phone saw {}, router got {}",
        count(&r.b.phone.net.seen, 16..20),
        count(&r.router.got, 12..16)
    );
}

fn metric(m: &str, name: &str) -> u64 {
    m.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.parse().ok())
        .unwrap_or_else(|| panic!("no {name} in {m}"))
}

fn metrics(r: &mut Rig) -> String {
    String::from_utf8_lossy(r.get(0, "/metrics").body()).into_owned()
}

#[test]
fn the_gateway_uses_a_good_unit_and_shows_it() {
    let mut r = rig_with(Mode::Good, Offload::Never);
    assert!(r.b.logged("vector ChaCha20 on core 1 agrees with the scalar code"));
    let blocks = r.b.unit.blocks;
    traffic(&mut r, 0, 10);
    assert!(
        r.b.unit.blocks > blocks + 10 * 20,
        "local cipher steps used the unit"
    );
    let m = metrics(&mut r);
    assert!(m.contains("lte_gw_vector_state{core=\"1\"} 1\n"), "{m}");
    assert!(m.contains("lte_gw_vector_mismatch_total{core=\"1\"} 0\n"));
    assert!(metric(&m, "lte_gw_vector_tests_total{core=\"1\"}") >= 1);
    assert!(m.contains("lte_gw_vector_state{core=\"0\"} 0\n"));
}

#[test]
fn a_bad_unit_is_logged_counted_and_left_alone() {
    let mut r = rig_with(Mode::WrongRun(BATCH), Offload::Never);
    assert!(r.b.log.iter().any(|l| l.starts_with("E ")
        && l.contains(&format!(
            "vector ChaCha20 differs from the scalar code on core 1 (counter 0x0, {BATCH} blocks)"
        ))));
    let calls = r.b.unit.calls;
    traffic(&mut r, 0, 10);
    assert_eq!(r.b.unit.calls, calls);
    let m = metrics(&mut r);
    assert!(m.contains("lte_gw_vector_state{core=\"1\"} 2\n"), "{m}");
    assert!(m.contains("lte_gw_vector_mismatch_total{core=\"1\"} 1\n"));
}

#[test]
fn the_gateway_retests_every_minute_and_falls_back() {
    let mut r = rig_with(Mode::Good, Offload::Never);
    traffic(&mut r, 0, 4);
    let m = metrics(&mut r);
    let before = metric(&m, "lte_gw_vector_tests_total{core=\"1\"}");
    r.run_ms(RETEST_MS + 2_000);
    let m = metrics(&mut r);
    assert!(
        metric(&m, "lte_gw_vector_tests_total{core=\"1\"}") > before,
        "{m}"
    );
    r.b.unit.mode = Mode::GoodFor(r.b.unit.calls);
    r.run_ms(RETEST_MS + 2_000);
    assert!(r.b.logged("differs from the scalar code on core 1"));
    let calls = r.b.unit.calls;
    traffic(&mut r, 4, 6);
    assert_eq!(r.b.unit.calls, calls);
    assert!(metrics(&mut r).contains("lte_gw_vector_state{core=\"1\"} 2\n"));
}

#[test]
fn the_worker_status_word_reaches_the_metrics() {
    let mut r = rig_with(Mode::Good, Offload::Never);
    let (mut e, mut u, _) = started(Mode::WrongRun(2));
    let _ = e.check(&mut u, 0);
    r.b.worker_vector = e.word();
    let m = metrics(&mut r);
    assert!(m.contains("lte_gw_vector_state{core=\"0\"} 2\n"), "{m}");
    assert!(m.contains("lte_gw_vector_mismatch_total{core=\"0\"} 1\n"));
    assert!(m.contains("lte_gw_vector_tests_total{core=\"0\"} 1\n"));
}

/// The benchmark of `make build PROF=1` runs to completion on a good unit and on none.
#[cfg(feature = "prof")]
#[test]
fn bench_runs_every_way() {
    use ltegw_fw::bench;
    for mode in [Mode::Good, Mode::Absent] {
        let (mut e, mut u, _) = started(mode);
        let clock = std::cell::Cell::new(0u64);
        let tick = |_: &mut FakeUnit| {
            clock.set(clock.get() + 3);
            clock.get()
        };
        let mut plain = vec![0u8; 1300];
        let mut sealed = vec![0u8; 1316];
        let r = bench::run(&mut e, &mut u, tick, &mut plain, &mut sealed);
        assert!(r.is_some(), "{mode:?}");
        let mut lines = Vec::new();
        bench::lines(1, &e, r, &mut |a| lines.push(a.to_string()));
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(
            lines[1].starts_with("core 1: 1300-byte packet in us: seal "),
            "{}",
            lines[1]
        );
        assert!(
            lines[2].starts_with("core 1: 256-byte packet"),
            "{}",
            lines[2]
        );
        if mode == Mode::Good {
            assert!(u.blocks > 1000);
        }
    }
}
