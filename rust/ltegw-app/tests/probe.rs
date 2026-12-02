use ltegw_app::probe::*;

const SRC: u32 = 0xc0a84d3d;
const DST: u32 = 0x01010101;

fn fold(p: &[u8]) -> u16 {
    let mut s: u32 = 0;
    for c in p.chunks(2) {
        s += u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0));
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

fn build(p: &mut Probe, at: usize) -> Vec<u8> {
    let mut buf = vec![0xeeu8; at + PROBE_LEN + 5];
    assert_eq!(p.build(&mut buf, at, SRC, DST), Some(PROBE_LEN));
    // nothing outside the packet is touched
    assert!(buf[..at].iter().all(|b| *b == 0xee));
    assert!(buf[at + PROBE_LEN..].iter().all(|b| *b == 0xee));
    buf[at..at + PROBE_LEN].to_vec()
}

fn reply_to(req: &[u8]) -> Vec<u8> {
    let mut r = req.to_vec();
    r[12..16].copy_from_slice(&req[16..20]);
    r[16..20].copy_from_slice(&req[12..16]);
    r[20] = 0;
    r
}

#[test]
fn request_layout_and_checksums() {
    let mut p = Probe::new(0xbeef);
    let pkt = build(&mut p, 16);
    assert_eq!(pkt.len(), 44);
    assert_eq!(pkt[0], 0x45);
    assert_eq!(&pkt[1..2], &[0]);
    assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]), 44);
    assert_eq!(&pkt[4..8], &[0, 0, 0, 0]);
    assert_eq!(pkt[8], 64);
    assert_eq!(pkt[9], 1);
    assert_eq!(&pkt[12..16], &SRC.to_be_bytes());
    assert_eq!(&pkt[16..20], &DST.to_be_bytes());
    assert_eq!(pkt[20], 8);
    assert_eq!(pkt[21], 0);
    assert_eq!(&pkt[24..26], &0xbeefu16.to_be_bytes());
    assert_eq!(&pkt[26..28], &1u16.to_be_bytes());
    assert_eq!(&pkt[28..44], &[0u8; 16]);
    // a correct header and message sum to all ones, and the stored value is the recomputed one
    assert_eq!(fold(&pkt[..20]), 0xffff);
    assert_eq!(fold(&pkt[20..]), 0xffff);
    let mut z = pkt.clone();
    z[10] = 0;
    z[11] = 0;
    assert_eq!(!fold(&z[..20]), u16::from_be_bytes([pkt[10], pkt[11]]));
    z[22] = 0;
    z[23] = 0;
    assert_eq!(!fold(&z[20..]), u16::from_be_bytes([pkt[22], pkt[23]]));
    // the sequence number counts up, checksums follow
    for seq in 2..=300u16 {
        let q = build(&mut p, 0);
        assert_eq!(&q[26..28], &seq.to_be_bytes());
        assert_eq!(fold(&q[20..]), 0xffff);
        assert_eq!(fold(&q[..20]), 0xffff);
    }
}

#[test]
fn sequence_wraps_and_buffer_limits() {
    let mut p = Probe::new(1);
    let mut buf = [0u8; PROBE_LEN];
    for _ in 0..65535 {
        p.build(&mut buf, 0, SRC, DST).unwrap();
    }
    assert_eq!(&buf[26..28], &65535u16.to_be_bytes());
    p.build(&mut buf, 0, SRC, DST).unwrap();
    assert_eq!(&buf[26..28], &0u16.to_be_bytes());
    assert_eq!(fold(&buf[20..]), 0xffff);
    // too small: None, and the sequence is not used up
    let mut p = Probe::new(1);
    let mut small = [0u8; PROBE_LEN - 1];
    assert_eq!(p.build(&mut small, 0, SRC, DST), None);
    assert_eq!(p.build(&mut buf, 1, SRC, DST), None);
    assert_eq!(p.build(&mut buf, usize::MAX, SRC, DST), None);
    p.build(&mut buf, 0, SRC, DST).unwrap();
    assert_eq!(&buf[26..28], &1u16.to_be_bytes());
}

fn pending(id: u16) -> (Probe, Vec<u8>) {
    let mut p = Probe::new(id);
    let req = build(&mut p, 0);
    p.sent(true, 1_000_000);
    (p, req)
}

#[test]
fn reply_matcher() {
    let (p, req) = pending(0x1234);
    let rep = reply_to(&req);
    assert!(p.matches_reply(&rep, DST));
    // wrong source
    assert!(!p.matches_reply(&rep, DST + 1));
    let mut r = rep.clone();
    r[15] ^= 1;
    assert!(!p.matches_reply(&r, DST));
    // wrong id, wrong sequence
    for at in [24, 25] {
        let mut r = rep.clone();
        r[at] ^= 1;
        assert!(!p.matches_reply(&r, DST), "id byte {at}");
    }
    for at in [26, 27] {
        let mut r = rep.clone();
        r[at] ^= 0x80;
        assert!(!p.matches_reply(&r, DST), "seq byte {at}");
    }
    // wrong type: the request itself, destination unreachable, time exceeded
    for t in [8u8, 3, 11, 5, 1, 255] {
        let mut r = rep.clone();
        r[20] = t;
        assert!(!p.matches_reply(&r, DST), "type {t}");
    }
    // not ICMP
    for proto in [0u8, 6, 17, 2] {
        let mut r = rep.clone();
        r[9] = proto;
        assert!(!p.matches_reply(&r, DST), "proto {proto}");
    }
    // the code, checksums and payload are not checked, as in the C
    let mut r = rep.clone();
    r[21] = 9;
    r[22] ^= 0xff;
    r[10] ^= 0xff;
    r[30] = 7;
    assert!(p.matches_reply(&r, DST));
    // too short
    for n in [0usize, 1, 9, 19, 20, 27, 28, 43] {
        assert_eq!(p.matches_reply(&rep[..n], DST), n >= 28, "len {n}");
    }
    // a header with options moves the message
    let mut r = vec![0u8; 24];
    r.extend_from_slice(&rep[20..]);
    r[..20].copy_from_slice(&rep[..20]);
    r[0] = 0x46;
    assert!(p.matches_reply(&r, DST));
    r[0] = 0x4f;
    assert!(!p.matches_reply(&r, DST));
}

#[test]
fn reply_needs_a_pending_request_and_answers_once() {
    let mut p = Probe::new(7);
    let req = build(&mut p, 0);
    let rep = reply_to(&req);
    assert!(!p.matches_reply(&rep, DST));
    assert!(!p.on_packet(&rep, DST, 5));
    assert_eq!(p.ok(), -1);
    p.sent(true, 2_000_000);
    assert!(p.pending());
    assert!(p.on_packet(&rep, DST, 2_014_800));
    assert_eq!((p.ok(), p.rtt_us(), p.pending()), (1, 14800, false));
    // a duplicate is no longer ours
    assert!(!p.on_packet(&rep, DST, 2_020_000));
    // an answer to an older request is refused
    let mut p = Probe::new(7);
    let old = reply_to(&build(&mut p, 0));
    let _ = build(&mut p, 0);
    p.sent(true, 0);
    assert!(!p.on_packet(&old, DST, 1));
}

#[test]
fn send_refused_counts_as_lost() {
    let mut p = Probe::new(7);
    build(&mut p, 0);
    p.sent(false, 100);
    assert_eq!((p.ok(), p.pending()), (0, false));
}

fn cfg(bound: bool) -> Cfg {
    Cfg {
        probe_ip: DST,
        probe_s: 300,
        bound,
    }
}

// Runs the 100 ms tick from `from` to `to` (ms) and returns the times at which a probe is due.
fn run(p: &mut Probe, from: u32, to: u32, c: &Cfg) -> Vec<u32> {
    let mut sends = Vec::new();
    let mut t = from;
    while t <= to {
        let on_second = (t / 100).is_multiple_of(10);
        if p.tick(t, i64::from(t) * 1000, on_second, c) {
            sends.push(t);
            let mut b = [0u8; PROBE_LEN];
            p.build(&mut b, 0, SRC, DST).unwrap();
            p.sent(true, i64::from(t) * 1000);
        }
        t += 100;
    }
    sends
}

#[test]
fn schedule_first_after_15_s_then_every_probe_s() {
    let mut p = Probe::new(1);
    // no lease yet: never
    assert!(run(&mut p, 0, 100_000, &cfg(true)).is_empty());
    p.on_lease(SRC, 1000);
    assert!(run(&mut p, 1000, 15_900, &cfg(true)).is_empty());
    let s = run(&mut p, 16_000, 700_000, &cfg(true));
    // first at lease + 15 s, then every 300 s from the send
    assert_eq!(s, [16_000, 316_000, 616_000]);
    // 5 s without an answer: lost
    assert_eq!((p.ok(), p.pending()), (0, false));
}

#[test]
fn schedule_is_seen_on_whole_seconds() {
    let mut p = Probe::new(1);
    p.on_lease(SRC, 1050);
    let s = run(
        &mut p,
        1000,
        20_000,
        &Cfg {
            probe_s: 60,
            ..cfg(true)
        },
    );
    assert_eq!(s, [17_000]);
    let s = run(
        &mut p,
        20_100,
        200_000,
        &Cfg {
            probe_s: 60,
            ..cfg(true)
        },
    );
    assert_eq!(s, [77_000, 137_000, 197_000]);
}

#[test]
fn timeout_is_strictly_more_than_five_seconds() {
    let mut p = Probe::new(1);
    p.sent(true, 1_000_000);
    let c = cfg(true);
    assert!(!p.tick(100, 6_000_000, false, &c));
    assert!(p.pending());
    p.tick(100, 6_000_001, false, &c);
    assert_eq!((p.ok(), p.pending()), (0, false));
    // a late answer after the timeout is not accepted
    let mut q = Probe::new(3);
    let rep = reply_to(&build(&mut q, 0));
    q.sent(true, 0);
    q.tick(0, 5_000_001, false, &c);
    assert!(!q.on_packet(&rep, DST, 5_000_002));
    assert_eq!(q.ok(), 0);
}

#[test]
fn timeout_is_checked_on_every_tick_not_only_each_second() {
    let mut p = Probe::new(1);
    p.sent(true, 0);
    assert!(!p.tick(5_100, 5_100_000, false, &cfg(true)));
    assert_eq!(p.ok(), 0);
}

#[test]
fn conditions_that_stop_a_probe() {
    let go = |c: Cfg, lease: u32| {
        let mut p = Probe::new(1);
        p.on_lease(lease, 0);
        p.tick(20_000, 20_000_000, true, &c)
    };
    assert!(go(cfg(true), SRC));
    assert!(!go(cfg(false), SRC));
    assert!(!go(
        Cfg {
            probe_ip: 0,
            ..cfg(true)
        },
        SRC
    ));
    assert!(!go(
        Cfg {
            probe_s: 0,
            ..cfg(true)
        },
        SRC
    ));
    // a lost lease disarms; a new one re-arms with the 15 s delay
    assert!(!go(cfg(true), 0));
    let mut p = Probe::new(1);
    p.on_lease(SRC, 0);
    p.on_lease(0, 5000);
    assert!(!p.tick(40_000, 40_000_000, true, &cfg(true)));
    p.on_lease(SRC, 41_000);
    assert!(!p.tick(55_000, 55_000_000, true, &cfg(true)));
    assert!(p.tick(56_000, 56_000_000, true, &cfg(true)));
    // not due off a second tick
    let mut p = Probe::new(1);
    p.on_lease(SRC, 0);
    assert!(!p.tick(20_000, 20_000_000, false, &cfg(true)));
}

#[test]
fn a_lease_change_forgets_the_pending_request() {
    let mut p = Probe::new(1);
    let req = build(&mut p, 0);
    p.sent(true, 0);
    p.on_lease(SRC, 10);
    assert!(!p.pending());
    assert!(!p.on_packet(&reply_to(&req), DST, 100));
    assert_eq!(p.ok(), -1);
}

#[test]
fn millisecond_clock_wrap() {
    let mut p = Probe::new(1);
    let start = u32::MAX - 5_000;
    p.on_lease(SRC, start);
    // next = start + 15000 wraps past zero
    assert!(!p.tick(start.wrapping_add(14_000), 0, true, &cfg(true)));
    assert!(p.tick(start.wrapping_add(15_000), 0, true, &cfg(true)));
    assert!(!p.tick(start.wrapping_add(15_000 + 299_000), 0, true, &cfg(true)));
    assert!(p.tick(start.wrapping_add(15_000 + 300_000), 0, true, &cfg(true)));
}
