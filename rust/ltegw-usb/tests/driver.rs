mod common;

use common::*;
use ltegw_core::ncm::NcmFrames;
use ltegw_core::rndis::*;
use ltegw_usb::*;

fn ctrl_reqs(r: &Rig) -> Vec<([u8; 8], Vec<u8>)> {
    r.p.reqs
        .iter()
        .filter_map(|q| match q {
            Req::Control(s, d, _) => Some((*s, d.clone())),
            _ => None,
        })
        .collect()
}

fn assert_recovered(r: &Rig) {
    assert!(
        r.clean(),
        "not clean: open {} claimed {:?} outstanding {}",
        r.p.open,
        r.p.claimed,
        r.p.outstanding()
    );
}

fn up_rig(kind: Kind) -> Rig {
    let mut r = Rig::new(kind);
    r.bring_up();
    r
}

const KINDS: [Kind; 2] = [Kind::Rndis, Kind::Ncm];

#[test]
fn rndis_comes_up_with_the_phones_mac() {
    let mut r = Rig::new(Kind::Rndis);
    r.plug();
    assert!(!r.is_up());
    assert!(r.run_until(2000, |r| r.is_up()));
    assert_eq!(r.s.links, vec![(true, MAC)]);
    assert!(matches!(
        &r.p.reqs[..5],
        [
            Req::Open(ADDR),
            Req::Claim(0, 0),
            Req::Claim(1, 0),
            Req::Pipes(Pipe::Data),
            Req::IntIn(8)
        ]
    ));
    // INIT, QUERY, SET, each a command and a poll.
    let reqs = ctrl_reqs(&r);
    let kinds: Vec<(u8, u8)> = reqs.iter().map(|(s, _)| (s[0], s[1])).collect();
    assert_eq!(
        kinds,
        [
            (0x21, 0),
            (0xa1, 1),
            (0x21, 0),
            (0xa1, 1),
            (0x21, 0),
            (0xa1, 1)
        ]
    );
    assert_eq!(
        u32::from_le_bytes(reqs[0].1[..4].try_into().unwrap()),
        RNDIS_MSG_INIT
    );
    assert_eq!(
        u32::from_le_bytes(reqs[2].1[..4].try_into().unwrap()),
        RNDIS_MSG_QUERY
    );
    assert_eq!(
        u32::from_le_bytes(reqs[4].1[..4].try_into().unwrap()),
        RNDIS_MSG_SET
    );
    // The filter is directed plus broadcast.
    assert_eq!(
        &reqs[4].1[28..32],
        &(RNDIS_FILTER_DIRECTED | RNDIS_FILTER_BROADCAST).to_le_bytes()
    );
    // The setup requests address the control interface.
    assert!(
        reqs.iter()
            .all(|(s, _)| s[4] == 0 && s[5] == 0 && s[2] == 0 && s[3] == 0)
    );
    assert_eq!(r.p.bin[0], Some(ltegw_usb::IN_XFER));
    assert!(r.p.intr.is_some());
    assert_eq!(r.p.power_offs(), 0);
    let st = r.d.stats();
    assert_eq!(
        (st.attaches, st.restarts, st.rejected, st.state),
        (1, 0, 0, 4)
    );
}

#[test]
fn rndis_polls_after_10_ms_then_every_40() {
    let mut r = Rig::new(Kind::Rndis);
    r.ph.fault = Fault::Silent;
    r.plug();
    r.run(1000);
    let t0 = r.ctrl_times[0].0;
    assert_eq!(r.ctrl_times[0].1[0], 0x21);
    let polls: Vec<u64> = r.ctrl_times[1..]
        .iter()
        .map(|(t, s)| {
            assert_eq!(s[0], 0xa1);
            *t
        })
        .collect();
    assert_eq!(polls[0] - t0, 10 * MS);
    for w in polls.windows(2) {
        assert_eq!(w[1] - w[0], 40 * MS);
    }
}

#[test]
fn rndis_asks_again_after_a_stall_or_an_empty_answer() {
    let mut r = Rig::new(Kind::Rndis);
    r.ph.stall_polls = 3;
    r.ph.empty_polls = 2;
    r.bring_up();
    assert_eq!(r.d.stats().restarts, 0);
    assert_eq!(r.p.power_offs(), 0);
}

#[test]
fn ncm_comes_up() {
    let mut r = Rig::new(Kind::Ncm);
    r.plug();
    assert!(r.run_until(2000, |r| r.is_up()));
    assert_eq!(r.s.links, vec![(true, MAC)]);
    assert!(matches!(
        &r.p.reqs[..5],
        [
            Req::Open(ADDR),
            Req::Claim(0, 0),
            Req::Claim(1, 1),
            Req::Pipes(Pipe::Data),
            Req::IntIn(16)
        ]
    ));
    let reqs = ctrl_reqs(&r);
    assert_eq!(reqs.len(), 4);
    assert_eq!(reqs[0].0, [0xa1, 0x80, 0, 0, 0, 0, 64, 0]);
    assert_eq!(reqs[1].0, [0x21, 0x86, 0, 0, 0, 0, 4, 0]);
    assert_eq!(reqs[1].1, 2048u32.to_le_bytes());
    assert_eq!(reqs[2].0, [0x01, 0x0b, 1, 0, 1, 0, 0, 0]);
    assert_eq!(reqs[3].0, [0x80, 0x06, 5, 3, 0x09, 0x04, 64, 0]);
    assert_eq!(r.ph.ncm_alt_set, Some(1));
    assert_eq!(r.p.bin[0], Some(ltegw_usb::IN_XFER));
    assert_eq!(r.p.power_offs(), 0);
}

#[test]
fn a_device_is_accepted_by_what_it_presents_not_by_its_ids() {
    for ids in [Some((0x1234, 0x5678)), Some((0x18d1, 0x4ee4)), None] {
        for kind in KINDS {
            let mut r = Rig::new(kind);
            r.p.ids = ids;
            r.bring_up();
        }
    }
    // Google's IDs on a device that does not present a tethering layout buy nothing.
    let mut r = Rig::new(Kind::Charging);
    r.p.ids = Some((0x18d1, 0x4ee4));
    r.plug();
    r.run(2000);
    assert!(!r.is_up() && r.d.stats().rejected == 1);
}

#[test]
fn rx_and_tx_frames_both_ways_in_both_modes() {
    for kind in KINDS {
        let mut r = up_rig(kind);
        let a = frame(0xa1, 60);
        let b = frame(0xb2, 1514);
        let c = frame(0xc3, 14);
        r.push_rx(&[&a, &b, &c]);
        r.service();
        r.run(20);
        assert_eq!(
            r.s.frames,
            vec![a.clone(), b.clone(), c.clone()],
            "{kind:?}"
        );
        assert_eq!(r.d.stats().rx_bytes, (60 + 1514 + 14) as u64);
        assert_eq!(r.d.stats().rx_bad, 0);
        assert_eq!(
            r.p.bin[0],
            Some(ltegw_usb::IN_XFER),
            "bulk-in is always pending"
        );

        // Every legal length goes out and decodes at the phone, including the ones that end on a packet boundary.
        let mut sent = 0u64;
        for len in 14..=1514 {
            let f = frame(len as u8, len);
            assert!(r.send(&f), "{kind:?} {len}");
            sent += len as u64;
            r.service();
            let t = r.ph.tx_seen.last().unwrap().clone();
            let got: Vec<Vec<u8>> = match kind {
                Kind::Ncm => {
                    let mut it = NcmFrames::new(&t);
                    let v: Vec<Vec<u8>> = it.by_ref().map(|x| x.to_vec()).collect();
                    assert!(!it.bad);
                    v
                }
                _ => {
                    let mut it = RxFrames::new(&t);
                    let v: Vec<Vec<u8>> = it.by_ref().map(|x| x.to_vec()).collect();
                    assert!(!it.bad);
                    v
                }
            };
            assert_eq!(got, vec![f], "{kind:?} {len}");
            if kind == Kind::Rndis && (44 + len) % 512 == 0 {
                assert_eq!(t.len(), 44 + len + 1, "pad byte");
            }
            if kind == Kind::Ncm {
                assert_ne!(t.len() % 512, 0, "ncm block ends on a short packet");
            }
        }
        assert_eq!(r.d.stats().tx_bytes, sent);
        assert_eq!(r.d.stats().tx_dropped, 0);
    }
}

#[test]
fn send_refuses_what_it_should() {
    let mut r = Rig::new(Kind::Rndis);
    assert!(!r.send(&frame(1, 60)));
    assert_eq!(r.d.stats().tx_dropped, 1);
    r.bring_up();
    assert!(!r.send(&frame(1, 13)));
    assert!(!r.send(&frame(1, 1515)));
    assert!(!r.send(&[]));
    assert_eq!(
        r.d.stats().tx_dropped,
        1,
        "out-of-range frames are not counted, as in C"
    );
    r.p.refuse_bout[0] = true;
    assert!(!r.send(&frame(1, 60)));
    let st = r.d.stats();
    assert_eq!((st.tx_errors, st.tx_dropped, st.tx_bytes), (1, 2, 0));
    assert!(r.is_up());
}

#[test]
fn outgoing_transfers_in_flight_are_bounded() {
    for kind in KINDS {
        let mut r = up_rig(kind);
        r.ph.hold_out = true;
        let f = frame(9, 100);
        // One frame a transfer: twelve small transfers, then the five large ones. RNDIS keeps one more frame waiting.
        let room = if kind == Kind::Rndis { 18 } else { 17 };
        for i in 0..room {
            assert!(r.send(&f), "{kind:?} {i}");
        }
        assert!(!r.send(&f));
        assert_eq!(r.p.bout[0].len(), 17);
        assert_eq!(r.d.stats().tx_dropped, 1);
        r.ph.hold_out = false;
        r.service();
        assert!(r.p.bout[0].is_empty());
        assert_eq!(
            r.ph.tx_seen.len(),
            room,
            "{kind:?}: the waiting frame left too"
        );
        assert!(r.send(&f));
    }
}

#[test]
fn shared_transfers_in_flight_are_bounded() {
    let mut r = batching_rig((15, 23_700, 4));
    r.ph.hold_out = true;
    let f = frame(9, 1514);
    // The first alone, five large transfers of four, and four more waiting.
    for i in 0..25 {
        assert!(r.send(&f), "{i}");
    }
    assert!(!r.send(&f));
    assert_eq!(r.p.bout[0].len(), 6);
    assert_eq!(r.d.stats().tx_dropped, 1);
    assert!(!r.d.flush(&mut r.p), "still waiting for a large transfer");
    r.ph.hold_out = false;
    r.service();
    assert!(r.p.bout[0].is_empty());
    let got: usize = r.ph.tx_seen.iter().map(|t| phone_unwrap(t).len()).sum();
    assert_eq!(got, 25);
    assert_eq!(r.d.stats().tx_dropped, 1);
}

// The walk a phone with several messages per transfer does: each message is as long as its length field says, and a
// last byte alone is the pad that avoids a zero-length packet.
fn phone_unwrap(t: &[u8]) -> Vec<Vec<u8>> {
    let w = |at: usize| u32::from_le_bytes(t[at..at + 4].try_into().unwrap()) as usize;
    let (mut at, mut out) = (0, Vec::new());
    while t.len() - at > 1 {
        assert!(t.len() - at >= 44, "a whole header");
        let (typ, msg, off, len) = (w(at), w(at + 4), w(at + 8), w(at + 12));
        assert_eq!(typ, 1);
        assert!(msg <= t.len() - at && off + 8 + len <= msg);
        out.push(t[at + 8 + off..at + 8 + off + len].to_vec());
        at += msg;
    }
    out
}

fn batching_rig(limits: (u32, u32, u32)) -> Rig {
    let mut r = Rig::new(Kind::Rndis);
    r.ph.rndis_limits = limits;
    r.bring_up();
    assert!(r.is_up());
    r
}

#[test]
fn rndis_frames_share_a_transfer_when_the_phone_allows() {
    let mut r = batching_rig((15, 23_700, 4));
    r.ph.hold_out = true;
    let first = frame(1, 100);
    assert!(r.send(&first));
    assert_eq!(r.p.bout[0].len(), 1, "nothing in flight: it leaves at once");
    assert_eq!(
        r.p.bout[0][0],
        rndis_wrap(&[&first]),
        "one frame alone is as before"
    );

    let batch = [frame(2, 60), frame(3, 61), frame(4, 1514), frame(5, 14)];
    for (i, f) in batch.iter().enumerate() {
        assert_eq!(r.p.bout[0].len(), 1, "collecting, {i}");
        assert!(r.send(f));
    }
    assert_eq!(r.p.bout[0].len(), 2, "four frames fill a transfer");
    let t = r.p.bout[0][1].clone();
    assert_eq!(phone_unwrap(&t), batch.to_vec());
    let w = |at: usize| u32::from_le_bytes(t[at..at + 4].try_into().unwrap()) as usize;
    let (m1, m2, m3) = (w(4), w(4 + w(4)), w(4 + w(4) + w(4 + w(4))));
    assert_eq!(
        (m1, m2, m3),
        (112, 112, 1568),
        "all but the last grow to 16 bytes"
    );
    assert_eq!(t.len(), m1 + m2 + m3 + 44 + 14, "the last keeps its length");
    assert_eq!(&t[44 + 60..112], &[0u8; 8], "the growth is zeros");

    // A frame that is still waiting leaves on flush.
    let late = frame(6, 200);
    assert!(r.send(&late));
    assert_eq!(r.p.bout[0].len(), 2);
    assert!(r.d.flush(&mut r.p));
    assert_eq!(r.p.bout[0].len(), 3);
    assert_eq!(r.p.bout[0][2], rndis_wrap(&[&late]));
    assert!(r.d.flush(&mut r.p), "nothing waits");
    assert_eq!(r.p.bout[0].len(), 3);

    let st = r.d.stats();
    assert_eq!((st.tx_errors, st.tx_dropped), (0, 0));
    assert_eq!(st.tx_bytes, (100 + 60 + 61 + 1514 + 14 + 200) as u64);
}

#[test]
fn waiting_rndis_frames_leave_when_the_last_transfer_completes() {
    let mut r = batching_rig((15, 23_700, 4));
    r.ph.hold_out = true;
    let (a, b, c) = (frame(1, 100), frame(2, 300), frame(3, 500));
    assert!(r.send(&a) && r.send(&b) && r.send(&c));
    assert_eq!(r.p.bout[0].len(), 1);
    r.ph.hold_out = false;
    r.service();
    assert!(r.p.bout[0].is_empty());
    assert_eq!(r.ph.tx_seen.len(), 2);
    assert_eq!(phone_unwrap(&r.ph.tx_seen[1]), vec![b, c]);
}

#[test]
fn a_shared_transfer_never_ends_on_a_packet_boundary() {
    let mut r = batching_rig((15, 23_700, 4));
    r.ph.hold_out = true;
    assert!(r.send(&frame(1, 100)));
    // 44 + 100 is 144 already; 144 + 44 + 836 is 1024.
    let (a, b) = (frame(2, 100), frame(3, 836));
    assert!(r.send(&a) && r.send(&b));
    assert!(r.d.flush(&mut r.p));
    let t = r.p.bout[0][1].clone();
    assert_eq!(t.len(), 1025);
    assert_eq!(phone_unwrap(&t), vec![a, b]);
}

#[test]
fn a_shared_transfer_stays_inside_what_the_phone_takes() {
    // Many packets allowed, but few bytes: two full frames fit, a third does not.
    let mut r = batching_rig((15, 4096, 4));
    r.ph.hold_out = true;
    let f = frame(7, 1514);
    for _ in 0..4 {
        assert!(r.send(&f));
    }
    assert_eq!(r.p.bout[0].len(), 2);
    assert_eq!(phone_unwrap(&r.p.bout[0][1]), vec![f.clone(), f.clone()]);
    assert!(r.p.bout[0][1].len() < 4096);
    assert!(r.d.flush(&mut r.p));
    assert_eq!(phone_unwrap(&r.p.bout[0][2]), vec![f]);

    // One packet a transfer: nothing is ever shared.
    let mut r = batching_rig((1, 23_700, 4));
    r.ph.hold_out = true;
    let f = frame(8, 60);
    for _ in 0..3 {
        assert!(r.send(&f));
    }
    assert_eq!(r.p.bout[0].len(), 3);
    for t in &r.p.bout[0] {
        assert_eq!(*t, rndis_wrap(&[&f]));
    }
}

#[test]
fn frames_waiting_when_the_link_ends_are_counted_as_dropped() {
    let mut r = batching_rig((15, 23_700, 4));
    r.ph.hold_out = true;
    let f = frame(1, 100);
    assert!(r.send(&f) && r.send(&f) && r.send(&f));
    r.ev(Event::DeviceGone);
    assert!(!r.is_up());
    assert!(r.d.flush(&mut r.p));
    assert_eq!(r.d.stats().tx_dropped, 2);
    assert_eq!(
        r.p.bout[0].len(),
        1,
        "nothing was submitted after the link ended"
    );
}

#[test]
fn a_stuck_bulk_out_ends_the_session() {
    for kind in KINDS {
        let mut r = up_rig(kind);
        r.ph.hold_out = true;
        let f = frame(9, 100);
        assert!(r.send(&f));
        r.run(2000);
        assert!(r.send(&f));
        r.run(2900);
        assert!(r.is_up() && r.p.power_offs() == 0, "not yet 5 s");
        r.run(300);
        assert_eq!(r.p.power_offs(), 1);
        assert!(!r.is_up());
        assert_eq!(r.s.links.last(), Some(&(false, MAC)));
        assert_eq!(r.d.stats().restarts, 1);
        assert_recovered(&r);
    }
}

#[test]
fn a_completed_bulk_out_resets_the_clock() {
    let mut r = up_rig(Kind::Rndis);
    for _ in 0..20 {
        r.send(&frame(1, 100));
        r.run(1000);
    }
    assert!(r.is_up());
    assert_eq!(r.d.stats().tx_errors, 0);
}

#[test]
fn bulk_out_errors_count_and_a_stall_fails() {
    let mut r = up_rig(Kind::Rndis);
    for status in [Status::Error, Status::Error, Status::Error, Status::Error] {
        assert!(r.send(&frame(1, 100)));
        r.p.bout[0].pop_front();
        r.ev(Event::BulkOutDone {
            pipe: Pipe::Data,
            status,
        });
    }
    assert!(r.is_up());
    assert_eq!(r.d.stats().tx_errors, 4);
    assert!(r.send(&frame(1, 100)));
    r.p.bout[0].pop_front();
    r.ev(Event::BulkOutDone {
        pipe: Pipe::Data,
        status: Status::Stall,
    });
    assert_eq!(r.p.power_offs(), 1);
}

#[test]
fn bulk_in_errors() {
    for kind in KINDS {
        let mut r = up_rig(kind);
        let fail = |r: &mut Rig, s: Status| {
            assert!(r.p.take_in(0));
            r.ev(Event::BulkIn {
                pipe: Pipe::Data,
                status: s,
                data: &[],
            });
        };
        // Two errors in a row, then a good transfer: the count starts over.
        fail(&mut r, Status::Error);
        fail(&mut r, Status::Error);
        assert!(r.is_up());
        r.push_rx(&[&frame(1, 60)]);
        r.service();
        assert_eq!(r.s.frames.len(), 1);
        fail(&mut r, Status::Error);
        fail(&mut r, Status::Error);
        assert!(r.is_up() && r.p.power_offs() == 0);
        assert_eq!(
            (r.p.bin[0], r.p.bin_n[0]),
            (Some(ltegw_usb::IN_XFER), ltegw_usb::IN_N),
            "the transfer is resubmitted after an error"
        );
        fail(&mut r, Status::Error);
        assert_eq!(r.p.power_offs(), 1, "three in a row");
        assert_eq!(r.d.stats().rx_errors, 5);
        r.service();
        assert_recovered(&r);
    }
    // A stall is a failure on its own.
    let mut r = up_rig(Kind::Rndis);
    r.p.take_in(0);
    r.ev(Event::BulkIn {
        pipe: Pipe::Data,
        status: Status::Stall,
        data: &[],
    });
    assert_eq!(r.p.power_offs(), 1);
    // So is a transfer that was cancelled while the device is still there.
    let mut r = up_rig(Kind::Rndis);
    r.p.take_in(0);
    r.ev(Event::BulkIn {
        pipe: Pipe::Data,
        status: Status::Canceled,
        data: &[],
    });
    assert_eq!(r.p.power_offs(), 1);
    // A transfer larger than we asked for counts as an error.
    let mut r = up_rig(Kind::Rndis);
    r.p.take_in(0);
    r.ev(Event::BulkIn {
        pipe: Pipe::Data,
        status: Status::Completed,
        data: &[0; ltegw_usb::IN_XFER + 1],
    });
    assert_eq!(r.d.stats().rx_errors, 1);
    assert!(r.p.bin_n[0] > 0);
    // Resubmit refused.
    let mut r = up_rig(Kind::Rndis);
    r.p.refuse_bin[0] = true;
    r.p.take_in(0);
    r.ev(Event::BulkIn {
        pipe: Pipe::Data,
        status: Status::Completed,
        data: &[],
    });
    assert_eq!(r.p.power_offs(), 1);
}

#[test]
fn malformed_transfers_are_counted_and_the_link_stays() {
    let mut r = up_rig(Kind::Rndis);
    let a = frame(1, 60);
    let mut t = rndis_wrap(&[&a, &a]);
    t.truncate(t.len() - 10);
    r.ph.rx.push_back(t);
    r.service();
    assert_eq!(
        r.s.frames.len(),
        1,
        "the good message before the break is delivered"
    );
    assert_eq!(r.d.stats().rx_bad, 1);
    assert!(r.is_up());
    // Zero padding and an empty transfer are fine.
    let mut t = rndis_wrap(&[&a]);
    t.extend_from_slice(&[0; 7]);
    r.ph.rx.push_back(t);
    r.ph.rx.push_back(Vec::new());
    r.service();
    assert_eq!(r.s.frames.len(), 2);
    assert_eq!(r.d.stats().rx_bad, 1);

    let mut r = up_rig(Kind::Ncm);
    r.ph.rx.push_back(vec![0x55; 100]);
    r.service();
    r.ph.rx.push_back(Vec::new());
    r.service();
    assert_eq!(r.d.stats().rx_bad, 1, "an empty transfer is not a bad one");
    assert_eq!(r.p.bin[0], Some(ltegw_usb::IN_XFER));
    assert!(r.is_up());
}

#[test]
fn a_device_without_a_tethering_layout_is_left_alone() {
    for kind in [Kind::Charging, Kind::Garbage] {
        let mut r = Rig::new(kind);
        r.plug();
        r.run(120_000);
        assert!(!r.is_up());
        assert_eq!(r.p.power_offs(), 0);
        assert_eq!(r.p.power_on_calls, 0);
        assert_eq!(r.p.reqs, vec![Req::Open(ADDR), Req::Close]);
        assert_eq!(r.d.stats().rejected, 1);
        assert_eq!(r.d.stats().state, 0);
        assert!(r.clean());
        assert!(r.s.links.is_empty());
    }
    // A device the platform cannot open is not retried and costs nothing.
    let mut r = Rig::new(Kind::Rndis);
    r.p.refuse_open = true;
    r.plug();
    r.run(5000);
    assert_eq!(r.p.reqs, vec![Req::Open(ADDR)]);
    assert_eq!(r.d.stats().state, 0);
}

#[test]
fn a_phone_that_switches_from_charging_to_tethering_comes_up() {
    for kind in KINDS {
        let mut r = Rig::new(Kind::Charging);
        r.ph.has_adb = true;
        r.plug();
        r.run(3000);
        assert!(!r.is_up());
        // The phone sees the host configure it and re-enumerates in tethering mode.
        r.unplug(true);
        r.ph.kind = kind;
        r.plug();
        assert!(r.run_until(3000, |r| r.is_up()));
        assert_eq!(r.p.power_offs(), 0, "no port reset on the way");
        assert_eq!(r.d.stats().rejected, 1);
        assert_eq!(r.s.links, vec![(true, MAC)]);
    }
}

#[test]
fn a_new_device_that_shows_up_during_teardown_is_not_lost() {
    let mut r = up_rig(Kind::Rndis);
    r.ev(Event::DeviceGone);
    assert_eq!(r.d.stats().state, 5, "waiting for the transfers");
    r.ev(Event::NewDevice(9));
    r.complete_all(Status::NoDevice);
    assert!(r.p.reqs.contains(&Req::Open(9)));
    assert_eq!(r.p.power_offs(), 0);
    assert!(r.run_until(2000, |r| r.is_up()));
}

#[test]
fn every_setup_failure_ends_in_port_off_teardown_backoff_port_on_and_a_later_success() {
    let faults = [
        (Kind::Rndis, Fault::RefuseInit, 1000),
        (Kind::Rndis, Fault::BadMac, 1000),
        (Kind::Rndis, Fault::MulticastMac, 1000),
        (Kind::Rndis, Fault::RefuseFilter, 1000),
        (Kind::Rndis, Fault::Silent, 5000),
        (Kind::Rndis, Fault::HangCtrl, 5000),
        (Kind::Rndis, Fault::AlwaysStall, 5000),
        (Kind::Ncm, Fault::AlwaysStall, 1000),
        (Kind::Ncm, Fault::BadMac, 1000),
        (Kind::Ncm, Fault::HangCtrl, 5000),
    ];
    for (kind, fault, ms) in faults {
        let mut r = Rig::new(kind);
        r.ph.fault = fault;
        r.plug();
        let t0 = r.t;
        assert!(
            r.run_until(ms + 400, |r| r.p.power_offs() == 1),
            "{kind:?} {fault:?}: no port-off"
        );
        let off = r.off_times[0] - t0;
        assert!(
            off <= (ms + 200) * MS,
            "{kind:?} {fault:?}: off after {off}"
        );
        if ms >= 5000 {
            assert!(off > 5 * SEC, "{kind:?} {fault:?}: too early, {off}");
        }
        assert!(!r.is_up());
        // Everything came back, was released and closed, and the driver waits to power the port on.
        assert_recovered(&r);
        assert_eq!(r.d.stats().state, 6, "{kind:?} {fault:?}");
        assert_eq!(r.d.stats().restarts, 1);
        assert!(r.s.links.is_empty(), "never up, so no link event");
        let closes = r.p.count(|q| *q == Req::Close);
        assert_eq!(closes, 1);
        // The port stays off for the backoff, then comes back on.
        r.ph.fault = Fault::None;
        r.run(900);
        assert_eq!(
            r.p.power_on_calls, 0,
            "{kind:?} {fault:?}: still backing off"
        );
        assert!(r.run_until(300, |r| r.p.power_on_calls == 1));
        let gap = r.on_times[0] - r.off_times[0];
        assert!(
            (SEC..=SEC + 100 * MS).contains(&gap),
            "{kind:?} {fault:?}: backoff {gap}"
        );
        assert!(
            r.run_until(3000, |r| r.is_up()),
            "{kind:?} {fault:?}: no later success"
        );
        assert_eq!(r.s.links, vec![(true, MAC)]);
        assert_eq!(r.d.stats().attaches, 1);
        assert_eq!(r.p.power_offs(), 1);
    }
}

#[test]
fn setup_failures_with_refused_submits() {
    type Case = Box<dyn Fn(&mut Rig)>;
    let cases: Vec<Case> = vec![
        Box::new(|r| r.p.refuse_claim = vec![0]),
        Box::new(|r| r.p.refuse_claim = vec![1]),
        Box::new(|r| r.p.refuse_pipes[0] = true),
        Box::new(|r| r.p.refuse_intr = true),
        Box::new(|r| r.p.refuse_ctrl = true),
    ];
    for kind in KINDS {
        for (i, c) in cases.iter().enumerate() {
            let mut r = Rig::new(kind);
            c(&mut r);
            r.plug();
            assert!(
                r.run_until(1000, |r| r.p.power_offs() == 1),
                "{kind:?} case {i}"
            );
            assert_recovered(&r);
            assert_eq!(r.d.stats().state, 6);
        }
    }
    // A bulk-in that cannot be submitted when the link comes up fails the session after it was announced.
    let mut r = Rig::new(Kind::Rndis);
    r.p.refuse_bin[0] = true;
    r.plug();
    assert!(r.run_until(1000, |r| r.p.power_offs() == 1));
    assert_eq!(r.s.links, vec![(true, MAC), (false, MAC)]);
}

#[test]
fn backoff_doubles_to_a_minute_and_resets_after_a_stable_minute() {
    let mut r = Rig::new(Kind::Rndis);
    r.ph.fault = Fault::RefuseInit;
    r.plug();
    assert!(r.run_until(600_000, |r| r.on_times.len() == 8 && r.p.power_offs() == 8));
    let gaps: Vec<u64> = r
        .on_times
        .iter()
        .zip(&r.off_times)
        .map(|(on, off)| (on - off) / SEC)
        .collect();
    assert_eq!(gaps, [1, 2, 4, 8, 16, 32, 60, 60]);
    assert_eq!(r.d.stats().restarts, 8);

    // Up for a short while, then lost again: the backoff goes on where it was.
    r.ph.fault = Fault::None;
    assert!(r.run_until(70_000, |r| r.is_up()));
    r.run(10_000);
    r.phone_says(indicate(RNDIS_STATUS_MEDIA_DISCONNECT));
    assert_eq!(r.p.power_offs(), 9);
    assert!(!r.is_up());
    assert!(r.run_until(70_000, |r| r.on_times.len() == 9));
    assert_eq!((r.on_times[8] - r.off_times[8]) / SEC, 60);

    // Up for more than a minute: the next failure waits only the minimum.
    assert!(r.run_until(5000, |r| r.is_up()));
    r.run(61_000);
    r.phone_says(indicate(RNDIS_STATUS_MEDIA_DISCONNECT));
    assert_eq!(r.p.power_offs(), 10);
    assert!(r.run_until(5000, |r| r.on_times.len() == 10));
    let gap = r.on_times[9] - r.off_times[9];
    assert!((SEC..SEC + 100 * MS).contains(&gap), "{gap}");
    assert!(r.run_until(5000, |r| r.is_up()));
}

#[test]
fn a_failed_port_off_is_retried() {
    let mut r = up_rig(Kind::Rndis);
    r.p.refuse_off = true;
    r.phone_says(indicate(RNDIS_STATUS_MEDIA_DISCONNECT));
    r.run(500);
    assert!(r.p.power_off_calls > 3);
    assert_eq!(r.d.stats().state, 5);
    assert!(
        !r.clean(),
        "the transfers are still out while the port stays on"
    );
    r.p.refuse_off = false;
    r.run(100);
    assert!(!r.p.power);
    assert_eq!(r.off_times.len(), 1);
    assert_recovered(&r);
    assert!(r.run_until(5000, |r| r.is_up()));
}

#[test]
fn a_failed_port_on_is_retried() {
    let mut r = Rig::new(Kind::Rndis);
    r.ph.fault = Fault::RefuseInit;
    r.plug();
    assert!(r.run_until(2000, |r| r.d.stats().state == 6));
    r.p.refuse_on = true;
    r.run(3000);
    assert!(r.p.power_on_calls > 5);
    assert_eq!(r.d.stats().state, 6);
    r.p.refuse_on = false;
    r.ph.fault = Fault::None;
    assert!(r.run_until(2000, |r| r.is_up()));
}

#[test]
fn keepalives_are_answered_and_media_disconnect_while_up_fails() {
    let mut r = up_rig(Kind::Rndis);
    r.phone_says(keepalive(0x1234));
    let (s, d) = ctrl_reqs(&r).pop().unwrap();
    assert_eq!(s[..2], [0x21, 0]);
    assert_eq!(d, build_keepalive_cmplt(0x1234).as_bytes());
    assert!(r.is_up());
    // An indication of anything else, or a connect, is ignored.
    r.phone_says(indicate(RNDIS_STATUS_MEDIA_CONNECT));
    assert!(r.is_up());
    r.phone_says(indicate(RNDIS_STATUS_MEDIA_DISCONNECT));
    assert!(!r.is_up());
    assert_eq!(r.p.power_offs(), 1);
    assert_eq!(r.s.links, vec![(true, MAC), (false, MAC)]);
}

#[test]
fn a_keepalive_during_setup_is_answered_and_setup_goes_on() {
    let mut r = Rig::new(Kind::Rndis);
    r.plug();
    r.ph.resp.push_front(keepalive(77));
    assert!(r.run_until(2000, |r| r.is_up()));
    assert!(
        ctrl_reqs(&r)
            .iter()
            .any(|(_, d)| *d == build_keepalive_cmplt(77).as_bytes())
    );
    // A disconnect indication before the link is up is not a failure.
    let mut r = Rig::new(Kind::Rndis);
    r.plug();
    r.ph.resp
        .push_front(indicate(RNDIS_STATUS_MEDIA_DISCONNECT));
    assert!(r.run_until(2000, |r| r.is_up()));
    assert_eq!(r.p.power_offs(), 0);
}

#[test]
fn notify_endpoint_errors_fail_after_three() {
    let mut r = up_rig(Kind::Rndis);
    for _ in 0..2 {
        assert!(r.p.intr.take().is_some());
        r.ev(Event::InterruptIn {
            status: Status::Error,
            data: &[],
        });
    }
    assert!(r.p.intr.is_some() && r.is_up());
    assert!(r.p.intr.take().is_some());
    r.ev(Event::InterruptIn {
        status: Status::Completed,
        data: &[0; 8],
    });
    for _ in 0..2 {
        assert!(r.p.intr.take().is_some());
        r.ev(Event::InterruptIn {
            status: Status::Stall,
            data: &[],
        });
    }
    assert!(r.is_up());
    assert!(r.p.intr.take().is_some());
    r.ev(Event::InterruptIn {
        status: Status::Stall,
        data: &[],
    });
    assert_eq!(r.p.power_offs(), 1);
}

#[test]
fn an_answer_with_the_wrong_request_id_is_refused() {
    let mut r = Rig::new(Kind::Rndis);
    r.ph.fault = Fault::Silent;
    r.plug();
    r.ph.resp.push_back(init_cmplt(999, 0));
    r.run(100);
    assert_eq!(r.off_times.len(), 1);
    assert!(r.p.logs.iter().any(|l| l.contains("init refused")));
}

#[test]
fn device_gone_in_every_state() {
    for kind in KINDS {
        let max = if kind == Kind::Rndis { 8 } else { 6 };
        for budget in 0..=max {
            for gone_first in [true, false] {
                let tag = format!("{kind:?} budget {budget} gone_first {gone_first}");
                let mut r = Rig::new(kind);
                r.ph.ctrl_budget = Some(budget);
                r.plug();
                r.run(1000);
                let was_up = r.is_up();
                r.unplug(gone_first);
                assert_eq!(r.d.stats().state, 0, "{tag}");
                assert_recovered(&r);
                assert_eq!(
                    r.p.power_offs(),
                    0,
                    "{tag}: a vanished device is not a port reset"
                );
                assert_eq!(r.d.stats().restarts, 0, "{tag}");
                if was_up {
                    assert_eq!(r.s.links, vec![(true, MAC), (false, MAC)], "{tag}");
                } else {
                    assert!(r.s.links.is_empty(), "{tag}");
                }
                // And it comes back at once, with no backoff.
                r.ph.ctrl_budget = None;
                r.plug();
                assert!(r.run_until(2000, |r| r.is_up()), "{tag}: no return");
                assert_eq!(r.p.power_offs(), 0);
            }
        }
    }
}

#[test]
fn device_gone_mid_transfer_in_the_data_path() {
    for kind in KINDS {
        for gone_first in [true, false] {
            let mut r = up_rig(kind);
            r.ph.hold_out = true;
            for _ in 0..5 {
                assert!(r.send(&frame(1, 200)));
            }
            assert_eq!(r.p.outstanding(), ltegw_usb::IN_N + 1 + 5);
            r.unplug(gone_first);
            assert_eq!(r.d.stats().state, 0);
            assert_recovered(&r);
            assert_eq!(r.p.power_offs(), 0);
            assert_eq!(r.d.stats().tx_errors, 5);
            r.ph.hold_out = false;
            r.plug();
            assert!(r.run_until(2000, |r| r.is_up()));
        }
    }
}

#[test]
fn device_gone_while_a_failure_is_being_torn_down() {
    // Failure, then the phone vanishes before its transfers are back: the teardown is the same as for a failure.
    let mut r = up_rig(Kind::Rndis);
    r.p.refuse_off = true;
    r.phone_says(indicate(RNDIS_STATUS_MEDIA_DISCONNECT));
    assert_eq!(r.d.stats().state, 5);
    r.unplug(true);
    assert_recovered(&r);
    r.p.refuse_off = false;
    r.run(100);
    assert_eq!(
        r.d.stats().state,
        0,
        "no power cycle for a device that left, the port never went off"
    );
}

#[test]
fn nonsense_events_in_every_state_do_nothing() {
    // Brings a rig into each state, then sends every event that has no matching request.
    let mut states: Vec<(String, Rig)> = Vec::new();
    states.push(("idle".into(), Rig::new(Kind::Rndis)));
    for kind in KINDS {
        for budget in 0..=8 {
            let mut r = Rig::new(kind);
            r.ph.ctrl_budget = Some(budget);
            r.plug();
            r.run(500);
            states.push((format!("{kind:?} {budget}"), r));
        }
    }
    let mut down = up_rig(Kind::Rndis);
    down.p.refuse_off = true;
    down.phone_says(indicate(RNDIS_STATUS_MEDIA_DISCONNECT));
    states.push(("down".into(), down));
    let mut back = Rig::new(Kind::Rndis);
    back.ph.fault = Fault::RefuseInit;
    back.plug();
    back.run_until(2000, |r| r.d.stats().state == 6);
    states.push(("backoff".into(), back));
    let mut adb = Rig::with_adb(Kind::Rndis, AdbMode::Silent);
    adb.bring_up();
    adb.run(6000);
    states.push(("adb".into(), adb));

    for (name, mut r) in states {
        let st = r.d.stats();
        let nonpower = |r: &Rig| {
            r.p.reqs
                .iter()
                .filter(|q| !matches!(q, Req::Power(_)))
                .count()
        };
        let reqs = nonpower(&r);
        let links = r.s.links.len();
        let ctrl = r.p.ctrl.is_some();
        let bin = r.p.bin;
        let intr = r.p.intr.is_some();
        let adb_out = r.p.bout[1].len();
        let data_out = r.p.bout[0].len();
        let mut evs: Vec<Event> = Vec::new();
        if !ctrl {
            evs.push(Event::ControlDone {
                status: Status::Completed,
                data: &[0x55; 40],
            });
            evs.push(Event::ControlDone {
                status: Status::Error,
                data: &[],
            });
        }
        if bin[0].is_none() {
            evs.push(Event::BulkIn {
                pipe: Pipe::Data,
                status: Status::Completed,
                data: &[0x55; 100],
            });
            evs.push(Event::BulkIn {
                pipe: Pipe::Data,
                status: Status::Stall,
                data: &[],
            });
        }
        if bin[1].is_none() {
            evs.push(Event::BulkIn {
                pipe: Pipe::Adb,
                status: Status::Completed,
                data: &[0x55; 24],
            });
            evs.push(Event::BulkIn {
                pipe: Pipe::Adb,
                status: Status::Error,
                data: &[],
            });
        }
        if !intr {
            evs.push(Event::InterruptIn {
                status: Status::Completed,
                data: &[1, 0, 0, 0, 0, 0, 0, 0],
            });
            evs.push(Event::InterruptIn {
                status: Status::Error,
                data: &[],
            });
        }
        if adb_out == 0 {
            evs.push(Event::BulkOutDone {
                pipe: Pipe::Adb,
                status: Status::Stall,
            });
        }
        if data_out == 0 {
            evs.push(Event::BulkOutDone {
                pipe: Pipe::Data,
                status: Status::Stall,
            });
        }
        for ev in evs {
            r.ev(ev);
        }
        // A second device while one is being served, or a vanishing that matters to nobody.
        if st.state != 0 && st.state != 5 {
            r.ev(Event::NewDevice(77));
        }
        if st.state == 0 || st.state == 6 {
            r.ev(Event::DeviceGone);
        }
        let after = r.d.stats();
        assert_eq!(after.state, st.state, "{name}");
        assert_eq!(after.rx_errors, st.rx_errors, "{name}");
        assert_eq!(after.restarts, st.restarts, "{name}");
        assert_eq!(nonpower(&r), reqs, "{name}: the driver asked for something");
        assert_eq!(r.s.links.len(), links, "{name}");
    }
}

#[test]
fn a_bad_descriptor_never_panics() {
    // Truncations and bit flips of a good configuration all end in a decision, never a panic.
    let good = config_for(Kind::Rndis, true);
    for cut in 0..good.len() {
        let mut r = Rig::new(Kind::Rndis);
        r.ph.cfg_override = Some(good[..cut].to_vec());
        r.plug();
        r.run(300);
        assert!(
            !r.is_up() && r.d.stats().state == 0 && r.p.power_offs() == 0,
            "cut {cut}"
        );
    }
    let mut rng = Rng(7);
    for _ in 0..500 {
        let mut c = good.clone();
        for _ in 0..3 {
            let i = rng.below(c.len() as u64) as usize;
            c[i] = rng.next() as u8;
        }
        let mut r = Rig::new(Kind::Rndis);
        r.ph.cfg_override = Some(c);
        r.plug();
        r.run(100);
    }
    // A descriptor larger than the driver reads is cut and refused.
    let mut r = Rig::new(Kind::Rndis);
    let mut big = config_for(Kind::Rndis, false);
    big.extend_from_slice(&[0; 2000]);
    let n = big.len() as u16;
    big[2..4].copy_from_slice(&n.to_le_bytes());
    r.ph.cfg_override = Some(big);
    r.plug();
    r.run(100);
    assert!(!r.is_up());
}

#[test]
fn stats_start_at_zero() {
    let d = Driver::new();
    assert_eq!(d.stats(), Stats::default());
}

#[test]
fn the_driver_is_small() {
    let n = std::mem::size_of::<Driver>();
    eprintln!("size_of::<Driver>() = {n}");
    assert!(n < 12288);
}

#[test]
fn a_control_request_that_never_completes_ends_a_running_session() {
    let mut r = up_rig(Kind::Rndis);
    r.ph.fault = Fault::HangCtrl;
    r.phone_says(keepalive(5));
    assert!(r.p.ctrl.is_some());
    r.run(4800);
    assert!(r.is_up());
    r.run(400);
    assert_eq!(r.p.power_offs(), 1);
    assert!(
        r.p.logs
            .iter()
            .any(|l| l.contains("control transfer stuck"))
    );
}

#[test]
fn ncm_overlapping_entries_do_not_inflate_the_counters() {
    let mut r = up_rig(Kind::Ncm);
    let before = r.d.stats().rx_bytes;
    // One 1514-byte datagram listed 120 times in a 2048-byte block.
    let n_ent = 120usize;
    let mut b = vec![0u8; 2048];
    b[0..4].copy_from_slice(&0x484d_434eu32.to_le_bytes());
    b[4] = 12;
    b[10] = 12;
    b[12..16].copy_from_slice(&0x304d_434eu32.to_le_bytes());
    let nlen = 8 + 4 * (n_ent + 1);
    b[16..18].copy_from_slice(&(nlen as u16).to_le_bytes());
    for i in 0..n_ent {
        let o = 20 + i * 4;
        b[o..o + 2].copy_from_slice(&(nlen as u16 + 12).to_le_bytes());
        b[o + 2..o + 4].copy_from_slice(&1514u16.to_le_bytes());
    }
    r.ph.rx.push_back(b);
    r.service();
    let s = r.d.stats();
    assert_eq!(s.rx_bytes - before, 1514);
    assert_eq!(r.s.frames.len(), 1);
    assert_eq!(s.rx_bad, 1);
    assert!(r.is_up());
}

#[test]
fn request_reset_in_a_session_cycles_the_port_like_a_failure() {
    for kind in KINDS {
        let mut r = up_rig(kind);
        r.run(5000);
        r.d.request_reset("network dead");
        r.run(100);
        assert_eq!(r.p.power_offs(), 1, "{kind:?}");
        assert!(!r.is_up());
        let st = r.d.stats();
        assert_eq!((st.restarts, st.reset_requests), (1, 1));
        assert!(r.p.logs.iter().any(|l| l.contains("network dead")));
        assert_recovered(&r);
        assert!(r.run_until(10_000, |r| r.is_up()), "{kind:?}");
        assert_eq!(r.d.stats().attaches, 2);
    }
}

#[test]
fn request_reset_during_setup_ends_the_attempt() {
    for kind in KINDS {
        let mut r = Rig::new(kind);
        r.ph.present = true;
        r.p.config = config_for(kind, false);
        r.ev(Event::NewDevice(ADDR));
        assert!((1..=3).contains(&r.state()), "{kind:?} state {}", r.state());
        r.d.request_reset("setup");
        r.run(100);
        assert_eq!(r.p.power_offs(), 1, "{kind:?}");
        assert!(r.run_until(10_000, |r| r.on_times.len() == 1));
    }
}

#[test]
fn request_reset_outside_a_session_does_nothing() {
    // Idle, before any device.
    let mut r = Rig::new(Kind::Rndis);
    r.d.request_reset("nothing there");
    r.run(1000);
    assert_eq!((r.p.power_offs(), r.d.stats().reset_requests), (0, 0));
    r.bring_up();
    assert!(
        r.is_up(),
        "the stale request did not poison the next session"
    );

    // Tearing down: the port stays on, the request is not counted twice.
    let mut r = up_rig(Kind::Rndis);
    r.p.refuse_off = true;
    r.d.request_reset("first");
    r.run(200);
    assert_eq!(r.state(), 5);
    r.d.request_reset("second");
    r.p.refuse_off = false;
    r.run(100);
    assert_eq!((r.off_times.len(), r.d.stats().reset_requests), (1, 1));
    assert!(r.run_until(5000, |r| r.state() == 6));

    // Backing off.
    r.d.request_reset("third");
    assert!(r.run_until(5000, |r| r.is_up()));
    assert_eq!((r.off_times.len(), r.d.stats().reset_requests), (1, 1));
}

#[test]
fn requested_resets_follow_the_failure_backoff() {
    let mut r = up_rig(Kind::Rndis);
    // Each session lives 10 s, so the backoff doubles; a stable minute brings it back to the minimum.
    let mut gaps = Vec::new();
    for _ in 0..5 {
        r.run(10_000);
        r.d.request_reset("silent");
        let n = r.on_times.len();
        assert!(r.run_until(70_000, |r| r.on_times.len() == n + 1));
        gaps.push((r.on_times[n] - r.off_times[n]) / SEC);
        assert!(r.run_until(10_000, |r| r.is_up()));
    }
    assert_eq!(gaps, [1, 2, 4, 8, 16]);
    r.run(61_000);
    r.d.request_reset("silent");
    let n = r.on_times.len();
    assert!(r.run_until(70_000, |r| r.on_times.len() == n + 1));
    assert_eq!((r.on_times[n] - r.off_times[n]) / SEC, 1);
}

#[test]
fn an_idle_driver_can_cycle_the_port_and_a_busy_one_refuses() {
    let mut r = up_rig(Kind::Ncm);
    assert!(!r.d.recycle_idle(&mut r.p, "up"));
    assert_eq!(r.p.power_offs(), 0);

    let mut r = Rig::new(Kind::Rndis);
    r.run(10);
    assert!(r.d.recycle_idle(&mut r.p, "never announced"));
    assert_eq!((r.p.power_offs(), r.d.stats().idle_cycles), (1, 1));
    assert_eq!(r.state(), 6);
    assert!(!r.d.recycle_idle(&mut r.p, "twice"));
    assert!(r.run_until(2000, |r| r.on_times.len() == 1));
    let gap = r.on_times[0] - r.off_times[0];
    assert!((900 * MS..SEC + 100 * MS).contains(&gap), "{gap}");
    // The phone shows up with the power and comes up normally.
    assert!(r.run_until(5000, |r| r.is_up()));

    // A port that refuses to power off is left as it was.
    let mut r = Rig::new(Kind::Rndis);
    r.p.refuse_off = true;
    assert!(!r.d.recycle_idle(&mut r.p, "refused"));
    assert_eq!((r.state(), r.d.stats().idle_cycles), (0, 0));
}
