mod common;

use common::*;
use ltegw_core::adbmsg::*;
use ltegw_core::phonetel;
use ltegw_usb::*;

fn adb_headers(r: &Rig) -> Vec<AdbHdr> {
    // Header transfers are exactly 24 bytes and parse; payload transfers do not.
    let mut v = Vec::new();
    let mut skip = false;
    for m in &r.ph.adb_tx {
        if skip {
            skip = false;
            continue;
        }
        let h = host_hdr(m).expect("header");
        skip = h.len > 0;
        v.push(h);
    }
    v
}

fn count(r: &Rig, cmd: u32) -> usize {
    adb_headers(r).iter().filter(|h| h.cmd == cmd).count()
}

// The tethering link is exactly as it was: up once, never restarted, frames still flow both ways.
fn tether_untouched(r: &mut Rig) {
    let st = r.d.stats();
    assert!(st.up, "link is down");
    assert_eq!((st.attaches, st.restarts), (1, 0));
    assert_eq!(r.p.power_offs(), 0);
    assert_eq!(r.s.links.iter().filter(|l| !l.0).count(), 0);
    let before = r.s.frames.len();
    let f = frame(5, 120);
    r.push_rx(&[&f]);
    r.service();
    r.run(10);
    assert_eq!(r.s.frames.len(), before + 1);
    assert!(r.send(&f));
    r.service();
}

fn up_with_adb(kind: Kind, mode: AdbMode) -> Rig {
    let mut r = Rig::with_adb(kind, mode);
    r.bring_up();
    r
}

#[test]
fn the_command_is_the_fixed_read_only_one() {
    // The exact bytes the phone is asked to run, written out independently of the driver's constant.
    let mut want = br##"exec:{ echo v=1;echo up=$(cut -d. -f1 /proc/uptime);dumpsys battery|sed -En 's/^ *level: *([0-9]+).*/bl=\1/p;s/^ *temperature: *(-?[0-9]+).*/bt=\1/p;s/^ *voltage: *([0-9]+).*/bv=\1/p;s/^ *status: *([0-9]+).*/bs=\1/p;s/^ *health: *([0-9]+).*/bh=\1/p';dumpsys telephony.registry|grep -m1 -oE 'CellSignalStrengthLte: rssi=-?[0-9]+ rsrp=-?[0-9]+ rsrq=-?[0-9]+ rssnr=-?[0-9]+'|tr ' ' '\n'|grep -E '^(rsrp|rsrq|rssnr)=';echo heat=$(pgrep -f ltegw-heat-loo[p]|wc -l);[ "$(getprop debug.ltegw.fw)" = 1 ]&&echo fw=1||echo fw=0;[ "$(getprop debug.ltegw.hard)" = 1 ]&&[ "$(getprop init.svc.ltegw_guard)" = running ]&&echo hard=1||echo hard=0;p=$(getprop gsm.operator.numeric|cut -d, -f1|tr -cd 0-9);if [ -n "$p" ];then echo reg=1;echo plmn=$p;else echo reg=0;fi;[ "$(getprop gsm.network.type|cut -d, -f1)" = LTE ]&&echo nt=13||echo nt=0;[ "$(getprop gsm.operator.isroaming|cut -d, -f1)" = true ]&&echo roam=1||echo roam=0; } 2>/dev/null"##.to_vec();
    want.push(0);
    let mut r = up_with_adb(Kind::Rndis, AdbMode::Normal);
    r.run(6000);
    assert_eq!(r.ph.adb_cmds.len(), 1);
    assert_eq!(r.ph.adb_cmds[0], want);
    assert!(want.starts_with(b"exec:{ echo v=1;"));
    assert!(want.ends_with(b"} 2>/dev/null\0"));
}

#[test]
fn happy_path_delivers_the_text_and_leaves_the_link_alone() {
    for kind in [Kind::Rndis, Kind::Ncm] {
        let mut r = up_with_adb(kind, AdbMode::Normal);
        let up_at = r.t;
        assert!(r.p.reqs.contains(&Req::Claim(2, 0)));
        assert!(r.p.reqs.contains(&Req::Pipes(Pipe::Adb)));
        // Nothing for 5 s.
        r.run(4900);
        assert!(r.ph.adb_tx.is_empty(), "too early");
        r.run(300);
        assert!(r.ph.adb_msgs > 0);
        assert!(r.run_until(2000, |r| !r.s.status.is_empty()), "{kind:?}");
        let _ = up_at;
        assert_eq!(r.s.status, vec![STATUS_TEXT.to_vec()]);
        let tel = phonetel::parse(&r.s.status[0]).expect("parses");
        assert!(tel.has(phonetel::PT_RSRP));
        let st = r.d.stats();
        assert_eq!((st.adb_ok, st.adb_fail), (1, 0));
        // CNXN, signature of the phone's token, OPEN, two OKAYs, CLSE.
        assert_eq!(r.p.signed, vec![TOKEN]);
        assert_eq!(count(&r, ADB_CNXN), 1);
        assert_eq!(count(&r, ADB_AUTH), 1);
        assert_eq!(count(&r, ADB_OPEN), 1);
        assert_eq!(count(&r, ADB_OKAY), 2);
        assert_eq!(count(&r, ADB_CLSE), 1);
        assert!(
            adb_headers(&r)
                .iter()
                .filter(|h| h.cmd == ADB_AUTH)
                .all(|h| h.arg0 == ADB_AUTH_SIGNATURE)
        );
        tether_untouched(&mut r);

        // A minute later the command runs again on the same connection.
        r.run(58_000);
        assert_eq!(r.s.status.len(), 1);
        r.run(4000);
        assert_eq!(r.s.status.len(), 2, "{kind:?}");
        assert_eq!(count(&r, ADB_CNXN), 1);
        assert_eq!(count(&r, ADB_OPEN), 2);
        assert_eq!(r.p.signed.len(), 1);
        assert_eq!(r.d.stats().adb_ok, 2);
        tether_untouched(&mut r);
    }
}

#[test]
fn a_trusting_phone_needs_no_signature() {
    let mut r = up_with_adb(Kind::Rndis, AdbMode::NoAuth);
    assert!(r.run_until(8000, |r| !r.s.status.is_empty()));
    assert!(r.p.signed.is_empty());
    assert_eq!(count(&r, ADB_AUTH), 0);
}

#[test]
fn an_untrusted_key_pauses_for_five_minutes_without_retry_storms() {
    let mut r = up_with_adb(Kind::Rndis, AdbMode::Untrusted);
    assert!(r.run_until(8000, |r| r.d.stats().adb_fail == 1));
    assert_eq!(r.p.signed.len(), 1);
    assert_eq!(count(&r, ADB_AUTH), 1, "no public key, no second signature");
    assert_eq!(count(&r, ADB_OPEN), 0);
    let n = r.ph.adb_tx.len();
    r.run(290_000);
    assert_eq!(r.ph.adb_tx.len(), n, "quiet for the pause");
    assert_eq!(r.d.stats().adb_fail, 1);
    tether_untouched(&mut r);
    // Then it tries once more, and again pauses.
    assert!(r.run_until(20_000, |r| r.d.stats().adb_fail == 2));
    assert_eq!(r.p.signed.len(), 2);
    assert!(r.s.status.is_empty());
    tether_untouched(&mut r);
}

#[test]
fn a_malformed_header_pauses_the_readings_only() {
    let mut r = up_with_adb(Kind::Rndis, AdbMode::Malformed);
    assert!(r.run_until(8000, |r| r.d.stats().adb_fail == 1));
    let n = r.ph.adb_tx.len();
    r.run(200_000);
    assert_eq!(r.ph.adb_tx.len(), n);
    assert!(r.s.status.is_empty());
    tether_untouched(&mut r);
}

#[test]
fn an_oversized_answer_is_dropped() {
    let mut r = up_with_adb(Kind::Rndis, AdbMode::Oversize);
    assert!(r.run_until(10_000, |r| r.d.stats().adb_fail == 1));
    assert!(r.s.status.is_empty());
    assert_eq!(r.d.stats().adb_ok, 0);
    tether_untouched(&mut r);
}

#[test]
fn an_answer_of_exactly_512_bytes_is_taken_and_513_is_not() {
    let mut r = Rig::with_adb(Kind::Rndis, AdbMode::Normal);
    r.ph.adb_text = vec![b'x'; 512];
    r.bring_up();
    assert!(r.run_until(10_000, |r| !r.s.status.is_empty()));
    assert_eq!(r.s.status[0].len(), 512);
    let mut r = Rig::with_adb(Kind::Rndis, AdbMode::Normal);
    r.ph.adb_text = vec![b'x'; 513];
    r.bring_up();
    assert!(r.run_until(10_000, |r| r.d.stats().adb_fail == 1));
    assert!(r.s.status.is_empty());
}

#[test]
fn empty_and_refused_commands_and_short_payloads_pause() {
    for mode in [AdbMode::Empty, AdbMode::Refuse, AdbMode::ShortPayload] {
        let mut r = up_with_adb(Kind::Rndis, mode);
        assert!(
            r.run_until(10_000, |r| r.d.stats().adb_fail == 1),
            "{mode:?}"
        );
        assert!(r.s.status.is_empty());
        tether_untouched(&mut r);
    }
}

#[test]
fn a_silent_phone_times_out_after_fifteen_seconds() {
    let mut r = up_with_adb(Kind::Rndis, AdbMode::Silent);
    r.run(4900);
    assert_eq!(r.d.stats().adb_fail, 0);
    r.run(15_000);
    assert_eq!(
        r.d.stats().adb_fail,
        0,
        "15 s from the first message at 5 s"
    );
    r.run(1500);
    assert_eq!(r.d.stats().adb_fail, 1);
    tether_untouched(&mut r);
}

#[test]
fn a_phone_whose_adb_pipes_never_complete_cannot_hurt_the_link() {
    let mut r = up_with_adb(Kind::Rndis, AdbMode::Normal);
    r.ph.adb_deaf = true;
    r.run(30_000);
    assert_eq!(r.d.stats().adb_fail, 1);
    tether_untouched(&mut r);
    // The transfers are still out. When the link goes the teardown waits for them and then releases the interface.
    r.unplug(true);
    assert!(r.clean());
    let rel =
        r.p.reqs
            .iter()
            .position(|q| *q == Req::Release(2))
            .expect("adb interface released");
    let close = r.p.reqs.iter().position(|q| *q == Req::Close).unwrap();
    assert!(rel < close);
}

#[test]
fn adb_refusals_never_disturb_the_link() {
    let mut r = Rig::with_adb(Kind::Rndis, AdbMode::Normal);
    r.p.refuse_sign = true;
    r.bring_up();
    assert!(r.run_until(10_000, |r| r.d.stats().adb_fail == 1));
    tether_untouched(&mut r);

    let mut r = Rig::with_adb(Kind::Rndis, AdbMode::Normal);
    r.p.refuse_claim = vec![2];
    r.bring_up();
    r.run(30_000);
    assert!(r.ph.adb_tx.is_empty());
    tether_untouched(&mut r);

    let mut r = Rig::with_adb(Kind::Rndis, AdbMode::Normal);
    r.p.refuse_pipes[1] = true;
    r.bring_up();
    r.run(30_000);
    assert!(r.ph.adb_tx.is_empty());
    tether_untouched(&mut r);
    // The interface was claimed, so it is released again.
    r.unplug(true);
    assert!(r.p.reqs.contains(&Req::Release(2)));
    assert!(r.clean());

    let mut r = Rig::with_adb(Kind::Rndis, AdbMode::Normal);
    r.bring_up();
    r.p.refuse_bout[1] = true;
    assert!(r.run_until(10_000, |r| r.d.stats().adb_fail >= 1));
    tether_untouched(&mut r);

    let mut r = Rig::with_adb(Kind::Rndis, AdbMode::Normal);
    r.bring_up();
    r.p.refuse_bin[1] = true;
    assert!(r.run_until(10_000, |r| r.d.stats().adb_fail >= 1));
    tether_untouched(&mut r);
}

#[test]
fn adb_transfer_errors_pause_only() {
    let mut r = up_with_adb(Kind::Rndis, AdbMode::Silent);
    r.run(5500);
    // The pending read fails.
    assert!(r.p.take_in(1));
    r.ev(Event::BulkIn {
        pipe: Pipe::Adb,
        status: Status::Stall,
        data: &[],
    });
    assert_eq!(r.d.stats().adb_fail, 1);
    tether_untouched(&mut r);

    // The CNXN write fails.
    let mut r = up_with_adb(Kind::Rndis, AdbMode::Silent);
    r.ph.adb_deaf = true;
    r.run(5100);
    assert!(r.p.bout[1].pop_front().is_some());
    r.ev(Event::BulkOutDone {
        pipe: Pipe::Adb,
        status: Status::Error,
    });
    assert_eq!(r.d.stats().adb_fail, 1);
    tether_untouched(&mut r);
}

#[test]
fn a_hostile_adb_stream_cannot_break_in() {
    let hdr = |cmd, a0, a1, d: &[u8]| build(cmd, a0, a1, d).to_vec();
    let feed = |r: &mut Rig, m: Vec<u8>| {
        assert!(r.p.take_in(1), "a read is pending");
        r.ev(Event::BulkIn {
            pipe: Pipe::Adb,
            status: Status::Completed,
            data: &m,
        });
    };

    // Anything but CNXN or a token as the first answer pauses the readings.
    for first in [
        hdr(ADB_WRTE, 1, 1, &[]),
        hdr(ADB_OKAY, 1, 1, &[]),
        hdr(ADB_CLSE, 1, 1, &[]),
        hdr(ADB_AUTH, 2, 0, &[]),
    ] {
        let mut r = up_with_adb(Kind::Rndis, AdbMode::Silent);
        r.run(5500);
        feed(&mut r, first);
        assert_eq!(r.d.stats().adb_fail, 1);
        tether_untouched(&mut r);
    }
    // A token that is not 20 bytes.
    let mut r = up_with_adb(Kind::Rndis, AdbMode::Silent);
    r.run(5500);
    feed(&mut r, hdr(ADB_AUTH, ADB_AUTH_TOKEN, 0, &[1; 8]));
    feed(&mut r, vec![1; 8]);
    assert_eq!(r.d.stats().adb_fail, 1);
    assert!(r.p.signed.is_empty());
    // A payload that is not the length the header said.
    let mut r = up_with_adb(Kind::Rndis, AdbMode::Silent);
    r.run(5500);
    feed(&mut r, hdr(ADB_AUTH, ADB_AUTH_TOKEN, 0, &[1; 20]));
    feed(&mut r, vec![1; 19]);
    assert_eq!(r.d.stats().adb_fail, 1);
    assert!(r.p.signed.is_empty());

    // Connected, command open: messages for other streams are ignored; the right ones work.
    let mut r = up_with_adb(Kind::Rndis, AdbMode::ConnectOnly);
    assert!(r.run_until(10_000, |r| r.ph.adb_cmds.len() == 1));
    feed(&mut r, hdr(ADB_OKAY, 5, 9, &[]));
    feed(&mut r, hdr(ADB_OKAY, 0, 1, &[]));
    feed(&mut r, hdr(ADB_CLSE, 5, 9, &[]));
    feed(&mut r, hdr(ADB_WRTE, 5, 1, &[]));
    assert_eq!(r.d.stats().adb_fail, 0);
    feed(&mut r, hdr(ADB_OKAY, 5, 1, &[]));
    feed(&mut r, hdr(ADB_WRTE, 6, 1, b"ignored"));
    feed(&mut r, b"ignored".to_vec());
    feed(&mut r, hdr(ADB_WRTE, 5, 2, b"ignored"));
    feed(&mut r, b"ignored".to_vec());
    feed(&mut r, hdr(ADB_CLSE, 5, 2, &[]));
    feed(&mut r, hdr(ADB_CNXN, 1, 1, &[]));
    assert_eq!(r.d.stats().adb_fail, 0);
    assert!(r.s.status.is_empty());
    feed(&mut r, hdr(ADB_WRTE, 5, 1, b"a=1\n"));
    feed(&mut r, b"a=1\n".to_vec());
    feed(&mut r, hdr(ADB_CLSE, 5, 1, &[]));
    assert_eq!(r.s.status, vec![b"a=1\n".to_vec()]);
    assert_eq!(r.d.stats().adb_ok, 1);
    tether_untouched(&mut r);
}

#[test]
fn the_link_going_down_stops_the_readings() {
    let mut r = up_with_adb(Kind::Rndis, AdbMode::Normal);
    assert!(r.run_until(10_000, |r| !r.s.status.is_empty()));
    r.phone_says(indicate(ltegw_core::rndis::RNDIS_STATUS_MEDIA_DISCONNECT));
    assert!(r.run_until(3000, |r| r.p.power_on_calls == 1));
    assert!(r.run_until(5000, |r| r.is_up()));
    // A new session starts the adb timing over, with a fresh connection.
    let n = r.ph.adb_tx.len();
    r.run(4000);
    assert_eq!(r.ph.adb_tx.len(), n);
    assert!(r.run_until(10_000, |r| r.s.status.len() == 2));
    assert_eq!(count(&r, ADB_CNXN), 2);
}
