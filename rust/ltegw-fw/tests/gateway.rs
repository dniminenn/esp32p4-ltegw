//! The gateway loop on a simulated board: phone on USB, router and hosts on Ethernet, fake flash and OTA.
mod common;

use common::ipsim::{ADM, EP, MET, PAGE_HDR, Reply, US};
use common::*;
use ltegw_fw::pipe::Offload;

const PING_DST: [u8; 4] = [9, 9, 9, 9];

fn running() -> Rig {
    let r = Rig::boot(Board::provisioned());
    assert!(r.gw.is_some(), "did not start: {:#?}", r.b.log);
    r
}

/// Runs a full-path test without a worker, then with every packet handed to one; both must see the same packets.
fn with_and_without_the_worker(test: impl Fn(&mut Rig)) {
    let mut traces = Vec::new();
    for worker in [false, true] {
        let mut b = Board::provisioned();
        b.worker.present = worker;
        b.worker.delays_us = vec![0, 700, 200];
        let mut r = Rig::boot(b);
        assert!(r.gw.is_some(), "did not start: {:#?}", r.b.log);
        r.gw().f.pipe.offload = Offload::Always;
        test(&mut r);
        let s = r.gw().f.pipe.stats();
        if worker {
            assert!(s.worker[0] > 0 && s.worker[1] > 0, "{s:?}");
        } else {
            assert_eq!(s.worker, [0, 0]);
        }
        traces.push((r.b.phone.net.seen.clone(), r.router.got.clone()));
    }
    assert!(
        traces[0] == traces[1],
        "the worker changed what was forwarded"
    );
}

/// An echo request from inside the tunnel, as the router would forward it from the LAN.
fn tunnel_ping(seq: u16) -> Vec<u8> {
    ip_packet(
        WG_PEER,
        PING_DST,
        1,
        &echo_request(0x4242, seq, b"through the tunnel"),
    )
}

#[test]
fn incomplete_settings_stay_off_the_network() {
    let mut b = Board::new();
    b.store.insert(
        ("ltegw".into(), "eth_ip".into()),
        u32::from_be_bytes(US).to_le_bytes().to_vec(),
    );
    let mut r = Rig::boot(b);
    assert!(r.gw.is_none());
    for _ in 0..200 {
        r.step();
    }
    assert!(!r.b.usb_started && !r.b.eth_started);
    assert!(r.b.eth_out.is_empty());
    assert!(r.b.logged("not provisioned (eth_mask)"));
    assert!(r.b.count(&Act::Rollback) == 0);
    r.type_line("status");
    let out = String::from_utf8_lossy(&r.b.console_out).into_owned();
    assert!(out.contains("not running: eth_mask"), "{out}");
    assert!(r.b.wdt_feeds > 0);
}

#[test]
fn incomplete_settings_on_trial_restore_the_previous_image() {
    let mut b = Board::new();
    b.ota.on_trial = true;
    let r = Rig::boot(b);
    assert!(r.gw.is_none());
    assert_eq!(r.b.count(&Act::Rollback), 1);
}

#[test]
fn storage_error_stays_off_the_network() {
    let mut b = Board::provisioned();
    b.nvs_err = Some(0x1105);
    let r = Rig::boot(b);
    assert!(r.gw.is_none());
    assert!(r.b.logged("settings storage: error 0x1105"));
    assert!(r.b.logged("not provisioned (storage error)"));
}

#[test]
fn handshake_clock_is_in_flash_before_the_first_initiation() {
    let mut r = running();
    r.bring_up();
    let hwm =
        r.b.first(|a| matches!(a, Act::Hwm(_)))
            .expect("no clock write");
    let init =
        r.b.first(|a| *a == Act::WgInitiation)
            .expect("no initiation");
    let eth = r.b.first(|a| *a == Act::EthStart).unwrap();
    assert!(hwm < eth && hwm < init, "{:?}", r.b.acts);
    // The mark covers time_floor plus the reservation, and the stamp the router accepted is above time_floor.
    let Some(Act::Hwm(v)) = r.b.acts.get(hwm).cloned() else {
        unreachable!()
    };
    assert!(v > TIME_FLOOR + 86_000);
    let tai = u64::from_be_bytes(r.router.r.last_tai[..8].try_into().unwrap());
    assert!(tai >= 0x4000_0000_0000_000a + TIME_FLOOR);
}

#[test]
fn full_path_through_tunnel_nat_and_phone() {
    with_and_without_the_worker(full_path);
}

fn full_path(r: &mut Rig) {
    r.bring_up();
    assert!(
        r.b.logged("tether lease 192.168.77.61 via 192.168.77.1"),
        "{:#?}",
        r.b.log
    );
    assert!(r.b.logged("tunnel up"));
    let flows0 = r.gw().f.nat.stats().flows_active;

    // From the tunnel, NATed out to the phone with the lease as its source.
    let f = r.router.send(&tunnel_ping(1));
    r.b.eth_in.push_back(f);
    assert!(r.until(1000, |r| {
        r.b.phone.net.seen.iter().any(|p| p[16..20] == PING_DST)
    }));
    let out =
        r.b.phone
            .net
            .seen
            .iter()
            .find(|p| p[16..20] == PING_DST)
            .unwrap()
            .clone();
    assert_eq!(out[12..16], LEASE, "source not translated");
    assert_eq!(out[20], 8);
    assert_eq!(r.gw().f.nat.stats().flows_active, flows0 + 1);

    // The phone's answer comes back through the tunnel, translated back to the router's address.
    assert!(
        r.until(1000, |r| !r.router.got.is_empty()),
        "{:#?}",
        r.b.log
    );
    let back = r.router.got[0].clone();
    assert_eq!(back[12..16], PING_DST);
    assert_eq!(back[16..20], WG_PEER);
    assert_eq!(back[20], 0, "not an echo reply");
    assert_eq!(&back[28..], b"through the tunnel");

    // Inner packets to our own tunnel address are dropped.
    let own = ip_packet(WG_PEER, WG_ADDR, 1, &echo_request(1, 1, b"x"));
    let seen = r.b.phone.net.seen.len();
    let f = r.router.send(&own);
    r.b.eth_in.push_back(f);
    r.run_ms(200);
    assert_eq!(r.b.phone.net.seen.len(), seen);
    assert_eq!(r.gw().f.n.tun_drop, 1);
}

#[test]
fn phone_status_and_probe_reach_the_metrics_page() {
    let mut r = running();
    r.bring_up();
    // The adb reading starts 5 s after the link; the first probe 15 s after the lease.
    assert!(r.until(30_000, |r| r.b.phone.adb_cmds > 0
        && r.gw.as_ref().unwrap().f.probe.ok() == 1));
    assert_eq!(r.b.signed, 1);
    r.run_ms(100);
    let m = r.get(0, "/metrics");
    assert_eq!(m.status(), "HTTP/1.0 200 OK");
    assert!(m.data.starts_with(PAGE_HDR));
    let body = String::from_utf8_lossy(m.body()).into_owned();
    for line in [
        "lte_gw_up 1\n",
        "lte_gw_version 28\n",
        "lte_gw_tether_up 1\n",
        "lte_gw_tunnel_up 1\n",
        "lte_gw_phone_reachable 1\n",
        "lte_probe_ok 1\n",
        "lte_gw_usb_attaches_total 1\n",
        "lte_gw_phone_readings_total 1\n",
        "lte_phone_battery_level 87\n",
        "lte_phone_signal_rsrp -95\n",
        "lte_phone_network_info{operator=\"99999\",plmn=\"99999\",type=\"LTE\"} 1\n",
        "lte_gw_task_stack_free_min_bytes 20000\n",
        "lte_gw_wg_handshakes_completed_total 1\n",
    ] {
        assert!(body.contains(line), "missing {line:?} in\n{body}");
    }
    // The probe went to 1.1.1.1 from the lease.
    assert!(
        r.b.phone
            .net
            .seen
            .iter()
            .any(|p| p[16..20] == [1, 1, 1, 1] && p[12..16] == LEASE)
    );
}

#[test]
fn forged_datagrams_change_nothing() {
    with_and_without_the_worker(forged_datagrams);
}

fn forged_datagrams(r: &mut Rig) {
    r.bring_up();
    r.run_ms(500);
    let seen = r.b.phone.net.seen.len();
    let got = r.router.got.len();
    let nat = *r.gw().f.nat.stats();
    let tunnel = r.gw().f.tunnel.as_ref().unwrap().stats();
    let usb = r.gw().f.drv.stats();

    // A data message for the live session with a wrong tag, one with a wrong index, a replay of a real one, and
    // garbage of every message type.
    let mut forged = r.router.r.seal_data(&tunnel_ping(7));
    let n = forged.len();
    forged[n - 1] ^= 1;
    let mut wrong_index = r.router.r.seal_data(&tunnel_ping(8));
    wrong_index[4] ^= 0xff;
    let real = r.router.r.seal_data(&tunnel_ping(9));
    for d in [
        forged,
        wrong_index,
        vec![1u8; 148],
        vec![2u8; 92],
        vec![3u8; 64],
        vec![4u8; 48],
        vec![0u8; 3],
    ] {
        r.b.eth_in.push_back(Router::frame(&d));
    }
    r.run_ms(300);
    assert_eq!(
        r.b.phone.net.seen.len(),
        seen,
        "a forged packet reached the phone"
    );
    // The real one goes through once; its replay does not.
    r.b.eth_in.push_back(Router::frame(&real));
    r.run_ms(300);
    let after_real = r.b.phone.net.seen.len();
    assert_eq!(after_real, seen + 1);
    r.b.eth_in.push_back(Router::frame(&real));
    r.run_ms(300);
    assert_eq!(
        r.b.phone.net.seen.len(),
        after_real,
        "a replay reached the phone"
    );

    let g = r.gw();
    let t = g.f.tunnel.as_ref().unwrap().stats();
    assert!(g.f.tunnel.as_ref().unwrap().is_up());
    assert_eq!(t.handshakes_completed, tunnel.handshakes_completed);
    assert_eq!(t.rx_packets, tunnel.rx_packets + 1);
    assert!(
        t.auth_failures + t.malformed + t.dropped + t.replays
            > tunnel.auth_failures + tunnel.malformed
    );
    assert_eq!(g.f.nat.stats().flows_active, nat.flows_active + 1);
    assert_eq!(g.f.drv.stats().attaches, usb.attaches);
    // Nothing went back to the router but the one real reply.
    r.run_ms(300);
    assert_eq!(r.router.got.len(), got + 1);

    // The same datagram from any other address never reaches the tunnel at all.
    let filtered = r.gw().stack.stats().filtered;
    let other = common::ipsim::ipv4(
        ADM,
        US,
        17,
        0,
        &udp(common::ipsim::EP_PORT, common::ipsim::WG_PORT, &real),
    );
    r.b.eth_in.push_back(other);
    r.run_ms(100);
    assert_eq!(r.gw().stack.stats().filtered, filtered + 1);
    assert_eq!(
        r.gw().f.tunnel.as_ref().unwrap().stats().rx_packets,
        t.rx_packets
    );
}

fn image(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + 3) as u8).collect()
}

/// The ota_* actions of the run, in order.
fn ota_acts(r: &Rig) -> Vec<Act> {
    r.b.acts
        .iter()
        .filter(|a| {
            matches!(
                a,
                Act::OtaBegin(_) | Act::OtaEnd | Act::OtaSetBoot | Act::Restart | Act::OtaAbort
            )
        })
        .cloned()
        .collect()
}

#[test]
fn update_accepted_restarts_after_the_reply() {
    let mut r = running();
    let rep = r.post_update(UPDATE_GOOD);
    assert_eq!(rep.status(), "HTTP/1.0 200 OK", "{:#?}", r.b.log);
    assert_eq!(r.b.ota.written, UPDATE_GOOD);
    assert_eq!(
        ota_acts(&r),
        vec![
            Act::OtaBegin(UPDATE_GOOD.len() as u32),
            Act::OtaEnd,
            Act::OtaSetBoot,
            Act::Restart
        ]
    );
    assert!(r.b.logged("update: receiving 69632 bytes into ota_1"));
    assert!(r.b.logged("update: version 29 accepted, restarting"));
}

#[test]
fn update_older_is_refused() {
    let mut r = running();
    r.b.ota.version = "27".into();
    let rep = r.post_update(UPDATE_GOOD);
    assert_eq!(rep.status(), "HTTP/1.0 409 Conflict");
    assert_eq!(r.b.count(&Act::OtaSetBoot), 0);
    assert_eq!(r.b.count(&Act::Restart), 0);
    assert!(r.b.logged("refused, version 27 is older than 28"));
}

#[test]
fn update_same_version_is_accepted() {
    let mut r = running();
    r.b.ota.version = "28".into();
    let rep = r.post_update(UPDATE_GOOD);
    assert_eq!(rep.status(), "HTTP/1.0 200 OK");
}

#[test]
fn update_refused_by_the_second_check_is_refused() {
    let mut r = running();
    r.b.ota.end = Some(0x1503);
    let rep = r.post_update(UPDATE_GOOD);
    assert_eq!(rep.status(), "HTTP/1.0 403 Forbidden");
    assert_eq!(r.b.count(&Act::OtaSetBoot), 0);
    assert_eq!(r.b.count(&Act::Restart), 0);
    assert!(r.b.logged("image check failed (0x1503)"));
}

// A refusal by our own check: 403, the slot is abandoned, and ESP-IDF's check never sees the image.
fn assert_refused_before_esp_idf(r: &Rig, rep: &Reply) {
    assert_eq!(rep.status(), "HTTP/1.0 403 Forbidden", "{:#?}", r.b.log);
    assert_eq!(r.b.count(&Act::OtaEnd), 0);
    assert_eq!(r.b.count(&Act::OtaAbort), 1);
    assert_eq!(r.b.count(&Act::OtaSetBoot), 0);
    assert_eq!(r.b.count(&Act::Restart), 0);
    assert!(r.b.logged("signature check failed"));
}

#[test]
fn update_with_one_flipped_bit_is_refused() {
    for at in [0, 40_000, UPDATE_GOOD.len() - 4096 - 1] {
        let mut r = running();
        let mut body = UPDATE_GOOD.to_vec();
        body[at] ^= 0x10;
        let rep = r.post_update(&body);
        assert_refused_before_esp_idf(&r, &rep);
        assert!(r.b.logged("DigestMismatch"));
    }
}

#[test]
fn update_signed_by_another_key_is_refused() {
    let mut r = running();
    let rep = r.post_update(UPDATE_OTHER_KEY);
    assert_refused_before_esp_idf(&r, &rep);
    assert!(r.b.logged("UntrustedKey"));
}

#[test]
fn unsigned_update_of_the_right_length_is_refused() {
    let mut r = running();
    let rep = r.post_update(&image(UPDATE_GOOD.len()));
    assert_refused_before_esp_idf(&r, &rep);
    assert!(r.b.logged("NoSignatureBlock"));
}

#[test]
fn update_without_a_trusted_key_is_refused_before_anything_is_written() {
    let mut r = running();
    r.b.ota.trusted = None;
    let rep = r.post_update(UPDATE_GOOD);
    assert_ne!(rep.status(), "HTTP/1.0 200 OK");
    assert!(ota_acts(&r).is_empty(), "{:?}", ota_acts(&r));
    assert!(r.b.ota.written.is_empty());
    assert!(r.b.logged("the key that signed this image cannot be read"));
}

#[test]
fn update_cut_short_is_aborted() {
    let mut r = running();
    let body = UPDATE_GOOD;
    let mut req = format!(
        "POST /update HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
        body.len() + 10
    )
    .into_bytes();
    req.extend_from_slice(body);
    let rep = r.exchange(1, &req, 40_000);
    assert_eq!(rep.status(), "HTTP/1.0 400 Bad Request");
    assert_eq!(r.b.count(&Act::OtaAbort), 1);
    assert_eq!(r.b.count(&Act::OtaEnd), 0);
    assert_eq!(r.b.count(&Act::OtaSetBoot), 0);
    // The next upload starts clean.
    let rep = r.post_update(UPDATE_GOOD);
    assert_eq!(rep.status(), "HTTP/1.0 200 OK");
}

#[test]
fn update_only_from_admin() {
    let mut r = running();
    let mut req = b"POST /update HTTP/1.1\r\nContent-Length: 65536\r\n\r\n".to_vec();
    req.extend_from_slice(&image(65_536));
    let rep = r.exchange(0, &req, 20_000);
    assert_eq!(rep.status(), "HTTP/1.0 404 Not Found");
    assert!(!r.b.acts.iter().any(|a| matches!(a, Act::OtaBegin(_))));
}

#[test]
#[cfg(feature = "prof")]
fn profiling_image_cannot_be_confirmed_by_reading_version() {
    let mut b = Board::provisioned();
    b.ota.on_trial = true;
    let mut r = Rig::boot(b);
    let v = r.get(1, "/version");
    assert!(String::from_utf8_lossy(v.body()).contains("state on trial"));
    r.run_ms(1500);
    assert_eq!(r.b.count(&Act::MarkValid), 0);
    r.b.wait_scale = 25;
    r.run_ms(80_000);
    assert_eq!(r.b.count(&Act::Rollback), 1);
    assert_eq!(r.b.count(&Act::MarkValid), 0);
}

#[test]
fn trial_is_confirmed_by_the_admin_reading_the_version() {
    let mut b = Board::provisioned();
    b.ota.on_trial = true;
    let mut r = Rig::boot(b);
    r.run_ms(2000);
    let m = r.get(0, "/metrics");
    assert!(String::from_utf8_lossy(m.body()).contains("lte_gw_ota_trial 1\n"));
    r.get(1, "/metrics");
    r.get(1, "/log");
    r.run_ms(1500);
    assert_eq!(r.b.count(&Act::MarkValid), 0);
    let v = r.get(1, "/version");
    assert_eq!(
        String::from_utf8_lossy(v.body()),
        "version 28 slot ota_0 state on trial\n"
    );
    r.run_ms(1500);
    assert_eq!(r.b.count(&Act::MarkValid), 1);
    assert!(r.b.logged("update confirmed by the admin host"));
    let m = r.get(0, "/metrics");
    assert!(String::from_utf8_lossy(m.body()).contains("lte_gw_ota_trial 0\n"));
    let v = r.get(1, "/version");
    assert_eq!(
        String::from_utf8_lossy(v.body()),
        "version 28 slot ota_0 state confirmed\n"
    );
    r.b.wait_scale = 50;
    r.run_ms(400_000);
    assert_eq!(r.b.count(&Act::Rollback), 0);
}

#[test]
fn trial_without_a_confirmation_rolls_back_after_300_s() {
    let mut b = Board::provisioned();
    b.ota.on_trial = true;
    let mut r = Rig::boot(b);
    r.get(0, "/metrics");
    r.b.wait_scale = 25;
    r.run_ms(295_000);
    assert_eq!(r.b.count(&Act::Rollback), 0);
    r.run_ms(10_000);
    assert_eq!(r.b.count(&Act::Rollback), 1);
    assert_eq!(r.b.count(&Act::MarkValid), 0);
    assert!(r.b.logged("update not confirmed in 300 s"));
}

#[test]
fn confirmed_image_is_left_alone() {
    let mut r = running();
    r.get(0, "/metrics");
    r.b.wait_scale = 50;
    r.run_ms(400_000);
    assert_eq!(r.b.count(&Act::MarkValid), 0);
    assert_eq!(r.b.count(&Act::Rollback), 0);
}

#[test]
fn log_page_carries_the_previous_boot() {
    let mut b = Board::provisioned();
    b.prev_log = b"I (5) main: the boot before\nE (9) rust: panicked".to_vec();
    b.idf_log.extend(b"I (2) esp_eth: from ESP-IDF\n");
    let mut r = Rig::boot(b);
    r.run_ms(100);
    let l = r.get(1, "/log");
    let body = String::from_utf8_lossy(l.body()).into_owned();
    assert!(
        body.starts_with("--- previous boot ---\nI (5) main: the boot before\nE (9) rust: panicked\n--- this boot ---\n"),
        "{body}"
    );
    assert!(body.contains("main: version 28, Rust gateway"));
    assert!(body.contains("I (2) esp_eth: from ESP-IDF\n"));
    // The metrics host may not read it.
    assert_eq!(r.get(0, "/log").status(), "HTTP/1.0 404 Not Found");
}

#[test]
fn console_status_and_show_while_running() {
    let mut r = running();
    r.bring_up();
    r.type_line("status");
    assert!(
        r.b.logged("eth up, usb up, tether bound (192.168.77.61), tunnel up"),
        "{:#?}",
        r.b.log
    );
    r.type_line("show");
    let out = String::from_utf8_lossy(&r.b.console_out).into_owned();
    assert!(out.contains("eth_ip=198.18.0.2\n"));
    assert!(out.contains("\ncomplete\n"));
    // The private key never appears, only the public one.
    let b64 = |k: &[u8]| ltegw_app::base64::encode32(k.try_into().unwrap());
    assert!(!out.contains(std::str::from_utf8(&b64(&OUR_KEY)).unwrap()));
    assert!(out.contains(std::str::from_utf8(&b64(&common::wg::pubkey(&OUR_KEY))).unwrap()));
    for l in &r.b.log {
        assert!(!l.contains(std::str::from_utf8(&b64(&OUR_KEY)).unwrap()));
    }
}

#[test]
fn phone_unplugged_and_back() {
    let mut r = running();
    r.bring_up();
    r.b.phone.plugged = false;
    r.b.sim.off_pending = true;
    r.b.sim.power = false;
    r.run_ms(200);
    assert!(r.b.logged("phone link down"));
    assert!(r.b.logged("tether lease lost"));
    r.b.sim.power = true;
    r.b.phone.plugged = true;
    let leases = r.b.phone.net.leases;
    assert!(r.until(10_000, |r| r.b.phone.net.leases > leases));
    assert_eq!(r.gw().f.drv.stats().attaches, 2);
}

#[test]
fn ntp_answer_sets_the_wall_clock() {
    let mut b = Board::provisioned();
    let ntp = common::ipsim::NTP;
    b.store.insert(
        ("ltegw".into(), "ntp_ip".into()),
        u32::from_be_bytes(ntp).to_le_bytes().to_vec(),
    );
    let mut r = Rig::boot(b);
    // The request goes out after 2 s to the NTP host, which the hub does not answer; we answer it by hand.
    let mut req = None;
    let mut seen = 0;
    for _ in 0..5000 {
        r.step();
        let sent: Vec<_> = r.b.eth_sent[seen..].to_vec();
        seen = r.b.eth_sent.len();
        for f in sent {
            if f.len() > 42 && f[12..14] == [8, 0] && f[23] == 17 && f[30..34] == ntp {
                req = Some(f);
            } else if f[12..14] == [8, 6] && f[38..42] == ntp {
                // Answer ARP for the NTP host so the request can leave.
                let mut a = vec![0, 1, 8, 0, 6, 4, 0, 2];
                a.extend_from_slice(&common::ipsim::peer_mac(ntp));
                a.extend_from_slice(&ntp);
                a.extend_from_slice(&f[22..28]);
                a.extend_from_slice(&f[28..32]);
                let mac = common::ipsim::peer_mac(ntp);
                r.b.eth_in
                    .push_back(common::ipsim::eth(mac, common::ipsim::OUR_MAC, 0x0806, &a));
            }
        }
        if req.is_some() {
            break;
        }
    }
    let req = req.expect("no NTP request");
    let q = &req[42..];
    assert_eq!(q[0], 0x23);
    let mut ans = vec![0u8; 48];
    ans[0] = 0x24;
    ans[1] = 2;
    ans[24..32].copy_from_slice(&q[40..48]);
    ans[40..44].copy_from_slice(&((1_800_000_000u64 + 2_208_988_800) as u32).to_be_bytes());
    let mut forged = ans.clone();
    forged[24] ^= 1;
    r.b.eth_in
        .push_back(common::ipsim::ipv4(ntp, US, 17, 0, &udp(123, 123, &forged)));
    r.run_ms(100);
    assert!(!r.b.logged("time from ntp_ip"));
    r.b.eth_in
        .push_back(common::ipsim::ipv4(ntp, US, 17, 0, &udp(123, 123, &ans)));
    r.run_ms(1500);
    assert!(r.b.logged("time from ntp_ip: 1800000000"));
    let m = r.get(0, "/metrics");
    let body = String::from_utf8_lossy(m.body()).into_owned();
    assert!(body.contains("lte_gw_collected_seconds 18000000"), "{body}");
    let _ = (EP, MET, ADM);
}

fn stored_probe_s(b: &mut Board) -> Option<u16> {
    use ltegw_app::settings::{Ns, Store};
    b.get_u16(Ns::Settings, "probe_s")
}

#[test]
fn settings_change_runs_on_trial_and_is_stored_on_confirmation() {
    let mut b = Board::provisioned();
    b.ota.on_trial = true;
    b.settings_override = "# move\nprobe_s=77\n".into();
    let before = stored_probe_s(&mut b);
    let mut r = Rig::boot(b);
    r.run_ms(2000);
    assert!(r.b.logged("settings change on trial: probe_s=77"));
    r.get(0, "/metrics");
    r.run_ms(1500);
    assert_eq!(stored_probe_s(&mut r.b), before);
    assert_eq!(r.b.count(&Act::MarkValid), 0);
    r.get(1, "/version");
    r.run_ms(1500);
    assert_eq!(stored_probe_s(&mut r.b), Some(77));
    assert!(r.b.logged("settings change stored"));
    assert_eq!(r.b.count(&Act::MarkValid), 1);
    assert_eq!(r.b.count(&Act::Rollback), 0);
}

#[test]
fn settings_change_not_confirmed_leaves_storage_alone() {
    let mut b = Board::provisioned();
    b.ota.on_trial = true;
    b.settings_override = "probe_s=77\n".into();
    let before = stored_probe_s(&mut b);
    let mut r = Rig::boot(b);
    r.b.wait_scale = 25;
    r.run_ms(305_000);
    assert_eq!(r.b.count(&Act::Rollback), 1);
    assert_eq!(stored_probe_s(&mut r.b), before);
}

#[test]
fn settings_change_is_ignored_off_trial_or_when_bad() {
    for (trial, text, line) in [
        (false, "probe_s=77\n", "ignored: the image is not on trial"),
        (true, "probe_s=77\nnosuchkey=1\n", "is not usable, ignored"),
        (true, "probe_s=abc\n", "is not usable, ignored"),
    ] {
        let mut b = Board::provisioned();
        b.ota.on_trial = trial;
        b.settings_override = text.into();
        let before = stored_probe_s(&mut b);
        let mut r = Rig::boot(b);
        r.run_ms(2000);
        assert!(r.b.logged(line), "{text:?}");
        r.get(1, "/version");
        r.run_ms(1500);
        assert_eq!(stored_probe_s(&mut r.b), before, "{text:?}");
    }
}

#[test]
fn signature_self_test_passes_on_the_running_image() {
    let r = running();
    assert!(
        r.b.logged("signature self-test passed on the running image (69632 bytes)"),
        "{:#?}",
        r.b.log
    );
}

#[test]
fn a_failed_signature_self_test_leaves_updates_to_the_second_check() {
    for spoil in [0usize, 1] {
        let mut b = Board::provisioned();
        if spoil == 0 {
            b.ota.running[100] ^= 1;
        } else {
            b.ota.trusted = None;
        }
        let mut r = Rig::boot(b);
        r.run_ms(2000);
        assert!(r.b.logged("signature self-test"), "{:#?}", r.b.log);
        assert!(!r.b.logged("signature self-test passed"));
        r.b.ota.trusted = Some(UPDATE_KEY_DIGEST);
        let rep = r.post_update(UPDATE_GOOD);
        assert_eq!(rep.status(), "HTTP/1.0 200 OK", "{:#?}", r.b.log);
        assert!(r.b.logged("ESP-IDF's check alone decides"));
        assert!(ota_acts(&r).contains(&Act::OtaEnd));
    }
}

#[cfg(feature = "prof")]
#[test]
fn prof_probes_reach_the_metrics_page() {
    let mut r = running();
    r.bring_up();
    let f = r.router.send(&tunnel_ping(3));
    r.b.eth_in.push_back(f);
    assert!(r.until(1000, |r| r.router.got.len() == 1));
    let m = r.get(0, "/metrics");
    let body = String::from_utf8_lossy(m.body()).into_owned();
    for what in [
        "wait",
        "usb",
        "eth_rx",
        "input",
        "decrypt",
        "worker_wait",
        "out",
        "encrypt",
        "pkts_in",
        "pkts_out",
        "passes",
    ] {
        assert!(
            body.contains(&format!("lte_gw_prof{{what=\"{what}\"}} ")),
            "missing {what} in\n{body}"
        );
    }
    assert!(!body.contains("lte_gw_prof{what=\"pkts_in\"} 0\n"));
    assert!(!body.contains("lte_gw_prof{what=\"passes\"} 0\n"));
}
