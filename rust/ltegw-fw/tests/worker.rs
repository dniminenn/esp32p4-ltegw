//! The cipher worker on a simulated board: packets keep their order whatever core does their cipher step and however
//! the worker answers, and the gateway never waits on it for long. A worker that is given up on costs the packets it
//! held and no others.
mod common;

use common::*;
use ltegw_fw::pipe::{DEPTH, Offload, PipeStats};
use ltegw_wg::{Kind, Outcome};

const NET: [u8; 4] = [9, 9, 9, 9];

/// A UDP packet from inside the tunnel to the internet, numbered `seq` in its first four payload bytes.
fn tunnel_udp(port: u16, seq: u32, len: usize) -> Vec<u8> {
    let mut payload = seq.to_be_bytes().to_vec();
    payload.resize(len.max(4), (seq % 251) as u8);
    ip_packet(WG_PEER, NET, 17, &udp(port, 7, &payload))
}

/// The numbers of our UDP packets in a list of IPv4 packets: those to the internet, or those from it.
fn seqs(pkts: &[Vec<u8>], to_net: bool) -> Vec<u32> {
    pkts.iter()
        .filter_map(|p| {
            if p.len() < 32 || p[9] != 17 {
                return None;
            }
            let ihl = usize::from(p[0] & 15) * 4;
            let ours = if to_net {
                p[16..20] == NET
            } else {
                p[12..16] == NET
            };
            ours.then(|| u32::from_be_bytes(p[ihl + 8..ihl + 12].try_into().unwrap()))
        })
        .collect()
}

fn ours(pkts: &[Vec<u8>]) -> Vec<Vec<u8>> {
    pkts.iter()
        .filter(|p| p.len() >= 20 && (p[12..16] == NET || p[16..20] == NET))
        .cloned()
        .collect()
}

fn rig(worker: bool, offload: Offload, delays_us: &[u64]) -> Rig {
    let mut b = Board::provisioned();
    b.worker.present = worker;
    b.worker.delays_us = delays_us.to_vec();
    let mut r = Rig::boot(b);
    assert!(r.gw.is_some());
    r.gw().f.pipe.offload = offload;
    r.bring_up();
    r
}

/// Packets `from..from + n` from the router, all queued at once.
fn burst(r: &mut Rig, from: u32, n: u32, len: impl Fn(u32) -> usize) {
    for s in from..from + n {
        let f = r.router.send(&tunnel_udp(7000 + (s % 8) as u16, s, len(s)));
        r.b.eth_in.push_back(f);
    }
}

/// Waits until the phone has seen and the router has got back every packet up to `upto`, then checks both kept
/// their order.
fn delivered_in_order(r: &mut Rig, upto: u32) {
    let ok = r.until(10_000, |r| {
        seqs(&r.router.got, false).len() >= upto as usize
            && seqs(&r.b.phone.net.seen, true).len() >= upto as usize
    });
    let want: Vec<u32> = (0..upto).collect();
    assert!(
        ok,
        "phone {:?}, router {:?}, stats {:?}",
        seqs(&r.b.phone.net.seen, true),
        seqs(&r.router.got, false),
        stats(r)
    );
    assert_eq!(seqs(&r.b.phone.net.seen, true), want, "tunnel to phone");
    assert_eq!(seqs(&r.router.got, false), want, "phone to tunnel");
}

/// Lets the traffic settle and checks that what arrived kept its order. Returns how many of the packets up to `upto`
/// did not make the round trip: lost on the way to the phone, or their answers on the way back.
fn missing_but_in_order(r: &mut Rig, upto: u32) -> u32 {
    r.run_ms(300);
    let phone = seqs(&r.b.phone.net.seen, true);
    let router = seqs(&r.router.got, false);
    assert!(
        phone.is_sorted_by(|a, b| a < b),
        "tunnel to phone {phone:?}"
    );
    assert!(
        router.is_sorted_by(|a, b| a < b),
        "phone to tunnel {router:?}"
    );
    assert!(phone.iter().all(|s| *s < upto), "{phone:?}");
    assert!(router.iter().all(|s| phone.contains(s)), "{router:?}");
    upto - router.len() as u32
}

fn stats(r: &mut Rig) -> PipeStats {
    r.gw().f.pipe.stats()
}

fn metrics(r: &mut Rig) -> String {
    let m = r.get(0, "/metrics");
    String::from_utf8_lossy(m.body()).into_owned()
}

#[test]
fn same_packets_with_and_without_the_worker() {
    let mut traces = Vec::new();
    for (worker, offload, delays) in [
        (false, Offload::Auto, vec![0]),
        (true, Offload::Never, vec![0]),
        (true, Offload::Auto, vec![0]),
        (true, Offload::Always, vec![0]),
        (true, Offload::Always, vec![0, 900, 300, 2500]),
    ] {
        let mut r = rig(worker, offload, &delays);
        let mut n = 0;
        for size in [40usize, 300, 1100, 700] {
            burst(&mut r, n, 12, |s| size + (s as usize * 37) % 200);
            n += 12;
            delivered_in_order(&mut r, n);
        }
        let s = stats(&mut r);
        match (worker, offload) {
            (true, Offload::Always) => assert!(s.worker[0] >= 24 && s.worker[1] >= 24, "{s:?}"),
            (true, Offload::Auto) => assert!(s.worker[0] > 0 && s.local[0] > 0, "{s:?}"),
            _ => assert_eq!(s.worker, [0, 0]),
        }
        assert_eq!((s.timeouts, s.bad, s.late, s.full), (0, 0, 0, 0), "{s:?}");
        traces.push((ours(&r.b.phone.net.seen), ours(&r.router.got)));
    }
    for t in &traces[1..] {
        assert!(*t == traces[0], "a run saw different packets");
    }
}

#[test]
fn a_lone_packet_stays_on_the_gateway_core() {
    let mut r = rig(true, Offload::Auto, &[0]);
    for s in 0..5 {
        burst(&mut r, s, 1, |_| 1200);
        delivered_in_order(&mut r, s + 1);
    }
    let s = stats(&mut r);
    assert_eq!(s.worker[0], 0, "{s:?}");
    assert!(s.local[0] >= 5);
    // Behind a burst both cores work.
    burst(&mut r, 5, 20, |_| 1200);
    delivered_in_order(&mut r, 25);
    let s = stats(&mut r);
    assert!(s.worker[0] > 0 && s.local[0] > 5, "{s:?}");
}

#[test]
fn order_kept_with_a_late_worker_out_of_step() {
    for offload in [Offload::Always, Offload::Auto] {
        let mut r = rig(true, offload, &[0, 2500, 100, 1800, 0, 0, 3500]);
        burst(&mut r, 0, 40, |s| 200 + (s as usize * 97) % 1100);
        delivered_in_order(&mut r, 40);
        burst(&mut r, 40, 40, |_| 1300);
        delivered_in_order(&mut r, 80);
        let s = stats(&mut r);
        assert!(s.worker[0] > 0, "{s:?}");
        assert_eq!((s.timeouts, s.bad), (0, 0), "{s:?}");
    }
    // Answers that come back two at a time the wrong way round give the worker up: the packets it held are lost,
    // and the order of the others still holds.
    let mut r = rig(true, Offload::Always, &[300]);
    r.b.worker.swap = true;
    burst(&mut r, 0, 30, |_| 1000);
    let missing = missing_but_in_order(&mut r, 30);
    let s = stats(&mut r);
    assert_eq!(s.bad, 1, "{s:?}");
    assert_eq!(missing, s.lost, "{s:?}");
    assert!((1..=DEPTH as u32).contains(&s.lost), "{s:?}");
}

#[test]
fn a_silent_worker_times_out_and_is_retried_later() {
    let mut r = rig(true, Offload::Always, &[200]);
    r.b.worker.silent = true;
    burst(&mut r, 0, 12, |_| 1000);
    // The packets it was given are gone; the rest went through on this core.
    let lost = DEPTH as u32;
    assert_eq!(missing_but_in_order(&mut r, 12), lost);
    let s = stats(&mut r);
    assert_eq!((s.timeouts, s.lost), (1, lost), "{s:?}");
    assert_eq!(s.worker, [0, 0]);
    assert!(r.b.logged("cipher worker did not answer in time, running single-core for 5 s"));
    let m = metrics(&mut r);
    assert!(m.contains("lte_gw_worker_in_use 0\n"), "{m}");
    assert!(m.contains("lte_gw_worker_timeouts_total 1\n"));
    assert!(m.contains(&format!("lte_gw_worker_lost_total {lost}\n")));
    // The wait was bounded: no pass of the loop took longer than a few milliseconds.
    let loop_max = r.gw().f.n.loop_max_us;
    assert!(loop_max < 10_000, "{loop_max} us");

    // Single-core during the back-off, even with the worker answering again.
    r.b.worker.silent = false;
    let jobs = r.b.worker.jobs;
    burst(&mut r, 12, 12, |_| 1000);
    assert_eq!(missing_but_in_order(&mut r, 24), lost);
    assert_eq!(r.b.worker.jobs, jobs);

    // Retried after it: the jobs it held come back late and are dropped by their sequence numbers.
    r.run_ms(5_500);
    burst(&mut r, 24, 12, |_| 1000);
    assert_eq!(missing_but_in_order(&mut r, 36), lost);
    let s = stats(&mut r);
    assert!(s.worker[0] > 0 && s.worker[1] > 0, "{s:?}");
    assert_eq!(s.late, lost, "{s:?}");
    assert_eq!((s.timeouts, s.lost), (1, lost), "{s:?}");
    assert!(r.b.logged("cipher worker answering again"));
    assert!(metrics(&mut r).contains("lte_gw_worker_in_use 1\n"));
}

#[test]
fn bad_and_unexpected_results_give_the_worker_up() {
    let unexpected = Outcome {
        seq: 0x4000_0000,
        kind: Kind::Open,
        len: None,
    }
    .header()
    .to_vec();
    for case in 0..4 {
        let mut r = rig(true, Offload::Always, &[100]);
        match case {
            0 => r.b.worker.inject.push_back(vec![0x52; 40]),
            1 => r.b.worker.inject.push_back(unexpected.clone()),
            2 => r.b.worker.corrupt = 1,
            _ => r.b.worker.lose = 1,
        }
        burst(&mut r, 0, 10, |_| 1000);
        let missing = missing_but_in_order(&mut r, 10);
        let s = stats(&mut r);
        assert_eq!(missing, s.lost, "case {case}: {s:?}");
        assert!((1..=DEPTH as u32).contains(&s.lost), "case {case}: {s:?}");
        if case < 3 {
            assert_eq!((s.bad, s.timeouts), (1, 0), "case {case}: {s:?}");
            assert!(r.b.logged("cipher worker sent a result that does not fit its job"));
        } else {
            // A lost answer is a newer one arriving first, or silence.
            assert_eq!(s.bad + s.timeouts, 1, "case {case}: {s:?}");
        }
        assert!(metrics(&mut r).contains("lte_gw_worker_in_use 0\n"));
    }
}

#[test]
fn rekey_in_the_middle_of_a_burst_with_jobs_in_flight() {
    let mut r = rig(true, Offload::Always, &[1500]);
    r.router.hold = true;
    r.b.wait_scale = 25;
    assert!(r.until(200_000, |r| r.router.handshakes >= 2), "no rekey");
    r.b.wait_scale = 1;
    let resp = r.router.held.remove(0);
    let before = r.gw().f.tunnel.as_ref().unwrap().stats();

    // Flows opened on the session about to become the previous one.
    let old = |r: &mut Rig, inner: &[u8]| {
        Router::frame(&r.router.prev.as_mut().unwrap().seal_data(inner))
    };
    for s in 0..8 {
        let f = old(&mut r, &tunnel_udp(7300 + s as u16, s, 600));
        r.b.eth_in.push_back(f);
    }
    delivered_in_order(&mut r, 8);

    // In one go: the phone's packets on those flows, old-session data with the response among it, new-session data.
    let seen: Vec<Vec<u8>> = ours(&r.b.phone.net.seen);
    for (k, ip) in seen.iter().enumerate() {
        let ihl = usize::from(ip[0] & 15) * 4;
        let nat_port = u16::from_be_bytes([ip[ihl], ip[ihl + 1]]);
        let mut payload = (8 + k as u32).to_be_bytes().to_vec();
        payload.resize(900, 7);
        let reply = ip_packet(NET, LEASE, 17, &udp(7, nat_port, &payload));
        let f = common::ipsim::eth(PHONE_MAC, r.b.phone.net.host_mac, 0x0800, &reply);
        r.b.phone.rx.push_back(common::usbsim::rndis_wrap(&[&f]));
    }
    for s in 16..24 {
        let f = old(&mut r, &tunnel_udp(7400 + s as u16, s, 1100));
        r.b.eth_in.push_back(f);
        // The response lands with jobs of both directions at the worker, and older data still behind it.
        if s == 18 {
            r.b.eth_in.push_back(resp.clone());
        }
    }
    for s in 24..32 {
        let f = r.router.send(&tunnel_udp(7500 + s as u16, s, 1100));
        r.b.eth_in.push_back(f);
    }
    let ok = r.until(10_000, |r| seqs(&r.router.got, false).len() >= 32);
    assert!(ok, "{:?} {:?}", seqs(&r.router.got, false), stats(&mut r));
    assert_eq!(
        seqs(&r.b.phone.net.seen, true),
        [(0..8).collect::<Vec<u32>>(), (16..32).collect()].concat()
    );
    assert_eq!(seqs(&r.router.got, false), (0..32).collect::<Vec<u32>>());

    let t = r.gw().f.tunnel.as_ref().unwrap().stats();
    assert_eq!(t.handshakes_completed, before.handshakes_completed + 1);
    assert_eq!((t.replaced, t.auth_failures), (0, before.auth_failures));
    let s = stats(&mut r);
    assert!(s.worker[0] > 0 && s.worker[1] > 0, "{s:?}");
    assert_eq!((s.timeouts, s.bad), (0, 0));
}

#[test]
fn update_and_trial_with_the_worker_in_use() {
    let mut b = Board::provisioned();
    b.ota.on_trial = true;
    b.worker.delays_us = vec![300, 800];
    let mut r = Rig::boot(b);
    r.gw().f.pipe.offload = Offload::Always;
    r.bring_up();

    burst(&mut r, 0, 16, |_| 1200);
    let v = r.get(1, "/version");
    assert_eq!(
        String::from_utf8_lossy(v.body()),
        "version 28 slot ota_0 state on trial\n"
    );
    r.run_ms(1500);
    assert_eq!(r.b.count(&Act::MarkValid), 1);
    delivered_in_order(&mut r, 16);

    burst(&mut r, 16, 16, |_| 1200);
    let rep = r.post_update(UPDATE_GOOD);
    assert_eq!(rep.status(), "HTTP/1.0 200 OK", "{:#?}", r.b.log);
    assert_eq!(r.b.ota.written, UPDATE_GOOD);
    assert!(r.b.logged("update: version 29 accepted, restarting"));
    delivered_in_order(&mut r, 32);
    let s = stats(&mut r);
    assert!(s.worker[0] >= 16 && s.worker[1] > 0, "{s:?}");
    assert_eq!((s.timeouts, s.bad, s.late), (0, 0, 0));
}

#[test]
fn metrics_show_the_worker() {
    let mut r = rig(true, Offload::Auto, &[0]);
    burst(&mut r, 0, 10, |_| 1200);
    delivered_in_order(&mut r, 10);
    let m = metrics(&mut r);
    for line in [
        "lte_gw_cipher_local_total{dir=\"decrypt\"} ",
        "lte_gw_cipher_worker_total{dir=\"decrypt\"} ",
        "lte_gw_cipher_local_total{dir=\"encrypt\"} ",
        "lte_gw_cipher_worker_total{dir=\"encrypt\"} ",
        "lte_gw_worker_timeouts_total 0\n",
        "lte_gw_worker_late_total 0\n",
        "lte_gw_worker_bad_total 0\n",
        "lte_gw_worker_refused_total 0\n",
        "lte_gw_worker_lost_total 0\n",
        "lte_gw_cipher_window_full_total 0\n",
        "lte_gw_wg_replaced_total 0\n",
        "lte_gw_worker_in_use 1\n",
        "lte_gw_worker_stack_free_min_bytes 4000\n",
    ] {
        assert!(m.contains(line), "missing {line:?} in\n{m}");
    }
    assert_eq!(m.contains("lte_gw_prof{"), cfg!(feature = "prof"));
    let s = stats(&mut r);
    let worker_line = format!(
        "lte_gw_cipher_worker_total{{dir=\"decrypt\"}} {}\n",
        s.worker[0]
    );
    assert!(s.worker[0] > 0 && m.contains(&worker_line), "{m}");
    // No key is in a slot of the encrypting direction: a job is written only into the worker's ring.
    let jobs = r.b.worker.seen.clone();
    for job in &jobs {
        let key = &job[24..56];
        for slot in r.gw().f.pipe.enc_buf.iter() {
            assert!(
                !slot.windows(32).any(|w| w == key),
                "a key stayed in a slot"
            );
        }
    }
}

#[test]
fn without_a_worker_the_gateway_runs_single_core() {
    let mut r = rig(false, Offload::Always, &[0]);
    assert!(r.b.logged("cipher worker did not start, running single-core"));
    burst(&mut r, 0, 20, |_| 1300);
    delivered_in_order(&mut r, 20);
    let s = stats(&mut r);
    assert_eq!(s.worker, [0, 0]);
    assert!(metrics(&mut r).contains("lte_gw_worker_in_use 0\n"));
}
