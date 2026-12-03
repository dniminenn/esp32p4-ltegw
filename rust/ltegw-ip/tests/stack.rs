//! The stack against smoltcp peers on an in-memory segment with a fake clock.

mod common;

use common::*;
use ltegw_ip::{Config, ConfigError, Stack, Storage, UpdateError};
use smoltcp::socket::tcp;
use smoltcp::wire::{IpAddress, IpEndpoint};

fn rnd(len: usize, mut x: u64) -> Vec<u8> {
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

struct Lan {
    n: Net,
    met: usize,
    adm: usize,
    ep: usize,
    bad: usize,
}

fn lan(vlan: Option<u16>) -> Lan {
    let mut n = Net::new(config(vlan));
    let met = n.add_peer(MET);
    let adm = n.add_peer(ADM);
    let ep = n.add_peer(EP);
    let bad = n.add_peer(BAD);
    Lan {
        n,
        met,
        adm,
        ep,
        bad,
    }
}

fn no_resets(n: &Net) {
    assert_eq!(n.stack.stats().tcp_rst_sent, 0);
}

#[test]
fn config_checks() {
    let bad = |f: fn(&mut Config), e| {
        let mut c = config(None);
        f(&mut c);
        let st: &'static mut Storage<'static> = Box::leak(Box::new(Storage::new()));
        assert_eq!(Stack::new(c, 1, st).err(), Some(e));
    };
    bad(|c| c.mac[0] = 1, ConfigError::Mac);
    bad(|c| c.mac = [0; 6], ConfigError::Mac);
    bad(|c| c.ip = [0; 4], ConfigError::Address);
    bad(|c| c.ip = [224, 0, 0, 1], ConfigError::Address);
    bad(|c| c.wg_endpoint.0 = [0; 4], ConfigError::Address);
    bad(|c| c.prefix = 33, ConfigError::Prefix);
    bad(|c| c.vlan = Some(0), ConfigError::Vlan);
    bad(|c| c.vlan = Some(4095), ConfigError::Vlan);
    bad(|c| c.wg_port = 0, ConfigError::Port);
    bad(|c| c.wg_port = 123, ConfigError::Port);
    bad(|c| c.wg_endpoint.1 = 0, ConfigError::Port);
}

#[test]
fn arp_and_ping() {
    let mut n = Net::new(config(None));
    n.inject(&arp_request(BAD, US));
    assert_eq!(
        n.take_out()
            .iter()
            .map(|f| parse_out(f))
            .collect::<Vec<_>>(),
        [Out::Arp { op: 2, target: BAD }]
    );
    n.inject(&arp_request(BAD, [198, 18, 0, 3]));
    assert!(n.take_out().is_empty());
    n.inject(&ipv4(BAD, US, 1, 0, &echo(7, 1, &[0x55; 1472])));
    let out = n.take_out();
    assert_eq!(out.len(), 1);
    assert_eq!(parse_out(&out[0]), Out::Icmp { ty: 0, dst: BAD });
    assert_eq!(out[0].len(), 1514);
    assert_eq!(&out[0][14 + 28..], &[0x55; 1472][..]);
    let s = n.stack.stats();
    assert_eq!((s.accept_arp, s.accept_echo, s.filtered), (2, 1, 0));
}

#[test]
fn gateway_resolved_for_offlink_peer() {
    let mut l = lan(None);
    let gw = l.n.add_peer(GW);
    // A ping from beyond the gateway arrives with the gateway's MAC; the reply goes back through it.
    let mut f = ipv4([203, 0, 113, 9], US, 1, 0, &echo(1, 1, b"x"));
    f[6..12].copy_from_slice(&peer_mac(GW));
    l.n.inject(&f);
    let out = l.n.take_out();
    assert_eq!(parse_out(&out[0]), Out::Arp { op: 1, target: GW });
    // The gateway peer answers; the queued reply leaves on a later poll.
    for f in out {
        l.n.peers[gw].dev.rx.push_back(f);
    }
    l.n.peers[gw].poll(l.n.now);
    let answer: Vec<_> = l.n.peers[gw].dev.tx.drain(..).collect();
    for f in answer {
        l.n.inject(&f);
    }
    l.n.inject(&f);
    let out = l.n.take_out();
    assert!(out.iter().any(|f| parse_out(f)
        == Out::Icmp {
            ty: 0,
            dst: [203, 0, 113, 9]
        }
        && f[..6] == peer_mac(GW)));
}

#[test]
fn ping_rate_limit() {
    let mut n = Net::new(config(None));
    n.inject(&arp_request(BAD, US));
    n.take_out();
    for i in 0..100 {
        n.inject(&ipv4(BAD, US, 1, 0, &echo(1, i, b"x")));
    }
    assert_eq!(n.take_out().len(), 20);
    n.now += 500;
    for i in 0..100 {
        n.inject(&ipv4(BAD, US, 1, 0, &echo(1, i, b"x")));
    }
    assert_eq!(n.take_out().len(), 10);
    let s = n.stack.stats();
    assert_eq!((s.accept_echo, s.echo_rate_limited), (30, 170));
}

#[test]
fn vlan_mode() {
    let mut n = Net::new(config(Some(100)));
    // Tagged with our VID: answered, and the answer is tagged (take_out checks).
    n.inject(&arp_request(BAD, US));
    assert_eq!(n.take_out().len(), 1);
    n.inject(&ipv4(BAD, US, 1, 0, &echo(1, 1, b"x")));
    assert_eq!(parse_out(&n.take_out()[0]), Out::Icmp { ty: 0, dst: BAD });
    // Untagged, another VID, priority-tagged: nothing.
    let mut f = arp_request(BAD, US);
    n.inject_raw(&mut f);
    let mut f = tag(&ipv4(BAD, US, 1, 0, &echo(1, 2, b"x")), 73);
    n.inject_raw(&mut f);
    let mut f = tag(&ipv4(BAD, US, 1, 0, &echo(1, 3, b"x")), 0);
    n.inject_raw(&mut f);
    assert!(n.host.out.is_empty());
    assert_eq!(n.stack.stats().vlan_dropped, 3);
    // The same VID with priority bits set is ours.
    let mut f = tag(&ipv4(BAD, US, 1, 0, &echo(1, 4, b"x")), 0xa000 | 100);
    n.inject_raw(&mut f);
    assert_eq!(n.take_out().len(), 1);
    // A full-size tagged frame is accepted and its full-size reply is tagged.
    n.inject(&ipv4(BAD, US, 1, 0, &echo(1, 5, &[1; 1472])));
    assert_eq!(n.host.out.front().map(|f| f.len()), Some(1518));
    assert_eq!(n.take_out()[0].len(), 1514);
}

#[test]
fn untagged_mode_drops_tagged() {
    let mut n = Net::new(config(None));
    let mut f = tag(&arp_request(BAD, US), 100);
    n.inject_raw(&mut f);
    let mut f = tag(&arp_request(BAD, US), 0);
    n.inject_raw(&mut f);
    assert!(n.host.out.is_empty());
    assert_eq!(n.stack.stats().vlan_dropped, 2);
    // Oversize untagged frame.
    n.inject(&ipv4(EP, US, 17, 0, &udp(EP_PORT, WG_PORT, &[0; 1473])));
    assert_eq!(n.stack.stats().rx_malformed, 1);
    assert!(n.host.udp.is_empty());
}

#[test]
fn filter_is_silent() {
    let mut n = Net::new(config(None));
    for p in [EP, BAD, ADM, MET, NTP] {
        n.inject(&arp_request(p, US));
    }
    n.take_out();
    let frames = [
        ipv4(EP, US, 17, 0, &udp(EP_PORT, 9999, b"x")),
        ipv4(EP, US, 17, 0, &udp(EP_PORT + 1, WG_PORT, b"x")),
        ipv4(BAD, US, 17, 0, &udp(EP_PORT, WG_PORT, b"x")),
        ipv4(ADM, US, 17, 0, &udp(EP_PORT, WG_PORT, b"x")),
        ipv4(NTP, US, 17, 0, &udp(123, 5000, b"x")),
        ipv4(NTP, US, 17, 0, &udp(124, 123, b"x")),
        ipv4(BAD, US, 17, 0, &udp(123, 123, b"x")),
        ipv4(EP, US, 17, 0x2000, &udp(EP_PORT, WG_PORT, b"x")),
        ipv4(EP, US, 17, 0x0008, b"tail of a fragment"),
        ipv4(EP, [198, 18, 0, 3], 17, 0, &udp(EP_PORT, WG_PORT, b"x")),
        ipv4(EP, [198, 18, 0, 255], 17, 0, &udp(EP_PORT, WG_PORT, b"x")),
        ipv4(ADM, US, 6, 0, &tcp_seg(40000, 22, 1, 0, 0x02, b"")),
        ipv4(ADM, US, 6, 0, &tcp_seg(40000, 80, 1, 0, 0x02, b"")),
        ipv4(BAD, US, 6, 0, &tcp_seg(40000, 9105, 1, 0, 0x02, b"")),
        // Not a SYN and no connection: smoltcp would answer with a reset.
        ipv4(ADM, US, 6, 0, &tcp_seg(40000, 9105, 1, 1, 0x10, b"")),
        ipv4(
            ADM,
            US,
            6,
            0,
            &tcp_seg(40000, 9105, 1, 1, 0x18, b"GET / HTTP/1.0\r\n\r\n"),
        ),
        ipv4(ADM, US, 6, 0, &tcp_seg(40000, 9105, 1, 0, 0x03, b"")),
        ipv4(ADM, US, 6, 0, &tcp_seg(40000, 9105, 1, 0, 0x06, b"")),
        ipv4(ADM, US, 6, 0, &tcp_seg(40000, 9105, 1, 0, 0x12, b"")),
        ipv4(BAD, US, 1, 0, &[13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        ipv4(BAD, US, 1, 0, &[3, 3, 0, 0, 0, 0, 0, 0]),
        ipv4(BAD, US, 1, 0x2000, &echo(1, 1, b"x")),
        ipv4(BAD, US, 47, 0, &[0; 8]),
        eth(peer_mac(BAD), OUR_MAC, 0x86dd, &[0x60; 60]),
    ];
    for f in &frames {
        n.inject(f);
        assert!(n.host.out.is_empty(), "answered {f:02x?}");
    }
    n.now += 10_000;
    n.settle();
    assert!(n.host.out.is_empty());
    let s = n.stack.stats();
    assert_eq!(s.filtered + s.not_ipv4, frames.len() as u64);
    assert_eq!(s.not_ipv4, 1);
    assert_eq!(s.tcp_rst_sent, 0);
    assert!(n.host.udp.is_empty() && n.host.ntp.is_empty());
}

#[test]
fn tunnel_udp() {
    let mut l = lan(None);
    let h = l.n.peers[l.ep].udp(EP_PORT);
    let to = IpEndpoint::new(IpAddress::Ipv4(US.into()), WG_PORT);
    let sizes = [0usize, 1, 100, 1000, 1472];
    for (i, &len) in sizes.iter().enumerate() {
        let p = rnd(len, i as u64 + 1);
        l.n.peers[l.ep].udp_sock(h).send_slice(&p, to).unwrap();
        l.n.settle();
        assert_eq!(l.n.host.udp.last(), Some(&p));
    }
    assert_eq!(l.n.host.udp.len(), sizes.len());
    // From another port of the same host, and from another host: dropped without a word.
    let other = l.n.peers[l.ep].udp(EP_PORT + 1);
    l.n.peers[l.ep]
        .udp_sock(other)
        .send_slice(b"x", to)
        .unwrap();
    let h_bad = l.n.peers[l.bad].udp(EP_PORT);
    l.n.peers[l.bad]
        .udp_sock(h_bad)
        .send_slice(b"x", to)
        .unwrap();
    l.n.settle();
    assert_eq!(l.n.host.udp.len(), sizes.len());
    // And out: every size arrives intact at the endpoint's socket.
    for &len in &sizes {
        let p = rnd(len, 99 + len as u64);
        assert!(l.n.stack.udp_send(&p));
        l.n.settle();
        let (got, meta) = l.n.peers[l.ep].udp_sock(h).recv().unwrap();
        assert_eq!(got, &p[..]);
        assert_eq!(meta.endpoint, to);
    }
    assert!(!l.n.stack.udp_send(&[0; 1473]));
    // A burst queues up to the buffer and then refuses.
    let sent = (0..20)
        .take_while(|_| l.n.stack.udp_send(&[7; 1472]))
        .count();
    assert!((3..=8).contains(&sent), "{sent}");
    l.n.settle();
    let mut got = 0;
    while l.n.peers[l.ep].udp_sock(h).recv().is_ok() {
        got += 1;
    }
    assert_eq!(got, sent);
    let s = l.n.stack.stats();
    assert_eq!(s.udp_in, sizes.len() as u64);
    no_resets(&l.n);
}

#[test]
fn ntp_hook() {
    let mut n = Net::new(config(None));
    let ntp = n.add_peer(NTP);
    let h = n.peers[ntp].udp(123);
    assert!(n.stack.ntp_send(&[0x23; 48]));
    n.settle();
    let (got, _) = n.peers[ntp].udp_sock(h).recv().unwrap();
    assert_eq!(got, &[0x23; 48]);
    n.peers[ntp]
        .udp_sock(h)
        .send_slice(
            &[0x24; 48],
            IpEndpoint::new(IpAddress::Ipv4(US.into()), 123),
        )
        .unwrap();
    n.settle();
    assert_eq!(n.host.ntp, [vec![0x24; 48]]);
    let mut c = config(None);
    c.ntp_ip = None;
    let mut n = Net::new(c);
    assert!(!n.stack.ntp_send(&[0; 48]));
    n.inject(&ipv4(NTP, US, 17, 0, &udp(123, 123, &[0; 48])));
    assert!(n.host.out.is_empty() && n.host.ntp.is_empty());
}

#[test]
fn metrics_from_both_readers() {
    let mut l = lan(None);
    for p in [l.met, l.adm] {
        let r = get(&mut l.n, p, "/metrics");
        assert!(r.closed);
        assert_eq!(&r.data[..PAGE_HDR.len()], PAGE_HDR);
        assert_eq!(r.body(), &l.n.host.metrics[..]);
    }
    assert_eq!(l.n.host.count(&Event::Served), 2);
    assert_eq!(l.n.stack.stats().http.metrics, 2);
    no_resets(&l.n);
}

#[test]
fn metrics_truncated_to_8k() {
    let mut l = lan(None);
    l.n.host.metrics = pattern(b"m", 9000);
    let r = get(&mut l.n, l.met, "/metrics");
    assert_eq!(r.body(), &l.n.host.metrics[..8192]);
}

#[test]
fn admin_pages() {
    let mut l = lan(None);
    let r = get(&mut l.n, l.adm, "/log");
    assert_eq!(r.data.len(), PAGE_HDR.len() + 16384);
    assert_eq!(r.body(), &l.n.host.log[..]);
    let r = get(&mut l.n, l.adm, "/version");
    assert_eq!(
        r.data,
        text_reply("200 OK", "version 7 slot ota_1 state on trial")
    );
    assert_eq!(l.n.host.count(&Event::Served), 2);
    let s = l.n.stack.stats().http;
    assert_eq!((s.log, s.version), (1, 1));
    no_resets(&l.n);
}

#[test]
fn not_found() {
    let mut l = lan(None);
    let nf = text_reply("404 Not Found", "no");
    for path in ["/log", "/version"] {
        assert_eq!(get(&mut l.n, l.met, path).data, nf);
    }
    let r = post(&mut l.n, l.met, &rnd(70_000, 3));
    assert_eq!(r.data, nf);
    for path in ["/", "/metrics/", "/metrics?x=1", "/../metrics", "/update"] {
        assert_eq!(get(&mut l.n, l.adm, path).data, nf);
    }
    let (_, r) = exchange(&mut l.n, l.adm, b"POST /metrics HTTP/1.0\r\n\r\n", 5000);
    assert_eq!(r.data, nf);
    let (_, r) = exchange(&mut l.n, l.adm, b"\r\n\r\n", 5000);
    assert_eq!(r.data, nf);
    assert!(l.n.host.events.is_empty(), "{:?}", l.n.host.events);
    assert_eq!(l.n.stack.stats().http.not_found, 10);
    no_resets(&l.n);
}

#[test]
fn unauthorised_gets_nothing() {
    let mut l = lan(None);
    let (h, r) = exchange(&mut l.n, l.bad, b"GET /metrics HTTP/1.0\r\n\r\n", 20_000);
    assert!(r.data.is_empty() && !r.closed);
    assert_eq!(l.n.peers[l.bad].tcp_sock(h).state(), tcp::State::SynSent);
    assert!(l.n.stack.stats().filtered >= 3);
    no_resets(&l.n);
}

#[test]
fn oversize_head_is_closed() {
    let mut l = lan(None);
    let mut req = b"GET /metrics HTTP/1.0\r\nX: ".to_vec();
    req.extend(std::iter::repeat_n(b'a', 2000));
    let (_, r) = exchange(&mut l.n, l.adm, &req, 30_000);
    assert!(r.closed && r.data.is_empty());
    assert_eq!(l.n.stack.stats().http.head_too_large, 1);
    // Exactly 1024 bytes with the blank line inside is fine.
    let mut req = b"GET /metrics HTTP/1.0\r\nX: ".to_vec();
    req.extend(std::iter::repeat_n(b'a', 1024 - req.len() - 4));
    req.extend_from_slice(b"\r\n\r\n");
    assert_eq!(req.len(), 1024);
    let (_, r) = exchange(&mut l.n, l.adm, &req, 30_000);
    assert_eq!(r.body(), &l.n.host.metrics[..]);
}

#[test]
fn head_timeout() {
    let mut l = lan(None);
    let start = l.n.now;
    let (_, r) = exchange(&mut l.n, l.met, b"GET /metrics HTTP/1.0\r\n", 20_000);
    assert!(r.closed && r.data.is_empty());
    let took = r.at - start;
    assert!((3000..3100).contains(&took), "{took}");
    assert_eq!(l.n.stack.stats().http.head_timeout, 1);
    // A slow but timely head is served.
    let h = l.n.peers[l.met].tcp();
    l.n.peers[l.met].connect(h, 33333);
    for part in [&b"GET /met"[..], b"rics HTTP/1.0\r\n", b"\r\n"] {
        l.n.advance(900);
        l.n.peers[l.met].tcp_sock(h).send_slice(part).unwrap();
    }
    let met = l.met;
    let ok = l.n.until(2000, |n| {
        n.peers[met].tcp_sock(h).state() == tcp::State::CloseWait
    });
    assert!(ok.is_some());
    let mut got = Vec::new();
    let s = l.n.peers[met].tcp_sock(h);
    while s.can_recv() {
        s.recv(|b| {
            got.extend_from_slice(b);
            (b.len(), ())
        })
        .unwrap();
    }
    assert_eq!(&got[PAGE_HDR.len()..], &l.n.host.metrics[..]);
    no_resets(&l.n);
}

#[test]
fn update_accepted_then_restart_after_close() {
    let mut l = lan(None);
    for (i, len) in [700_000usize, 65536, 2_500_000].into_iter().enumerate() {
        l.n.host.events.clear();
        let body = rnd(len, 42 + i as u64);
        let r = post(&mut l.n, l.adm, &body);
        assert!(r.closed);
        assert_eq!(r.data, text_reply("200 OK", "accepted, restarting"));
        assert!(l.n.host.sink == body, "sink differs for {len}");
        assert_eq!(l.n.host.events[0].1, Event::Begin(len as u32));
        assert_eq!(l.n.host.count(&Event::Finish), 1);
        assert_eq!(l.n.host.count(&Event::Restart), 1);
        assert_eq!(l.n.host.count(&Event::Abort), 0);
        // The client had the whole reply and the server's FIN before the restart was asked for.
        assert!(l.n.host.when(&Event::Restart).unwrap() >= r.at);
    }
    assert_eq!(l.n.stack.stats().http.update_ok, 3);
    no_resets(&l.n);
}

#[test]
fn update_restart_waits_for_close() {
    let mut l = lan(None);
    let body = rnd(70_000, 5);
    let mut req = format!(
        "POST /update HTTP/1.0\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(&body);
    let h = l.n.peers[l.adm].tcp();
    l.n.peers[l.adm].connect(h, 34567);
    let mut sent = 0;
    let mut got = Vec::new();
    // Send everything, read the reply, but do not close yet.
    for _ in 0..10_000 {
        l.n.advance(1);
        let s = l.n.peers[l.adm].tcp_sock(h);
        if sent < req.len() {
            sent += s.send_slice(&req[sent..]).unwrap();
        }
        while s.can_recv() {
            s.recv(|b| {
                got.extend_from_slice(b);
                (b.len(), ())
            })
            .unwrap();
        }
        if s.state() == tcp::State::CloseWait {
            break;
        }
    }
    assert_eq!(got, text_reply("200 OK", "accepted, restarting"));
    l.n.advance(500);
    assert_eq!(
        l.n.host.count(&Event::Restart),
        0,
        "restart before the close"
    );
    l.n.peers[l.adm].tcp_sock(h).close();
    l.n.advance(10);
    assert_eq!(l.n.host.count(&Event::Restart), 1);
    no_resets(&l.n);
}

#[test]
fn update_restart_when_client_never_closes() {
    let mut l = lan(None);
    let body = rnd(70_000, 6);
    let mut req = format!(
        "POST /update HTTP/1.0\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(&body);
    let h = l.n.peers[l.adm].tcp();
    l.n.peers[l.adm].connect(h, 34568);
    let mut sent = 0;
    while sent < req.len() {
        l.n.advance(1);
        sent += l.n.peers[l.adm]
            .tcp_sock(h)
            .send_slice(&req[sent..])
            .unwrap();
    }
    let t =
        l.n.until(30_000, |n| n.host.count(&Event::Restart) == 1)
            .unwrap();
    assert!((14_000..16_000).contains(&t), "{t}");
    assert_eq!(l.n.stack.stats().http.aborted, 1);
    // The next request is served.
    assert_eq!(
        get(&mut l.n, l.met, "/metrics").body(),
        &l.n.host.metrics[..]
    );
}

fn post_head(cl: &str) -> Vec<u8> {
    format!("POST /update HTTP/1.1\r\nHost: x\r\n{cl}\r\n\r\n").into_bytes()
}

#[test]
fn update_bad_lengths() {
    let mut l = lan(None);
    let need = text_reply(
        "400 Bad Request",
        "need Content-Length of an image that fits the slot",
    );
    let max = config(None).update_max;
    for cl in [
        "X-Nothing: 1".to_string(),
        "Content-Length: abc".into(),
        "Content-Length:".into(),
        "Content-Length: 65535".into(),
        format!("Content-Length: {}", max + 1),
        "Content-Length: 18446744073709551616".into(),
        "Content-Length: 70000\r\nContent-Length: 70000".into(),
        "Content-Length: 70000\r\nTransfer-Encoding: chunked".into(),
    ] {
        let (_, r) = exchange(&mut l.n, l.adm, &post_head(&cl), 5000);
        assert_eq!(r.data, need, "{cl}");
    }
    assert!(l.n.host.events.is_empty());
    assert_eq!(l.n.stack.stats().http.update_bad_length, 8);
    // The bounds themselves are accepted.
    for len in [65536usize, max as usize] {
        let r = post(&mut l.n, l.adm, &rnd(len, 1));
        assert_eq!(r.data, text_reply("200 OK", "accepted, restarting"));
    }
    no_resets(&l.n);
}

#[test]
fn update_sink_failures() {
    let mut l = lan(None);
    let body = rnd(100_000, 8);
    l.n.host.begin_ok = false;
    let r = post(&mut l.n, l.adm, &body);
    assert_eq!(r.data, text_reply("500 Error", "could not open the slot"));
    assert_eq!(l.n.host.count(&Event::Abort), 0);
    l.n.host.begin_ok = true;

    l.n.host.write_fail_after = Some(30_000);
    let r = post(&mut l.n, l.adm, &body);
    assert_eq!(r.data, text_reply("400 Bad Request", "transfer failed"));
    assert_eq!(l.n.host.count(&Event::Abort), 1);
    assert_eq!(l.n.host.count(&Event::Finish), 0);
    l.n.host.write_fail_after = None;

    let cases = [
        (UpdateError::Transfer, "400 Bad Request", "transfer failed"),
        (
            UpdateError::Refused,
            "403 Forbidden",
            "image refused: bad signature or not an image",
        ),
        (
            UpdateError::Older,
            "409 Conflict",
            "image is older than the running one",
        ),
        (
            UpdateError::Internal,
            "500 Error",
            "could not select the new image",
        ),
    ];
    for (e, status, text) in cases {
        l.n.host.finish = Err(e);
        let r = post(&mut l.n, l.adm, &body);
        assert_eq!(r.data, text_reply(status, text));
        assert!(l.n.host.sink == body);
    }
    assert_eq!(l.n.host.count(&Event::Restart), 0);
    let s = l.n.stack.stats().http;
    assert_eq!(
        (
            s.update_open_failed,
            s.update_failed,
            s.update_refused,
            s.update_older,
            s.update_internal
        ),
        (1, 2, 1, 1, 1)
    );
    no_resets(&l.n);
}

#[test]
fn update_body_stall() {
    let mut l = lan(None);
    let mut req = post_head("Content-Length: 70000");
    req.extend_from_slice(&[1; 1000]);
    let start = l.n.now;
    let (_, r) = exchange(&mut l.n, l.adm, &req, 60_000);
    assert_eq!(r.data, text_reply("400 Bad Request", "transfer failed"));
    let took = r.at - start;
    assert!((15_000..15_200).contains(&took), "{took}");
    assert_eq!(l.n.host.sink.len(), 1000);
    assert_eq!(l.n.host.count(&Event::Abort), 1);
    no_resets(&l.n);
}

#[test]
fn update_short_body_then_close() {
    let mut l = lan(None);
    let h = l.n.peers[l.adm].tcp();
    l.n.peers[l.adm].connect(h, 35000);
    let mut req = post_head("Content-Length: 300000");
    req.extend_from_slice(&rnd(100_000, 9));
    let mut sent = 0;
    while sent < req.len() {
        l.n.advance(1);
        sent += l.n.peers[l.adm]
            .tcp_sock(h)
            .send_slice(&req[sent..])
            .unwrap();
    }
    l.n.advance(5);
    l.n.peers[l.adm].tcp_sock(h).close();
    let t = l.n.until(1000, |n| n.host.count(&Event::Abort) == 1);
    assert!(t.is_some());
    let mut got = Vec::new();
    let adm = l.adm;
    l.n.until(1000, |n| {
        let s = n.peers[adm].tcp_sock(h);
        while s.can_recv() {
            s.recv(|b| {
                got.extend_from_slice(b);
                (b.len(), ())
            })
            .unwrap();
        }
        !s.is_open()
    });
    assert_eq!(got, text_reply("400 Bad Request", "transfer failed"));
    assert_eq!(l.n.host.sink.len(), 100_000);
    assert_eq!(
        get(&mut l.n, l.met, "/metrics").body(),
        &l.n.host.metrics[..]
    );
    no_resets(&l.n);
}

#[test]
fn update_peer_reset() {
    let mut l = lan(None);
    let h = l.n.peers[l.adm].tcp();
    l.n.peers[l.adm].connect(h, 35001);
    let mut req = post_head("Content-Length: 300000");
    req.extend_from_slice(&rnd(50_000, 10));
    let mut sent = 0;
    while sent < req.len() {
        l.n.advance(1);
        sent += l.n.peers[l.adm]
            .tcp_sock(h)
            .send_slice(&req[sent..])
            .unwrap();
    }
    l.n.advance(5);
    l.n.peers[l.adm].tcp_sock(h).abort();
    l.n.advance(5);
    assert_eq!(l.n.host.count(&Event::Abort), 1);
    assert_eq!(l.n.stack.stats().http.update_failed, 1);
    assert_eq!(
        get(&mut l.n, l.adm, "/metrics").body(),
        &l.n.host.metrics[..]
    );
    no_resets(&l.n);
}

#[test]
fn second_connection_waits() {
    let mut l = lan(None);
    // A holds the service with a head it has not finished.
    let a = l.n.peers[l.met].tcp();
    l.n.peers[l.met].connect(a, 36000);
    l.n.advance(5);
    l.n.peers[l.met]
        .tcp_sock(a)
        .send_slice(b"GET /metrics HTTP/1.0\r\n")
        .unwrap();
    l.n.advance(5);
    // B asks meanwhile; its SYNs are dropped until A is done, then it is served. A never closes, so A holds
    // the service for the head timeout and then the close timeout.
    let (_, r) = exchange(&mut l.n, l.adm, b"GET /version HTTP/1.0\r\n\r\n", 60_000);
    assert_eq!(
        r.data,
        text_reply("200 OK", "version 7 slot ota_1 state on trial")
    );
    let s = l.n.stack.stats();
    assert!(s.http_busy >= 1);
    assert_eq!(s.http.head_timeout, 1);
    // A got its connection reset once it had held the closed service for 15 s.
    assert_eq!((s.http.aborted, s.tcp_rst_sent), (1, 1));
}

#[test]
fn back_to_back_requests() {
    let mut l = lan(None);
    for i in 0..20 {
        let p = if i % 2 == 0 { l.met } else { l.adm };
        let r = get(&mut l.n, p, "/metrics");
        assert_eq!(r.body(), &l.n.host.metrics[..]);
    }
    assert_eq!(l.n.host.count(&Event::Served), 20);
    no_resets(&l.n);
}

#[test]
fn vlan_mode_http_and_udp() {
    let mut l = lan(Some(100));
    let r = get(&mut l.n, l.met, "/metrics");
    assert_eq!(r.body(), &l.n.host.metrics[..]);
    let r = post(&mut l.n, l.adm, &rnd(200_000, 11));
    assert_eq!(r.data, text_reply("200 OK", "accepted, restarting"));
    let h = l.n.peers[l.ep].udp(EP_PORT);
    l.n.peers[l.ep]
        .udp_sock(h)
        .send_slice(
            &[9; 1472],
            IpEndpoint::new(IpAddress::Ipv4(US.into()), WG_PORT),
        )
        .unwrap();
    l.n.settle();
    assert_eq!(l.n.host.udp, [vec![9; 1472]]);
    assert!(l.n.stack.udp_send(&[8; 1472]));
    l.n.settle();
    assert_eq!(l.n.peers[l.ep].udp_sock(h).recv().unwrap().0, &[8; 1472]);
    no_resets(&l.n);
}

/// A datagram to the endpoint goes straight out once one has come from it, byte for byte the frame the IP stack
/// would have sent, and stops going that way when the endpoint has been silent.
#[test]
fn tunnel_udp_direct() {
    for vlan in [None, Some(100)] {
        let mut l = lan(vlan);
        let h = l.n.peers[l.ep].udp(EP_PORT);
        let to = IpEndpoint::new(IpAddress::Ipv4(US.into()), WG_PORT);
        // Nothing has come from the endpoint yet.
        assert_eq!(l.n.stack.udp_direct(b"early", &mut |_, _| true), None);
        l.n.peers[l.ep]
            .udp_sock(h)
            .send_slice(b"hello", to)
            .unwrap();
        l.n.settle();
        assert_eq!(l.n.host.udp, [b"hello".to_vec()]);
        assert_eq!(l.n.stack.stats().udp_in, 1);
        for &len in &[0usize, 1, 100, 1472] {
            let p = rnd(len, 7 + len as u64);
            // The IP stack's frame for this payload.
            l.n.host.keep_all = true;
            l.n.host.all_out.clear();
            assert!(l.n.stack.udp_send(&p));
            l.n.settle();
            let slow = l.n.host.all_out.last().cloned().unwrap();
            assert_eq!(l.n.peers[l.ep].udp_sock(h).recv().unwrap().0, &p[..]);
            // And the direct one.
            let mut out = Vec::new();
            let sent = l.n.stack.udp_direct(&p, &mut |head, body| {
                assert_eq!(body.as_ptr(), p.as_ptr());
                out.push([head, body].concat());
                true
            });
            assert_eq!(sent, Some(true));
            assert_eq!(out, [slow]);
            l.n.host.out.extend(out);
            l.n.settle();
            let (got, meta) = l.n.peers[l.ep].udp_sock(h).recv().unwrap();
            assert_eq!(got, &p[..]);
            assert_eq!(meta.endpoint, to);
        }
        assert_eq!(l.n.stack.udp_direct(&[0; 1473], &mut |_, _| true), None);
        // A frame the sink refuses is counted as failed.
        let before = l.n.stack.stats();
        assert_eq!(l.n.stack.udp_direct(b"x", &mut |_, _| false), Some(false));
        let after = l.n.stack.stats();
        assert_eq!(after.tx_failed, before.tx_failed + 1);
        assert_eq!(after.udp_send_failed, before.udp_send_failed + 1);
        // Three seconds without a datagram from the endpoint, and the IP stack is to send again.
        l.n.advance(3100);
        assert_eq!(l.n.stack.udp_direct(b"late", &mut |_, _| true), None);
        no_resets(&l.n);
    }
}

#[test]
fn tx_failure_counted() {
    let mut n = Net::new(config(None));
    n.host.tx_ok = false;
    n.inject(&arp_request(BAD, US));
    assert_eq!(n.stack.stats().tx_failed, 1);
    assert_eq!(n.stack.stats().frames_out, 0);
}

#[test]
fn poll_delay() {
    let mut l = lan(None);
    assert!(l.n.stack.poll_delay_ms(l.n.now) <= 1000);
    let a = l.n.peers[l.met].tcp();
    l.n.peers[l.met].connect(a, 37000);
    l.n.advance(100);
    // The head deadline is 3 s after the connection; it shows up in the delay.
    let d = l.n.stack.poll_delay_ms(l.n.now);
    assert!(d <= 1000);
    l.n.now += 2850;
    l.n.settle();
    assert!(l.n.stack.poll_delay_ms(l.n.now) <= 60);
}

#[test]
fn served_only_after_ack() {
    let mut l = lan(None);
    let h = l.n.peers[l.met].tcp();
    l.n.peers[l.met].connect(h, 38000);
    l.n.advance(5);
    l.n.peers[l.met]
        .tcp_sock(h)
        .send_slice(b"GET /metrics HTTP/1.0\r\n\r\n")
        .unwrap();
    // Deliver the request but none of the reply.
    let mut data_seen = false;
    for _ in 0..200 {
        l.n.now += 1;
        l.n.peers[l.met].poll(l.n.now);
        let sent: Vec<_> = l.n.peers[l.met].dev.tx.drain(..).collect();
        for f in sent {
            l.n.inject(&f);
        }
        l.n.stack.poll(l.n.now, &mut l.n.host);
        for f in l.n.take_out() {
            if f.len() > 100 {
                data_seen = true;
            } else if !data_seen {
                l.n.peers[l.met].dev.rx.push_back(f);
            }
        }
    }
    assert!(data_seen);
    assert_eq!(l.n.host.count(&Event::Served), 0);
    // Now let the reply through: once the client has acknowledged all of it, the reader counts as served.
    l.n.advance(3000);
    assert_eq!(l.n.host.count(&Event::Served), 1);
}
