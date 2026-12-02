//! Millions of random and mutated frames into `input`, with the service in each of its states. Nothing may panic,
//! nothing may leave but ARP, echo replies, the tunnel and time ports, and TCP from 9105; afterwards the service
//! still answers.

mod common;

use common::*;
use smoltcp::iface::SocketHandle;
use smoltcp::socket::{AnySocket, tcp};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

const PER_STATE: usize = if cfg!(debug_assertions) {
    100_000
} else {
    320_000
};

#[derive(Clone, Copy, Debug)]
enum State {
    Idle,
    Head,
    Body,
    Send,
    ClosingRestart,
}

fn untagged(f: &[u8]) -> Option<Vec<u8>> {
    if f.len() >= 18 && f[12..14] == [0x81, 0] {
        let mut u = f[..12].to_vec();
        u.extend_from_slice(&f[16..]);
        Some(u)
    } else {
        None
    }
}

/// Sequence and acknowledgement numbers of the last TCP segment the stack sent.
type Last = Option<(u32, u32)>;

/// Checks every frame the stack sent since the last call.
fn check_out(n: &mut Net, last: &mut Last) {
    while let Some(f) = n.host.out.pop_front() {
        let f = match n.vlan {
            Some(v) => {
                assert_eq!(&f[12..14], &[0x81, 0], "untagged out");
                assert_eq!(u16::from_be_bytes([f[14], f[15]]) & 0xfff, v);
                untagged(&f).unwrap()
            }
            None => f,
        };
        assert!(f.len() <= 1514);
        match parse_out(&f) {
            Out::Arp { .. } => {}
            Out::Icmp { ty: 0, .. } => {}
            Out::Udp { sport, .. } if sport == WG_PORT || sport == 123 => {}
            Out::Tcp { sport: 9105, .. } => {
                let l4 = &f[14 + usize::from(f[14] & 15) * 4..];
                let seq = u32::from_be_bytes(l4[4..8].try_into().unwrap());
                let ack = u32::from_be_bytes(l4[8..12].try_into().unwrap());
                *last = Some((seq, ack));
            }
            o => panic!("sent {o:?}: {f:02x?}"),
        }
    }
}

fn mutate(r: &mut Rng, corpus: &[Vec<u8>], vlan: Option<u16>) -> Vec<u8> {
    if r.below(20) == 0 {
        let len = r.below(1600);
        return (0..len).map(|_| r.byte()).collect();
    }
    let base = &corpus[r.below(corpus.len())];
    // Work on the untagged frame so the checksums can be fixed, and tag it again at the end.
    let (mut f, tagged) = match untagged(base) {
        Some(u) => (u, true),
        None => (base.clone(), false),
    };
    for _ in 0..1 + r.below(3) {
        match r.below(9) {
            0 => {
                let n = 1 + r.below(8);
                for _ in 0..n {
                    if !f.is_empty() {
                        let i = r.below(f.len());
                        f[i] = r.byte();
                    }
                }
            }
            1 => f.truncate(r.below(f.len() + 1)),
            2 => {
                let n = r.below(64);
                f.extend((0..n).map(|_| r.byte()));
            }
            // Header fields that steer parsing: IP version and IHL, total length, flags and offset, protocol,
            // TCP data offset and flags, UDP length, ICMP type.
            3 => {
                let at = [14, 16, 17, 20, 21, 23, 46, 47, 38, 39, 34][r.below(11)];
                if at < f.len() {
                    f[at] = r.byte();
                }
            }
            4 => {
                if f.len() > 14 {
                    let i = 14 + r.below(f.len() - 14);
                    f[i] ^= 1 << r.below(8);
                }
            }
            5 => {
                if f.len() >= 18 {
                    let tl = r.below(f.len() + 40) as u16;
                    f[16..18].copy_from_slice(&tl.to_be_bytes());
                }
            }
            6 => {
                if f.len() > 14 {
                    f[14] = 0x40 | (r.byte() & 15);
                }
            }
            7 => {
                if f.len() >= 14 {
                    let e: u16 = [0x0800, 0x0806, 0x86dd, 0x8100, 0x88a8][r.below(5)];
                    f[12..14].copy_from_slice(&e.to_be_bytes());
                }
            }
            _ => {
                // Splice the tail of another frame in.
                let other = &corpus[r.below(corpus.len())];
                let cut = r.below(f.len() + 1);
                let from = r.below(other.len() + 1);
                f.truncate(cut);
                f.extend_from_slice(&other[from..]);
            }
        }
    }
    if r.below(2) == 0 {
        fix_checksums(&mut f);
    }
    let retag = match vlan {
        Some(_) => r.below(10) != 0,
        None => tagged && r.below(2) == 0,
    };
    if retag && f.len() >= 14 {
        let vid = match r.below(8) {
            0 => r.byte() as u16,
            _ => vlan.unwrap_or(100),
        };
        f = tag(&f, vid);
    }
    f
}

/// A segment aimed at the live connection: its tuple, near its sequence numbers, with random flags, options and
/// payload, and a correct checksum so smoltcp parses it all the way.
fn targeted(r: &mut Rng, sport: u16, last: Last, vlan: Option<u16>) -> Vec<u8> {
    let (their_seq, their_ack) = last.unwrap_or((r.next() as u32, r.next() as u32));
    let seq = their_ack
        .wrapping_add(r.below(6000) as u32)
        .wrapping_sub(2000);
    let ack = their_seq
        .wrapping_add(r.below(10000) as u32)
        .wrapping_sub(2000);
    let flags = [
        0x10,
        0x18,
        0x11,
        0x19,
        0x04,
        0x14,
        0x02,
        0x12,
        0x01,
        r.byte(),
    ][r.below(10)];
    let opts: Vec<u8> = if r.below(3) == 0 {
        let n = 4 * r.below(11);
        (0..n)
            .map(|_| [0, 1, 2, 3, 4, 5, 8, r.byte()][r.below(8)])
            .collect()
    } else {
        Vec::new()
    };
    let plen = [0, 1, r.below(100), r.below(1460 - opts.len())][r.below(4)];
    let payload: Vec<u8> = (0..plen).map(|_| r.byte()).collect();
    let mut t = tcp_seg(sport, 9105, seq, ack, flags, &[]);
    t[12] = (((20 + opts.len()) / 4) << 4) as u8;
    t[14..16].copy_from_slice(&(r.next() as u16).to_be_bytes());
    t.extend_from_slice(&opts);
    t.extend_from_slice(&payload);
    let src = if r.below(4) == 0 { MET } else { ADM };
    let f = ipv4(src, US, 6, 0, &t);
    match vlan {
        Some(v) => tag(&f, v),
        None => f,
    }
}

fn crafted() -> Vec<Vec<u8>> {
    let mut c = vec![
        arp_request(BAD, US),
        arp_request(MET, US),
        ipv4(BAD, US, 1, 0, &echo(1, 1, b"ping")),
        ipv4(BAD, US, 1, 0, &echo(1, 1, &[0; 1472])),
        ipv4(EP, US, 17, 0, &udp(EP_PORT, WG_PORT, &[1; 148])),
        ipv4(EP, US, 17, 0, &udp(EP_PORT, WG_PORT, &[2; 1472])),
        ipv4(NTP, US, 17, 0, &udp(123, 123, &[3; 48])),
        ipv4(ADM, US, 6, 0, &tcp_seg(40000, 9105, 1, 0, 0x02, b"")),
        ipv4(
            ADM,
            US,
            6,
            0,
            &tcp_seg(40000, 9105, 1, 1, 0x18, b"POST /update HTTP/1.0\r\n"),
        ),
        ipv4(MET, US, 6, 0, &tcp_seg(40001, 9105, 1, 1, 0x11, b"")),
        ipv4(BAD, US, 6, 0, &tcp_seg(40000, 22, 1, 0, 0x02, b"")),
        eth(peer_mac(BAD), OUR_MAC, 0x86dd, &[0x60; 60]),
    ];
    // A TCP SYN with options.
    let mut syn = tcp_seg(40002, 9105, 1, 0, 0x02, &[]);
    syn[12] = 0x80;
    syn.extend_from_slice(&[
        2, 4, 5, 0xb4, 1, 3, 3, 7, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 1,
    ]);
    syn.truncate(32);
    c.push(ipv4(ADM, US, 6, 0, &syn));
    c
}

/// A session of every kind of traffic, recorded as it reached the stack.
fn corpus(vlan: Option<u16>) -> Vec<Vec<u8>> {
    let mut n = Net::new(config(vlan));
    let met = n.add_peer(MET);
    let adm = n.add_peer(ADM);
    let ep = n.add_peer(EP);
    n.record = Some(Vec::new());
    get(&mut n, met, "/metrics");
    get(&mut n, adm, "/version");
    let mut body = Vec::new();
    for i in 0..70_000u32 {
        body.push(i as u8);
    }
    post(&mut n, adm, &body);
    let h = n.peers[ep].udp(EP_PORT);
    n.peers[ep]
        .udp_sock(h)
        .send_slice(
            &[5; 300],
            smoltcp::wire::IpEndpoint::new(smoltcp::wire::IpAddress::Ipv4(US.into()), WG_PORT),
        )
        .unwrap();
    n.settle();
    let mut c = n.record.take().unwrap();
    // Keep the corpus varied rather than dominated by bulk data segments.
    c.dedup_by(|a, b| a.len() > 1000 && b.len() > 1000);
    for f in crafted() {
        c.push(match vlan {
            Some(v) => tag(&f, v),
            None => f,
        });
    }
    c
}

/// Runs the stack and peer `p` until `stop` holds; from then on nothing the stack sends reaches the peer.
fn pump(n: &mut Net, p: usize, max_ms: u64, mut stop: impl FnMut(&Net, &[u8]) -> bool) {
    let mut frozen = false;
    for _ in 0..max_ms {
        for _ in 0..1000 {
            n.host.now = n.now;
            n.stack.poll(n.now, &mut n.host);
            let out = n.take_out();
            let mut any = !out.is_empty();
            for f in out {
                frozen |= stop(n, &f);
                if !frozen {
                    n.peers[p].dev.rx.push_back(f);
                }
            }
            n.peers[p].poll(n.now);
            let sent: Vec<_> = n.peers[p].dev.tx.drain(..).collect();
            any |= !sent.is_empty();
            for f in sent {
                n.inject(&f);
            }
            if !any {
                break;
            }
        }
        if frozen {
            return;
        }
        n.now += 1;
    }
    panic!("state not reached");
}

fn enter(n: &mut Net, state: State, adm: usize) -> Option<SocketHandle> {
    let h = n.peers[adm].tcp();
    let send = |n: &mut Net, data: &[u8]| {
        let s = n.peers[adm].tcp_sock(h);
        assert_eq!(s.send_slice(data).unwrap(), data.len());
    };
    match state {
        State::Idle => return None,
        State::Head => {
            n.peers[adm].connect(h, 50000 + state as u16);
            n.advance(5);
            send(n, b"POST /update HTTP/1.0\r\nContent-Le");
            n.advance(5);
        }
        State::Body => {
            n.peers[adm].connect(h, 50000 + state as u16);
            n.advance(5);
            send(
                n,
                b"POST /update HTTP/1.0\r\nContent-Length: 3000000\r\n\r\n",
            );
            send(n, &[0x77; 20_000]);
            n.advance(5);
            assert!(n.host.count(&Event::Begin(3_000_000)) == 1);
        }
        State::Send => {
            n.peers[adm].connect(h, 50000 + state as u16);
            n.advance(5);
            send(n, b"GET /log HTTP/1.0\r\n\r\n");
            pump(n, adm, 1000, |_, f| {
                matches!(parse_out(f), Out::Tcp { sport: 9105, .. }) && f.len() > 1000
            });
        }
        State::ClosingRestart => {
            n.peers[adm].connect(h, 50000 + state as u16);
            n.advance(5);
            let mut req = b"POST /update HTTP/1.0\r\nContent-Length: 65536\r\n\r\n".to_vec();
            req.extend_from_slice(&[0x55; 65536]);
            send(n, &req);
            // Freeze once the image is accepted: the reply and FIN never reach the client.
            pump(n, adm, 5000, |net, _| net.host.count(&Event::Finish) == 1);
        }
    }
    Some(h)
}

fn run(vlan: Option<u16>, seed: u64) {
    let corpus = corpus(vlan);
    let mut r = Rng(seed);
    let mut total = 0usize;
    for state in [
        State::Idle,
        State::Head,
        State::Body,
        State::Send,
        State::ClosingRestart,
    ] {
        let mut n = Net::new(config(vlan));
        let met = n.add_peer(MET);
        let adm = n.add_peer(ADM);
        n.add_peer(EP);
        enter(&mut n, state, adm);
        let mut last = None;
        check_out(&mut n, &mut last);
        let sport = 50000 + state as u16;
        for i in 0..PER_STATE {
            let mut f = if r.below(4) == 0 {
                targeted(&mut r, sport, last, vlan)
            } else {
                mutate(&mut r, &corpus, vlan)
            };
            n.inject_raw(&mut f);
            check_out(&mut n, &mut last);
            if i % 1000 == 999 {
                n.now += r.below(40) as u64;
                n.host.now = n.now;
                n.stack.poll(n.now, &mut n.host);
                check_out(&mut n, &mut last);
            }
        }
        total += PER_STATE;
        // Let every timeout and the neighbour cache run out, then the service must answer again.
        for p in n.peers.iter_mut() {
            for (_, s) in p.sockets.iter_mut() {
                if let Some(t) = tcp::Socket::downcast_mut(s) {
                    t.abort();
                }
            }
        }
        n.advance(70_000);
        n.host.out.clear();
        let reply = get(&mut n, met, "/metrics");
        assert_eq!(
            reply.body(),
            &n.host.metrics[..],
            "{state:?}: service did not recover"
        );
        let s = n.stack.stats();
        assert!(s.frames_in as usize >= PER_STATE);
        eprintln!(
            "{vlan:?} {state:?}: {} frames, filtered {}, malformed {}, vlan {}, not ipv4 {}, accepted arp {} wg {} ntp {} http {} echo {}, rst {}",
            PER_STATE,
            s.filtered,
            s.rx_malformed,
            s.vlan_dropped,
            s.not_ipv4,
            s.accept_arp,
            s.accept_wg,
            s.accept_ntp,
            s.accept_http,
            s.accept_echo,
            s.tcp_rst_sent
        );
    }
    eprintln!("{vlan:?}: {total} frames in all");
}

#[test]
fn fuzz_untagged() {
    run(None, 0x9e37_79b9_7f4a_7c15);
}

#[test]
fn fuzz_vlan() {
    run(Some(100), 0xd1b5_4a32_d192_ed03);
}
