use ltegw_core::nat::{Nat, NatCfg, NatRng, Verdict};
use ltegw_core::tether::TetherPrefix;

const TUN: u32 = 0x0a40_0002; // 10.64.0.2
const WAN: u32 = 0xc0a8_2a81; // 192.168.42.129
const REMOTE: u32 = 0x0808_0808;

struct Rng(u32);

impl NatRng for Rng {
    fn rnd(&mut self) -> Option<u32> {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        Some(self.0)
    }
}

fn sum(mut s: u32, p: &[u8]) -> u32 {
    for w in p.chunks(2) {
        s += u32::from(w[0]) << 8 | u32::from(*w.get(1).unwrap_or(&0));
    }
    s
}

fn fold(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn udp(src: u32, sport: u16, dst: u32, dport: u16, payload: &[u8]) -> Vec<u8> {
    let ulen = 8 + payload.len();
    let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
    p[2..4].copy_from_slice(&((20 + ulen) as u16).to_be_bytes());
    p.extend_from_slice(&src.to_be_bytes());
    p.extend_from_slice(&dst.to_be_bytes());
    let ck = fold(sum(0, &p));
    p[10..12].copy_from_slice(&ck.to_be_bytes());
    p.extend_from_slice(&sport.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&(ulen as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    let ck = fold(sum(sum(17 + ulen as u32, &p[12..20]), &p[20..]));
    p[26..28].copy_from_slice(&ck.to_be_bytes());
    p
}

fn checksums_ok(p: &[u8]) -> bool {
    fold(sum(0, &p[..20])) == 0
        && fold(sum(sum(17 + (p.len() - 20) as u32, &p[12..20]), &p[20..])) == 0
}

fn addr(p: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])
}

fn port(p: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([p[at], p[at + 1]])
}

#[test]
fn udp_out_and_back() {
    let cfg = NatCfg {
        tun_src: TUN,
        tun_mtu: 1340,
        mss: 1300,
        forbidden: [TetherPrefix { net: 0, mask: 0 }; 3],
    };
    let mut rng = Rng(0x2545_f491);
    // The table is about 115 kB: keep it off the stack in firmware (a static works, new is const).
    let mut nat = Box::new(Nat::new());
    nat.init(&mut rng);
    nat.set_wan(WAN);

    let mut query = udp(TUN, 5000, REMOTE, 53, b"query");
    let len = query.len();
    assert_eq!(nat.out(&cfg, &mut rng, &mut query, 1000), Verdict::Fwd(len));
    assert_eq!((addr(&query, 12), port(&query, 20)), (WAN, 5000));
    assert_eq!(query[8], 63);
    assert!(checksums_ok(&query));

    let mut answer = udp(REMOTE, 53, WAN, 5000, b"answer");
    let len = answer.len();
    assert_eq!(nat.input(&cfg, &mut answer, len, 1010), Verdict::Fwd(len));
    assert_eq!((addr(&answer, 16), port(&answer, 22)), (TUN, 5000));
    assert!(checksums_ok(&answer));

    // Nothing asked for this one.
    let mut stray = udp(REMOTE, 54, WAN, 5000, b"x");
    let len = stray.len();
    assert_eq!(nat.input(&cfg, &mut stray, len, 1020), Verdict::Drop);

    let stats = nat.stats();
    assert_eq!(
        (stats.out_pkts, stats.in_pkts, stats.drop_unsolicited),
        (1, 1, 1)
    );
    assert_eq!((stats.flows_created, stats.flows_active), (1, 1));

    // Idle past the UDP timeout: the sweep removes the flow.
    for _ in 0..8 {
        nat.tick(1010 + 120_000);
    }
    assert_eq!(nat.stats().flows_active, 0);
}

#[test]
fn oversize_packet_gets_a_reply() {
    let cfg = NatCfg {
        tun_src: TUN,
        tun_mtu: 1340,
        mss: 1300,
        forbidden: [TetherPrefix { net: 0, mask: 0 }; 3],
    };
    let mut rng = Rng(1);
    let mut nat = Box::new(Nat::new());
    nat.init(&mut rng);
    nat.set_wan(WAN);
    let mut query = udp(TUN, 5000, REMOTE, 53, b"query");
    assert!(matches!(
        nat.out(&cfg, &mut rng, &mut query, 0),
        Verdict::Fwd(_)
    ));

    let mut big = udp(REMOTE, 53, WAN, 5000, &[0; 1400]);
    let cap = big.len();
    let Verdict::Reply(reply) = nat.input(&cfg, &mut big, cap, 10) else {
        panic!("expected a fragmentation-needed reply");
    };
    let r = reply.as_bytes();
    assert_eq!(r.len(), 28 + 28);
    assert_eq!((r[20], r[21], port(r, 26)), (3, 4, 1340));
    assert_eq!((addr(r, 12), addr(r, 16)), (WAN, REMOTE));
}

fn open_flow(nat: &mut Nat, cfg: &NatCfg, rng: &mut Rng) -> u16 {
    let mut out = udp(TUN, 40000, REMOTE, 53, b"q");
    assert!(matches!(nat.out(cfg, rng, &mut out, 1000), Verdict::Fwd(_)));
    port(&out, 20)
}

fn with_options(mut p: Vec<u8>) -> Vec<u8> {
    p.splice(20..20, [0x83, 7, 4, 10, 1, 2, 3, 0, 0, 0, 0, 0]);
    p[0] = 0x4a;
    let n = p.len() as u16;
    p[2..4].copy_from_slice(&n.to_be_bytes());
    p[10..12].fill(0);
    let ck = fold(sum(0, &p[..32]));
    p[10..12].copy_from_slice(&ck.to_be_bytes());
    p
}

// A destination-unreachable error from `src` that quotes our UDP packet of the flow at wan port `wport`.
fn icmp_error(src: u32, wport: u16, mtu: u16) -> Vec<u8> {
    let quoted = udp(WAN, wport, REMOTE, 53, b"q");
    let mut e = vec![0u8; 20 + 8 + 28];
    e[0] = 0x45;
    e[2..4].copy_from_slice(&56u16.to_be_bytes());
    e[8] = 64;
    e[9] = 1;
    e[12..16].copy_from_slice(&src.to_be_bytes());
    e[16..20].copy_from_slice(&WAN.to_be_bytes());
    let ck = fold(sum(0, &e[..20]));
    e[10..12].copy_from_slice(&ck.to_be_bytes());
    e[20] = 3;
    e[21] = 4;
    e[26..28].copy_from_slice(&mtu.to_be_bytes());
    e[28..56].copy_from_slice(&quoted[..28]);
    let ck = fold(sum(0, &e[20..]));
    e[22..24].copy_from_slice(&ck.to_be_bytes());
    e
}

#[test]
fn phone_packets_with_ip_options_are_dropped() {
    let cfg = NatCfg {
        tun_src: TUN,
        tun_mtu: 1340,
        mss: 1300,
        forbidden: [TetherPrefix { net: 0, mask: 0 }; 3],
    };
    let mut rng = Rng(5);
    let mut nat = Box::new(Nat::new());
    nat.init(&mut rng);
    nat.set_wan(WAN);
    let wport = open_flow(&mut nat, &cfg, &mut rng);
    let reply = udp(REMOTE, 53, WAN, wport, b"a");
    assert!(matches!(
        nat.input(&cfg, &mut reply.clone(), 1500, 1100),
        Verdict::Fwd(_)
    ));
    let before = nat.stats().drop_in;
    let mut reply = with_options(reply);
    assert_eq!(nat.input(&cfg, &mut reply, 1500, 1200), Verdict::Drop);
    assert_eq!(nat.stats().drop_in, before + 1);
}

#[test]
fn icmp_errors_from_forbidden_networks_are_dropped() {
    let eth = TetherPrefix {
        net: 0xc0a8_0100,
        mask: 0xffff_ff00,
    };
    let tun = TetherPrefix {
        net: 0x0a40_0000,
        mask: 0xffff_fffc,
    };
    let cfg = NatCfg {
        tun_src: TUN,
        tun_mtu: 1340,
        mss: 1300,
        forbidden: [eth, tun, TetherPrefix { net: 0, mask: 0 }],
    };
    let mut rng = Rng(9);
    let mut nat = Box::new(Nat::new());
    nat.init(&mut rng);
    nat.set_wan(WAN);
    let wport = open_flow(&mut nat, &cfg, &mut rng);
    for src in [0xc0a8_0105, 0x0a40_0001, 0x0a40_0003] {
        let mut e = icmp_error(src, wport, 1400);
        assert_eq!(
            nat.input(&cfg, &mut e, 1500, 1100),
            Verdict::Drop,
            "{src:x}"
        );
    }
    let before = nat.stats().drop_in;
    let mut e = icmp_error(0xc0a8_0105, wport, 1400);
    assert_eq!(nat.input(&cfg, &mut e, 1500, 1100), Verdict::Drop);
    assert_eq!(nat.stats().drop_in, before + 1);
    // An error from anywhere else is delivered, and an unused prefix matches nothing.
    let mut e = icmp_error(0x0a40_0004, wport, 1400);
    assert!(matches!(
        nat.input(&cfg, &mut e, 1500, 1100),
        Verdict::Fwd(_)
    ));
    let mut e = icmp_error(0x0808_0101, wport, 1400);
    assert!(matches!(
        nat.input(&cfg, &mut e, 1500, 1100),
        Verdict::Fwd(_)
    ));
}

#[test]
fn icmp_next_hop_mtu_is_kept_between_576_and_the_tunnel_mtu() {
    let cfg = NatCfg {
        tun_src: TUN,
        tun_mtu: 1340,
        mss: 1300,
        forbidden: [TetherPrefix { net: 0, mask: 0 }; 3],
    };
    let mut rng = Rng(3);
    let mut nat = Box::new(Nat::new());
    nat.init(&mut rng);
    nat.set_wan(WAN);
    let wport = open_flow(&mut nat, &cfg, &mut rng);
    for (sent, got) in [
        (68, 576),
        (0, 576),
        (575, 576),
        (576, 576),
        (1000, 1000),
        (1340, 1340),
        (9000, 1340),
    ] {
        let mut e = icmp_error(0x0808_0101, wport, sent);
        let Verdict::Fwd(n) = nat.input(&cfg, &mut e, 1500, 1100) else {
            panic!("mtu {sent} dropped");
        };
        assert_eq!(port(&e, 26), got, "sent {sent}");
        assert_eq!(fold(sum(0, &e[20..n])), 0, "checksum for {sent}");
        assert_eq!(addr(&e, 16), TUN);
    }
    // Only fragmentation-needed carries a next-hop MTU: other codes keep their field.
    let mut e = icmp_error(0x0808_0101, wport, 68);
    e[21] = 1;
    e[22..24].fill(0);
    let ck = fold(sum(0, &e[20..]));
    e[22..24].copy_from_slice(&ck.to_be_bytes());
    assert!(matches!(
        nat.input(&cfg, &mut e, 1500, 1100),
        Verdict::Fwd(_)
    ));
    assert_eq!(port(&e, 26), 68);
}
