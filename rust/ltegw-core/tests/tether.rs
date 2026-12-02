use ltegw_core::tether::{Tether, TetherHost, TetherLink, TetherPrefix, TetherState};

const MAC: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const PHONE: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
const ADDR: u32 = 0xc0a8_4d25; // 192.168.77.37
const MASK: u32 = 0xffff_ff00;
const GW: u32 = 0xc0a8_4d01;
const ETH: usize = 14;
const BOOTP: usize = ETH + 20 + 8;
const FORBIDDEN: [TetherPrefix; 1] = [TetherPrefix {
    net: 0x0a00_0000,
    mask: 0xff00_0000,
}];

// The owner of the tether: it records what the tether asks for and answers every IPv4 packet with an echo.
#[derive(Default)]
struct Host {
    sent: Vec<Vec<u8>>,
    leases: Vec<(u32, u32, u32)>,
    packets: Vec<Vec<u8>>,
    rnd: u32,
}

impl TetherHost for Host {
    fn tx(&mut self, frame: &[u8]) -> bool {
        self.sent.push(frame.to_vec());
        true
    }

    fn ip_in(&mut self, link: &mut TetherLink, buf: &mut [u8], off: usize, len: usize) {
        self.packets.push(buf[off..off + len].to_vec());
        // Swap the addresses in place and send the packet back; the Ethernet header goes into the headroom.
        let (src, dst) = buf[off + 12..off + 20].split_at_mut(4);
        src.swap_with_slice(dst);
        assert!(link.send_ip(self, buf, off, len));
    }

    fn lease(&mut self, link: &TetherLink, addr: u32, mask: u32, gw: u32) {
        assert_eq!((link.addr(), link.gw()), (addr, gw));
        self.leases.push((addr, mask, gw));
    }

    fn rnd(&mut self) -> u32 {
        self.rnd = self.rnd.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.rnd >> 4
    }

    fn forbidden(&self) -> &[TetherPrefix] {
        &FORBIDDEN
    }
}

fn ip_csum(hdr: &[u8]) -> u16 {
    let mut s: u32 = hdr
        .chunks(2)
        .map(|w| u32::from(w[0]) << 8 | u32::from(w[1]))
        .sum();
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn ip_frame(proto: u8, src: u32, dst: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&MAC);
    f.extend_from_slice(&PHONE);
    f.extend_from_slice(&[0x08, 0x00]);
    let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
    ip[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    ip.extend_from_slice(&src.to_be_bytes());
    ip.extend_from_slice(&dst.to_be_bytes());
    let ck = ip_csum(&ip);
    ip[10..12].copy_from_slice(&ck.to_be_bytes());
    f.extend_from_slice(&ip);
    f.extend_from_slice(payload);
    f
}

// A DHCP reply of the given type to the request the tether sent last.
fn dhcp_reply(request: &[u8], typ: u8) -> Vec<u8> {
    let mut b = vec![0u8; 240];
    b[0] = 2;
    b[1] = 1;
    b[2] = 6;
    b[4..8].copy_from_slice(&request[BOOTP + 4..BOOTP + 8]); // xid
    b[16..20].copy_from_slice(&ADDR.to_be_bytes());
    b[28..34].copy_from_slice(&MAC);
    b[236..240].copy_from_slice(&0x6382_5363u32.to_be_bytes());
    b.extend_from_slice(&[53, 1, typ]);
    for (code, value) in [(54, GW), (1, MASK), (3, GW), (51, 3600)] {
        b.extend_from_slice(&[code, 4]);
        b.extend_from_slice(&value.to_be_bytes());
    }
    b.push(255);
    let mut udp = vec![0, 67, 0, 68, 0, 0, 0, 0]; // no UDP checksum
    udp[4..6].copy_from_slice(&((8 + b.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&b);
    ip_frame(17, GW, 0xffff_ffff, &udp)
}

fn arp_reply() -> Vec<u8> {
    let mut f = vec![0u8; 60];
    f[..6].copy_from_slice(&MAC);
    f[6..12].copy_from_slice(&PHONE);
    f[12..22].copy_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 2]);
    f[22..28].copy_from_slice(&PHONE);
    f[28..32].copy_from_slice(&GW.to_be_bytes());
    f[32..38].copy_from_slice(&MAC);
    f[38..42].copy_from_slice(&ADDR.to_be_bytes());
    f
}

#[test]
fn lease_then_traffic() {
    let mut host = Host::default();
    let mut tether = Tether::new();
    assert_eq!(tether.state(), TetherState::Down);

    tether.link_up(&mut host, &MAC, 0);
    assert_eq!(tether.state(), TetherState::Discover);
    // The first DISCOVER goes out within a second.
    for now in (0..=1000).step_by(100) {
        tether.tick(&mut host, now);
    }
    let discover = host.sent.pop().expect("DISCOVER");
    assert_eq!((discover.len(), discover[BOOTP + 240 + 2]), (342, 1));

    tether.rx(&mut host, &dhcp_reply(&discover, 2), 1100); // OFFER
    assert_eq!(tether.state(), TetherState::Request);
    let request = host.sent.pop().expect("REQUEST");
    assert_eq!(request[BOOTP + 240 + 2], 3);

    tether.rx(&mut host, &dhcp_reply(&request, 5), 1200); // ACK
    assert_eq!(tether.state(), TetherState::Bound);
    assert_eq!((tether.addr(), tether.gw()), (ADDR, GW));
    assert_eq!(host.leases, [(ADDR, MASK, GW)]);

    // Nothing can be sent until the gateway has answered the ARP request that followed the lease.
    let arp = host.sent.pop().expect("ARP request");
    assert_eq!(
        (arp.len(), &arp[12..14], &arp[38..42]),
        (60, &[0x08, 0x06][..], &GW.to_be_bytes()[..])
    );
    let mut buf = [0u8; 14 + 28];
    assert!(!tether.send_ip(&mut host, &mut buf, 14, 28));
    assert_eq!(tether.gw_age_ms(1300), u32::MAX);
    tether.rx(&mut host, &arp_reply(), 1300);
    assert_eq!(tether.gw_age_ms(1400), 100);

    // A packet for our address comes up through ip_in, which echoes it through the headroom.
    let ping = ip_frame(1, GW, ADDR, &[8, 0, 0, 0, 0, 1, 0, 1, b'h', b'i']);
    tether.rx(&mut host, &ping, 1500);
    assert_eq!(host.packets, [ping[ETH..].to_vec()]);
    let echo = host.sent.pop().expect("echo");
    assert_eq!(
        (&echo[..6], &echo[6..12], &echo[12..14]),
        (&PHONE[..], &MAC[..], &[0x08, 0x00][..])
    );
    assert_eq!(echo.len(), 60); // padded to the Ethernet minimum
    assert_eq!(
        (&echo[26..30], &echo[30..34]),
        (&ADDR.to_be_bytes()[..], &GW.to_be_bytes()[..])
    );

    // A packet of our own: 14 bytes of headroom, then the packet.
    let mut buf = [0u8; 14 + 100];
    buf[14] = 0x45;
    assert!(tether.send_ip(&mut host, &mut buf, 14, 100));
    assert_eq!(host.sent.pop().expect("frame").len(), 114);
    assert!(!tether.send_ip(&mut host, &mut buf, 13, 100)); // too little headroom
    assert!(!tether.send_ip(&mut host, &mut buf, 14, 101)); // past the end of buf

    let stats = tether.stats();
    assert_eq!((stats.leases, stats.rx_dropped, stats.dhcp_bad), (1, 0, 0));

    tether.link_down(&mut host);
    assert_eq!((tether.state(), tether.addr()), (TetherState::Down, 0));
    assert_eq!(host.leases.last(), Some(&(0, 0, 0)));
}

#[test]
fn forbidden_subnet_is_refused() {
    struct Lan(Host);
    impl TetherHost for Lan {
        fn tx(&mut self, frame: &[u8]) -> bool {
            self.0.tx(frame)
        }
        fn ip_in(&mut self, _: &mut TetherLink, _: &mut [u8], _: usize, _: usize) {}
        fn lease(&mut self, _: &TetherLink, addr: u32, mask: u32, gw: u32) {
            self.0.leases.push((addr, mask, gw));
        }
        fn rnd(&mut self) -> u32 {
            self.0.rnd()
        }
        fn forbidden(&self) -> &[TetherPrefix] {
            // The phone's subnet itself.
            const OURS: [TetherPrefix; 1] = [TetherPrefix {
                net: 0xc0a8_4d00,
                mask: 0xffff_ff00,
            }];
            &OURS
        }
    }
    let mut host = Lan(Host::default());
    let mut tether = Tether::new();
    tether.link_up(&mut host, &MAC, 0);
    tether.tick(&mut host, 1001);
    let discover = host.0.sent.pop().expect("DISCOVER");
    tether.rx(&mut host, &dhcp_reply(&discover, 2), 1100);
    let request = host.0.sent.pop().expect("REQUEST");
    tether.rx(&mut host, &dhcp_reply(&request, 5), 1200);
    assert_eq!(tether.state(), TetherState::Discover);
    assert_eq!(tether.stats().lease_refused, 1);
    assert!(host.0.leases.is_empty());
}
