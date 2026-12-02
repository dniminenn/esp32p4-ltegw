//! Phone side of the gateway: Ethernet, ARP for the gateway, a DHCP client and hand-off of unicast IPv4
//! to the host. The phone is untrusted and this is the whole stack on that side. No allocation, no globals.
#![forbid(unsafe_code)]

use crate::pktutil::{csum_add, csum_fold, rd16, rd32, wr16, wr32};

pub const TETHER_FRAME_MAX: usize = 1514;
pub const TETHER_MTU: usize = 1500;
/// Room send_ip needs in front of the packet.
pub const TETHER_HEADROOM: usize = 14;
/// Size of the frames the module builds itself (DHCP is padded to the 300-byte BOOTP minimum).
pub const TETHER_TX_MAX: usize = 342;

const ETH_HDR: usize = 14;
const ETH_MIN: usize = 60;
const ETH_ARP: u16 = 0x0806;
const ETH_IP4: u16 = 0x0800;
const ARP_LEN: usize = 28;
const ARP_REQUEST: u16 = 1;
const ARP_REPLY: u16 = 2;
const IP_HDR: usize = 20;
const IP_UDP: u8 = 17;
const UDP_HDR: usize = 8;
const BOOTP_HDR: usize = 240; // fixed header and magic cookie
const BOOTP_MIN: usize = 300;
const DHCP_COOKIE: u32 = 0x6382_5363;
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_CLIENT_PORT: u16 = 68;
const DHCP_DISCOVER: u8 = 1;
const DHCP_OFFER: u8 = 2;
const DHCP_REQUEST: u8 = 3;
const DHCP_ACK: u8 = 5;
const DHCP_NAK: u8 = 6;

const LEASE_MIN_S: u32 = 60;
const LEASE_MAX_S: u32 = 7 * 86400;
const REQUEST_TRIES: u8 = 4;
const ARP_RETRY_MS: u32 = 1000;
const ARP_REFRESH_MS: u32 = 30000;
const ARP_MISS_MAX: u8 = 3;
const GW_AGE_MAX_MS: u32 = 0x4000_0000;

// Offsets in the DHCP frame the module builds.
const TX_IP: usize = ETH_HDR;
const TX_UDP: usize = TX_IP + IP_HDR;
const TX_BOOTP: usize = TX_UDP + UDP_HDR;
const TX_OPTS: usize = TX_BOOTP + BOOTP_HDR;

const RX_LEN: usize = 2 + TETHER_HEADROOM + TETHER_MTU;
// The packet handed to ip_in starts here, which is 4-byte aligned.
const RX_PKT: usize = 2 + TETHER_HEADROOM;

const _: () = assert!(TETHER_TX_MAX == ETH_HDR + IP_HDR + UDP_HDR + BOOTP_MIN);
const _: () = assert!(TETHER_HEADROOM == ETH_HDR);

const O_TYPE: u8 = 1;
const O_MASK: u8 = 2;
const O_ROUTER: u8 = 4;
const O_LEASE: u8 = 8;
const O_SERVER: u8 = 16;
const O_T1: u8 = 32;
const O_T2: u8 = 64;

#[derive(Default)]
struct DhcpOpts {
    have: u8,
    typ: u8,
    mask: u32,
    router: u32,
    lease: u32,
    server: u32,
    t1: u32,
    t2: u32,
}

/// Same values as tether_state_t.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TetherState {
    Down = 0,
    Discover = 1,
    Request = 2,
    Bound = 3,
    Renew = 4,
}

/// Host order. Same layout as tether_prefix_t.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TetherPrefix {
    pub net: u32,
    pub mask: u32,
}

/// Same layout as tether_stats_t. rx_dropped: frames that failed a check or matched nothing. dhcp_rx: UDP 67->68
/// datagrams. dhcp_bad: those rejected as malformed or not matching our exchange. leases: lease calls with an
/// address. lease_lost: lease calls with 0.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TetherStats {
    pub rx_frames: u32,
    pub rx_dropped: u32,
    pub arp_rx: u32,
    pub arp_tx: u32,
    pub dhcp_tx: u32,
    pub dhcp_rx: u32,
    pub dhcp_bad: u32,
    pub leases: u32,
    pub lease_refused: u32,
    pub lease_lost: u32,
}

/// What the tether needs from its owner. The three event calls get the link so they can read its accessors;
/// only ip_in may send through it.
pub trait TetherHost {
    /// Send one Ethernet frame to the phone. False if it could not be queued.
    fn tx(&mut self, frame: &[u8]) -> bool;
    /// A unicast IPv4 packet addressed to the leased address arrived: buf[off..off + len], 4-byte aligned in the
    /// tether's buffer. The rest of buf is scratch, with TETHER_HEADROOM bytes before off, so the packet can be
    /// rewritten in place (up to buf.len() - off bytes) and given to link.send_ip with the same buf and off.
    fn ip_in(&mut self, link: &mut TetherLink, buf: &mut [u8], off: usize, len: usize);
    /// A UDP datagram to the limited or subnet broadcast address with destination port telemetry_port arrived
    /// from the gateway address (payload only).
    fn telemetry(&mut self, _link: &TetherLink, _payload: &[u8]) {}
    /// Lease gained, changed or lost. addr 0 means lost. The link already shows what is reported.
    fn lease(&mut self, link: &TetherLink, addr: u32, mask: u32, gw: u32);
    fn rnd(&mut self) -> u32;
    /// Destination port of telemetry datagrams. 0 disables.
    fn telemetry_port(&self) -> u16 {
        0
    }
    /// A lease whose subnet overlaps any of these is refused.
    fn forbidden(&self) -> &[TetherPrefix] {
        &[]
    }
}

/// The tether without its receive buffer: what a callback may use. Same layout as tether_t from stats to tx.
#[repr(C)]
pub struct TetherLink {
    pub(crate) stats: TetherStats,
    pub(crate) state: TetherState,
    pub(crate) xid: u32,
    pub(crate) timer_ms: u32, // next DHCP transmission
    pub(crate) start_ms: u32, // start of the acquisition or renewal, for the secs field
    pub(crate) req_ms: u32,   // last REQUEST sent; the lease runs from it
    pub(crate) offer_addr: u32,
    pub(crate) server: u32,
    pub(crate) addr: u32, // addr, mask and gw are zero unless Bound or Renew
    pub(crate) mask: u32,
    pub(crate) gw: u32,
    pub(crate) lease_start_ms: u32,
    pub(crate) lease_ms: u32,
    pub(crate) t1_ms: u32,
    pub(crate) t2_ms: u32,
    pub(crate) arp_ms: u32, // next gateway ARP request
    pub(crate) gw_seen_ms: u32,
    pub(crate) mac: [u8; 6],
    pub(crate) gw_mac: [u8; 6],
    pub(crate) tries: u8, // transmissions in the current DHCP series
    pub(crate) fails: u8, // acquisitions refused or NAKed in a row, drives the restart backoff
    pub(crate) arp_missed: u8,
    pub(crate) gw_mac_ok: bool,
    pub(crate) gw_seen: bool,
    pub(crate) arp_wait: bool, // an ARP request to the gateway is unanswered
    pub(crate) rebind: bool,   // Renew has passed T2
    pub(crate) tx: [u8; TETHER_TX_MAX],
}

#[repr(C, align(4))]
pub(crate) struct RxBuf(pub(crate) [u8; RX_LEN]);

/// Same layout as tether_t after its cfg member. All zero is the state after tether_init.
#[repr(C)]
pub struct Tether {
    pub(crate) link: TetherLink,
    // Keep this member last and 4-byte aligned: ip_in gets the packet at rx + RX_PKT.
    pub(crate) rx: RxBuf,
}

// Deadlines and spans are compared modulo 2^32 and must stay below 2^31 ms.
fn due(now: u32, at: u32) -> bool {
    now.wrapping_sub(at) < 0x8000_0000
}

fn since(now: u32, then: u32) -> u32 {
    let d = now.wrapping_sub(then);
    if d < 0x8000_0000 { d } else { 0 }
}

// Counters wrap like the C ones.
fn bump(c: &mut u32) {
    *c = c.wrapping_add(1);
}

// Delay before transmission n + 1 of a series: 2, 4, 8, 16, 32 s, then 60 s, each +/- 500 ms.
fn backoff_ms<H: TetherHost>(host: &mut H, n: u8) -> u32 {
    let s: u32 = match n {
        0 => 2,
        1..=5 => 1 << n,
        _ => 60,
    };
    (s * 1000).wrapping_add(host.rnd() % 1001).wrapping_sub(500)
}

fn mac_unicast(m: &[u8; 6]) -> bool {
    m[0] & 1 == 0 && *m != [0; 6]
}

fn mac_bcast(m: &[u8]) -> bool {
    m.iter().take(6).all(|b| *b == 0xff)
}

// udp is the whole datagram, ip the header it came with.
fn udp_csum(ip: &[u8], udp: &[u8]) -> u16 {
    let sum = csum_add(0, &ip[12..20]).wrapping_add(u32::from(IP_UDP) + udp.len() as u32);
    csum_fold(csum_add(sum, udp))
}

// Appends option bytes at *at.
fn opt(f: &mut [u8], at: &mut usize, bytes: &[u8]) {
    f[*at..*at + bytes.len()].copy_from_slice(bytes);
    *at += bytes.len();
}

// Strict TLV walk. None on any option that does not fit, has a wrong length, on overload and on a missing end option.
fn dhcp_parse(p: &[u8]) -> Option<DhcpOpts> {
    let len = p.len();
    let mut o = DhcpOpts::default();
    let mut i = 0;

    while i < len {
        let code = p[i];
        i += 1;
        if code == 0 {
            continue;
        }
        if code == 255 {
            return Some(o);
        }
        if i >= len {
            return None;
        }
        let n = usize::from(p[i]);
        i += 1;
        if n > len - i {
            return None;
        }
        let bit = match code {
            1 => O_MASK,
            3 => O_ROUTER,
            51 => O_LEASE,
            54 => O_SERVER,
            58 => O_T1,
            59 => O_T2,
            52 => return None,
            53 => {
                if n != 1 {
                    return None;
                }
                if o.have & O_TYPE == 0 {
                    o.typ = p[i];
                }
                o.have |= O_TYPE;
                0
            }
            _ => 0,
        };
        if bit != 0 {
            let bad_len = if code == 3 {
                n == 0 || n % 4 != 0
            } else {
                n != 4
            };
            if bad_len {
                return None;
            }
            // The first instance of an option wins.
            if o.have & bit == 0 {
                let v = rd32(p, i);
                match code {
                    1 => o.mask = v,
                    3 => o.router = v,
                    51 => o.lease = v,
                    54 => o.server = v,
                    58 => o.t1 = v,
                    _ => o.t2 = v,
                }
            }
            o.have |= bit;
        }
        i += n;
    }
    None
}

fn host_ok(a: u32) -> bool {
    let top = a >> 24;
    top != 0 && top != 127 && top < 224
}

impl TetherLink {
    const fn new() -> Self {
        TetherLink {
            stats: TetherStats {
                rx_frames: 0,
                rx_dropped: 0,
                arp_rx: 0,
                arp_tx: 0,
                dhcp_tx: 0,
                dhcp_rx: 0,
                dhcp_bad: 0,
                leases: 0,
                lease_refused: 0,
                lease_lost: 0,
            },
            state: TetherState::Down,
            xid: 0,
            timer_ms: 0,
            start_ms: 0,
            req_ms: 0,
            offer_addr: 0,
            server: 0,
            addr: 0,
            mask: 0,
            gw: 0,
            lease_start_ms: 0,
            lease_ms: 0,
            t1_ms: 0,
            t2_ms: 0,
            arp_ms: 0,
            gw_seen_ms: 0,
            mac: [0; 6],
            gw_mac: [0; 6],
            tries: 0,
            fails: 0,
            arp_missed: 0,
            gw_mac_ok: false,
            gw_seen: false,
            arp_wait: false,
            rebind: false,
            tx: [0; TETHER_TX_MAX],
        }
    }

    fn held(&self) -> bool {
        matches!(self.state, TetherState::Bound | TetherState::Renew)
    }

    pub fn state(&self) -> TetherState {
        self.state
    }

    /// Leased address, 0 unless bound.
    pub fn addr(&self) -> u32 {
        if self.held() { self.addr } else { 0 }
    }

    pub fn gw(&self) -> u32 {
        if self.held() { self.gw } else { 0 }
    }

    /// Milliseconds since the gateway last answered ARP, u32::MAX if never (or not for the last 12 days).
    pub fn gw_age_ms(&self, now_ms: u32) -> u32 {
        if self.gw_seen {
            since(now_ms, self.gw_seen_ms)
        } else {
            u32::MAX
        }
    }

    pub fn stats(&self) -> &TetherStats {
        &self.stats
    }

    // The checks tether_send_ip makes before it touches the packet.
    pub(crate) fn can_send(&self, len: usize) -> bool {
        self.held() && self.gw_mac_ok && (IP_HDR..=TETHER_MTU).contains(&len)
    }

    /// Sends the IPv4 packet buf[off..off + len] (no Ethernet header) to the gateway's MAC. Every packet goes to
    /// the gateway, on-link or not. The Ethernet header is written into the 14 bytes before off.
    /// False when there is no lease, the gateway MAC is unknown, len < 20, len > TETHER_MTU, off < 14, the packet
    /// does not lie inside buf, or tx refused.
    pub fn send_ip<H: TetherHost>(
        &mut self,
        host: &mut H,
        buf: &mut [u8],
        off: usize,
        len: usize,
    ) -> bool {
        if !self.can_send(len) {
            return false;
        }
        let Some(start) = off.checked_sub(ETH_HDR) else {
            return false;
        };
        let Some(f) = off.checked_add(len).and_then(|end| buf.get_mut(start..end)) else {
            return false;
        };
        f[..6].copy_from_slice(&self.gw_mac);
        f[6..12].copy_from_slice(&self.mac);
        wr16(f, 12, ETH_IP4);
        if f.len() < ETH_MIN {
            // The caller's buffer may end right after the packet, so the padding is added in ours.
            self.tx[..ETH_MIN].fill(0);
            self.tx[..f.len()].copy_from_slice(f);
            return host.tx(&self.tx[..ETH_MIN]);
        }
        host.tx(f)
    }

    // dst None broadcasts.
    fn arp_send<H: TetherHost>(&mut self, host: &mut H, op: u16, dst: Option<[u8; 6]>, tpa: u32) {
        const A: usize = ETH_HDR;
        let f = &mut self.tx[..ETH_MIN];

        f.fill(0);
        match dst {
            Some(d) => {
                f[..6].copy_from_slice(&d);
                f[A + 18..A + 24].copy_from_slice(&d);
            }
            None => f[..6].fill(0xff),
        }
        f[6..12].copy_from_slice(&self.mac);
        wr16(f, 12, ETH_ARP);
        wr16(f, A, 1);
        wr16(f, A + 2, ETH_IP4);
        f[A + 4] = 6;
        f[A + 5] = 4;
        wr16(f, A + 6, op);
        f[A + 8..A + 14].copy_from_slice(&self.mac);
        wr32(f, A + 14, self.addr);
        wr32(f, A + 24, tpa);
        if host.tx(&self.tx[..ETH_MIN]) {
            bump(&mut self.stats.arp_tx);
        }
    }

    fn arp_start<H: TetherHost>(&mut self, host: &mut H, now: u32) {
        self.gw_mac_ok = false;
        self.gw_seen = false;
        self.arp_wait = true;
        self.arp_missed = 0;
        self.arp_ms = now.wrapping_add(ARP_RETRY_MS);
        self.arp_send(host, ARP_REQUEST, None, self.gw);
    }

    fn arp_tick<H: TetherHost>(&mut self, host: &mut H, now: u32) {
        if self.gw_seen && since(now, self.gw_seen_ms) >= GW_AGE_MAX_MS {
            self.gw_seen = false;
        }
        if !due(now, self.arp_ms) {
            return;
        }
        if self.gw_mac_ok && self.arp_wait {
            self.arp_missed = self.arp_missed.wrapping_add(1);
            if self.arp_missed >= ARP_MISS_MAX {
                self.gw_mac_ok = false;
            }
        }
        self.arp_wait = true;
        self.arp_ms = now.wrapping_add(if self.gw_mac_ok {
            ARP_REFRESH_MS
        } else {
            ARP_RETRY_MS
        });
        self.arp_send(host, ARP_REQUEST, None, self.gw);
    }

    fn arp_rx<H: TetherHost>(&mut self, host: &mut H, frame: &[u8], now: u32) {
        if !self.arp_use(host, frame, now) {
            bump(&mut self.stats.rx_dropped);
        }
    }

    // False when the frame was of no use.
    fn arp_use<H: TetherHost>(&mut self, host: &mut H, frame: &[u8], now: u32) -> bool {
        let Some(a) = frame.get(ETH_HDR..ETH_HDR + ARP_LEN) else {
            return false;
        };
        if rd16(a, 0) != 1 || rd16(a, 2) != ETH_IP4 || a[4] != 6 || a[5] != 4 {
            return false;
        }
        bump(&mut self.stats.arp_rx);
        let op = rd16(a, 6);
        let sha = [a[8], a[9], a[10], a[11], a[12], a[13]];
        // Only the gateway is heard, and only when it speaks with the MAC it sends from.
        if (op != ARP_REQUEST && op != ARP_REPLY)
            || !self.held()
            || rd32(a, 14) != self.gw
            || sha != frame[6..12]
            || !mac_unicast(&sha)
        {
            return false;
        }
        let mut used = false;
        // A different MAC is taken only as the answer to our own request.
        if self.arp_wait || (self.gw_mac_ok && sha == self.gw_mac) {
            self.gw_mac = sha;
            self.gw_mac_ok = true;
            self.gw_seen = true;
            self.gw_seen_ms = now;
            if self.arp_wait {
                self.arp_wait = false;
                self.arp_missed = 0;
                self.arp_ms = now.wrapping_add(ARP_REFRESH_MS);
            }
            used = true;
        }
        if op == ARP_REQUEST && rd32(a, 24) == self.addr {
            self.arp_send(host, ARP_REPLY, Some(sha), self.gw);
            used = true;
        }
        used
    }

    // Builds the message for the current state: DISCOVER, selecting REQUEST, or renewing/rebinding REQUEST.
    fn dhcp_send<H: TetherHost>(&mut self, host: &mut H, now: u32) {
        let discover = self.state == TetherState::Discover;
        let renew = self.state == TetherState::Renew;
        let unicast = renew && !self.rebind && self.gw_mac_ok;

        if discover && self.tries == 0 {
            self.start_ms = now;
        }
        let secs = since(now, self.start_ms) / 1000;

        let f = &mut self.tx;
        f.fill(0);
        if unicast {
            f[..6].copy_from_slice(&self.gw_mac);
        } else {
            f[..6].fill(0xff);
        }
        f[6..12].copy_from_slice(&self.mac);
        wr16(f, 12, ETH_IP4);

        f[TX_IP] = 0x45;
        wr16(f, TX_IP + 2, (IP_HDR + UDP_HDR + BOOTP_MIN) as u16);
        wr16(f, TX_IP + 6, 0x4000);
        f[TX_IP + 8] = 64;
        f[TX_IP + 9] = IP_UDP;
        wr32(f, TX_IP + 12, if renew { self.addr } else { 0 });
        wr32(
            f,
            TX_IP + 16,
            if unicast { self.server } else { 0xffff_ffff },
        );
        let ck = csum_fold(csum_add(0, &f[TX_IP..TX_UDP]));
        wr16(f, TX_IP + 10, ck);

        wr16(f, TX_UDP, DHCP_CLIENT_PORT);
        wr16(f, TX_UDP + 2, DHCP_SERVER_PORT);
        wr16(f, TX_UDP + 4, (UDP_HDR + BOOTP_MIN) as u16);

        f[TX_BOOTP] = 1;
        f[TX_BOOTP + 1] = 1;
        f[TX_BOOTP + 2] = 6;
        wr32(f, TX_BOOTP + 4, self.xid);
        wr16(f, TX_BOOTP + 8, secs.min(0xffff) as u16);
        if renew {
            wr32(f, TX_BOOTP + 12, self.addr);
        }
        f[TX_BOOTP + 28..TX_BOOTP + 34].copy_from_slice(&self.mac);
        wr32(f, TX_BOOTP + 236, DHCP_COOKIE);

        // At most 33 option bytes, the BOOTP minimum leaves room for 60.
        let mut o = TX_OPTS;
        let msg = if discover {
            DHCP_DISCOVER
        } else {
            DHCP_REQUEST
        };
        opt(f, &mut o, &[53, 1, msg, 61, 7, 1]);
        opt(f, &mut o, &self.mac);
        if self.state == TetherState::Request {
            opt(f, &mut o, &[50, 4]);
            opt(f, &mut o, &self.offer_addr.to_be_bytes());
            opt(f, &mut o, &[54, 4]);
            opt(f, &mut o, &self.server.to_be_bytes());
        }
        if discover {
            opt(f, &mut o, &[57, 2]);
            opt(f, &mut o, &(TETHER_MTU as u16).to_be_bytes());
        }
        opt(f, &mut o, &[55, 6, 1, 3, 51, 54, 58, 59, 255]);

        let ck = udp_csum(&f[TX_IP..TX_UDP], &f[TX_UDP..]);
        wr16(f, TX_UDP + 6, if ck != 0 { ck } else { 0xffff });
        if !discover {
            self.req_ms = now;
        }
        if host.tx(&self.tx) {
            bump(&mut self.stats.dhcp_tx);
        }
    }

    fn dhcp_xmit<H: TetherHost>(&mut self, host: &mut H, now: u32) {
        self.dhcp_send(host, now);
        self.tries = self.tries.saturating_add(1);
        self.timer_ms = now.wrapping_add(backoff_ms(host, self.tries));
    }

    // Forgets lease, gateway and offer. Returns true when a lease was held; the caller reports the loss with lease_lost.
    fn forget(&mut self) -> bool {
        let had = self.held();

        self.state = TetherState::Down;
        self.addr = 0;
        self.mask = 0;
        self.gw = 0;
        self.server = 0;
        self.offer_addr = 0;
        self.gw_mac_ok = false;
        self.gw_seen = false;
        self.arp_wait = false;
        self.rebind = false;
        self.arp_missed = 0;
        self.tries = 0;
        had
    }

    // A new xid here means nothing still in flight from the previous exchange can match.
    fn discover_start<H: TetherHost>(&mut self, host: &mut H, now: u32, delay: u32) -> bool {
        let had = self.forget();

        self.state = TetherState::Discover;
        self.xid = host.rnd();
        self.timer_ms = now.wrapping_add(delay);
        had
    }

    fn lease_lost<H: TetherHost>(&mut self, host: &mut H) {
        bump(&mut self.stats.lease_lost);
        host.lease(self, 0, 0, 0);
    }

    fn dhcp_fail<H: TetherHost>(&mut self, host: &mut H, now: u32) {
        self.fails = self.fails.saturating_add(1);
        // The backoff draws its random number before the new xid, as in C.
        let delay = backoff_ms(host, self.fails);
        if self.discover_start(host, now, delay) {
            self.lease_lost(host);
        }
    }

    fn lease_ok<H: TetherHost>(&self, host: &H, addr: u32, o: &DhcpOpts) -> bool {
        const NEED: u8 = O_MASK | O_ROUTER | O_LEASE;
        let mask = o.mask;
        let gw = o.router;
        let hostbits = !mask;
        let net = addr & mask;

        if o.have & NEED != NEED || o.lease < LEASE_MIN_S {
            return false;
        }
        if !host_ok(addr) || !host_ok(gw) {
            return false;
        }
        // Contiguous, /16 to /30.
        if hostbits & hostbits.wrapping_add(1) != 0 || !(0xffff_0000..=0xffff_fffc).contains(&mask)
        {
            return false;
        }
        if gw & mask != net || gw == addr {
            return false;
        }
        // Renewals are sent to the server id, so it must be on the tether too.
        if o.have & O_SERVER == 0 || o.server & mask != net {
            return false;
        }
        if addr & hostbits == 0
            || addr & hostbits == hostbits
            || gw & hostbits == 0
            || gw & hostbits == hostbits
        {
            return false;
        }
        host.forbidden().iter().all(|f| {
            let fnet = f.net & f.mask;
            net & f.mask != fnet && fnet & mask != net
        })
    }

    fn dhcp_ack<H: TetherHost>(&mut self, host: &mut H, addr: u32, o: &DhcpOpts, now: u32) {
        let had = self.held();
        let new_gw = !had || o.router != self.gw;
        let changed = new_gw || addr != self.addr || o.mask != self.mask;

        if !self.lease_ok(host, addr, o) {
            bump(&mut self.stats.lease_refused);
            self.dhcp_fail(host, now);
            return;
        }
        let lease = o.lease.min(LEASE_MAX_S);
        let mut t1 = if o.have & O_T1 != 0 { o.t1 } else { lease / 2 };
        let mut t2 = if o.have & O_T2 != 0 {
            o.t2
        } else {
            lease * 7 / 8
        };
        if t1 == 0 || t1 >= t2 || t2 >= lease {
            t1 = lease / 2;
            t2 = lease * 7 / 8;
        }
        self.state = TetherState::Bound;
        self.rebind = false;
        self.fails = 0;
        self.addr = addr;
        self.mask = o.mask;
        self.gw = o.router;
        self.lease_start_ms = self.req_ms;
        // All three are below LEASE_MAX_S seconds, so the products fit.
        self.lease_ms = lease * 1000;
        self.t1_ms = t1 * 1000;
        self.t2_ms = t2 * 1000;
        if new_gw {
            self.arp_start(host, now);
        }
        if changed {
            bump(&mut self.stats.leases);
            host.lease(self, self.addr, self.mask, self.gw);
        }
    }

    fn dhcp_rx<H: TetherHost>(&mut self, host: &mut H, b: &[u8], now: u32) {
        if !self.dhcp_use(host, b, now) {
            bump(&mut self.stats.dhcp_bad);
        }
    }

    // False for a reply that is malformed or does not match our exchange. A reply that is merely ignored is true.
    fn dhcp_use<H: TetherHost>(&mut self, host: &mut H, b: &[u8], now: u32) -> bool {
        if b.len() < BOOTP_HDR
            || b[0] != 2
            || b[1] != 1
            || b[2] != 6
            || rd32(b, 4) != self.xid
            || b[28..34] != self.mac
            || rd32(b, 236) != DHCP_COOKIE
        {
            return false;
        }
        let Some(o) = dhcp_parse(&b[BOOTP_HDR..]) else {
            return false;
        };
        if o.have & O_TYPE == 0 {
            return false;
        }
        let yiaddr = rd32(b, 16);
        match self.state {
            TetherState::Discover => {
                // tries is zero until our DISCOVER has gone out.
                if o.typ != DHCP_OFFER || self.tries == 0 {
                    return true;
                }
                if o.have & O_SERVER == 0 || yiaddr == 0 {
                    return false;
                }
                self.offer_addr = yiaddr;
                self.server = o.server;
                self.state = TetherState::Request;
                self.tries = 0;
                self.dhcp_xmit(host, now);
                true
            }
            TetherState::Request | TetherState::Renew => {
                if o.typ != DHCP_ACK && o.typ != DHCP_NAK {
                    return true;
                }
                if o.have & O_SERVER == 0 || o.server != self.server {
                    return false;
                }
                if o.typ == DHCP_NAK {
                    self.dhcp_fail(host, now);
                    return true;
                }
                let want = if self.state == TetherState::Request {
                    self.offer_addr
                } else {
                    self.addr
                };
                if yiaddr != want {
                    return false;
                }
                self.dhcp_ack(host, yiaddr, &o, now);
                true
            }
            _ => true,
        }
    }

    fn ip_rx<H: TetherHost>(&mut self, host: &mut H, rx: &mut [u8; RX_LEN], ip: &[u8], now: u32) {
        if !self.ip_use(host, rx, ip, now) {
            bump(&mut self.stats.rx_dropped);
        }
    }

    // False when the packet failed a check or matched nothing.
    fn ip_use<H: TetherHost>(
        &mut self,
        host: &mut H,
        rx: &mut [u8; RX_LEN],
        ip: &[u8],
        now: u32,
    ) -> bool {
        let avail = ip.len();
        if avail < IP_HDR || ip[0] >> 4 != 4 {
            return false;
        }
        let ihl = usize::from(ip[0] & 15) * 4;
        let tot = usize::from(rd16(ip, 2));
        if ihl < IP_HDR || ihl > avail || tot < ihl || tot > avail {
            return false;
        }
        if csum_fold(csum_add(0, &ip[..ihl])) != 0 {
            return false;
        }
        // MF or a fragment offset.
        if rd16(ip, 6) & 0x3fff != 0 {
            return false;
        }
        let dst = rd32(ip, 16);

        if ip[9] == IP_UDP && tot - ihl >= UDP_HDR {
            let udp = &ip[ihl..tot];
            let ulen = usize::from(rd16(udp, 4));
            let dport = rd16(udp, 2);
            let dhcp = rd16(udp, 0) == DHCP_SERVER_PORT && dport == DHCP_CLIENT_PORT;
            let tel_port = host.telemetry_port();
            let tel = !dhcp
                && tel_port != 0
                && dport == tel_port
                && self.held()
                && rd32(ip, 12) == self.gw
                && (dst == 0xffff_ffff || dst == (self.addr | !self.mask));

            if dhcp || tel {
                let ok = ulen >= UDP_HDR
                    && ulen <= udp.len()
                    && (rd16(udp, 6) == 0 || udp_csum(ip, &udp[..ulen]) == 0);
                if dhcp {
                    bump(&mut self.stats.dhcp_rx);
                    if ok {
                        self.dhcp_rx(host, &udp[UDP_HDR..ulen], now);
                    } else {
                        bump(&mut self.stats.dhcp_bad);
                    }
                    return true;
                }
                if !ok {
                    return false;
                }
                host.telemetry(self, &udp[UDP_HDR..ulen]);
                return true;
            }
        }
        if !self.held() || dst != self.addr {
            return false;
        }
        // The copy sits behind headroom so the host can rewrite it and hand it to send_ip. tot is at most the MTU.
        rx[RX_PKT..RX_PKT + tot].copy_from_slice(&ip[..tot]);
        host.ip_in(self, rx, RX_PKT, tot);
        true
    }

    fn link_up<H: TetherHost>(&mut self, host: &mut H, mac: &[u8; 6], now: u32) {
        self.fails = 0;
        self.mac = *mac;
        let had = self.discover_start(host, now, 0);
        self.timer_ms = now.wrapping_add(host.rnd() % 1001);
        if had {
            self.lease_lost(host);
        }
    }

    fn link_down<H: TetherHost>(&mut self, host: &mut H) {
        self.fails = 0;
        if self.forget() {
            self.lease_lost(host);
        }
    }

    fn tick<H: TetherHost>(&mut self, host: &mut H, now: u32) {
        let mut lost = false;

        if self.state == TetherState::Down {
            return;
        }
        if self.held() {
            let age = since(now, self.lease_start_ms);

            if age >= self.lease_ms {
                lost = self.discover_start(host, now, 0);
            } else if self.state == TetherState::Bound && age >= self.t1_ms {
                self.state = TetherState::Renew;
                self.xid = host.rnd();
                self.tries = 0;
                self.start_ms = now;
                self.timer_ms = now;
            }
            if self.state == TetherState::Renew && !self.rebind && age >= self.t2_ms {
                self.rebind = true;
                self.tries = 0;
                self.timer_ms = now;
            }
        }
        if self.state == TetherState::Request
            && self.tries >= REQUEST_TRIES
            && due(now, self.timer_ms)
        {
            self.discover_start(host, now, 0);
        }
        if self.state != TetherState::Bound && due(now, self.timer_ms) {
            self.dhcp_xmit(host, now);
        }
        if self.held() {
            self.arp_tick(host, now);
        }
        if lost {
            self.lease_lost(host);
        }
    }
}

impl Tether {
    /// Link down, no lease.
    pub const fn new() -> Self {
        Tether {
            link: TetherLink::new(),
            rx: RxBuf([0; RX_LEN]),
        }
    }

    /// Link came up with this host MAC (given by the phone through RNDIS). Restarts DHCP from scratch.
    pub fn link_up<H: TetherHost>(&mut self, host: &mut H, mac: &[u8; 6], now_ms: u32) {
        self.link.link_up(host, mac, now_ms);
    }

    pub fn link_down<H: TetherHost>(&mut self, host: &mut H) {
        self.link.link_down(host);
    }

    /// One Ethernet frame from the phone.
    pub fn rx<H: TetherHost>(&mut self, host: &mut H, frame: &[u8], now_ms: u32) {
        let link = &mut self.link;

        bump(&mut link.stats.rx_frames);
        if link.state == TetherState::Down
            || frame.len() < ETH_HDR
            || frame.len() > TETHER_FRAME_MAX
            || (frame[..6] != link.mac && !mac_bcast(frame))
        {
            bump(&mut link.stats.rx_dropped);
            return;
        }
        match rd16(frame, 12) {
            ETH_ARP => link.arp_rx(host, frame, now_ms),
            ETH_IP4 => link.ip_rx(host, &mut self.rx.0, &frame[ETH_HDR..], now_ms),
            _ => bump(&mut link.stats.rx_dropped),
        }
    }

    /// Timers: DHCP retransmit/renew/expiry, gateway ARP refresh. Call every 100 ms or so.
    pub fn tick<H: TetherHost>(&mut self, host: &mut H, now_ms: u32) {
        self.link.tick(host, now_ms);
    }

    /// See TetherLink::send_ip.
    pub fn send_ip<H: TetherHost>(
        &mut self,
        host: &mut H,
        buf: &mut [u8],
        off: usize,
        len: usize,
    ) -> bool {
        self.link.send_ip(host, buf, off, len)
    }

    /// The part a callback gets: accessors and send_ip.
    pub fn link(&self) -> &TetherLink {
        &self.link
    }

    pub fn state(&self) -> TetherState {
        self.link.state()
    }

    pub fn addr(&self) -> u32 {
        self.link.addr()
    }

    pub fn gw(&self) -> u32 {
        self.link.gw()
    }

    pub fn gw_age_ms(&self, now_ms: u32) -> u32 {
        self.link.gw_age_ms(now_ms)
    }

    pub fn stats(&self) -> &TetherStats {
        self.link.stats()
    }
}

impl Default for Tether {
    fn default() -> Self {
        Self::new()
    }
}
