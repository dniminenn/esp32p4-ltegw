//! Source NAT between the WireGuard tunnel ("tun") and the tethered phone ("wan"): TCP, UDP and ICMP echo
//! only. No allocation: all state is in the caller's Nat. API addresses and ports are host order.
#![forbid(unsafe_code)]

use crate::pktutil::{csum_add, csum_fold, csum_upd16, csum_upd32, rd16, rd32, wr16, wr32};
use crate::tether::TetherPrefix;

pub const NAT_MAX_FLOWS: usize = 4096; // power of two
/// Longest hash chain. A new flow whose chain is full is refused, so a lookup never walks further than this.
pub const NAT_CHAIN_MAX: u32 = 16;
/// The two keys of a flow: (proto, port[side], remote, rport).
pub const NAT_TUN: usize = 0;
pub const NAT_WAN: usize = 1;
/// Largest ICMP error the NAT builds: its two headers and a quoted IPv4 header of up to 60 bytes with 8 more.
pub const NAT_REPLY_MAX: usize = 28 + 60 + 8;

const NIL: u16 = 0xffff;
const MASK: usize = NAT_MAX_FLOWS - 1;
const EVICT_SCAN: u32 = 64;
const SWEEP_SLICE: u32 = 512;
const PORT_TRIES: u32 = 16;
const PORT_LO: u32 = 32768;
const PORT_N: u32 = 28232; // 32768..60999

/// Smallest next-hop MTU an ICMP error from the phone may carry into the tunnel.
const ICMP_MTU_MIN: u16 = 576;
const T_SHORT_MS: u32 = 30000;
const T_UDP_MS: u32 = 120_000;
const T_TCP_MS: u32 = 7_800_000;
const TOOBIG_GAP_MS: u32 = 1000;

const P_ICMP: u8 = 1;
const P_TCP: u8 = 6;
const P_UDP: u8 = 17;

const TH_FIN: u8 = 0x01;
const TH_SYN: u8 = 0x02;
const TH_RST: u8 = 0x04;
const TH_ACK: u8 = 0x10;
const TH_OPEN: u8 = TH_SYN | TH_ACK | TH_FIN | TH_RST;

const ST_SYN_OUT: u8 = 0x01;
const ST_SYN_IN: u8 = 0x02;
const ST_FIN_OUT: u8 = 0x04;
const ST_FIN_IN: u8 = 0x08;
const ST_RST: u8 = 0x10;
const ST_TOOBIG: u8 = 0x20;
const ST_SYN_BOTH: u8 = ST_SYN_OUT | ST_SYN_IN;
const ST_FIN_BOTH: u8 = ST_FIN_OUT | ST_FIN_IN;
const ST_REPLIED: u8 = ST_SYN_IN; // UDP: a datagram came back

const _: () = assert!(NAT_MAX_FLOWS & MASK == 0 && NAT_MAX_FLOWS < 0xffff);
const _: () =
    assert!(EVICT_SCAN as usize <= NAT_MAX_FLOWS && SWEEP_SLICE as usize <= NAT_MAX_FLOWS);
const _: () = assert!(size_of::<NatFlow>() <= 32);

/// The numbers of nat_cfg_t.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NatCfg {
    /// The only inner source address accepted from the tunnel.
    pub tun_src: u32,
    /// Largest IPv4 packet the tunnel carries.
    pub tun_mtu: u16,
    /// TCP MSS ceiling written into SYNs both ways.
    pub mss: u16,
    /// Networks the phone may not speak from when it sends an ICMP error into the tunnel. A prefix with a zero
    /// mask is unused.
    pub forbidden: [TetherPrefix; 3],
}

/// Random source for port choice and the hash seed.
pub trait NatRng {
    /// None when there is no source: the NAT then steps its own linear generator, as with a null rnd in C.
    fn rnd(&mut self) -> Option<u32>;
}

/// No random source.
pub struct NoRng;

impl NatRng for NoRng {
    fn rnd(&mut self) -> Option<u32> {
        None
    }
}

/// An ICMP error built by the NAT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NatReply {
    buf: [u8; NAT_REPLY_MAX],
    len: usize,
}

impl NatReply {
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Drop,
    /// Rewritten in place. The value is the length to send on.
    Fwd(usize),
    /// An ICMP error to send back to where the packet came from.
    Reply(NatReply),
}

/// Same layout as nat_stats_t. drop_out and drop_in count every packet that was not forwarded; the other drop_*
/// and toobig give the reason.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NatStats {
    pub out_pkts: u64,
    pub out_bytes: u64,
    pub in_pkts: u64,
    pub in_bytes: u64,
    pub drop_out: u64,
    pub drop_in: u64,
    pub drop_unsolicited: u64,
    pub drop_frag: u64,
    pub drop_full: u64,
    pub toobig: u64,
    pub flows_created: u64,
    pub flows_evicted: u64,
    pub flows_active: u32,
}

/// Same layout as nat_flow_t.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct NatFlow {
    pub(crate) remote: u32,    // remote address
    pub(crate) last_ms: u32,   // time of the last forwarded packet
    pub(crate) toobig_ms: u32, // time of the last fragmentation-needed reply
    pub(crate) rport: u16,     // remote port, 0 for ICMP echo
    pub(crate) port: [u16; 2], // source port or echo id on each side
    pub(crate) next: [u16; 2], // hash chain links; next[NAT_TUN] also links the free list
    pub(crate) proto: u8,      // 0 marks a free entry
    pub(crate) state: u8,
}

const FREE_FLOW: NatFlow = NatFlow {
    remote: 0,
    last_ms: 0,
    toobig_ms: 0,
    rport: 0,
    port: [0; 2],
    next: [0; 2],
    proto: 0,
    state: 0,
};

/// Same layout as nat_t after its cfg member.
#[repr(C)]
pub struct Nat {
    pub(crate) wan_ip: u32,
    pub(crate) seed: [u32; 2],
    pub(crate) rnd_state: u32,
    pub(crate) free_head: u16,
    pub(crate) evict_hand: u16,
    pub(crate) sweep_pos: u16,
    pub(crate) stats: NatStats,
    pub(crate) head: [[u16; NAT_MAX_FLOWS]; 2],
    pub(crate) flows: [NatFlow; NAT_MAX_FLOWS],
}

// A validated IPv4 packet. Everything up to tot is inside the buffer, and so is the whole transport header.
struct Pkt {
    ihl: usize,
    tot: usize,
    l4len: usize,
    src: u32,
    dst: u32,
    proto: u8,
}

fn sipround(v: &mut [u32; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(5);
    v[1] ^= v[0];
    v[0] = v[0].rotate_left(16);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(8);
    v[3] ^= v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(7);
    v[3] ^= v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13);
    v[1] ^= v[2];
    v[2] = v[2].rotate_left(16);
}

// Bucket of a flow key: HalfSipHash-1-3 under the boot seed, so the far side cannot aim at one chain.
// Must stay bit for bit the nat_hash of nat.h.
fn hash(seed: &[u32; 2], side: usize, proto: u8, port: u16, remote: u32, rport: u16) -> usize {
    let m = [
        remote,
        (u32::from(rport) << 16) | u32::from(port),
        ((side as u32) << 8) | u32::from(proto),
        12 << 24,
    ];
    let mut v = [
        seed[0],
        seed[1],
        0x6c79_6765 ^ seed[0],
        0x7465_6462 ^ seed[1],
    ];
    for x in m {
        v[3] ^= x;
        sipround(&mut v);
        v[0] ^= x;
    }
    v[2] ^= 0xff;
    for _ in 0..3 {
        sipround(&mut v);
    }
    (v[1] ^ v[3]) as usize & MASK
}

fn tcp_closing(f: &NatFlow) -> bool {
    f.state & ST_RST != 0 || f.state & ST_FIN_BOTH == ST_FIN_BOTH
}

fn tcp_established(f: &NatFlow) -> bool {
    f.proto == P_TCP && f.state & ST_SYN_BOTH == ST_SYN_BOTH && !tcp_closing(f)
}

fn flow_timeout(f: &NatFlow) -> u32 {
    if tcp_established(f) {
        return T_TCP_MS;
    }
    if f.proto == P_UDP && f.state & ST_REPLIED != 0 {
        return T_UDP_MS;
    }
    T_SHORT_MS
}

// Idle time. A clock reading taken just before the flow's last packet counts as zero, not as 49 days.
fn flow_age(f: &NatFlow, now: u32) -> u32 {
    let age = now.wrapping_sub(f.last_ms);
    if age < 0x8000_0000 { age } else { 0 }
}

fn flow_expired(f: &NatFlow, now: u32) -> bool {
    flow_age(f, now) >= flow_timeout(f)
}

fn bump(c: &mut u64) {
    *c = c.wrapping_add(1);
}

// Writes a 16-bit value at any offset from the start of a transport header and keeps the checksum at ck valid.
// At an odd offset the two checksum words it straddles must both be inside the header.
fn put16_csum(base: &mut [u8], off: usize, v: u16, ck: usize) {
    let a = off & !1;
    let odd = off & 1 != 0;
    let old0 = rd16(base, a);
    let old1 = if odd { rd16(base, a + 2) } else { 0 };
    wr16(base, off, v);
    let new0 = rd16(base, a);
    csum_upd16(base, ck, old0, new0);
    if odd {
        let new1 = rd16(base, a + 2);
        csum_upd16(base, ck, old1, new1);
    }
}

// Clamps every MSS option of a SYN. Returns false when the options are malformed; the segment must then be dropped.
// tcp holds the whole header: parse checked the data offset against the segment.
fn tcp_clamp_mss(tcp: &mut [u8], mss: u16) -> bool {
    let doff = usize::from(tcp[12] >> 4) * 4;
    let mut i = 20;
    while i < doff {
        if tcp[i] == 0 {
            break;
        }
        if tcp[i] == 1 {
            i += 1;
            continue;
        }
        if doff - i < 2 {
            return false;
        }
        let optlen = usize::from(tcp[i + 1]);
        if optlen < 2 || optlen > doff - i {
            return false;
        }
        if tcp[i] == 2 {
            if optlen != 4 {
                return false;
            }
            // doff is a multiple of 4, so an option at odd i ends before doff - 1 and tcp[i + 4] exists.
            if rd16(tcp, i + 2) > mss {
                put16_csum(tcp, i + 2, mss, 16);
            }
        }
        i += optlen;
    }
    true
}

fn set_addr(ip: &mut [u8], off: usize, addr: u32) {
    let old = rd32(ip, off);
    csum_upd32(ip, 10, old, addr);
    wr32(ip, off, addr);
}

fn dec_ttl(ip: &mut [u8]) {
    let old = rd16(ip, 8);
    ip[8] = ip[8].wrapping_sub(1);
    let new = rd16(ip, 8);
    csum_upd16(ip, 10, old, new);
}

// Rewrites the source (or destination) address and port or echo id with all checksums. l4 is the offset of the
// transport header in ip. avail is the number of transport bytes present, at least 8; a quoted TCP header may stop
// before its checksum.
fn rewrite(ip: &mut [u8], l4: usize, avail: usize, proto: u8, src: bool, addr: u32, port: u16) {
    let aoff = if src { 12 } else { 16 };
    let old_addr = rd32(ip, aoff);
    let pp = l4 + if src { 0 } else { 2 };
    set_addr(ip, aoff, addr);
    if proto == P_ICMP {
        let old_id = rd16(ip, l4 + 4);
        csum_upd16(ip, l4 + 2, old_id, port);
        wr16(ip, l4 + 4, port);
        return;
    }
    let mut ck = None;
    if proto == P_TCP && avail >= 18 {
        ck = Some(l4 + 16);
    }
    if proto == P_UDP && rd16(ip, l4 + 6) != 0 {
        ck = Some(l4 + 6);
    }
    let old_port = rd16(ip, pp);
    wr16(ip, pp, port);
    let Some(ck) = ck else {
        return;
    };
    csum_upd32(ip, ck, old_addr, addr);
    csum_upd16(ip, ck, old_port, port);
    if proto == P_UDP && rd16(ip, ck) == 0 {
        wr16(ip, ck, 0xffff);
    }
}

impl Nat {
    /// An empty NAT with an unseeded hash that drops everything. Call init, then set_wan.
    pub const fn new() -> Self {
        Nat {
            wan_ip: 0,
            seed: [0; 2],
            rnd_state: 0,
            free_head: 0,
            evict_hand: 0,
            sweep_pos: 0,
            stats: NatStats {
                out_pkts: 0,
                out_bytes: 0,
                in_pkts: 0,
                in_bytes: 0,
                drop_out: 0,
                drop_in: 0,
                drop_unsolicited: 0,
                drop_frag: 0,
                drop_full: 0,
                toobig: 0,
                flows_created: 0,
                flows_evicted: 0,
                flows_active: 0,
            },
            head: [[0; NAT_MAX_FLOWS]; 2],
            flows: [FREE_FLOW; NAT_MAX_FLOWS],
        }
    }

    // Flow indexes come from the table itself and are below NAT_MAX_FLOWS; the mask keeps a damaged one in bounds.
    fn flow(&self, idx: u16) -> &NatFlow {
        debug_assert!(usize::from(idx) < NAT_MAX_FLOWS);
        &self.flows[usize::from(idx) & MASK]
    }

    fn flow_mut(&mut self, idx: u16) -> &mut NatFlow {
        debug_assert!(usize::from(idx) < NAT_MAX_FLOWS);
        &mut self.flows[usize::from(idx) & MASK]
    }

    fn rnd<R: NatRng>(&mut self, rng: &mut R) -> u32 {
        if let Some(v) = rng.rnd() {
            return v;
        }
        self.rnd_state = self
            .rnd_state
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223);
        self.rnd_state >> 8
    }

    fn table_reset(&mut self) {
        for side in &mut self.head {
            side.fill(NIL);
        }
        for (i, f) in self.flows.iter_mut().enumerate() {
            f.proto = 0;
            f.next[NAT_TUN] = if i + 1 < NAT_MAX_FLOWS {
                (i + 1) as u16
            } else {
                NIL
            };
        }
        self.free_head = 0;
        self.stats.flows_active = 0;
    }

    fn chain_unlink(&mut self, side: usize, idx: u16) {
        let f = *self.flow(idx);
        let bucket = hash(&self.seed, side, f.proto, f.port[side], f.remote, f.rport);
        // The link being looked at: the bucket head, or the next field of the flow in prev.
        let mut prev: Option<u16> = None;
        for _ in 0..NAT_CHAIN_MAX {
            let cur = match prev {
                None => self.head[side][bucket],
                Some(p) => self.flow(p).next[side],
            };
            if cur == NIL {
                return;
            }
            if cur == idx {
                match prev {
                    None => self.head[side][bucket] = f.next[side],
                    Some(p) => self.flow_mut(p).next[side] = f.next[side],
                }
                return;
            }
            prev = Some(cur);
        }
    }

    fn flow_free(&mut self, idx: u16) {
        self.chain_unlink(NAT_TUN, idx);
        self.chain_unlink(NAT_WAN, idx);
        let free_head = self.free_head;
        let f = self.flow_mut(idx);
        f.proto = 0;
        f.next[NAT_TUN] = free_head;
        self.free_head = idx;
        self.stats.flows_active = self.stats.flows_active.wrapping_sub(1);
    }

    // Returns the live flow with this key or NIL, and whether the key's chain can take another entry.
    fn flow_find(
        &mut self,
        side: usize,
        proto: u8,
        port: u16,
        remote: u32,
        rport: u16,
        now: u32,
    ) -> (u16, bool) {
        let mut idx = self.head[side][hash(&self.seed, side, proto, port, remote, rport)];
        let mut depth = 0;
        while idx != NIL && depth < NAT_CHAIN_MAX {
            let f = *self.flow(idx);
            if f.proto == proto && f.port[side] == port && f.remote == remote && f.rport == rport {
                if !flow_expired(&f, now) {
                    return (idx, true);
                }
                self.flow_free(idx);
                return (NIL, true);
            }
            idx = f.next[side];
            depth += 1;
        }
        (NIL, depth < NAT_CHAIN_MAX)
    }

    // Takes an entry off the free list, first evicting from the next EVICT_SCAN entries when the table is full.
    fn flow_alloc(&mut self, now: u32) -> u16 {
        if self.free_head == NIL {
            let mut victim = NIL;
            let mut victim_age = 0;
            let mut expired = false;
            let mut i = 0;
            while i < EVICT_SCAN && !expired {
                let idx = self.evict_hand;
                self.evict_hand = ((usize::from(idx) + 1) & MASK) as u16;
                let f = *self.flow(idx);
                let age = flow_age(&f, now);
                if age >= flow_timeout(&f) {
                    victim = idx;
                    expired = true;
                } else if !tcp_established(&f) && (victim == NIL || age > victim_age) {
                    victim = idx;
                    victim_age = age;
                }
                i += 1;
            }
            if victim == NIL {
                return NIL;
            }
            if !expired {
                bump(&mut self.stats.flows_evicted);
            }
            self.flow_free(victim);
        }
        let idx = self.free_head;
        self.free_head = self.flow(idx).next[NAT_TUN];
        idx
    }

    // tun_room is what flow_find said about the tunnel-side chain of this key.
    #[allow(clippy::too_many_arguments)]
    fn flow_create<R: NatRng>(
        &mut self,
        rng: &mut R,
        proto: u8,
        tport: u16,
        remote: u32,
        rport: u16,
        now: u32,
        tun_room: bool,
    ) -> u16 {
        if !tun_room {
            bump(&mut self.stats.drop_full);
            return NIL;
        }
        let idx = self.flow_alloc(now);
        if idx == NIL {
            bump(&mut self.stats.drop_full);
            return NIL;
        }
        // Keep the client's port unless a flow to the same remote holds it on the wan side.
        let mut wport = tport;
        let mut tries = 0;
        loop {
            let (found, room) = self.flow_find(NAT_WAN, proto, wport, remote, rport, now);
            if found == NIL && room {
                break;
            }
            if tries == PORT_TRIES {
                let free_head = self.free_head;
                self.flow_mut(idx).next[NAT_TUN] = free_head;
                self.free_head = idx;
                bump(&mut self.stats.drop_full);
                return NIL;
            }
            wport = (PORT_LO + self.rnd(rng) % PORT_N) as u16;
            tries += 1;
        }
        let mut f = NatFlow {
            remote,
            last_ms: now,
            toobig_ms: 0,
            rport,
            port: [tport, wport],
            next: [NIL; 2],
            proto,
            state: 0,
        };
        for side in [NAT_TUN, NAT_WAN] {
            let bucket = hash(&self.seed, side, proto, f.port[side], remote, rport);
            f.next[side] = self.head[side][bucket];
            self.head[side][bucket] = idx;
        }
        *self.flow_mut(idx) = f;
        self.stats.flows_active = self.stats.flows_active.wrapping_add(1);
        bump(&mut self.stats.flows_created);
        idx
    }

    fn parse(&mut self, pkt: &[u8]) -> Option<Pkt> {
        let len = pkt.len();
        if len < 20 || pkt[0] >> 4 != 4 {
            return None;
        }
        let ihl = usize::from(pkt[0] & 15) * 4;
        let tot = usize::from(rd16(pkt, 2));
        if ihl < 20 || ihl > len || tot < ihl || tot > len {
            return None;
        }
        if csum_fold(csum_add(0, &pkt[..ihl])) != 0 {
            return None;
        }
        if rd16(pkt, 6) & 0x3fff != 0 {
            bump(&mut self.stats.drop_frag);
            return None;
        }
        if pkt[8] <= 1 {
            return None;
        }
        let p = Pkt {
            ihl,
            tot,
            l4len: tot - ihl,
            src: rd32(pkt, 12),
            dst: rd32(pkt, 16),
            proto: pkt[9],
        };
        let l4 = &pkt[ihl..tot];
        let ok = match p.proto {
            P_TCP => l4.len() >= 20 && l4[12] >> 4 >= 5 && usize::from(l4[12] >> 4) * 4 <= l4.len(),
            P_UDP => l4.len() >= 8 && rd16(l4, 4) >= 8 && usize::from(rd16(l4, 4)) <= l4.len(),
            P_ICMP => l4.len() >= 8,
            _ => false,
        };
        ok.then_some(p)
    }

    /// Seeds the hash from rng and empties the table and the counters. The wan address is cleared too.
    pub fn init<R: NatRng>(&mut self, rng: &mut R) {
        self.wan_ip = 0;
        self.rnd_state = 0;
        self.evict_hand = 0;
        self.sweep_pos = 0;
        self.stats = NatStats::default();
        self.flows.fill(FREE_FLOW);
        self.seed[0] = self.rnd(rng);
        self.seed[1] = self.rnd(rng);
        self.table_reset();
    }

    /// Tether address in host order, 0 when the phone link is down. Any change drops every flow.
    pub fn set_wan(&mut self, wan_ip: u32) {
        if wan_ip == self.wan_ip {
            return;
        }
        self.wan_ip = wan_ip;
        self.table_reset();
    }

    fn out_dst_ok(&self, cfg: &NatCfg, dst: u32) -> bool {
        let top = dst >> 24;
        top != 0 && top != 127 && top < 224 && dst != self.wan_ip && dst != cfg.tun_src
    }

    /// Packet from the tunnel. Fwd: rewritten in place, the value is the length to send to the phone.
    /// No rule produces a Reply today. now_ms wraps; a value a little older than one already passed in is harmless.
    pub fn out<R: NatRng>(
        &mut self,
        cfg: &NatCfg,
        rng: &mut R,
        pkt: &mut [u8],
        now_ms: u32,
    ) -> Verdict {
        match self.out_fwd(cfg, rng, pkt, now_ms) {
            Some(tot) => {
                bump(&mut self.stats.out_pkts);
                self.stats.out_bytes = self.stats.out_bytes.wrapping_add(tot as u64);
                Verdict::Fwd(tot)
            }
            None => {
                bump(&mut self.stats.drop_out);
                Verdict::Drop
            }
        }
    }

    fn out_fwd<R: NatRng>(
        &mut self,
        cfg: &NatCfg,
        rng: &mut R,
        pkt: &mut [u8],
        now: u32,
    ) -> Option<usize> {
        let p = self.parse(pkt)?;
        if self.wan_ip == 0 || p.src != cfg.tun_src || !self.out_dst_ok(cfg, p.dst) {
            return None;
        }
        let l4 = p.ihl;
        let mut flags = 0;
        let idx = match p.proto {
            P_TCP => {
                flags = pkt[l4 + 13];
                if flags & TH_SYN != 0 && !tcp_clamp_mss(&mut pkt[l4..p.tot], cfg.mss) {
                    return None;
                }
                let sport = rd16(pkt, l4);
                let dport = rd16(pkt, l4 + 2);
                let (idx, room) = self.flow_find(NAT_TUN, P_TCP, sport, p.dst, dport, now);
                if idx == NIL && flags & TH_OPEN == TH_SYN {
                    self.flow_create(rng, P_TCP, sport, p.dst, dport, now, room)
                } else {
                    idx
                }
            }
            P_UDP => {
                let sport = rd16(pkt, l4);
                let dport = rd16(pkt, l4 + 2);
                let (idx, room) = self.flow_find(NAT_TUN, P_UDP, sport, p.dst, dport, now);
                if idx == NIL {
                    self.flow_create(rng, P_UDP, sport, p.dst, dport, now, room)
                } else {
                    idx
                }
            }
            _ => {
                if pkt[l4] != 8 || pkt[l4 + 1] != 0 {
                    return None;
                }
                let id = rd16(pkt, l4 + 4);
                let (idx, room) = self.flow_find(NAT_TUN, P_ICMP, id, p.dst, 0, now);
                if idx == NIL {
                    self.flow_create(rng, P_ICMP, id, p.dst, 0, now, room)
                } else {
                    idx
                }
            }
        };
        if idx == NIL {
            return None;
        }
        let wan_ip = self.wan_ip;
        let f = self.flow_mut(idx);
        if p.proto == P_TCP {
            // A fresh SYN on a closed flow is the client reusing its port.
            if flags & TH_OPEN == TH_SYN && tcp_closing(f) {
                f.state &= ST_TOOBIG;
            }
            if flags & TH_SYN != 0 {
                f.state |= ST_SYN_OUT;
            }
            if flags & TH_FIN != 0 {
                f.state |= ST_FIN_OUT;
            }
            if flags & TH_RST != 0 {
                f.state |= ST_RST;
            }
        }
        f.last_ms = now;
        let wport = f.port[NAT_WAN];
        rewrite(pkt, l4, p.l4len, p.proto, true, wan_ip, wport);
        dec_ttl(pkt);
        Some(p.tot)
    }

    // Turns an oversize packet of flow idx into a fragmentation-needed error for its sender, at most one a second
    // per flow.
    fn in_toobig(
        &mut self,
        cfg: &NatCfg,
        idx: u16,
        pkt: &[u8],
        p: &Pkt,
        reply_cap: usize,
        now: u32,
    ) -> Verdict {
        let quote = p.ihl + 8;
        let tot = 28 + quote;
        bump(&mut self.stats.toobig);
        if rd16(pkt, 6) & 0x4000 == 0 || tot > reply_cap {
            return Verdict::Drop;
        }
        let wan_ip = self.wan_ip;
        let f = self.flow_mut(idx);
        if f.state & ST_TOOBIG != 0 && now.wrapping_sub(f.toobig_ms) < TOOBIG_GAP_MS {
            return Verdict::Drop;
        }
        f.state |= ST_TOOBIG;
        f.toobig_ms = now;
        // ihl is at most 60, so the quote fits.
        let mut r = NatReply {
            buf: [0; NAT_REPLY_MAX],
            len: tot,
        };
        let b = &mut r.buf;
        b[28..tot].copy_from_slice(&pkt[..quote]);
        b[0] = 0x45;
        wr16(b, 2, tot as u16);
        b[6] = 0x40;
        b[8] = 64;
        b[9] = P_ICMP;
        wr32(b, 12, wan_ip);
        wr32(b, 16, p.src);
        let ck = csum_fold(csum_add(0, &b[..20]));
        wr16(b, 10, ck);
        b[20] = 3;
        b[21] = 4;
        wr16(b, 26, cfg.tun_mtu);
        let ck = csum_fold(csum_add(0, &b[20..tot]));
        wr16(b, 22, ck);
        Verdict::Reply(r)
    }

    // The live flow an ICMP error quotes, with the header length and protocol of the quoted packet e.
    fn quoted_flow(&mut self, e: &[u8], now: u32) -> Option<(u16, usize, u8)> {
        let elen = e.len();
        if elen < 28 || e[0] >> 4 != 4 {
            return None;
        }
        let eihl = usize::from(e[0] & 15) * 4;
        if eihl < 20 || eihl + 8 > elen || usize::from(rd16(e, 2)) < eihl + 8 {
            return None;
        }
        // This NAT never sends fragments, and a later fragment has no ports where the lookup would read them.
        if rd16(e, 6) & 0x3fff != 0 || rd32(e, 12) != self.wan_ip {
            return None;
        }
        let eproto = e[9];
        let remote = rd32(e, 16);
        let idx = if eproto == P_TCP || eproto == P_UDP {
            let (port, rport) = (rd16(e, eihl), rd16(e, eihl + 2));
            self.flow_find(NAT_WAN, eproto, port, remote, rport, now).0
        } else if eproto == P_ICMP && e[eihl] == 8 && e[eihl + 1] == 0 {
            let id = rd16(e, eihl + 4);
            self.flow_find(NAT_WAN, P_ICMP, id, remote, 0, now).0
        } else {
            NIL
        };
        (idx != NIL).then_some((idx, eihl, eproto))
    }

    // ICMP error from the wan side. The quoted packet must be one this NAT sent for a live flow.
    fn in_icmp_err(&mut self, cfg: &NatCfg, pkt: &mut [u8], p: &Pkt, now: u32) -> Verdict {
        let icmp = p.ihl;
        let quoted = icmp + 8;
        let Some((idx, eihl, eproto)) = self.quoted_flow(&pkt[quoted..p.tot], now) else {
            bump(&mut self.stats.drop_unsolicited);
            return Verdict::Drop;
        };
        // The phone may report from the Internet, not from the networks behind the board.
        if cfg
            .forbidden
            .iter()
            .any(|f| f.mask != 0 && p.src & f.mask == f.net & f.mask)
        {
            return Verdict::Drop;
        }
        // The checksum is recomputed below, so a corrupt message must not get that far.
        if csum_fold(csum_add(0, &pkt[icmp..p.tot])) != 0 {
            return Verdict::Drop;
        }
        if p.tot > usize::from(cfg.tun_mtu) {
            bump(&mut self.stats.toobig);
            return Verdict::Drop;
        }
        // A next-hop MTU outside what the tunnel can use would make the sender shrink to nothing or ignore it.
        if pkt[icmp] == 3 && pkt[icmp + 1] == 4 {
            let mtu = rd16(pkt, icmp + 6).max(ICMP_MTU_MIN).min(cfg.tun_mtu);
            wr16(pkt, icmp + 6, mtu);
        }
        let f = self.flow_mut(idx);
        f.last_ms = now;
        let tport = f.port[NAT_TUN];
        set_addr(pkt, 16, cfg.tun_src);
        dec_ttl(pkt);
        let elen = p.tot - quoted;
        rewrite(
            &mut pkt[quoted..p.tot],
            eihl,
            elen - eihl,
            eproto,
            true,
            cfg.tun_src,
            tport,
        );
        wr16(pkt, icmp + 2, 0);
        let ck = csum_fold(csum_add(0, &pkt[icmp..p.tot]));
        wr16(pkt, icmp + 2, ck);
        Verdict::Fwd(p.tot)
    }

    /// Packet from the phone addressed to the tether address. Fwd: rewritten in place, send the given length into
    /// the tunnel. Reply: an ICMP error to send to the phone; none is built that is longer than reply_cap.
    pub fn input(
        &mut self,
        cfg: &NatCfg,
        pkt: &mut [u8],
        reply_cap: usize,
        now_ms: u32,
    ) -> Verdict {
        let v = self.in_verdict(cfg, pkt, reply_cap, now_ms);
        match v {
            Verdict::Fwd(len) => {
                bump(&mut self.stats.in_pkts);
                self.stats.in_bytes = self.stats.in_bytes.wrapping_add(len as u64);
            }
            _ => bump(&mut self.stats.drop_in),
        }
        v
    }

    fn in_verdict(&mut self, cfg: &NatCfg, pkt: &mut [u8], reply_cap: usize, now: u32) -> Verdict {
        if self.wan_ip == 0 {
            return Verdict::Drop;
        }
        let Some(p) = self.parse(pkt) else {
            return Verdict::Drop;
        };
        // Options would travel into the tunnel with the packet.
        if p.ihl != 20 || p.dst != self.wan_ip {
            return Verdict::Drop;
        }
        let l4 = p.ihl;
        let mut idx = NIL;
        if p.proto == P_ICMP {
            let typ = pkt[l4];
            if typ == 3 || typ == 11 || typ == 12 {
                return self.in_icmp_err(cfg, pkt, &p, now);
            }
            if typ == 0 && pkt[l4 + 1] == 0 {
                let id = rd16(pkt, l4 + 4);
                idx = self.flow_find(NAT_WAN, P_ICMP, id, p.src, 0, now).0;
            }
        } else {
            let (port, rport) = (rd16(pkt, l4 + 2), rd16(pkt, l4));
            idx = self.flow_find(NAT_WAN, p.proto, port, p.src, rport, now).0;
        }
        if idx == NIL {
            bump(&mut self.stats.drop_unsolicited);
            return Verdict::Drop;
        }
        if p.tot > usize::from(cfg.tun_mtu) {
            return self.in_toobig(cfg, idx, pkt, &p, reply_cap, now);
        }
        if p.proto == P_TCP {
            let flags = pkt[l4 + 13];
            if flags & TH_SYN != 0 && !tcp_clamp_mss(&mut pkt[l4..p.tot], cfg.mss) {
                return Verdict::Drop;
            }
            let f = self.flow_mut(idx);
            if flags & TH_SYN != 0 {
                f.state |= ST_SYN_IN;
            }
            if flags & TH_FIN != 0 {
                f.state |= ST_FIN_IN;
            }
            if flags & TH_RST != 0 {
                f.state |= ST_RST;
            }
        } else if p.proto == P_UDP {
            self.flow_mut(idx).state |= ST_REPLIED;
        }
        let f = self.flow_mut(idx);
        f.last_ms = now;
        let tport = f.port[NAT_TUN];
        rewrite(pkt, l4, p.l4len, p.proto, false, cfg.tun_src, tport);
        dec_ttl(pkt);
        Verdict::Fwd(p.tot)
    }

    /// Expire flows. Call about once a second; each call sweeps one slice of the table.
    pub fn tick(&mut self, now_ms: u32) {
        for _ in 0..SWEEP_SLICE {
            let idx = self.sweep_pos;
            self.sweep_pos = ((usize::from(idx) + 1) & MASK) as u16;
            let f = *self.flow(idx);
            if f.proto != 0 && flow_expired(&f, now_ms) {
                self.flow_free(idx);
            }
        }
    }

    pub fn stats(&self) -> &NatStats {
        &self.stats
    }
}

impl Default for Nat {
    fn default() -> Self {
        Self::new()
    }
}
