//! The LTE probe: one ICMP echo through the phone, first 15 s
//! after a lease, then every probe_s seconds, with a 5 s timeout.

/// Bytes of an echo request packet: IPv4 header, ICMP header, payload.
pub const PROBE_LEN: usize = 20 + 8 + PAYLOAD;
const PAYLOAD: usize = 16;
pub const FIRST_MS: u32 = 15_000;
pub const TIMEOUT_US: i64 = 5_000_000;

// Ones-complement sum, folded and inverted (pktutil.h csum_add and csum_fold).
fn checksum(p: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for w in p.chunks(2) {
        let hi = w.first().copied().unwrap_or(0);
        let lo = w.get(1).copied().unwrap_or(0);
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([hi, lo])));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn be16(p: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*p.get(at)?, *p.get(at + 1)?]))
}

fn be32(p: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *p.get(at)?,
        *p.get(at + 1)?,
        *p.get(at + 2)?,
        *p.get(at + 3)?,
    ]))
}

/// What the probe needs from the settings and the tether, at the moment of the call.
#[derive(Clone, Copy, Debug)]
pub struct Cfg {
    pub probe_ip: u32,
    pub probe_s: u16,
    /// The tether holds a lease.
    pub bound: bool,
}

#[derive(Clone, Debug)]
pub struct Probe {
    id: u16,
    seq: u16,
    pending: bool,
    ok: i32,
    sent_us: i64,
    rtt_us: u32,
    next_ms: u32,
    armed: bool,
}

impl Probe {
    /// id is random, chosen once at start.
    pub const fn new(id: u16) -> Probe {
        Probe {
            id,
            seq: 0,
            pending: false,
            ok: -1,
            sent_us: 0,
            rtt_us: 0,
            next_ms: 0,
            armed: false,
        }
    }

    /// -1 before the first probe finished, 0 after a loss, 1 after an answer.
    pub fn ok(&self) -> i32 {
        self.ok
    }

    pub fn rtt_us(&self) -> u32 {
        self.rtt_us
    }

    pub fn pending(&self) -> bool {
        self.pending
    }

    /// The lease changed (addr 0: lost). Restarts the schedule.
    pub fn on_lease(&mut self, addr: u32, now_ms: u32) {
        self.pending = false;
        self.armed = addr != 0;
        self.next_ms = now_ms.wrapping_add(FIRST_MS);
    }

    /// Call every 100 ms, with `on_second` true on every tenth call. True when a probe is to be sent now: build it
    /// with `build` and report the outcome with `sent`.
    pub fn tick(&mut self, now_ms: u32, now_us: i64, on_second: bool, cfg: &Cfg) -> bool {
        if self.pending && now_us.wrapping_sub(self.sent_us) > TIMEOUT_US {
            self.pending = false;
            self.ok = 0;
        }
        if on_second
            && self.armed
            && cfg.probe_ip != 0
            && cfg.probe_s != 0
            && (now_ms.wrapping_sub(self.next_ms) as i32) >= 0
            && cfg.bound
        {
            self.next_ms = now_ms.wrapping_add(u32::from(cfg.probe_s) * 1000);
            return true;
        }
        false
    }

    /// Writes the request at buf[at..at + PROBE_LEN] and returns that length, None if it does not fit. Counts the
    /// sequence number.
    pub fn build(&mut self, buf: &mut [u8], at: usize, src: u32, dst: u32) -> Option<usize> {
        let out = buf.get_mut(at..at.checked_add(PROBE_LEN)?)?;
        self.seq = self.seq.wrapping_add(1);
        let mut p = [0u8; PROBE_LEN];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(PROBE_LEN as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 1;
        p[12..16].copy_from_slice(&src.to_be_bytes());
        p[16..20].copy_from_slice(&dst.to_be_bytes());
        let ck = checksum(&p[..20]);
        p[10..12].copy_from_slice(&ck.to_be_bytes());
        p[20] = 8;
        p[24..26].copy_from_slice(&self.id.to_be_bytes());
        p[26..28].copy_from_slice(&self.seq.to_be_bytes());
        let ck = checksum(&p[20..]);
        p[22..24].copy_from_slice(&ck.to_be_bytes());
        out.copy_from_slice(&p);
        Some(PROBE_LEN)
    }

    /// The tether's answer to sending the request. A refusal counts as a lost probe.
    pub fn sent(&mut self, accepted: bool, now_us: i64) {
        if accepted {
            self.pending = true;
            self.sent_us = now_us;
        } else {
            self.ok = 0;
        }
    }

    /// True when pkt, an IPv4 packet from the phone, answers the pending request. Checks what probe_reply checks:
    /// protocol, source, ICMP echo reply type, id and sequence.
    pub fn matches_reply(&self, pkt: &[u8], probe_ip: u32) -> bool {
        let (Some(first), Some(proto)) = (pkt.first(), pkt.get(9)) else {
            return false;
        };
        let ihl = usize::from(first & 15) * 4;
        if !self.pending || *proto != 1 || be32(pkt, 12) != Some(probe_ip) || pkt.len() < ihl + 8 {
            return false;
        }
        pkt.get(ihl) == Some(&0)
            && be16(pkt, ihl + 4) == Some(self.id)
            && be16(pkt, ihl + 6) == Some(self.seq)
    }

    /// probe_reply: when pkt answers the request, records the answer and its round trip.
    pub fn on_packet(&mut self, pkt: &[u8], probe_ip: u32, now_us: i64) -> bool {
        if !self.matches_reply(pkt, probe_ip) {
            return false;
        }
        self.pending = false;
        self.ok = 1;
        self.rtt_us = now_us.wrapping_sub(self.sent_us) as u32;
        true
    }
}
