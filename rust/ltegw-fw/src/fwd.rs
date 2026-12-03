//! The forwarding state and the three hosts that join the crates: the tether's (phone side), the IP stack's
//! (Ethernet side) and the USB driver's port (the board plus the log). The tunnel and phone halves, with the
//! tunnel datagrams queued because the IP stack cannot be entered from inside its own callbacks.
#![forbid(unsafe_code)]

use crate::log::{Level as LogLevel, Log};
use crate::pipe::{DecBufs, INNER_MAX, Pipeline};
use crate::platform::{OtaEnd, Platform};
use crate::prof::{Count, Prof, Stage};
use crate::sntp::Sntp;
use crate::vector::Engine;
use crate::{error, info, warn};
use core::fmt::Write;
use ltegw_app::clock::Clock;
use ltegw_app::metrics::{self, NatStats, Snapshot, TetherStats, UsbStats};
use ltegw_app::phone::{Accept, PhoneStatus};
use ltegw_app::probe::Probe;
use ltegw_core::nat::{Nat, NatCfg, NatRng, Verdict};
use ltegw_core::phonetel::PHONETEL_PORT;
use ltegw_core::tether::{
    TETHER_HEADROOM, TETHER_MTU, Tether, TetherHost, TetherLink, TetherPrefix, TetherState,
};
use ltegw_core::wgclock::tai64n;
use ltegw_ip::{Host, MAX_UDP_PAYLOAD, Page, UpdateError};
use ltegw_sig::{Verdict as SigVerdict, Verifier};
use ltegw_usb::{Driver, Level, Pipe, PipeSpec, UsbPort};
use ltegw_wg::{DATA_HEADER, Env, Incoming, Received, Tunnel};

/// Room for a decrypted packet with the Ethernet header written in front of it.
pub const PLAIN: usize = TETHER_HEADROOM + TETHER_MTU;
const TUNQ: usize = 2;
/// The phone answered ARP this recently.
const GW_ALIVE_MS: u32 = 90_000;
const REJECT_LOG_MS: u64 = 60_000;

/// Datagrams for the tunnel endpoint, waiting until the IP stack may be called.
pub struct TunQ {
    bufs: [[u8; MAX_UDP_PAYLOAD]; TUNQ],
    lens: [usize; TUNQ],
    n: usize,
    pub dropped: u32,
}

impl Default for TunQ {
    fn default() -> Self {
        Self::new()
    }
}

impl TunQ {
    pub const fn new() -> TunQ {
        TunQ {
            bufs: [[0; MAX_UDP_PAYLOAD]; TUNQ],
            lens: [0; TUNQ],
            n: 0,
            dropped: 0,
        }
    }

    /// Room for the next datagram, None (counted) when full.
    pub(crate) fn slot(&mut self) -> Option<&mut [u8; MAX_UDP_PAYLOAD]> {
        if self.n >= TUNQ {
            self.dropped = self.dropped.wrapping_add(1);
            return None;
        }
        self.bufs.get_mut(self.n)
    }

    pub(crate) fn commit(&mut self, len: usize) {
        if let Some(l) = self.lens.get_mut(self.n) {
            *l = len.min(MAX_UDP_PAYLOAD);
            self.n += 1;
        }
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// The datagrams in order; `clear` afterwards.
    pub fn get(&self, i: usize) -> Option<&[u8]> {
        if i >= self.n {
            return None;
        }
        self.bufs.get(i)?.get(..*self.lens.get(i)?)
    }

    pub fn clear(&mut self) {
        self.n = 0;
    }
}

/// Settings the forwarding needs, taken once at start: changes on the console apply at the next restart.
#[derive(Clone, Copy, Debug)]
pub struct FwdCfg {
    pub wg_addr: u32,
    pub probe_ip: u32,
    pub probe_s: u16,
    pub nat: NatCfg,
    pub forbidden: [TetherPrefix; 3],
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Counters {
    /// Tunnel packets that are not forwardable.
    pub tun_drop: u32,
    pub tun_send_failed: u32,
    pub udp_send_failed: u32,
    pub loop_max_us: u32,
}

/// Everything but the tether, the IP stack and the buffers. The large parts live in `gateway::Mem`.
pub struct Fwd<'a> {
    pub log: &'a mut Log,
    pub nat: &'a mut Nat,
    pub cfg: FwdCfg,
    pub tunnel: &'a mut Option<Tunnel>,
    pub drv: &'a mut Driver,
    pub probe: Probe,
    pub phone: PhoneStatus,
    pub clock: Clock,
    pub sntp: Sntp,
    pub tunq: &'a mut TunQ,
    pub pipe: &'a mut Pipeline,
    pub prof: Prof,
    pub n: Counters,
    pub now_us: u64,
    /// Unix seconds and the uptime in ms they were taken at.
    pub wall: Option<(u64, u64)>,
    pub version: u32,
    pub reset_reason: i32,
    pub stack_stats: ltegw_ip::Stats,
    pub inbox_dropped: u32,
    pub trial: bool,
    pub confirm_asked: bool,
    pub restart: bool,
    pub upd_open: bool,
    pub upd_done: u32,
    /// False when the signature check failed its self-test at boot: uploads are then judged by ESP-IDF alone, so a
    /// fault in the check can never leave the board unable to take an update.
    pub sig_on: bool,
    /// Checks the upload that is being received.
    pub sig: &'a mut Option<Verifier>,
    phone_logged: bool,
    reject_logged_ms: Option<u64>,
}

/// The large parts `Fwd` borrows.
pub struct FwdMem<'a> {
    pub log: &'a mut Log,
    pub nat: &'a mut Nat,
    pub tunnel: &'a mut Option<Tunnel>,
    pub drv: &'a mut Driver,
    pub tunq: &'a mut TunQ,
    pub pipe: &'a mut Pipeline,
    pub sig: &'a mut Option<Verifier>,
}

impl<'a> Fwd<'a> {
    pub fn new(
        m: FwdMem<'a>,
        cfg: FwdCfg,
        clock: Clock,
        probe_id: u16,
        version: u32,
        reset_reason: i32,
        trial: bool,
    ) -> Fwd<'a> {
        Fwd {
            log: m.log,
            nat: m.nat,
            cfg,
            tunnel: m.tunnel,
            drv: m.drv,
            probe: Probe::new(probe_id),
            phone: PhoneStatus::new(),
            clock,
            sntp: Sntp::new(),
            tunq: m.tunq,
            pipe: m.pipe,
            prof: Prof::new(),
            n: Counters::default(),
            now_us: 0,
            wall: None,
            version,
            reset_reason,
            stack_stats: ltegw_ip::Stats::default(),
            inbox_dropped: 0,
            trial,
            confirm_asked: false,
            sig_on: true,
            restart: false,
            upd_open: false,
            upd_done: 0,
            sig: m.sig,
            phone_logged: false,
            reject_logged_ms: None,
        }
    }

    pub fn now_ms(&self) -> u64 {
        self.now_us / 1000
    }

    /// lwIP's sys_now: milliseconds that wrap, which is what the NAT and the tether count in.
    pub fn now32(&self) -> u32 {
        self.now_ms() as u32
    }

    /// Takes one inner packet for the tunnel: its counter now, its cipher step here or on the worker, its datagram
    /// to the IP stack when its turn comes.
    pub fn tun_send<P: Platform>(&mut self, p: &mut P, pkt: &[u8]) {
        let now = self.now_ms();
        let Some(t) = self.tunnel.as_mut() else {
            return;
        };
        if !self.pipe.enc.room() {
            self.pipe.link.stats.full = self.pipe.link.stats.full.wrapping_add(1);
            return;
        }
        let prepared = if pkt.len() > INNER_MAX {
            Err(ltegw_wg::SendError::TooLong)
        } else {
            t.prepare_send(now, pkt.len())
        };
        match prepared {
            Ok((job, ticket)) => self.pipe.seal(p, &mut self.prof, now, job, ticket, pkt),
            Err(_) => self.n.tun_send_failed = self.n.tun_send_failed.wrapping_add(1),
        }
    }

    /// Status text from the adb reading or the status datagram.
    pub fn phone_text<P: Platform>(&mut self, p: &mut P, text: &[u8]) {
        let now = self.now_ms();
        match self.phone.accept(text, self.now_ms()) {
            Accept::Taken if !self.phone_logged => {
                self.phone_logged = true;
                info!(self.log, p, "gw", "phone status: first reading taken");
            }
            Accept::Rejected
                if self
                    .reject_logged_ms
                    .is_none_or(|t| now.saturating_sub(t) >= REJECT_LOG_MS) =>
            {
                self.reject_logged_ms = Some(now);
                warn!(
                    self.log,
                    p,
                    "gw",
                    "phone status rejected ({} so far)",
                    self.phone.rejects()
                );
            }
            _ => {}
        }
    }

    pub fn wall_s(&self) -> Option<u64> {
        let (unix, at) = self.wall?;
        Some(unix + self.now_ms().saturating_sub(at) / 1000)
    }
}

/// The platform as a random source for the NAT.
pub struct Rng<'x, P>(pub &'x mut P);

impl<P: Platform> NatRng for Rng<'_, P> {
    fn rnd(&mut self) -> Option<u32> {
        let mut b = [0u8; 4];
        self.0.random(&mut b);
        Some(u32::from_le_bytes(b))
    }
}

/// The tunnel's random bytes and handshake timestamps.
pub struct WgEnv<'x, P> {
    pub p: &'x mut P,
    pub clock: &'x mut Clock,
    pub now_us: u64,
}

impl<P: Platform> Env for WgEnv<'_, P> {
    fn random(&mut self, out: &mut [u8]) {
        self.p.random(out);
    }

    fn tai64n(&mut self) -> [u8; 12] {
        let (s, ns) = self.clock.stamp(self.now_us.saturating_mul(1000));
        tai64n(s, ns)
    }
}

/// The USB driver's port: the board, with the driver's messages going into the log.
pub struct UsbIo<'x, P> {
    pub p: &'x mut P,
    pub log: &'x mut Log,
}

impl<P: Platform> UsbPort for UsbIo<'_, P> {
    fn open(&mut self, addr: u8) -> bool {
        self.p.open(addr)
    }
    fn close(&mut self) {
        self.p.close()
    }
    fn device_ids(&self) -> Option<(u16, u16)> {
        self.p.device_ids()
    }
    fn config_descriptor(&self, out: &mut [u8]) -> usize {
        self.p.config_descriptor(out)
    }
    fn claim(&mut self, interface: u8, alt: u8) -> bool {
        self.p.claim(interface, alt)
    }
    fn release(&mut self, interface: u8) {
        self.p.release(interface)
    }
    fn pipes(&mut self, pipe: Pipe, spec: &PipeSpec) -> bool {
        self.p.pipes(pipe, spec)
    }
    fn control(&mut self, setup: [u8; 8], data_out: &[u8], in_len: usize) -> bool {
        self.p.control(setup, data_out, in_len)
    }
    fn bulk_in(&mut self, pipe: Pipe, len: usize) -> bool {
        self.p.bulk_in(pipe, len)
    }
    fn bulk_out(&mut self, pipe: Pipe, data: &[u8]) -> bool {
        self.p.bulk_out(pipe, data)
    }
    fn interrupt_in(&mut self, len: usize) -> bool {
        self.p.interrupt_in(len)
    }
    fn port_power(&mut self, on: bool) -> bool {
        self.p.port_power(on)
    }
    fn sign_adb_token(&mut self, token: &[u8; 20], sig: &mut [u8]) -> Option<usize> {
        self.p.sign_adb_token(token, sig)
    }
    fn log(&mut self, level: Level, msg: core::fmt::Arguments<'_>) {
        let l = match level {
            Level::Info => LogLevel::Info,
            Level::Warn => LogLevel::Warn,
        };
        self.log.write(self.p, l, "usb", msg);
    }
}

/// The tether's owner: frames go to the USB driver, packets from the phone through the probe check and the NAT into
/// the tunnel queue.
pub struct PhoneSide<'x, 'a, P> {
    pub f: &'x mut Fwd<'a>,
    pub p: &'x mut P,
}

impl<P: Platform> TetherHost for PhoneSide<'_, '_, P> {
    fn tx(&mut self, frame: &[u8]) -> bool {
        self.f.drv.send_frame(self.p, frame)
    }

    fn ip_in(&mut self, link: &mut TetherLink, buf: &mut [u8], off: usize, len: usize) {
        let f = &mut *self.f;
        let Some(pkt) = buf.get(off..off + len) else {
            return;
        };
        if f.probe.on_packet(pkt, f.cfg.probe_ip, f.now_us as i64) {
            return;
        }
        let now = f.now32();
        let cap = buf.len() - off;
        let verdict = match buf.get_mut(off..off + len) {
            Some(pkt) => f.nat.input(&f.cfg.nat, pkt, cap, now),
            None => return,
        };
        match verdict {
            Verdict::Fwd(n) => {
                if let Some(pkt) = buf.get(off..off + n) {
                    f.tun_send(self.p, pkt);
                }
            }
            Verdict::Reply(r) => {
                let r = r.as_bytes();
                if let Some(d) = buf.get_mut(off..off + r.len()) {
                    d.copy_from_slice(r);
                    link.send_ip(self, buf, off, r.len());
                }
            }
            Verdict::Drop => {}
        }
    }

    fn telemetry(&mut self, _link: &TetherLink, payload: &[u8]) {
        self.f.phone_text(self.p, payload);
    }

    fn lease(&mut self, _link: &TetherLink, addr: u32, _mask: u32, gw: u32) {
        let f = &mut *self.f;
        f.nat.set_wan(addr);
        f.probe.on_lease(addr, f.now32());
        let (a, g) = (
            ltegw_app::settings::ip_fmt(addr),
            ltegw_app::settings::ip_fmt(gw),
        );
        if addr != 0 {
            info!(f.log, self.p, "gw", "tether lease {a} via {g}");
        } else {
            warn!(f.log, self.p, "gw", "tether lease lost");
        }
    }

    fn rnd(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.p.random(&mut b);
        u32::from_le_bytes(b)
    }

    fn telemetry_port(&self) -> u16 {
        PHONETEL_PORT
    }

    fn forbidden(&self) -> &[TetherPrefix] {
        &self.f.cfg.forbidden
    }
}

/// An inner packet from the tunnel at `plain[TETHER_HEADROOM..][..n]`, NATed out to the phone.
pub fn from_tunnel<P: Platform>(
    f: &mut Fwd<'_>,
    tether: &mut Tether,
    p: &mut P,
    plain: &mut [u8],
    n: usize,
) {
    let m = Prof::mark(p);
    f.prof.count(Count::PktsIn, 1);
    nat_out(f, tether, p, plain, n);
    f.prof.add(p, Stage::Out, m);
}

fn nat_out<P: Platform>(
    f: &mut Fwd<'_>,
    tether: &mut Tether,
    p: &mut P,
    plain: &mut [u8],
    n: usize,
) {
    let h = TETHER_HEADROOM;
    let dst = plain
        .get(h + 16..h + 20)
        .and_then(|d| <[u8; 4]>::try_from(d).ok())
        .map(u32::from_be_bytes);
    if !(20..=TETHER_MTU).contains(&n) || dst == Some(f.cfg.wg_addr) {
        f.n.tun_drop = f.n.tun_drop.wrapping_add(1);
        return;
    }
    let now = f.now32();
    let Some(pkt) = plain.get_mut(h..h + n) else {
        return;
    };
    match f.nat.out(&f.cfg.nat, &mut Rng(p), pkt, now) {
        Verdict::Fwd(len) => {
            tether.send_ip(&mut PhoneSide { f, p }, plain, h, len);
        }
        Verdict::Reply(r) => f.tun_send(p, r.as_bytes()),
        Verdict::Drop => {}
    }
}

/// The IP stack's owner.
pub struct NetSide<'x, 'a, P> {
    pub f: &'x mut Fwd<'a>,
    pub tether: &'x mut Tether,
    pub p: &'x mut P,
    pub plain: &'x mut [u8; PLAIN],
    pub dec: &'x mut DecBufs,
}

fn parse_version(text: &[u8]) -> Option<i64> {
    // atoi: leading blanks, a sign, then digits up to the first other byte.
    let mut it = text
        .iter()
        .copied()
        .skip_while(|c| *c == b' ' || *c == b'\t')
        .peekable();
    let neg = match it.peek() {
        Some(b'-') => {
            it.next();
            true
        }
        Some(b'+') => {
            it.next();
            false
        }
        _ => false,
    };
    let mut v: i64 = 0;
    let mut any = false;
    for c in it.take_while(u8::is_ascii_digit).take(12) {
        v = v * 10 + i64::from(c - b'0');
        any = true;
    }
    any.then_some(if neg { -v } else { v })
}

/// The running image's version number as the update check compares it: atoi of the version text.
pub fn version_number(text: &[u8]) -> u32 {
    parse_version(text)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0)
}

/// Text from a fixed buffer, for log lines.
pub fn text(b: &[u8]) -> &str {
    core::str::from_utf8(b).unwrap_or("?")
}

impl<P: Platform> NetSide<'_, '_, P> {
    fn snapshot(&mut self) -> Snapshot {
        let f = &*self.f;
        let now32 = f.now32();
        let d = f.drv.stats();
        let port = self.p.usb_port_status();
        let t = self.tether.stats();
        let ns = f.nat.stats();
        let (tunnel_up, handshake_age) = match f.tunnel.as_ref() {
            Some(t) => (
                t.is_up(),
                t.last_handshake_ms().map_or(-1, |at| {
                    i32::try_from(f.now_ms().saturating_sub(at) / 1000).unwrap_or(i32::MAX)
                }),
            ),
            None => (false, -1),
        };
        Snapshot {
            version: i32::try_from(f.version).unwrap_or(i32::MAX),
            uptime_s: i64::try_from(f.now_us / 1_000_000).unwrap_or(i64::MAX),
            reset_reason: f.reset_reason,
            wall_s: if f.clock.wall_set() {
                f.wall_s().and_then(|w| i64::try_from(w).ok())
            } else {
                None
            },
            eth_link: self.p.eth_link(),
            usb: UsbStats {
                attaches: d.attaches,
                restarts: d.restarts,
                rejected: d.rejected,
                rx_bad: d.rx_bad,
                rx_errors: d.rx_errors,
                tx_errors: d.tx_errors,
                tx_dropped: d.tx_dropped,
                rx_bytes: d.rx_bytes,
                tx_bytes: d.tx_bytes,
                up: d.up,
                port_connected: port.connected,
                port_enabled: port.enabled,
                port_lines: port.lines,
                state: d.state,
                adb_ok: d.adb_ok,
                adb_fail: d.adb_fail,
            },
            tether_bound: matches!(self.tether.state(), TetherState::Bound | TetherState::Renew),
            tether_addr: self.tether.addr(),
            tether: TetherStats {
                rx_dropped: t.rx_dropped,
                dhcp_bad: t.dhcp_bad,
                lease_refused: t.lease_refused,
                leases: t.leases,
            },
            nat: NatStats {
                out_bytes: ns.out_bytes,
                in_bytes: ns.in_bytes,
                drop_out: ns.drop_out,
                drop_in: ns.drop_in,
                drop_unsolicited: ns.drop_unsolicited,
                drop_frag: ns.drop_frag,
                drop_full: ns.drop_full,
                toobig: ns.toobig,
                flows_active: ns.flows_active,
            },
            handshake_age,
            tunnel_up,
            phone_reachable: self.tether.gw_age_ms(now32) < GW_ALIVE_MS,
            probe_ok: f.probe.ok(),
            probe_rtt_us: f.probe.rtt_us(),
            tun_drop: f.n.tun_drop,
            // Outer packets from a wrong address never reach the tunnel now: the input filter drops and counts them.
            wg_bad_source: 0,
            filter_drops: f.stack_stats.filtered as u32,
            vlan_drops: f.stack_stats.vlan_dropped as u32,
            clock_ready: f.clock.ready(f.now_us / 1_000_000),
            clock_write_fail: f.clock.write_failures(),
            tel_bad: f.phone.rejects(),
            heap_free: self.p.heap_free(),
            heap_min_free: self.p.heap_min_free(),
            tel: f.phone.reading(f.now_ms()),
        }
    }

    /// The status line logged once a minute and on `status`.
    pub fn status_line(&mut self, out: &mut [u8]) -> usize {
        let s = self.snapshot();
        metrics::status_line(&s, out)
    }

    fn render_metrics(&mut self, out: &mut [u8]) -> usize {
        let s = self.snapshot();
        let n = metrics::render(&s, out);
        let stack_free = self.p.stack_free_min();
        let eth_q = self.p.eth_rx_dropped();
        let eth_missed = self.p.eth_rx_missed();
        let mut cache = [0u64; 12];
        for (c, i) in cache.iter_mut().zip(0u32..) {
            *c = self.p.cache_count(i);
        }
        let trial = self.p.ota_on_trial();
        let worker_stack = self.p.worker_stack_free();
        let worker_vector = self.p.worker_vector();
        let f = &*self.f;
        let ts = f.tunnel.as_ref().map(|t| t.stats()).unwrap_or_default();
        let mut w = Lines { out, at: n };
        w.line(format_args!("lte_gw_ota_trial {}", u8::from(trial)));
        w.line(format_args!(
            "lte_gw_task_stack_free_min_bytes {stack_free}"
        ));
        w.line(format_args!("lte_gw_loop_max_us {}", f.n.loop_max_us));
        w.line(format_args!("lte_gw_eth_rx_queue_dropped_total {eth_q}"));
        w.line(format_args!("lte_gw_eth_rx_missed_total {eth_missed}"));
        for (i, pair) in cache.as_chunks::<2>().0.iter().take(4).enumerate() {
            let bus = if i < 2 { "fetch" } else { "data" };
            let core = i % 2;
            w.line(format_args!(
                "lte_gw_cache_hit_total{{bus=\"{bus}\",core=\"{core}\"}} {}",
                pair[0]
            ));
            w.line(format_args!(
                "lte_gw_cache_miss_total{{bus=\"{bus}\",core=\"{core}\"}} {}",
                pair[1]
            ));
        }
        w.line(format_args!(
            "lte_gw_cache_l2_miss_total {}",
            cache.iter().skip(8).sum::<u64>()
        ));
        w.line(format_args!(
            "lte_gw_usb_inbox_dropped_total {}",
            f.inbox_dropped
        ));
        w.line(format_args!(
            "lte_gw_tunnel_queue_dropped_total {}",
            f.tunq.dropped
        ));
        w.line(format_args!(
            "lte_gw_tunnel_send_failed_total {}",
            f.n.tun_send_failed
        ));
        w.line(format_args!(
            "lte_gw_eth_tx_failed_total {}",
            f.stack_stats.tx_failed
        ));
        w.line(format_args!(
            "lte_gw_udp_send_failed_total {}",
            f.n.udp_send_failed
        ));
        w.line(format_args!(
            "lte_gw_wg_handshakes_started_total {}",
            ts.handshakes_started
        ));
        w.line(format_args!(
            "lte_gw_wg_handshakes_completed_total {}",
            ts.handshakes_completed
        ));
        w.line(format_args!(
            "lte_gw_wg_auth_failures_total {}",
            ts.auth_failures
        ));
        w.line(format_args!("lte_gw_wg_rx_packets_total {}", ts.rx_packets));
        w.line(format_args!("lte_gw_wg_tx_packets_total {}", ts.tx_packets));
        w.line(format_args!(
            "lte_gw_wg_bad_inner_source_total {}",
            ts.bad_source
        ));
        w.line(format_args!("lte_gw_sntp_answers_total {}", f.sntp.answers));
        w.line(format_args!("lte_gw_wg_replaced_total {}", ts.replaced));
        let ps = f.pipe.stats();
        for (i, dir) in ["decrypt", "encrypt"].into_iter().enumerate() {
            let (l, k) = (ps.local.get(i), ps.worker.get(i));
            w.line(format_args!(
                "lte_gw_cipher_local_total{{dir=\"{dir}\"}} {}",
                l.copied().unwrap_or(0)
            ));
            w.line(format_args!(
                "lte_gw_cipher_worker_total{{dir=\"{dir}\"}} {}",
                k.copied().unwrap_or(0)
            ));
        }
        w.line(format_args!("lte_gw_worker_timeouts_total {}", ps.timeouts));
        w.line(format_args!("lte_gw_worker_late_total {}", ps.late));
        w.line(format_args!("lte_gw_worker_bad_total {}", ps.bad));
        w.line(format_args!("lte_gw_worker_refused_total {}", ps.refused));
        w.line(format_args!("lte_gw_worker_lost_total {}", ps.lost));
        w.line(format_args!("lte_gw_cipher_window_full_total {}", ps.full));
        w.line(format_args!(
            "lte_gw_worker_in_use {}",
            u8::from(f.pipe.link.usable(f.now_ms()))
        ));
        w.line(format_args!(
            "lte_gw_worker_stack_free_min_bytes {worker_stack}"
        ));
        let v = &f.pipe.vector;
        let gw = (v.health(), v.mismatches(), v.tests());
        for (core, (h, bad, tests)) in [(0, Engine::read_word(worker_vector)), (1, gw)] {
            w.line(format_args!(
                "lte_gw_vector_state{{core=\"{core}\"}} {}",
                h.code()
            ));
            w.line(format_args!(
                "lte_gw_vector_mismatch_total{{core=\"{core}\"}} {bad}"
            ));
            w.line(format_args!(
                "lte_gw_vector_tests_total{{core=\"{core}\"}} {tests}"
            ));
        }
        f.prof.each(&mut |what, v| {
            w.line(format_args!("lte_gw_prof{{what=\"{what}\"}} {v}"));
        });
        w.at
    }
}

/// Appends text to a page; a line that does not fit is left out whole.
struct Lines<'o> {
    out: &'o mut [u8],
    at: usize,
}

impl Write for Lines<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.at + s.len();
        let d = self.out.get_mut(self.at..end).ok_or(core::fmt::Error)?;
        d.copy_from_slice(s.as_bytes());
        self.at = end;
        Ok(())
    }
}

impl Lines<'_> {
    fn line(&mut self, args: core::fmt::Arguments<'_>) {
        let start = self.at;
        if self.write_fmt(args).is_err() || self.write_str("\n").is_err() {
            self.at = start;
        }
    }
}

impl<P: Platform> Host for NetSide<'_, '_, P> {
    fn tx_frame(&mut self, frame: &[u8]) -> bool {
        self.p.eth_tx(frame)
    }

    fn udp_in(&mut self, payload: &[u8]) {
        let now = self.f.now_ms();
        let Fwd {
            tunnel, pipe, prof, ..
        } = &mut *self.f;
        let Some(t) = tunnel.as_mut() else {
            return;
        };
        let was_up = t.is_up();
        let h = TETHER_HEADROOM;
        let Some(out) = self.plain.get_mut(h..) else {
            return;
        };
        // Transport data waits in the window for its turn; everything else is done here and now.
        let done = match t.prepare_receive(now, payload, out) {
            Incoming::Open(job, ticket) => {
                let sealed = payload.get(DATA_HEADER..).unwrap_or(&[]);
                pipe.open(self.p, prof, now, job, ticket, sealed, self.dec);
                Received::Nothing
            }
            Incoming::Done(r) => r,
        };
        match done {
            Received::Reply(n) => {
                if let (Some(slot), Some(src)) = (self.f.tunq.slot(), self.plain.get(h..h + n)) {
                    if let Some(d) = slot.get_mut(..n) {
                        d.copy_from_slice(src);
                    }
                    self.f.tunq.commit(n);
                }
            }
            Received::Packet(_) | Received::Nothing | Received::Keepalive | Received::Error(_) => {}
        }
        let up = self.f.tunnel.as_ref().is_some_and(Tunnel::is_up);
        if up && !was_up {
            info!(self.f.log, self.p, "gw", "tunnel up: handshake complete");
        }
    }

    fn ntp_in(&mut self, payload: &[u8]) {
        let now = self.f.now_ms();
        if let Some(unix) = self.f.sntp.input(now, payload) {
            let first = self.f.wall.is_none();
            self.f.wall = Some((unix, now));
            self.f.clock.set_wall(unix);
            if first {
                info!(self.f.log, self.p, "gw", "time from ntp_ip: {unix}");
            }
        }
    }

    fn render(&mut self, what: Page, out: &mut [u8]) -> usize {
        match what {
            Page::Metrics => self.render_metrics(out),
            Page::Log => {
                self.f.log.pull_idf(self.p);
                self.f.log.render(out)
            }
            Page::Version => {
                // Profiling images must always roll back, even if an admin reads this page.
                self.f.confirm_asked = !cfg!(feature = "prof");
                let mut label = [0u8; 16];
                let n = self.p.ota_running_label(&mut label).min(label.len());
                let state = if self.p.ota_on_trial() {
                    "on trial"
                } else {
                    "confirmed"
                };
                let mut w = Lines { out, at: 0 };
                let _ = write!(
                    w,
                    "version {} slot {} state {}",
                    self.f.version,
                    text(label.get(..n).unwrap_or(&[])),
                    state
                );
                w.at
            }
        }
    }

    fn update_begin(&mut self, len: u32) -> bool {
        let mut label = [0u8; 16];
        let n = self.p.ota_next_label(&mut label).min(label.len());
        let slot = text(label.get(..n).unwrap_or(&[]));
        warn!(
            self.f.log,
            self.p, "update", "receiving {len} bytes into {slot}"
        );
        *self.f.sig = None;
        let mut key = [0u8; 32];
        if !self.f.sig_on {
            warn!(
                self.f.log,
                self.p,
                "update",
                "signature self-test failed at boot: ESP-IDF's check alone decides"
            );
        } else if !self.p.ota_trusted_digest(&mut key) {
            error!(
                self.f.log,
                self.p, "update", "refused, the key that signed this image cannot be read"
            );
            return false;
        }
        if !self.p.ota_begin(len) {
            error!(self.f.log, self.p, "update", "could not open the slot");
            return false;
        }
        if self.f.sig_on {
            *self.f.sig = Some(Verifier::new(len, key));
        }
        self.f.upd_open = true;
        self.f.upd_done = 0;
        true
    }

    fn update_write(&mut self, chunk: &[u8]) -> bool {
        if !self.f.upd_open {
            return false;
        }
        if let Some(v) = self.f.sig.as_mut() {
            v.update(chunk);
        }
        let ok = self.p.ota_write(chunk);
        if ok {
            self.f.upd_done = self.f.upd_done.wrapping_add(chunk.len() as u32);
        } else {
            error!(
                self.f.log,
                self.p, "update", "write refused after {} bytes", self.f.upd_done
            );
        }
        ok
    }

    fn update_finish(&mut self) -> Result<(), UpdateError> {
        if !self.f.upd_open {
            return Err(UpdateError::Transfer);
        }
        self.f.upd_open = false;
        // The signature is checked here before anything of ESP-IDF looks at the image.
        let verdict = match self.f.sig.take() {
            Some(v) => v.finish(),
            None if !self.f.sig_on => SigVerdict::Accepted,
            None => {
                self.p.ota_abort();
                return Err(UpdateError::Internal);
            }
        };
        if let SigVerdict::Rejected(why) = verdict {
            self.p.ota_abort();
            error!(
                self.f.log,
                self.p, "update", "refused, signature check failed: {why:?}"
            );
            return Err(UpdateError::Refused);
        }
        if let OtaEnd::Refused(code) = self.p.ota_end() {
            error!(
                self.f.log,
                self.p, "update", "refused, image check failed (0x{code:x})"
            );
            return Err(UpdateError::Refused);
        }
        let mut v = [0u8; 32];
        let n = self.p.ota_next_version(&mut v).min(v.len());
        let incoming = v.get(..n).unwrap_or(&[]);
        let running = i64::from(self.f.version);
        match parse_version(incoming) {
            Some(x) if x >= running => {}
            _ => {
                error!(
                    self.f.log,
                    self.p,
                    "update",
                    "refused, version {} is older than {running}",
                    text(incoming)
                );
                return Err(UpdateError::Older);
            }
        }
        if !self.p.ota_set_boot() {
            error!(
                self.f.log,
                self.p, "update", "could not select the new image"
            );
            return Err(UpdateError::Internal);
        }
        warn!(
            self.f.log,
            self.p,
            "update",
            "version {} accepted, restarting",
            text(incoming)
        );
        Ok(())
    }

    fn update_abort(&mut self) {
        if !self.f.upd_open {
            return;
        }
        self.f.upd_open = false;
        *self.f.sig = None;
        self.p.ota_abort();
        error!(
            self.f.log,
            self.p, "update", "transfer failed after {} bytes", self.f.upd_done
        );
    }

    fn reader_served(&mut self) {}

    fn restart_requested(&mut self) {
        self.f.restart = true;
    }
}
