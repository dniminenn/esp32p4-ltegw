//! Boot and the gateway loop: one task, one iteration at a time, generic over the board so the
//! host tests run the same code.
#![forbid(unsafe_code)]

use crate::change::{self, Change, Parsed};
use crate::fwd::{
    Fwd, FwdCfg, FwdMem, NetSide, PLAIN, PhoneSide, Rng, TunQ, UsbIo, WgEnv, from_tunnel, text,
    version_number,
};
use crate::inbox::{Inbox, Item};
use crate::log::Log;
use crate::pipe::{
    BACKOFF_MS, DEPTH, DecBuf, DecBufs, Dir, MSG_MAX, Pipeline, RX_AT, State, WAIT_US, WINDOW,
    before, wipe,
};
use crate::platform::{Platform, UsbEv};
use crate::prof::{Count, Prof, Stage};
use crate::sntp::PACKET;
use crate::supervise::{Act, Obs, Supervisor};
use crate::vector::{Health, Verdict};
use crate::{error, info, warn};
use ltegw_app::clock::Clock;
use ltegw_app::console::{self, Console, Event as ConEvent};
use ltegw_app::metrics::reset_name;
use ltegw_app::probe;
use ltegw_app::settings::{self, Settings, ip_fmt};
use ltegw_core::nat::{Nat, NatCfg};
use ltegw_core::tether::{TETHER_HEADROOM, Tether, TetherPrefix, TetherState};
use ltegw_ip::{Stack, Storage};
use ltegw_sig::Verifier;
use ltegw_usb::{Driver, Event};
use ltegw_wg::job::RESULT_HEADER;
use ltegw_wg::{Job, Kind, Outcome, Received, Tunnel};

/// Longest wait for USB events in one iteration; an Ethernet frame ends it early.
pub const WAIT_MS: u32 = 2;
const OFFLINE_WAIT_MS: u32 = 20;
const TICK_MS: u64 = 100;
/// A freshly updated image has this long to be reached over the network before the old one is restored.
#[cfg(not(feature = "prof"))]
pub const TRIAL_S: u64 = 300;
/// Timing images are never confirmed, so they roll back sooner.
#[cfg(feature = "prof")]
pub const TRIAL_S: u64 = 75;
const STATUS_S: u64 = 60;
const TUNNEL_LOG_MS: u64 = 60_000;
const ETH_BURST: usize = 32;
/// Within a burst, finished USB transfers are collected every this many frames.
const USB_EVERY: usize = 8;
/// The IP stack's tunnel socket holds four full datagrams; it is emptied before it can overflow.
const SENDS_PER_POLL: usize = 3;
/// Largest USB transfer the board hands over (the adb reader's 4096).
pub const USB_DATA: usize = ltegw_usb::IN_XFER;
/// A tagged frame without the FCS, with room to spare.
pub const FRAME: usize = 1536;

/// Every large object. It is built in place in the gateway task's stack frame and lives there for the whole run;
/// the rest of the gateway only borrows it, so nothing large is ever moved.
pub struct Mem<'a> {
    pub nat: Nat,
    pub storage: Storage<'a>,
    pub log: Log,
    pub tunnel: Option<Tunnel>,
    pub drv: Driver,
    pub tether: Tether,
    pub tunq: TunQ,
    pub inbox: Inbox,
    pub sig: Option<Verifier>,
    pub pipe: Pipeline,
    pub dec: DecBufs,
    pub usb_data: [u8; USB_DATA],
    pub frame: [u8; FRAME],
    pub plain: [u8; PLAIN],
    /// Results from the worker.
    pub rx: [u8; PLAIN],
}

impl Default for Mem<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl Mem<'_> {
    pub const fn new() -> Self {
        Mem {
            nat: Nat::new(),
            storage: Storage::new(),
            log: Log::new(),
            tunnel: None,
            drv: Driver::new(),
            tether: Tether::new(),
            tunq: TunQ::new(),
            inbox: Inbox::new(),
            sig: None,
            pipe: Pipeline::new(),
            dec: [DecBuf::ZERO; WINDOW],
            usb_data: [0; USB_DATA],
            frame: [0; FRAME],
            plain: [0; PLAIN],
            rx: [0; PLAIN],
        }
    }
}

/// The serial console and the settings it edits. Changes apply at the next restart.
pub struct Con {
    console: Console,
    pub settings: Settings,
    running: bool,
    buf: [u8; 64],
}

impl Con {
    pub fn new(settings: Settings) -> Con {
        Con {
            console: Console::new(),
            settings,
            running: false,
            buf: [0; 64],
        }
    }

    pub fn prompt<P: Platform>(&self, p: &mut P) {
        p.console_write(self.console.prompt().as_bytes());
    }

    fn pubkey(&self) -> Option<[u8; 32]> {
        self.settings.private_bytes().map(Tunnel::public_key)
    }

    /// Reads what was typed and acts on it. True when `status` asked for the status line of the running gateway.
    pub fn poll<P: Platform>(&mut self, p: &mut P) -> bool {
        let n = p.console_read(&mut self.buf).min(self.buf.len());
        let mut status = false;
        for i in 0..n {
            let Some(&b) = self.buf.get(i) else {
                break;
            };
            let fed = self.console.feed(b);
            p.console_write(fed.echo.as_bytes());
            let mut w = |s: &str| p.console_write(s.as_bytes());
            match fed.event {
                ConEvent::None => continue,
                ConEvent::Empty => {}
                ConEvent::Print(s) => w(s),
                ConEvent::Show => {
                    let pk = self.settings.private_bytes().map(Tunnel::public_key);
                    console::show(&self.settings, pk.as_ref(), &mut w);
                }
                ConEvent::Set { key, value } => {
                    let r = self.settings.set_stored(key, value, p);
                    p.console_write(console::set_reply(&r).as_bytes());
                }
                ConEvent::GenKey { replace } => {
                    if self.settings.has_private() && !replace {
                        w(console::GENKEY_EXISTS);
                    } else {
                        let mut k = [0u8; 32];
                        p.random(&mut k);
                        if self.settings.gen_private(k, p) {
                            p.console_write(console::OK.as_bytes());
                            let pk = self.pubkey();
                            console::pubkey_text(pk.as_ref(), &mut |s: &str| {
                                p.console_write(s.as_bytes())
                            });
                        } else {
                            p.console_write(console::GENKEY_FLASH.as_bytes());
                        }
                        k.fill(0);
                        core::hint::black_box(&k);
                    }
                }
                ConEvent::SetPrivate(k) => {
                    if self.settings.set_private(k.as_bytes(), p) {
                        p.console_write(console::KEY_OK.as_bytes());
                        let pk = self.pubkey();
                        console::pubkey_text(pk.as_ref(), &mut |s: &str| {
                            p.console_write(s.as_bytes())
                        });
                    } else {
                        p.console_write(console::KEY_ERROR.as_bytes());
                    }
                }
                ConEvent::Pubkey => {
                    let pk = self.pubkey();
                    console::pubkey_text(pk.as_ref(), &mut w);
                }
                ConEvent::Status if self.running => status = true,
                ConEvent::Status => console::status_not_running(&self.settings, &mut w),
                ConEvent::Reboot => p.restart(),
                ConEvent::Wipe => {
                    // Also wipes the handshake clock: the router then ignores this key until time_floor is set past
                    // its old stamps.
                    p.nvs_erase();
                    p.console_write(console::WIPE_OK.as_bytes());
                    p.restart();
                }
            }
            self.prompt(p);
        }
        status
    }
}

/// A board without usable settings: only the console, until someone provisions it and restarts it.
pub struct Offline<'a> {
    pub log: &'a mut Log,
    pub con: Con,
}

impl Offline<'_> {
    pub fn iteration<P: Platform>(&mut self, p: &mut P) {
        p.sleep(OFFLINE_WAIT_MS);
        self.log.pull_idf(p);
        self.con.poll(p);
        p.wdt_feed();
    }
}

// One value, made once and never moved again; the gateway borrows everything large from `Mem`.
#[allow(clippy::large_enum_variant)]
pub enum Mode<'a> {
    Offline(Offline<'a>),
    Running(Gateway<'a>),
}

pub struct Gateway<'a> {
    pub f: Fwd<'a>,
    pub tether: &'a mut Tether,
    pub stack: Stack<'a>,
    pub con: Con,
    /// A settings change running on trial, with the settings it replaced.
    change: Option<(Change, Settings)>,
    inbox: &'a mut Inbox,
    usb_data: &'a mut [u8; USB_DATA],
    frame: &'a mut [u8; FRAME],
    plain: &'a mut [u8; PLAIN],
    dec: &'a mut DecBufs,
    rx: &'a mut [u8; PLAIN],
    ntp: bool,
    start_ms: u64,
    next_tick_ms: u64,
    next_poll_ms: u64,
    ticks: u64,
    eth_link: bool,
    tunnel_up: bool,
    tunnel_log_ms: u64,
    status_ms: u64,
    sup: Supervisor,
    more: bool,
}

fn offline<'a, P: Platform>(
    p: &mut P,
    log: &'a mut Log,
    con: Con,
    why: &str,
    trial: bool,
) -> Mode<'a> {
    warn!(
        log,
        p, "main", "not provisioned ({why}). Staying off the network; use the serial console."
    );
    if trial {
        error!(
            log,
            p, "main", "on trial without a network: restoring the previous image"
        );
        p.ota_rollback();
        error!(log, p, "main", "could not restore the previous image");
    }
    con.prompt(p);
    Mode::Offline(Offline { log, con })
}

/// Logs a vector unit test of the gateway's core when it changed something or failed.
fn vector_verdict<P: Platform>(f: &mut Fwd<'_>, p: &mut P, v: Verdict) {
    let changed = f.pipe.vector.news().is_some();
    match v {
        Verdict::Mismatch { counter, blocks } => error!(
            f.log,
            p,
            "vector",
            "vector ChaCha20 differs from the scalar code on core 1 (counter {counter:#x}, {blocks} blocks); \
             scalar from now on"
        ),
        Verdict::MacMismatch { skew, chunks } => error!(
            f.log,
            p,
            "vector",
            "vector Poly1305 differs from the scalar code on core 1 (data at +{skew}, {chunks} chunks); scalar from \
             now on"
        ),
        Verdict::XorMismatch { skew, blocks } => error!(
            f.log,
            p,
            "vector",
            "vector ChaCha20 over a packet differs from the scalar code on core 1 (input at +{skew}, {blocks} \
             blocks); scalar from now on"
        ),
        Verdict::Absent if f.pipe.vector.health() == Health::Failed => error!(
            f.log,
            p, "vector", "vector unit refused a run on core 1; scalar from now on"
        ),
        Verdict::Absent if changed => warn!(
            f.log,
            p, "vector", "vector ChaCha20 not available on core 1; scalar"
        ),
        Verdict::Passed(runs) if changed => info!(
            f.log,
            p,
            "vector",
            "vector ChaCha20{} on core 1 agrees with the scalar code ({runs} runs); in use",
            if f.pipe.vector.mac() {
                " and Poly1305"
            } else {
                ""
            }
        ),
        _ => {}
    }
}

/// Boot, up to the loop.
pub fn boot<'a, P: Platform>(p: &mut P, mem: &'a mut Mem<'a>) -> Mode<'a> {
    let Mem {
        nat,
        storage,
        log,
        tunnel,
        drv,
        tether,
        tunq,
        inbox,
        sig,
        pipe,
        dec,
        usb_data,
        frame,
        plain,
        rx,
    } = mem;
    let n = p.log_start(log.prev_mut());
    log.set_prev_len(n);

    let mut vbuf = [0u8; 32];
    let vn = p.app_version(&mut vbuf).min(vbuf.len());
    let vtext = vbuf.get(..vn).unwrap_or(&[]);
    let version = version_number(vtext);
    let trial = p.ota_on_trial();
    info!(
        log,
        p,
        "main",
        "version {}{}, Rust gateway",
        text(vtext),
        if trial {
            ", on trial after an update"
        } else {
            ""
        }
    );
    let rr = p.reset_reason();
    info!(
        log,
        p,
        "main",
        "reset reason {rr} ({}), previous boot's log {n} bytes",
        reset_name(rr)
    );
    info!(log, p, "main", "radio held in reset (GPIO54 low)");
    p.wdt_start();

    // Never erased on error: the key and the handshake clock live here.
    let nvs = p.nvs_init();
    if let Err(e) = nvs {
        error!(log, p, "main", "settings storage: error 0x{e:x}");
    }
    let settings = match nvs {
        Ok(()) => Settings::load(p),
        Err(_) => Settings::default(),
    };
    if !p.console_start() {
        error!(log, p, "main", "console did not start");
    }
    let mut con = Con::new(settings);
    if nvs.is_err() {
        return offline(p, log, con, "storage error", trial);
    }
    let mut pending = None;
    let mut raw = [0u8; change::MAX + 1];
    let rn = p.settings_override(&mut raw).min(raw.len());
    if rn > 0 {
        match Change::new(raw.get(..rn).unwrap_or(&[])).map(|c| (c.apply(&con.settings), c)) {
            None | Some((Parsed::Bad, _)) => {
                error!(
                    log,
                    p, "main", "settings change in this image is not usable, ignored"
                );
            }
            Some((Parsed::Same, _)) => {
                info!(
                    log,
                    p, "main", "settings change in this image is already in place"
                );
            }
            // Without the trial nothing would undo a change that cuts the board off.
            Some((Parsed::Differs(_), _)) if !trial => {
                warn!(
                    log,
                    p, "main", "settings change in this image ignored: the image is not on trial"
                );
            }
            Some((Parsed::Differs(next), c)) => {
                for (k, v) in c.lines() {
                    warn!(log, p, "main", "settings change on trial: {k}={v}");
                }
                let old = core::mem::replace(&mut con.settings, next);
                pending = Some((c, old));
            }
        }
    }
    if let Err(m) = con.settings.complete() {
        return offline(p, log, con, m, trial);
    }
    let s = con.settings.clone();

    // The first reservation is written before any handshake can be sent, so a power cut cannot reuse a timestamp.
    let mono_s = p.now_us() / 1_000_000;
    let stored = settings::hwm_load(p);
    let clock = Clock::start(stored, s.time_floor, mono_s, |v| settings::hwm_store(p, v));
    if clock.ready(mono_s) {
        info!(log, p, "gw", "handshake clock reserved in flash");
    } else {
        error!(
            log,
            p,
            "gw",
            "handshake clock is not in flash; continuing, a power cut may now need a router restart"
        );
    }

    *tunnel = match s.private_bytes() {
        Some(k) => {
            let cfg = ltegw_wg::Config {
                private_key: *k,
                peer_public: s.wg_peer_pub,
                preshared: None,
                allowed_src: s.wg_peer.to_be_bytes(),
                keepalive_s: s.wg_keepalive,
            };
            match Tunnel::new(&cfg) {
                Ok(t) => {
                    info!(
                        log,
                        p,
                        "gw",
                        "tunnel to {}:{} from port {}, keepalive {} s",
                        ip_fmt(s.wg_ep_ip),
                        s.wg_ep_port,
                        s.wg_port,
                        s.wg_keepalive
                    );
                    Some(t)
                }
                Err(e) => {
                    error!(log, p, "gw", "tunnel refused the key: {e:?}");
                    None
                }
            }
        }
        None => None,
    };

    nat.init(&mut Rng(p));
    let Some(mac) = p.eth_start() else {
        error!(log, p, "eth", "ethernet did not start, restarting");
        p.restart();
        return offline(p, log, con, "ethernet did not start", trial);
    };
    let ipcfg = ltegw_ip::Config {
        mac,
        ip: s.eth_ip.to_be_bytes(),
        prefix: s.eth_mask.leading_ones() as u8,
        gateway: s.eth_gw.to_be_bytes(),
        vlan: (s.eth_vlan != 0).then_some(s.eth_vlan),
        wg_endpoint: (s.wg_ep_ip.to_be_bytes(), s.wg_ep_port),
        wg_port: s.wg_port,
        metrics_ip: s.metrics_ip.to_be_bytes(),
        admin_ip: s.admin_ip.to_be_bytes(),
        ntp_ip: (s.ntp_ip != 0).then_some(s.ntp_ip.to_be_bytes()),
        update_max: p.ota_slot_size(),
    };
    let mut seed = [0u8; 8];
    p.random(&mut seed);
    let stack = match Stack::new(ipcfg, u64::from_le_bytes(seed), storage) {
        Ok(st) => st,
        Err(e) => {
            error!(log, p, "eth", "network settings refused: {e:?}");
            return offline(p, log, con, "network settings refused", trial);
        }
    };
    info!(
        log,
        p,
        "eth",
        "started, mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, {}/{} via {}, vlan {}",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
        ip_fmt(s.eth_ip),
        s.eth_mask.leading_ones(),
        ip_fmt(s.eth_gw),
        s.eth_vlan
    );

    if p.usb_start() {
        info!(log, p, "usb", "host started, waiting for the phone");
    } else {
        error!(log, p, "usb", "host did not start");
    }

    // A lease that covers our own networks would let the phone pull that traffic to itself.
    let forbidden = [
        TetherPrefix {
            net: s.eth_ip & s.eth_mask,
            mask: s.eth_mask,
        },
        TetherPrefix {
            net: s.wg_addr & 0xffff_fffc,
            mask: 0xffff_fffc,
        },
        TetherPrefix {
            net: s.wg_ep_ip,
            mask: 0xffff_ffff,
        },
    ];
    let cfg = FwdCfg {
        wg_addr: s.wg_addr,
        probe_ip: s.probe_ip,
        probe_s: s.probe_s,
        nat: NatCfg {
            tun_src: s.wg_peer,
            tun_mtu: s.tun_mtu,
            mss: s.tun_mtu.saturating_sub(40),
            forbidden,
        },
        forbidden,
    };
    let mut id = [0u8; 2];
    p.random(&mut id);
    let m = FwdMem {
        log,
        nat,
        tunnel,
        drv,
        tunq,
        pipe,
        sig,
    };
    let mut f = Fwd::new(m, cfg, clock, u16::from_le_bytes(id), version, rr, trial);
    f.sig_on = sig_self_test(p, f.log, usb_data.as_mut_slice());
    let now_ms = p.now_us() / 1000;
    let v = f.pipe.vector.start(p, now_ms);
    vector_verdict(&mut f, p, v);
    #[cfg(feature = "prof")]
    {
        let b = crate::bench::run(
            &mut f.pipe.vector,
            p,
            |p| p.now_us(),
            plain.as_mut_slice(),
            rx.as_mut_slice(),
        );
        let (log, e) = (&mut *f.log, &f.pipe.vector);
        crate::bench::lines(1, e, b, &mut |a| {
            log.write(p, crate::log::Level::Info, "vector", a)
        });
        if let Some(pl) = crate::bench::places(
            &mut f.pipe.vector,
            p,
            |p| p.now_us(),
            plain.as_mut_slice(),
            rx.as_mut_slice(),
        ) {
            let log = &mut *f.log;
            log.write(
                p,
                crate::log::Level::Info,
                "vector",
                format_args!("buffers at {:x} and {:x}", pl.at[0], pl.at[1]),
            );
            for (po, (s, o)) in pl.seal.iter().zip(&pl.open).enumerate() {
                log.write(
                    p,
                    crate::log::Level::Info,
                    "vector",
                    format_args!(
                        "plain +{po}: seal {} {} {} {}, open {} {} {} {} us by sealed +0..3",
                        s[0], s[1], s[2], s[3], o[0], o[1], o[2], o[3]
                    ),
                );
            }
        }
        wipe(plain.as_mut_slice());
        wipe(rx.as_mut_slice());
    }
    f.pipe.link.started = p.worker_start(MSG_MAX, DEPTH);
    if f.pipe.link.started {
        info!(
            f.log,
            p,
            "gw",
            "cipher worker started on the other core, {DEPTH} jobs of up to {MSG_MAX} bytes"
        );
    } else {
        error!(
            f.log,
            p, "gw", "cipher worker did not start, running single-core"
        );
    }
    con.running = true;
    let now_ms = p.now_us() / 1000;
    let g = Gateway {
        f,
        tether,
        stack,
        con,
        change: pending,
        inbox,
        usb_data,
        frame,
        plain,
        dec,
        rx,
        ntp: s.ntp_ip != 0,
        start_ms: now_ms,
        next_tick_ms: now_ms + TICK_MS,
        next_poll_ms: now_ms,
        ticks: 0,
        eth_link: false,
        tunnel_up: false,
        tunnel_log_ms: now_ms,
        status_ms: now_ms,
        sup: Supervisor::new(now_ms),
        more: false,
    };
    let (size, free) = (p.stack_size(), p.stack_free_min());
    info!(
        g.f.log,
        p, "main", "gateway running, task stack {size} bytes, least free so far {free}"
    );
    g.con.prompt(p);
    Mode::Running(g)
}

/// Runs the upload signature check over the running image, which is known to be good. A pass proves the check and
/// the trusted key lookup work on this board before any upload depends on them.
fn sig_self_test<P: Platform>(p: &mut P, log: &mut Log, buf: &mut [u8]) -> bool {
    let mut key = [0u8; 32];
    let len = p.ota_running_len();
    if len == 0 || buf.is_empty() || !p.ota_trusted_digest(&mut key) {
        error!(
            log,
            p, "update", "signature self-test: the running image or its key cannot be read"
        );
        return false;
    }
    let mut v = Verifier::new(len, key);
    let mut at = 0u32;
    while at < len {
        let n = buf.len().min((len - at) as usize);
        let Some(chunk) = buf.get_mut(..n) else {
            return false;
        };
        if !p.ota_running_read(at, chunk) {
            error!(log, p, "update", "signature self-test: read failed at {at}");
            return false;
        }
        v.update(chunk);
        at = at.saturating_add(n as u32);
        p.wdt_feed();
    }
    match v.finish() {
        ltegw_sig::Verdict::Accepted => {
            info!(
                log,
                p, "update", "signature self-test passed on the running image ({len} bytes)"
            );
            true
        }
        ltegw_sig::Verdict::Rejected(why) => {
            error!(log, p, "update", "signature self-test FAILED: {why:?}");
            false
        }
    }
}

fn usb_event(ev: UsbEv, data: &[u8]) -> Event<'_> {
    let d = |len: usize| data.get(..len).unwrap_or(data);
    match ev {
        UsbEv::NewDevice(a) => Event::NewDevice(a),
        UsbEv::Gone => Event::DeviceGone,
        UsbEv::Control { status, len } => Event::ControlDone {
            status,
            data: d(len),
        },
        UsbEv::BulkIn { pipe, status, len } => Event::BulkIn {
            pipe,
            status,
            data: d(len),
        },
        UsbEv::BulkOut { pipe, status } => Event::BulkOutDone { pipe, status },
        UsbEv::Interrupt { status, len } => Event::InterruptIn {
            status,
            data: d(len),
        },
    }
}

impl Gateway<'_> {
    /// One pass of the loop: USB events, Ethernet frames, timers, the console, the watchdog.
    pub fn iteration<P: Platform>(&mut self, p: &mut P) {
        let m = Prof::mark(p);
        p.wait(if self.more { 0 } else { WAIT_MS });
        self.f.prof.add(p, Stage::Wait, m);
        self.f.prof.count(Count::Passes, 1);
        self.more = false;
        let t0 = p.now_us();
        self.f.now_us = t0;

        let m = Prof::mark(p);
        self.usb_events(p, t0);
        self.inbox.begin(&[]);
        let Fwd { drv, log, .. } = &mut self.f;
        drv.step(&mut UsbIo { p, log }, &mut *self.inbox, t0);
        self.drain_inbox(p);
        self.f.prof.add(p, Stage::Usb, m);

        for i in 0..ETH_BURST {
            // Transfers the phone has finished meanwhile are taken back, so a long burst does not run out of them.
            if i % USB_EVERY == USB_EVERY - 1 {
                let m = Prof::mark(p);
                p.wait(0);
                self.usb_events(p, t0);
                self.f.prof.add(p, Stage::Usb, m);
            }
            self.pump(p, Need::Room);
            let m = Prof::mark(p);
            let Some(n) = p.eth_rx(&mut self.frame[..]) else {
                break;
            };
            self.f.prof.add(p, Stage::EthRx, m);
            self.f.pipe.behind = p.eth_rx_pending();
            self.eth_input(p, n);
            if i + 1 == ETH_BURST {
                self.more = true;
            }
        }
        // Nothing more is queued: finish what is in flight before the loop may block.
        if !self.more {
            self.pump(p, Need::Drain);
        }

        let now = self.f.now_ms();
        if now >= self.next_poll_ms {
            self.poll_stack(p);
        }
        // Timers run late rather than twice: after a long flash write the next tick is simply 100 ms on.
        if now >= self.next_tick_ms {
            self.next_tick_ms = (self.next_tick_ms + TICK_MS).max(now + 1);
            // The timers see the tunnel with every prepared packet committed.
            self.pump(p, Need::Drain);
            self.tick(p);
        }

        if self.con.poll(p) {
            self.log_status(p);
        }
        if core::mem::take(&mut self.f.restart) {
            p.restart();
        }
        // Frames the driver collected for the phone during this pass leave before the loop may block.
        let Fwd { drv, log, .. } = &mut self.f;
        drv.flush(&mut UsbIo { p, log });
        let took = p.now_us().saturating_sub(t0);
        self.f.n.loop_max_us = self
            .f
            .n
            .loop_max_us
            .max(u32::try_from(took).unwrap_or(u32::MAX));
        p.wdt_feed();
    }

    fn usb_events<P: Platform>(&mut self, p: &mut P, t0: u64) {
        while let Some(ev) = p.usb_next_event(&mut self.usb_data[..]) {
            let ev = usb_event(ev, &self.usb_data[..]);
            self.inbox.begin(&self.usb_data[..]);
            let Fwd { drv, log, .. } = &mut self.f;
            drv.event(&mut UsbIo { p, log }, &mut *self.inbox, ev, t0);
            self.drain_inbox(p);
        }
    }

    fn eth_input<P: Platform>(&mut self, p: &mut P, n: usize) {
        let m = Prof::mark(p);
        let now = self.f.now_ms();
        // Only these counters are exposed by the gateway; avoid copying the full HTTP statistics.
        self.f.stack_stats.filtered = self.stack.stats().filtered;
        self.f.stack_stats.vlan_dropped = self.stack.stats().vlan_dropped;
        self.f.stack_stats.tx_failed = self.stack.stats().tx_failed;
        let Some(frame) = self.frame.get_mut(..n) else {
            return;
        };
        let mut host = NetSide {
            f: &mut self.f,
            tether: self.tether,
            p,
            plain: self.plain,
            dec: self.dec,
        };
        self.stack.input(now, frame, &mut host);
        self.next_poll_ms = now + self.stack.poll_delay_ms(now);
        self.flush(p);
        self.f.prof.add(p, Stage::Input, m);
    }

    fn poll_stack<P: Platform>(&mut self, p: &mut P) {
        let now = self.f.now_ms();
        // Only these counters are exposed by the gateway; avoid copying the full HTTP statistics.
        self.f.stack_stats.filtered = self.stack.stats().filtered;
        self.f.stack_stats.vlan_dropped = self.stack.stats().vlan_dropped;
        self.f.stack_stats.tx_failed = self.stack.stats().tx_failed;
        let mut host = NetSide {
            f: &mut self.f,
            tether: self.tether,
            p,
            plain: self.plain,
            dec: self.dec,
        };
        self.stack.poll(now, &mut host);
        self.next_poll_ms = now + self.stack.poll_delay_ms(now);
    }

    /// Hands the queued tunnel datagrams to the IP stack and lets them leave. The stack's callbacks may queue more.
    fn flush<P: Platform>(&mut self, p: &mut P) {
        for _ in 0..4 {
            if self.f.tunq.is_empty() {
                return;
            }
            let (mut i, mut queued) = (0, false);
            while let Some(d) = self.f.tunq.get(i) {
                if self
                    .stack
                    .udp_direct(d, &mut |head, body| p.eth_tx_parts(head, body))
                    .is_none()
                {
                    if !self.stack.udp_send(d) {
                        self.f.n.udp_send_failed = self.f.n.udp_send_failed.wrapping_add(1);
                    }
                    queued = true;
                }
                i += 1;
            }
            self.f.tunq.clear();
            if !queued {
                return;
            }
            self.poll_stack(p);
        }
    }

    fn drain_inbox<P: Platform>(&mut self, p: &mut P) {
        if self.inbox.is_empty() {
            return;
        }
        let now = self.f.now32();
        for i in 0..self.inbox.len() {
            self.pump(p, Need::Room);
            // Work waiting in either direction: frames from the router count too, so that a packet from the phone
            // goes to the worker while this core turns to them.
            self.f.pipe.behind = usize::from(
                i + 1 < self.inbox.len() || p.usb_pending() != 0 || p.eth_rx_pending() != 0,
            );
            let mut host = PhoneSide { f: &mut self.f, p };
            match self.inbox.item(i) {
                Some(Item::Frame { off, len }) => {
                    // The frame is still where the driver found it: the transfer in usb_data.
                    let (off, len) = (usize::from(off), usize::from(len));
                    let frame = self.usb_data.get(off..off + len).unwrap_or(&[]);
                    self.tether.rx(&mut host, frame, now);
                }
                Some(Item::Link { up: true, mac }) => {
                    info!(host.f.log, host.p, "gw", "phone link up");
                    self.tether.link_up(&mut host, &mac, now);
                }
                Some(Item::Link { up: false, .. }) => {
                    warn!(host.f.log, host.p, "gw", "phone link down");
                    self.tether.link_down(&mut host);
                }
                None => {}
            }
            self.flush(p);
        }
        if let Some(t) = self.inbox.status() {
            self.f.phone_text(p, t);
        }
        self.f.inbox_dropped = self.f.inbox_dropped.wrapping_add(self.inbox.dropped);
        self.inbox.dropped = 0;
        self.inbox.clear();
    }

    /// Tick, every 100 ms: tether and probe timers, the tunnel's timers; every tenth call the 1 s work.
    fn tick<P: Platform>(&mut self, p: &mut P) {
        self.ticks += 1;
        let on_second = self.ticks.is_multiple_of(10);
        let (now_us, now32, now_ms) = (self.f.now_us, self.f.now32(), self.f.now_ms());
        self.tether
            .tick(&mut PhoneSide { f: &mut self.f, p }, now32);

        let pc = probe::Cfg {
            probe_ip: self.f.cfg.probe_ip,
            probe_s: self.f.cfg.probe_s,
            bound: matches!(self.tether.state(), TetherState::Bound | TetherState::Renew),
        };
        if self.f.probe.tick(now32, now_us as i64, on_second, &pc) {
            let (src, dst) = (self.tether.addr(), self.f.cfg.probe_ip);
            let h = TETHER_HEADROOM;
            if let Some(n) = self.f.probe.build(&mut self.plain[..], h, src, dst) {
                let ok = self.tether.send_ip(
                    &mut PhoneSide { f: &mut self.f, p },
                    &mut self.plain[..],
                    h,
                    n,
                );
                self.f.probe.sent(ok, now_us as i64);
            }
        }

        let Fwd {
            tunnel,
            clock,
            tunq,
            ..
        } = &mut self.f;
        if let Some(t) = tunnel.as_mut() {
            let mut out = [0u8; 160];
            let mut env = WgEnv { p, clock, now_us };
            if let Some(n) = t.tick(now_ms, &mut env, &mut out)
                && let (Some(slot), Some(src)) = (tunq.slot(), out.get(..n))
                && let Some(d) = slot.get_mut(..n)
            {
                d.copy_from_slice(src);
                tunq.commit(n);
            }
        }
        self.flush(p);
        if on_second {
            self.second(p);
        }
    }

    fn second<P: Platform>(&mut self, p: &mut P) {
        // Under a flood of frames the loop may never block; the idle task must still run for its watchdog.
        p.sleep(1);
        let (now_ms, now32) = (self.f.now_ms(), self.f.now32());
        if let Some(v) = self.f.pipe.vector.check(p, now_ms) {
            vector_verdict(&mut self.f, p, v);
        }
        if self.f.pipe.vector.news().is_some() {
            error!(
                self.f.log,
                p, "vector", "vector unit refused a run on core 1; scalar from now on"
            );
        }
        let up_s = now_ms.saturating_sub(self.start_ms) / 1000;
        self.f.nat.tick(now32);
        self.f.clock.tick(self.f.now_us / 1_000_000);
        if let Some(v) = self.f.clock.persist_request() {
            let ok = settings::hwm_store(p, v);
            self.f.clock.persist_done(ok);
            if !ok {
                error!(self.f.log, p, "gw", "could not store the handshake clock");
            }
        }

        if self.ntp && self.f.sntp.due(now_ms) {
            let mut nonce = [0u8; 8];
            p.random(&mut nonce);
            let mut pkt = [0u8; PACKET];
            if self.f.sntp.request(now_ms, nonce, &mut pkt) {
                self.stack.ntp_send(&pkt);
                self.poll_stack(p);
            }
        }

        let link = p.eth_link();
        if link != self.eth_link {
            self.eth_link = link;
            info!(
                self.f.log,
                p,
                "eth",
                "link {}",
                if link { "up" } else { "down" }
            );
        }
        let up = self.f.tunnel.as_ref().is_some_and(Tunnel::is_up);
        if self.tunnel_up && !up {
            warn!(self.f.log, p, "gw", "tunnel down");
        }
        self.tunnel_up = up;
        if !up && now_ms.saturating_sub(self.tunnel_log_ms) >= TUNNEL_LOG_MS {
            self.tunnel_log_ms = now_ms;
            if let Some(ts) = self.f.tunnel.as_ref().map(Tunnel::stats) {
                let st = self.stack.stats();
                warn!(
                    self.f.log,
                    p,
                    "gw",
                    "tunnel down: {} initiations sent, {} handshakes, {} auth failures, {} datagrams from the endpoint",
                    ts.initiations_sent,
                    ts.handshakes_completed,
                    ts.auth_failures,
                    st.udp_in
                );
            }
        }

        self.supervise(p, now_ms, now32);
        self.trial(p, up_s);
        if now_ms.saturating_sub(self.status_ms) >= STATUS_S * 1000 {
            self.status_ms = now_ms;
            self.log_status(p);
        }
    }

    /// Power-cycles the phone's port when the link is up but useless, or a device sits unclaimed.
    fn supervise<P: Platform>(&mut self, p: &mut P, now_ms: u64, now32: u32) {
        let st = self.f.drv.stats();
        let obs = Obs {
            up: st.up,
            idle: st.state == 0,
            connected: p.usb_port_status().connected != 0,
            held: matches!(self.tether.state(), TetherState::Bound | TetherState::Renew),
            gw_age_ms: self.tether.gw_age_ms(now32),
        };
        let Fwd { drv, log, .. } = &mut self.f;
        match self.sup.step(now_ms, &obs) {
            Act::None => {}
            Act::Reset(why) => {
                warn!(
                    log,
                    p, "usb", "tether unusable ({why}), resetting the phone port"
                );
                drv.request_reset(why);
            }
            Act::Recycle(why) => {
                warn!(log, p, "usb", "{why}, cycling the port power");
                drv.recycle_idle(&mut UsbIo { p, log }, why);
            }
        }
    }

    /// An image on trial is confirmed when the admin host reads /version, or rolled back after TRIAL_S. The scraper
    /// does not confirm it: whoever pushed the image checks it first.
    fn trial<P: Platform>(&mut self, p: &mut P, up_s: u64) {
        if !self.f.trial {
            return;
        }
        if self.f.confirm_asked {
            if let Some((c, old)) = self.change.take() {
                if !c.store(&self.con.settings, &old, p) {
                    error!(
                        self.f.log,
                        p,
                        "main",
                        "could not store the settings change, restoring the previous image"
                    );
                    p.ota_rollback();
                    p.restart();
                    return;
                }
                warn!(self.f.log, p, "main", "settings change stored");
            }
            self.f.trial = false;
            if p.ota_mark_valid() {
                warn!(self.f.log, p, "main", "update confirmed by the admin host");
            } else {
                error!(self.f.log, p, "main", "could not confirm the update");
            }
        } else if up_s > TRIAL_S {
            error!(
                self.f.log,
                p, "main", "update not confirmed in {TRIAL_S} s, restoring the previous image"
            );
            p.ota_rollback();
            // Still on trial, so the bootloader restores the previous image on any restart.
            error!(
                self.f.log,
                p, "main", "could not restore the previous image, restarting"
            );
            p.restart();
            self.f.trial = false;
        }
    }

    fn log_status<P: Platform>(&mut self, p: &mut P) {
        let mut line = [0u8; 200];
        let mut host = NetSide {
            f: &mut self.f,
            tether: self.tether,
            p,
            plain: self.plain,
            dec: self.dec,
        };
        let n = host.status_line(&mut line).min(line.len());
        info!(
            self.f.log,
            p,
            "metrics",
            "{}",
            text(line.get(..n).unwrap_or(&[]))
        );
    }
}

/// What `pump` waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Need {
    /// Room in both windows for the next packet.
    Room,
    /// Both windows empty.
    Drain,
}

/// What one look at the worker's results found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Taken {
    Nothing,
    /// A result was used, or the worker was given up on.
    Progress,
    /// A result for a job already done here, dropped.
    Late,
}

impl Gateway<'_> {
    /// Commits finished packets in their order and takes the worker's results until `need` is met. A wait on the
    /// worker lasts at most WAIT_US without a result; then its jobs are done here.
    fn pump<P: Platform>(&mut self, p: &mut P, need: Need) {
        let mut deadline: Option<u64> = None;
        let mut sent = 0;
        loop {
            self.commit_ready(p, &mut sent);
            if self.f.pipe.link.holds() == 0 {
                break;
            }
            let pipe = &self.f.pipe;
            let met = match need {
                Need::Room => pipe.dec.room() && pipe.enc.room(),
                Need::Drain => pipe.idle(),
            };
            let wait_ms = if met {
                0
            } else {
                let now = p.now_us();
                let end = *deadline.get_or_insert(now + WAIT_US);
                if now >= end {
                    self.give_up(p, false);
                    deadline = None;
                    continue;
                }
                u32::try_from((end - now).div_ceil(1000)).unwrap_or(1)
            };
            match self.take_result(p, wait_ms, &mut sent) {
                Taken::Nothing if met => break,
                Taken::Progress => deadline = None,
                Taken::Nothing | Taken::Late => {}
            }
        }
        if sent > 0 {
            self.poll_stack(p);
        }
    }

    /// Commits, oldest first, every packet whose cipher step is done or must now be done here.
    fn commit_ready<P: Platform>(&mut self, p: &mut P, sent: &mut usize) {
        loop {
            let mut any = false;
            while let Some((i, st, t)) = self.f.pipe.enc.head() {
                let (r, local) = match st {
                    State::Worker { .. } => break,
                    State::Done(r) => (r, true),
                    State::Lost(len) => (self.run_lost(p, Dir::Encrypt, i, len), false),
                };
                self.f.pipe.enc.pop();
                any = true;
                let now = self.f.now_ms();
                let ok = self
                    .f
                    .tunnel
                    .as_mut()
                    .is_some_and(|tun| tun.commit_send(now, t, r.is_some()).is_ok());
                let len = r.unwrap_or(0);
                let d = if local {
                    self.f.pipe.enc_buf.get(i).and_then(|b| b.get(..len))
                } else {
                    self.plain.get(..len)
                };
                if ok
                    && let Some(d) = d
                    && self
                        .stack
                        .udp_direct(d, &mut |head, body| p.eth_tx_parts(head, body))
                        .is_none()
                {
                    if !self.stack.udp_send(d) {
                        self.f.n.udp_send_failed = self.f.n.udp_send_failed.wrapping_add(1);
                    }
                    self.sent(p, sent);
                }
            }
            while let Some((i, st, t)) = self.f.pipe.dec.head() {
                let (r, local) = match st {
                    State::Worker { .. } => break,
                    State::Done(r) => (r, true),
                    State::Lost(len) => (self.run_lost(p, Dir::Decrypt, i, len), false),
                };
                self.f.pipe.dec.pop();
                any = true;
                let now = self.f.now_ms();
                let h = TETHER_HEADROOM;
                let buf: &mut [u8] = if local {
                    match self.dec.get_mut(i) {
                        Some(b) => b,
                        None => continue,
                    }
                } else {
                    self.plain
                };
                let opened = r.and_then(|n| buf.get(h..h + n));
                let res = match self.f.tunnel.as_mut() {
                    Some(tun) => tun.commit_receive(now, t, opened),
                    None => Received::Nothing,
                };
                if let Received::Packet(n) = res {
                    from_tunnel(&mut self.f, self.tether, p, buf, n);
                }
            }
            if !any {
                break;
            }
        }
    }

    /// Runs here a job the worker was given up on, from the message kept in its slot; the output goes to `plain`.
    fn run_lost<P: Platform>(
        &mut self,
        p: &mut P,
        dir: Dir,
        i: usize,
        len: usize,
    ) -> Option<usize> {
        let m = Prof::mark(p);
        let (slot, out) = match dir {
            Dir::Decrypt => (
                &mut self.dec.get_mut(i)?[..],
                self.plain.get_mut(TETHER_HEADROOM..)?,
            ),
            Dir::Encrypt => (
                &mut self.f.pipe.enc_buf.get_mut(i)?[..],
                &mut self.plain[..],
            ),
        };
        let r = slot
            .get(..len)
            .and_then(Job::decode)
            .and_then(|(_, job, input)| {
                ltegw_wg::run_with(&mut self.f.pipe.vector.source(p), &job, input, out)
            });
        wipe(slot);
        let stage = match dir {
            Dir::Decrypt => Stage::Decrypt,
            Dir::Encrypt => Stage::Encrypt,
        };
        self.f.prof.add(p, stage, m);
        self.f.pipe.count_local(dir);
        r
    }

    /// One result from the worker, if one comes within `wait_ms`: checked against the oldest job it holds, which is
    /// then the oldest packet of its direction, and committed.
    fn take_result<P: Platform>(&mut self, p: &mut P, wait_ms: u32, sent: &mut usize) -> Taken {
        let m = Prof::mark(p);
        let n = match self.rx.get_mut(RX_AT..) {
            Some(b) => p.worker_recv(b, wait_ms),
            None => 0,
        };
        if wait_ms > 0 {
            self.f.prof.add(p, Stage::WorkerWait, m);
        }
        if n == 0 {
            return Taken::Nothing;
        }
        let o = self.rx.get(RX_AT..RX_AT + n).and_then(Outcome::decode);
        let front = self.f.pipe.link.oldest();
        let (Some(o), Some(front)) = (o, front) else {
            self.give_up(p, true);
            return Taken::Progress;
        };
        if before(o.seq, front.seq) {
            let s = &mut self.f.pipe.link.stats;
            s.late = s.late.wrapping_add(1);
            return Taken::Late;
        }
        let pipe = &self.f.pipe;
        let fits = match front.dir {
            Dir::Decrypt => pipe.dec.head().is_some_and(|(i, st, t)| {
                i == front.slot
                    && st
                        == State::Worker {
                            seq: o.seq,
                            len: worker_len(st),
                        }
                    && o.kind == Kind::Open
                    && o.len.is_none_or(|l| l == t.plain_len())
            }),
            Dir::Encrypt => pipe.enc.head().is_some_and(|(i, st, t)| {
                i == front.slot
                    && st
                        == State::Worker {
                            seq: o.seq,
                            len: worker_len(st),
                        }
                    && o.kind == Kind::Seal
                    && o.len.is_none_or(|l| l == t.datagram_len())
            }),
        };
        if o.seq != front.seq || !fits {
            self.give_up(p, true);
            return Taken::Progress;
        }
        if self.f.pipe.link.retry_at_ms.take().is_some() {
            info!(self.f.log, p, "gw", "cipher worker answering again");
        }
        self.f.pipe.answered(front.dir);
        let now = self.f.now_ms();
        let h = TETHER_HEADROOM;
        match front.dir {
            Dir::Decrypt => {
                let Some((i, _, t)) = self.f.pipe.dec.head() else {
                    return Taken::Progress;
                };
                self.f.pipe.dec.pop();
                if let Some(slot) = self.dec.get_mut(i) {
                    wipe(slot);
                }
                let opened = o.len.and_then(|l| self.rx.get(h..h + l));
                let res = match self.f.tunnel.as_mut() {
                    Some(tun) => tun.commit_receive(now, t, opened),
                    None => Received::Nothing,
                };
                if let Received::Packet(n) = res {
                    from_tunnel(&mut self.f, self.tether, p, &mut self.rx[..], n);
                }
            }
            Dir::Encrypt => {
                let Some((i, _, t)) = self.f.pipe.enc.head() else {
                    return Taken::Progress;
                };
                self.f.pipe.enc.pop();
                if let Some(slot) = self.f.pipe.enc_buf.get_mut(i) {
                    wipe(slot);
                }
                let ok = self
                    .f
                    .tunnel
                    .as_mut()
                    .is_some_and(|tun| tun.commit_send(now, t, o.len.is_some()).is_ok());
                let at = RX_AT + RESULT_HEADER;
                if ok
                    && let Some(d) = o.len.and_then(|l| self.rx.get(at..at + l))
                    && self
                        .stack
                        .udp_direct(d, &mut |head, body| p.eth_tx_parts(head, body))
                        .is_none()
                {
                    if !self.stack.udp_send(d) {
                        self.f.n.udp_send_failed = self.f.n.udp_send_failed.wrapping_add(1);
                    }
                    self.sent(p, sent);
                }
            }
        }
        Taken::Progress
    }

    /// Counts a datagram handed to the IP stack and lets them leave before its socket fills.
    fn sent<P: Platform>(&mut self, p: &mut P, sent: &mut usize) {
        self.f.prof.count(Count::PktsOut, 1);
        *sent += 1;
        if *sent >= SENDS_PER_POLL {
            *sent = 0;
            self.poll_stack(p);
        }
    }

    /// Gives the worker up after a timeout or a bad message: its jobs are done here, and the gateway runs
    /// single-core for BACKOFF_MS.
    fn give_up<P: Platform>(&mut self, p: &mut P, bad: bool) {
        let now = p.now_us() / 1000;
        self.f.pipe.give_up(now);
        let s = &mut self.f.pipe.link.stats;
        let (c, why) = if bad {
            (&mut s.bad, "sent a result that does not fit its job")
        } else {
            (&mut s.timeouts, "did not answer in time")
        };
        *c = c.wrapping_add(1);
        warn!(
            self.f.log,
            p,
            "gw",
            "cipher worker {why}, running single-core for {} s",
            BACKOFF_MS / 1000
        );
    }
}

fn worker_len(st: State) -> usize {
    match st {
        State::Worker { len, .. } => len,
        _ => 0,
    }
}

/// The task body on the board: boot, then the loop forever.
pub fn run<P: Platform>(p: &mut P) -> ! {
    // Every part is a constant, so it is written straight into this frame; a value returned by a function would be
    // built in another frame first and copied, doubling the stack needed.
    let mut mem = Mem {
        nat: const { Nat::new() },
        storage: const { Storage::new() },
        log: const { Log::new() },
        tunnel: None,
        drv: const { Driver::new() },
        tether: const { Tether::new() },
        tunq: const { TunQ::new() },
        inbox: const { Inbox::new() },
        sig: None,
        pipe: const { Pipeline::new() },
        dec: [DecBuf::ZERO; WINDOW],
        usb_data: [0; USB_DATA],
        frame: [0; FRAME],
        plain: [0; PLAIN],
        rx: [0; PLAIN],
    };
    match boot(p, &mut mem) {
        Mode::Offline(mut o) => loop {
            o.iteration(p);
        },
        Mode::Running(mut g) => loop {
            g.iteration(p);
        },
    }
}
