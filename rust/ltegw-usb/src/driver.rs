//! The tethering driver: enumeration decision, RNDIS and NCM setup, the bulk data path and recovery.
//! Any failure ends in `fail`, which drops the root port, waits and lets the phone enumerate again.

use crate::adb::Adb;
use crate::port::{Event, Level, Pipe, PipeSpec, Sink, Status, UsbPort};
use core::fmt;
use ltegw_core::ncm::{self, NCM_IN_MAX, NCM_PARAMS_LEN, NcmFrames, NcmParams};
use ltegw_core::rndis::{
    self, Msg, RNDIS_CTRL_MAX, RNDIS_ETH_MAX, RNDIS_ETH_MIN, RNDIS_FILTER_BROADCAST,
    RNDIS_FILTER_DIRECTED, RNDIS_OID_802_3_PERMANENT_ADDRESS, RNDIS_OID_GEN_CURRENT_PACKET_FILTER,
    RNDIS_PKT_HDR, RNDIS_RX_XFER, RNDIS_STATUS_MEDIA_DISCONNECT, RxFrames,
};
use ltegw_core::usbdesc::{UsbdescAdb, find_adb, find_ncm, find_rndis};

/// Outgoing transfers the port holds: small ones for one frame, large ones for several.
pub const OUT_SMALL: usize = 12;
pub const OUT_LARGE: usize = 5;
const NOUT: usize = OUT_SMALL + OUT_LARGE;
/// Transfers kept waiting for data from the phone. With one, the phone could hand over one transfer for every pass
/// of the owner's loop.
pub const IN_N: usize = 2;
/// What each of them holds, which is also what the phone is told it may send in one: five RNDIS messages with a
/// full frame, or an NCM block. Fewer and larger transfers cost less than more and smaller ones.
pub const IN_XFER: usize = RNDIS_RX_XFER as usize;
/// What a small transfer holds: an RNDIS or NCM message with one frame.
pub const OUT_SMALL_BUF: usize = 1664;
/// Frames one transfer carries at most, when the phone takes several RNDIS messages in one.
const OUT_PKTS: usize = 4;
/// What a large transfer holds: four RNDIS messages with a full frame each, every one rounded up to the largest
/// alignment a phone may ask for.
pub const OUT_BUF: usize = OUT_PKTS * OUT_SMALL_BUF;
const CFG_BUF: usize = 512;
const CMD_TIMEOUT_US: u64 = 5_000_000;
const XFER_TIMEOUT_US: u64 = 5_000_000;
const BACKOFF_MIN_MS: u32 = 1000;
const BACKOFF_MAX_MS: u32 = 60_000;
const STABLE_US: u64 = 60_000_000;
const FIRST_POLL_US: u64 = 10_000;
const NEXT_POLL_US: u64 = 40_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    Init,
    Query,
    Filter,
    Up,
    Down,
    Backoff,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    None,
    Cmd,
    Get,
    Ka,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CmdPhase {
    None,
    Send,
    Sent,
    Poll,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Rndis,
    Ncm,
}

/// Counters of the driver. `state` is 0 idle, 1 to 3 RNDIS setup steps, 4 up, 5 tearing down, 6 backing off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Times the link came up.
    pub attaches: u32,
    /// Times the port was reset to recover.
    pub restarts: u32,
    /// Devices refused.
    pub rejected: u32,
    /// Malformed bulk transfers.
    pub rx_bad: u32,
    pub rx_errors: u32,
    pub tx_errors: u32,
    pub tx_dropped: u32,
    /// Ethernet frame bytes, as a Linux interface counts them.
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub up: bool,
    pub state: u8,
    /// Sessions ended because the owner called `request_reset`, and port cycles from `recycle_idle`.
    pub reset_requests: u32,
    pub idle_cycles: u32,
    /// Status readings taken from the phone over adb, and failed attempts.
    pub adb_ok: u32,
    pub adb_fail: u32,
}

struct Hex<'a>(&'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

pub struct Driver {
    now: u64,
    state: State,
    mode: Mode,
    st: Stats,

    dev_open: bool,
    claimed: [bool; 2],
    ctrl_if: u8,
    data_if: u8,
    notify_mps: u16,
    bulk_mps: u16,
    mac_string: u8,
    ncm_alt: u16,
    adb_info: Option<UsbdescAdb>,
    pending_addr: Option<u8>,
    fail_reason: Option<&'static str>,
    gone: bool,

    op: Op,
    ctrl_busy: bool,
    ctrl_since: u64,
    cmd_phase: CmdPhase,
    cmd: Option<Msg>,
    cmd_deadline: u64,
    next_poll: u64,
    req_id: u32,
    ka_id: u32,
    ka_pending: bool,
    resp_avail: bool,
    nstep: u8,
    nsent: bool,
    ncm: NcmParams,
    nseq: u16,
    mac: [u8; 6],

    in_n: usize,
    notify_busy: bool,
    in_errs: u8,
    notify_errs: u8,
    out_since: [u64; NOUT],
    // Whether each transfer in flight is a large one, in the order they were submitted, which is the order they end.
    out_large: [bool; NOUT],
    large_n: usize,
    out_head: usize,
    out_n: usize,
    out_buf: [u8; OUT_BUF],
    // RNDIS frames collected in out_buf for one transfer: how many, their bytes, where the last message starts.
    batch_n: usize,
    batch_len: usize,
    batch_last: usize,
    // What the phone's RNDIS answer allows in one transfer, within our own limits.
    rndis_pkts: usize,
    rndis_align: usize,
    rndis_xfer: usize,

    port_off: bool,
    want_off: bool,
    backoff_ms: u32,
    backoff_until: u64,
    up_since: u64,

    adb: Adb,
}

impl Default for Driver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver {
    pub const fn new() -> Self {
        Driver {
            now: 0,
            state: State::Idle,
            mode: Mode::Rndis,
            st: Stats {
                attaches: 0,
                restarts: 0,
                rejected: 0,
                rx_bad: 0,
                rx_errors: 0,
                tx_errors: 0,
                tx_dropped: 0,
                rx_bytes: 0,
                tx_bytes: 0,
                up: false,
                state: 0,
                reset_requests: 0,
                idle_cycles: 0,
                adb_ok: 0,
                adb_fail: 0,
            },
            dev_open: false,
            claimed: [false; 2],
            ctrl_if: 0,
            data_if: 0,
            notify_mps: 0,
            bulk_mps: 0,
            mac_string: 0,
            ncm_alt: 0,
            adb_info: None,
            pending_addr: None,
            fail_reason: None,
            gone: false,
            op: Op::None,
            ctrl_busy: false,
            ctrl_since: 0,
            cmd_phase: CmdPhase::None,
            cmd: None,
            cmd_deadline: 0,
            next_poll: 0,
            req_id: 0,
            ka_id: 0,
            ka_pending: false,
            resp_avail: false,
            nstep: 0,
            nsent: false,
            ncm: NcmParams {
                out_max: 0,
                out_div: 0,
                out_rem: 0,
                out_align: 0,
            },
            nseq: 0,
            mac: [0; 6],
            in_n: 0,
            notify_busy: false,
            in_errs: 0,
            notify_errs: 0,
            out_since: [0; NOUT],
            out_large: [false; NOUT],
            large_n: 0,
            out_head: 0,
            out_n: 0,
            out_buf: [0; OUT_BUF],
            batch_n: 0,
            batch_len: 0,
            batch_last: 0,
            rndis_pkts: 1,
            rndis_align: 1,
            rndis_xfer: OUT_BUF,
            port_off: false,
            want_off: false,
            backoff_ms: BACKOFF_MIN_MS,
            backoff_until: 0,
            up_since: 0,
            adb: Adb::new(),
        }
    }

    pub fn stats(&self) -> Stats {
        let mut s = self.st;
        s.up = self.state == State::Up;
        s.state = self.state as u8;
        s.adb_ok = self.adb.ok();
        s.adb_fail = self.adb.fail();
        s
    }

    /// Feeds one platform event in.
    pub fn event<P: UsbPort, S: Sink>(
        &mut self,
        port: &mut P,
        sink: &mut S,
        ev: Event<'_>,
        now_us: u64,
    ) {
        self.now = now_us;
        match ev {
            Event::NewDevice(addr) => self.on_new_device(addr),
            Event::DeviceGone => self.gone = true,
            Event::ControlDone { status, data } => self.on_control(port, sink, status, data),
            Event::BulkIn {
                pipe: Pipe::Data,
                status,
                data,
            } => self.on_bulk_in(port, sink, status, data),
            Event::BulkIn {
                pipe: Pipe::Adb,
                status,
                data,
            } => self.adb.on_in(port, sink, status, data, now_us),
            Event::BulkOutDone {
                pipe: Pipe::Data,
                status,
            } => {
                self.on_out_done(status);
                if self.out_n == 0 || self.batch_n >= self.rndis_pkts {
                    self.flush(port);
                }
            }
            Event::BulkOutDone {
                pipe: Pipe::Adb,
                status,
            } => self.adb.on_out_done(port, status, now_us),
            Event::InterruptIn { status, data } => self.on_notify(port, status, data),
        }
        self.pump(port);
        self.advance(port, sink);
    }

    /// Timers. Call about every 10 ms.
    pub fn step<P: UsbPort, S: Sink>(&mut self, port: &mut P, sink: &mut S, now_us: u64) {
        self.now = now_us;
        match self.state {
            State::Init | State::Query | State::Filter => self.pump(port),
            State::Up => {
                self.pump(port);
                self.adb.step(port, now_us);
                self.flush(port);
                if self.out_n > 0
                    && self
                        .now
                        .saturating_sub(self.out_since[self.out_head % NOUT])
                        > XFER_TIMEOUT_US
                {
                    self.fail("bulk out stuck");
                }
            }
            State::Backoff => {
                if self.now >= self.backoff_until && port.port_power(true) {
                    self.port_off = false;
                    self.state = State::Idle;
                }
            }
            State::Idle | State::Down => {}
        }
        self.advance(port, sink);
    }

    /// The owner found the link useless although USB is healthy: ends the session like an internal failure, with
    /// the same port cycle and backoff. Does nothing outside a session. The work happens on the next `step`.
    pub fn request_reset(&mut self, why: &'static str) {
        if self.in_session() && self.fail_reason.is_none() {
            self.st.reset_requests = self.st.reset_requests.saturating_add(1);
            self.fail(why);
        }
    }

    /// Cycles the port power of a driver that has no session, for a device the port reports but the driver never
    /// took up. False when a session or a pending device exists or the port refused. It is back on after the
    /// minimum backoff.
    pub fn recycle_idle<P: UsbPort>(&mut self, port: &mut P, why: &str) -> bool {
        if self.state != State::Idle || self.pending_addr.is_some() || !port.port_power(false) {
            return false;
        }
        port.log(Level::Warn, format_args!("port power cycle: {why}"));
        self.st.idle_cycles = self.st.idle_cycles.saturating_add(1);
        self.release(port);
        self.port_off = true;
        self.gone = false;
        self.backoff_until = self.after(u64::from(BACKOFF_MIN_MS) * 1000);
        self.state = State::Backoff;
        true
    }

    /// Wraps one Ethernet frame for the phone. It leaves at once when no transfer is in flight; otherwise RNDIS frames
    /// collect until a transfer is full, the last one completes, or `flush`. False when the link is down or the frame
    /// was dropped.
    pub fn send_frame<P: UsbPort>(&mut self, port: &mut P, frame: &[u8]) -> bool {
        let len = frame.len();
        if !(RNDIS_ETH_MIN..=RNDIS_ETH_MAX).contains(&len) {
            return false;
        }
        if self.state != State::Up {
            self.st.tx_dropped = self.st.tx_dropped.saturating_add(1);
            return false;
        }
        let ok = match self.mode {
            Mode::Ncm => self.send_ncm(port, frame),
            Mode::Rndis => self.queue_rndis(port, frame),
        };
        if !ok {
            return false;
        }
        self.st.tx_bytes = self.st.tx_bytes.saturating_add(len as u64);
        true
    }

    /// Submits the frames collected for the phone. Call it at the end of every pass of the loop. False while they
    /// still wait for a free transfer.
    pub fn flush<P: UsbPort>(&mut self, port: &mut P) -> bool {
        if self.batch_n == 0 {
            return true;
        }
        if self.state != State::Up {
            return self.drop_batch();
        }
        // A transfer that ends on a packet boundary gets one pad byte so the device sees a short packet.
        let mps = usize::from(self.bulk_mps);
        let pad = mps != 0 && self.batch_len.is_multiple_of(mps);
        let n = self.batch_len + usize::from(pad);
        let Some(large) = self.out_kind(n) else {
            return false;
        };
        if pad && let Some(b) = self.out_buf.get_mut(self.batch_len) {
            *b = 0;
        }
        let ok = match self.out_buf.get(..n) {
            Some(data) => port.bulk_out(Pipe::Data, data),
            None => false,
        };
        if !ok {
            self.st.tx_errors = self.st.tx_errors.saturating_add(1);
            return self.drop_batch();
        }
        self.batch_n = 0;
        self.batch_len = 0;
        self.batch_last = 0;
        self.sent_one(large);
        true
    }

    fn drop_batch(&mut self) -> bool {
        self.st.tx_dropped = self.st.tx_dropped.saturating_add(self.batch_n as u32);
        self.batch_n = 0;
        self.batch_len = 0;
        self.batch_last = 0;
        true
    }

    // The kind of transfer `len` bytes go out in, as the port will choose it: a small one when they fit and one is
    // free, else a large one. None when they must wait.
    fn out_kind(&self, len: usize) -> Option<bool> {
        if len <= OUT_SMALL_BUF && self.out_n - self.large_n < OUT_SMALL {
            Some(false)
        } else if self.large_n < OUT_LARGE {
            Some(true)
        } else {
            None
        }
    }

    fn sent_one(&mut self, large: bool) {
        let i = (self.out_head + self.out_n) % NOUT;
        self.out_since[i] = self.now;
        self.out_large[i] = large;
        self.large_n += usize::from(large);
        self.out_n += 1;
    }

    fn send_ncm<P: UsbPort>(&mut self, port: &mut P, frame: &[u8]) -> bool {
        let seq = self.nseq;
        let n = ncm::build(&mut self.out_buf, &self.ncm, seq, self.bulk_mps, frame);
        let Some(large) = self.out_kind(n) else {
            self.st.tx_dropped = self.st.tx_dropped.saturating_add(1);
            return false;
        };
        self.nseq = self.nseq.wrapping_add(1);
        let ok = n > 0
            && match self.out_buf.get(..n) {
                Some(data) => port.bulk_out(Pipe::Data, data),
                None => false,
            };
        if !ok {
            self.st.tx_errors = self.st.tx_errors.saturating_add(1);
            self.st.tx_dropped = self.st.tx_dropped.saturating_add(1);
            return false;
        }
        self.sent_one(large);
        true
    }

    fn queue_rndis<P: UsbPort>(&mut self, port: &mut P, frame: &[u8]) -> bool {
        // A full batch must leave before this frame can be taken.
        if !self.batch_add(frame) && !(self.flush(port) && self.batch_add(frame)) {
            self.st.tx_dropped = self.st.tx_dropped.saturating_add(1);
            return false;
        }
        if self.out_n == 0 || self.batch_n >= self.rndis_pkts {
            let errors = self.st.tx_errors;
            self.flush(port);
            // The transfer that carried this frame was refused, and flush has counted it.
            if self.st.tx_errors != errors {
                return false;
            }
        }
        true
    }

    // Appends one RNDIS message. The message before it grows to the alignment the phone asked for; the last message
    // of a transfer keeps its exact length, so a transfer with one frame is what it always was.
    fn batch_add(&mut self, frame: &[u8]) -> bool {
        if self.batch_n >= self.rndis_pkts {
            return false;
        }
        let start = if self.batch_n == 0 {
            0
        } else {
            self.batch_len.next_multiple_of(self.rndis_align)
        };
        let body = start + RNDIS_PKT_HDR;
        let end = body + frame.len();
        // One byte stays free for the pad byte of a transfer that ends on a packet boundary.
        if end >= self.rndis_xfer {
            return false;
        }
        if self.batch_n > 0 {
            let Some(pad) = self.out_buf.get_mut(self.batch_len..start) else {
                return false;
            };
            pad.fill(0);
            let grown = ((start - self.batch_last) as u32).to_le_bytes();
            match self
                .out_buf
                .get_mut(self.batch_last + 4..self.batch_last + 8)
            {
                Some(f) => f.copy_from_slice(&grown),
                None => return false,
            }
        }
        match self.out_buf.get_mut(start..body) {
            Some(h) => h.copy_from_slice(&rndis::pkt_hdr(frame.len())),
            None => return false,
        }
        match self.out_buf.get_mut(body..end) {
            Some(d) => d.copy_from_slice(frame),
            None => return false,
        }
        self.batch_last = start;
        self.batch_len = end;
        self.batch_n += 1;
        true
    }

    fn in_session(&self) -> bool {
        matches!(
            self.state,
            State::Init | State::Query | State::Filter | State::Up
        )
    }

    fn fail(&mut self, why: &'static str) {
        if self.fail_reason.is_none() {
            self.fail_reason = Some(why);
        }
    }

    fn after(&self, us: u64) -> u64 {
        self.now.saturating_add(us)
    }

    fn busy_any(&self) -> bool {
        self.ctrl_busy || self.in_n > 0 || self.notify_busy || self.out_n > 0 || self.adb.busy()
    }

    fn on_new_device(&mut self, addr: u8) {
        match self.state {
            State::Idle => self.pending_addr = Some(addr),
            // The phone re-enumerated while the old session was still being cleared away.
            State::Down if !self.port_off => self.pending_addr = Some(addr),
            _ => {}
        }
    }

    // Everything that follows from the state after an event or a timer. Each pass makes progress or stops.
    fn advance<P: UsbPort, S: Sink>(&mut self, port: &mut P, sink: &mut S) {
        for _ in 0..4 {
            // The device going away outranks a failure seen on the way, as the phone is no longer there to blame.
            if core::mem::take(&mut self.gone) && self.in_session() {
                self.go_down(port, sink, "device gone");
            }
            if let Some(why) = self.fail_reason.take()
                && self.in_session()
            {
                // Our own decision to give up on this session: drop the port so every transfer comes back.
                self.go_down(port, sink, why);
                self.st.restarts = self.st.restarts.saturating_add(1);
                self.want_off = true;
            }
            match self.state {
                State::Down => {
                    if self.want_off && port.port_power(false) {
                        self.want_off = false;
                        self.port_off = true;
                        self.pending_addr = None;
                    }
                    if self.busy_any() {
                        return;
                    }
                    self.release(port);
                    self.want_off = false;
                    if self.port_off {
                        self.backoff_until = self.after(u64::from(self.backoff_ms) * 1000);
                        self.backoff_ms = (self.backoff_ms * 2).min(BACKOFF_MAX_MS);
                        self.state = State::Backoff;
                    } else {
                        self.state = State::Idle;
                    }
                }
                State::Idle => match self.pending_addr.take() {
                    Some(addr) => self.try_open(port, addr),
                    None => return,
                },
                _ => return,
            }
        }
    }

    fn go_down<P: UsbPort, S: Sink>(&mut self, port: &mut P, sink: &mut S, why: &str) {
        let was_up = self.state == State::Up;
        port.log(Level::Warn, format_args!("link down: {why}"));
        self.adb.stop();
        self.state = State::Down;
        if was_up {
            sink.link(false, self.mac);
            if self.now.saturating_sub(self.up_since) > STABLE_US {
                self.backoff_ms = BACKOFF_MIN_MS;
            }
        }
        self.cmd_phase = CmdPhase::None;
    }

    // Frees everything once no transfer is in flight.
    fn release<P: UsbPort>(&mut self, port: &mut P) {
        self.adb.free(port);
        if core::mem::take(&mut self.claimed[0]) {
            port.release(self.ctrl_if);
        }
        if core::mem::take(&mut self.claimed[1]) {
            port.release(self.data_if);
        }
        if core::mem::take(&mut self.dev_open) {
            port.close();
        }
    }

    fn try_open<P: UsbPort>(&mut self, port: &mut P, addr: u8) {
        if !port.open(addr) {
            return;
        }
        if let Some((vid, pid)) = port.device_ids() {
            port.log(
                Level::Info,
                format_args!("device {vid:04x}:{pid:04x} at address {addr}"),
            );
        }
        let mut buf = [0u8; CFG_BUF];
        let n = port.config_descriptor(&mut buf).min(buf.len());
        let cfg = buf.get(..n).unwrap_or(&[]);
        // A device is taken for what it presents, not for its IDs.
        let mut data_alt = 0;
        let spec;
        if let Some(r) = find_rndis(cfg) {
            self.mode = Mode::Rndis;
            self.ctrl_if = r.ctrl_if;
            self.data_if = r.data_if;
            self.notify_mps = r.notify_mps;
            self.bulk_mps = r.bulk_mps;
            spec = PipeSpec {
                ep_in: r.ep_in,
                ep_out: r.ep_out,
                ep_notify: r.ep_notify,
                mps: r.bulk_mps,
                notify_mps: r.notify_mps,
            };
        } else if let Some(c) = find_ncm(cfg) {
            self.mode = Mode::Ncm;
            self.ctrl_if = c.ctrl_if;
            self.data_if = c.data_if;
            self.notify_mps = c.notify_mps;
            self.bulk_mps = c.bulk_mps;
            self.mac_string = c.mac_string;
            data_alt = c.data_alt;
            self.ncm_alt = u16::from(c.data_alt);
            spec = PipeSpec {
                ep_in: c.ep_in,
                ep_out: c.ep_out,
                ep_notify: c.ep_notify,
                mps: c.bulk_mps,
                notify_mps: c.notify_mps,
            };
        } else {
            // A device that is not tethering is left configured and alone: the phone in charging mode, waiting for
            // its guard to turn tethering on. Resetting the port would not change what it is.
            self.st.rejected = self.st.rejected.saturating_add(1);
            port.log(
                Level::Warn,
                format_args!(
                    "device at address {addr} is not in its tethering layout, leaving it alone"
                ),
            );
            port.close();
            return;
        }
        self.adb_info = find_adb(cfg);
        self.dev_open = true;
        self.state = State::Init;
        self.reset_session();
        port.log(
            Level::Info,
            format_args!(
                "phone found: control interface {}, data interface {}, packet size {}",
                self.ctrl_if, self.data_if, self.bulk_mps
            ),
        );
        if !port.claim(self.ctrl_if, 0) {
            return self.fail("claim");
        }
        self.claimed[0] = true;
        if !port.claim(self.data_if, data_alt) {
            return self.fail("claim");
        }
        self.claimed[1] = true;
        if !port.pipes(Pipe::Data, &spec) {
            return self.fail("transfer alloc");
        }
        if !port.interrupt_in(usize::from(self.notify_mps)) {
            return self.fail("notify submit");
        }
        self.notify_busy = true;
        match self.mode {
            Mode::Rndis => {
                self.req_id = self.req_id.wrapping_add(1);
                self.cmd_start(Some(rndis::build_init(self.req_id)));
            }
            Mode::Ncm => {}
        }
    }

    fn reset_session(&mut self) {
        self.claimed = [false; 2];
        self.op = Op::None;
        self.ctrl_busy = false;
        self.cmd_phase = CmdPhase::None;
        self.cmd = None;
        self.ka_pending = false;
        self.resp_avail = false;
        self.in_n = 0;
        self.notify_busy = false;
        self.in_errs = 0;
        self.notify_errs = 0;
        self.nstep = 0;
        self.nsent = false;
        self.fail_reason = None;
        self.gone = false;
    }

    fn cmd_start(&mut self, msg: Option<Msg>) {
        self.cmd = msg;
        self.cmd_phase = if msg.is_some() {
            CmdPhase::Send
        } else {
            CmdPhase::None
        };
        self.cmd_deadline = self.after(CMD_TIMEOUT_US);
        if msg.is_none() {
            self.fail("command build");
        }
    }

    fn link_up<P: UsbPort, S: Sink>(&mut self, port: &mut P, sink: &mut S) {
        self.state = State::Up;
        self.up_since = self.now;
        self.st.attaches = self.st.attaches.saturating_add(1);
        let m = self.mac;
        port.log(
            Level::Info,
            format_args!(
                "link up, mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            ),
        );
        sink.link(true, m);
        if let Some(info) = self.adb_info {
            self.adb.attach(port, info, self.now);
        }
        self.fill_in(port);
    }

    // Keeps IN_N transfers waiting for data from the phone.
    fn fill_in<P: UsbPort>(&mut self, port: &mut P) {
        while self.in_n < IN_N {
            if !port.bulk_in(Pipe::Data, IN_XFER) {
                return self.fail("bulk in submit");
            }
            self.in_n += 1;
        }
    }

    // Control submission and timers of the current setup or session.
    fn pump<P: UsbPort>(&mut self, port: &mut P) {
        if self.fail_reason.is_some() || self.gone || !self.in_session() {
            return;
        }
        match self.mode {
            Mode::Rndis => self.rndis_pump(port),
            Mode::Ncm => self.ncm_pump(port),
        }
    }

    // One control request. For an IN request in_len is the room offered.
    #[allow(clippy::too_many_arguments)]
    fn ctrl_raw<P: UsbPort>(
        &mut self,
        port: &mut P,
        op: Op,
        rtype: u8,
        req: u8,
        value: u16,
        index: u16,
        out: &[u8],
        in_len: usize,
    ) -> bool {
        let is_in = rtype & 0x80 != 0;
        let len = u16::try_from(if is_in { in_len } else { out.len() }).unwrap_or(u16::MAX);
        let (v, i, l) = (value.to_le_bytes(), index.to_le_bytes(), len.to_le_bytes());
        let setup = [rtype, req, v[0], v[1], i[0], i[1], l[0], l[1]];
        let ok = if is_in {
            port.control(setup, &[], usize::from(len))
        } else {
            port.control(setup, out, 0)
        };
        if !ok {
            self.fail("control submit");
            return false;
        }
        self.op = op;
        self.ctrl_busy = true;
        self.ctrl_since = self.now;
        true
    }

    // RNDIS: GET_ENCAPSULATED_RESPONSE or SEND_ENCAPSULATED_COMMAND, class requests to the control interface.
    fn rndis_ctrl<P: UsbPort>(&mut self, port: &mut P, op: Op, get: bool, msg: &[u8]) -> bool {
        let (rtype, req) = if get { (0xa1, 0x01) } else { (0x21, 0x00) };
        let idx = u16::from(self.ctrl_if);
        self.ctrl_raw(port, op, rtype, req, 0, idx, msg, RNDIS_CTRL_MAX)
    }

    fn rndis_pump<P: UsbPort>(&mut self, port: &mut P) {
        if self.ctrl_busy {
            if self.now.saturating_sub(self.ctrl_since) > XFER_TIMEOUT_US {
                self.fail("control transfer stuck");
            }
            return;
        }
        if self.cmd_phase != CmdPhase::None && self.now > self.cmd_deadline {
            return self.fail("command timeout");
        }
        if self.ka_pending {
            self.ka_pending = false;
            let m = rndis::build_keepalive_cmplt(self.ka_id);
            self.rndis_ctrl(port, Op::Ka, false, m.as_bytes());
        } else if self.cmd_phase == CmdPhase::Send {
            match self.cmd {
                Some(m) => {
                    if self.rndis_ctrl(port, Op::Cmd, false, m.as_bytes()) {
                        self.cmd_phase = CmdPhase::Sent;
                    }
                }
                None => self.fail("command build"),
            }
        } else if self.cmd_phase == CmdPhase::Poll && self.now >= self.next_poll {
            self.rndis_ctrl(port, Op::Get, true, &[]);
        } else if self.state == State::Up && self.resp_avail {
            self.resp_avail = false;
            self.rndis_ctrl(port, Op::Get, true, &[]);
        }
    }

    // NCM setup: read the block parameters, cap what the device may send, start the data interface, read the MAC.
    fn ncm_pump<P: UsbPort>(&mut self, port: &mut P) {
        if self.ctrl_busy {
            if self.now.saturating_sub(self.ctrl_since) > XFER_TIMEOUT_US {
                self.fail("control transfer stuck");
            }
            return;
        }
        if self.state == State::Up || self.nsent {
            return;
        }
        let ci = u16::from(self.ctrl_if);
        match self.nstep {
            // GET_NTB_PARAMETERS
            0 => self.ctrl_raw(port, Op::Cmd, 0xa1, 0x80, 0, ci, &[], 64),
            // SET_NTB_INPUT_SIZE
            1 => {
                let sz = (NCM_IN_MAX as u32).to_le_bytes();
                self.ctrl_raw(port, Op::Cmd, 0x21, 0x86, 0, ci, &sz, 0)
            }
            // SET_INTERFACE on the data interface
            2 => {
                let alt = self.ncm_alt;
                self.ctrl_raw(
                    port,
                    Op::Cmd,
                    0x01,
                    0x0b,
                    alt,
                    u16::from(self.data_if),
                    &[],
                    0,
                )
            }
            // GET_DESCRIPTOR, string
            3 => {
                let v = 0x0300 | u16::from(self.mac_string);
                self.ctrl_raw(port, Op::Cmd, 0x80, 0x06, v, 0x0409, &[], 64)
            }
            _ => false,
        };
        self.nsent = true;
    }

    fn on_control<P: UsbPort, S: Sink>(
        &mut self,
        port: &mut P,
        sink: &mut S,
        status: Status,
        data: &[u8],
    ) {
        if !self.ctrl_busy {
            return;
        }
        self.ctrl_busy = false;
        let op = core::mem::replace(&mut self.op, Op::None);
        if !self.in_session() {
            return;
        }
        if status == Status::NoDevice {
            self.gone = true;
            return;
        }
        match self.mode {
            Mode::Rndis => self.rndis_done(port, sink, op, status, data),
            Mode::Ncm => self.ncm_done(port, sink, status, data),
        }
    }

    fn rndis_done<P: UsbPort, S: Sink>(
        &mut self,
        port: &mut P,
        sink: &mut S,
        op: Op,
        status: Status,
        data: &[u8],
    ) {
        match op {
            Op::Get => {
                // With nothing queued the phone stalls the request or returns nothing; both mean "ask again".
                if status == Status::Completed && !data.is_empty() && data.len() <= RNDIS_CTRL_MAX {
                    self.got(port, sink, data);
                } else if status != Status::Completed && status != Status::Stall {
                    return self.fail("control read");
                }
                if self.cmd_phase == CmdPhase::Poll {
                    self.next_poll = self.after(NEXT_POLL_US);
                }
            }
            _ if status != Status::Completed => self.fail("control write"),
            Op::Cmd => {
                self.cmd_phase = CmdPhase::Poll;
                self.next_poll = self.after(FIRST_POLL_US);
            }
            Op::Ka | Op::None => {}
        }
    }

    // One message read from the device's control channel.
    fn got<P: UsbPort, S: Sink>(&mut self, port: &mut P, sink: &mut S, m: &[u8]) {
        if rndis::ctrl_type(m).is_none() {
            return;
        }
        if let Some(v) = rndis::parse_keepalive(m) {
            self.ka_id = v;
            self.ka_pending = true;
            return;
        }
        if let Some(v) = rndis::parse_indicate(m) {
            if v == RNDIS_STATUS_MEDIA_DISCONNECT && self.state == State::Up {
                self.fail("media disconnect");
            }
            return;
        }
        if self.cmd_phase != CmdPhase::Poll {
            return;
        }
        // With no cable to the board, the phone's own words are the only clue when setup fails.
        if self.state != State::Up {
            let shown = m.get(..m.len().min(48)).unwrap_or(m);
            port.log(Level::Info, format_args!("setup reply {}", Hex(shown)));
        }
        match self.state {
            State::Init => {
                let Some(init) = rndis::parse_init_cmplt(m, self.req_id) else {
                    return self.fail("init refused");
                };
                self.rndis_pkts = usize::try_from(init.max_packets)
                    .unwrap_or(1)
                    .clamp(1, OUT_PKTS);
                self.rndis_align = 1 << init.align_shift.min(7);
                self.rndis_xfer = usize::try_from(init.max_transfer)
                    .unwrap_or(OUT_BUF)
                    .min(OUT_BUF);
                self.state = State::Query;
                self.req_id = self.req_id.wrapping_add(1);
                self.cmd_start(Some(rndis::build_query(
                    self.req_id,
                    RNDIS_OID_802_3_PERMANENT_ADDRESS,
                )));
            }
            State::Query => {
                let mac = rndis::parse_query_cmplt(m, self.req_id)
                    .and_then(|v| <[u8; 6]>::try_from(v).ok())
                    .filter(rndis::mac_ok);
                let Some(mac) = mac else {
                    return self.fail("no usable mac");
                };
                self.mac = mac;
                let f = (RNDIS_FILTER_DIRECTED | RNDIS_FILTER_BROADCAST).to_le_bytes();
                self.state = State::Filter;
                self.req_id = self.req_id.wrapping_add(1);
                self.cmd_start(rndis::build_set(
                    self.req_id,
                    RNDIS_OID_GEN_CURRENT_PACKET_FILTER,
                    &f,
                ));
            }
            State::Filter => {
                if !rndis::parse_set_cmplt(m, self.req_id) {
                    return self.fail("filter refused");
                }
                self.cmd_phase = CmdPhase::None;
                self.link_up(port, sink);
            }
            _ => {}
        }
    }

    fn ncm_done<P: UsbPort, S: Sink>(
        &mut self,
        port: &mut P,
        sink: &mut S,
        status: Status,
        data: &[u8],
    ) {
        if status != Status::Completed {
            return self.fail("ncm control request");
        }
        let n = data.len();
        if self.nstep == 0 {
            match ncm::parse_params(data) {
                Some(p) if (NCM_PARAMS_LEN..=64).contains(&n) => self.ncm = p,
                _ => return self.fail("ncm parameters"),
            }
        }
        if self.nstep == 3 {
            match ncm::parse_mac(data) {
                Some(mac) if (2..=64).contains(&n) => self.mac = mac,
                _ => return self.fail("ncm mac"),
            }
        }
        self.nsent = false;
        self.nstep += 1;
        if self.nstep == 4 {
            self.link_up(port, sink);
        }
    }

    fn on_notify<P: UsbPort>(&mut self, port: &mut P, status: Status, data: &[u8]) {
        if !self.notify_busy {
            return;
        }
        self.notify_busy = false;
        if matches!(status, Status::NoDevice | Status::Canceled) {
            self.stopped(status);
            return;
        }
        if status == Status::Completed {
            self.notify_errs = 0;
            // RESPONSE_AVAILABLE is the 32-bit value 1 followed by a reserved word.
            let word = data.get(..4).and_then(|w| <[u8; 4]>::try_from(w).ok());
            if self.mode == Mode::Rndis
                && data.len() >= 8
                && word.map(u32::from_le_bytes) == Some(1)
            {
                self.resp_avail = true;
            }
        } else {
            self.notify_errs = self.notify_errs.saturating_add(1);
            if self.notify_errs >= 3 {
                return self.fail("notify endpoint errors");
            }
        }
        if self.in_session() && self.fail_reason.is_none() && !self.gone {
            if port.interrupt_in(usize::from(self.notify_mps)) {
                self.notify_busy = true;
            } else {
                self.fail("notify submit");
            }
        }
    }

    fn on_bulk_in<P: UsbPort, S: Sink>(
        &mut self,
        port: &mut P,
        sink: &mut S,
        status: Status,
        data: &[u8],
    ) {
        if self.in_n == 0 {
            return;
        }
        self.in_n -= 1;
        if matches!(status, Status::NoDevice | Status::Canceled) {
            self.stopped(status);
            return;
        }
        if status == Status::Completed && data.len() <= IN_XFER {
            self.in_errs = 0;
            let up = self.state == State::Up;
            let mut bad = false;
            match self.mode {
                Mode::Ncm if !data.is_empty() => {
                    let mut it = NcmFrames::new(data);
                    for f in it.by_ref() {
                        self.st.rx_bytes = self.st.rx_bytes.saturating_add(f.len() as u64);
                        if up {
                            sink.frame(f);
                        }
                    }
                    bad = it.bad;
                }
                Mode::Ncm => {}
                Mode::Rndis => {
                    let mut it = RxFrames::new(data);
                    for f in it.by_ref() {
                        self.st.rx_bytes = self.st.rx_bytes.saturating_add(f.len() as u64);
                        if up {
                            sink.frame(f);
                        }
                    }
                    bad = it.bad;
                }
            }
            if bad {
                self.st.rx_bad = self.st.rx_bad.saturating_add(1);
            }
        } else {
            self.st.rx_errors = self.st.rx_errors.saturating_add(1);
            self.in_errs = self.in_errs.saturating_add(1);
            if status == Status::Stall || self.in_errs >= 3 {
                return self.fail("bulk in errors");
            }
        }
        if self.state == State::Up && self.fail_reason.is_none() && !self.gone {
            self.fill_in(port);
        }
    }

    // A transfer that ended because the device went away, or because someone cancelled it. We never cancel while a
    // session runs, so a cancel in a session leaves a pipe unserved and ends the session.
    fn stopped(&mut self, status: Status) {
        if status == Status::NoDevice {
            self.gone = true;
        } else if self.in_session() {
            self.fail("transfer cancelled");
        }
    }

    fn on_out_done(&mut self, status: Status) {
        if self.out_n == 0 {
            return;
        }
        self.large_n -= usize::from(self.out_large[self.out_head % NOUT]);
        self.out_head = (self.out_head + 1) % NOUT;
        self.out_n -= 1;
        if status != Status::Completed {
            self.st.tx_errors = self.st.tx_errors.saturating_add(1);
        }
        self.gone |= status == Status::NoDevice;
        if status == Status::Stall && self.in_session() {
            self.fail("bulk out stall");
        }
    }
}
