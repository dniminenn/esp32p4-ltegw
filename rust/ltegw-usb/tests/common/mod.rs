// A simulated platform and phone for the driver tests. The Sim records and checks every request the driver makes;
// the Phone answers them the way a tethering phone would, with switchable faults.
#![allow(dead_code)]

use ltegw_core::adbmsg::{self, *};
use ltegw_core::ncm::{self, NcmParams};
use ltegw_core::rndis::*;
use ltegw_usb::*;
use std::collections::VecDeque;

pub const ADDR: u8 = 3;
pub const MAC: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
pub const TOKEN: [u8; 20] = [7; 20];
pub const SIG: [u8; 64] = [0x5a; 64];
pub const MS: u64 = 1000;
pub const SEC: u64 = 1_000_000;
pub const OUT_LIMIT: usize = ltegw_usb::OUT_SMALL + ltegw_usb::OUT_LARGE;

pub fn iface(num: u8, alt: u8, eps: u8, class: [u8; 3]) -> [u8; 9] {
    [9, 4, num, alt, eps, class[0], class[1], class[2], 0]
}

pub fn ep(addr: u8, xfer: u8, mps: u16) -> [u8; 7] {
    [7, 5, addr, xfer, mps as u8, (mps >> 8) as u8, 0]
}

pub fn config(parts: &[&[u8]]) -> Vec<u8> {
    let mut d = vec![9, 2, 0, 0, 0, 1, 0, 0x80, 250];
    for p in parts {
        d.extend_from_slice(p);
    }
    let total = d.len() as u16;
    d[2..4].copy_from_slice(&total.to_le_bytes());
    d
}

pub fn adb_parts() -> Vec<Vec<u8>> {
    vec![
        iface(2, 0, 2, [0xff, 0x42, 0x01]).to_vec(),
        ep(0x83, 2, 512).to_vec(),
        ep(0x03, 2, 512).to_vec(),
    ]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Rndis,
    Ncm,
    /// Charging mode: adb and nothing to tether with.
    Charging,
    /// Tethering layout with a vendor ID nobody has heard of: the IDs must not matter.
    Garbage,
}

pub fn config_for(kind: Kind, adb: bool) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = match kind {
        Kind::Rndis => vec![
            iface(0, 0, 1, [0xe0, 0x01, 0x03]).to_vec(),
            ep(0x81, 3, 8).to_vec(),
            iface(1, 0, 2, [0x0a, 0x00, 0x00]).to_vec(),
            ep(0x82, 2, 512).to_vec(),
            ep(0x01, 2, 512).to_vec(),
        ],
        Kind::Ncm => vec![
            iface(0, 0, 1, [0x02, 0x0d, 0x00]).to_vec(),
            vec![13, 0x24, 0x0f, 5, 0, 0, 0, 0, 0xea, 0x05, 0, 0, 0],
            ep(0x81, 3, 16).to_vec(),
            iface(1, 0, 0, [0x0a, 0x00, 0x01]).to_vec(),
            iface(1, 1, 2, [0x0a, 0x00, 0x01]).to_vec(),
            ep(0x82, 2, 512).to_vec(),
            ep(0x01, 2, 512).to_vec(),
        ],
        Kind::Charging => vec![
            iface(0, 0, 2, [0x06, 0x01, 0x01]).to_vec(),
            ep(0x81, 2, 512).to_vec(),
            ep(0x01, 2, 512).to_vec(),
        ],
        Kind::Garbage => return vec![9, 2, 0xff, 0xff, 1],
    };
    if adb {
        parts.extend(adb_parts());
    }
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    config(&refs)
}

#[derive(Clone, Debug, PartialEq)]
pub enum Req {
    Open(u8),
    Close,
    Claim(u8, u8),
    Release(u8),
    Pipes(Pipe),
    Control([u8; 8], Vec<u8>, usize),
    BulkIn(Pipe, usize),
    BulkOut(Pipe, Vec<u8>),
    IntIn(usize),
    Power(bool),
    Sign,
}

fn pi(p: Pipe) -> usize {
    match p {
        Pipe::Data => 0,
        Pipe::Adb => 1,
    }
}

#[derive(Default)]
pub struct Sim {
    pub reqs: Vec<Req>,
    pub config: Vec<u8>,
    pub ids: Option<(u16, u16)>,
    pub open: bool,
    pub claimed: Vec<u8>,
    pub pipes: [bool; 2],
    pub ctrl: Option<([u8; 8], Vec<u8>, usize)>,
    /// The length of the bulk-in transfers waiting on each pipe, and how many of them wait.
    pub bin: [Option<usize>; 2],
    pub bin_n: [usize; 2],
    pub bout: [VecDeque<Vec<u8>>; 2],
    /// Whether each data transfer in flight took a large transfer; brought in step with `bout[0]` on every submit.
    pub bout_large: VecDeque<bool>,
    pub intr: Option<usize>,
    pub power: bool,
    pub power_off_calls: usize,
    pub power_on_calls: usize,
    pub off_pending: bool,
    pub on_pending: bool,
    pub refuse_open: bool,
    pub refuse_ctrl: bool,
    pub refuse_bout: [bool; 2],
    pub refuse_off: bool,
    pub refuse_on: bool,
    pub refuse_claim: Vec<u8>,
    pub refuse_pipes: [bool; 2],
    pub refuse_intr: bool,
    pub refuse_bin: [bool; 2],
    pub refuse_sign: bool,
    pub signed: Vec<[u8; 20]>,
    pub logs: Vec<String>,
}

impl Sim {
    pub fn new() -> Self {
        Sim {
            power: true,
            ..Default::default()
        }
    }

    /// One waiting bulk-in transfer of pipe `i` completes. False when none waits.
    pub fn take_in(&mut self, i: usize) -> bool {
        if self.bin_n[i] == 0 {
            return false;
        }
        self.bin_n[i] -= 1;
        if self.bin_n[i] == 0 {
            self.bin[i] = None;
        }
        true
    }

    pub fn outstanding(&self) -> usize {
        usize::from(self.ctrl.is_some())
            + self.bin_n.iter().sum::<usize>()
            + self.bout.iter().map(|q| q.len()).sum::<usize>()
            + usize::from(self.intr.is_some())
    }

    pub fn count(&self, f: impl Fn(&Req) -> bool) -> usize {
        self.reqs.iter().filter(|r| f(r)).count()
    }

    pub fn power_offs(&self) -> usize {
        self.count(|r| *r == Req::Power(false))
    }

    fn submit_ok(&self, what: &str) {
        assert!(self.open, "{what} with no device open");
        assert!(self.power, "{what} while the port is off");
        assert!(!self.claimed.is_empty(), "{what} before claiming");
    }
}

impl UsbPort for Sim {
    fn open(&mut self, addr: u8) -> bool {
        assert!(!self.open, "open while a device is open");
        self.reqs.push(Req::Open(addr));
        if self.refuse_open {
            return false;
        }
        self.open = true;
        true
    }

    fn close(&mut self) {
        assert!(self.open, "close with nothing open");
        assert_eq!(self.outstanding(), 0, "close with transfers outstanding");
        assert!(self.claimed.is_empty(), "close with interfaces claimed");
        self.reqs.push(Req::Close);
        self.open = false;
        self.pipes = [false; 2];
    }

    fn device_ids(&self) -> Option<(u16, u16)> {
        self.ids
    }

    fn config_descriptor(&self, out: &mut [u8]) -> usize {
        let n = self.config.len().min(out.len());
        out[..n].copy_from_slice(&self.config[..n]);
        n
    }

    fn claim(&mut self, interface: u8, alt: u8) -> bool {
        assert!(self.open);
        assert!(
            !self.claimed.contains(&interface),
            "interface claimed twice"
        );
        self.reqs.push(Req::Claim(interface, alt));
        if self.refuse_claim.contains(&interface) {
            return false;
        }
        self.claimed.push(interface);
        true
    }

    fn release(&mut self, interface: u8) {
        assert!(
            self.claimed.contains(&interface),
            "release of an interface not claimed"
        );
        assert_eq!(self.outstanding(), 0, "release with transfers outstanding");
        self.reqs.push(Req::Release(interface));
        self.claimed.retain(|i| *i != interface);
    }

    fn pipes(&mut self, pipe: Pipe, _spec: &PipeSpec) -> bool {
        assert!(self.open && !self.claimed.is_empty());
        self.reqs.push(Req::Pipes(pipe));
        if self.refuse_pipes[pi(pipe)] {
            return false;
        }
        self.pipes[pi(pipe)] = true;
        true
    }

    fn control(&mut self, setup: [u8; 8], data_out: &[u8], in_len: usize) -> bool {
        self.submit_ok("control");
        assert!(self.ctrl.is_none(), "two control requests at once");
        let wlen = usize::from(u16::from_le_bytes([setup[6], setup[7]]));
        if setup[0] & 0x80 != 0 {
            assert!(data_out.is_empty() && wlen == in_len, "bad IN setup");
        } else {
            assert!(in_len == 0 && wlen == data_out.len(), "bad OUT setup");
        }
        self.reqs
            .push(Req::Control(setup, data_out.to_vec(), in_len));
        if self.refuse_ctrl {
            return false;
        }
        self.ctrl = Some((setup, data_out.to_vec(), in_len));
        true
    }

    fn bulk_in(&mut self, pipe: Pipe, len: usize) -> bool {
        self.submit_ok("bulk in");
        assert!(self.pipes[pi(pipe)], "bulk in before the pipes were set up");
        let limit = if pipe == Pipe::Data {
            ltegw_usb::IN_N
        } else {
            1
        };
        assert!(
            self.bin_n[pi(pipe)] < limit,
            "more than {limit} bulk-in transfers on {pipe:?}"
        );
        assert!(len > 0 && len <= ltegw_usb::IN_XFER);
        self.reqs.push(Req::BulkIn(pipe, len));
        if self.refuse_bin[pi(pipe)] {
            return false;
        }
        self.bin[pi(pipe)] = Some(len);
        self.bin_n[pi(pipe)] += 1;
        true
    }

    fn bulk_out(&mut self, pipe: Pipe, data: &[u8]) -> bool {
        self.submit_ok("bulk out");
        assert!(self.pipes[pi(pipe)]);
        let limit = if pipe == Pipe::Data { OUT_LIMIT } else { 1 };
        assert!(
            self.bout[pi(pipe)].len() < limit,
            "more than {limit} bulk-out transfers on {pipe:?}"
        );
        assert!(
            data.len()
                <= if pipe == Pipe::Data {
                    ltegw_usb::OUT_BUF
                } else {
                    1024
                }
        );
        if pipe == Pipe::Data {
            // Transfers end in the order they were submitted, so what is left are the newest ones.
            while self.bout_large.len() > self.bout[0].len() {
                self.bout_large.pop_front();
            }
            // The board's pool: the first free transfer the data fits in, small ones first.
            let large = self.bout_large.iter().filter(|l| **l).count();
            let small = self.bout_large.len() - large;
            let takes_small =
                data.len() <= ltegw_usb::OUT_SMALL_BUF && small < ltegw_usb::OUT_SMALL;
            assert!(
                takes_small || large < ltegw_usb::OUT_LARGE,
                "no free transfer for {} bytes with {small} small and {large} large in flight",
                data.len()
            );
            if !self.refuse_bout[0] {
                self.bout_large.push_back(!takes_small);
            }
        }
        self.reqs.push(Req::BulkOut(pipe, data.to_vec()));
        if self.refuse_bout[pi(pipe)] {
            return false;
        }
        self.bout[pi(pipe)].push_back(data.to_vec());
        true
    }

    fn interrupt_in(&mut self, len: usize) -> bool {
        self.submit_ok("interrupt in");
        assert!(self.intr.is_none(), "two interrupt transfers");
        self.reqs.push(Req::IntIn(len));
        if self.refuse_intr {
            return false;
        }
        self.intr = Some(len);
        true
    }

    fn port_power(&mut self, on: bool) -> bool {
        self.reqs.push(Req::Power(on));
        if on {
            self.power_on_calls += 1;
            if self.refuse_on {
                return false;
            }
            self.power = true;
            self.on_pending = true;
        } else {
            self.power_off_calls += 1;
            if self.refuse_off {
                return false;
            }
            self.power = false;
            self.off_pending = true;
        }
        true
    }

    fn sign_adb_token(&mut self, token: &[u8; 20], sig: &mut [u8]) -> Option<usize> {
        self.reqs.push(Req::Sign);
        self.signed.push(*token);
        if self.refuse_sign {
            return None;
        }
        sig[..SIG.len()].copy_from_slice(&SIG);
        Some(SIG.len())
    }

    fn log(&mut self, _level: Level, msg: core::fmt::Arguments<'_>) {
        self.logs.push(msg.to_string());
    }
}

#[derive(Default)]
pub struct Rec {
    pub links: Vec<(bool, [u8; 6])>,
    pub frames: Vec<Vec<u8>>,
    pub status: Vec<Vec<u8>>,
}

impl Sink for Rec {
    fn link(&mut self, up: bool, mac: [u8; 6]) {
        self.links.push((up, mac));
    }
    fn frame(&mut self, frame: &[u8]) {
        assert!(
            (14..=1514).contains(&frame.len()),
            "frame length {}",
            frame.len()
        );
        self.frames.push(frame.to_vec());
    }
    fn phone_status(&mut self, text: &[u8]) {
        self.status.push(text.to_vec());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    None,
    RefuseInit,
    BadMac,
    MulticastMac,
    RefuseFilter,
    /// Takes commands, never answers.
    Silent,
    /// Control requests never complete.
    HangCtrl,
    /// The answer to every poll is a stall.
    AlwaysStall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdbMode {
    /// Asks for a signature, accepts it, answers the command.
    Normal,
    /// Trusts the host without a signature.
    NoAuth,
    /// Asks twice: the key is not trusted.
    Untrusted,
    /// A header with a bad magic as the first answer.
    Malformed,
    /// More output than the host takes.
    Oversize,
    /// Never answers.
    Silent,
    /// Accepts the connection without a signature and then says nothing.
    ConnectOnly,
    /// The command ends with no output.
    Empty,
    /// The command is refused.
    Refuse,
    /// A payload shorter than its header says.
    ShortPayload,
}

pub struct Phone {
    pub kind: Kind,
    pub after_reset: Kind,
    pub present: bool,
    pub has_adb: bool,
    pub fault: Fault,
    /// Control requests it will still complete; None is no limit.
    pub ctrl_budget: Option<usize>,
    pub resp: VecDeque<Vec<u8>>,
    pub rx: VecDeque<Vec<u8>>,
    pub tx_seen: Vec<Vec<u8>>,
    pub hold_out: bool,
    pub hold_in: bool,
    /// What its RNDIS answer allows in one transfer: packets, bytes, alignment as a power of two.
    pub rndis_limits: (u32, u32, u32),
    pub mac: [u8; 6],
    pub ncm: NcmParams,
    pub adb_mode: AdbMode,
    pub adb_rx: VecDeque<Vec<u8>>,
    pub adb_tx: Vec<Vec<u8>>,
    pub adb_cmds: Vec<Vec<u8>>,
    pub adb_text: Vec<u8>,
    adb_hdr: Option<AdbHdr>,
    pub adb_msgs: usize,
    pub adb_deaf: bool,
    /// Panics on a header that does not parse; the fuzz test turns it off because it breaks messages on purpose.
    pub adb_strict: bool,
    pub ctrl_reqs: Vec<[u8; 8]>,
    pub ncm_input_size: Option<u32>,
    pub ncm_alt_set: Option<u16>,
    pub cfg_override: Option<Vec<u8>>,
    /// Polls answered with a stall, then with an empty completion, before it answers properly.
    pub stall_polls: usize,
    pub empty_polls: usize,
}

pub const STATUS_TEXT: &[u8] = b"v=1\nup=1234\nbl=87\nbt=301\nbv=4012\nbs=2\nbh=2\nrsrp=-95\nrsrq=-11\nrssnr=12\nheat=0\nfw=1\nhard=1\nreg=1\nplmn=99999\nnt=13\nroam=0\n";

impl Phone {
    pub fn new(kind: Kind) -> Self {
        Phone {
            kind,
            after_reset: kind,
            present: true,
            has_adb: false,
            fault: Fault::None,
            ctrl_budget: None,
            resp: VecDeque::new(),
            rx: VecDeque::new(),
            tx_seen: Vec::new(),
            hold_out: false,
            rndis_limits: (1, 4096, 0),
            hold_in: false,
            mac: MAC,
            ncm: NcmParams {
                out_max: 4096,
                out_div: 4,
                out_rem: 0,
                out_align: 4,
            },
            adb_mode: AdbMode::Normal,
            adb_rx: VecDeque::new(),
            adb_tx: Vec::new(),
            adb_cmds: Vec::new(),
            adb_text: STATUS_TEXT.to_vec(),
            adb_hdr: None,
            adb_msgs: 0,
            adb_deaf: false,
            adb_strict: true,
            ctrl_reqs: Vec::new(),
            ncm_input_size: None,
            ncm_alt_set: None,
            cfg_override: None,
            stall_polls: 0,
            empty_polls: 0,
        }
    }
}

/// A header the host sent: exactly 24 bytes with a matching magic. (adbmsg::parse only takes the phone's commands.)
pub fn host_hdr(m: &[u8]) -> Option<AdbHdr> {
    if m.len() != 24 {
        return None;
    }
    let w = |i: usize| u32::from_le_bytes(m[i..i + 4].try_into().unwrap());
    (w(20) == w(0) ^ 0xffff_ffff && w(12) <= 4096).then(|| AdbHdr {
        cmd: w(0),
        arg0: w(4),
        arg1: w(8),
        len: w(12),
    })
}

fn le32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

pub fn init_cmplt(req: u32, status: u32) -> Vec<u8> {
    init_cmplt_with(req, status, (1, 4096, 0))
}

/// limits: packets per transfer, bytes per transfer, alignment as a power of two.
pub fn init_cmplt_with(req: u32, status: u32, limits: (u32, u32, u32)) -> Vec<u8> {
    let mut m = Vec::new();
    for x in [
        RNDIS_MSG_INIT | RNDIS_MSG_CMPLT,
        52,
        req,
        status,
        1,
        0,
        0,
        0,
        limits.0,
        limits.1,
        limits.2,
        0,
        0,
    ] {
        le32(&mut m, x);
    }
    m
}

pub fn query_cmplt(req: u32, mac: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    for x in [
        RNDIS_MSG_QUERY | RNDIS_MSG_CMPLT,
        24 + mac.len() as u32,
        req,
        0,
        mac.len() as u32,
        16,
    ] {
        le32(&mut m, x);
    }
    m.extend_from_slice(mac);
    m
}

pub fn set_cmplt(req: u32, status: u32) -> Vec<u8> {
    let mut m = Vec::new();
    for x in [RNDIS_MSG_SET | RNDIS_MSG_CMPLT, 16, req, status] {
        le32(&mut m, x);
    }
    m
}

pub fn keepalive(req: u32) -> Vec<u8> {
    let mut m = Vec::new();
    for x in [RNDIS_MSG_KEEPALIVE, 12, req] {
        le32(&mut m, x);
    }
    m
}

pub fn indicate(status: u32) -> Vec<u8> {
    let mut m = Vec::new();
    for x in [RNDIS_MSG_INDICATE, 20, status, 0, 0] {
        le32(&mut m, x);
    }
    m
}

pub fn resp_available() -> Vec<u8> {
    vec![1, 0, 0, 0, 0, 0, 0, 0]
}

pub fn ncm_string() -> Vec<u8> {
    let mut d = vec![26, 3];
    for c in "021122334455".chars() {
        d.push(c as u8);
        d.push(0);
    }
    d
}

pub fn ncm_params_bytes() -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 28;
    p[2] = 1;
    p[4..8].copy_from_slice(&16384u32.to_le_bytes());
    p[16..20].copy_from_slice(&4096u32.to_le_bytes());
    p[20..22].copy_from_slice(&4u16.to_le_bytes());
    p[22..24].copy_from_slice(&0u16.to_le_bytes());
    p[24..26].copy_from_slice(&4u16.to_le_bytes());
    p
}

pub fn rndis_wrap(frames: &[&[u8]]) -> Vec<u8> {
    let mut t = Vec::new();
    for f in frames {
        t.extend_from_slice(&pkt_hdr(f.len()));
        t.extend_from_slice(f);
    }
    t
}

pub fn frame(tag: u8, len: usize) -> Vec<u8> {
    let mut f = vec![tag; len];
    if let Some(b) = f.first_mut() {
        *b = 0x02;
    }
    f
}

pub struct Rig {
    pub d: Driver,
    pub p: Sim,
    pub s: Rec,
    pub ph: Phone,
    pub t: u64,
    pub ctrl_times: Vec<(u64, [u8; 8])>,
    pub off_times: Vec<u64>,
    pub on_times: Vec<u64>,
}

impl Rig {
    pub fn new(kind: Kind) -> Self {
        let mut r = Rig {
            d: Driver::new(),
            p: Sim::new(),
            s: Rec::default(),
            ph: Phone::new(kind),
            t: 1_000_000,
            ctrl_times: Vec::new(),
            off_times: Vec::new(),
            on_times: Vec::new(),
        };
        r.p.config = config_for(kind, false);
        r
    }

    pub fn with_adb(kind: Kind, mode: AdbMode) -> Self {
        let mut r = Rig::new(kind);
        r.ph.has_adb = true;
        r.ph.adb_mode = mode;
        r.p.config = config_for(kind, true);
        r
    }

    pub fn ev(&mut self, ev: Event<'_>) {
        self.d.event(&mut self.p, &mut self.s, ev, self.t);
    }

    pub fn send(&mut self, frame: &[u8]) -> bool {
        self.d.send_frame(&mut self.p, frame)
    }

    pub fn plug(&mut self) {
        self.ph.present = true;
        self.p.config = self
            .ph
            .cfg_override
            .clone()
            .unwrap_or_else(|| config_for(self.ph.kind, self.ph.has_adb));
        self.ph.resp.clear();
        self.ph.adb_rx.clear();
        self.ev(Event::NewDevice(ADDR));
        self.service();
    }

    /// Runs the phone's side until it has nothing left to do at this instant.
    pub fn service(&mut self) {
        for _ in 0..500 {
            let mut did = self.svc_power();
            did |= self.svc_ctrl();
            did |= self.svc_bulk();
            did |= self.svc_adb();
            if !did {
                return;
            }
        }
        panic!("the phone and the driver keep answering each other");
    }

    pub fn run(&mut self, ms: u64) {
        for _ in 0..ms / 10 {
            self.t += 10 * MS;
            self.d.step(&mut self.p, &mut self.s, self.t);
            self.service();
        }
    }

    pub fn run_until(&mut self, ms: u64, f: impl Fn(&Rig) -> bool) -> bool {
        for _ in 0..ms / 10 {
            if f(self) {
                return true;
            }
            self.run(10);
        }
        f(self)
    }

    pub fn is_up(&self) -> bool {
        self.d.stats().up
    }

    pub fn state(&self) -> u8 {
        self.d.stats().state
    }

    pub fn bring_up(&mut self) {
        self.plug();
        assert!(
            self.run_until(10_000, |r| r.is_up()),
            "never came up, state {}, log {:?}",
            self.state(),
            self.p.logs
        );
    }

    pub fn clean(&self) -> bool {
        self.p.outstanding() == 0 && self.p.claimed.is_empty() && !self.p.open
    }

    // Completions.
    pub fn complete_all(&mut self, status: Status) {
        if self.p.ctrl.take().is_some() {
            self.ev(Event::ControlDone { status, data: &[] });
        }
        for pipe in [Pipe::Data, Pipe::Adb] {
            while self.p.take_in(pi(pipe)) {
                self.ev(Event::BulkIn {
                    pipe,
                    status,
                    data: &[],
                });
            }
            while self.p.bout[pi(pipe)].pop_front().is_some() {
                self.ev(Event::BulkOutDone { pipe, status });
            }
        }
        if self.p.intr.take().is_some() {
            self.ev(Event::InterruptIn { status, data: &[] });
        }
    }

    /// The phone tells the host something on its control channel and says so on the notify endpoint.
    pub fn phone_says(&mut self, msg: Vec<u8>) {
        self.ph.resp.push_back(msg);
        if self.p.intr.take().is_some() {
            self.ev(Event::InterruptIn {
                status: Status::Completed,
                data: &resp_available(),
            });
        }
        self.service();
    }

    /// The phone disappears. With `gone_first` the gone event comes before the transfers come back.
    pub fn unplug(&mut self, gone_first: bool) {
        self.ph.present = false;
        if gone_first {
            self.ev(Event::DeviceGone);
            self.complete_all(Status::NoDevice);
        } else {
            self.complete_all(Status::NoDevice);
            self.ev(Event::DeviceGone);
        }
    }

    fn svc_power(&mut self) -> bool {
        let mut did = false;
        if self.p.off_pending {
            self.p.off_pending = false;
            self.off_times.push(self.t);
            self.ph.present = false;
            self.complete_all(Status::NoDevice);
            self.ev(Event::DeviceGone);
            did = true;
        }
        if self.p.on_pending {
            self.p.on_pending = false;
            self.on_times.push(self.t);
            self.ph.kind = self.ph.after_reset;
            self.plug_inner();
            did = true;
        }
        did
    }

    fn plug_inner(&mut self) {
        self.ph.present = true;
        self.p.config = self
            .ph
            .cfg_override
            .clone()
            .unwrap_or_else(|| config_for(self.ph.kind, self.ph.has_adb));
        self.ph.resp.clear();
        self.ph.adb_rx.clear();
        self.ph.ctrl_budget = None;
        self.ev(Event::NewDevice(ADDR));
    }

    fn svc_ctrl(&mut self) -> bool {
        if !self.ph.present || !self.p.power || self.ph.fault == Fault::HangCtrl {
            return false;
        }
        if self.ph.ctrl_budget == Some(0) {
            return false;
        }
        let Some((setup, out, in_len)) = self.p.ctrl.take() else {
            return false;
        };
        if let Some(b) = &mut self.ph.ctrl_budget {
            *b -= 1;
        }
        self.ph.ctrl_reqs.push(setup);
        self.ctrl_times.push((self.t, setup));
        let (data, status) = match self.ph.kind {
            Kind::Rndis | Kind::Garbage => self.rndis_ctrl(setup, &out),
            Kind::Ncm => self.ncm_ctrl(setup, in_len),
            Kind::Charging => (Vec::new(), Status::Stall),
        };
        let data = &data[..data.len().min(in_len)];
        self.ev(Event::ControlDone { status, data });
        true
    }

    fn rndis_ctrl(&mut self, setup: [u8; 8], out: &[u8]) -> (Vec<u8>, Status) {
        if setup[0] == 0x21 && setup[1] == 0 {
            if out.len() < 12 {
                return (Vec::new(), Status::Completed);
            }
            let typ = u32::from_le_bytes(out[0..4].try_into().unwrap());
            let req = u32::from_le_bytes(out[8..12].try_into().unwrap());
            let f = self.ph.fault;
            let answer = match typ {
                RNDIS_MSG_INIT => Some(init_cmplt_with(
                    req,
                    if f == Fault::RefuseInit {
                        0xc000_0001
                    } else {
                        0
                    },
                    self.ph.rndis_limits,
                )),
                RNDIS_MSG_QUERY => Some(match f {
                    Fault::BadMac => query_cmplt(req, &[0; 6]),
                    Fault::MulticastMac => query_cmplt(req, &[0x03, 1, 2, 3, 4, 5]),
                    _ => query_cmplt(req, &self.ph.mac),
                }),
                RNDIS_MSG_SET => Some(set_cmplt(
                    req,
                    if f == Fault::RefuseFilter {
                        0xc000_0001
                    } else {
                        0
                    },
                )),
                _ => None,
            };
            if let Some(a) = answer
                && f != Fault::Silent
            {
                self.ph.resp.push_back(a);
            }
            (Vec::new(), Status::Completed)
        } else if setup[0] == 0xa1 && setup[1] == 1 {
            if self.ph.fault == Fault::AlwaysStall || self.ph.stall_polls > 0 {
                self.ph.stall_polls = self.ph.stall_polls.saturating_sub(1);
                return (Vec::new(), Status::Stall);
            }
            if self.ph.empty_polls > 0 {
                self.ph.empty_polls -= 1;
                return (Vec::new(), Status::Completed);
            }
            match self.ph.resp.pop_front() {
                Some(m) => (m, Status::Completed),
                None => (Vec::new(), Status::Stall),
            }
        } else {
            (Vec::new(), Status::Stall)
        }
    }

    fn ncm_ctrl(&mut self, setup: [u8; 8], _in_len: usize) -> (Vec<u8>, Status) {
        if self.ph.fault == Fault::AlwaysStall {
            return (Vec::new(), Status::Stall);
        }
        match (setup[0], setup[1]) {
            (0xa1, 0x80) => (ncm_params_bytes(), Status::Completed),
            (0x21, 0x86) => {
                self.ph.ncm_input_size = Some(0);
                (Vec::new(), Status::Completed)
            }
            (0x01, 0x0b) => {
                self.ph.ncm_alt_set = Some(u16::from_le_bytes([setup[2], setup[3]]));
                (Vec::new(), Status::Completed)
            }
            (0x80, 0x06) => {
                if self.ph.fault == Fault::BadMac {
                    let mut s = ncm_string();
                    s[2] = b'z';
                    (s, Status::Completed)
                } else {
                    (ncm_string(), Status::Completed)
                }
            }
            _ => (Vec::new(), Status::Stall),
        }
    }

    fn svc_bulk(&mut self) -> bool {
        if !self.ph.present || !self.p.power {
            return false;
        }
        let mut did = false;
        if !self.ph.hold_in
            && self.p.bin_n[0] > 0
            && let Some(m) = self.ph.rx.pop_front()
        {
            self.p.take_in(0);
            self.ev(Event::BulkIn {
                pipe: Pipe::Data,
                status: Status::Completed,
                data: &m,
            });
            did = true;
        }
        if !self.ph.hold_out {
            while let Some(m) = self.p.bout[0].pop_front() {
                self.ph.tx_seen.push(m);
                self.ev(Event::BulkOutDone {
                    pipe: Pipe::Data,
                    status: Status::Completed,
                });
                did = true;
            }
        }
        did
    }

    /// Frames wrapped the way this phone sends them.
    pub fn wrap_rx(&self, frames: &[&[u8]]) -> Vec<Vec<u8>> {
        match self.ph.kind {
            Kind::Ncm => frames
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    let mut b = vec![0u8; 2048];
                    let n = ncm::build(&mut b, &self.ph.ncm, i as u16, 512, f);
                    b.truncate(n);
                    b
                })
                .collect(),
            _ => vec![rndis_wrap(frames)],
        }
    }

    pub fn push_rx(&mut self, frames: &[&[u8]]) {
        for t in self.wrap_rx(frames) {
            self.ph.rx.push_back(t);
        }
    }

    fn adb_queue(&mut self, cmd: u32, a0: u32, a1: u32, data: &[u8]) {
        self.ph
            .adb_rx
            .push_back(adbmsg::build(cmd, a0, a1, data).to_vec());
        if !data.is_empty() {
            self.ph.adb_rx.push_back(data.to_vec());
        }
    }

    fn svc_adb(&mut self) -> bool {
        if !self.ph.present || !self.p.power || self.ph.adb_deaf {
            return false;
        }
        let mut did = false;
        while let Some(m) = self.p.bout[1].pop_front() {
            self.ph.adb_tx.push(m.clone());
            self.ev(Event::BulkOutDone {
                pipe: Pipe::Adb,
                status: Status::Completed,
            });
            self.adb_from_host(&m);
            did = true;
        }
        if self.p.bin_n[1] > 0
            && let Some(m) = self.ph.adb_rx.pop_front()
        {
            self.p.take_in(1);
            self.ev(Event::BulkIn {
                pipe: Pipe::Adb,
                status: Status::Completed,
                data: &m,
            });
            did = true;
        }
        did
    }

    fn adb_from_host(&mut self, m: &[u8]) {
        if let Some(h) = self.ph.adb_hdr.take() {
            // The payload of the header before, unless the host gave that message up and started a new one.
            if self.ph.adb_strict || m.len() == h.len as usize || host_hdr(m).is_none() {
                self.adb_message(h, m);
                return;
            }
        }
        let Some(h) = host_hdr(m) else {
            assert!(!self.ph.adb_strict, "the driver sent a bad adb header");
            return;
        };
        if h.len > 0 {
            self.ph.adb_hdr = Some(h);
        } else {
            self.adb_message(h, &[]);
        }
    }

    fn adb_message(&mut self, h: AdbHdr, payload: &[u8]) {
        self.ph.adb_msgs += 1;
        let mode = self.ph.adb_mode;
        match h.cmd {
            ADB_CNXN => match mode {
                AdbMode::Silent => {}
                AdbMode::Malformed => self.ph.adb_rx.push_back(vec![0xee; 24]),
                AdbMode::NoAuth | AdbMode::ConnectOnly => {
                    self.adb_queue(ADB_CNXN, ADB_VERSION, 4096, b"device::\0")
                }
                _ => self.adb_queue(ADB_AUTH, ADB_AUTH_TOKEN, 0, &TOKEN),
            },
            ADB_AUTH => {
                assert_eq!(
                    h.arg0, ADB_AUTH_SIGNATURE,
                    "the host must only send a signature, never a key"
                );
                assert!(payload == &SIG[..] || !self.ph.adb_strict);
                if mode == AdbMode::Untrusted {
                    self.adb_queue(ADB_AUTH, ADB_AUTH_TOKEN, 0, &TOKEN);
                } else {
                    self.adb_queue(ADB_CNXN, ADB_VERSION, 4096, b"device::\0");
                }
            }
            ADB_OPEN => {
                self.ph.adb_cmds.push(payload.to_vec());
                let remote = 99;
                match mode {
                    AdbMode::Refuse => self.adb_queue(ADB_CLSE, 0, h.arg0, &[]),
                    AdbMode::Silent | AdbMode::ConnectOnly => {}
                    AdbMode::ShortPayload => {
                        self.adb_queue(ADB_OKAY, remote, h.arg0, &[]);
                        self.ph
                            .adb_rx
                            .push_back(adbmsg::build(ADB_WRTE, remote, h.arg0, &[1; 20]).to_vec());
                        self.ph.adb_rx.push_back(vec![1; 10]);
                    }
                    _ => {
                        self.adb_queue(ADB_OKAY, remote, h.arg0, &[]);
                        match mode {
                            AdbMode::Oversize => {
                                self.adb_queue(ADB_WRTE, remote, h.arg0, &[b'a'; 400]);
                                self.adb_queue(ADB_WRTE, remote, h.arg0, &[b'b'; 400]);
                            }
                            AdbMode::Empty => {}
                            _ => {
                                let text = self.ph.adb_text.clone();
                                let mid = text.len() / 2;
                                self.adb_queue(ADB_WRTE, remote, h.arg0, &text[..mid]);
                                self.adb_queue(ADB_WRTE, remote, h.arg0, &text[mid..]);
                            }
                        }
                        self.adb_queue(ADB_CLSE, remote, h.arg0, &[]);
                    }
                }
            }
            _ => {}
        }
    }
}

/// A small deterministic generator (xorshift64*).
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub fn chance(&mut self, per_mille: u64) -> bool {
        self.below(1000) < per_mille
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}
