//! Reads the phone's state over its adb interface with one fixed command. A failure here only pauses the readings;
//! it never touches the tethering link.

use crate::port::{Level, Pipe, PipeSpec, Sink, Status, UsbPort};
use ltegw_core::adbmsg::{
    self, ADB_AUTH, ADB_AUTH_SIGNATURE, ADB_AUTH_TOKEN, ADB_CLSE, ADB_CNXN, ADB_HDR, ADB_OKAY,
    ADB_OPEN, ADB_TOKEN_LEN, ADB_VERSION, ADB_WRTE, AdbHdr,
};
use ltegw_core::usbdesc::UsbdescAdb;

// Prints "key=number" lines in the format phonetel accepts. Read-only, runs as the unprivileged shell user.
const CMD: &[u8] = concat!(
    "exec:{ echo v=1;echo up=$(cut -d. -f1 /proc/uptime);",
    "dumpsys battery|sed -En 's/^ *level: *([0-9]+).*/bl=\\1/p;s/^ *temperature: *(-?[0-9]+).*/bt=\\1/p;",
    "s/^ *voltage: *([0-9]+).*/bv=\\1/p;s/^ *status: *([0-9]+).*/bs=\\1/p;s/^ *health: *([0-9]+).*/bh=\\1/p';",
    "dumpsys telephony.registry|grep -m1 -oE 'CellSignalStrengthLte: rssi=-?[0-9]+ rsrp=-?[0-9]+ rsrq=-?[0-9]+ rssnr=-?[0-9]+'",
    "|tr ' ' '\\n'|grep -E '^(rsrp|rsrq|rssnr)=';",
    "echo heat=$(pgrep -f ltegw-heat-loo[p]|wc -l);",
    "[ \"$(getprop debug.ltegw.fw)\" = 1 ]&&echo fw=1||echo fw=0;",
    "[ \"$(getprop debug.ltegw.hard)\" = 1 ]&&[ \"$(getprop init.svc.ltegw_guard)\" = running ]&&echo hard=1||echo hard=0;",
    "p=$(getprop gsm.operator.numeric|cut -d, -f1|tr -cd 0-9);if [ -n \"$p\" ];then echo reg=1;echo plmn=$p;else echo reg=0;fi;",
    "[ \"$(getprop gsm.network.type|cut -d, -f1)\" = LTE ]&&echo nt=13||echo nt=0;",
    "[ \"$(getprop gsm.operator.isroaming|cut -d, -f1)\" = true ]&&echo roam=1||echo roam=0; } 2>/dev/null",
    "\0"
)
.as_bytes();

const HOST_ID: &[u8] = b"host::\0";

const PAY: usize = 1024;
const RESP: usize = 512;
const QUEUE: usize = 4;
const ROUND_US: u64 = 60_000_000;
const RETRY_US: u64 = 300_000_000;
const TIMEOUT_US: u64 = 15_000_000;
const FIRST_US: u64 = 5_000_000;

const _: () = assert!(CMD.len() <= PAY);

#[derive(Clone, Copy, PartialEq, Eq)]
enum AState {
    Off,
    Cnxn,
    Auth,
    Open,
    Read,
    Wait,
}

pub(crate) struct Adb {
    state: AState,
    info: UsbdescAdb,
    claimed: bool,
    in_busy: bool,
    out_busy: bool,
    connected: bool,
    want_payload: bool,
    h: AdbHdr,
    deadline: u64,
    next: u64,
    // One message with a payload at a time, and a short queue of bare replies.
    pay: [u8; PAY],
    pay_len: usize,
    tx_phase: u8, // 0 idle, 1 header in flight, 2 payload in flight
    q: [(u32, u32, u32); QUEUE],
    qn: usize,
    local: u32,
    remote: u32,
    resp: [u8; RESP],
    resp_len: usize,
    resp_over: bool,
    last_err: Option<&'static str>,
    ok: u32,
    fail: u32,
}

impl Adb {
    pub(crate) const fn new() -> Self {
        Adb {
            state: AState::Off,
            info: UsbdescAdb {
                ifnum: 0,
                ep_in: 0,
                ep_out: 0,
                mps: 0,
            },
            claimed: false,
            in_busy: false,
            out_busy: false,
            connected: false,
            want_payload: false,
            h: AdbHdr {
                cmd: 0,
                arg0: 0,
                arg1: 0,
                len: 0,
            },
            deadline: 0,
            next: 0,
            pay: [0; PAY],
            pay_len: 0,
            tx_phase: 0,
            q: [(0, 0, 0); QUEUE],
            qn: 0,
            local: 0,
            remote: 0,
            resp: [0; RESP],
            resp_len: 0,
            resp_over: false,
            last_err: None,
            ok: 0,
            fail: 0,
        }
    }

    pub(crate) fn ok(&self) -> u32 {
        self.ok
    }

    pub(crate) fn fail(&self) -> u32 {
        self.fail
    }

    pub(crate) fn busy(&self) -> bool {
        self.in_busy || self.out_busy
    }

    /// Claims the interface and starts asking after a pause.
    pub(crate) fn attach<P: UsbPort>(&mut self, port: &mut P, info: UsbdescAdb, now: u64) {
        if self.state != AState::Off || self.claimed || self.busy() {
            return;
        }
        self.info = info;
        if !port.claim(info.ifnum, 0) {
            port.log(
                Level::Warn,
                format_args!("could not claim the adb interface"),
            );
            return;
        }
        self.claimed = true;
        let spec = PipeSpec {
            ep_in: info.ep_in,
            ep_out: info.ep_out,
            ep_notify: 0,
            mps: info.mps,
            notify_mps: 0,
        };
        if !port.pipes(Pipe::Adb, &spec) {
            port.log(
                Level::Warn,
                format_args!("could not allocate the adb transfers"),
            );
            return;
        }
        self.connected = false;
        self.want_payload = false;
        self.tx_phase = 0;
        self.qn = 0;
        self.last_err = None;
        self.state = AState::Wait;
        self.next = now.saturating_add(FIRST_US);
    }

    /// Stops submitting. Transfers in flight finish on their own; `free` only once `busy` is false.
    pub(crate) fn stop(&mut self) {
        self.state = AState::Off;
    }

    pub(crate) fn free<P: UsbPort>(&mut self, port: &mut P) {
        if self.claimed {
            port.release(self.info.ifnum);
        }
        self.claimed = false;
        self.state = AState::Off;
    }

    fn afail<P: UsbPort>(&mut self, port: &mut P, why: &'static str, now: u64) {
        if self.last_err != Some(why) {
            port.log(Level::Warn, format_args!("phone readings paused: {why}"));
        }
        self.last_err = Some(why);
        self.fail = self.fail.wrapping_add(1);
        self.connected = false;
        self.want_payload = false;
        self.qn = 0;
        self.state = AState::Wait;
        self.next = now.saturating_add(RETRY_US);
    }

    fn read_next<P: UsbPort>(&mut self, port: &mut P, bytes: usize) -> bool {
        if self.in_busy {
            return true;
        }
        // IN transfers are a whole number of packets.
        let mps = usize::from(self.info.mps).max(1);
        let len = bytes.div_ceil(mps).saturating_mul(mps);
        if !port.bulk_in(Pipe::Adb, len) {
            return false;
        }
        self.in_busy = true;
        true
    }

    fn write_raw<P: UsbPort>(&mut self, port: &mut P, data: &[u8]) -> bool {
        if self.out_busy || !port.bulk_out(Pipe::Adb, data) {
            return false;
        }
        self.out_busy = true;
        true
    }

    fn write_pay<P: UsbPort>(&mut self, port: &mut P) -> bool {
        let Some(p) = self.pay.get(..self.pay_len) else {
            return false;
        };
        if self.out_busy || !port.bulk_out(Pipe::Adb, p) {
            return false;
        }
        self.out_busy = true;
        true
    }

    // Sends the message whose payload is already in pay[..len]. Only when nothing is in flight.
    fn send_pay<P: UsbPort>(
        &mut self,
        port: &mut P,
        cmd: u32,
        a0: u32,
        a1: u32,
        len: usize,
    ) -> bool {
        let Some(payload) = self.pay.get(..len) else {
            return false;
        };
        if self.tx_phase != 0 {
            return false;
        }
        let hdr = adbmsg::build(cmd, a0, a1, payload);
        self.pay_len = len;
        if !self.write_raw(port, &hdr) {
            return false;
        }
        self.tx_phase = 1;
        true
    }

    fn asend<P: UsbPort>(&mut self, port: &mut P, cmd: u32, a0: u32, a1: u32, data: &[u8]) -> bool {
        if self.tx_phase != 0 {
            return false;
        }
        let Some(dst) = self.pay.get_mut(..data.len()) else {
            return false;
        };
        dst.copy_from_slice(data);
        self.send_pay(port, cmd, a0, a1, data.len())
    }

    fn reply(&mut self, cmd: u32, a0: u32, a1: u32) {
        if let Some(slot) = self.q.get_mut(self.qn) {
            *slot = (cmd, a0, a1);
            self.qn += 1;
        }
    }

    fn open_cmd<P: UsbPort>(&mut self, port: &mut P, now: u64) {
        self.resp_len = 0;
        self.resp_over = false;
        self.deadline = now.saturating_add(TIMEOUT_US);
        self.local = self.local.wrapping_add(1);
        if self.asend(port, ADB_OPEN, self.local, 0, CMD) {
            self.state = AState::Open;
        } else {
            self.afail(port, "could not send", now);
        }
    }

    fn handle<P: UsbPort, S: Sink>(&mut self, port: &mut P, sink: &mut S, data: &[u8], now: u64) {
        let h = self.h;
        match self.state {
            AState::Cnxn | AState::Auth => {
                if h.cmd == ADB_CNXN {
                    self.connected = true;
                    self.open_cmd(port, now);
                } else if h.cmd == ADB_AUTH && h.arg0 == ADB_AUTH_TOKEN {
                    // A second token means the phone did not accept the signature. Never offer the public key:
                    // that would put a prompt on the phone's screen.
                    if self.state == AState::Auth {
                        return self.afail(port, "the phone does not trust this key", now);
                    }
                    let Ok(token) = <[u8; ADB_TOKEN_LEN]>::try_from(data) else {
                        return self.afail(port, "unexpected answer to connect", now);
                    };
                    // The signature is built in pay, which a message in flight may still be using.
                    if self.tx_phase != 0 {
                        return self.afail(port, "could not send", now);
                    }
                    let n = match port.sign_adb_token(&token, &mut self.pay) {
                        Some(n) if n > 0 && n <= PAY => n,
                        _ => return self.afail(port, "could not sign", now),
                    };
                    if !self.send_pay(port, ADB_AUTH, ADB_AUTH_SIGNATURE, 0, n) {
                        return self.afail(port, "could not sign", now);
                    }
                    self.state = AState::Auth;
                } else {
                    self.afail(port, "unexpected answer to connect", now);
                }
            }
            AState::Open => {
                if h.cmd == ADB_OKAY && h.arg1 == self.local && h.arg0 != 0 {
                    self.remote = h.arg0;
                    self.state = AState::Read;
                } else if h.cmd == ADB_CLSE && h.arg1 == self.local {
                    self.afail(port, "command refused", now);
                }
            }
            AState::Read => {
                if h.cmd == ADB_WRTE && h.arg0 == self.remote && h.arg1 == self.local {
                    let end = self.resp_len.saturating_add(data.len());
                    match self.resp.get_mut(self.resp_len..end) {
                        Some(dst) => {
                            dst.copy_from_slice(data);
                            self.resp_len = end;
                        }
                        None => self.resp_over = true,
                    }
                    self.reply(ADB_OKAY, self.local, self.remote);
                } else if h.cmd == ADB_CLSE && h.arg1 == self.local {
                    if self.resp_over || self.resp_len == 0 {
                        return self.afail(port, "no usable output", now);
                    }
                    self.reply(ADB_CLSE, self.local, self.remote);
                    if let Some(text) = self.resp.get(..self.resp_len) {
                        sink.phone_status(text);
                    }
                    self.ok = self.ok.wrapping_add(1);
                    self.last_err = None;
                    self.state = AState::Wait;
                    self.next = now.saturating_add(ROUND_US);
                }
            }
            AState::Off | AState::Wait => {}
        }
    }

    pub(crate) fn on_out_done<P: UsbPort>(&mut self, port: &mut P, status: Status, now: u64) {
        if !self.out_busy {
            return;
        }
        self.out_busy = false;
        if self.state == AState::Off {
            return;
        }
        if status != Status::Completed {
            self.tx_phase = 0;
            self.afail(port, "write error", now);
        } else if self.tx_phase == 1 && self.pay_len > 0 {
            // The header went out; the payload follows as its own transfer.
            let sent = self.write_pay(port);
            self.tx_phase = if sent { 2 } else { 0 };
        } else {
            self.tx_phase = 0;
        }
        self.pump(port, now);
    }

    pub(crate) fn on_in<P: UsbPort, S: Sink>(
        &mut self,
        port: &mut P,
        sink: &mut S,
        status: Status,
        data: &[u8],
        now: u64,
    ) {
        if !self.in_busy {
            return;
        }
        self.in_busy = false;
        if self.state == AState::Off {
            return;
        }
        if status != Status::Completed {
            self.afail(port, "read error", now);
        } else if !self.want_payload {
            if data.is_empty() {
                // An empty transfer between messages.
            } else if let Some(h) = adbmsg::parse(data) {
                self.h = h;
                if h.len != 0 {
                    self.want_payload = true;
                } else {
                    self.handle(port, sink, &[], now);
                }
            } else {
                self.afail(port, "malformed message", now);
            }
        } else {
            self.want_payload = false;
            if data.len() != self.h.len as usize {
                self.afail(port, "payload length mismatch", now);
            } else {
                self.handle(port, sink, data, now);
            }
        }
        if self.state != AState::Wait || self.connected {
            let want = if self.want_payload {
                self.h.len as usize
            } else {
                ADB_HDR
            };
            self.read_next(port, want);
        }
        self.pump(port, now);
    }

    pub(crate) fn step<P: UsbPort>(&mut self, port: &mut P, now: u64) {
        self.pump(port, now);
    }

    // Queued replies, the pause between rounds and the timeout.
    fn pump<P: UsbPort>(&mut self, port: &mut P, now: u64) {
        if self.state == AState::Off {
            return;
        }
        if self.tx_phase == 0 && self.qn > 0 {
            let (cmd, a0, a1) = self.q[0];
            self.q.copy_within(1.., 0);
            self.qn -= 1;
            self.pay_len = 0;
            let hdr = adbmsg::build(cmd, a0, a1, &[]);
            if self.write_raw(port, &hdr) {
                self.tx_phase = 1;
            }
        }
        match self.state {
            AState::Wait => {
                if now < self.next || self.tx_phase != 0 {
                    return;
                }
                if !self.read_next(port, ADB_HDR) {
                    return self.afail(port, "could not read", now);
                }
                if self.connected {
                    self.open_cmd(port, now);
                } else {
                    self.deadline = now.saturating_add(TIMEOUT_US);
                    if self.asend(port, ADB_CNXN, ADB_VERSION, adbmsg::ADB_MAX_DATA, HOST_ID) {
                        self.state = AState::Cnxn;
                    } else {
                        self.afail(port, "could not send", now);
                    }
                }
            }
            AState::Off => {}
            _ => {
                if now > self.deadline {
                    self.afail(port, "no answer", now);
                }
            }
        }
    }
}
