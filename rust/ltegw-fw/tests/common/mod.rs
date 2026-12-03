//! A board for the gateway on the host: the USB port is ltegw-usb's checking `Sim` with a tethering phone behind it,
//! the Ethernet port a hub with a WireGuard router and smoltcp hosts (ltegw-ip's test peers), flash and OTA fakes.
#![allow(dead_code)]

#[path = "../../../ltegw-ip/tests/common/mod.rs"]
pub mod ipsim;
pub mod unit;
#[path = "../../../ltegw-usb/tests/common/mod.rs"]
pub mod usbsim;
pub mod wg;

use ipsim::{ADM, EP, EP_PORT, GW, MET, OUR_MAC, Peer, Reply, US, WG_PORT, csum, eth, peer_mac};
use ltegw_app::settings::{Ns, Store};
use ltegw_core::adbmsg::{
    self, ADB_AUTH, ADB_AUTH_TOKEN, ADB_CLSE, ADB_CNXN, ADB_OPEN, ADB_VERSION, ADB_WRTE,
};
use ltegw_core::rndis::{RNDIS_MSG_INIT, RNDIS_MSG_QUERY, RNDIS_MSG_SET};
use ltegw_fw::gateway::{Gateway, Mem, Mode, Offline, boot};
use ltegw_fw::platform::{OtaEnd, Platform, PortStatus, UsbEv};
use ltegw_fw::vector::VectorUnit;
use ltegw_usb::{Level, Pipe, PipeSpec, Status, UsbPort};
use ltegw_wg::job::RESULT_MAX;
use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU16, Ordering};
use wg::{Responder, pubkey};

pub const PHONE_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
pub const PHONE_GW: [u8; 4] = [192, 168, 77, 1];
pub const LEASE: [u8; 4] = [192, 168, 77, 61];
pub const WG_ADDR: [u8; 4] = [172, 31, 254, 2];
pub const WG_PEER: [u8; 4] = [172, 31, 254, 1];
pub const OUR_KEY: [u8; 32] = [0x48; 32];
pub const ROUTER_KEY: [u8; 32] = [0x50; 32];
pub const TIME_FLOOR: u64 = 1_700_000_000;
pub const SIG: [u8; 64] = [0x5a; 64];

/// What the board was asked to do, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Act {
    Hwm(u64),
    WgInitiation,
    OtaBegin(u32),
    OtaEnd,
    OtaSetBoot,
    OtaAbort,
    MarkValid,
    Rollback,
    Restart,
    UsbStart,
    EthStart,
    NvsErase,
}

/// A 69632-byte image signed with a throwaway key, the same image signed with another one, and the first key's digest.
pub const UPDATE_GOOD: &[u8] = include_bytes!("../data/update_good.dat");
pub const UPDATE_OTHER_KEY: &[u8] = include_bytes!("../data/update_other_key.dat");
pub const UPDATE_KEY_DIGEST: [u8; 32] = *include_bytes!("../data/key_digest.dat");

#[derive(Default)]
pub struct Ota {
    /// The digest ota_trusted_digest reports; None makes the lookup fail.
    pub trusted: Option<[u8; 32]>,
    /// The running image as the self-test reads it.
    pub running: Vec<u8>,
    pub on_trial: bool,
    pub open: bool,
    pub written: Vec<u8>,
    /// What ota_end says about the image.
    pub end: Option<i32>,
    /// The version inside the image.
    pub version: String,
    pub slot_size: u32,
}

/// The phone's network: DHCP server, gateway ARP, and the internet answering echoes and UDP.
#[derive(Default)]
pub struct PhoneNet {
    pub host_mac: [u8; 6],
    /// IPv4 packets from the lease, as the phone received them.
    pub seen: Vec<Vec<u8>>,
    pub leases: usize,
    /// The phone's network stack answers nothing: no DHCP, no ARP, no echoes.
    pub mute: bool,
    /// DHCP works, ARP for the gateway is never answered.
    pub mute_arp: bool,
}

fn ip_header(src: [u8; 4], dst: [u8; 4], proto: u8, l4_len: usize) -> Vec<u8> {
    let mut h = vec![0x45, 0];
    h.extend_from_slice(&((20 + l4_len) as u16).to_be_bytes());
    h.extend_from_slice(&[0, 1, 0, 0, 64, proto, 0, 0]);
    h.extend_from_slice(&src);
    h.extend_from_slice(&dst);
    let c = csum(&h, 0);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h
}

fn l4_csum(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> u16 {
    let mut s = 0u32;
    for c in src.chunks(2).chain(dst.chunks(2)) {
        s += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    csum(l4, s + u32::from(proto) + l4.len() as u32)
}

/// An IPv4 packet with correct checksums.
pub fn ip_packet(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> Vec<u8> {
    let mut l4 = l4.to_vec();
    match proto {
        1 => {
            l4[2..4].fill(0);
            let c = csum(&l4, 0);
            l4[2..4].copy_from_slice(&c.to_be_bytes());
        }
        17 => {
            l4[6..8].fill(0);
            let c = l4_csum(src, dst, 17, &l4);
            l4[6..8].copy_from_slice(&c.to_be_bytes());
        }
        _ => {}
    }
    let mut p = ip_header(src, dst, proto, l4.len());
    p.extend_from_slice(&l4);
    p
}

pub fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = sport.to_be_bytes().to_vec();
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    u
}

pub fn echo_request(id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut i = vec![8, 0, 0, 0];
    i.extend_from_slice(&id.to_be_bytes());
    i.extend_from_slice(&seq.to_be_bytes());
    i.extend_from_slice(data);
    i
}

impl PhoneNet {
    fn to_host(&self, ip: &[u8]) -> Vec<u8> {
        eth(PHONE_MAC, self.host_mac, 0x0800, ip)
    }

    fn dhcp(&mut self, f: &[u8]) -> Option<Vec<u8>> {
        let b = &f[42..];
        let mut typ = 0;
        let mut i = 240;
        while i + 1 < b.len() && b[i] != 255 {
            if b[i] == 0 {
                i += 1;
                continue;
            }
            if b[i] == 53 {
                typ = b[i + 2];
            }
            i += 2 + usize::from(b[i + 1]);
        }
        let reply = match typ {
            1 => 2, // DISCOVER: OFFER
            3 => 5, // REQUEST: ACK
            _ => return None,
        };
        if reply == 5 {
            self.leases += 1;
        }
        let mut d = vec![0u8; 240];
        d[0] = 2;
        d[1] = 1;
        d[2] = 6;
        d[4..8].copy_from_slice(&b[4..8]);
        d[16..20].copy_from_slice(&LEASE);
        d[28..34].copy_from_slice(&self.host_mac);
        d[236..240].copy_from_slice(&0x6382_5363u32.to_be_bytes());
        d.extend_from_slice(&[53, 1, reply]);
        for (code, value) in [
            (54, PHONE_GW),
            (1, [255, 255, 255, 0]),
            (3, PHONE_GW),
            (51, 3600u32.to_be_bytes()),
        ] {
            d.extend_from_slice(&[code, 4]);
            d.extend_from_slice(&value);
        }
        d.push(255);
        let mut u = udp(67, 68, &d);
        u[6..8].fill(0);
        let mut ip = ip_header(PHONE_GW, [255; 4], 17, u.len());
        ip.extend_from_slice(&u);
        Some(self.to_host(&ip))
    }

    /// One frame from the gateway; the frames the phone sends back.
    pub fn handle(&mut self, f: &[u8]) -> Vec<Vec<u8>> {
        if f.len() < 14 || self.mute {
            return vec![];
        }
        match u16::from_be_bytes([f[12], f[13]]) {
            0x0806 if !self.mute_arp && f.len() >= 42 && f[21] == 1 && f[38..42] == PHONE_GW => {
                let mut a = vec![0, 1, 8, 0, 6, 4, 0, 2];
                a.extend_from_slice(&PHONE_MAC);
                a.extend_from_slice(&PHONE_GW);
                a.extend_from_slice(&f[22..28]);
                a.extend_from_slice(&f[28..32]);
                vec![eth(PHONE_MAC, self.host_mac, 0x0806, &a)]
            }
            0x0800 if f.len() >= 34 => {
                let ip = &f[14..];
                let total = usize::from(u16::from_be_bytes([ip[2], ip[3]])).min(ip.len());
                let ip = &ip[..total];
                let ihl = usize::from(ip[0] & 15) * 4;
                let (proto, src, dst) = (
                    ip[9],
                    [ip[12], ip[13], ip[14], ip[15]],
                    [ip[16], ip[17], ip[18], ip[19]],
                );
                if proto == 17 && ip.len() >= ihl + 8 && ip[ihl + 2..ihl + 4] == [0, 67] {
                    return self.dhcp(f).into_iter().collect();
                }
                if src != LEASE {
                    return vec![];
                }
                self.seen.push(ip.to_vec());
                // The internet answers: an echo reply, or the same UDP payload back.
                let l4 = &ip[ihl..];
                match proto {
                    1 if l4.first() == Some(&8) => {
                        let mut r = l4.to_vec();
                        r[0] = 0;
                        vec![self.to_host(&ip_packet(dst, src, 1, &r))]
                    }
                    17 if l4.len() >= 8 => {
                        let r = udp(
                            u16::from_be_bytes([l4[2], l4[3]]),
                            u16::from_be_bytes([l4[0], l4[1]]),
                            &l4[8..],
                        );
                        vec![self.to_host(&ip_packet(dst, src, 17, &r))]
                    }
                    _ => vec![],
                }
            }
            _ => vec![],
        }
    }
}

/// The phone on the USB port: RNDIS control, the data pipe and adb, as ltegw-usb's simulated phone answers them.
pub struct Phone {
    pub plugged: bool,
    /// The port sees the device but the host never gets the new-device event.
    pub hide: bool,
    present: bool,
    resp: VecDeque<Vec<u8>>,
    /// Bulk-in transfers waiting for the host.
    pub rx: VecDeque<Vec<u8>>,
    pub net: PhoneNet,
    adb_rx: VecDeque<Vec<u8>>,
    adb_hdr: Option<adbmsg::AdbHdr>,
    pub adb_text: Vec<u8>,
    pub adb_cmds: usize,
}

impl Phone {
    pub fn new() -> Phone {
        Phone {
            plugged: true,
            hide: false,
            present: false,
            resp: VecDeque::new(),
            rx: VecDeque::new(),
            net: PhoneNet {
                host_mac: usbsim::MAC,
                ..Default::default()
            },
            adb_rx: VecDeque::new(),
            adb_hdr: None,
            adb_text: usbsim::STATUS_TEXT.to_vec(),
            adb_cmds: 0,
        }
    }

    fn control(&mut self, setup: [u8; 8], out: &[u8]) -> (Vec<u8>, Status) {
        if setup[0] == 0x21 && setup[1] == 0 {
            if out.len() >= 12 {
                let typ = u32::from_le_bytes(out[0..4].try_into().unwrap());
                let req = u32::from_le_bytes(out[8..12].try_into().unwrap());
                let a = match typ {
                    RNDIS_MSG_INIT => Some(usbsim::init_cmplt(req, 0)),
                    RNDIS_MSG_QUERY => Some(usbsim::query_cmplt(req, &usbsim::MAC)),
                    RNDIS_MSG_SET => Some(usbsim::set_cmplt(req, 0)),
                    _ => None,
                };
                self.resp.extend(a);
            }
            (Vec::new(), Status::Completed)
        } else if setup[0] == 0xa1 && setup[1] == 1 {
            match self.resp.pop_front() {
                Some(m) => (m, Status::Completed),
                None => (Vec::new(), Status::Stall),
            }
        } else {
            (Vec::new(), Status::Stall)
        }
    }

    fn data_out(&mut self, m: &[u8]) {
        if m.len() < 44 || m[0..4] != [1, 0, 0, 0] {
            return;
        }
        let off = 8 + u32::from_le_bytes(m[8..12].try_into().unwrap()) as usize;
        let len = u32::from_le_bytes(m[12..16].try_into().unwrap()) as usize;
        let Some(f) = m.get(off..off + len) else {
            return;
        };
        for r in self.net.handle(f) {
            self.rx.push_back(usbsim::rndis_wrap(&[&r]));
        }
    }

    fn adb_queue(&mut self, cmd: u32, a0: u32, a1: u32, data: &[u8]) {
        self.adb_rx
            .push_back(adbmsg::build(cmd, a0, a1, data).to_vec());
        if !data.is_empty() {
            self.adb_rx.push_back(data.to_vec());
        }
    }

    fn adb_out(&mut self, m: &[u8]) {
        if let Some(h) = self.adb_hdr.take() {
            return self.adb_message(h, m);
        }
        let Some(h) = usbsim::host_hdr(m) else {
            return;
        };
        if h.len > 0 {
            self.adb_hdr = Some(h);
        } else {
            self.adb_message(h, &[]);
        }
    }

    fn adb_message(&mut self, h: adbmsg::AdbHdr, payload: &[u8]) {
        match h.cmd {
            ADB_CNXN => self.adb_queue(ADB_AUTH, ADB_AUTH_TOKEN, 0, &usbsim::TOKEN),
            ADB_AUTH => {
                assert_eq!(payload, &SIG[..], "the host must sign with its key");
                self.adb_queue(ADB_CNXN, ADB_VERSION, 4096, b"device::\0");
            }
            ADB_OPEN => {
                self.adb_cmds += 1;
                self.adb_queue(adbmsg::ADB_OKAY, 99, h.arg0, &[]);
                let text = self.adb_text.clone();
                self.adb_queue(ADB_WRTE, 99, h.arg0, &text);
                self.adb_queue(ADB_CLSE, 99, h.arg0, &[]);
            }
            _ => {}
        }
    }
}

/// The cipher worker, run inline: each job is answered with `ltegw_wg::work`, readable a delay after it was sent and
/// never before an earlier answer, unless a switch says otherwise.
pub struct SimWorker {
    /// worker_start succeeds.
    pub present: bool,
    pub started: bool,
    pub depth: usize,
    pub msg_max: usize,
    /// Delays of successive answers, in turn.
    pub delays_us: Vec<u64>,
    /// Takes jobs and answers none while set; it answers the jobs it holds once cleared, late.
    pub silent: bool,
    /// The next answers get their header spoiled, one each.
    pub corrupt: usize,
    /// The next answers are never sent.
    pub lose: usize,
    /// Answers leave in pairs, the second one first.
    pub swap: bool,
    /// Messages the gateway reads before any answer.
    pub inject: VecDeque<Vec<u8>>,
    held: VecDeque<Vec<u8>>,
    lent: bool,
    queue: VecDeque<(u64, Vec<u8>)>,
    pub jobs: usize,
    pub answers: usize,
    /// Every job message, for tests that look for keys left behind.
    pub seen: Vec<Vec<u8>>,
}

impl SimWorker {
    fn new() -> SimWorker {
        SimWorker {
            present: true,
            started: false,
            depth: 0,
            msg_max: 0,
            delays_us: vec![0],
            silent: false,
            corrupt: 0,
            lose: 0,
            swap: false,
            inject: VecDeque::new(),
            held: VecDeque::new(),
            lent: false,
            queue: VecDeque::new(),
            jobs: 0,
            answers: 0,
            seen: Vec::new(),
        }
    }

    fn answer(&mut self, now_us: u64, job: &[u8]) {
        let mut out = vec![0u8; RESULT_MAX];
        let Some(n) = ltegw_wg::work(job, &mut out) else {
            return;
        };
        out.truncate(n);
        let k = self.answers + self.queue.len();
        if self.lose > 0 {
            self.lose -= 1;
            return;
        }
        if self.corrupt > 0 {
            self.corrupt -= 1;
            match k % 3 {
                0 => out[0] ^= 0x20,
                1 => {
                    out.pop();
                }
                _ => out[1] = 3 - out[1],
            }
        }
        let delay = self.delays_us[k % self.delays_us.len()];
        let at = self.queue.back().map_or(0, |b| b.0).max(now_us + delay);
        self.queue.push_back((at, out));
        let n = self.queue.len();
        if self.swap && k % 2 == 1 && n >= 2 {
            let (a, b) = (self.queue[n - 2].1.clone(), self.queue[n - 1].1.clone());
            self.queue[n - 2].1 = b;
            self.queue[n - 1].1 = a;
        }
    }
}

pub struct Board {
    pub now_us: u64,
    /// Multiplies the time each wait lets pass, to cover minutes quickly.
    pub wait_scale: u64,
    pub acts: Vec<Act>,
    pub log: Vec<String>,
    pub prev_log: Vec<u8>,
    pub idf_log: VecDeque<u8>,
    pub console_in: VecDeque<u8>,
    pub console_out: Vec<u8>,
    pub store: HashMap<(String, String), Vec<u8>>,
    pub nvs_err: Option<i32>,
    pub ota: Ota,
    pub version: String,
    pub settings_override: String,
    pub rng: u64,
    pub wdt_feeds: u64,
    pub eth_started: bool,
    pub eth_link: bool,
    pub eth_in: VecDeque<Vec<u8>>,
    pub eth_out: Vec<Vec<u8>>,
    /// Every frame the gateway sent, for tests that look at them after the hub moved them.
    pub eth_sent: Vec<Vec<u8>>,
    pub usb_started: bool,
    pub sim: usbsim::Sim,
    pub usb_q: VecDeque<(UsbEv, Vec<u8>)>,
    pub phone: Phone,
    pub signed: usize,
    pub worker: SimWorker,
    /// The gateway core's vector unit.
    pub unit: unit::FakeUnit,
    /// What the worker last reported of its vector unit.
    pub worker_vector: u32,
}

fn key(ns: Ns, k: &str) -> (String, String) {
    (ns.name().to_string(), k.to_string())
}

impl Board {
    pub fn new() -> Board {
        let mut sim = usbsim::Sim::new();
        sim.config = usbsim::config_for(usbsim::Kind::Rndis, true);
        sim.ids = Some((0x18d1, 0x4ee4));
        Board {
            now_us: 1_000_000,
            wait_scale: 1,
            acts: Vec::new(),
            log: Vec::new(),
            prev_log: Vec::new(),
            idf_log: VecDeque::new(),
            console_in: VecDeque::new(),
            console_out: Vec::new(),
            store: HashMap::new(),
            nvs_err: None,
            ota: Ota {
                trusted: Some(UPDATE_KEY_DIGEST),
                running: UPDATE_GOOD.to_vec(),
                slot_size: 0x30_0000,
                version: "29".into(),
                ..Default::default()
            },
            version: "28".into(),
            settings_override: String::new(),
            rng: 0x1234_5678_9abc_def1,
            wdt_feeds: 0,
            eth_started: false,
            eth_link: true,
            eth_in: VecDeque::new(),
            eth_out: Vec::new(),
            eth_sent: Vec::new(),
            usb_started: false,
            sim,
            usb_q: VecDeque::new(),
            phone: Phone::new(),
            signed: 0,
            worker: SimWorker::new(),
            unit: unit::FakeUnit::default(),
            worker_vector: 0,
        }
    }

    /// Settings as `make provision` leaves them, for the test hub's addresses.
    pub fn provisioned() -> Board {
        let mut b = Board::new();
        let ip = |v: [u8; 4]| u32::from_be_bytes(v).to_le_bytes().to_vec();
        for (k, v) in [
            ("eth_ip", ip(US)),
            ("eth_mask", ip([255, 255, 255, 0])),
            ("eth_gw", ip(GW)),
            ("wg_ep_ip", ip(EP)),
            ("metrics_ip", ip(MET)),
            ("admin_ip", ip(ADM)),
        ] {
            b.store.insert(key(Ns::Settings, k), v);
        }
        b.store.insert(
            key(Ns::Settings, "wg_ep_port"),
            EP_PORT.to_le_bytes().to_vec(),
        );
        b.store
            .insert(key(Ns::Settings, "wg_port"), WG_PORT.to_le_bytes().to_vec());
        b.store.insert(
            key(Ns::Settings, "time_floor"),
            TIME_FLOOR.to_le_bytes().to_vec(),
        );
        b.store.insert(
            key(Ns::Settings, "wg_peer_pub"),
            pubkey(&ROUTER_KEY).to_vec(),
        );
        b.store
            .insert(key(Ns::Settings, "wg_priv"), OUR_KEY.to_vec());
        b
    }

    pub fn count(&self, a: &Act) -> usize {
        self.acts.iter().filter(|x| *x == a).count()
    }

    pub fn first(&self, a: impl Fn(&Act) -> bool) -> Option<usize> {
        self.acts.iter().position(a)
    }

    pub fn logged(&self, text: &str) -> bool {
        self.log.iter().any(|l| l.contains(text))
    }

    fn ev(&mut self, ev: UsbEv, data: &[u8]) {
        self.usb_q.push_back((ev, data.to_vec()));
    }

    fn complete_all(&mut self, status: Status) {
        if self.sim.ctrl.take().is_some() {
            self.ev(UsbEv::Control { status, len: 0 }, &[]);
        }
        for (i, pipe) in [Pipe::Data, Pipe::Adb].into_iter().enumerate() {
            while self.sim.take_in(i) {
                self.ev(
                    UsbEv::BulkIn {
                        pipe,
                        status,
                        len: 0,
                    },
                    &[],
                );
            }
            while self.sim.bout[i].pop_front().is_some() {
                self.ev(UsbEv::BulkOut { pipe, status }, &[]);
            }
        }
        if self.sim.intr.take().is_some() {
            self.ev(UsbEv::Interrupt { status, len: 0 }, &[]);
        }
    }

    /// The phone answers whatever the gateway asked of it.
    fn service_usb(&mut self) {
        if !self.usb_started {
            return;
        }
        if self.sim.off_pending {
            self.sim.off_pending = false;
            self.phone.present = false;
            self.complete_all(Status::NoDevice);
            self.ev(UsbEv::Gone, &[]);
        }
        if self.sim.on_pending {
            self.sim.on_pending = false;
        }
        if self.phone.plugged && !self.phone.present && self.sim.power && !self.sim.open {
            self.phone.present = true;
            self.phone.resp.clear();
            if !self.phone.hide {
                self.ev(UsbEv::NewDevice(usbsim::ADDR), &[]);
            }
        }
        if !self.phone.present || !self.sim.power {
            return;
        }
        if let Some((setup, out, in_len)) = self.sim.ctrl.take() {
            let (data, status) = self.phone.control(setup, &out);
            let n = data.len().min(in_len);
            self.ev(UsbEv::Control { status, len: n }, &data[..n]);
        }
        while let Some(m) = self.sim.bout[0].pop_front() {
            self.ev(
                UsbEv::BulkOut {
                    pipe: Pipe::Data,
                    status: Status::Completed,
                },
                &[],
            );
            self.phone.data_out(&m);
        }
        if self.sim.bin_n[0] > 0
            && let Some(m) = self.phone.rx.pop_front()
        {
            self.sim.take_in(0);
            self.ev(
                UsbEv::BulkIn {
                    pipe: Pipe::Data,
                    status: Status::Completed,
                    len: m.len(),
                },
                &m,
            );
        }
        while let Some(m) = self.sim.bout[1].pop_front() {
            self.ev(
                UsbEv::BulkOut {
                    pipe: Pipe::Adb,
                    status: Status::Completed,
                },
                &[],
            );
            self.phone.adb_out(&m);
        }
        if self.sim.bin_n[1] > 0
            && let Some(m) = self.phone.adb_rx.pop_front()
        {
            self.sim.take_in(1);
            self.ev(
                UsbEv::BulkIn {
                    pipe: Pipe::Adb,
                    status: Status::Completed,
                    len: m.len(),
                },
                &m,
            );
        }
    }

    fn put(&mut self, ns: Ns, k: &str, v: &[u8]) -> bool {
        if ns == Ns::Runtime && k == "hwm" {
            self.acts
                .push(Act::Hwm(u64::from_le_bytes(v.try_into().unwrap())));
        }
        self.store.insert(key(ns, k), v.to_vec());
        true
    }

    fn get<const N: usize>(&self, ns: Ns, k: &str) -> Option<[u8; N]> {
        self.store.get(&key(ns, k))?.as_slice().try_into().ok()
    }
}

impl Store for Board {
    fn get_u16(&mut self, ns: Ns, k: &str) -> Option<u16> {
        self.get(ns, k).map(u16::from_le_bytes)
    }
    fn get_u32(&mut self, ns: Ns, k: &str) -> Option<u32> {
        self.get(ns, k).map(u32::from_le_bytes)
    }
    fn get_u64(&mut self, ns: Ns, k: &str) -> Option<u64> {
        self.get(ns, k).map(u64::from_le_bytes)
    }
    fn get_blob32(&mut self, ns: Ns, k: &str) -> Option<[u8; 32]> {
        self.get(ns, k)
    }
    fn set_u16(&mut self, ns: Ns, k: &str, v: u16) -> bool {
        self.put(ns, k, &v.to_le_bytes())
    }
    fn set_u32(&mut self, ns: Ns, k: &str, v: u32) -> bool {
        self.put(ns, k, &v.to_le_bytes())
    }
    fn set_u64(&mut self, ns: Ns, k: &str, v: u64) -> bool {
        self.put(ns, k, &v.to_le_bytes())
    }
    fn set_blob32(&mut self, ns: Ns, k: &str, v: &[u8; 32]) -> bool {
        self.put(ns, k, v)
    }
}

impl UsbPort for Board {
    fn open(&mut self, addr: u8) -> bool {
        self.sim.open(addr)
    }
    fn close(&mut self) {
        self.sim.close()
    }
    fn device_ids(&self) -> Option<(u16, u16)> {
        self.sim.device_ids()
    }
    fn config_descriptor(&self, out: &mut [u8]) -> usize {
        self.sim.config_descriptor(out)
    }
    fn claim(&mut self, interface: u8, alt: u8) -> bool {
        self.sim.claim(interface, alt)
    }
    fn release(&mut self, interface: u8) {
        self.sim.release(interface)
    }
    fn pipes(&mut self, pipe: Pipe, spec: &PipeSpec) -> bool {
        self.sim.pipes(pipe, spec)
    }
    fn control(&mut self, setup: [u8; 8], data_out: &[u8], in_len: usize) -> bool {
        self.sim.control(setup, data_out, in_len)
    }
    fn bulk_in(&mut self, pipe: Pipe, len: usize) -> bool {
        self.sim.bulk_in(pipe, len)
    }
    fn bulk_out(&mut self, pipe: Pipe, data: &[u8]) -> bool {
        self.sim.bulk_out(pipe, data)
    }
    fn interrupt_in(&mut self, len: usize) -> bool {
        self.sim.interrupt_in(len)
    }
    fn port_power(&mut self, on: bool) -> bool {
        self.sim.port_power(on)
    }
    fn sign_adb_token(&mut self, token: &[u8; 20], sig: &mut [u8]) -> Option<usize> {
        assert_eq!(token, &usbsim::TOKEN);
        self.signed += 1;
        sig[..SIG.len()].copy_from_slice(&SIG);
        Some(SIG.len())
    }
    fn log(&mut self, _level: Level, msg: core::fmt::Arguments<'_>) {
        self.log.push(format!("board usb: {msg}"));
    }
}

impl VectorUnit for Board {
    fn chacha20_blocks(
        &mut self,
        state: &ltegw_aead::Block,
        out: &mut [ltegw_aead::Block],
    ) -> bool {
        self.unit.chacha20_blocks(state, out)
    }
    fn poly1305_chunks(
        &mut self,
        h: &mut [u32; 5],
        table: &ltegw_aead::poly4::Table,
        data: &[u8],
    ) -> usize {
        self.unit.poly1305_chunks(h, table, data)
    }
    fn chacha20_xor(
        &mut self,
        state: &ltegw_aead::Block,
        input: &[u8],
        out: &mut [u8],
        edge: &mut [ltegw_aead::Block; 2],
        tail: bool,
    ) -> bool {
        self.unit.chacha20_xor(state, input, out, edge, tail)
    }
}

impl Platform for Board {
    fn now_us(&mut self) -> u64 {
        self.now_us
    }
    fn wait(&mut self, ms: u32) {
        self.now_us += u64::from(ms) * 1000 * self.wait_scale;
        self.service_usb();
    }
    fn sleep(&mut self, ms: u32) {
        self.now_us += u64::from(ms.max(1)) * 1000;
    }
    fn wdt_start(&mut self) {}
    fn wdt_feed(&mut self) {
        self.wdt_feeds += 1;
    }
    fn log_start(&mut self, prev: &mut [u8]) -> usize {
        let n = self.prev_log.len().min(prev.len());
        prev[..n].copy_from_slice(&self.prev_log[..n]);
        n
    }
    fn log_line(&mut self, _level: u8, line: &[u8]) {
        self.log.push(String::from_utf8_lossy(line).into_owned());
    }
    fn idf_log_drain(&mut self, out: &mut [u8]) -> usize {
        let n = self.idf_log.len().min(out.len());
        for (d, s) in out.iter_mut().zip(self.idf_log.drain(..n)) {
            *d = s;
        }
        n
    }
    fn console_start(&mut self) -> bool {
        true
    }
    fn console_read(&mut self, out: &mut [u8]) -> usize {
        let n = self.console_in.len().min(out.len());
        for (d, s) in out.iter_mut().zip(self.console_in.drain(..n)) {
            *d = s;
        }
        n
    }
    fn console_write(&mut self, text: &[u8]) {
        self.console_out.extend_from_slice(text);
    }
    fn random(&mut self, out: &mut [u8]) {
        for b in out {
            self.rng ^= self.rng << 13;
            self.rng ^= self.rng >> 7;
            self.rng ^= self.rng << 17;
            *b = self.rng as u8;
        }
    }
    fn app_version(&mut self, out: &mut [u8]) -> usize {
        let v = self.version.as_bytes();
        out[..v.len()].copy_from_slice(v);
        v.len()
    }
    fn settings_override(&mut self, out: &mut [u8]) -> usize {
        let v = self.settings_override.as_bytes();
        if v.len() > out.len() {
            return 0;
        }
        out[..v.len()].copy_from_slice(v);
        v.len()
    }
    fn reset_reason(&mut self) -> i32 {
        3
    }
    fn heap_free(&mut self) -> u32 {
        400_000
    }
    fn heap_min_free(&mut self) -> u32 {
        390_000
    }
    fn stack_free_min(&mut self) -> u32 {
        20_000
    }
    fn stack_size(&mut self) -> u32 {
        245_760
    }
    fn restart(&mut self) {
        self.acts.push(Act::Restart);
    }
    fn nvs_init(&mut self) -> Result<(), i32> {
        self.nvs_err.map_or(Ok(()), Err)
    }
    fn nvs_erase(&mut self) -> bool {
        self.acts.push(Act::NvsErase);
        self.store.clear();
        true
    }
    fn ota_on_trial(&mut self) -> bool {
        self.ota.on_trial
    }
    fn ota_mark_valid(&mut self) -> bool {
        self.acts.push(Act::MarkValid);
        self.ota.on_trial = false;
        true
    }
    fn ota_rollback(&mut self) {
        self.acts.push(Act::Rollback);
    }
    fn ota_running_label(&mut self, out: &mut [u8]) -> usize {
        out[..5].copy_from_slice(b"ota_0");
        5
    }
    fn ota_next_label(&mut self, out: &mut [u8]) -> usize {
        out[..5].copy_from_slice(b"ota_1");
        5
    }
    fn ota_slot_size(&mut self) -> u32 {
        self.ota.slot_size
    }
    fn ota_begin(&mut self, len: u32) -> bool {
        assert!(!self.ota.open, "begin while an image is open");
        self.acts.push(Act::OtaBegin(len));
        self.ota.open = true;
        self.ota.written.clear();
        true
    }
    fn ota_write(&mut self, chunk: &[u8]) -> bool {
        assert!(self.ota.open, "write without begin");
        self.ota.written.extend_from_slice(chunk);
        true
    }
    fn ota_end(&mut self) -> OtaEnd {
        assert!(self.ota.open, "end without begin");
        self.ota.open = false;
        self.acts.push(Act::OtaEnd);
        match self.ota.end {
            None => OtaEnd::Ok,
            Some(e) => OtaEnd::Refused(e),
        }
    }
    fn ota_next_version(&mut self, out: &mut [u8]) -> usize {
        let v = self.ota.version.as_bytes();
        out[..v.len()].copy_from_slice(v);
        v.len()
    }
    fn ota_running_len(&mut self) -> u32 {
        self.ota.running.len() as u32
    }
    fn ota_running_read(&mut self, offset: u32, out: &mut [u8]) -> bool {
        match self
            .ota
            .running
            .get(offset as usize..offset as usize + out.len())
        {
            Some(s) => {
                out.copy_from_slice(s);
                true
            }
            None => false,
        }
    }
    fn ota_trusted_digest(&mut self, out: &mut [u8; 32]) -> bool {
        match self.ota.trusted {
            Some(d) => {
                *out = d;
                true
            }
            None => false,
        }
    }
    fn ota_set_boot(&mut self) -> bool {
        self.acts.push(Act::OtaSetBoot);
        true
    }
    fn ota_abort(&mut self) {
        self.acts.push(Act::OtaAbort);
        self.ota.open = false;
    }
    fn eth_start(&mut self) -> Option<[u8; 6]> {
        self.acts.push(Act::EthStart);
        self.eth_started = true;
        Some(OUR_MAC)
    }
    fn eth_link(&mut self) -> bool {
        self.eth_link
    }
    fn eth_rx(&mut self, out: &mut [u8]) -> Option<usize> {
        let f = self.eth_in.pop_front()?;
        out[..f.len()].copy_from_slice(&f);
        Some(f.len())
    }
    fn eth_tx(&mut self, frame: &[u8]) -> bool {
        assert!(self.eth_started, "frame sent before Ethernet started");
        if is_wg(frame, 1) {
            self.acts.push(Act::WgInitiation);
        }
        self.eth_out.push(frame.to_vec());
        self.eth_sent.push(frame.to_vec());
        true
    }
    fn eth_rx_dropped(&mut self) -> u32 {
        0
    }
    fn eth_rx_missed(&mut self) -> u32 {
        0
    }
    fn cache_count(&mut self, _which: u32) -> u64 {
        0
    }
    fn eth_rx_pending(&mut self) -> usize {
        self.eth_in.len()
    }
    fn usb_pending(&mut self) -> usize {
        self.usb_q.len()
    }
    fn worker_start(&mut self, msg_max: usize, depth: usize) -> bool {
        let w = &mut self.worker;
        assert!(!w.started, "worker started twice");
        w.started = w.present;
        w.msg_max = msg_max;
        w.depth = depth;
        w.started
    }
    fn worker_send(&mut self, fill: impl FnOnce(&mut [u8]) -> Option<usize>) -> bool {
        let now = self.now_us;
        let w = &mut self.worker;
        if !w.started || (w.silent && w.held.len() >= w.depth) || w.queue.len() >= 2 * w.depth {
            return false;
        }
        let mut msg = vec![0u8; w.msg_max];
        let Some(n) = fill(&mut msg).filter(|n| (1..=w.msg_max).contains(n)) else {
            return false;
        };
        msg.truncate(n);
        w.jobs += 1;
        w.seen.push(msg.clone());
        if w.silent {
            w.held.push_back(msg);
        } else {
            w.answer(now, &msg);
        }
        true
    }
    fn worker_recv<R>(
        &mut self,
        wait_ms: u32,
        head: usize,
        take: impl FnOnce(&mut Self, &mut [u8], usize) -> R,
    ) -> Option<R> {
        let w = &mut self.worker;
        assert!(!w.lent, "a result asked for while another is on loan");
        if !w.silent {
            while let Some(j) = w.held.pop_front() {
                w.answer(self.now_us, &j);
            }
        }
        let m = match w.inject.pop_front() {
            Some(m) => m,
            None => {
                let end = self.now_us + u64::from(wait_ms) * 1000;
                match w.queue.front() {
                    Some(&(at, _)) if at <= end => {
                        self.now_us = self.now_us.max(at);
                        w.answers += 1;
                        w.queue.pop_front().unwrap().1
                    }
                    _ => {
                        self.now_us = end;
                        return None;
                    }
                }
            }
        };
        if m.is_empty() {
            return None;
        }
        // As on the board: the message lies `head` bytes into a slot the caller may write all over.
        let mut slot = vec![0u8; head + w.msg_max];
        slot[head..head + m.len()].copy_from_slice(&m);
        w.lent = true;
        let r = take(self, &mut slot, m.len());
        self.worker.lent = false;
        Some(r)
    }
    fn worker_stack_free(&mut self) -> u32 {
        if self.worker.started { 4000 } else { 0 }
    }
    fn worker_vector(&mut self) -> u32 {
        self.worker_vector
    }
    fn usb_start(&mut self) -> bool {
        self.acts.push(Act::UsbStart);
        self.usb_started = true;
        true
    }
    fn usb_next_event(&mut self, data: &mut [u8]) -> Option<UsbEv> {
        let (ev, d) = self.usb_q.pop_front()?;
        data[..d.len()].copy_from_slice(&d);
        Some(ev)
    }
    fn usb_port_status(&mut self) -> PortStatus {
        PortStatus {
            connected: u8::from(self.phone.present),
            enabled: u8::from(self.phone.present),
            lines: 0,
        }
    }
}

/// A UDP frame from our tunnel port to the endpoint carrying WireGuard message `ty`.
pub fn is_wg(f: &[u8], ty: u8) -> bool {
    f.len() > 42
        && f[12..14] == [8, 0]
        && f[23] == 17
        && f[30..34] == EP
        && f[36..38] == EP_PORT.to_be_bytes()
        && f[42] == ty
}

/// The routers' end: ARP for the endpoint address and the tunnel.
pub struct Router {
    pub r: Responder,
    /// The session before the last handshake, which still receives, as a real peer's does.
    pub prev: Option<Responder>,
    /// Handshake responses are kept in `held` instead of being sent.
    pub hold: bool,
    pub held: Vec<Vec<u8>>,
    pub up: bool,
    pub handshakes: usize,
    /// Inner packets decrypted from the gateway, keepalives left out.
    pub got: Vec<Vec<u8>>,
    pub datagrams: usize,
    pub eph: u8,
}

impl Router {
    pub fn new() -> Router {
        Router {
            r: Responder::new(ROUTER_KEY, pubkey(&OUR_KEY)),
            prev: None,
            hold: false,
            held: Vec::new(),
            up: false,
            handshakes: 0,
            got: Vec::new(),
            datagrams: 0,
            eph: 1,
        }
    }

    /// A datagram from the endpoint to our tunnel port.
    pub fn frame(payload: &[u8]) -> Vec<u8> {
        let ip = ip_packet(EP, US, 17, &udp(EP_PORT, WG_PORT, payload));
        eth(peer_mac(EP), OUR_MAC, 0x0800, &ip)
    }

    /// Encrypts `inner` into the tunnel and returns the frame to deliver.
    pub fn send(&mut self, inner: &[u8]) -> Vec<u8> {
        let d = self.r.seal_data(inner);
        Router::frame(&d)
    }

    fn handle(&mut self, f: &[u8]) -> Vec<Vec<u8>> {
        if f.len() >= 42 && f[12..14] == [8, 6] && f[21] == 1 && f[38..42] == EP {
            let mut a = vec![0, 1, 8, 0, 6, 4, 0, 2];
            a.extend_from_slice(&peer_mac(EP));
            a.extend_from_slice(&EP);
            a.extend_from_slice(&f[22..28]);
            a.extend_from_slice(&f[28..32]);
            return vec![eth(peer_mac(EP), OUR_MAC, 0x0806, &a)];
        }
        if !(is_wg(f, 1) || is_wg(f, 4)) {
            return vec![];
        }
        self.datagrams += 1;
        let total = usize::from(u16::from_be_bytes([f[16], f[17]]));
        let payload = &f[42..14 + total];
        if payload[0] == 1 {
            if self.r.consume_initiation(payload).is_ok() {
                self.eph = self.eph.wrapping_add(1);
                if self.handshakes > 0 {
                    self.prev = Some(self.r.clone());
                }
                let resp = self.r.respond([self.eph; 32], 0x1000 + u32::from(self.eph));
                self.handshakes += 1;
                if self.hold {
                    self.held.push(Router::frame(&resp));
                    return vec![];
                }
                return vec![Router::frame(&resp)];
            }
            return vec![];
        }
        let opened = self
            .r
            .open_data(payload)
            .or_else(|| self.prev.as_ref()?.open_data(payload));
        if let Some((_, plain)) = opened {
            self.up = true;
            if !plain.is_empty() {
                let len = usize::from(u16::from_be_bytes([plain[2], plain[3]]));
                self.got.push(plain[..len].to_vec());
            }
        }
        vec![]
    }
}

/// The gateway on its board, with the hub around it.
pub struct Rig {
    pub b: Board,
    pub gw: Option<Gateway<'static>>,
    pub off: Option<Offline<'static>>,
    pub router: Router,
    pub peers: Vec<Peer>,
}

pub fn now_ms(b: &Board) -> u64 {
    b.now_us / 1000
}

impl Rig {
    pub fn boot(mut b: Board) -> Rig {
        let mem: &'static mut Mem<'static> = Box::leak(Box::new(Mem::new()));
        let (gw, off) = match boot(&mut b, mem) {
            Mode::Running(g) => (Some(g), None),
            Mode::Offline(o) => (None, Some(o)),
        };
        let now = now_ms(&b);
        Rig {
            b,
            gw,
            off,
            router: Router::new(),
            peers: vec![Peer::new(MET, now), Peer::new(ADM, now)],
        }
    }

    pub fn gw(&mut self) -> &mut Gateway<'static> {
        self.gw.as_mut().expect("the gateway runs")
    }

    /// One loop iteration and everything the hub moves as a result.
    pub fn step(&mut self) {
        match (self.gw.as_mut(), self.off.as_mut()) {
            (Some(g), _) => g.iteration(&mut self.b),
            (_, Some(o)) => o.iteration(&mut self.b),
            _ => unreachable!(),
        }
        let now = now_ms(&self.b);
        for _ in 0..8 {
            let out = std::mem::take(&mut self.b.eth_out);
            let mut moved = !out.is_empty();
            for f in out {
                let dst: [u8; 6] = f[..6].try_into().unwrap();
                if dst == peer_mac(EP) || dst == [0xff; 6] {
                    let r = self.router.handle(&f);
                    self.b.eth_in.extend(r);
                }
                for p in &mut self.peers {
                    if dst == peer_mac(p.ip) || dst == [0xff; 6] {
                        p.dev.rx.push_back(f.clone());
                    }
                }
            }
            for p in &mut self.peers {
                p.poll(now);
                for f in p.dev.tx.drain(..) {
                    moved = true;
                    self.b.eth_in.push_back(f);
                }
            }
            if !moved {
                break;
            }
        }
    }

    pub fn run_ms(&mut self, ms: u64) {
        let end = now_ms(&self.b) + ms;
        while now_ms(&self.b) < end {
            self.step();
        }
    }

    pub fn until(&mut self, max_ms: u64, f: impl Fn(&Rig) -> bool) -> bool {
        let end = now_ms(&self.b) + max_ms;
        while now_ms(&self.b) < end {
            if f(self) {
                return true;
            }
            self.step();
        }
        f(self)
    }

    pub fn type_line(&mut self, s: &str) {
        self.b.console_in.extend(s.bytes());
        self.b.console_in.push_back(b'\n');
        self.step();
    }

    /// Connects from peer `p` (0 metrics, 1 admin), sends `req`, reads until the gateway closes.
    pub fn exchange(&mut self, p: usize, req: &[u8], max_ms: u64) -> Reply {
        static PORT: AtomicU16 = AtomicU16::new(40000);
        let h: SocketHandle = self.peers[p].tcp();
        self.peers[p].connect(h, PORT.fetch_add(1, Ordering::Relaxed));
        let mut sent = 0;
        let mut data = Vec::new();
        let end = now_ms(&self.b) + max_ms;
        loop {
            self.step();
            let s = self.peers[p].tcp_sock(h);
            if sent < req.len() && s.can_send() {
                sent += s.send_slice(&req[sent..]).unwrap();
            }
            while s.can_recv() {
                s.recv(|b| {
                    data.extend_from_slice(b);
                    (b.len(), ())
                })
                .unwrap();
            }
            let st = s.state();
            let closed = matches!(
                st,
                tcp::State::CloseWait
                    | tcp::State::LastAck
                    | tcp::State::Closing
                    | tcp::State::TimeWait
            );
            let reset = st == tcp::State::Closed;
            if closed || reset || now_ms(&self.b) >= end {
                if closed {
                    s.close();
                }
                let at = now_ms(&self.b);
                for _ in 0..50 {
                    self.step();
                }
                return Reply {
                    data,
                    closed,
                    reset,
                    at,
                };
            }
        }
    }

    pub fn get(&mut self, p: usize, path: &str) -> Reply {
        let req = format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n");
        self.exchange(p, req.as_bytes(), 30_000)
    }

    pub fn post_update(&mut self, body: &[u8]) -> Reply {
        let mut req = format!(
            "POST /update HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        req.extend_from_slice(body);
        self.exchange(1, &req, 120_000)
    }

    /// Phone link up, lease taken, tunnel up.
    pub fn bring_up(&mut self) {
        assert!(
            self.until(20_000, |r| r.router.up && r.b.phone.net.leases > 0),
            "not up: lease {}, router {}/{}, log {:#?}",
            self.b.phone.net.leases,
            self.router.handshakes,
            self.router.datagrams,
            self.b.log
        );
    }
}
