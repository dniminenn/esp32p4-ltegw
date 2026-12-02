//! An in-memory Ethernet segment: the stack, a recording host, and smoltcp peers playing the other hosts.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU16, Ordering};

use ltegw_ip::{Config, Host, Page, Stack, Storage, UpdateError};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};

pub const US: [u8; 4] = [198, 18, 0, 2];
pub const GW: [u8; 4] = [198, 18, 0, 1];
pub const MET: [u8; 4] = [198, 18, 0, 10];
pub const ADM: [u8; 4] = [198, 18, 0, 11];
pub const EP: [u8; 4] = [198, 18, 0, 12];
pub const BAD: [u8; 4] = [198, 18, 0, 13];
pub const NTP: [u8; 4] = [198, 18, 0, 14];
pub const OUR_MAC: [u8; 6] = [0x02, 0x4c, 0x54, 0x45, 0x00, 0x02];
pub const EP_PORT: u16 = 51820;
pub const WG_PORT: u16 = 51844;

pub fn config(vlan: Option<u16>) -> Config {
    Config {
        mac: OUR_MAC,
        ip: US,
        prefix: 24,
        gateway: GW,
        vlan,
        wg_endpoint: (EP, EP_PORT),
        wg_port: WG_PORT,
        metrics_ip: MET,
        admin_ip: ADM,
        ntp_ip: Some(NTP),
        update_max: 4 << 20,
    }
}

pub fn peer_mac(ip: [u8; 4]) -> [u8; 6] {
    [0x02, 0, 0, 0, 0, ip[3]]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Begin(u32),
    Abort,
    Finish,
    Served,
    Restart,
}

pub struct TestHost {
    pub out: VecDeque<Vec<u8>>,
    pub all_out: Vec<Vec<u8>>,
    pub keep_all: bool,
    pub udp: Vec<Vec<u8>>,
    pub ntp: Vec<Vec<u8>>,
    pub metrics: Vec<u8>,
    pub log: Vec<u8>,
    pub version: Vec<u8>,
    pub begin_ok: bool,
    pub write_fail_after: Option<usize>,
    pub finish: Result<(), UpdateError>,
    pub sink: Vec<u8>,
    pub events: Vec<(u64, Event)>,
    pub now: u64,
    pub echo_udp: bool,
    pub tx_ok: bool,
}

impl TestHost {
    pub fn new() -> Self {
        TestHost {
            out: VecDeque::new(),
            all_out: Vec::new(),
            keep_all: false,
            udp: Vec::new(),
            ntp: Vec::new(),
            metrics: pattern(b"lte_gw_up 1\n", 7000),
            log: pattern(b"log line\n", 16384),
            version: b"version 7 slot ota_1 state on trial".to_vec(),
            begin_ok: true,
            write_fail_after: None,
            finish: Ok(()),
            sink: Vec::new(),
            events: Vec::new(),
            now: 0,
            echo_udp: false,
            tx_ok: true,
        }
    }

    pub fn count(&self, e: &Event) -> usize {
        self.events.iter().filter(|(_, x)| x == e).count()
    }

    pub fn when(&self, e: &Event) -> Option<u64> {
        self.events.iter().find(|(_, x)| x == e).map(|(t, _)| *t)
    }
}

pub fn pattern(seed: &[u8], len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(len);
    let mut i = 0u32;
    while v.len() < len {
        v.extend_from_slice(seed);
        v.extend_from_slice(format!("{i:08}\n").as_bytes());
        i += 1;
    }
    v.truncate(len);
    v
}

impl Host for TestHost {
    fn tx_frame(&mut self, frame: &[u8]) -> bool {
        self.out.push_back(frame.to_vec());
        if self.keep_all {
            self.all_out.push(frame.to_vec());
        }
        self.tx_ok
    }
    fn udp_in(&mut self, payload: &[u8]) {
        self.udp.push(payload.to_vec());
    }
    fn ntp_in(&mut self, payload: &[u8]) {
        self.ntp.push(payload.to_vec());
    }
    fn render(&mut self, what: Page, out: &mut [u8]) -> usize {
        let src = match what {
            Page::Metrics => &self.metrics,
            Page::Log => &self.log,
            Page::Version => &self.version,
        };
        let n = src.len().min(out.len());
        out[..n].copy_from_slice(&src[..n]);
        n
    }
    fn update_begin(&mut self, len: u32) -> bool {
        self.events.push((self.now, Event::Begin(len)));
        self.sink.clear();
        self.begin_ok
    }
    fn update_write(&mut self, chunk: &[u8]) -> bool {
        self.sink.extend_from_slice(chunk);
        self.write_fail_after.is_none_or(|n| self.sink.len() <= n)
    }
    fn update_finish(&mut self) -> Result<(), UpdateError> {
        self.events.push((self.now, Event::Finish));
        self.finish
    }
    fn update_abort(&mut self) {
        self.events.push((self.now, Event::Abort));
    }
    fn reader_served(&mut self) {
        self.events.push((self.now, Event::Served));
    }
    fn restart_requested(&mut self) {
        self.events.push((self.now, Event::Restart));
    }
}

#[derive(Default)]
pub struct QDev {
    pub rx: VecDeque<Vec<u8>>,
    pub tx: VecDeque<Vec<u8>>,
}

pub struct QRx(Vec<u8>);
pub struct QTx<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::RxToken for QRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for QTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}

impl phy::Device for QDev {
    type RxToken<'a> = QRx;
    type TxToken<'a> = QTx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(QRx, QTx<'_>)> {
        let f = self.rx.pop_front()?;
        Some((QRx(f), QTx(&mut self.tx)))
    }
    fn transmit(&mut self, _: Instant) -> Option<QTx<'_>> {
        Some(QTx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ethernet;
        c.max_transmission_unit = 1514;
        c
    }
}

/// Another host on the segment, run by smoltcp.
pub struct Peer {
    pub ip: [u8; 4],
    pub iface: Interface,
    pub sockets: SocketSet<'static>,
    pub dev: QDev,
}

impl Peer {
    pub fn new(ip: [u8; 4], now: u64) -> Peer {
        let mut dev = QDev::default();
        let mut c = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(peer_mac(ip))));
        c.random_seed = u64::from(ip[3]) * 7919;
        let mut iface = Interface::new(c, &mut dev, Instant::from_millis(now as i64));
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::from(ip)), 24))
                .unwrap();
        });
        Peer {
            ip,
            iface,
            sockets: SocketSet::new(vec![]),
            dev,
        }
    }

    pub fn tcp(&mut self) -> SocketHandle {
        let s = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 65536]),
            tcp::SocketBuffer::new(vec![0; 131072]),
        );
        self.sockets.add(s)
    }

    pub fn udp(&mut self, port: u16) -> SocketHandle {
        let mut s = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 65536]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 65536]),
        );
        s.bind(port).unwrap();
        self.sockets.add(s)
    }

    pub fn connect(&mut self, h: SocketHandle, port: u16) {
        let cx = self.iface.context();
        self.sockets
            .get_mut::<tcp::Socket>(h)
            .connect(cx, IpEndpoint::new(IpAddress::Ipv4(US.into()), 9105), port)
            .unwrap();
    }

    pub fn tcp_sock(&mut self, h: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(h)
    }

    pub fn udp_sock(&mut self, h: SocketHandle) -> &mut udp::Socket<'static> {
        self.sockets.get_mut::<udp::Socket>(h)
    }

    pub fn poll(&mut self, now: u64) {
        self.iface.poll(
            Instant::from_millis(now as i64),
            &mut self.dev,
            &mut self.sockets,
        );
    }
}

/// The stack and its peers on one hub, with a fake clock.
pub struct Net {
    pub stack: Stack<'static>,
    pub host: TestHost,
    pub peers: Vec<Peer>,
    pub now: u64,
    pub vlan: Option<u16>,
    /// Frames the peers sent to the stack, for the robustness corpus.
    pub record: Option<Vec<Vec<u8>>>,
}

pub fn tag(frame: &[u8], vid: u16) -> Vec<u8> {
    let mut t = frame[..12].to_vec();
    t.extend_from_slice(&[0x81, 0x00]);
    t.extend_from_slice(&vid.to_be_bytes());
    t.extend_from_slice(&frame[12..]);
    t
}

impl Net {
    pub fn new(cfg: Config) -> Net {
        let storage: &'static mut Storage<'static> = Box::leak(Box::new(Storage::new()));
        let stack = Stack::new(cfg, 0x1234_5678_9abc_def0, storage).unwrap();
        Net {
            stack,
            host: TestHost::new(),
            peers: Vec::new(),
            now: 1000,
            vlan: cfg.vlan,
            record: None,
        }
    }

    pub fn add_peer(&mut self, ip: [u8; 4]) -> usize {
        self.peers.push(Peer::new(ip, self.now));
        self.peers.len() - 1
    }

    /// Feeds a frame as if a peer had sent it; the VLAN tag is added in VLAN mode.
    pub fn inject(&mut self, frame: &[u8]) {
        let mut f = match self.vlan {
            Some(v) => tag(frame, v),
            None => frame.to_vec(),
        };
        if let Some(r) = self.record.as_mut() {
            r.push(f.clone());
        }
        self.host.now = self.now;
        self.stack.input(self.now, &mut f, &mut self.host);
    }

    /// Feeds a frame exactly as given.
    pub fn inject_raw(&mut self, frame: &mut [u8]) {
        self.host.now = self.now;
        self.stack.input(self.now, frame, &mut self.host);
    }

    /// Frames the stack sent, untagged; asserts the tag in VLAN mode.
    pub fn take_out(&mut self) -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        while let Some(f) = self.host.out.pop_front() {
            match self.vlan {
                Some(vid) => {
                    assert_eq!(&f[12..14], &[0x81, 0x00], "untagged frame out in VLAN mode");
                    assert_eq!(u16::from_be_bytes([f[14], f[15]]) & 0xfff, vid);
                    let mut u = f[..12].to_vec();
                    u.extend_from_slice(&f[16..]);
                    v.push(u);
                }
                None => {
                    assert_ne!(&f[12..14], &[0x81, 0x00]);
                    v.push(f);
                }
            }
        }
        v
    }

    /// Moves frames until nothing is in flight. Returns whether anything moved.
    pub fn settle(&mut self) -> bool {
        let mut moved = false;
        for _ in 0..10_000 {
            let mut any = false;
            self.host.now = self.now;
            self.stack.poll(self.now, &mut self.host);
            for f in self.take_out() {
                any = true;
                for p in self.peers.iter_mut() {
                    p.dev.rx.push_back(f.clone());
                }
            }
            for i in 0..self.peers.len() {
                self.peers[i].poll(self.now);
                let sent: Vec<_> = self.peers[i].dev.tx.drain(..).collect();
                for f in sent {
                    any = true;
                    // The hub repeats a peer's frame to the other peers too, as a switch floods ARP.
                    for (j, p) in self.peers.iter_mut().enumerate() {
                        if j != i {
                            p.dev.rx.push_back(f.clone());
                        }
                    }
                    self.inject(&f);
                }
            }
            if !any {
                return moved;
            }
            moved = true;
        }
        panic!("the segment never went quiet");
    }

    pub fn advance(&mut self, ms: u64) {
        let end = self.now + ms;
        while self.now < end {
            self.now += 1;
            self.settle();
        }
    }

    /// Advances until `f` holds, at most `max_ms`. Returns the time it took.
    pub fn until(&mut self, max_ms: u64, mut f: impl FnMut(&mut Net) -> bool) -> Option<u64> {
        let start = self.now;
        loop {
            self.settle();
            if f(self) {
                return Some(self.now - start);
            }
            if self.now - start >= max_ms {
                return None;
            }
            self.now += 1;
        }
    }
}

pub struct Reply {
    pub data: Vec<u8>,
    /// The server closed with FIN after the reply.
    pub closed: bool,
    /// The connection was reset or never got going.
    pub reset: bool,
    pub at: u64,
}

impl Reply {
    pub fn status(&self) -> &str {
        let end = self
            .data
            .iter()
            .position(|&b| b == b'\r')
            .unwrap_or(self.data.len());
        std::str::from_utf8(&self.data[..end]).unwrap_or("?")
    }
    pub fn body(&self) -> &[u8] {
        let at = self
            .data
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map_or(self.data.len(), |p| p + 4);
        &self.data[at..]
    }
}

/// Connects from peer `p`, sends `req` (fed as the window allows), reads until the server closes or `max_ms`.
pub fn exchange(net: &mut Net, p: usize, req: &[u8], max_ms: u64) -> (SocketHandle, Reply) {
    static PORT: AtomicU16 = AtomicU16::new(40000);
    let h = net.peers[p].tcp();
    let port = PORT.fetch_add(1, Ordering::Relaxed);
    net.peers[p].connect(h, port);
    let mut sent = 0;
    let mut data = Vec::new();
    let start = net.now;
    loop {
        net.settle();
        let s = net.peers[p].tcp_sock(h);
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
        if closed || reset || net.now - start >= max_ms {
            if closed {
                s.close();
            }
            let at = net.now;
            net.settle();
            return (
                h,
                Reply {
                    data,
                    closed,
                    reset,
                    at,
                },
            );
        }
        net.now += 1;
    }
}

pub fn get(net: &mut Net, p: usize, path: &str) -> Reply {
    let req = format!("GET {path} HTTP/1.1\r\nHost: x\r\nUser-Agent: test\r\n\r\n");
    exchange(net, p, req.as_bytes(), 60_000).1
}

pub fn post(net: &mut Net, p: usize, body: &[u8]) -> Reply {
    let mut req = format!(
        "POST /update HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    exchange(net, p, &req, 120_000).1
}

pub fn text_reply(status: &str, text: &str) -> Vec<u8> {
    format!("HTTP/1.0 {status}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{text}\n")
        .into_bytes()
}

pub const PAGE_HDR: &[u8] =
    b"HTTP/1.0 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nConnection: close\r\n\r\n";

// Frame builders with correct checksums, for packets the peers' sockets would not send.

pub fn csum(data: &[u8], init: u32) -> u16 {
    let mut s = init;
    for c in data.chunks(2) {
        s += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn pseudo(src: [u8; 4], dst: [u8; 4], proto: u8, len: usize) -> u32 {
    let mut s = 0u32;
    for c in src.chunks(2).chain(dst.chunks(2)) {
        s += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    s + u32::from(proto) + len as u32
}

pub fn eth(src_mac: [u8; 6], dst_mac: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = dst_mac.to_vec();
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// An IPv4 frame from `src` to `dst` with the given L4 bytes; the L4 checksum is filled in for TCP, UDP, ICMP.
pub fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, frag: u16, l4: &[u8]) -> Vec<u8> {
    let mut l4 = l4.to_vec();
    let at = match proto {
        6 => Some(16),
        17 => Some(6),
        1 => Some(2),
        _ => None,
    };
    if let Some(at) = at.filter(|&a| l4.len() >= a + 2) {
        l4[at] = 0;
        l4[at + 1] = 0;
        let c = if proto == 1 {
            csum(&l4, 0)
        } else {
            csum(&l4, pseudo(src, dst, proto, l4.len()))
        };
        l4[at..at + 2].copy_from_slice(&c.to_be_bytes());
    }
    let mut h = vec![0x45, 0];
    h.extend_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
    h.extend_from_slice(&[0x12, 0x34]);
    h.extend_from_slice(&frag.to_be_bytes());
    h.extend_from_slice(&[64, proto, 0, 0]);
    h.extend_from_slice(&src);
    h.extend_from_slice(&dst);
    let c = csum(&h, 0);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h.extend_from_slice(&l4);
    eth(peer_mac(src), OUR_MAC, 0x0800, &h)
}

pub fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = sport.to_be_bytes().to_vec();
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    u
}

pub fn tcp_seg(sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut t = sport.to_be_bytes().to_vec();
    t.extend_from_slice(&dport.to_be_bytes());
    t.extend_from_slice(&seq.to_be_bytes());
    t.extend_from_slice(&ack.to_be_bytes());
    t.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    t.extend_from_slice(payload);
    t
}

pub fn echo(id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut i = vec![8, 0, 0, 0];
    i.extend_from_slice(&id.to_be_bytes());
    i.extend_from_slice(&seq.to_be_bytes());
    i.extend_from_slice(data);
    i
}

pub fn arp_request(src: [u8; 4], target: [u8; 4]) -> Vec<u8> {
    let mut a = vec![0, 1, 8, 0, 6, 4, 0, 1];
    a.extend_from_slice(&peer_mac(src));
    a.extend_from_slice(&src);
    a.extend_from_slice(&[0; 6]);
    a.extend_from_slice(&target);
    eth(peer_mac(src), [0xff; 6], 0x0806, &a)
}

/// Fixes the IPv4 header checksum and, when the lengths allow, the TCP/UDP/ICMP checksum of an untagged frame.
pub fn fix_checksums(f: &mut [u8]) {
    if f.len() < 34 || f[12..14] != [8, 0] {
        return;
    }
    let ihl = usize::from(f[14] & 15) * 4;
    if ihl < 20 || f.len() < 14 + ihl {
        return;
    }
    f[24] = 0;
    f[25] = 0;
    let c = csum(&f[14..14 + ihl], 0);
    f[24..26].copy_from_slice(&c.to_be_bytes());
    let total = usize::from(u16::from_be_bytes([f[16], f[17]]));
    if total < ihl || 14 + total > f.len() {
        return;
    }
    let proto = f[23];
    let src: [u8; 4] = f[26..30].try_into().unwrap();
    let dst: [u8; 4] = f[30..34].try_into().unwrap();
    let l4 = &mut f[14 + ihl..14 + total];
    let at = match proto {
        6 => 16,
        17 => 6,
        1 => 2,
        _ => return,
    };
    if l4.len() < at + 2 {
        return;
    }
    l4[at] = 0;
    l4[at + 1] = 0;
    let c = if proto == 1 {
        csum(l4, 0)
    } else {
        csum(l4, pseudo(src, dst, proto, l4.len()))
    };
    l4[at..at + 2].copy_from_slice(&c.to_be_bytes());
}

/// Parsed view of a frame the stack sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    Arp {
        op: u16,
        target: [u8; 4],
    },
    Icmp {
        ty: u8,
        dst: [u8; 4],
    },
    Udp {
        sport: u16,
        dst: [u8; 4],
        dport: u16,
        len: usize,
    },
    Tcp {
        sport: u16,
        dst: [u8; 4],
        flags: u8,
    },
    Other,
}

pub fn parse_out(f: &[u8]) -> Out {
    match (f.get(12), f.get(13)) {
        (Some(8), Some(6)) => Out::Arp {
            op: u16::from_be_bytes([f[20], f[21]]),
            target: f[38..42].try_into().unwrap(),
        },
        (Some(8), Some(0)) => {
            let ihl = usize::from(f[14] & 15) * 4;
            let dst: [u8; 4] = f[30..34].try_into().unwrap();
            let l4 = &f[14 + ihl..];
            match f[23] {
                1 => Out::Icmp { ty: l4[0], dst },
                17 => Out::Udp {
                    sport: u16::from_be_bytes([l4[0], l4[1]]),
                    dst,
                    dport: u16::from_be_bytes([l4[2], l4[3]]),
                    len: usize::from(u16::from_be_bytes([l4[4], l4[5]])) - 8,
                },
                6 => Out::Tcp {
                    sport: u16::from_be_bytes([l4[0], l4[1]]),
                    dst,
                    flags: l4[13],
                },
                _ => Out::Other,
            }
        }
        _ => Out::Other,
    }
}
