use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet, SocketStorage};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address,
};

use crate::device::{Dev, NullDev, TX_BUF};
use crate::filter::{Class, ETH_HDR, Untag, VLAN_HDR, be16, classify, untag};
use crate::http::{HEAD_MAX, Http, RESP_LEN};
use crate::{Config, ConfigError, Host, MAX_UDP_PAYLOAD, NTP_LOCAL_PORT, Stats, inc};

const TCP_RX: usize = 4096;
const TCP_TX: usize = 4096;
const WG_RX_PKTS: usize = 2;
const WG_TX_PKTS: usize = 8;
const WG_RX: usize = 2 * MAX_UDP_PAYLOAD;
const WG_TX: usize = 4 * MAX_UDP_PAYLOAD;
const NTP_PKTS: usize = 2;
const NTP_BUF: usize = 256;
const ECHO_BURST: u32 = 20;
const ECHO_MS: u64 = 50;
const MAX_DELAY_MS: u64 = 1000;
/// How long after a datagram from the tunnel endpoint its hardware address is still used for datagrams to it. Past
/// that the IP stack sends them and finds the address out again, so a router that took the endpoint's address over
/// is found even if it never speaks first.
const PEER_FRESH_MS: u64 = 3000;

/// Socket buffers and the HTTP buffers. smoltcp without `alloc` only borrows its buffers, so they live here rather
/// than inside [`Stack`]; put one in static memory and lend it to [`Stack::new`] for good.
pub struct Storage<'a> {
    sockets: [SocketStorage<'a>; 3],
    tcp_rx: [u8; TCP_RX],
    tcp_tx: [u8; TCP_TX],
    wg_rx_meta: [udp::PacketMetadata; WG_RX_PKTS],
    wg_rx: [u8; WG_RX],
    wg_tx_meta: [udp::PacketMetadata; WG_TX_PKTS],
    wg_tx: [u8; WG_TX],
    ntp_rx_meta: [udp::PacketMetadata; NTP_PKTS],
    ntp_rx: [u8; NTP_BUF],
    ntp_tx_meta: [udp::PacketMetadata; NTP_PKTS],
    ntp_tx: [u8; NTP_BUF],
    head: [u8; HEAD_MAX],
    resp: [u8; RESP_LEN],
}

impl Storage<'_> {
    pub const fn new() -> Self {
        Storage {
            sockets: [SocketStorage::EMPTY; 3],
            tcp_rx: [0; TCP_RX],
            tcp_tx: [0; TCP_TX],
            wg_rx_meta: [udp::PacketMetadata::EMPTY; WG_RX_PKTS],
            wg_rx: [0; WG_RX],
            wg_tx_meta: [udp::PacketMetadata::EMPTY; WG_TX_PKTS],
            wg_tx: [0; WG_TX],
            ntp_rx_meta: [udp::PacketMetadata::EMPTY; NTP_PKTS],
            ntp_rx: [0; NTP_BUF],
            ntp_tx_meta: [udp::PacketMetadata::EMPTY; NTP_PKTS],
            ntp_tx: [0; NTP_BUF],
            head: [0; HEAD_MAX],
            resp: [0; RESP_LEN],
        }
    }
}

impl Default for Storage<'_> {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Stack<'a> {
    cfg: Config,
    iface: Interface,
    sockets: SocketSet<'a>,
    tcp: SocketHandle,
    wg: SocketHandle,
    ntp: SocketHandle,
    http: Http<'a>,
    tx: [u8; TX_BUF],
    stats: Stats,
    now: u64,
    echo_tokens: u32,
    echo_at: u64,
    /// The hardware address the last datagram from the tunnel endpoint came from, and when.
    peer: Option<([u8; 6], u64)>,
    /// The last frame taken by `input` went to the IP stack.
    ran: bool,
}

/// The payload of a tunnel datagram that `classify` passed, when the frame needs nothing else from the IP stack:
/// it is addressed to our hardware address, its IPv4 header has no options and sums right, and the UDP length
/// fits. These are the checks the stack would make on it, no fewer.
fn direct<'f>(f: &'f [u8], c: &Config) -> Option<&'f [u8]> {
    let (eth, ip) = f.split_at_checked(ETH_HDR)?;
    if eth.get(..6)? != c.mac {
        return None;
    }
    let h = ip.first_chunk::<20>()?;
    if h[0] != 0x45 || header_sum(h) != 0xffff {
        return None;
    }
    let udp = ip.get(20..usize::from(u16::from_be_bytes([h[2], h[3]])))?;
    let len = usize::from(be16(udp, 4)?);
    udp.get(8..len)
}

/// The ones' complement sum of an IPv4 header's ten words: 0xffff when its checksum field is right, and the
/// complement of what belongs in the field when that is zero.
fn header_sum(h: &[u8; 20]) -> u16 {
    let mut s = 0u32;
    for w in h.as_chunks::<2>().0 {
        s += u32::from(u16::from_be_bytes(*w));
    }
    s = (s & 0xffff) + (s >> 16);
    ((s & 0xffff) + (s >> 16)) as u16
}

fn check(c: &Config) -> Result<(), ConfigError> {
    let unicast = |a: [u8; 4]| a[0] != 0 && a[0] < 224;
    if c.mac[0] & 1 != 0 || c.mac == [0; 6] {
        return Err(ConfigError::Mac);
    }
    if !unicast(c.ip) || !unicast(c.wg_endpoint.0) || c.ntp_ip.is_some_and(|n| !unicast(n)) {
        return Err(ConfigError::Address);
    }
    if c.prefix > 32 {
        return Err(ConfigError::Prefix);
    }
    if c.vlan.is_some_and(|v| v == 0 || v > 4094) {
        return Err(ConfigError::Vlan);
    }
    if c.wg_port == 0 || c.wg_endpoint.1 == 0 || (c.ntp_ip.is_some() && c.wg_port == NTP_LOCAL_PORT)
    {
        return Err(ConfigError::Port);
    }
    Ok(())
}

fn instant(ms: u64) -> Instant {
    Instant::from_millis(i64::try_from(ms).unwrap_or(i64::MAX))
}

impl<'a> Stack<'a> {
    /// `seed` feeds TCP initial sequence numbers; give a different one on every boot.
    pub fn new(cfg: Config, seed: u64, storage: &'a mut Storage<'a>) -> Result<Self, ConfigError> {
        check(&cfg)?;
        let Storage {
            sockets,
            tcp_rx,
            tcp_tx,
            wg_rx_meta,
            wg_rx,
            wg_tx_meta,
            wg_tx,
            ntp_rx_meta,
            ntp_rx,
            ntp_tx_meta,
            ntp_tx,
            head,
            resp,
        } = storage;
        let ip = Ipv4Address::from(cfg.ip);

        let mut ic = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(cfg.mac)));
        ic.random_seed = seed;
        let mut iface = Interface::new(ic, &mut NullDev, Instant::ZERO);
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(ip), cfg.prefix));
        });
        if cfg.gateway != [0; 4] {
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address::from(cfg.gateway));
        }

        let mut set = SocketSet::new(sockets.as_mut_slice());
        let t = tcp::Socket::new(
            tcp::SocketBuffer::new(tcp_rx.as_mut_slice()),
            tcp::SocketBuffer::new(tcp_tx.as_mut_slice()),
        );
        let mut w = udp::Socket::new(
            udp::PacketBuffer::new(wg_rx_meta.as_mut_slice(), wg_rx.as_mut_slice()),
            udp::PacketBuffer::new(wg_tx_meta.as_mut_slice(), wg_tx.as_mut_slice()),
        );
        let mut n = udp::Socket::new(
            udp::PacketBuffer::new(ntp_rx_meta.as_mut_slice(), ntp_rx.as_mut_slice()),
            udp::PacketBuffer::new(ntp_tx_meta.as_mut_slice(), ntp_tx.as_mut_slice()),
        );
        let bind = |port| IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(ip)),
            port,
        };
        w.bind(bind(cfg.wg_port)).map_err(|_| ConfigError::Port)?;
        if cfg.ntp_ip.is_some() {
            n.bind(bind(NTP_LOCAL_PORT))
                .map_err(|_| ConfigError::Port)?;
        }
        let tcp = set.add(t);
        let wg = set.add(w);
        let ntp = set.add(n);

        let http = Http::new(head, resp);
        http.start(set.get_mut::<tcp::Socket>(tcp), &cfg);
        Ok(Stack {
            cfg,
            iface,
            sockets: set,
            tcp,
            wg,
            ntp,
            http,
            tx: [0; TX_BUF],
            stats: Stats::default(),
            now: 0,
            echo_tokens: ECHO_BURST,
            echo_at: 0,
            peer: None,
            ran: false,
        })
    }

    /// One received frame. It is untagged in place in VLAN mode, hence `&mut`. Replies go out through `host`
    /// before this returns. True when the frame went to the IP stack: only then can `poll_delay_ms` have changed.
    pub fn input<H: Host>(&mut self, now_ms: u64, frame: &mut [u8], host: &mut H) -> bool {
        self.ran = false;
        self.frame_in(now_ms, frame, host);
        self.ran
    }

    fn frame_in<H: Host>(&mut self, now_ms: u64, frame: &mut [u8], host: &mut H) {
        self.tick(now_ms);
        inc(&mut self.stats.frames_in);
        let off = match untag(frame, self.cfg.vlan) {
            Ok(off) => off,
            Err(Untag::Vlan) => return inc(&mut self.stats.vlan_dropped),
            Err(Untag::Malformed) => return inc(&mut self.stats.rx_malformed),
        };
        let f: &[u8] = frame.get(off..).unwrap_or_default();
        let class = classify(f, &self.cfg);
        if class == Class::Wg
            && let Some(payload) = direct(f, &self.cfg)
        {
            // Tunnel datagrams are nearly all the traffic and need nothing from the IP stack.
            self.peer = f
                .get(6..12)
                .and_then(|m| <[u8; 6]>::try_from(m).ok())
                .map(|m| (m, self.now));
            inc(&mut self.stats.accept_wg);
            inc(&mut self.stats.udp_in);
            return host.udp_in(payload);
        }
        let counter = match class {
            Class::Arp => &mut self.stats.accept_arp,
            Class::Wg => &mut self.stats.accept_wg,
            Class::Ntp => &mut self.stats.accept_ntp,
            Class::Echo if self.echo_take() => &mut self.stats.accept_echo,
            Class::Echo => {
                inc(&mut self.stats.echo_rate_limited);
                return inc(&mut self.stats.filtered);
            }
            Class::Http { src, sport, syn } if self.http_admits(src, sport, syn) => {
                &mut self.stats.accept_http
            }
            Class::Http { .. } => {
                inc(&mut self.stats.http_busy);
                return inc(&mut self.stats.filtered);
            }
            Class::NotIpv4 => return inc(&mut self.stats.not_ipv4),
            Class::Malformed => return inc(&mut self.stats.rx_malformed),
            Class::Filtered => return inc(&mut self.stats.filtered),
        };
        inc(counter);
        self.ran = true;
        self.run(Some(f), host);
    }

    /// Timers, queued sends and the HTTP service. Call when `poll_delay_ms` runs out and after `udp_send`.
    pub fn poll<H: Host>(&mut self, now_ms: u64, host: &mut H) {
        self.tick(now_ms);
        self.run(None, host);
    }

    /// How long the caller may wait for a frame before calling `poll`.
    pub fn poll_delay_ms(&mut self, now_ms: u64) -> u64 {
        let mut d = self
            .iface
            .poll_delay(instant(now_ms), &self.sockets)
            .map_or(MAX_DELAY_MS, |d| d.total_millis());
        if let Some(at) = self
            .http
            .deadline(self.sockets.get::<tcp::Socket>(self.tcp))
        {
            d = d.min(at.saturating_sub(now_ms));
        }
        d.min(MAX_DELAY_MS)
    }

    /// Queues a datagram from our `wg_port` to `wg_endpoint`; it leaves on the next `poll`. False when it is too
    /// large or the queue is full.
    pub fn udp_send(&mut self, payload: &[u8]) -> bool {
        let (ip, port) = self.cfg.wg_endpoint;
        let ok = payload.len() <= MAX_UDP_PAYLOAD
            && self
                .sockets
                .get_mut::<udp::Socket>(self.wg)
                .send_slice(payload, IpEndpoint::new(IpAddress::Ipv4(ip.into()), port))
                .is_ok();
        inc(if ok {
            &mut self.stats.udp_out
        } else {
            &mut self.stats.udp_send_failed
        });
        ok
    }

    /// Sends a datagram from our `wg_port` to `wg_endpoint` straight out through `tx`, framed here as the IP stack
    /// would frame it, to the hardware address the endpoint's last datagram came from. None, and nothing sent, when
    /// no datagram came from it lately or the payload is too large: `udp_send` is for those. Otherwise whether
    /// `tx` took the frame. Its header and payload are separate slices, so a DMA sink can copy each directly.
    pub fn udp_direct(
        &mut self,
        payload: &[u8],
        tx: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Option<bool> {
        let (mac, at) = self.peer?;
        if self.now.saturating_sub(at) > PEER_FRESH_MS || payload.len() > MAX_UDP_PAYLOAD {
            return None;
        }
        let l2 = ETH_HDR + if self.cfg.vlan.is_some() { VLAN_HDR } else { 0 };
        let total = u16::try_from(28 + payload.len()).ok()?;
        let frame = self.tx.get_mut(..l2 + 28)?;
        let (eth, rest) = frame.split_at_mut_checked(l2)?;
        let (ip, rest) = rest.split_first_chunk_mut::<20>()?;
        let (udp, _) = rest.split_first_chunk_mut::<8>()?;
        eth.get_mut(..6)?.copy_from_slice(&mac);
        eth.get_mut(6..12)?.copy_from_slice(&self.cfg.mac);
        if let Some(vid) = self.cfg.vlan {
            let [hi, lo] = vid.to_be_bytes();
            eth.get_mut(12..16)?.copy_from_slice(&[0x81, 0x00, hi, lo]);
        }
        eth.get_mut(l2 - 2..)?.copy_from_slice(&[0x08, 0x00]);
        // No options, no fragment and none allowed, 64 hops, UDP: what the IP stack writes.
        let [th, tl] = total.to_be_bytes();
        *ip = [
            0x45, 0, th, tl, 0, 0, 0x40, 0, 64, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        ip[12..16].copy_from_slice(&self.cfg.ip);
        ip[16..20].copy_from_slice(&self.cfg.wg_endpoint.0);
        let sum = !header_sum(ip);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        // The UDP checksum stays zero, as on the stack's own datagrams.
        let [sh, sl] = self.cfg.wg_port.to_be_bytes();
        let [dh, dl] = self.cfg.wg_endpoint.1.to_be_bytes();
        let [lh, ll] = (total - 20).to_be_bytes();
        *udp = [sh, sl, dh, dl, lh, ll, 0, 0];
        let ok = tx(frame, payload);
        inc(if ok {
            &mut self.stats.frames_out
        } else {
            &mut self.stats.tx_failed
        });
        inc(if ok {
            &mut self.stats.udp_out
        } else {
            &mut self.stats.udp_send_failed
        });
        Some(ok)
    }

    /// Queues a datagram from our port 123 to `ntp_ip` port 123. False without an `ntp_ip`.
    pub fn ntp_send(&mut self, payload: &[u8]) -> bool {
        let Some(ip) = self.cfg.ntp_ip else {
            return false;
        };
        let ok = self
            .sockets
            .get_mut::<udp::Socket>(self.ntp)
            .send_slice(payload, IpEndpoint::new(IpAddress::Ipv4(ip.into()), 123))
            .is_ok();
        if ok {
            inc(&mut self.stats.ntp_out);
        }
        ok
    }

    #[inline]
    pub fn stats(&self) -> Stats {
        self.stats
    }

    fn tick(&mut self, now_ms: u64) {
        self.now = self.now.max(now_ms);
    }

    fn echo_take(&mut self) -> bool {
        let add = self.now.saturating_sub(self.echo_at) / ECHO_MS;
        if add > 0 {
            self.echo_tokens = ECHO_BURST.min(
                self.echo_tokens
                    .saturating_add(u32::try_from(add).unwrap_or(u32::MAX)),
            );
            self.echo_at = self.now - self.now.saturating_sub(self.echo_at) % ECHO_MS;
        }
        if self.echo_tokens == 0 {
            return false;
        }
        self.echo_tokens -= 1;
        true
    }

    /// One connection at a time: segments of the current one, or a fresh SYN while listening. Anything else would
    /// make smoltcp answer with a reset.
    fn http_admits(&self, src: [u8; 4], sport: u16, syn: bool) -> bool {
        let s = self.sockets.get::<tcp::Socket>(self.tcp);
        match s.remote_endpoint() {
            Some(ep) => ep == IpEndpoint::new(IpAddress::Ipv4(src.into()), sport),
            None => syn && s.is_listening(),
        }
    }

    fn run<H: Host>(&mut self, rx: Option<&[u8]>, host: &mut H) {
        self.iface_poll(rx, host);
        self.service(host);
        self.iface_poll(None, host);
    }

    fn iface_poll<H: Host>(&mut self, rx: Option<&[u8]>, host: &mut H) {
        let mut dev = Dev {
            rx,
            host,
            buf: &mut self.tx,
            vlan: self.cfg.vlan,
            stats: &mut self.stats,
        };
        self.iface
            .poll(instant(self.now), &mut dev, &mut self.sockets);
    }

    fn service<H: Host>(&mut self, host: &mut H) {
        let (ip, port) = self.cfg.wg_endpoint;
        let wg_ep = IpEndpoint::new(IpAddress::Ipv4(ip.into()), port);
        let s = self.sockets.get_mut::<udp::Socket>(self.wg);
        while let Ok((data, meta)) = s.recv() {
            if meta.endpoint == wg_ep {
                inc(&mut self.stats.udp_in);
                host.udp_in(data);
            }
        }
        let ntp_ep = self
            .cfg
            .ntp_ip
            .map(|n| IpEndpoint::new(IpAddress::Ipv4(n.into()), 123));
        let s = self.sockets.get_mut::<udp::Socket>(self.ntp);
        while let Ok((data, meta)) = s.recv() {
            if Some(meta.endpoint) == ntp_ep {
                inc(&mut self.stats.ntp_in);
                host.ntp_in(data);
            }
        }
        let s = self.sockets.get_mut::<tcp::Socket>(self.tcp);
        self.http
            .step(s, host, self.now, &self.cfg, &mut self.stats.http);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];

    fn cfg() -> Config {
        Config {
            mac: MAC,
            ip: [198, 18, 0, 2],
            prefix: 24,
            gateway: [0; 4],
            vlan: None,
            wg_endpoint: ([198, 18, 0, 1], 51820),
            wg_port: 51844,
            metrics_ip: [0; 4],
            admin_ip: [0; 4],
            ntp_ip: None,
            update_max: 0,
        }
    }

    /// An untagged frame to `MAC` with a UDP datagram of `payload` from the endpoint.
    fn frame(payload: &[u8]) -> Vec<u8> {
        let total = (28 + payload.len()) as u16;
        let mut ip = [
            0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0, 198, 18, 0, 1, 198, 18, 0, 2,
        ];
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        let sum = !header_sum(&ip);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        let mut f = Vec::new();
        f.extend_from_slice(&MAC);
        f.extend_from_slice(&[2, 0, 0, 0, 0, 9, 0x08, 0x00]);
        f.extend_from_slice(&ip);
        f.extend_from_slice(&51820u16.to_be_bytes());
        f.extend_from_slice(&51844u16.to_be_bytes());
        f.extend_from_slice(&(total - 20).to_be_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(payload);
        f
    }

    #[test]
    fn direct_takes_only_what_the_stack_would() {
        let c = cfg();
        let f = frame(b"tunnel datagram");
        assert_eq!(classify(&f, &c), Class::Wg);
        assert_eq!(direct(&f, &c), Some(&b"tunnel datagram"[..]));
        assert_eq!(direct(&frame(b""), &c), Some(&b""[..]));
        // Trailing bytes after the datagram, as a short frame's padding, are not payload.
        let mut padded = f.clone();
        padded.extend_from_slice(&[0; 7]);
        assert_eq!(direct(&padded, &c), Some(&b"tunnel datagram"[..]));
        // Another hardware address, a wrong header sum, options, a UDP length that does not fit.
        let mut other = f.clone();
        other[5] ^= 1;
        assert_eq!(direct(&other, &c), None);
        let mut broadcast = f.clone();
        broadcast[..6].fill(0xff);
        assert_eq!(direct(&broadcast, &c), None);
        let mut sum = f.clone();
        sum[ETH_HDR + 8] ^= 1;
        assert_eq!(direct(&sum, &c), None);
        let mut options = f.clone();
        options[ETH_HDR] = 0x46;
        assert_eq!(direct(&options, &c), None);
        for len in [0u16, 7, 24] {
            let mut bad = f.clone();
            bad[ETH_HDR + 24..ETH_HDR + 26].copy_from_slice(&len.to_be_bytes());
            assert_eq!(direct(&bad, &c), None, "{len}");
        }
        let mut short = f.clone();
        short[ETH_HDR + 24..ETH_HDR + 26].copy_from_slice(&10u16.to_be_bytes());
        assert_eq!(direct(&short, &c), Some(&b"tu"[..]));
    }
}
