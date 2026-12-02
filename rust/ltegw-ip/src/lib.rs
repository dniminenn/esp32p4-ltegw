//! The Ethernet side of the LTE gateway: VLAN tagging, a default-deny input filter, ARP, ping, the tunnel's UDP
//! socket and the HTTP service on TCP 9105, on top of smoltcp. Sans-IO: the caller feeds frames and time.
#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic
    )
)]

#[cfg(test)]
extern crate std;

mod device;
mod filter;
mod http;
mod stack;

pub use stack::{Stack, Storage};

/// The HTTP service port.
pub const HTTP_PORT: u16 = 9105;
/// Our UDP port for time replies; requests sent with [`Stack::ntp_send`] leave from it.
pub const NTP_LOCAL_PORT: u16 = 123;
/// Largest tunnel datagram: a 1500-byte IP packet without fragments.
pub const MAX_UDP_PAYLOAD: usize = 1472;
/// Largest untagged Ethernet frame, without the FCS.
pub const MAX_FRAME: usize = 1514;
/// Largest bodies the caller renders.
pub const METRICS_MAX: usize = 8192;
pub const LOG_MAX: usize = 16384;
pub const VERSION_MAX: usize = 256;
/// Smallest image `POST /update` accepts.
pub const UPDATE_MIN: u32 = 65536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub mac: [u8; 6],
    pub ip: [u8; 4],
    pub prefix: u8,
    /// 0.0.0.0 for none.
    pub gateway: [u8; 4],
    /// 802.1Q VID 1..=4094, or None for untagged.
    pub vlan: Option<u16>,
    pub wg_endpoint: ([u8; 4], u16),
    pub wg_port: u16,
    /// 0.0.0.0 for nobody.
    pub metrics_ip: [u8; 4],
    /// 0.0.0.0 for nobody.
    pub admin_ip: [u8; 4],
    pub ntp_ip: Option<[u8; 4]>,
    /// Largest image `POST /update` accepts.
    pub update_max: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    Mac,
    Address,
    Prefix,
    Vlan,
    Port,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    /// Up to [`METRICS_MAX`] bytes, served to `metrics_ip` and `admin_ip`.
    Metrics,
    /// Up to [`LOG_MAX`] bytes, `admin_ip` only.
    Log,
    /// One line without the newline, up to [`VERSION_MAX`] bytes, `admin_ip` only.
    Version,
}

/// Why `update_finish` refused an image; each maps to a reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateError {
    /// 400 transfer failed
    Transfer,
    /// 403 image refused: bad signature or not an image
    Refused,
    /// 409 image is older than the running one
    Older,
    /// 500 could not select the new image
    Internal,
}

/// Implemented by the firmware. Called synchronously from [`Stack::input`] and [`Stack::poll`].
pub trait Host {
    /// Send one Ethernet frame (tag included in VLAN mode). False counts it as failed.
    fn tx_frame(&mut self, frame: &[u8]) -> bool;
    /// A datagram from the tunnel endpoint.
    fn udp_in(&mut self, payload: &[u8]);
    /// A datagram from `ntp_ip` port 123 to our port 123.
    fn ntp_in(&mut self, payload: &[u8]);
    /// Render a page into `out`; returns the length written.
    fn render(&mut self, what: Page, out: &mut [u8]) -> usize;
    /// An admin push of `len` bytes starts. False answers 500.
    fn update_begin(&mut self, len: u32) -> bool;
    /// The next body bytes, in order. False aborts the transfer.
    fn update_write(&mut self, chunk: &[u8]) -> bool;
    /// All `len` bytes were written.
    fn update_finish(&mut self) -> Result<(), UpdateError>;
    /// The transfer failed after `update_begin` returned true; discard what was written.
    fn update_abort(&mut self);
    /// A page went to `metrics_ip` or `admin_ip` and every byte of it was acknowledged.
    fn reader_served(&mut self);
    /// An update was accepted, its reply sent and the connection ended. Restart now.
    fn restart_requested(&mut self);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HttpStats {
    pub metrics: u64,
    pub log: u64,
    pub version: u64,
    pub not_found: u64,
    pub update_ok: u64,
    /// 400: Content-Length missing, malformed or out of range.
    pub update_bad_length: u64,
    /// 500: `update_begin` refused.
    pub update_open_failed: u64,
    /// 400: the sink refused a chunk, the body stalled for 15 s or the peer went away.
    pub update_failed: u64,
    pub update_refused: u64,
    pub update_older: u64,
    pub update_internal: u64,
    pub head_too_large: u64,
    pub head_timeout: u64,
    /// The peer closed or reset before the head was complete.
    pub head_incomplete: u64,
    /// Connections we reset because a reply or close stalled.
    pub aborted: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub frames_in: u64,
    pub frames_out: u64,
    pub tx_failed: u64,
    pub rx_malformed: u64,
    pub vlan_dropped: u64,
    /// Frames that are neither IPv4 nor ARP, IPv6 included.
    pub not_ipv4: u64,
    /// Everything the input filter dropped, the two below included.
    pub filtered: u64,
    pub echo_rate_limited: u64,
    /// SYNs dropped while another connection is served; the client retries.
    pub http_busy: u64,
    pub accept_arp: u64,
    pub accept_wg: u64,
    pub accept_ntp: u64,
    pub accept_http: u64,
    pub accept_echo: u64,
    pub udp_in: u64,
    pub udp_out: u64,
    pub udp_send_failed: u64,
    pub ntp_in: u64,
    pub ntp_out: u64,
    /// TCP segments with RST that left the stack.
    pub tcp_rst_sent: u64,
    pub http: HttpStats,
}

pub(crate) fn inc(c: &mut u64) {
    *c = c.wrapping_add(1);
}
