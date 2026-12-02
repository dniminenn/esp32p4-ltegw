//! smoltcp's view of the port: at most one received frame per poll, and frames out through the host.

use smoltcp::phy::{self, Checksum, DeviceCapabilities, Medium};
use smoltcp::time::Instant;

use crate::filter::{ETH_HDR, VLAN_HDR, be16};
use crate::{Host, MAX_FRAME, Stats, inc};

pub(crate) const TX_BUF: usize = MAX_FRAME + VLAN_HDR;

fn caps() -> DeviceCapabilities {
    let mut c = DeviceCapabilities::default();
    c.medium = Medium::Ethernet;
    c.max_transmission_unit = MAX_FRAME;
    // No UDP checksums: none is checked on the way in, and datagrams leave with the field zero, which IPv4 allows.
    // The tunnel authenticates every datagram, and summing 1400 bytes costs this chip about as much as a tenth of the
    // cipher. Frames still pass the Ethernet CRC.
    c.checksum.udp = Checksum::None;
    c
}

pub(crate) struct Dev<'b, H: Host> {
    pub rx: Option<&'b [u8]>,
    pub host: &'b mut H,
    pub buf: &'b mut [u8; TX_BUF],
    pub vlan: Option<u16>,
    pub stats: &'b mut Stats,
}

impl<H: Host> phy::Device for Dev<'_, H> {
    type RxToken<'a>
        = Rx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Tx<'a, H>
    where
        Self: 'a;

    fn receive(&mut self, _: Instant) -> Option<(Rx<'_>, Tx<'_, H>)> {
        let f = self.rx.take()?;
        Some((Rx(f), self.tx()))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_, H>> {
        Some(self.tx())
    }

    fn capabilities(&self) -> DeviceCapabilities {
        caps()
    }
}

impl<H: Host> Dev<'_, H> {
    fn tx(&mut self) -> Tx<'_, H> {
        Tx {
            host: self.host,
            buf: self.buf,
            vlan: self.vlan,
            stats: self.stats,
        }
    }
}

pub(crate) struct Rx<'a>(&'a [u8]);

impl phy::RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

pub(crate) struct Tx<'a, H: Host> {
    host: &'a mut H,
    buf: &'a mut [u8; TX_BUF],
    vlan: Option<u16>,
    stats: &'a mut Stats,
}

impl<H: Host> phy::TxToken for Tx<'_, H> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        // smoltcp never asks for more than the MTU; the clamp keeps the slicing below in bounds regardless.
        let len = len.min(MAX_FRAME);
        let start = if self.vlan.is_some() { VLAN_HDR } else { 0 };
        let r = f(self.buf.get_mut(start..start + len).unwrap_or_default());
        if is_rst(self.buf.get(start..start + len).unwrap_or_default()) {
            inc(&mut self.stats.tcp_rst_sent);
        }
        let frame = match self.vlan {
            _ if len < ETH_HDR => None,
            Some(vid) => {
                self.buf.copy_within(VLAN_HDR..VLAN_HDR + 12, 0);
                let [hi, lo] = vid.to_be_bytes();
                if let Some(tag) = self.buf.get_mut(12..16) {
                    tag.copy_from_slice(&[0x81, 0x00, hi, lo]);
                }
                self.buf.get(..len + VLAN_HDR)
            }
            None => self.buf.get(..len),
        };
        if frame.is_some_and(|f| self.host.tx_frame(f)) {
            inc(&mut self.stats.frames_out);
        } else {
            inc(&mut self.stats.tx_failed);
        }
        r
    }
}

fn is_rst(f: &[u8]) -> bool {
    let ip = f.get(ETH_HDR..).unwrap_or_default();
    let ihl = usize::from(ip.first().copied().unwrap_or(0) & 15) * 4;
    be16(f, 12) == Some(0x0800)
        && ip.get(9) == Some(&6)
        && ip.get(ihl + 13).is_some_and(|fl| fl & 0x04 != 0)
}

/// Stands in for the port while the interface is built.
pub(crate) struct NullDev;

impl phy::Device for NullDev {
    type RxToken<'a> = Rx<'a>;
    type TxToken<'a> = NullTx;

    fn receive(&mut self, _: Instant) -> Option<(Rx<'_>, NullTx)> {
        None
    }

    fn transmit(&mut self, _: Instant) -> Option<NullTx> {
        None
    }

    fn capabilities(&self) -> DeviceCapabilities {
        caps()
    }
}

pub(crate) struct NullTx;

impl phy::TxToken for NullTx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = [0u8; MAX_FRAME];
        f(b.get_mut(..len.min(MAX_FRAME)).unwrap_or_default())
    }
}
