//! CDC NCM (16-bit transfer blocks) building and parsing for a USB host. The device is untrusted: every
//! length and index it supplies is checked against the bytes received. No I/O here.
#![forbid(unsafe_code)]

use crate::pktutil::{rd16le, rd32le, wr32le};

pub const NCM_ETH_MIN: usize = 14;
pub const NCM_ETH_MAX: usize = 1514;
/// The largest block we let the device send us, and the size of the bulk-in buffer. The specification's minimum.
pub const NCM_IN_MAX: usize = 2048;
/// Room one outgoing frame needs, whatever the device's alignment: the pointer table sits at most at offset 64,
/// takes 16 bytes, the frame starts at most 63 bytes after that, then the frame and a pad byte.
pub const NCM_OUT_MAX: usize = 64 + NDP_LEN + 63 + NCM_ETH_MAX + 1;
pub const NCM_PARAMS_LEN: usize = 28;

const NTH_LEN: usize = 12;
const NDP_LEN: usize = 16; // one frame entry and the terminator
const SIG_NTH: u32 = 0x484d_434e; // "NCMH"
const SIG_NDP: u32 = 0x304d_434e; // "NCM0", no CRC
const NDP_CHAIN_MAX: u32 = 8;

/// Same layout as ncm_params_t.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NcmParams {
    /// Largest block the device accepts.
    pub out_max: u32,
    pub out_div: u16,
    pub out_rem: u16,
    pub out_align: u16,
}

// The fields as read, and whether they are acceptable. The C function stores the fields before it judges them.
pub(crate) fn params_fields(buf: &[u8]) -> Option<(NcmParams, bool)> {
    if buf.len() < NCM_PARAMS_LEN
        || usize::from(rd16le(buf, 0)) < NCM_PARAMS_LEN
        || rd16le(buf, 2) & 1 == 0
    {
        return None;
    }
    let p = NcmParams {
        out_max: rd32le(buf, 16),
        out_div: rd16le(buf, 20),
        out_rem: rd16le(buf, 22),
        out_align: rd16le(buf, 24),
    };
    let ok = p.out_div.is_power_of_two()
        && p.out_div <= 64
        && p.out_rem < p.out_div
        && p.out_align.is_power_of_two()
        && (4..=64).contains(&p.out_align)
        && p.out_max as usize >= NCM_OUT_MAX;
    Some((p, ok))
}

/// Parses the GET_NTB_PARAMETERS answer. None when the device cannot take one full frame in 16-bit format.
pub fn parse_params(buf: &[u8]) -> Option<NcmParams> {
    let (p, ok) = params_fields(buf)?;
    ok.then_some(p)
}

// Where the parts of a block go.
struct Plan {
    ndp: usize,
    at: usize,
    total: usize,
    pad: usize,
}

// The arithmetic is that of the C function for any parameter values, parsed or not: it runs in int and unsigned
// there, hence the casts. None when the block does not fit in cap, out_max or 16 bits.
fn plan(p: &NcmParams, mps: u16, flen: usize, cap: usize) -> Option<Plan> {
    if !(NCM_ETH_MIN..=NCM_ETH_MAX).contains(&flen) || mps == 0 {
        return None;
    }
    let align = i32::from(p.out_align);
    let div = i32::from(p.out_div);
    let ndp = (NTH_LEN as i32 + align - 1) as usize & !((align - 1) as isize as usize);
    // The device wants the payload after the Ethernet header at offset out_rem modulo out_div.
    let mask = u32::from(p.out_div).wrapping_sub(1) as usize;
    let want = (i32::from(p.out_rem) + div * 4 - NCM_ETH_MIN as i32) as isize as usize & mask;
    let mut at = ndp + NDP_LEN;
    while at & mask != want {
        at = at.wrapping_add(1);
    }
    // C adds without a check. With 32-bit size_t and out_div 0 that can wrap and pass the tests below.
    let total = at.checked_add(flen)?;
    // A block that ends on a packet boundary gets one pad byte so the transfer ends with a short packet.
    let pad = usize::from(total % usize::from(mps) == 0);
    let len = total.checked_add(pad)?;
    if len > cap || len > p.out_max as usize || len > 0xffff {
        return None;
    }
    Some(Plan {
        ndp,
        at,
        total,
        pad,
    })
}

/// Length of the block build would write for a frame of flen bytes into cap bytes, 0 if it does not fit.
pub fn block_len(p: &NcmParams, mps: u16, flen: usize, cap: usize) -> usize {
    plan(p, mps, flen, cap).map_or(0, |b| b.total + b.pad)
}

/// Builds one block carrying one frame at the start of buf. mps is the bulk-out packet size.
/// Returns the block length, 0 if it does not fit.
pub fn build(buf: &mut [u8], p: &NcmParams, seq: u16, mps: u16, frame: &[u8]) -> usize {
    let Some(Plan {
        ndp,
        at,
        total,
        pad,
    }) = plan(p, mps, frame.len(), buf.len())
    else {
        return 0;
    };
    let len = total + pad;
    buf[..at].fill(0);
    wr32le(buf, 0, SIG_NTH);
    buf[4] = NTH_LEN as u8;
    buf[6..8].copy_from_slice(&seq.to_le_bytes());
    buf[8..10].copy_from_slice(&(len as u16).to_le_bytes());
    buf[10] = ndp as u8;
    wr32le(buf, ndp, SIG_NDP);
    buf[ndp + 4] = NDP_LEN as u8;
    buf[ndp + 8..ndp + 10].copy_from_slice(&(at as u16).to_le_bytes());
    buf[ndp + 10..ndp + 12].copy_from_slice(&(frame.len() as u16).to_le_bytes());
    buf[at..total].copy_from_slice(frame);
    if pad != 0 {
        buf[total] = 0;
    }
    len
}

/// Position of the receive walk in one block. Same members as ncm_rx_t without its buffer pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NcmCursor {
    pub(crate) block: usize,
    pub(crate) ndp: usize,
    pub(crate) ent: u32,
    pub(crate) ndps: u32,
    /// End of the previous datagram or table: the next datagram may not start before it.
    pub(crate) floor: usize,
}

/// One step of the walk over a bulk-in transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NcmRx<'a> {
    End,
    /// An Ethernet frame inside the block.
    Frame(&'a [u8]),
    /// An entry that carries no usable frame.
    Skip,
    /// A broken block. The walk must stop.
    Bad,
}

// Checks the pointer table at cur.ndp lies inside the block.
fn ndp_ok(buf: &[u8], cur: &NcmCursor) -> bool {
    let Some(block) = buf.get(..cur.block) else {
        return false;
    };
    if cur.block < NDP_LEN || cur.ndp < NTH_LEN || cur.ndp > cur.block - NDP_LEN {
        return false;
    }
    let nlen = usize::from(rd16le(block, cur.ndp + 4));
    rd32le(block, cur.ndp) == SIG_NDP
        && nlen >= NDP_LEN
        && nlen % 4 == 0
        && nlen <= cur.block - cur.ndp
}

// The cursor as ncm_rx_begin leaves it, and whether its first pointer table is good. None for a transfer that is
// not a block; C leaves its iterator untouched then.
pub(crate) fn rx_begin_fields(buf: &[u8]) -> Option<(NcmCursor, bool)> {
    let len = buf.len();
    if len < NTH_LEN + NDP_LEN
        || rd32le(buf, 0) != SIG_NTH
        || usize::from(rd16le(buf, 4)) != NTH_LEN
    {
        return None;
    }
    let mut block = usize::from(rd16le(buf, 8));
    // A block length of zero means "ends with the transfer".
    if block == 0 {
        block = len;
    }
    if block < NTH_LEN + NDP_LEN || block > len {
        return None;
    }
    let cur = NcmCursor {
        block,
        ndp: usize::from(rd16le(buf, 10)),
        ent: 0,
        ndps: 1,
        floor: NTH_LEN,
    };
    Some((cur, ndp_ok(buf, &cur)))
}

/// Starts the walk over the frames of one bulk-in transfer. None for a transfer that is not a block.
pub fn rx_begin(buf: &[u8]) -> Option<NcmCursor> {
    let (cur, ok) = rx_begin_fields(buf)?;
    ok.then_some(cur)
}

/// Next step of the walk. buf is the transfer given to rx_begin (at least its block).
pub fn rx_next<'a>(buf: &'a [u8], cur: &mut NcmCursor) -> NcmRx<'a> {
    // A cursor that does not fit buf is the caller's error; C would read out of bounds.
    let Some(block) = buf.get(..cur.block) else {
        return NcmRx::Bad;
    };
    loop {
        if !ndp_ok(block, cur) {
            return NcmRx::Bad;
        }
        let n = &block[cur.ndp..];
        let entries = (usize::from(rd16le(n, 4)) - 8) / 4;
        let ent = cur.ent as usize;
        let (idx, len) = if ent < entries {
            (
                usize::from(rd16le(n, 8 + ent * 4)),
                usize::from(rd16le(n, 10 + ent * 4)),
            )
        } else {
            (0, 0)
        };
        if idx == 0 || len == 0 {
            // End of this table. Tables may be chained; each must lie further on, so the chain cannot loop.
            let next = usize::from(rd16le(n, 6));
            if next == 0 {
                return NcmRx::End;
            }
            if next <= cur.ndp {
                return NcmRx::Bad;
            }
            cur.floor = cur.floor.max(cur.ndp + usize::from(rd16le(n, 4)));
            cur.ndps = cur.ndps.wrapping_add(1);
            if cur.ndps > NDP_CHAIN_MAX {
                return NcmRx::Bad;
            }
            cur.ndp = next;
            cur.ent = 0;
            continue;
        }
        cur.ent = cur.ent.wrapping_add(1);
        if idx < NTH_LEN || idx > cur.block || len > cur.block - idx {
            return NcmRx::Bad;
        }
        // Datagrams come in increasing order and never overlap each other or their own pointer table, so one
        // byte of the block can be counted once.
        let table_end = cur.ndp + usize::from(rd16le(n, 4));
        if idx < cur.floor || (idx < table_end && idx + len > cur.ndp) {
            return NcmRx::Bad;
        }
        cur.floor = idx + len;
        if !(NCM_ETH_MIN..=NCM_ETH_MAX).contains(&len) {
            return NcmRx::Skip;
        }
        return NcmRx::Frame(&block[idx..idx + len]);
    }
}

/// Iterator over the frames of one bulk-in transfer. It ends at the end of the block or at a broken one;
/// `bad` tells which.
pub struct NcmFrames<'a> {
    buf: &'a [u8],
    cur: Option<NcmCursor>,
    pub bad: bool,
}

impl<'a> NcmFrames<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        let cur = rx_begin(buf);
        NcmFrames {
            buf,
            cur,
            bad: cur.is_none(),
        }
    }
}

impl<'a> Iterator for NcmFrames<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let cur = self.cur.as_mut()?;
        while !self.bad {
            match rx_next(self.buf, cur) {
                NcmRx::Frame(f) => return Some(f),
                NcmRx::Skip => {}
                NcmRx::End => return None,
                NcmRx::Bad => self.bad = true,
            }
        }
        None
    }
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' | b'A'..=b'F' => Some((c | 0x20) - b'a' + 10),
        _ => None,
    }
}

// The bytes ncm_parse_mac stores before it gives its verdict: the address, how many of its bytes were written,
// and the verdict.
pub(crate) fn mac_partial(d: &[u8]) -> ([u8; 6], usize, bool) {
    let mut mac = [0u8; 6];
    // String descriptor: length, type 3, then 12 UTF-16LE characters.
    if d.len() < 26 || d[0] < 26 || d[1] != 3 {
        return (mac, 0, false);
    }
    for i in 0..6 {
        let c = &d[2 + i * 4..6 + i * 4];
        let (Some(hi), Some(lo)) = (hex(c[0]), hex(c[2])) else {
            return (mac, i, false);
        };
        if c[1] != 0 || c[3] != 0 {
            return (mac, i, false);
        }
        mac[i] = hi << 4 | lo;
    }
    (mac, 6, mac[0] & 1 == 0 && mac != [0; 6])
}

/// MAC address from the string descriptor the Ethernet functional descriptor points to: 12 hex digits in UTF-16.
pub fn parse_mac(strdesc: &[u8]) -> Option<[u8; 6]> {
    let (mac, _, ok) = mac_partial(strdesc);
    ok.then_some(mac)
}
