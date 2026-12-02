//! RNDIS message building and parsing for a USB host. The device is untrusted: every parser checks each
//! device-supplied length and offset against the bytes actually received. No I/O here.
#![forbid(unsafe_code)]

use crate::pktutil::{rd32le, wr32le};

pub const RNDIS_MSG_PACKET: u32 = 0x0000_0001;
pub const RNDIS_MSG_INIT: u32 = 0x0000_0002;
pub const RNDIS_MSG_QUERY: u32 = 0x0000_0004;
pub const RNDIS_MSG_SET: u32 = 0x0000_0005;
pub const RNDIS_MSG_INDICATE: u32 = 0x0000_0007;
pub const RNDIS_MSG_KEEPALIVE: u32 = 0x0000_0008;
pub const RNDIS_MSG_CMPLT: u32 = 0x8000_0000;

pub const RNDIS_OID_GEN_CURRENT_PACKET_FILTER: u32 = 0x0001_010e;
pub const RNDIS_OID_802_3_PERMANENT_ADDRESS: u32 = 0x0101_0101;

pub const RNDIS_FILTER_DIRECTED: u32 = 0x0000_0001;
pub const RNDIS_FILTER_BROADCAST: u32 = 0x0000_0008;

pub const RNDIS_STATUS_MEDIA_CONNECT: u32 = 0x4001_000b;
pub const RNDIS_STATUS_MEDIA_DISCONNECT: u32 = 0x4001_000c;

pub const RNDIS_PKT_HDR: usize = 44;
pub const RNDIS_ETH_MIN: usize = 14;
pub const RNDIS_ETH_MAX: usize = 1514;
/// What we tell the device it may send in one bulk transfer, and the size of the bulk-in buffer. A multiple of 512.
pub const RNDIS_RX_XFER: u32 = 8192;
/// Largest control message we build or accept.
pub const RNDIS_CTRL_MAX: usize = 128;

const STATUS_SUCCESS: u32 = 0;
const SET_HDR: usize = 28;

/// Same layout as rndis_init_t.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RndisInit {
    /// Largest transfer the device accepts from us.
    pub max_transfer: u32,
    pub align_shift: u32,
    pub max_packets: u32,
}

/// A built control message.
#[derive(Clone, Copy)]
pub struct Msg {
    buf: [u8; SET_HDR + RNDIS_CTRL_MAX],
    len: usize,
}

impl Msg {
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

// len is at most the buffer size at every call below.
fn hdr(typ: u32, len: usize, req_id: u32) -> Msg {
    let mut m = Msg {
        buf: [0; SET_HDR + RNDIS_CTRL_MAX],
        len,
    };
    wr32le(&mut m.buf, 0, typ);
    wr32le(&mut m.buf, 4, len as u32);
    wr32le(&mut m.buf, 8, req_id);
    m
}

pub fn build_init(req_id: u32) -> Msg {
    let mut m = hdr(RNDIS_MSG_INIT, 24, req_id);
    wr32le(&mut m.buf, 12, 1); // major version
    wr32le(&mut m.buf, 16, 0);
    wr32le(&mut m.buf, 20, RNDIS_RX_XFER);
    m
}

pub fn build_query(req_id: u32, oid: u32) -> Msg {
    let mut m = hdr(RNDIS_MSG_QUERY, 28, req_id);
    wr32le(&mut m.buf, 12, oid);
    wr32le(&mut m.buf, 20, 20); // buffer offset, counted from the request id field
    m
}

/// None when val is longer than RNDIS_CTRL_MAX.
pub fn build_set(req_id: u32, oid: u32, val: &[u8]) -> Option<Msg> {
    if val.len() > RNDIS_CTRL_MAX {
        return None;
    }
    let mut m = hdr(RNDIS_MSG_SET, SET_HDR + val.len(), req_id);
    wr32le(&mut m.buf, 12, oid);
    wr32le(&mut m.buf, 16, val.len() as u32);
    wr32le(&mut m.buf, 20, 20);
    m.buf[SET_HDR..SET_HDR + val.len()].copy_from_slice(val);
    Some(m)
}

pub fn build_keepalive(req_id: u32) -> Msg {
    hdr(RNDIS_MSG_KEEPALIVE, 12, req_id)
}

/// Reply to a keepalive the device sent.
pub fn build_keepalive_cmplt(req_id: u32) -> Msg {
    hdr(RNDIS_MSG_KEEPALIVE | RNDIS_MSG_CMPLT, 16, req_id)
}

// Type and message length of a control message whose 8-byte header is valid for the received bytes.
fn ctrl_hdr(buf: &[u8]) -> Option<(u32, usize)> {
    if buf.len() < 8 {
        return None;
    }
    let mlen = rd32le(buf, 4) as usize;
    if mlen < 8 || mlen > buf.len() {
        return None;
    }
    Some((rd32le(buf, 0), mlen))
}

/// Validates the 8-byte header of a received control message and returns its type.
pub fn ctrl_type(buf: &[u8]) -> Option<u32> {
    ctrl_hdr(buf).map(|(typ, _)| typ)
}

// Checks type, a minimum message length (16 or more) within the received bytes, the request id and a success status
// at offset 12. Returns the message length.
fn cmplt(buf: &[u8], typ: u32, min: usize, req_id: u32) -> Option<usize> {
    let (t, mlen) = ctrl_hdr(buf)?;
    if t != (typ | RNDIS_MSG_CMPLT) || mlen < min {
        return None;
    }
    (rd32le(buf, 8) == req_id && rd32le(buf, 12) == STATUS_SUCCESS).then_some(mlen)
}

// The fields as read, and whether they are acceptable. The C function stores the fields before it judges them.
pub(crate) fn init_cmplt_fields(buf: &[u8], req_id: u32) -> Option<(RndisInit, bool)> {
    cmplt(buf, RNDIS_MSG_INIT, 52, req_id)?;
    if rd32le(buf, 16) != 1 {
        return None; // major version
    }
    if rd32le(buf, 28) != 0 {
        return None; // medium must be 802.3
    }
    let out = RndisInit {
        max_packets: rd32le(buf, 32),
        max_transfer: rd32le(buf, 36),
        align_shift: rd32le(buf, 40),
    };
    // We send one frame per transfer, so the device must take at least that, and alignment beyond 128 bytes is nonsense.
    let ok = out.max_transfer as usize >= RNDIS_PKT_HDR + RNDIS_ETH_MAX
        && out.align_shift <= 7
        && out.max_packets >= 1;
    Some((out, ok))
}

/// Some only for a complete, successful completion that carries req_id.
pub fn parse_init_cmplt(buf: &[u8], req_id: u32) -> Option<RndisInit> {
    let (out, ok) = init_cmplt_fields(buf, req_id)?;
    ok.then_some(out)
}

/// The value of a successful query completion that carries req_id. It lies inside buf.
pub fn parse_query_cmplt(buf: &[u8], req_id: u32) -> Option<&[u8]> {
    let mlen = cmplt(buf, RNDIS_MSG_QUERY, 24, req_id)?;
    let ilen = rd32le(buf, 16) as usize;
    let ioff = rd32le(buf, 20) as usize;
    // The offset counts from the request id field. The value must lie after the header and inside the message.
    if ioff < 16 || ioff > mlen - 8 || ilen > mlen - 8 - ioff {
        return None;
    }
    buf.get(8 + ioff..8 + ioff + ilen)
}

pub fn parse_set_cmplt(buf: &[u8], req_id: u32) -> bool {
    cmplt(buf, RNDIS_MSG_SET, 16, req_id).is_some()
}

// A message of this type with at least 12 bytes: the 32-bit field after the header.
fn word_after_hdr(buf: &[u8], typ: u32) -> Option<u32> {
    let (t, mlen) = ctrl_hdr(buf)?;
    (t == typ && mlen >= 12).then(|| rd32le(buf, 8))
}

/// Request id of a keepalive the device sent.
pub fn parse_keepalive(buf: &[u8]) -> Option<u32> {
    word_after_hdr(buf, RNDIS_MSG_KEEPALIVE)
}

/// Status of an indication.
pub fn parse_indicate(buf: &[u8]) -> Option<u32> {
    word_after_hdr(buf, RNDIS_MSG_INDICATE)
}

/// The 44-byte data header for an Ethernet frame of frame_len bytes that follows it.
pub fn pkt_hdr(frame_len: usize) -> [u8; RNDIS_PKT_HDR] {
    let mut h = [0u8; RNDIS_PKT_HDR];
    wr32le(&mut h, 0, RNDIS_MSG_PACKET);
    // The lengths truncate to 32 bits like the C casts.
    wr32le(&mut h, 4, RNDIS_PKT_HDR.wrapping_add(frame_len) as u32);
    wr32le(&mut h, 8, (RNDIS_PKT_HDR - 8) as u32); // data offset, counted from this field
    wr32le(&mut h, 12, frame_len as u32);
    h
}

/// One step of the walk over a bulk-in transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rx<'a> {
    End,
    /// An Ethernet frame inside the transfer.
    Frame(&'a [u8]),
    /// A well-formed message that carries no usable frame.
    Skip,
    /// A broken message. The walk must stop.
    Bad,
}

/// Next message of the transfer buf, starting at *pos (0 for a new transfer).
pub fn rx_next<'a>(buf: &'a [u8], pos: &mut usize) -> Rx<'a> {
    // A position past the end is the caller's error; C would read out of bounds here.
    let Some(m) = buf.get(*pos..) else {
        return Rx::Bad;
    };
    let left = m.len();
    if left < RNDIS_PKT_HDR {
        // Devices pad a transfer with zero bytes; anything else left over is a broken message.
        if m.iter().any(|b| *b != 0) {
            return Rx::Bad;
        }
        *pos = buf.len();
        return Rx::End;
    }
    let mlen = rd32le(m, 4) as usize;
    let doff = rd32le(m, 8) as usize;
    let dlen = rd32le(m, 12) as usize;
    if mlen < RNDIS_PKT_HDR || mlen > left {
        return Rx::Bad;
    }
    *pos += mlen;
    if rd32le(m, 0) != RNDIS_MSG_PACKET {
        return Rx::Skip;
    }
    // The frame must start after the header and end inside this message.
    if doff < RNDIS_PKT_HDR - 8 || doff > mlen - 8 || dlen > mlen - 8 - doff {
        return Rx::Bad;
    }
    if !(RNDIS_ETH_MIN..=RNDIS_ETH_MAX).contains(&dlen) {
        return Rx::Skip;
    }
    match m.get(8 + doff..8 + doff + dlen) {
        Some(frame) => Rx::Frame(frame),
        None => Rx::Bad,
    }
}

/// Iterator over the frames of one bulk-in transfer. It ends at the end of the transfer or at a broken message;
/// `bad` tells which.
pub struct RxFrames<'a> {
    buf: &'a [u8],
    pos: usize,
    pub bad: bool,
}

impl<'a> RxFrames<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        RxFrames {
            buf,
            pos: 0,
            bad: false,
        }
    }
}

impl<'a> Iterator for RxFrames<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        while !self.bad {
            match rx_next(self.buf, &mut self.pos) {
                Rx::Frame(f) => return Some(f),
                Rx::Skip => {}
                Rx::End => return None,
                Rx::Bad => self.bad = true,
            }
        }
        None
    }
}

/// True for a MAC a host interface may use: not multicast, not all zero.
pub fn mac_ok(mac: &[u8; 6]) -> bool {
    mac[0] & 1 == 0 && *mac != [0; 6]
}
