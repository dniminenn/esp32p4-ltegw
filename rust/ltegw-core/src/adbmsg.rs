//! Just enough of the adb wire protocol for a host to run one command on the phone and read its output.
//! The phone is untrusted: every header it sends is checked here before any payload is read. No I/O here.
#![forbid(unsafe_code)]

use crate::pktutil::{rd32le, wr32le};

pub const ADB_HDR: usize = 24;
/// The largest payload we tell the phone it may send, and the size of our receive buffer.
pub const ADB_MAX_DATA: u32 = 4096;
/// Payload checksums are not checked from this version on.
pub const ADB_VERSION: u32 = 0x0100_0001;
pub const ADB_TOKEN_LEN: usize = 20;

pub const ADB_CNXN: u32 = 0x4e58_4e43;
pub const ADB_AUTH: u32 = 0x4854_5541;
pub const ADB_OPEN: u32 = 0x4e45_504f;
pub const ADB_OKAY: u32 = 0x5941_4b4f;
pub const ADB_WRTE: u32 = 0x4554_5257;
pub const ADB_CLSE: u32 = 0x4553_4c43;

pub const ADB_AUTH_TOKEN: u32 = 1;
pub const ADB_AUTH_SIGNATURE: u32 = 2;

/// Same layout as adb_hdr_t.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdbHdr {
    pub cmd: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub len: u32,
}

/// The 24-byte header for a message with the payload data.
pub fn build(cmd: u32, arg0: u32, arg1: u32, data: &[u8]) -> [u8; ADB_HDR] {
    let mut out = [0u8; ADB_HDR];
    let sum = data
        .iter()
        .fold(0u32, |sum, b| sum.wrapping_add(u32::from(*b)));
    wr32le(&mut out, 0, cmd);
    wr32le(&mut out, 4, arg0);
    wr32le(&mut out, 8, arg1);
    wr32le(&mut out, 12, data.len() as u32);
    wr32le(&mut out, 16, sum);
    wr32le(&mut out, 20, cmd ^ 0xffff_ffff);
    out
}

// The fields as read, and whether the header is acceptable. None unless buf is exactly a header; C leaves its
// output untouched then and stores the fields otherwise.
pub(crate) fn hdr_fields(buf: &[u8]) -> Option<(AdbHdr, bool)> {
    if buf.len() != ADB_HDR {
        return None;
    }
    let h = AdbHdr {
        cmd: rd32le(buf, 0),
        arg0: rd32le(buf, 4),
        arg1: rd32le(buf, 8),
        len: rd32le(buf, 12),
    };
    let ok = rd32le(buf, 20) == h.cmd ^ 0xffff_ffff
        && h.len <= ADB_MAX_DATA
        && matches!(h.cmd, ADB_CNXN | ADB_AUTH | ADB_OKAY | ADB_WRTE | ADB_CLSE);
    Some((h, ok))
}

/// Parses a header of exactly ADB_HDR bytes. None unless the magic matches, the command is one we know and the
/// payload length is within ADB_MAX_DATA.
pub fn parse(buf: &[u8]) -> Option<AdbHdr> {
    let (h, ok) = hdr_fields(buf)?;
    ok.then_some(h)
}
