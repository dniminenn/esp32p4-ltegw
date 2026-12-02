//! Byte-order and checksum helpers of pktutil.h. Packet bytes are network order, API values host order.
#![forbid(unsafe_code)]

pub fn rd16(p: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([p[at], p[at + 1]])
}

pub fn rd32(p: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])
}

pub fn wr16(p: &mut [u8], at: usize, v: u16) {
    p[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

pub fn wr32(p: &mut [u8], at: usize, v: u32) {
    p[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

pub fn rd16le(p: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([p[at], p[at + 1]])
}

pub fn rd32le(p: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([p[at], p[at + 1], p[at + 2], p[at + 3]])
}

pub fn wr32le(p: &mut [u8], at: usize, v: u32) {
    p[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Ones-complement sum of p added to sum. Fold with csum_fold.
pub fn csum_add(mut sum: u32, p: &[u8]) -> u32 {
    let (words, rest) = p.as_chunks::<2>();
    for w in words {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes(*w)));
    }
    if let [last] = rest {
        sum = sum.wrapping_add(u32::from(*last) << 8);
    }
    sum
}

pub fn csum_fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// RFC 1624 update of the checksum at p[ck] when a 16-bit value in the covered data changes.
pub fn csum_upd16(p: &mut [u8], ck: usize, oldv: u16, newv: u16) {
    let mut s = u32::from(!rd16(p, ck)) + u32::from(!oldv) + u32::from(newv);
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    wr16(p, ck, !(s as u16));
}

pub fn csum_upd32(p: &mut [u8], ck: usize, oldv: u32, newv: u32) {
    csum_upd16(p, ck, (oldv >> 16) as u16, (newv >> 16) as u16);
    csum_upd16(p, ck, oldv as u16, newv as u16);
}
