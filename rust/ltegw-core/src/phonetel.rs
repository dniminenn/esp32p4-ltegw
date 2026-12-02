//! Parser for the phone's status datagram. The sender is the untrusted phone: nothing here trusts a
//! length or a value. Format and ranges: docs/phone-telemetry.md.
#![forbid(unsafe_code)]

pub const PHONETEL_PORT: u16 = 9106;
pub const PHONETEL_MAX_LEN: usize = 400;

pub const PT_UPTIME: usize = 0;
pub const PT_BAT_LEVEL: usize = 1;
pub const PT_BAT_TEMP: usize = 2;
pub const PT_BAT_MV: usize = 3;
pub const PT_BAT_STATUS: usize = 4;
pub const PT_BAT_HEALTH: usize = 5;
pub const PT_RSRP: usize = 6;
pub const PT_RSRQ: usize = 7;
pub const PT_RSSNR: usize = 8;
pub const PT_HEAT: usize = 9;
pub const PT_FW: usize = 10;
pub const PT_HARD: usize = 11;
pub const PT_REG: usize = 12;
pub const PT_PLMN: usize = 13;
pub const PT_NETTYPE: usize = 14;
pub const PT_ROAMING: usize = 15;
pub const PT_NFIELDS: usize = 16;

/// Same layout as phonetel_t.
#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhoneTel {
    /// Bit per field.
    pub present: u32,
    pub v: [i32; PT_NFIELDS],
}

impl PhoneTel {
    pub fn has(&self, f: usize) -> bool {
        f < PT_NFIELDS && (self.present >> f) & 1 != 0
    }
}

// Key, minimum, maximum. The index is the PT_ value.
const FIELDS: [(&[u8], i32, i32); PT_NFIELDS] = [
    (b"up", 0, i32::MAX),
    (b"bl", 0, 100),
    (b"bt", -400, 1000),
    (b"bv", 2000, 5000),
    (b"bs", 1, 5),
    (b"bh", 1, 7),
    (b"rsrp", -199, 99),
    (b"rsrq", -199, 99),
    (b"rssnr", -199, 99),
    (b"heat", 0, 16),
    (b"fw", 0, 1),
    (b"hard", 0, 1),
    (b"reg", 0, 1),
    (b"plmn", 1000, 999_999),
    (b"nt", 0, 30),
    (b"roam", 0, 1),
];

const KEY_MAX: usize = 8;
const DIGITS_MAX: usize = 10;

struct Line<'a> {
    key: &'a [u8],
    val: i64,
    next: usize,
}

// Parses "key=number\n" at buf[pos]. The digit limit keeps the value inside i64.
fn line(buf: &[u8], pos: usize) -> Option<Line<'_>> {
    let mut i = pos;
    while let Some(c) = buf.get(i)
        && c.is_ascii_lowercase()
    {
        if i - pos == KEY_MAX {
            return None;
        }
        i += 1;
    }
    let key = buf.get(pos..i)?;
    if key.is_empty() || *buf.get(i)? != b'=' {
        return None;
    }
    i += 1;
    let neg = buf.get(i) == Some(&b'-');
    if neg {
        i += 1;
    }
    let mut digits = 0;
    let mut v: i64 = 0;
    while let Some(c) = buf.get(i)
        && c.is_ascii_digit()
    {
        if digits == DIGITS_MAX {
            return None;
        }
        digits += 1;
        v = v * 10 + i64::from(c - b'0');
        i += 1;
    }
    if digits == 0 || *buf.get(i)? != b'\n' {
        return None;
    }
    Some(Line {
        key,
        val: if neg { -v } else { v },
        next: i + 1,
    })
}

/// Parses a version 1 datagram. None on any syntax error or without the uptime field.
/// A field whose value is outside its range is left out.
pub fn parse(buf: &[u8]) -> Option<PhoneTel> {
    let (out, ok) = parse_partial(buf);
    ok.then_some(out)
}

// What phonetel_parse leaves in *out: on an error the fields read before it stay filled in.
pub(crate) fn parse_partial(buf: &[u8]) -> (PhoneTel, bool) {
    let mut out = PhoneTel {
        present: 0,
        v: [0; PT_NFIELDS],
    };
    let ok = parse_into(buf, &mut out);
    (out, ok)
}

fn parse_into(buf: &[u8], out: &mut PhoneTel) -> bool {
    if buf.is_empty() || buf.len() > PHONETEL_MAX_LEN {
        return false;
    }
    let Some(first) = line(buf, 0) else {
        return false;
    };
    if first.key != b"v" || first.val != 1 {
        return false;
    }
    let mut pos = first.next;
    let mut seen: u32 = 0;
    while pos < buf.len() {
        let Some(l) = line(buf, pos) else {
            return false;
        };
        pos = l.next;
        let Some(f) = FIELDS.iter().position(|(key, _, _)| *key == l.key) else {
            return false;
        };
        if (seen >> f) & 1 != 0 {
            return false;
        }
        seen |= 1 << f;
        let (_, min, max) = FIELDS[f];
        if l.val < i64::from(min) || l.val > i64::from(max) {
            continue;
        }
        out.present |= 1 << f;
        out.v[f] = l.val as i32;
    }
    out.has(PT_UPTIME)
}
