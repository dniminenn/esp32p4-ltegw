//! Number formatting that matches C printf for the values the firmware prints.

use core::fmt;

/// `%.Nf` of num / den, from the exact binary value of the double the C computes, rounded half to even.
#[derive(Clone, Copy)]
pub struct Fixed {
    buf: [u8; 32],
    len: usize,
}

impl Fixed {
    fn push(&mut self, c: u8) {
        if let Some(d) = self.buf.get_mut(self.len) {
            *d = c;
            self.len += 1;
        }
    }

    pub fn as_str(&self) -> &str {
        self.buf
            .get(..self.len)
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("")
    }
}

impl fmt::Display for Fixed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Valid for decimals up to 6 and values below 2^40 in magnitude.
pub fn fixed(num: i64, den: u32, decimals: u32) -> Fixed {
    let q = if den == 0 {
        0.0
    } else {
        num as f64 / f64::from(den)
    };
    let bits = q.to_bits();
    let neg = bits >> 63 != 0;
    let exp = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1 << 52) - 1);
    let (m, e) = if exp == 0 {
        (frac, -1074)
    } else {
        (frac | (1 << 52), exp - 1075)
    };
    let pow = 10u128.pow(decimals.min(6));
    let n = u128::from(m) * pow;
    let mut scaled = if e >= 0 {
        n << e.min(40)
    } else {
        let s = e.unsigned_abs();
        if s >= 127 {
            0
        } else {
            let whole = n >> s;
            let rem = n & ((1u128 << s) - 1);
            let half = 1u128 << (s - 1);
            if rem > half || (rem == half && whole & 1 == 1) {
                whole + 1
            } else {
                whole
            }
        }
    };
    let mut out = Fixed {
        buf: [0; 32],
        len: 0,
    };
    if neg {
        out.push(b'-');
    }
    let int = scaled / pow;
    scaled %= pow;
    let mut digits = [0u8; 24];
    let mut nd = 0;
    let mut v = int;
    loop {
        if let Some(d) = digits.get_mut(nd) {
            *d = b'0' + (v % 10) as u8;
        }
        nd += 1;
        v /= 10;
        if v == 0 || nd == digits.len() {
            break;
        }
    }
    for d in digits.iter().take(nd).rev() {
        out.push(*d);
    }
    if decimals > 0 {
        out.push(b'.');
        let mut div = pow / 10;
        while div > 0 {
            out.push(b'0' + ((scaled / div) % 10) as u8);
            div /= 10;
        }
    }
    out
}

/// Collects formatted lines into a caller buffer. A line that does not fit is dropped whole and ends the output.
pub struct Lines<'a> {
    buf: &'a mut [u8],
    len: usize,
    full: bool,
}

struct Tmp {
    buf: [u8; 192],
    len: usize,
}

impl fmt::Write for Tmp {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        self.buf
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

impl<'a> Lines<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Lines {
            buf,
            len: 0,
            full: false,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// Appends the text of `args` as one unit.
    pub fn put(&mut self, args: fmt::Arguments<'_>) {
        use fmt::Write;
        if self.full {
            return;
        }
        let mut t = Tmp {
            buf: [0; 192],
            len: 0,
        };
        let fits = t.write_fmt(args).is_ok();
        let end = self.len + t.len;
        match (fits, t.buf.get(..t.len), self.buf.get_mut(self.len..end)) {
            (true, Some(src), Some(dst)) => {
                dst.copy_from_slice(src);
                self.len = end;
            }
            _ => self.full = true,
        }
    }
}
