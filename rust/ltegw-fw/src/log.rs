//! The log: lines in ESP-IDF's format, kept in a 16 KB ring for `/log` and handed to the board, which prints them
//! and keeps a copy that survives a restart. ESP-IDF's own lines are pulled in from the board before each line.
#![forbid(unsafe_code)]

use crate::platform::Platform;
use core::fmt::{self, Write};

pub const RING: usize = 16384;
/// The RTC copy of the previous boot.
pub const PREV: usize = 8192;
const LINE: usize = 256;
const PREV_HEAD: &[u8] = b"--- previous boot ---\n";
const THIS_HEAD: &[u8] = b"--- this boot ---\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Error,
    Warn,
    Info,
}

impl Level {
    pub fn letter(self) -> u8 {
        match self {
            Level::Error => b'E',
            Level::Warn => b'W',
            Level::Info => b'I',
        }
    }
}

struct Ring {
    buf: [u8; RING],
    head: usize,
    len: usize,
}

impl Ring {
    fn push(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if let Some(d) = self.buf.get_mut((self.head + self.len) % RING) {
                *d = b;
            }
            if self.len < RING {
                self.len += 1;
            } else {
                self.head = (self.head + 1) % RING;
            }
        }
    }
}

struct LineBuf {
    buf: [u8; LINE],
    n: usize,
}

impl Write for LineBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        // Room is kept for the newline; a longer line is cut.
        for &b in s.as_bytes() {
            if self.n + 1 >= LINE {
                break;
            }
            if let Some(d) = self.buf.get_mut(self.n) {
                *d = b;
                self.n += 1;
            }
        }
        Ok(())
    }
}

pub struct Log {
    ring: Ring,
    prev: [u8; PREV],
    prev_len: usize,
    line: LineBuf,
    idf: [u8; 512],
}

impl Default for Log {
    fn default() -> Self {
        Self::new()
    }
}

impl Log {
    pub const fn new() -> Log {
        Log {
            ring: Ring {
                buf: [0; RING],
                head: 0,
                len: 0,
            },
            prev: [0; PREV],
            prev_len: 0,
            line: LineBuf {
                buf: [0; LINE],
                n: 0,
            },
            idf: [0; 512],
        }
    }

    /// The buffer the board fills with the previous boot's log; then `set_prev_len`.
    pub fn prev_mut(&mut self) -> &mut [u8; PREV] {
        &mut self.prev
    }

    pub fn set_prev_len(&mut self, n: usize) {
        self.prev_len = n.min(PREV);
    }

    pub fn prev(&self) -> &[u8] {
        self.prev.get(..self.prev_len).unwrap_or(&[])
    }

    /// Takes the ESP-IDF lines the board captured since the last call.
    pub fn pull_idf<P: Platform>(&mut self, p: &mut P) {
        loop {
            let n = p.idf_log_drain(&mut self.idf).min(self.idf.len());
            if n == 0 {
                return;
            }
            self.ring.push(self.idf.get(..n).unwrap_or(&[]));
        }
    }

    /// One line, "I (uptime ms) tag: text".
    pub fn write<P: Platform>(
        &mut self,
        p: &mut P,
        level: Level,
        tag: &str,
        args: fmt::Arguments<'_>,
    ) {
        self.pull_idf(p);
        let ms = p.now_us() / 1000;
        self.line.n = 0;
        let _ = write!(self.line, "{} ({}) {}: ", level.letter() as char, ms, tag);
        let _ = self.line.write_fmt(args);
        let n = self.line.n;
        if let Some(d) = self.line.buf.get_mut(n) {
            *d = b'\n';
        }
        let text = self.line.buf.get(..n + 1).unwrap_or(&[]);
        self.ring.push(text);
        p.log_line(level.letter(), text);
    }

    /// The `/log` page: the previous boot's log under its heading, then as much of this boot's as fits, oldest
    /// first. Returns the length written.
    pub fn render(&self, out: &mut [u8]) -> usize {
        let mut at = 0;
        let mut put = |s: &[u8], at: &mut usize| {
            let n = s.len().min(out.len().saturating_sub(*at));
            if let (Some(d), Some(s)) = (out.get_mut(*at..*at + n), s.get(..n)) {
                d.copy_from_slice(s);
            }
            *at += n;
        };
        if self.prev_len > 0 {
            put(PREV_HEAD, &mut at);
            put(self.prev(), &mut at);
            if self.prev().last() != Some(&b'\n') {
                put(b"\n", &mut at);
            }
            put(THIS_HEAD, &mut at);
        }
        let r = &self.ring;
        let n = r.len.min(out.len().saturating_sub(at));
        let skip = r.len - n;
        for i in 0..n {
            if let (Some(d), Some(s)) = (out.get_mut(at + i), r.buf.get((r.head + skip + i) % RING))
            {
                *d = *s;
            }
        }
        at + n
    }
}

#[macro_export]
macro_rules! info {
    ($log:expr, $p:expr, $tag:expr, $($a:tt)*) => {
        $log.write($p, $crate::log::Level::Info, $tag, format_args!($($a)*))
    };
}

#[macro_export]
macro_rules! warn {
    ($log:expr, $p:expr, $tag:expr, $($a:tt)*) => {
        $log.write($p, $crate::log::Level::Warn, $tag, format_args!($($a)*))
    };
}

#[macro_export]
macro_rules! error {
    ($log:expr, $p:expr, $tag:expr, $($a:tt)*) => {
        $log.write($p, $crate::log::Level::Error, $tag, format_args!($($a)*))
    };
}
