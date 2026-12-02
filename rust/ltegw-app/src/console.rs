//! Serial console without I/O. Feed it bytes; it returns what to echo and, when a line completes, what to
//! do. The firmware performs the side effects and writes the replies below. The private key typed after `setkey` is
//! never echoed, and its buffer is overwritten as soon as it is decoded.
//!
//! Protocol: write `Console::prompt()` at start and after every event other than `Event::None`.

use crate::base64;
use crate::settings::{SetError, Settings};

pub const LINE_MAX_LEN: usize = 128;
pub const PROMPT: &str = "ltegw> ";
pub const KEY_PROMPT: &str = "private key (not shown): ";
pub const OK: &str = "ok\n";
pub const SET_ERROR: &str = "error: unknown key or bad value\n";
pub const GENKEY_EXISTS: &str = "error: a key exists; \"genkey replace\" overwrites it\n";
pub const GENKEY_FLASH: &str = "error: flash write failed\n";
pub const KEY_OK: &str = "\nok\n";
pub const KEY_ERROR: &str = "\nerror: not a 32-byte base64 key, or flash write failed\n";
pub const LINE_TOO_LONG: &str = "error: line too long\n";
pub const WIPE_OK: &str = "ok, restarting\n";
pub const HELP: &str = "commands: show | set <key> <value> | genkey [replace] | setkey | pubkey | status | reboot | wipe everything\n";

/// A private key read from the console. Debug shows nothing; the bytes are cleared on drop.
#[derive(PartialEq, Eq)]
pub struct PrivKey([u8; 32]);

impl PrivKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for PrivKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PrivKey(..)")
    }
}

impl Drop for PrivKey {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&self.0);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// The line is not finished.
    None,
    /// An empty line: only the prompt follows.
    Empty,
    /// Text to write.
    Print(&'static str),
    /// Write `show(...)`.
    Show,
    /// `Settings::set_stored`, then write `set_reply`.
    Set {
        key: &'a str,
        value: &'a str,
    },
    /// With a key present and no `replace`, write GENKEY_EXISTS. Otherwise generate: on success OK and the public
    /// key, else GENKEY_FLASH.
    GenKey {
        replace: bool,
    },
    /// Store the key. On success write KEY_OK and the public key, else KEY_ERROR. Clear the key after use.
    SetPrivate(PrivKey),
    /// Write the public key line.
    Pubkey,
    /// Log the status line when the gateway runs, else write `status_not_running`.
    Status,
    Reboot,
    /// Erase flash, write WIPE_OK, restart.
    Wipe,
}

/// Bytes to echo for one input byte, at most three.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Echo {
    buf: [u8; 3],
    len: usize,
}

impl Echo {
    const NONE: Echo = Echo {
        buf: [0; 3],
        len: 0,
    };

    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    fn of(b: &[u8]) -> Echo {
        let mut e = Echo::NONE;
        for (d, s) in e.buf.iter_mut().zip(b) {
            *d = *s;
            e.len += 1;
        }
        e
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Fed<'a> {
    pub echo: Echo,
    pub event: Event<'a>,
}

pub struct Console {
    line: [u8; LINE_MAX_LEN],
    n: usize,
    over: bool,
    key_mode: bool,
    dirty: bool,
}

impl Default for Console {
    fn default() -> Self {
        Self::new()
    }
}

impl Console {
    pub const fn new() -> Console {
        Console {
            line: [0; LINE_MAX_LEN],
            n: 0,
            over: false,
            key_mode: false,
            dirty: false,
        }
    }

    /// What to write when waiting for input: the prompt, or nothing while a key line is being read.
    pub fn prompt(&self) -> &'static str {
        if self.key_mode { "" } else { PROMPT }
    }

    fn wipe(&mut self) {
        self.line.fill(0);
        core::hint::black_box(&self.line);
        self.dirty = false;
    }

    pub fn feed(&mut self, b: u8) -> Fed<'_> {
        if self.dirty {
            self.wipe();
        }
        let quiet = self.key_mode;
        let mut echo = Echo::NONE;
        match b {
            b'\r' | b'\n' => {
                if !quiet {
                    echo = Echo::of(b"\n");
                }
                let (n, over) = (self.n, self.over);
                self.n = 0;
                self.over = false;
                let event = if quiet {
                    self.finish_key(n, over)
                } else {
                    self.finish_line(n, over)
                };
                return Fed { echo, event };
            }
            8 | 127 if self.n > 0 => {
                self.n -= 1;
                if let Some(c) = self.line.get_mut(self.n) {
                    *c = 0;
                }
                if !quiet {
                    echo = Echo::of(b"\x08 \x08");
                }
            }
            32..=126 => {
                if self.n < LINE_MAX_LEN - 1 {
                    if let Some(c) = self.line.get_mut(self.n) {
                        *c = b;
                    }
                    self.n += 1;
                    if !quiet {
                        echo = Echo::of(&[b]);
                    }
                } else {
                    self.over = true;
                }
            }
            _ => {}
        }
        Fed {
            echo,
            event: Event::None,
        }
    }

    // strtok(line, " "): runs of spaces separate words.
    fn words(b: Option<&[u8]>) -> impl Iterator<Item = &str> {
        let text = b.and_then(|b| core::str::from_utf8(b).ok()).unwrap_or("");
        text.split(' ').filter(|t| !t.is_empty())
    }

    fn finish_key(&mut self, n: usize, over: bool) -> Event<'_> {
        self.key_mode = false;
        let key = match (
            over,
            self.line
                .get(..n)
                .and_then(|b| core::str::from_utf8(b).ok()),
        ) {
            (false, Some(text)) => base64::decode32(text),
            _ => None,
        };
        self.wipe();
        match key {
            Some(k) => Event::SetPrivate(PrivKey(k)),
            None => Event::Print(KEY_ERROR),
        }
    }

    fn finish_line(&mut self, n: usize, over: bool) -> Event<'_> {
        if over {
            self.wipe();
            return Event::Print(LINE_TOO_LONG);
        }
        let setkey = Self::words(self.line.get(..n)).next() == Some("setkey");
        if setkey {
            self.key_mode = true;
            self.wipe();
            return Event::Print(KEY_PROMPT);
        }
        self.dirty = true;
        let mut toks = Self::words(self.line.get(..n));
        let (cmd, a, b) = (toks.next(), toks.next(), toks.next());
        match (cmd, a, b) {
            (None, _, _) => Event::Empty,
            (Some("show"), _, _) => Event::Show,
            (Some("set"), Some(key), Some(value)) => Event::Set { key, value },
            (Some("genkey"), a, _) => Event::GenKey {
                replace: a == Some("replace"),
            },
            (Some("pubkey"), _, _) => Event::Pubkey,
            (Some("status"), _, _) => Event::Status,
            (Some("wipe"), Some("everything"), _) => Event::Wipe,
            (Some("reboot"), _, _) => Event::Reboot,
            _ => Event::Print(HELP),
        }
    }
}

pub fn set_reply(r: &Result<(), SetError>) -> &'static str {
    if r.is_ok() { OK } else { SET_ERROR }
}

/// "pubkey=<base64>\n", or "pubkey=(no private key)\n" when the public key is not available.
pub fn pubkey_text(pubkey: Option<&[u8; 32]>, w: &mut impl FnMut(&str)) {
    w("pubkey=");
    match pubkey {
        Some(p) => w(core::str::from_utf8(&base64::encode32(p)).unwrap_or("")),
        None => w("(no private key)"),
    }
    w("\n");
}

/// The whole reply to `show`: every setting, the public key line, then "complete" or what is missing.
pub fn show(settings: &Settings, pubkey: Option<&[u8; 32]>, w: &mut impl FnMut(&str)) {
    for l in settings.lines() {
        w(l.as_str());
        w("\n");
    }
    pubkey_text(pubkey, w);
    w(settings.complete().err().unwrap_or("complete"));
    w("\n");
}

/// The reply to `status` when the gateway does not run.
pub fn status_not_running(settings: &Settings, w: &mut impl FnMut(&str)) {
    w("not running: ");
    w(settings.complete().err().unwrap_or("restart needed"));
    w("\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn type_line(c: &mut Console, s: &str) {
        for b in s.bytes() {
            let _ = c.feed(b);
        }
    }

    #[test]
    fn key_line_is_overwritten_after_use() {
        let mut c = Console::new();
        type_line(&mut c, "setkey\n");
        let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        type_line(&mut c, key);
        // part way: the text is held, with nothing echoed
        assert!(c.line.starts_with(key.as_bytes()));
        let f = c.feed(b'\n');
        assert!(matches!(f.event, Event::SetPrivate(_)));
        assert_eq!(f.echo.as_bytes(), b"");
        assert!(c.line.iter().all(|b| *b == 0));
    }

    #[test]
    fn rejected_and_overlong_key_lines_are_overwritten_too() {
        let mut c = Console::new();
        type_line(&mut c, "setkey\n");
        type_line(&mut c, &"A".repeat(300));
        let f = c.feed(b'\r');
        assert_eq!(f.event, Event::Print(KEY_ERROR));
        assert!(c.line.iter().all(|b| *b == 0));
        assert_eq!(c.prompt(), PROMPT);
    }

    #[test]
    fn backspaced_text_does_not_stay_in_the_buffer() {
        let mut c = Console::new();
        type_line(&mut c, "setkey\n");
        type_line(&mut c, "SECRET\x7f\x7f\x7f");
        assert!(c.line.iter().all(|b| *b == 0 || b"SEC".contains(b)));
        assert_eq!(c.line.iter().filter(|b| **b != 0).count(), 3);
    }
}
