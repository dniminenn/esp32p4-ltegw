//! What the USB driver hands over while it runs. The driver cannot be called back from its own `Sink`, and the
//! tether answers frames through the driver, so results are noted here and handled once the driver returns. Frames
//! are not copied: they lie in the transfer the driver was given, and only their places in it are kept.
#![forbid(unsafe_code)]

use ltegw_usb::Sink;

const ITEMS: usize = 64;
/// The adb reader's reply buffer.
pub const STATUS_MAX: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item {
    /// A frame at `off..off + len` of the transfer named with [`Inbox::begin`].
    Frame {
        off: u16,
        len: u16,
    },
    Link {
        up: bool,
        mac: [u8; 6],
    },
}

pub struct Inbox {
    /// Where the transfer being handled starts in memory, and its length: only compared with, never read through.
    base: usize,
    span: usize,
    items: [Item; ITEMS],
    n: usize,
    status: [u8; STATUS_MAX],
    status_len: Option<usize>,
    /// Frames that did not fit.
    pub dropped: u32,
}

impl Default for Inbox {
    fn default() -> Self {
        Self::new()
    }
}

impl Inbox {
    pub const fn new() -> Inbox {
        Inbox {
            base: 0,
            span: 0,
            items: [Item::Frame { off: 0, len: 0 }; ITEMS],
            n: 0,
            status: [0; STATUS_MAX],
            status_len: None,
            dropped: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0 && self.status_len.is_none()
    }

    pub fn len(&self) -> usize {
        self.n
    }

    pub fn item(&self, i: usize) -> Option<Item> {
        self.items.get(..self.n)?.get(i).copied()
    }

    /// Names the transfer the driver is about to be given: frames it reports must lie inside `data`, and their
    /// places in it are what the items hold. An empty slice when the driver gets no transfer.
    pub fn begin(&mut self, data: &[u8]) {
        self.base = data.as_ptr().addr();
        self.span = data.len();
    }

    pub fn status(&self) -> Option<&[u8]> {
        self.status.get(..self.status_len?)
    }

    pub fn clear(&mut self) {
        self.n = 0;
        self.status_len = None;
    }

    fn add(&mut self, item: Item) -> bool {
        match self.items.get_mut(self.n) {
            Some(slot) => {
                *slot = item;
                self.n += 1;
                true
            }
            None => false,
        }
    }
}

impl Sink for Inbox {
    fn link(&mut self, up: bool, mac: [u8; 6]) {
        // A link change must never be lost: with the list full it takes the last frame's place.
        if !self.add(Item::Link { up, mac }) {
            if let Some(last) = self.items.last_mut() {
                *last = Item::Link { up, mac };
            }
            self.dropped = self.dropped.wrapping_add(1);
        }
    }

    fn frame(&mut self, frame: &[u8]) {
        // Where the frame lies in the transfer, when it does lie in it.
        let off = frame.as_ptr().addr().wrapping_sub(self.base);
        let inside = off <= self.span && frame.len() <= self.span - off;
        match (inside, u16::try_from(off), u16::try_from(frame.len())) {
            (true, Ok(off), Ok(len)) if self.n < ITEMS => {
                self.add(Item::Frame { off, len });
            }
            _ => self.dropped = self.dropped.wrapping_add(1),
        }
    }

    fn phone_status(&mut self, text: &[u8]) {
        let n = text.len().min(STATUS_MAX);
        if let (Some(d), Some(s)) = (self.status.get_mut(..n), text.get(..n)) {
            d.copy_from_slice(s);
            self.status_len = Some(n);
        }
    }
}
