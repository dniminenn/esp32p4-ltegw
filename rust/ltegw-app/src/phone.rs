//! Latest phone status (tether_telemetry and the freshness rule of gw_snapshot). Times are 64-bit milliseconds, so
//! a stale reading cannot become fresh again.

use ltegw_core::phonetel::{self, PT_NFIELDS, PhoneTel};

/// At most one status text is parsed per this many milliseconds.
pub const MIN_GAP_MS: u64 = 10_000;
/// A reading older than this is not reported.
pub const FRESH_MS: u64 = 180_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accept {
    Taken,
    /// Too soon after the last accepted one; ignored and not counted.
    TooSoon,
    /// Did not parse; counted.
    Rejected,
}

#[derive(Clone, Debug)]
pub struct PhoneStatus {
    tel: PhoneTel,
    at_ms: u64,
    any: bool,
    bad: u32,
}

impl Default for PhoneStatus {
    fn default() -> Self {
        Self::new()
    }
}

impl PhoneStatus {
    pub const fn new() -> Self {
        PhoneStatus {
            tel: PhoneTel {
                present: 0,
                v: [0; PT_NFIELDS],
            },
            at_ms: 0,
            any: false,
            bad: 0,
        }
    }

    /// Offers the text of a status datagram or of the adb reading.
    pub fn accept(&mut self, text: &[u8], now_ms: u64) -> Accept {
        if self.any && now_ms.saturating_sub(self.at_ms) < MIN_GAP_MS {
            return Accept::TooSoon;
        }
        match phonetel::parse(text) {
            Some(t) => {
                self.tel = t;
                self.at_ms = now_ms;
                self.any = true;
                Accept::Taken
            }
            None => {
                self.bad = self.bad.wrapping_add(1);
                Accept::Rejected
            }
        }
    }

    pub fn fresh(&self, now_ms: u64) -> bool {
        self.any && now_ms.saturating_sub(self.at_ms) < FRESH_MS
    }

    /// The latest reading, fresh or not.
    pub fn latest(&self) -> Option<&PhoneTel> {
        self.any.then_some(&self.tel)
    }

    /// The latest reading when it is fresh: what the metrics report.
    pub fn reading(&self, now_ms: u64) -> Option<PhoneTel> {
        self.fresh(now_ms).then(|| self.tel.clone())
    }

    pub fn rejects(&self) -> u32 {
        self.bad
    }
}
