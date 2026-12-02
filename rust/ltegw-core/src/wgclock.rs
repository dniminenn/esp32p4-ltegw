//! Clock for WireGuard handshake timestamps. It never repeats or goes back, across reboots and power cuts.
#![forbid(unsafe_code)]

/// Seconds reserved ahead in flash at a time.
pub const WGCLOCK_RESERVE_S: u64 = 86400;

// Keeps the TAI64 label far from overflow whatever a time source claims.
const WALL_MAX_S: u64 = 0xff_ffff_ffff;

/// Same layout as wgclock_t.
#[repr(C)]
#[derive(Clone, Debug)]
pub struct WgClock {
    pub(crate) base_s: u64,
    pub(crate) mono0_s: u64,
    pub(crate) persisted_s: u64,
    pub(crate) last_s: u64,
    pub(crate) last_ns: u32,
    pub(crate) wall_set: bool,
}

impl WgClock {
    pub fn new(stored_s: u64, floor_s: u64, mono_s: u64) -> Self {
        WgClock {
            base_s: stored_s.max(floor_s),
            mono0_s: mono_s,
            persisted_s: stored_s,
            last_s: 0,
            last_ns: 0,
            wall_set: false,
        }
    }

    // The sums wrap like the C unsigned arithmetic.
    fn now_s(&self, mono_s: u64) -> u64 {
        self.base_s
            .wrapping_add(mono_s.saturating_sub(self.mono0_s))
    }

    /// Real time from a trusted source. Moves the clock forward only.
    pub fn set_wall(&mut self, wall_s: u64, mono_s: u64) {
        let cur = self.now_s(mono_s);
        if wall_s > WALL_MAX_S {
            return;
        }
        if wall_s > cur {
            self.base_s = wall_s;
            self.mono0_s = mono_s;
        }
        self.wall_set = true;
    }

    /// The value to write to flash before the next stamp, None while the reservation is good.
    pub fn need_persist(&self, mono_s: u64) -> Option<u64> {
        let cur = self.now_s(mono_s);
        // Renew when less than a tenth of the reservation is left, so a slow flash write does not stall a handshake.
        if self.persisted_s > cur && self.persisted_s - cur > WGCLOCK_RESERVE_S / 10 {
            return None;
        }
        Some(cur.wrapping_add(WGCLOCK_RESERVE_S))
    }

    pub fn persisted(&mut self, value: u64) {
        if value > self.persisted_s {
            self.persisted_s = value;
        }
    }

    /// False while the current second is not yet covered by flash.
    pub fn ready(&self, mono_s: u64) -> bool {
        self.now_s(mono_s) < self.persisted_s
    }

    /// Next timestamp, strictly greater than every earlier one from this clock.
    pub fn stamp(&mut self, mono_ns: u64) -> (u64, u32) {
        let mut s = self.now_s(mono_ns / 1_000_000_000);
        let mut ns = (mono_ns % 1_000_000_000) as u32;
        if s < self.last_s || (s == self.last_s && ns <= self.last_ns) {
            s = self.last_s;
            ns = self.last_ns.wrapping_add(1);
            if ns >= 1_000_000_000 {
                ns = 0;
                s = s.wrapping_add(1);
            }
        }
        self.last_s = s;
        self.last_ns = ns;
        (s, ns)
    }
}

/// 12-byte TAI64N label for sec and nsec.
pub fn tai64n(sec: u64, nsec: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&0x4000_0000_0000_000a_u64.wrapping_add(sec).to_be_bytes());
    out[8..].copy_from_slice(&nsec.to_be_bytes());
    out
}
