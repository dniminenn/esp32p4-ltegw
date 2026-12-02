//! The handshake clock as the gateway drives it. A 1 Hz tick asks for a flash write (`persist_request`); a slow task does
//! it and calls `persist_done`. A wall-clock reading is applied on the next tick.

use ltegw_core::wgclock::WgClock;

// wgclock.rs rejects a wall time above this and then leaves wall_set alone.
const WALL_MAX_S: u64 = 0xff_ffff_ffff;

pub struct Clock {
    clk: WgClock,
    persist_req: Option<u64>,
    wall_req: Option<u64>,
    wall_set: bool,
    write_fail: u32,
}

impl Clock {
    /// No flash write yet. `stored_s` is the high-water mark from flash, `floor_s` the time_floor setting.
    pub fn new(stored_s: u64, floor_s: u64, mono_s: u64) -> Clock {
        Clock {
            clk: WgClock::new(stored_s, floor_s, mono_s),
            persist_req: None,
            wall_req: None,
            wall_set: false,
            write_fail: 0,
        }
    }

    /// gw_start: the first reservations are written before any handshake can be sent. `write` stores a mark and
    /// returns whether it is in flash. Tries up to five times.
    pub fn start(
        stored_s: u64,
        floor_s: u64,
        mono_s: u64,
        mut write: impl FnMut(u64) -> bool,
    ) -> Clock {
        let mut c = Clock::new(stored_s, floor_s, mono_s);
        for _ in 0..5 {
            let Some(v) = c.clk.need_persist(mono_s) else {
                break;
            };
            if write(v) {
                c.clk.persisted(v);
            } else {
                c.write_fail = c.write_fail.wrapping_add(1);
            }
        }
        c
    }

    /// Real time from a trusted source, Unix seconds. Applied on the next tick.
    pub fn set_wall(&mut self, unix_s: u64) {
        self.wall_req = Some(unix_s);
    }

    /// Once a second.
    pub fn tick(&mut self, mono_s: u64) {
        if let Some(w) = self.wall_req.take() {
            self.clk.set_wall(w, mono_s);
            self.wall_set |= w <= WALL_MAX_S;
        }
        if self.persist_req.is_none() {
            self.persist_req = self.clk.need_persist(mono_s);
        }
    }

    /// The mark to write to flash, while one is asked for.
    pub fn persist_request(&self) -> Option<u64> {
        self.persist_req
    }

    /// The slow task's answer. On failure the next tick asks again.
    pub fn persist_done(&mut self, ok: bool) {
        let Some(v) = self.persist_req.take() else {
            return;
        };
        if ok {
            self.clk.persisted(v);
        } else {
            self.write_fail = self.write_fail.wrapping_add(1);
        }
    }

    /// True while the current second is covered by flash.
    pub fn ready(&self, mono_s: u64) -> bool {
        self.clk.ready(mono_s)
    }

    pub fn wall_set(&self) -> bool {
        self.wall_set
    }

    pub fn write_failures(&self) -> u32 {
        self.write_fail
    }

    /// Next handshake timestamp (seconds, nanoseconds), strictly increasing.
    pub fn stamp(&mut self, mono_ns: u64) -> (u64, u32) {
        self.clk.stamp(mono_ns)
    }
}
