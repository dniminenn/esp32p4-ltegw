//! Nothing else notices a phone whose USB side is healthy and whose network side is dead, or a device the port
//! reports but the driver never took up. The board is out of reach, so it power-cycles the port by itself, ever
//! less often while that does not help.
#![forbid(unsafe_code)]

/// How long the link may be up without a lease, or a lease without the gateway answering ARP, before the first
/// reset.
pub const DWELL_MIN_MS: u64 = 120_000;
/// How long a connected device may sit unclaimed by the driver before the first power cycle.
pub const IDLE_MIN_MS: u64 = 300_000;
/// The longest wait between two resets of the same kind.
pub const WAIT_MAX_MS: u64 = 1_800_000;
/// The gateway answered ARP this recently: the phone's network works.
const ALIVE_MS: u32 = 60_000;

/// What the supervisor sees once a second.
#[derive(Clone, Copy, Debug)]
pub struct Obs {
    /// The driver has a session that is up.
    pub up: bool,
    /// The driver has no session and is not tearing one down or backing off.
    pub idle: bool,
    /// The root port reports a device.
    pub connected: bool,
    /// The tether holds a lease.
    pub held: bool,
    /// Milliseconds since the phone's gateway answered ARP, `u32::MAX` if it never did.
    pub gw_age_ms: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    None,
    /// End the session: the link is up but useless.
    Reset(&'static str),
    /// Power-cycle the port of an idle driver.
    Recycle(&'static str),
}

#[derive(Clone, Copy, Debug)]
pub struct Supervisor {
    quiet_since: u64,
    held_since: Option<u64>,
    dwell_ms: u64,
    idle_since: u64,
    idle_wait_ms: u64,
}

impl Supervisor {
    pub const fn new(now_ms: u64) -> Self {
        Supervisor {
            quiet_since: now_ms,
            held_since: None,
            dwell_ms: DWELL_MIN_MS,
            idle_since: now_ms,
            idle_wait_ms: IDLE_MIN_MS,
        }
    }

    /// Call about once a second.
    pub fn step(&mut self, now_ms: u64, o: &Obs) -> Act {
        let idle = self.idle(now_ms, o);
        if idle != Act::None {
            return idle;
        }
        if !o.up {
            self.quiet_since = now_ms;
            self.held_since = None;
            return Act::None;
        }
        if !o.held {
            self.held_since = None;
            return self.expire(now_ms.saturating_sub(self.quiet_since), "no lease");
        }
        let since = *self.held_since.get_or_insert(now_ms);
        if o.gw_age_ms < ALIVE_MS {
            self.dwell_ms = DWELL_MIN_MS;
            self.quiet_since = now_ms;
            return Act::None;
        }
        // A gateway never heard from is silent since the lease began.
        let silent = u64::from(o.gw_age_ms).min(now_ms.saturating_sub(since));
        self.expire(silent, "gateway not answering")
    }

    fn expire(&mut self, bad_ms: u64, why: &'static str) -> Act {
        if bad_ms < self.dwell_ms {
            return Act::None;
        }
        self.dwell_ms = (self.dwell_ms * 2).min(WAIT_MAX_MS);
        self.held_since = None;
        Act::Reset(why)
    }

    fn idle(&mut self, now_ms: u64, o: &Obs) -> Act {
        if o.up {
            self.idle_wait_ms = IDLE_MIN_MS;
        }
        if !(o.idle && o.connected) {
            self.idle_since = now_ms;
            return Act::None;
        }
        if now_ms.saturating_sub(self.idle_since) < self.idle_wait_ms {
            return Act::None;
        }
        self.idle_since = now_ms;
        self.idle_wait_ms = (self.idle_wait_ms * 2).min(WAIT_MAX_MS);
        Act::Recycle("device connected but never taken up")
    }
}
