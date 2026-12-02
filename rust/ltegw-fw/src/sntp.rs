//! SNTP client for `ntp_ip`, in place of lwIP's: one request at a time, an answer only counts when it carries our
//! request's transmit time back. Retries back off from 15 s; after a good answer the next request is in an hour.
#![forbid(unsafe_code)]

pub const PACKET: usize = 48;
const FIRST_MS: u64 = 2_000;
const RETRY_MS: u64 = 15_000;
const RETRY_MAX_MS: u64 = 600_000;
const INTERVAL_MS: u64 = 3_600_000;
// Seconds from 1900 to 1970.
const UNIX_OFFSET: u64 = 2_208_988_800;

pub struct Sntp {
    next_ms: u64,
    retry_ms: u64,
    nonce: Option<[u8; 8]>,
    pub sent: u32,
    pub answers: u32,
    pub rejected: u32,
}

impl Default for Sntp {
    fn default() -> Self {
        Self::new()
    }
}

impl Sntp {
    pub const fn new() -> Sntp {
        Sntp {
            next_ms: FIRST_MS,
            retry_ms: RETRY_MS,
            nonce: None,
            sent: 0,
            answers: 0,
            rejected: 0,
        }
    }

    pub fn due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_ms
    }

    /// Builds the request in `out` when one is due. `nonce` is 8 fresh random bytes.
    pub fn request(&mut self, now_ms: u64, nonce: [u8; 8], out: &mut [u8; PACKET]) -> bool {
        if !self.due(now_ms) {
            return false;
        }
        out.fill(0);
        out[0] = 0x23; // version 4, client
        out[40..48].copy_from_slice(&nonce);
        self.nonce = Some(nonce);
        self.next_ms = now_ms.saturating_add(self.retry_ms);
        self.retry_ms = (self.retry_ms * 2).min(RETRY_MAX_MS);
        self.sent = self.sent.wrapping_add(1);
        true
    }

    /// An answer from `ntp_ip`; the Unix time it gives when it is the answer to our request.
    pub fn input(&mut self, now_ms: u64, pkt: &[u8]) -> Option<u64> {
        let t = self.check(pkt);
        match t {
            Some(_) => {
                self.nonce = None;
                self.answers = self.answers.wrapping_add(1);
                self.retry_ms = RETRY_MS;
                self.next_ms = now_ms.saturating_add(INTERVAL_MS);
            }
            None => self.rejected = self.rejected.wrapping_add(1),
        }
        t
    }

    fn check(&self, pkt: &[u8]) -> Option<u64> {
        let nonce = self.nonce?;
        let head = pkt.get(..PACKET)?;
        let mode = head.first()? & 7;
        let stratum = *head.get(1)?;
        if mode != 4 || !(1..=15).contains(&stratum) || head.get(24..32)? != nonce {
            return None;
        }
        let secs = u64::from(u32::from_be_bytes(head.get(40..44)?.try_into().ok()?));
        if secs == 0 {
            return None;
        }
        // Era 1 starts in 2036.
        let secs = if secs < UNIX_OFFSET {
            secs + (1 << 32)
        } else {
            secs
        };
        Some(secs - UNIX_OFFSET)
    }
}
