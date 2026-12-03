//! The tunnel's cipher steps spread over both cores. The gateway task owns the tunnel and prepares every transport
//! packet's job in arrival order; the job's cipher step runs here or on the worker task on the other core, which gets
//! a copy of the job as a message and answers with its result. Per direction a short window keeps the packets in
//! arrival order until each one's turn to be committed to the tunnel and sent on.
//!
//! The worker answers in the order it was given jobs, so results are matched against the oldest job it holds by
//! sequence number. Anything else, or silence past `WAIT_US`, gives the worker up for `BACKOFF_MS`: the packets it
//! holds are dropped, and the gateway runs single-core until then.
#![forbid(unsafe_code)]

use crate::fwd::PLAIN;
use crate::platform::Platform;
use crate::prof::{Prof, Stage};
use crate::vector::Engine;
use ltegw_core::tether::TETHER_HEADROOM;
use ltegw_ip::MAX_UDP_PAYLOAD;
use ltegw_wg::job::{JOB_HEADER, RESULT_HEADER};
use ltegw_wg::{DATA_HEADER, DATA_OVERHEAD, Job, RecvTicket, SendTicket, run_with};

/// Jobs at the worker at once; also the depth of each ring between the tasks.
pub const DEPTH: usize = 3;
/// Packets per direction between arrival and commit.
pub const WINDOW: usize = 6;
/// The sealed part of the largest datagram the IP stack delivers.
pub const SEALED_MAX: usize = MAX_UDP_PAYLOAD - DATA_HEADER;
/// The largest inner packet whose datagram the IP stack can send.
pub const INNER_MAX: usize = MAX_UDP_PAYLOAD - DATA_OVERHEAD;
/// The longest message either way: a job carrying the largest sealed datagram.
pub const MSG_MAX: usize = JOB_HEADER + SEALED_MAX;
/// One packet's room: the output of a cipher step done here, while it waits for its turn (a plaintext at
/// `TETHER_HEADROOM`, ready for the tether, or a datagram at 0). A job for the worker is written straight into the
/// worker's ring and keeps nothing here.
pub const SLOT: usize = PLAIN;
/// Where a result message is read, so that a plaintext lands at `TETHER_HEADROOM`.
pub const RX_AT: usize = TETHER_HEADROOM - RESULT_HEADER;
/// Smaller packets are cheaper to do here than to hand over.
pub const MIN_OFFLOAD: usize = 256;
/// The longest the gateway waits for the worker before giving it up.
pub const WAIT_US: u64 = 4_000;
pub const BACKOFF_MS: u64 = 5_000;

const _: () = {
    assert!(SLOT >= MSG_MAX && SLOT >= TETHER_HEADROOM + SEALED_MAX - 16);
    assert!(SLOT >= JOB_HEADER + INNER_MAX && SLOT >= MAX_UDP_PAYLOAD);
    assert!(PLAIN - RX_AT >= MSG_MAX);
    // The shim wipes the first 64 bytes of a job's ring slot, eight of them before the message: the header.
    assert!(JOB_HEADER + 8 <= 64);
};

/// The decrypting direction's slots. They live beside the forwarding state rather than in it, so a decrypted packet
/// can go out through the tether straight from its slot.
/// `N` bytes of which the one at 16 - `LEAD` (and so every sixteenth from there) sits at a 16-byte aligned
/// address. The vector unit writes a packet's cipher output only to an aligned address, and that output starts a
/// fixed number of bytes into each buffer: `LEAD` is chosen to put it on one.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Skewed<const LEAD: usize, const N: usize> {
    lead: [u8; LEAD],
    buf: [u8; N],
}

impl<const LEAD: usize, const N: usize> Skewed<LEAD, N> {
    pub const ZERO: Self = Skewed {
        lead: [0; LEAD],
        buf: [0; N],
    };
}

impl<const LEAD: usize, const N: usize> core::ops::Deref for Skewed<LEAD, N> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.buf
    }
}

impl<const LEAD: usize, const N: usize> core::ops::DerefMut for Skewed<LEAD, N> {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

/// A local open writes the inner packet `TETHER_HEADROOM` bytes in.
pub type DecBuf = Skewed<{ 16 - TETHER_HEADROOM % 16 }, SLOT>;
pub type DecBufs = [DecBuf; WINDOW];
/// A local seal writes the ciphertext after the sixteen-byte data header.
pub type EncBuf = Skewed<0, SLOT>;
const _: () = assert!(DATA_HEADER.is_multiple_of(16));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offload {
    /// The worker takes packets of `MIN_OFFLOAD` bytes or more that have others queued behind them.
    Auto,
    /// Every transport packet, while the worker is healthy and has room. For tests and measurements.
    Always,
    Never,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    Decrypt,
    Encrypt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// The cipher step ran here: the output's length, None when it failed.
    Done(Option<usize>),
    /// The worker has it under this sequence number.
    Worker { seq: u32 },
    /// The worker was given up on while it had it: dropped when its turn comes.
    Lost,
}

/// Packets of one direction in arrival order, in a ring of `WINDOW` slots.
pub struct Lane<T> {
    state: [State; WINDOW],
    ticket: [Option<T>; WINDOW],
    head: usize,
    n: usize,
}

impl<T: Copy> Lane<T> {
    const fn new() -> Lane<T> {
        Lane {
            state: [State::Done(None); WINDOW],
            ticket: [None; WINDOW],
            head: 0,
            n: 0,
        }
    }

    pub fn room(&self) -> bool {
        self.n < WINDOW
    }

    pub fn len(&self) -> usize {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    fn push(&mut self, t: T) -> Option<usize> {
        if !self.room() {
            return None;
        }
        let i = (self.head + self.n) % WINDOW;
        *self.ticket.get_mut(i)? = Some(t);
        *self.state.get_mut(i)? = State::Done(None);
        self.n += 1;
        Some(i)
    }

    fn set(&mut self, i: usize, s: State) {
        if let Some(x) = self.state.get_mut(i) {
            *x = s;
        }
    }

    fn lose(&mut self, i: usize) {
        if let Some(x) = self.state.get_mut(i)
            && let State::Worker { .. } = *x
        {
            *x = State::Lost;
        }
    }

    /// The oldest packet: its slot, state and ticket.
    pub fn head(&self) -> Option<(usize, State, T)> {
        if self.n == 0 {
            return None;
        }
        let i = self.head;
        Some((i, *self.state.get(i)?, (*self.ticket.get(i)?)?))
    }

    pub fn pop(&mut self) {
        if self.n > 0 {
            if let Some(t) = self.ticket.get_mut(self.head) {
                *t = None;
            }
            self.head = (self.head + 1) % WINDOW;
            self.n -= 1;
        }
    }
}

/// A job the worker holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Out {
    pub dir: Dir,
    pub slot: usize,
    pub seq: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PipeStats {
    /// Cipher steps run on the gateway's core (fallbacks included), then those whose result came back from the
    /// worker and was used; decrypting, encrypting.
    pub local: [u32; 2],
    pub worker: [u32; 2],
    /// Times the worker was given up on for not answering in time.
    pub timeouts: u32,
    /// Results for jobs already given up on, dropped.
    pub late: u32,
    /// Messages from the worker that were malformed or out of order; each one gives the worker up.
    pub bad: u32,
    /// Jobs the worker's buffer had no room for, done here.
    pub refused: u32,
    /// Packets dropped because the worker was given up on while it had them.
    pub lost: u32,
    /// Packets dropped because their direction's window was full.
    pub full: u32,
}

/// The worker as the gateway sees it: the jobs it holds, oldest first, and whether it may be used.
pub struct Link {
    out: [Option<Out>; DEPTH],
    head: usize,
    n: usize,
    seq: u32,
    pub started: bool,
    /// Given up on until then, on the gateway's millisecond clock.
    pub retry_at_ms: Option<u64>,
    pub stats: PipeStats,
}

impl Link {
    const fn new() -> Link {
        Link {
            out: [None; DEPTH],
            head: 0,
            n: 0,
            seq: 0,
            started: false,
            retry_at_ms: None,
            stats: PipeStats {
                local: [0; 2],
                worker: [0; 2],
                timeouts: 0,
                late: 0,
                bad: 0,
                refused: 0,
                lost: 0,
                full: 0,
            },
        }
    }

    pub fn usable(&self, now_ms: u64) -> bool {
        self.started && self.retry_at_ms.is_none_or(|t| now_ms >= t)
    }

    pub fn oldest(&self) -> Option<Out> {
        if self.n == 0 {
            return None;
        }
        *self.out.get(self.head)?
    }

    pub fn holds(&self) -> usize {
        self.n
    }

    fn pop(&mut self) {
        if self.n > 0 {
            self.head = (self.head + 1) % DEPTH;
            self.n -= 1;
        }
    }

    /// Encodes the job straight into the worker's next slot. No copy of it stays here.
    fn hand<P: Platform>(
        &mut self,
        p: &mut P,
        dir: Dir,
        slot: usize,
        job: &Job,
        input: &[u8],
    ) -> Option<State> {
        if self.n >= DEPTH {
            return None;
        }
        let seq = self.seq;
        if !p.worker_send(|msg| job.encode(seq, input, msg)) {
            self.stats.refused = self.stats.refused.wrapping_add(1);
            return None;
        }
        self.seq = seq.wrapping_add(1);
        let o = self.out.get_mut((self.head + self.n) % DEPTH)?;
        *o = Some(Out { dir, slot, seq });
        self.n += 1;
        Some(State::Worker { seq })
    }
}

/// Clears the key out of a job message.
pub fn wipe(buf: &mut [u8]) {
    let n = buf.len().min(JOB_HEADER);
    if let Some(h) = buf.get_mut(..n) {
        h.fill(0);
    }
}

/// True when `a` was issued before `b`.
pub fn before(a: u32, b: u32) -> bool {
    (b.wrapping_sub(a) as i32) > 0
}

pub struct Pipeline {
    pub dec: Lane<RecvTicket>,
    pub enc: Lane<SendTicket>,
    /// The encrypting direction's slots.
    pub enc_buf: [EncBuf; WINDOW],
    /// An inner packet padded for a local cipher step.
    pad: Skewed<0, INNER_MAX>,
    pub link: Link,
    /// Backlog hint for the packet being prepared: nonzero when more work is known to be queued.
    pub behind: usize,
    pub offload: Offload,
    /// The vector unit of the gateway's core, for the cipher steps run here.
    pub vector: Engine,
}

impl Default for Pipeline {
    fn default() -> Self {
        Self::new()
    }
}

impl Pipeline {
    pub const fn new() -> Pipeline {
        Pipeline {
            dec: Lane::new(),
            enc: Lane::new(),
            enc_buf: [EncBuf::ZERO; WINDOW],
            pad: Skewed::ZERO,
            link: Link::new(),
            behind: 0,
            offload: Offload::Auto,
            vector: Engine::new(),
        }
    }

    pub fn stats(&self) -> PipeStats {
        self.link.stats
    }

    pub fn idle(&self) -> bool {
        self.dec.is_empty() && self.enc.is_empty()
    }

    fn to_worker(&self, now_ms: u64, len: usize) -> bool {
        let wanted = match self.offload {
            Offload::Never => false,
            Offload::Always => true,
            Offload::Auto => len >= MIN_OFFLOAD && self.behind > 0,
        };
        wanted && self.link.usable(now_ms) && self.link.n < DEPTH
    }

    pub fn count_local(&mut self, dir: Dir) {
        let c = &mut self.link.stats.local[dir as usize];
        *c = c.wrapping_add(1);
    }

    fn full(&mut self) {
        self.link.stats.full = self.link.stats.full.wrapping_add(1);
    }

    /// Takes a received transport datagram's job: `sealed` is the datagram from `DATA_HEADER` on.
    #[allow(clippy::too_many_arguments)]
    pub fn open<P: Platform>(
        &mut self,
        p: &mut P,
        prof: &mut Prof,
        now_ms: u64,
        job: Job,
        ticket: RecvTicket,
        sealed: &[u8],
        bufs: &mut DecBufs,
    ) {
        let Some(i) = self.dec.push(ticket) else {
            return self.full();
        };
        if self.to_worker(now_ms, sealed.len())
            && let Some(st) = self.link.hand(p, Dir::Decrypt, i, &job, sealed)
        {
            return self.dec.set(i, st);
        }
        let Some(buf) = bufs.get_mut(i) else {
            return;
        };
        let m = Prof::mark(p);
        let r = buf
            .get_mut(TETHER_HEADROOM..)
            .and_then(|out| run_with(&mut self.vector.source(p), &job, sealed, out));
        prof.add(p, Stage::Decrypt, m);
        self.dec.set(i, State::Done(r));
        self.count_local(Dir::Decrypt);
    }

    /// Takes an inner packet's job for the tunnel, prepared with `inner.len()`.
    pub fn seal<P: Platform>(
        &mut self,
        p: &mut P,
        prof: &mut Prof,
        now_ms: u64,
        job: Job,
        ticket: SendTicket,
        inner: &[u8],
    ) {
        let Some(i) = self.enc.push(ticket) else {
            return self.full();
        };
        if self.to_worker(now_ms, inner.len())
            && let Some(st) = self.link.hand(p, Dir::Encrypt, i, &job, inner)
        {
            return self.enc.set(i, st);
        }
        let Some(buf) = self.enc_buf.get_mut(i) else {
            return;
        };
        let m = Prof::mark(p);
        let ks = &mut self.vector.source(p);
        let r = self.pad.get_mut(..job.input_len()).and_then(|pad| {
            let (data, zeros) = pad.split_at_mut_checked(inner.len())?;
            data.copy_from_slice(inner);
            zeros.fill(0);
            run_with(ks, &job, pad, buf)
        });
        prof.add(p, Stage::Encrypt, m);
        self.enc.set(i, State::Done(r));
        self.count_local(Dir::Encrypt);
    }

    /// Gives the worker up: every packet it holds is lost, and it is left alone until `now_ms + BACKOFF_MS`.
    pub fn give_up(&mut self, now_ms: u64) {
        while let Some(o) = self.link.oldest() {
            self.link.stats.lost = self.link.stats.lost.wrapping_add(1);
            match o.dir {
                Dir::Decrypt => self.dec.lose(o.slot),
                Dir::Encrypt => self.enc.lose(o.slot),
            }
            self.link.pop();
        }
        self.link.retry_at_ms = Some(now_ms.saturating_add(BACKOFF_MS));
    }

    /// The worker's oldest job came back done and was taken.
    pub fn answered(&mut self, dir: Dir) {
        self.link.pop();
        let c = &mut self.link.stats.worker[dir as usize];
        *c = c.wrapping_add(1);
    }
}
