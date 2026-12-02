//! WireGuard initiator for one fixed peer, as a sans-IO state machine.
//!
//! No heap, no clock, no randomness of its own: the caller passes the time in milliseconds,
//! an [`Env`] for random bytes and handshake timestamps, and moves the datagrams.
//!
//! Transport data can also be handled in three steps, so the cipher can run on another core:
//! [`Tunnel::prepare_receive`] or [`Tunnel::prepare_send`] on the tunnel's owner, [`run`] anywhere
//! (its [`Job`] travels as a message, see [`job`]), then [`Tunnel::commit_receive`] or
//! [`Tunnel::commit_send`] on the owner in arrival order. [`Tunnel::receive`] and [`Tunnel::send`]
//! are those three steps in one call. [`run_with`] and [`work_with`] take the ChaCha20 keystream
//! from a `ltegw_aead::Keystream` the caller supplies.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

mod aead;
mod crypto;
pub mod job;
mod replay;
#[cfg(test)]
mod tests;

use zeroize::{Zeroize, Zeroizing};

pub use job::{DATA_HEADER, Job, Kind, Outcome, run, run_with, work, work_with};
pub use replay::WINDOW as REPLAY_WINDOW;

pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
pub const REKEY_AFTER_TIME_MS: u64 = 120_000;
pub const REJECT_AFTER_TIME_MS: u64 = 180_000;
pub const REKEY_TIMEOUT_MS: u64 = 5_000;
pub const REKEY_JITTER_MAX_MS: u64 = 333;
pub const KEEPALIVE_TIMEOUT_MS: u64 = 10_000;
pub const COOKIE_LIFETIME_MS: u64 = 120_000;
/// A packet received on the current session at this age asks for a new handshake (165 s).
pub const REKEY_ON_RECEIVE_MS: u64 = REJECT_AFTER_TIME_MS - KEEPALIVE_TIMEOUT_MS - REKEY_TIMEOUT_MS;
/// Data sent and nothing authenticated back for this long: the peer lost the session (15 s).
pub const DEAD_SESSION_MS: u64 = KEEPALIVE_TIMEOUT_MS + REKEY_TIMEOUT_MS;

pub const INITIATION_LEN: usize = 148;
pub const RESPONSE_LEN: usize = 92;
pub const COOKIE_REPLY_LEN: usize = 64;
pub const KEEPALIVE_LEN: usize = 32;
/// Header and tag around the padded inner packet.
pub const DATA_OVERHEAD: usize = 32;

const TYPE_INITIATION: u32 = 1;
const TYPE_RESPONSE: u32 = 2;
const TYPE_COOKIE: u32 = 3;
const TYPE_DATA: u32 = 4;

/// Datagram size for an inner packet of `inner_len` bytes.
pub const fn data_len(inner_len: usize) -> usize {
    (inner_len.saturating_add(15) & !15).saturating_add(DATA_OVERHEAD)
}

/// The tunnel's settings. Zeroized on drop.
pub struct Config {
    pub private_key: [u8; 32],
    pub peer_public: [u8; 32],
    /// None is the protocol's all-zero key.
    pub preshared: Option<[u8; 32]>,
    /// The only inner source address accepted from the peer.
    pub allowed_src: [u8; 4],
    /// Persistent keepalive in seconds, 0 for off.
    pub keepalive_s: u16,
}

impl Drop for Config {
    fn drop(&mut self) {
        self.private_key.zeroize();
        if let Some(p) = self.preshared.as_mut() {
            p.zeroize();
        }
    }
}

/// What the tunnel needs from the platform.
pub trait Env {
    /// Cryptographically secure random bytes.
    fn random(&mut self, out: &mut [u8]);
    /// TAI64N timestamp, strictly greater than every one returned before for this key, across reboots.
    fn tai64n(&mut self) -> [u8; 12];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    ZeroPrivateKey,
    /// Equal to our own public key, or a low-order point.
    BadPeerKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Received {
    /// Accepted with nothing to deliver: a cookie reply, or a completed handshake whose
    /// confirmation did not fit in `out` and will come from the next `tick`.
    Nothing,
    /// An inner IPv4 packet is in `out[..n]`, trimmed to its header's total length.
    Packet(usize),
    Keepalive,
    /// A handshake completed: send `out[..n]` to the peer now to confirm the session.
    Reply(usize),
    Error(RecvError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvError {
    /// Unknown type, nonzero reserved bytes, or a length wrong for the type.
    Malformed,
    /// A handshake initiation: this side never answers one.
    Initiation,
    BadMac,
    /// No pending handshake or live session with that receiver index.
    UnknownIndex,
    AuthFailed,
    Replay,
    /// The session is past REJECT_AFTER_TIME.
    Expired,
    /// Counter at or above REJECT_AFTER_MESSAGES.
    CounterLimit,
    BufferTooSmall,
    /// Authenticated, but not an IPv4 packet.
    NotIpv4,
    /// Authenticated IPv4 whose length fields disagree with the plaintext.
    BadLength,
    /// Authenticated IPv4 from a source other than `allowed_src`.
    BadSource,
    /// Committed after its session was replaced or expired.
    Replaced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// No usable session; drop the packet. A handshake starts on the next tick if none is under way.
    NoSession,
    BufferTooSmall,
    Empty,
    /// Longer than the cipher step takes in one job (`job::MAX_BODY` once padded).
    TooLong,
    /// Committed after its session was replaced or expired; the datagram must not be sent.
    Replaced,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// New handshakes begun, retransmissions not counted.
    pub handshakes_started: u64,
    /// Initiation messages written, retransmissions included.
    pub initiations_sent: u64,
    pub handshakes_completed: u64,
    pub cookies_received: u64,
    pub rx_packets: u64,
    pub rx_keepalives: u64,
    pub tx_packets: u64,
    pub tx_keepalives: u64,
    /// Bad mac1, failed AEAD or DH.
    pub auth_failures: u64,
    pub replays: u64,
    /// Malformed outer or inner packets.
    pub malformed: u64,
    pub bad_source: u64,
    /// Everything else refused: initiations, unknown index, expired session, counter limit, small buffer.
    pub dropped: u64,
    /// Jobs dropped at commit because their session was replaced or expired meanwhile.
    pub replaced: u64,
}

struct Identity {
    private: [u8; 32],
    public: [u8; 32],
    peer: [u8; 32],
    psk: [u8; 32],
    static_static: [u8; 32],
    initial_chain: [u8; 32],
    initial_hash: [u8; 32],
    mac1_to_peer: [u8; 32],
    mac1_to_us: [u8; 32],
    cookie_key: [u8; 32],
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.private.zeroize();
        self.psk.zeroize();
        self.static_static.zeroize();
    }
}

/// Our initiation waiting for its response.
struct Handshake {
    valid: bool,
    local_index: u32,
    ephemeral: [u8; 32],
    hash: [u8; 32],
    chain: [u8; 32],
    mac1: [u8; 16],
    cookie_taken: bool,
    retry_at: u64,
}

impl Handshake {
    const fn empty() -> Self {
        Handshake {
            valid: false,
            local_index: 0,
            ephemeral: [0; 32],
            hash: [0; 32],
            chain: [0; 32],
            mac1: [0; 16],
            cookie_taken: false,
            retry_at: 0,
        }
    }

    fn clear(&mut self) {
        self.valid = false;
        self.local_index = 0;
        self.ephemeral.zeroize();
        self.hash.zeroize();
        self.chain.zeroize();
        self.mac1 = [0; 16];
        self.cookie_taken = false;
        self.retry_at = 0;
    }
}

impl Drop for Handshake {
    fn drop(&mut self) {
        self.clear();
    }
}

struct Keypair {
    valid: bool,
    /// Which session this is; never reused, so a commit can tell its session from a later one.
    generation: u64,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    local_index: u32,
    remote_index: u32,
    created_ms: u64,
    send_counter: u64,
    replay: replay::Window,
}

impl Keypair {
    const fn empty() -> Self {
        Keypair {
            valid: false,
            generation: 0,
            send_key: [0; 32],
            recv_key: [0; 32],
            local_index: 0,
            remote_index: 0,
            created_ms: 0,
            send_counter: 0,
            replay: replay::Window::new(),
        }
    }

    fn clear(&mut self) {
        self.valid = false;
        self.generation = 0;
        self.send_key.zeroize();
        self.recv_key.zeroize();
        self.local_index = 0;
        self.remote_index = 0;
        self.created_ms = 0;
        self.send_counter = 0;
        self.replay.reset();
    }

    fn age(&self, now: u64) -> u64 {
        now.saturating_sub(self.created_ms)
    }

    fn can_send(&self, now: u64) -> bool {
        self.valid
            && self.age(now) < REJECT_AFTER_TIME_MS
            && self.send_counter < REJECT_AFTER_MESSAGES
    }
}

impl Drop for Keypair {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Sequential reads of fixed-size fields; a short input gives None, never a panic.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self) -> Option<&'a [u8; N]> {
        let (a, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(a)
    }

    fn u32(&mut self) -> Option<u32> {
        self.take::<4>().map(|b| u32::from_le_bytes(*b))
    }
}

struct Writer<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl Writer<'_> {
    fn put(&mut self, src: &[u8]) -> Option<()> {
        let end = self.len.checked_add(src.len())?;
        self.buf.get_mut(self.len..end)?.copy_from_slice(src);
        self.len = end;
        Some(())
    }

    fn written(&self) -> Option<&[u8]> {
        self.buf.get(..self.len)
    }
}

/// Returns the IPv4 total length after checking the header against the plaintext.
fn check_ipv4(p: &[u8], allowed_src: [u8; 4]) -> Result<usize, RecvError> {
    let h = p.first_chunk::<20>().ok_or(RecvError::NotIpv4)?;
    if h[0] >> 4 != 4 {
        return Err(RecvError::NotIpv4);
    }
    let ihl = usize::from(h[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([h[2], h[3]]));
    if ihl < 20 || total < ihl || total > p.len() {
        return Err(RecvError::BadLength);
    }
    if [h[12], h[13], h[14], h[15]] != allowed_src {
        return Err(RecvError::BadSource);
    }
    Ok(total)
}

pub struct Tunnel {
    id: Identity,
    allowed_src: [u8; 4],
    keepalive_ms: u64,
    hs: Handshake,
    a: Keypair,
    b: Keypair,
    current_is_a: bool,
    cookie: [u8; 16],
    cookie_at: Option<u64>,
    last_initiation: Option<u64>,
    want_handshake: bool,
    /// No transport message has been sent on the newest session yet.
    confirm_pending: bool,
    last_sent: Option<u64>,
    unanswered_since: Option<u64>,
    passive_keepalive_at: Option<u64>,
    last_handshake: Option<u64>,
    /// Generation of the newest session.
    generation: u64,
    stats: Stats,
}

/// What `prepare_receive` made of a datagram.
pub enum Incoming {
    /// Transport data: run the job on `datagram[DATA_HEADER..]`, then commit the ticket.
    Open(Job, RecvTicket),
    /// Anything else, handled in full as `receive` would.
    Done(Received),
}

/// Finds a received job's session again at commit. Holds no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecvTicket {
    generation: u64,
    counter: u64,
    len: usize,
}

impl RecvTicket {
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Length of the plaintext the cipher step returns.
    pub fn plain_len(&self) -> usize {
        self.len.saturating_sub(job::TAG_LEN)
    }
}

/// Finds a sent job's session again at commit. Holds no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendTicket {
    generation: u64,
    counter: u64,
    len: usize,
    data: bool,
}

impl SendTicket {
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Length of the datagram the cipher step writes.
    pub fn datagram_len(&self) -> usize {
        self.len + DATA_OVERHEAD
    }
}

impl Tunnel {
    pub fn new(cfg: &Config) -> Result<Self, ConfigError> {
        if cfg.private_key == [0; 32] {
            return Err(ConfigError::ZeroPrivateKey);
        }
        let public = crypto::public_key(&cfg.private_key);
        if public == cfg.peer_public {
            return Err(ConfigError::BadPeerKey);
        }
        let ss = crypto::dh(&cfg.private_key, &cfg.peer_public).ok_or(ConfigError::BadPeerKey)?;
        let initial_chain = crypto::hash(&[crypto::CONSTRUCTION]);
        let h0 = crypto::hash(&[&initial_chain, crypto::IDENTIFIER]);
        Ok(Tunnel {
            id: Identity {
                private: cfg.private_key,
                public,
                peer: cfg.peer_public,
                psk: cfg.preshared.unwrap_or([0; 32]),
                static_static: *ss,
                initial_chain,
                initial_hash: crypto::hash(&[&h0, &cfg.peer_public]),
                mac1_to_peer: crypto::hash(&[crypto::LABEL_MAC1, &cfg.peer_public]),
                mac1_to_us: crypto::hash(&[crypto::LABEL_MAC1, &public]),
                cookie_key: crypto::hash(&[crypto::LABEL_COOKIE, &cfg.peer_public]),
            },
            allowed_src: cfg.allowed_src,
            keepalive_ms: u64::from(cfg.keepalive_s) * 1000,
            hs: Handshake::empty(),
            a: Keypair::empty(),
            b: Keypair::empty(),
            current_is_a: true,
            cookie: [0; 16],
            cookie_at: None,
            last_initiation: None,
            want_handshake: false,
            confirm_pending: false,
            last_sent: None,
            unanswered_since: None,
            passive_keepalive_at: None,
            last_handshake: None,
            generation: 0,
            stats: Stats::default(),
        })
    }

    pub fn public_key(private: &[u8; 32]) -> [u8; 32] {
        crypto::public_key(private)
    }

    /// True while there is a session to send on. Expiry is applied by `tick`.
    pub fn is_up(&self) -> bool {
        self.current().valid
    }

    /// When the last handshake completed, on the caller's clock.
    pub fn last_handshake_ms(&self) -> Option<u64> {
        self.last_handshake
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Call often (every 100 to 400 ms). Writes at most one datagram for the peer into `out`
    /// (148 bytes covers every case) and returns its length.
    pub fn tick(&mut self, now_ms: u64, env: &mut impl Env, out: &mut [u8]) -> Option<usize> {
        let now = now_ms;
        self.expire(now);
        if let Some(t) = self.unanswered_since
            && now.saturating_sub(t) >= DEAD_SESSION_MS
        {
            self.unanswered_since = None;
            self.want_handshake = true;
        }

        let initiate = if self.hs.valid {
            now >= self.hs.retry_at
        } else {
            (!self.current().valid || self.want_handshake)
                && self
                    .last_initiation
                    .is_none_or(|t| now.saturating_sub(t) >= REKEY_TIMEOUT_MS)
        };
        if initiate {
            return self.write_initiation(now, env, out);
        }

        if self.current().can_send(now) {
            let persistent = self.keepalive_ms > 0
                && self
                    .last_sent
                    .is_none_or(|t| now.saturating_sub(t) >= self.keepalive_ms);
            let passive = self.passive_keepalive_at.is_some_and(|t| now >= t);
            if self.confirm_pending || persistent || passive {
                return self.keepalive(now, out).ok();
            }
        }
        None
    }

    /// Handles one datagram from the peer. Anything that does not authenticate leaves the
    /// tunnel's state as it was, apart from the stats.
    pub fn receive(&mut self, now_ms: u64, datagram: &[u8], out: &mut [u8]) -> Received {
        let (job, ticket) = match self.prepare_receive(now_ms, datagram, out) {
            Incoming::Done(r) => return r,
            Incoming::Open(job, ticket) => (job, ticket),
        };
        let Some(plain) = out.get_mut(..ticket.plain_len()) else {
            return self.refuse(RecvError::BufferTooSmall);
        };
        let sealed = datagram.get(DATA_HEADER..).unwrap_or(&[]);
        let opened = run(&job, sealed, plain).is_some();
        drop(job);
        self.commit_receive(now_ms, ticket, opened.then_some(&*plain))
    }

    /// Step one of `receive`. Handshake messages, cookies and every refusal are handled here in full (a reply is
    /// written to `out`); transport data becomes a job. Changes nothing but the stats until the commit.
    pub fn prepare_receive(&mut self, now_ms: u64, datagram: &[u8], out: &mut [u8]) -> Incoming {
        match self.prepare_inner(now_ms, datagram, out) {
            Ok(i) => i,
            Err(e) => Incoming::Done(self.refuse(e)),
        }
    }

    /// Step three of `receive`, in arrival order: `opened` is the plaintext the cipher step returned, None when it
    /// failed. The replay window is checked and updated here, after authentication.
    pub fn commit_receive(
        &mut self,
        now_ms: u64,
        ticket: RecvTicket,
        opened: Option<&[u8]>,
    ) -> Received {
        match self.commit_inner(now_ms, ticket, opened) {
            Ok(r) => r,
            Err(e) => self.refuse(e),
        }
    }

    fn refuse(&mut self, e: RecvError) -> Received {
        let s = &mut self.stats;
        let c = match e {
            RecvError::BadMac | RecvError::AuthFailed => &mut s.auth_failures,
            RecvError::Replay => &mut s.replays,
            RecvError::Malformed | RecvError::NotIpv4 | RecvError::BadLength => &mut s.malformed,
            RecvError::BadSource => &mut s.bad_source,
            RecvError::Replaced => &mut s.replaced,
            RecvError::Initiation
            | RecvError::UnknownIndex
            | RecvError::Expired
            | RecvError::CounterLimit
            | RecvError::BufferTooSmall => &mut s.dropped,
        };
        *c = c.wrapping_add(1);
        Received::Error(e)
    }

    /// Encrypts one inner IPv4 packet into `out`, which needs `data_len(inner.len())` bytes. Packets longer than
    /// `job::MAX_BODY` are refused.
    pub fn send(&mut self, now_ms: u64, inner: &[u8], out: &mut [u8]) -> Result<usize, SendError> {
        if inner.is_empty() {
            return Err(SendError::Empty);
        }
        self.check_send(now_ms, inner.len())?;
        let total = data_len(inner.len());
        if out.len() < total {
            return Err(SendError::BufferTooSmall);
        }
        let (job, ticket) = self.prepare_send(now_ms, inner.len())?;
        let mut padded = [0u8; job::MAX_BODY];
        let input = padded
            .get_mut(..job.input_len())
            .ok_or(SendError::TooLong)?;
        input
            .get_mut(..inner.len())
            .ok_or(SendError::TooLong)?
            .copy_from_slice(inner);
        let sealed = run(&job, input, out).is_some();
        drop(job);
        padded.zeroize();
        self.commit_send(now_ms, ticket, sealed)?;
        Ok(total)
    }

    /// Step one of `send`: picks the current session and takes the next counter, so jobs must be prepared in the
    /// order their datagrams are to leave. The job's input is the inner packet padded to `job.input_len()`.
    pub fn prepare_send(
        &mut self,
        now_ms: u64,
        inner_len: usize,
    ) -> Result<(Job, SendTicket), SendError> {
        if inner_len == 0 {
            return Err(SendError::Empty);
        }
        self.check_send(now_ms, inner_len)?;
        Ok(self.prepare_seal(now_ms, inner_len, true))
    }

    /// Step three of `send`, in order: `sealed` says whether the cipher step wrote the datagram. On Ok the datagram
    /// may leave; on an error it must be dropped.
    pub fn commit_send(
        &mut self,
        now_ms: u64,
        ticket: SendTicket,
        sealed: bool,
    ) -> Result<(), SendError> {
        let current = self.current().generation;
        if self.session(ticket.generation).is_none() {
            self.stats.replaced = self.stats.replaced.wrapping_add(1);
            return Err(SendError::Replaced);
        }
        if !sealed {
            self.stats.dropped = self.stats.dropped.wrapping_add(1);
            return Err(SendError::BufferTooSmall);
        }
        self.last_sent = Some(now_ms);
        self.passive_keepalive_at = None;
        // Only a message on the newest session confirms it.
        if ticket.generation == current {
            self.confirm_pending = false;
        }
        if ticket.data {
            self.unanswered_since.get_or_insert(now_ms);
            self.stats.tx_packets = self.stats.tx_packets.wrapping_add(1);
        } else {
            self.stats.tx_keepalives = self.stats.tx_keepalives.wrapping_add(1);
        }
        Ok(())
    }

    fn check_send(&mut self, now: u64, inner_len: usize) -> Result<(), SendError> {
        if !self.current().can_send(now) {
            self.want_handshake = true;
            return Err(SendError::NoSession);
        }
        if inner_len
            .checked_add(15)
            .is_none_or(|n| n & !15 > job::MAX_BODY)
        {
            return Err(SendError::TooLong);
        }
        Ok(())
    }

    /// Takes the next counter of the current session, which `check_send` found usable.
    fn prepare_seal(&mut self, now: u64, inner_len: usize, data: bool) -> (Job, SendTicket) {
        let padded = (inner_len + 15) & !15;
        let kp = self.current_mut();
        let counter = kp.send_counter;
        kp.send_counter += 1;
        let job = Job::new(
            Kind::Seal,
            &kp.send_key,
            counter,
            kp.remote_index,
            padded as u32,
        );
        let ticket = SendTicket {
            generation: kp.generation,
            counter,
            len: padded,
            data,
        };
        if kp.send_counter >= REKEY_AFTER_MESSAGES || kp.age(now) >= REKEY_AFTER_TIME_MS {
            self.want_handshake = true;
        }
        (job, ticket)
    }

    /// An empty transport message on the current session, in one call.
    fn keepalive(&mut self, now: u64, out: &mut [u8]) -> Result<usize, SendError> {
        if !self.current().can_send(now) {
            return Err(SendError::NoSession);
        }
        let out = out
            .get_mut(..KEEPALIVE_LEN)
            .ok_or(SendError::BufferTooSmall)?;
        let (job, ticket) = self.prepare_seal(now, 0, false);
        let sealed = run(&job, &[], out).is_some();
        drop(job);
        self.commit_send(now, ticket, sealed)?;
        Ok(KEEPALIVE_LEN)
    }

    /// The valid session of that generation.
    fn session(&mut self, generation: u64) -> Option<&mut Keypair> {
        if generation == 0 {
            return None;
        }
        if self.a.valid && self.a.generation == generation {
            Some(&mut self.a)
        } else if self.b.valid && self.b.generation == generation {
            Some(&mut self.b)
        } else {
            None
        }
    }

    fn current(&self) -> &Keypair {
        if self.current_is_a { &self.a } else { &self.b }
    }

    fn current_mut(&mut self) -> &mut Keypair {
        if self.current_is_a {
            &mut self.a
        } else {
            &mut self.b
        }
    }

    fn previous_mut(&mut self) -> &mut Keypair {
        if self.current_is_a {
            &mut self.b
        } else {
            &mut self.a
        }
    }

    fn expire(&mut self, now: u64) {
        for kp in [&mut self.a, &mut self.b] {
            if kp.valid
                && (kp.age(now) >= REJECT_AFTER_TIME_MS || kp.send_counter >= REJECT_AFTER_MESSAGES)
            {
                kp.clear();
            }
        }
        if self
            .cookie_at
            .is_some_and(|t| now.saturating_sub(t) >= COOKIE_LIFETIME_MS)
        {
            self.cookie.zeroize();
            self.cookie_at = None;
        }
    }

    fn index_in_use(&self, i: u32) -> bool {
        (self.a.valid && self.a.local_index == i) || (self.b.valid && self.b.local_index == i)
    }

    fn write_initiation(&mut self, now: u64, env: &mut impl Env, out: &mut [u8]) -> Option<usize> {
        let out = out.get_mut(..INITIATION_LEN)?;
        let id = &self.id;

        let mut eph = Zeroizing::new([0u8; 32]);
        env.random(&mut eph[..]);
        let e_pub = crypto::public_key(&eph);
        let mut chain = Zeroizing::new(id.initial_chain);
        let mut key = Zeroizing::new([0u8; 32]);
        crypto::mix(&mut chain, &e_pub, None, None);
        let mut hash = crypto::hash(&[&id.initial_hash, &e_pub]);

        let es = crypto::dh(&eph, &id.peer)?;
        crypto::mix(&mut chain, &es[..], Some(&mut *key), None);
        let mut enc_static = id.public;
        let static_tag = crypto::seal(&key, 0, &hash, &mut enc_static)?;
        hash = crypto::hash(&[&hash, &enc_static, &static_tag]);

        crypto::mix(&mut chain, &id.static_static, Some(&mut *key), None);
        let mut enc_time = env.tai64n();
        let time_tag = crypto::seal(&key, 0, &hash, &mut enc_time)?;
        hash = crypto::hash(&[&hash, &enc_time, &time_tag]);

        let mut ib = [0u8; 4];
        env.random(&mut ib);
        let mut index = u32::from_le_bytes(ib);
        // At most two indices are in use, so this ends within two steps.
        while self.index_in_use(index) {
            index = index.wrapping_add(1);
        }

        let mut w = Writer { buf: out, len: 0 };
        w.put(&TYPE_INITIATION.to_le_bytes())?;
        w.put(&index.to_le_bytes())?;
        w.put(&e_pub)?;
        w.put(&enc_static)?;
        w.put(&static_tag)?;
        w.put(&enc_time)?;
        w.put(&time_tag)?;
        let mac1 = crypto::mac(&self.id.mac1_to_peer, w.written()?)?;
        w.put(&mac1)?;
        let mac2 = match self.cookie_at {
            Some(t) if now.saturating_sub(t) < COOKIE_LIFETIME_MS => {
                crypto::mac(&self.cookie, w.written()?)?
            }
            _ => [0; 16],
        };
        w.put(&mac2)?;

        let mut jb = [0u8; 2];
        env.random(&mut jb);
        let jitter = u64::from(u16::from_le_bytes(jb)) % (REKEY_JITTER_MAX_MS + 1);

        if !self.hs.valid {
            self.stats.handshakes_started = self.stats.handshakes_started.wrapping_add(1);
        }
        self.stats.initiations_sent = self.stats.initiations_sent.wrapping_add(1);
        let hs = &mut self.hs;
        hs.clear();
        hs.valid = true;
        hs.local_index = index;
        hs.ephemeral = *eph;
        hs.hash = hash;
        hs.chain = *chain;
        hs.mac1 = mac1;
        hs.retry_at = now.saturating_add(REKEY_TIMEOUT_MS + jitter);
        self.last_initiation = Some(now);
        self.want_handshake = false;
        Some(INITIATION_LEN)
    }

    fn prepare_inner(
        &mut self,
        now: u64,
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<Incoming, RecvError> {
        let ty = msg
            .first_chunk::<4>()
            .map(|b| u32::from_le_bytes(*b))
            .ok_or(RecvError::Malformed)?;
        match (ty, msg.len()) {
            (TYPE_INITIATION, INITIATION_LEN) => Err(RecvError::Initiation),
            (TYPE_RESPONSE, RESPONSE_LEN) => self.on_response(now, msg, out).map(Incoming::Done),
            (TYPE_COOKIE, COOKIE_REPLY_LEN) => self.on_cookie(now, msg).map(Incoming::Done),
            (TYPE_DATA, n) if n >= KEEPALIVE_LEN => self.on_data(now, msg),
            _ => Err(RecvError::Malformed),
        }
    }

    fn on_response(&mut self, now: u64, msg: &[u8], out: &mut [u8]) -> Result<Received, RecvError> {
        let mut r = Reader(msg);
        let parsed = (|| {
            r.take::<4>()?;
            Some((
                r.u32()?,
                r.u32()?,
                r.take::<32>()?,
                r.take::<16>()?,
                r.take::<16>()?,
            ))
        })();
        let (sender, receiver, e_r, empty_tag, mac1) = parsed.ok_or(RecvError::Malformed)?;
        let body = msg.get(..60).ok_or(RecvError::Malformed)?;
        let want = crypto::mac(&self.id.mac1_to_us, body).ok_or(RecvError::BadMac)?;
        if !crypto::ct_eq16(&want, mac1) {
            return Err(RecvError::BadMac);
        }
        if !self.hs.valid || self.hs.local_index != receiver {
            return Err(RecvError::UnknownIndex);
        }

        let mut chain = Zeroizing::new(self.hs.chain);
        crypto::mix(&mut chain, e_r, None, None);
        let hash = crypto::hash(&[&self.hs.hash, e_r]);
        let ee = crypto::dh(&self.hs.ephemeral, e_r).ok_or(RecvError::AuthFailed)?;
        crypto::mix(&mut chain, &ee[..], None, None);
        let se = crypto::dh(&self.id.private, e_r).ok_or(RecvError::AuthFailed)?;
        crypto::mix(&mut chain, &se[..], None, None);
        let mut tau = Zeroizing::new([0u8; 32]);
        let mut key = Zeroizing::new([0u8; 32]);
        crypto::mix(&mut chain, &self.id.psk, Some(&mut *tau), Some(&mut *key));
        let hash = crypto::hash(&[&hash, &tau[..]]);
        if !crypto::open(&key, 0, &hash, &mut [], empty_tag) {
            return Err(RecvError::AuthFailed);
        }

        // The new session goes into the previous slot, so the old current becomes previous.
        let local_index = self.hs.local_index;
        self.generation += 1;
        let generation = self.generation;
        let prev = self.previous_mut();
        prev.clear();
        crypto::kdf(
            &chain,
            &[],
            &mut prev.send_key,
            Some(&mut prev.recv_key),
            None,
        );
        prev.generation = generation;
        prev.local_index = local_index;
        prev.remote_index = sender;
        prev.created_ms = now;
        prev.valid = true;
        self.current_is_a = !self.current_is_a;
        self.hs.clear();
        self.last_handshake = Some(now);
        self.want_handshake = false;
        self.unanswered_since = None;
        self.passive_keepalive_at = None;
        self.confirm_pending = true;
        self.stats.handshakes_completed = self.stats.handshakes_completed.wrapping_add(1);

        Ok(match self.keepalive(now, out) {
            Ok(n) => Received::Reply(n),
            Err(_) => Received::Nothing,
        })
    }

    fn on_cookie(&mut self, now: u64, msg: &[u8]) -> Result<Received, RecvError> {
        let mut r = Reader(msg);
        let parsed = (|| {
            r.take::<4>()?;
            Some((r.u32()?, r.take::<24>()?, r.take::<16>()?, r.take::<16>()?))
        })();
        let (receiver, nonce, enc, tag) = parsed.ok_or(RecvError::Malformed)?;
        if !self.hs.valid || self.hs.cookie_taken || self.hs.local_index != receiver {
            return Err(RecvError::UnknownIndex);
        }
        let mut cookie = *enc;
        if !crypto::xopen(&self.id.cookie_key, nonce, &self.hs.mac1, &mut cookie, tag) {
            return Err(RecvError::AuthFailed);
        }
        self.cookie = cookie;
        self.cookie_at = Some(now);
        self.hs.cookie_taken = true;
        self.stats.cookies_received = self.stats.cookies_received.wrapping_add(1);
        Ok(Received::Nothing)
    }

    fn on_data(&mut self, now: u64, msg: &[u8]) -> Result<Incoming, RecvError> {
        let mut r = Reader(msg);
        let parsed = (|| {
            r.take::<4>()?;
            Some((r.u32()?, u64::from_le_bytes(*r.take::<8>()?)))
        })();
        let (receiver, counter) = parsed.ok_or(RecvError::Malformed)?;
        let sealed = r.0;
        if sealed.len() < job::TAG_LEN {
            return Err(RecvError::Malformed);
        }

        let kp = if self.a.valid && self.a.local_index == receiver {
            &self.a
        } else if self.b.valid && self.b.local_index == receiver {
            &self.b
        } else {
            return Err(RecvError::UnknownIndex);
        };
        if kp.age(now) >= REJECT_AFTER_TIME_MS {
            return Err(RecvError::Expired);
        }
        if counter >= REJECT_AFTER_MESSAGES {
            return Err(RecvError::CounterLimit);
        }
        let len = u32::try_from(sealed.len()).map_err(|_| RecvError::Malformed)?;
        let job = Job::new(Kind::Open, &kp.recv_key, counter, receiver, len);
        let ticket = RecvTicket {
            generation: kp.generation,
            counter,
            len: sealed.len(),
        };
        Ok(Incoming::Open(job, ticket))
    }

    fn commit_inner(
        &mut self,
        now: u64,
        t: RecvTicket,
        opened: Option<&[u8]>,
    ) -> Result<Received, RecvError> {
        let current = self.current().generation;
        let hs_valid = self.hs.valid;
        let kp = self.session(t.generation).ok_or(RecvError::Replaced)?;
        if kp.age(now) >= REJECT_AFTER_TIME_MS {
            return Err(RecvError::Replaced);
        }
        let plain = opened
            .filter(|p| p.len() == t.plain_len())
            .ok_or(RecvError::AuthFailed)?;
        if !kp.replay.check_and_set(t.counter) {
            return Err(RecvError::Replay);
        }
        if t.generation == current && kp.age(now) >= REKEY_ON_RECEIVE_MS && !hs_valid {
            self.want_handshake = true;
        }
        self.unanswered_since = None;
        if plain.is_empty() {
            self.stats.rx_keepalives = self.stats.rx_keepalives.wrapping_add(1);
            return Ok(Received::Keepalive);
        }
        if self.passive_keepalive_at.is_none() {
            self.passive_keepalive_at = Some(now.saturating_add(KEEPALIVE_TIMEOUT_MS));
        }
        let n = check_ipv4(plain, self.allowed_src)?;
        self.stats.rx_packets = self.stats.rx_packets.wrapping_add(1);
        Ok(Received::Packet(n))
    }
}
