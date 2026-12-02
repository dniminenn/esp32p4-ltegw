//! Transport data split for another core: the cipher step as a pure function of a [`Job`], and the fixed byte
//! messages that carry a job there and its result back.
//!
//! Job message, little-endian: `0x4a`, kind (1 open, 2 seal), two zero bytes, sequence (u32), counter (u64), index
//! (u32), input length (u32), key (32 bytes), then the input. Result message: `0x52`, kind, status (`0x0d` done,
//! `0xf0` failed), a zero byte, sequence (u32), output length (u32, 0 when failed), then the output. Each length is
//! exactly what follows the header.

use zeroize::Zeroize;

use crate::{REJECT_AFTER_MESSAGES, aead, crypto};
use ltegw_aead::{Keystream, Scalar};

/// Type, receiver index and counter in front of every transport message.
pub const DATA_HEADER: usize = 16;
pub const TAG_LEN: usize = 16;
/// Largest job input a message carries: an inner packet padded to 16, or a sealed one with its tag.
pub const MAX_BODY: usize = 1536;
pub const JOB_HEADER: usize = 56;
pub const RESULT_HEADER: usize = 12;
pub const JOB_MAX: usize = JOB_HEADER + MAX_BODY;
pub const RESULT_MAX: usize = RESULT_HEADER + MAX_BODY + DATA_HEADER + TAG_LEN;

const JOB_MAGIC: u8 = 0x4a;
const RESULT_MAGIC: u8 = 0x52;
// Far apart, so that no single flipped bit turns a failure into an empty success.
const DONE: u8 = 0x0d;
const FAILED: u8 = 0xf0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Authenticate and decrypt a received transport message.
    Open,
    /// Encrypt a padded inner packet into a whole transport message.
    Seal,
}

impl Kind {
    fn code(self) -> u8 {
        match self {
            Kind::Open => 1,
            Kind::Seal => 2,
        }
    }

    fn from_code(c: u8) -> Option<Kind> {
        match c {
            1 => Some(Kind::Open),
            2 => Some(Kind::Seal),
            _ => None,
        }
    }
}

/// Everything the cipher step needs for one packet. It holds a session key: zeroized on drop, never printed.
pub struct Job {
    kind: Kind,
    key: [u8; 32],
    counter: u64,
    index: u32,
    len: u32,
}

impl Drop for Job {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

pub(crate) fn data_header(receiver: u32, counter: u64) -> [u8; DATA_HEADER] {
    let r = receiver.to_le_bytes();
    let c = counter.to_le_bytes();
    [
        4, 0, 0, 0, r[0], r[1], r[2], r[3], c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7],
    ]
}

impl Job {
    pub(crate) fn new(kind: Kind, key: &[u8; 32], counter: u64, index: u32, len: u32) -> Job {
        Job {
            kind,
            key: *key,
            counter,
            index,
            len,
        }
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Bytes the cipher step takes: the sealed part of a received message (`datagram[DATA_HEADER..]`), or the inner
    /// packet padded to a multiple of 16.
    pub fn input_len(&self) -> usize {
        self.len as usize
    }

    /// Bytes the cipher step writes: the padded plaintext, or the whole transport message.
    pub fn output_len(&self) -> usize {
        match self.kind {
            Kind::Open => self.input_len().saturating_sub(TAG_LEN),
            Kind::Seal => self.input_len() + DATA_HEADER + TAG_LEN,
        }
    }

    /// Writes the job message for sequence number `seq` and returns its length. `input` is the whole input of an
    /// open job; for a seal job it is the inner packet, padded here with zeros.
    pub fn encode(&self, seq: u32, input: &[u8], out: &mut [u8]) -> Option<usize> {
        let len = self.input_len();
        let exact = self.kind == Kind::Open;
        if len > MAX_BODY || input.len() > len || (exact && input.len() != len) {
            return None;
        }
        let total = JOB_HEADER + len;
        let (h, body) = out
            .get_mut(..total)?
            .split_first_chunk_mut::<JOB_HEADER>()?;
        h.fill(0);
        h[0] = JOB_MAGIC;
        h[1] = self.kind.code();
        h[4..8].copy_from_slice(&seq.to_le_bytes());
        h[8..16].copy_from_slice(&self.counter.to_le_bytes());
        h[16..20].copy_from_slice(&self.index.to_le_bytes());
        h[20..24].copy_from_slice(&self.len.to_le_bytes());
        h[24..56].copy_from_slice(&self.key);
        let (data, pad) = body.split_at_mut(input.len());
        data.copy_from_slice(input);
        pad.fill(0);
        Some(total)
    }

    /// Reads a job message: its sequence number, the job and the input. None for anything `encode` would not have
    /// written.
    pub fn decode(msg: &[u8]) -> Option<(u32, Job, &[u8])> {
        let (h, input) = msg.split_first_chunk::<JOB_HEADER>()?;
        let kind = Kind::from_code(h[1])?;
        let u32_at = |i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
        let mut c = [0u8; 8];
        c.copy_from_slice(&h[8..16]);
        let counter = u64::from_le_bytes(c);
        let len = u32_at(20);
        let shaped = match kind {
            Kind::Open => input.len() >= TAG_LEN,
            Kind::Seal => input.len().is_multiple_of(16),
        };
        if h[0] != JOB_MAGIC
            || h[2] != 0
            || h[3] != 0
            || input.len() != len as usize
            || input.len() > MAX_BODY
            || !shaped
            || counter >= REJECT_AFTER_MESSAGES
        {
            return None;
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&h[24..56]);
        let job = Job::new(kind, &key, counter, u32_at(16), len);
        key.zeroize();
        Some((u32_at(4), job, input))
    }
}

/// The cipher step, a pure function: `input` must be exactly `job.input_len()` bytes and `out` must have room for
/// `job.output_len()`. Returns the output length; None when the tag does not verify or a length is wrong. A failed
/// open leaves no plaintext in `out`.
pub fn run(job: &Job, input: &[u8], out: &mut [u8]) -> Option<usize> {
    run_with(&mut Scalar, job, input, out)
}

/// [`run`] with the ChaCha20 keystream from `ks`.
pub fn run_with<K: Keystream + ?Sized>(
    ks: &mut K,
    job: &Job,
    input: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    if input.len() != job.input_len() {
        return None;
    }
    let nonce = crypto::nonce(job.counter);
    match job.kind {
        Kind::Open => aead::open_with(ks, &job.key, &nonce, &[], input, out),
        Kind::Seal => {
            if !input.len().is_multiple_of(16) {
                return None;
            }
            let (h, body) = out.split_first_chunk_mut::<DATA_HEADER>()?;
            *h = data_header(job.index, job.counter);
            aead::seal_with(ks, &job.key, &nonce, &[], input, body).map(|n| n + DATA_HEADER)
        }
    }
}

/// What came back for one job: its sequence number and kind, and the output length (None when the step failed).
/// The output is `msg[RESULT_HEADER..]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub seq: u32,
    pub kind: Kind,
    pub len: Option<usize>,
}

impl Outcome {
    pub fn header(&self) -> [u8; RESULT_HEADER] {
        let mut h = [0u8; RESULT_HEADER];
        h[0] = RESULT_MAGIC;
        h[1] = self.kind.code();
        h[2] = if self.len.is_some() { DONE } else { FAILED };
        h[4..8].copy_from_slice(&self.seq.to_le_bytes());
        h[8..12].copy_from_slice(&(self.len.unwrap_or(0) as u32).to_le_bytes());
        h
    }

    /// Reads a result message's header against its length. None for anything `work` would not have written.
    pub fn decode(msg: &[u8]) -> Option<Outcome> {
        let (h, out) = msg.split_first_chunk::<RESULT_HEADER>()?;
        let kind = Kind::from_code(h[1])?;
        let len = u32::from_le_bytes([h[8], h[9], h[10], h[11]]) as usize;
        let failed = match h[2] {
            DONE => false,
            FAILED => true,
            _ => return None,
        };
        let shaped = match kind {
            Kind::Open => out.len() <= MAX_BODY - TAG_LEN,
            Kind::Seal => {
                let body = out.len().checked_sub(DATA_HEADER + TAG_LEN);
                body.is_some_and(|b| b <= MAX_BODY && b.is_multiple_of(16))
            }
        };
        if h[0] != RESULT_MAGIC
            || h[3] != 0
            || out.len() != len
            || (failed && len != 0)
            || (!failed && !shaped)
        {
            return None;
        }
        Some(Outcome {
            seq: u32::from_le_bytes([h[4], h[5], h[6], h[7]]),
            kind,
            len: (!failed).then_some(len),
        })
    }
}

/// The worker's whole step: a job message in, its result message out. None when `msg` is not a job message.
pub fn work(msg: &[u8], out: &mut [u8]) -> Option<usize> {
    work_with(&mut Scalar, msg, out)
}

/// [`work`] with the ChaCha20 keystream from `ks`.
pub fn work_with<K: Keystream + ?Sized>(ks: &mut K, msg: &[u8], out: &mut [u8]) -> Option<usize> {
    let (seq, job, input) = Job::decode(msg)?;
    let (h, body) = out.split_first_chunk_mut::<RESULT_HEADER>()?;
    let len = run_with(ks, &job, input, body);
    *h = Outcome {
        seq,
        kind: job.kind,
        len,
    }
    .header();
    Some(RESULT_HEADER + len.unwrap_or(0))
}
