//! The cipher benchmark of `make build PROF=1`, run once per core at start: microseconds to seal and to open a packet
//! with the scalar keystream and with the vector unit's.
#![forbid(unsafe_code)]

use crate::vector::{Engine, VectorUnit};
use core::fmt;
use ltegw_aead::{Scalar, TAG_LEN, open_with, seal_with};

const KEY: [u8; 32] = [0x5a; 32];
const NONCE: [u8; 12] = [7; 12];
/// Packet sizes timed; `plain` and `sealed` must hold the first plus 16.
pub const SIZES: [usize; 2] = [1300, 256];
/// Calls per timed run, so that tenths of a microsecond show.
const REPS: u64 = 10;

/// Tenths of a microsecond.
#[derive(Clone, Copy, Default)]
pub struct Tenths(u64);

impl fmt::Display for Tenths {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.0 / 10, self.0 % 10)
    }
}

/// Per size: seal and open, scalar then vector.
#[derive(Clone, Copy, Default)]
pub struct Report(pub [[Tenths; 4]; 2]);

/// One seal or open of `len` bytes.
#[allow(clippy::too_many_arguments)]
fn once<V: VectorUnit>(
    e: &mut Engine,
    v: &mut V,
    vector: bool,
    seal: bool,
    len: usize,
    plain: &mut [u8],
    sealed: &mut [u8],
) -> bool {
    let (k, n) = (&KEY, &NONCE);
    let (Some(p), Some(s)) = (plain.get_mut(..len), sealed.get_mut(..len + TAG_LEN)) else {
        return false;
    };
    let r = match (vector, seal) {
        (false, true) => seal_with(&mut Scalar, k, n, &[], p, s),
        (false, false) => open_with(&mut Scalar, k, n, &[], s, p),
        (true, true) => seal_with(&mut e.source(v), k, n, &[], p, s),
        (true, false) => open_with(&mut e.source(v), k, n, &[], s, p),
    };
    r.is_some()
}

/// Runs the benchmark: the best of five runs of `REPS` calls, per call. `plain` holds at least 1300 bytes and
/// `sealed` 1316; both are overwritten. None when a call failed.
pub fn run<V: VectorUnit>(
    e: &mut Engine,
    v: &mut V,
    now_us: impl Fn(&mut V) -> u64,
    plain: &mut [u8],
    sealed: &mut [u8],
) -> Option<Report> {
    let mut r = Report::default();
    // Both from a 16-byte aligned address, as the gateway's own buffers are laid out for the unit.
    let plain = plain.get_mut(plain.as_ptr().align_offset(16)..)?;
    let sealed = sealed.get_mut(sealed.as_ptr().align_offset(16)..)?;
    plain.fill(0x45);
    for (row, &len) in r.0.iter_mut().zip(&SIZES) {
        for (i, cell) in row.iter_mut().enumerate() {
            let (vector, seal) = (i % 2 == 1, i < 2);
            let mut best = u64::MAX;
            for _ in 0..5 {
                let t = now_us(v);
                for _ in 0..REPS {
                    if !once(e, v, vector, seal, len, plain, sealed) {
                        return None;
                    }
                }
                best = best.min(now_us(v).saturating_sub(t));
            }
            *cell = Tenths(best * 10 / REPS);
        }
    }
    Some(r)
}

/// How the packet's place in memory changes the cost: the vector seal and open of 1,280 bytes with the plaintext
/// and the sealed packet each starting 0 to 3 bytes into its buffer. Sixteen cells: `[plain offset][sealed offset]`,
/// seal then open. Also the two buffers' addresses.
pub struct Places {
    pub seal: [[Tenths; 4]; 4],
    pub open: [[Tenths; 4]; 4],
    pub at: [usize; 2],
}

pub fn places<V: VectorUnit>(
    e: &mut Engine,
    v: &mut V,
    now_us: impl Fn(&mut V) -> u64,
    plain: &mut [u8],
    sealed: &mut [u8],
) -> Option<Places> {
    const LEN: usize = 1280;
    let mut r = Places {
        seal: [[Tenths(0); 4]; 4],
        open: [[Tenths(0); 4]; 4],
        at: [plain.as_ptr() as usize, sealed.as_ptr() as usize],
    };
    plain.fill(0x45);
    for po in 0..4 {
        for so in 0..4 {
            let (p, s) = (plain.get_mut(po..)?, sealed.get_mut(so..)?);
            for seal in [true, false] {
                let mut best = u64::MAX;
                for _ in 0..3 {
                    let t = now_us(v);
                    for _ in 0..REPS {
                        if !once(e, v, true, seal, LEN, p, s) {
                            return None;
                        }
                    }
                    best = best.min(now_us(v).saturating_sub(t));
                }
                let cell = Tenths(best * 10 / REPS);
                if seal {
                    *r.seal.get_mut(po)?.get_mut(so)? = cell;
                } else {
                    *r.open.get_mut(po)?.get_mut(so)? = cell;
                }
            }
        }
    }
    Some(r)
}

/// The benchmark's log lines: the unit's state, then one line per size.
pub fn lines(core: u32, e: &Engine, r: Option<Report>, emit: &mut dyn FnMut(fmt::Arguments<'_>)) {
    emit(format_args!(
        "core {core}: vector {:?}, {} test(s), {} mismatch(es)",
        e.health(),
        e.tests(),
        e.mismatches()
    ));
    let Some(r) = r else {
        return emit(format_args!("core {core}: benchmark failed"));
    };
    for (&[ss, sv, os, ov], len) in r.0.iter().zip(SIZES) {
        emit(format_args!(
            "core {core}: {len}-byte packet in us: seal {ss} scalar, {sv} vector; open {os} scalar, {ov} vector"
        ));
    }
}
