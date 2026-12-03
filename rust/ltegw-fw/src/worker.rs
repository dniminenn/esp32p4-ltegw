//! The cipher worker, the second task, on the core the drivers use: a job message in, its result message out, in
//! the order the jobs came. Its engine is private to this task. The shim may lend a job slot and an unpublished
//! result slot for one call; it retains ownership until processing ends, then wipes the job and publishes the result.
#![forbid(unsafe_code)]

use crate::pipe::{MSG_MAX, Skewed, wipe};
use crate::vector::{Engine, Health, VectorUnit, Verdict};
use core::fmt;
use ltegw_wg::job::JOB_HEADER;

/// The worker's ends of the two rings, its clock, its log and the vector unit of its core.
pub trait WorkerIo: VectorUnit {
    /// The next job message into `out`, waiting as long as it takes; 0 when none came.
    fn take(&mut self, out: &mut [u8]) -> usize;
    /// Hands a result message back; false when the gateway's buffer stayed full.
    fn give(&mut self, msg: &[u8]) -> bool;
    /// Runs one job with exclusive input/output buffers. The default copies through the supplied scratch;
    /// a hardware implementation may lend its ring slots until the callback returns, then publish the result.
    fn with_buffers(
        &mut self,
        job: &mut [u8],
        result: &mut [u8],
        run: impl FnOnce(&mut Self, &[u8], &mut [u8]) -> Option<usize>,
    ) -> bool
    where
        Self: Sized,
    {
        let n = self.take(job).min(job.len());
        if n == 0 {
            return false;
        }
        let r = run(self, &job[..n], result);
        wipe(job);
        if let Some(out) = r.and_then(|n| result.get(..n)) {
            self.give(out);
        }
        true
    }
    /// Microseconds since boot.
    fn now_us(&mut self) -> u64;
    /// One line into the gateway's log; `error` marks it as one.
    fn log(&mut self, error: bool, msg: fmt::Arguments<'_>);
    /// The engine's `word`, for the gateway's metrics.
    fn note(&mut self, word: u32);
}

pub struct Worker {
    /// The 56-byte job header ends at an aligned cipher input.
    job: Skewed<{ 16 - JOB_HEADER % 16 }, MSG_MAX>,
    /// The cipher output in a result starts twelve bytes in (an open) or twenty-eight (a seal): both aligned.
    result: Skewed<4, MSG_MAX>,
    pub vector: Engine,
}

impl Default for Worker {
    fn default() -> Self {
        Self::new()
    }
}

impl Worker {
    pub const fn new() -> Worker {
        Worker {
            job: Skewed::ZERO,
            result: Skewed::ZERO,
            vector: Engine::new(),
        }
    }

    /// The vector unit's full test, before the first job.
    pub fn start<W: WorkerIo>(&mut self, io: &mut W) {
        let now = io.now_us() / 1000;
        let v = self.vector.start(io, now);
        report(&mut self.vector, io, v);
        #[cfg(feature = "prof")]
        {
            let b = crate::bench::run(
                &mut self.vector,
                io,
                |io| io.now_us(),
                &mut self.job,
                &mut self.result,
            );
            crate::bench::lines(0, &self.vector, b, &mut |a| io.log(false, a));
            wipe(&mut self.job);
            wipe(&mut self.result);
        }
    }

    /// One job, if one comes; a message that is not a job gets no answer.
    pub fn step<W: WorkerIo>(&mut self, io: &mut W) -> bool {
        let vector = &mut self.vector;
        io.with_buffers(&mut self.job, &mut self.result, |io, msg, result| {
            let now = io.now_us() / 1000;
            if let Some(v) = vector.check(io, now) {
                report(vector, io, v);
            }
            let r = ltegw_wg::work_with(&mut vector.source(io), msg, result);
            if vector.health() == Health::Failed && vector.news().is_some() {
                io.log(
                    true,
                    format_args!("vector unit refused a run on core 0; scalar from now on"),
                );
                io.note(vector.word());
            }
            r
        })
    }
}

/// Logs a test's verdict when it changed something or failed, and hands the status word to the gateway.
fn report<W: WorkerIo>(e: &mut Engine, io: &mut W, v: Verdict) {
    let changed = e.news().is_some();
    match v {
        Verdict::Mismatch { counter, blocks } => io.log(
            true,
            format_args!(
                "vector ChaCha20 differs from the scalar code on core 0 (counter {counter:#x}, {blocks} blocks); \
                 scalar from now on"
            ),
        ),
        Verdict::MacMismatch { skew, chunks } => io.log(
            true,
            format_args!(
                "vector Poly1305 differs from the scalar code on core 0 (data at +{skew}, {chunks} chunks); scalar \
                 from now on"
            ),
        ),
        Verdict::XorMismatch { skew, blocks } => io.log(
            true,
            format_args!(
                "vector ChaCha20 over a packet differs from the scalar code on core 0 (input at +{skew}, {blocks} \
                 blocks); scalar from now on"
            ),
        ),
        Verdict::Absent if e.health() == Health::Failed => io.log(
            true,
            format_args!("vector unit refused a run on core 0; scalar from now on"),
        ),
        Verdict::Absent if changed => io.log(
            false,
            format_args!("vector ChaCha20 not available on core 0; scalar"),
        ),
        Verdict::Passed(runs) if changed => io.log(
            false,
            format_args!(
                "vector ChaCha20{} on core 0 agrees with the scalar code ({runs} runs); in use",
                if e.mac() { " and Poly1305" } else { "" }
            ),
        ),
        _ => {}
    }
    io.note(e.word());
}

/// The worker task's body: the vector test, then jobs, forever.
pub fn run<W: WorkerIo>(io: &mut W) -> ! {
    let mut w = Worker::new();
    w.start(io);
    loop {
        w.step(io);
    }
}
