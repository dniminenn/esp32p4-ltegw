//! Timing probes, with the `prof` feature only: microseconds spent per stage of the loop and packet counts, on
//! /metrics as `lte_gw_prof{what="..."}`. Without the feature every call here compiles to nothing.
#![forbid(unsafe_code)]

use crate::platform::Platform;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Blocked in `Platform::wait`.
    Wait,
    /// USB events and the frames they carried from the phone.
    Usb,
    /// Copying frames out of the Ethernet driver.
    EthRx,
    /// The whole handling of one Ethernet frame by the IP stack.
    Input,
    /// Cipher steps opened on the gateway's core.
    Decrypt,
    /// Blocked waiting for the worker's results.
    WorkerWait,
    /// NAT, tether and USB send of a decrypted packet.
    Out,
    /// Cipher steps sealed on the gateway's core.
    Encrypt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Count {
    /// Packets from the tunnel handed on to the phone.
    PktsIn,
    /// Datagrams sealed for the tunnel and handed to the IP stack.
    PktsOut,
    /// Iterations of the loop.
    Passes,
}

#[cfg(feature = "prof")]
const STAGES: [(Stage, &str); 8] = [
    (Stage::Wait, "wait"),
    (Stage::Usb, "usb"),
    (Stage::EthRx, "eth_rx"),
    (Stage::Input, "input"),
    (Stage::Decrypt, "decrypt"),
    (Stage::WorkerWait, "worker_wait"),
    (Stage::Out, "out"),
    (Stage::Encrypt, "encrypt"),
];
#[cfg(feature = "prof")]
const COUNTS: [(Count, &str); 3] = [
    (Count::PktsIn, "pkts_in"),
    (Count::PktsOut, "pkts_out"),
    (Count::Passes, "passes"),
];

/// A point in time, when the probes are built in.
#[derive(Clone, Copy, Debug)]
pub struct Mark(#[cfg(feature = "prof")] u64);

#[derive(Clone, Copy, Debug, Default)]
pub struct Prof {
    #[cfg(feature = "prof")]
    us: [u64; 8],
    #[cfg(feature = "prof")]
    n: [u64; 3],
}

impl Prof {
    pub const fn new() -> Prof {
        Prof {
            #[cfg(feature = "prof")]
            us: [0; 8],
            #[cfg(feature = "prof")]
            n: [0; 3],
        }
    }

    #[inline(always)]
    pub fn mark<P: Platform>(p: &mut P) -> Mark {
        #[cfg(feature = "prof")]
        return Mark(p.now_us());
        #[cfg(not(feature = "prof"))]
        {
            let _ = p;
            Mark()
        }
    }

    /// Adds the time since `since` to `stage`.
    #[inline(always)]
    pub fn add<P: Platform>(&mut self, p: &mut P, stage: Stage, since: Mark) {
        #[cfg(feature = "prof")]
        {
            let d = p.now_us().saturating_sub(since.0);
            if let Some(i) = STAGES.iter().position(|s| s.0 == stage)
                && let Some(v) = self.us.get_mut(i)
            {
                *v = v.wrapping_add(d);
            }
        }
        #[cfg(not(feature = "prof"))]
        let _ = (p, stage, since);
    }

    #[inline(always)]
    pub fn count(&mut self, what: Count, n: u64) {
        #[cfg(feature = "prof")]
        if let Some(i) = COUNTS.iter().position(|c| c.0 == what)
            && let Some(v) = self.n.get_mut(i)
        {
            *v = v.wrapping_add(n);
        }
        #[cfg(not(feature = "prof"))]
        let _ = (what, n);
    }

    /// Each probe as a name and a value, for the metrics page.
    pub fn each(&self, f: &mut impl FnMut(&str, u64)) {
        #[cfg(feature = "prof")]
        {
            for ((_, name), v) in STAGES.iter().zip(self.us) {
                f(name, v);
            }
            for ((_, name), v) in COUNTS.iter().zip(self.n) {
                f(name, v);
            }
        }
        #[cfg(not(feature = "prof"))]
        let _ = f;
    }
}
