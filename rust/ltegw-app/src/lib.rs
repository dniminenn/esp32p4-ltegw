//! Platform-independent application logic of the LTE gateway: settings, the serial console, the metrics text, the
//! LTE probe, the phone-status bookkeeping and the handshake-clock glue. No I/O: the caller supplies storage, time
//! and output.
#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic
    )
)]

#[cfg(test)]
extern crate std;

pub mod base64;
pub mod clock;
pub mod console;
mod fmt;
pub mod metrics;
pub mod phone;
pub mod probe;
pub mod settings;
