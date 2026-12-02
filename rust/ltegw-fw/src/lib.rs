//! The gateway's own logic, linked into the ESP-IDF build as a static library. With the `gateway` feature this is the
//! whole Rust firmware: the gateway task runs `gateway::run` over the board in `sys`. Without it the library holds
//! only the self-test.
#![cfg_attr(target_os = "none", no_std)]
#![deny(unsafe_code)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(clippy::multiple_unsafe_ops_per_block)]

#[cfg(feature = "prof")]
pub mod bench;
#[cfg(feature = "gateway")]
pub mod change;
#[cfg(feature = "gateway")]
pub mod fwd;
#[cfg(feature = "gateway")]
pub mod gateway;
#[cfg(feature = "gateway")]
pub mod inbox;
#[cfg(feature = "gateway")]
pub mod log;
#[cfg(feature = "gateway")]
pub mod pipe;
#[cfg(feature = "gateway")]
pub mod platform;
#[cfg(feature = "gateway")]
pub mod prof;
#[cfg(feature = "gateway")]
pub mod sntp;
#[cfg(feature = "gateway")]
pub mod supervise;
#[cfg(target_os = "none")]
#[allow(unsafe_code)]
mod sys;
#[cfg(feature = "gateway")]
pub mod vector;
#[cfg(feature = "gateway")]
pub mod worker;

// A panic here is a bug. Its message goes to the log that survives a restart, then the C library stops the board,
// which restarts and reports why.
#[cfg(target_os = "none")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    #[cfg(feature = "gateway")]
    sys::panic_note(info);
    #[cfg(not(feature = "gateway"))]
    let _ = info;
    sys::abort()
}
