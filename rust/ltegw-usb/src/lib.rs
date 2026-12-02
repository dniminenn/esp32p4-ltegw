//! USB host logic for the tethered phone as an event-driven state machine with no I/O of its own.
//! The platform implements `UsbPort`, feeds `Event`s into `Driver` from one task and receives results through `Sink`.
//! The phone is untrusted: nothing it sends can panic or stall the machine.
#![no_std]
#![forbid(unsafe_code)]

mod adb;
mod driver;
mod port;

pub use driver::{Driver, IN_N, IN_XFER, OUT_BUF, OUT_LARGE, OUT_SMALL, OUT_SMALL_BUF, Stats};
pub use port::{Event, Level, Pipe, PipeSpec, Sink, Status, UsbPort};
