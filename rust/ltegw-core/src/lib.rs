//! Packet code of the gateway: everything the gateway parses from the untrusted, USB-tethered phone.
//! The interface is safe Rust on slices and `&mut` state; the default build contains no pointer code at all.
//! The `c-abi` feature adds the C functions of test/host/include so that the C host tests and fuzzers
//! in test/host can judge this code. It is for those tests only.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(feature = "c-abi"), forbid(unsafe_code))]
#![cfg_attr(feature = "c-abi", deny(unsafe_code))]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(clippy::multiple_unsafe_ops_per_block)]

pub mod adbmsg;
#[cfg(feature = "c-abi")]
#[allow(unsafe_code)]
mod ffi;
pub mod nat;
pub mod ncm;
pub mod phonetel;
mod pktutil;
pub mod rndis;
pub mod tether;
pub mod usbdesc;
pub mod wgclock;
