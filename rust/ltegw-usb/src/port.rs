//! What the driver needs from the platform, and what the platform feeds in.

/// The two bulk pipe pairs: the tethering data interface and the adb interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pipe {
    Data,
    Adb,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Completed,
    Stall,
    Error,
    Canceled,
    NoDevice,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
}

/// Endpoints of a pipe, for the platform to allocate its transfers. `ep_notify` and `notify_mps` are 0 for adb.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipeSpec {
    pub ep_in: u8,
    pub ep_out: u8,
    pub ep_notify: u8,
    pub mps: u16,
    pub notify_mps: u16,
}

/// Every method is non-blocking and returns false when the request could not be submitted. The driver has at most one
/// control, one interrupt-in, one bulk-in per pipe, one adb bulk-out and 32 data bulk-out transfers outstanding.
pub trait UsbPort {
    /// Opens the newly enumerated device.
    fn open(&mut self, addr: u8) -> bool;
    /// Frees every transfer and closes the device. Called only when none is outstanding.
    fn close(&mut self);
    /// Vendor and product ID, for logs only.
    fn device_ids(&self) -> Option<(u16, u16)>;
    /// Copies the active configuration descriptor into `out` and returns its length.
    fn config_descriptor(&self, out: &mut [u8]) -> usize;
    fn claim(&mut self, interface: u8, alt: u8) -> bool;
    fn release(&mut self, interface: u8);
    /// Allocates the transfers of a pipe. Called after the interface is claimed. For `Data` the notify endpoint is
    /// the interrupt-in pipe.
    fn pipes(&mut self, pipe: Pipe, spec: &PipeSpec) -> bool;
    /// One at a time. `setup` is the 8-byte setup packet; for an OUT request `data_out` is the data stage and
    /// `in_len` is 0, for an IN request `data_out` is empty and `in_len` is the room offered.
    fn control(&mut self, setup: [u8; 8], data_out: &[u8], in_len: usize) -> bool;
    /// The completion arrives as `Event::BulkIn` with the data.
    fn bulk_in(&mut self, pipe: Pipe, len: usize) -> bool;
    /// `data` is copied before this returns.
    fn bulk_out(&mut self, pipe: Pipe, data: &[u8]) -> bool;
    fn interrupt_in(&mut self, len: usize) -> bool;
    /// Drops or restores power on the root port. Dropping it makes every outstanding transfer complete.
    fn port_power(&mut self, on: bool) -> bool;
    /// Signs the phone's token as an adb host would (RSA over the token as a SHA-1 digest). The key never leaves
    /// the platform.
    fn sign_adb_token(&mut self, token: &[u8; 20], sig: &mut [u8]) -> Option<usize>;
    fn log(&mut self, level: Level, msg: core::fmt::Arguments<'_>);
}

/// What the platform reports. Every transfer the driver submitted produces exactly one completion event.
#[derive(Clone, Copy, Debug)]
pub enum Event<'a> {
    NewDevice(u8),
    DeviceGone,
    ControlDone {
        status: Status,
        data: &'a [u8],
    },
    BulkIn {
        pipe: Pipe,
        status: Status,
        data: &'a [u8],
    },
    BulkOutDone {
        pipe: Pipe,
        status: Status,
    },
    InterruptIn {
        status: Status,
        data: &'a [u8],
    },
}

/// Where results go. Called from inside `Driver::event` and `Driver::step`.
pub trait Sink {
    fn link(&mut self, up: bool, mac: [u8; 6]);
    /// One Ethernet frame from the phone, already bounds-checked.
    fn frame(&mut self, frame: &[u8]);
    /// Raw output of the status command, untrusted text for `ltegw_core::phonetel`.
    fn phone_status(&mut self, text: &[u8]);
}
