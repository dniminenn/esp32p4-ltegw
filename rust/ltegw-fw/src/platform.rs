//! What the gateway needs from the board. `sys::Board` implements it over the C shim; the host tests implement it
//! with fakes. Every method is safe and non-blocking unless it says otherwise.
#![forbid(unsafe_code)]

use crate::vector::VectorUnit;
use ltegw_app::settings::Store;
use ltegw_usb::{Pipe, Status, UsbPort};

/// A USB completion or device event; its bytes are in the buffer given to `usb_next_event`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsbEv {
    NewDevice(u8),
    Gone,
    Control {
        status: Status,
        len: usize,
    },
    BulkIn {
        pipe: Pipe,
        status: Status,
        len: usize,
    },
    BulkOut {
        pipe: Pipe,
        status: Status,
    },
    Interrupt {
        status: Status,
        len: usize,
    },
}

/// How `ota_end` judged the written image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtaEnd {
    Ok,
    /// Signature or image check failed. The code is the esp_err_t.
    Refused(i32),
}

/// Raw state of the root port, read from the controller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortStatus {
    pub connected: u8,
    pub enabled: u8,
    /// Bit 0 is D+, bit 1 is D-.
    pub lines: u8,
}

pub trait Platform: UsbPort + Store + VectorUnit {
    /// Microseconds since boot.
    fn now_us(&mut self) -> u64;
    /// Lets the USB host library deliver client events. Blocks for at most `ms`, less when an event or an Ethernet
    /// frame arrives. Without USB running it just sleeps.
    fn wait(&mut self, ms: u32);
    /// Blocks for at least one tick, so the idle task the watchdog checks gets to run.
    fn sleep(&mut self, ms: u32);
    fn wdt_start(&mut self);
    fn wdt_feed(&mut self);

    /// Copies the log the previous boot left into `prev` and starts this boot's copy. Call once, before any line.
    fn log_start(&mut self, prev: &mut [u8]) -> usize;
    /// One complete log line, newline included: to the serial port and to the copy that survives a restart.
    fn log_line(&mut self, level: u8, line: &[u8]);
    /// Moves ESP-IDF's captured log text into `out`; returns the bytes moved.
    fn idf_log_drain(&mut self, out: &mut [u8]) -> usize;

    fn console_start(&mut self) -> bool;
    fn console_read(&mut self, out: &mut [u8]) -> usize;
    fn console_write(&mut self, text: &[u8]);

    /// Cryptographically secure random bytes.
    fn random(&mut self, out: &mut [u8]);
    /// The running image's version text (the repository's commit count).
    fn app_version(&mut self, out: &mut [u8]) -> usize;
    /// The settings change built into this image (`key=value` lines), empty when there is none.
    fn settings_override(&mut self, out: &mut [u8]) -> usize;
    fn reset_reason(&mut self) -> i32;
    fn heap_free(&mut self) -> u32;
    fn heap_min_free(&mut self) -> u32;
    /// Least free stack the gateway task has had, and its size, in bytes.
    fn stack_free_min(&mut self) -> u32;
    fn stack_size(&mut self) -> u32;
    fn restart(&mut self);

    /// nvs_flash_init; Err carries the esp_err_t. Never erases.
    fn nvs_init(&mut self) -> Result<(), i32>;
    /// Erases all settings, the key and the handshake clock.
    fn nvs_erase(&mut self) -> bool;

    /// The running image waits for confirmation after an update.
    fn ota_on_trial(&mut self) -> bool;
    fn ota_mark_valid(&mut self) -> bool;
    /// Marks the running image invalid and restarts into the previous one. Returns only when that failed.
    fn ota_rollback(&mut self);
    fn ota_running_label(&mut self, out: &mut [u8]) -> usize;
    fn ota_next_label(&mut self, out: &mut [u8]) -> usize;
    fn ota_slot_size(&mut self) -> u32;
    fn ota_begin(&mut self, len: u32) -> bool;
    fn ota_write(&mut self, chunk: &[u8]) -> bool;
    /// Closes the written image and checks its signature.
    fn ota_end(&mut self) -> OtaEnd;
    /// The version text inside the image just written.
    fn ota_next_version(&mut self, out: &mut [u8]) -> usize;
    /// SHA-256 of the key that signed the running image, the one an uploaded image must be signed with.
    fn ota_trusted_digest(&mut self, out: &mut [u8; 32]) -> bool;
    /// Length of the running image as it was uploaded, signature sector included; 0 when unknown.
    fn ota_running_len(&mut self) -> u32;
    /// Fills `out` from the running image at `offset`.
    fn ota_running_read(&mut self, offset: u32, out: &mut [u8]) -> bool;
    fn ota_set_boot(&mut self) -> bool;
    fn ota_abort(&mut self);

    /// Starts the Ethernet port; its MAC address on success.
    fn eth_start(&mut self) -> Option<[u8; 6]>;
    fn eth_link(&mut self) -> bool;
    /// One received frame into `out`; None when none is waiting.
    fn eth_rx(&mut self, out: &mut [u8]) -> Option<usize>;
    fn eth_tx(&mut self, frame: &[u8]) -> bool;
    /// One frame from two adjacent pieces. Hardware can copy them straight into its DMA buffer.
    fn eth_tx_parts(&mut self, head: &[u8], body: &[u8]) -> bool {
        let mut frame = [0u8; crate::gateway::FRAME];
        let Some(out) = head
            .len()
            .checked_add(body.len())
            .and_then(|n| frame.get_mut(..n))
        else {
            return false;
        };
        let (h, b) = out.split_at_mut(head.len());
        h.copy_from_slice(head);
        b.copy_from_slice(body);
        self.eth_tx(out)
    }
    /// Frames the driver received that never reached the gateway (queue full or too long).
    fn eth_rx_dropped(&mut self) -> u32;
    /// Frames the Ethernet MAC discarded before any code saw them, because its receive ring was full.
    fn eth_rx_missed(&mut self) -> u32;
    /// One of the chip's cache counters, summed since boot: 0 to 7 are the first-level hits and misses of core 0's
    /// fetches, core 1's fetches, core 0's data and core 1's data, in that order; 8 to 11 the second-level misses of
    /// the same four.
    fn cache_count(&mut self, which: u32) -> u64;
    /// A backlog hint: zero when no frame waits for `eth_rx`, nonzero otherwise. Not an exact count.
    fn eth_rx_pending(&mut self) -> usize;

    /// Installs the USB host library and registers the gateway as its client.
    fn usb_start(&mut self) -> bool;
    /// The next USB event, its data copied into `data`.
    fn usb_next_event(&mut self, data: &mut [u8]) -> Option<UsbEv>;
    /// Events waiting to be fetched with `usb_next_event`.
    fn usb_pending(&mut self) -> usize;
    fn usb_port_status(&mut self) -> PortStatus;

    /// Starts the cipher worker task on the other core, with a ring of slots each way that holds `depth` messages
    /// of up to `msg_max` bytes. False when it could not be made.
    fn worker_start(&mut self, msg_max: usize, depth: usize) -> bool;
    /// Hands the worker a job message that `fill` writes into the worker's next slot, `msg_max` bytes, returning its
    /// length. Never blocks. False, with `fill` not called, when the worker's buffer is full or there is no worker;
    /// false also when `fill` returned None, and then nothing was handed over.
    fn worker_send(&mut self, fill: impl FnOnce(&mut [u8]) -> Option<usize>) -> bool;
    /// Lends the worker's next result message to `take` where it lies: a buffer of `head + msg_max` bytes with the
    /// message `head` bytes in, and the message's length. Blocks for at most `wait_ms`; None, with `take` not
    /// called, when nothing came.
    fn worker_recv<R>(
        &mut self,
        wait_ms: u32,
        head: usize,
        take: impl FnOnce(&mut Self, &mut [u8], usize) -> R,
    ) -> Option<R>
    where
        Self: Sized;
    /// Least free stack the worker task has had, in bytes; 0 without a worker.
    fn worker_stack_free(&mut self) -> u32;
    /// The worker's last `vector::Engine::word`; 0 before it sent one.
    fn worker_vector(&mut self) -> u32;
}
