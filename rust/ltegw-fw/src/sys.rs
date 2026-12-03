//! The board: the functions of components/ltegw_rs/shim.h and the safe `Platform` over them. This is the one module
//! allowed to cross into C. The shim takes integers and buffers the caller owns, uses a buffer only during the call
//! and keeps every ESP-IDF object to itself, so the crossings are few and all alike.

#[cfg(feature = "gateway")]
use crate::platform::{OtaEnd, Platform, PortStatus, UsbEv};
#[cfg(feature = "gateway")]
use crate::vector::VectorUnit;
#[cfg(feature = "gateway")]
use crate::worker::WorkerIo;
#[cfg(feature = "gateway")]
use core::fmt::{self, Write};
#[cfg(feature = "gateway")]
use ltegw_aead::Block;
#[cfg(feature = "gateway")]
use ltegw_aead::poly4::Table;
#[cfg(feature = "gateway")]
use ltegw_app::settings::{Ns, Store};
#[cfg(feature = "gateway")]
use ltegw_usb::{Level, Pipe, PipeSpec, Status, UsbPort};

/// shim.h `struct shim_usb_event`.
#[cfg(feature = "gateway")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ShimUsbEvent {
    kind: u8,
    pipe: u8,
    status: u8,
    addr: u8,
    len: u16,
    reserved: u16,
}

#[cfg(feature = "gateway")]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<ShimUsbEvent>() == 8);
    assert!(offset_of!(ShimUsbEvent, kind) == 0);
    assert!(offset_of!(ShimUsbEvent, pipe) == 1);
    assert!(offset_of!(ShimUsbEvent, status) == 2);
    assert!(offset_of!(ShimUsbEvent, addr) == 3);
    assert!(offset_of!(ShimUsbEvent, len) == 4);
    assert!(offset_of!(ShimUsbEvent, reserved) == 6);
};

// SAFETY: the functions marked `safe` take and return only integers (or nothing) and have no precondition: the shim
// checks its arguments and its own state (device handle, transfers, OTA handle) on every call, and abort only stops
// the board. The others take pointers and are called only through `fill`, `put`, `nvs_get`, `nvs_set`,
// `next_event`, `chacha20_blocks` and `poly1305_chunks` below.
// NO SAFE ALTERNATIVE: ESP-IDF is C; a foreign function is reachable only through a declaration in such a block.
unsafe extern "C" {
    #[link_name = "abort"]
    safe fn c_abort() -> !;

    #[cfg(feature = "gateway")]
    fn shim_log_start(unused: u32, out: *mut u8, cap: usize) -> i32;
    #[cfg(feature = "gateway")]
    fn shim_log_write(level: u32, line: *const u8, len: usize) -> i32;
    #[cfg(feature = "gateway")]
    fn shim_log_drain(unused: u32, out: *mut u8, cap: usize) -> i32;

    #[cfg(feature = "gateway")]
    safe fn shim_now_us() -> u64;
    #[cfg(feature = "gateway")]
    safe fn shim_wait(ms: u32);
    #[cfg(feature = "gateway")]
    safe fn shim_sleep(ms: u32);
    #[cfg(feature = "gateway")]
    safe fn shim_wdt_start();
    #[cfg(feature = "gateway")]
    safe fn shim_wdt_feed();
    #[cfg(feature = "gateway")]
    safe fn shim_heap_free() -> u32;
    #[cfg(feature = "gateway")]
    safe fn shim_heap_min_free() -> u32;
    #[cfg(feature = "gateway")]
    safe fn shim_stack_free_min() -> u32;
    #[cfg(feature = "gateway")]
    safe fn shim_stack_size() -> u32;
    #[cfg(feature = "gateway")]
    safe fn shim_reset_reason() -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_restart();
    #[cfg(feature = "gateway")]
    fn shim_random(unused: u32, out: *mut u8, cap: usize) -> i32;
    #[cfg(feature = "gateway")]
    fn shim_app_version(unused: u32, out: *mut u8, cap: usize) -> i32;
    fn shim_settings_override(unused: u32, out: *mut u8, cap: usize) -> i32;

    #[cfg(feature = "gateway")]
    safe fn shim_console_start() -> i32;
    #[cfg(feature = "gateway")]
    fn shim_console_read(unused: u32, out: *mut u8, cap: usize) -> i32;
    #[cfg(feature = "gateway")]
    fn shim_console_write(unused: u32, text: *const u8, len: usize) -> i32;

    #[cfg(feature = "gateway")]
    safe fn shim_nvs_init() -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_nvs_erase() -> i32;
    #[cfg(feature = "gateway")]
    fn shim_nvs_get(what: u32, key: *const u8, key_len: usize, out: *mut u8, cap: usize) -> i32;
    #[cfg(feature = "gateway")]
    fn shim_nvs_set(what: u32, key: *const u8, key_len: usize, val: *const u8, len: usize) -> i32;

    #[cfg(feature = "gateway")]
    safe fn shim_ota_on_trial() -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_ota_mark_valid() -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_ota_rollback() -> i32;
    #[cfg(feature = "gateway")]
    fn shim_ota_running_label(unused: u32, out: *mut u8, cap: usize) -> i32;
    #[cfg(feature = "gateway")]
    fn shim_ota_next_label(unused: u32, out: *mut u8, cap: usize) -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_ota_slot_size() -> u32;
    #[cfg(feature = "gateway")]
    safe fn shim_ota_begin(len: u32) -> i32;
    #[cfg(feature = "gateway")]
    fn shim_ota_write(unused: u32, chunk: *const u8, len: usize) -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_ota_end() -> i32;
    #[cfg(feature = "gateway")]
    fn shim_ota_next_version(unused: u32, out: *mut u8, cap: usize) -> i32;
    #[cfg(feature = "gateway")]
    fn shim_ota_trusted_digest(unused: u32, out: *mut u8, cap: usize) -> i32;
    safe fn shim_ota_running_len() -> u32;
    fn shim_ota_running_read(offset: u32, out: *mut u8, cap: usize) -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_ota_set_boot() -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_ota_abort();

    #[cfg(feature = "gateway")]
    fn shim_eth_start(unused: u32, mac: *mut u8, cap: usize) -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_eth_link() -> i32;
    #[cfg(feature = "gateway")]
    fn shim_eth_rx(unused: u32, out: *mut u8, cap: usize) -> i32;
    #[cfg(feature = "gateway")]
    fn shim_eth_tx(unused: u32, frame: *const u8, len: usize) -> i32;
    fn shim_eth_tx_parts(head: *const u8, head_len: usize, body: *const u8, body_len: usize)
    -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_eth_rx_dropped() -> u32;
    #[cfg(feature = "gateway")]
    safe fn shim_eth_rx_missed() -> u32;
    #[cfg(feature = "gateway")]
    safe fn shim_cache_count(which: u32) -> u64;
    #[cfg(feature = "gateway")]
    safe fn shim_eth_rx_pending() -> u32;

    #[cfg(feature = "gateway")]
    safe fn shim_usb_start() -> i32;
    #[cfg(feature = "gateway")]
    fn shim_usb_next_event(ev: *mut ShimUsbEvent, data: *mut u8, cap: usize) -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_usb_pending() -> u32;
    #[cfg(feature = "gateway")]
    safe fn shim_usb_open(addr: u32) -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_usb_close() -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_usb_ids() -> i64;
    #[cfg(feature = "gateway")]
    fn shim_usb_config_desc(unused: u32, out: *mut u8, cap: usize) -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_usb_claim(iface: u32, alt: u32) -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_usb_release(iface: u32);
    #[cfg(feature = "gateway")]
    safe fn shim_usb_pipes(
        pipe: u32,
        ep_in: u32,
        ep_out: u32,
        ep_notify: u32,
        mps: u32,
        notify_mps: u32,
    ) -> i32;
    #[cfg(feature = "gateway")]
    fn shim_usb_control(in_len: u32, buf: *const u8, len: usize) -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_usb_bulk_in(pipe: u32, len: u32) -> i32;
    #[cfg(feature = "gateway")]
    fn shim_usb_bulk_out(pipe: u32, data: *const u8, len: usize) -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_usb_interrupt_in(len: u32) -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_usb_port_power(on: u32) -> i32;
    #[cfg(feature = "gateway")]
    safe fn shim_usb_port_status() -> u32;
    #[cfg(feature = "gateway")]
    fn shim_adb_sign(unused: u32, buf: *mut u8, cap: usize) -> i32;

    #[cfg(feature = "gateway")]
    safe fn shim_worker_start(msg_max: u32, depth: u32) -> i32;
    #[cfg(feature = "gateway")]
    fn shim_worker_reserve(cap: *mut usize) -> *mut u8;
    #[cfg(feature = "gateway")]
    fn shim_worker_commit(len: usize);
    #[cfg(feature = "gateway")]
    fn shim_worker_peek(wait_ms: u32, head: u32, len: *mut usize, cap: *mut usize) -> *mut u8;
    #[cfg(feature = "gateway")]
    fn shim_worker_done();
    #[cfg(feature = "gateway")]
    fn shim_worker_take(wait_ms: u32, out: *mut u8, cap: usize) -> i32;
    #[cfg(feature = "gateway")]
    fn shim_worker_give(wait_ms: u32, msg: *const u8, len: usize) -> i32;
    #[cfg(feature = "gateway")]
    fn shim_worker_lease(
        job: *mut *const u8,
        len: *mut usize,
        result: *mut *mut u8,
        cap: *mut usize,
        result_wait_ms: u32,
    ) -> i32;
    fn shim_worker_finish(len: usize);
    safe fn shim_worker_stack_free() -> u32;
    #[cfg(feature = "gateway")]
    safe fn shim_worker_note(word: u32);
    #[cfg(feature = "gateway")]
    safe fn shim_worker_noted() -> u32;
    #[cfg(feature = "gateway")]
    fn shim_worker_log(level: u32, line: *const u8, len: usize) -> i32;

    // components/ltegw_rs/chacha20_pie.S and poly1305_pie.S.
    #[cfg(feature = "gateway")]
    fn ltegw_chacha20_blocks(state: *const Block, out: *mut Block, n: u32) -> u32;
    #[cfg(feature = "gateway")]
    fn ltegw_poly1305_chunks(h: *mut u32, table: *const Table, data: *const u8, n: u32) -> u32;
    #[cfg(feature = "gateway")]
    fn ltegw_chacha20_xor(
        state: *const Block,
        input: *const u8,
        out: *mut u8,
        n: u32,
        edge: *mut Block,
        tail: u32,
    ) -> u32;
}

/// The C library's abort: the board stops, restarts and reports why.
pub fn abort() -> ! {
    c_abort()
}

/// Tells a Rust library from an empty one. Nothing in this tree calls it.
// SAFETY: nothing else in the image defines this name.
// NO SAFE ALTERNATIVE: C finds a function only by its unmangled name.
#[unsafe(no_mangle)]
pub extern "C" fn ltegw_rs_selftest() -> u32 {
    0x5255_5354
}

/// The Rust firmware, run by the gateway task the shim creates. Never returns.
// SAFETY: nothing else in the image defines this name.
// NO SAFE ALTERNATIVE: C finds a function only by its unmangled name.
#[cfg(feature = "gateway")]
#[unsafe(no_mangle)]
pub extern "C" fn ltegw_rs_main() -> ! {
    crate::gateway::run(&mut Board)
}

/// The cipher worker, run by the second task the shim creates, on the other core. Never returns.
// SAFETY: nothing else in the image defines this name.
// NO SAFE ALTERNATIVE: C finds a function only by its unmangled name.
#[cfg(feature = "gateway")]
#[unsafe(no_mangle)]
pub extern "C" fn ltegw_rs_worker() -> ! {
    crate::worker::run(&mut WorkerSide)
}

// The two function-pointer types only name the shim's buffer functions; calling one needs the blocks below.
/// A shim function that writes at most `cap` bytes from `out` on.
#[cfg(feature = "gateway")]
type OutFn = unsafe extern "C" fn(u32, *mut u8, usize) -> i32;
/// A shim function that reads `len` bytes from `buf` on.
#[cfg(feature = "gateway")]
type InFn = unsafe extern "C" fn(u32, *const u8, usize) -> i32;

#[cfg(feature = "gateway")]
fn fill(f: OutFn, arg: u32, out: &mut [u8]) -> i32 {
    // SAFETY: `f` is one of the shim's OutFn functions (the only values of that type in this crate). Each writes at
    // most `cap` bytes from `out` on, reads only those (shim_adb_sign reads its token there), during the call only,
    // and keeps no pointer. The slice is valid, writable and unaliased for `out.len()` bytes for the whole call.
    // NO SAFE ALTERNATIVE: C can only be given memory as a raw pointer, and the compiler cannot check a C body.
    unsafe { f(arg, out.as_mut_ptr(), out.len()) }
}

#[cfg(feature = "gateway")]
fn put(f: InFn, arg: u32, buf: &[u8]) -> i32 {
    // SAFETY: `f` is one of the shim's InFn functions (the only values of that type in this crate). Each reads at
    // most `len` bytes from `buf` on, during the call only, never writes them and keeps no pointer. The slice is
    // valid and unchanged for `buf.len()` bytes for the whole call.
    // NO SAFE ALTERNATIVE: C can only be given memory as a raw pointer, and the compiler cannot check a C body.
    unsafe { f(arg, buf.as_ptr(), buf.len()) }
}

#[cfg(feature = "gateway")]
fn nvs_get(what: u32, key: &str, out: &mut [u8]) -> i32 {
    // SAFETY: shim_nvs_get reads `key_len` bytes of `key` (copying them into its own NUL-terminated buffer) and
    // writes at most `cap` bytes to `out`, during the call only. Both slices are valid for their lengths for the
    // call; `out` is writable and unaliased.
    // NO SAFE ALTERNATIVE: as for `fill`; the call takes two buffers, which neither family can carry.
    unsafe { shim_nvs_get(what, key.as_ptr(), key.len(), out.as_mut_ptr(), out.len()) }
}

#[cfg(feature = "gateway")]
fn nvs_set(what: u32, key: &str, val: &[u8]) -> i32 {
    // SAFETY: shim_nvs_set reads `key_len` bytes of `key` and `len` bytes of `val`, during the call only, and writes
    // neither. Both slices are valid for their lengths for the call.
    // NO SAFE ALTERNATIVE: as for `nvs_get`.
    unsafe { shim_nvs_set(what, key.as_ptr(), key.len(), val.as_ptr(), val.len()) }
}

#[cfg(feature = "gateway")]
fn next_event(ev: &mut ShimUsbEvent, data: &mut [u8]) -> i32 {
    // SAFETY: shim_usb_next_event writes one struct shim_usb_event to `ev` (same layout, asserted on both sides) and
    // at most `cap` bytes to `data`, during the call only. Both are valid, writable and unaliased for the call, and
    // every bit pattern is a valid ShimUsbEvent.
    // NO SAFE ALTERNATIVE: as for `fill`; the event record cannot travel through the byte-buffer families.
    unsafe { shim_usb_next_event(ev, data.as_mut_ptr(), data.len()) }
}

// The assembly loads and stores whole 16-byte rows and ignores the low four address bits.
#[cfg(feature = "gateway")]
const _: () = assert!(core::mem::size_of::<Block>() == 64 && core::mem::align_of::<Block>() == 16);

/// The vector unit's keystream: `out.len()` blocks from `state`'s counter on. False when the image has none for this
/// chip, or when a pointer is not 16-byte aligned (which the type rules out).
#[cfg(feature = "gateway")]
fn chacha20_blocks(state: &Block, out: &mut [Block]) -> bool {
    let Ok(n) = u32::try_from(out.len()) else {
        return false;
    };
    if !(core::ptr::from_ref(state).addr() | out.as_ptr().addr()).is_multiple_of(16) {
        return false;
    }
    // SAFETY: ltegw_chacha20_blocks reads the 64 bytes of `state` and writes `n` blocks of 64 bytes from `out` on,
    // during the call only, and keeps no pointer; it reads and writes nothing else in memory (no stack either). Both
    // are 16-byte aligned (Block is align(16), asserted above and checked here), which its whole-row loads and
    // stores need: they would silently drop the low address bits. `out` is valid, writable and unaliased for `n`
    // blocks. It preserves every register the RISC-V calling convention asks it to and zeroes the vector registers.
    // NO SAFE ALTERNATIVE: the vector instructions exist only in assembly; Rust has no intrinsics for them.
    let done = unsafe { ltegw_chacha20_blocks(state, out.as_mut_ptr(), n) };
    done == n
}

/// The vector unit's Poly1305: the whole 64-byte chunks of `data` that leave sixteen bytes after them, absorbed into
/// `h`. Returns how many, 0 when the image has no vector code for this chip.
#[cfg(feature = "gateway")]
fn poly1305_chunks(h: &mut [u32; 5], table: &Table, data: &[u8]) -> usize {
    let chunks = data.len().saturating_sub(16) / 64;
    let Ok(n) = u32::try_from(chunks) else {
        return 0;
    };
    if n == 0 || !core::ptr::from_ref(table).addr().is_multiple_of(16) {
        return 0;
    }
    // SAFETY: ltegw_poly1305_chunks reads and writes the five words of `h`, reads the 624 bytes of `table` and reads
    // `data` in whole 16-byte aligned blocks from the one that holds its first byte to the one that holds byte 64 n,
    // which is at most 64 n + 16 bytes from its start and so inside the slice (n is its length less sixteen, over
    // 64). All during the call only; it keeps no pointer and writes nothing else but 96 bytes of its own stack
    // frame, which it zeroes. `table` is 16-byte aligned (Table is align(16), checked here), which its row loads
    // need. It preserves every register the RISC-V calling convention asks it to and zeroes the vector registers
    // and accumulators.
    // NO SAFE ALTERNATIVE: the vector instructions exist only in assembly; Rust has no intrinsics for them.
    let done = unsafe { ltegw_poly1305_chunks(h.as_mut_ptr(), table, data.as_ptr(), n) };
    if done == n { chunks } else { 0 }
}

/// The vector unit's ChaCha20 over a packet: see `VectorUnit::chacha20_xor`. False, with nothing written, when
/// `out` is not whole blocks at a 16-byte aligned address, `input` is not sixteen bytes longer, or the image has no
/// vector code for this chip.
#[cfg(feature = "gateway")]
fn chacha20_xor(
    state: &Block,
    input: &[u8],
    out: &mut [u8],
    edge: &mut [Block; 2],
    tail: bool,
) -> bool {
    let Ok(n) = u32::try_from(out.len() / 64) else {
        return false;
    };
    let aligned = (core::ptr::from_ref(state).addr() | out.as_ptr().addr() | edge.as_ptr().addr())
        .is_multiple_of(16);
    if n == 0
        || !out.len().is_multiple_of(64)
        || input.len() < out.len().saturating_add(16)
        || !aligned
    {
        return false;
    }
    // SAFETY: ltegw_chacha20_xor reads the 64 bytes of `state`; reads `input` in whole 16-byte aligned blocks from
    // the one that holds its first byte to the one that holds byte 64 n, at most 64 n + 16 bytes from its start
    // and so inside the slice (checked above); writes exactly the 64 n bytes of `out`; and writes the first block
    // of `edge`, and the second if `tail` is not zero. All during the call only; it keeps no pointer and writes
    // nothing else but the six saved registers in its own stack frame. `state`, `out` and `edge` are 16-byte
    // aligned (checked above), which its whole-row loads and stores need: they would silently drop the low address
    // bits. `out` and `edge` are valid, writable and, being `&mut`, alias nothing else. It preserves every register
    // the RISC-V calling convention asks it to and zeroes the vector registers.
    // NO SAFE ALTERNATIVE: the vector instructions exist only in assembly; Rust has no intrinsics for them.
    let done = unsafe {
        ltegw_chacha20_xor(
            state,
            input.as_ptr(),
            out.as_mut_ptr(),
            n,
            edge.as_mut_ptr(),
            u32::from(tail),
        )
    };
    done == n
}

#[cfg(feature = "gateway")]
fn count(r: i32, cap: usize) -> usize {
    usize::try_from(r).map_or(0, |n| n.min(cap))
}

/// Text in a fixed buffer, newlines flattened.
#[cfg(feature = "gateway")]
struct Line {
    buf: [u8; 240],
    n: usize,
}

#[cfg(feature = "gateway")]
impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            // One byte is kept for the newline.
            if self.n + 1 >= self.buf.len() {
                break;
            }
            if let Some(d) = self.buf.get_mut(self.n) {
                *d = if b == b'\n' { b' ' } else { b };
                self.n += 1;
            }
        }
        Ok(())
    }
}

#[cfg(feature = "gateway")]
impl Line {
    fn emit(self, level: u8) {
        self.emit_to(shim_log_write, level);
    }

    fn emit_to(mut self, f: InFn, level: u8) {
        if let Some(d) = self.buf.get_mut(self.n) {
            *d = b'\n';
        }
        put(
            f,
            u32::from(level),
            self.buf.get(..self.n + 1).unwrap_or(&[]),
        );
    }
}

/// A panic's message, into the log that survives the restart. Called only from the panic handler.
#[cfg(feature = "gateway")]
pub fn panic_note(info: &core::panic::PanicInfo<'_>) {
    let mut line = Line {
        buf: [0; 240],
        n: 0,
    };
    let _ = write!(line, "E ({}) rust: {info}", shim_now_us() / 1000);
    line.emit(b'E');
}

#[cfg(feature = "gateway")]
fn ns_code(ns: Ns) -> u32 {
    match ns {
        Ns::Settings => 0,
        Ns::Runtime => 1,
    }
}

#[cfg(feature = "gateway")]
fn pipe_code(p: Pipe) -> u32 {
    match p {
        Pipe::Data => 0,
        Pipe::Adb => 1,
    }
}

#[cfg(feature = "gateway")]
fn status_of(code: u8) -> Status {
    match code {
        0 => Status::Completed,
        1 => Status::Stall,
        3 => Status::Canceled,
        4 => Status::NoDevice,
        _ => Status::Error,
    }
}

// The type byte of shim_nvs_get and shim_nvs_set.
#[cfg(feature = "gateway")]
const T_U16: u32 = 1 << 8;
#[cfg(feature = "gateway")]
const T_U32: u32 = 2 << 8;
#[cfg(feature = "gateway")]
const T_U64: u32 = 3 << 8;
#[cfg(feature = "gateway")]
const T_BLOB: u32 = 4 << 8;

/// The board. All its state is inside the shim.
#[cfg(feature = "gateway")]
pub struct Board;

/// The worker task's ends of the two rings, and nothing else of the board.
#[cfg(feature = "gateway")]
pub struct WorkerSide;

/// How long the worker waits for room for a result before dropping it.
#[cfg(feature = "gateway")]
const GIVE_MS: u32 = 10;

#[cfg(feature = "gateway")]
impl WorkerIo for WorkerSide {
    fn take(&mut self, out: &mut [u8]) -> usize {
        count(fill(shim_worker_take, u32::MAX, out), out.len())
    }
    fn give(&mut self, msg: &[u8]) -> bool {
        put(shim_worker_give, GIVE_MS, msg) == 0
    }
    fn with_buffers(
        &mut self,
        _job: &mut [u8],
        _result: &mut [u8],
        run: impl FnOnce(&mut Self, &[u8], &mut [u8]) -> Option<usize>,
    ) -> bool {
        let (mut job, mut result) = (core::ptr::null(), core::ptr::null_mut());
        let (mut len, mut cap) = (0usize, 0usize);
        // SAFETY: only the cipher task constructs WorkerSide. All four distinct out-parameters are valid
        // for this call. The shim returns two disjoint live allocations held exclusively until finish.
        // NO SAFE ALTERNATIVE: the C-owned ring slots must cross the boundary as pointers and lengths.
        let leased =
            unsafe { shim_worker_lease(&mut job, &mut len, &mut result, &mut cap, GIVE_MS) };
        if leased <= 0 {
            return leased < 0;
        }
        let n = if !job.is_null()
            && !result.is_null()
            && len > 0
            && len <= crate::pipe::MSG_MAX
            && cap == crate::pipe::MSG_MAX
        {
            // SAFETY: the acquired input slot contains len initialized bytes and cannot be reused until
            // finish. This task never writes it, and the callback cannot return a reference to it.
            // NO SAFE ALTERNATIVE: forming a slice over the C allocation requires a raw-pointer conversion.
            let input = unsafe { core::slice::from_raw_parts(job, len) };
            // SAFETY: the separate output slot holds cap initialized bytes, has no other reader or writer,
            // and remains unpublished until finish. This reference ends when the callback returns.
            // NO SAFE ALTERNATIVE: as above, for the writable slot.
            let output = unsafe { core::slice::from_raw_parts_mut(result, cap) };
            run(self, input, output).filter(|n| *n <= cap).unwrap_or(0)
        } else {
            0
        };
        // SAFETY: the callback's references have ended. The live lease owns the input to wipe and output
        // to publish; n is zero or within its capacity. No pointer or reference escapes this method.
        // NO SAFE ALTERNATIVE: the shim owns the ring cursors and must release them at this C boundary.
        unsafe { shim_worker_finish(n) };
        true
    }
    fn now_us(&mut self) -> u64 {
        shim_now_us()
    }
    fn log(&mut self, error: bool, msg: fmt::Arguments<'_>) {
        let mut line = Line {
            buf: [0; 240],
            n: 0,
        };
        let c = if error { 'E' } else { 'I' };
        let _ = write!(line, "{c} ({}) worker: {msg}", shim_now_us() / 1000);
        line.emit_to(shim_worker_log, c as u8);
    }
    fn note(&mut self, word: u32) {
        shim_worker_note(word);
    }
}

#[cfg(feature = "gateway")]
impl VectorUnit for WorkerSide {
    fn chacha20_blocks(&mut self, state: &Block, out: &mut [Block]) -> bool {
        chacha20_blocks(state, out)
    }
    fn poly1305_chunks(&mut self, h: &mut [u32; 5], table: &Table, data: &[u8]) -> usize {
        poly1305_chunks(h, table, data)
    }
    fn chacha20_xor(
        &mut self,
        state: &Block,
        input: &[u8],
        out: &mut [u8],
        edge: &mut [Block; 2],
        tail: bool,
    ) -> bool {
        chacha20_xor(state, input, out, edge, tail)
    }
}

#[cfg(feature = "gateway")]
impl VectorUnit for Board {
    fn chacha20_blocks(&mut self, state: &Block, out: &mut [Block]) -> bool {
        chacha20_blocks(state, out)
    }
    fn poly1305_chunks(&mut self, h: &mut [u32; 5], table: &Table, data: &[u8]) -> usize {
        poly1305_chunks(h, table, data)
    }
    fn chacha20_xor(
        &mut self,
        state: &Block,
        input: &[u8],
        out: &mut [u8],
        edge: &mut [Block; 2],
        tail: bool,
    ) -> bool {
        chacha20_xor(state, input, out, edge, tail)
    }
}

#[cfg(feature = "gateway")]
impl Store for Board {
    fn get_u16(&mut self, ns: Ns, key: &str) -> Option<u16> {
        let mut b = [0u8; 2];
        (nvs_get(ns_code(ns) | T_U16, key, &mut b) == 2).then(|| u16::from_le_bytes(b))
    }
    fn get_u32(&mut self, ns: Ns, key: &str) -> Option<u32> {
        let mut b = [0u8; 4];
        (nvs_get(ns_code(ns) | T_U32, key, &mut b) == 4).then(|| u32::from_le_bytes(b))
    }
    fn get_u64(&mut self, ns: Ns, key: &str) -> Option<u64> {
        let mut b = [0u8; 8];
        (nvs_get(ns_code(ns) | T_U64, key, &mut b) == 8).then(|| u64::from_le_bytes(b))
    }
    fn get_blob32(&mut self, ns: Ns, key: &str) -> Option<[u8; 32]> {
        let mut b = [0u8; 32];
        (nvs_get(ns_code(ns) | T_BLOB, key, &mut b) == 32).then_some(b)
    }
    fn set_u16(&mut self, ns: Ns, key: &str, v: u16) -> bool {
        nvs_set(ns_code(ns) | T_U16, key, &v.to_le_bytes()) == 0
    }
    fn set_u32(&mut self, ns: Ns, key: &str, v: u32) -> bool {
        nvs_set(ns_code(ns) | T_U32, key, &v.to_le_bytes()) == 0
    }
    fn set_u64(&mut self, ns: Ns, key: &str, v: u64) -> bool {
        nvs_set(ns_code(ns) | T_U64, key, &v.to_le_bytes()) == 0
    }
    fn set_blob32(&mut self, ns: Ns, key: &str, v: &[u8; 32]) -> bool {
        nvs_set(ns_code(ns) | T_BLOB, key, v) == 0
    }
}

#[cfg(feature = "gateway")]
impl UsbPort for Board {
    fn open(&mut self, addr: u8) -> bool {
        shim_usb_open(u32::from(addr)) == 0
    }
    fn close(&mut self) {
        let _ = shim_usb_close();
    }
    fn device_ids(&self) -> Option<(u16, u16)> {
        let v = shim_usb_ids();
        (v >= 0).then_some(((v >> 16) as u16, v as u16))
    }
    fn config_descriptor(&self, out: &mut [u8]) -> usize {
        count(fill(shim_usb_config_desc, 0, out), out.len())
    }
    fn claim(&mut self, interface: u8, alt: u8) -> bool {
        shim_usb_claim(u32::from(interface), u32::from(alt)) == 0
    }
    fn release(&mut self, interface: u8) {
        shim_usb_release(u32::from(interface));
    }
    fn pipes(&mut self, pipe: Pipe, spec: &PipeSpec) -> bool {
        shim_usb_pipes(
            pipe_code(pipe),
            u32::from(spec.ep_in),
            u32::from(spec.ep_out),
            u32::from(spec.ep_notify),
            u32::from(spec.mps),
            u32::from(spec.notify_mps),
        ) == 0
    }
    fn control(&mut self, setup: [u8; 8], data_out: &[u8], in_len: usize) -> bool {
        let mut buf = [0u8; 8 + 256];
        let n = 8 + data_out.len();
        let (Some(head), Ok(in_len)) = (buf.get_mut(..8), u32::try_from(in_len)) else {
            return false;
        };
        head.copy_from_slice(&setup);
        let Some(d) = buf.get_mut(8..n) else {
            return false;
        };
        d.copy_from_slice(data_out);
        put(shim_usb_control, in_len, buf.get(..n).unwrap_or(&[])) == 0
    }
    fn bulk_in(&mut self, pipe: Pipe, len: usize) -> bool {
        u32::try_from(len).is_ok_and(|l| shim_usb_bulk_in(pipe_code(pipe), l) == 0)
    }
    fn bulk_out(&mut self, pipe: Pipe, data: &[u8]) -> bool {
        put(shim_usb_bulk_out, pipe_code(pipe), data) == 0
    }
    fn interrupt_in(&mut self, len: usize) -> bool {
        u32::try_from(len).is_ok_and(|l| shim_usb_interrupt_in(l) == 0)
    }
    fn port_power(&mut self, on: bool) -> bool {
        shim_usb_port_power(u32::from(on)) == 0
    }
    fn sign_adb_token(&mut self, token: &[u8; 20], sig: &mut [u8]) -> Option<usize> {
        let mut buf = [0u8; 512];
        buf.get_mut(..20)?.copy_from_slice(token);
        let n = count(fill(shim_adb_sign, 0, &mut buf), buf.len());
        let d = sig.get_mut(..n)?;
        d.copy_from_slice(buf.get(..n)?);
        (n > 0).then_some(n)
    }
    fn log(&mut self, level: Level, msg: fmt::Arguments<'_>) {
        let mut line = Line {
            buf: [0; 240],
            n: 0,
        };
        let c = match level {
            Level::Info => 'I',
            Level::Warn => 'W',
        };
        let _ = write!(line, "{c} ({}) usb: {msg}", shim_now_us() / 1000);
        line.emit(c as u8);
    }
}

#[cfg(feature = "gateway")]
impl Platform for Board {
    fn now_us(&mut self) -> u64 {
        shim_now_us()
    }
    fn wait(&mut self, ms: u32) {
        shim_wait(ms);
    }
    fn sleep(&mut self, ms: u32) {
        shim_sleep(ms);
    }
    fn wdt_start(&mut self) {
        shim_wdt_start();
    }
    fn wdt_feed(&mut self) {
        shim_wdt_feed();
    }
    fn log_start(&mut self, prev: &mut [u8]) -> usize {
        count(fill(shim_log_start, 0, prev), prev.len())
    }
    fn log_line(&mut self, level: u8, line: &[u8]) {
        put(shim_log_write, u32::from(level), line);
    }
    fn idf_log_drain(&mut self, out: &mut [u8]) -> usize {
        count(fill(shim_log_drain, 0, out), out.len())
    }
    fn console_start(&mut self) -> bool {
        shim_console_start() == 0
    }
    fn console_read(&mut self, out: &mut [u8]) -> usize {
        count(fill(shim_console_read, 0, out), out.len())
    }
    fn console_write(&mut self, text: &[u8]) {
        if !text.is_empty() {
            put(shim_console_write, 0, text);
        }
    }
    fn random(&mut self, out: &mut [u8]) {
        fill(shim_random, 0, out);
    }
    fn app_version(&mut self, out: &mut [u8]) -> usize {
        count(fill(shim_app_version, 0, out), out.len())
    }
    fn settings_override(&mut self, out: &mut [u8]) -> usize {
        count(fill(shim_settings_override, 0, out), out.len())
    }
    fn reset_reason(&mut self) -> i32 {
        shim_reset_reason()
    }
    fn heap_free(&mut self) -> u32 {
        shim_heap_free()
    }
    fn heap_min_free(&mut self) -> u32 {
        shim_heap_min_free()
    }
    fn stack_free_min(&mut self) -> u32 {
        shim_stack_free_min()
    }
    fn stack_size(&mut self) -> u32 {
        shim_stack_size()
    }
    fn restart(&mut self) {
        shim_restart();
    }
    fn nvs_init(&mut self) -> Result<(), i32> {
        match shim_nvs_init() {
            0 => Ok(()),
            e => Err(e),
        }
    }
    fn nvs_erase(&mut self) -> bool {
        shim_nvs_erase() == 0
    }
    fn ota_on_trial(&mut self) -> bool {
        shim_ota_on_trial() == 1
    }
    fn ota_mark_valid(&mut self) -> bool {
        shim_ota_mark_valid() == 0
    }
    fn ota_rollback(&mut self) {
        shim_ota_rollback();
    }
    fn ota_running_label(&mut self, out: &mut [u8]) -> usize {
        count(fill(shim_ota_running_label, 0, out), out.len())
    }
    fn ota_next_label(&mut self, out: &mut [u8]) -> usize {
        count(fill(shim_ota_next_label, 0, out), out.len())
    }
    fn ota_slot_size(&mut self) -> u32 {
        shim_ota_slot_size()
    }
    fn ota_begin(&mut self, len: u32) -> bool {
        shim_ota_begin(len) == 0
    }
    fn ota_write(&mut self, chunk: &[u8]) -> bool {
        put(shim_ota_write, 0, chunk) == 0
    }
    fn ota_end(&mut self) -> OtaEnd {
        match shim_ota_end() {
            0 => OtaEnd::Ok,
            e => OtaEnd::Refused(e),
        }
    }
    fn ota_next_version(&mut self, out: &mut [u8]) -> usize {
        count(fill(shim_ota_next_version, 0, out), out.len())
    }
    fn ota_trusted_digest(&mut self, out: &mut [u8; 32]) -> bool {
        fill(shim_ota_trusted_digest, 0, out) == 32
    }
    fn ota_running_len(&mut self) -> u32 {
        shim_ota_running_len()
    }
    fn ota_running_read(&mut self, offset: u32, out: &mut [u8]) -> bool {
        let n = out.len();
        usize::try_from(fill(shim_ota_running_read, offset, out)) == Ok(n)
    }
    fn ota_set_boot(&mut self) -> bool {
        shim_ota_set_boot() == 0
    }
    fn ota_abort(&mut self) {
        shim_ota_abort();
    }
    fn eth_start(&mut self) -> Option<[u8; 6]> {
        let mut mac = [0u8; 6];
        (fill(shim_eth_start, 0, &mut mac) == 6).then_some(mac)
    }
    fn eth_link(&mut self) -> bool {
        shim_eth_link() != 0
    }
    fn eth_rx(&mut self, out: &mut [u8]) -> Option<usize> {
        let n = count(fill(shim_eth_rx, 0, out), out.len());
        (n > 0).then_some(n)
    }
    fn eth_tx(&mut self, frame: &[u8]) -> bool {
        put(shim_eth_tx, 0, frame) == 0
    }
    fn eth_tx_parts(&mut self, head: &[u8], body: &[u8]) -> bool {
        // SAFETY: the shim reads both valid slices only during this call, copies them into its DMA buffer,
        // never modifies them and retains neither pointer. It rejects lengths that exceed the DMA buffer.
        // NO SAFE ALTERNATIVE: the C boundary needs two raw pointer/length pairs; `put` carries only one.
        unsafe { shim_eth_tx_parts(head.as_ptr(), head.len(), body.as_ptr(), body.len()) == 0 }
    }
    fn eth_rx_dropped(&mut self) -> u32 {
        shim_eth_rx_dropped()
    }
    fn eth_rx_missed(&mut self) -> u32 {
        shim_eth_rx_missed()
    }
    fn cache_count(&mut self, which: u32) -> u64 {
        shim_cache_count(which)
    }
    fn eth_rx_pending(&mut self) -> usize {
        shim_eth_rx_pending() as usize
    }
    fn usb_start(&mut self) -> bool {
        shim_usb_start() == 0
    }
    fn usb_next_event(&mut self, data: &mut [u8]) -> Option<UsbEv> {
        let mut ev = ShimUsbEvent::default();
        if next_event(&mut ev, data) != 1 {
            return None;
        }
        let len = usize::from(ev.len).min(data.len());
        let status = status_of(ev.status);
        let pipe = if ev.pipe == 1 { Pipe::Adb } else { Pipe::Data };
        match ev.kind {
            1 => Some(UsbEv::NewDevice(ev.addr)),
            2 => Some(UsbEv::Gone),
            3 => Some(UsbEv::Control { status, len }),
            4 => Some(UsbEv::BulkIn { pipe, status, len }),
            5 => Some(UsbEv::BulkOut { pipe, status }),
            6 => Some(UsbEv::Interrupt { status, len }),
            _ => None,
        }
    }
    fn usb_pending(&mut self) -> usize {
        shim_usb_pending() as usize
    }
    fn worker_start(&mut self, msg_max: usize, depth: usize) -> bool {
        match (u32::try_from(msg_max), u32::try_from(depth)) {
            (Ok(m), Ok(d)) => shim_worker_start(m, d) == 0,
            _ => false,
        }
    }
    fn worker_send(&mut self, fill: impl FnOnce(&mut [u8]) -> Option<usize>) -> bool {
        let mut cap = 0usize;
        // SAFETY: only the gateway task constructs Board. `cap` is a valid out-parameter for this call. A non-null
        // return is a C ring slot of `cap` bytes that the shim keeps from the worker until commit.
        // NO SAFE ALTERNATIVE: the C-owned ring slot must cross the boundary as a pointer and a length.
        let slot = unsafe { shim_worker_reserve(&mut cap) };
        if slot.is_null() {
            return false;
        }
        let n = if cap == crate::pipe::MSG_MAX {
            // SAFETY: the reserved slot holds cap initialized bytes, has no other reader or writer, and stays
            // unpublished until commit. This reference ends when `fill` returns.
            // NO SAFE ALTERNATIVE: forming a slice over the C allocation requires a raw-pointer conversion.
            let out = unsafe { core::slice::from_raw_parts_mut(slot, cap) };
            fill(out).filter(|n| *n <= cap).unwrap_or(0)
        } else {
            0
        };
        // SAFETY: the slice reference has ended. n is zero, which gives the slot back, or within its capacity.
        // NO SAFE ALTERNATIVE: the shim owns the ring cursors and must publish at this C boundary.
        unsafe { shim_worker_commit(n) };
        n > 0
    }
    fn worker_recv<R>(
        &mut self,
        wait_ms: u32,
        head: usize,
        take: impl FnOnce(&mut Self, &mut [u8], usize) -> R,
    ) -> Option<R> {
        let (mut len, mut cap) = (0usize, 0usize);
        let lead = u32::try_from(head).ok()?;
        // SAFETY: only the gateway task constructs Board. Both out-parameters are valid for this call. A non-null
        // return is `head` bytes before a result in a C ring slot, with `head + cap` bytes from there that the
        // shim keeps from the worker until done.
        // NO SAFE ALTERNATIVE: the C-owned ring slot must cross the boundary as a pointer and lengths.
        let buf = unsafe { shim_worker_peek(wait_ms, lead, &mut len, &mut cap) };
        if buf.is_null() {
            return None;
        }
        let r = if cap == crate::pipe::MSG_MAX && len > 0 && len <= cap {
            // SAFETY: the lent slot holds head + cap initialized bytes from `buf` on, which the worker neither
            // reads nor writes until done. This reference ends when `take` returns.
            // NO SAFE ALTERNATIVE: forming a slice over the C allocation requires a raw-pointer conversion.
            let b = unsafe { core::slice::from_raw_parts_mut(buf, head + cap) };
            Some(take(self, b, len))
        } else {
            None
        };
        // SAFETY: the slice reference has ended; the shim may now let the worker reuse the slot.
        // NO SAFE ALTERNATIVE: the shim owns the ring cursors and must release them at this C boundary.
        unsafe { shim_worker_done() };
        r
    }
    fn worker_stack_free(&mut self) -> u32 {
        shim_worker_stack_free()
    }
    fn worker_vector(&mut self) -> u32 {
        shim_worker_noted()
    }
    fn usb_port_status(&mut self) -> PortStatus {
        let v = shim_usb_port_status();
        PortStatus {
            connected: (v & 1) as u8,
            enabled: ((v >> 1) & 1) as u8,
            lines: ((v >> 2) & 3) as u8,
        }
    }
}
