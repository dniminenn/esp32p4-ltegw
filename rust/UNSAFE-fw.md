# `unsafe` in rust/ltegw-fw

## Totals

| What | Lines |
|---|---|
| Code that is `unsafe`, all in `src/sys.rs` | **25**: 1 foreign block, 3 export attributes, 2 function-pointer types, 19 blocks |
| Lint attributes that name `unsafe_code` or an unsafe lint | **17** |

Total: **42** lines, which is exactly what `grep -n unsafe rust/ltegw-fw/src/*.rs` prints.
`rust/ltegw-fw/check-unsafe.sh` (run by `make test`) compares the two and fails on any difference.

The crate root has `#![deny(unsafe_code)]` and allows it for `mod sys` only; every other module file starts with
`#![forbid(unsafe_code)]`. `clippy::undocumented_unsafe_blocks` and `clippy::multiple_unsafe_ops_per_block` are denied:
each block holds one call and has its `SAFETY:` and `NO SAFE ALTERNATIVE:` comment directly above it. There is no
`unsafe fn`, no `unsafe impl`, no `static mut`, no transmute, no unchecked indexing and no inline assembly.
Without the `gateway` feature only two of the twenty-five are compiled: the foreign block (with `abort` only) and the
export of `ltegw_rs_selftest`.

The firmware runs two Rust tasks: the gateway (`ltegw_rs_main`) and the cipher worker (`ltegw_rs_worker`), each
entered once by the shim. They share no Rust statics or atomics. Jobs and results pass through two C-owned rings, and
each task borrows a slot only while the shim keeps it from the other. The gateway writes a job into the next input
slot, which the shim publishes afterwards, and reads a result where it lies in the oldest output slot, which the
shim gives back to the worker afterwards. The worker borrows one input slot and one unpublished output slot during a
single callback. The shim holds both cursors until the references end, wipes the input's header, where the key is,
then publishes the result. Every slot is initialized at allocation. On output timeout it discards the input so stale
results cannot block recovery.

The shim's C functions that take only integers are declared `safe fn` inside the foreign block, so calling them needs
no block. The copying interfaces use nine wrappers, each one block. The worker lease uses four additional blocks: acquire, two bounded slice conversions, and release after those references end. The gateway's two loans use three each: acquire, one bounded slice conversion, and release after that reference ends.

Three foreign functions are assembly: `ltegw_chacha20_blocks` and `ltegw_chacha20_xor` in
`components/ltegw_rs/chacha20_pie.S`, and `ltegw_poly1305_chunks` in `components/ltegw_rs/poly1305_pie.S`.
Each task runs the full comparison with scalar ChaCha20 and Poly1305 at startup, then a smaller fresh-key check
every minute (`src/vector.rs`), and falls back to scalar code for good on any difference.

## Every occurrence in code

Paths are relative to `rust/ltegw-fw`.

| Where | What | Precondition | Why no safe alternative |
|---|---|---|---|
| `src/sys.rs:52` | `unsafe extern "C"` block: the declarations of `abort`, the 78 functions of `components/ltegw_rs/shim.h` (44 of them `safe`) and the three assembly routines `ltegw_chacha20_blocks`, `ltegw_poly1305_chunks` and `ltegw_chacha20_xor` | Each signature matches shim.h. The ones marked `safe` take and return only integers and have no precondition: the shim checks its arguments and its own state (device handle, transfers, OTA handle) on every call. | ESP-IDF is C; a foreign function can be reached only through such a declaration. |
| `src/sys.rs:252` | `#[unsafe(no_mangle)]` on `ltegw_rs_selftest` | No other object in the image defines the name. | C calls a function only by its unmangled name. |
| `src/sys.rs:261` | `#[unsafe(no_mangle)]` on `ltegw_rs_main`, the gateway task's body | No other object in the image defines the name. | C calls a function only by its unmangled name. |
| `src/sys.rs:270` | `#[unsafe(no_mangle)]` on `ltegw_rs_worker`, the cipher worker task's body | No other object in the image defines the name. | C calls a function only by its unmangled name. |
| `src/sys.rs:278` | type `OutFn = unsafe extern "C" fn(u32, *mut u8, usize) -> i32` | None: a type, executes nothing. | It names the shim's write-to-buffer functions so that one wrapper (`fill`) serves all sixteen. Without the keyword the type could be called with no block at all. |
| `src/sys.rs:281` | type `InFn = unsafe extern "C" fn(u32, *const u8, usize) -> i32` | None: a type, executes nothing. | As `OutFn`, for the seven read-from-buffer functions and `put`. |
| `src/sys.rs:289` | block in `fill`: calls an `OutFn` with `out` | The function writes at most `cap` bytes from `out` on and reads only those, during the call only, and keeps no pointer; the slice is valid, writable and unaliased for `out.len()` bytes for the whole call. | C can be given memory only as a raw pointer, and the compiler cannot check a C body. |
| `src/sys.rs:298` | block in `put`: calls an `InFn` with `buf` | The function reads at most `len` bytes from `buf` on, during the call only, never writes them and keeps no pointer; the slice is valid and unchanged for the call. | As `fill`. |
| `src/sys.rs:307` | block in `nvs_get`: `shim_nvs_get` with a key and an output buffer | It reads `key_len` bytes of the key (copying them into its own NUL-terminated buffer) and writes at most `cap` bytes to `out`, during the call only. | As `fill`; the call takes two buffers, which neither family carries. |
| `src/sys.rs:315` | block in `nvs_set`: `shim_nvs_set` with a key and a value | It reads `key_len` bytes of the key and `len` bytes of the value, during the call only, and writes neither. | As `nvs_get`. |
| `src/sys.rs:324` | block in `next_event`: `shim_usb_next_event` with the event record and a data buffer | It writes one `struct shim_usb_event` (layout asserted in shim.h with `_Static_assert` and in sys.rs with `const` asserts) and at most `cap` bytes of data, during the call only; every bit pattern is a valid `ShimUsbEvent`. | As `fill`; the record cannot travel through the byte-buffer families. |
| `src/sys.rs:347` | block in `chacha20_blocks`: `ltegw_chacha20_blocks` with the input block and `n` output blocks | It reads the 64 bytes of `state` and writes `n` 64-byte blocks from `out` on, during the call only, keeps no pointer and touches no other memory, not even the stack. Both are 16-byte aligned (`Block` is `align(16)`, asserted at compile time and checked before the call), which its whole-row vector loads and stores need: they ignore the low four address bits. It preserves the registers the calling convention requires and zeroes the vector registers. | The vector instructions exist only in assembly; Rust has no intrinsics for them. |
| `src/sys.rs:370` | block in `poly1305_chunks`: `ltegw_poly1305_chunks` with the accumulator, the table and `n` chunks of data | It reads and writes the five words of `h`, reads the 624 bytes of `table` and reads `data` in whole 16-byte aligned blocks from the one that holds its first byte to the one that holds byte 64 n: at most 64 n + 16 bytes from its start, inside the slice because n is its length less sixteen, over 64. During the call only; it keeps no pointer and writes nothing else but its own 96-byte stack frame, which it zeroes. `table` is 16-byte aligned (`Table` is `align(16)`, checked before the call), which its row loads need. It preserves the registers the calling convention requires and zeroes the vector registers and accumulators. | The vector instructions exist only in assembly; Rust has no intrinsics for them. |
| `src/sys.rs:406` | block in `chacha20_xor`: `ltegw_chacha20_xor` with the input block, the packet, the output and the two edge blocks | It reads the 64 bytes of `state`, reads `input` in whole 16-byte aligned blocks from the one that holds its first byte to the one that holds byte 64 n (at most 64 n + 16 bytes from its start, inside the slice because the length is checked before the call), writes exactly the 64 n bytes of `out`, and writes the first block of `edge` and, when asked, the second. During the call only; it keeps no pointer and writes nothing else but six saved registers in its own stack frame. `state`, `out` and `edge` are 16-byte aligned (checked before the call), which its whole-row loads and stores need. It preserves the registers the calling convention requires and zeroes the vector registers. | The vector instructions exist only in assembly; Rust has no intrinsics for them. |

| `src/sys.rs:881` | block in `eth_tx_parts`: `shim_eth_tx_parts` with the frame header and payload | Both slices remain readable and unchanged during the call. The shim bounds their combined size, copies them into its own DMA buffer, and keeps neither pointer. | C needs two pointer/length pairs; `put` carries only one. |

| `src/sys.rs:546` | block in `with_buffers`: lease call | Four distinct live out-parameters receive two disjoint C ring slots held until finish. Only the worker task calls this method. | C allocations cross the boundary as pointers and lengths. |
| `src/sys.rs:559` | block in `with_buffers`: input slice | The published input contains len initialized bytes; its tail is held until finish, preventing overwrite. The callback cannot retain its reference. | A borrowed C allocation requires a raw-pointer conversion. |
| `src/sys.rs:563` | block in `with_buffers`: output slice | The distinct slot was initialized when allocated and stays unpublished and exclusive until finish. The callback cannot retain its reference. | As for the input slice, with exclusive access. |
| `src/sys.rs:571` | block in `with_buffers`: finish call | Both slice references have ended. The result length is zero or within capacity; the shim wipes and releases the input and publishes only a complete result. | The C shim owns and advances the queue cursors. |
| `src/sys.rs:930` | block in `worker_send`: reserve call | One live out-parameter receives the capacity of the next input slot, which the shim leaves unpublished until commit and reserves only once. Only the gateway task calls this method. | C allocations cross the boundary as pointers and lengths. |
| `src/sys.rs:938` | block in `worker_send`: job slice | The slot was initialized when allocated, holds `cap` bytes (checked to be the message size the rings were made with) and is invisible to the worker until commit. The callback cannot retain its reference. | A borrowed C allocation requires a raw-pointer conversion. |
| `src/sys.rs:945` | block in `worker_send`: commit call | The slice reference has ended. The length is zero, which gives the slot back unpublished, or within capacity. | The C shim owns and advances the queue cursors. |
| `src/sys.rs:960` | block in `worker_recv`: peek call | Two live out-parameters receive the length of the oldest result and the slot's capacity. The shim keeps the output tail on that slot until done, so the worker cannot write it, lends it only once, and refuses more room in front than the slot has. Only the gateway task calls this method. | C allocations cross the boundary as pointers and lengths. |
| `src/sys.rs:968` | block in `worker_recv`: result slice | `head + cap` bytes from the pointer lie inside the slot, initialized when allocated; `cap` is checked to be the message size the rings were made with and the length to be within it. The callback cannot retain its reference. | As for the job slice. |
| `src/sys.rs:975` | block in `worker_recv`: done call | The slice reference has ended; the worker may then reuse the slot. | The C shim owns and advances the queue cursors. |

## Lint attributes

| Where | Attribute |
|---|---|
| `src/bench.rs:3` | `#![forbid(unsafe_code)]` |
| `src/change.rs:4` | `#![forbid(unsafe_code)]` |
| `src/fwd.rs:4` | `#![forbid(unsafe_code)]` |
| `src/gateway.rs:3` | `#![forbid(unsafe_code)]` |
| `src/inbox.rs:4` | `#![forbid(unsafe_code)]` |
| `src/lib.rs:5` | `#![deny(unsafe_code)]` |
| `src/lib.rs:6` | `#![deny(clippy::undocumented_unsafe_blocks)]` |
| `src/lib.rs:7` | `#![deny(clippy::multiple_unsafe_ops_per_block)]` |
| `src/lib.rs:32` | `#[allow(unsafe_code)]` on `mod sys` |
| `src/log.rs:3` | `#![forbid(unsafe_code)]` |
| `src/pipe.rs:9` | `#![forbid(unsafe_code)]` |
| `src/platform.rs:3` | `#![forbid(unsafe_code)]` |
| `src/prof.rs:3` | `#![forbid(unsafe_code)]` |
| `src/sntp.rs:3` | `#![forbid(unsafe_code)]` |
| `src/supervise.rs:4` | `#![forbid(unsafe_code)]` |
| `src/vector.rs:5` | `#![forbid(unsafe_code)]` |
| `src/worker.rs:4` | `#![forbid(unsafe_code)]` |
