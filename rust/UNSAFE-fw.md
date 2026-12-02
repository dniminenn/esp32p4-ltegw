# `unsafe` in rust/ltegw-fw

## Totals

| What | Lines |
|---|---|
| Code that is `unsafe`, all in `src/sys.rs` | **13**: 1 foreign block, 3 export attributes, 2 function-pointer types, 7 blocks |
| Lint attributes that name `unsafe_code` or an unsafe lint | **17** |

Total: **31** lines, which is exactly what `grep -n unsafe rust/ltegw-fw/src/*.rs` prints.
`rust/ltegw-fw/check-unsafe.sh` (run by `make test`) compares the two and fails on any difference.

The crate root has `#![deny(unsafe_code)]` and allows it for `mod sys` only; every other module file starts with
`#![forbid(unsafe_code)]`. `clippy::undocumented_unsafe_blocks` and `clippy::multiple_unsafe_ops_per_block` are denied:
each block holds one call and has its `SAFETY:` and `NO SAFE ALTERNATIVE:` comment directly above it. There is no
`unsafe fn`, no `unsafe impl`, no `static mut`, no transmute, no raw-pointer dereference and no inline assembly.
Without the `gateway` feature only two of the thirteen are compiled: the foreign block (with `abort` only) and the
export of `ltegw_rs_selftest`.

The firmware runs two Rust tasks: the gateway (`ltegw_rs_main`) and the cipher worker (`ltegw_rs_worker`), each
entered once by the shim. They share no Rust state: no statics, no atomics, no pointers. The worker gets copies of
job messages and returns copies of results through two rings of slots that only the shim touches, called
through `fill` and `put` like every other buffer function.

The shim's C functions that take only integers are declared `safe fn` inside the foreign block, so calling them needs
no block. Every function that takes memory is called through one of seven wrappers, each one block.

Two foreign functions are not C: `ltegw_chacha20_blocks` in `components/ltegw_rs/chacha20_pie.S` and
`ltegw_poly1305_chunks` in `components/ltegw_rs/poly1305_pie.S`, handwritten assembly for the chip's vector unit,
called only through `chacha20_blocks` and `poly1305_chunks`. Their output is never used unchecked: each task compares
them with the scalar ChaCha20 and with the written-out Poly1305 computation of `ltegw-aead` at start and every minute
while in use (`src/vector.rs`) and falls back to the scalar code for good on any difference.

## Every occurrence in code

Paths are relative to `rust/ltegw-fw`.

| Where | What | Precondition | Why no safe alternative |
|---|---|---|---|
| `src/sys.rs:52` | `unsafe extern "C"` block: the declarations of `abort`, the 73 functions of `components/ltegw_rs/shim.h` (44 of them `safe`) and the three assembly routines `ltegw_chacha20_blocks`, `ltegw_poly1305_chunks` and `ltegw_chacha20_xor` | Each signature matches shim.h. The ones marked `safe` take and return only integers and have no precondition: the shim checks its arguments and its own state (device handle, transfers, OTA handle) on every call. | ESP-IDF is C; a foreign function can be reached only through such a declaration. |
| `src/sys.rs:238` | `#[unsafe(no_mangle)]` on `ltegw_rs_selftest` | No other object in the image defines the name. | C calls a function only by its unmangled name. |
| `src/sys.rs:247` | `#[unsafe(no_mangle)]` on `ltegw_rs_main`, the gateway task's body | No other object in the image defines the name. | C calls a function only by its unmangled name. |
| `src/sys.rs:256` | `#[unsafe(no_mangle)]` on `ltegw_rs_worker`, the cipher worker task's body | No other object in the image defines the name. | C calls a function only by its unmangled name. |
| `src/sys.rs:264` | type `OutFn = unsafe extern "C" fn(u32, *mut u8, usize) -> i32` | None: a type, executes nothing. | It names the shim's write-to-buffer functions so that one wrapper (`fill`) serves all seventeen. Without the keyword the type could be called with no block at all. |
| `src/sys.rs:267` | type `InFn = unsafe extern "C" fn(u32, *const u8, usize) -> i32` | None: a type, executes nothing. | As `OutFn`, for the eight read-from-buffer functions and `put`. |
| `src/sys.rs:275` | block in `fill`: calls an `OutFn` with `out` | The function writes at most `cap` bytes from `out` on and reads only those, during the call only, and keeps no pointer; the slice is valid, writable and unaliased for `out.len()` bytes for the whole call. | C can be given memory only as a raw pointer, and the compiler cannot check a C body. |
| `src/sys.rs:284` | block in `put`: calls an `InFn` with `buf` | The function reads at most `len` bytes from `buf` on, during the call only, never writes them and keeps no pointer; the slice is valid and unchanged for the call. | As `fill`. |
| `src/sys.rs:293` | block in `nvs_get`: `shim_nvs_get` with a key and an output buffer | It reads `key_len` bytes of the key (copying them into its own NUL-terminated buffer) and writes at most `cap` bytes to `out`, during the call only. | As `fill`; the call takes two buffers, which neither family carries. |
| `src/sys.rs:301` | block in `nvs_set`: `shim_nvs_set` with a key and a value | It reads `key_len` bytes of the key and `len` bytes of the value, during the call only, and writes neither. | As `nvs_get`. |
| `src/sys.rs:310` | block in `next_event`: `shim_usb_next_event` with the event record and a data buffer | It writes one `struct shim_usb_event` (layout asserted in shim.h with `_Static_assert` and in sys.rs with `const` asserts) and at most `cap` bytes of data, during the call only; every bit pattern is a valid `ShimUsbEvent`. | As `fill`; the record cannot travel through the byte-buffer families. |
| `src/sys.rs:333` | block in `chacha20_blocks`: `ltegw_chacha20_blocks` with the input block and `n` output blocks | It reads the 64 bytes of `state` and writes `n` 64-byte blocks from `out` on, during the call only, keeps no pointer and touches no other memory, not even the stack. Both are 16-byte aligned (`Block` is `align(16)`, asserted at compile time and checked before the call), which its whole-row vector loads and stores need: they ignore the low four address bits. It preserves the registers the calling convention requires and zeroes the vector registers. | The vector instructions exist only in assembly; Rust has no intrinsics for them. |
| `src/sys.rs:356` | block in `poly1305_chunks`: `ltegw_poly1305_chunks` with the accumulator, the table and `n` chunks of data | It reads and writes the five words of `h`, reads the 624 bytes of `table` and reads `data` in whole 16-byte aligned blocks from the one that holds its first byte to the one that holds byte 64 n: at most 64 n + 16 bytes from its start, inside the slice because n is its length less sixteen, over 64. During the call only; it keeps no pointer and writes nothing else but its own 96-byte stack frame, which it zeroes. `table` is 16-byte aligned (`Table` is `align(16)`, checked before the call), which its row loads need. It preserves the registers the calling convention requires and zeroes the vector registers and accumulators. | The vector instructions exist only in assembly; Rust has no intrinsics for them. |
| `src/sys.rs:392` | block in `chacha20_xor`: `ltegw_chacha20_xor` with the input block, the packet, the output and the two edge blocks | It reads the 64 bytes of `state`, reads `input` in whole 16-byte aligned blocks from the one that holds its first byte to the one that holds byte 64 n (at most 64 n + 16 bytes from its start, inside the slice because the length is checked before the call), writes exactly the 64 n bytes of `out`, and writes the first block of `edge` and, when asked, the second. During the call only; it keeps no pointer and writes nothing else but six saved registers in its own stack frame. `state`, `out` and `edge` are 16-byte aligned (checked before the call), which its whole-row loads and stores need. It preserves the registers the calling convention requires and zeroes the vector registers. | The vector instructions exist only in assembly; Rust has no intrinsics for them. |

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
