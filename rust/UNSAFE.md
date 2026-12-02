# `unsafe` in rust/ltegw-core

## Totals

| Build | Occurrences compiled |
|---|---|
| Default features (what the firmware links) | **0** |
| Feature `c-abi` (C host tests and fuzzers only) | **16**, all in `src/ffi.rs` |

The crate root has `#![cfg_attr(not(feature = "c-abi"), forbid(unsafe_code))]`, so a default build that contained
any would not compile, and `src/ffi.rs` is compiled only with the feature. Every module with parsing, building,
table or state-machine code also has its own `#![forbid(unsafe_code)]`, which holds with the feature on as well.
Nothing in `src/ffi.rs` is part of the firmware.

The 16 are: 9 blocks (4 pointer conversions, 5 callback calls), 5 function-pointer types, 1 attribute, 1 foreign
block. There is no `unsafe fn`, no `unsafe impl`, no `static mut`, no transmute, no unchecked indexing, no pointer
dereference outside the four conversions. Each block holds one operation (`clippy::multiple_unsafe_ops_per_block`)
and has its `SAFETY:` and `NO SAFE ALTERNATIVE:` comment directly above it (`clippy::undocumented_unsafe_blocks`).

`grep -rn unsafe rust/ltegw-core/src` prints 32 lines: the 16 below and the 16 lint attributes in the second table.

## Every occurrence in code

Paths are relative to `rust/ltegw-core`.

| Where | What it is | What it does | Precondition | Why no safe alternative |
|---|---|---|---|---|
| `src/ffi.rs:35` | block in `opt`: `p.as_ref()` | Makes `Option<&T>` from a C pointer: read-only state (`const wgclock_t *`), fixed-size inputs (`mac[6]`), the cfg structs, the link lent to a callback. | The pointer is null or the address of a live, valid T that C does not change during the call (the header's rule for that parameter). Null gives `None`; the callers that need a value abort on it. | C passes only an address. A reference to memory that C owns can be made only by a raw-pointer conversion; every safe way to read or write memory starts from a reference. |
| `src/ffi.rs:44` | block in `opt_mut`: `p.as_mut()` | Makes `Option<&mut T>` from a C pointer: state structs, `size_t *len`, and every out-parameter (as `&mut MaybeUninit<T>`, so nothing is assumed about its contents). | As above, and nothing else uses the object during the call. The headers give each state struct to one caller at a time; for the re-entrant calls tether.h allows, the BUSY and LENT slots hand out the reference the core lent instead of making a second one. | C passes only an address. A reference to memory that C owns can be made only by a raw-pointer conversion; every safe way to read or write memory starts from a reference. |
| `src/ffi.rs:71` | block in `slice`: `slice::from_raw_parts` | Makes `&[T]` from a (pointer, length) pair: every `(buf, len)` input, the frame given to `tether_rx`, the `forbidden` array of `tether_cfg_t`. | Non-null (checked), `len` readable, initialised elements that stay unchanged for the call: what the header says of each buffer. Length 0 never reaches the block. | A slice is an address and a length joined in one reference. For memory C owns this constructor is the only way to join them. |
| `src/ffi.rs:84` | block in `slice_mut`: `slice::from_raw_parts_mut` | Makes `&mut [T]` from a (pointer, length) pair: output buffers and packets rewritten in place. T is `u8` where the header says the bytes are valid, `MaybeUninit<u8>` where it does not (output buffers, headroom, objects to zero). | Non-null (checked), `len` writable elements that nothing else uses during the call. | As for `slice`. |
| `src/ffi.rs:107` | keyword in the type alias `TxFn` | Names the C function-pointer type of `tx`. Executes nothing. | None: a type. | Without the keyword the type would let any code call a C address with no block at all. With it the compiler confines the calls to the wrappers below. |
| `src/ffi.rs:108` | keyword in the type alias `IpInFn` | Names the C function-pointer type of `ip_in`. Executes nothing. | None: a type. | Without the keyword the type would let any code call a C address with no block at all. With it the compiler confines the calls to the wrappers below. |
| `src/ffi.rs:109` | keyword in the type alias `TelemetryFn` | Names the C function-pointer type of `telemetry`. Executes nothing. | None: a type. | Without the keyword the type would let any code call a C address with no block at all. With it the compiler confines the calls to the wrappers below. |
| `src/ffi.rs:110` | keyword in the type alias `LeaseFn` | Names the C function-pointer type of `lease`. Executes nothing. | None: a type. | Without the keyword the type would let any code call a C address with no block at all. With it the compiler confines the calls to the wrappers below. |
| `src/ffi.rs:111` | keyword in the type alias `RndFn` | Names the C function-pointer type of `rnd` of both cfg structs. Executes nothing. | None: a type. | Without the keyword the type would let any code call a C address with no block at all. With it the compiler confines the calls to the wrappers below. |
| `src/ffi.rs:119` | block in `call_tx`: the call | Calls `tether_cfg_t.tx` with a frame. | `tx` and `ctx` are what the caller stored in `tether_cfg_t`; the frame pointer is readable for its length during the call. | The callback is an address stored by C. The compiler cannot know what code is behind it, so the language permits the call only in such a block. Declaring the type without the keyword would hide the call, not remove the risk. |
| `src/ffi.rs:126` | block in `call_ip_in`: the call | Calls `tether_cfg_t.ip_in` with the packet inside the tether's receive buffer. | `ip_in` and `ctx` as stored; the packet pointer is writable for `cap` bytes with 14 writable bytes before it, all inside the buffer the core lent for this call. | The callback is an address stored by C. The compiler cannot know what code is behind it, so the language permits the call only in such a block. Declaring the type without the keyword would hide the call, not remove the risk. |
| `src/ffi.rs:133` | block in `call_telemetry`: the call | Calls `tether_cfg_t.telemetry` with a payload. | `telemetry` and `ctx` as stored; the payload pointer is readable for its length. | The callback is an address stored by C. The compiler cannot know what code is behind it, so the language permits the call only in such a block. Declaring the type without the keyword would hide the call, not remove the risk. |
| `src/ffi.rs:139` | block in `call_lease`: the call | Calls `tether_cfg_t.lease`. | `lease` and `ctx` as stored; the other arguments are plain values. | The callback is an address stored by C. The compiler cannot know what code is behind it, so the language permits the call only in such a block. Declaring the type without the keyword would hide the call, not remove the risk. |
| `src/ffi.rs:145` | block in `call_rnd`: the call | Calls `tether_cfg_t.rnd` or `nat_cfg_t.rnd`. | `rnd` and its ctx as stored in the cfg struct. | The callback is an address stored by C. The compiler cannot know what code is behind it, so the language permits the call only in such a block. Declaring the type without the keyword would hide the call, not remove the risk. |
| `src/ffi.rs:213` | attribute `#[unsafe(no_mangle)]` in the macro `export!` | Gives each exported function the name the C header declares. The macro is the only place it is written; it expands once for each of the 48 exported functions listed below. | The symbol must be unique in the linked program. These are the names the C library defines, and a test binary links this library instead of the C sources, never both. | A C caller finds a function only by its unmangled symbol. In this edition every attribute that fixes a symbol name must be written this way; there is no other way to choose a symbol. |
| `src/ffi.rs:787` | `unsafe extern "C"` block in `mod abort` | Declares `abort()` of the C library for the panic handler of the test static library. It is declared `safe fn`, so the call itself needs no block. | `abort` takes no arguments and does not return, which is all the declaration states. It exists in every C library these tests link. | A static library without std must bring a panic handler, and core has no stable way to end the process. A handler without a foreign function can only loop forever, which would turn a panic into a hang that the tests and fuzzers cannot report. |

## Lint attributes that contain the word

These lines forbid or deny it. They are listed so that the grep matches line for line.

| Where | Line |
|---|---|
| `src/adbmsg.rs:3` | `#![forbid(unsafe_code)]` |
| `src/ffi/layout.rs:4` | `#![forbid(unsafe_code)]` |
| `src/lib.rs:6` | `#![cfg_attr(not(feature = "c-abi"), forbid(unsafe_code))]` |
| `src/lib.rs:7` | `#![cfg_attr(feature = "c-abi", deny(unsafe_code))]` |
| `src/lib.rs:8` | `#![deny(unsafe_op_in_unsafe_fn)]` |
| `src/lib.rs:9` | `#![deny(clippy::undocumented_unsafe_blocks)]` |
| `src/lib.rs:10` | `#![deny(clippy::multiple_unsafe_ops_per_block)]` |
| `src/lib.rs:14` | `#[allow(unsafe_code)]` |
| `src/nat.rs:3` | `#![forbid(unsafe_code)]` |
| `src/ncm.rs:3` | `#![forbid(unsafe_code)]` |
| `src/phonetel.rs:3` | `#![forbid(unsafe_code)]` |
| `src/pktutil.rs:2` | `#![forbid(unsafe_code)]` |
| `src/rndis.rs:3` | `#![forbid(unsafe_code)]` |
| `src/tether.rs:3` | `#![forbid(unsafe_code)]` |
| `src/usbdesc.rs:2` | `#![forbid(unsafe_code)]` |
| `src/wgclock.rs:2` | `#![forbid(unsafe_code)]` |

## What the helpers are used for

The four conversion helpers (`opt`, `opt_mut`, `slice`, `slice_mut`) have ordinary signatures so that the exported
functions need no blocks of their own. That is sound only because they are private to `src/ffi.rs` and every call
passes on an argument of an exported function, or a pointer made from one. `state` and `state_mut` are `opt` and
`opt_mut` that abort on null; `out` is `state_mut` for a `MaybeUninit<T>`. The header rule each call relies on:

| Header | Pointers and the rule that covers them |
|---|---|
| wgclock.h | `c`: the caller's `wgclock_t`, written by `wgclock_init` before any other call (`wgclock_init` itself treats it as storage). `value`, `sec`, `nsec`, `out[12]`: storage for a result. |
| phonetel.h | `buf`: readable for `len`. `out`: storage. |
| rndis.h | Builders: `buf` writable for `cap` (written as `MaybeUninit<u8>`, only the message length is touched); `val` readable for `vlen`. Parsers: `buf` readable for `len`; `type`, `out`, `val`, `vlen`, `req_id`, `status`: storage. `hdr[44]`: storage. `it`: set by `rndis_rx_begin`, whose `buf` and `len` it still holds. `mac[6]`: readable. |
| usbdesc.h | `cfg`: readable for `len`. `out`: storage (zeroed first, as the C does). |
| ncm.h | `buf`: readable for `len`, or writable for `cap` in `ncm_build` (written as `MaybeUninit<u8>` for exactly the block length). `p`: a filled `ncm_params_t`. `frame`: readable for `flen`. `it`: set by `ncm_rx_begin`; its `buf` is readable for its `block`. `strdesc`: readable for `len`. `mac[6]`: storage. |
| adbmsg.h | `out[24]`, `h`: storage. `data`: readable for `len`, may be null when `len` is 0. `buf`: readable for `len`. |
| tether.h | `t`: the caller's `tether_t`, set up by `tether_init`, "not reentrant" except as below. `cfg`: null or a filled `tether_cfg_t`; its `forbidden` points to `n_forbidden` prefixes that outlive the tether ("not copied"). `mac[6]`: readable when `up`. `frame`: readable for `len`. `pkt` of `tether_send_ip`: `len` bytes with 14 writable bytes before it; the address `pkt - 14` is computed with the safe `wrapping_sub` and the 14 bytes are given a value as `MaybeUninit<u8>` before the frame is viewed as bytes. |
| nat.h | `n`: the caller's `nat_t`, set up by `nat_init`. `cfg`: a filled `nat_cfg_t`. `pkt`: writable, `*len` valid bytes, `cap` the buffer size; only the valid bytes are viewed as `u8`, and a reply that reaches past them is written as `MaybeUninit<u8>`. `len`: the caller's length. |

Re-entrancy. tether.h lets any callback read the accessors and lets `ip_in` call `tether_send_ip`, while the safe
core holds its `Tether` exclusively. A re-entrant export therefore never makes a reference from the `tether_t`
pointer: the core lends a `&TetherLink` to `telemetry` and `lease` and a `&mut TetherLink` to `ip_in`, the callback
wrapper parks that pointer in `LENT_LINK` for the duration of the C call, and the re-entrant export uses it. The
cfg struct at the start of `tether_t` and `nat_t` is copied out through its own pointer, so no reference ever spans
the part the core is using. `tether_stats` and `nat_stats` return an address computed with `wrapping_byte_add`; they
touch nothing.

## Obligations this shim adds to the C headers

They are checked at run time and end in `abort()`, not in undefined behaviour. None is exercised by the tests.

- A null pointer where the header requires an object aborts (the C would fault).
- An accessor called from a `tx` or `rnd` callback aborts: those two are lent no link. tether.h allows it.
- `tether_send_ip` from a callback other than `ip_in`, any other tether call from a callback, and any `nat_*` call
  from the NAT's `rnd` callback abort. The headers forbid the first two; nat.h is silent on the third.
- One thread, and one tether inside a core call at a time: the slots are process-wide.
- Memory read through the pointer from `tether_stats` or `nat_stats` while a call on that object is in progress
  (from inside a callback) is not guaranteed to be current.

## Exported functions (expansions of `export!`)

`adb_build`, `adb_parse`, `nat_in`, `nat_init`, `nat_out`, `nat_set_wan`, `nat_stats`, `nat_tick`, `ncm_build`, `ncm_parse_mac`, `ncm_parse_params`, `ncm_rx_begin`, `ncm_rx_next`, `phonetel_parse`, `rndis_build_init`, `rndis_build_keepalive`, `rndis_build_keepalive_cmplt`, `rndis_build_query`, `rndis_build_set`, `rndis_ctrl_type`, `rndis_mac_ok`, `rndis_parse_indicate`, `rndis_parse_init_cmplt`, `rndis_parse_keepalive`, `rndis_parse_query_cmplt`, `rndis_parse_set_cmplt`, `rndis_pkt_hdr`, `rndis_rx_next`, `tether_addr`, `tether_gw`, `tether_gw_age_ms`, `tether_init`, `tether_link`, `tether_rx`, `tether_send_ip`, `tether_state`, `tether_stats`, `tether_tick`, `usbdesc_find_adb`, `usbdesc_find_ncm`, `usbdesc_find_rndis`, `wgclock_init`, `wgclock_need_persist`, `wgclock_persisted`, `wgclock_ready`, `wgclock_set_wall`, `wgclock_stamp`, `wgclock_tai64n`.

## How to check this file

```
cd rust/ltegw-core
grep -rn unsafe src                      # 32 lines: the two tables above
cargo build --release                    # default features: forbid(unsafe_code) at the crate root
cargo clippy --lib --features c-abi      # undocumented_unsafe_blocks and multiple_unsafe_ops_per_block are denied
cd ../../test/host && make firmware-build
```
