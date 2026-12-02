//! The C ABI of test/host/include, for the C host tests and fuzzers in test/host only. It is compiled
//! with the `c-abi` feature and is not part of the firmware build. Every pointer operation of the crate is in the
//! helpers at the top of this file; rust/UNSAFE.md lists them and the header rule each call relies on.

use core::ffi::{c_int, c_void};
use core::mem::{MaybeUninit, offset_of};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering::Relaxed};

use crate::adbmsg::{self, ADB_HDR, AdbHdr};
use crate::nat::{Nat, NatCfg, NatRng, NatStats, Verdict};
use crate::ncm::{self, NcmCursor, NcmParams, NcmRx};
use crate::phonetel::{self, PhoneTel};
use crate::rndis::{self, RNDIS_PKT_HDR, RndisInit, Rx};
use crate::tether::{
    TETHER_HEADROOM, Tether, TetherHost, TetherLink, TetherPrefix, TetherState, TetherStats,
};
use crate::usbdesc::{self, UsbdescAdb, UsbdescNcm, UsbdescRndis};
use crate::wgclock::{self, WgClock};

pub(crate) mod layout;

// Pointer helpers. They have ordinary signatures so that the exports below need no blocks of their own; they are
// private, and every call passes on the arguments of an exported function or a pointer made from them.

fn null() -> ! {
    panic!("null pointer from C")
}

fn opt<'a, T>(p: *const T) -> Option<&'a T> {
    // SAFETY: p is null or the address of an object of type T that the C caller keeps alive and does not modify
    // during the call, holding a valid T, as the header says for that parameter. Any bytes are a valid MaybeUninit.
    // NO SAFE ALTERNATIVE: C hands over a bare address. Only a raw-pointer conversion can make a reference from
    // one; every safe way to read memory starts from a reference.
    unsafe { p.as_ref() }
}

fn opt_mut<'a, T>(p: *mut T) -> Option<&'a mut T> {
    // SAFETY: as for opt, and nothing else reads or writes the object during the call: the headers give every
    // state struct to one caller at a time, and the BUSY and LENT slots below keep a re-entrant call off an object
    // that is in use.
    // NO SAFE ALTERNATIVE: as for opt. The object lives in memory C allocated, so there is no Rust owner to borrow
    // it from.
    unsafe { p.as_mut() }
}

fn state<'a, T>(p: *const T) -> &'a T {
    opt(p).unwrap_or_else(|| null())
}

fn state_mut<'a, T>(p: *mut T) -> &'a mut T {
    opt_mut(p).unwrap_or_else(|| null())
}

// An out-parameter or an object to initialise: it need not hold a value yet.
fn out<'a, T>(p: *mut T) -> &'a mut MaybeUninit<T> {
    state_mut(p.cast())
}

fn slice<'a, T>(p: *const T, len: usize) -> &'a [T] {
    if len == 0 {
        return &[];
    }
    if p.is_null() {
        null();
    }
    // SAFETY: p is non-null and the header gives it with len as a readable array of len initialised T that stays
    // unchanged for the call.
    // NO SAFE ALTERNATIVE: a slice needs its address and length joined into one reference, and for memory owned by
    // C the only constructor is this one.
    unsafe { core::slice::from_raw_parts(p, len) }
}

fn slice_mut<'a, T>(p: *mut T, len: usize) -> &'a mut [T] {
    if len == 0 {
        return &mut [];
    }
    if p.is_null() {
        null();
    }
    // SAFETY: p is non-null and the header gives it with len as a writable array that nothing else uses during the
    // call. T is u8 where the header says the bytes are valid and MaybeUninit<u8> where it does not.
    // NO SAFE ALTERNATIVE: as for slice.
    unsafe { core::slice::from_raw_parts_mut(p, len) }
}

// Zero-fills an object C allocated. All zero is a valid value of every struct this is used on.
fn zero<T>(p: *mut T) {
    slice_mut::<MaybeUninit<u8>>(p.cast(), size_of::<T>()).fill(MaybeUninit::new(0));
}

fn put<T>(p: *mut T, v: Option<T>) -> bool {
    match v {
        Some(v) => {
            out(p).write(v);
            true
        }
        None => false,
    }
}

// The callback types of tether_cfg_t and nat_cfg_t, and the one place each is called.
//
// SAFETY: the five types execute nothing; they name the C function pointers stored in the two cfg structs.
// NO SAFE ALTERNATIVE: without the keyword the types would let any code call a C address unchecked. With it the
// compiler confines the calls to the five wrappers below.
type TxFn = unsafe extern "C" fn(ctx: *mut c_void, frame: *const u8, len: usize) -> bool;
type IpInFn = unsafe extern "C" fn(ctx: *mut c_void, pkt: *mut u8, len: usize, cap: usize);
type TelemetryFn = unsafe extern "C" fn(ctx: *mut c_void, payload: *const u8, len: usize);
type LeaseFn = unsafe extern "C" fn(ctx: *mut c_void, addr: u32, mask: u32, gw: u32);
type RndFn = unsafe extern "C" fn(ctx: *mut c_void) -> u32;

fn call_tx(f: TxFn, ctx: *mut c_void, frame: &[u8]) -> bool {
    let (p, len) = (frame.as_ptr(), frame.len());
    // SAFETY: f and ctx are the tx and ctx members the caller put in tether_cfg_t, so f is a C function of this
    // type that accepts that ctx; p is readable for len bytes during the call.
    // NO SAFE ALTERNATIVE: the callback exists only as an address stored by C. Nothing in Rust can vouch for the
    // code behind it, so the language allows the call only here.
    unsafe { f(ctx, p, len) }
}

fn call_ip_in(f: IpInFn, ctx: *mut c_void, pkt: *mut u8, len: usize, cap: usize) {
    // SAFETY: f and ctx are the ip_in and ctx members of tether_cfg_t; pkt is writable for cap bytes with
    // TETHER_HEADROOM writable bytes before it, inside the buffer the core lent for this call.
    // NO SAFE ALTERNATIVE: as for call_tx.
    unsafe { f(ctx, pkt, len, cap) }
}

fn call_telemetry(f: TelemetryFn, ctx: *mut c_void, payload: &[u8]) {
    let (p, len) = (payload.as_ptr(), payload.len());
    // SAFETY: f and ctx are the telemetry and ctx members of tether_cfg_t; p is readable for len bytes.
    // NO SAFE ALTERNATIVE: as for call_tx.
    unsafe { f(ctx, p, len) }
}

fn call_lease(f: LeaseFn, ctx: *mut c_void, addr: u32, mask: u32, gw: u32) {
    // SAFETY: f and ctx are the lease and ctx members of tether_cfg_t; the other arguments are plain values.
    // NO SAFE ALTERNATIVE: as for call_tx.
    unsafe { f(ctx, addr, mask, gw) }
}

fn call_rnd(f: RndFn, ctx: *mut c_void) -> u32 {
    // SAFETY: f and ctx are rnd and ctx of tether_cfg_t, or rnd and rnd_ctx of nat_cfg_t.
    // NO SAFE ALTERNATIVE: as for call_tx.
    unsafe { f(ctx) }
}

/// Same layout as tether_cfg_t.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct CTetherCfg {
    tx: Option<TxFn>,
    ip_in: Option<IpInFn>,
    telemetry: Option<TelemetryFn>,
    lease: Option<LeaseFn>,
    rnd: Option<RndFn>,
    ctx: *mut c_void,
    telemetry_port: u16,
    forbidden: *const TetherPrefix,
    n_forbidden: usize,
}

/// Same layout as tether_t.
#[repr(C)]
pub(crate) struct CTether {
    cfg: CTetherCfg,
    core: Tether,
}

/// Same layout as nat_cfg_t.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct CNatCfg {
    tun_src: u32,
    tun_mtu: u16,
    mss: u16,
    rnd: Option<RndFn>,
    rnd_ctx: *mut c_void,
}

/// Same layout as nat_t.
#[repr(C)]
pub(crate) struct CNat {
    cfg: CNatCfg,
    core: Nat,
}

/// Same layout as rndis_rx_t.
#[repr(C)]
pub(crate) struct CRndisRx {
    buf: *const u8,
    len: usize,
    pos: usize,
}

/// Same layout as ncm_rx_t.
#[repr(C)]
pub(crate) struct CNcmRx {
    buf: *const u8,
    block: usize,
    ndp: usize,
    ent: u32,
    ndps: u32,
}

// ncm_rx_t has no member for the end of the previous datagram, so it rides in the high half of ent. Entries
// number below 2^14 and a block is shorter than 2^16.
fn pack_ent(ent: u32, floor: usize) -> u32 {
    (ent & 0xffff) | (floor as u32) << 16
}

// The symbol names are those of the C library, which is never linked together with this one.
macro_rules! export {
    ($(fn $name:ident($($arg:ident: $ty:ty),* $(,)?) $(-> $ret:ty)? $body:block)*) => {$(
        // SAFETY: $name is a function the C headers declare and only this library defines in a test binary, so
        // the unmangled symbol collides with nothing.
        // NO SAFE ALTERNATIVE: the C tests link by the header's name, and the edition marks every attribute that
        // fixes a symbol name this way. There is no other way to give a function a chosen symbol.
        #[unsafe(no_mangle)]
        pub extern "C" fn $name($($arg: $ty),*) $(-> $ret)? $body
    )*};
}

// wgclock.h

export! {
    fn wgclock_init(c: *mut WgClock, stored_s: u64, floor_s: u64, mono_s: u64) {
        out(c).write(WgClock::new(stored_s, floor_s, mono_s));
    }

    fn wgclock_set_wall(c: *mut WgClock, wall_s: u64, mono_s: u64) {
        state_mut(c).set_wall(wall_s, mono_s);
    }

    fn wgclock_need_persist(c: *const WgClock, mono_s: u64, value: *mut u64) -> bool {
        put(value, state(c).need_persist(mono_s))
    }

    fn wgclock_persisted(c: *mut WgClock, value: u64) {
        state_mut(c).persisted(value);
    }

    fn wgclock_ready(c: *const WgClock, mono_s: u64) -> bool {
        state(c).ready(mono_s)
    }

    fn wgclock_stamp(c: *mut WgClock, mono_ns: u64, sec: *mut u64, nsec: *mut u32) {
        let (s, ns) = state_mut(c).stamp(mono_ns);
        out(sec).write(s);
        out(nsec).write(ns);
    }

    fn wgclock_tai64n(sec: u64, nsec: u32, label: *mut u8) {
        out(label.cast::<[u8; 12]>()).write(wgclock::tai64n(sec, nsec));
    }
}

// phonetel.h

export! {
    fn phonetel_parse(buf: *const u8, len: usize, t: *mut PhoneTel) -> bool {
        let (parsed, ok) = phonetel::parse_partial(slice(buf, len));
        out(t).write(parsed);
        ok
    }
}

// rndis.h

const RNDIS_RX_END: c_int = 0;
const RNDIS_RX_FRAME: c_int = 1;
const RNDIS_RX_SKIP: c_int = 2;
const RNDIS_RX_BAD: c_int = -1;

// Copies a built message to the caller's buffer. Returns its length, 0 if cap is too small.
fn emit(buf: *mut u8, cap: usize, msg: &[u8]) -> usize {
    if cap < msg.len() {
        return 0;
    }
    let dst = slice_mut::<MaybeUninit<u8>>(buf.cast(), msg.len());
    for (d, s) in dst.iter_mut().zip(msg) {
        d.write(*s);
    }
    msg.len()
}

export! {
    fn rndis_build_init(buf: *mut u8, cap: usize, req_id: u32) -> usize {
        emit(buf, cap, rndis::build_init(req_id).as_bytes())
    }

    fn rndis_build_query(buf: *mut u8, cap: usize, req_id: u32, oid: u32) -> usize {
        emit(buf, cap, rndis::build_query(req_id, oid).as_bytes())
    }

    fn rndis_build_set(
        buf: *mut u8,
        cap: usize,
        req_id: u32,
        oid: u32,
        val: *const u8,
        vlen: usize,
    ) -> usize {
        match rndis::build_set(req_id, oid, slice(val, vlen)) {
            Some(m) => emit(buf, cap, m.as_bytes()),
            None => 0,
        }
    }

    fn rndis_build_keepalive(buf: *mut u8, cap: usize, req_id: u32) -> usize {
        emit(buf, cap, rndis::build_keepalive(req_id).as_bytes())
    }

    fn rndis_build_keepalive_cmplt(buf: *mut u8, cap: usize, req_id: u32) -> usize {
        emit(buf, cap, rndis::build_keepalive_cmplt(req_id).as_bytes())
    }

    fn rndis_ctrl_type(buf: *const u8, len: usize, typ: *mut u32) -> bool {
        put(typ, rndis::ctrl_type(slice(buf, len)))
    }

    fn rndis_parse_init_cmplt(
        buf: *const u8,
        len: usize,
        req_id: u32,
        init: *mut RndisInit,
    ) -> bool {
        match rndis::init_cmplt_fields(slice(buf, len), req_id) {
            Some((fields, ok)) => {
                out(init).write(fields);
                ok
            }
            None => false,
        }
    }

    fn rndis_parse_query_cmplt(
        buf: *const u8,
        len: usize,
        req_id: u32,
        val: *mut *const u8,
        vlen: *mut usize,
    ) -> bool {
        match rndis::parse_query_cmplt(slice(buf, len), req_id) {
            Some(v) => {
                out(val).write(v.as_ptr());
                out(vlen).write(v.len());
                true
            }
            None => false,
        }
    }

    fn rndis_parse_set_cmplt(buf: *const u8, len: usize, req_id: u32) -> bool {
        rndis::parse_set_cmplt(slice(buf, len), req_id)
    }

    fn rndis_parse_keepalive(buf: *const u8, len: usize, req_id: *mut u32) -> bool {
        put(req_id, rndis::parse_keepalive(slice(buf, len)))
    }

    fn rndis_parse_indicate(buf: *const u8, len: usize, status: *mut u32) -> bool {
        put(status, rndis::parse_indicate(slice(buf, len)))
    }

    fn rndis_pkt_hdr(hdr: *mut u8, frame_len: usize) {
        out(hdr.cast::<[u8; RNDIS_PKT_HDR]>()).write(rndis::pkt_hdr(frame_len));
    }

    fn rndis_rx_next(it: *mut CRndisRx, frame: *mut *const u8, flen: *mut usize) -> c_int {
        let it = state_mut(it);
        match rndis::rx_next(slice(it.buf, it.len), &mut it.pos) {
            Rx::End => RNDIS_RX_END,
            Rx::Frame(f) => {
                out(frame).write(f.as_ptr());
                out(flen).write(f.len());
                RNDIS_RX_FRAME
            }
            Rx::Skip => RNDIS_RX_SKIP,
            Rx::Bad => RNDIS_RX_BAD,
        }
    }

    fn rndis_mac_ok(mac: *const u8) -> bool {
        rndis::mac_ok(state(mac.cast::<[u8; 6]>()))
    }
}

// usbdesc.h

export! {
    fn usbdesc_find_rndis(cfg: *const u8, len: usize, found: *mut UsbdescRndis) -> bool {
        let (r, ok) = usbdesc::find_rndis_partial(slice(cfg, len));
        out(found).write(r);
        ok
    }

    fn usbdesc_find_ncm(cfg: *const u8, len: usize, found: *mut UsbdescNcm) -> bool {
        zero(found);
        usbdesc::scan_ncm(slice(cfg, len), state_mut(found))
    }

    fn usbdesc_find_adb(cfg: *const u8, len: usize, found: *mut UsbdescAdb) -> bool {
        zero(found);
        usbdesc::scan_adb(slice(cfg, len), state_mut(found))
    }
}

// ncm.h

const NCM_RX_END: c_int = 0;
const NCM_RX_FRAME: c_int = 1;
const NCM_RX_SKIP: c_int = 2;
const NCM_RX_BAD: c_int = -1;

export! {
    fn ncm_parse_params(buf: *const u8, len: usize, p: *mut NcmParams) -> bool {
        match ncm::params_fields(slice(buf, len)) {
            Some((fields, ok)) => {
                out(p).write(fields);
                ok
            }
            None => false,
        }
    }

    fn ncm_build(
        buf: *mut u8,
        cap: usize,
        p: *const NcmParams,
        seq: u16,
        mps: u16,
        frame: *const u8,
        flen: usize,
    ) -> usize {
        let (p, frame) = (state(p), slice(frame, flen));
        let n = ncm::block_len(p, mps, flen, cap);
        if n == 0 {
            return 0;
        }
        // The block covers every one of its n bytes, so giving them a value first changes nothing the caller sees.
        slice_mut::<MaybeUninit<u8>>(buf.cast(), n).fill(MaybeUninit::new(0));
        ncm::build(slice_mut(buf, n), p, seq, mps, frame)
    }

    fn ncm_rx_begin(it: *mut CNcmRx, buf: *const u8, len: usize) -> bool {
        match ncm::rx_begin_fields(slice(buf, len)) {
            Some((cur, ok)) => {
                out(it).write(CNcmRx {
                    buf,
                    block: cur.block,
                    ndp: cur.ndp,
                    ent: pack_ent(cur.ent, cur.floor),
                    ndps: cur.ndps,
                });
                ok
            }
            None => false,
        }
    }

    fn ncm_rx_next(it: *mut CNcmRx, frame: *mut *const u8, flen: *mut usize) -> c_int {
        let it = state_mut(it);
        let mut cur = NcmCursor {
            block: it.block,
            ndp: it.ndp,
            ent: it.ent & 0xffff,
            ndps: it.ndps,
            floor: (it.ent >> 16) as usize,
        };
        let step = ncm::rx_next(slice(it.buf, it.block), &mut cur);
        (it.ndp, it.ent, it.ndps) = (cur.ndp, pack_ent(cur.ent, cur.floor), cur.ndps);
        match step {
            NcmRx::End => NCM_RX_END,
            NcmRx::Frame(f) => {
                out(frame).write(f.as_ptr());
                out(flen).write(f.len());
                NCM_RX_FRAME
            }
            NcmRx::Skip => NCM_RX_SKIP,
            NcmRx::Bad => NCM_RX_BAD,
        }
    }

    fn ncm_parse_mac(strdesc: *const u8, len: usize, mac: *mut u8) -> bool {
        let (bytes, written, ok) = ncm::mac_partial(slice(strdesc, len));
        // C stores each byte as it is parsed and stops at the first bad one.
        for (d, s) in slice_mut::<MaybeUninit<u8>>(mac.cast(), written).iter_mut().zip(bytes) {
            d.write(s);
        }
        ok
    }
}

// adbmsg.h

export! {
    fn adb_build(hdr: *mut u8, cmd: u32, arg0: u32, arg1: u32, data: *const u8, len: usize) {
        out(hdr.cast::<[u8; ADB_HDR]>()).write(adbmsg::build(cmd, arg0, arg1, slice(data, len)));
    }

    fn adb_parse(buf: *const u8, len: usize, h: *mut AdbHdr) -> bool {
        match adbmsg::hdr_fields(slice(buf, len)) {
            Some((fields, ok)) => {
                out(h).write(fields);
                ok
            }
            None => false,
        }
    }
}

// tether.h
//
// The core holds its Tether exclusively while it runs, and tether.h lets a callback read the accessors and lets
// ip_in call tether_send_ip. Such a call must not make a second reference from the tether_t pointer. BUSY_TETHER
// names the tether a core call is running on; LENT_LINK is the link that call has handed to the event callback in
// progress, and the re-entrant functions use that instead. One thread and one busy tether at a time.

static BUSY_TETHER: AtomicPtr<CTether> = AtomicPtr::new(ptr::null_mut());
static LENT_LINK: AtomicPtr<TetherLink> = AtomicPtr::new(ptr::null_mut());
static LENT_FOR_SEND: AtomicBool = AtomicBool::new(false);

// The callbacks of one tether_cfg_t as the host of the core.
struct TetherCb(CTetherCfg);

// Runs the C callback f while link is lent to the accessors, and to tether_send_ip when for_send.
fn lend(link: *mut TetherLink, for_send: bool, f: impl FnOnce()) {
    LENT_LINK.store(link, Relaxed);
    LENT_FOR_SEND.store(for_send, Relaxed);
    f();
    LENT_LINK.store(ptr::null_mut(), Relaxed);
}

impl TetherHost for TetherCb {
    fn tx(&mut self, frame: &[u8]) -> bool {
        match self.0.tx {
            Some(f) => call_tx(f, self.0.ctx, frame),
            None => false,
        }
    }

    fn ip_in(&mut self, link: &mut TetherLink, buf: &mut [u8], off: usize, len: usize) {
        if let Some(f) = self.0.ip_in {
            let cap = buf.len().saturating_sub(off);
            // The pointer is made from the whole buffer so that the headroom before the packet stays reachable.
            let pkt = buf.as_mut_ptr().wrapping_add(off);
            lend(ptr::from_mut(link), true, || {
                call_ip_in(f, self.0.ctx, pkt, len, cap)
            });
        }
    }

    fn telemetry(&mut self, link: &TetherLink, payload: &[u8]) {
        if let Some(f) = self.0.telemetry {
            lend(ptr::from_ref(link).cast_mut(), false, || {
                call_telemetry(f, self.0.ctx, payload)
            });
        }
    }

    fn lease(&mut self, link: &TetherLink, addr: u32, mask: u32, gw: u32) {
        if let Some(f) = self.0.lease {
            lend(ptr::from_ref(link).cast_mut(), false, || {
                call_lease(f, self.0.ctx, addr, mask, gw)
            });
        }
    }

    fn rnd(&mut self) -> u32 {
        match self.0.rnd {
            Some(f) => call_rnd(f, self.0.ctx),
            None => 0,
        }
    }

    fn telemetry_port(&self) -> u16 {
        self.0.telemetry_port
    }

    fn forbidden(&self) -> &[TetherPrefix] {
        if self.0.forbidden.is_null() {
            return &[];
        }
        slice(self.0.forbidden, self.0.n_forbidden)
    }
}

// cfg is the first member. It is read on its own so that no reference covers the core while the core is in use.
fn tether_cb(t: *const CTether) -> TetherCb {
    TetherCb(*state(t.cast::<CTetherCfg>()))
}

fn tether_core(t: *mut CTether) -> *mut Tether {
    t.wrapping_byte_add(offset_of!(CTether, core)).cast()
}

// Runs a core call on *t from outside any callback.
fn tether_call<R>(t: *mut CTether, f: impl FnOnce(&mut Tether, &mut TetherCb) -> R) -> R {
    if !BUSY_TETHER.load(Relaxed).is_null() {
        panic!("tether call from inside a tether callback");
    }
    let mut cb = tether_cb(t);
    BUSY_TETHER.store(t, Relaxed);
    let r = f(state_mut(tether_core(t)), &mut cb);
    BUSY_TETHER.store(ptr::null_mut(), Relaxed);
    r
}

// Reads the link for an accessor: from the tether_t when idle, from what the core lent when called from an event
// callback. The tx and rnd callbacks are lent nothing, so an accessor called from them stops the test.
fn tether_read<R>(t: *const CTether, f: impl FnOnce(&TetherLink) -> R) -> R {
    let busy = BUSY_TETHER.load(Relaxed);
    if busy.is_null() {
        return f(state(tether_core(t.cast_mut())).link());
    }
    let lent = LENT_LINK.load(Relaxed);
    if !ptr::eq(busy, t) || lent.is_null() {
        panic!("tether accessor from a tx or rnd callback, or on a second tether");
    }
    f(state(lent))
}

export! {
    fn tether_init(t: *mut CTether, cfg: *const CTetherCfg) {
        zero(t);
        if let Some(cfg) = opt(cfg) {
            out(t.cast::<CTetherCfg>()).write(*cfg);
        }
    }

    fn tether_link(t: *mut CTether, up: bool, mac: *const u8, now_ms: u32) {
        let mac = if up {
            opt(mac.cast::<[u8; 6]>()).copied()
        } else {
            None
        };
        tether_call(t, |core, cb| match mac {
            Some(mac) => core.link_up(cb, &mac, now_ms),
            None => core.link_down(cb),
        });
    }

    fn tether_rx(t: *mut CTether, frame: *const u8, len: usize, now_ms: u32) {
        tether_call(t, |core, cb| core.rx(cb, slice(frame, len), now_ms));
    }

    fn tether_tick(t: *mut CTether, now_ms: u32) {
        tether_call(t, |core, cb| core.tick(cb, now_ms));
    }

    fn tether_send_ip(t: *mut CTether, pkt: *mut u8, len: usize) -> bool {
        let send = |link: &mut TetherLink, cb: &mut TetherCb| {
            if !link.can_send(len) {
                return false;
            }
            // tether.h: the caller's buffer has 14 bytes of headroom before pkt. They may never have been
            // written, so they get a value before the frame is viewed as bytes; the header then replaces it.
            let frame = pkt.wrapping_sub(TETHER_HEADROOM);
            slice_mut::<MaybeUninit<u8>>(frame.cast(), TETHER_HEADROOM).fill(MaybeUninit::new(0));
            link.send_ip(cb, slice_mut(frame, TETHER_HEADROOM + len), TETHER_HEADROOM, len)
        };
        let busy = BUSY_TETHER.load(Relaxed);
        if busy.is_null() {
            return tether_call(t, |core, cb| send(&mut core.link, cb));
        }
        // From ip_in: the link is taken back for the send, so the tx callback finds nothing lent.
        let lent = LENT_LINK.swap(ptr::null_mut(), Relaxed);
        if !ptr::eq(busy, t) || lent.is_null() || !LENT_FOR_SEND.load(Relaxed) {
            panic!("tether_send_ip from a callback other than ip_in");
        }
        let sent = send(state_mut(lent), &mut tether_cb(t));
        LENT_LINK.store(lent, Relaxed);
        sent
    }

    fn tether_state(t: *const CTether) -> TetherState {
        tether_read(t, |link| link.state())
    }

    fn tether_addr(t: *const CTether) -> u32 {
        tether_read(t, |link| link.addr())
    }

    fn tether_gw(t: *const CTether) -> u32 {
        tether_read(t, |link| link.gw())
    }

    fn tether_gw_age_ms(t: *const CTether, now_ms: u32) -> u32 {
        tether_read(t, |link| link.gw_age_ms(now_ms))
    }

    fn tether_stats(t: *const CTether) -> *const TetherStats {
        // An address inside the caller's tether_t, computed without touching it.
        t.wrapping_byte_add(offset_of!(CTether, core.link.stats)).cast()
    }
}

// nat.h

const NAT_DROP: c_int = 0;
const NAT_FWD: c_int = 1;
const NAT_REPLY: c_int = 2;

// The nat_t a core call is running on. The rnd callback must not call back into it.
static BUSY_NAT: AtomicPtr<CNat> = AtomicPtr::new(ptr::null_mut());

struct NatCb(CNatCfg);

impl NatRng for NatCb {
    fn rnd(&mut self) -> Option<u32> {
        self.0.rnd.map(|f| call_rnd(f, self.0.rnd_ctx))
    }
}

// cfg is the first member; it is copied out before the core is borrowed.
fn nat_call<R>(n: *mut CNat, f: impl FnOnce(&mut Nat, &NatCfg, &mut NatCb) -> R) -> R {
    if !BUSY_NAT.load(Relaxed).is_null() {
        panic!("nat call from inside the rnd callback");
    }
    let mut cb = NatCb(*state(n.cast::<CNatCfg>()));
    let cfg = NatCfg {
        tun_src: cb.0.tun_src,
        tun_mtu: cb.0.tun_mtu,
        mss: cb.0.mss,
        forbidden: [TetherPrefix { net: 0, mask: 0 }; 3],
    };
    let core = n.wrapping_byte_add(offset_of!(CNat, core)).cast::<Nat>();
    BUSY_NAT.store(n, Relaxed);
    let r = f(state_mut(core), &cfg, &mut cb);
    BUSY_NAT.store(ptr::null_mut(), Relaxed);
    r
}

// The packet the core may look at. A length beyond the buffer is treated as an empty packet: the core drops both
// with the same counter and no other effect, and nothing past cap is touched.
fn nat_pkt<'a>(pkt: *mut u8, len: usize, cap: usize) -> &'a mut [u8] {
    slice_mut(pkt, if len > cap { 0 } else { len })
}

fn nat_verdict(v: Verdict, pkt: *mut u8, len: &mut usize) -> c_int {
    match v {
        Verdict::Drop => NAT_DROP,
        Verdict::Fwd(n) => {
            *len = n;
            NAT_FWD
        }
        Verdict::Reply(r) => {
            // The reply may reach past the valid bytes into room the caller never wrote.
            *len = emit(pkt, r.as_bytes().len(), r.as_bytes());
            NAT_REPLY
        }
    }
}

export! {
    fn nat_init(n: *mut CNat, cfg: *const CNatCfg) {
        zero(n);
        out(n.cast::<CNatCfg>()).write(*state(cfg));
        nat_call(n, |core, _, rng| core.init(rng));
    }

    fn nat_set_wan(n: *mut CNat, wan_ip: u32) {
        nat_call(n, |core, _, _| core.set_wan(wan_ip));
    }

    fn nat_out(n: *mut CNat, pkt: *mut u8, len: *mut usize, cap: usize, now_ms: u32) -> c_int {
        let len = state_mut(len);
        let v = nat_call(n, |core, cfg, rng| core.out(cfg, rng, nat_pkt(pkt, *len, cap), now_ms));
        nat_verdict(v, pkt, len)
    }

    fn nat_in(n: *mut CNat, pkt: *mut u8, len: *mut usize, cap: usize, now_ms: u32) -> c_int {
        let len = state_mut(len);
        let v = nat_call(n, |core, cfg, _| core.input(cfg, nat_pkt(pkt, *len, cap), cap, now_ms));
        nat_verdict(v, pkt, len)
    }

    fn nat_tick(n: *mut CNat, now_ms: u32) {
        nat_call(n, |core, _, _| core.tick(now_ms));
    }

    fn nat_stats(n: *const CNat) -> *const NatStats {
        n.wrapping_byte_add(offset_of!(CNat, core.stats)).cast()
    }
}

// The static library the C tests link needs a panic handler of its own.
#[cfg(not(test))]
mod abort {
    // SAFETY: abort() is the C library's: no arguments, never returns, which is all this declaration states, so
    // calling it is sound from anywhere.
    // NO SAFE ALTERNATIVE: core has no stable way to end the process. A handler without a foreign function can
    // only loop, and a hang would hide a panic from the tests and fuzzers this build exists for.
    unsafe extern "C" {
        safe fn abort() -> !;
    }

    #[panic_handler]
    fn panic(_: &core::panic::PanicInfo) -> ! {
        abort()
    }
}
