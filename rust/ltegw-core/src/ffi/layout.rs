//! Size, alignment and field offsets of every struct shared with C, for LP64 and for ILP32 with 8-byte u64
//! alignment (RV32). A struct that drifts from these numbers fails the build. The test compares the same table with
//! what the C compiler reports for the headers (rust/layout/layout.c).
#![forbid(unsafe_code)]

use core::mem::offset_of;

use super::{CNat, CNatCfg, CNcmRx, CRndisRx, CTether, CTetherCfg};
use crate::adbmsg::AdbHdr;
use crate::nat::{NatFlow, NatStats};
use crate::ncm::NcmParams;
use crate::phonetel::PhoneTel;
use crate::rndis::RndisInit;
use crate::tether::{TetherPrefix, TetherState, TetherStats};
use crate::usbdesc::{UsbdescAdb, UsbdescNcm, UsbdescRndis};
use crate::wgclock::WgClock;

pub(crate) struct Entry {
    pub(crate) name: &'static str,
    pub(crate) actual: usize,
    pub(crate) lp64: usize,
    pub(crate) ilp32: usize,
}

// "C type" RustType [size lp64 ilp32, align lp64 ilp32] { c_field @ rust.path = offset lp64 ilp32; }
// Keep the order of rust/layout/layout.c.
macro_rules! layout {
    ($($cname:literal $ty:ty [$s64:literal $s32:literal, $a64:literal $a32:literal] {
        $($cfield:ident @ $($path:ident).+ = $o64:literal $o32:literal;)*
    })*) => {
        pub(crate) const TABLE: &[Entry] = &[$(
            Entry {
                name: concat!("sizeof ", $cname),
                actual: size_of::<$ty>(),
                lp64: $s64,
                ilp32: $s32,
            },
            Entry {
                name: concat!("alignof ", $cname),
                actual: align_of::<$ty>(),
                lp64: $a64,
                ilp32: $a32,
            },
            $(Entry {
                name: concat!("offsetof ", $cname, ".", stringify!($cfield)),
                actual: offset_of!($ty, $($path).+),
                lp64: $o64,
                ilp32: $o32,
            },)*
        )*];
    };
}

layout! {
    "wgclock_t" WgClock [40 40, 8 8] {
        base_s @ base_s = 0 0;
        mono0_s @ mono0_s = 8 8;
        persisted_s @ persisted_s = 16 16;
        last_s @ last_s = 24 24;
        last_ns @ last_ns = 32 32;
        wall_set @ wall_set = 36 36;
    }
    "phonetel_t" PhoneTel [68 68, 4 4] {
        present @ present = 0 0;
        v @ v = 4 4;
    }
    "rndis_init_t" RndisInit [12 12, 4 4] {
        max_transfer @ max_transfer = 0 0;
        align_shift @ align_shift = 4 4;
        max_packets @ max_packets = 8 8;
    }
    "rndis_rx_t" CRndisRx [24 12, 8 4] {
        buf @ buf = 0 0;
        len @ len = 8 4;
        pos @ pos = 16 8;
    }
    "usbdesc_rndis_t" UsbdescRndis [10 10, 2 2] {
        config_value @ config_value = 0 0;
        ctrl_if @ ctrl_if = 1 1;
        data_if @ data_if = 2 2;
        ep_notify @ ep_notify = 3 3;
        ep_in @ ep_in = 4 4;
        ep_out @ ep_out = 5 5;
        notify_mps @ notify_mps = 6 6;
        bulk_mps @ bulk_mps = 8 8;
    }
    "tether_state_t" TetherState [4 4, 4 4] {
    }
    "tether_prefix_t" TetherPrefix [8 8, 4 4] {
        net @ net = 0 0;
        mask @ mask = 4 4;
    }
    "tether_cfg_t" CTetherCfg [72 36, 8 4] {
        tx @ tx = 0 0;
        ip_in @ ip_in = 8 4;
        telemetry @ telemetry = 16 8;
        lease @ lease = 24 12;
        rnd @ rnd = 32 16;
        ctx @ ctx = 40 20;
        telemetry_port @ telemetry_port = 48 24;
        forbidden @ forbidden = 56 28;
        n_forbidden @ n_forbidden = 64 32;
    }
    "tether_stats_t" TetherStats [40 40, 4 4] {
        rx_frames @ rx_frames = 0 0;
        rx_dropped @ rx_dropped = 4 4;
        arp_rx @ arp_rx = 8 8;
        arp_tx @ arp_tx = 12 12;
        dhcp_tx @ dhcp_tx = 16 16;
        dhcp_rx @ dhcp_rx = 20 20;
        dhcp_bad @ dhcp_bad = 24 24;
        leases @ leases = 28 28;
        lease_refused @ lease_refused = 32 32;
        lease_lost @ lease_lost = 36 36;
    }
    "tether_t" CTether [2056 2020, 8 4] {
        cfg @ cfg = 0 0;
        stats @ core.link.stats = 72 36;
        state @ core.link.state = 112 76;
        xid @ core.link.xid = 116 80;
        timer_ms @ core.link.timer_ms = 120 84;
        start_ms @ core.link.start_ms = 124 88;
        req_ms @ core.link.req_ms = 128 92;
        offer_addr @ core.link.offer_addr = 132 96;
        server @ core.link.server = 136 100;
        addr @ core.link.addr = 140 104;
        mask @ core.link.mask = 144 108;
        gw @ core.link.gw = 148 112;
        lease_start_ms @ core.link.lease_start_ms = 152 116;
        lease_ms @ core.link.lease_ms = 156 120;
        t1_ms @ core.link.t1_ms = 160 124;
        t2_ms @ core.link.t2_ms = 164 128;
        arp_ms @ core.link.arp_ms = 168 132;
        gw_seen_ms @ core.link.gw_seen_ms = 172 136;
        mac @ core.link.mac = 176 140;
        gw_mac @ core.link.gw_mac = 182 146;
        tries @ core.link.tries = 188 152;
        fails @ core.link.fails = 189 153;
        arp_missed @ core.link.arp_missed = 190 154;
        gw_mac_ok @ core.link.gw_mac_ok = 191 155;
        gw_seen @ core.link.gw_seen = 192 156;
        arp_wait @ core.link.arp_wait = 193 157;
        rebind @ core.link.rebind = 194 158;
        tx @ core.link.tx = 195 159;
        rx @ core.rx = 540 504;
    }
    "nat_cfg_t" CNatCfg [24 16, 8 4] {
        tun_src @ tun_src = 0 0;
        tun_mtu @ tun_mtu = 4 4;
        mss @ mss = 6 6;
        rnd @ rnd = 8 8;
        rnd_ctx @ rnd_ctx = 16 12;
    }
    "nat_stats_t" NatStats [104 104, 8 8] {
        out_pkts @ out_pkts = 0 0;
        out_bytes @ out_bytes = 8 8;
        in_pkts @ in_pkts = 16 16;
        in_bytes @ in_bytes = 24 24;
        drop_out @ drop_out = 32 32;
        drop_in @ drop_in = 40 40;
        drop_unsolicited @ drop_unsolicited = 48 48;
        drop_frag @ drop_frag = 56 56;
        drop_full @ drop_full = 64 64;
        toobig @ toobig = 72 72;
        flows_created @ flows_created = 80 80;
        flows_evicted @ flows_evicted = 88 88;
        flows_active @ flows_active = 96 96;
    }
    "nat_flow_t" NatFlow [24 24, 4 4] {
        remote @ remote = 0 0;
        last_ms @ last_ms = 4 4;
        toobig_ms @ toobig_ms = 8 8;
        rport @ rport = 12 12;
        port @ port = 14 14;
        next @ next = 18 18;
        proto @ proto = 22 22;
        state @ state = 23 23;
    }
    "nat_t" CNat [114840 114832, 8 8] {
        cfg @ cfg = 0 0;
        wan_ip @ core.wan_ip = 24 16;
        seed @ core.seed = 28 20;
        rnd_state @ core.rnd_state = 36 28;
        free_head @ core.free_head = 40 32;
        evict_hand @ core.evict_hand = 42 34;
        sweep_pos @ core.sweep_pos = 44 36;
        stats @ core.stats = 48 40;
        head @ core.head = 152 144;
        flows @ core.flows = 16536 16528;
    }
    "ncm_params_t" NcmParams [12 12, 4 4] {
        out_max @ out_max = 0 0;
        out_div @ out_div = 4 4;
        out_rem @ out_rem = 6 6;
        out_align @ out_align = 8 8;
    }
    "ncm_rx_t" CNcmRx [32 20, 8 4] {
        buf @ buf = 0 0;
        block @ block = 8 4;
        ndp @ ndp = 16 8;
        ent @ ent = 24 12;
        ndps @ ndps = 28 16;
    }
    "usbdesc_ncm_t" UsbdescNcm [14 14, 2 2] {
        config_value @ config_value = 0 0;
        ctrl_if @ ctrl_if = 1 1;
        data_if @ data_if = 2 2;
        data_alt @ data_alt = 3 3;
        ep_notify @ ep_notify = 4 4;
        ep_in @ ep_in = 5 5;
        ep_out @ ep_out = 6 6;
        notify_mps @ notify_mps = 8 8;
        bulk_mps @ bulk_mps = 10 10;
        mac_string @ mac_string = 12 12;
    }
    "usbdesc_adb_t" UsbdescAdb [6 6, 2 2] {
        ifnum @ ifnum = 0 0;
        ep_in @ ep_in = 1 1;
        ep_out @ ep_out = 2 2;
        mps @ mps = 4 4;
    }
    "adb_hdr_t" AdbHdr [16 16, 4 4] {
        cmd @ cmd = 0 0;
        arg0 @ arg0 = 4 4;
        arg1 @ arg1 = 8 8;
        len @ len = 12 12;
    }
}

const _: () = {
    let mut i = 0;
    while i < TABLE.len() {
        let e = &TABLE[i];
        let want = if cfg!(target_pointer_width = "64") {
            e.lp64
        } else {
            e.ilp32
        };
        assert!(e.actual == want, "{}", e.name);
        i += 1;
    }
};

#[cfg(test)]
mod tests {
    use super::TABLE;

    // LTEGW_LAYOUT_HOST: output of rust/layout/layout.c built for this machine.
    // LTEGW_LAYOUT_RV32: optional, the .ltegw_layout section of the same file built for RV32, little-endian u32s.
    #[test]
    #[ignore = "needs the C compiler's numbers; run make layout in test/host"]
    fn c_layout_matches() {
        let host = std::env::var("LTEGW_LAYOUT_HOST").expect("LTEGW_LAYOUT_HOST is not set");
        let text = std::fs::read_to_string(host).expect("cannot read the host layout");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines.len(),
            TABLE.len(),
            "entry count differs from layout.c"
        );
        for (line, e) in lines.iter().zip(TABLE) {
            assert_eq!(*line, format!("{} {}", e.name, e.actual));
        }
        println!("layout: {} entries match the host C compiler", TABLE.len());

        let Ok(rv32) = std::env::var("LTEGW_LAYOUT_RV32") else {
            println!("layout: RV32 not compared");
            return;
        };
        let bin = std::fs::read(rv32).expect("cannot read the RV32 layout");
        assert_eq!(
            bin.len(),
            4 * TABLE.len(),
            "entry count differs from layout.c"
        );
        for (word, e) in bin.chunks_exact(4).zip(TABLE) {
            let v = u32::from_le_bytes([word[0], word[1], word[2], word[3]]) as usize;
            assert_eq!(v, e.ilp32, "{}", e.name);
        }
        println!("layout: {} entries match the RV32 C compiler", TABLE.len());
    }
}
