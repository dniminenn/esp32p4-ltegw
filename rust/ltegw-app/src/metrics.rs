//! The Prometheus text of `/metrics` and the one-line status, from a plain snapshot.

use crate::fmt::{Lines, fixed};
use crate::settings::ip_fmt;
use ltegw_core::phonetel::*;

#[derive(Clone, Debug, Default)]
pub struct UsbStats {
    pub attaches: u32,
    pub restarts: u32,
    pub rejected: u32,
    pub rx_bad: u32,
    pub rx_errors: u32,
    pub tx_errors: u32,
    pub tx_dropped: u32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub up: bool,
    pub port_connected: u8,
    pub port_enabled: u8,
    pub port_lines: u8,
    pub state: u8,
    pub adb_ok: u32,
    pub adb_fail: u32,
}

#[derive(Clone, Debug, Default)]
pub struct TetherStats {
    pub rx_dropped: u32,
    pub dhcp_bad: u32,
    pub lease_refused: u32,
    pub leases: u32,
}

#[derive(Clone, Debug, Default)]
pub struct NatStats {
    pub out_bytes: u64,
    pub in_bytes: u64,
    pub drop_out: u64,
    pub drop_in: u64,
    pub drop_unsolicited: u64,
    pub drop_frag: u64,
    pub drop_full: u64,
    pub toobig: u64,
    pub flows_active: u32,
}

/// Everything `render` reads.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// The image version, the repository's commit count.
    pub version: i32,
    pub uptime_s: i64,
    /// The numeric esp_reset_reason_t.
    pub reset_reason: i32,
    /// Unix time, present once a time source has answered.
    pub wall_s: Option<i64>,
    pub eth_link: bool,
    pub usb: UsbStats,
    /// The tether holds a lease.
    pub tether_bound: bool,
    pub tether_addr: u32,
    pub tether: TetherStats,
    pub nat: NatStats,
    /// Seconds, -1 with no session.
    pub handshake_age: i32,
    pub tunnel_up: bool,
    pub phone_reachable: bool,
    /// -1 before the first probe.
    pub probe_ok: i32,
    pub probe_rtt_us: u32,
    pub tun_drop: u32,
    pub wg_bad_source: u32,
    pub filter_drops: u32,
    pub vlan_drops: u32,
    pub clock_ready: bool,
    pub clock_write_fail: u32,
    pub tel_bad: u32,
    pub heap_free: u32,
    pub heap_min_free: u32,
    /// The phone's reading, only when it is fresh.
    pub tel: Option<PhoneTel>,
}

/// esp_reset_reason_t as the label of `lte_gw_reset_info`.
pub fn reset_name(reason: i32) -> &'static str {
    match reason {
        1 => "poweron",
        3 => "software",
        4 => "panic",
        5 => "int_wdt",
        6 => "task_wdt",
        7 => "wdt",
        9 => "brownout",
        2 => "external",
        _ => "other",
    }
}

fn b(v: bool) -> u8 {
    u8::from(v)
}

fn phone(w: &mut Lines<'_>, t: &PhoneTel) {
    const NUM: [(usize, &str, u32); 12] = [
        (PT_BAT_LEVEL, "lte_phone_battery_level", 1),
        (PT_BAT_TEMP, "lte_phone_battery_temp_celsius", 10),
        (PT_BAT_MV, "lte_phone_battery_volts", 1000),
        (PT_BAT_HEALTH, "lte_phone_battery_health", 1),
        (PT_RSRP, "lte_phone_signal_rsrp", 1),
        (PT_RSRQ, "lte_phone_signal_rsrq", 1),
        (PT_RSSNR, "lte_phone_signal_rssnr", 1),
        (PT_UPTIME, "lte_phone_uptime_seconds", 1),
        (PT_FW, "lte_phone_firewall_on", 1),
        (PT_HARD, "lte_phone_hardened", 1),
        (PT_REG, "lte_phone_registered", 1),
        (PT_ROAMING, "lte_phone_roaming", 1),
    ];
    let val = |f: usize| t.v.get(f).copied().unwrap_or(0);
    for (f, name, div) in NUM {
        if !t.has(f) {
            continue;
        }
        if div == 1 {
            w.put(format_args!("{name} {}\n", val(f)));
        } else {
            w.put(format_args!(
                "{name} {}\n",
                fixed(i64::from(val(f)), div, 3)
            ));
        }
    }
    if t.has(PT_BAT_STATUS) {
        w.put(format_args!(
            "lte_phone_battery_charging {}\n",
            b(val(PT_BAT_STATUS) == 2)
        ));
    }
    if t.has(PT_HEAT) {
        w.put(format_args!(
            "lte_phone_heater_on {}\n",
            b(val(PT_HEAT) > 0)
        ));
    }
    if t.has(PT_PLMN) {
        // The datagram carries numbers only, so the operator label is the network code.
        let plmn = val(PT_PLMN);
        if t.has(PT_NETTYPE) && val(PT_NETTYPE) == 13 {
            w.put(format_args!(
                "lte_phone_network_info{{operator=\"{plmn}\",plmn=\"{plmn}\",type=\"LTE\"}} 1\n"
            ));
        } else {
            let nt = if t.has(PT_NETTYPE) {
                val(PT_NETTYPE)
            } else {
                -1
            };
            w.put(format_args!(
                "lte_phone_network_info{{operator=\"{plmn}\",plmn=\"{plmn}\",type=\"{nt}\"}} 1\n"
            ));
        }
    }
}

/// Writes the metrics text into out and returns its length. When out is too small the text ends at a line boundary.
pub fn render(g: &Snapshot, out: &mut [u8]) -> usize {
    let mut w = Lines::new(out);
    let u = &g.usb;
    w.put(format_args!("lte_gw_up 1\n"));
    w.put(format_args!("lte_gw_version {}\n", g.version));
    w.put(format_args!("lte_gw_uptime_seconds {}\n", g.uptime_s));
    w.put(format_args!("lte_gw_reset_reason {}\n", g.reset_reason));
    w.put(format_args!(
        "lte_gw_reset_info{{reason=\"{}\"}} 1\n",
        reset_name(g.reset_reason)
    ));
    if let Some(t) = g.wall_s {
        w.put(format_args!("lte_gw_collected_seconds {t}\n"));
    }
    w.put(format_args!("lte_gw_eth_link {}\n", b(g.eth_link)));
    w.put(format_args!("lte_gw_tether_up {}\n", b(g.tether_bound)));
    w.put(format_args!("lte_gw_lte0_rx_bytes {}\n", u.rx_bytes));
    w.put(format_args!("lte_gw_lte0_tx_bytes {}\n", u.tx_bytes));
    w.put(format_args!("lte_gw_usb_attaches_total {}\n", u.attaches));
    w.put(format_args!(
        "lte_gw_tether_restarts_total {}\n",
        u.restarts
    ));
    w.put(format_args!(
        "lte_gw_tunnel_handshake_age {}\n",
        g.handshake_age
    ));
    w.put(format_args!("lte_gw_tunnel_up {}\n", b(g.tunnel_up)));
    w.put(format_args!(
        "lte_gw_phone_reachable {}\n",
        b(g.phone_reachable)
    ));
    if g.probe_ok >= 0 {
        w.put(format_args!("lte_probe_ok {}\n", g.probe_ok));
        if g.probe_ok != 0 {
            w.put(format_args!(
                "lte_probe_rtt_ms {}\n",
                fixed(i64::from(g.probe_rtt_us), 1000, 1)
            ));
        }
    }
    w.put(format_args!(
        "lte_gw_usb_port_connected {}\n",
        u.port_connected
    ));
    w.put(format_args!("lte_gw_usb_port_enabled {}\n", u.port_enabled));
    w.put(format_args!("lte_gw_usb_port_lines {}\n", u.port_lines));
    w.put(format_args!("lte_gw_usb_driver_state {}\n", u.state));
    w.put(format_args!("lte_gw_usb_rejected_total {}\n", u.rejected));
    w.put(format_args!("lte_gw_usb_rx_bad_total {}\n", u.rx_bad));
    w.put(format_args!("lte_gw_usb_rx_errors_total {}\n", u.rx_errors));
    w.put(format_args!("lte_gw_usb_tx_errors_total {}\n", u.tx_errors));
    w.put(format_args!(
        "lte_gw_usb_tx_dropped_total {}\n",
        u.tx_dropped
    ));
    w.put(format_args!(
        "lte_gw_tether_rx_dropped_total {}\n",
        g.tether.rx_dropped
    ));
    w.put(format_args!(
        "lte_gw_dhcp_bad_total {}\n",
        g.tether.dhcp_bad
    ));
    w.put(format_args!(
        "lte_gw_dhcp_lease_refused_total {}\n",
        g.tether.lease_refused
    ));
    w.put(format_args!(
        "lte_gw_dhcp_leases_total {}\n",
        g.tether.leases
    ));
    w.put(format_args!("lte_gw_nat_flows {}\n", g.nat.flows_active));
    w.put(format_args!("lte_gw_nat_out_bytes {}\n", g.nat.out_bytes));
    w.put(format_args!("lte_gw_nat_in_bytes {}\n", g.nat.in_bytes));
    w.put(format_args!(
        "lte_gw_nat_drop_total{{dir=\"out\"}} {}\n",
        g.nat.drop_out
    ));
    w.put(format_args!(
        "lte_gw_nat_drop_total{{dir=\"in\"}} {}\n",
        g.nat.drop_in
    ));
    w.put(format_args!(
        "lte_gw_nat_unsolicited_total {}\n",
        g.nat.drop_unsolicited
    ));
    w.put(format_args!(
        "lte_gw_nat_fragments_total {}\n",
        g.nat.drop_frag
    ));
    w.put(format_args!(
        "lte_gw_nat_table_full_total {}\n",
        g.nat.drop_full
    ));
    w.put(format_args!("lte_gw_nat_toobig_total {}\n", g.nat.toobig));
    w.put(format_args!("lte_gw_tunnel_dropped_total {}\n", g.tun_drop));
    w.put(format_args!(
        "lte_gw_tunnel_bad_source_total {}\n",
        g.wg_bad_source
    ));
    w.put(format_args!(
        "lte_gw_eth_filtered_total {}\n",
        g.filter_drops
    ));
    w.put(format_args!(
        "lte_gw_eth_vlan_dropped_total {}\n",
        g.vlan_drops
    ));
    w.put(format_args!("lte_gw_clock_ready {}\n", b(g.clock_ready)));
    w.put(format_args!(
        "lte_gw_clock_write_failures_total {}\n",
        g.clock_write_fail
    ));
    w.put(format_args!("lte_gw_telemetry_bad_total {}\n", g.tel_bad));
    w.put(format_args!("lte_gw_phone_readings_total {}\n", u.adb_ok));
    w.put(format_args!(
        "lte_gw_phone_reading_failures_total {}\n",
        u.adb_fail
    ));
    w.put(format_args!("lte_gw_heap_free_bytes {}\n", g.heap_free));
    w.put(format_args!(
        "lte_gw_heap_min_free_bytes {}\n",
        g.heap_min_free
    ));
    if let Some(t) = &g.tel {
        phone(&mut w, t);
    }
    w.len()
}

/// The one-line status of `metrics_log_status`, without the log prefix or a line end.
pub fn status_line(g: &Snapshot, out: &mut [u8]) -> usize {
    let mut w = Lines::new(out);
    let ud = |v: bool| if v { "up" } else { "down" };
    w.put(format_args!(
        "eth {}, usb {}, tether {} ({}), tunnel {} (handshake {} s), probe {}, flows {}, lte rx {} tx {}",
        ud(g.eth_link),
        ud(g.usb.up),
        if g.tether_bound { "bound" } else { "no lease" },
        ip_fmt(g.tether_addr),
        ud(g.tunnel_up),
        g.handshake_age,
        g.probe_ok,
        g.nat.flows_active,
        g.usb.rx_bytes,
        g.usb.tx_bytes,
    ));
    w.len()
}
