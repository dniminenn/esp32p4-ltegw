use ltegw_app::metrics::*;
use ltegw_core::phonetel::*;

fn tel(fields: &[(usize, i32)]) -> PhoneTel {
    let mut t = PhoneTel {
        present: 0,
        v: [0; PT_NFIELDS],
    };
    for (f, v) in fields {
        t.present |= 1 << f;
        t.v[*f] = *v;
    }
    t
}

fn full_tel() -> PhoneTel {
    tel(&[
        (PT_UPTIME, 86400),
        (PT_BAT_LEVEL, 87),
        (PT_BAT_TEMP, 148),
        (PT_BAT_MV, 3828),
        (PT_BAT_STATUS, 2),
        (PT_BAT_HEALTH, 2),
        (PT_RSRP, -95),
        (PT_RSRQ, -10),
        (PT_RSSNR, 12),
        (PT_HEAT, 3),
        (PT_FW, 1),
        (PT_HARD, 1),
        (PT_REG, 1),
        (PT_PLMN, 302720),
        (PT_NETTYPE, 13),
        (PT_ROAMING, 0),
    ])
}

fn snap() -> Snapshot {
    Snapshot {
        version: 1234,
        uptime_s: 98765,
        reset_reason: 4,
        wall_s: Some(1_700_000_123),
        eth_link: true,
        usb: UsbStats {
            attaches: 3,
            restarts: 2,
            rejected: 1,
            rx_bad: 4,
            rx_errors: 5,
            tx_errors: 6,
            tx_dropped: 7,
            rx_bytes: 123_456_789_012,
            tx_bytes: 65432,
            up: true,
            port_connected: 1,
            port_enabled: 1,
            port_lines: 1,
            state: 4,
            adb_ok: 8,
            adb_fail: 9,
        },
        tether_bound: true,
        tether_addr: 0xc0a84d3d,
        tether: TetherStats {
            rx_dropped: 10,
            dhcp_bad: 11,
            lease_refused: 12,
            leases: 13,
        },
        nat: NatStats {
            flows_active: 14,
            out_bytes: 15,
            in_bytes: 16,
            drop_out: 17,
            drop_in: 18,
            drop_unsolicited: 19,
            drop_frag: 20,
            drop_full: 21,
            toobig: 22,
        },
        handshake_age: 37,
        tunnel_up: true,
        phone_reachable: true,
        probe_ok: 1,
        probe_rtt_us: 14800,
        tun_drop: 23,
        wg_bad_source: 24,
        filter_drops: 25,
        vlan_drops: 26,
        clock_ready: true,
        clock_write_fail: 27,
        tel_bad: 28,
        heap_free: 29,
        heap_min_free: 30,
        tel: Some(full_tel()),
    }
}

fn text(g: &Snapshot) -> String {
    let mut buf = [0u8; 6144];
    let n = render(g, &mut buf);
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

// The expected text, written out line by line.
const BASE_HEAD: &str = "lte_gw_up 1
lte_gw_version 1234
lte_gw_uptime_seconds 98765
lte_gw_reset_reason 4
lte_gw_reset_info{reason=\"panic\"} 1
";
const COLLECTED: &str = "lte_gw_collected_seconds 1700000123\n";
const MID1: &str = "lte_gw_eth_link 1
lte_gw_tether_up 1
lte_gw_lte0_rx_bytes 123456789012
lte_gw_lte0_tx_bytes 65432
lte_gw_usb_attaches_total 3
lte_gw_tether_restarts_total 2
lte_gw_tunnel_handshake_age 37
lte_gw_tunnel_up 1
lte_gw_phone_reachable 1
";
const PROBE: &str = "lte_probe_ok 1\nlte_probe_rtt_ms 14.8\n";
const MID2: &str = "lte_gw_usb_port_connected 1
lte_gw_usb_port_enabled 1
lte_gw_usb_port_lines 1
lte_gw_usb_driver_state 4
lte_gw_usb_rejected_total 1
lte_gw_usb_rx_bad_total 4
lte_gw_usb_rx_errors_total 5
lte_gw_usb_tx_errors_total 6
lte_gw_usb_tx_dropped_total 7
lte_gw_tether_rx_dropped_total 10
lte_gw_dhcp_bad_total 11
lte_gw_dhcp_lease_refused_total 12
lte_gw_dhcp_leases_total 13
lte_gw_nat_flows 14
lte_gw_nat_out_bytes 15
lte_gw_nat_in_bytes 16
lte_gw_nat_drop_total{dir=\"out\"} 17
lte_gw_nat_drop_total{dir=\"in\"} 18
lte_gw_nat_unsolicited_total 19
lte_gw_nat_fragments_total 20
lte_gw_nat_table_full_total 21
lte_gw_nat_toobig_total 22
lte_gw_tunnel_dropped_total 23
lte_gw_tunnel_bad_source_total 24
lte_gw_eth_filtered_total 25
lte_gw_eth_vlan_dropped_total 26
lte_gw_clock_ready 1
lte_gw_clock_write_failures_total 27
lte_gw_telemetry_bad_total 28
lte_gw_phone_readings_total 8
lte_gw_phone_reading_failures_total 9
lte_gw_heap_free_bytes 29
lte_gw_heap_min_free_bytes 30
";
const PHONE: &str = "lte_phone_battery_level 87
lte_phone_battery_temp_celsius 14.800
lte_phone_battery_volts 3.828
lte_phone_battery_health 2
lte_phone_signal_rsrp -95
lte_phone_signal_rsrq -10
lte_phone_signal_rssnr 12
lte_phone_uptime_seconds 86400
lte_phone_firewall_on 1
lte_phone_hardened 1
lte_phone_registered 1
lte_phone_roaming 0
lte_phone_battery_charging 1
lte_phone_heater_on 1
lte_phone_network_info{operator=\"302720\",plmn=\"302720\",type=\"LTE\"} 1
";

#[test]
fn everything_present() {
    let want = [BASE_HEAD, COLLECTED, MID1, PROBE, MID2, PHONE].concat();
    assert_eq!(text(&snap()), want);
    assert!(want.len() < 6144);
}

#[test]
fn optional_parts_absent() {
    let mut g = snap();
    g.wall_s = None;
    g.probe_ok = -1;
    g.tel = None;
    g.eth_link = false;
    g.tether_bound = false;
    g.tunnel_up = false;
    g.phone_reachable = false;
    g.clock_ready = false;
    g.handshake_age = -1;
    let t = text(&g);
    assert!(!t.contains("collected") && !t.contains("lte_probe") && !t.contains("lte_phone_"));
    let want = [
        BASE_HEAD,
        &MID1
            .replace("eth_link 1", "eth_link 0")
            .replace("tether_up 1", "tether_up 0")
            .replace("age 37", "age -1")
            .replace("tunnel_up 1", "tunnel_up 0")
            .replace("reachable 1", "reachable 0"),
        &MID2.replace("clock_ready 1", "clock_ready 0"),
    ]
    .concat();
    assert_eq!(t, want);
}

#[test]
fn probe_lines() {
    let mut g = snap();
    g.tel = None;
    g.wall_s = None;
    g.probe_ok = 0;
    g.probe_rtt_us = 99999;
    let t = text(&g);
    assert!(t.contains("lte_probe_ok 0\nlte_gw_usb_port_connected"));
    assert!(!t.contains("rtt"));
    g.probe_ok = 1;
    for (us, ms) in [
        (0, "0.0"),
        (1, "0.0"),
        (49, "0.0"),
        (51, "0.1"),
        (100, "0.1"),
        (14800, "14.8"),
        (999_999, "1000.0"),
        (4_294_967_295, "4294967.3"),
    ] {
        g.probe_rtt_us = us;
        assert!(
            text(&g).contains(&format!("lte_probe_rtt_ms {ms}\n")),
            "{us}"
        );
    }
    // a positive value other than 1 also counts as success in the C
    g.probe_ok = 2;
    g.probe_rtt_us = 2500;
    assert!(text(&g).contains("lte_probe_ok 2\nlte_probe_rtt_ms 2.5\n"));
}

#[test]
fn phone_numbers_use_the_right_format() {
    let mut g = snap();
    g.tel = Some(tel(&[
        (PT_UPTIME, 0),
        (PT_BAT_TEMP, -4),
        (PT_BAT_MV, 4200),
        (PT_RSRP, -199),
        (PT_BAT_LEVEL, 100),
    ]));
    let t = text(&g);
    let phone = &t[t.find("lte_phone_").unwrap()..];
    assert_eq!(
        phone,
        "lte_phone_battery_level 100\nlte_phone_battery_temp_celsius -0.400\nlte_phone_battery_volts 4.200\n\
lte_phone_signal_rsrp -199\nlte_phone_uptime_seconds 0\n"
    );
    g.tel = Some(tel(&[
        (PT_UPTIME, i32::MAX),
        (PT_BAT_TEMP, 1000),
        (PT_BAT_MV, 2000),
    ]));
    let t = text(&g);
    assert!(t.contains("lte_phone_battery_temp_celsius 100.000\n"));
    assert!(t.contains("lte_phone_battery_volts 2.000\n"));
    assert!(t.ends_with("lte_phone_uptime_seconds 2147483647\n"));
}

#[test]
fn phone_conditional_lines() {
    let mut g = snap();
    let one = |g: &mut Snapshot, f: &[(usize, i32)]| {
        g.tel = Some(tel(f));
        let t = text(g);
        t[t.find("lte_phone_").unwrap_or(t.len())..].to_string()
    };
    assert_eq!(
        one(&mut g, &[(PT_UPTIME, 5)]),
        "lte_phone_uptime_seconds 5\n"
    );
    assert_eq!(
        one(&mut g, &[(PT_UPTIME, 5), (PT_BAT_STATUS, 1)]),
        "lte_phone_uptime_seconds 5\nlte_phone_battery_charging 0\n"
    );
    assert_eq!(
        one(&mut g, &[(PT_UPTIME, 5), (PT_BAT_STATUS, 2)]),
        "lte_phone_uptime_seconds 5\nlte_phone_battery_charging 1\n"
    );
    assert_eq!(
        one(&mut g, &[(PT_UPTIME, 5), (PT_BAT_STATUS, 5)]),
        "lte_phone_uptime_seconds 5\nlte_phone_battery_charging 0\n"
    );
    assert_eq!(
        one(&mut g, &[(PT_UPTIME, 5), (PT_HEAT, 0)]),
        "lte_phone_uptime_seconds 5\nlte_phone_heater_on 0\n"
    );
    assert_eq!(
        one(&mut g, &[(PT_UPTIME, 5), (PT_HEAT, 1)]),
        "lte_phone_uptime_seconds 5\nlte_phone_heater_on 1\n"
    );
    // the label rules of lte_phone_network_info
    let mut net = |nt: Option<i32>, plmn: Option<i32>| {
        let mut f = vec![(PT_UPTIME, 5)];
        if let Some(n) = nt {
            f.push((PT_NETTYPE, n));
        }
        if let Some(p) = plmn {
            f.push((PT_PLMN, p));
        }
        one(&mut g, &f)
    };
    assert_eq!(net(None, None), "lte_phone_uptime_seconds 5\n");
    assert_eq!(net(Some(13), None), "lte_phone_uptime_seconds 5\n");
    let line = |t: &str, p: &str| {
        format!(
            "lte_phone_uptime_seconds 5\nlte_phone_network_info{{operator=\"{p}\",plmn=\"{p}\",type=\"{t}\"}} 1\n"
        )
    };
    assert_eq!(net(Some(13), Some(302720)), line("LTE", "302720"));
    assert_eq!(net(None, Some(302720)), line("-1", "302720"));
    assert_eq!(net(Some(0), Some(1000)), line("0", "1000"));
    assert_eq!(net(Some(12), Some(999999)), line("12", "999999"));
    assert_eq!(net(Some(30), Some(310260)), line("30", "310260"));
}

#[test]
fn counters_do_not_wrap_at_32_bits() {
    let mut g = snap();
    g.usb.rx_bytes = u64::MAX;
    g.nat.drop_in = 1 << 40;
    g.usb.attaches = u32::MAX;
    g.uptime_s = 1 << 40;
    g.version = -1;
    let t = text(&g);
    assert!(t.contains("lte_gw_lte0_rx_bytes 18446744073709551615\n"));
    assert!(t.contains("lte_gw_nat_drop_total{dir=\"in\"} 1099511627776\n"));
    assert!(t.contains("lte_gw_usb_attaches_total 4294967295\n"));
    assert!(t.contains("lte_gw_uptime_seconds 1099511627776\n"));
    assert!(t.contains("lte_gw_version -1\n"));
}

#[test]
fn reset_reasons() {
    for (r, n) in [
        (0, "other"),
        (1, "poweron"),
        (2, "external"),
        (3, "software"),
        (4, "panic"),
        (5, "int_wdt"),
        (6, "task_wdt"),
        (7, "wdt"),
        (8, "other"),
        (9, "brownout"),
        (10, "other"),
        (15, "other"),
        (-1, "other"),
        (100, "other"),
    ] {
        assert_eq!(reset_name(r), n, "{r}");
        let mut g = snap();
        g.reset_reason = r;
        assert!(text(&g).contains(&format!(
            "lte_gw_reset_reason {r}\nlte_gw_reset_info{{reason=\"{n}\"}} 1\n"
        )));
    }
}

#[test]
fn truncation_ends_at_a_line() {
    let g = snap();
    let full = text(&g);
    let mut buf = vec![0u8; full.len() + 10];
    for cap in [
        0usize,
        1,
        5,
        11,
        12,
        100,
        1000,
        full.len() - 1,
        full.len(),
        full.len() + 10,
    ] {
        let n = render(&g, &mut buf[..cap]);
        let t = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(n <= cap);
        assert!(full.starts_with(t), "{cap}");
        assert!(t.is_empty() || t.ends_with('\n'), "{cap}");
        if cap >= full.len() {
            assert_eq!(t, full);
        } else if n > 0 {
            // nothing more would have fit
            let next = full[n..].find('\n').unwrap() + 1;
            assert!(n + next > cap, "{cap}: {n} {next}");
        }
    }
}

#[test]
fn status_line_text() {
    let g = snap();
    let mut buf = [0u8; 200];
    let n = status_line(&g, &mut buf);
    assert_eq!(
        std::str::from_utf8(&buf[..n]).unwrap(),
        "eth up, usb up, tether bound (192.168.77.61), tunnel up (handshake 37 s), probe 1, flows 14, lte rx 123456789012 tx 65432"
    );
    let mut g = snap();
    g.eth_link = false;
    g.usb.up = false;
    g.tether_bound = false;
    g.tether_addr = 0;
    g.tunnel_up = false;
    g.handshake_age = -1;
    g.probe_ok = -1;
    g.nat.flows_active = 0;
    g.usb.rx_bytes = 0;
    g.usb.tx_bytes = 0;
    let n = status_line(&g, &mut buf);
    assert_eq!(
        std::str::from_utf8(&buf[..n]).unwrap(),
        "eth down, usb down, tether no lease (0.0.0.0), tunnel down (handshake -1 s), probe -1, flows 0, lte rx 0 tx 0"
    );
    assert_eq!(status_line(&g, &mut buf[..10]), 0);
}

// printf rounds the exact binary value of the double to nearest, ties to even; Rust's {:.N} does the same.
#[test]
fn fixed_point_equals_printf_over_the_whole_range() {
    let mut g = snap();
    for bt in -400..=1000 {
        g.tel = Some(tel(&[(PT_UPTIME, 0), (PT_BAT_TEMP, bt)]));
        let want = format!(
            "lte_phone_battery_temp_celsius {:.3}\n",
            f64::from(bt) / 10.0
        );
        assert!(text(&g).contains(&want), "{bt}: {want}");
    }
    for mv in 2000..=5000 {
        g.tel = Some(tel(&[(PT_UPTIME, 0), (PT_BAT_MV, mv)]));
        let want = format!("lte_phone_battery_volts {:.3}\n", f64::from(mv) / 1000.0);
        assert!(text(&g).contains(&want), "{mv}: {want}");
    }
    g.tel = None;
    for us in (0..300_000u32)
        .chain((0..2000).map(|i| 4_000_000_000 + i * 7))
        .chain([u32::MAX])
    {
        g.probe_rtt_us = us;
        let want = format!("lte_probe_rtt_ms {:.1}\n", f64::from(us) / 1000.0);
        assert!(text(&g).contains(&want), "{us}: {want}");
    }
}
