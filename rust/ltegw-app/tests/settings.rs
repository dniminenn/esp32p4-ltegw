mod common;
use common::*;
use ltegw_app::base64;
use ltegw_app::settings::*;

#[test]
fn defaults_match_the_c() {
    let s = Settings::default();
    assert_eq!(s.wg_addr, 0xac1ffe02);
    assert_eq!(s.wg_peer, 0xac1ffe01);
    assert_eq!(
        (s.wg_ep_port, s.wg_port, s.wg_keepalive, s.tun_mtu),
        (51844, 51844, 25, 1340)
    );
    assert_eq!((s.probe_ip, s.probe_s), (0x01010101, 300));
    assert_eq!((s.eth_ip, s.eth_mask, s.eth_gw, s.eth_vlan), (0, 0, 0, 0));
    assert_eq!(
        (s.metrics_ip, s.admin_ip, s.ntp_ip, s.wg_ep_ip, s.time_floor),
        (0, 0, 0, 0, 0)
    );
    assert!(!s.has_private() && !s.have_peer_pub);
}

#[test]
fn ip_parse_accepts() {
    assert_eq!(ip_parse("0.0.0.0"), Some(0));
    assert_eq!(ip_parse("1.2.3.4"), Some(0x01020304));
    assert_eq!(ip_parse("255.255.255.255"), Some(0xffffffff));
    assert_eq!(ip_parse("192.168.77.61"), Some(0xc0a84d3d));
    // leading zeros up to three digits are decimal
    assert_eq!(ip_parse("001.002.003.004"), Some(0x01020304));
    assert_eq!(ip_parse("010.1.1.1"), Some(0x0a010101));
    assert_eq!(ip_parse("000.0.0.000"), Some(0));
}

#[test]
fn ip_parse_rejects() {
    for s in [
        "",
        ".",
        "...",
        "1",
        "1.2.3",
        "1.2.3.",
        "1.2.3.4.",
        "1.2.3.4.5",
        "1..3.4",
        ".1.2.3",
        "256.1.1.1",
        "1.1.1.256",
        "1.1.1.999",
        "1.1.1.1000",
        "0001.1.1.1",
        "1.1.1.0001",
        " 1.2.3.4",
        "1.2.3.4 ",
        "1. 2.3.4",
        "+1.2.3.4",
        "-1.2.3.4",
        "1.2.3.-4",
        "1.2.3.+4",
        "0x1.2.3.4",
        "1.2.3.4x",
        "a.b.c.d",
        "1,2,3,4",
        "1.2.3.4\n",
        "1.2.3.4\0",
        "1.2.3.\0",
        "99999999999999999999.1.1.1",
        "4294967297.1.1.1",
        "１.2.3.4",
    ] {
        assert_eq!(ip_parse(s), None, "{s:?}");
    }
}

#[test]
fn ip_fmt_matches_printf() {
    for ip in [
        0u32, 0x01020304, 0xffffffff, 0xc0a84d3d, 0x0a000001, 0x64640a09, 0x7f000001,
    ] {
        let b = ip.to_be_bytes();
        let want = format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
        assert_eq!(ip_fmt(ip).as_str(), want);
        assert_eq!(ip_fmt(ip).to_string(), want);
    }
}

fn set(key: &str, val: &str) -> (Settings, Result<(), SetError>) {
    let mut s = Settings::default();
    let r = s.set(key, val);
    (s, r)
}

#[test]
fn u16_parser_follows_strtoul() {
    let ok = |v: &str, want: u16| {
        let (s, r) = set("probe_s", v);
        assert_eq!((r, s.probe_s), (Ok(()), want), "{v:?}");
    };
    ok("0", 0);
    ok("1", 1);
    ok("65535", 65535);
    ok("0065535", 65535);
    ok("000", 0);
    ok("+5", 5);
    ok("-0", 0);
    ok("  7", 7);
    ok("\t\n\u{b}\u{c}\r 9", 9);
    // 32-bit unsigned long: a minus sign negates modulo 2^32
    ok("-4294967295", 1);
    ok("-4294901761", 65535);
    for v in [
        "",
        " ",
        "+",
        "-",
        "--1",
        "+-1",
        "65536",
        "65537",
        "100000",
        "4294967295",
        "4294967296",
        "99999999999999999999",
        "-1",
        "-2",
        "-65535",
        "-4294901760",
        "5 ",
        "5x",
        "0x10",
        "1e3",
        "1.5",
        " -",
        "٣",
        "5\0",
        "\0",
        "12 34",
    ] {
        let (s, r) = set("probe_s", v);
        assert_eq!(r, Err(SetError::BadValue), "{v:?}");
        assert_eq!(s.probe_s, 300, "{v:?} changed the value");
    }
}

#[test]
fn u64_parser_follows_strtoull() {
    let ok = |v: &str, want: u64| {
        let (s, r) = set("time_floor", v);
        assert_eq!((r, s.time_floor), (Ok(()), want), "{v:?}");
    };
    ok("0", 0);
    ok("1765000000", 1765000000);
    ok("18446744073709551615", u64::MAX);
    // overflow gives the maximum, as strtoull does
    ok("18446744073709551616", u64::MAX);
    ok("99999999999999999999999999", u64::MAX);
    ok("-1", u64::MAX);
    ok("-18446744073709551615", 1);
    ok("-99999999999999999999999999", u64::MAX);
    ok("+12", 12);
    ok(" 12", 12);
    ok("-0", 0);
    for v in [
        "", " ", "+", "-", "12 ", "12x", "0x10", "1.5", "1e9", "\0", "1\0",
    ] {
        let (s, r) = set("time_floor", v);
        assert_eq!(r, Err(SetError::BadValue), "{v:?}");
        assert_eq!(s.time_floor, 0);
    }
}

#[test]
fn every_key_parses_its_kind() {
    let cases: &[(&str, &str)] = &[
        ("eth_ip", "10.0.0.2"),
        ("eth_mask", "255.255.255.0"),
        ("eth_gw", "10.0.0.1"),
        ("wg_addr", "172.31.254.2"),
        ("wg_peer", "172.31.254.1"),
        ("wg_ep_ip", "203.0.113.9"),
        ("metrics_ip", "10.0.0.50"),
        ("admin_ip", "10.0.0.51"),
        ("ntp_ip", "10.0.0.52"),
        ("probe_ip", "9.9.9.9"),
    ];
    for (k, v) in cases {
        let (_, r) = set(k, v);
        assert_eq!(r, Ok(()), "{k}");
        let (_, r) = set(k, "300.1.1.1");
        assert_eq!(r, Err(SetError::BadValue), "{k}");
    }
    for k in [
        "eth_vlan",
        "wg_ep_port",
        "wg_port",
        "wg_keepalive",
        "tun_mtu",
        "probe_s",
    ] {
        assert_eq!(set(k, "1234").1, Ok(()), "{k}");
        assert_eq!(set(k, "65536").1, Err(SetError::BadValue), "{k}");
        assert_eq!(set(k, "1.2.3.4").1, Err(SetError::BadValue), "{k}");
    }
    assert_eq!(set("time_floor", "5").1, Ok(()));
    assert_eq!(set("eth_ip", "5").1, Err(SetError::BadValue));
}

#[test]
fn unknown_keys_and_the_private_key() {
    for k in [
        "",
        "ETH_IP",
        "eth_ip ",
        "eth_i",
        "eth_ipx",
        "wg_priv",
        "private",
        "have_priv",
        "wg_peer_pub2",
        "eth_ip\0",
    ] {
        assert_eq!(set(k, "1.2.3.4").1, Err(SetError::UnknownKey), "{k:?}");
    }
    let key = base64::encode32(&[9; 32]);
    let key = std::str::from_utf8(&key).unwrap().to_string();
    let (s, r) = set("wg_priv", &key);
    assert_eq!(r, Err(SetError::UnknownKey));
    assert!(!s.has_private());
}

const PUB: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

#[test]
fn peer_public_key() {
    let (s, r) = set("wg_peer_pub", PUB);
    assert_eq!(r, Ok(()));
    assert!(s.have_peer_pub);
    let want: Vec<u8> = (0..32).collect();
    assert_eq!(s.wg_peer_pub.as_slice(), want.as_slice());
    for bad in [
        "",
        PUB.trim_end_matches('='),
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8==",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8A",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=A",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh-=",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh_=",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8= ",
        " AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\0",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\u{e9}",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdH===",
        "====",
    ] {
        let (s, r) = set("wg_peer_pub", bad);
        assert_eq!(r, Err(SetError::BadValue), "{bad:?}");
        assert!(!s.have_peer_pub);
    }
}

#[test]
fn base64_decoder() {
    let mut out = [0u8; 33];
    assert_eq!(base64::decode(b"", &mut out), Some(0));
    assert_eq!(base64::decode(b"AA==", &mut out), Some(1));
    assert_eq!(base64::decode(b"AAA=", &mut out), Some(2));
    assert_eq!(base64::decode(b"AAAA", &mut out), Some(3));
    assert_eq!(base64::decode(b"TWFu", &mut out), Some(3));
    assert_eq!(&out[..3], b"Man");
    for bad in [
        "A", "AA", "AAA", "A===", "====", "AA=A", "AA==AAAA", "AAA=AAAA", "A A=", "AA=\n", "AA-_",
        "AAAA\0",
    ] {
        assert_eq!(base64::decode(bad.as_bytes(), &mut out), None, "{bad:?}");
    }
    let mut small = [0u8; 2];
    assert_eq!(base64::decode(b"AAAA", &mut small), None);
    assert_eq!(base64::decode(b"AAA=", &mut small), Some(2));
    // not canonical: bits under the padding are not checked
    assert_eq!(base64::decode(b"AB==", &mut out), Some(1));
}

#[test]
fn base64_round_trip() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for _ in 0..20000 {
        let mut k = [0u8; 32];
        for b in &mut k {
            *b = rng.next() as u8;
        }
        let e = base64::encode32(&k);
        let t = std::str::from_utf8(&e).unwrap();
        assert_eq!(t.len(), 44);
        assert!(t.ends_with('=') && !t.ends_with("=="));
        assert_eq!(base64::decode32(t), Some(k));
    }
    assert_eq!(
        std::str::from_utf8(&base64::encode32(&[0; 32])).unwrap(),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    );
    assert_eq!(
        std::str::from_utf8(&base64::encode32(&[0xff; 32])).unwrap(),
        "//////////////////////////////////////////8="
    );
}

#[test]
fn complete_order_and_messages() {
    let mut s = Settings::default();
    let mut st = MemStore::default();
    assert_eq!(s.complete(), Err("eth_ip"));
    s.eth_ip = 1;
    assert_eq!(s.complete(), Err("eth_mask"));
    s.eth_mask = 1;
    assert_eq!(s.complete(), Err("wg_ep_ip"));
    s.wg_ep_ip = 1;
    assert_eq!(s.complete(), Err("wg_peer_pub"));
    s.set("wg_peer_pub", PUB).unwrap();
    assert_eq!(s.complete(), Err("private key (genkey or setkey)"));
    assert!(s.set_private(&[5; 32], &mut st));
    assert_eq!(s.complete(), Err("time_floor"));
    s.time_floor = 1;
    assert_eq!(s.complete(), Ok(()));
    for (mtu, ok) in [
        (575, false),
        (576, true),
        (1420, true),
        (1421, false),
        (0, false),
        (65535, false),
    ] {
        s.tun_mtu = mtu;
        assert_eq!(
            s.complete(),
            if ok { Ok(()) } else { Err("tun_mtu") },
            "{mtu}"
        );
    }
    s.tun_mtu = 1340;
    for (v, ok) in [(0, true), (4094, true), (4095, false), (65535, false)] {
        s.eth_vlan = v;
        assert_eq!(
            s.complete(),
            if ok { Ok(()) } else { Err("eth_vlan") },
            "{v}"
        );
    }
    // an earlier failure wins over a later one
    s.eth_vlan = 5000;
    s.tun_mtu = 100;
    assert_eq!(s.complete(), Err("tun_mtu"));
    s.eth_gw = 0;
    s.eth_ip = 0;
    assert_eq!(s.complete(), Err("eth_ip"));
}

#[test]
fn show_lines_in_the_order_of_settings_print() {
    let mut s = Settings::default();
    let lines: Vec<String> = s.lines().map(|l| l.as_str().to_string()).collect();
    assert_eq!(
        lines,
        [
            "eth_ip=0.0.0.0",
            "eth_mask=0.0.0.0",
            "eth_gw=0.0.0.0",
            "eth_vlan=0",
            "wg_addr=172.31.254.2",
            "wg_peer=172.31.254.1",
            "wg_ep_ip=0.0.0.0",
            "wg_ep_port=51844",
            "wg_port=51844",
            "wg_keepalive=25",
            "tun_mtu=1340",
            "metrics_ip=0.0.0.0",
            "admin_ip=0.0.0.0",
            "ntp_ip=0.0.0.0",
            "probe_ip=1.1.1.1",
            "probe_s=300",
            "time_floor=0",
            "wg_peer_pub=",
        ]
    );
    for (k, v) in [
        ("eth_ip", "10.1.2.3"),
        ("eth_vlan", "4094"),
        ("time_floor", "18446744073709551615"),
        ("wg_peer_pub", PUB),
    ] {
        s.set(k, v).unwrap();
    }
    let lines: Vec<String> = s.lines().map(|l| l.as_str().to_string()).collect();
    assert_eq!(lines[0], "eth_ip=10.1.2.3");
    assert_eq!(lines[3], "eth_vlan=4094");
    assert_eq!(lines[16], "time_floor=18446744073709551615");
    assert_eq!(lines[17], format!("wg_peer_pub={PUB}"));
    assert_eq!(lines.len(), 18);
}

#[test]
fn private_key_is_never_text() {
    let mut s = Settings::default();
    let mut st = MemStore::default();
    let k: [u8; 32] = std::array::from_fn(|i| 0x40 + i as u8);
    assert!(s.set_private(&k, &mut st));
    let b64 = String::from_utf8(base64::encode32(&k).to_vec()).unwrap();
    let all: String = s.lines().map(|l| l.as_str().to_string() + "\n").collect();
    assert!(!all.contains(&b64));
    assert!(!format!("{s:?}").contains(&b64));
    assert!(!format!("{s:#?}").contains("64"));
    assert_eq!(s.private_bytes(), Some(&k));
    assert!(s.has_private());
}

#[test]
fn set_stored_writes_each_key_like_put() {
    let mut s = Settings::default();
    let mut st = MemStore::default();
    s.set_stored("eth_ip", "10.0.0.2", &mut st).unwrap();
    s.set_stored("eth_vlan", "20", &mut st).unwrap();
    s.set_stored("time_floor", "1765000000", &mut st).unwrap();
    s.set_stored("wg_peer_pub", PUB, &mut st).unwrap();
    let k = |n: &str| ("ltegw".to_string(), n.to_string());
    assert_eq!(st.map[&k("eth_ip")], V::U32(0x0a000002));
    assert_eq!(st.map[&k("eth_vlan")], V::U16(20));
    assert_eq!(st.map[&k("time_floor")], V::U64(1765000000));
    assert_eq!(st.map[&k("wg_peer_pub")], V::B((0..32).collect()));
    assert_eq!(st.map.len(), 4);
    // a rejected value writes nothing
    let n = st.writes;
    assert_eq!(
        s.set_stored("eth_ip", "x", &mut st),
        Err(SetError::BadValue)
    );
    assert_eq!(
        s.set_stored("nope", "1", &mut st),
        Err(SetError::UnknownKey)
    );
    assert_eq!(st.writes, n);
    assert_eq!(s.eth_ip, 0x0a000002);
}

#[test]
fn a_failed_write_keeps_the_value_in_memory_as_the_c_does() {
    let mut s = Settings::default();
    let mut st = MemStore {
        fail_writes: true,
        ..Default::default()
    };
    assert_eq!(
        s.set_stored("eth_ip", "10.0.0.2", &mut st),
        Err(SetError::Store)
    );
    assert_eq!(s.eth_ip, 0x0a000002);
    assert_eq!(
        s.set_stored("wg_peer_pub", PUB, &mut st),
        Err(SetError::Store)
    );
    assert!(s.have_peer_pub);
    assert!(!s.set_private(&[1; 32], &mut st));
    assert!(!s.has_private());
}

#[test]
fn load_restores_everything() {
    let mut s = Settings::default();
    let mut st = MemStore::default();
    for (k, v) in [
        ("eth_ip", "10.0.0.2"),
        ("eth_mask", "255.255.255.0"),
        ("eth_gw", "10.0.0.1"),
        ("eth_vlan", "7"),
        ("wg_addr", "10.9.0.2"),
        ("wg_peer", "10.9.0.1"),
        ("wg_ep_ip", "1.2.3.4"),
        ("wg_ep_port", "1000"),
        ("wg_port", "1001"),
        ("wg_keepalive", "5"),
        ("tun_mtu", "1280"),
        ("metrics_ip", "5.6.7.8"),
        ("admin_ip", "5.6.7.9"),
        ("ntp_ip", "5.6.7.10"),
        ("probe_ip", "8.8.8.8"),
        ("probe_s", "60"),
        ("time_floor", "1765000000"),
        ("wg_peer_pub", PUB),
    ] {
        s.set_stored(k, v, &mut st).unwrap();
    }
    assert!(s.set_private(&[0x33; 32], &mut st));
    let l = Settings::load(&mut st);
    let a: Vec<_> = s.lines().map(|l| l.as_str().to_string()).collect();
    let b: Vec<_> = l.lines().map(|l| l.as_str().to_string()).collect();
    assert_eq!(a, b);
    assert!(l.have_peer_pub);
    assert_eq!(l.private_bytes(), Some(&[0x33; 32]));
    assert_eq!(l.complete(), Ok(()));

    let empty = Settings::load(&mut MemStore::default());
    assert_eq!(empty.eth_ip, 0);
    assert_eq!(empty.probe_s, 300);
    assert!(!empty.have_peer_pub && !empty.has_private());

    // a blob of the wrong length counts as absent
    let mut st = MemStore::default();
    st.map
        .insert(("ltegw".into(), "wg_peer_pub".into()), V::B(vec![1; 31]));
    st.map
        .insert(("ltegw".into(), "wg_priv".into()), V::B(vec![1; 33]));
    let l = Settings::load(&mut st);
    assert!(!l.have_peer_pub && !l.has_private());
}

#[test]
fn gen_private_clamps_like_wg_genkey() {
    let mut s = Settings::default();
    let mut st = MemStore::default();
    assert!(s.gen_private([0xff; 32], &mut st));
    let k = *s.private_bytes().unwrap();
    assert_eq!(k[0], 248);
    assert_eq!(k[31], 127);
    assert_eq!(&k[1..31], &[0xff; 30]);
    assert!(s.gen_private([0; 32], &mut st));
    let k = *s.private_bytes().unwrap();
    assert_eq!((k[0], k[31]), (0, 64));
    assert_eq!(
        st.map[&("ltegw".to_string(), "wg_priv".to_string())],
        V::B(k.to_vec())
    );
    let mut st = MemStore {
        fail_writes: true,
        ..Default::default()
    };
    assert!(!s.gen_private([1; 32], &mut st));
}

#[test]
fn handshake_mark_has_its_own_namespace() {
    let mut st = MemStore::default();
    assert_eq!(hwm_load(&mut st), 0);
    assert!(hwm_store(&mut st, 1765000000));
    assert_eq!(hwm_load(&mut st), 1765000000);
    assert_eq!(
        st.map[&("ltegw_rt".to_string(), "hwm".to_string())],
        V::U64(1765000000)
    );
    assert_eq!(st.map.len(), 1);
    // the settings loader does not see it, and a settings key of that name does not collide
    assert_eq!(Settings::load(&mut st).time_floor, 0);
    st.fail_writes = true;
    assert!(!hwm_store(&mut st, 5));
    assert_eq!(hwm_load(&mut st), 1765000000);
}
