#![allow(clippy::field_reassign_with_default)]
mod common;
use common::*;
use ltegw_app::base64;
use ltegw_app::settings::*;

fn scale(n: usize) -> usize {
    if cfg!(debug_assertions) { n / 20 } else { n }
}

fn b64(k: &[u8; 32]) -> String {
    String::from_utf8(base64::encode32(k).to_vec()).unwrap()
}

fn rand_key(r: &mut Rng) -> [u8; 32] {
    std::array::from_fn(|_| r.next() as u8)
}

const WORDS: &[&str] = &[
    "show",
    "set",
    "genkey",
    "replace",
    "setkey",
    "pubkey",
    "status",
    "reboot",
    "wipe",
    "everything",
    "eth_ip",
    "eth_mask",
    "eth_vlan",
    "time_floor",
    "wg_peer_pub",
    "wg_priv",
    "probe_s",
    "tun_mtu",
    "10.0.0.2",
    "255.255.255.0",
    "300.1.1.1",
    "65535",
    "65536",
    "-1",
    "18446744073709551615",
    " ",
    "  ",
    "\n",
    "\r",
    "\x7f",
    "\x08",
    "\x1b",
    "\0",
    "\t",
    "=",
];

fn chunk(r: &mut Rng, out: &mut Vec<u8>) {
    match r.below(10) {
        0..=3 => {
            for _ in 0..r.below(40) {
                out.push(r.next() as u8);
            }
        }
        4..=5 => {
            for _ in 0..r.below(40) {
                out.push(32 + r.below(95) as u8);
            }
        }
        6..=8 => {
            for _ in 0..r.below(6) {
                out.extend_from_slice(WORDS[r.below(WORDS.len() as u64) as usize].as_bytes());
                if r.below(2) == 0 {
                    out.push(b' ');
                }
            }
        }
        _ => {
            // a line long enough to pass the limit
            for _ in 0..100 + r.below(80) {
                out.push(b'a' + r.below(26) as u8);
            }
        }
    }
}

#[test]
fn console_survives_any_input_and_never_leaks_the_key() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let secret = rand_key(&mut r);
    let mut fed = 0usize;
    let total = scale(4_000_000);
    let mut sim = Sim::new();
    assert!(sim.settings.set_private(&secret, &mut sim.store));
    let mut input = Vec::new();
    let mut typed_keys = 0;
    let mut events = 0usize;
    while fed < total {
        input.clear();
        chunk(&mut r, &mut input);
        let before = sim.out.len();
        let old = sim.settings.private_bytes().map(b64);
        sim.feed(&input);
        fed += input.len();
        events += sim.out.len() - before;
        let new = sim.settings.private_bytes().map(b64);
        let seg = &sim.out[before..];
        for k in old.iter().chain(new.iter()) {
            assert!(!seg.contains(k.as_str()), "private key text in the output");
        }
        // keep the buffer small, but keep the key text of the stored settings out of every report
        if sim.out.len() > 1 << 16 {
            sim.out.clear();
        }
        sim.actions.clear();
        if r.below(40) == 0 {
            // a key typed after setkey: never echoed, whether it is good or garbage
            sim.feed(b"\n\n");
            sim.feed(b"setkey\n");
            assert_eq!(
                sim.console.prompt(),
                "",
                "setkey from a clean line enters key mode"
            );
            let mut text = Vec::new();
            let good = r.below(2) == 0;
            let key = rand_key(&mut r);
            if good {
                text.extend_from_slice(b64(&key).as_bytes());
            } else {
                for _ in 0..r.below(200) {
                    let c = r.next() as u8;
                    if c != b'\r' && c != b'\n' {
                        text.push(c);
                    }
                }
            }
            sim.out.clear();
            sim.feed(&text);
            assert_eq!(sim.out, "", "key text was echoed");
            sim.feed(b"\n");
            if good {
                assert_eq!(
                    sim.out,
                    format!("\nok\npubkey={}\nltegw> ", b64(&fake_pub(&key)))
                );
                assert_eq!(sim.settings.private_bytes(), Some(&key));
                typed_keys += 1;
            } else {
                assert_eq!(
                    sim.out,
                    "\nerror: not a 32-byte base64 key, or flash write failed\nltegw> "
                );
            }
            assert!(!sim.out.contains(&b64(&key)));
            sim.out.clear();
        }
        assert!(format!("{:?}", sim.settings).len() < 100);
    }
    assert!(typed_keys > 100 || cfg!(debug_assertions));
    assert!(events > 0);
}

fn digits_only(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}

fn oracle_ip(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut ip = 0u32;
    for p in parts {
        if !digits_only(p) || p.len() > 3 {
            return None;
        }
        let v: u32 = p.parse().ok()?;
        if v > 255 {
            return None;
        }
        ip = ip << 8 | v;
    }
    Some(ip)
}

// strtoul/strtoull with base 10 on a `bits`-wide unsigned long, using wide arithmetic.
fn oracle_int(s: &str, bits: u32) -> Option<u64> {
    let t = s.trim_start_matches([' ', '\t', '\n', '\u{b}', '\u{c}', '\r']);
    let (neg, t) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    if !digits_only(t) {
        return None;
    }
    let max: u128 = (1u128 << bits) - 1;
    let mut mag: u128 = 0;
    for c in t.bytes() {
        mag = (mag * 10 + u128::from(c - b'0')).min(max + 1);
    }
    let v = if mag > max {
        max
    } else if neg {
        (max + 1 - mag) & max
    } else {
        mag
    };
    Some(v as u64)
}

fn rand_value(r: &mut Rng) -> String {
    const ALPHA: &[&str] = &[
        "0",
        "1",
        "2",
        "5",
        "9",
        "255",
        "256",
        "99",
        ".",
        ".",
        ".",
        "-",
        "+",
        " ",
        "\t",
        "\n",
        "x",
        "e",
        "A",
        "=",
        "/",
        "_",
        "\0",
        "é",
        "٣",
        "６",
        "4294967295",
        "65535",
        "65536",
        "18446744073709551615",
        "00",
    ];
    match r.below(6) {
        0 => String::new(),
        1 => b64(&rand_key(r)),
        2 => {
            // near-valid dotted quad
            let q: Vec<String> = (0..4).map(|_| format!("{}", r.below(300))).collect();
            let mut s = q.join(".");
            if r.below(4) == 0 {
                s.push_str(ALPHA[r.below(ALPHA.len() as u64) as usize]);
            }
            s
        }
        3 => format!(
            "{}{}",
            ["", "-", "+", " ", "  -"][r.below(5) as usize],
            r.next() >> r.below(64)
        ),
        _ => (0..r.below(12))
            .map(|_| ALPHA[r.below(ALPHA.len() as u64) as usize])
            .collect(),
    }
}

#[test]
fn set_accepts_exactly_what_the_oracles_accept() {
    const KEYS: &[&str] = &[
        "eth_ip",
        "eth_mask",
        "eth_gw",
        "eth_vlan",
        "wg_addr",
        "wg_peer",
        "wg_ep_ip",
        "wg_ep_port",
        "wg_port",
        "wg_keepalive",
        "tun_mtu",
        "metrics_ip",
        "admin_ip",
        "ntp_ip",
        "probe_ip",
        "probe_s",
        "time_floor",
        "wg_peer_pub",
    ];
    let mut r = Rng(0x0123_4567_89ab_cdef);
    let secret = rand_key(&mut r);
    let mut store = MemStore::default();
    let mut s = Settings::default();
    assert!(s.set_private(&secret, &mut store));
    let secret_text = b64(&secret);
    let (mut ok, mut bad) = (0usize, 0usize);
    for i in 0..scale(3_000_000) {
        let idx = r.below(KEYS.len() as u64 + 4) as usize;
        let key = match KEYS.get(idx) {
            Some(k) => *k,
            None => ["wg_priv", "", "ETH_IP", "eth_ip "][idx % 4],
        };
        let val = rand_value(&mut r);
        let before: Vec<String> = s.lines().map(|l| l.as_str().to_string()).collect();
        let res = s.set(key, &val);
        let want_ok = match KEYS.iter().position(|k| *k == key) {
            None => false,
            Some(17) => base64::decode32(&val).is_some() && decode_oracle(&val),
            Some(16) => oracle_int(&val, 64).is_some(),
            Some(3 | 7 | 8 | 9 | 10 | 15) => oracle_int(&val, 32).is_some_and(|v| v <= 65535),
            Some(_) => oracle_ip(&val).is_some(),
        };
        assert_eq!(res.is_ok(), want_ok, "{key}={val:?}");
        let after: Vec<String> = s.lines().map(|l| l.as_str().to_string()).collect();
        if !want_ok {
            assert_eq!(before, after, "{key}={val:?} changed state");
            bad += 1;
        } else {
            ok += 1;
            let line = after
                .iter()
                .find(|l| l.starts_with(&format!("{key}=")))
                .unwrap();
            let idx = KEYS.iter().position(|k| *k == key).unwrap();
            let shown = line.split_once('=').unwrap().1;
            match idx {
                17 => assert_eq!(shown, val),
                16 => assert_eq!(shown, oracle_int(&val, 64).unwrap().to_string()),
                3 | 7 | 8 | 9 | 10 | 15 => {
                    assert_eq!(shown, oracle_int(&val, 32).unwrap().to_string())
                }
                _ => assert_eq!(oracle_ip(shown), oracle_ip(&val)),
            }
        }
        assert_eq!(s.private_bytes(), Some(&secret));
        if i % 1024 == 0 {
            assert!(!after.join("\n").contains(&secret_text));
            assert!(!format!("{s:?}").contains(&secret_text));
        }
    }
    assert!(ok > 1000 && bad > 1000, "{ok} {bad}");
}

// The decoder accepts only canonical-length text of the alphabet; the oracle checks the same shape on its own.
fn decode_oracle(v: &str) -> bool {
    v.len() == 44
        && v.ends_with('=')
        && v.bytes()
            .take(43)
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
}

#[test]
fn set_with_arbitrary_text_never_panics_and_stored_values_reload() {
    let mut r = Rng(0xdead_beef_cafe_f00d);
    let mut store = MemStore::default();
    let mut s = Settings::default();
    for _ in 0..scale(200_000) {
        let key = [
            "eth_ip",
            "eth_vlan",
            "time_floor",
            "wg_peer_pub",
            "probe_s",
            "x",
        ][r.below(6) as usize];
        let n = r.below(40);
        let val: String = (0..n)
            .map(|_| char::from_u32(r.below(0x250) as u32).unwrap_or('?'))
            .collect();
        let _ = s.set_stored(key, &val, &mut store);
    }
    let l = Settings::load(&mut store);
    let a: Vec<_> = s.lines().map(|l| l.as_str().to_string()).collect();
    let b: Vec<_> = l.lines().map(|l| l.as_str().to_string()).collect();
    assert_eq!(a, b);
}

#[test]
fn metrics_and_probe_survive_arbitrary_values() {
    use ltegw_app::metrics::*;
    use ltegw_app::probe::*;
    use ltegw_core::phonetel::*;
    let mut r = Rng(42);
    let mut buf = [0u8; 6144];
    for _ in 0..scale(300_000) {
        let mut g = Snapshot::default();
        g.version = r.next() as i32;
        g.uptime_s = r.next() as i64;
        g.reset_reason = r.next() as i32;
        g.wall_s = (r.below(2) == 0).then(|| r.next() as i64);
        g.probe_ok = r.below(5) as i32 - 2;
        g.probe_rtt_us = r.next() as u32;
        g.handshake_age = r.next() as i32;
        g.usb.rx_bytes = r.next();
        g.usb.tx_bytes = r.next();
        g.nat.drop_out = r.next();
        g.tether_addr = r.next() as u32;
        if r.below(3) != 0 {
            let mut t = PhoneTel {
                present: r.next() as u32,
                v: [0; PT_NFIELDS],
            };
            for v in &mut t.v {
                *v = r.next() as i32;
            }
            g.tel = Some(t);
        }
        let cap = r.below(7000) as usize;
        let n = render(&g, &mut buf[..cap.min(6144)]);
        assert!(n <= cap);
        assert!(n == 0 || buf[n - 1] == b'\n');
        let _ = status_line(&g, &mut buf[..r.below(300) as usize % 6144]);
    }
    // arbitrary packets never panic the reply matcher
    let mut p = Probe::new(1);
    let mut b = [0u8; 64];
    p.build(&mut b, 0, 1, 2).unwrap();
    p.sent(true, 0);
    for _ in 0..scale(1_000_000) {
        let n = r.below(80) as usize;
        let pkt: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
        let _ = p.on_packet(&pkt, r.next() as u32, 1);
    }
}
