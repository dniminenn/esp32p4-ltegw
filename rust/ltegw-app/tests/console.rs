mod common;
use common::*;
use ltegw_app::base64;
use ltegw_app::console::*;

const HELP_C: &str = "commands: show | set <key> <value> | genkey [replace] | setkey | pubkey | status | reboot | wipe everything\n";
const PUB: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

fn run(input: &str) -> Sim {
    let mut s = Sim::new();
    s.feed(input.as_bytes());
    s
}

fn b64(k: &[u8; 32]) -> String {
    String::from_utf8(base64::encode32(k).to_vec()).unwrap()
}

#[test]
fn prompt_and_echo() {
    let s = Sim::new();
    assert_eq!(s.out, "ltegw> ");
    // an empty line only brings the prompt back
    assert_eq!(run("\r").out, "ltegw> \nltegw> ");
    assert_eq!(run("\n").out, "ltegw> \nltegw> ");
    assert_eq!(run("   \n").out, "ltegw> ".to_string() + "   \nltegw> ");
    // CR LF is two line ends
    assert_eq!(run("\r\n").out, "ltegw> \nltegw> \nltegw> ");
    // printable ASCII is echoed, everything else is dropped
    let mut s = Sim::new();
    s.feed(b"a\x01b\x1bc\xffd\te\x00f~\x7f");
    assert_eq!(s.out, "ltegw> abcdef~\x08 \x08");
}

#[test]
fn backspace_handling() {
    let mut s = Sim::new();
    s.feed(b"\x08\x7f");
    assert_eq!(s.out, "ltegw> ");
    s.feed(b"ab\x08\x7f\x08");
    assert_eq!(s.out, "ltegw> ab\x08 \x08\x08 \x08");
    // the edited line is what runs
    let s = run("shxx\x08\x08ow\n");
    assert!(s.out.contains("eth_ip=0.0.0.0\n"));
    let s = run("shot\x08w\n");
    assert!(s.out.contains("wg_peer_pub=\n"));
}

#[test]
fn line_length_limit() {
    // 127 characters fit
    let ok = format!("{}\n", "x".repeat(127));
    assert_eq!(
        run(&ok).out,
        format!("ltegw> {}\n{HELP_C}ltegw> ", "x".repeat(127))
    );
    // the 128th is dropped without echo and the line is refused
    let long = format!("{}\n", "x".repeat(128));
    assert_eq!(
        run(&long).out,
        format!("ltegw> {}\nerror: line too long\nltegw> ", "x".repeat(127))
    );
    let long = format!("show{}\n", " ".repeat(300));
    let out = run(&long).out;
    assert!(out.ends_with("\nerror: line too long\nltegw> "), "{out:?}");
    assert!(!out.contains("eth_ip"));
    // backspacing does not clear the over-long state
    let mut s = Sim::new();
    s.feed("y".repeat(130).as_bytes());
    s.feed(&[0x7f; 120]);
    s.feed(b"show\n");
    assert!(s.out.ends_with("error: line too long\nltegw> "));
    // the next line is normal again
    s.feed(b"show\n");
    assert!(s.out.contains("eth_ip=0.0.0.0\n"));
}

#[test]
fn show_prints_settings_pubkey_and_status() {
    let s = run("show\n");
    let want = "ltegw> show\n\
eth_ip=0.0.0.0\neth_mask=0.0.0.0\neth_gw=0.0.0.0\neth_vlan=0\nwg_addr=172.31.254.2\nwg_peer=172.31.254.1\n\
wg_ep_ip=0.0.0.0\nwg_ep_port=51844\nwg_port=51844\nwg_keepalive=25\ntun_mtu=1340\nmetrics_ip=0.0.0.0\n\
admin_ip=0.0.0.0\nntp_ip=0.0.0.0\nprobe_ip=1.1.1.1\nprobe_s=300\ntime_floor=0\nwg_peer_pub=\n\
pubkey=(no private key)\neth_ip\nltegw> ";
    assert_eq!(s.out, want);
    assert_eq!(
        run("show extra words\n").out,
        want.replace("show\n", "show extra words\n")
    );
}

#[test]
fn set_command() {
    let mut s = Sim::new();
    s.feed(b"set eth_ip 10.0.0.2\n");
    assert_eq!(s.out, "ltegw> set eth_ip 10.0.0.2\nok\nltegw> ");
    assert_eq!(s.settings.eth_ip, 0x0a000002);
    s.out.clear();
    s.feed(b"  set    eth_mask    255.255.255.0   trailing  \n");
    assert!(s.out.ends_with("\nok\nltegw> "));
    assert_eq!(s.settings.eth_mask, 0xffffff00);
    for bad in [
        "set eth_ip 300.1.1.1",
        "set nope 1",
        "set eth_vlan 70000",
        "set wg_peer_pub abc",
        "set wg_priv AAAA",
    ] {
        s.out.clear();
        s.feed(format!("{bad}\n").as_bytes());
        assert_eq!(
            s.out,
            format!("{bad}\nerror: unknown key or bad value\nltegw> "),
            "{bad}"
        );
    }
    // a flash failure reads the same
    s.store.fail_writes = true;
    s.out.clear();
    s.feed(b"set eth_gw 10.0.0.1\n");
    assert_eq!(
        s.out,
        "set eth_gw 10.0.0.1\nerror: unknown key or bad value\nltegw> "
    );
    // fewer than two arguments is the help text
    for line in ["set", "set eth_ip", "set   eth_ip  "] {
        let s = run(&format!("{line}\n"));
        assert_eq!(s.out, format!("ltegw> {line}\n{HELP_C}ltegw> "), "{line}");
    }
}

#[test]
fn genkey_flow() {
    let mut s = Sim::new();
    s.feed(b"genkey\n");
    let mut k = [7u8; 32];
    k[0] &= 248;
    k[31] = (k[31] & 127) | 64;
    let pubk = fake_pub(&k);
    assert_eq!(
        s.out,
        format!("ltegw> genkey\nok\npubkey={}\nltegw> ", b64(&pubk))
    );
    assert_eq!(s.settings.private_bytes(), Some(&k));
    s.out.clear();
    s.feed(b"genkey\n");
    assert_eq!(
        s.out,
        "genkey\nerror: a key exists; \"genkey replace\" overwrites it\nltegw> "
    );
    s.out.clear();
    s.feed(b"genkey nope\n");
    assert_eq!(
        s.out,
        "genkey nope\nerror: a key exists; \"genkey replace\" overwrites it\nltegw> "
    );
    s.out.clear();
    s.random = [0xff; 32];
    s.feed(b"genkey replace\n");
    assert!(s.out.starts_with("genkey replace\nok\npubkey="));
    assert_eq!(s.settings.private_bytes().unwrap()[0], 248);
    s.out.clear();
    s.feed(b"genkey replace extra\n");
    assert!(s.out.contains("\nok\n"));
    // without a key any argument generates
    let mut s = Sim::new();
    s.feed(b"genkey whatever\n");
    assert!(s.out.contains("\nok\npubkey="));
    // flash failure
    let mut s = Sim::new();
    s.store.fail_writes = true;
    s.feed(b"genkey\n");
    assert_eq!(s.out, "ltegw> genkey\nerror: flash write failed\nltegw> ");
    assert!(!s.settings.has_private());
}

#[test]
fn setkey_flow_never_shows_the_key() {
    let key: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
    let text = b64(&key);
    let mut s = Sim::new();
    s.feed(b"setkey\n");
    assert_eq!(s.out, "ltegw> setkey\nprivate key (not shown): ");
    s.out.clear();
    s.feed(text.as_bytes());
    assert_eq!(s.out, "");
    s.feed(b"\n");
    assert_eq!(
        s.out,
        format!("\nok\npubkey={}\nltegw> ", b64(&fake_pub(&key)))
    );
    assert_eq!(s.settings.private_bytes(), Some(&key));
    assert!(!s.out.contains(&text));
    assert_eq!(
        s.store.map[&("ltegw".to_string(), "wg_priv".to_string())],
        V::B(key.to_vec())
    );
    // the next line is a normal one, with echo
    s.out.clear();
    s.feed(b"pubkey\n");
    assert_eq!(
        s.out,
        format!("pubkey\npubkey={}\nltegw> ", b64(&fake_pub(&key)))
    );
    // with a key already set, setkey replaces it with no question
    let key2 = [0x55u8; 32];
    s.out.clear();
    s.feed(format!("setkey\r{}\r", b64(&key2)).as_bytes());
    assert_eq!(s.settings.private_bytes(), Some(&key2));
    assert!(!s.out.contains(&b64(&key2)));
}

#[test]
fn setkey_errors() {
    let err = "\nerror: not a 32-byte base64 key, or flash write failed\nltegw> ";
    let bad: Vec<String> = vec![
        String::new(),
        "short".into(),
        PUB.replace('=', ""),
        format!("{PUB}A"),
        format!(" {PUB}"),
        format!("{PUB} "),
        "A".repeat(200),
        "A".repeat(127),
        "A".repeat(128),
        "AAAA".repeat(11),
        "AAAAAAAA".repeat(6) + "AAA=",
    ];
    for b in bad {
        let mut s = Sim::new();
        s.feed(b"setkey\n");
        s.out.clear();
        s.feed(format!("{b}\n").as_bytes());
        assert_eq!(s.out, err, "{b:?}");
        assert!(!s.settings.has_private());
        assert_eq!(s.console.prompt(), PROMPT);
    }
    // flash failure
    let mut s = Sim::new();
    s.store.fail_writes = true;
    s.feed(b"setkey\n");
    s.out.clear();
    s.feed(format!("{PUB}\n").as_bytes());
    assert_eq!(s.out, err);
    assert!(!s.settings.has_private());
}

#[test]
fn setkey_ignores_editing_keys_silently() {
    let mut s = Sim::new();
    s.feed(b"setkey\n");
    s.out.clear();
    s.feed(b"ZZZ\x7f\x08\x7f\x01");
    assert_eq!(s.out, "");
    s.feed(format!("{PUB}\n").as_bytes());
    assert!(s.settings.has_private());
    assert_eq!(s.settings.private_bytes().unwrap()[1], 1);
    // typing "setkey" only prompts while in key mode
    let mut s = Sim::new();
    s.feed(b"setkey\n");
    assert_eq!(s.console.prompt(), "");
}

#[test]
fn pubkey_command() {
    assert_eq!(
        run("pubkey\n").out,
        "ltegw> pubkey\npubkey=(no private key)\nltegw> "
    );
    let mut s = Sim::new();
    s.settings.set_private(&[1; 32], &mut s.store);
    s.feed(b"pubkey junk\n");
    assert_eq!(
        s.out,
        format!("ltegw> pubkey junk\npubkey={}\nltegw> ", b64(&[0xfe; 32]))
    );
}

#[test]
fn status_command() {
    assert_eq!(
        run("status\n").out,
        "ltegw> status\nnot running: eth_ip\nltegw> "
    );
    let mut s = Sim::new();
    s.running = true;
    s.feed(b"status\n");
    assert_eq!(s.out, "ltegw> status\nltegw> ");
    assert_eq!(s.actions, ["status"]);
    // complete settings, gateway not started
    let mut s = Sim::new();
    for l in [
        "set eth_ip 10.0.0.2",
        "set eth_mask 255.255.255.0",
        "set wg_ep_ip 1.2.3.4",
        &format!("set wg_peer_pub {PUB}"),
        "genkey",
        "set time_floor 1765000000",
    ] {
        s.feed(format!("{l}\n").as_bytes());
    }
    s.out.clear();
    s.feed(b"status\n");
    assert_eq!(s.out, "status\nnot running: restart needed\nltegw> ");
    s.out.clear();
    s.feed(b"show\n");
    assert!(s.out.ends_with("complete\nltegw> "));
}

#[test]
fn reboot_and_wipe() {
    let s = run("reboot\n");
    assert_eq!(s.out, "ltegw> reboot\nltegw> ");
    assert_eq!(s.actions, ["reboot"]);
    assert_eq!(run("reboot now please\n").actions, ["reboot"]);
    let s = run("wipe everything\n");
    assert_eq!(s.out, "ltegw> wipe everything\nok, restarting\nltegw> ");
    assert_eq!(s.actions, ["wipe"]);
    assert_eq!(run("wipe everything else\n").actions, ["wipe"]);
    for l in [
        "wipe",
        "wipe all",
        "wipe Everything",
        "wipe  everythin",
        "wipeeverything",
        "everything wipe",
    ] {
        let s = run(&format!("{l}\n"));
        assert!(s.actions.is_empty(), "{l}");
        assert_eq!(s.out, format!("ltegw> {l}\n{HELP_C}ltegw> "), "{l}");
    }
}

#[test]
fn unknown_commands_get_the_help() {
    for l in [
        "help",
        "?",
        "SHOW",
        "Show",
        "shows",
        "sho",
        "sett eth_ip 1.2.3.4",
        "genkeys",
        "usb",
        "x",
        "pubkey2",
    ] {
        let s = run(&format!("{l}\n"));
        assert_eq!(s.out, format!("ltegw> {l}\n{HELP_C}ltegw> "), "{l}");
    }
    assert_eq!(HELP, HELP_C);
}

#[test]
fn event_debug_hides_the_key() {
    let mut c = Console::new();
    for b in b"setkey\n" {
        let _ = c.feed(*b);
    }
    for b in PUB.bytes() {
        let _ = c.feed(b);
    }
    let f = c.feed(b'\n');
    let d = format!("{:?}", f);
    assert!(!d.contains("PrivKey([") && d.contains("PrivKey(..)"), "{d}");
}
