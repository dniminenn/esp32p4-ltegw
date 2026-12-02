use ltegw_core::phonetel::{PT_BAT_LEVEL, PT_RSRP, PT_UPTIME, parse};

#[test]
fn parses_a_datagram_and_rejects_bad_ones() {
    let t = parse(b"v=1\nup=120\nbl=87\nrsrp=-101\n").expect("well formed");
    assert!(t.has(PT_UPTIME) && t.v[PT_UPTIME] == 120);
    assert!(t.has(PT_BAT_LEVEL) && t.v[PT_BAT_LEVEL] == 87);
    assert!(t.has(PT_RSRP) && t.v[PT_RSRP] == -101);

    // A value outside its range leaves only that field out.
    let t = parse(b"v=1\nup=1\nbl=200\n").expect("well formed");
    assert!(t.has(PT_UPTIME) && !t.has(PT_BAT_LEVEL));

    assert_eq!(parse(b"v=2\nup=1\n"), None);
    assert_eq!(parse(b"v=1\nbl=50\n"), None); // no uptime
    assert_eq!(parse(b"v=1\nup=1\nup=2\n"), None);
    assert_eq!(parse(b"v=1\nup=1"), None);
}
