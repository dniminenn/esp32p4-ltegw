use ltegw_core::usbdesc::{find_adb, find_ncm, find_rndis};

fn iface(num: u8, alt: u8, eps: u8, class: [u8; 3]) -> [u8; 9] {
    [9, 4, num, alt, eps, class[0], class[1], class[2], 0]
}

fn ep(addr: u8, xfer: u8, mps: u16) -> [u8; 7] {
    [7, 5, addr, xfer, mps as u8, (mps >> 8) as u8, 0]
}

fn config(parts: &[&[u8]]) -> Vec<u8> {
    let mut d = vec![9, 2, 0, 0, 0, 1, 0, 0x80, 250];
    for p in parts {
        d.extend_from_slice(p);
    }
    let total = d.len() as u16;
    d[2..4].copy_from_slice(&total.to_le_bytes());
    d
}

#[test]
fn finds_rndis_and_adb() {
    let d = config(&[
        &iface(0, 0, 1, [0xe0, 0x01, 0x03]),
        &ep(0x81, 3, 8),
        &iface(1, 0, 2, [0x0a, 0x00, 0x00]),
        &ep(0x82, 2, 512),
        &ep(0x01, 2, 512),
        &iface(2, 0, 2, [0xff, 0x42, 0x01]),
        &ep(0x83, 2, 512),
        &ep(0x03, 2, 512),
    ]);
    let r = find_rndis(&d).expect("RNDIS function");
    assert_eq!((r.config_value, r.ctrl_if, r.data_if), (1, 0, 1));
    assert_eq!((r.ep_notify, r.ep_in, r.ep_out), (0x81, 0x82, 0x01));
    assert_eq!((r.notify_mps, r.bulk_mps), (8, 512));

    let a = find_adb(&d).expect("adb interface");
    assert_eq!((a.ifnum, a.ep_in, a.ep_out, a.mps), (2, 0x83, 0x03, 512));

    assert_eq!(find_ncm(&d), None);
    // Every truncation is refused.
    for cut in 0..d.len() {
        assert_eq!(find_rndis(&d[..cut]), None);
    }
}

#[test]
fn finds_ncm() {
    // Ethernet functional descriptor: the MAC is string 5.
    let ether = [13, 0x24, 0x0f, 5, 0, 0, 0, 0, 0xea, 0x05, 0, 0, 0];
    let d = config(&[
        &iface(0, 0, 1, [0x02, 0x0d, 0x00]),
        &ether,
        &ep(0x81, 3, 16),
        &iface(1, 0, 0, [0x0a, 0x00, 0x01]),
        &iface(1, 1, 2, [0x0a, 0x00, 0x01]),
        &ep(0x82, 2, 512),
        &ep(0x01, 2, 512),
    ]);
    let n = find_ncm(&d).expect("NCM function");
    assert_eq!(
        (n.ctrl_if, n.data_if, n.data_alt, n.mac_string),
        (0, 1, 1, 5)
    );
    assert_eq!(
        (n.ep_notify, n.ep_in, n.ep_out, n.bulk_mps),
        (0x81, 0x82, 0x01, 512)
    );
    assert_eq!(find_rndis(&d), None);
}

// A decoy first, in a class the scans skip: the host library would claim the first descriptor with the number.
#[test]
fn a_repeated_interface_and_alternate_setting_is_refused() {
    let decoy = iface(2, 0, 1, [0xff, 0x00, 0x00]);
    let decoy_ep = ep(0x81, 3, 1);
    let ether = [13, 0x24, 0x0f, 5, 0, 0, 0, 0, 0xea, 0x05, 0, 0, 0];

    // NCM: the reviewer's layout, a decoy 2/0 then the real control 2/0 and data 3 alt 0 and 1.
    let ncm = |parts: &[&[u8]]| config(parts);
    let ctrl = iface(2, 0, 1, [0x02, 0x0d, 0x00]);
    let data0 = iface(3, 0, 0, [0x0a, 0x00, 0x01]);
    let data1 = iface(3, 1, 2, [0x0a, 0x00, 0x01]);
    let real = [
        &ctrl[..],
        &ether,
        &ep(0x81, 3, 64),
        &data0,
        &data1,
        &ep(0x82, 2, 512),
        &ep(0x01, 2, 512),
    ];
    assert!(find_ncm(&ncm(&real)).is_some(), "without the decoy");
    let mut with = vec![&decoy[..], &decoy_ep[..]];
    with.extend_from_slice(&real);
    assert_eq!(find_ncm(&ncm(&with)), None);
    // The same pair after the function is as bad.
    let mut after = real.to_vec();
    after.extend_from_slice(&[&decoy[..], &decoy_ep[..]]);
    assert_eq!(find_ncm(&ncm(&after)), None);
    // Two data interfaces at alt 1, the second with other endpoints.
    let mut dup_alt = real.to_vec();
    let (e3, e4) = (ep(0x83, 2, 512), ep(0x02, 2, 512));
    dup_alt.extend_from_slice(&[&data1[..], &e3, &e4]);
    assert_eq!(find_ncm(&ncm(&dup_alt)), None);

    // RNDIS next to an adb interface hidden behind a decoy of the same number.
    let r0 = iface(0, 0, 1, [0xe0, 0x01, 0x03]);
    let rndis = [
        &r0[..],
        &ep(0x81, 3, 8),
        &iface(1, 0, 2, [0x0a, 0x00, 0x00]),
        &ep(0x82, 2, 512),
        &ep(0x01, 2, 512),
    ];
    let adb = [
        &iface(2, 0, 2, [0xff, 0x42, 0x01])[..],
        &ep(0x83, 2, 512),
        &ep(0x03, 2, 512),
    ];
    let mut ok = rndis.to_vec();
    ok.extend_from_slice(&adb);
    assert!(find_rndis(&config(&ok)).is_some() && find_adb(&config(&ok)).is_some());
    let mut bad = rndis.to_vec();
    bad.extend_from_slice(&[&decoy[..], &decoy_ep[..]]);
    bad.extend_from_slice(&adb);
    let d = config(&bad);
    assert_eq!(find_rndis(&d), None);
    assert_eq!(find_adb(&d), None);

    // Different alternate settings of one interface are normal, and so are equal alternates of different interfaces.
    let v = |n, a| iface(n, a, 0, [0xff, 0x00, 0x00]);
    let multi = config(&[&v(0, 0)[..], &v(0, 1), &v(1, 0), &v(1, 1)]);
    assert_eq!(find_adb(&multi), None);
    let v01 = v(0, 1);
    let mut adb_multi = vec![&v01[..]];
    adb_multi.extend_from_slice(&adb);
    assert!(find_adb(&config(&adb_multi)).is_some());
}
