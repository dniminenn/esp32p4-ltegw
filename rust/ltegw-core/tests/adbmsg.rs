use ltegw_core::adbmsg::*;

#[test]
fn header_round_trip() {
    let banner = b"host::\0";
    let hdr = build(ADB_CNXN, ADB_VERSION, ADB_MAX_DATA, banner);
    let parsed = parse(&hdr).expect("our own header");
    assert_eq!(parsed.cmd, ADB_CNXN);
    assert_eq!((parsed.arg0, parsed.arg1), (ADB_VERSION, ADB_MAX_DATA));
    assert_eq!(parsed.len as usize, banner.len());

    // A phone never opens a stream towards the host.
    assert_eq!(parse(&build(ADB_OPEN, 1, 0, b"shell:id\0")), None);

    let mut bad = hdr;
    bad[20] ^= 1; // magic
    assert_eq!(parse(&bad), None);
    assert_eq!(parse(&hdr[..23]), None);
    let too_long = build(ADB_WRTE, 1, 2, &[0; ADB_MAX_DATA as usize + 1]);
    assert_eq!(parse(&too_long), None);
}
