use ltegw_core::rndis::*;

#[test]
fn control_messages_round_trip() {
    let query = build_query(7, RNDIS_OID_802_3_PERMANENT_ADDRESS);
    assert_eq!(query.as_bytes().len(), 28);
    assert_eq!(ctrl_type(query.as_bytes()), Some(RNDIS_MSG_QUERY));

    // The device's answer: a 6-byte value right after the 24-byte header.
    let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let mut answer = [0u8; 30];
    answer[0..4].copy_from_slice(&(RNDIS_MSG_QUERY | RNDIS_MSG_CMPLT).to_le_bytes());
    answer[4..8].copy_from_slice(&30u32.to_le_bytes());
    answer[8..12].copy_from_slice(&7u32.to_le_bytes());
    answer[16..20].copy_from_slice(&6u32.to_le_bytes());
    answer[20..24].copy_from_slice(&16u32.to_le_bytes());
    answer[24..30].copy_from_slice(&mac);
    assert_eq!(parse_query_cmplt(&answer, 7), Some(&mac[..]));
    assert_eq!(parse_query_cmplt(&answer, 8), None);
    assert_eq!(parse_query_cmplt(&answer[..29], 7), None);
    assert!(mac_ok(&mac) && !mac_ok(&[0; 6]) && !mac_ok(&[1, 0, 0, 0, 0, 0]));

    let filter = (RNDIS_FILTER_DIRECTED | RNDIS_FILTER_BROADCAST).to_le_bytes();
    let set = build_set(8, RNDIS_OID_GEN_CURRENT_PACKET_FILTER, &filter).expect("fits");
    assert_eq!(set.as_bytes().len(), 32);
    assert!(build_set(8, 1, &[0; RNDIS_CTRL_MAX + 1]).is_none());

    let keepalive = build_keepalive(9);
    assert_eq!(parse_keepalive(keepalive.as_bytes()), Some(9));
}

#[test]
fn data_transfer_round_trip() {
    let a = [0xaa_u8; 60];
    let b = [0xbb_u8; 100];
    let mut transfer = Vec::new();
    for frame in [&a[..], &b[..]] {
        transfer.extend_from_slice(&pkt_hdr(frame.len()));
        transfer.extend_from_slice(frame);
    }
    transfer.extend_from_slice(&[0; 3]); // devices pad with zero bytes

    let mut frames = RxFrames::new(&transfer);
    assert_eq!(frames.next(), Some(&a[..]));
    assert_eq!(frames.next(), Some(&b[..]));
    assert_eq!(frames.next(), None);
    assert!(!frames.bad);

    // A message that claims more than was received ends the walk as broken.
    let mut frames = RxFrames::new(&transfer[..150]);
    assert_eq!(frames.next(), Some(&a[..]));
    assert_eq!(frames.next(), None);
    assert!(frames.bad);
}
