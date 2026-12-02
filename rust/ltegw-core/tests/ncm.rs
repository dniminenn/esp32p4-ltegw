use ltegw_core::ncm::*;

#[test]
fn block_round_trip() {
    // GET_NTB_PARAMETERS answer: 16-bit format, 4096-byte blocks, payload offset 0 modulo 4, alignment 4.
    let mut answer = [0u8; NCM_PARAMS_LEN];
    answer[0..2].copy_from_slice(&28u16.to_le_bytes());
    answer[2..4].copy_from_slice(&1u16.to_le_bytes());
    answer[16..20].copy_from_slice(&4096u32.to_le_bytes());
    answer[20..22].copy_from_slice(&4u16.to_le_bytes());
    answer[24..26].copy_from_slice(&4u16.to_le_bytes());
    let params = parse_params(&answer).expect("usable device");
    assert_eq!(
        (
            params.out_max,
            params.out_div,
            params.out_rem,
            params.out_align
        ),
        (4096, 4, 0, 4)
    );

    let frame = [0x5a_u8; 60];
    let mut block = [0u8; NCM_OUT_MAX];
    let n = build(&mut block, &params, 1, 512, &frame);
    assert_eq!(n, block_len(&params, 512, frame.len(), block.len()));
    assert!(n > frame.len());

    // The device sends the same format back.
    let mut frames = NcmFrames::new(&block[..n]);
    assert_eq!(frames.next(), Some(&frame[..]));
    assert_eq!(frames.next(), None);
    assert!(!frames.bad);

    assert_eq!(build(&mut block[..n - 1], &params, 1, 512, &frame), 0);
    assert!(NcmFrames::new(&block[..20]).bad);
}

#[test]
fn mac_string() {
    let mut desc = vec![26, 3];
    for c in b"02a1B2c3D4e5" {
        desc.extend_from_slice(&[*c, 0]);
    }
    assert_eq!(parse_mac(&desc), Some([0x02, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5]));
    desc[2] = b'g';
    assert_eq!(parse_mac(&desc), None);
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

// A block whose pointer table lists `entries` datagrams, each as (index, length).
fn block_of(entries: &[(u16, u16)]) -> Vec<u8> {
    let mut b = vec![0u8; 2048];
    b[0..4].copy_from_slice(&0x484d_434eu32.to_le_bytes());
    b[4] = 12;
    b[10] = 12;
    b[12..16].copy_from_slice(&0x304d_434eu32.to_le_bytes());
    put16(&mut b, 16, 8 + 4 * (entries.len() as u16 + 1));
    for (i, (idx, len)) in entries.iter().enumerate() {
        put16(&mut b, 20 + i * 4, *idx);
        put16(&mut b, 22 + i * 4, *len);
    }
    b
}

fn walk(b: &[u8]) -> (usize, bool) {
    let mut it = NcmFrames::new(b);
    let n = it.by_ref().count();
    (n, it.bad)
}

#[test]
fn overlapping_datagrams_are_a_bad_block() {
    // The same 1514-byte datagram listed 120 times, as the reviewer's probe did.
    let first = 20 + 4 * 121;
    let evil = block_of(&vec![(first as u16, 1514); 120]);
    assert_eq!(walk(&evil), (1, true));

    // Only the entries before the first violation are delivered.
    let b = block_of(&[(100, 60), (160, 60), (200, 60), (400, 60)]);
    assert_eq!(walk(&b), (2, true));
    // Back to back and in increasing order is what a phone sends.
    let b = block_of(&[(100, 60), (160, 60), (220, 60), (400, 60)]);
    assert_eq!(walk(&b), (4, false));
    // A datagram that starts before the previous one ended, or before it started.
    assert_eq!(walk(&block_of(&[(200, 60), (100, 60)])), (1, true));
    // A short entry still occupies its bytes.
    assert_eq!(walk(&block_of(&[(100, 5), (102, 60)])), (0, true));
    // A datagram over its own pointer table or the block header.
    assert_eq!(walk(&block_of(&[(20, 60)])), (0, true));
    assert_eq!(walk(&block_of(&[(8, 60)])), (0, true));
    assert_eq!(walk(&block_of(&[(100, 60)])), (1, false));
}

#[test]
fn datagrams_may_sit_around_the_pointer_table() {
    // A datagram in front of the table, one behind it.
    let mut b = block_of(&[(100, 60), (400, 60)]);
    b[12..16].fill(0);
    b[10] = 200;
    b[200..204].copy_from_slice(&0x304d_434eu32.to_le_bytes());
    put16(&mut b, 204, 16);
    put16(&mut b, 208, 20);
    put16(&mut b, 210, 60);
    put16(&mut b, 212, 300);
    put16(&mut b, 214, 60);
    assert_eq!(walk(&b), (2, false));
    // A datagram that covers part of the table.
    put16(&mut b, 212, 190);
    assert_eq!(walk(&b), (1, true));
}

#[test]
fn chained_tables_share_the_ordering() {
    let mut b = block_of(&[(100, 60)]);
    put16(&mut b, 18, 300); // next table
    b[300..304].copy_from_slice(&0x304d_434eu32.to_le_bytes());
    put16(&mut b, 304, 16);
    put16(&mut b, 308, 130); // inside the first table's datagram
    put16(&mut b, 310, 60);
    assert_eq!(walk(&b), (1, true));
    put16(&mut b, 308, 400);
    assert_eq!(walk(&b), (2, false));
}

#[test]
fn every_frame_builds_within_out_max() {
    let frame = [0x11u8; NCM_ETH_MAX];
    let mut widest = 0;
    for align in [4u16, 8, 16, 32, 64] {
        for div in [1u16, 2, 4, 8, 16, 32, 64] {
            for rem in 0..div {
                for mps in [1u16, 64, 512] {
                    let mut answer = [0u8; NCM_PARAMS_LEN];
                    put16(&mut answer, 0, 28);
                    put16(&mut answer, 2, 1);
                    answer[16..20].copy_from_slice(&(NCM_OUT_MAX as u32).to_le_bytes());
                    put16(&mut answer, 20, div);
                    put16(&mut answer, 22, rem);
                    put16(&mut answer, 24, align);
                    let p = parse_params(&answer).expect("the smallest out_max is accepted");
                    let mut buf = [0u8; NCM_OUT_MAX];
                    for len in NCM_ETH_MIN..=NCM_ETH_MAX {
                        let n = build(&mut buf, &p, 0, mps, &frame[..len]);
                        assert!(n > 0 && n <= NCM_OUT_MAX, "{align} {div} {rem} {len}");
                        widest = widest.max(n);
                    }
                }
            }
        }
    }
    // Only a one-byte packet size puts the pad byte on the widest block.
    assert_eq!(widest, NCM_OUT_MAX);
    let mut small = [0u8; NCM_OUT_MAX];
    small[16..20].copy_from_slice(&((NCM_OUT_MAX - 1) as u32).to_le_bytes());
    put16(&mut small, 0, 28);
    put16(&mut small, 2, 1);
    put16(&mut small, 20, 4);
    put16(&mut small, 24, 4);
    assert!(parse_params(&small[..NCM_PARAMS_LEN]).is_none());
}
