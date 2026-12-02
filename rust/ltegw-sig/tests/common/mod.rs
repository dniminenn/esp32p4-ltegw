#![allow(dead_code)]

use ltegw_sig::{BLOCK_LEN, Reason, SECTOR, Verdict, Verifier};

pub const SECTOR_LEN: usize = SECTOR as usize;
pub const DIGEST_AT: usize = 4;
pub const N_AT: usize = 36;
pub const E_AT: usize = 420;
pub const RINV_AT: usize = 424;
pub const MDASH_AT: usize = 808;
pub const SIG_AT: usize = 812;
pub const CRC_AT: usize = 1196;

/// Table-driven CRC-32 (zlib), independent of the crate's bitwise one.
pub fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, t) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *t = c;
    }
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = table[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

pub fn fix_crc(file: &mut [u8]) {
    let at = file.len() - SECTOR_LEN;
    let crc = crc32(&file[at..at + CRC_AT]);
    file[at + CRC_AT..at + CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
}

pub fn block0(file: &[u8]) -> &[u8] {
    let at = file.len() - SECTOR_LEN;
    &file[at..at + BLOCK_LEN]
}

pub fn with_block0(file: &[u8], block: &[u8]) -> Vec<u8> {
    let mut f = file.to_vec();
    let at = f.len() - SECTOR_LEN;
    f[at..at + BLOCK_LEN].copy_from_slice(block);
    f
}

pub fn verify_chunked(data: &[u8], total: u32, trusted: [u8; 32], chunk: usize) -> Verdict {
    let mut v = Verifier::new(total, trusted);
    for c in data.chunks(chunk.max(1)) {
        v.update(c);
    }
    v.finish()
}

pub fn verify(data: &[u8], trusted: [u8; 32]) -> Verdict {
    verify_chunked(data, data.len() as u32, trusted, 1460)
}

pub fn rejected(r: Reason) -> Verdict {
    Verdict::Rejected(r)
}

fn flip(file: &[u8], at: usize, bit: u8) -> Vec<u8> {
    let mut f = file.to_vec();
    f[at] ^= 1 << bit;
    f
}

type Case = (String, Vec<u8>, u32, Verdict, [u8; 32]);

/// The negative cases that apply to any validly signed file. `payload_len` is the unsigned input's length.
pub fn check_matrix(signed: &[u8], payload_len: usize, trusted: [u8; 32]) {
    use Reason::*;
    let len = signed.len();
    let image_len = len - SECTOR_LEN;
    let sig = image_len;
    let mut cases: Vec<Case> = Vec::new();
    macro_rules! add {
        ($name:expr, $data:expr, $expect:expr) => {{
            let data: Vec<u8> = $data;
            let total = data.len() as u32;
            cases.push(($name.to_string(), data, total, $expect, trusted));
        }};
    }

    add!("original", signed.to_vec(), Verdict::Accepted);
    let mut body = vec![0, 1, payload_len / 2, payload_len - 1];
    if payload_len < image_len {
        body.extend([payload_len, (payload_len + image_len) / 2, image_len - 1]);
    }
    for at in body {
        for bit in [0, 7] {
            add!(
                &format!("body byte {at} bit {bit}"),
                flip(signed, at, bit),
                rejected(DigestMismatch)
            );
        }
    }
    let fields = [
        ("magic", 0usize),
        ("version", 1),
        ("reserved", 2),
        ("digest", DIGEST_AT),
        ("digest end", DIGEST_AT + 31),
        ("modulus low", N_AT),
        ("modulus mid", N_AT + 200),
        ("modulus high", N_AT + 383),
        ("exponent", E_AT),
        ("exponent high", E_AT + 3),
        ("rinv", RINV_AT + 10),
        ("mdash", MDASH_AT),
        ("signature low", SIG_AT),
        ("signature high", SIG_AT + 383),
        ("crc", CRC_AT),
    ];
    for (name, off) in fields {
        let raw = flip(signed, sig + off, 0);
        let expect = if off == 0 {
            rejected(NoSignatureBlock)
        } else {
            rejected(BadBlock)
        };
        add!(&format!("{name} flipped"), raw.clone(), expect);
        if off == 0 || off == CRC_AT {
            continue;
        }
        let mut fixed = raw;
        fix_crc(&mut fixed);
        let expect = match off {
            1 => rejected(BadBlock),
            2 => Verdict::Accepted,
            o if o < N_AT => rejected(DigestMismatch),
            o if o < SIG_AT => rejected(UntrustedKey),
            _ => rejected(BadSignature),
        };
        add!(&format!("{name} flipped, crc fixed"), fixed, expect);
    }

    // The key with a changed field, trusted as such: only n and e are used.
    for (name, off, bit, expect) in [
        ("modulus even", N_AT, 0, rejected(BadBlock)),
        ("modulus short", N_AT + 383, 7, rejected(BadBlock)),
        ("modulus other", N_AT + 100, 3, rejected(BadSignature)),
        ("exponent 65536", E_AT, 0, rejected(BadBlock)),
        ("exponent 65539", E_AT, 1, rejected(BadBlock)),
        ("rinv", RINV_AT + 5, 2, Verdict::Accepted),
        ("mdash", MDASH_AT + 1, 4, Verdict::Accepted),
    ] {
        let mut f = flip(signed, sig + off, bit);
        fix_crc(&mut f);
        let own = ltegw_sig::key_digest(block0(&f)).expect("valid block");
        assert_ne!(own, trusted);
        cases.push((
            format!("{name}, own digest trusted"),
            f.clone(),
            len as u32,
            expect,
            own,
        ));
        add!(
            &format!("{name}, original digest trusted"),
            f,
            rejected(UntrustedKey)
        );
    }
    let mut e3 = signed.to_vec();
    e3[sig + E_AT..sig + E_AT + 4].copy_from_slice(&3u32.to_le_bytes());
    fix_crc(&mut e3);
    let own = ltegw_sig::key_digest(block0(&e3)).unwrap();
    cases.push((
        "exponent 3, own digest trusted".into(),
        e3,
        len as u32,
        rejected(BadBlock),
        own,
    ));

    // Bytes no check covers in ESP-IDF either.
    let mut pad = signed.to_vec();
    pad[sig + 1200..sig + BLOCK_LEN].fill(0xA5);
    add!("block padding changed", pad, Verdict::Accepted);
    let mut tail = signed.to_vec();
    tail[sig + BLOCK_LEN..].fill(0x00);
    add!("blocks 1 and 2 zeroed", tail, Verdict::Accepted);

    // Block 0 unusable, a trusted valid block 1: ESP-IDF only reads block 0 when not in secure boot.
    let mut moved = signed.to_vec();
    moved.copy_within(sig..sig + BLOCK_LEN, sig + BLOCK_LEN);
    moved[sig..sig + BLOCK_LEN].fill(0xFF);
    add!(
        "trusted block moved to block 1",
        moved,
        rejected(NoSignatureBlock)
    );

    // Lengths.
    add!(
        "truncated by 1",
        signed[..len - 1].to_vec(),
        rejected(BadLength)
    );
    let short = signed[..len - SECTOR_LEN].to_vec();
    let expect = if short.len() < 2 * SECTOR_LEN {
        rejected(TooShort)
    } else if short[short.len() - SECTOR_LEN] == 0xE7 {
        rejected(BadBlock)
    } else {
        rejected(NoSignatureBlock)
    };
    add!("truncated by a sector", short, expect);
    let mut longer = signed.to_vec();
    longer.push(0xFF);
    add!("extended by 1", longer, rejected(BadLength));
    let mut longer = signed.to_vec();
    longer.extend(std::iter::repeat_n(0xFF, SECTOR_LEN));
    add!(
        "extended by an 0xFF sector",
        longer,
        rejected(NoSignatureBlock)
    );
    let mut twice = signed.to_vec();
    twice.extend_from_slice(&signed[sig..]);
    add!("signature sector twice", twice, rejected(DigestMismatch));
    add!(
        "signature sector alone",
        signed[sig..].to_vec(),
        rejected(TooShort)
    );
    let mut ff = signed.to_vec();
    ff[sig..].fill(0xFF);
    add!("0xFF signature sector", ff, rejected(NoSignatureBlock));
    add!(
        "unsigned image region only",
        signed[..image_len].to_vec(),
        {
            if signed[image_len - SECTOR_LEN] == 0xE7 {
                rejected(BadBlock)
            } else {
                rejected(NoSignatureBlock)
            }
        }
    );
    add!("empty", Vec::new(), rejected(TooShort));

    let mut failures = Vec::new();
    let mut count = cases.len();
    for (name, data, total, expect, trusted) in &cases {
        let got = verify_chunked(data, *total, *trusted, 1460);
        if got != *expect {
            failures.push(format!("{name}: got {got:?}, expected {expect:?}"));
        }
    }

    // Content-Length disagreeing with the bytes that arrive.
    let t = len as u32;
    for (name, data, total, expect) in [
        (
            "total not a sector multiple",
            signed,
            t + 1,
            rejected(BadLength),
        ),
        (
            "total one sector more",
            signed,
            t + SECTOR,
            rejected(BadLength),
        ),
        (
            "total one sector less",
            signed,
            t - SECTOR,
            rejected(BadLength),
        ),
        (
            "stream cut short",
            &signed[..len - 1],
            t,
            rejected(BadLength),
        ),
        (
            "stream cut a sector short",
            &signed[..len - SECTOR_LEN],
            t,
            rejected(BadLength),
        ),
        ("total zero", signed, 0, rejected(TooShort)),
        ("total one sector", signed, SECTOR, rejected(TooShort)),
        ("total 2^32-1", signed, u32::MAX, rejected(BadLength)),
        (
            "total largest sector multiple",
            signed,
            u32::MAX - (SECTOR - 1),
            rejected(BadLength),
        ),
    ] {
        count += 1;
        let got = verify_chunked(data, total, trusted, 1460);
        if got != expect {
            failures.push(format!("{name}: got {got:?}, expected {expect:?}"));
        }
    }
    count += 3;
    let mut over = Verifier::new(t, trusted);
    over.update(signed);
    over.update(&[0xFF]);
    if over.finish() != rejected(BadLength) {
        failures.push("bytes past total: not BadLength".into());
    }
    let mut zero = trusted;
    zero[31] ^= 1;
    if verify(signed, zero) != rejected(UntrustedKey) {
        failures.push("last digest byte different: not UntrustedKey".into());
    }
    let mut zero = trusted;
    zero[0] ^= 0x80;
    if verify(signed, zero) != rejected(UntrustedKey) {
        failures.push("first digest byte different: not UntrustedKey".into());
    }

    assert!(
        failures.is_empty(),
        "{} of {count} cases failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    eprintln!("{count} matrix cases passed");
}
