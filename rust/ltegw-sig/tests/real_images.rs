//! The image `make build` signs with the update key. Skipped when it has not been built.

mod common;

use common::*;
use ltegw_sig::{Verdict, key_digest};
use std::path::PathBuf;

/// The key the image was signed with, from `espsecure digest-sbv2-public-key` when LTEGW_SIG_TRUSTED carries it,
/// otherwise taken from the image's own signature block.
fn trusted(signed: &[u8]) -> [u8; 32] {
    match std::env::var("LTEGW_SIG_TRUSTED") {
        Ok(hex) => {
            let mut d = [0u8; 32];
            for (i, b) in d.iter_mut().enumerate() {
                *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
            }
            d
        }
        Err(_) => key_digest(block0(signed)).expect("a valid signature block"),
    }
}

fn load(rel: &str) -> Option<Vec<u8>> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    match std::fs::read(&p) {
        Ok(d) => Some(d),
        Err(e) => {
            eprintln!("SKIPPED: {} not readable ({e})", p.display());
            None
        }
    }
}

/// Where ESP-IDF's `esp_image_verify` ends the image: header, segments, checksum padded to 16, appended hash.
fn esp_image_end(d: &[u8]) -> usize {
    assert_eq!(d[0], 0xE9, "image magic");
    let mut pos = 24;
    for _ in 0..d[1] {
        let len = u32::from_le_bytes(d[pos + 4..pos + 8].try_into().unwrap()) as usize;
        pos += 8 + len;
    }
    pos = (pos + 1 + 15) & !15;
    if d[23] == 1 {
        pos += 32;
    }
    pos
}

fn check(dir: &str) {
    let (Some(signed), Some(unsigned)) = (
        load(&format!("{dir}/esp32p4-ltegw-signed.bin")),
        load(&format!("{dir}/esp32p4-ltegw.bin")),
    ) else {
        return;
    };
    let trusted = trusted(&signed);
    assert_eq!(
        key_digest(block0(&signed)),
        Some(trusted),
        "{dir}: block 0 key digest"
    );
    assert_eq!(
        &signed[..unsigned.len()],
        &unsigned[..],
        "{dir}: signed file starts with the image"
    );
    assert_eq!(verify(&signed, trusted), Verdict::Accepted, "{dir}");
    let unsigned_verdict = verify(&unsigned, trusted);
    assert!(matches!(unsigned_verdict, Verdict::Rejected(_)));
    eprintln!(
        "{dir}: unsigned image ({} bytes): {unsigned_verdict:?}",
        unsigned.len()
    );
    let end = esp_image_end(&signed);
    let padded = end.div_ceil(SECTOR_LEN) * SECTOR_LEN;
    assert_eq!(
        padded,
        signed.len() - SECTOR_LEN,
        "{dir}: ESP-IDF looks for the signature where we do"
    );
    eprintln!(
        "{dir}: image ends at {end}, padded to {padded}, file {}",
        signed.len()
    );
    check_matrix(&signed, end, trusted);
}

#[test]
fn built_image() {
    check("build");
}
