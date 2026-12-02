//! `verify FILE TRUSTED_DIGEST_HEX [CHUNK]`: prints the verdict for a signed image, fed in CHUNK-byte pieces.
//! `verify --key-digest FILE`: prints the key digest of the first valid block in FILE's last sector.

use ltegw_sig::{SECTOR, Verifier, running_key_digest};
use std::process::exit;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 2 && args[0] == "--key-digest" {
        let data = std::fs::read(&args[1]).unwrap_or_else(|e| {
            eprintln!("{}: {e}", args[1]);
            exit(2)
        });
        let sector = &data[data.len().saturating_sub(SECTOR as usize)..];
        match running_key_digest(sector) {
            Some(d) => println!("{}", hex(&d)),
            None => println!("none"),
        }
        return;
    }
    if args.len() < 2 || args[1].len() != 64 {
        eprintln!("usage: verify FILE TRUSTED_DIGEST_HEX [CHUNK] | verify --key-digest FILE");
        exit(2);
    }
    let data = std::fs::read(&args[0]).unwrap_or_else(|e| {
        eprintln!("{}: {e}", args[0]);
        exit(2)
    });
    let mut trusted = [0u8; 32];
    for (i, t) in trusted.iter_mut().enumerate() {
        *t = u8::from_str_radix(&args[1][2 * i..2 * i + 2], 16).unwrap_or_else(|_| {
            eprintln!("bad digest");
            exit(2)
        });
    }
    let chunk = args
        .get(2)
        .and_then(|c| c.parse().ok())
        .unwrap_or(1460usize);
    let Ok(total) = u32::try_from(data.len()) else {
        eprintln!("too large");
        exit(2)
    };
    let mut v = Verifier::new(total, trusted);
    for c in data.chunks(chunk.max(1)) {
        v.update(c);
    }
    println!("{:?}", v.finish());
}
