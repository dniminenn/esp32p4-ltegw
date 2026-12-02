//! Reads lines `BASE E N` (BASE and N as 768 hex digits, E decimal) and prints `BASE^E mod N` in hex, or
//! `none` for an even N. Driven by tests/check_modexp.py.

use std::io::{BufRead, Write};

fn parse(s: &str) -> Option<[u8; 384]> {
    let mut out = [0u8; 384];
    if s.len() != 768 {
        return None;
    }
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::BufWriter::new(std::io::stdout());
    for line in stdin.lock().lines() {
        let line = line.expect("stdin");
        let mut f = line.split_whitespace();
        let (Some(b), Some(e), Some(n)) = (f.next(), f.next(), f.next()) else {
            panic!("bad line: {line}");
        };
        let (b, e, n) = (
            parse(b).expect("base"),
            e.parse::<u32>().expect("e"),
            parse(n).expect("n"),
        );
        match ltegw_sig::internals::pow_mod_be(&b, e, &n) {
            Some(r) => {
                let s: String = r.iter().map(|x| format!("{x:02x}")).collect();
                writeln!(out, "{s}").expect("stdout");
            }
            None => writeln!(out, "none").expect("stdout"),
        }
    }
}
