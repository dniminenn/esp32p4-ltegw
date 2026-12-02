//! RFC 8439 test vectors, each also checked against RustCrypto's `chacha20` / `poly1305`.
#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

extern crate std;

use std::string::ToString;
use std::vec;
use std::vec::Vec;

use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use poly1305::universal_hash::KeyInit;

use crate::chacha::block;
use crate::poly1305::{Poly1305, words};

fn hex(s: &str) -> Vec<u8> {
    let d: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| (c as char).to_digit(16).unwrap() as u8)
        .collect();
    assert!(d.len().is_multiple_of(2), "odd hex");
    d.chunks(2).map(|p| p[0] << 4 | p[1]).collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    hex(s).try_into().expect("length")
}

fn kw(key: &[u8; 32]) -> [u32; 8] {
    core::array::from_fn(|i| u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap()))
}

fn nw(n: &[u8; 12]) -> [u32; 3] {
    core::array::from_fn(|i| u32::from_le_bytes(n[4 * i..4 * i + 4].try_into().unwrap()))
}

fn block_bytes(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> Vec<u8> {
    let mut b = [0u32; 16];
    block(&mut b, &kw(key), counter, &nw(nonce));
    b.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// ChaCha20 encryption with this crate's block function, from `counter`.
fn chacha_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    data.chunks(64)
        .zip(counter..)
        .flat_map(|(c, n)| {
            let ks = block_bytes(key, n, nonce);
            c.iter().zip(ks).map(|(a, b)| a ^ b).collect::<Vec<_>>()
        })
        .collect()
}

fn chacha_ref(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut c = chacha20::ChaCha20::new(key.into(), nonce.into());
    c.seek(u64::from(counter) * 64);
    let mut d = data.to_vec();
    c.apply_keystream(&mut d);
    d
}

/// Poly1305 over an arbitrary message with this crate's block function (RFC 8439 section 2.5).
fn poly_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let r = words(key[..16].try_into().unwrap());
    let s = words(key[16..].try_into().unwrap());
    let mut p = Poly1305::new(r);
    for c in msg.chunks(16) {
        let mut b = [0u8; 16];
        b[..c.len()].copy_from_slice(c);
        if c.len() == 16 {
            p.block(words(&b), 1);
        } else {
            b[c.len()] = 1;
            p.block(words(&b), 0);
        }
    }
    let t = p.finish(s);
    let mut out = [0u8; 16];
    for (o, w) in out.chunks_mut(4).zip(t) {
        o.copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn poly_ref(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    poly1305::Poly1305::new(key.into())
        .compute_unpadded(msg)
        .into()
}

const KEY_SEQ: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const KEY_80: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
const KEY_1C: &str = "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0";
const KEY_ONE: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const NONCE_2: &str = "000000000000000000000002";

const SUNSCREEN: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

const IETF: &[u8] = b"Any submission to the IETF intended by the Contributor for publication as all or part of an IETF Internet-Draft or RFC and any statement made within the context of an IETF activity is considered an \"IETF Contribution\". Such statements include oral statements in IETF sessions, as well as written and electronic communications made at any time or place, which are addressed to";

const JABBERWOCKY: &[u8] = b"'Twas brillig, and the slithy toves\nDid gyre and gimble in the wabe:\nAll mimsy were the borogoves,\nAnd the mome raths outgrabe.";

fn check_block(key: &str, counter: u32, nonce: &str, expect: &str) {
    let key = arr::<32>(key);
    let nonce = arr::<12>(nonce);
    let expect = hex(expect);
    assert_eq!(block_bytes(&key, counter, &nonce), expect);
    assert_eq!(chacha_ref(&key, counter, &nonce, &[0; 64]), expect);
}

fn check_encrypt(key: &str, counter: u32, nonce: &str, plain: &[u8], expect: &str) {
    let key = arr::<32>(key);
    let nonce = arr::<12>(nonce);
    let expect = hex(expect);
    assert_eq!(expect.len(), plain.len());
    assert_eq!(chacha_xor(&key, counter, &nonce, plain), expect);
    assert_eq!(chacha_ref(&key, counter, &nonce, plain), expect);
}

fn check_mac(key: &str, msg: &[u8], expect: &str) {
    let key = arr::<32>(key);
    let expect = arr::<16>(expect);
    assert_eq!(poly_mac(&key, msg), expect);
    assert_eq!(poly_ref(&key, msg), expect);
}

fn check_keygen(key: &str, nonce: &str, expect: &str) {
    let key = arr::<32>(key);
    let nonce = arr::<12>(nonce);
    let expect = hex(expect);
    assert_eq!(block_bytes(&key, 0, &nonce)[..32], expect[..]);
    assert_eq!(chacha_ref(&key, 0, &nonce, &[0; 32]), expect);
}

fn check_aead(key: &str, nonce: &str, aad: &str, plain: &[u8], ct: &str, tag: &str) {
    let key = arr::<32>(key);
    let nonce = arr::<12>(nonce);
    let aad = hex(aad);
    let mut sealed = hex(ct);
    sealed.extend(hex(tag));
    let mut out = std::vec![0u8; plain.len() + 16];
    assert_eq!(
        crate::seal(&key, &nonce, &aad, plain, &mut out),
        Some(plain.len() + 16)
    );
    assert_eq!(out, sealed);
    let mut back = std::vec![0u8; plain.len()];
    assert_eq!(
        crate::open(&key, &nonce, &aad, &sealed, &mut back),
        Some(plain.len())
    );
    assert_eq!(back, plain);

    use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit};
    let mut buf = plain.to_vec();
    let t = ChaCha20Poly1305::new(&key.into())
        .encrypt_inout_detached(&nonce.into(), &aad, buf.as_mut_slice().into())
        .unwrap();
    buf.extend_from_slice(&t);
    assert_eq!(buf, sealed);
}

#[test]
fn rfc_2_3_2_block() {
    check_block(
        KEY_SEQ,
        1,
        "000000090000004a00000000",
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e
         d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
    );
}

#[test]
fn rfc_2_4_2_encrypt() {
    check_encrypt(
        KEY_SEQ,
        1,
        "000000000000004a00000000",
        SUNSCREEN,
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b
         f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8
         07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736
         5af90bbf74a35be6b40b8eedf2785e42874d",
    );
}

#[test]
fn rfc_2_5_2_poly1305() {
    check_mac(
        "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
        b"Cryptographic Forum Research Group",
        "a8061dc1305136c6c22b8baf0c0127a9",
    );
}

#[test]
fn rfc_2_6_2_keygen() {
    check_keygen(
        KEY_80,
        "000000000001020304050607",
        "8ad5a08b905f81cc815040274ab29471a833b637e3fd0da508dbb8e2fdd1a646",
    );
}

#[test]
fn rfc_2_8_2_aead() {
    check_aead(
        KEY_80,
        "070000004041424344454647",
        "50515253c0c1c2c3c4c5c6c7",
        SUNSCREEN,
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc
         3ff4def08e4b7a9de576d26586cec64b6116",
        "1ae10b594f09e26a7e902ecbd0600691",
    );
}

const ZERO32: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const ZERO12: &str = "000000000000000000000000";

#[test]
fn rfc_a_1_block() {
    check_block(
        ZERO32,
        0,
        ZERO12,
        "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7
         da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586",
    );
    check_block(
        ZERO32,
        1,
        ZERO12,
        "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed
         29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f",
    );
    check_block(
        KEY_ONE,
        1,
        ZERO12,
        "3aeb5224ecf849929b9d828db1ced4dd832025e8018b8160b82284f3c949aa5a
         8eca00bbb4a73bdad192b5c42f73f2fd4e273644c8b36125a64addeb006c13a0",
    );
    check_block(
        "00ff000000000000000000000000000000000000000000000000000000000000",
        2,
        ZERO12,
        "72d54dfbf12ec44b362692df94137f328fea8da73990265ec1bbbea1ae9af0ca
         13b25aa26cb4a648cb9b9d1be65b2c0924a66c54d545ec1b7374f4872e99f096",
    );
    check_block(
        ZERO32,
        0,
        NONCE_2,
        "c2c64d378cd536374ae204b9ef933fcd1a8b2288b3dfa49672ab765b54ee27c7
         8a970e0e955c14f3a88e741b97c286f75f8fc299e8148362fa198a39531bed6d",
    );
}

#[test]
fn rfc_a_2_encrypt() {
    check_encrypt(
        ZERO32,
        0,
        ZERO12,
        &[0; 64],
        "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7
         da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586",
    );
    check_encrypt(
        KEY_ONE,
        1,
        NONCE_2,
        IETF,
        "a3fbf07df3fa2fde4f376ca23e82737041605d9f4f4f57bd8cff2c1d4b7955ec
         2a97948bd3722915c8f3d337f7d370050e9e96d647b7c39f56e031ca5eb6250d
         4042e02785ececfa4b4bb5e8ead0440e20b6e8db09d881a7c6132f420e527950
         42bdfa7773d8a9051447b3291ce1411c680465552aa6c405b7764d5e87bea85a
         d00f8449ed8f72d0d662ab052691ca66424bc86d2df80ea41f43abf937d3259d
         c4b2d0dfb48a6c9139ddd7f76966e928e635553ba76c5c879d7b35d49eb2e62b
         0871cdac638939e25e8a1e0ef9d5280fa8ca328b351c3c765989cbcf3daa8b6c
         cc3aaf9f3979c92b3720fc88dc95ed84a1be059c6499b9fda236e7e818b04b0b
         c39c1e876b193bfe5569753f88128cc08aaa9b63d1a16f80ef2554d7189c411f
         5869ca52c5b83fa36ff216b9c1d30062bebcfd2dc5bce0911934fda79a86f6e6
         98ced759c3ff9b6477338f3da4f9cd8514ea9982ccafb341b2384dd902f3d1ab
         7ac61dd29c6f21ba5b862f3730e37cfdc4fd806c22f221",
    );
    check_encrypt(
        KEY_1C,
        42,
        NONCE_2,
        JABBERWOCKY,
        "62e6347f95ed87a45ffae7426f27a1df5fb69110044c0d73118effa95b01e5cf
         166d3df2d721caf9b21e5fb14c616871fd84c54f9d65b283196c7fe4f60553eb
         f39c6402c42234e32a356b3e764312a61a5532055716ead6962568f87d3f3f77
         04c6a8d1bcd1bf4d50d6154b6da731b187b58dfd728afa36757a797ac188d1",
    );
}

#[test]
fn rfc_a_3_poly1305() {
    let r_36 = "36e5f6b5c5e06070f0efca96227a863e";
    check_mac(ZERO32, &[0; 64], "00000000000000000000000000000000");
    check_mac(&std::format!("{}{r_36}", "00".repeat(16)), IETF, r_36);
    check_mac(
        &std::format!("{r_36}{}", "00".repeat(16)),
        IETF,
        "f3477e7cd95417af89a6b8794c310cf0",
    );
    check_mac(KEY_1C, JABBERWOCKY, "4541669a7eaaee61e708dc7cbcc5eb62");
    let r2 = std::format!("02{}", "00".repeat(15));
    let r1 = std::format!("01{}", "00".repeat(15));
    let s0 = "00".repeat(16);
    check_mac(
        &std::format!("{r2}{s0}"),
        &[0xff; 16],
        "03000000000000000000000000000000",
    );
    check_mac(
        &std::format!("{r2}{}", "ff".repeat(16)),
        &hex(&std::format!("02{}", "00".repeat(15))),
        "03000000000000000000000000000000",
    );
    check_mac(
        &std::format!("{r1}{s0}"),
        &hex(&std::format!(
            "{}f0{}11{}",
            "ff".repeat(16),
            "ff".repeat(15),
            "00".repeat(15)
        )),
        "05000000000000000000000000000000",
    );
    check_mac(
        &std::format!("{r1}{s0}"),
        &hex(&std::format!(
            "{}fb{}{}",
            "ff".repeat(16),
            "fe".repeat(15),
            "01".repeat(16)
        )),
        "00000000000000000000000000000000",
    );
    check_mac(
        &std::format!("{r2}{s0}"),
        &hex(&std::format!("fd{}", "ff".repeat(15))),
        "faffffffffffffffffffffffffffffff",
    );
    let r10 = std::format!("0100000000000000040000000000000000{}", "00".repeat(15));
    let m10 = "e33594d7505e43b900000000000000003394d7505e4379cd0100000000000000
               0000000000000000000000000000000001000000000000000000000000000000";
    check_mac(&r10, &hex(m10), "14000000000000005500000000000000");
    check_mac(&r10, &hex(m10)[..48], "13000000000000000000000000000000");
}

#[test]
fn rfc_a_4_keygen() {
    check_keygen(
        ZERO32,
        ZERO12,
        "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7",
    );
    check_keygen(
        KEY_ONE,
        NONCE_2,
        "ecfa254f845f647473d3cb140da9e87606cb33066c447b87bc2666dde3fbb739",
    );
    check_keygen(
        KEY_1C,
        NONCE_2,
        "965e3bc6f9ec7ed9560808f4d229f94b137ff275ca9b3fcbdd59deaad23310ae",
    );
}

#[test]
fn rfc_a_5_aead() {
    let plain = "Internet-Drafts are draft documents valid for a maximum of six months and may be updated, replaced, or obsoleted by other documents at any time. It is inappropriate to use Internet-Drafts as reference material or to cite them other than as /\u{201c}work in progress./\u{201d}";
    check_aead(
        KEY_1C,
        "000000000102030405060708",
        "f33388860000000000004e91",
        plain.as_bytes(),
        "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2
         4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf
         332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855
         9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4
         b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e
         af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a
         0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10
         49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29
         a6ad5cb4022b02709b",
        "eead9d67890cbb22392336fea1851f38",
    );
}

/// Section 2.8.2 through the public API with a tampered tag, ciphertext and aad: open must fail
/// and leave no plaintext.
#[test]
fn rfc_2_8_2_rejects() {
    let key = arr::<32>(KEY_80);
    let nonce = arr::<12>("070000004041424344454647");
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let mut sealed = std::vec![0u8; SUNSCREEN.len() + 16];
    crate::seal(&key, &nonce, &aad, SUNSCREEN, &mut sealed).unwrap();
    for i in [0, 57, SUNSCREEN.len(), sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[i] ^= 1;
        let mut out = std::vec![0xaau8; SUNSCREEN.len()];
        assert_eq!(crate::open(&key, &nonce, &aad, &bad, &mut out), None);
        assert!(out.iter().all(|&b| b == 0));
    }
    let mut out = std::vec![0u8; SUNSCREEN.len()];
    assert_eq!(
        crate::open(&key, &nonce, &aad[1..], &sealed, &mut out),
        None
    );
}

/// Poly1305 against the reference with r and s at the clamping extremes and message blocks chosen
/// to push the accumulator to and past 2^130 - 5 before the final reduction.
#[test]
fn poly1305_edge_cases() {
    let max_r = "ffffff0ffcffff0ffcffff0ffcffff0f";
    let rs = [
        "01000000000000000000000000000000".to_string(),
        "02000000000000000000000000000000".to_string(),
        "05000000000000000000000000000000".to_string(),
        "00000000000000000000000000000000".to_string(),
        max_r.to_string(),
        "ff".repeat(16),
        "0300000004000000040000000400000f".to_string(),
        "3cde22d2c3a1b2f04f8e5d6c7b8a9f0e".to_string(),
    ];
    let ss = [
        "00".repeat(16),
        "ff".repeat(16),
        "fbffffffffffffffffffffffffffff7f".to_string(),
    ];
    let mut values: Vec<[u8; 16]> = Vec::new();
    for v in [
        0u128,
        1,
        4,
        5,
        6,
        u128::MAX,
        u128::MAX - 4,
        u128::MAX - 5,
        1 << 127,
        u128::MAX >> 1,
    ] {
        values.push(v.to_le_bytes());
    }
    values.push(0x5c1e_9a3b_77d0_4f12_8e6b_c3a5_0912_fd44u128.to_le_bytes());
    let mut msgs: Vec<Vec<u8>> = Vec::new();
    for a in &values {
        msgs.push(a.to_vec());
        for b in &values {
            msgs.push([&a[..], &b[..]].concat());
            for c in &values {
                msgs.push([&a[..], &b[..], &c[..]].concat());
            }
        }
    }
    msgs.push(vec![0xff; 16 * 40]);
    msgs.push(vec![0xff; 16 * 40 - 1]);
    let mut n = 0;
    for r in &rs {
        for s in &ss {
            let key = arr::<32>(&std::format!("{r}{s}"));
            for m in &msgs {
                assert_eq!(
                    poly_mac(&key, m),
                    poly_ref(&key, m),
                    "r={r} s={s} m={m:02x?}"
                );
                // The partial-block path: drop a few bytes off the end.
                let cut = &m[..m.len() - 1 - m.len() % 7];
                assert_eq!(poly_mac(&key, cut), poly_ref(&key, cut));
                n += 2;
            }
        }
    }
    std::println!("poly1305_edge_cases: {n} comparisons");
}
