//! The router's end of the tunnel: rust/ltegw-wg/src/tests/mod.rs's independent responder, written against the
//! primitives directly.
#![allow(dead_code)]

use blake2::digest::{Digest, FixedOutput, KeyInit, Mac, Update, consts::U16};
use blake2::{Blake2s256, Blake2sMac};
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::AeadInOut;

pub fn r_hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

fn r_hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <hmac::SimpleHmac<Blake2s256> as KeyInit>::new_from_slice(key).unwrap();
    Mac::update(&mut m, data);
    m.finalize().into_bytes().into()
}

fn r_kdf(n: usize, key: &[u8; 32], input: &[u8]) -> Vec<[u8; 32]> {
    let t0 = r_hmac(key, input);
    let mut out: Vec<[u8; 32]> = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    for i in 1..=n {
        prev.push(i as u8);
        let t = r_hmac(&t0, &prev);
        out.push(t);
        prev = t.to_vec();
    }
    out
}

pub fn r_mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut m = <Blake2sMac<U16> as KeyInit>::new_from_slice(key).unwrap();
    Update::update(&mut m, data);
    m.finalize_fixed().into()
}

fn nonce12(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}

pub fn r_seal(key: &[u8; 32], counter: u64, pt: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut buf = pt.to_vec();
    let tag = ChaCha20Poly1305::new(key.into())
        .encrypt_inout_detached(&nonce12(counter).into(), aad, buf.as_mut_slice().into())
        .unwrap();
    buf.extend_from_slice(&tag);
    buf
}

pub fn r_open(key: &[u8; 32], counter: u64, ct: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let split = ct.len().checked_sub(16)?;
    let mut buf = ct[..split].to_vec();
    let tag: [u8; 16] = ct[split..].try_into().unwrap();
    ChaCha20Poly1305::new(key.into())
        .decrypt_inout_detached(
            &nonce12(counter).into(),
            aad,
            buf.as_mut_slice().into(),
            (&tag).into(),
        )
        .ok()?;
    Some(buf)
}

pub fn pubkey(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::x25519(*private, x25519_dalek::X25519_BASEPOINT_BYTES)
}

type Pending = ([u8; 32], [u8; 32], [u8; 32], u32);

#[derive(Clone)]
pub struct Responder {
    pub private: [u8; 32],
    pub public: [u8; 32],
    pub peer: [u8; 32],
    pub psk: [u8; 32],
    pub last_tai: [u8; 12],
    pending: Option<Pending>,
    pub index: u32,
    pub remote_index: u32,
    pub send_key: [u8; 32],
    pub recv_key: [u8; 32],
    pub send_counter: u64,
}

impl Responder {
    pub fn new(private: [u8; 32], peer: [u8; 32]) -> Self {
        Responder {
            private,
            public: pubkey(&private),
            peer,
            psk: [0; 32],
            last_tai: [0; 12],
            pending: None,
            index: 0,
            remote_index: 0,
            send_key: [0; 32],
            recv_key: [0; 32],
            send_counter: 0,
        }
    }

    pub fn consume_initiation(&mut self, m: &[u8]) -> Result<u32, &'static str> {
        if m.len() != 148 || m[..4] != [1, 0, 0, 0] {
            return Err("shape");
        }
        let mac1 = r_mac(&r_hash(&[b"mac1----", &self.public]), &m[..116]);
        if mac1[..] != m[116..132] {
            return Err("mac1");
        }
        let sender = u32::from_le_bytes(m[4..8].try_into().unwrap());
        let e_i: [u8; 32] = m[8..40].try_into().unwrap();
        let c = r_hash(&[b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"]);
        let h = r_hash(&[&c, b"WireGuard v1 zx2c4 Jason@zx2c4.com"]);
        let h = r_hash(&[&h, &self.public]);
        let c = r_kdf(1, &c, &e_i)[0];
        let h = r_hash(&[&h, &e_i]);
        let k = r_kdf(2, &c, &x25519_dalek::x25519(self.private, e_i));
        let (c, key) = (k[0], k[1]);
        let s = r_open(&key, 0, &m[40..88], &h).ok_or("static")?;
        if s[..] != self.peer {
            return Err("unknown peer");
        }
        let h = r_hash(&[&h, &m[40..88]]);
        let k = r_kdf(2, &c, &x25519_dalek::x25519(self.private, self.peer));
        let (c, key) = (k[0], k[1]);
        let t = r_open(&key, 0, &m[88..116], &h).ok_or("timestamp")?;
        if t[..] <= self.last_tai[..] {
            return Err("replayed timestamp");
        }
        self.last_tai.copy_from_slice(&t);
        let h = r_hash(&[&h, &m[88..116]]);
        self.pending = Some((c, h, e_i, sender));
        Ok(sender)
    }

    pub fn respond(&mut self, eph: [u8; 32], index: u32) -> Vec<u8> {
        let (c, h, e_i, sender) = self.pending.take().expect("no initiation");
        let e_r = pubkey(&eph);
        let c = r_kdf(1, &c, &e_r)[0];
        let h = r_hash(&[&h, &e_r]);
        let c = r_kdf(1, &c, &x25519_dalek::x25519(eph, e_i))[0];
        let c = r_kdf(1, &c, &x25519_dalek::x25519(eph, self.peer))[0];
        let k = r_kdf(3, &c, &self.psk);
        let (c, tau, key) = (k[0], k[1], k[2]);
        let h = r_hash(&[&h, &tau]);
        let empty = r_seal(&key, 0, &[], &h);
        let mut m = Vec::new();
        m.extend_from_slice(&2u32.to_le_bytes());
        m.extend_from_slice(&index.to_le_bytes());
        m.extend_from_slice(&sender.to_le_bytes());
        m.extend_from_slice(&e_r);
        m.extend_from_slice(&empty);
        let mac1 = r_mac(&r_hash(&[b"mac1----", &self.peer]), &m);
        m.extend_from_slice(&mac1);
        m.extend_from_slice(&[0; 16]);
        let t = r_kdf(2, &c, &[]);
        self.recv_key = t[0];
        self.send_key = t[1];
        self.index = index;
        self.remote_index = sender;
        self.send_counter = 0;
        m
    }

    pub fn seal_data(&mut self, inner: &[u8]) -> Vec<u8> {
        let c = self.send_counter;
        self.send_counter += 1;
        let mut p = inner.to_vec();
        while !p.len().is_multiple_of(16) {
            p.push(0);
        }
        let mut m = Vec::new();
        m.extend_from_slice(&4u32.to_le_bytes());
        m.extend_from_slice(&self.remote_index.to_le_bytes());
        m.extend_from_slice(&c.to_le_bytes());
        m.extend_from_slice(&r_seal(&self.send_key, c, &p, &[]));
        m
    }

    /// The counter and padded plaintext of a transport message from the initiator.
    pub fn open_data(&self, m: &[u8]) -> Option<(u64, Vec<u8>)> {
        if m.len() < 32 || m[..4] != [4, 0, 0, 0] {
            return None;
        }
        if u32::from_le_bytes(m[4..8].try_into().unwrap()) != self.index {
            return None;
        }
        let counter = u64::from_le_bytes(m[8..16].try_into().unwrap());
        r_open(&self.recv_key, counter, &m[16..], &[]).map(|p| (counter, p))
    }
}
