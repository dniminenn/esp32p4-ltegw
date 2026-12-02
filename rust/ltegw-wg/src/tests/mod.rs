//! Test support: a deterministic environment, an independent responder, and a state snapshot.

mod handshake;
mod kat;
#[rustfmt::skip]
mod kat_vectors;
mod robustness;
mod split;
mod timers;

use std::vec::Vec;

use blake2::digest::{Digest, FixedOutput, KeyInit, Mac, Update, consts::U16};
use blake2::{Blake2s256, Blake2sMac};
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};

use crate::{Config, Env, Received, Tunnel};

/// SplitMix64 random bytes and a strictly increasing timestamp.
pub struct TestEnv {
    state: u64,
    tai: u64,
}

impl TestEnv {
    pub fn new(seed: u64) -> Self {
        TestEnv {
            state: seed,
            tai: 0x4000_0000_6000_0000,
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn key(&mut self) -> [u8; 32] {
        let mut k = [0u8; 32];
        self.random(&mut k);
        k
    }
}

impl Env for TestEnv {
    fn random(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn tai64n(&mut self) -> [u8; 12] {
        self.tai += 1;
        let mut t = [0u8; 12];
        t[..8].copy_from_slice(&(self.tai >> 20).to_be_bytes());
        t[8..].copy_from_slice(&((self.tai & 0xfffff) as u32).to_be_bytes());
        t
    }
}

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

/// The kernel's side of the protocol, written against the primitives directly.
#[derive(Clone)]
pub struct Responder {
    pub private: [u8; 32],
    pub public: [u8; 32],
    pub peer: [u8; 32],
    pub psk: [u8; 32],
    pub last_tai: [u8; 12],
    /// When set, initiations must carry mac2 made with this cookie.
    pub require_cookie: Option<[u8; 16]>,
    pending: Option<Pending>,
    pub index: u32,
    pub remote_index: u32,
    pub send_key: [u8; 32],
    pub recv_key: [u8; 32],
    pub send_counter: u64,
    pub last_mac1: [u8; 16],
}

impl Responder {
    pub fn new(private: [u8; 32], peer: [u8; 32], psk: Option<[u8; 32]>) -> Self {
        Responder {
            private,
            public: pubkey(&private),
            peer,
            psk: psk.unwrap_or([0; 32]),
            last_tai: [0; 12],
            require_cookie: None,
            pending: None,
            index: 0,
            remote_index: 0,
            send_key: [0; 32],
            recv_key: [0; 32],
            send_counter: 0,
            last_mac1: [0; 16],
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
        self.last_mac1 = mac1;
        if let Some(cookie) = self.require_cookie
            && r_mac(&cookie, &m[..132])[..] != m[132..148]
        {
            return Err("mac2");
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
        self.seal_data_at(c, inner)
    }

    pub fn seal_data_at(&self, counter: u64, inner: &[u8]) -> Vec<u8> {
        let mut p = inner.to_vec();
        while !p.len().is_multiple_of(16) {
            p.push(0);
        }
        let mut m = Vec::new();
        m.extend_from_slice(&4u32.to_le_bytes());
        m.extend_from_slice(&self.remote_index.to_le_bytes());
        m.extend_from_slice(&counter.to_le_bytes());
        m.extend_from_slice(&r_seal(&self.send_key, counter, &p, &[]));
        m
    }

    /// Returns the counter and padded plaintext of a transport message from the initiator.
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

    pub fn cookie_reply(&self, receiver: u32, cookie: [u8; 16], nonce: [u8; 24]) -> Vec<u8> {
        let key = r_hash(&[b"cookie--", &self.public]);
        let mut buf = cookie.to_vec();
        let tag = XChaCha20Poly1305::new((&key).into())
            .encrypt_inout_detached((&nonce).into(), &self.last_mac1, buf.as_mut_slice().into())
            .unwrap();
        let mut m = Vec::new();
        m.extend_from_slice(&3u32.to_le_bytes());
        m.extend_from_slice(&receiver.to_le_bytes());
        m.extend_from_slice(&nonce);
        m.extend_from_slice(&buf);
        m.extend_from_slice(&tag);
        m
    }
}

pub const OUR_ADDR: [u8; 4] = [172, 31, 254, 2];
pub const PEER_ADDR: [u8; 4] = [172, 31, 254, 1];

/// A UDP-shaped IPv4 packet with `payload` bytes of body.
pub fn ipv4(src: [u8; 4], dst: [u8; 4], payload: usize) -> Vec<u8> {
    let total = 20 + payload;
    let mut p = std::vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    for (i, b) in p[20..].iter_mut().enumerate() {
        *b = i as u8;
    }
    p
}

/// A tunnel and its responder.
pub struct Pair {
    pub t: Tunnel,
    pub r: Responder,
    pub env: TestEnv,
    pub buf: Vec<u8>,
}

impl Pair {
    pub fn new(seed: u64, keepalive_s: u16, psk: Option<[u8; 32]>) -> Self {
        let mut env = TestEnv::new(seed);
        let ours = env.key();
        let theirs = env.key();
        let cfg = Config {
            private_key: ours,
            peer_public: pubkey(&theirs),
            preshared: psk,
            allowed_src: PEER_ADDR,
            keepalive_s,
        };
        let t = Tunnel::new(&cfg).unwrap();
        let r = Responder::new(theirs, pubkey(&ours), psk);
        Pair {
            t,
            r,
            env,
            buf: std::vec![0u8; 2048],
        }
    }

    /// Ticks and returns the datagram written, if any.
    pub fn tick(&mut self, now: u64) -> Option<Vec<u8>> {
        let n = self.t.tick(now, &mut self.env, &mut self.buf)?;
        Some(self.buf[..n].to_vec())
    }

    pub fn receive(&mut self, now: u64, d: &[u8]) -> Received {
        self.t.receive(now, d, &mut self.buf)
    }

    /// Answers the initiation `init` and returns the response datagram.
    pub fn respond(&mut self, init: &[u8]) -> Vec<u8> {
        self.r.consume_initiation(init).unwrap();
        let eph = self.env.key();
        let idx = self.env.next_u64() as u32;
        self.r.respond(eph, idx)
    }

    /// Runs one handshake from the initiation `init`; returns the confirmation datagram.
    pub fn complete(&mut self, now: u64, init: &[u8]) -> Vec<u8> {
        let resp = self.respond(init);
        match self.receive(now, &resp) {
            Received::Reply(n) => self.buf[..n].to_vec(),
            other => panic!("handshake: {other:?}"),
        }
    }

    /// First handshake at `now`: tick, respond, check the confirmation keepalive.
    pub fn up(seed: u64, keepalive_s: u16, now: u64) -> Self {
        let mut p = Pair::new(seed, keepalive_s, None);
        let init = p.tick(now).expect("initiation");
        let ka = p.complete(now, &init);
        assert_eq!(p.r.open_data(&ka).unwrap(), (0, Vec::new()));
        assert!(p.t.is_up());
        p
    }

    pub fn send(&mut self, now: u64, inner: &[u8]) -> Result<Vec<u8>, crate::SendError> {
        let n = self.t.send(now, inner, &mut self.buf)?;
        Ok(self.buf[..n].to_vec())
    }
}

/// Every field that is protocol state, stats excluded.
pub fn snapshot(t: &Tunnel) -> Vec<u8> {
    let mut v = Vec::new();
    for kp in [&t.a, &t.b] {
        v.push(kp.valid as u8);
        v.extend_from_slice(&kp.generation.to_le_bytes());
        v.extend_from_slice(&kp.send_key);
        v.extend_from_slice(&kp.recv_key);
        v.extend_from_slice(&kp.local_index.to_le_bytes());
        v.extend_from_slice(&kp.remote_index.to_le_bytes());
        v.extend_from_slice(&kp.created_ms.to_le_bytes());
        v.extend_from_slice(&kp.send_counter.to_le_bytes());
        kp.replay.snapshot(&mut v);
    }
    let hs = &t.hs;
    v.push(hs.valid as u8);
    v.extend_from_slice(&hs.local_index.to_le_bytes());
    v.extend_from_slice(&hs.ephemeral);
    v.extend_from_slice(&hs.hash);
    v.extend_from_slice(&hs.chain);
    v.extend_from_slice(&hs.mac1);
    v.push(hs.cookie_taken as u8);
    v.extend_from_slice(&hs.retry_at.to_le_bytes());
    v.push(t.current_is_a as u8);
    v.extend_from_slice(&t.cookie);
    for o in [
        t.cookie_at,
        t.last_initiation,
        t.last_sent,
        t.unanswered_since,
        t.passive_keepalive_at,
        t.last_handshake,
    ] {
        v.extend_from_slice(&o.unwrap_or(u64::MAX).to_le_bytes());
        v.push(o.is_some() as u8);
    }
    v.push(t.want_handshake as u8);
    v.push(t.confirm_pending as u8);
    v.extend_from_slice(&t.generation.to_le_bytes());
    v
}
