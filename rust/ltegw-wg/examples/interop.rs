//! Interop run against a Linux kernel WireGuard interface; driven by tests/interop.sh.
//!
//! Usage: interop <our private key file> <kernel public key> <kernel endpoint> <hook>
//! The hook is run as `<hook> latest-handshake | transfer | failover` and does the privileged work.
//! Every other transport message in each direction goes through the three steps and the job and
//! result messages a second core would get; the rest through `receive` and `send`.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::net::{SocketAddr, UdpSocket};
use std::process::{Command, exit};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ltegw_wg::job::{JOB_MAX, RESULT_HEADER, RESULT_MAX};
use ltegw_wg::{Config, DATA_HEADER, Env, Incoming, Job, Outcome, Received, Tunnel, work};

const OUR_ADDR: [u8; 4] = [172, 31, 254, 2];
const PEER_ADDR: [u8; 4] = [172, 31, 254, 1];
const KEEPALIVE_S: u16 = 10;
const PING_ID: u16 = 0x4c57;

struct OsEnv {
    urandom: File,
    last: [u8; 12],
}

impl Env for OsEnv {
    fn random(&mut self, out: &mut [u8]) {
        self.urandom.read_exact(out).expect("urandom");
    }

    fn tai64n(&mut self) -> [u8; 12] {
        let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let mut t = [0u8; 12];
        t[..8].copy_from_slice(&(0x4000_0000_0000_000a + d.as_secs()).to_be_bytes());
        t[8..].copy_from_slice(&d.subsec_nanos().to_be_bytes());
        if t <= self.last {
            t = self.last;
            let n = u32::from_be_bytes(t[8..].try_into().unwrap()) + 1;
            t[8..].copy_from_slice(&n.to_be_bytes());
        }
        self.last = t;
        t
    }
}

fn b64decode(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.trim().bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => panic!("bad base64"),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

fn key32(s: &str) -> [u8; 32] {
    b64decode(s).try_into().expect("key is not 32 bytes")
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for c in data.chunks(2) {
        let w = if c.len() == 2 {
            u16::from_be_bytes([c[0], c[1]])
        } else {
            u16::from(c[0]) << 8
        };
        sum += u32::from(w);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn echo_request(seq: u16) -> Vec<u8> {
    let payload = b"ltegw-wg interop 0123456789abcde";
    let mut icmp = vec![8, 0, 0, 0];
    icmp.extend_from_slice(&PING_ID.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(payload);
    let c = checksum(&icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let total = (20 + icmp.len()) as u16;
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&seq.to_be_bytes());
    ip.extend_from_slice(&[0x40, 0, 64, 1, 0, 0]);
    ip.extend_from_slice(&OUR_ADDR);
    ip.extend_from_slice(&PEER_ADDR);
    let c = checksum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip.extend_from_slice(&icmp);
    ip
}

/// The sequence number of an ICMP echo reply to us, after checking it fully.
fn echo_reply_seq(p: &[u8]) -> Option<u16> {
    let ihl = usize::from(p[0] & 0x0f) * 4;
    if p[9] != 1 || p[12..16] != PEER_ADDR || p[16..20] != OUR_ADDR || checksum(&p[..ihl]) != 0 {
        return None;
    }
    let icmp = &p[ihl..];
    if icmp.len() < 8 || icmp[0] != 0 || checksum(icmp) != 0 {
        return None;
    }
    if u16::from_be_bytes([icmp[4], icmp[5]]) != PING_ID {
        return None;
    }
    Some(u16::from_be_bytes([icmp[6], icmp[7]]))
}

struct Run {
    t: Tunnel,
    env: OsEnv,
    sock: UdpSocket,
    peer: SocketAddr,
    hook: String,
    start: Instant,
    seq: u16,
    sent: BTreeMap<u16, Instant>,
    replies: BTreeMap<u16, Instant>,
    /// Transport messages received and sent through the job messages.
    split_rx: u64,
    split_tx: u64,
    flip_rx: bool,
    flip_tx: bool,
}

/// The cipher step as another core would run it: job message in, result message out.
fn through_messages(seq: u32, job: &Job, input: &[u8]) -> Option<Vec<u8>> {
    let mut msg = [0u8; JOB_MAX];
    let n = job.encode(seq, input, &mut msg).expect("job message");
    let mut res = [0u8; RESULT_MAX];
    let m = work(&msg[..n], &mut res).expect("result message");
    let o = Outcome::decode(&res[..m]).expect("result decodes");
    assert_eq!(o.seq, seq);
    o.len
        .map(|l| res[RESULT_HEADER..RESULT_HEADER + l].to_vec())
}

impl Run {
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    fn secs(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    fn hook(&self, action: &str) -> String {
        let out = Command::new(&self.hook).arg(action).output().expect("hook");
        if !out.status.success() {
            fail(&format!(
                "hook {action} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn kernel_handshake(&self) -> u64 {
        self.hook("latest-handshake").parse().unwrap_or(0)
    }

    fn kernel_rx(&self) -> u64 {
        let t = self.hook("transfer");
        t.split_whitespace()
            .next()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }

    fn transmit(&self, d: &[u8]) {
        // The kernel's port is closed for a moment during failover; that is expected.
        let _ = self.sock.send_to(d, self.peer);
    }

    /// Runs the tunnel for `d`, ticking every 100 ms; returns early when `until` holds.
    fn pump(&mut self, d: Duration, mut until: impl FnMut(&Run) -> bool) -> bool {
        let end = Instant::now() + d;
        let mut next_tick = Instant::now();
        let mut buf = [0u8; 2048];
        let mut out = [0u8; 2048];
        while Instant::now() < end {
            if until(self) {
                return true;
            }
            if Instant::now() >= next_tick {
                let now = self.now();
                if let Some(n) = self.t.tick(now, &mut self.env, &mut out) {
                    let kind = if out[0] == 1 {
                        "initiation"
                    } else {
                        "keepalive"
                    };
                    if kind == "initiation" {
                        println!("  [{:7.1}s] sent {kind}", self.secs());
                    }
                    self.transmit(&out[..n]);
                }
                next_tick += Duration::from_millis(100);
            }
            let wait = next_tick.saturating_duration_since(Instant::now());
            self.sock
                .set_read_timeout(Some(wait.max(Duration::from_millis(1))))
                .unwrap();
            let (n, from) = match self.sock.recv_from(&mut buf) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if from != self.peer {
                continue;
            }
            let now = self.now();
            match self.receive(now, &buf[..n], &mut out) {
                Received::Reply(m) => {
                    println!("  [{:7.1}s] handshake complete", self.secs());
                    self.transmit(&out[..m]);
                }
                Received::Packet(m) => {
                    if let Some(seq) = echo_reply_seq(&out[..m]) {
                        self.replies.entry(seq).or_insert_with(Instant::now);
                    } else {
                        println!("  unexpected inner packet {:02x?}", &out[..m]);
                    }
                }
                Received::Keepalive | Received::Nothing => {}
                Received::Error(e) => println!("  [{:7.1}s] receive error {e:?}", self.secs()),
            }
        }
        until(self)
    }

    fn receive(&mut self, now: u64, d: &[u8], out: &mut [u8]) -> Received {
        self.flip_rx = !self.flip_rx;
        if self.flip_rx {
            return self.t.receive(now, d, out);
        }
        match self.t.prepare_receive(now, d, out) {
            Incoming::Done(r) => r,
            Incoming::Open(job, ticket) => {
                self.split_rx += 1;
                let opened = through_messages(self.split_rx as u32, &job, &d[DATA_HEADER..]);
                if let Some(p) = &opened {
                    out[..p.len()].copy_from_slice(p);
                }
                self.t.commit_receive(now, ticket, opened.as_deref())
            }
        }
    }

    fn send(
        &mut self,
        now: u64,
        inner: &[u8],
        out: &mut [u8],
    ) -> Result<usize, ltegw_wg::SendError> {
        self.flip_tx = !self.flip_tx;
        if self.flip_tx {
            return self.t.send(now, inner, out);
        }
        let (job, ticket) = self.t.prepare_send(now, inner.len())?;
        self.split_tx += 1;
        let d = through_messages(self.split_tx as u32, &job, inner);
        self.t.commit_send(now, ticket, d.is_some())?;
        let d = d.expect("sealed");
        out[..d.len()].copy_from_slice(&d);
        Ok(d.len())
    }

    fn ping(&mut self) -> u16 {
        self.seq += 1;
        let seq = self.seq;
        let mut out = [0u8; 2048];
        let now = self.now();
        match self.send(now, &echo_request(seq), &mut out) {
            Ok(n) => {
                self.sent.insert(seq, Instant::now());
                self.transmit(&out[..n]);
            }
            Err(e) => println!("  [{:7.1}s] ping {seq} not sent: {e:?}", self.secs()),
        }
        seq
    }

    fn ping_and_wait(&mut self, wait: Duration) -> Option<Duration> {
        let seq = self.ping();
        self.pump(wait, |r| r.replies.contains_key(&seq));
        let sent = self.sent.get(&seq)?;
        self.replies.get(&seq).map(|r| r.duration_since(*sent))
    }
}

fn fail(msg: &str) -> ! {
    println!("FAIL: {msg}");
    exit(1);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        fail("usage: interop <key file> <kernel public key> <kernel endpoint> <hook>");
    }
    let private = key32(&std::fs::read_to_string(&args[1]).expect("key file"));
    let cfg = Config {
        private_key: private,
        peer_public: key32(&args[2]),
        preshared: None,
        allowed_src: PEER_ADDR,
        keepalive_s: KEEPALIVE_S,
    };
    let t = Tunnel::new(&cfg).expect("config");
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut run = Run {
        t,
        env: OsEnv {
            urandom: File::open("/dev/urandom").unwrap(),
            last: [0; 12],
        },
        sock,
        peer: args[3].parse().expect("endpoint"),
        hook: args[4].clone(),
        start: Instant::now(),
        seq: 0,
        sent: BTreeMap::new(),
        replies: BTreeMap::new(),
        split_rx: 0,
        split_tx: 0,
        flip_rx: false,
        flip_tx: false,
    };
    let public: String = Tunnel::public_key(&private)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    println!("our public key derived by the crate:   {public}");

    println!("== 1. handshake");
    if !run.pump(Duration::from_secs(30), |r| r.t.is_up()) {
        fail("no handshake in 30 s");
    }
    run.pump(Duration::from_millis(500), |_| false);
    let hs = run.kernel_handshake();
    if hs == 0 {
        fail("kernel shows no handshake");
    }
    println!("kernel latest-handshake: {hs} (unix time)");

    println!("== 2. ICMP echo through the tunnel");
    for _ in 0..3 {
        match run.ping_and_wait(Duration::from_secs(3)) {
            Some(rtt) => println!("echo reply seq {} decrypted, rtt {:?}", run.seq, rtt),
            None => fail("no echo reply"),
        }
    }

    println!("== 3. persistent keepalive ({KEEPALIVE_S} s) while idle for 25 s");
    let rx0 = run.kernel_rx();
    let ka0 = run.t.stats().tx_keepalives;
    run.pump(Duration::from_secs(25), |_| false);
    let rx1 = run.kernel_rx();
    let ka = run.t.stats().tx_keepalives - ka0;
    println!(
        "keepalives sent: {ka}; kernel rx bytes for our peer: {rx0} -> {rx1} (+{})",
        rx1 - rx0
    );
    if ka < 2 || rx1 - rx0 < ka * 32 {
        fail("kernel did not see the keepalives");
    }

    println!("== 4. rekey after 120 s with a ping every second");
    let done = run.t.stats().handshakes_completed;
    let hs_before = run.kernel_handshake();
    let first = run.seq + 1;
    let deadline = Instant::now() + Duration::from_secs(200);
    while run.t.stats().handshakes_completed == done && Instant::now() < deadline {
        run.ping();
        run.pump(Duration::from_secs(1), |_| false);
    }
    if run.t.stats().handshakes_completed == done {
        fail("no rekey within 200 s");
    }
    let rekey_at = run.secs();
    for _ in 0..5 {
        run.ping();
        run.pump(Duration::from_secs(1), |_| false);
    }
    run.pump(Duration::from_secs(1), |_| false);
    let lost: Vec<u16> = (first..=run.seq)
        .filter(|s| !run.replies.contains_key(s))
        .collect();
    let hs_after = run.kernel_handshake();
    println!(
        "rekey at {rekey_at:.1} s; kernel latest-handshake {hs_before} -> {hs_after}; pings {}..={}, lost {:?}",
        first, run.seq, lost
    );
    if hs_after <= hs_before || !lost.is_empty() {
        fail("rekey not seen by the kernel or pings lost");
    }

    println!("== 5. kernel loses the session, tunnel idle (keepalives only)");
    let done = run.t.stats().handshakes_completed;
    run.hook("failover");
    let t0 = Instant::now();
    println!(
        "  [{:7.1}s] kernel interface deleted and re-created",
        run.secs()
    );
    if !run.pump(Duration::from_secs(300), |r| {
        r.t.stats().handshakes_completed > done
    }) {
        fail("idle tunnel did not recover in 300 s");
    }
    let idle = t0.elapsed().as_secs_f64();
    match run.ping_and_wait(Duration::from_secs(3)) {
        Some(_) => {}
        None => fail("no echo reply after idle recovery"),
    }
    println!(
        "RECOVERY idle: {idle:.1} s (new handshake; echo reply decrypted; kernel latest-handshake {})",
        run.kernel_handshake()
    );

    println!("== 6. kernel loses the session, ping every second");
    let done = run.t.stats().handshakes_completed;
    run.hook("failover");
    let t0 = Instant::now();
    println!(
        "  [{:7.1}s] kernel interface deleted and re-created",
        run.secs()
    );
    let mut handshake = None;
    let mut first_reply = None;
    while t0.elapsed() < Duration::from_secs(120) && first_reply.is_none() {
        let seq = run.ping();
        run.pump(Duration::from_secs(1), |r| r.replies.contains_key(&seq));
        if handshake.is_none() && run.t.stats().handshakes_completed > done {
            handshake = Some(t0.elapsed().as_secs_f64());
        }
        if run.replies.contains_key(&seq) {
            first_reply = Some(t0.elapsed().as_secs_f64());
        }
    }
    match (handshake, first_reply) {
        (Some(h), Some(r)) => println!(
            "RECOVERY with pings: new handshake after {h:.1} s, first echo reply after {r:.1} s (kernel latest-handshake {})",
            run.kernel_handshake()
        ),
        _ => fail("tunnel with pings did not recover in 120 s"),
    }

    let s = run.t.stats();
    println!("stats: {s:?}");
    println!(
        "through job messages: {} received, {} sent",
        run.split_rx, run.split_tx
    );
    if run.split_rx == 0 || run.split_tx == 0 {
        fail("the job messages were not used");
    }
    println!("PASS");
}
