//! The stack on a TAP device, for tests/interop.sh. Pages come from files in the work directory, pushed images go
//! to files there, tunnel and time datagrams are echoed back, and events and counters are written for the script.
//!
//! interop --tap NAME --dir DIR [--vlan VID]

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration as StdDuration, Instant as StdInstant, SystemTime, UNIX_EPOCH};

use ltegw_ip::{Config, Host, Page, Stack, Storage, UpdateError};
use smoltcp::phy::{self, Device, Medium, RxToken, TunTapInterface, TxToken};
use smoltcp::time::{Duration, Instant};

struct Harness {
    tap: TunTapInterface,
    dir: PathBuf,
    start: StdInstant,
    events: File,
    pages: [Vec<u8>; 3],
    sink: Option<BufWriter<File>>,
    sink_head: Vec<u8>,
    sink_len: u64,
    updates: u32,
    pending_udp: Vec<Vec<u8>>,
    pending_ntp: Vec<Vec<u8>>,
    echo_dropped: u64,
}

impl Harness {
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    fn event(&mut self, what: &str) {
        let unix = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let line = format!(
            "{} {}.{:06} {what}\n",
            self.now(),
            unix.as_secs(),
            unix.subsec_micros()
        );
        self.events.write_all(line.as_bytes()).unwrap();
    }
}

impl Host for Harness {
    fn tx_frame(&mut self, frame: &[u8]) -> bool {
        match self.tap.transmit(Instant::from_millis(self.now() as i64)) {
            Some(t) => {
                t.consume(frame.len(), |b| b.copy_from_slice(frame));
                true
            }
            None => false,
        }
    }
    fn udp_in(&mut self, payload: &[u8]) {
        self.pending_udp.push(payload.to_vec());
    }
    fn ntp_in(&mut self, payload: &[u8]) {
        self.pending_ntp.push(payload.to_vec());
    }
    fn render(&mut self, what: Page, out: &mut [u8]) -> usize {
        let src = &self.pages[what as usize];
        let n = src.len().min(out.len());
        out[..n].copy_from_slice(&src[..n]);
        n
    }
    fn update_begin(&mut self, len: u32) -> bool {
        self.updates += 1;
        let path = self.dir.join(format!("update-{}.bin", self.updates));
        self.sink = Some(BufWriter::new(File::create(path).unwrap()));
        self.sink_head.clear();
        self.sink_len = 0;
        self.event(&format!("begin {} {len}", self.updates));
        true
    }
    fn update_write(&mut self, chunk: &[u8]) -> bool {
        if self.sink_head.len() < 8 {
            let take = chunk.len().min(8 - self.sink_head.len());
            self.sink_head.extend_from_slice(&chunk[..take]);
        }
        self.sink_len += chunk.len() as u64;
        self.sink
            .as_mut()
            .is_some_and(|s| s.write_all(chunk).is_ok())
    }
    fn update_finish(&mut self) -> Result<(), UpdateError> {
        if let Some(mut s) = self.sink.take() {
            s.flush().unwrap();
        }
        // The script steers the verdict with the first bytes of the image.
        let r = if self.sink_head.starts_with(b"OLDER") {
            Err(UpdateError::Older)
        } else if self.sink_head.starts_with(b"BADSIG") {
            Err(UpdateError::Refused)
        } else {
            Ok(())
        };
        self.event(&format!(
            "finish {} {} {:?}",
            self.updates, self.sink_len, r
        ));
        r
    }
    fn update_abort(&mut self) {
        self.sink = None;
        self.event(&format!("abort {} {}", self.updates, self.sink_len));
    }
    fn reader_served(&mut self) {
        self.event("served");
    }
    fn restart_requested(&mut self) {
        self.event("restart");
    }
}

fn write_atomic(path: &Path, data: &[u8]) {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data).unwrap();
    fs::rename(tmp, path).unwrap();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let tap_name = arg("--tap").expect("--tap");
    let dir = PathBuf::from(arg("--dir").expect("--dir"));
    let vlan = arg("--vlan").map(|v| v.parse::<u16>().unwrap());

    let tap = TunTapInterface::new(&tap_name, Medium::Ethernet).expect("attach to the TAP device");
    let read = |f: &str| fs::read(dir.join(f)).unwrap_or_default();
    let mut h = Harness {
        tap,
        dir: dir.clone(),
        start: StdInstant::now(),
        events: File::create(dir.join("events")).unwrap(),
        pages: [read("metrics.txt"), read("log.txt"), read("version.txt")],
        sink: None,
        sink_head: Vec::new(),
        sink_len: 0,
        updates: 0,
        pending_udp: Vec::new(),
        pending_ntp: Vec::new(),
        echo_dropped: 0,
    };
    let cfg = Config {
        mac: [0x02, 0x4c, 0x54, 0x45, 0x00, 0x02],
        ip: [198, 18, 0, 2],
        prefix: 24,
        gateway: [198, 18, 0, 1],
        vlan,
        wg_endpoint: ([198, 18, 0, 12], 51820),
        wg_port: 51844,
        metrics_ip: [198, 18, 0, 10],
        admin_ip: [198, 18, 0, 11],
        ntp_ip: Some([198, 18, 0, 14]),
        update_max: 32 << 20,
    };
    let storage: &'static mut Storage<'static> = Box::leak(Box::new(Storage::new()));
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let mut stack = Stack::new(cfg, seed, storage).unwrap();
    println!(
        "attached to {tap_name}, vlan {vlan:?}, size_of Stack {} Storage {}",
        std::mem::size_of::<Stack<'static>>(),
        std::mem::size_of::<Storage<'static>>()
    );
    write_atomic(&dir.join("attached"), b"1");
    // The script moves the device into its namespace and brings it up before saying go.
    while !dir.join("go").exists() {
        std::thread::sleep(StdDuration::from_millis(20));
    }
    h.event("go");

    let mut last_stats = 0;
    loop {
        let now = h.now();
        for _ in 0..256 {
            let Some((rx, _)) = h.tap.receive(Instant::from_millis(now as i64)) else {
                break;
            };
            let mut f = rx.consume(|b| b.to_vec());
            stack.input(now, &mut f, &mut h);
            for p in std::mem::take(&mut h.pending_udp) {
                if !stack.udp_send(&p) {
                    h.echo_dropped += 1;
                }
                stack.poll(now, &mut h);
            }
            for p in std::mem::take(&mut h.pending_ntp) {
                stack.ntp_send(&p);
            }
        }
        stack.poll(now, &mut h);
        if now - last_stats >= 200 {
            last_stats = now;
            let s = format!("{:#?}\necho_dropped: {},\n", stack.stats(), h.echo_dropped);
            write_atomic(&dir.join("stats"), s.as_bytes());
            if dir.join("stop").exists() {
                break;
            }
        }
        let d = stack.poll_delay_ms(now).min(20);
        if d > 0 {
            let _ = phy::wait(h.tap.as_raw_fd(), Some(Duration::from_millis(d)));
        }
    }
    h.event("stop");
}
