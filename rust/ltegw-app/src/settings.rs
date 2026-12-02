//! Provisioned settings. Addresses are host byte order. The caller supplies the flash through `Store`.
//! The private key is never formatted: it leaves only through `private_bytes`.

use crate::base64;
use core::fmt;

/// NVS namespace selector. The handshake-clock mark lives apart because it is rewritten at run time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ns {
    /// "ltegw"
    Settings,
    /// "ltegw_rt"
    Runtime,
}

impl Ns {
    pub fn name(self) -> &'static str {
        match self {
            Ns::Settings => "ltegw",
            Ns::Runtime => "ltegw_rt",
        }
    }
}

/// Flash as the firmware offers it over NVS. A `set_*` returns true only when the value is committed.
pub trait Store {
    fn get_u16(&mut self, ns: Ns, key: &str) -> Option<u16>;
    fn get_u32(&mut self, ns: Ns, key: &str) -> Option<u32>;
    fn get_u64(&mut self, ns: Ns, key: &str) -> Option<u64>;
    /// None when absent or not exactly 32 bytes long.
    fn get_blob32(&mut self, ns: Ns, key: &str) -> Option<[u8; 32]>;
    fn set_u16(&mut self, ns: Ns, key: &str, v: u16) -> bool;
    fn set_u32(&mut self, ns: Ns, key: &str, v: u32) -> bool;
    fn set_u64(&mut self, ns: Ns, key: &str, v: u64) -> bool;
    fn set_blob32(&mut self, ns: Ns, key: &str, v: &[u8; 32]) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetError {
    UnknownKey,
    BadValue,
    /// The value was applied in memory but the flash write failed.
    Store,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Ip,
    U16,
    U64,
    Pub,
}

// The order of settings_print.
const KEYS: [(&str, Kind); 18] = [
    ("eth_ip", Kind::Ip),
    ("eth_mask", Kind::Ip),
    ("eth_gw", Kind::Ip),
    ("eth_vlan", Kind::U16),
    ("wg_addr", Kind::Ip),
    ("wg_peer", Kind::Ip),
    ("wg_ep_ip", Kind::Ip),
    ("wg_ep_port", Kind::U16),
    ("wg_port", Kind::U16),
    ("wg_keepalive", Kind::U16),
    ("tun_mtu", Kind::U16),
    ("metrics_ip", Kind::Ip),
    ("admin_ip", Kind::Ip),
    ("ntp_ip", Kind::Ip),
    ("probe_ip", Kind::Ip),
    ("probe_s", Kind::U16),
    ("time_floor", Kind::U64),
    ("wg_peer_pub", Kind::Pub),
];

const PRIV_KEY_NAME: &str = "wg_priv";
const HWM_KEY_NAME: &str = "hwm";

enum Val {
    Ip(u32),
    U16(u16),
    U64(u64),
    Pub,
}

#[derive(Clone)]
pub struct Settings {
    pub eth_ip: u32,
    pub eth_mask: u32,
    pub eth_gw: u32,
    /// 0: untagged. Otherwise every frame carries this 802.1Q VLAN and untagged frames are ignored.
    pub eth_vlan: u16,
    /// Our address inside the tunnel.
    pub wg_addr: u32,
    /// The router's address inside the tunnel; the only inner source accepted.
    pub wg_peer: u32,
    pub wg_ep_ip: u32,
    pub wg_ep_port: u16,
    pub wg_port: u16,
    pub wg_keepalive: u16,
    pub tun_mtu: u16,
    pub metrics_ip: u32,
    /// 0: nobody.
    pub admin_ip: u32,
    /// 0: no time source.
    pub ntp_ip: u32,
    /// 0: no probe.
    pub probe_ip: u32,
    pub probe_s: u16,
    /// Unix seconds at provisioning; handshake timestamps start above it.
    pub time_floor: u64,
    pub wg_peer_pub: [u8; 32],
    pub have_peer_pub: bool,
    wg_priv: [u8; 32],
    have_priv: bool,
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("have_priv", &self.have_priv)
            .finish_non_exhaustive()
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            eth_ip: 0,
            eth_mask: 0,
            eth_gw: 0,
            eth_vlan: 0,
            wg_addr: 0xac1f_fe02,
            wg_peer: 0xac1f_fe01,
            wg_ep_ip: 0,
            wg_ep_port: 51844,
            wg_port: 51844,
            wg_keepalive: 25,
            tun_mtu: 1340,
            metrics_ip: 0,
            admin_ip: 0,
            ntp_ip: 0,
            probe_ip: 0x0101_0101,
            probe_s: 300,
            time_floor: 0,
            wg_peer_pub: [0; 32],
            have_peer_pub: false,
            wg_priv: [0; 32],
            have_priv: false,
        }
    }
}

fn is_space(c: u8) -> bool {
    c == b' ' || (9..=13).contains(&c)
}

/// strtoul/strtoull in base 10 for an unsigned type of `bits` width: (value, bytes consumed). Zero consumed means no
/// number. Overflow gives the maximum, a minus sign negates modulo the width.
fn strtou(s: &[u8], bits: u32) -> (u64, usize) {
    let max = if bits == 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let mut i = 0;
    while s.get(i).is_some_and(|c| is_space(*c)) {
        i += 1;
    }
    let neg = match s.get(i) {
        Some(b'-') => {
            i += 1;
            true
        }
        Some(b'+') => {
            i += 1;
            false
        }
        _ => false,
    };
    let start = i;
    let mut acc: u64 = 0;
    let mut over = false;
    while let Some(d) = s.get(i).filter(|c| c.is_ascii_digit()) {
        let d = u64::from(*d - b'0');
        match acc.checked_mul(10).and_then(|v| v.checked_add(d)) {
            Some(v) if v <= max => acc = v,
            _ => over = true,
        }
        i += 1;
    }
    if i == start {
        return (0, 0);
    }
    let v = if over {
        max
    } else if neg {
        acc.wrapping_neg() & max
    } else {
        acc
    };
    (v, i)
}

/// Dotted quad, each part 1 to 3 decimal digits and at most 255, nothing else.
pub fn ip_parse(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    let mut pos = 0;
    let mut ip = 0u32;
    for i in 0..4 {
        if !b.get(pos).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        let rest = b.get(pos..)?;
        let (v, n) = strtou(rest, 32);
        if v > 255 || n == 0 || n > 3 {
            return None;
        }
        let end = pos + n;
        let want = if i < 3 { Some(&b'.') } else { None };
        if b.get(end) != want {
            return None;
        }
        ip = (ip << 8) | v as u32;
        pos = end + 1;
    }
    Some(ip)
}

/// "a.b.c.d" in a fixed buffer.
#[derive(Clone, Copy)]
pub struct IpText {
    buf: [u8; 15],
    len: usize,
}

impl IpText {
    pub fn as_str(&self) -> &str {
        self.buf
            .get(..self.len)
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("")
    }
}

impl fmt::Display for IpText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub fn ip_fmt(ip: u32) -> IpText {
    let mut t = IpText {
        buf: [0; 15],
        len: 0,
    };
    for (i, o) in ip.to_be_bytes().iter().enumerate() {
        if i > 0 {
            t.push(b'.');
        }
        let digits = [o / 100, o / 10 % 10, o % 10];
        let skip = if *o >= 100 {
            0
        } else if *o >= 10 {
            1
        } else {
            2
        };
        for d in digits.iter().skip(skip) {
            t.push(b'0' + d);
        }
    }
    t
}

impl IpText {
    fn push(&mut self, c: u8) {
        if let Some(d) = self.buf.get_mut(self.len) {
            *d = c;
            self.len += 1;
        }
    }
}

/// One "key=value" line of `show`, without a line end.
#[derive(Clone, Copy)]
pub struct Line {
    buf: [u8; 96],
    len: usize,
}

impl Line {
    pub fn as_str(&self) -> &str {
        self.buf
            .get(..self.len)
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("")
    }
}

impl fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        let dst = self.buf.get_mut(self.len..end).ok_or(fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

pub struct Lines<'a> {
    s: &'a Settings,
    i: usize,
}

impl Iterator for Lines<'_> {
    type Item = Line;

    fn next(&mut self) -> Option<Line> {
        use fmt::Write;
        let (key, _) = *KEYS.get(self.i)?;
        let mut line = Line {
            buf: [0; 96],
            len: 0,
        };
        let _ = write!(line, "{key}=");
        let _ = match self.s.read(self.i) {
            Val::Ip(v) => line.write_str(ip_fmt(v).as_str()),
            Val::U16(v) => write!(line, "{v}"),
            Val::U64(v) => write!(line, "{v}"),
            Val::Pub if self.s.have_peer_pub => {
                core::str::from_utf8(&base64::encode32(&self.s.wg_peer_pub))
                    .map_or(Ok(()), |t| line.write_str(t))
            }
            Val::Pub => Ok(()),
        };
        self.i += 1;
        Some(line)
    }
}

impl Settings {
    fn read(&self, i: usize) -> Val {
        match i {
            0 => Val::Ip(self.eth_ip),
            1 => Val::Ip(self.eth_mask),
            2 => Val::Ip(self.eth_gw),
            3 => Val::U16(self.eth_vlan),
            4 => Val::Ip(self.wg_addr),
            5 => Val::Ip(self.wg_peer),
            6 => Val::Ip(self.wg_ep_ip),
            7 => Val::U16(self.wg_ep_port),
            8 => Val::U16(self.wg_port),
            9 => Val::U16(self.wg_keepalive),
            10 => Val::U16(self.tun_mtu),
            11 => Val::Ip(self.metrics_ip),
            12 => Val::Ip(self.admin_ip),
            13 => Val::Ip(self.ntp_ip),
            14 => Val::Ip(self.probe_ip),
            15 => Val::U16(self.probe_s),
            16 => Val::U64(self.time_floor),
            _ => Val::Pub,
        }
    }

    fn write(&mut self, i: usize, v: Val) {
        match (i, v) {
            (0, Val::Ip(v)) => self.eth_ip = v,
            (1, Val::Ip(v)) => self.eth_mask = v,
            (2, Val::Ip(v)) => self.eth_gw = v,
            (3, Val::U16(v)) => self.eth_vlan = v,
            (4, Val::Ip(v)) => self.wg_addr = v,
            (5, Val::Ip(v)) => self.wg_peer = v,
            (6, Val::Ip(v)) => self.wg_ep_ip = v,
            (7, Val::U16(v)) => self.wg_ep_port = v,
            (8, Val::U16(v)) => self.wg_port = v,
            (9, Val::U16(v)) => self.wg_keepalive = v,
            (10, Val::U16(v)) => self.tun_mtu = v,
            (11, Val::Ip(v)) => self.metrics_ip = v,
            (12, Val::Ip(v)) => self.admin_ip = v,
            (13, Val::Ip(v)) => self.ntp_ip = v,
            (14, Val::Ip(v)) => self.probe_ip = v,
            (15, Val::U16(v)) => self.probe_s = v,
            (16, Val::U64(v)) => self.time_floor = v,
            _ => {}
        }
    }

    /// Defaults, then every key found in flash (settings_load).
    pub fn load(store: &mut impl Store) -> Settings {
        let mut s = Settings::default();
        for (i, (key, kind)) in KEYS.iter().enumerate() {
            match kind {
                Kind::Ip => {
                    if let Some(v) = store.get_u32(Ns::Settings, key) {
                        s.write(i, Val::Ip(v));
                    }
                }
                Kind::U16 => {
                    if let Some(v) = store.get_u16(Ns::Settings, key) {
                        s.write(i, Val::U16(v));
                    }
                }
                Kind::U64 => {
                    if let Some(v) = store.get_u64(Ns::Settings, key) {
                        s.write(i, Val::U64(v));
                    }
                }
                Kind::Pub => {
                    let k = store.get_blob32(Ns::Settings, key);
                    s.have_peer_pub = k.is_some();
                    if let Some(k) = k {
                        s.wg_peer_pub = k;
                    }
                }
            }
        }
        if let Some(k) = store.get_blob32(Ns::Settings, PRIV_KEY_NAME) {
            s.wg_priv = k;
            s.have_priv = true;
        }
        s
    }

    /// Ok when everything needed to go on the network is present, else the first thing missing.
    pub fn complete(&self) -> Result<(), &'static str> {
        if self.eth_ip == 0 {
            Err("eth_ip")
        } else if self.eth_mask == 0 {
            Err("eth_mask")
        } else if self.wg_ep_ip == 0 {
            Err("wg_ep_ip")
        } else if !self.have_peer_pub {
            Err("wg_peer_pub")
        } else if !self.have_priv {
            Err("private key (genkey or setkey)")
        } else if self.time_floor == 0 {
            Err("time_floor")
        } else if self.tun_mtu < 576 || self.tun_mtu > 1420 {
            Err("tun_mtu")
        } else if self.eth_vlan > 4094 {
            Err("eth_vlan")
        } else {
            Ok(())
        }
    }

    fn key_index(key: &str) -> Option<usize> {
        KEYS.iter().position(|(k, _)| *k == key)
    }

    /// Parses and applies one key in memory. The private key is not settable here.
    pub fn set(&mut self, key: &str, val: &str) -> Result<(), SetError> {
        let i = Self::key_index(key).ok_or(SetError::UnknownKey)?;
        let kind = KEYS.get(i).map(|k| k.1).ok_or(SetError::UnknownKey)?;
        let v = match kind {
            Kind::Ip => Val::Ip(ip_parse(val).ok_or(SetError::BadValue)?),
            Kind::U16 => {
                let (v, n) = strtou(val.as_bytes(), 32);
                if n == 0 || n != val.len() || v > 65535 {
                    return Err(SetError::BadValue);
                }
                Val::U16(v as u16)
            }
            Kind::U64 => {
                let (v, n) = strtou(val.as_bytes(), 64);
                if n == 0 || n != val.len() {
                    return Err(SetError::BadValue);
                }
                Val::U64(v)
            }
            Kind::Pub => {
                self.wg_peer_pub = base64::decode32(val).ok_or(SetError::BadValue)?;
                self.have_peer_pub = true;
                Val::Pub
            }
        };
        self.write(i, v);
        Ok(())
    }

    /// Writes one already applied key to flash.
    pub fn persist(&self, key: &str, store: &mut impl Store) -> bool {
        let Some(i) = Self::key_index(key) else {
            return false;
        };
        match self.read(i) {
            Val::Ip(v) => store.set_u32(Ns::Settings, key, v),
            Val::U16(v) => store.set_u16(Ns::Settings, key, v),
            Val::U64(v) => store.set_u64(Ns::Settings, key, v),
            Val::Pub => store.set_blob32(Ns::Settings, key, &self.wg_peer_pub),
        }
    }

    /// settings_set: apply, then write. A failed write leaves the new value in memory, as in the C.
    pub fn set_stored(
        &mut self,
        key: &str,
        val: &str,
        store: &mut impl Store,
    ) -> Result<(), SetError> {
        self.set(key, val)?;
        if self.persist(key, store) {
            Ok(())
        } else {
            Err(SetError::Store)
        }
    }

    /// "key=value" for every public setting, in the order of settings_print.
    pub fn lines(&self) -> Lines<'_> {
        Lines { s: self, i: 0 }
    }

    pub fn has_private(&self) -> bool {
        self.have_priv
    }

    /// The private key for the code that needs it (the tunnel, the public-key derivation).
    pub fn private_bytes(&self) -> Option<&[u8; 32]> {
        self.have_priv.then_some(&self.wg_priv)
    }

    /// settings_set_priv: keeps the key in memory and writes it. Returns whether the write succeeded.
    pub fn set_private(&mut self, key: &[u8; 32], store: &mut impl Store) -> bool {
        self.wg_priv = *key;
        self.have_priv = store.set_blob32(Ns::Settings, PRIV_KEY_NAME, key);
        self.have_priv
    }

    /// settings_gen_priv: clamps the caller's 32 random bytes and stores them as the private key.
    pub fn gen_private(&mut self, mut random: [u8; 32], store: &mut impl Store) -> bool {
        random[0] &= 248;
        random[31] = (random[31] & 127) | 64;
        let ok = self.set_private(&random, store);
        random.fill(0);
        core::hint::black_box(&random);
        ok
    }
}

/// settings_hwm_load: the handshake-clock high-water mark, 0 when absent.
pub fn hwm_load(store: &mut impl Store) -> u64 {
    store.get_u64(Ns::Runtime, HWM_KEY_NAME).unwrap_or(0)
}

pub fn hwm_store(store: &mut impl Store, v: u64) -> bool {
    store.set_u64(Ns::Runtime, HWM_KEY_NAME, v)
}
