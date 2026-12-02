#![allow(dead_code)]
use ltegw_app::console::{self, Console, Event};
use ltegw_app::settings::{Ns, Settings, Store};
use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq)]
pub enum V {
    U16(u16),
    U32(u32),
    U64(u64),
    B(Vec<u8>),
}

#[derive(Default)]
pub struct MemStore {
    pub map: HashMap<(String, String), V>,
    pub fail_writes: bool,
    pub writes: usize,
}

impl MemStore {
    fn k(ns: Ns, key: &str) -> (String, String) {
        (ns.name().to_string(), key.to_string())
    }
    fn put(&mut self, ns: Ns, key: &str, v: V) -> bool {
        if self.fail_writes {
            return false;
        }
        self.writes += 1;
        self.map.insert(Self::k(ns, key), v);
        true
    }
}

impl Store for MemStore {
    fn get_u16(&mut self, ns: Ns, key: &str) -> Option<u16> {
        match self.map.get(&Self::k(ns, key)) {
            Some(V::U16(v)) => Some(*v),
            _ => None,
        }
    }
    fn get_u32(&mut self, ns: Ns, key: &str) -> Option<u32> {
        match self.map.get(&Self::k(ns, key)) {
            Some(V::U32(v)) => Some(*v),
            _ => None,
        }
    }
    fn get_u64(&mut self, ns: Ns, key: &str) -> Option<u64> {
        match self.map.get(&Self::k(ns, key)) {
            Some(V::U64(v)) => Some(*v),
            _ => None,
        }
    }
    fn get_blob32(&mut self, ns: Ns, key: &str) -> Option<[u8; 32]> {
        match self.map.get(&Self::k(ns, key)) {
            Some(V::B(v)) => v.as_slice().try_into().ok(),
            _ => None,
        }
    }
    fn set_u16(&mut self, ns: Ns, key: &str, v: u16) -> bool {
        self.put(ns, key, V::U16(v))
    }
    fn set_u32(&mut self, ns: Ns, key: &str, v: u32) -> bool {
        self.put(ns, key, V::U32(v))
    }
    fn set_u64(&mut self, ns: Ns, key: &str, v: u64) -> bool {
        self.put(ns, key, V::U64(v))
    }
    fn set_blob32(&mut self, ns: Ns, key: &str, v: &[u8; 32]) -> bool {
        self.put(ns, key, V::B(v.to_vec()))
    }
}

/// Stand-in for the WireGuard crate's derivation: easy to tell from the private key.
pub fn fake_pub(k: &[u8; 32]) -> [u8; 32] {
    let mut p = *k;
    for b in &mut p {
        *b = !*b;
    }
    p
}

/// What the firmware does with the console, with the C's printed text.
pub struct Sim {
    pub console: Console,
    pub settings: Settings,
    pub store: MemStore,
    pub running: bool,
    pub out: String,
    pub actions: Vec<String>,
    pub random: [u8; 32],
}

impl Sim {
    pub fn new() -> Sim {
        let mut s = Sim {
            console: Console::new(),
            settings: Settings::default(),
            store: MemStore::default(),
            running: false,
            out: String::new(),
            actions: Vec::new(),
            random: [7; 32],
        };
        s.out.push_str(s.console.prompt());
        s
    }

    fn pubkey(&self) -> Option<[u8; 32]> {
        self.settings.private_bytes().map(fake_pub)
    }

    pub fn feed_byte(&mut self, b: u8) {
        let f = self.console.feed(b);
        let echo = f.echo;
        let ev = f.event;
        self.out
            .push_str(std::str::from_utf8(echo.as_bytes()).unwrap());
        let none = matches!(ev, Event::None);
        let mut pubkey_after = false;
        let mut print = String::new();
        let mut show_now = false;
        let mut status_now = false;
        match ev {
            Event::None | Event::Empty => {}
            Event::Print(t) => print.push_str(t),
            Event::Show => show_now = true,
            Event::Set { key, value } => {
                let r = self.settings.set_stored(key, value, &mut self.store);
                print.push_str(console::set_reply(&r));
            }
            Event::GenKey { replace } => {
                if self.settings.has_private() && !replace {
                    print.push_str(console::GENKEY_EXISTS);
                } else if self.settings.gen_private(self.random, &mut self.store) {
                    print.push_str(console::OK);
                    pubkey_after = true;
                } else {
                    print.push_str(console::GENKEY_FLASH);
                }
            }
            Event::SetPrivate(k) => {
                if self.settings.set_private(k.as_bytes(), &mut self.store) {
                    print.push_str(console::KEY_OK);
                    pubkey_after = true;
                } else {
                    print.push_str(console::KEY_ERROR);
                }
            }
            Event::Pubkey => pubkey_after = true,
            Event::Status => status_now = true,
            Event::Reboot => self.actions.push("reboot".into()),
            Event::Wipe => {
                self.actions.push("wipe".into());
                print.push_str(console::WIPE_OK);
            }
        }
        self.out.push_str(&print);
        if show_now {
            let p = self.pubkey();
            let mut o = String::new();
            console::show(&self.settings, p.as_ref(), &mut |t| o.push_str(t));
            self.out.push_str(&o);
        }
        if pubkey_after {
            let p = self.pubkey();
            let mut o = String::new();
            console::pubkey_text(p.as_ref(), &mut |t| o.push_str(t));
            self.out.push_str(&o);
        }
        if status_now {
            if self.running {
                self.actions.push("status".into());
            } else {
                let mut o = String::new();
                console::status_not_running(&self.settings, &mut |t| o.push_str(t));
                self.out.push_str(&o);
            }
        }
        if !none {
            self.out.push_str(self.console.prompt());
        }
    }

    pub fn feed(&mut self, s: &[u8]) {
        for b in s {
            self.feed_byte(*b);
        }
    }
}

/// xorshift64*
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}
