//! A settings change carried inside a signed image, for a board nobody can reach with a serial cable. It takes effect
//! only while the image is on trial, so a change that cuts the board off is undone by the rollback, and it is written
//! to storage when the image is confirmed.
#![forbid(unsafe_code)]

use ltegw_app::settings::{Settings, Store};

/// Longest change text taken from the image.
pub const MAX: usize = 256;

#[derive(Clone)]
pub struct Change {
    text: [u8; MAX],
    len: usize,
}

pub enum Parsed {
    /// An unknown key, a bad value or a line without `=`: nothing is applied.
    Bad,
    /// The stored settings already hold every value.
    Same,
    /// The stored settings with the change applied.
    Differs(Settings),
}

fn same(a: &Settings, b: &Settings) -> bool {
    let (mut x, mut y) = (a.lines(), b.lines());
    loop {
        match (x.next(), y.next()) {
            (None, None) => return true,
            (Some(p), Some(q)) if p.as_str() == q.as_str() => {}
            _ => return false,
        }
    }
}

impl Change {
    /// `raw` is `key=value` lines; blank lines and lines starting with `#` are skipped. None when there is nothing,
    /// when it is too long or when it is not text.
    pub fn new(raw: &[u8]) -> Option<Change> {
        let s = core::str::from_utf8(raw).ok()?;
        let mut text = [0u8; MAX];
        text.get_mut(..raw.len())?.copy_from_slice(raw);
        let c = Change {
            text,
            len: raw.len(),
        };
        (s.len() == raw.len() && c.pairs().next().is_some()).then_some(c)
    }

    fn pairs(&self) -> impl Iterator<Item = Option<(&str, &str)>> {
        let s = self
            .text
            .get(..self.len)
            .and_then(|t| core::str::from_utf8(t).ok())
            .unwrap_or("");
        s.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.split_once('=').map(|(k, v)| (k.trim(), v.trim())))
    }

    /// The lines that change something, for the log.
    pub fn lines(&self) -> impl Iterator<Item = (&str, &str)> {
        self.pairs().flatten()
    }

    pub fn apply(&self, stored: &Settings) -> Parsed {
        let mut next = stored.clone();
        for pair in self.pairs() {
            let Some((k, v)) = pair else {
                return Parsed::Bad;
            };
            if next.set(k, v).is_err() {
                return Parsed::Bad;
            }
        }
        if same(&next, stored) {
            Parsed::Same
        } else {
            Parsed::Differs(next)
        }
    }

    /// Writes the changed keys from `now`. If any write fails, puts the values of `old` back and reports false.
    pub fn store(&self, now: &Settings, old: &Settings, store: &mut impl Store) -> bool {
        if self.lines().all(|(k, _)| now.persist(k, store)) {
            return true;
        }
        for (k, _) in self.lines() {
            old.persist(k, store);
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_compares() {
        let stored = Settings::default();
        assert!(Change::new(b"").is_none());
        assert!(Change::new(b"# only a comment\n\n").is_none());
        assert!(Change::new(&[b'a'; MAX + 1]).is_none());
        assert!(Change::new(&[0xff, b'=', b'1']).is_none());
        let c = Change::new(b"# move\nprobe_s = 77\n\neth_vlan=75\n").unwrap();
        assert_eq!(
            c.lines().collect::<Vec<_>>(),
            [("probe_s", "77"), ("eth_vlan", "75")]
        );
        let Parsed::Differs(next) = c.apply(&stored) else {
            panic!("expected a difference");
        };
        assert!(matches!(c.apply(&next), Parsed::Same));
        for bad in ["nosuchkey=1", "probe_s=abc", "probe_s"] {
            assert!(matches!(
                Change::new(bad.as_bytes()).unwrap().apply(&stored),
                Parsed::Bad
            ));
        }
    }
}
