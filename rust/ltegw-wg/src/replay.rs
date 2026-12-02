//! Receive counter window, the same algorithm and size as the Linux kernel on 64-bit hosts.

use crate::REJECT_AFTER_MESSAGES;

const WORD_BITS: u64 = 64;
const WORDS: usize = 128;
const TOTAL_BITS: u64 = WORDS as u64 * WORD_BITS;
/// Packets this far behind the newest one are still accepted once.
pub const WINDOW: u64 = TOTAL_BITS - WORD_BITS;

pub(crate) struct Window {
    /// Greatest accepted counter plus one; 0 before the first packet.
    next: u64,
    bits: [u64; WORDS],
}

impl Window {
    pub(crate) const fn new() -> Self {
        Window {
            next: 0,
            bits: [0; WORDS],
        }
    }

    pub(crate) fn reset(&mut self) {
        self.next = 0;
        self.bits = [0; WORDS];
    }

    /// Call only for an authenticated packet. Returns false for a replay, a packet too old for
    /// the window, or a counter at or above REJECT_AFTER_MESSAGES.
    pub(crate) fn check_and_set(&mut self, counter: u64) -> bool {
        if counter >= REJECT_AFTER_MESSAGES || self.next > REJECT_AFTER_MESSAGES {
            return false;
        }
        let c = counter + 1;
        if WINDOW + c < self.next {
            return false;
        }
        let index = c / WORD_BITS;
        if c > self.next {
            let current = self.next / WORD_BITS;
            let top = (index - current).min(WORDS as u64);
            for i in 1..=top {
                let w = ((current + i) % WORDS as u64) as usize;
                if let Some(word) = self.bits.get_mut(w) {
                    *word = 0;
                }
            }
            self.next = c;
        }
        let bit = 1u64 << (c % WORD_BITS);
        match self.bits.get_mut((index % WORDS as u64) as usize) {
            Some(word) if *word & bit == 0 => {
                *word |= bit;
                true
            }
            _ => false,
        }
    }

    #[cfg(test)]
    pub(crate) fn snapshot(&self, v: &mut std::vec::Vec<u8>) {
        v.extend_from_slice(&self.next.to_le_bytes());
        for w in self.bits {
            v.extend_from_slice(&w.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_order_and_duplicates() {
        let mut w = Window::new();
        for c in 0..20_000 {
            assert!(w.check_and_set(c));
            assert!(!w.check_and_set(c));
        }
    }

    #[test]
    fn out_of_order_within_window() {
        let mut w = Window::new();
        assert!(w.check_and_set(WINDOW + 100));
        // The oldest counter still inside the window, and the one just outside.
        assert!(w.check_and_set(100));
        assert!(!w.check_and_set(100));
        assert!(!w.check_and_set(99));
        for c in (101..WINDOW + 100).rev() {
            assert!(w.check_and_set(c), "{c}");
        }
        for c in 100..=WINDOW + 100 {
            assert!(!w.check_and_set(c), "{c}");
        }
    }

    #[test]
    fn window_is_at_least_2048() {
        const { assert!(WINDOW >= 2048) };
        assert_eq!(WINDOW, 8128);
    }

    #[test]
    fn large_jump_clears_old_bits() {
        let mut w = Window::new();
        for c in 0..64 {
            assert!(w.check_and_set(c));
        }
        assert!(w.check_and_set(1_000_000));
        assert!(!w.check_and_set(63));
        // Counters that map to the same bits as the old ones are fresh.
        assert!(w.check_and_set(1_000_000 - 64));
        assert!(w.check_and_set(1_000_000 - 1));
        assert!(!w.check_and_set(1_000_000 - 1));
    }

    #[test]
    fn zero_first_then_reordered() {
        let mut w = Window::new();
        assert!(w.check_and_set(5));
        assert!(w.check_and_set(0));
        assert!(w.check_and_set(3));
        assert!(!w.check_and_set(0));
        assert!(!w.check_and_set(5));
    }

    #[test]
    fn reject_after_messages() {
        let mut w = Window::new();
        assert!(!w.check_and_set(REJECT_AFTER_MESSAGES));
        assert!(!w.check_and_set(u64::MAX));
        assert!(w.check_and_set(REJECT_AFTER_MESSAGES - 1));
        assert!(!w.check_and_set(REJECT_AFTER_MESSAGES - 1));
        // As in the kernel, older counters inside the window are still taken at the limit.
        assert!(w.check_and_set(REJECT_AFTER_MESSAGES - 2));
        assert!(!w.check_and_set(REJECT_AFTER_MESSAGES));
    }
}
