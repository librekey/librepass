//! Onboard PIN entry buffer with key handling (ported from `librekey-ui`).

use crate::board::keypad::Key;

/// Minimum PIN length enforced by CTAP2 / the core.
pub const MIN_PIN_LEN: usize = 4;
/// Maximum PIN length (CTAP2 limit).
pub const MAX_PIN_LEN: usize = 63;

/// Result of feeding a key event into [`PinEntry::handle_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinAction {
    /// Nothing changed and no action requested.
    None,
    /// The buffer changed (digit added, digit removed, cleared).
    Updated,
    /// `#` was pressed and the entry is long enough to submit.
    Submit,
    /// Entry was cancelled (long `#`).
    Cancel,
    /// `#` was pressed but fewer than [`MIN_PIN_LEN`] digits were entered.
    Incomplete,
}

/// Fixed-capacity PIN entry buffer. Zeroed on reset and on drop.
pub struct PinEntry {
    buf: [u8; MAX_PIN_LEN],
    len: u8,
}

impl PinEntry {
    pub const fn new() -> Self {
        Self {
            buf: [0u8; MAX_PIN_LEN],
            len: 0,
        }
    }

    fn wipe(&mut self) {
        for b in self.buf.iter_mut() {
            // SAFETY: plain byte write that the optimizer must keep.
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        self.len = 0;
    }

    pub fn reset(&mut self) {
        self.wipe();
    }

    pub fn len(&self) -> usize {
        self.len as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    /// Append an ASCII digit (`0..=9`). Honors the prompt's `max_len`
    /// (clamped to 4..=63). Returns true if the buffer changed.
    pub fn push_digit(&mut self, digit: u8, max_len: u8) -> bool {
        if digit > 9 {
            return false;
        }
        let cap = (max_len as usize).clamp(MIN_PIN_LEN, MAX_PIN_LEN);
        if self.len as usize >= cap {
            return false;
        }
        self.buf[self.len as usize] = b'0' + digit;
        self.len += 1;
        true
    }

    /// Remove the last digit. Returns true if something was removed.
    pub fn backspace(&mut self) -> bool {
        if self.len == 0 {
            return false;
        }
        self.len -= 1;
        let i = self.len as usize;
        unsafe { core::ptr::write_volatile(&mut self.buf[i], 0) };
        true
    }

    /// Wipe the whole entry. Returns true if it was non-empty.
    pub fn clear(&mut self) -> bool {
        let had = self.len > 0;
        self.wipe();
        had
    }

    /// True if the entry has at least [`MIN_PIN_LEN`] digits.
    pub fn can_submit(&self) -> bool {
        self.len as usize >= MIN_PIN_LEN
    }

    /// Feed a keypad event. `long` is true for [`crate::board::keypad::KeyEvent::LongPressed`].
    ///
    /// * digits: append (bounded by `max_len`)
    /// * `*` short: backspace
    /// * `*` long: clear all
    /// * `#` short: submit if long enough, otherwise [`PinAction::Incomplete`]
    /// * `#` long: cancel
    pub fn handle_key(&mut self, key: Key, long: bool, max_len: u8) -> PinAction {
        if long {
            return match key {
                Key::KStar => {
                    if self.clear() {
                        PinAction::Updated
                    } else {
                        PinAction::None
                    }
                }
                Key::KHash => PinAction::Cancel,
                _ => PinAction::None,
            };
        }
        match key {
            Key::KStar => {
                if self.backspace() {
                    PinAction::Updated
                } else {
                    PinAction::None
                }
            }
            Key::KHash => {
                if self.can_submit() {
                    PinAction::Submit
                } else {
                    PinAction::Incomplete
                }
            }
            other => match other.digit() {
                Some(d) => {
                    if self.push_digit(d, max_len) {
                        PinAction::Updated
                    } else {
                        PinAction::None
                    }
                }
                None => PinAction::None,
            },
        }
    }
}

impl Drop for PinEntry {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Default for PinEntry {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for PinEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PinEntry(<redacted>, len={})", self.len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(e: &mut PinEntry, s: &str) -> PinAction {
        let mut last = PinAction::None;
        for c in s.chars() {
            let k = Key::from_char(c).expect("pin key");
            last = e.handle_key(k, false, 8);
        }
        last
    }

    #[test]
    fn digits_append_and_backspace_removes() {
        let mut e = PinEntry::new();
        assert_eq!(e.handle_key(Key::K1, false, 8), PinAction::Updated);
        assert_eq!(e.handle_key(Key::K2, false, 8), PinAction::Updated);
        assert_eq!(e.bytes(), b"12");
        assert_eq!(e.handle_key(Key::KStar, false, 8), PinAction::Updated);
        assert_eq!(e.bytes(), b"1");
        assert_eq!(e.handle_key(Key::KStar, false, 8), PinAction::Updated);
        assert_eq!(e.handle_key(Key::KStar, false, 8), PinAction::None);
        assert!(e.is_empty());
    }

    #[test]
    fn submit_requires_min_length() {
        let mut e = PinEntry::new();
        assert_eq!(e.handle_key(Key::KHash, false, 8), PinAction::Incomplete);
        keys(&mut e, "123");
        assert_eq!(e.handle_key(Key::KHash, false, 8), PinAction::Incomplete);
        keys(&mut e, "4");
        assert_eq!(e.handle_key(Key::KHash, false, 8), PinAction::Submit);
        assert_eq!(e.bytes(), b"1234");
    }

    #[test]
    fn max_len_is_enforced() {
        let mut e = PinEntry::new();
        keys(&mut e, "1234");
        assert_eq!(e.handle_key(Key::K5, false, 4), PinAction::None);
        assert_eq!(e.bytes(), b"1234");
        // max_len below MIN_PIN_LEN is clamped up to MIN_PIN_LEN.
        let mut e2 = PinEntry::new();
        keys(&mut e2, "1234");
        assert_eq!(e2.handle_key(Key::K5, false, 2), PinAction::None);
    }

    #[test]
    fn long_star_clears_and_long_hash_cancels() {
        let mut e = PinEntry::new();
        keys(&mut e, "1234");
        assert_eq!(e.handle_key(Key::KStar, true, 8), PinAction::Updated);
        assert!(e.is_empty());
        assert_eq!(e.handle_key(Key::KStar, true, 8), PinAction::None);
        keys(&mut e, "12");
        assert_eq!(e.handle_key(Key::KHash, true, 8), PinAction::Cancel);
    }

    #[test]
    fn reset_zeroes_buffer() {
        let mut e = PinEntry::new();
        keys(&mut e, "9876");
        e.reset();
        assert!(e.is_empty());
        assert_eq!(e.len(), 0);
    }
}
