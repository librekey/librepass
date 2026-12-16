//! CSPRNG password generator (ported from zkv's headless CLI).

use crate::error::{Error, Result};

/// Characters that are easy to confuse visually; dropped when `avoid_ambiguous`.
const AMBIGUOUS_CHARS: &[u8] = b"0Oo1lI|5S2ZB8";

/// Safe visible symbols (no quotes/backslash/spaces, avoids shell/copy issues).
const SYMBOL_CHARS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.?/";

/// Generate a strong random password with the OS CSPRNG.
///
/// * `symbols = true` includes [`SYMBOL_CHARS`]; `false` is letters + digits.
/// * `avoid_ambiguous = true` removes [`AMBIGUOUS_CHARS`] from the pool.
/// * Rejection sampling avoids modulo bias.
/// * `length` must be in `4..=1024`.
pub fn generate_password(length: usize, symbols: bool, avoid_ambiguous: bool) -> Result<String> {
    if length < 4 {
        return Err(Error::Other("password length too short (min 4)".into()));
    }
    if length > 1024 {
        return Err(Error::Other("password length too long (max 1024)".into()));
    }

    let mut pool: Vec<u8> = Vec::with_capacity(26 * 2 + 10 + SYMBOL_CHARS.len());
    pool.extend(b'a'..=b'z');
    pool.extend(b'A'..=b'Z');
    pool.extend(b'0'..=b'9');
    if symbols {
        pool.extend_from_slice(SYMBOL_CHARS);
    }
    if avoid_ambiguous {
        pool.retain(|c| !AMBIGUOUS_CHARS.contains(c));
    }

    let pool_len = pool.len();
    let limit = 256 - (256 % pool_len);

    let mut out: Vec<u8> = Vec::with_capacity(length);
    let mut buf = vec![0u8; 64];
    let mut pos = buf.len();
    while out.len() < length {
        if pos >= buf.len() {
            getrandom::fill(&mut buf)
                .map_err(|e| Error::Other(format!("getrandom failed: {e}")))?;
            pos = 0;
        }
        let byte = buf[pos] as usize;
        pos += 1;
        if byte < limit {
            out.push(pool[byte % pool_len]);
        }
    }
    String::from_utf8(out).map_err(|e| Error::Other(format!("generated password not utf-8: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_length_and_charset() {
        let pw = generate_password(20, true, false).unwrap();
        assert_eq!(pw.len(), 20);
        assert!(pw.bytes().all(|b| b.is_ascii_graphic()));
        let alnum = generate_password(32, false, false).unwrap();
        assert!(alnum.bytes().all(|b| b.is_ascii_alphanumeric()));
    }

    #[test]
    fn avoid_ambiguous_drops_confusables() {
        for _ in 0..20 {
            let pw = generate_password(64, true, true).unwrap();
            assert!(!pw.bytes().any(|b| AMBIGUOUS_CHARS.contains(&b)), "{pw}");
        }
    }

    #[test]
    fn length_bounds_enforced() {
        assert!(generate_password(3, true, false).is_err());
        assert!(generate_password(1025, true, false).is_err());
        assert!(generate_password(4, true, false).is_ok());
    }

    #[test]
    fn two_runs_differ() {
        let a = generate_password(24, true, false).unwrap();
        let b = generate_password(24, true, false).unwrap();
        assert_ne!(a, b);
    }
}
