//! `otpauth://` URI parsing (extracts the base32 secret).
//!
//! Ported from zkv's CLI layer; pure string parsing, no extra dependencies.

use crate::error::{Error, Result};

/// Parse `otpauth://totp/<label>?secret=<BASE32>&...` and return the secret.
///
/// * Must start with `otpauth://`.
/// * Must carry a non-empty `secret=` query parameter.
/// * Performs a minimal `%XX` percent-decode of the secret value.
pub fn parse_otpauth(uri: &str) -> Result<String> {
    let rest = uri
        .strip_prefix("otpauth://")
        .ok_or_else(|| Error::Other("otpauth: uri must start with 'otpauth://'".into()))?;
    let query = match rest.split_once('?') {
        Some((_, q)) => q,
        None => {
            return Err(Error::Other(
                "otpauth: uri missing '?' (no query / no secret)".into(),
            ));
        }
    };
    let query = query.split('#').next().unwrap_or(query);
    for pair in query.split('&') {
        if let Some(val) = pair.strip_prefix("secret=") {
            let decoded = percent_decode_minimal(val);
            if decoded.is_empty() {
                return Err(Error::Other("otpauth: empty secret".into()));
            }
            return Ok(decoded);
        }
    }
    Err(Error::Other(
        "otpauth: uri missing 'secret=' parameter".into(),
    ))
}

/// Resolve user input into a base32 TOTP secret: a full `otpauth://` URI is
/// parsed, anything else is treated as a raw base32 secret (whitespace kept,
/// `totp.rs` normalizes it).
pub fn resolve_totp_secret(input: &str) -> Result<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(Error::Other("no totp secret".into()));
    }
    if trimmed.starts_with("otpauth://") {
        parse_otpauth(trimmed)
    } else {
        Ok(trimmed.to_string())
    }
}

fn percent_decode_minimal(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_digit(bytes[i + 1]), hex_digit(bytes[i + 2]))
        {
            out.push(h * 16 + l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_full_uri() {
        let uri = "otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";
        assert_eq!(parse_otpauth(uri).unwrap(), "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn parse_percent_encoded_secret() {
        let uri = "otpauth://totp/x?issuer=a&secret=ABC%44EFG&digits=6";
        assert_eq!(parse_otpauth(uri).unwrap(), "ABCDEFG");
    }

    #[test]
    fn rejects_missing_secret_or_scheme() {
        assert!(parse_otpauth("https://example.com").is_err());
        assert!(parse_otpauth("otpauth://totp/x?issuer=Example").is_err());
        assert!(parse_otpauth("otpauth://totp/x?secret=").is_err());
        assert!(parse_otpauth("otpauth://totp/x").is_err());
    }

    #[test]
    fn resolve_accepts_raw_secret() {
        assert_eq!(
            resolve_totp_secret("  JBSWY3DPEHPK3PXP ").unwrap(),
            "JBSWY3DPEHPK3PXP"
        );
        assert!(resolve_totp_secret("   ").is_err());
    }
}
