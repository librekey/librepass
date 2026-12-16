//! Error types for LibrePass.

use std::io;

/// Top-level error returned by LibrePass host operations.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error(transparent)]
    Device(#[from] DeviceError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("{0}")]
    Unsupported(String),
    #[error("protocol error: {0}")]
    Protocol(String),
}

/// Errors from the encrypted file vault.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault is encrypted; a passphrase is required (set LIBREPASS_PASSPHRASE or pass --passphrase)")]
    PassphraseRequired,
    #[error("vault decryption failed: wrong passphrase or corrupted vault")]
    DecryptFailed,
    #[error("vault format is invalid: {0}")]
    Format(String),
    #[error("vault snapshot too large: {size} bytes exceeds capacity {capacity} bytes")]
    TooLarge { size: usize, capacity: usize },
    #[error("vault is already encrypted")]
    AlreadyEncrypted,
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("random source failed: {0}")]
    Random(String),
}

/// Errors from the CTAPHID/CTAP2 device layer.
#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    /// The device answered with a CTAPHID ERROR / CTAP status byte.
    #[error("CTAP error 0x{code:02x} ({name}){context}")]
    Ctap {
        code: u8,
        name: &'static str,
        context: String,
    },
    #[error("malformed device response: {0}")]
    Protocol(String),
    #[error("timed out waiting for the device response")]
    Timeout,
}

impl DeviceError {
    pub fn ctap(code: u8, context: impl Into<String>) -> Self {
        let context = context.into();
        let context = if context.is_empty() {
            String::new()
        } else {
            format!(": {context}")
        };
        DeviceError::Ctap {
            code,
            name: ctap_error_name(code),
            context,
        }
    }
}

/// Human-readable names for CTAP2/CTAPHID status codes (CTAP 2.1 §8.2).
pub fn ctap_error_name(code: u8) -> &'static str {
    match code {
        0x00 => "CTAP2_OK",
        0x01 => "CTAP2_ERR_INVALID_COMMAND",
        0x02 => "CTAP2_ERR_INVALID_PARAMETER",
        0x03 => "CTAP2_ERR_INVALID_LENGTH",
        0x04 => "CTAP2_ERR_INVALID_SEQ",
        0x05 => "CTAP2_ERR_TIMEOUT",
        0x06 => "CTAP2_ERR_CHANNEL_BUSY",
        0x0A => "CTAP2_ERR_LOCK_REQUIRED",
        0x0B => "CTAP2_ERR_INVALID_CHANNEL",
        0x11 => "CTAP2_ERR_CBOR_UNEXPECTED_TYPE",
        0x12 => "CTAP2_ERR_INVALID_CBOR",
        0x14 => "CTAP2_ERR_MISSING_PARAMETER",
        0x15 => "CTAP2_ERR_LIMIT_EXCEEDED",
        0x16 => "CTAP2_ERR_UNSUPPORTED_EXTENSION",
        0x19 => "CTAP2_ERR_CREDENTIAL_EXCLUDED",
        0x21 => "CTAP2_ERR_PROCESSING",
        0x22 => "CTAP2_ERR_INVALID_CREDENTIAL",
        0x23 => "CTAP2_ERR_USER_ACTION_PENDING",
        0x24 => "CTAP2_ERR_OPERATION_PENDING",
        0x25 => "CTAP2_ERR_NO_OPERATIONS",
        0x26 => "CTAP2_ERR_UNSUPPORTED_ALGORITHM",
        0x27 => "CTAP2_ERR_OPERATION_DENIED",
        0x28 => "CTAP2_ERR_KEY_STORE_FULL",
        0x2B => "CTAP2_ERR_UNSUPPORTED_OPTION",
        0x2C => "CTAP2_ERR_INVALID_OPTION",
        0x2D => "CTAP2_ERR_KEEPALIVE_CANCEL",
        0x2E => "CTAP2_ERR_NO_CREDENTIALS",
        0x2F => "CTAP2_ERR_USER_ACTION_TIMEOUT",
        0x30 => "CTAP2_ERR_NOT_ALLOWED",
        0x31 => "CTAP2_ERR_PIN_INVALID",
        0x32 => "CTAP2_ERR_PIN_BLOCKED",
        0x33 => "CTAP2_ERR_PIN_AUTH_INVALID",
        0x34 => "CTAP2_ERR_PIN_AUTH_BLOCKED",
        0x35 => "CTAP2_ERR_PIN_NOT_SET",
        0x36 => "CTAP2_ERR_PIN_REQUIRED",
        0x37 => "CTAP2_ERR_PIN_POLICY_VIOLATION",
        0x38 => "CTAP2_ERR_PIN_TOKEN_EXPIRED",
        0x39 => "CTAP2_ERR_REQUEST_TOO_LARGE",
        0x3A => "CTAP2_ERR_ACTION_TIMEOUT",
        0x3B => "CTAP2_ERR_UP_REQUIRED",
        0x3C => "CTAP2_ERR_UV_BLOCKED",
        0x3D => "CTAP2_ERR_INTEGRITY_FAILURE",
        0x3E => "CTAP2_ERR_INVALID_SUBCOMMAND",
        0x3F => "CTAP2_ERR_UV_INVALID",
        0x40 => "CTAP2_ERR_UNAUTHORIZED_PERMISSION",
        0x7F => "CTAP2_ERR_OTHER",
        _ => "CTAP2_ERR_UNKNOWN",
    }
}