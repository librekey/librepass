//! Unified error type for the vault crate (L0).

/// Crate-wide `Result` alias.
pub type Result<T> = std::result::Result<T, Error>;

/// Unified error type shared by every module in this crate.
#[derive(thiserror::Error, Debug)]
pub enum Error {
    /// Failure in a cryptographic primitive (Argon2 derivation, AEAD setup).
    #[error("crypto error: {0}")]
    Crypto(String),

    /// Wrong passphrase: AEAD (Poly1305) authentication failed.
    #[error("bad passphrase or corrupted data (authentication failed)")]
    BadPassphrase,

    /// Structural damage: bad magic/version, short file, ...
    #[error("corrupt file: {0}")]
    CorruptFile(String),

    /// SQLite error.
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    /// JSON (de)serialization error.
    #[error("serialization error: {0}")]
    Serialize(#[from] serde_json::Error),

    /// Filesystem error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Any other error.
    #[error("{0}")]
    Other(String),
}
