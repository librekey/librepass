//! `librepass-vault` — encrypted personal item vault for LibrePass.
//!
//! Ported from the storage core of [zkv](https://github.com/Liangdi/zkv)
//! (MIT): passwords, notes, cards and other templated items with FTS5 search,
//! TOTP codes and a password generator. The `.zkv` container format
//! (`Argon2id` + `XChaCha20-Poly1305` over an encrypted SQLite blob) is kept
//! byte-for-byte compatible, so existing `.zkv` files can be opened directly.
//!
//! This crate deliberately carries **no UI** (no ratatui/TUI, no passphrase
//! agent). The GPUI desktop app and the CLI drive it through the high-level
//! [`Vault`] handle or the layer modules:
//!
//! * [`crypto`] — Argon2id key derivation + XChaCha20-Poly1305 AEAD;
//! * [`vault`] — `.zkv` header, create/unlock/save/change-passphrase;
//! * [`db`] — in-memory SQLite database (FTS5 + legacy data migration);
//! * [`model`] — `Item`, `Field`, `FieldKind`, 8 built-in templates;
//! * [`store`] / [`search`] — item CRUD and FTS/field filtering;
//! * [`totp`] — RFC 6238 codes (HMAC-SHA1, 30 s, 6 digits);
//! * [`password`] — CSPRNG password generator;
//! * [`otpauth`] — `otpauth://` URI parsing;
//! * [`clipboard`] — system clipboard copy with delayed auto-clear.

pub mod clipboard;
pub mod crypto;
pub mod db;
pub mod error;
pub mod model;
pub mod otpauth;
pub mod password;
pub mod search;
pub mod session;
pub mod store;
#[cfg(test)]
pub mod test_support;
pub mod totp;
pub mod vault;

pub use error::{Error, Result};
pub use session::Vault;
