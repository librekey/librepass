//! LibrePass host core: a cross-platform **software passkey authenticator**
//! that reuses the portable FIDO2/CTAP2 protocol core of the sibling
//! [`librekey-core`](https://github.com/) project.
//!
//! Layers:
//!
//! * [`vault`] — encrypted, atomic file-backed [`librekey_core::storage::Storage`];
//! * [`platform`] — OS randomness + user-presence policy for the desktop;
//! * [`device`] — drives the CTAPHID/CTAP2 [`librekey_core::Authenticator`] over
//!   an in-memory 64-byte-report "cable";
//! * [`webauthn`] — high-level WebAuthn simulation (register / authenticate /
//!   verify) that turns CTAP2 responses into browser-shaped JSON;
//! * [`transport`] — long-running bridges that expose the authenticator to the
//!   outside world: CTAPHID over TCP on every OS, plus user-space virtual HID
//!   (Linux `uhid`, macOS `IOHIDUserDevice`) where the OS allows it.

pub mod cbor;
pub mod config;
pub mod device;
pub mod error;
pub mod info;
pub mod platform;
pub mod transport;
pub mod vault;
pub mod webauthn;

pub use device::Device;
pub use error::{DeviceError, Error, VaultError};
pub use platform::{DesktopPlatform, PresenceMode, PresenceSignal};
pub use vault::FileStorage;

pub use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

/// Encode bytes as unpadded base64url (the encoding used by WebAuthn JSON).
pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decode base64url, tolerating trailing `=` padding.
pub fn b64url_decode(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('='))
}

/// Decode a credential ID given as hex or base64url.
pub fn decode_id(s: &str) -> Result<Vec<u8>, String> {
    if let Ok(bytes) = hex::decode(s) {
        return Ok(bytes);
    }
    b64url_decode(s).map_err(|_| format!("not a valid hex or base64url identifier: {s}"))
}