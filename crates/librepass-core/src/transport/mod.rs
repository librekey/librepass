//! Long-running transports that expose the authenticator to other processes.
//!
//! * [`tcp`] — CTAPHID over TCP (64-byte report frames). Works identically on
//!   Linux, macOS and Windows.
//! * [`hid`] — user-space virtual FIDO HID device: Linux `uhid` and macOS
//!   `IOHIDUserDevice` (entitlement-gated). Windows has no user-mode virtual
//!   HID API; see `docs/platforms.md`.

pub mod hid;
pub mod tcp;