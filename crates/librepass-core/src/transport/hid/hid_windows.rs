//! Windows virtual HID backend.
//!
//! Windows has no user-mode API for creating arbitrary virtual HID devices:
//! the Virtual HID Framework (VHF) is a kernel-mode driver framework and
//! drivers must be signed. LibrePass therefore does not pretend to offer a
//! browser-visible HID device on Windows; see `docs/platforms.md` for the
//! roadmap (a signed VHF bridge driver) and use the TCP transport or the CLI
//! WebAuthn simulation in the meantime.

use super::VirtualHid;
use crate::error::Error;

pub fn availability() -> Result<&'static str, String> {
    Err(
        "Windows has no user-mode virtual HID API; exposing a virtual FIDO HID device requires a signed \
         Virtual HID Framework (VHF) kernel driver (see docs/platforms.md). Use `librepass run --transport tcp` \
         or the `librepass register` / `login` simulation instead."
            .to_string(),
    )
}

pub fn open() -> Result<Box<dyn VirtualHid>, Error> {
    Err(Error::Unsupported(availability().unwrap_err()))
}