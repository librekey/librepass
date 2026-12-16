//! User-space virtual FIDO HID device.
//!
//! The authenticator exposes the standard CTAPHID HID interface (usage page
//! `0xF1D0`, usage `0x01`, 64-byte input/output reports, no report IDs) as a
//! virtual device so browsers and `libfido2` can discover it like a USB key.
//!
//! Platform backends:
//!
//! | OS      | Backend                         | Status |
//! |---------|---------------------------------|--------|
//! | Linux   | `/dev/uhid`                     | works (needs root or a udev rule for `/dev/uhid`) |
//! | macOS   | `IOHIDUserDevice` (IOKit)       | requires Apple-issued entitlement `com.apple.developer.hid.virtual.device` |
//! | Windows | none (needs signed VHF driver)  | unsupported — use the TCP transport |

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::device::{Device, translate_report};
use crate::error::Error;

/// pid.codes open-source VID (same namespace as LibreKey).
pub const VENDOR_ID: u16 = 0x1209;
/// Development placeholder PID for the software authenticator.
pub const PRODUCT_ID: u16 = 0x0003;
pub const DEVICE_NAME: &str = "LibrePass Virtual Passkey";
pub const MANUFACTURER: &str = "LibrePass";

/// FIDO CTAPHID report descriptor: usage page 0xF1D0, usage 0x01, 64-byte
/// input and output reports, no report IDs. Identical to the LibreKey
/// hardware descriptor.
pub const HID_REPORT_DESCRIPTOR: &[u8] = &[
    0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance 0xF1D0)
    0x09, 0x01, // Usage (CTAPHID 0x01)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x20, //   Usage (Input Report Data 0x20)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8 bits)
    0x95, 0x40, //   Report Count (64)
    0x81, 0x02, //   Input (Data, Var, Abs)
    0x09, 0x21, //   Usage (Output Report Data 0x21)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8 bits)
    0x95, 0x40, //   Report Count (64)
    0x91, 0x02, //   Output (Data, Var, Abs)
    0xC0, // End Collection
];

/// A virtual HID device that exchanges 64-byte CTAPHID reports with the host.
pub trait VirtualHid {
    /// Wait up to `timeout` for an OUTPUT report from the host.
    fn recv_output(&mut self, timeout: Duration) -> Result<Option<[u8; 64]>, Error>;
    /// Deliver an INPUT report to the host.
    fn send_input(&mut self, report: &[u8; 64]) -> Result<(), Error>;
    /// Backend identifier for logging.
    fn backend_name(&self) -> &'static str;
}

#[cfg(target_os = "linux")]
mod hid_linux;
#[cfg(target_os = "macos")]
mod hid_macos;
#[cfg(target_os = "windows")]
mod hid_windows;

/// Whether this platform offers a usable user-space virtual HID backend, and
/// its name / caveats. A returned `Err` is a human-readable explanation.
pub fn availability() -> Result<&'static str, String> {
    #[cfg(target_os = "linux")]
    {
        Ok("linux-uhid (/dev/uhid; needs root or a udev rule)")
    }
    #[cfg(target_os = "macos")]
    {
        hid_macos::availability()
    }
    #[cfg(target_os = "windows")]
    {
        hid_windows::availability()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(format!(
            "no virtual HID backend for {}; use --transport tcp",
            std::env::consts::OS
        ))
    }
}

/// Try to actually open the virtual HID device. Returns the backend name on
/// success or a human-readable reason on failure (usable for diagnostics).
pub fn probe() -> Result<&'static str, String> {
    match open() {
        Ok(device) => Ok(device.backend_name()),
        Err(e) => Err(e.to_string()),
    }
}

/// Open the platform's virtual HID device.
pub fn open() -> Result<Box<dyn VirtualHid>, Error> {
    #[cfg(target_os = "linux")]
    {
        hid_linux::open()
    }
    #[cfg(target_os = "macos")]
    {
        hid_macos::open()
    }
    #[cfg(target_os = "windows")]
    {
        hid_windows::open()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(Error::Unsupported(format!(
            "no virtual HID backend for {}; use --transport tcp",
            std::env::consts::OS
        )))
    }
}

/// Pump host OUTPUT reports into the device and device responses back to the
/// host until `shutdown` is set.
pub fn run<P: librekey_core::platform::Platform>(
    device: &mut Device<P>,
    hid: &mut dyn VirtualHid,
    shutdown: &AtomicBool,
) -> Result<(), Error> {
    while !shutdown.load(Ordering::Relaxed) {
        if let Some(mut report) = hid.recv_output(Duration::from_millis(5))? {
            // OS HID stacks speak standard CTAPHID (INIT = 0x86, ...).
            translate_report(&mut report);
            device.feed_packet(&report);
        }
        for mut report in device.poll() {
            translate_report(&mut report);
            hid.send_input(&report)?;
        }
    }
    Ok(())
}
