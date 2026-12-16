//! Linux user-space HID backend using `/dev/uhid`.
//!
//! The event layout lives in [`super::uhid_wire`], a pure codec covered by
//! host-independent unit tests. This file only performs `/dev/uhid` I/O:
//!
//! * open `/dev/uhid`, emit `UHID_CREATE2` describing a FIDO HID device;
//! * wait for host events with `poll(2)`; `UHID_OUTPUT` reports are returned
//!   to the CTAPHID stack, `UHID_GET_REPORT` / `UHID_SET_REPORT` requests are
//!   answered with an error reply so callers (`hidraw` ioctls, the HID core)
//!   never block, and `UHID_START` / `STOP` / `OPEN` / `CLOSE` are noted and
//!   skipped;
//! * replies are delivered as `UHID_INPUT2` events;
//! * `UHID_DESTROY` is emitted on drop.
//!
//! Short writes are zero-extended by the kernel, so only the meaningful
//! prefix of each event is written.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use super::uhid_wire::{self, Create2, HostEvent, UHID_EVENT_SIZE, UHID_OUTPUT_REPORT};
use super::{DEVICE_NAME, HID_REPORT_DESCRIPTOR, PRODUCT_ID, VENDOR_ID, VirtualHid};
use crate::error::Error;

const UHID_PATH: &str = "/dev/uhid";

/// `EIO` as returned in `err` fields of UHID reply structs.
const EIO: u16 = 5;

/// Virtual FIDO HID device backed by `/dev/uhid`.
pub struct UhidDevice {
    file: File,
    read_buf: Vec<u8>,
}

impl UhidDevice {
    pub fn open() -> Result<Self, Error> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(UHID_PATH)
            .map_err(|e| {
                let hint = match e.kind() {
                    ErrorKind::PermissionDenied => {
                        "your user cannot access /dev/uhid: install the udev rule from \
                         packaging/linux/70-librepass.rules (and run `udevadm control --reload-rules \
                         && udevadm trigger`), add your user to the `plugdev` group, or run as root \
                         (see docs/platforms.md)"
                    }
                    ErrorKind::NotFound => {
                        "/dev/uhid is missing: the kernel needs CONFIG_UHID (uhid module loaded)"
                    }
                    _ => "check that the kernel provides CONFIG_UHID and that the device node is usable",
                };
                let msg = format!("cannot open {UHID_PATH}: {e} — {hint}");
                Error::Io(std::io::Error::new(e.kind(), msg))
            })?;
        let mut device = Self {
            file,
            read_buf: vec![0u8; UHID_EVENT_SIZE],
        };
        device.create_device()?;
        Ok(device)
    }

    fn create_device(&mut self) -> Result<(), Error> {
        let event = uhid_wire::encode_create2(&Create2 {
            name: DEVICE_NAME,
            phys: "librepass/uhid0",
            uniq: "LibrePass-Virtual-Passkey",
            bus: uhid_wire::BUS_USB,
            vendor: VENDOR_ID,
            product: PRODUCT_ID,
            version: 1,
            country: 0,
            report_descriptor: HID_REPORT_DESCRIPTOR,
        });
        self.file.write_all(&event).map_err(|e| {
            Error::Io(std::io::Error::new(
                e.kind(),
                format!("UHID_CREATE2 failed on {UHID_PATH}: {e}"),
            ))
        })
    }

    fn destroy_device(&mut self) {
        let _ = self.file.write_all(&uhid_wire::encode_destroy());
    }

    fn write_event(&mut self, event: &[u8]) -> Result<(), Error> {
        self.file.write_all(event).map_err(|e| {
            // A vanished device (ENODEV / ESHUTDOWN) or a closed uhid fd
            // (EBADF/EPIPE) means the host side is gone; surface it as a
            // protocol error so the serve loop can stop instead of spinning.
            if matches!(
                e.kind(),
                ErrorKind::BrokenPipe | ErrorKind::NotConnected | ErrorKind::UnexpectedEof
            ) || e.raw_os_error() == Some(libc::ENODEV)
            {
                Error::Protocol(format!("virtual HID device is gone: {e}"))
            } else {
                e.into()
            }
        })
    }
}

/// What to do with one decoded kernel event.
enum EventAction {
    /// Nothing to send back.
    None,
    /// An OUTPUT report that belongs to the CTAPHID stack.
    Report([u8; 64]),
    /// A protocol reply (GET_REPORT / SET_REPORT) that must be written back.
    Reply(Vec<u8>),
}

fn classify_event(event: HostEvent<'_>) -> EventAction {
    match event {
        HostEvent::Output { rtype, data } => {
            if rtype != UHID_OUTPUT_REPORT {
                // Only OUTPUT reports carry CTAPHID frames; ignore other
                // report types instead of feeding garbage to the stack.
                return EventAction::None;
            }
            let mut report = [0u8; 64];
            let n = data.len().min(64);
            report[..n].copy_from_slice(&data[..n]);
            EventAction::Report(report)
        }
        HostEvent::GetReport { id, .. } => {
            // The FIDO descriptor defines no feature reports; reply with an
            // error so HIDIOCGFEATURE() returns instead of hanging in the
            // kernel waiting for a reply that never comes.
            EventAction::Reply(uhid_wire::encode_get_report_reply(id, EIO, &[]))
        }
        HostEvent::SetReport { id, .. } => {
            EventAction::Reply(uhid_wire::encode_set_report_reply(id, EIO))
        }
        // Lifecycle notifications and unknown events need no reply.
        HostEvent::Start
        | HostEvent::Stop
        | HostEvent::Open
        | HostEvent::Close
        | HostEvent::Other(_) => EventAction::None,
    }
}

impl Drop for UhidDevice {
    fn drop(&mut self) {
        self.destroy_device();
    }
}

fn poll_readable(fd: i32, timeout_ms: i32) -> std::io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(err);
    }
    if rc > 0 && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
        return Err(std::io::Error::new(
            ErrorKind::BrokenPipe,
            format!(
                "{UHID_PATH} reported hangup/error (revents=0x{:x})",
                pfd.revents
            ),
        ));
    }
    Ok(rc > 0)
}

impl VirtualHid for UhidDevice {
    fn recv_output(&mut self, timeout: Duration) -> Result<Option<[u8; 64]>, Error> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let timeout_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
            if !poll_readable(self.file.as_raw_fd(), timeout_ms)? {
                return Ok(None);
            }
            // Zero the buffer first: the kernel may return a short event and
            // the ABI says the missing tail must be treated as zeros.
            self.read_buf.fill(0);
            let n = match self.file.read(&mut self.read_buf) {
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.raw_os_error() == Some(libc::ENODEV) => {
                    return Err(Error::Protocol(format!("virtual HID device removed: {e}")));
                }
                Err(e) => return Err(e.into()),
            };
            let Some(event) = uhid_wire::decode_host_event(&self.read_buf[..n]) else {
                // Too short to even contain an event type; keep waiting.
                if Instant::now() >= deadline {
                    return Ok(None);
                }
                continue;
            };
            match classify_event(event) {
                EventAction::Report(report) => return Ok(Some(report)),
                EventAction::Reply(reply) => self.write_event(&reply)?,
                EventAction::None => {}
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
        }
    }

    fn send_input(&mut self, report: &[u8; 64]) -> Result<(), Error> {
        let event = uhid_wire::encode_input2(report);
        self.write_event(&event)
    }

    fn backend_name(&self) -> &'static str {
        "linux-uhid"
    }
}

pub fn open() -> Result<Box<dyn VirtualHid>, Error> {
    Ok(Box::new(UhidDevice::open()?))
}
