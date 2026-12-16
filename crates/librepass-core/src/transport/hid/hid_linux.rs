//! Linux user-space HID backend using `/dev/uhid`.
//!
//! The structure layouts and event constants come from
//! `include/uapi/linux/uhid.h` (all structs are `__packed__`, native endian):
//!
//! * `uhid_event`: `type: u32` followed by the union payload;
//! * `uhid_create2_req`: name[128] | phys[64] | uniq[64] | rd_size u16 |
//!   bus u16 | vendor u32 | product u32 | version u32 | country u32 |
//!   rd_data[HID_MAX_DESCRIPTOR_SIZE=4096];
//! * `uhid_output_req`: data[4096] | size u16 | rtype u8;
//! * `uhid_input2_req`: size u16 | data[4096].
//!
//! Short writes are zero-extended by the kernel, so only the meaningful
//! prefix of each event is written.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use super::{
    DEVICE_NAME, HID_REPORT_DESCRIPTOR, PRODUCT_ID, VENDOR_ID, VirtualHid,
};
use crate::error::Error;

const UHID_PATH: &str = "/dev/uhid";

const UHID_DESTROY: u32 = 1;
const UHID_OUTPUT: u32 = 6;
const UHID_CREATE2: u32 = 11;
const UHID_INPUT2: u32 = 12;

const UHID_DATA_MAX: usize = 4096;
const BUS_USB: u16 = 0x03;

// Payload offsets inside an event (the u32 event type occupies bytes 0..4).
const CREATE2_PAYLOAD: usize = 4;
const OFF_NAME: usize = 0;
const OFF_RD_SIZE: usize = 256;
const OFF_BUS: usize = 258;
const OFF_VENDOR: usize = 260;
const OFF_PRODUCT: usize = 264;
const OFF_VERSION: usize = 268;
const OFF_COUNTRY: usize = 272;
const OFF_RD_DATA: usize = 276;

const OUTPUT_PAYLOAD: usize = 4;
const OUTPUT_DATA: usize = 0;
const OUTPUT_SIZE: usize = UHID_DATA_MAX;
const OUTPUT_RTYPE: usize = UHID_DATA_MAX + 2;

const INPUT2_PAYLOAD: usize = 4;
const INPUT2_SIZE: usize = 0;
const INPUT2_DATA: usize = 2;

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
                let msg = format!(
                    "cannot open {UHID_PATH}: {e}. On Linux this usually means you need root, or a udev rule \
                     that grants your user read/write access to /dev/uhid (see docs/platforms.md)."
                );
                Error::Io(std::io::Error::new(e.kind(), msg))
            })?;
        let mut device = Self {
            file,
            read_buf: vec![0u8; 4 + UHID_DATA_MAX + 8],
        };
        device.create_device()?;
        Ok(device)
    }

    fn create_device(&mut self) -> Result<(), Error> {
        let desc = HID_REPORT_DESCRIPTOR;
        let total = 4 + OFF_RD_DATA + desc.len();
        let mut event = vec![0u8; total];
        event[0..4].copy_from_slice(&UHID_CREATE2.to_ne_bytes());
        let base = CREATE2_PAYLOAD;
        let name = DEVICE_NAME.as_bytes();
        let name_len = name.len().min(127);
        event[base + OFF_NAME..base + OFF_NAME + name_len].copy_from_slice(&name[..name_len]);
        // phys / uniq stay empty (zeroed).
        event[base + OFF_RD_SIZE..base + OFF_RD_SIZE + 2]
            .copy_from_slice(&(desc.len() as u16).to_ne_bytes());
        event[base + OFF_BUS..base + OFF_BUS + 2].copy_from_slice(&BUS_USB.to_ne_bytes());
        event[base + OFF_VENDOR..base + OFF_VENDOR + 4]
            .copy_from_slice(&(VENDOR_ID as u32).to_ne_bytes());
        event[base + OFF_PRODUCT..base + OFF_PRODUCT + 4]
            .copy_from_slice(&(PRODUCT_ID as u32).to_ne_bytes());
        event[base + OFF_VERSION..base + OFF_VERSION + 4].copy_from_slice(&1u32.to_ne_bytes());
        event[base + OFF_COUNTRY..base + OFF_COUNTRY + 4].copy_from_slice(&0u32.to_ne_bytes());
        event[base + OFF_RD_DATA..base + OFF_RD_DATA + desc.len()].copy_from_slice(desc);
        self.file.write_all(&event)?;
        Ok(())
    }

    fn destroy_device(&mut self) {
        let _ = self.file.write_all(&UHID_DESTROY.to_ne_bytes());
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
            let n = match self.file.read(&mut self.read_buf) {
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            if n < 4 {
                continue;
            }
            let event_type = u32::from_ne_bytes([
                self.read_buf[0],
                self.read_buf[1],
                self.read_buf[2],
                self.read_buf[3],
            ]);
            if event_type == UHID_OUTPUT && n >= OUTPUT_PAYLOAD + OUTPUT_RTYPE + 1 {
                let size = u16::from_ne_bytes([
                    self.read_buf[OUTPUT_PAYLOAD + OUTPUT_SIZE],
                    self.read_buf[OUTPUT_PAYLOAD + OUTPUT_SIZE + 1],
                ]) as usize;
                let mut report = [0u8; 64];
                let copy = size
                    .min(64)
                    .min(n - OUTPUT_PAYLOAD);
                report[..copy]
                    .copy_from_slice(&self.read_buf[OUTPUT_PAYLOAD + OUTPUT_DATA..OUTPUT_PAYLOAD + OUTPUT_DATA + copy]);
                return Ok(Some(report));
            }
            // START / STOP / OPEN / CLOSE / GET_REPORT / ... are ignored.
            if Instant::now() >= deadline {
                return Ok(None);
            }
        }
    }

    fn send_input(&mut self, report: &[u8; 64]) -> Result<(), Error> {
        let mut event = [0u8; 4 + INPUT2_PAYLOAD + INPUT2_DATA + 64];
        event[0..4].copy_from_slice(&UHID_INPUT2.to_ne_bytes());
        event[4 + INPUT2_SIZE..4 + INPUT2_SIZE + 2].copy_from_slice(&(64u16).to_ne_bytes());
        event[4 + INPUT2_DATA..4 + INPUT2_DATA + 64].copy_from_slice(report);
        self.file.write_all(&event)?;
        Ok(())
    }

    fn backend_name(&self) -> &'static str {
        "linux-uhid"
    }
}

pub fn open() -> Result<Box<dyn VirtualHid>, Error> {
    Ok(Box::new(UhidDevice::open()?))
}