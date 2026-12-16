//! macOS virtual HID backend using `IOHIDUserDevice` (IOKit).
//!
//! Since macOS 10.15, creating a user-space virtual HID device requires the
//! entitlement `com.apple.developer.hid.virtual.device` (requested from Apple
//! and embedded in the code signature). A regular unsigned/Developer-ID build
//! gets a NULL device from `IOHIDUserDeviceCreateWithProperties`; [`open`]
//! turns that into a clear error suggesting the TCP transport.
//!
//! IOKit's block-based callbacks live in `macos/LibrePassHid.m`, compiled by
//! `build.rs` on macOS targets only.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

use super::{DEVICE_NAME, HID_REPORT_DESCRIPTOR, PRODUCT_ID, VENDOR_ID, VirtualHid};
use crate::error::Error;

type OutputCallback = extern "C" fn(ctx: *mut c_void, report: *const u8, len: usize);

unsafe extern "C" {
    fn lp_hid_create(
        desc: *const u8,
        desc_len: usize,
        product: *const c_char,
        vid: u16,
        pid: u16,
        cb: OutputCallback,
        ctx: *mut c_void,
        errbuf: *mut c_char,
        errlen: usize,
    ) -> *mut c_void;
    fn lp_hid_send_report(handle: *mut c_void, report: *const u8, len: usize) -> c_int;
    fn lp_hid_destroy(handle: *mut c_void);
}

struct MacHid {
    handle: *mut c_void,
    rx: Receiver<[u8; 64]>,
    ctx: *mut Sender<[u8; 64]>,
}

extern "C" fn output_callback(ctx: *mut c_void, report: *const u8, len: usize) {
    if ctx.is_null() || report.is_null() || len == 0 {
        return;
    }
    // SAFETY: `ctx` points to the `Sender` leaked in `open()`; it stays alive
    // until `MacHid::drop`, after `lp_hid_destroy` has cancelled the device.
    let sender = unsafe { &*(ctx as *const Sender<[u8; 64]>) };
    let slice = unsafe { std::slice::from_raw_parts(report, len) };
    // Some HID stacks prepend a zero report ID for unnumbered reports.
    let data = if slice.len() == 65 && slice[0] == 0 {
        &slice[1..]
    } else {
        slice
    };
    let mut out = [0u8; 64];
    let n = data.len().min(64);
    out[..n].copy_from_slice(&data[..n]);
    let _ = sender.send(out);
}

impl VirtualHid for MacHid {
    fn recv_output(&mut self, timeout: Duration) -> Result<Option<[u8; 64]>, Error> {
        match self.rx.recv_timeout(timeout) {
            Ok(report) => Ok(Some(report)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => {
                Err(Error::Protocol("virtual HID callback channel closed".into()))
            }
        }
    }

    fn send_input(&mut self, report: &[u8; 64]) -> Result<(), Error> {
        let rc = unsafe { lp_hid_send_report(self.handle, report.as_ptr(), report.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(Error::Protocol(
                "IOHIDUserDeviceHandleReportWithTimeStamp failed".into(),
            ))
        }
    }

    fn backend_name(&self) -> &'static str {
        "macos-iokit"
    }
}

impl Drop for MacHid {
    fn drop(&mut self) {
        unsafe {
            lp_hid_destroy(self.handle);
            drop(Box::from_raw(self.ctx));
        }
    }
}

pub fn availability() -> Result<&'static str, String> {
    Ok("macos-iokit (IOHIDUserDevice; requires the com.apple.developer.hid.virtual.device entitlement)")
}

pub fn open() -> Result<Box<dyn VirtualHid>, Error> {
    let (tx, rx) = mpsc::channel();
    let ctx = Box::into_raw(Box::new(tx));
    let product = CString::new(DEVICE_NAME).expect("static string without NUL");
    let mut errbuf = [0 as c_char; 512];
    let handle = unsafe {
        lp_hid_create(
            HID_REPORT_DESCRIPTOR.as_ptr(),
            HID_REPORT_DESCRIPTOR.len(),
            product.as_ptr(),
            VENDOR_ID,
            PRODUCT_ID,
            output_callback,
            ctx as *mut c_void,
            errbuf.as_mut_ptr(),
            errbuf.len(),
        )
    };
    if handle.is_null() {
        // SAFETY: creation failed, the callback was never registered.
        unsafe { drop(Box::from_raw(ctx)) };
        let message = unsafe { CStr::from_ptr(errbuf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let message = if message.is_empty() {
            "IOHIDUserDevice creation failed (entitlement com.apple.developer.hid.virtual.device may be missing)"
                .to_string()
        } else {
            message
        };
        return Err(Error::Unsupported(message));
    }
    Ok(Box::new(MacHid { handle, rx, ctx }))
}