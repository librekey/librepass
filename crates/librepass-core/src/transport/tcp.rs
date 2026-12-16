//! CTAPHID over a TCP stream.
//!
//! Framing is deliberately trivial: every CTAPHID HID report is exactly one
//! 64-byte frame on the wire, in both directions, with no extra length prefix.
//! A client therefore exchanges raw standard CTAPHID reports (`INIT = 0x86`,
//! `CBOR = 0x90`, `PING = 0x81`, continuation `0x00..=0x7f`) with the
//! software authenticator over a normal TCP socket — the same bytes that
//! would travel over a USB HID interrupt pipe.
//!
//! This transport is the universal fallback for platforms where a user-space
//! virtual HID device is not available (notably Windows), and is also handy
//! for QEMU/VM setups and integration tests.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use librekey_core::HID_PACKET_SIZE;
use librekey_core::platform::Platform;

use crate::device::{Device, translate_report};
use crate::error::Error;

/// Bind a CTAPHID-over-TCP listener on `addr`.
pub fn bind(addr: &str) -> Result<TcpListener, Error> {
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Serve the authenticator on `listener` until `shutdown` is set.
///
/// Each client connection gets its own thread; all connections share one
/// authenticator behind `device` (the CTAPHID layer supports up to four
/// channels). The function returns when the shutdown flag is raised.
pub fn serve<P: Platform + Send + 'static>(
    device: Arc<Mutex<Device<P>>>,
    listener: TcpListener,
    shutdown: Arc<AtomicBool>,
) -> Result<(), Error> {
    listener.set_nonblocking(true)?;
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                let _ = stream.set_nodelay(true);
                let device = Arc::clone(&device);
                let shutdown = Arc::clone(&shutdown);
                std::thread::spawn(move || handle_connection(stream, device, shutdown));
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn handle_connection<P: Platform + Send + 'static>(
    mut stream: TcpStream,
    device: Arc<Mutex<Device<P>>>,
    shutdown: Arc<AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let mut buf = [0u8; HID_PACKET_SIZE];
    let mut filled = 0usize;

    'conn: loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        match stream.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => {
                filled += n;
                if filled < HID_PACKET_SIZE {
                    continue;
                }
                filled = 0;
                let mut report = buf;
                translate_report(&mut report);

                let mut dev = match device.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                dev.feed_packet(&report);

                if !write_reports(&mut stream, dev.poll()) {
                    break;
                }
                // While an operation waits for user presence, keep ticking the
                // device so keepalives flow, and forward the response as soon
                // as the user confirms (or the operation times out).
                while dev.is_waiting_for_user() && !shutdown.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(2));
                    if !write_reports(&mut stream, dev.poll()) {
                        break 'conn;
                    }
                }
            }
            Err(e)
                if e.kind() == ErrorKind::WouldBlock
                    || e.kind() == ErrorKind::TimedOut
                    || e.kind() == ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
}

fn write_reports(stream: &mut TcpStream, reports: Vec<[u8; HID_PACKET_SIZE]>) -> bool {
    for mut report in reports {
        translate_report(&mut report);
        if stream.write_all(&report).is_err() {
            return false;
        }
    }
    true
}
