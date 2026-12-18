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
use std::time::{Duration, Instant};

use librekey_core::HID_PACKET_SIZE;
use librekey_core::authenticator::{BROADCAST_CID, UP_TIMEOUT_MS, hid_cmd};
use librekey_core::ctap2::CMD_GET_INFO;
use librekey_core::platform::Platform;

use crate::device::{Device, frame_message};
use crate::error::{DeviceError, Error};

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
                let report = buf;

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
    for report in reports {
        if stream.write_all(&report).is_err() {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// TCP client (host side of the bridge)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Incoming {
    cid: u32,
    cmd: u8,
    total: usize,
    data: Vec<u8>,
}

/// CTAPHID-over-TCP client: talks to [`serve`] as if it were a USB HID key.
///
/// Each call opens its own socket/channel, sends standard 64-byte CTAPHID
/// reports, reassembles the response and skips keepalives. The client
/// implements [`crate::webauthn::Ctap2Channel`], so WebAuthn ceremonies can
/// run against a remote `librepass run --transport tcp` daemon unchanged.
pub struct TcpDevice {
    stream: TcpStream,
    channel: Option<u32>,
    nonce_counter: u64,
}

impl TcpDevice {
    /// Connect to a CTAPHID-over-TCP bridge (e.g. `127.0.0.1:3210`).
    pub fn connect(addr: &str) -> Result<Self, Error> {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_millis(100)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        Ok(Self {
            stream,
            channel: None,
            nonce_counter: 0,
        })
    }

    /// Perform CTAPHID_INIT on the broadcast channel and remember the CID.
    pub fn init(&mut self) -> Result<u32, DeviceError> {
        self.nonce_counter += 1;
        let nonce = self.nonce_counter.to_be_bytes();
        let resp = self.transact(BROADCAST_CID, hid_cmd::INIT, &nonce)?;
        if resp.len() < 17 || resp[..8] != nonce {
            return Err(DeviceError::Protocol(
                "malformed CTAPHID_INIT response".into(),
            ));
        }
        let cid = u32::from_be_bytes([resp[8], resp[9], resp[10], resp[11]]);
        self.channel = Some(cid);
        Ok(cid)
    }

    fn read_report(&mut self, deadline: Instant) -> Result<[u8; HID_PACKET_SIZE], DeviceError> {
        let mut report = [0u8; HID_PACKET_SIZE];
        let mut filled = 0usize;
        while filled < HID_PACKET_SIZE {
            if Instant::now() >= deadline {
                return Err(DeviceError::Timeout);
            }
            match self.stream.read(&mut report[filled..]) {
                Ok(0) => {
                    return Err(DeviceError::Protocol(
                        "upstream TCP bridge closed the connection".into(),
                    ));
                }
                Ok(n) => filled += n,
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock
                        || e.kind() == ErrorKind::TimedOut
                        || e.kind() == ErrorKind::Interrupted => {}
                Err(e) => {
                    return Err(DeviceError::Protocol(format!(
                        "upstream TCP bridge read failed: {e}"
                    )));
                }
            }
        }
        Ok(report)
    }

    /// Send one CTAPHID message and wait for the device's reply payload.
    pub fn transact(&mut self, cid: u32, cmd: u8, payload: &[u8]) -> Result<Vec<u8>, DeviceError> {
        for packet in frame_message(cid, cmd, payload) {
            self.stream.write_all(&packet).map_err(|e| {
                DeviceError::Protocol(format!("upstream TCP bridge write failed: {e}"))
            })?;
        }
        let deadline = Instant::now() + Duration::from_millis(UP_TIMEOUT_MS + 5_000);
        let mut incoming: Option<Incoming> = None;
        loop {
            let out = self.read_report(deadline)?;
            let pcid = u32::from_be_bytes([out[0], out[1], out[2], out[3]]);
            if pcid != cid && cid != BROADCAST_CID {
                continue;
            }
            if out[4] & 0x80 != 0 {
                let pcmd = out[4] & 0x7f;
                let bcnt = u16::from_be_bytes([out[5], out[6]]) as usize;
                if pcmd == hid_cmd::KEEPALIVE {
                    continue;
                }
                if bcnt <= 57 {
                    let body = out[7..7 + bcnt].to_vec();
                    if pcmd == hid_cmd::ERROR {
                        return Err(DeviceError::ctap(
                            *body.first().unwrap_or(&0),
                            "CTAPHID command failed",
                        ));
                    }
                    return Ok(body);
                }
                let take = bcnt.min(57);
                incoming = Some(Incoming {
                    cid: pcid,
                    cmd: pcmd,
                    total: bcnt,
                    data: out[7..7 + take].to_vec(),
                });
            } else {
                let inc = incoming.as_mut().ok_or_else(|| {
                    DeviceError::Protocol("unexpected continuation packet".into())
                })?;
                if inc.cid != pcid {
                    continue;
                }
                let need = inc.total - inc.data.len();
                let n = need.min(59);
                inc.data.extend_from_slice(&out[5..5 + n]);
                if inc.data.len() == inc.total {
                    let inc = incoming.take().expect("checked above");
                    if inc.cmd == hid_cmd::ERROR {
                        return Err(DeviceError::ctap(
                            *inc.data.first().unwrap_or(&0),
                            "CTAPHID command failed",
                        ));
                    }
                    return Ok(inc.data);
                }
            }
        }
    }

    /// Send a CTAP2 command over the allocated channel (initializing lazily).
    pub fn ctap2(&mut self, cmd: u8, params: &[u8]) -> Result<Vec<u8>, DeviceError> {
        let cid = match self.channel {
            Some(cid) => cid,
            None => self.init()?,
        };
        let mut payload = Vec::with_capacity(1 + params.len());
        payload.push(cmd);
        payload.extend_from_slice(params);
        let resp = self.transact(cid, hid_cmd::CBOR, &payload)?;
        match resp.split_first() {
            Some((0x00, cbor)) => Ok(cbor.to_vec()),
            Some((&code, _)) => Err(DeviceError::ctap(code, "CTAP2 command failed")),
            None => Err(DeviceError::Protocol("empty CTAP2 response".into())),
        }
    }

    /// `authenticatorGetInfo` (0x04).
    pub fn get_info(&mut self) -> Result<Vec<u8>, DeviceError> {
        self.ctap2(CMD_GET_INFO, &[0xa0])
    }
}

impl crate::webauthn::Ctap2Channel for TcpDevice {
    fn ctap2(&mut self, cmd: u8, params: &[u8]) -> Result<Vec<u8>, DeviceError> {
        TcpDevice::ctap2(self, cmd, params)
    }
}
