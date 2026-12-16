//! Drives the `librekey-core` CTAPHID/CTAP2 authenticator from a desktop
//! process.
//!
//! [`Device`] wraps `Router<FileStorage, DesktopPlatform>` (one CTAP2 engine +
//! one CTAPHID link per transport; LibrePass uses the USB link for every
//! transport) together with:
//!
//! * host-side CTAPHID framing ([`Device::transact`]) for in-process use by
//!   the WebAuthn simulator and the CLI;
//! * packet-level hooks ([`Device::feed_packet`] / [`Device::poll`] /
//!   [`Device::drain`]) for long-running transports (TCP bridge, virtual HID).

use std::path::Path;
use std::time::{Duration, Instant};

use librekey_core::authenticator::{
    Authenticator, BROADCAST_CID, HID_PACKET_SIZE, UP_TIMEOUT_MS, hid_cmd,
};
use librekey_core::ctap2::CMD_GET_INFO;
use librekey_core::platform::{Platform, TransportId};
use librekey_core::router::Router;

use crate::error::{DeviceError, Error};
use crate::platform::{DesktopPlatform, PresenceMode};
use crate::vault::FileStorage;

/// One in-flight multi-packet response being reassembled on the host side.
struct Incoming {
    cid: u32,
    cmd: u8,
    total: usize,
    data: Vec<u8>,
}

/// The software passkey authenticator (vault + platform + protocol router).
///
/// `P` is the `librekey-core` [`Platform`] implementation that answers the
/// user-interaction seam. It defaults to [`DesktopPlatform`] (stdin presence /
/// automatic approval); the GPUI simulator plugs in a board platform (keypad
/// + OLED) so touch prompts and onboard PIN entry happen on a virtual device.
pub struct Device<P: Platform = DesktopPlatform> {
    router: Router<FileStorage, P>,
    start: Instant,
    channel: Option<u32>,
    nonce_counter: u64,
    /// CTAPHID keepalive status bytes observed during the last transaction.
    keepalives: Vec<u8>,
}

impl Device<DesktopPlatform> {
    /// Open the vault at `vault_path` and prepare the authenticator.
    ///
    /// Decryption happens here (before the protocol engine loads its state),
    /// so a wrong passphrase can never fall back to a fresh state and
    /// overwrite the file.
    pub fn open(
        vault_path: &Path,
        passphrase: Option<&str>,
        presence: PresenceMode,
    ) -> Result<Self, Error> {
        let storage = FileStorage::open(vault_path, passphrase)?;
        let platform = DesktopPlatform::new(presence);
        Ok(Self::from_storage(storage, platform))
    }
}

impl<P: Platform> Device<P> {
    /// Build a device from an opened vault and any [`Platform`] implementation.
    pub fn from_storage(storage: FileStorage, platform: P) -> Self {
        Self {
            router: Router::new(storage, platform),
            start: Instant::now(),
            channel: None,
            nonce_counter: 0,
            keepalives: Vec::new(),
        }
    }

    /// Milliseconds since the device was created (the `librekey-core` clock).
    pub fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// The CTAP2 engine behind the router.
    pub fn engine(&self) -> &Authenticator<FileStorage, P> {
        self.router.engine()
    }

    pub fn engine_mut(&mut self) -> &mut Authenticator<FileStorage, P> {
        self.router.engine_mut()
    }

    pub fn platform(&self) -> &P {
        self.router.engine().platform_ref()
    }

    pub fn is_waiting_for_user(&self) -> bool {
        self.router.engine().is_waiting_for_user()
    }

    /// The CTAPHID channel allocated by [`Device::init`], if any.
    pub fn channel(&self) -> Option<u32> {
        self.channel
    }

    /// Keepalive statuses seen during the last [`Device::transact`].
    pub fn last_keepalives(&self) -> &[u8] {
        &self.keepalives
    }

    /// Run CTAPHID_INIT on the broadcast channel and remember the assigned CID.
    ///
    /// The CTAPHID_INIT payload is exactly the 8-byte nonce (no broadcast CID,
    /// per the CTAPHID spec and `librekey-core`'s router).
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

    /// Send one CTAPHID message and wait for the device's reply payload.
    pub fn transact(&mut self, cid: u32, cmd: u8, payload: &[u8]) -> Result<Vec<u8>, DeviceError> {
        self.keepalives.clear();
        let now = self.now_ms();
        for packet in frame_message(cid, cmd, payload) {
            self.router.on_report(TransportId::Usb, &packet, now);
        }

        // UP_TIMEOUT_MS is the device-side touch timeout; allow extra time for
        // the response to be produced after the timeout error.
        let deadline = Instant::now() + Duration::from_millis(UP_TIMEOUT_MS + 5_000);
        let mut incoming: Option<Incoming> = None;
        let mut out = [0u8; HID_PACKET_SIZE];

        loop {
            self.router.tick(self.now_ms());
            while self.router.next_packet(TransportId::Usb, &mut out) {
                let pcid = u32::from_be_bytes([out[0], out[1], out[2], out[3]]);
                // The INIT reply on the broadcast CID carries the new CID, so
                // accept any channel for INIT.
                if pcid != cid && cid != BROADCAST_CID {
                    continue;
                }
                if out[4] & 0x80 != 0 {
                    let pcmd = out[4] & 0x7f;
                    let bcnt = u16::from_be_bytes([out[5], out[6]]) as usize;
                    if pcmd == hid_cmd::KEEPALIVE {
                        if bcnt >= 1 {
                            self.keepalives.push(out[7]);
                        }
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
            if Instant::now() >= deadline {
                return Err(DeviceError::Timeout);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Send a CTAP2 command over the allocated channel (initializing CTAPHID
    /// lazily). `params` is the CBOR parameter map (empty for parameterless
    /// commands). Returns the CBOR response without the status byte.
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

    /// `authenticatorGetInfo` (0x04) returning the raw CBOR response.
    pub fn get_info(&mut self) -> Result<Vec<u8>, DeviceError> {
        self.ctap2(CMD_GET_INFO, &[0xa0])
    }

    // ---- Packet-level interface used by transports -----------------------

    /// Feed one 64-byte CTAPHID HID report received from the host.
    pub fn feed_packet(&mut self, report: &[u8]) {
        let now = self.now_ms();
        self.router.on_report(TransportId::Usb, report, now);
    }

    /// Advance the device clock and return every 64-byte report queued for
    /// the host (keepalives and/or command responses).
    pub fn poll(&mut self) -> Vec<[u8; HID_PACKET_SIZE]> {
        let now = self.now_ms();
        self.router.tick(now);
        self.drain()
    }

    /// Return every 64-byte report queued for the host without ticking.
    pub fn drain(&mut self) -> Vec<[u8; HID_PACKET_SIZE]> {
        let mut reports = Vec::new();
        let mut out = [0u8; HID_PACKET_SIZE];
        while self.router.next_packet(TransportId::Usb, &mut out) {
            reports.push(out);
        }
        reports
    }
}

/// Split a CTAPHID message into 64-byte HID reports in standard wire format.
///
/// * Initialisation packet: `0x80 | cmd` in byte 4, 16-bit big-endian length
///   in bytes 5..7, up to 57 payload bytes in bytes 7..64.
/// * Continuation packets: bare 7-bit sequence number (`0x00..=0x7f`) in
///   byte 4, up to 59 payload bytes in bytes 5..64.
///
/// This matches the CTAPHID spec, browsers/libfido2 and `librekey-core`'s
/// router, so the output can be fed to [`Device::feed_packet`] and written to
/// TCP/HID transports without translation.
pub fn frame_message(cid: u32, cmd: u8, payload: &[u8]) -> Vec<[u8; HID_PACKET_SIZE]> {
    let mut packets = Vec::new();
    let mut first = [0u8; HID_PACKET_SIZE];
    first[..4].copy_from_slice(&cid.to_be_bytes());
    first[4] = 0x80 | (cmd & 0x7f);
    first[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    let first_len = payload.len().min(57);
    first[7..7 + first_len].copy_from_slice(&payload[..first_len]);
    packets.push(first);

    let mut offset = first_len;
    let mut seq = 0u8;
    while offset < payload.len() {
        let mut packet = [0u8; HID_PACKET_SIZE];
        packet[..4].copy_from_slice(&cid.to_be_bytes());
        packet[4] = seq & 0x7f;
        let n = (payload.len() - offset).min(59);
        packet[5..5 + n].copy_from_slice(&payload[offset..offset + n]);
        packets.push(packet);
        offset += n;
        seq = seq.wrapping_add(1);
    }
    packets
}
