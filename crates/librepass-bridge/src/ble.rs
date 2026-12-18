//! Direct BLE LibreKey transport for the native-messaging bridge.
//!
//! The ESP32 LibreKey boards expose CTAP2 over a FIDO BLE GATT service and
//! pair with Just Works (no passkey). This module keeps one long-lived
//! [`BleHost`] session inside the bridge process:
//!
//! * on the first request it scans for a matching `LibreKey-*` / FIDO
//!   `0xFFFD` device, connects, waits for the encrypted link + FIDO `PING`
//!   verification (the OS pairs automatically; no pairing code is needed),
//!   then keeps that link open for subsequent requests;
//! * if the link drops, the worker reports `Disconnected` and the next request
//!   scans again (press BOOT on the board to re-open its 60 s discovery
//!   window);
//! * CTAP2 requests are sent as FIDO `MSG` frames through
//!   [`BleControl::ctap`] and mapped onto [`Ctap2Channel`].

use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use librepass_core::error::DeviceError;
use librepass_core::webauthn::Ctap2Channel;
use librepass_hardware::ble_host::{
    self, BleControl, BleDevice, BleHost, BleHostEvent, BleLinkInfo,
};

/// Default BLE discovery scan window (matches the firmware's 60 s BOOT window
/// with some slack for the worker to start the adapter).
pub const DEFAULT_BLE_SCAN_SECS: u64 = 8;

/// Once a connect is requested: connect (15 s) + discover (10 s) + subscribe
/// (45 s, first-secured-access pairing) + PING (60 s) with slack.
const BLE_CONNECT_WAIT: Duration = Duration::from_secs(150);

const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Connected BLE link handed to a ceremony.
pub struct BleConnection {
    pub control: BleControl,
    pub link: BleLinkInfo,
    pub adapter: Option<String>,
    pub rtt_ms: Option<u64>,
}

struct BleSession {
    host: BleHost,
    control: BleControl,
    adapter: Option<String>,
    devices: Vec<BleDevice>,
    link: Option<BleLinkInfo>,
    verified: bool,
    rtt_ms: Option<u64>,
    connecting: Option<String>,
    /// Device id we already asked the worker to connect to during this wait.
    attempted: Option<String>,
    scan_active: bool,
    error: Option<String>,
}

impl BleSession {
    fn new() -> Self {
        let host = BleHost::start();
        let control = host.control();
        Self {
            host,
            control,
            adapter: None,
            devices: Vec::new(),
            link: None,
            verified: false,
            rtt_ms: None,
            connecting: None,
            attempted: None,
            scan_active: false,
            error: None,
        }
    }

    fn drain(&mut self) {
        while let Some(event) = self.host.try_recv() {
            match event {
                BleHostEvent::Ready(info) => {
                    self.adapter = Some(info);
                }
                BleHostEvent::Scan {
                    active,
                    remaining_secs: _,
                } => {
                    self.scan_active = active;
                }
                BleHostEvent::Devices(list) => {
                    self.devices = list;
                }
                BleHostEvent::Connecting { id, .. } => {
                    self.connecting = Some(id);
                    self.error = None;
                }
                BleHostEvent::Connected(mut info) => {
                    self.connecting = None;
                    self.attempted = None;
                    self.scan_active = false;
                    info.verified = false;
                    self.link = Some(info);
                    self.verified = false;
                    self.rtt_ms = None;
                }
                BleHostEvent::Verified { id, rtt_ms } => {
                    self.connecting = None;
                    self.attempted = None;
                    self.rtt_ms = Some(rtt_ms);
                    if let Some(link) = self.link.as_mut() {
                        if link.id == id {
                            link.verified = true;
                            self.verified = true;
                        }
                    }
                }
                BleHostEvent::Failed { id, error } => {
                    if self.connecting.as_deref().is_some_and(|c| c == id) {
                        self.connecting = None;
                    }
                    if self.attempted.as_deref() == Some(id.as_str())
                        || self.link.as_ref().is_some_and(|l| l.id == id)
                    {
                        self.attempted = None;
                        self.link = None;
                        self.verified = false;
                        self.rtt_ms = None;
                        self.error = Some(error);
                    }
                }
                BleHostEvent::Disconnected { id, reason } => {
                    let was_current = self.connecting.as_deref().is_some_and(|c| c == id)
                        || self.attempted.as_deref() == Some(id.as_str())
                        || self.link.as_ref().is_some_and(|l| l.id == id);
                    if was_current {
                        self.connecting = None;
                        self.attempted = None;
                        self.link = None;
                        self.verified = false;
                        self.rtt_ms = None;
                        // A link that was already verified dropping is worth
                        // reporting; an aborted connect attempt is reported
                        // through `Failed`/timeout instead.
                        self.error = Some(super::ble_hint_text(&reason));
                    }
                }
                BleHostEvent::Error(message) => {
                    self.error = Some(message);
                }
            }
        }
    }

    fn reset_failed(&mut self) {
        self.host.disconnect();
        self.link = None;
        self.verified = false;
        self.rtt_ms = None;
        self.connecting = None;
        self.attempted = None;
        self.error = None;
    }
}

/// Long-lived BLE transport owned by [`crate::Bridge`].
pub struct BleTransport {
    device_filter: Option<String>,
    scan_secs: u64,
    session: Mutex<Option<BleSession>>,
}

impl std::fmt::Debug for BleTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BleTransport")
            .field("device_filter", &self.device_filter)
            .field("scan_secs", &self.scan_secs)
            .finish()
    }
}

impl BleTransport {
    pub fn new(device_filter: Option<String>, scan_secs: u64) -> Self {
        Self {
            device_filter: device_filter.filter(|s| !s.trim().is_empty()),
            scan_secs: scan_secs.max(1),
            session: Mutex::new(None),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<BleSession>> {
        self.session.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Drop the current session (closes the link and stops the worker).
    pub fn invalidate(&self) {
        let mut guard = self.lock();
        if let Some(session) = guard.take() {
            session.host.disconnect();
        }
    }

    /// Return a verified BLE link, scanning / connecting / waiting for the OS
    /// pairing to complete if necessary. Blocking; callers run on the native
    /// messaging thread.
    pub fn ensure_connected(&self) -> Result<BleConnection, String> {
        let mut guard = self.lock();
        let session = guard.get_or_insert_with(BleSession::new);
        session.drain();

        if session.verified {
            if let Some(link) = session.link.clone() {
                return Ok(BleConnection {
                    control: session.control.clone(),
                    link,
                    adapter: session.adapter.clone(),
                    rtt_ms: session.rtt_ms,
                });
            }
        }

        let filter = self.device_filter.clone();
        let mut connect_deadline: Option<Instant> = None;
        let mut scan_deadline: Option<Instant> = None;

        if session.connecting.is_some() || session.link.is_some() {
            // A previous call already started the connect; keep waiting.
            connect_deadline = Some(Instant::now() + BLE_CONNECT_WAIT);
        } else {
            session.error = None;
            session.attempted = None;
            session.devices.clear();
            session.host.start_scan();
            scan_deadline = Some(Instant::now() + Duration::from_secs(self.scan_secs + 2));
        }

        loop {
            session.drain();

            if session.verified {
                if let Some(link) = session.link.clone() {
                    return Ok(BleConnection {
                        control: session.control.clone(),
                        link,
                        adapter: session.adapter.clone(),
                        rtt_ms: session.rtt_ms,
                    });
                }
            }

            if let Some(err) = session.error.take() {
                session.reset_failed();
                guard.take();
                return Err(err);
            }

            if let Some(dev) = pick_device(&session.devices, filter.as_deref())
                && session.connecting.is_none()
                && session.attempted.is_none()
                && session.link.is_none()
            {
                session.attempted = Some(dev.id.clone());
                session.connecting = Some(dev.id.clone());
                session.host.connect(&dev.id);
                scan_deadline = None;
                connect_deadline = Some(Instant::now() + BLE_CONNECT_WAIT);
            }

            if let Some(deadline) = scan_deadline
                && Instant::now() >= deadline
            {
                session.reset_failed();
                guard.take();
                let err = format!(
                    "未发现 LibreKey BLE 设备（已扫描 {} 秒）{}",
                    self.scan_secs,
                    filter
                        .as_deref()
                        .map(|f| format!("，筛选条件：{f}"))
                        .unwrap_or_default()
                );
                return Err(super::ble_hint_text(&err));
            }

            if let Some(deadline) = connect_deadline
                && Instant::now() >= deadline
            {
                session.reset_failed();
                guard.take();
                return Err(super::ble_hint_text("连接或验证 BLE 设备超时"));
            }

            thread::sleep(POLL_INTERVAL);
        }
    }

    /// `status` payload for the BLE transport.
    pub fn status(&self) -> Result<Value, String> {
        let conn = self.ensure_connected()?;
        Ok(json!({
            "transport": "ble",
            "connected": true,
            "device": {
                "id": conn.link.id,
                "name": conn.link.name,
                "address": conn.link.address,
                "mtu": conn.link.mtu,
                "controlPointLength": conn.link.control_point_length,
                "serviceRevision": conn.link.service_revision,
                "verified": conn.link.verified,
            },
            "rttMs": conn.rtt_ms,
            "adapter": conn.adapter,
        }))
    }
}

fn pick_device(devices: &[BleDevice], filter: Option<&str>) -> Option<BleDevice> {
    let filter = filter.map(|s| s.trim().to_ascii_lowercase());
    let mut candidates: Vec<&BleDevice> = devices
        .iter()
        .filter(|dev| {
            let named = ble_host::is_libreykey_name(&dev.name) || dev.has_fido_service;
            if !named {
                return false;
            }
            match filter.as_deref() {
                Some(f) if !f.is_empty() => {
                    dev.name.to_ascii_lowercase().contains(f)
                        || dev.id == f
                        || dev.address.to_ascii_lowercase() == f
                }
                _ => true,
            }
        })
        .collect();
    candidates.sort_by(|a, b| {
        b.has_fido_service
            .cmp(&a.has_fido_service)
            .then_with(|| b.rssi.unwrap_or(i16::MIN).cmp(&a.rssi.unwrap_or(i16::MIN)))
            .then_with(|| a.name.cmp(&b.name))
    });
    candidates.first().map(|d| (*d).clone())
}

/// [`Ctap2Channel`] adapter over a connected [`BleControl`].
///
/// FIDO BLE carries CTAP2 requests as `[cmd, params…]` inside a `MSG` frame;
/// the response payload starts with the CTAP status byte followed by CBOR.
pub struct BleCtap2 {
    control: BleControl,
}

impl BleCtap2 {
    pub fn new(control: BleControl) -> Self {
        Self { control }
    }
}

/// Parse a raw FIDO BLE `MSG` response into CTAP2 CBOR bytes.
pub fn parse_ble_ctap_response(response: &[u8]) -> Result<Vec<u8>, DeviceError> {
    match response.split_first() {
        Some((0x00, cbor)) => Ok(cbor.to_vec()),
        Some((&code, _)) => Err(DeviceError::ctap(code, String::new())),
        None => Err(DeviceError::Protocol(
            "empty CTAP2 response from BLE device".to_string(),
        )),
    }
}

impl Ctap2Channel for BleCtap2 {
    fn ctap2(&mut self, cmd: u8, params: &[u8]) -> Result<Vec<u8>, DeviceError> {
        let mut request = Vec::with_capacity(1 + params.len());
        request.push(cmd);
        request.extend_from_slice(params);
        match self.control.ctap(request) {
            Ok(response) => parse_ble_ctap_response(&response),
            Err(message) if message.contains("超时") => Err(DeviceError::Timeout),
            Err(message) => Err(DeviceError::Protocol(message)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(name: &str, rssi: i16) -> BleDevice {
        BleDevice {
            id: name.to_string(),
            name: name.to_string(),
            address: "AA:BB".to_string(),
            rssi: Some(rssi),
            has_fido_service: true,
        }
    }

    #[test]
    fn picks_matching_libreykey_device_by_filter_and_signal() {
        let list = vec![
            dev("LibreKey-C3", -40),
            dev("LibreKey-C6", -70),
            BleDevice {
                id: "other".into(),
                name: "Other".into(),
                address: String::new(),
                rssi: Some(-10),
                has_fido_service: false,
            },
        ];
        assert_eq!(pick_device(&list, None).unwrap().name, "LibreKey-C3");
        assert_eq!(pick_device(&list, Some("c6")).unwrap().name, "LibreKey-C6");
        assert_eq!(
            pick_device(&list, Some("LibreKey-C3")).unwrap().name,
            "LibreKey-C3"
        );
        assert!(pick_device(&list, Some("nope")).is_none());
    }

    #[test]
    fn parses_ctap_status_byte_and_errors() {
        assert_eq!(
            parse_ble_ctap_response(&[0, 1, 2, 3]).unwrap(),
            vec![1, 2, 3]
        );
        let err = parse_ble_ctap_response(&[0x2e]).unwrap_err();
        assert!(matches!(err, DeviceError::Ctap { code: 0x2e, .. }));
        assert!(matches!(
            parse_ble_ctap_response(&[]).unwrap_err(),
            DeviceError::Protocol(_)
        ));
    }
}
