//! Host-side BLE central for the ESP32 LibreKey boards.
//!
//! The ESP32 family exposes CTAP2 over a FIDO BLE GATT service (`0xFFFD`) and
//! pairs with LE Secure Connections. Current firmware uses **Just Works**
//! (`NoInputNoOutput`): there is no passkey, the OS encrypts and bonds the
//! link automatically on first secured access. Older / alternative
//! KeyboardOnly firmware still shows a 6-digit code that has to be typed into
//! the board's serial console (see [`crate::ble`]); this module therefore
//! never requires a pairing code and only waits for the encrypted link to
//! become usable. This module owns the system Bluetooth adapter through
//! `btleplug` (macOS CoreBluetooth / Linux BlueZ / Windows WinRT):
//!
//! * **scan** — discovers devices advertising the `LibreKey-*` name or the
//!   FIDO `0xFFFD` service;
//! * **connect** — connects, discovers the GATT database, reads
//!   `fidoControlPointLength` / `fidoServiceRevisionBitfield`, subscribes to
//!   `fidoStatus` notifications and probes the link with a FIDO `PING` frame
//!   (authenticated characteristics trigger OS pairing on first access);
//! * **exchange** — carries CTAP2 requests as FIDO `MSG` frames split into
//!   GATT-sized writes and reassembled from notifications (see
//!   [`crate::manage::read_status_ble`]).
//!
//! A background thread owns a single-threaded Tokio runtime and the adapter;
//! the UI talks to it through [`BleHost`] / [`BleControl`] and polls
//! [`BleHostEvent`]s without blocking.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use btleplug::api::{
    Central, CentralEvent, Characteristic, Manager as _, Peripheral, ScanFilter, ValueNotification,
    WriteType, bleuuid::uuid_from_u16,
};
use btleplug::platform::{Adapter, Manager, Peripheral as PlatformPeripheral};
use futures_util::StreamExt;
use futures_util::stream::Stream;
use librekey_ble::fido::{
    CMD_ERROR, CMD_KEEPALIVE, CMD_MSG, CMD_PING, FidoFrameAssembler, FidoFrameSplitter,
};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use uuid::Uuid;

/// FIDO over BLE GATT service (`0xFFFD`).
pub const FIDO_SERVICE_UUID: Uuid = uuid_from_u16(0xFFFD);
/// `fidoControlPoint` — host writes FIDO request fragments.
pub const CHAR_CONTROL_POINT_UUID: Uuid = Uuid::from_u128(0xf1d0_fff1_deaa_ecee_b42f_c9ba7ed623bb);
/// `fidoStatus` — device notifies FIDO response fragments.
pub const CHAR_STATUS_UUID: Uuid = Uuid::from_u128(0xf1d0_fff2_deaa_ecee_b42f_c9ba7ed623bb);
/// `fidoControlPointLength` — u16 LE max single write.
pub const CHAR_CONTROL_POINT_LENGTH_UUID: Uuid =
    Uuid::from_u128(0xf1d0_fff3_deaa_ecee_b42f_c9ba7ed623bb);
/// `fidoServiceRevisionBitfield` — `0x20` selects FIDO2.
pub const CHAR_SERVICE_REVISION_UUID: Uuid =
    Uuid::from_u128(0xf1d0_fff4_deaa_ecee_b42f_c9ba7ed623bb);

/// Default scan window in seconds.
pub const DEFAULT_SCAN_SECS: u64 = 8;
/// ATT default MTU when the platform doesn't report a negotiated value.
const DEFAULT_MTU: u16 = 23;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DISCOVER_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(5);
const SUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(45);
const VERIFY_TIMEOUT: Duration = Duration::from_secs(60);
const CTAP_TIMEOUT: Duration = Duration::from_secs(20);
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
const KEEPALIVE_EXTEND: Duration = Duration::from_secs(10);
const TICK: Duration = Duration::from_millis(200);
const DEVICES_EMIT_EVERY: Duration = Duration::from_millis(250);
/// Payload echoed by the FIDO `PING` used to verify the encrypted link.
const VERIFY_NONCE: &[u8] = b"librepass-ble";

/// One BLE peripheral discovered while scanning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BleDevice {
    /// Platform peripheral id (opaque, stable for the adapter session).
    pub id: String,
    pub name: String,
    pub address: String,
    pub rssi: Option<i16>,
    /// Whether the advertisement or GATT database carries the FIDO `0xFFFD`
    /// service.
    pub has_fido_service: bool,
}

impl BleDevice {
    /// Stable key for UI selection.
    pub fn key(&self) -> &str {
        &self.id
    }

    /// One-line label (`LibreKey-C6 · AA:BB:… · -42 dBm`).
    pub fn label(&self) -> String {
        let mut parts = vec![if self.name.trim().is_empty() {
            "未命名 BLE 设备".to_string()
        } else {
            self.name.clone()
        }];
        if !self.address.is_empty() {
            parts.push(self.address.clone());
        }
        if let Some(rssi) = self.rssi {
            parts.push(format!("{rssi} dBm"));
        }
        parts.join(" · ")
    }
}

/// Connected FIDO BLE link metadata shown by the UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BleLinkInfo {
    pub id: String,
    pub name: String,
    pub address: String,
    /// `fidoControlPointLength` read from the device.
    pub control_point_length: u16,
    /// `fidoServiceRevisionBitfield` read from the device.
    pub service_revision: u8,
    /// Negotiated ATT MTU.
    pub mtu: u16,
    /// True once the FIDO `PING` round-trip succeeded over the link.
    pub verified: bool,
}

impl BleLinkInfo {
    /// Largest GATT write chunk (`min(controlPointLength, MTU - 3)`, 4..=512).
    pub fn max_write_len(&self) -> usize {
        let from_mtu = self.mtu.saturating_sub(3).max(20) as usize;
        (self.control_point_length as usize)
            .min(from_mtu)
            .clamp(4, 512)
    }
}

/// Events streamed from the BLE worker thread to the UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BleHostEvent {
    /// The adapter and event stream are ready (string = adapter description).
    Ready(String),
    /// Scan window state (`remaining_secs == 0` when the scan stopped).
    Scan {
        active: bool,
        remaining_secs: u64,
    },
    /// Full snapshot of matching devices discovered so far.
    Devices(Vec<BleDevice>),
    Connecting {
        id: String,
        name: String,
    },
    /// GATT connected and FIDO characteristics resolved; the link still
    /// needs the `PING` verification (pairing may be in progress).
    Connected(BleLinkInfo),
    /// FIDO `PING` echo came back over the encrypted link.
    Verified {
        id: String,
        rtt_ms: u64,
    },
    /// Connect / verify failed (error text already carries a hint).
    Failed {
        id: String,
        error: String,
    },
    /// Link dropped after a successful connection.
    Disconnected {
        id: String,
        reason: String,
    },
    /// Adapter-level error (no adapter, permission denied, scan failed…).
    Error(String),
}

enum Command {
    StartScan {
        secs: u64,
    },
    StopScan,
    Connect {
        id: String,
    },
    Disconnect,
    Ctap {
        request: Vec<u8>,
        reply: Sender<Result<Vec<u8>, String>>,
    },
    Shutdown,
}

/// Handle for sending commands to the BLE worker thread (cheap to clone,
/// `Send + Sync`; used by background authenticator jobs too).
#[derive(Clone)]
pub struct BleControl {
    tx: UnboundedSender<Command>,
}

impl BleControl {
    /// Exchange one CTAP2 request (`[cmd, cbor params…]`) with the connected
    /// device as a FIDO `MSG` frame; returns the raw response payload
    /// (status byte + CBOR).
    pub fn ctap(&self, request: Vec<u8>) -> Result<Vec<u8>, String> {
        let (tx, rx) = mpsc::channel();
        self.tx
            .send(Command::Ctap { request, reply: tx })
            .map_err(|_| "蓝牙会话已结束".to_string())?;
        rx.recv_timeout(CTAP_TIMEOUT + Duration::from_secs(5))
            .map_err(|_| "蓝牙请求超时".to_string())?
    }

    /// Ask the worker to disconnect the current link.
    pub fn disconnect(&self) {
        let _ = self.tx.send(Command::Disconnect);
    }

    /// Stop the worker thread.
    pub fn shutdown(&self) {
        let _ = self.tx.send(Command::Shutdown);
    }
}

/// Live BLE host session: owns the event receiver and the command channel.
///
/// Created once per hardware page and dropped with it (the worker thread is
/// asked to exit on drop).
pub struct BleHost {
    control: BleControl,
    events: Receiver<BleHostEvent>,
}

impl BleHost {
    /// Start the BLE worker thread. Adapter failures are reported through
    /// [`BleHostEvent::Error`].
    pub fn start() -> Self {
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        let (ev_tx, ev_rx) = mpsc::channel();
        let _ = thread::Builder::new()
            .name("librepass-ble".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ =
                            ev_tx.send(BleHostEvent::Error(format!("蓝牙运行时初始化失败：{err}")));
                        return;
                    }
                };
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    rt.block_on(Worker::new(ev_tx.clone(), cmd_rx).run());
                }));
                if outcome.is_err() {
                    let _ = ev_tx.send(BleHostEvent::Error("蓝牙后台线程异常退出".to_string()));
                }
            });
        Self {
            control: BleControl { tx: cmd_tx },
            events: ev_rx,
        }
    }

    /// Cloneable command handle for background jobs.
    pub fn control(&self) -> BleControl {
        self.control.clone()
    }

    /// Non-blocking receive of the next worker event.
    pub fn try_recv(&self) -> Option<BleHostEvent> {
        self.events.try_recv().ok()
    }

    pub fn start_scan(&self) {
        let _ = self.control.tx.send(Command::StartScan {
            secs: DEFAULT_SCAN_SECS,
        });
    }

    pub fn stop_scan(&self) {
        let _ = self.control.tx.send(Command::StopScan);
    }

    pub fn connect(&self, id: &str) {
        let _ = self
            .control
            .tx
            .send(Command::Connect { id: id.to_string() });
    }

    pub fn disconnect(&self) {
        self.control.disconnect();
    }
}

impl Drop for BleHost {
    fn drop(&mut self) {
        self.control.shutdown();
    }
}

// ---- pure helpers (unit-tested) -------------------------------------------

/// Whether a device name uses the LibreKey BLE advertising prefix.
pub fn is_libreykey_name(name: &str) -> bool {
    name.starts_with("LibreKey-")
}

/// Whether a device should appear in the BLE device list: either the
/// LibreKey advertising name or the FIDO `0xFFFD` service.
pub fn device_matches(name: Option<&str>, services: &[Uuid]) -> bool {
    name.is_some_and(is_libreykey_name) || services.iter().any(|uuid| *uuid == FIDO_SERVICE_UUID)
}

/// Parse the `fidoControlPointLength` characteristic (u16 LE, 20..=512).
pub fn parse_control_point_length(bytes: &[u8]) -> Result<u16, String> {
    let raw = match bytes {
        [a, b, ..] => u16::from_le_bytes([*a, *b]),
        [a] => *a as u16,
        [] => return Err("控制点长度为空".to_string()),
    };
    if !(20..=512).contains(&raw) {
        return Err(format!("BLE 控制点长度异常：{raw}"));
    }
    Ok(raw)
}

/// Human-readable text for a FIDO BLE ERROR payload code.
pub fn fido_error_text(code: u8) -> String {
    let text = match code {
        librekey_ble::fido::ERR_INVALID_CMD => "无效命令",
        librekey_ble::fido::ERR_INVALID_PAR => "参数无效",
        librekey_ble::fido::ERR_INVALID_LEN => "长度无效",
        librekey_ble::fido::ERR_INVALID_SEQ => "分片序号错误",
        librekey_ble::fido::ERR_MSG_TIMEOUT => "消息超时",
        librekey_ble::fido::ERR_CHANNEL_BUSY => "通道忙",
        librekey_ble::fido::ERR_INVALID_CHANNEL => "通道无效",
        _ => return format!("BLE 链路错误（0x{code:02x}）"),
    };
    format!("BLE 链路错误：{text}")
}

/// Actionable hint for a BLE connect/exchange error.
pub fn ble_error_hint(error: &str) -> &'static str {
    let lower = error.to_lowercase();
    let security = lower.contains("authenticat")
        || lower.contains("encrypt")
        || lower.contains("security")
        || lower.contains("pair")
        || lower.contains("permission")
        || lower.contains("not authorized")
        || lower.contains("insufficient")
        || lower.contains("denied");
    if security {
        "蓝牙链路需要加密/配对：当前固件为 Just Works，无需配对码，请确认已允许系统配对请求并靠近设备后重试；若系统仍显示 6 位配对码，请在下方“配对码”中输入并经串口发送给开发板（Linux/Windows 可能需先在系统蓝牙设置中完成配对）"
    } else {
        "请确认开发板已按 BOOT 打开 60 秒发现窗口、未被其他主机占用，并靠近电脑后重试"
    }
}

fn attach_hint(error: String) -> String {
    format!("{error}（{}）", ble_error_hint(&error))
}

// ---- worker ---------------------------------------------------------------

struct LinkParts {
    peripheral: PlatformPeripheral,
    control_point: Characteristic,
    status: Characteristic,
    cpl: u16,
    revision: u8,
    mtu: u16,
    pump: tokio::task::JoinHandle<()>,
}

struct Pending {
    kind: PendingKind,
    deadline: Instant,
    started: Instant,
}

enum PendingKind {
    Verify,
    Ctap {
        reply: Sender<Result<Vec<u8>, String>>,
    },
}

struct Link {
    generation: u64,
    id: String,
    name: String,
    address: String,
    peripheral: PlatformPeripheral,
    control_point: Characteristic,
    status: Characteristic,
    cpl: u16,
    revision: u8,
    mtu: u16,
    write_type: WriteType,
    assembler: FidoFrameAssembler,
    pump: tokio::task::JoinHandle<()>,
    verified: bool,
    pending: Option<Pending>,
}

impl Link {
    fn info(&self) -> BleLinkInfo {
        BleLinkInfo {
            id: self.id.clone(),
            name: self.name.clone(),
            address: self.address.clone(),
            control_point_length: self.cpl,
            service_revision: self.revision,
            mtu: self.mtu,
            verified: self.verified,
        }
    }

    fn max_write_len(&self) -> usize {
        self.info().max_write_len()
    }
}

struct Connecting {
    generation: u64,
    id: String,
    task: tokio::task::JoinHandle<()>,
}

enum Internal {
    LinkReady {
        generation: u64,
        id: String,
        name: String,
        address: String,
        parts: Box<LinkParts>,
    },
    LinkFailed {
        generation: u64,
        id: String,
        error: String,
    },
    Notification {
        generation: u64,
        value: ValueNotification,
    },
    PumpEnded {
        generation: u64,
    },
    WriteDone {
        generation: u64,
        result: Result<(), String>,
    },
}

enum Input {
    Command(Option<Command>),
    Central(Option<CentralEvent>),
    Internal(Option<Internal>),
    Tick,
}

struct Worker {
    events_tx: Sender<BleHostEvent>,
    cmd_rx: UnboundedReceiver<Command>,
    internal_tx: UnboundedSender<Internal>,
    internal_rx: UnboundedReceiver<Internal>,
    manager: Option<Manager>,
    adapter: Option<Adapter>,
    central_events: Option<Pin<Box<dyn Stream<Item = CentralEvent> + Send>>>,
    discovered: BTreeMap<String, PlatformPeripheral>,
    devices: BTreeMap<String, BleDevice>,
    devices_dirty: bool,
    last_devices_emit: Instant,
    scanning: bool,
    scan_deadline: Option<Instant>,
    scan_remaining: u64,
    connecting: Option<Connecting>,
    generation: u64,
    link: Option<Link>,
}

impl Worker {
    fn new(events_tx: Sender<BleHostEvent>, cmd_rx: UnboundedReceiver<Command>) -> Self {
        let (internal_tx, internal_rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            events_tx,
            cmd_rx,
            internal_tx,
            internal_rx,
            manager: None,
            adapter: None,
            central_events: None,
            discovered: BTreeMap::new(),
            devices: BTreeMap::new(),
            devices_dirty: false,
            last_devices_emit: Instant::now() - DEVICES_EMIT_EVERY,
            scanning: false,
            scan_deadline: None,
            scan_remaining: 0,
            connecting: None,
            generation: 0,
            link: None,
        }
    }

    fn emit(&self, event: BleHostEvent) {
        let _ = self.events_tx.send(event);
    }

    fn next_generation(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.generation
    }

    async fn run(mut self) {
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let input = {
                let cmd_rx = &mut self.cmd_rx;
                let internal_rx = &mut self.internal_rx;
                let central_events = &mut self.central_events;
                tokio::select! {
                    cmd = cmd_rx.recv() => Input::Command(cmd),
                    msg = internal_rx.recv() => Input::Internal(msg),
                    ev = async {
                        match central_events.as_mut() {
                            Some(stream) => stream.next().await,
                            None => std::future::pending().await,
                        }
                    } => Input::Central(ev),
                    _ = ticker.tick() => Input::Tick,
                }
            };
            let shutdown = match input {
                Input::Command(Some(cmd)) => self.on_command(cmd).await,
                Input::Command(None) => true,
                Input::Central(Some(ev)) => {
                    self.on_central_event(ev).await;
                    false
                }
                Input::Central(None) => {
                    // The adapter event stream ended; drop it so the select
                    // branch idles on `pending()` instead of spinning.
                    self.central_events = None;
                    false
                }
                Input::Internal(Some(msg)) => {
                    self.on_internal(msg).await;
                    false
                }
                Input::Internal(None) => false,
                Input::Tick => {
                    self.on_tick().await;
                    false
                }
            };
            if shutdown {
                self.shutdown().await;
                break;
            }
        }
    }

    async fn shutdown(&mut self) {
        if self.scanning
            && let Some(adapter) = &self.adapter
        {
            let _ = tokio::time::timeout(Duration::from_secs(1), adapter.stop_scan()).await;
        }
        if let Some(connecting) = self.connecting.take() {
            connecting.task.abort();
        }
        if let Some(link) = self.link.take() {
            link.pump.abort();
            if let Some(pending) = link.pending
                && let PendingKind::Ctap { reply } = pending.kind
            {
                let _ = reply.send(Err("蓝牙会话已结束".to_string()));
            }
            let _ =
                tokio::time::timeout(Duration::from_secs(1), link.peripheral.disconnect()).await;
        }
    }

    // ---- adapter ----------------------------------------------------------

    async fn ensure_adapter(&mut self) -> Result<(), String> {
        if self.adapter.is_some() {
            return Ok(());
        }
        let manager = Manager::new()
            .await
            .map_err(|e| format!("无法访问系统蓝牙：{e}"))?;
        let adapters = manager
            .adapters()
            .await
            .map_err(|e| format!("枚举蓝牙适配器失败：{e}"))?;
        let adapter = adapters
            .into_iter()
            .next()
            .ok_or_else(|| "未发现可用的蓝牙适配器".to_string())?;
        let info = adapter.adapter_info().await.unwrap_or_default();
        let stream = adapter
            .events()
            .await
            .map_err(|e| format!("订阅蓝牙事件失败：{e}"))?;
        self.manager = Some(manager);
        self.adapter = Some(adapter);
        self.central_events = Some(stream);
        self.emit(BleHostEvent::Ready(info));
        Ok(())
    }

    // ---- commands ---------------------------------------------------------

    /// Returns `true` when the worker should exit.
    async fn on_command(&mut self, cmd: Command) -> bool {
        match cmd {
            Command::StartScan { secs } => self.start_scan(secs).await,
            Command::StopScan => self.stop_scan().await,
            Command::Connect { id } => self.connect(id).await,
            Command::Disconnect => self.disconnect_user().await,
            Command::Ctap { request, reply } => self.start_ctap(request, reply),
            Command::Shutdown => return true,
        }
        false
    }

    async fn start_scan(&mut self, secs: u64) {
        if self.link.is_some() || self.connecting.is_some() {
            self.emit(BleHostEvent::Error(
                "已连接或正在连接 BLE 设备，请先断开后再扫描".to_string(),
            ));
            return;
        }
        if let Err(err) = self.ensure_adapter().await {
            self.emit(BleHostEvent::Error(err));
            return;
        }
        let Some(adapter) = self.adapter.clone() else {
            return;
        };
        if self.scanning {
            let _ = tokio::time::timeout(Duration::from_secs(1), adapter.stop_scan()).await;
        }
        self.discovered.clear();
        self.devices.clear();
        self.devices_dirty = false;
        self.emit(BleHostEvent::Devices(Vec::new()));
        if let Err(err) = adapter.start_scan(ScanFilter::default()).await {
            self.emit(BleHostEvent::Error(format!("启动 BLE 扫描失败：{err}")));
            return;
        }
        self.scanning = true;
        self.scan_deadline = Some(Instant::now() + Duration::from_secs(secs));
        self.scan_remaining = secs;
        self.emit(BleHostEvent::Scan {
            active: true,
            remaining_secs: secs,
        });
    }

    async fn stop_scan(&mut self) {
        if self.scanning
            && let Some(adapter) = &self.adapter
        {
            let _ = tokio::time::timeout(Duration::from_secs(1), adapter.stop_scan()).await;
        }
        let was = self.scanning;
        self.scanning = false;
        self.scan_deadline = None;
        self.scan_remaining = 0;
        if was {
            self.emit(BleHostEvent::Scan {
                active: false,
                remaining_secs: 0,
            });
        }
    }

    async fn connect(&mut self, id: String) {
        if self.link.is_some() {
            self.emit(BleHostEvent::Error(
                "已有 BLE 连接，请先断开后再连接其他设备".to_string(),
            ));
            return;
        }
        if self.connecting.is_some() {
            self.emit(BleHostEvent::Error("正在连接中，请稍候…".to_string()));
            return;
        }
        self.stop_scan().await;
        let Some(peripheral) = self.discovered.get(&id).cloned() else {
            self.emit(BleHostEvent::Failed {
                id,
                error: attach_hint("设备已不在扫描列表中，请重新扫描".to_string()),
            });
            return;
        };
        let (name, address) = self
            .devices
            .get(&id)
            .map(|d| (d.name.clone(), d.address.clone()))
            .unwrap_or_else(|| (String::new(), peripheral.address().to_string()));
        let display_name = if name.is_empty() {
            "LibreKey".to_string()
        } else {
            name.clone()
        };
        self.emit(BleHostEvent::Connecting {
            id: id.clone(),
            name: display_name,
        });
        let generation = self.next_generation();
        let tx = self.internal_tx.clone();
        let periph = peripheral.clone();
        let id_task = id.clone();
        let task = tokio::spawn(async move {
            match connect_and_discover(&periph, generation, &tx).await {
                Ok(parts) => {
                    let _ = tx.send(Internal::LinkReady {
                        generation,
                        id: id_task,
                        name,
                        address,
                        parts: Box::new(parts),
                    });
                }
                Err(error) => {
                    let _ = tokio::time::timeout(Duration::from_secs(2), periph.disconnect()).await;
                    let _ = tx.send(Internal::LinkFailed {
                        generation,
                        id: id_task,
                        error,
                    });
                }
            }
        });
        self.connecting = Some(Connecting {
            generation,
            id,
            task,
        });
    }

    async fn disconnect_user(&mut self) {
        if let Some(connecting) = self.connecting.take() {
            connecting.task.abort();
            self.next_generation();
            if let Some(peripheral) = self.discovered.get(&connecting.id).cloned() {
                let _ = tokio::time::timeout(Duration::from_secs(2), peripheral.disconnect()).await;
            }
            self.emit(BleHostEvent::Disconnected {
                id: connecting.id,
                reason: "已取消连接".to_string(),
            });
            return;
        }
        if let Some(link) = self.link.take() {
            let id = link.id.clone();
            let reason = "已断开 BLE 连接".to_string();
            self.next_generation();
            link.pump.abort();
            if let Some(pending) = link.pending
                && let PendingKind::Ctap { reply } = pending.kind
            {
                let _ = reply.send(Err("BLE 已断开".to_string()));
            }
            let _ =
                tokio::time::timeout(Duration::from_secs(2), link.peripheral.disconnect()).await;
            self.emit(BleHostEvent::Disconnected { id, reason });
        }
    }

    fn start_ctap(&mut self, request: Vec<u8>, reply: Sender<Result<Vec<u8>, String>>) {
        let Some(link) = self.link.as_mut() else {
            let _ = reply.send(Err("尚未连接 BLE 设备".to_string()));
            return;
        };
        if !link.verified {
            let _ = reply.send(Err(
                "BLE 链路尚未验证完成（等待链路加密 / PING 响应）".to_string()
            ));
            return;
        }
        if link.pending.is_some() {
            let _ = reply.send(Err("BLE 通道忙：上一个请求仍在等待响应".to_string()));
            return;
        }
        let max_len = link.max_write_len();
        let chunks = split_fido_frame(CMD_MSG, &request, max_len);
        let generation = link.generation;
        let now = Instant::now();
        link.pending = Some(Pending {
            kind: PendingKind::Ctap { reply },
            deadline: now + CTAP_TIMEOUT,
            started: now,
        });
        spawn_writer(
            link.peripheral.clone(),
            link.control_point.clone(),
            link.write_type,
            chunks,
            generation,
            self.internal_tx.clone(),
        );
    }

    // ---- internal messages -------------------------------------------------

    async fn on_internal(&mut self, msg: Internal) {
        match msg {
            Internal::LinkReady {
                generation,
                id,
                name,
                address,
                parts,
            } => {
                self.on_link_ready(generation, id, name, address, *parts)
                    .await
            }
            Internal::LinkFailed {
                generation,
                id,
                error,
            } => {
                if self
                    .connecting
                    .as_ref()
                    .is_some_and(|c| c.generation == generation)
                {
                    self.connecting = None;
                    self.emit(BleHostEvent::Failed {
                        id,
                        error: attach_hint(error),
                    });
                }
            }
            Internal::Notification { generation, value } => {
                self.on_notification(generation, value);
            }
            Internal::PumpEnded { generation } => {
                if self
                    .link
                    .as_ref()
                    .is_some_and(|l| l.generation == generation)
                {
                    let id = self.drop_link("通知通道已关闭").await;
                    if let Some(id) = id {
                        self.emit(BleHostEvent::Disconnected {
                            id,
                            reason: "通知通道已关闭".to_string(),
                        });
                    }
                }
            }
            Internal::WriteDone { generation, result } => {
                if let Err(error) = result
                    && self
                        .link
                        .as_ref()
                        .is_some_and(|l| l.generation == generation)
                {
                    self.fail_pending(error).await;
                }
            }
        }
    }

    async fn on_link_ready(
        &mut self,
        generation: u64,
        id: String,
        name: String,
        address: String,
        parts: LinkParts,
    ) {
        let current = self
            .connecting
            .as_ref()
            .is_some_and(|c| c.generation == generation);
        if !current || self.link.is_some() {
            // Stale connect result (user cancelled / disconnected meanwhile).
            parts.pump.abort();
            let _ =
                tokio::time::timeout(Duration::from_secs(1), parts.peripheral.disconnect()).await;
            return;
        }
        self.connecting = None;
        let write_type = if parts
            .control_point
            .properties
            .contains(btleplug::api::CharPropFlags::WRITE)
        {
            WriteType::WithResponse
        } else {
            WriteType::WithoutResponse
        };
        let max_len = {
            let info = BleLinkInfo {
                id: id.clone(),
                name: name.clone(),
                address: address.clone(),
                control_point_length: parts.cpl,
                service_revision: parts.revision,
                mtu: parts.mtu,
                verified: false,
            };
            info.max_write_len()
        };
        let mut link = Link {
            generation,
            id,
            name,
            address,
            peripheral: parts.peripheral,
            control_point: parts.control_point,
            status: parts.status,
            cpl: parts.cpl,
            revision: parts.revision,
            mtu: parts.mtu,
            write_type,
            assembler: FidoFrameAssembler::new(),
            pump: parts.pump,
            verified: false,
            pending: None,
        };
        self.emit(BleHostEvent::Connected(link.info()));
        let chunks = split_fido_frame(CMD_PING, VERIFY_NONCE, max_len);
        let now = Instant::now();
        link.pending = Some(Pending {
            kind: PendingKind::Verify,
            deadline: now + VERIFY_TIMEOUT,
            started: now,
        });
        spawn_writer(
            link.peripheral.clone(),
            link.control_point.clone(),
            link.write_type,
            chunks,
            generation,
            self.internal_tx.clone(),
        );
        self.link = Some(link);
    }

    fn on_notification(&mut self, generation: u64, value: ValueNotification) {
        enum Outcome {
            Keepalive,
            Ping(Vec<u8>),
            Msg(Vec<u8>),
            Error(String),
        }
        let outcome = {
            let Some(link) = self.link.as_mut() else {
                return;
            };
            if link.generation != generation || value.uuid != link.status.uuid {
                return;
            }
            match link.assembler.push(&value.value) {
                Ok(None) => return,
                Err(_) => Outcome::Error("BLE 响应分片格式错误".to_string()),
                Ok(Some((CMD_KEEPALIVE, _))) => Outcome::Keepalive,
                Ok(Some((CMD_PING, payload))) => Outcome::Ping(payload.to_vec()),
                Ok(Some((CMD_MSG, payload))) => Outcome::Msg(payload.to_vec()),
                Ok(Some((CMD_ERROR, payload))) => {
                    let code = payload.first().copied().unwrap_or(0xFF);
                    Outcome::Error(fido_error_text(code))
                }
                Ok(Some((cmd, _))) => Outcome::Error(format!("BLE 响应命令未知（0x{cmd:02x}）")),
            }
        };
        match outcome {
            Outcome::Keepalive => {
                if let Some(pending) = self.link.as_mut().and_then(|l| l.pending.as_mut()) {
                    pending.deadline = Instant::now() + KEEPALIVE_EXTEND;
                }
            }
            Outcome::Ping(payload) => {
                let pending = self.link.as_mut().and_then(|l| l.pending.take());
                match pending.map(|p| (p.kind, p.started)) {
                    Some((PendingKind::Verify, started)) => {
                        if payload.as_slice() == VERIFY_NONCE {
                            let (id, rtt_ms) = {
                                let Some(link) = self.link.as_mut() else {
                                    return;
                                };
                                link.verified = true;
                                (link.id.clone(), started.elapsed().as_millis() as u64)
                            };
                            self.emit(BleHostEvent::Verified { id, rtt_ms });
                        } else {
                            self.pending_failed(None, "PING 回显内容不匹配".to_string());
                        }
                    }
                    Some((PendingKind::Ctap { reply }, _)) => {
                        let _ = reply.send(Err("收到意外的 PING 响应".to_string()));
                    }
                    None => {}
                }
            }
            Outcome::Msg(payload) => {
                let pending = self.link.as_mut().and_then(|l| l.pending.take());
                match pending.map(|p| p.kind) {
                    Some(PendingKind::Ctap { reply }) => {
                        let _ = reply.send(Ok(payload));
                    }
                    Some(PendingKind::Verify) => {
                        self.pending_failed(None, "收到意外的 MSG 响应".to_string());
                    }
                    None => {}
                }
            }
            Outcome::Error(error) => self.fail_pending_sync(error),
        }
    }

    fn fail_pending_sync(&mut self, error: String) {
        let pending = self.link.as_mut().and_then(|l| l.pending.take());
        match pending.map(|p| p.kind) {
            Some(PendingKind::Ctap { reply }) => {
                let _ = reply.send(Err(error));
            }
            Some(PendingKind::Verify) => self.pending_failed(None, error),
            None => {}
        }
    }

    /// Complete a failed verify: tear the link down and report it.
    fn pending_failed(&mut self, id: Option<String>, error: String) {
        if let Some(link) = self.link.take() {
            let id = id.unwrap_or(link.id.clone());
            link.pump.abort();
            self.spawn_disconnect(link.peripheral);
            self.emit(BleHostEvent::Failed {
                id,
                error: attach_hint(error),
            });
        }
    }

    fn spawn_disconnect(&self, peripheral: PlatformPeripheral) {
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(2), peripheral.disconnect()).await;
        });
    }

    async fn fail_pending(&mut self, error: String) {
        let verify_failed = self
            .link
            .as_mut()
            .and_then(|l| l.pending.take())
            .is_some_and(|p| match p.kind {
                PendingKind::Verify => true,
                PendingKind::Ctap { reply } => {
                    let _ = reply.send(Err(error.clone()));
                    false
                }
            });
        if verify_failed {
            self.pending_failed(None, error);
        }
    }

    async fn drop_link(&mut self, reason: &str) -> Option<String> {
        let link = self.link.take()?;
        link.pump.abort();
        if let Some(pending) = link.pending {
            match pending.kind {
                PendingKind::Ctap { reply } => {
                    let _ = reply.send(Err(reason.to_string()));
                }
                PendingKind::Verify => {}
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), link.peripheral.disconnect()).await;
        Some(link.id)
    }

    // ---- central events ----------------------------------------------------

    async fn on_central_event(&mut self, event: CentralEvent) {
        match event {
            CentralEvent::DeviceDiscovered(id)
            | CentralEvent::DeviceUpdated(id)
            | CentralEvent::ServicesAdvertisement { id, .. }
            | CentralEvent::RssiUpdate { id, .. } => {
                self.refresh_device(&id).await;
            }
            CentralEvent::DeviceDisconnected(id) => {
                let id_str = id.to_string();
                let link_hit = self.link.as_ref().is_some_and(|l| l.id == id_str);
                if link_hit {
                    self.drop_link("设备已断开连接").await;
                    self.emit(BleHostEvent::Disconnected {
                        id: id_str,
                        reason: "设备已断开连接".to_string(),
                    });
                }
            }
            _ => {}
        }
    }

    async fn refresh_device(&mut self, id: &btleplug::platform::PeripheralId) {
        let Some(adapter) = self.adapter.clone() else {
            return;
        };
        let Ok(peripheral) = adapter.peripheral(id).await else {
            return;
        };
        let Ok(Some(props)) = peripheral.properties().await else {
            return;
        };
        let name = props
            .local_name
            .clone()
            .or_else(|| props.advertisement_name.clone())
            .unwrap_or_default();
        if !device_matches(Some(&name), &props.services) {
            return;
        }
        let key = id.to_string();
        let address = props.address.to_string();
        let has_fido_service = props.services.iter().any(|uuid| *uuid == FIDO_SERVICE_UUID);
        let device = BleDevice {
            id: key.clone(),
            name,
            address,
            rssi: props.rssi,
            has_fido_service,
        };
        if self.devices.get(&key) != Some(&device) {
            self.devices.insert(key.clone(), device);
            self.devices_dirty = true;
        }
        self.discovered.insert(key, peripheral);
    }

    // ---- periodic tick -----------------------------------------------------

    async fn on_tick(&mut self) {
        let now = Instant::now();
        if self.scanning
            && let Some(deadline) = self.scan_deadline
        {
            if now >= deadline {
                self.stop_scan().await;
            } else {
                let remaining = deadline.saturating_duration_since(now).as_secs() + 1;
                if remaining != self.scan_remaining {
                    self.scan_remaining = remaining;
                    self.emit(BleHostEvent::Scan {
                        active: true,
                        remaining_secs: remaining,
                    });
                }
            }
        }
        if self.devices_dirty && now.duration_since(self.last_devices_emit) >= DEVICES_EMIT_EVERY {
            self.devices_dirty = false;
            self.last_devices_emit = now;
            let mut list: Vec<BleDevice> = self.devices.values().cloned().collect();
            list.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.address.cmp(&b.address)));
            self.emit(BleHostEvent::Devices(list));
        }
        let expired = self
            .link
            .as_ref()
            .and_then(|l| l.pending.as_ref())
            .is_some_and(|p| now >= p.deadline);
        if expired {
            let verify = self
                .link
                .as_mut()
                .and_then(|l| l.pending.take())
                .is_some_and(|p| match p.kind {
                    PendingKind::Ctap { reply } => {
                        let _ = reply.send(Err("设备响应超时".to_string()));
                        false
                    }
                    PendingKind::Verify => true,
                });
            if verify {
                self.pending_failed(
                    None,
                    "等待设备响应超时（链路配对/加密未完成或开发板未回应 PING）".to_string(),
                );
            }
        }
    }
}

// ---- connect / write tasks -------------------------------------------------

fn split_fido_frame(cmd: u8, payload: &[u8], max_len: usize) -> Vec<Vec<u8>> {
    let mut splitter = FidoFrameSplitter::new(cmd, payload, max_len);
    let mut out = Vec::new();
    let mut buf = vec![0u8; max_len.max(4)];
    while let Some(chunk) = splitter.next_chunk(&mut buf) {
        out.push(chunk.to_vec());
    }
    out
}

fn spawn_writer(
    peripheral: PlatformPeripheral,
    control_point: Characteristic,
    write_type: WriteType,
    chunks: Vec<Vec<u8>>,
    generation: u64,
    tx: UnboundedSender<Internal>,
) {
    tokio::spawn(async move {
        let mut result = Ok(());
        for chunk in chunks {
            match tokio::time::timeout(
                WRITE_TIMEOUT,
                peripheral.write(&control_point, &chunk, write_type),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    result = Err(format!("GATT 写入失败：{err}"));
                    break;
                }
                Err(_) => {
                    result = Err("GATT 写入超时".to_string());
                    break;
                }
            }
        }
        let _ = tx.send(Internal::WriteDone { generation, result });
    });
}

async fn connect_and_discover(
    peripheral: &PlatformPeripheral,
    generation: u64,
    tx: &UnboundedSender<Internal>,
) -> Result<LinkParts, String> {
    tokio::time::timeout(CONNECT_TIMEOUT, peripheral.connect())
        .await
        .map_err(|_| "连接超时（15 秒）：请确认开发板仍在发现窗口内并靠近电脑".to_string())?
        .map_err(|e| format!("连接设备失败：{e}"))?;

    tokio::time::timeout(DISCOVER_TIMEOUT, peripheral.discover_services())
        .await
        .map_err(|_| "GATT 服务发现超时".to_string())?
        .map_err(|e| format!("GATT 服务发现失败：{e}"))?;

    let characteristics: Vec<Characteristic> = peripheral
        .characteristics()
        .into_iter()
        .filter(|c| c.service_uuid == FIDO_SERVICE_UUID)
        .collect();
    if characteristics.is_empty() {
        return Err("设备未提供 FIDO BLE 服务（0xFFFD）".to_string());
    }
    let find = |uuid: Uuid, what: &str| -> Result<Characteristic, String> {
        characteristics
            .iter()
            .find(|c| c.uuid == uuid)
            .cloned()
            .ok_or_else(|| format!("设备缺少 FIDO 特征 {what}"))
    };
    let control_point = find(CHAR_CONTROL_POINT_UUID, "fidoControlPoint（F1D0FFF1）")?;
    let status = find(CHAR_STATUS_UUID, "fidoStatus（F1D0FFF2）")?;
    let length_char = find(
        CHAR_CONTROL_POINT_LENGTH_UUID,
        "fidoControlPointLength（F1D0FFF3）",
    )?;
    let revision_char = find(
        CHAR_SERVICE_REVISION_UUID,
        "fidoServiceRevisionBitfield（F1D0FFF4）",
    )?;

    let length_bytes = tokio::time::timeout(READ_TIMEOUT, peripheral.read(&length_char))
        .await
        .map_err(|_| "读取控制点长度超时".to_string())?
        .map_err(|e| format!("读取控制点长度失败：{e}"))?;
    let cpl = parse_control_point_length(&length_bytes)?;

    let revision_bytes = tokio::time::timeout(READ_TIMEOUT, peripheral.read(&revision_char))
        .await
        .map_err(|_| "读取 FIDO 版本位图超时".to_string())?
        .map_err(|e| format!("读取 FIDO 版本位图失败：{e}"))?;
    let revision = revision_bytes.first().copied().unwrap_or(0);
    if revision & 0x20 == 0 {
        return Err(format!(
            "设备未声明 FIDO2 支持（fidoServiceRevisionBitfield=0x{revision:02x}）"
        ));
    }

    // Subscribing to the authenticated status characteristic also triggers
    // LE Secure Connections pairing on systems that pair on first secured
    // access (macOS). With Just Works firmware this completes without any
    // passkey prompt; KeyboardOnly firmware may ask the user for a code.
    let mut notifications = tokio::time::timeout(SUBSCRIBE_TIMEOUT, async {
        let stream = peripheral
            .notifications()
            .await
            .map_err(|e| format!("订阅通知流失败：{e}"))?;
        peripheral
            .subscribe(&status)
            .await
            .map_err(|e| format!("订阅 fidoStatus 失败：{e}"))?;
        Ok::<_, String>(stream)
    })
    .await
    .map_err(|_| "订阅 fidoStatus 超时（配对/加密尚未完成？）".to_string())??;

    let pump_tx = tx.clone();
    let pump = tokio::spawn(async move {
        while let Some(value) = notifications.next().await {
            if pump_tx
                .send(Internal::Notification { generation, value })
                .is_err()
            {
                break;
            }
        }
        let _ = pump_tx.send(Internal::PumpEnded { generation });
    });

    let mtu = peripheral.mtu().max(DEFAULT_MTU);
    Ok(LinkParts {
        peripheral: peripheral.clone(),
        control_point,
        status,
        cpl,
        revision,
        mtu,
        pump,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn librekey_names_and_fido_service_match() {
        assert!(is_libreykey_name("LibreKey-C6"));
        assert!(!is_libreykey_name("LibreKey"));
        assert!(device_matches(Some("LibreKey-C3"), &[]));
        assert!(device_matches(None, &[FIDO_SERVICE_UUID]));
        assert!(device_matches(Some("Other"), &[FIDO_SERVICE_UUID]));
        assert!(!device_matches(Some("Other"), &[uuid_from_u16(0x1800)]));
        assert!(!device_matches(None, &[]));
    }

    #[test]
    fn control_point_length_validation() {
        assert_eq!(parse_control_point_length(&[0x00, 0x02]), Ok(512));
        assert_eq!(parse_control_point_length(&[64, 0]), Ok(64));
        assert_eq!(parse_control_point_length(&[20, 0]), Ok(20));
        assert!(parse_control_point_length(&[]).is_err());
        assert!(parse_control_point_length(&[19, 0]).is_err());
        assert!(parse_control_point_length(&[0x01, 0x04]).is_err());
    }

    #[test]
    fn link_write_len_respects_mtu_and_control_point_length() {
        let info = BleLinkInfo {
            id: String::new(),
            name: String::new(),
            address: String::new(),
            control_point_length: 512,
            service_revision: 0x20,
            mtu: 23,
            verified: false,
        };
        // MTU 23 → 20 bytes per write.
        assert_eq!(info.max_write_len(), 20);
        let info = BleLinkInfo { mtu: 247, ..info };
        assert_eq!(info.max_write_len(), 244);
        let info = BleLinkInfo {
            control_point_length: 64,
            mtu: 515,
            ..info
        };
        assert_eq!(info.max_write_len(), 64);
        let info = BleLinkInfo { mtu: 1, ..info };
        assert_eq!(info.max_write_len(), 20);
    }

    #[test]
    fn split_fido_frame_caps_chunk_size() {
        let payload = vec![7u8; 70];
        let chunks = split_fido_frame(CMD_MSG, &payload, 20);
        assert!(chunks.iter().all(|c| c.len() <= 20));
        // init carries 17 bytes, each continuation 19 bytes: 1 + 3 = 4 chunks.
        assert_eq!(chunks.len(), 4);
        assert_eq!(chunks[0][0], CMD_MSG);
        assert_eq!(&chunks[0][1..3], &[0, 70]);
        assert_eq!(chunks[1][0], 0);
        let mut assembler = FidoFrameAssembler::new();
        let mut done = None;
        for chunk in &chunks {
            done = assembler.push(chunk).unwrap();
        }
        let (cmd, data) = done.unwrap();
        assert_eq!(cmd, CMD_MSG);
        assert_eq!(data, &payload[..]);
    }

    #[test]
    fn fido_errors_and_hints_are_readable() {
        assert!(fido_error_text(librekey_ble::fido::ERR_CHANNEL_BUSY).contains("通道忙"));
        assert!(fido_error_text(0x7F).contains("0x7f"));
        assert!(ble_error_hint("Insufficient Authentication").contains("Just Works"));
        assert!(ble_error_hint("Insufficient Authentication").contains("配对码"));
        assert!(ble_error_hint("Permission denied").contains("配对码"));
        assert!(ble_error_hint("连接超时").contains("BOOT"));
        let formatted = attach_hint("connect timed out".to_string());
        assert!(formatted.starts_with("connect timed out（"));
    }

    #[test]
    fn device_label_lists_name_address_and_rssi() {
        let dev = BleDevice {
            id: "x".to_string(),
            name: "LibreKey-C6".to_string(),
            address: "AA:BB".to_string(),
            rssi: Some(-42),
            has_fido_service: true,
        };
        assert_eq!(dev.label(), "LibreKey-C6 · AA:BB · -42 dBm");
        let dev = BleDevice {
            name: String::new(),
            address: String::new(),
            rssi: None,
            ..dev
        };
        assert_eq!(dev.label(), "未命名 BLE 设备");
    }
}
