//! CTAP2 authenticator management over FIDO HID (CTAPHID).
//!
//! Talks to a LibreKey board's USB HID interface (usage page `0xF1D0`) from
//! the host: authenticatorGetInfo, PIN retries, PIN set/change (clientPIN
//! with PIN/UV Auth Protocol 1) and authenticatorConfig (toggle `alwaysUv`,
//! set minimum PIN length). Everything above the 64-byte report transport is
//! implemented here: CTAPHID INIT/channel allocation, message fragmentation,
//! CBOR encoding/decoding and the clientPIN crypto using `librekey-core`'s
//! primitives.
//!
//! USB HID channels go through `hidapi` (CH32V203 / STM32F411 / RP2040);
//! the ESP32 family exposes the same CTAP2 commands over the FIDO BLE GATT
//! service once the link is paired and verified (see [`crate::ble_host`]).

use std::ffi::CString;
use std::time::{Duration, Instant};

use librekey_core::cbor::{self, Len, Reader, Writer};
use librekey_core::crypto;

/// FIDO HID usage page and usage (CTAP2 USB HID).
pub const FIDO_USAGE_PAGE: u16 = 0xF1D0;
pub const FIDO_USAGE: u16 = 0x01;
/// HID report size for CTAPHID.
pub const HID_REPORT: usize = 64;
/// Broadcast channel ID used only for CTAPHID_INIT.
pub const BROADCAST_CID: u32 = 0xFFFF_FFFF;

const CMD_INIT: u8 = 0x06;
const CMD_CBOR: u8 = 0x10;
const CMD_KEEPALIVE: u8 = 0x3B;
const CMD_ERROR: u8 = 0x3F;

const CTAP_GET_INFO: u8 = 0x04;
const CTAP_CLIENT_PIN: u8 = 0x06;
const CTAP_CONFIG: u8 = 0x0D;

const PIN_PROTOCOL: u64 = 1;
const PIN_GET_RETRIES: u64 = 0x01;
const PIN_GET_KEY_AGREEMENT: u64 = 0x02;
const PIN_SET_PIN: u64 = 0x03;
const PIN_CHANGE_PIN: u64 = 0x04;
const PIN_GET_TOKEN_PERMISSIONS: u64 = 0x09;
const PERM_ACFG: u64 = 0x20;

const CFG_TOGGLE_ALWAYS_UV: u64 = 0x02;
const CFG_SET_MIN_PIN_LENGTH: u64 = 0x03;

/// Shortest PIN the LibreKey core accepts (`INITIAL_MIN_PIN_LENGTH`).
pub const MIN_PIN_LEN: usize = 4;
/// Longest PIN in Unicode code points (`MAX_PIN_LENGTH`).
pub const MAX_PIN_LEN: usize = 63;

/// Human-readable text for a CTAP2 / CTAPHID status byte.
pub fn ctap_error_text(code: u8) -> String {
    match code {
        0x01 => "设备不支持该命令（固件可能较旧）".to_string(),
        0x02 => "参数无效".to_string(),
        0x03 => "参数长度无效".to_string(),
        0x0A => "通道需要重新初始化".to_string(),
        0x0B => "通道无效（请重新扫描设备）".to_string(),
        0x14 => "缺少必要参数".to_string(),
        0x21 => "设备正在处理".to_string(),
        0x23 => "等待用户在设备上确认".to_string(),
        0x27 => "操作被拒绝".to_string(),
        0x2B => "设备不支持该选项".to_string(),
        0x2D => "操作已取消".to_string(),
        0x2F => "等待用户操作超时".to_string(),
        0x30 => "当前状态不允许该操作".to_string(),
        0x31 => "PIN 错误".to_string(),
        0x32 => "PIN 已锁定（重试次数耗尽）".to_string(),
        0x33 => "PIN 认证失败".to_string(),
        0x34 => "PIN 认证已锁定".to_string(),
        0x35 => "设备尚未设置 PIN".to_string(),
        0x36 => "需要 PIN".to_string(),
        0x37 => "PIN 不符合策略（长度不足或过于简单）".to_string(),
        0x38 => "PIN 令牌已过期，请重试".to_string(),
        0x3B => "需要用户在设备上确认".to_string(),
        0x3E => "设备不支持该子命令（固件可能较旧）".to_string(),
        0x40 => "权限不足（需要 PIN 管理员令牌）".to_string(),
        other => format!("CTAP 错误 0x{other:02x}"),
    }
}

/// Human-readable text for a CTAPHID transport error byte.
pub fn hid_error_text(code: u8) -> String {
    match code {
        0x01 => "无效命令".to_string(),
        0x02 => "无效参数".to_string(),
        0x03 => "消息不完整".to_string(),
        0x04 => "无效序列号".to_string(),
        0x05 => "设备响应超时".to_string(),
        0x06 => "通道忙".to_string(),
        0x0A => "需要锁定通道".to_string(),
        0x0B => "通道无效".to_string(),
        0x7F => "其他错误".to_string(),
        other => format!("CTAPHID 错误 0x{other:02x}"),
    }
}

/// One enumerated FIDO HID interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FidoDevice {
    /// Platform HID path (opaque; pass back to open the device).
    pub path: Vec<u8>,
    pub vid: u16,
    pub pid: u16,
    pub product: String,
    pub serial: String,
}

impl FidoDevice {
    /// Stable key for UI selection.
    pub fn key(&self) -> String {
        format!(
            "{}:{:04x}:{:04x}:{}",
            String::from_utf8_lossy(&self.path),
            self.vid,
            self.pid,
            self.serial
        )
    }

    /// One-line label (`1209:0002 · LibreKey · SN …`).
    pub fn label(&self) -> String {
        format_fido_label(self.vid, self.pid, &self.product, &self.serial)
    }
}

/// Pure label builder for a FIDO HID device.
pub fn format_fido_label(vid: u16, pid: u16, product: &str, serial: &str) -> String {
    let mut parts = vec![format!("{vid:04x}:{pid:04x}")];
    let product = product.trim();
    if !product.is_empty() {
        parts.push(product.to_string());
    } else {
        parts.push("FIDO HID".to_string());
    }
    let serial = serial.trim();
    if !serial.is_empty() {
        parts.push(format!("SN {serial}"));
    }
    parts.join(" · ")
}

/// Enumerate FIDO HID interfaces currently attached over USB.
pub fn list_fido_devices() -> Vec<FidoDevice> {
    let _guard = crate::lock_hardware_enum();
    let Ok(api) = hidapi::HidApi::new() else {
        return Vec::new();
    };
    let mut out: Vec<FidoDevice> = api
        .device_list()
        .filter(|d| d.usage_page() == FIDO_USAGE_PAGE && d.usage() == FIDO_USAGE)
        .map(|d| FidoDevice {
            path: d.path().to_bytes().to_vec(),
            vid: d.vendor_id(),
            pid: d.product_id(),
            product: d.product_string().unwrap_or("").to_string(),
            serial: d.serial_number().unwrap_or("").to_string(),
        })
        .collect();
    out.sort_by(|a, b| {
        a.vid
            .cmp(&b.vid)
            .then(a.pid.cmp(&b.pid))
            .then(a.serial.cmp(&b.serial))
    });
    out.dedup_by(|a, b| a.path == b.path);
    out
}

/// 64-byte report transport (HID interrupt endpoints; in-memory in tests).
pub trait Transport {
    fn send(&mut self, report: &[u8; HID_REPORT]) -> Result<(), String>;
    /// Blocking receive with a timeout; an error means timeout/closed.
    fn recv(&mut self, timeout: Duration) -> Result<[u8; HID_REPORT], String>;
}

/// hidapi-backed transport for a FIDO HID interface.
pub struct HidTransport {
    device: hidapi::HidDevice,
}

impl HidTransport {
    pub fn open(path: &[u8]) -> Result<Self, String> {
        let _guard = crate::lock_hardware_enum();
        let api = hidapi::HidApi::new().map_err(|e| format!("HID 初始化失败：{e}"))?;
        let cpath = CString::new(path).map_err(|_| "无效的 HID 路径".to_string())?;
        let device = api
            .open_path(&cpath)
            .map_err(|e| format!("打开 HID 设备失败：{e}"))?;
        Ok(Self { device })
    }
}

impl Transport for HidTransport {
    fn send(&mut self, report: &[u8; HID_REPORT]) -> Result<(), String> {
        // Numbered report: leading 0x00 report ID, then the 64-byte report.
        let mut buf = [0u8; HID_REPORT + 1];
        buf[1..].copy_from_slice(report);
        let n = self
            .device
            .write(&buf)
            .map_err(|e| format!("HID 写入失败：{e}"))?;
        if n == 0 {
            return Err("HID 写入失败：设备已断开".to_string());
        }
        Ok(())
    }

    fn recv(&mut self, timeout: Duration) -> Result<[u8; HID_REPORT], String> {
        let mut buf = [0u8; HID_REPORT + 1];
        let ms = timeout.as_millis().clamp(1, i32::MAX as u128) as i32;
        let n = self
            .device
            .read_timeout(&mut buf, ms)
            .map_err(|e| format!("HID 读取失败：{e}"))?;
        if n == 0 {
            return Err("HID 读取超时".to_string());
        }
        let mut report = [0u8; HID_REPORT];
        if n > HID_REPORT {
            report.copy_from_slice(&buf[1..HID_REPORT + 1]);
        } else if n == HID_REPORT {
            // Unnumbered report: bytes start at index 0.
            report.copy_from_slice(&buf[..HID_REPORT]);
        } else {
            return Err("HID 报告长度异常".to_string());
        }
        Ok(report)
    }
}

/// Split one CTAPHID message into 64-byte reports.
pub fn pack_message(cid: u32, cmd: u8, payload: &[u8]) -> Vec<[u8; HID_REPORT]> {
    let mut packets = Vec::new();
    let mut first = [0u8; HID_REPORT];
    first[..4].copy_from_slice(&cid.to_be_bytes());
    first[4] = cmd | 0x80;
    first[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    let take = payload.len().min(57);
    first[7..7 + take].copy_from_slice(&payload[..take]);
    packets.push(first);
    let mut offset = take;
    let mut seq = 0u8;
    while offset < payload.len() {
        let mut p = [0u8; HID_REPORT];
        p[..4].copy_from_slice(&cid.to_be_bytes());
        p[4] = seq;
        let n = (payload.len() - offset).min(59);
        p[5..5 + n].copy_from_slice(&payload[offset..offset + n]);
        packets.push(p);
        offset += n;
        seq = seq.wrapping_add(1);
    }
    packets
}

/// Reassembles CTAPHID messages from response reports.
#[derive(Default)]
pub struct Assembler {
    active: bool,
    cid: u32,
    cmd: u8,
    total: usize,
    data: Vec<u8>,
}

impl Assembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one report; returns a complete `(cid, cmd, payload)` when done.
    pub fn feed(&mut self, report: &[u8; HID_REPORT]) -> Option<(u32, u8, Vec<u8>)> {
        let cid = u32::from_be_bytes([report[0], report[1], report[2], report[3]]);
        if report[4] & 0x80 != 0 {
            let cmd = report[4] & 0x7f;
            let total = u16::from_be_bytes([report[5], report[6]]) as usize;
            let take = total.min(57);
            self.data.clear();
            self.data.extend_from_slice(&report[7..7 + take]);
            self.cid = cid;
            self.cmd = cmd;
            self.total = total;
            self.active = true;
            if self.data.len() == total {
                self.active = false;
                return Some((cid, cmd, std::mem::take(&mut self.data)));
            }
            return None;
        }
        if !self.active || cid != self.cid {
            return None;
        }
        let need = self.total.saturating_sub(self.data.len());
        let n = need.min(59);
        self.data.extend_from_slice(&report[5..5 + n]);
        if self.data.len() == self.total {
            self.active = false;
            return Some((self.cid, self.cmd, std::mem::take(&mut self.data)));
        }
        None
    }
}

// ---- minimal CBOR tree for responses --------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Val {
    Uint(u64),
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Val>),
    Map(Vec<(Val, Val)>),
    Bool(bool),
    Null,
}

impl Val {
    fn parse(data: &[u8]) -> Result<Val, String> {
        let mut r = Reader::new(data);
        let v = Self::read(&mut r)?;
        if !r.is_empty() {
            return Err("CBOR 响应末尾有多余数据".to_string());
        }
        Ok(v)
    }

    fn read(r: &mut Reader<'_>) -> Result<Val, String> {
        let t = r.peek_type().map_err(cbor_text)?;
        match t.major {
            0 => r.read_uint().map(Val::Uint).map_err(cbor_text),
            1 => r.read_int().map(Val::Int).map_err(cbor_text),
            2 => r
                .read_bytes()
                .map(|b| Val::Bytes(b.to_vec()))
                .map_err(cbor_text),
            3 => r
                .read_text()
                .map(|s| Val::Text(s.to_string()))
                .map_err(cbor_text),
            4 => {
                let len = r.read_array_len().map_err(cbor_text)?;
                let n = match len {
                    Len::Def(n) => n,
                    Len::Indef => usize::MAX,
                };
                let mut items = Vec::new();
                let mut i = 0;
                loop {
                    if i == n {
                        break;
                    }
                    if len == Len::Indef && r.is_break() {
                        r.read_break().map_err(cbor_text)?;
                        break;
                    }
                    items.push(Self::read(r)?);
                    i += 1;
                }
                Ok(Val::Array(items))
            }
            5 => {
                let len = r.read_map_len().map_err(cbor_text)?;
                let n = match len {
                    Len::Def(n) => n,
                    Len::Indef => usize::MAX,
                };
                let mut items = Vec::new();
                let mut i = 0;
                loop {
                    if i == n {
                        break;
                    }
                    if len == Len::Indef && r.is_break() {
                        r.read_break().map_err(cbor_text)?;
                        break;
                    }
                    let k = Self::read(r)?;
                    let v = Self::read(r)?;
                    items.push((k, v));
                    i += 1;
                }
                Ok(Val::Map(items))
            }
            7 => {
                let v = r.read_type().map_err(cbor_text)?;
                match v.arg {
                    20 => Ok(Val::Bool(false)),
                    21 => Ok(Val::Bool(true)),
                    22 => Ok(Val::Null),
                    _ => Err("不支持的 CBOR 简单值".to_string()),
                }
            }
            _ => Err("不支持的 CBOR 类型".to_string()),
        }
    }

    fn get(&self, key: i64) -> Option<&Val> {
        let Val::Map(items) = self else {
            return None;
        };
        items.iter().find_map(|(k, v)| match k {
            Val::Uint(n) if *n <= i64::MAX as u64 && *n as i64 == key => Some(v),
            Val::Int(n) if *n == key => Some(v),
            _ => None,
        })
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Val::Uint(n) => Some(*n),
            _ => None,
        }
    }
}

fn cbor_text(e: cbor::Error) -> String {
    format!("CBOR 解析失败：{e:?}")
}

// ---- authenticator info ---------------------------------------------------

/// Parsed `authenticatorGetInfo` response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatorInfo {
    pub versions: Vec<String>,
    pub extensions: Vec<String>,
    pub aaguid: String,
    pub options: Vec<(String, bool)>,
    pub max_msg_size: Option<u64>,
    pub pin_protocols: Vec<u64>,
    pub transports: Vec<String>,
    pub min_pin_length: Option<u64>,
    pub firmware_version: Option<u64>,
    pub force_pin_change: Option<bool>,
    pub remaining_credentials: Option<u64>,
}

impl AuthenticatorInfo {
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let root = Val::parse(data)?;
        if !matches!(root, Val::Map(_)) {
            return Err("GetInfo 响应不是映射".to_string());
        }
        let strings = |key: i64| -> Vec<String> {
            root.get(key)
                .and_then(|v| match v {
                    Val::Array(items) => Some(
                        items
                            .iter()
                            .filter_map(|i| match i {
                                Val::Text(s) => Some(s.clone()),
                                _ => None,
                            })
                            .collect(),
                    ),
                    _ => None,
                })
                .unwrap_or_default()
        };
        let aaguid = match root.get(3) {
            Some(Val::Bytes(b)) => b.iter().map(|x| format!("{x:02x}")).collect::<String>(),
            _ => String::new(),
        };
        let options = match root.get(4) {
            Some(Val::Map(items)) => items
                .iter()
                .filter_map(|(k, v)| match (k, v) {
                    (Val::Text(name), Val::Bool(flag)) => Some((name.clone(), *flag)),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        let pin_protocols = match root.get(6) {
            Some(Val::Array(items)) => items.iter().filter_map(Val::as_u64).collect(),
            _ => Vec::new(),
        };
        Ok(Self {
            versions: strings(1),
            extensions: strings(2),
            aaguid,
            options,
            max_msg_size: root.get(5).and_then(Val::as_u64),
            pin_protocols,
            transports: strings(9),
            // Key numbers per CTAP 2.1 Proposed Standard (2021-06-15).
            force_pin_change: root.get(0x0C).and_then(|v| match v {
                Val::Bool(b) => Some(*b),
                _ => None,
            }),
            min_pin_length: root.get(0x0D).and_then(Val::as_u64),
            firmware_version: root.get(0x0E).and_then(Val::as_u64),
            remaining_credentials: root.get(0x14).and_then(Val::as_u64),
        })
    }

    pub fn option(&self, name: &str) -> Option<bool> {
        self.options
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| *v)
    }

    /// True when a PIN is currently set (`clientPin` option true).
    pub fn pin_set(&self) -> bool {
        self.option("clientPin").unwrap_or(false)
    }

    /// True when `alwaysUv` is on.
    pub fn always_uv(&self) -> bool {
        self.option("alwaysUv").unwrap_or(false)
    }

    pub fn versions_label(&self) -> String {
        if self.versions.is_empty() {
            "未知".to_string()
        } else {
            self.versions.join(" · ")
        }
    }
}

// ---- CTAPHID / CTAP2 client ----------------------------------------------

/// Message-level CTAP2 channel: sends one CTAP2 command plus CBOR params and
/// returns the CBOR response with the status byte stripped.
pub trait CtapChannel {
    fn exchange(&mut self, cmd: u8, params: &[u8]) -> Result<Vec<u8>, String>;
}

/// CTAPHID channel over a 64-byte report [`Transport`] (USB HID).
pub struct CtapHidChannel<T: Transport> {
    transport: T,
    cid: u32,
    assembler: Assembler,
}

impl<T: Transport> CtapHidChannel<T> {
    /// Run CTAPHID_INIT and allocate a channel.
    pub fn connect(mut transport: T) -> Result<Self, String> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| format!("随机数生成失败：{e}"))?;
        for p in pack_message(BROADCAST_CID, CMD_INIT, &nonce) {
            transport.send(&p)?;
        }
        let mut channel = Self {
            transport,
            cid: 0,
            assembler: Assembler::new(),
        };
        let (cid, payload) = channel.wait_message(CMD_INIT, true, Duration::from_secs(3))?;
        if payload.len() < 17 || payload[..8] != nonce {
            return Err("CTAPHID INIT 响应无效".to_string());
        }
        if payload[12] != 2 {
            return Err(format!("不支持的 CTAPHID 协议版本：{}", payload[12]));
        }
        // CTAP 2.1 §8.2.9.1.3: the reply travels on the channel the INIT was
        // sent on (the broadcast channel); the newly allocated CID is in the
        // payload, not in the packet's CID field.
        let _ = cid;
        let allocated = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);
        if allocated == 0 || allocated == BROADCAST_CID {
            return Err("CTAPHID INIT 响应无效".to_string());
        }
        channel.cid = allocated;
        Ok(channel)
    }

    fn send_message(&mut self, cid: u32, cmd: u8, payload: &[u8]) -> Result<(), String> {
        for p in pack_message(cid, cmd, payload) {
            self.transport.send(&p)?;
        }
        Ok(())
    }

    /// Read until a complete message with `expected_cmd` arrives (keepalives
    /// are ignored; transport timeouts poll until the overall deadline).
    fn wait_message(
        &mut self,
        expected_cmd: u8,
        init: bool,
        timeout: Duration,
    ) -> Result<(u32, Vec<u8>), String> {
        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err("设备响应超时".to_string());
            }
            let wait = (deadline - now).min(Duration::from_millis(250));
            let Ok(report) = self.transport.recv(wait) else {
                continue;
            };
            let Some((cid, cmd, payload)) = self.assembler.feed(&report) else {
                continue;
            };
            if cmd == CMD_KEEPALIVE {
                continue;
            }
            if !init && cid != self.cid {
                continue;
            }
            if cmd == CMD_ERROR {
                let code = payload.first().copied().unwrap_or(0x7F);
                return Err(hid_error_text(code));
            }
            if cmd != expected_cmd {
                continue;
            }
            return Ok((cid, payload));
        }
    }
}

impl<T: Transport> CtapChannel for CtapHidChannel<T> {
    /// Send one CTAP2 command (payload = CBOR params) and return the CBOR
    /// response with the status byte stripped.
    fn exchange(&mut self, cmd: u8, params: &[u8]) -> Result<Vec<u8>, String> {
        if self.cid == 0 {
            return Err("尚未连接设备".to_string());
        }
        let mut body = Vec::with_capacity(1 + params.len());
        body.push(cmd);
        body.extend_from_slice(params);
        self.send_message(self.cid, CMD_CBOR, &body)?;
        let (_, payload) = self.wait_message(CMD_CBOR, false, Duration::from_secs(8))?;
        let status = *payload
            .first()
            .ok_or_else(|| "设备返回了空响应".to_string())?;
        if status != 0 {
            return Err(ctap_error_text(status));
        }
        Ok(payload[1..].to_vec())
    }
}

/// CTAP2 over the BLE FIDO `MSG` frame on an already verified link.
pub struct BleCtapChannel {
    control: crate::ble_host::BleControl,
}

impl BleCtapChannel {
    pub fn new(control: crate::ble_host::BleControl) -> Self {
        Self { control }
    }
}

impl CtapChannel for BleCtapChannel {
    fn exchange(&mut self, cmd: u8, params: &[u8]) -> Result<Vec<u8>, String> {
        let mut body = Vec::with_capacity(1 + params.len());
        body.push(cmd);
        body.extend_from_slice(params);
        // FIDO BLE (unlike CTAPHID) frames carry the raw CTAP2 request in a
        // `MSG` frame; the firmware bridge maps it onto its CTAPHID channel.
        let payload = self.control.ctap(body)?;
        let status = *payload
            .first()
            .ok_or_else(|| "设备返回了空响应".to_string())?;
        if status != 0 {
            return Err(ctap_error_text(status));
        }
        Ok(payload[1..].to_vec())
    }
}

/// A connected CTAP2 authenticator over a [`CtapChannel`].
pub struct CtapClient<C: CtapChannel = CtapHidChannel<HidTransport>> {
    channel: C,
}

impl CtapClient<CtapHidChannel<HidTransport>> {
    /// Open a FIDO HID device and run CTAPHID_INIT.
    pub fn open_hid(path: &[u8]) -> Result<Self, String> {
        let transport = HidTransport::open(path)?;
        let channel = CtapHidChannel::connect(transport)
            .map_err(|e| format!("与设备协商 CTAPHID 失败：{e}"))?;
        Ok(Self::new(channel))
    }
}

impl CtapClient<BleCtapChannel> {
    /// Use an already verified BLE FIDO link.
    pub fn ble(control: crate::ble_host::BleControl) -> Self {
        Self::new(BleCtapChannel::new(control))
    }
}

impl<C: CtapChannel> CtapClient<C> {
    pub fn new(channel: C) -> Self {
        Self { channel }
    }

    /// Send one CTAP2 command (payload = CBOR params) and return the CBOR
    /// response with the status byte stripped.
    fn ctap(&mut self, cmd: u8, params: &[u8]) -> Result<Vec<u8>, String> {
        self.channel.exchange(cmd, params)
    }

    // ---- management commands ---------------------------------------------

    /// `authenticatorGetInfo` (0x04).
    pub fn info(&mut self) -> Result<AuthenticatorInfo, String> {
        let data = self.ctap(CTAP_GET_INFO, &[])?;
        AuthenticatorInfo::parse(&data)
    }

    /// clientPIN getPINRetries (0x01).
    pub fn pin_retries(&mut self) -> Result<u8, String> {
        let params = encode(|w| {
            w.map(2)?;
            w.uint(1)?;
            w.uint(PIN_PROTOCOL)?;
            w.uint(2)?;
            w.uint(PIN_GET_RETRIES)?;
            Ok(())
        })?;
        let data = self.ctap(CTAP_CLIENT_PIN, &params)?;
        let val = Val::parse(&data)?;
        val.get(3)
            .and_then(Val::as_u64)
            .map(|n| n as u8)
            .ok_or_else(|| "响应缺少 PIN 重试次数".to_string())
    }

    /// clientPIN setPIN (0x03) with PIN/UV Auth Protocol 1.
    pub fn set_pin(&mut self, pin: &str) -> Result<(), String> {
        validate_pin(pin)?;
        let (session, cose_key) = self.key_agreement()?;
        let new_pin_enc = session.encrypt_padded_pin(pin)?;
        let pin_hash_enc = session.encrypt_pin_hash(pin)?;
        let auth = session.hmac(&new_pin_enc, 16);
        let params = encode(|w| {
            w.map(6)?;
            w.uint(1)?;
            w.uint(PIN_PROTOCOL)?;
            w.uint(2)?;
            w.uint(PIN_SET_PIN)?;
            w.uint(3)?;
            w.raw(&cose_key)?;
            w.uint(4)?;
            w.bytes(&auth)?;
            w.uint(5)?;
            w.bytes(&new_pin_enc)?;
            w.uint(6)?;
            w.bytes(&pin_hash_enc)?;
            Ok(())
        })?;
        self.ctap(CTAP_CLIENT_PIN, &params).map(|_| ())
    }

    /// clientPIN changePIN (0x04) with PIN/UV Auth Protocol 1.
    pub fn change_pin(&mut self, current: &str, new: &str) -> Result<(), String> {
        validate_pin(new)?;
        let (session, cose_key) = self.key_agreement()?;
        let new_pin_enc = session.encrypt_padded_pin(new)?;
        let pin_hash_enc = session.encrypt_pin_hash(current)?;
        let mut message = Vec::with_capacity(new_pin_enc.len() + pin_hash_enc.len());
        message.extend_from_slice(&new_pin_enc);
        message.extend_from_slice(&pin_hash_enc);
        let auth = session.hmac(&message, 16);
        let params = encode(|w| {
            w.map(6)?;
            w.uint(1)?;
            w.uint(PIN_PROTOCOL)?;
            w.uint(2)?;
            w.uint(PIN_CHANGE_PIN)?;
            w.uint(3)?;
            w.raw(&cose_key)?;
            w.uint(4)?;
            w.bytes(&auth)?;
            w.uint(5)?;
            w.bytes(&new_pin_enc)?;
            w.uint(6)?;
            w.bytes(&pin_hash_enc)?;
            Ok(())
        })?;
        self.ctap(CTAP_CLIENT_PIN, &params).map(|_| ())
    }

    /// authenticatorConfig toggleAlwaysUv (0x02); needs the PIN for an `acfg`
    /// token.
    pub fn toggle_always_uv(&mut self, pin: &str) -> Result<(), String> {
        let token = self.acfg_token(pin)?;
        let mut prefix = [0xffu8; 34];
        prefix[32] = CTAP_CONFIG;
        prefix[33] = CFG_TOGGLE_ALWAYS_UV as u8;
        let auth = crypto::hmac_sha256(&token, &prefix);
        let params = encode(|w| {
            w.map(3)?;
            w.uint(1)?;
            w.uint(CFG_TOGGLE_ALWAYS_UV)?;
            w.uint(3)?;
            w.uint(PIN_PROTOCOL)?;
            w.uint(4)?;
            w.bytes(&auth[..16])?;
            Ok(())
        })?;
        self.ctap(CTAP_CONFIG, &params).map(|_| ())
    }

    /// authenticatorConfig setMinPINLength (0x03); needs the PIN for an
    /// `acfg` token. `force_change` marks the PIN as needing a change.
    pub fn set_min_pin_length(
        &mut self,
        pin: &str,
        min_len: u8,
        force_change: bool,
    ) -> Result<(), String> {
        if !(MIN_PIN_LEN as u8..=MAX_PIN_LEN as u8).contains(&min_len) {
            return Err(format!(
                "最小 PIN 长度需要在 {MIN_PIN_LEN}–{MAX_PIN_LEN} 之间"
            ));
        }
        let token = self.acfg_token(pin)?;
        let params_raw = encode(|w| {
            w.map(if force_change { 2 } else { 1 })?;
            w.uint(1)?;
            w.uint(min_len as u64)?;
            if force_change {
                w.uint(3)?;
                w.bool(true)?;
            }
            Ok(())
        })?;
        let mut message = vec![0xffu8; 32];
        message.push(CTAP_CONFIG);
        message.push(CFG_SET_MIN_PIN_LENGTH as u8);
        message.extend_from_slice(&params_raw);
        let auth = crypto::hmac_sha256(&token, &message);
        let params = encode(|w| {
            w.map(4)?;
            w.uint(1)?;
            w.uint(CFG_SET_MIN_PIN_LENGTH)?;
            w.uint(2)?;
            w.raw(&params_raw)?;
            w.uint(3)?;
            w.uint(PIN_PROTOCOL)?;
            w.uint(4)?;
            w.bytes(&auth[..16])?;
            Ok(())
        })?;
        self.ctap(CTAP_CONFIG, &params).map(|_| ())
    }

    /// clientPIN getKeyAgreement (0x02) + host ECDH → protocol-1 session.
    fn key_agreement(&mut self) -> Result<(PinSession, Vec<u8>), String> {
        let mut rng_failed = false;
        let scalar = crypto::generate_keypair(&mut |buf| {
            if getrandom::fill(buf).is_err() {
                rng_failed = true;
                buf.fill(0);
            }
        })
        .map_err(|e| format!("生成主机密钥失败：{e:?}"))?;
        if rng_failed {
            return Err("系统随机数不可用".to_string());
        }
        let (x, y) =
            crypto::public_key_xy(&scalar).map_err(|e| format!("计算主机公钥失败：{e:?}"))?;
        let cose_key = encode(|w| {
            w.map(5)?;
            w.int(1)?;
            w.uint(2)?; // kty: EC2
            w.int(3)?;
            w.int(-25)?; // alg: ECDH-ES+HKDF-256
            w.int(-1)?;
            w.uint(1)?; // crv: P-256
            w.int(-2)?;
            w.bytes(&x)?;
            w.int(-3)?;
            w.bytes(&y)?;
            Ok(())
        })?;
        let params = encode(|w| {
            w.map(2)?;
            w.uint(1)?;
            w.uint(PIN_PROTOCOL)?;
            w.uint(2)?;
            w.uint(PIN_GET_KEY_AGREEMENT)?;
            Ok(())
        })?;
        let data = self.ctap(CTAP_CLIENT_PIN, &params)?;
        let root = Val::parse(&data)?;
        let key = root.get(1).ok_or_else(|| "响应缺少设备密钥".to_string())?;
        let dev_x = match key.get(-2) {
            Some(Val::Bytes(b)) if b.len() == 32 => b.clone(),
            _ => return Err("设备密钥缺少 x 坐标".to_string()),
        };
        let dev_y = match key.get(-3) {
            Some(Val::Bytes(b)) if b.len() == 32 => b.clone(),
            _ => return Err("设备密钥缺少 y 坐标".to_string()),
        };
        let mut dx = [0u8; 32];
        let mut dy = [0u8; 32];
        dx.copy_from_slice(&dev_x);
        dy.copy_from_slice(&dev_y);
        let shared = crypto::ecdh(&scalar, &dx, &dy)
            .map_err(|_| "与设备的 ECDH 密钥协商失败".to_string())?;
        Ok((PinSession { shared }, cose_key))
    }

    /// Obtain an `acfg`-permission pinUvAuthToken for the given PIN.
    fn acfg_token(&mut self, pin: &str) -> Result<[u8; 32], String> {
        if pin.is_empty() {
            return Err("需要输入当前 PIN".to_string());
        }
        let (session, cose_key) = self.key_agreement()?;
        let pin_hash_enc = session.encrypt_pin_hash(pin)?;
        let auth = session.hmac(&pin_hash_enc, 16);
        let params = encode(|w| {
            w.map(6)?;
            w.uint(1)?;
            w.uint(PIN_PROTOCOL)?;
            w.uint(2)?;
            w.uint(PIN_GET_TOKEN_PERMISSIONS)?;
            w.uint(3)?;
            w.raw(&cose_key)?;
            w.uint(4)?;
            w.bytes(&auth)?;
            w.uint(6)?;
            w.bytes(&pin_hash_enc)?;
            w.uint(9)?;
            w.uint(PERM_ACFG)?;
            Ok(())
        })?;
        let data = self.ctap(CTAP_CLIENT_PIN, &params)?;
        let root = Val::parse(&data)?;
        let enc = match root.get(2) {
            Some(Val::Bytes(b)) if b.len() == 32 => b.clone(),
            _ => return Err("响应缺少加密的 PIN 令牌".to_string()),
        };
        let mut token = [0u8; 32];
        token.copy_from_slice(&enc);
        crypto::aes256_cbc_decrypt_zero_iv(&session.shared, &mut token)
            .map_err(|e| format!("解密 PIN 令牌失败：{e:?}"))?;
        Ok(token)
    }
}

pub fn validate_pin(pin: &str) -> Result<(), String> {
    let count = pin.chars().count();
    if count < MIN_PIN_LEN {
        return Err(format!("PIN 至少需要 {MIN_PIN_LEN} 位"));
    }
    if count > MAX_PIN_LEN {
        return Err(format!("PIN 最多 {MAX_PIN_LEN} 位"));
    }
    if !pin.is_ascii() || pin.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("PIN 只能包含可见 ASCII 字符".to_string());
    }
    Ok(())
}

/// Protocol-1 clientPIN session keys (encryption == authentication key).
struct PinSession {
    shared: [u8; 32],
}

impl PinSession {
    fn hmac(&self, message: &[u8], truncate: usize) -> Vec<u8> {
        let full = crypto::hmac_sha256(&self.shared, message);
        full[..truncate.min(32)].to_vec()
    }

    fn encrypt_padded_pin(&self, pin: &str) -> Result<Vec<u8>, String> {
        let mut buf = [0u8; 64];
        let bytes = pin.as_bytes();
        if bytes.len() > 63 {
            return Err("PIN 过长".to_string());
        }
        buf[..bytes.len()].copy_from_slice(bytes);
        crypto::aes256_cbc_encrypt_zero_iv(&self.shared, &mut buf)
            .map_err(|e| format!("加密 PIN 失败：{e:?}"))?;
        Ok(buf.to_vec())
    }

    fn encrypt_pin_hash(&self, pin: &str) -> Result<Vec<u8>, String> {
        let mut hash = crypto::sha256(pin.as_bytes());
        let mut buf = [0u8; 16];
        buf.copy_from_slice(&hash[..16]);
        crypto::zeroize(&mut hash);
        crypto::aes256_cbc_encrypt_zero_iv(&self.shared, &mut buf)
            .map_err(|e| format!("加密 PIN 摘要失败：{e:?}"))?;
        Ok(buf.to_vec())
    }
}

impl Drop for PinSession {
    fn drop(&mut self) {
        crypto::zeroize(&mut self.shared);
    }
}

fn encode(f: impl FnOnce(&mut Writer<'_>) -> Result<(), cbor::Error>) -> Result<Vec<u8>, String> {
    let mut buf = [0u8; 512];
    let mut w = Writer::new(&mut buf);
    f(&mut w).map_err(cbor_text)?;
    Ok(w.finish().to_vec())
}

// ---- high-level jobs (run on a background thread by the GUI) --------------

/// Result of reading device state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceStatus {
    pub info: AuthenticatorInfo,
    pub pin_retries: Option<u8>,
}

/// Read GetInfo + PIN retries from any connected CTAP2 channel.
fn read_device_status<C: CtapChannel>(client: &mut CtapClient<C>) -> Result<DeviceStatus, String> {
    let info = client.info()?;
    let pin_retries = client.pin_retries().ok();
    Ok(DeviceStatus { info, pin_retries })
}

/// Open a FIDO HID device, connect over CTAPHID and read GetInfo + retries.
pub fn read_status(path: &[u8]) -> Result<DeviceStatus, String> {
    let mut client = CtapClient::open_hid(path)?;
    read_device_status(&mut client)
}

/// Read GetInfo + PIN retries over a verified BLE FIDO link.
pub fn read_status_ble(control: &crate::ble_host::BleControl) -> Result<DeviceStatus, String> {
    let mut client = CtapClient::ble(control.clone());
    read_device_status(&mut client)
}

/// PIN / configuration action to run against a board.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManageAction {
    SetPin {
        pin: String,
    },
    ChangePin {
        current: String,
        new: String,
    },
    ToggleAlwaysUv {
        pin: String,
    },
    SetMinPinLength {
        pin: String,
        min_len: u8,
        force_change: bool,
    },
}

impl ManageAction {
    pub fn label(&self) -> &'static str {
        match self {
            ManageAction::SetPin { .. } => "设置 PIN",
            ManageAction::ChangePin { .. } => "修改 PIN",
            ManageAction::ToggleAlwaysUv { .. } => "切换 alwaysUv",
            ManageAction::SetMinPinLength { .. } => "设置最小 PIN 长度",
        }
    }
}

fn apply_action<C: CtapChannel>(
    client: &mut CtapClient<C>,
    action: &ManageAction,
) -> Result<DeviceStatus, String> {
    match action {
        ManageAction::SetPin { pin } => client.set_pin(pin)?,
        ManageAction::ChangePin { current, new } => client.change_pin(current, new)?,
        ManageAction::ToggleAlwaysUv { pin } => client.toggle_always_uv(pin)?,
        ManageAction::SetMinPinLength {
            pin,
            min_len,
            force_change,
        } => client.set_min_pin_length(pin, *min_len, *force_change)?,
    }
    read_device_status(client)
}

/// Run one management action against the board over USB HID and return the
/// refreshed device status.
pub fn run_action(path: &[u8], action: &ManageAction) -> Result<DeviceStatus, String> {
    let mut client = CtapClient::open_hid(path)?;
    apply_action(&mut client, action)
}

/// Run one management action over a verified BLE FIDO link.
pub fn run_action_ble(
    control: &crate::ble_host::BleControl,
    action: &ManageAction,
) -> Result<DeviceStatus, String> {
    let mut client = CtapClient::ble(control.clone());
    apply_action(&mut client, action)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;
    use librekey_core::platform::{
        Prompt, PromptSink, Rng, TransportId, UiPlatform, UserEvent, UserInput,
    };
    use librekey_core::router::Router;
    use librekey_core::storage::MemoryStorage;

    #[derive(Default)]
    struct TestPlatform;

    impl Rng for TestPlatform {
        fn fill_random(&mut self, out: &mut [u8]) {
            getrandom::fill(out).expect("os rng");
        }
    }

    impl PromptSink for TestPlatform {
        fn set_prompt(&mut self, _prompt: Prompt<'_>) {}
    }

    impl UserInput for TestPlatform {
        fn poll_user(&mut self) -> UserEvent {
            UserEvent::None
        }
    }

    impl UiPlatform for TestPlatform {}

    struct VirtualTransport {
        router: Router<MemoryStorage, TestPlatform>,
        now: u64,
        pending: VecDeque<[u8; HID_REPORT]>,
    }

    impl VirtualTransport {
        fn new() -> Self {
            Self {
                router: Router::new(MemoryStorage::new(8192), TestPlatform),
                now: 1000,
                pending: VecDeque::new(),
            }
        }

        fn pump(&mut self) {
            for _ in 0..50 {
                self.now += 5;
                self.router.tick(self.now);
                let mut out = [0u8; HID_REPORT];
                while self.router.next_packet(TransportId::Usb, &mut out) {
                    self.pending.push_back(out);
                }
                if !self.pending.is_empty() {
                    break;
                }
            }
        }
    }

    impl Transport for VirtualTransport {
        fn send(&mut self, report: &[u8; HID_REPORT]) -> Result<(), String> {
            self.router.on_report(TransportId::Usb, report, self.now);
            self.pump();
            Ok(())
        }

        fn recv(&mut self, _timeout: Duration) -> Result<[u8; HID_REPORT], String> {
            self.pending
                .pop_front()
                .ok_or_else(|| "no packet".to_string())
        }
    }

    #[test]
    fn packs_and_reassembles_multi_packet_messages() {
        let payload: Vec<u8> = (0..130u8).collect();
        let packets = pack_message(0x01020304, CMD_CBOR, &payload);
        assert_eq!(packets.len(), 3);
        assert_eq!(&packets[0][..4], &[1, 2, 3, 4]);
        assert_eq!(packets[0][4], CMD_CBOR | 0x80);
        assert_eq!(u16::from_be_bytes([packets[0][5], packets[0][6]]), 130);
        assert_eq!(packets[1][4], 0);
        assert_eq!(packets[2][4], 1);
        let mut asm = Assembler::new();
        let mut done = None;
        for p in &packets {
            if let Some(msg) = asm.feed(p) {
                done = Some(msg);
            }
        }
        let (cid, cmd, data) = done.unwrap();
        assert_eq!(cid, 0x01020304);
        assert_eq!(cmd, CMD_CBOR);
        assert_eq!(data, payload);
    }

    #[test]
    fn error_texts_cover_the_common_codes() {
        assert!(ctap_error_text(0x31).contains("PIN 错误"));
        assert!(ctap_error_text(0x35).contains("尚未设置 PIN"));
        assert!(ctap_error_text(0x3E).contains("子命令"));
        assert!(ctap_error_text(0x40).contains("权限"));
        assert!(ctap_error_text(0x7F).contains("0x7f"));
        assert!(hid_error_text(0x0B).contains("通道无效"));
    }

    #[test]
    fn fido_labels_are_readable() {
        assert_eq!(
            format_fido_label(0x1209, 0x0002, "LibreKey", "ABC123"),
            "1209:0002 · LibreKey · SN ABC123"
        );
        assert_eq!(
            format_fido_label(0x1209, 0x0003, "", ""),
            "1209:0003 · FIDO HID"
        );
    }

    #[test]
    fn pin_validation_enforces_length_and_ascii() {
        assert!(validate_pin("123456").is_ok());
        assert!(validate_pin("123").is_err());
        assert!(validate_pin("12 34").is_err());
        assert!(validate_pin("１２３４").is_err());
    }

    #[test]
    fn virtual_authenticator_full_pin_and_config_lifecycle() {
        let channel = CtapHidChannel::connect(VirtualTransport::new())
            .expect("CTAPHID INIT should succeed with the virtual authenticator");
        let mut client = CtapClient::new(channel);
        let info = client.info().expect("GetInfo");
        assert!(info.versions.iter().any(|v| v == "FIDO_2_1"), "{info:?}");
        assert_eq!(info.option("clientPin"), Some(false));
        assert_eq!(info.option("alwaysUv"), Some(false));
        assert_eq!(info.min_pin_length, Some(4));
        assert_eq!(client.pin_retries().unwrap(), 8);

        // Set the first PIN.
        client.set_pin("123456").expect("setPIN");
        let info = client.info().unwrap();
        assert!(info.pin_set(), "clientPin option should flip to true");
        assert_eq!(client.pin_retries().unwrap(), 8);

        // Wrong current PIN: CTAP2_ERR_PIN_INVALID and one retry consumed.
        let err = client.change_pin("000000", "654321").unwrap_err();
        assert!(err.contains("PIN 错误"), "{err}");
        assert_eq!(client.pin_retries().unwrap(), 7);

        // Correct PIN change resets retries.
        client.change_pin("123456", "654321").expect("changePIN");
        assert_eq!(client.pin_retries().unwrap(), 8);

        // authenticatorConfig toggleAlwaysUv on and off again.
        client.toggle_always_uv("654321").expect("toggle on");
        assert!(client.info().unwrap().always_uv());
        client.toggle_always_uv("654321").expect("toggle off");
        assert!(!client.info().unwrap().always_uv());

        // Wrong PIN for config must not flip anything and consumes a retry.
        let err = client.toggle_always_uv("111111").unwrap_err();
        assert!(err.contains("PIN 错误"), "{err}");
        assert!(!client.info().unwrap().always_uv());
        assert_eq!(client.pin_retries().unwrap(), 7);

        // Raise minimum PIN length (existing PIN 654321 is 6 chars).
        client
            .set_min_pin_length("654321", 6, false)
            .expect("setMinPINLength");
        let info = client.info().unwrap();
        assert_eq!(info.min_pin_length, Some(6));
        assert_eq!(info.force_pin_change, Some(false));
    }

    #[test]
    fn set_pin_rejects_short_pin_before_touching_the_device() {
        let mut client = CtapClient::new(CtapHidChannel::connect(VirtualTransport::new()).unwrap());
        let err = client.set_pin("123").unwrap_err();
        assert!(err.contains("至少需要 4 位"), "{err}");
        assert_eq!(client.info().unwrap().option("clientPin"), Some(false));
    }
}
