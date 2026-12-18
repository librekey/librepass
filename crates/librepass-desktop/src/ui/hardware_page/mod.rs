//! “硬件设备” page: LibreKey host companion (上位机) inside LibrePass Desktop.
//!
//! Shows the LibreKey checkout path, the flashing engines linked into the app
//! (`probe-rs` / `espflash` crates) and attached USB debug probes, lists the
//! nine firmware targets with their built ELF artifacts, flashes a selected
//! board in-process with streamed progress and provides a serial console for
//! ESP32 bring-up. All hardware-facing work lives in the UI-independent
//! `librepass-hardware` crate; this module owns the view state and rendering
//! only.
//!
//! Layout (master–detail, IDE style): a header with a refresh action on top,
//! a left sidebar (status tiles, target list, project & engines) and a main
//! column for the selected board (details + flash action + progress), the
//! flash log console and the serial monitor.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use gpui_kit::relative;
use librepass_hardware::{
    self, Artifact, BleDevice, BleEvent, BleHost, BleLinkInfo, BoardId, BoardSpec, BuildEvent,
    BuildSession, DeviceInfo, DeviceStatus, DoctorReport, DoctorState, FidoDevice, FlashEvent,
    FlashMethod, FlashSession, PortInfo, SerialEvent, SerialSession, UsbDevice,
};

use super::*;

mod ble_ui;
mod manage_ui;
use ble_ui::BleStatusJob;
use manage_ui::{BlePhase, InputField, ManageJob};

const LOG_CAP: usize = 2000;
const HISTORY_CAP: usize = 8;
const REFRESH_EVERY: Duration = Duration::from_millis(2500);
const NOTICE_TTL: Duration = Duration::from_secs(4);
/// Console baud rate is fixed by the librekey firmware (115200 for both the
/// ESP32 USB Serial/JTAG console and the C2 UART0 console), not user-selectable.
const SERIAL_BAUD: u32 = 115_200;
const HOVER: u32 = 0x1a2433;
const ACCENT_SOFT: u32 = 0x142a38;
const ACCENT_LINE: u32 = 0x22485e;
const OK_SOFT: u32 = 0x13261f;
const OK_LINE: u32 = 0x1f4a37;
const WARN_SOFT: u32 = 0x2f2616;
const WARN_LINE: u32 = 0x57431f;

fn mono_font() -> &'static str {
    if cfg!(target_os = "macos") {
        "Menlo"
    } else if cfg!(target_os = "windows") {
        "Consolas"
    } else {
        "DejaVu Sans Mono"
    }
}

/// Color for one console line.
pub fn log_line_color(line: &str) -> u32 {
    if line.starts_with('✗') || line.to_lowercase().contains("error") {
        ERR
    } else if line.starts_with('✓') {
        OK
    } else if line.starts_with('$') || line.starts_with('>') {
        ACCENT
    } else {
        0xb6c2d2
    }
}

/// Parse the last `NN%` percentage in a progress line into `0.0..=1.0`.
pub fn parse_percent(line: &str) -> Option<f32> {
    let bytes = line.as_bytes();
    let pct = bytes.iter().rposition(|&b| b == b'%')?;
    let mut start = pct;
    while start > 0 && bytes[start - 1].is_ascii_digit() {
        start -= 1;
    }
    if start == pct {
        return None;
    }
    line[start..pct]
        .parse::<f32>()
        .ok()
        .map(|v| (v / 100.0).clamp(0.0, 1.0))
}

/// Strip ANSI CSI/OSC escape sequences so serial console output stays plain.
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            // CSI: ESC [ ... final byte @..~
            Some('[') => {
                chars.next();
                for n in chars.by_ref() {
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            }
            // OSC: ESC ] ... BEL or ST (ESC \)
            Some(']') => {
                chars.next();
                while let Some(n) = chars.next() {
                    if n == '\u{07}' {
                        break;
                    }
                    if n == '\u{1b}' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            Some(_) => {
                chars.next();
            }
            None => {}
        }
    }
    out
}

/// Elapsed offset label for serial lines: `mm:ss`.
pub fn format_offset(elapsed: Duration) -> String {
    let secs = elapsed.as_secs();
    format!("{:02}:{:02}", secs / 60, secs % 60)
}

struct FlashRecord {
    board: BoardId,
    ok: bool,
    secs: u64,
    detail: String,
}

/// A chip-info read running on a background thread.
struct InfoJob {
    board: BoardId,
    rx: Receiver<Result<DeviceInfo, String>>,
}

/// One row of the bring-up checklist: `Some(true)` done, `Some(false)` failed,
/// `None` not applicable / not attempted yet.
struct CheckItem {
    label: &'static str,
    state: Option<bool>,
    detail: String,
}

struct BoardRow {
    spec: &'static BoardSpec,
    artifact: Option<Artifact>,
}

/// Visual tone for a pill.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tone {
    Accent,
    Ok,
    Warn,
}

impl Tone {
    /// (foreground, background, border)
    fn colors(self) -> (u32, u32, u32) {
        match self {
            Tone::Accent => (ACCENT, ACCENT_SOFT, ACCENT_LINE),
            Tone::Ok => (OK, OK_SOFT, OK_LINE),
            Tone::Warn => (WARN, WARN_SOFT, WARN_LINE),
        }
    }
}

pub(crate) struct HardwarePage {
    root: PathBuf,
    probes: Vec<String>,
    rows: Vec<BoardRow>,
    selected: Option<BoardId>,
    ports: Vec<PortInfo>,
    selected_port: Option<String>,
    busy_board: Option<BoardId>,
    flash_session: Option<FlashSession>,
    flash_log: VecDeque<String>,
    flash_outcome: Option<(bool, String)>,
    last_flashed: Option<BoardId>,
    flash_progress: f32,
    flash_steps: (usize, usize),
    flash_started: Option<Instant>,
    flash_elapsed: u64,
    history: VecDeque<FlashRecord>,
    build_session: Option<BuildSession>,
    build_board: Option<BoardId>,
    build_log: VecDeque<String>,
    build_started: Option<Instant>,
    build_elapsed: u64,
    build_compiled: usize,
    build_outcome: Option<(bool, String)>,
    doctor: Option<DoctorReport>,
    doctor_rx: Option<Receiver<DoctorReport>>,
    serial_session: Option<SerialSession>,
    serial_port: Option<String>,
    serial_started: Option<Instant>,
    serial_paused: bool,
    serial_log: VecDeque<String>,
    serial_status: Option<String>,
    usb_found: Vec<UsbDevice>,
    info_job: Option<InfoJob>,
    device_infos: HashMap<BoardId, Result<DeviceInfo, String>>,
    manual_ok: HashSet<BoardId>,
    notice: Option<(String, Instant)>,
    last_refresh: Instant,
    // ---- authenticator management (CTAPHID over USB HID) ----
    fido_devices: Vec<FidoDevice>,
    fido_selected: Option<String>,
    manage_status: Option<DeviceStatus>,
    manage_job: Option<ManageJob>,
    manage_error: Option<String>,
    focus_input: Option<InputField>,
    pin_current: String,
    pin_new: String,
    min_pin: String,
    force_change: bool,
    // ---- BLE pairing assistant (ESP32, driven from the serial console) ----
    ble_phase: BlePhase,
    ble_deadline: Option<Instant>,
    ble_remaining: u64,
    ble_last: Option<(BleEvent, Instant)>,
    ble_code: String,
    ble_hint: Option<String>,
    // ---- host BLE central (scan / connect over the system adapter) ----
    ble_host: Option<BleHost>,
    ble_devices: Vec<BleDevice>,
    ble_scan_selected: Option<String>,
    ble_scanning: bool,
    ble_scan_remaining: u64,
    ble_adapter: Option<String>,
    ble_connecting: Option<String>,
    ble_link: Option<BleLinkInfo>,
    ble_link_rtt: Option<u64>,
    ble_link_error: Option<String>,
    ble_status_job: Option<BleStatusJob>,
    ble_status: Option<DeviceStatus>,
    ble_status_error: Option<String>,
    ble_auto_scan: bool,
}

impl HardwarePage {
    pub(crate) fn new(root: PathBuf) -> Self {
        let fido_devices = librepass_hardware::manage::list_fido_devices();
        let fido_selected = fido_devices.first().map(|d| d.key());
        let mut page = Self {
            root,
            probes: librepass_hardware::list_debug_probes(),
            rows: Vec::new(),
            selected: None,
            ports: Vec::new(),
            selected_port: None,
            busy_board: None,
            flash_session: None,
            flash_log: VecDeque::new(),
            flash_outcome: None,
            last_flashed: None,
            flash_progress: 0.0,
            flash_steps: (0, 0),
            flash_started: None,
            flash_elapsed: 0,
            history: VecDeque::new(),
            build_session: None,
            build_board: None,
            build_log: VecDeque::new(),
            build_started: None,
            build_elapsed: 0,
            build_compiled: 0,
            build_outcome: None,
            doctor: None,
            doctor_rx: None,
            serial_session: None,
            serial_port: None,
            serial_started: None,
            serial_paused: false,
            serial_log: VecDeque::new(),
            serial_status: None,
            usb_found: Vec::new(),
            info_job: None,
            device_infos: HashMap::new(),
            manual_ok: HashSet::new(),
            notice: None,
            last_refresh: Instant::now(),
            fido_devices,
            fido_selected,
            manage_status: None,
            manage_job: None,
            manage_error: None,
            focus_input: None,
            pin_current: String::new(),
            pin_new: String::new(),
            min_pin: "4".to_string(),
            force_change: false,
            ble_phase: BlePhase::Idle,
            ble_deadline: None,
            ble_remaining: 0,
            ble_last: None,
            ble_code: String::new(),
            ble_hint: None,
            ble_host: None,
            ble_devices: Vec::new(),
            ble_scan_selected: None,
            ble_scanning: false,
            ble_scan_remaining: 0,
            ble_adapter: None,
            ble_connecting: None,
            ble_link: None,
            ble_link_rtt: None,
            ble_link_error: None,
            ble_status_job: None,
            ble_status: None,
            ble_status_error: None,
            ble_auto_scan: false,
        };
        page.refresh();
        page.selected = page
            .rows
            .iter()
            .find(|r| r.artifact.is_some())
            .or_else(|| page.rows.first())
            .map(|r| r.spec.id);
        page.update_usb();
        page.spawn_doctor();
        page
    }

    /// Kick off the host environment self-check on a background thread.
    fn spawn_doctor(&mut self) {
        let root = self.root.clone();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(librepass_hardware::doctor::check(&root));
        });
        self.doctor_rx = Some(rx);
    }

    pub(crate) fn refresh_doctor(&mut self, cx: &mut Context<AppView>) {
        self.spawn_doctor();
        cx.notify();
    }

    fn update_usb(&mut self) {
        self.usb_found = self
            .selected
            .map(librepass_hardware::usb_devices)
            .unwrap_or_default();
    }

    /// Re-probe USB debug probes, firmware artifacts and serial ports.
    ///
    /// Skipped while a flash or authenticator job is talking to the board:
    /// overlapping IOKit enumeration with an active device session is unsafe
    /// on macOS, and the target/port selection must not move mid-flash.
    pub(crate) fn refresh(&mut self) {
        if self.busy_board.is_some() {
            self.last_refresh = Instant::now();
            return;
        }
        self.probes = librepass_hardware::list_debug_probes();
        let root = self.root.clone();
        self.rows = librepass_hardware::boards()
            .iter()
            .map(|spec| BoardRow {
                spec,
                artifact: librepass_hardware::find_artifact(&root, spec),
            })
            .collect();
        self.ports = librepass_hardware::list_ports();
        let still_present = self
            .selected_port
            .as_ref()
            .is_some_and(|sel| self.ports.iter().any(|p| &p.name == sel));
        if !still_present {
            self.selected_port = self
                .ports
                .iter()
                .find(|p| p.is_usb)
                .or_else(|| self.ports.first())
                .map(|p| p.name.clone());
        }
        self.last_refresh = Instant::now();
        self.update_usb();
    }

    /// Drain background flash/serial output and periodically refresh hardware
    /// state. Returns `true` when the view needs to redraw.
    pub(crate) fn tick(&mut self, active: bool) -> bool {
        let mut dirty = false;
        if let Some((_, at)) = &self.notice
            && at.elapsed() >= NOTICE_TTL
        {
            self.notice = None;
            dirty = true;
        }
        if active
            && self.last_refresh.elapsed() >= REFRESH_EVERY
            && self.busy_board.is_none()
            && self.manage_job.is_none()
        {
            self.refresh();
            dirty = true;
        }
        if let Some(rx) = &self.doctor_rx
            && let Ok(report) = rx.try_recv()
        {
            self.doctor = Some(report);
            self.doctor_rx = None;
            dirty = true;
        }
        if let Some(job) = &self.info_job
            && let Ok(result) = job.rx.try_recv()
        {
            self.device_infos.insert(job.board, result);
            self.info_job = None;
            dirty = true;
        }
        if self.busy_board.is_some()
            && let Some(start) = self.flash_started
        {
            let secs = start.elapsed().as_secs();
            if secs != self.flash_elapsed {
                self.flash_elapsed = secs;
                dirty = true;
            }
        }
        if self.build_session.is_some()
            && let Some(start) = self.build_started
        {
            let secs = start.elapsed().as_secs();
            if secs != self.build_elapsed {
                self.build_elapsed = secs;
                dirty = true;
            }
        }
        if let Some(session) = self.build_session.take() {
            let mut finished = false;
            while let Some(event) = session.try_recv() {
                match event {
                    BuildEvent::Line(line) => {
                        let line = strip_ansi(&line);
                        if line.starts_with("Compiling") {
                            self.build_compiled += 1;
                        }
                        self.push_build(line);
                    }
                    BuildEvent::Finished {
                        ok,
                        cancelled,
                        secs,
                        detail,
                    } => {
                        if ok {
                            self.push_build(format!("✓ 构建完成 · {secs}s · {detail}"));
                            self.build_outcome = Some((true, format!("构建完成 · {secs}s")));
                            self.notice =
                                Some(("固件构建完成，已刷新产物列表".to_string(), Instant::now()));
                        } else if cancelled {
                            self.push_build("✗ 已取消构建".to_string());
                            self.build_outcome = Some((false, "已取消构建".to_string()));
                        } else {
                            self.push_build(format!("✗ 构建失败 · {secs}s · {detail}"));
                            self.build_outcome = Some((false, detail));
                        }
                        self.build_session = None;
                        self.build_board = None;
                        self.build_started = None;
                        finished = true;
                        if ok {
                            self.refresh();
                        }
                    }
                }
                dirty = true;
            }
            if !finished {
                self.build_session = Some(session);
            }
        }
        if let Some(session) = self.flash_session.take() {
            let mut finished = false;
            while let Some(event) = session.try_recv() {
                match event {
                    FlashEvent::Step {
                        index,
                        total,
                        display,
                    } => {
                        self.flash_steps = (index + 1, total);
                        if index == 0 {
                            self.flash_progress = self.flash_progress.min(0.02);
                        }
                        self.push_flash(format!("$ [{}/{}] {display}", index + 1, total));
                    }
                    FlashEvent::Line(line) => {
                        if let Some(p) = parse_percent(&line) {
                            self.flash_progress = self.flash_progress.max(p);
                        }
                        self.push_flash(line);
                    }
                    FlashEvent::Finished(result) => {
                        let secs = self
                            .flash_started
                            .map(|s| s.elapsed().as_secs())
                            .unwrap_or(0);
                        let board = self.busy_board;
                        let (ok, detail) = match result {
                            Ok(()) => {
                                self.flash_outcome = Some((true, "烧录完成".to_string()));
                                self.flash_progress = 1.0;
                                self.push_flash("✓ 烧录完成".to_string());
                                let name = board
                                    .and_then(|b| self.rows.iter().find(|r| r.spec.id == b))
                                    .and_then(|r| r.artifact.as_ref())
                                    .and_then(|a| a.path.file_name())
                                    .map(|n| n.to_string_lossy().to_string())
                                    .unwrap_or_default();
                                (true, name)
                            }
                            Err(err) => {
                                self.flash_outcome = Some((false, err.clone()));
                                self.push_flash(format!("✗ {err}"));
                                (false, err)
                            }
                        };
                        if let Some(board) = board {
                            self.history.push_front(FlashRecord {
                                board,
                                ok,
                                secs,
                                detail,
                            });
                            while self.history.len() > HISTORY_CAP {
                                self.history.pop_back();
                            }
                        }
                        self.last_flashed = self.busy_board.take();
                        self.flash_started = None;
                        finished = true;
                    }
                }
                dirty = true;
            }
            if finished {
                self.busy_board = None;
            } else {
                self.flash_session = Some(session);
            }
        }
        if !self.serial_paused
            && let Some(session) = self.serial_session.take()
        {
            let mut closed = false;
            while let Some(event) = session.try_recv() {
                match event {
                    SerialEvent::Line(line) => {
                        let stamp = self
                            .serial_started
                            .map(|s| format_offset(s.elapsed()))
                            .unwrap_or_else(|| "00:00".to_string());
                        let clean = strip_ansi(&line);
                        self.push_serial(format!("[{stamp}] {clean}"));
                        if let Some(ev) = librepass_hardware::parse_ble_line(&clean) {
                            self.on_ble_event(ev);
                        }
                    }
                    SerialEvent::Closed(reason) => {
                        self.serial_status = Some(reason.clone());
                        self.push_serial(format!("✗ {reason}"));
                        closed = true;
                    }
                }
                dirty = true;
            }
            if closed {
                self.serial_port = None;
                self.serial_started = None;
                self.serial_paused = false;
            } else {
                self.serial_session = Some(session);
            }
        }
        if self.tick_manage() {
            dirty = true;
        }
        if self.tick_ble(active) {
            dirty = true;
        }
        if self.tick_ble_host() {
            dirty = true;
        }
        dirty
    }

    fn push_flash(&mut self, line: String) {
        self.flash_log.push_back(line);
        while self.flash_log.len() > LOG_CAP {
            self.flash_log.pop_front();
        }
    }

    fn push_serial(&mut self, line: String) {
        self.serial_log.push_back(line);
        while self.serial_log.len() > LOG_CAP {
            self.serial_log.pop_front();
        }
    }

    fn push_build(&mut self, line: String) {
        self.build_log.push_back(line);
        while self.build_log.len() > LOG_CAP {
            self.build_log.pop_front();
        }
    }

    fn notify(&mut self, msg: impl Into<String>, cx: &mut Context<AppView>) {
        self.notice = Some((msg.into(), Instant::now()));
        cx.notify();
    }

    pub(crate) fn clear_flash_log(&mut self, cx: &mut Context<AppView>) {
        self.flash_log.clear();
        cx.notify();
    }

    pub(crate) fn clear_serial_log(&mut self, cx: &mut Context<AppView>) {
        self.serial_log.clear();
        cx.notify();
    }

    fn select_board(&mut self, id: BoardId, cx: &mut Context<AppView>) {
        self.selected = Some(id);
        self.update_usb();
        cx.notify();
    }

    /// Start reading chip identity for a board on a background thread.
    fn read_info(&mut self, board_id: BoardId, cx: &mut Context<AppView>) {
        if self.info_job.is_some() {
            self.notify("正在读取芯片信息，请稍候…", cx);
            return;
        }
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(librepass_hardware::read_device_info(board_id));
        });
        self.info_job = Some(InfoJob {
            board: board_id,
            rx,
        });
        cx.notify();
    }

    fn toggle_manual_ok(&mut self, board_id: BoardId, cx: &mut Context<AppView>) {
        if !self.manual_ok.remove(&board_id) {
            self.manual_ok.insert(board_id);
        }
        cx.notify();
    }

    fn copy_report(&mut self, board_id: BoardId, cx: &mut Context<AppView>) {
        let Some(row) = self.rows.iter().find(|r| r.spec.id == board_id) else {
            return;
        };
        let report = self.build_report(row);
        cx.write_to_clipboard(ClipboardItem::new_string(report));
        self.notify("已复制验收报告（Markdown）", cx);
    }

    /// Build and start the flash job for one board.
    pub(crate) fn flash(&mut self, board_id: BoardId, cx: &mut Context<AppView>) {
        self.selected = Some(board_id);
        if self.busy_board.is_some() {
            self.notify("已有烧录任务在进行中", cx);
            return;
        }
        if self.build_busy() {
            self.notify("构建进行中，完成后再烧录", cx);
            return;
        }
        let Some(row) = self.rows.iter().find(|r| r.spec.id == board_id) else {
            return;
        };
        let spec = row.spec;
        let Some(artifact) = row.artifact.clone() else {
            self.notify(format!("{} 尚未构建固件", spec.name), cx);
            return;
        };
        let port = if matches!(spec.method, FlashMethod::EspFlash { .. }) {
            self.selected_port.clone()
        } else {
            None
        };
        if let Err(err) =
            librepass_hardware::flash::validate(spec, &artifact.path, &self.root, port.as_deref())
        {
            self.flash_log.clear();
            self.flash_outcome = Some((false, err.clone()));
            self.push_flash(format!("✗ {err}"));
            self.notify(err, cx);
            return;
        }
        if matches!(spec.method, FlashMethod::EspFlash { .. }) && self.serial_session.is_some() {
            self.stop_serial();
        }
        self.flash_log.clear();
        self.flash_outcome = None;
        self.flash_progress = 0.0;
        self.flash_steps = (0, 0);
        self.flash_started = Some(Instant::now());
        self.flash_elapsed = 0;
        self.push_flash(format!(
            "$ 内置引擎 · {} → {}",
            librepass_hardware::flash::engine_label(spec),
            artifact.path.display()
        ));
        self.push_flash(format!("开始烧录 {}…", spec.name));
        self.flash_session = Some(librepass_hardware::start(
            board_id,
            artifact.path.clone(),
            self.root.clone(),
            port,
        ));
        self.busy_board = Some(board_id);
        cx.notify();
    }

    /// Whether any long-running background job blocks starting a new one.
    fn build_busy(&self) -> bool {
        self.build_session.is_some()
    }

    /// Build a board's firmware in the LibreKey checkout with streamed cargo output.
    pub(crate) fn start_build(&mut self, board_id: BoardId, cx: &mut Context<AppView>) {
        self.selected = Some(board_id);
        if self.build_session.is_some() {
            self.notify("已有构建任务在进行中", cx);
            return;
        }
        if self.busy_board.is_some() {
            self.notify("烧录进行中，完成后再构建", cx);
            return;
        }
        let spec = librepass_hardware::find_board(board_id);
        self.build_log.clear();
        self.build_outcome = None;
        self.build_compiled = 0;
        self.build_elapsed = 0;
        self.build_started = Some(Instant::now());
        let plan = librepass_hardware::build::plan(spec);
        self.push_build(format!("$ cargo {}", plan.args.join(" ")));
        self.push_build(format!("开始构建 {}…", spec.name));
        match librepass_hardware::build::start(&self.root, board_id) {
            Ok(session) => {
                self.build_session = Some(session);
                self.build_board = Some(board_id);
                self.update_usb();
            }
            Err(err) => {
                self.build_started = None;
                self.build_outcome = Some((false, err.clone()));
                self.push_build(format!("✗ {err}"));
                self.notify(err, cx);
            }
        }
        cx.notify();
    }

    pub(crate) fn cancel_build(&mut self, cx: &mut Context<AppView>) {
        if let Some(session) = &self.build_session {
            session.cancel();
            self.push_build("正在取消构建…".to_string());
            cx.notify();
        }
    }

    fn copy_build_log(&mut self, cx: &mut Context<AppView>) {
        let text = self
            .build_log
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.notify("已复制构建日志", cx);
    }

    fn clear_build_log(&mut self, cx: &mut Context<AppView>) {
        self.build_log.clear();
        cx.notify();
    }

    fn copy_install(&mut self, cx: &mut Context<AppView>) {
        let Some(cmd) = self.doctor.as_ref().and_then(|d| d.install_command()) else {
            return;
        };
        cx.write_to_clipboard(ClipboardItem::new_string(cmd.clone()));
        self.notify(format!("已复制：{cmd}"), cx);
    }

    pub(crate) fn cancel_flash(&mut self, cx: &mut Context<AppView>) {
        if let Some(session) = &self.flash_session {
            session.cancel();
            self.push_flash("正在取消烧录（将在当前阶段结束后停止）…".to_string());
            cx.notify();
        }
    }

    fn select_port(&mut self, name: String, cx: &mut Context<AppView>) {
        if self.serial_session.is_some() {
            self.stop_serial();
        }
        self.selected_port = Some(name);
        self.serial_status = None;
        cx.notify();
    }

    pub(crate) fn start_serial(&mut self, cx: &mut Context<AppView>) {
        if self.serial_session.is_some() {
            return;
        }
        let Some(port) = self.selected_port.clone() else {
            self.notify("未选择串口，请先插入开发板并刷新", cx);
            return;
        };
        match librepass_hardware::open_monitor(&port, SERIAL_BAUD) {
            Ok(session) => {
                self.serial_log.clear();
                self.serial_status = None;
                self.serial_paused = false;
                self.serial_started = Some(Instant::now());
                self.push_serial(format!("> 已连接 {port} @ {SERIAL_BAUD} baud"));
                self.serial_session = Some(session);
                self.serial_port = Some(port);
                cx.notify();
            }
            Err(err) => {
                self.serial_status = Some(err.clone());
                self.notify(err, cx);
            }
        }
    }

    pub(crate) fn stop_serial(&mut self) {
        if let Some(session) = self.serial_session.take() {
            session.stop();
            self.push_serial("> 已停止串口监视".to_string());
        }
        self.serial_port = None;
        self.serial_started = None;
        self.serial_paused = false;
    }

    fn toggle_serial_pause(&mut self, cx: &mut Context<AppView>) {
        if self.serial_session.is_none() {
            return;
        }
        self.serial_paused = !self.serial_paused;
        cx.notify();
    }

    fn copy_flash_log(&mut self, cx: &mut Context<AppView>) {
        let text = self
            .flash_log
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.notify("已复制烧录日志", cx);
    }

    fn copy_serial_log(&mut self, cx: &mut Context<AppView>) {
        let text = self
            .serial_log
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n");
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.notify("已复制串口日志", cx);
    }

    // ---- data helpers -----------------------------------------------------

    #[cfg(test)]
    fn artifact_line(&self, artifact: &Option<Artifact>) -> (String, bool) {
        match artifact {
            None => ("固件：未构建".to_string(), false),
            Some(a) => {
                let rel = a.path.strip_prefix(&self.root).unwrap_or(&a.path);
                let age = a
                    .modified
                    .and_then(|m| SystemTime::now().duration_since(m).ok())
                    .map(librepass_hardware::format_age)
                    .unwrap_or_else(|| "—".to_string());
                (
                    format!(
                        "固件：{} · {} · {age}",
                        rel.display(),
                        librepass_hardware::format_size(a.size)
                    ),
                    true,
                )
            }
        }
    }

    fn built_count(&self) -> usize {
        self.rows.iter().filter(|r| r.artifact.is_some()).count()
    }

    /// Short engine name for one board (`probe-rs` / `espflash`).
    fn board_tool(&self, spec: &BoardSpec) -> (String, bool) {
        let name = match spec.method {
            FlashMethod::ProbeRs { .. } => "probe-rs",
            FlashMethod::EspFlash { .. } => "espflash",
        };
        (name.to_string(), true)
    }

    /// Name of the chip passed to the embedded engine.
    fn board_chip(spec: &BoardSpec) -> &'static str {
        match spec.method {
            FlashMethod::ProbeRs { chip } | FlashMethod::EspFlash { chip, .. } => chip,
        }
    }

    /// Status pill (label, tone) for a board row / detail header.
    fn board_status(&self, row: &BoardRow) -> (String, Tone) {
        let id = row.spec.id;
        if self.busy_board == Some(id) {
            ("烧录中".to_string(), Tone::Warn)
        } else if self.last_flashed == Some(id)
            && let Some((true, _)) = &self.flash_outcome
        {
            ("已烧录".to_string(), Tone::Ok)
        } else if row.artifact.is_some() {
            ("就绪".to_string(), Tone::Accent)
        } else {
            ("未构建".to_string(), Tone::Warn)
        }
    }

    /// Bring-up checklist for one board (auto checks + manual confirmation).
    fn checklist(&self, row: &BoardRow) -> Vec<CheckItem> {
        let spec = row.spec;
        let id = spec.id;
        let has_artifact = row.artifact.is_some();
        let artifact_detail = match &row.artifact {
            Some(a) => a
                .path
                .strip_prefix(&self.root)
                .unwrap_or(&a.path)
                .display()
                .to_string(),
            None => format!("尚未构建，点击“构建固件”或运行 just {}", spec.build_recipe),
        };
        let flashed = self.history.iter().any(|r| r.board == id && r.ok)
            || (self.last_flashed == Some(id) && matches!(&self.flash_outcome, Some((true, _))));
        let flash_detail = if flashed {
            "本次会话已成功烧录".to_string()
        } else if self.last_flashed == Some(id)
            && let Some((false, err)) = &self.flash_outcome
        {
            format!("上次烧录失败：{err}")
        } else {
            "尚未烧录成功".to_string()
        };
        let (usb_state, usb_detail) = match librepass_hardware::expected_usb(id) {
            None => (None, "ESP32-C2 经 UART 桥接，无原生 USB 设备".to_string()),
            Some((vid, pid, kind)) => {
                if let Some(dev) = self.usb_found.first() {
                    let serial = dev
                        .serial
                        .as_deref()
                        .map(|s| format!(" · SN {s}"))
                        .unwrap_or_default();
                    (
                        Some(true),
                        format!("{vid:04x}:{pid:04x} · {kind} · {}{serial}", dev.label),
                    )
                } else {
                    (
                        Some(false),
                        format!("未检测到 {vid:04x}:{pid:04x}（{kind}）"),
                    )
                }
            }
        };
        let (io_label, io_state, io_detail) = match spec.method {
            FlashMethod::EspFlash { .. } => {
                let received = self
                    .serial_log
                    .iter()
                    .filter(|l| !l.starts_with('>') && !l.starts_with('✗'))
                    .count();
                let detail = if received > 0 {
                    format!("已收到 {received} 行控制台输出")
                } else {
                    "开始串口监视并复位开发板后应出现启动日志".to_string()
                };
                ("串口输出", Some(received > 0), detail)
            }
            FlashMethod::ProbeRs { .. } => {
                if self.info_job.as_ref().is_some_and(|j| j.board == id) {
                    ("芯片信息", None, "读取中…".to_string())
                } else {
                    match self.device_infos.get(&id) {
                        Some(Ok(info)) => (
                            "芯片信息",
                            Some(true),
                            format!(
                                "{} · {} · UID {}",
                                info.target,
                                info.status,
                                info.uid.clone().unwrap_or_else(|| "—".to_string())
                            ),
                        ),
                        Some(Err(err)) => ("芯片信息", Some(false), err.clone()),
                        None => ("芯片信息", None, "点击“读取芯片信息”".to_string()),
                    }
                }
            }
        };
        let manual = self.manual_ok.contains(&id);
        vec![
            CheckItem {
                label: "固件产物",
                state: Some(has_artifact),
                detail: artifact_detail,
            },
            CheckItem {
                label: "烧录成功",
                state: Some(flashed),
                detail: flash_detail,
            },
            CheckItem {
                label: "USB 枚举",
                state: usb_state,
                detail: usb_detail,
            },
            CheckItem {
                label: io_label,
                state: io_state,
                detail: io_detail,
            },
            CheckItem {
                label: "板载功能",
                state: Some(manual),
                detail: if manual {
                    "按键 / LED / 显示 / BLE 配对已人工确认".to_string()
                } else {
                    "确认按键、LED、显示或 BLE 配对正常后点击“标记通过”".to_string()
                },
            },
        ]
    }

    /// Markdown bring-up report for one board.
    fn build_report(&self, row: &BoardRow) -> String {
        let spec = row.spec;
        let engine = match spec.method {
            FlashMethod::ProbeRs { .. } => "probe-rs（内置）",
            FlashMethod::EspFlash { .. } => "espflash（内置）",
        };
        let mut out = String::new();
        out.push_str(&format!("# LibreKey 验收报告 — {}\n\n", spec.name));
        out.push_str(&format!("- 板卡家族：{}\n", spec.family));
        out.push_str(&format!("- 固件包：{}\n", spec.package));
        out.push_str(&format!(
            "- 烧录引擎：{} · {}\n",
            engine,
            Self::board_chip(spec)
        ));
        out.push_str(&format!("- Rust 目标：{}\n", spec.target));
        out.push_str(&format!(
            "- 固件产物：{}\n\n",
            match &row.artifact {
                Some(a) => a
                    .path
                    .strip_prefix(&self.root)
                    .unwrap_or(&a.path)
                    .display()
                    .to_string(),
                None => "未构建".to_string(),
            }
        ));
        out.push_str("## 验收清单\n\n");
        for item in self.checklist(row) {
            let mark = match item.state {
                Some(true) => "x",
                Some(false) | None => " ",
            };
            out.push_str(&format!("- [{mark}] {}：{}\n", item.label, item.detail));
        }
        out.push_str("\n## 芯片信息\n\n");
        match self.device_infos.get(&spec.id) {
            Some(Ok(info)) => {
                out.push_str(&format!("- 目标：{}\n", info.target));
                out.push_str(&format!(
                    "- 内核：{} 个（{}）\n",
                    info.cores, info.core_type
                ));
                out.push_str(&format!("- 状态：{}\n", info.status));
                out.push_str(&format!(
                    "- 芯片 UID：{}\n",
                    info.uid.clone().unwrap_or_else(|| "—".to_string())
                ));
            }
            Some(Err(err)) => out.push_str(&format!("- 读取失败：{err}\n")),
            None => out.push_str("- 尚未读取\n"),
        }
        if !self.usb_found.is_empty() {
            out.push_str("\n## USB 设备\n\n");
            for dev in &self.usb_found {
                out.push_str(&format!(
                    "- {:04x}:{:04x} {}{}\n",
                    dev.vid,
                    dev.pid,
                    dev.label,
                    dev.serial
                        .as_deref()
                        .map(|s| format!("（SN {s}）"))
                        .unwrap_or_default()
                ));
            }
        }
        if let Some(doctor) = &self.doctor {
            out.push_str("\n## 环境自检\n\n");
            for line in doctor.report_lines() {
                out.push_str(&line);
                out.push('\n');
            }
        }
        out
    }

    // ---- small widgets ----------------------------------------------------

    fn pill(&self, label: impl Into<SharedString>, tone: Tone) -> Div {
        let (fg, bg, border) = tone.colors();
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(px(5.))
            .h(px(22.))
            .px(px(8.))
            .rounded(px(11.))
            .bg(rgb(bg))
            .border_1()
            .border_color(rgb(border))
            .text_xs()
            .text_color(rgb(fg))
            .child(label.into())
    }

    fn dot(&self, color: u32) -> Div {
        div()
            .flex_none()
            .w(px(8.))
            .h(px(8.))
            .rounded(px(4.))
            .bg(rgb(color))
    }

    fn button_el<T>(
        &self,
        id: (&'static str, u64),
        label: String,
        enabled: bool,
        accent: bool,
        cx: &mut Context<AppView>,
        on: T,
    ) -> impl IntoElement + use<T>
    where
        T: Fn(&mut AppView, &mut Context<AppView>) + 'static,
    {
        let mut el = div()
            .id(id)
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .h(px(30.))
            .px(px(11.))
            .rounded(px(7.))
            .border_1()
            .text_xs();
        if accent && enabled {
            el = el
                .bg(rgb(ACCENT))
                .border_color(rgb(ACCENT))
                .text_color(rgb(0x06131d))
                .font_weight(FontWeight::SEMIBOLD)
                .cursor_pointer()
                .hover(|s| s.bg(rgb(0x84dcff)));
        } else if enabled {
            el = el
                .bg(rgb(0x1a2433))
                .border_color(rgb(0x2f3d52))
                .text_color(rgb(TEXT))
                .cursor_pointer()
                .hover(|s| s.bg(rgb(0x243146)));
        } else {
            el = el
                .bg(rgb(0x141a24))
                .border_color(rgb(0x222b38))
                .text_color(rgb(DIM));
        }
        if enabled {
            el = el.on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| on(this, cx)),
            );
        }
        el.child(label)
    }

    /// Large primary call-to-action (flash button).
    fn cta_button<T>(
        &self,
        id: (&'static str, u64),
        label: String,
        enabled: bool,
        cx: &mut Context<AppView>,
        on: T,
    ) -> impl IntoElement + use<T>
    where
        T: Fn(&mut AppView, &mut Context<AppView>) + 'static,
    {
        let mut el = div()
            .id(id)
            .flex()
            .flex_none()
            .items_center()
            .justify_center()
            .gap(px(6.))
            .h(px(36.))
            .px(px(16.))
            .rounded(px(8.))
            .border_1()
            .text_sm()
            .font_weight(FontWeight::SEMIBOLD);
        if enabled {
            el = el
                .bg(rgb(ACCENT))
                .border_color(rgb(ACCENT))
                .text_color(rgb(0x06131d))
                .cursor_pointer()
                .hover(|s| s.bg(rgb(0x84dcff)))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| on(this, cx)),
                );
        } else {
            el = el
                .bg(rgb(0x1c2635))
                .border_color(rgb(0x2a3648))
                .text_color(rgb(DIM));
        }
        el.child(label)
    }

    fn panel(&self, title: &str, right: Option<Div>, body: impl IntoElement) -> Div {
        let mut header = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .child(div().w(px(3.)).h(px(12.)).rounded(px(2.)).bg(rgb(ACCENT)))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT))
                            .child(title.to_string()),
                    ),
            );
        if let Some(right) = right {
            header = header.child(right);
        }
        div()
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(14.))
            .rounded(px(12.))
            .bg(rgb(CARD))
            .border_1()
            .border_color(rgb(BORDER))
            .child(header)
            .child(body)
    }

    fn stat_tile(&self, label: &str, value: String, sub: &str, color: u32) -> Div {
        div()
            .flex()
            .flex_1()
            .min_w(px(0.))
            .flex_col()
            .gap(px(2.))
            .p(px(10.))
            .rounded(px(8.))
            .bg(rgb(SURFACE))
            .border_1()
            .border_color(rgb(BORDER))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child(label.to_string()),
            )
            .child(
                div()
                    .text_lg()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(color))
                    .child(value),
            )
            .child(div().text_xs().text_color(rgb(DIM)).child(sub.to_string()))
    }

    fn meta_tile(&self, label: &str, value: String, mono: bool) -> Div {
        let mut v = div()
            .flex()
            .flex_1()
            .min_w(px(0.))
            .flex_col()
            .gap(px(3.))
            .p(px(10.))
            .rounded(px(8.))
            .bg(rgb(SURFACE))
            .border_1()
            .border_color(rgb(BORDER))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child(label.to_string()),
            );
        if mono {
            v = v.child(
                div()
                    .text_sm()
                    .font_family(mono_font())
                    .text_color(rgb(TEXT))
                    .child(value),
            );
        } else {
            v = v.child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(TEXT))
                    .child(value),
            );
        }
        v
    }

    fn render_console(
        &self,
        id: &'static str,
        lines: &VecDeque<String>,
        empty_hint: &str,
        height: f32,
    ) -> impl IntoElement {
        let mut console = div()
            .id(id)
            .h(px(height))
            .overflow_y_scrollbar()
            .flex()
            .flex_col()
            .gap(px(2.))
            .p(px(10.))
            .rounded(px(8.))
            .bg(rgb(0x080c12))
            .border_1()
            .border_color(rgb(BORDER))
            .font_family(mono_font())
            .text_xs();
        if lines.is_empty() {
            console = console
                .justify_center()
                .items_center()
                .child(div().text_color(rgb(DIM)).child(empty_hint.to_string()));
        } else {
            for line in lines {
                console = console.child(
                    div()
                        .flex_none()
                        .text_color(rgb(log_line_color(line)))
                        .child(line.clone()),
                );
            }
        }
        console
    }

    // ---- page rendering ---------------------------------------------------

    pub(crate) fn render_page(&self, cx: &mut Context<AppView>) -> Div {
        let mut page = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w(px(0.))
            .min_h(px(0.))
            .p(px(18.))
            .gap(px(12.))
            .child(self.render_header(cx))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .min_h(px(0.))
                    .gap(px(12.))
                    .child(self.render_sidebar(cx))
                    .child(self.render_main(cx)),
            );
        if let Some((msg, _)) = &self.notice {
            page = page.child(
                div()
                    .absolute()
                    .left(px(24.))
                    .bottom(px(24.))
                    .px(px(14.))
                    .py(px(9.))
                    .rounded(px(10.))
                    .bg(rgb(0x1d2b3a))
                    .border_1()
                    .border_color(rgb(0x2f4c63))
                    .text_sm()
                    .text_color(rgb(TEXT))
                    .child(msg.clone()),
            );
        }
        page
    }

    fn render_header(&self, cx: &mut Context<AppView>) -> Div {
        let refresh = self.button_el(
            ("hw-refresh", 0),
            "刷新".to_string(),
            true,
            false,
            cx,
            |this, cx| {
                this.hardware.refresh();
                this.hardware.rescan_fido();
                this.hardware.refresh_doctor(cx);
                this.hardware
                    .notify("已重新探测探针、固件、串口、FIDO 设备与环境", cx);
            },
        );
        div()
            .flex()
            .flex_row()
            .flex_none()
            .items_center()
            .justify_between()
            .gap(px(12.))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT))
                            .child("硬件设备"),
                    )
                    .child(div().text_xs().text_color(rgb(MUTED)).child(
                        "LibreKey 开发板上位机 · 内置 probe-rs / espflash 引擎，无需安装外部烧录工具",
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .child(refresh),
            )
    }

    fn render_sidebar(&self, cx: &mut Context<AppView>) -> Div {
        let built = self.built_count();
        let total = self.rows.len();
        let probe_count = self.probes.len();
        let port_count = self.ports.len();

        let stats = self.panel(
            "状态概览",
            None,
            div()
                .flex()
                .flex_col()
                .gap(px(8.))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap(px(8.))
                        .child(self.stat_tile(
                            "USB 探针",
                            probe_count.to_string(),
                            if probe_count > 0 {
                                "已连接调试器"
                            } else {
                                "未检测到探针"
                            },
                            if probe_count > 0 { OK } else { DIM },
                        ))
                        .child(self.stat_tile(
                            "固件产物",
                            format!("{built}/{total}"),
                            "已构建 ELF",
                            if built == total && total > 0 {
                                OK
                            } else if built > 0 {
                                ACCENT
                            } else {
                                WARN
                            },
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap(px(8.))
                        .child(self.stat_tile(
                            "串口",
                            port_count.to_string(),
                            if port_count > 0 {
                                "可用端口"
                            } else {
                                "无串口设备"
                            },
                            if port_count > 0 { OK } else { DIM },
                        ))
                        .child(self.stat_tile(
                            "烧录引擎",
                            "2".to_string(),
                            "probe-rs · espflash",
                            OK,
                        )),
                ),
        );

        let mut list = div().flex().flex_col().gap(px(4.));
        for row in &self.rows {
            list = list.child(self.render_target_row(row, cx));
        }
        let targets = self.panel(
            "固件目标",
            Some(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child(format!("{built}/{total} 已构建")),
            ),
            list,
        );

        let mut engines_body = div().flex().flex_col().gap(px(8.));
        engines_body = engines_body.child(
            div()
                .flex()
                .flex_col()
                .gap(px(3.))
                .p(px(10.))
                .rounded(px(8.))
                .bg(rgb(SURFACE))
                .border_1()
                .border_color(rgb(BORDER))
                .child(div().text_xs().text_color(rgb(DIM)).child("LibreKey 工程"))
                .child(
                    div()
                        .text_xs()
                        .font_family(mono_font())
                        .text_color(rgb(TEXT))
                        .child(self.root.display().to_string()),
                ),
        );
        for engine in librepass_hardware::embedded_engines() {
            engines_body = engines_body.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .flex_1()
                            .min_w(px(0.))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT))
                                    .child(engine.name),
                            )
                            .child(div().text_xs().text_color(rgb(DIM)).child(engine.detail)),
                    )
                    .child(self.pill(format!("v{} · 内置", engine.version), Tone::Ok)),
            );
        }
        let mut probes_body = div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .child(div().text_xs().text_color(rgb(DIM)).child("USB 调试探针"));
        if self.probes.is_empty() {
            probes_body = probes_body.child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child("未检测到（WCH-Link / ST-Link / CMSIS-DAP / J-Link）"),
            );
        } else {
            for probe in &self.probes {
                probes_body = probes_body.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(6.))
                        .child(self.dot(OK))
                        .child(div().text_xs().text_color(rgb(TEXT)).child(probe.clone())),
                );
            }
        }
        engines_body = engines_body.child(
            div()
                .flex()
                .flex_col()
                .gap(px(5.))
                .p(px(10.))
                .rounded(px(8.))
                .bg(rgb(SURFACE))
                .border_1()
                .border_color(rgb(BORDER))
                .child(probes_body),
        );
        let engines = self.panel("工程与工具链", None, engines_body);

        div()
            .w(px(340.))
            .flex_none()
            .flex()
            .flex_col()
            .min_h(px(0.))
            .child(
                div()
                    .id("hw-side-scroll")
                    .flex_1()
                    .min_h(px(0.))
                    .overflow_y_scrollbar()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(12.))
                            .child(stats)
                            .child(targets)
                            .child(self.render_doctor_card(cx))
                            .child(engines),
                    ),
            )
    }

    fn render_doctor_card(&self, cx: &mut Context<AppView>) -> Div {
        let Some(report) = &self.doctor else {
            return self.panel(
                "环境自检",
                None,
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child("正在检查本机工具链…"),
            );
        };
        let (label, tone) = if report.ready() {
            ("全部就绪".to_string(), Tone::Ok)
        } else {
            (format!("缺少 {} 项", report.missing_count()), Tone::Warn)
        };
        let recheck = self.button_el(
            ("hw-doctor-recheck", 0),
            "重检".to_string(),
            self.doctor_rx.is_none(),
            false,
            cx,
            |this, cx| this.hardware.refresh_doctor(cx),
        );
        let right = div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(6.))
            .child(self.pill(label, tone))
            .child(recheck);

        let mut list = div().flex().flex_col().gap(px(3.));
        for item in &report.items {
            let (icon, color) = match item.state {
                DoctorState::Ok => ("✓", OK),
                DoctorState::Missing => ("✗", ERR),
                DoctorState::Info => ("•", DIM),
            };
            if item.mono {
                let row = div()
                    .flex()
                    .flex_row()
                    .items_start()
                    .gap(px(7.))
                    .px(px(8.))
                    .py(px(5.))
                    .rounded(px(6.))
                    .bg(rgb(SURFACE))
                    .child(
                        div()
                            .flex_none()
                            .w(px(12.))
                            .text_xs()
                            .text_color(rgb(color))
                            .child(icon),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .text_xs()
                            .font_family(mono_font())
                            .text_color(rgb(TEXT))
                            .child(item.label.clone()),
                    )
                    .child(
                        div()
                            .flex_none()
                            .text_xs()
                            .text_color(rgb(if item.state == DoctorState::Missing {
                                ERR
                            } else {
                                MUTED
                            }))
                            .child(item.detail.clone()),
                    );
                list = list.child(row);
                if let Some(hint) = &item.hint {
                    list = list.child(
                        div()
                            .pl(px(27.))
                            .pb(px(3.))
                            .text_xs()
                            .font_family(mono_font())
                            .text_color(rgb(DIM))
                            .child(hint.clone()),
                    );
                }
            } else {
                let mut block = div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .px(px(8.))
                    .py(px(5.))
                    .rounded(px(6.))
                    .bg(rgb(SURFACE))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(7.))
                            .child(
                                div()
                                    .flex_none()
                                    .w(px(12.))
                                    .text_xs()
                                    .text_color(rgb(color))
                                    .child(icon),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT))
                                    .child(item.label.clone()),
                            ),
                    )
                    .child(
                        div()
                            .pl(px(19.))
                            .text_xs()
                            .text_color(rgb(if item.state == DoctorState::Missing {
                                ERR
                            } else {
                                MUTED
                            }))
                            .child(item.detail.clone()),
                    );
                if let Some(hint) = &item.hint {
                    block = block.child(
                        div()
                            .pl(px(19.))
                            .text_xs()
                            .font_family(mono_font())
                            .text_color(rgb(DIM))
                            .child(hint.clone()),
                    );
                }
                list = list.child(block);
            }
        }

        let identity = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child("LibreKey 工程版本"),
            )
            .child(
                div()
                    .text_xs()
                    .font_family(mono_font())
                    .text_color(rgb(TEXT))
                    .child(report.identity()),
            );

        let mut body = div()
            .flex()
            .flex_col()
            .gap(px(7.))
            .child(identity)
            .child(list);
        if let Some(cmd) = report.install_command() {
            body = body.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .p(px(8.))
                    .rounded(px(8.))
                    .bg(rgb(WARN_SOFT))
                    .border_1()
                    .border_color(rgb(WARN_LINE))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .text_xs()
                            .font_family(mono_font())
                            .text_color(rgb(TEXT))
                            .child(cmd),
                    )
                    .child(self.button_el(
                        ("hw-copy-install", 0),
                        "复制".to_string(),
                        true,
                        false,
                        cx,
                        |this, cx| this.hardware.copy_install(cx),
                    )),
            );
        }
        self.panel("环境自检", Some(right), body)
    }

    fn render_target_row(&self, row: &BoardRow, cx: &mut Context<AppView>) -> impl IntoElement {
        let spec = row.spec;
        let selected = self.selected == Some(spec.id);
        let (status, tone) = self.board_status(row);
        let dot_color = match tone {
            Tone::Warn => WARN,
            Tone::Ok => OK,
            Tone::Accent => ACCENT,
        };
        div()
            .id(("hw-board", spec.id as u64))
            .flex()
            .flex_row()
            .items_center()
            .gap(px(9.))
            .p(px(9.))
            .rounded(px(8.))
            .bg(rgb(if selected { CARD_SELECTED } else { SURFACE }))
            .border_1()
            .border_color(rgb(if selected { ACCENT_LINE } else { BORDER }))
            .cursor_pointer()
            .when(!selected, |d| d.hover(|s| s.bg(rgb(HOVER))))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                    this.hardware.select_board(spec.id, cx)
                }),
            )
            .child(self.dot(dot_color))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .flex_1()
                    .min_w(px(0.))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap(px(6.))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(if selected { TEXT } else { 0xd2dbe8 }))
                                    .child(spec.name),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .text_xs()
                                    .text_color(rgb(tone.colors().0))
                                    .child(status),
                            ),
                    )
                    .child(div().text_xs().text_color(rgb(MUTED)).child(spec.transport)),
            )
    }

    fn render_main(&self, cx: &mut Context<AppView>) -> Div {
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w(px(0.))
            .min_h(px(0.))
            .child(
                div()
                    .id("hw-main-scroll")
                    .flex_1()
                    .min_h(px(0.))
                    .overflow_y_scrollbar()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(12.))
                            .child(self.render_serial_card(cx))
                            .child(self.render_manage_card(cx))
                            .child(self.render_ble_card(cx))
                            .child(self.render_detail_card(cx))
                            .child(self.render_diag_card(cx))
                            .child(self.render_flash_card(cx))
                            .child(self.render_build_card(cx)),
                    ),
            )
    }

    fn info_row(&self, label: &str, value: String, mono: bool) -> Div {
        let mut v = div().text_xs().text_color(rgb(TEXT)).flex_1().min_w(px(0.));
        if mono {
            v = v.font_family(mono_font());
        }
        div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .flex_none()
                    .w(px(72.))
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child(label.to_string()),
            )
            .child(v.child(value))
    }

    fn render_diag_card(&self, cx: &mut Context<AppView>) -> Div {
        let Some(row) = self
            .selected
            .and_then(|id| self.rows.iter().find(|r| r.spec.id == id))
            .or_else(|| self.rows.first())
        else {
            return self.panel("诊断与验收", None, div().child("—"));
        };
        let spec = row.spec;
        let id = spec.id;
        let is_probe = matches!(spec.method, FlashMethod::ProbeRs { .. });
        let reading = self.info_job.as_ref().is_some_and(|j| j.board == id);

        let mut info_block = div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .p(px(12.))
            .rounded(px(10.))
            .bg(rgb(SURFACE))
            .border_1()
            .border_color(rgb(BORDER))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap(px(8.))
                    .child(div().text_xs().text_color(rgb(MUTED)).child("芯片信息"))
                    .when(is_probe, |d| {
                        d.child(self.button_el(
                            ("hw-read-info", id as u64),
                            if reading {
                                "读取中…".to_string()
                            } else {
                                "读取芯片信息".to_string()
                            },
                            !reading,
                            false,
                            cx,
                            move |this, cx| this.hardware.read_info(id, cx),
                        ))
                    }),
            );
        if is_probe {
            match self.device_infos.get(&id) {
                Some(Ok(info)) => {
                    info_block = info_block
                        .child(self.info_row("目标", info.target.clone(), true))
                        .child(self.info_row(
                            "内核",
                            format!("{} 个 · {}", info.cores, info.core_type),
                            false,
                        ))
                        .child(self.info_row("状态", info.status.clone(), false))
                        .child(
                            self.info_row(
                                "芯片 UID",
                                info.uid
                                    .clone()
                                    .unwrap_or_else(|| "该芯片未提供".to_string()),
                                true,
                            ),
                        );
                }
                Some(Err(err)) => {
                    info_block = info_block.child(
                        div()
                            .text_xs()
                            .text_color(rgb(ERR))
                            .child(format!("✗ {err}")),
                    );
                }
                None => {
                    info_block =
                        info_block.child(div().text_xs().text_color(rgb(DIM)).child(
                            "通过调试探针读取目标芯片、内核状态与出厂 UID，用于核对烧录对象。",
                        ));
                }
            }
        } else {
            info_block = info_block.child(div().text_xs().text_color(rgb(DIM)).child(
                "ESP32 系列没有 SWD 调试口：请通过上方串口控制台查看启动日志、BLE 配对码与复位原因。",
            ));
        }

        let items = self.checklist(row);
        let mut list = div().flex().flex_col().gap(px(3.));
        for item in &items {
            let (icon, color) = match item.state {
                Some(true) => ("✓", OK),
                Some(false) => ("✗", ERR),
                None => ("•", DIM),
            };
            list = list.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .px(px(10.))
                    .py(px(6.))
                    .rounded(px(7.))
                    .bg(rgb(SURFACE))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .child(
                        div()
                            .flex_none()
                            .w(px(12.))
                            .text_xs()
                            .text_color(rgb(color))
                            .child(icon),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(64.))
                            .text_xs()
                            .text_color(rgb(TEXT))
                            .child(item.label),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .text_xs()
                            .text_color(rgb(if item.state == Some(false) {
                                ERR
                            } else {
                                MUTED
                            }))
                            .child(item.detail.clone()),
                    ),
            );
        }

        let manual_on = self.manual_ok.contains(&id);
        let mark = self.button_el(
            ("hw-manual-ok", id as u64),
            if manual_on {
                "已通过 · 点击撤销".to_string()
            } else {
                "标记板载功能通过".to_string()
            },
            true,
            manual_on,
            cx,
            move |this, cx| this.hardware.toggle_manual_ok(id, cx),
        );
        let copy = self.button_el(
            ("hw-copy-report", id as u64),
            "复制验收报告".to_string(),
            true,
            false,
            cx,
            move |this, cx| this.hardware.copy_report(id, cx),
        );
        let footer = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child("验收报告为 Markdown 文本，可直接粘贴到 issue 或文档"),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(6.))
                    .child(mark)
                    .child(copy),
            );

        let body = div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(info_block)
            .child(list)
            .child(footer);
        self.panel("诊断与验收", None, body)
    }

    fn render_detail_card(&self, cx: &mut Context<AppView>) -> Div {
        let Some(row) = self
            .selected
            .and_then(|id| self.rows.iter().find(|r| r.spec.id == id))
            .or_else(|| self.rows.first())
        else {
            return self.panel("板卡详情", None, div().child("没有可用的固件目标"));
        };
        let spec = row.spec;
        let busy = self.busy_board == Some(spec.id);
        let any_busy = self.busy_board.is_some();
        let has_artifact = row.artifact.is_some();
        let (status, tone) = self.board_status(row);
        let (tool, _) = self.board_tool(spec);

        let flash_label = if busy {
            "烧录中…".to_string()
        } else if self.last_flashed == Some(spec.id)
            && matches!(&self.flash_outcome, Some((true, _)))
        {
            "重新烧录".to_string()
        } else {
            "烧录固件".to_string()
        };
        let flash_btn = self.cta_button(
            ("hw-flash", spec.id as u64),
            flash_label,
            has_artifact && !any_busy,
            cx,
            move |this, cx| this.hardware.flash(spec.id, cx),
        );
        let building_this = self.build_board == Some(spec.id);
        let any_building = self.build_session.is_some();
        let build_label = if building_this {
            "构建中…".to_string()
        } else if has_artifact {
            "重新构建".to_string()
        } else {
            "构建固件".to_string()
        };
        let build_btn = self.button_el(
            ("hw-build", spec.id as u64),
            build_label,
            !any_busy && !any_building,
            false,
            cx,
            move |this, cx| this.hardware.start_build(spec.id, cx),
        );

        let mut actions = div().flex().flex_row().items_center().gap(px(8.));
        if busy {
            actions = actions.child(self.button_el(
                ("hw-cancel", 0),
                "取消烧录".to_string(),
                true,
                false,
                cx,
                |this, cx| this.hardware.cancel_flash(cx),
            ));
        }
        if building_this {
            actions = actions.child(self.button_el(
                ("hw-cancel-build", 0),
                "停止构建".to_string(),
                true,
                false,
                cx,
                |this, cx| this.hardware.cancel_build(cx),
            ));
        }
        actions = actions.child(build_btn).child(flash_btn);

        let mut header_right = div()
            .flex()
            .flex_col()
            .items_end()
            .gap(px(6.))
            .child(actions);
        if matches!(spec.method, FlashMethod::EspFlash { .. }) {
            let port_note = match self.selected_port.as_deref() {
                Some(p) => format!("串口：{p}"),
                None => "需要先在上方选择串口".to_string(),
            };
            let color = if self.selected_port.is_some() {
                MUTED
            } else {
                WARN
            };
            header_right =
                header_right.child(div().text_xs().text_color(rgb(color)).child(port_note));
        }

        let header = div()
            .flex()
            .flex_row()
            .items_start()
            .justify_between()
            .gap(px(12.))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .flex_1()
                    .min_w(px(0.))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                div()
                                    .text_xl()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT))
                                    .child(spec.name),
                            )
                            .child(self.pill(spec.family, Tone::Accent))
                            .child(self.pill(status, tone)),
                    )
                    .child(div().text_sm().text_color(rgb(MUTED)).child(spec.transport)),
            )
            .child(header_right);

        let meta = div()
            .flex()
            .flex_row()
            .gap(px(8.))
            .child(self.meta_tile("烧录引擎", format!("{tool}（内置）"), false))
            .child(self.meta_tile("目标芯片", Self::board_chip(spec).to_string(), true))
            .child(self.meta_tile("Rust 目标", spec.target.to_string(), true))
            .child(self.meta_tile("固件包", spec.package.to_string(), true));

        let artifact_block = self.render_artifact_block(row, has_artifact);

        let mut body = div()
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(header)
            .child(div().h(px(1.)).bg(rgb(BORDER)))
            .child(meta)
            .child(artifact_block);

        if let Some(progress) = self.render_flash_progress() {
            body = body.child(progress);
        }

        self.panel("板卡详情", None, body)
    }

    fn render_artifact_block(&self, row: &BoardRow, has_artifact: bool) -> Div {
        let spec = row.spec;
        let mut block = div()
            .flex()
            .flex_col()
            .gap(px(5.))
            .p(px(12.))
            .rounded(px(10.))
            .bg(rgb(SURFACE))
            .border_1()
            .border_color(rgb(BORDER))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(div().text_xs().text_color(rgb(MUTED)).child("固件产物"))
                    .child(self.pill(
                        if has_artifact {
                            "已构建"
                        } else {
                            "未构建"
                        },
                        if has_artifact { Tone::Ok } else { Tone::Warn },
                    )),
            );
        match &row.artifact {
            Some(a) => {
                let rel = a.path.strip_prefix(&self.root).unwrap_or(&a.path);
                let age = a
                    .modified
                    .and_then(|m| SystemTime::now().duration_since(m).ok())
                    .map(librepass_hardware::format_age)
                    .unwrap_or_else(|| "—".to_string());
                block =
                    block
                        .child(
                            div()
                                .text_xs()
                                .font_family(mono_font())
                                .text_color(rgb(TEXT))
                                .child(rel.display().to_string()),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(10.))
                                .child(div().text_xs().text_color(rgb(MUTED)).child(format!(
                                    "大小 {}",
                                    librepass_hardware::format_size(a.size)
                                )))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(MUTED))
                                        .child(format!("构建于 {age}")),
                                ),
                        );
            }
            None => {
                block = block
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("尚未找到该固件的 ELF 产物。"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .font_family(mono_font())
                            .text_color(rgb(DIM))
                            .child(format!(
                                "点击“构建固件”，或在 LibreKey 工程中运行：just {}",
                                spec.build_recipe
                            )),
                    );
            }
        }
        block
    }

    fn render_flash_progress(&self) -> Option<Div> {
        let busy = self.busy_board.is_some();
        let outcome = self.flash_outcome.clone();
        if !busy && outcome.is_none() && self.flash_progress <= 0.0 {
            return None;
        }
        let (bar_color, label) = if busy {
            let step = if self.flash_steps.1 > 0 {
                format!(
                    "步骤 {}/{}",
                    self.flash_steps.0.min(self.flash_steps.1),
                    self.flash_steps.1
                )
            } else {
                "准备中…".to_string()
            };
            (ACCENT, format!("{step} · 已用时 {}s", self.flash_elapsed))
        } else if let Some((true, msg)) = &outcome {
            (OK, msg.clone())
        } else if let Some((false, msg)) = &outcome {
            (ERR, msg.clone())
        } else {
            (ACCENT, "烧录中".to_string())
        };
        let pct = (self.flash_progress * 100.0).round().clamp(0.0, 100.0) as u32;
        let fill = self.flash_progress.clamp(0.0, 1.0);
        Some(
            div()
                .flex()
                .flex_col()
                .gap(px(6.))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(div().text_xs().text_color(rgb(bar_color)).child(label))
                        .child(
                            div()
                                .text_xs()
                                .font_family(mono_font())
                                .text_color(rgb(MUTED))
                                .child(format!("{pct}%")),
                        ),
                )
                .child(
                    div()
                        .w(relative(1.0))
                        .h(px(6.))
                        .rounded(px(3.))
                        .bg(rgb(0x0a0f16))
                        .border_1()
                        .border_color(rgb(BORDER))
                        .child(
                            div()
                                .h(px(4.))
                                .w(relative(fill.max(0.015)))
                                .rounded(px(2.))
                                .bg(rgb(bar_color)),
                        ),
                ),
        )
    }

    fn render_flash_card(&self, cx: &mut Context<AppView>) -> Div {
        let (status_text, status_color) = if let Some(board) = self.busy_board {
            (
                format!("烧录中：{}", librepass_hardware::find_board(board).name),
                WARN,
            )
        } else if let Some((ok, msg)) = &self.flash_outcome {
            (msg.clone(), if *ok { OK } else { ERR })
        } else {
            ("空闲".to_string(), DIM)
        };
        let copy = self.button_el(
            ("hw-copy-flash", 0),
            "复制".to_string(),
            !self.flash_log.is_empty(),
            false,
            cx,
            |this, cx| this.hardware.copy_flash_log(cx),
        );
        let clear = self.button_el(
            ("hw-clear-flash", 0),
            "清空".to_string(),
            !self.flash_log.is_empty(),
            false,
            cx,
            |this, cx| this.hardware.clear_flash_log(cx),
        );
        let right = div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(5.))
                    .child(self.dot(status_color))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(status_color))
                            .child(status_text),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child(format!("{} 行", self.flash_log.len())),
            )
            .child(copy)
            .child(clear);
        let console = self.render_console(
            "hw-flash-log",
            &self.flash_log,
            "在左侧选择固件目标，点击“烧录固件”，内置引擎的进度会显示在这里。",
            200.,
        );
        let mut body = div().flex().flex_col().gap(px(8.)).child(console);
        if !self.history.is_empty() {
            let mut rows = div().flex().flex_col().gap(px(3.));
            for rec in &self.history {
                let (icon, color) = if rec.ok { ("✓", OK) } else { ("✗", ERR) };
                let name = librepass_hardware::find_board(rec.board).name;
                rows = rows.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.))
                        .px(px(8.))
                        .py(px(5.))
                        .rounded(px(6.))
                        .bg(rgb(SURFACE))
                        .child(
                            div()
                                .flex_none()
                                .text_xs()
                                .text_color(rgb(color))
                                .child(icon),
                        )
                        .child(
                            div()
                                .flex_none()
                                .text_xs()
                                .text_color(rgb(TEXT))
                                .child(name),
                        )
                        .child(
                            div()
                                .flex_none()
                                .text_xs()
                                .font_family(mono_font())
                                .text_color(rgb(MUTED))
                                .child(format!("{}s", rec.secs)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.))
                                .text_xs()
                                .text_color(rgb(if rec.ok { MUTED } else { ERR }))
                                .child(rec.detail.clone()),
                        ),
                );
            }
            body = body.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .child(div().text_xs().text_color(rgb(DIM)).child("最近烧录"))
                    .child(rows),
            );
        }
        self.panel("烧录日志", Some(right), body)
    }

    fn render_build_card(&self, cx: &mut Context<AppView>) -> Div {
        let (status_text, status_color) = if let Some(board) = self.build_board {
            (
                format!("构建中：{}", librepass_hardware::find_board(board).name),
                WARN,
            )
        } else if let Some((ok, msg)) = &self.build_outcome {
            (msg.clone(), if *ok { OK } else { ERR })
        } else {
            ("空闲".to_string(), DIM)
        };
        let copy = self.button_el(
            ("hw-copy-build", 0),
            "复制".to_string(),
            !self.build_log.is_empty(),
            false,
            cx,
            |this, cx| this.hardware.copy_build_log(cx),
        );
        let clear = self.button_el(
            ("hw-clear-build", 0),
            "清空".to_string(),
            !self.build_log.is_empty(),
            false,
            cx,
            |this, cx| this.hardware.clear_build_log(cx),
        );
        let right = div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(5.))
                    .child(self.dot(status_color))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(status_color))
                            .child(status_text),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child(format!("{} 行", self.build_log.len())),
            )
            .child(copy)
            .child(clear);
        let console = self.render_console(
            "hw-build-log",
            &self.build_log,
            "在左侧选择固件目标，点击“构建固件”，cargo 的编译输出会显示在这里。",
            190.,
        );
        let mut body = div().flex().flex_col().gap(px(8.));
        if self.build_session.is_some() {
            body = body.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .child(self.dot(WARN))
                    .child(div().text_xs().text_color(rgb(ACCENT)).child(format!(
                        "cargo build --release · 已编译 {} 个 crate · 已用时 {}s",
                        self.build_compiled, self.build_elapsed
                    ))),
            );
        }
        body = body.child(console);
        self.panel("构建日志", Some(right), body)
    }

    /// One selectable row in the serial-port list.
    fn render_port_row(
        &self,
        idx: usize,
        port: &PortInfo,
        cx: &mut Context<AppView>,
    ) -> impl IntoElement {
        let selected = self.selected_port.as_deref() == Some(port.name.as_str());
        let name = port.name.clone();
        div()
            .id(("hw-port", idx as u64))
            .flex()
            .flex_row()
            .flex_none()
            .items_center()
            .gap(px(9.))
            .px(px(10.))
            .py(px(7.))
            .rounded(px(7.))
            .bg(rgb(if selected { CARD_SELECTED } else { SURFACE }))
            .border_1()
            .border_color(rgb(if selected { ACCENT_LINE } else { BORDER }))
            .cursor_pointer()
            .when(!selected, |d| d.hover(|s| s.bg(rgb(HOVER))))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                    this.hardware.select_port(name.clone(), cx)
                }),
            )
            .child(
                div()
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .w(px(14.))
                    .h(px(14.))
                    .rounded(px(7.))
                    .border_1()
                    .border_color(rgb(if selected { ACCENT } else { 0x3a4759 }))
                    .when(selected, |d| {
                        d.child(self.dot(ACCENT).w(px(6.)).h(px(6.)).rounded(px(3.)))
                    }),
            )
            .child(
                div()
                    .flex_none()
                    .text_xs()
                    .text_color(rgb(if selected { TEXT } else { 0xd2dbe8 }))
                    .child(port.label.clone()),
            )
            .when(port.is_usb, |d| d.child(self.pill("USB", Tone::Accent)))
    }

    fn render_serial_card(&self, cx: &mut Context<AppView>) -> Div {
        let (status_text, status_color) = if let Some(port) = &self.serial_port {
            if self.serial_paused {
                (format!("已暂停：{port}"), WARN)
            } else {
                (format!("监视中：{port} @ {SERIAL_BAUD} baud"), OK)
            }
        } else if let Some(status) = &self.serial_status {
            (status.clone(), WARN)
        } else {
            ("未启动".to_string(), DIM)
        };

        let mut port_list = div()
            .id("hw-port-list")
            .max_h(px(132.))
            .overflow_y_scrollbar()
            .flex()
            .flex_col()
            .gap(px(3.));
        if self.ports.is_empty() {
            port_list = port_list.child(
                div()
                    .p(px(8.))
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child("未发现串口；插入开发板后点击右上角“刷新”"),
            );
        } else {
            for (idx, port) in self.ports.iter().enumerate() {
                port_list = port_list.child(self.render_port_row(idx, port, cx));
            }
        }
        let ports_header = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child(format!("串口设备（{}）", self.ports.len())),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child(if self.ports.len() > 4 {
                        "列表可滚动 · 自动刷新"
                    } else {
                        "自动刷新"
                    }),
            );

        let running = self.serial_session.is_some();
        let toggle = self.button_el(
            ("hw-serial-toggle", 0),
            if running {
                "停止监视"
            } else {
                "开始监视"
            }
            .to_string(),
            running || self.selected_port.is_some(),
            !running,
            cx,
            |this, cx| {
                if this.hardware.serial_session.is_some() {
                    this.hardware.stop_serial();
                    cx.notify();
                } else {
                    this.hardware.start_serial(cx);
                }
            },
        );
        let pause = self.button_el(
            ("hw-serial-pause", 0),
            if self.serial_paused {
                "继续".to_string()
            } else {
                "暂停".to_string()
            },
            running,
            self.serial_paused,
            cx,
            |this, cx| this.hardware.toggle_serial_pause(cx),
        );
        let copy = self.button_el(
            ("hw-copy-serial", 0),
            "复制".to_string(),
            !self.serial_log.is_empty(),
            false,
            cx,
            |this, cx| this.hardware.copy_serial_log(cx),
        );
        let clear = self.button_el(
            ("hw-clear-serial", 0),
            "清空".to_string(),
            !self.serial_log.is_empty(),
            false,
            cx,
            |this, cx| this.hardware.clear_serial_log(cx),
        );
        let controls = div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap(px(8.))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child(format!("波特率 {SERIAL_BAUD}（由固件固定）")),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(6.))
                    .child(toggle)
                    .child(pause)
                    .child(copy)
                    .child(clear),
            );
        let console = self.render_console(
            "hw-serial-log",
            &self.serial_log,
            "选择上方串口后点击“开始监视”，开发板控制台输出会显示在这里。",
            160.,
        );
        let body = div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(ports_header)
            .child(port_list)
            .child(controls)
            .child(console)
            .child(div().text_xs().text_color(rgb(DIM)).child(
                "ESP32 系列使用 USB Serial/JTAG 控制台（C2 走 UART0 GPIO20/19），固件固定 115200 baud；CH32V203 / STM32 / RP2040 为 USB HID，无需串口。",
            ));
        let right = div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(5.))
            .child(self.dot(status_color))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(status_color))
                    .child(status_text),
            )
            .child(div().w(px(6.)))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child(format!("{} 行", self.serial_log.len())),
            );
        self.panel("串口监视", Some(right), body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_line_colors_distinguish_levels() {
        assert_eq!(log_line_color("$ probe-rs download"), ACCENT);
        assert_eq!(log_line_color("✓ 烧录完成"), OK);
        assert_eq!(log_line_color("✗ 已取消烧录"), ERR);
        assert_eq!(log_line_color("Error: probe not found"), ERR);
        assert_eq!(log_line_color("普通输出"), 0xb6c2d2);
    }

    #[test]
    fn page_starts_with_catalog_rows_and_no_jobs() {
        let tmp = tempfile::tempdir().unwrap();
        let page = HardwarePage::new(tmp.path().to_path_buf());
        assert_eq!(page.rows.len(), 9);
        assert!(page.rows.iter().all(|r| r.artifact.is_none()));
        assert!(page.selected.is_some());
        assert!(page.busy_board.is_none());
        assert!(page.serial_session.is_none());
        assert!(page.build_session.is_none());
        assert!(page.build_board.is_none());
        assert!(page.build_log.is_empty());
        assert!(!page.build_busy());
        // Shown in the empty artifact block; recipes must not double-prefix `just`.
        for row in &page.rows {
            assert!(
                !row.spec.build_recipe.starts_with("just "),
                "{} recipe should be bare",
                row.spec.name
            );
        }
    }

    #[test]
    fn artifact_line_reports_relative_path_size_and_age() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp
            .path()
            .join("dist/librekey-0.1.0-abc/librekey-rp2040.elf");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, vec![0u8; 2048]).unwrap();
        let page = HardwarePage::new(tmp.path().to_path_buf());
        let row = page
            .rows
            .iter()
            .find(|r| r.spec.id == BoardId::Rp2040)
            .unwrap();
        let (text, ok) = page.artifact_line(&row.artifact);
        assert!(ok);
        assert!(text.contains("dist/librekey-0.1.0-abc/librekey-rp2040.elf"));
        assert!(text.contains("2 KiB"));
        // Default selection prefers a board that actually has an artifact.
        assert_eq!(page.selected, Some(BoardId::Rp2040));
    }

    #[test]
    fn percent_parser_reads_progress_lines() {
        assert_eq!(parse_percent("  写入 45% · 12 KiB"), Some(0.45));
        assert_eq!(parse_percent("写入 0x42000000 · 12 KiB"), None);
        assert_eq!(parse_percent(" 100% · 32 KiB"), Some(1.0));
        assert_eq!(parse_percent("  7%"), Some(0.07));
    }

    #[test]
    fn ansi_sequences_are_stripped_from_serial_lines() {
        assert_eq!(
            strip_ansi("\u{1b}[0;32mI (123) boot\u{1b}[0m"),
            "I (123) boot"
        );
        assert_eq!(
            strip_ansi("\u{1b}[1;31mERR\u{1b}[0m: please wait"),
            "ERR: please wait"
        );
        assert_eq!(strip_ansi("no escapes"), "no escapes");
        assert_eq!(strip_ansi("\u{1b}]0;title\u{07}text"), "text");
        assert_eq!(strip_ansi("tail\u{1b}"), "tail");
    }

    #[test]
    fn serial_offsets_format_as_minutes_and_seconds() {
        assert_eq!(format_offset(Duration::from_secs(0)), "00:00");
        assert_eq!(format_offset(Duration::from_secs(65)), "01:05");
        assert_eq!(format_offset(Duration::from_secs(3661)), "61:01");
    }

    #[test]
    fn bring_up_report_lists_checks_and_chip_info() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp
            .path()
            .join("dist/librekey-0.1.0-test/librekey-rp2040.elf");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, vec![0u8; 1024]).unwrap();
        let mut page = HardwarePage::new(tmp.path().to_path_buf());
        let rp = page
            .rows
            .iter()
            .find(|r| r.spec.id == BoardId::Rp2040)
            .unwrap();
        let report = page.build_report(rp);
        assert!(report.contains("# LibreKey 验收报告 — RP2040 Pico"));
        assert!(report.contains("- [x] 固件产物：dist/librekey-0.1.0-test/librekey-rp2040.elf"));
        assert!(report.contains("- [ ] 烧录成功：尚未烧录成功"));
        assert!(report.contains("USB 枚举"));
        assert!(report.contains("## 芯片信息"));
        assert!(report.contains("尚未读取"));

        // The checklist reflects state changes (manual confirmation + info).
        page.manual_ok.insert(BoardId::Rp2040);
        let rp = page
            .rows
            .iter()
            .find(|r| r.spec.id == BoardId::Rp2040)
            .unwrap();
        let items = page.checklist(rp);
        assert_eq!(items.len(), 5);
        assert_eq!(items[4].state, Some(true));

        // The environment self-check is appended to the report when present.
        page.doctor = Some(DoctorReport {
            items: vec![librepass_hardware::DoctorItem {
                label: "thumbv6m-none-eabi".to_string(),
                state: DoctorState::Missing,
                detail: "未安装".to_string(),
                hint: Some("rustup target add thumbv6m-none-eabi".to_string()),
                mono: true,
            }],
            missing_targets: vec!["thumbv6m-none-eabi".to_string()],
            rustc: Some("rustc 1.100.1".to_string()),
            cargo: Some("cargo 1.100.1".to_string()),
            just: None,
            version: Some("0.1.0".to_string()),
            revision: Some("925a5de".to_string()),
        });
        let report = page.build_report(rp);
        assert!(report.contains("## 环境自检"), "{report}");
        assert!(report.contains("缺少 1 项"), "{report}");
        assert!(
            report.contains("rustup target add thumbv6m-none-eabi"),
            "{report}"
        );
    }
}
