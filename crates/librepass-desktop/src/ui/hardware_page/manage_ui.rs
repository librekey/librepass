//! Authenticator management and BLE pairing assistant cards for the hardware
//! page.
//!
//! * Authenticator management talks CTAPHID directly over USB HID through
//!   `librepass_hardware::manage` (GetInfo, clientPIN 0x01–0x05, and
//!   authenticatorConfig toggleAlwaysUv / setMinPINLength).
//! * BLE pairing is driven from the ESP32 serial console: the BOOT-key
//!   discovery window and pairing result are parsed from the console lines.
//!   Current firmware pairs with Just Works (no passkey), so a host connection
//!   completes on its own; legacy KeyboardOnly firmware still emits a passkey
//!   prompt and accepts the 6-digit code back over the same serial port.

use std::sync::mpsc::{self, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use gpui_kit::relative;
use librepass_hardware::ble::{self, BleEvent};
use librepass_hardware::manage::{self, DeviceStatus, FidoDevice, ManageAction, validate_pin};

use super::*;

pub(super) enum ManageOutcome {
    Status(Result<DeviceStatus, String>),
    Action {
        label: &'static str,
        result: Result<DeviceStatus, String>,
    },
}

pub(super) struct ManageJob {
    pub(super) rx: Receiver<ManageOutcome>,
    pub(super) label: String,
    /// Clear the PIN inputs once the action succeeds.
    clear_pins: bool,
}

/// Focused text field on the hardware page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InputField {
    BlePasskey,
    PinCurrent,
    PinNew,
    MinPinLen,
}

/// BLE pairing phase derived from the serial console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlePhase {
    Idle,
    Discovery,
    Advertising,
    WaitingPasskey,
    HostConnected,
    Paired,
    Failed,
    TimedOut,
}

impl BlePhase {
    fn label(self) -> &'static str {
        match self {
            BlePhase::Idle => "未开始",
            BlePhase::Discovery => "发现窗口",
            BlePhase::Advertising => "广播中",
            BlePhase::WaitingPasskey => "等待配对码",
            BlePhase::HostConnected => "主机已连接",
            BlePhase::Paired => "已配对",
            BlePhase::Failed => "配对失败",
            BlePhase::TimedOut => "配对超时",
        }
    }

    fn tone(self) -> Tone {
        match self {
            BlePhase::Paired => Tone::Ok,
            BlePhase::Discovery
            | BlePhase::Advertising
            | BlePhase::WaitingPasskey
            | BlePhase::HostConnected => Tone::Accent,
            BlePhase::Idle | BlePhase::Failed | BlePhase::TimedOut => Tone::Warn,
        }
    }

    fn description(self) -> &'static str {
        match self {
            BlePhase::Idle => {
                "按一下开发板 BOOT 键打开 60 秒发现窗口，然后在下方主机蓝牙区域扫描并连接 LibreKey 设备。"
            }
            BlePhase::Discovery => {
                "发现窗口已打开：在下方主机蓝牙区域扫描并选择对应广播名（如 LibreKey-C6）后点击“连接”。"
            }
            BlePhase::Advertising => {
                "正在广播：在下方主机蓝牙区域扫描并连接设备（也可在系统蓝牙设置中手动连接）。"
            }
            BlePhase::WaitingPasskey => {
                "当前固件为 Passkey Entry：在下方输入系统蓝牙显示的 6 位配对码并发送（经 USB 串口写入开发板）；Just Works 固件不会进入此步骤。"
            }
            BlePhase::HostConnected => {
                "主机已连接，正在协商加密并绑定（Just Works 固件无需配对码，会自动完成）。"
            }
            BlePhase::Paired => "配对完成，已绑定。系统安全密钥列表中可使用该 BLE 认证器。",
            BlePhase::Failed => {
                "配对失败：重新按 BOOT 打开发现窗口再试一次（Just Works 固件无需配对码）。"
            }
            BlePhase::TimedOut => "配对码输入超时：重新按 BOOT 键打开发现窗口。",
        }
    }
}

impl HardwarePage {
    // ---- authenticator management -----------------------------------------

    fn selected_fido(&self) -> Option<&FidoDevice> {
        let key = self.fido_selected.as_deref()?;
        self.fido_devices.iter().find(|d| d.key() == key)
    }

    /// Re-enumerate FIDO HID devices, keeping the selection when possible.
    pub(super) fn rescan_fido(&mut self) {
        if self.manage_job.is_some() || self.busy_board.is_some() {
            return;
        }
        let devices = librepass_hardware::manage::list_fido_devices();
        let still = self
            .fido_selected
            .as_ref()
            .is_some_and(|key| devices.iter().any(|d| &d.key() == key));
        if !still {
            self.fido_selected = devices.first().map(|d| d.key());
            self.manage_status = None;
            self.manage_error = None;
            self.focus_input = None;
        }
        self.fido_devices = devices;
    }

    pub(super) fn scan_fido(&mut self, cx: &mut Context<AppView>) {
        if self.manage_job.is_some() {
            self.notify("认证器操作进行中，请稍候…", cx);
            return;
        }
        self.rescan_fido();
        let msg = if self.fido_devices.is_empty() {
            "未发现 FIDO HID 设备（ESP32 系列仅支持 BLE，请使用 BLE 配对）".to_string()
        } else {
            format!("发现 {} 个 FIDO HID 设备", self.fido_devices.len())
        };
        self.notify(msg, cx);
    }

    fn select_fido(&mut self, key: String, cx: &mut Context<AppView>) {
        if self.manage_job.is_some() {
            self.notify("认证器操作进行中，请稍候…", cx);
            return;
        }
        if self.fido_selected.as_deref() == Some(key.as_str()) {
            return;
        }
        self.fido_selected = Some(key);
        self.manage_status = None;
        self.manage_error = None;
        self.focus_input = None;
        cx.notify();
    }

    pub(super) fn read_authenticator(&mut self, cx: &mut Context<AppView>) {
        if self.manage_job.is_some() {
            self.notify("认证器操作进行中，请稍候…", cx);
            return;
        }
        let Some(path) = self.selected_fido().map(|d| d.path.clone()) else {
            self.notify("请先选择 FIDO HID 设备", cx);
            return;
        };
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(ManageOutcome::Status(manage::read_status(&path)));
        });
        self.manage_error = None;
        self.manage_job = Some(ManageJob {
            rx,
            label: "读取状态".to_string(),
            clear_pins: false,
        });
        cx.notify();
    }

    fn start_manage(&mut self, action: ManageAction, clear_pins: bool, cx: &mut Context<AppView>) {
        if self.manage_job.is_some() {
            self.notify("认证器操作进行中，请稍候…", cx);
            return;
        }
        let Some(path) = self.selected_fido().map(|d| d.path.clone()) else {
            self.manage_error = Some("请先选择 FIDO HID 设备".to_string());
            cx.notify();
            return;
        };
        let label = action.label();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let result = manage::run_action(&path, &action);
            let _ = tx.send(ManageOutcome::Action { label, result });
        });
        self.manage_error = None;
        self.manage_job = Some(ManageJob {
            rx,
            label: label.to_string(),
            clear_pins,
        });
        cx.notify();
    }

    fn fail_input(&mut self, msg: impl Into<String>, cx: &mut Context<AppView>) {
        self.manage_error = Some(msg.into());
        cx.notify();
    }

    fn apply_set_pin(&mut self, cx: &mut Context<AppView>) {
        if let Err(err) = validate_pin(&self.pin_new) {
            self.fail_input(err, cx);
            return;
        }
        let pin = self.pin_new.clone();
        self.start_manage(ManageAction::SetPin { pin }, true, cx);
    }

    fn apply_change_pin(&mut self, cx: &mut Context<AppView>) {
        if self.pin_current.is_empty() {
            self.fail_input("请输入当前 PIN", cx);
            return;
        }
        if let Err(err) = validate_pin(&self.pin_new) {
            self.fail_input(err, cx);
            return;
        }
        if self.pin_current == self.pin_new {
            self.fail_input("新 PIN 不能与当前 PIN 相同", cx);
            return;
        }
        let current = self.pin_current.clone();
        let new = self.pin_new.clone();
        self.start_manage(ManageAction::ChangePin { current, new }, true, cx);
    }

    fn apply_toggle_always_uv(&mut self, cx: &mut Context<AppView>) {
        if self.pin_current.is_empty() {
            self.fail_input("切换 alwaysUv 需要先输入当前 PIN", cx);
            return;
        }
        let pin = self.pin_current.clone();
        self.start_manage(ManageAction::ToggleAlwaysUv { pin }, true, cx);
    }

    fn apply_set_min_pin(&mut self, cx: &mut Context<AppView>) {
        let min_len = match self.min_pin.trim().parse::<u8>() {
            Ok(v) if (4..=63).contains(&v) => v,
            _ => {
                self.fail_input("最小 PIN 长度需为 4–63 的数字", cx);
                return;
            }
        };
        if self.pin_current.is_empty() {
            self.fail_input("修改最小 PIN 长度需要先输入当前 PIN", cx);
            return;
        }
        let pin = self.pin_current.clone();
        let force_change = self.force_change;
        self.start_manage(
            ManageAction::SetMinPinLength {
                pin,
                min_len,
                force_change,
            },
            true,
            cx,
        );
    }

    fn toggle_force_change(&mut self, cx: &mut Context<AppView>) {
        self.force_change = !self.force_change;
        cx.notify();
    }

    fn set_manage_status(&mut self, status: DeviceStatus) {
        self.manage_status = Some(status);
    }

    /// Poll the background authenticator job; returns `true` when dirty.
    pub(super) fn tick_manage(&mut self) -> bool {
        let mut outcome = None;
        if let Some(job) = &self.manage_job {
            match job.rx.try_recv() {
                Ok(value) => outcome = Some(value),
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    outcome = Some(ManageOutcome::Status(Err(
                        "认证器操作线程异常退出".to_string()
                    )));
                }
            }
        }
        let Some(outcome) = outcome else {
            return false;
        };
        let Some(job) = self.manage_job.take() else {
            return false;
        };
        match outcome {
            ManageOutcome::Status(result) => match result {
                Ok(status) => {
                    self.set_manage_status(status);
                    self.manage_error = None;
                    self.notice = Some(("已读取认证器状态".to_string(), Instant::now()));
                }
                Err(err) => {
                    self.manage_error = Some(err.clone());
                    self.notice = Some((format!("读取认证器失败：{err}"), Instant::now()));
                }
            },
            ManageOutcome::Action { label, result } => match result {
                Ok(status) => {
                    self.set_manage_status(status);
                    self.manage_error = None;
                    if job.clear_pins {
                        self.pin_current.clear();
                        self.pin_new.clear();
                        if matches!(
                            self.focus_input,
                            Some(InputField::PinCurrent | InputField::PinNew)
                        ) {
                            self.focus_input = None;
                        }
                    }
                    self.notice = Some((format!("{label}成功"), Instant::now()));
                }
                Err(err) => {
                    self.manage_error = Some(err.clone());
                    self.notice = Some((format!("{label}失败：{err}"), Instant::now()));
                }
            },
        }
        true
    }

    // ---- BLE pairing assistant --------------------------------------------

    /// Consume one BLE event parsed from the serial console.
    pub(super) fn on_ble_event(&mut self, ev: BleEvent) {
        let now = Instant::now();
        self.ble_last = Some((ev, now));
        match ev {
            BleEvent::DiscoveryOpen => {
                self.ble_phase = BlePhase::Discovery;
                self.ble_deadline = Some(now + Duration::from_secs(ble::DISCOVERY_WINDOW_SECS));
                self.ble_remaining = ble::DISCOVERY_WINDOW_SECS;
                self.ble_hint = None;
                self.ble_auto_scan = true;
            }
            BleEvent::Advertising => {
                if self.ble_link.is_none() && self.ble_connecting.is_none() {
                    self.ble_auto_scan = true;
                }
                // Keep the discovery countdown visible while the 60 s window
                // is still open; advertising normally starts right after BOOT.
                if self.ble_deadline.is_none()
                    && !matches!(
                        self.ble_phase,
                        BlePhase::Paired
                            | BlePhase::WaitingPasskey
                            | BlePhase::HostConnected
                            | BlePhase::Discovery
                    )
                {
                    self.ble_phase = BlePhase::Advertising;
                }
            }
            BleEvent::AdvertisingStopped => {
                if !matches!(self.ble_phase, BlePhase::Paired) {
                    self.ble_phase = BlePhase::Idle;
                }
                self.ble_deadline = None;
            }
            BleEvent::PasskeyPrompt => {
                self.ble_phase = BlePhase::WaitingPasskey;
                self.ble_deadline = None;
                self.ble_code.clear();
                self.focus_input = Some(InputField::BlePasskey);
                self.ble_hint = Some(
                    "固件要求 Passkey Entry：在系统蓝牙配对窗口中核对 6 位码，输入后按 Enter 或点击“发送配对码”；若系统未显示配对码说明已走 Just Works，直接等待链路验证即可"
                        .to_string(),
                );
            }
            BleEvent::PasskeyTimeout => {
                self.ble_phase = BlePhase::TimedOut;
                self.ble_deadline = None;
                if self.focus_input == Some(InputField::BlePasskey) {
                    self.focus_input = None;
                }
                self.ble_hint = Some("固件等待配对码超时，请重新按 BOOT 键".to_string());
            }
            BleEvent::PasskeyCancelled => {
                self.ble_phase = BlePhase::Failed;
                self.ble_deadline = None;
                if self.focus_input == Some(InputField::BlePasskey) {
                    self.focus_input = None;
                }
                self.ble_hint = Some("开发板已取消配对码输入".to_string());
            }
            BleEvent::HostConnectedPairing => {
                self.ble_phase = BlePhase::HostConnected;
                self.ble_deadline = None;
                if self.ble_hint.is_none() {
                    self.ble_hint = Some(
                        "主机已连接，正在配对/加密：Just Works 固件无需配对码，稍候会自动完成并通过 PING 验证"
                            .to_string(),
                    );
                }
            }
            BleEvent::HostConnectedBonded => {
                self.ble_phase = BlePhase::Paired;
                self.ble_deadline = None;
                self.ble_code.clear();
                self.ble_hint = None;
            }
            BleEvent::Disconnected => {
                if matches!(self.ble_phase, BlePhase::Paired | BlePhase::HostConnected) {
                    self.ble_phase = BlePhase::Idle;
                }
            }
            BleEvent::PairingComplete => {
                self.ble_phase = BlePhase::Paired;
                self.ble_deadline = None;
                self.ble_code.clear();
                self.ble_hint = None;
                if self.focus_input == Some(InputField::BlePasskey) {
                    self.focus_input = None;
                }
            }
            BleEvent::PairingFailed => {
                self.ble_phase = BlePhase::Failed;
                self.ble_deadline = None;
                self.ble_code.clear();
                self.ble_hint =
                    Some("配对失败：重新按 BOOT 打开发现窗口再试；若系统显示了 6 位配对码，请先输入并发送".to_string());
                if self.focus_input == Some(InputField::BlePasskey) {
                    self.focus_input = None;
                }
            }
            BleEvent::BondsCleared => {
                self.ble_phase = BlePhase::Idle;
                self.ble_deadline = None;
                self.ble_code.clear();
                self.ble_hint = Some("认证器已重置，BLE 绑定已清除；重新按 BOOT 配对".to_string());
            }
        }
    }

    /// Poll BLE discovery countdown; returns `true` when dirty.
    pub(super) fn tick_ble(&mut self, active: bool) -> bool {
        let Some(deadline) = self.ble_deadline else {
            return false;
        };
        if !active {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            self.ble_deadline = None;
            self.ble_remaining = 0;
            if self.ble_phase == BlePhase::Discovery {
                self.ble_phase = BlePhase::Idle;
                self.ble_hint =
                    Some("发现窗口已过 60 秒；重新按一次 BOOT 键可再次打开".to_string());
            }
            return true;
        }
        let remaining = (deadline - now).as_secs() + 1;
        if remaining != self.ble_remaining {
            self.ble_remaining = remaining;
            return true;
        }
        false
    }

    pub(super) fn submit_ble_passkey(&mut self, cx: &mut Context<AppView>) {
        if let Err(err) = ble::validate_passkey(&self.ble_code) {
            self.ble_hint = Some(err);
            cx.notify();
            return;
        }
        let line = match ble::passkey_console_line(&self.ble_code) {
            Ok(line) => line,
            Err(err) => {
                self.ble_hint = Some(err);
                cx.notify();
                return;
            }
        };
        if self.serial_paused {
            self.ble_hint = Some("串口监视已暂停，请先在“串口监视”中点击“继续”".to_string());
            cx.notify();
            return;
        }
        let Some(session) = &self.serial_session else {
            self.ble_hint = Some("请先在“串口监视”中打开开发板串口（115200 baud）".to_string());
            cx.notify();
            return;
        };
        match session.write(line.as_bytes()) {
            Ok(()) => {
                let stamp = self
                    .serial_started
                    .map(|s| format_offset(s.elapsed()))
                    .unwrap_or_else(|| "00:00".to_string());
                self.push_serial(format!("[{stamp}] > 已通过串口发送 6 位配对码"));
                self.ble_code.clear();
                self.ble_hint = Some("配对码已发送，等待固件与系统蓝牙完成配对…".to_string());
                if self.focus_input == Some(InputField::BlePasskey) {
                    self.focus_input = None;
                }
                self.notify("已通过串口发送 6 位配对码", cx);
            }
            Err(err) => {
                self.ble_hint = Some(err);
                cx.notify();
            }
        }
    }

    // ---- keyboard routing --------------------------------------------------

    fn input_mut(&mut self, field: InputField) -> &mut String {
        match field {
            InputField::BlePasskey => &mut self.ble_code,
            InputField::PinCurrent => &mut self.pin_current,
            InputField::PinNew => &mut self.pin_new,
            InputField::MinPinLen => &mut self.min_pin,
        }
    }

    /// Route key strokes into the focused hardware-page input. Called from
    /// `AppView::on_key_down` before the global search handling.
    pub(crate) fn handle_key(&mut self, ev: &KeyDownEvent, cx: &mut Context<AppView>) {
        let Some(field) = self.focus_input else {
            return;
        };
        let ks = &ev.keystroke;
        match ks.key.as_str() {
            "escape" => {
                self.focus_input = None;
                cx.notify();
            }
            "enter" => match field {
                InputField::BlePasskey => self.submit_ble_passkey(cx),
                InputField::PinNew => {
                    if self
                        .manage_status
                        .as_ref()
                        .is_some_and(|s| s.info.pin_set())
                    {
                        self.apply_change_pin(cx);
                    } else {
                        self.apply_set_pin(cx);
                    }
                }
                InputField::MinPinLen => self.apply_set_min_pin(cx),
                InputField::PinCurrent => cx.notify(),
            },
            "backspace" => {
                self.input_mut(field).pop();
                cx.notify();
            }
            _ => {
                if !ks.modifiers.control
                    && !ks.modifiers.platform
                    && !ks.modifiers.alt
                    && let Some(s) = ks.key_char.as_deref()
                    && let Some(c) = s.chars().next()
                    && c.is_ascii_graphic()
                {
                    let value = self.input_mut(field);
                    match field {
                        InputField::BlePasskey => {
                            if c.is_ascii_digit() && value.len() < ble::PASSKEY_LEN {
                                value.push(c);
                            }
                        }
                        InputField::MinPinLen => {
                            if c.is_ascii_digit() && value.len() < 2 {
                                value.push(c);
                            }
                        }
                        InputField::PinCurrent | InputField::PinNew => {
                            if value.len() < 63 {
                                value.push(c);
                            }
                        }
                    }
                    cx.notify();
                }
            }
        }
    }

    // ---- rendering: authenticator management -------------------------------

    #[allow(clippy::too_many_arguments)]
    fn input_box(
        &self,
        id: (&'static str, u64),
        field: InputField,
        value: &str,
        placeholder: &str,
        width: f32,
        enabled: bool,
        cx: &mut Context<AppView>,
    ) -> impl IntoElement + use<> {
        let focused = enabled && self.focus_input == Some(field);
        let masked = matches!(field, InputField::PinCurrent | InputField::PinNew);
        let display = if value.is_empty() {
            placeholder.to_string()
        } else if masked {
            "•".repeat(value.chars().count())
        } else {
            value.to_string()
        };
        let mut el = div()
            .id(id)
            .flex()
            .flex_none()
            .flex_row()
            .items_center()
            .w(px(width))
            .h(px(30.))
            .px(px(9.))
            .rounded(px(7.))
            .border_1()
            .border_color(rgb(if focused {
                ACCENT
            } else if enabled {
                0x2f3d52
            } else {
                0x222b38
            }))
            .bg(rgb(if enabled { 0x0c121b } else { 0x10151d }))
            .font_family(mono_font())
            .text_xs()
            .text_color(rgb(if value.is_empty() || !enabled {
                DIM
            } else {
                TEXT
            }));
        if enabled {
            el = el.cursor_pointer().on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                    this.hardware.focus_input = Some(field);
                    window.focus(&this.focus, cx);
                    cx.notify();
                }),
            );
        }
        el = el.child(display);
        if focused {
            el = el.child(div().flex_none().text_color(rgb(ACCENT)).child("▏"));
        }
        el.gap(px(2.))
    }

    fn option_toggle(
        &self,
        id: (&'static str, u64),
        label: &str,
        active: bool,
        enabled: bool,
        cx: &mut Context<AppView>,
        on: fn(&mut HardwarePage, &mut Context<AppView>),
    ) -> impl IntoElement + use<> {
        let mut el = div()
            .id(id)
            .flex()
            .flex_none()
            .flex_row()
            .items_center()
            .gap(px(6.))
            .h(px(30.))
            .px(px(10.))
            .rounded(px(7.))
            .border_1()
            .border_color(rgb(if active { ACCENT_LINE } else { 0x2f3d52 }))
            .bg(rgb(if active { ACCENT_SOFT } else { 0x1a2433 }))
            .text_xs()
            .text_color(rgb(if !enabled {
                DIM
            } else if active {
                ACCENT
            } else {
                TEXT
            }));
        if enabled {
            el = el.cursor_pointer().on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                    on(&mut this.hardware, cx)
                }),
            );
        }
        el.child(div().w(px(7.)).h(px(7.)).rounded(px(4.)).bg(rgb(if active {
            ACCENT
        } else {
            0x3a4759
        })))
        .child(label.to_string())
    }

    pub(super) fn render_manage_card(&self, cx: &mut Context<AppView>) -> Div {
        let busy = self.manage_job.is_some();
        let selected_key = self.fido_selected.clone();
        let selected = self.selected_fido().is_some();
        let status = self.manage_status.as_ref();
        let pin_set = status.is_some_and(|s| s.info.pin_set());
        let always_uv = status.is_some_and(|s| s.info.always_uv());
        let can_act = selected && !busy;
        let can_pin = can_act && pin_set;

        let scan = self.button_el(
            ("hw-fido-scan", 0),
            "扫描设备".to_string(),
            !busy,
            false,
            cx,
            |this, cx| this.hardware.scan_fido(cx),
        );
        let read = self.button_el(
            ("hw-fido-read", 0),
            "读取状态".to_string(),
            can_act,
            false,
            cx,
            |this, cx| this.hardware.read_authenticator(cx),
        );
        let right = div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(6.))
            .when_some(self.manage_job.as_ref(), |d, job| {
                d.child(self.pill(format!("{}…", job.label), Tone::Accent))
            })
            .when(!busy, |d| {
                let (label, tone) = if let Some(status) = status {
                    if status.info.pin_set() {
                        ("PIN 已设置".to_string(), Tone::Ok)
                    } else {
                        ("PIN 未设置".to_string(), Tone::Warn)
                    }
                } else if selected {
                    ("未读取".to_string(), Tone::Warn)
                } else {
                    ("未连接".to_string(), Tone::Warn)
                };
                d.child(self.pill(label, tone))
            })
            .child(scan)
            .child(read);

        let mut body = div().flex().flex_col().gap(px(10.));

        // Device list.
        let mut device_list = div()
            .id("hw-fido-list")
            .max_h(px(104.))
            .overflow_y_scrollbar()
            .flex()
            .flex_col()
            .gap(px(3.));
        if self.fido_devices.is_empty() {
            device_list = device_list.child(
                div()
                    .p(px(9.))
                    .rounded(px(7.))
                    .bg(rgb(SURFACE))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child("未发现 FIDO HID 设备。请确认 LibreKey 已烧录并插入 USB（VID:PID 1209:0002 / 1209:0003）。ESP32 系列仅支持 BLE，请使用下方“BLE 配对”。"),
            );
        } else {
            for (idx, dev) in self.fido_devices.iter().enumerate() {
                let key = dev.key();
                let is_sel = selected_key.as_deref() == Some(key.as_str());
                let label = dev.label();
                let pid_label = format!("{:04x}:{:04x}", dev.vid, dev.pid);
                let key_for_click = key.clone();
                let row = div()
                    .id(("hw-fido-dev", idx as u64))
                    .flex()
                    .flex_none()
                    .flex_row()
                    .items_center()
                    .gap(px(9.))
                    .px(px(10.))
                    .py(px(6.))
                    .rounded(px(7.))
                    .bg(rgb(if is_sel { CARD_SELECTED } else { SURFACE }))
                    .border_1()
                    .border_color(rgb(if is_sel { ACCENT_LINE } else { BORDER }))
                    .cursor_pointer()
                    .when(!is_sel, |d| d.hover(|s| s.bg(rgb(HOVER))))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                            this.hardware.select_fido(key_for_click.clone(), cx)
                        }),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(8.))
                            .h(px(8.))
                            .rounded(px(4.))
                            .bg(rgb(if is_sel { ACCENT } else { 0x3a4759 })),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .text_xs()
                            .text_color(rgb(if is_sel { TEXT } else { 0xd2dbe8 }))
                            .child(label),
                    )
                    .child(self.pill(pid_label, Tone::Accent));
                device_list = device_list.child(row);
            }
        }
        body = body.child(device_list);

        // Device status block.
        if let Some(status) = status {
            body = body.child(self.render_manage_status(status));
        } else if selected {
            body = body.child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child("点击“读取状态”查看固件版本、PIN 状态、alwaysUv 与最小 PIN 长度；直接设置 PIN 也可在未读取状态时执行。"),
            );
        }

        if let Some(err) = &self.manage_error {
            body = body.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(6.))
                    .px(px(10.))
                    .py(px(7.))
                    .rounded(px(7.))
                    .bg(rgb(0x2a1618))
                    .border_1()
                    .border_color(rgb(0x5a2b2f))
                    .text_xs()
                    .text_color(rgb(ERR))
                    .child(format!("✗ {err}")),
            );
        }

        // PIN section.
        let pin_hint = if status.is_none() {
            "设置 PIN（4–63 位 ASCII）"
        } else if pin_set {
            "新 PIN（4–63 位）"
        } else {
            "设置 PIN（4–63 位 ASCII）"
        };
        let current_pin = self.input_box(
            ("hw-pin-current", 0),
            InputField::PinCurrent,
            &self.pin_current,
            if pin_set {
                "当前 PIN"
            } else {
                "尚未设置 PIN"
            },
            170.,
            can_pin,
            cx,
        );
        let new_pin = self.input_box(
            ("hw-pin-new", 0),
            InputField::PinNew,
            &self.pin_new,
            pin_hint,
            190.,
            can_act,
            cx,
        );
        let set_btn = self.button_el(
            ("hw-pin-set", 0),
            "设置 PIN".to_string(),
            can_act && !pin_set,
            can_act && !pin_set,
            cx,
            |this, cx| this.hardware.apply_set_pin(cx),
        );
        let change_btn = self.button_el(
            ("hw-pin-change", 0),
            "修改 PIN".to_string(),
            can_pin,
            false,
            cx,
            |this, cx| this.hardware.apply_change_pin(cx),
        );
        let pin_section = div()
            .flex()
            .flex_col()
            .gap(px(7.))
            .p(px(10.))
            .rounded(px(8.))
            .bg(rgb(SURFACE))
            .border_1()
            .border_color(rgb(BORDER))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT))
                            .child("PIN 管理"),
                    )
                    .child(div().text_xs().text_color(rgb(DIM)).child(format!(
                                "PIN 重试：{}",
                                status
                                    .and_then(|s| s.pin_retries)
                                    .map(|n| if n == 0 {
                                        "已锁定".to_string()
                                    } else {
                                        format!("剩余 {n} 次")
                                    })
                                    .unwrap_or_else(|| "—".to_string())
                            ))),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .gap(px(7.))
                    .child(
                        div()
                            .flex_none()
                            .w(px(56.))
                            .text_xs()
                            .text_color(rgb(DIM))
                            .child("当前 PIN"),
                    )
                    .child(current_pin)
                    .child(change_btn),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .gap(px(7.))
                    .child(
                        div()
                            .flex_none()
                            .w(px(56.))
                            .text_xs()
                            .text_color(rgb(DIM))
                            .child("新 PIN"),
                    )
                    .child(new_pin)
                    .child(set_btn),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child("PIN 仅用于本次请求，成功后立即清空；按 Enter 快速提交当前输入框。"),
            );
        body = body.child(pin_section);

        // Device configuration section.
        let toggle_label = if always_uv {
            "关闭 alwaysUv"
        } else {
            "开启 alwaysUv"
        };
        let toggle_btn = self.button_el(
            ("hw-always-uv", 0),
            toggle_label.to_string(),
            can_pin,
            false,
            cx,
            |this, cx| this.hardware.apply_toggle_always_uv(cx),
        );
        let min_len_input = self.input_box(
            ("hw-min-pin", 0),
            InputField::MinPinLen,
            &self.min_pin,
            "4–63",
            52.,
            can_pin,
            cx,
        );
        let force_toggle = self.option_toggle(
            ("hw-force-change", 0),
            "强制下次修改 PIN",
            self.force_change,
            can_act,
            cx,
            |this, cx| this.toggle_force_change(cx),
        );
        let min_len_btn = self.button_el(
            ("hw-min-pin-apply", 0),
            "应用最小长度".to_string(),
            can_pin,
            false,
            cx,
            |this, cx| this.hardware.apply_set_min_pin(cx),
        );
        let config_section = div()
            .flex()
            .flex_col()
            .gap(px(7.))
            .p(px(10.))
            .rounded(px(8.))
            .bg(rgb(SURFACE))
            .border_1()
            .border_color(rgb(BORDER))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(7.))
                    .child(
                        div()
                            .flex_none()
                            .w(px(76.))
                            .text_xs()
                            .text_color(rgb(DIM))
                            .child("alwaysUv"),
                    )
                    .child(self.pill(
                        if always_uv { "已开启" } else { "未开启" },
                        if status.is_some() {
                            if always_uv { Tone::Ok } else { Tone::Warn }
                        } else {
                            Tone::Warn
                        },
                    ))
                    .child(toggle_btn),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .gap(px(7.))
                    .child(
                        div()
                            .flex_none()
                            .w(px(76.))
                            .text_xs()
                            .text_color(rgb(DIM))
                            .child("最小 PIN 长度"),
                    )
                    .child(min_len_input)
                    .child(force_toggle)
                    .child(min_len_btn),
            )
            .child(div().text_xs().text_color(rgb(DIM)).child(
                "alwaysUv 与最小长度修改使用上方“当前 PIN”授权（PIN/UV Auth Protocol 1）。",
            ));
        body = body.child(config_section);

        body = body.child(div().text_xs().text_color(rgb(DIM)).child(
            "通过内置 CTAPHID（USB HID）直连认证器：GetInfo、clientPIN 与 authenticatorConfig；操作在后台线程执行，不阻塞界面。",
        ));

        self.panel("认证器管理", Some(right), body)
    }

    pub(super) fn render_manage_status(&self, status: &DeviceStatus) -> Div {
        let info = &status.info;
        let firmware = info
            .firmware_version
            .map(|v| format!("v{}.{}.{}", (v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff))
            .unwrap_or_else(|| "—".to_string());
        let transports = if info.transports.is_empty() {
            "—".to_string()
        } else {
            info.transports
                .iter()
                .map(|t| match t.as_str() {
                    "usb" => "USB",
                    "ble" => "BLE",
                    "nfc" => "NFC",
                    other => other,
                })
                .collect::<Vec<_>>()
                .join(" / ")
        };
        let mut opts = vec![if info.pin_set() {
            "PIN 已设置".to_string()
        } else {
            "PIN 未设置".to_string()
        }];
        opts.push(if info.always_uv() {
            "alwaysUv 开".to_string()
        } else {
            "alwaysUv 关".to_string()
        });
        if info.option("rk").unwrap_or(false) {
            opts.push("可发现凭据 rk".to_string());
        }
        if info.option("largeBlobs").unwrap_or(false) {
            opts.push("largeBlobs".to_string());
        }
        let mut options_line = opts.join(" · ");
        if info.force_pin_change == Some(true) {
            options_line.push_str(" · 需强制修改 PIN");
        }
        let versions = if info.extensions.is_empty() {
            info.versions_label()
        } else {
            format!("{} · {}", info.versions_label(), info.extensions.join(" "))
        };
        let min_len = info
            .min_pin_length
            .map(|v| v.to_string())
            .unwrap_or_else(|| "—".to_string());
        let remaining = info
            .remaining_credentials
            .map(|v| v.to_string())
            .unwrap_or_else(|| "—".to_string());
        div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .p(px(10.))
            .rounded(px(8.))
            .bg(rgb(SURFACE))
            .border_1()
            .border_color(rgb(BORDER))
            .child(self.info_row("固件版本", firmware, true))
            .child(self.info_row("协议", versions, true))
            .child(self.info_row("传输", transports, false))
            .child(self.info_row("选项", options_line, false))
            .child(self.info_row("最小 PIN", min_len, true))
            .child(self.info_row("常驻凭据", remaining, true))
    }

    // ---- rendering: BLE pairing --------------------------------------------

    pub(super) fn render_ble_card(&self, cx: &mut Context<AppView>) -> Div {
        let board_name = self.selected.and_then(ble::ble_device_name);
        let board_label = self
            .selected
            .and_then(|id| self.rows.iter().find(|r| r.spec.id == id))
            .map(|r| r.spec.name);
        let target = match (board_label, board_name) {
            (Some(board), Some(name)) => format!("当前目标 {board} · 广播名 {name}"),
            _ => {
                "当前未选择 ESP32 目标；ESP32 系列（C2/C3/C5/C6/C61/H2）仅通过 BLE 接入".to_string()
            }
        };
        let serial_ready = self.serial_session.is_some() && !self.serial_paused;

        let right = div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(6.))
            .when(self.ble_deadline.is_some(), |d| {
                d.child(
                    div()
                        .text_xs()
                        .font_family(mono_font())
                        .text_color(rgb(ACCENT))
                        .child(format!("发现窗口 {}s", self.ble_remaining)),
                )
            })
            .when(!serial_ready, |d| {
                d.child(self.pill("串口未就绪", Tone::Warn))
            })
            .when(self.ble_link.is_some(), |d| {
                d.child(self.pill("蓝牙已连接", Tone::Ok))
            })
            .when(self.ble_connecting.is_some(), |d| {
                d.child(self.pill("蓝牙连接中", Tone::Accent))
            })
            .child(self.pill(self.ble_phase.label(), self.ble_phase.tone()));

        let mut body = div().flex().flex_col().gap(px(9.));
        body = body.child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(px(8.))
                .child(div().text_xs().text_color(rgb(MUTED)).child(target))
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(DIM))
                        .child("GATT 服务 0xFFFD · LE Secure Connections（Just Works 无配对码 / 兼容 Passkey Entry）"),
                ),
        );

        body = body.child(self.render_ble_host_section(cx));

        let phase_color = match self.ble_phase.tone() {
            Tone::Ok => OK,
            Tone::Accent => ACCENT,
            Tone::Warn => WARN,
        };
        let mut phase_box = div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .p(px(10.))
            .rounded(px(8.))
            .bg(rgb(SURFACE))
            .border_1()
            .border_color(rgb(BORDER))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .child(self.dot(phase_color))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(phase_color))
                            .child(self.ble_phase.label().to_string()),
                    )
                    .when(
                        self.ble_phase == BlePhase::Discovery && self.ble_deadline.is_some(),
                        |d| {
                            d.child(
                                div()
                                    .text_xs()
                                    .font_family(mono_font())
                                    .text_color(rgb(ACCENT))
                                    .child(format!("剩余 {} 秒", self.ble_remaining)),
                            )
                        },
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(0xc5d0de))
                    .child(self.ble_phase.description()),
            );
        if self.ble_phase == BlePhase::Discovery
            && let Some(deadline) = self.ble_deadline
        {
            let frac = ((deadline - Instant::now()).as_secs_f32()
                / ble::DISCOVERY_WINDOW_SECS as f32)
                .clamp(0.0, 1.0);
            phase_box = phase_box.child(
                div()
                    .w(relative(1.0))
                    .h(px(4.))
                    .rounded(px(2.))
                    .bg(rgb(0x1a2433))
                    .child(
                        div()
                            .w(relative(frac.max(0.02)))
                            .h(px(4.))
                            .rounded(px(2.))
                            .bg(rgb(ACCENT)),
                    ),
            );
        }
        body = body.child(phase_box);

        // Passkey entry row: only needed when the firmware explicitly asks
        // for a Passkey Entry code (legacy KeyboardOnly builds). Just Works
        // firmware never emits a prompt and pairs without any code.
        if self.ble_phase == BlePhase::WaitingPasskey {
            let passkey_input = self.input_box(
                ("hw-ble-input", 0),
                InputField::BlePasskey,
                &self.ble_code,
                "6 位数字配对码",
                150.,
                serial_ready,
                cx,
            );
            let can_send = serial_ready && ble::validate_passkey(&self.ble_code).is_ok();
            let send = self.button_el(
                ("hw-ble-send", 0),
                "发送配对码".to_string(),
                can_send,
                can_send,
                cx,
                |this, cx| this.hardware.submit_ble_passkey(cx),
            );
            body = body.child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex_none()
                            .w(px(48.))
                            .text_xs()
                            .text_color(rgb(DIM))
                            .child("配对码"),
                    )
                    .child(passkey_input)
                    .child(send)
                    .child(div().text_xs().text_color(rgb(DIM)).child(if serial_ready {
                        "输入系统蓝牙显示的 6 位码，Enter 或点击发送，经串口写入开发板"
                    } else {
                        "请先在“串口监视”中打开串口（115200，固定）"
                    })),
            );
        }

        if let Some(hint) = &self.ble_hint {
            body = body.child(
                div()
                    .px(px(10.))
                    .py(px(7.))
                    .rounded(px(7.))
                    .bg(rgb(0x14202c))
                    .border_1()
                    .border_color(rgb(0x22384b))
                    .text_xs()
                    .text_color(rgb(0x9fd4ef))
                    .child(hint.clone()),
            );
        }

        let steps = [
            "1. 在“串口监视”中打开开发板串口（ESP32 为 USB Serial/JTAG，C2 为 UART0，波特率固定 115200）。",
            "2. 按一下板载 BOOT 键打开 60 秒发现窗口；本卡片会自动扫描（也可点“扫描设备”），选中 LibreKey-* 后点“连接”。",
            "3. 连接后系统自动完成加密/绑定（Just Works 固件无需配对码）；只有固件提示 Passkey Entry、系统显示 6 位配对码时才需要在上方输入并发送。链路通过 PING 验证后显示“已验证”，可点“读取认证器状态”。",
        ];
        let mut step_box = div().flex().flex_col().gap(px(3.));
        for line in steps {
            step_box = step_box.child(div().text_xs().text_color(rgb(MUTED)).child(line));
        }
        body = body.child(step_box);

        if let Some((ev, at)) = self.ble_last {
            let secs = at.elapsed().as_secs();
            body = body.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .child(div().text_xs().text_color(rgb(DIM)).child("最近事件"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(TEXT))
                            .child(ev.label().to_string()),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(DIM))
                            .child(format!("{secs} 秒前")),
                    ),
            );
        }

        body = body.child(div().text_xs().text_color(rgb(DIM)).child(
            "广播默认关闭，仅 BOOT 键打开 60 秒发现窗口；本卡片经系统蓝牙适配器扫描/连接。当前固件为 Just Works（NoInputNoOutput），无需配对码，允许系统配对请求即可自动加密绑定；仅旧版 Passkey Entry 固件需要用串口写入 6 位配对码。Linux/Windows 可能需要先在系统蓝牙设置中允许配对。",
        ));

        self.panel("BLE 配对", Some(right), body)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn page() -> (tempfile::TempDir, HardwarePage) {
        let tmp = tempfile::tempdir().unwrap();
        let page = HardwarePage::new(tmp.path().to_path_buf());
        (tmp, page)
    }

    #[test]
    fn ble_events_drive_pairing_phase() {
        let (_tmp, mut page) = page();
        assert_eq!(page.ble_phase, BlePhase::Idle);

        page.on_ble_event(BleEvent::DiscoveryOpen);
        assert_eq!(page.ble_phase, BlePhase::Discovery);
        assert!(page.ble_deadline.is_some());
        assert_eq!(page.ble_remaining, ble::DISCOVERY_WINDOW_SECS);

        // Advertising right after BOOT keeps the discovery countdown visible.
        page.on_ble_event(BleEvent::Advertising);
        assert_eq!(page.ble_phase, BlePhase::Discovery);
        assert!(page.ble_deadline.is_some());

        page.on_ble_event(BleEvent::PasskeyPrompt);
        assert_eq!(page.ble_phase, BlePhase::WaitingPasskey);
        assert_eq!(page.focus_input, Some(InputField::BlePasskey));
        assert!(page.ble_deadline.is_none());

        page.on_ble_event(BleEvent::HostConnectedPairing);
        assert_eq!(page.ble_phase, BlePhase::HostConnected);
        page.on_ble_event(BleEvent::PairingComplete);
        assert_eq!(page.ble_phase, BlePhase::Paired);

        // Stopping advertising after pairing must not reset the paired state.
        page.on_ble_event(BleEvent::AdvertisingStopped);
        assert_eq!(page.ble_phase, BlePhase::Paired);
    }

    #[test]
    fn ble_failures_and_timeouts_are_reported() {
        let (_tmp, mut page) = page();
        page.on_ble_event(BleEvent::PasskeyPrompt);
        page.on_ble_event(BleEvent::PasskeyTimeout);
        assert_eq!(page.ble_phase, BlePhase::TimedOut);
        assert_eq!(page.focus_input, None);

        page.on_ble_event(BleEvent::DiscoveryOpen);
        page.on_ble_event(BleEvent::PairingFailed);
        assert_eq!(page.ble_phase, BlePhase::Failed);
        assert!(page.ble_hint.is_some());

        page.on_ble_event(BleEvent::BondsCleared);
        assert_eq!(page.ble_phase, BlePhase::Idle);
    }

    #[test]
    fn ble_prompt_resets_stale_input_and_window_expires() {
        let (_tmp, mut page) = page();
        page.on_ble_event(BleEvent::DiscoveryOpen);
        // Simulate the clock running past the 60 s discovery window.
        page.ble_deadline = Some(Instant::now() - Duration::from_secs(1));
        assert!(page.tick_ble(true));
        assert_eq!(page.ble_phase, BlePhase::Idle);
        assert!(page.ble_deadline.is_none());

        page.ble_code = "123".to_string();
        page.on_ble_event(BleEvent::PasskeyPrompt);
        assert_eq!(page.ble_phase, BlePhase::WaitingPasskey);
        assert!(page.ble_code.is_empty());
        assert_eq!(page.focus_input, Some(InputField::BlePasskey));
    }
}
