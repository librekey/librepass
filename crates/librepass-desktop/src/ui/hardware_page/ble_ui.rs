//! Host-side BLE scan / connect section of the hardware page.
//!
//! Drives the system Bluetooth adapter through `librepass_hardware::ble_host`
//! (scan for `LibreKey-*` / FIDO `0xFFFD` devices, GATT connect + FIDO `PING`
//! verification) and exposes the connected link to the authenticator
//! management flow (`manage::read_status_ble`).

use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use librepass_hardware::ble_host::{self, BleHost, BleHostEvent};
use librepass_hardware::manage::{self, DeviceStatus};

use super::*;

pub(super) struct BleStatusJob {
    pub(super) rx: Receiver<Result<DeviceStatus, String>>,
}

impl HardwarePage {
    /// Start the scan window with the existing host (or a fresh one when the
    /// BOOT-key serial event arrives before any manual scan).
    fn begin_ble_scan(&mut self) {
        let host = self.ble_host.get_or_insert_with(BleHost::start);
        host.start_scan();
        self.ble_scanning = true;
        self.ble_scan_remaining = ble_host::DEFAULT_SCAN_SECS;
        self.ble_devices.clear();
        self.ble_scan_selected = None;
        self.ble_link_error = None;
    }

    pub(super) fn start_ble_scan(&mut self, cx: &mut Context<AppView>) {
        if self.ble_link.is_some() || self.ble_connecting.is_some() {
            self.notify("已连接或正在连接 BLE 设备，请先断开后再扫描", cx);
            return;
        }
        self.begin_ble_scan();
        cx.notify();
    }

    pub(super) fn stop_ble_scan(&mut self, cx: &mut Context<AppView>) {
        if let Some(host) = &self.ble_host {
            host.stop_scan();
        }
        self.ble_scanning = false;
        self.ble_scan_remaining = 0;
        cx.notify();
    }

    pub(super) fn select_ble_device(&mut self, id: String, cx: &mut Context<AppView>) {
        if self.ble_link.is_some() || self.ble_connecting.is_some() {
            return;
        }
        self.ble_scan_selected = Some(id);
        cx.notify();
    }

    pub(super) fn connect_ble(&mut self, cx: &mut Context<AppView>) {
        if self.ble_link.is_some() {
            self.notify("已有 BLE 连接，请先断开", cx);
            return;
        }
        if self.ble_connecting.is_some() {
            self.notify("正在连接中，请稍候…", cx);
            return;
        }
        let Some(id) = self.ble_scan_selected.clone() else {
            self.notify("请先在扫描结果中选择一个设备", cx);
            return;
        };
        let Some(host) = self.ble_host.as_ref() else {
            self.notify("请先扫描 BLE 设备", cx);
            return;
        };
        host.connect(&id);
        self.ble_connecting = Some(id);
        self.ble_link_error = None;
        self.ble_link_rtt = None;
        self.ble_status = None;
        self.ble_status_error = None;
        cx.notify();
    }

    pub(super) fn disconnect_ble(&mut self, cx: &mut Context<AppView>) {
        if let Some(host) = &self.ble_host {
            host.disconnect();
        }
        cx.notify();
    }

    pub(super) fn read_ble_status(&mut self, cx: &mut Context<AppView>) {
        if self.ble_status_job.is_some() {
            self.notify("正在读取 BLE 认证器状态…", cx);
            return;
        }
        if !self.ble_link.as_ref().is_some_and(|l| l.verified) {
            self.notify("BLE 链路尚未验证，请等待连接 / 链路加密完成", cx);
            return;
        }
        let Some(host) = self.ble_host.as_ref() else {
            return;
        };
        let control = host.control();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(manage::read_status_ble(&control));
        });
        self.ble_status_error = None;
        self.ble_status_job = Some(BleStatusJob { rx });
        cx.notify();
    }

    fn apply_ble_event(&mut self, event: BleHostEvent) {
        match event {
            BleHostEvent::Ready(info) => {
                self.ble_adapter = Some(info);
            }
            BleHostEvent::Scan {
                active,
                remaining_secs,
            } => {
                self.ble_scanning = active;
                self.ble_scan_remaining = remaining_secs;
            }
            BleHostEvent::Devices(list) => {
                let still = self
                    .ble_scan_selected
                    .as_ref()
                    .is_some_and(|sel| list.iter().any(|d| &d.id == sel));
                if !still {
                    self.ble_scan_selected = list.first().map(|d| d.id.clone());
                }
                self.ble_devices = list;
            }
            BleHostEvent::Connecting { id, .. } => {
                self.ble_connecting = Some(id);
                self.ble_link = None;
                self.ble_link_rtt = None;
                self.ble_link_error = None;
                self.ble_status = None;
                self.ble_status_error = None;
            }
            BleHostEvent::Connected(info) => {
                if self.ble_link.as_ref().is_some_and(|old| old.id != info.id) {
                    self.ble_status = None;
                    self.ble_status_error = None;
                }
                self.ble_link = Some(info);
                self.ble_connecting = None;
                self.ble_link_error = None;
            }
            BleHostEvent::Verified { id, rtt_ms } => {
                if let Some(link) = self.ble_link.as_mut()
                    && link.id == id
                {
                    link.verified = true;
                    self.ble_link_rtt = Some(rtt_ms);
                }
            }
            BleHostEvent::Failed { id: _, error } => {
                self.ble_link = None;
                self.ble_connecting = None;
                self.ble_link_rtt = None;
                self.ble_status = None;
                self.ble_status_error = None;
                self.ble_link_error = Some(error);
            }
            BleHostEvent::Disconnected { id: _, reason } => {
                self.ble_link = None;
                self.ble_connecting = None;
                self.ble_link_rtt = None;
                self.ble_status = None;
                self.ble_status_error = None;
                self.notice = Some((reason, Instant::now()));
            }
            BleHostEvent::Error(error) => {
                self.ble_link_error = Some(error.clone());
                self.ble_scanning = false;
                self.ble_scan_remaining = 0;
                self.notice = Some((error, Instant::now()));
            }
        }
    }

    /// Drain BLE worker events, auto-scan on BOOT, and poll the BLE status
    /// job. Returns `true` when the view needs to redraw.
    pub(super) fn tick_ble_host(&mut self) -> bool {
        let mut dirty = false;
        let mut events = Vec::new();
        if let Some(host) = &self.ble_host {
            while let Some(ev) = host.try_recv() {
                events.push(ev);
            }
        }
        for event in events {
            dirty = true;
            self.apply_ble_event(event);
        }
        if self.ble_auto_scan {
            self.ble_auto_scan = false;
            if self.ble_link.is_none() && self.ble_connecting.is_none() && !self.ble_scanning {
                self.begin_ble_scan();
                dirty = true;
            }
        }
        let mut outcome: Option<Result<DeviceStatus, String>> = None;
        if let Some(job) = &self.ble_status_job {
            match job.rx.try_recv() {
                Ok(result) => outcome = Some(result),
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    outcome = Some(Err("BLE 状态读取线程异常退出".to_string()));
                }
            }
        }
        if let Some(result) = outcome {
            self.ble_status_job = None;
            dirty = true;
            match result {
                Ok(status) => {
                    self.ble_status = Some(status);
                    self.ble_status_error = None;
                    self.notice = Some(("已通过 BLE 读取认证器状态".to_string(), Instant::now()));
                }
                Err(err) => {
                    self.ble_status_error = Some(err.clone());
                    self.notice = Some((format!("BLE 读取状态失败：{err}"), Instant::now()));
                }
            }
        }
        dirty
    }

    /// Scan results, connect/disconnect controls, link details and the BLE
    /// authenticator status read-out.
    pub(super) fn render_ble_host_section(&self, cx: &mut Context<AppView>) -> Div {
        let busy = self.ble_link.is_some() || self.ble_connecting.is_some();
        let job_running = self.ble_status_job.is_some();
        let selected = self
            .ble_scan_selected
            .as_ref()
            .filter(|id| self.ble_devices.iter().any(|d| &d.id == *id))
            .cloned();

        let mut header_right = div().flex().flex_row().items_center().gap(px(6.));
        if self.ble_scanning {
            header_right = header_right
                .child(self.pill(format!("扫描中 {}s", self.ble_scan_remaining), Tone::Accent));
        } else if self.ble_link.is_some() {
            header_right = header_right.child(self.pill("蓝牙已连接", Tone::Ok));
        } else if self.ble_connecting.is_some() {
            header_right = header_right.child(self.pill("蓝牙连接中", Tone::Accent));
        } else if !self.ble_devices.is_empty() {
            header_right = header_right.child(self.pill(
                format!("发现 {} 个设备", self.ble_devices.len()),
                Tone::Accent,
            ));
        }
        let scan_btn = self.button_el(
            ("hw-ble-scan", 0),
            if self.ble_scanning {
                "停止扫描".to_string()
            } else {
                "扫描设备".to_string()
            },
            !busy,
            self.ble_scanning,
            cx,
            |this, cx| {
                if this.hardware.ble_scanning {
                    this.hardware.stop_ble_scan(cx);
                } else {
                    this.hardware.start_ble_scan(cx);
                }
            },
        );
        header_right = header_right.child(scan_btn);

        let adapter_line = match &self.ble_adapter {
            Some(info) if !info.trim().is_empty() => format!("系统蓝牙适配器：{info}"),
            Some(_) => "系统蓝牙适配器已就绪（CoreBluetooth / BlueZ / WinRT）".to_string(),
            None => {
                "尚未访问系统蓝牙适配器：点击“扫描设备”时初始化（首次会请求蓝牙权限）".to_string()
            }
        };
        let mut body = div().flex().flex_col().gap(px(8.));
        body = body.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(
                    div()
                        .flex_row()
                        .items_center()
                        .gap(px(6.))
                        .child(self.dot(if self.ble_link.is_some() { OK } else { ACCENT }))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(TEXT))
                                .child("主机蓝牙（扫描 / 连接）"),
                        )
                        .child(self.pill(
                            if self.ble_link.is_some() {
                                "已连接".to_string()
                            } else if self.ble_connecting.is_some() {
                                "连接中".to_string()
                            } else {
                                "未连接".to_string()
                            },
                            if self.ble_link.is_some() {
                                Tone::Ok
                            } else if self.ble_connecting.is_some() {
                                Tone::Accent
                            } else {
                                Tone::Warn
                            },
                        )),
                )
                .child(header_right),
        );
        body = body.child(div().text_xs().text_color(rgb(DIM)).child(adapter_line));

        // Device list.
        let mut list = div()
            .id("hw-ble-host-list")
            .max_h(px(128.))
            .overflow_y_scrollbar()
            .flex()
            .flex_col()
            .gap(px(3.));
        if self.ble_devices.is_empty() {
            let empty_text = if self.ble_scanning {
                "正在扫描 LibreKey-* 广播…（请先按一下开发板 BOOT 键打开 60 秒发现窗口）"
            } else {
                "未发现 BLE 设备。按一下开发板 BOOT 键打开发现窗口，再点击“扫描设备”。"
            };
            list = list.child(
                div()
                    .p(px(9.))
                    .rounded(px(7.))
                    .bg(rgb(SURFACE))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child(empty_text),
            );
        } else {
            for (idx, dev) in self.ble_devices.iter().enumerate() {
                let is_sel = selected.as_deref() == Some(dev.id.as_str());
                let label = dev.label();
                let rssi = dev
                    .rssi
                    .map(|r| format!("{r} dBm"))
                    .unwrap_or_else(|| "—".to_string());
                let id_for_click = dev.id.clone();
                let row = div()
                    .id(("hw-ble-dev", idx as u64))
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
                    .when(!busy, |d| {
                        d.cursor_pointer()
                            .when(!is_sel, |d| d.hover(|s| s.bg(rgb(HOVER))))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                    this.hardware.select_ble_device(id_for_click.clone(), cx)
                                }),
                            )
                    })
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
                    .when(dev.has_fido_service, |d| {
                        d.child(self.pill("FIDO 0xFFFD", Tone::Accent))
                    })
                    .child(self.pill(rssi, Tone::Warn));
                list = list.child(row);
            }
        }
        body = body.child(list);

        // Connect / disconnect controls.
        let can_connect = selected.is_some() && !busy;
        let connect_btn = self.button_el(
            ("hw-ble-connect", 0),
            if self.ble_connecting.is_some() {
                "连接中…".to_string()
            } else {
                "连接".to_string()
            },
            can_connect,
            can_connect,
            cx,
            |this, cx| this.hardware.connect_ble(cx),
        );
        let connected = self.ble_link.is_some();
        let disconnect_btn = self.button_el(
            ("hw-ble-disconnect", 0),
            "断开".to_string(),
            connected || self.ble_connecting.is_some(),
            false,
            cx,
            |this, cx| this.hardware.disconnect_ble(cx),
        );
        let mut controls = div()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap(px(8.))
            .child(connect_btn)
            .child(disconnect_btn);
        if let Some(id) = &self.ble_connecting {
            let label = self
                .ble_devices
                .iter()
                .find(|d| &d.id == id)
                .map(|d| d.label())
                .unwrap_or_else(|| id.clone());
            controls = controls.child(self.pill(format!("正在连接 {label}"), Tone::Accent));
        } else if self.ble_link.is_none() && self.ble_devices.len() > 1 {
            controls = controls.child(
                div()
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child("在列表中选择设备后点击“连接”"),
            );
        }
        body = body.child(controls);

        // Connected link block.
        if let Some(link) = &self.ble_link {
            let stage_pill = if link.verified {
                match self.ble_link_rtt {
                    Some(rtt) => self.pill(format!("链路已验证 · RTT {} ms", rtt), Tone::Ok),
                    None => self.pill("链路已验证", Tone::Ok),
                }
            } else {
                self.pill("等待链路加密 / PING 验证…", Tone::Accent)
            };
            let status_dot = if link.verified { OK } else { ACCENT };
            let read_btn = self.button_el(
                ("hw-ble-read", 0),
                "读取认证器状态".to_string(),
                link.verified && !job_running,
                link.verified && !job_running,
                cx,
                |this, cx| this.hardware.read_ble_status(cx),
            );
            let mut link_box = div()
                .flex()
                .flex_col()
                .gap(px(6.))
                .p(px(10.))
                .rounded(px(8.))
                .bg(rgb(if link.verified { OK_SOFT } else { SURFACE }))
                .border_1()
                .border_color(rgb(if link.verified { OK_LINE } else { BORDER }))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap(px(8.))
                        .child(self.dot(status_dot))
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(TEXT))
                                .child(if link.name.is_empty() {
                                    "LibreKey BLE".to_string()
                                } else {
                                    link.name.clone()
                                }),
                        )
                        .child(stage_pill),
                )
                .child(self.info_row("地址", link.address.clone(), true))
                .child(self.info_row(
                    "GATT",
                    format!(
                        "0xFFFD · MTU {} · ControlPointLen {} · Rev 0x{:02x}",
                        link.mtu, link.control_point_length, link.service_revision
                    ),
                    true,
                ))
                .child(self.info_row(
                    "传输",
                    "CTAP2 over BLE（FIDO MSG 帧 / fidoControlPoint ↔ fidoStatus）".to_string(),
                    false,
                ));
            if !link.verified {
                link_box = link_box.child(div().text_xs().text_color(rgb(0xc5d0de)).child(
                    "固件默认 Just Works（无配对码）：允许系统配对请求后会自动完成加密并通过 PING 验证。若系统仍显示 6 位配对码，请在下方“配对码”中输入并发送（经串口写入开发板）。",
                ));
            } else {
                link_box = link_box.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.))
                        .child(read_btn)
                        .when(job_running, |d| {
                            d.child(self.pill("读取状态…", Tone::Accent))
                        }),
                );
                if let Some(status) = &self.ble_status {
                    link_box = link_box.child(self.render_manage_status(status));
                }
                if let Some(err) = &self.ble_status_error {
                    link_box = link_box.child(
                        div()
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
            }
            body = body.child(link_box);
        }

        if let Some(err) = &self.ble_link_error {
            body = body.child(
                div()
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

        div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .p(px(10.))
            .rounded(px(8.))
            .bg(rgb(SURFACE))
            .border_1()
            .border_color(rgb(BORDER))
            .child(body)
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

    fn device(id: &str, name: &str) -> BleDevice {
        BleDevice {
            id: id.to_string(),
            name: name.to_string(),
            address: "AA:BB:CC:DD:EE:FF".to_string(),
            rssi: Some(-40),
            has_fido_service: true,
        }
    }

    #[test]
    fn host_events_update_scan_selection_and_link_state() {
        let (_tmp, mut page) = page();
        page.apply_ble_event(BleHostEvent::Scan {
            active: true,
            remaining_secs: 8,
        });
        assert!(page.ble_scanning);
        assert_eq!(page.ble_scan_remaining, 8);

        page.apply_ble_event(BleHostEvent::Devices(vec![
            device("a", "LibreKey-C6"),
            device("b", "LibreKey-C3"),
        ]));
        assert_eq!(page.ble_devices.len(), 2);
        assert_eq!(page.ble_scan_selected.as_deref(), Some("a"));

        // Selection follows the surviving device.
        page.apply_ble_event(BleHostEvent::Devices(vec![device("b", "LibreKey-C3")]));
        assert_eq!(page.ble_scan_selected.as_deref(), Some("b"));

        page.apply_ble_event(BleHostEvent::Connecting {
            id: "b".to_string(),
            name: "LibreKey-C3".to_string(),
        });
        assert_eq!(page.ble_connecting.as_deref(), Some("b"));
        assert!(page.ble_link.is_none());

        let info = BleLinkInfo {
            id: "b".to_string(),
            name: "LibreKey-C3".to_string(),
            address: "AA:BB:CC:DD:EE:FF".to_string(),
            control_point_length: 512,
            service_revision: 0x20,
            mtu: 247,
            verified: false,
        };
        page.apply_ble_event(BleHostEvent::Connected(info));
        assert!(page.ble_connecting.is_none());
        assert!(!page.ble_link.as_ref().unwrap().verified);

        page.apply_ble_event(BleHostEvent::Verified {
            id: "b".to_string(),
            rtt_ms: 37,
        });
        assert!(page.ble_link.as_ref().unwrap().verified);
        assert_eq!(page.ble_link_rtt, Some(37));

        page.apply_ble_event(BleHostEvent::Failed {
            id: "b".to_string(),
            error: "connect failed".to_string(),
        });
        assert!(page.ble_link.is_none());
        assert_eq!(page.ble_link_error.as_deref(), Some("connect failed"));

        page.apply_ble_event(BleHostEvent::Devices(Vec::new()));
        assert!(page.ble_scan_selected.is_none());
    }

    #[test]
    fn disconnect_clears_link_and_status() {
        let (_tmp, mut page) = page();
        let info = BleLinkInfo {
            id: "b".to_string(),
            name: "LibreKey-C3".to_string(),
            address: String::new(),
            control_point_length: 512,
            service_revision: 0x20,
            mtu: 23,
            verified: true,
        };
        page.apply_ble_event(BleHostEvent::Connected(info));
        page.apply_ble_event(BleHostEvent::Disconnected {
            id: "b".to_string(),
            reason: "设备已断开连接".to_string(),
        });
        assert!(page.ble_link.is_none());
        assert!(page.ble_link_rtt.is_none());
        assert!(page.ble_status.is_none());
    }

    #[test]
    fn boot_serial_event_requests_auto_scan() {
        let (_tmp, mut page) = page();
        page.on_ble_event(librepass_hardware::BleEvent::DiscoveryOpen);
        assert!(page.ble_auto_scan);
    }
}
