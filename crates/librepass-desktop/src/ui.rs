//! GPUI product window for LibrePass Desktop.
//!
//! Layout: top bar (vault state + security-key connection) · left sidebar
//! (概览 / 通行密钥 / 活动记录 / 安全 / 设置) · page content. The default page
//! is the passkey vault with a searchable list and a detail panel. Browser
//! WebAuthn requests surface as centered approval / PIN modals driven by the
//! platform's `PresenceSignal`.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::prelude::*;
use gpui_kit::{
    ActivationPolicy, AnyElement, AnyWindowHandle, App, Bounds, ClipboardItem, Context, Div,
    Entity, FocusHandle, Focusable, FontWeight, KeyDownEvent, MouseButton, Render, SharedString,
    TitlebarOptions, Window, WindowBounds, WindowOptions, div, px, rgb, rgba, size,
};
use librekey_core::platform::PinPurpose;
use librepass_core::b64url_encode;
use librepass_core::platform::PresenceSignal;
use librepass_runtime::{CredentialRow, LogLevel, Runtime, RuntimeEvent, RuntimeStatus};

use crate::platform::ProductPlatform;
use crate::tray::{self, TrayCommand};

mod hardware_page;
mod vault_page;
use hardware_page::HardwarePage;
use vault_page::VaultPage;

// ---- palette (design tokens from docs/design/product-gui.md) -----------------

const BG: u32 = 0x0b0f14;
const SURFACE: u32 = 0x121821;
const CARD: u32 = 0x161d27;
const CARD_SELECTED: u32 = 0x182433;
const BORDER: u32 = 0x243041;
const TEXT: u32 = 0xe6edf5;
const MUTED: u32 = 0x8a98ab;
const DIM: u32 = 0x56637a;
const ACCENT: u32 = 0x63d2ff;
const OK: u32 = 0x74e0a4;
const WARN: u32 = 0xf2c46d;
const ERR: u32 = 0xff6b6b;

// ---- pure helpers (unit-tested) ---------------------------------------------

/// Filter credentials by a case-insensitive substring of the RP ID or user
/// name. Newest credentials are returned first.
pub fn filter_credentials<'a>(creds: &'a [CredentialRow], query: &str) -> Vec<&'a CredentialRow> {
    let q = query.trim().to_lowercase();
    creds
        .iter()
        .rev()
        .filter(|c| {
            q.is_empty()
                || c.rp_id.to_lowercase().contains(&q)
                || c.user_name.to_lowercase().contains(&q)
        })
        .collect()
}

/// Short display form of a credential ID (Base64URL, elided in the middle).
pub fn short_cred_id(id: &[u8]) -> String {
    let full = b64url_encode(id);
    if full.chars().count() <= 24 {
        return full;
    }
    let head: String = full.chars().take(14).collect();
    let tail: String = full
        .chars()
        .rev()
        .take(6)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}…{tail}")
}

/// First visible character of the RP ID, uppercased (avatar letter).
pub fn site_initial(rp_id: &str) -> String {
    rp_id
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_else(|| "?".to_string())
}

/// Stable 64-bit hash of a credential ID for element IDs.
pub fn cred_key(id: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in id {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Human label for an onboard PIN prompt purpose.
pub fn pin_purpose_label(purpose: PinPurpose) -> &'static str {
    match purpose {
        PinPurpose::SetFirst => "设置设备 PIN",
        PinPurpose::ConfirmNew | PinPurpose::ChangeNewConfirm => "再次输入 PIN",
        PinPurpose::Verify => "验证设备 PIN",
        PinPurpose::ChangeOld => "输入当前 PIN",
        PinPurpose::ChangeNew => "输入新 PIN",
    }
}

/// Translate the core's touch request description into a Chinese title plus
/// a readable detail line.
pub fn touch_request_text(request: &str) -> (&'static str, String) {
    if request.contains("create a passkey") {
        (
            "注册通行密钥",
            request.replacen("create a passkey", "创建通行密钥", 1),
        )
    } else if request.contains("sign in") {
        ("登录", request.replacen("sign in", "登录", 1))
    } else if request.contains("reset") {
        ("重置认证器", request.to_string())
    } else {
        ("确认请求", request.to_string())
    }
}

// ---- view state ---------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Overview,
    Passkeys,
    Vault,
    Activity,
    Security,
    Hardware,
    Settings,
}

impl Page {
    fn label(self) -> &'static str {
        match self {
            Page::Overview => "概览",
            Page::Passkeys => "通行密钥",
            Page::Vault => "保险箱",
            Page::Activity => "活动记录",
            Page::Security => "安全",
            Page::Hardware => "硬件设备",
            Page::Settings => "设置",
        }
    }
}

struct ActivityEntry {
    at: Instant,
    level: LogLevel,
    text: String,
}

pub struct AppView {
    runtime: Runtime<ProductPlatform>,
    signal: Arc<PresenceSignal>,
    focus: FocusHandle,
    main_window: Option<AnyWindowHandle>,
    /// Whether the product window is currently present (shared with the UI pump).
    window_alive: Arc<AtomicBool>,
    hidden_in_tray: bool,
    tray_ready: bool,
    tray_attempted: bool,
    hid_backend: Option<&'static str>,
    tcp_addr: Option<String>,
    page: Page,
    vault: VaultPage,
    hardware: HardwarePage,
    status: RuntimeStatus,
    selected: Option<Vec<u8>>,
    search: String,
    search_focus: bool,
    delete_target: Option<Vec<u8>>,
    pin_input: String,
    pin_sig: Option<(PinPurpose, u8, u8, u8)>,
    prompt_active: bool,
    activity: VecDeque<ActivityEntry>,
    toast: Option<(String, Instant)>,
}

impl Focusable for AppView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl AppView {
    pub fn new(
        runtime: Runtime<ProductPlatform>,
        signal: Arc<PresenceSignal>,
        items_vault_path: std::path::PathBuf,
        passphrase: Option<String>,
        librekey_root: std::path::PathBuf,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus = cx.focus_handle();
        let hid_backend = runtime.hid_backend();
        let tcp_addr = runtime.tcp_addr().map(str::to_owned);
        let vault = VaultPage::new(items_vault_path, passphrase.as_deref());
        let mut view = Self {
            runtime,
            signal,
            focus,
            main_window: None,
            window_alive: Arc::new(AtomicBool::new(false)),
            hidden_in_tray: false,
            tray_ready: false,
            tray_attempted: false,
            hid_backend,
            tcp_addr,
            page: Page::Passkeys,
            vault,
            hardware: HardwarePage::new(librekey_root),
            status: RuntimeStatus::default(),
            selected: None,
            search: String::new(),
            search_focus: false,
            delete_target: None,
            pin_input: String::new(),
            pin_sig: None,
            prompt_active: false,
            activity: VecDeque::new(),
            toast: None,
        };
        view.ingest();
        let window_alive = Arc::clone(&view.window_alive);
        spawn_ui_pump(cx, window_alive);
        view
    }

    fn ensure_tray_installed(&mut self, cx: &mut Context<Self>) {
        if self.tray_ready || self.tray_attempted {
            return;
        }
        self.tray_attempted = true;
        match tray::install("LibrePass") {
            Ok(()) => {
                self.tray_ready = true;
                self.refresh_tray_tooltip();
            }
            Err(e) => {
                self.push_activity(LogLevel::Err, format!("Tray icon unavailable: {e}"));
                cx.notify();
            }
        }
    }

    fn prompt_state_label(&self) -> &'static str {
        if self.signal.pin_waiting() {
            "等待输入 PIN"
        } else if self.signal.is_waiting() {
            "等待确认"
        } else {
            ""
        }
    }

    fn refresh_tray_tooltip(&self) {
        if self.tray_ready {
            let state = self.prompt_state_label();
            tray::refresh_tooltip(self.status.cred_count, self.hid_backend, state);
        }
    }

    pub fn has_prompt(&self) -> bool {
        self.signal.pin_waiting() || self.signal.is_waiting()
    }

    pub fn hide_to_tray(&mut self, cx: &mut Context<Self>) {
        self.hidden_in_tray = true;
        self.window_alive.store(false, Ordering::Relaxed);
        cx.set_activation_policy(ActivationPolicy::Accessory);
        let main = self.main_window.take();
        cx.defer(move |cx| {
            if let Some(main) = main {
                let _ = main.update(cx, |_, window, _| window.remove_window());
            }
        });
        self.push_activity(LogLevel::Info, "窗口已隐藏到托盘，LibrePass 继续在后台运行");
    }

    pub fn show_main_window(&mut self, cx: &mut Context<Self>) {
        let alive = self
            .main_window
            .is_some_and(|main| main.update(cx, |_, _, _| ()).is_ok());
        if !alive {
            self.main_window = None;
            let view = cx.entity();
            cx.defer(move |cx| {
                open_window_for(view, cx);
            });
        }
        cx.set_activation_policy(ActivationPolicy::Regular);
        cx.activate(true);
        self.hidden_in_tray = false;
    }

    fn ingest(&mut self) -> bool {
        let mut dirty = false;
        while let Some(ev) = self.runtime.try_recv_event() {
            match ev {
                RuntimeEvent::Log(level, text) => {
                    self.push_activity(level, text);
                    dirty = true;
                }
                RuntimeEvent::Status(status) => {
                    if self.status != status {
                        self.status = status;
                        if let Some(id) = &self.selected
                            && !self
                                .status
                                .credentials
                                .iter()
                                .any(|c| &c.credential_id == id)
                        {
                            self.selected = None;
                        }
                        dirty = true;
                    }
                }
                RuntimeEvent::Ceremony(_) => {}
            }
        }
        let sig = self
            .signal
            .pin_request()
            .map(|r| (r.purpose, r.retries_left, r.min_len, r.max_len));
        if sig != self.pin_sig {
            self.pin_sig = sig;
            self.pin_input.clear();
            dirty = true;
        }
        if let Some((_, at)) = &self.toast
            && at.elapsed() >= Duration::from_secs(3)
        {
            self.toast = None;
            dirty = true;
        }
        dirty
    }

    fn push_activity(&mut self, level: LogLevel, text: impl Into<String>) {
        self.activity.push_back(ActivityEntry {
            at: Instant::now(),
            level,
            text: text.into(),
        });
        while self.activity.len() > 200 {
            self.activity.pop_front();
        }
    }

    fn toast(&mut self, text: impl Into<String>, cx: &mut Context<Self>) {
        self.toast = Some((text.into(), Instant::now()));
        cx.notify();
    }

    // ---- actions ----------------------------------------------------------

    fn copy_credential_id(&mut self, id: &[u8], cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(b64url_encode(id)));
        self.toast("已复制凭据 ID", cx);
    }

    fn confirm_delete(&mut self, cx: &mut Context<Self>) {
        if let Some(id) = self.delete_target.take() {
            self.runtime.remove_credential(&id);
            if self.selected.as_deref() == Some(id.as_slice()) {
                self.selected = None;
            }
            self.toast("正在删除通行密钥…", cx);
        }
    }

    fn on_change_pin(&mut self, cx: &mut Context<Self>) {
        if !self.status.uv_internal {
            self.toast("当前为 clientPIN 模式，无法在这里修改设备 PIN", cx);
            return;
        }
        if !self.status.pin_set {
            self.toast("尚未设置设备 PIN，请先在浏览器中注册一次通行密钥", cx);
            return;
        }
        self.runtime.change_pin();
        self.toast("已开始修改 PIN，请在弹窗中完成验证", cx);
    }

    fn approve_touch(&mut self, cx: &mut Context<Self>) {
        self.signal.approve();
        cx.notify();
    }

    fn deny_touch(&mut self, cx: &mut Context<Self>) {
        self.signal.cancel();
        cx.notify();
    }

    fn submit_pin(&mut self, cx: &mut Context<Self>) {
        if self.pin_input.is_empty() {
            self.toast("请输入 PIN", cx);
            return;
        }
        if self.signal.submit_pin(self.pin_input.as_bytes()) {
            self.pin_input.clear();
            cx.notify();
        } else {
            self.toast("PIN 过长", cx);
        }
    }

    fn cancel_pin(&mut self, cx: &mut Context<Self>) {
        self.signal.cancel_pin();
        self.pin_input.clear();
        cx.notify();
    }

    // ---- key handling -----------------------------------------------------

    fn on_key_down(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let ks = &ev.keystroke;
        if self.delete_target.is_some() {
            if ks.key == "escape" {
                self.delete_target = None;
                cx.notify();
            } else if ks.key == "enter" {
                self.confirm_delete(cx);
            }
            return;
        }
        if self.signal.pin_waiting() {
            if ks.key == "escape" {
                self.cancel_pin(cx);
                return;
            }
            if ks.key == "enter" {
                self.submit_pin(cx);
                return;
            }
            if ks.key == "backspace" {
                self.pin_input.pop();
                cx.notify();
                return;
            }
            if !ks.modifiers.control
                && !ks.modifiers.platform
                && !ks.modifiers.alt
                && let Some(s) = ks.key_char.as_deref()
                && let Some(c) = s.chars().next()
                && c.is_ascii_digit()
                && self.pin_input.len() < 63
            {
                self.pin_input.push(c);
                cx.notify();
            }
            return;
        }
        if self.signal.is_waiting() {
            if ks.key == "enter" {
                self.approve_touch(cx);
            } else if ks.key == "escape" {
                self.deny_touch(cx);
            }
            return;
        }
        if self.page == Page::Vault {
            self.vault.handle_key(ev, cx);
            return;
        }
        if self.page == Page::Hardware {
            self.hardware.handle_key(ev, cx);
            return;
        }
        if self.search_focus {
            if ks.key == "escape" || ks.key == "enter" {
                self.search_focus = false;
                cx.notify();
                return;
            }
            if ks.key == "backspace" {
                self.search.pop();
                cx.notify();
                return;
            }
            if !ks.modifiers.control
                && !ks.modifiers.platform
                && !ks.modifiers.alt
                && let Some(s) = ks.key_char.as_deref()
                && let Some(c) = s.chars().next()
                && !c.is_control()
            {
                if self.search.chars().count() < 64 {
                    self.search.push(c);
                }
                cx.notify();
            }
            return;
        }
        let _ = window;
    }

    // ---- shared widgets ---------------------------------------------------

    fn pill(&self, label: impl Into<SharedString>, fg: u32, bg: u32, border: u32) -> Div {
        div()
            .flex()
            .items_center()
            .gap(px(6.))
            .h(px(26.))
            .px(px(10.))
            .rounded(px(13.))
            .bg(rgb(bg))
            .border_1()
            .border_color(rgb(border))
            .text_xs()
            .text_color(rgb(fg))
            .child(label.into())
    }

    fn status_dot(&self, color: u32) -> Div {
        div().w(px(7.)).h(px(7.)).rounded(px(4.)).bg(rgb(color))
    }

    fn render_top_bar(&self, cx: &mut Context<Self>) -> Div {
        let transport = match self.hid_backend {
            Some(backend) => (
                format!("安全密钥已就绪 · {backend}"),
                OK,
                0x13261f,
                0x1f4a37,
            ),
            None => ("未连接浏览器".to_string(), WARN, 0x2f2616, 0x57431f),
        };
        let mut right = div()
            .flex()
            .items_center()
            .gap(px(8.))
            .child(
                self.pill("已解锁", OK, 0x13261f, 0x1f4a37)
                    .child(self.status_dot(OK)),
            )
            .child(
                self.pill(transport.0, transport.1, transport.2, transport.3)
                    .child(self.status_dot(transport.1)),
            );
        if let Some(addr) = &self.tcp_addr {
            right = right.child(self.pill(format!("TCP {addr}"), MUTED, SURFACE, BORDER));
        }
        div()
            .h(px(54.))
            .flex_none()
            .flex()
            .items_center()
            .justify_between()
            .px(px(18.))
            .bg(rgb(SURFACE))
            .border_b(px(1.))
            .border_color(rgb(BORDER))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.))
                    .child(
                        div()
                            .w(px(26.))
                            .h(px(26.))
                            .rounded(px(7.))
                            .bg(rgb(ACCENT))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_sm()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(0x06131d))
                            .child("L"),
                    )
                    .child(
                        div()
                            .text_base()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT))
                            .child("LibrePass"),
                    )
                    .child(div().text_xs().text_color(rgb(DIM)).child("软件通行密钥")),
            )
            .child(right)
            .child(
                div()
                    .id("top-settings")
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .cursor_pointer()
                    .hover(|s| s.text_color(rgb(TEXT)))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                            this.page = Page::Settings;
                            this.search_focus = false;
                            cx.notify();
                        }),
                    )
                    .child("设置"),
            )
    }

    fn nav_item(&self, page: Page, cx: &mut Context<Self>) -> impl IntoElement {
        let active = self.page == page;
        div()
            .id(("nav", page as u64))
            .flex()
            .items_center()
            .h(px(36.))
            .px(px(12.))
            .rounded(px(8.))
            .bg(if active { rgb(0x162a38) } else { rgb(SURFACE) })
            .when(active, |d| d.border_l(px(2.)).border_color(rgb(ACCENT)))
            .cursor_pointer()
            .hover(|s| s.bg(rgb(0x18212e)))
            .text_sm()
            .text_color(if active { rgb(ACCENT) } else { rgb(0xb6c2d2) })
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                    this.page = page;
                    this.search_focus = false;
                    cx.notify();
                }),
            )
            .child(page.label())
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> Div {
        div()
            .w(px(208.))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .justify_between()
            .p(px(12.))
            .bg(rgb(SURFACE))
            .border_r(px(1.))
            .border_color(rgb(BORDER))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .child(self.nav_item(Page::Overview, cx))
                    .child(self.nav_item(Page::Passkeys, cx))
                    .child(self.nav_item(Page::Vault, cx))
                    .child(self.nav_item(Page::Activity, cx))
                    .child(self.nav_item(Page::Security, cx))
                    .child(self.nav_item(Page::Hardware, cx))
                    .child(self.nav_item(Page::Settings, cx)),
            )
            .child(
                div()
                    .px(px(12.))
                    .py(px(10.))
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child(format!(
                        "{} 个通行密钥 · {} 条保险箱",
                        self.status.cred_count,
                        self.vault.item_count()
                    )),
            )
    }

    // ---- passkeys page ----------------------------------------------------

    fn render_passkeys_page(&self, cx: &mut Context<Self>) -> Div {
        let filtered: Vec<CredentialRow> =
            filter_credentials(&self.status.credentials, &self.search)
                .into_iter()
                .cloned()
                .collect();
        let mut center = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w(px(0.))
            .h_full()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.))
                    .px(px(18.))
                    .pt(px(16.))
                    .pb(px(10.))
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT))
                            .child("通行密钥"),
                    )
                    .child(
                        div()
                            .id("search-box")
                            .w(px(240.))
                            .h(px(32.))
                            .px(px(10.))
                            .flex()
                            .items_center()
                            .rounded(px(8.))
                            .bg(rgb(CARD))
                            .border_1()
                            .border_color(if self.search_focus {
                                rgb(ACCENT)
                            } else {
                                rgb(BORDER)
                            })
                            .cursor_pointer()
                            .text_xs()
                            .text_color(if self.search.is_empty() && !self.search_focus {
                                rgb(DIM)
                            } else {
                                rgb(TEXT)
                            })
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                                    this.search_focus = true;
                                    window.focus(&this.focus, cx);
                                    cx.notify();
                                }),
                            )
                            .child(if self.search.is_empty() {
                                if self.search_focus {
                                    "输入域名或用户名…".to_string()
                                } else {
                                    "搜索域名或用户名".to_string()
                                }
                            } else if self.search_focus {
                                format!("{}▏", self.search)
                            } else {
                                self.search.clone()
                            }),
                    ),
            );

        let list = if self.status.credentials.is_empty() {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .p(px(24.))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .items_center()
                        .gap(px(10.))
                        .p(px(28.))
                        .rounded(px(12.))
                        .bg(rgb(CARD))
                        .border_1()
                        .border_color(rgb(BORDER))
                        .child(
                            div()
                                .text_base()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(TEXT))
                                .child("还没有通行密钥"),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(rgb(MUTED))
                                .max_w(px(360.))
                                .child("在浏览器访问 webauthn.io，选择“使用安全密钥 / 外部认证器”，LibrePass 会弹窗让你确认并创建通行密钥。"),
                        ),
                )
        } else if filtered.is_empty() {
            div().flex_1().flex().items_center().justify_center().child(
                div()
                    .text_sm()
                    .text_color(rgb(MUTED))
                    .child(format!("没有匹配“{}”的通行密钥", self.search)),
            )
        } else {
            let mut rows = div().flex().flex_col().gap(px(8.)).p(px(18.));
            for cred in &filtered {
                let id = cred.credential_id.clone();
                let selected = self.selected.as_deref() == Some(id.as_slice());
                let meta = format!(
                    "{} · credProtect L{} · 签名 {} 次",
                    if cred.resident {
                        "可发现"
                    } else {
                        "仅本设备"
                    },
                    cred.cred_protect,
                    cred.sign_count
                );
                rows = rows.child(
                    div()
                        .id(("cred", cred_key(&id)))
                        .flex()
                        .items_center()
                        .gap(px(12.))
                        .p(px(12.))
                        .rounded(px(10.))
                        .bg(rgb(if selected { CARD_SELECTED } else { CARD }))
                        .border_1()
                        .border_color(if selected { rgb(ACCENT) } else { rgb(BORDER) })
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(0x1a2331)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                                this.selected = Some(id.clone());
                                this.search_focus = false;
                                window.focus(&this.focus, cx);
                                cx.notify();
                            }),
                        )
                        .child(
                            div()
                                .w(px(34.))
                                .h(px(34.))
                                .rounded(px(17.))
                                .bg(rgb(0x1d3a4d))
                                .flex_none()
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(ACCENT))
                                .child(site_initial(&cred.rp_id)),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.))
                                .min_w(px(0.))
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(TEXT))
                                        .child(cred.rp_id.clone()),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(rgb(MUTED))
                                        .child(cred.user_name.clone()),
                                )
                                .child(div().text_xs().text_color(rgb(DIM)).child(meta)),
                        ),
                );
            }
            div().flex_1().min_h(px(0.)).child(
                div()
                    .id("passkeys-scroll")
                    .size_full()
                    .overflow_y_scrollbar()
                    .child(rows),
            )
        };
        center = center.child(list);

        let selected = self
            .selected
            .as_ref()
            .and_then(|id| {
                self.status
                    .credentials
                    .iter()
                    .find(|c| &c.credential_id == id)
            })
            .cloned();

        div()
            .flex()
            .flex_row()
            .flex_1()
            .min_h(px(0.))
            .child(center)
            .child(self.render_detail(selected, cx))
    }

    fn render_detail(&self, cred: Option<CredentialRow>, cx: &mut Context<Self>) -> Div {
        let mut panel = div()
            .w(px(360.))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .gap(px(12.))
            .p(px(18.))
            .bg(rgb(SURFACE))
            .border_l(px(1.))
            .border_color(rgb(BORDER));
        let Some(cred) = cred else {
            return panel.child(
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child("选择一个通行密钥查看详情"),
            );
        };
        let id_for_copy = cred.credential_id.clone();
        let id_for_delete = cred.credential_id.clone();
        let mut rows = div().flex().flex_col().gap(px(8.)).pt(px(4.));
        let fields: [(&str, String); 5] = [
            ("凭据 ID", short_cred_id(&cred.credential_id)),
            ("算法", "ES256 (P-256)".to_string()),
            (
                "类型",
                if cred.resident {
                    "可发现 (resident)".to_string()
                } else {
                    "仅本设备".to_string()
                },
            ),
            ("credProtect", format!("Level {}", cred.cred_protect)),
            ("签名计数", cred.sign_count.to_string()),
        ];
        for (k, v) in fields {
            rows = rows.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.))
                    .child(div().text_xs().text_color(rgb(MUTED)).child(k))
                    .child(div().text_xs().text_color(rgb(TEXT)).child(v)),
            );
        }
        panel = panel
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .child(
                        div()
                            .w(px(42.))
                            .h(px(42.))
                            .rounded(px(21.))
                            .bg(rgb(0x1d3a4d))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_base()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(ACCENT))
                            .child(site_initial(&cred.rp_id)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .min_w(px(0.))
                            .child(
                                div()
                                    .text_base()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT))
                                    .child(cred.rp_id.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(MUTED))
                                    .child(cred.user_name.clone()),
                            ),
                    ),
            )
            .child(div().h(px(1.)).bg(rgb(BORDER)))
            .child(rows)
            .child(div().h(px(1.)).bg(rgb(BORDER)))
            .child(
                div()
                    .id("detail-copy")
                    .flex()
                    .items_center()
                    .justify_center()
                    .h(px(34.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(0x2f3d52))
                    .bg(rgb(0x1a2433))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(0x243146)))
                    .text_sm()
                    .text_color(rgb(TEXT))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                            this.copy_credential_id(&id_for_copy, cx);
                        }),
                    )
                    .child("复制凭据 ID"),
            )
            .child(
                div()
                    .id("detail-delete")
                    .flex()
                    .items_center()
                    .justify_center()
                    .h(px(34.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(rgb(0x5a2a2e))
                    .bg(rgb(0x241417))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(0x351b1f)))
                    .text_sm()
                    .text_color(rgb(ERR))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                            this.delete_target = Some(id_for_delete.clone());
                            this.search_focus = false;
                            cx.notify();
                        }),
                    )
                    .child("删除通行密钥"),
            );
        panel
    }

    // ---- other pages ------------------------------------------------------

    fn info_card(&self, title: &str, lines: Vec<String>) -> Div {
        let mut body = div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .p(px(16.))
            .rounded(px(12.))
            .bg(rgb(CARD))
            .border_1()
            .border_color(rgb(BORDER))
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(TEXT))
                    .child(title.to_string()),
            );
        for line in lines {
            body = body.child(div().text_xs().text_color(rgb(MUTED)).child(line));
        }
        body
    }

    fn render_overview_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let hid = match self.hid_backend {
            Some(b) => format!("已就绪 ({b})"),
            None => "未连接浏览器".to_string(),
        };
        let pin = if self.status.pin_set {
            format!(
                "已设置 ({}) · 剩余 {} 次重试",
                if self.status.uv_internal {
                    "onboard PIN"
                } else {
                    "clientPIN"
                },
                self.status.pin_retries
            )
        } else {
            "未设置".to_string()
        };
        div()
            .id("overview-scroll")
            .flex_1()
            .overflow_y_scrollbar()
            .p(px(22.))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(14.))
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("概览"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap(px(12.))
                            .child(div().flex_1().child(self.info_card(
                                "通行密钥",
                                vec![
                                    format!("共 {} 个", self.status.cred_count),
                                    format!("可发现 {} 个", self.status.resident_count),
                                ],
                            )))
                            .child(
                                div()
                                    .flex_1()
                                    .child(self.info_card("安全密钥通道", vec![hid.clone()])),
                            )
                            .child(div().flex_1().child(self.info_card("设备 PIN", vec![pin]))),
                    )
                    .child(self.info_card(
                        "开始使用",
                        vec![
                                "1. 在浏览器访问 webauthn.io，选择“使用安全密钥 / 外部认证器”"
                                    .to_string(),
                                "2. LibrePass 会弹出确认窗口，按提示允许或输入 PIN".to_string(),
                                "3. 注册完成后通行密钥会出现在“通行密钥”页".to_string(),
                            ],
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap(px(8.))
                            .child(self.primary_button(
                                "overview-passkeys",
                                "查看通行密钥",
                                cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                    this.page = Page::Passkeys;
                                    cx.notify();
                                }),
                            )),
                    ),
            )
    }

    fn primary_button(
        &self,
        id: &'static str,
        label: &'static str,
        on: impl Fn(&gpui_kit::MouseDownEvent, &mut Window, &mut App) + 'static,
    ) -> impl IntoElement {
        div()
            .id(id)
            .flex()
            .items_center()
            .justify_center()
            .h(px(34.))
            .px(px(14.))
            .rounded(px(8.))
            .bg(rgb(ACCENT))
            .cursor_pointer()
            .hover(|s| s.bg(rgb(0x84dcff)))
            .text_sm()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgb(0x06131d))
            .on_mouse_down(MouseButton::Left, on)
            .child(label)
    }

    fn ghost_button(
        &self,
        id: &'static str,
        label: &'static str,
        enabled: bool,
        cx: &mut Context<Self>,
        on: fn(&mut Self, &mut Context<Self>),
    ) -> impl IntoElement {
        let mut el = div()
            .id(id)
            .flex()
            .items_center()
            .justify_center()
            .h(px(34.))
            .px(px(14.))
            .rounded(px(8.))
            .border_1()
            .border_color(if enabled {
                rgb(0x2f3d52)
            } else {
                rgb(0x222b38)
            })
            .bg(if enabled {
                rgb(0x1a2433)
            } else {
                rgb(0x141a24)
            })
            .text_sm()
            .text_color(if enabled { rgb(TEXT) } else { rgb(DIM) });
        if enabled {
            el = el
                .cursor_pointer()
                .hover(|s| s.bg(rgb(0x243146)))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| on(this, cx)),
                );
        }
        el.child(label)
    }

    fn render_activity_page(&self) -> impl IntoElement {
        let mut list = div().flex().flex_col().gap(px(6.));
        if self.activity.is_empty() {
            list = list.child(div().text_sm().text_color(rgb(MUTED)).child("暂无活动记录"));
        }
        for entry in self.activity.iter().rev() {
            let color = match entry.level {
                LogLevel::Info => MUTED,
                LogLevel::Ok => OK,
                LogLevel::Err => ERR,
            };
            let secs = entry.at.elapsed().as_secs();
            let when = if secs < 60 {
                format!("{secs} 秒前")
            } else if secs < 3600 {
                format!("{} 分钟前", secs / 60)
            } else {
                format!("{} 小时前", secs / 3600)
            };
            list = list.child(
                div()
                    .flex()
                    .items_start()
                    .gap(px(10.))
                    .p(px(10.))
                    .rounded(px(8.))
                    .bg(rgb(CARD))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .child(
                        div()
                            .w(px(7.))
                            .h(px(7.))
                            .mt(px(5.))
                            .rounded(px(4.))
                            .flex_none()
                            .bg(rgb(color)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .min_w(px(0.))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(TEXT))
                                    .child(entry.text.clone()),
                            )
                            .child(div().text_xs().text_color(rgb(DIM)).child(when)),
                    ),
            );
        }
        div()
            .id("activity-scroll")
            .flex_1()
            .overflow_y_scrollbar()
            .p(px(22.))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(14.))
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("活动记录"),
                    )
                    .child(list),
            )
    }

    fn render_security_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let onboard = self.status.uv_internal;
        let pin_lines = vec![
            format!(
                "验证方案：{}",
                if onboard {
                    "设备 PIN (onboard PIN)"
                } else {
                    "clientPIN"
                }
            ),
            format!(
                "PIN 状态：{}",
                if self.status.pin_set {
                    "已设置"
                } else {
                    "未设置"
                }
            ),
            format!("剩余重试次数：{}", self.status.pin_retries),
        ];
        let transport_lines = vec![
            match self.hid_backend {
                Some(b) => format!("虚拟 HID：已就绪 ({b})"),
                None => "虚拟 HID：未连接浏览器".to_string(),
            },
            match &self.tcp_addr {
                Some(addr) => format!("TCP 桥：{addr}"),
                None => "TCP 桥：未启用".to_string(),
            },
        ];
        let can_change = onboard && self.status.pin_set && !self.has_prompt();
        div()
            .id("security-scroll")
            .flex_1()
            .overflow_y_scrollbar()
            .p(px(22.))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(14.))
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("安全"),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(10.))
                            .child(self.info_card("设备 PIN", pin_lines))
                            .child(
                                div().flex().flex_row().gap(px(8.)).child(self.ghost_button(
                                    "security-change-pin",
                                    "修改 PIN",
                                    can_change,
                                    cx,
                                    Self::on_change_pin,
                                )),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(DIM))
                                    .child(if onboard {
                                        "修改 PIN 会依次要求输入当前 PIN、新 PIN 并再次确认。"
                                    } else {
                                        "当前保险库为 clientPIN 模式；在 CLI 中使用 `librepass pin onboard` 切换为设备 PIN 后可在此修改。"
                                    }),
                            ),
                    )
                    .child(self.info_card("浏览器接入", transport_lines)),
            )
    }

    fn render_settings_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let data = vec![
            format!("通行密钥保险库：{}", self.runtime.vault_path().display()),
            format!("条目保险箱：{}", self.vault.path().display()),
            format!("版本：{}", env!("CARGO_PKG_VERSION")),
            "关闭窗口时最小化到系统托盘，后台继续提供安全密钥服务".to_string(),
        ];
        div()
            .id("settings-scroll")
            .flex_1()
            .overflow_y_scrollbar()
            .p(px(22.))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(14.))
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("设置"),
                    )
                    .child(self.info_card("数据与运行", data))
                    .child(div().flex().flex_row().gap(px(8.)).child(self.ghost_button(
                        "settings-quit",
                        "退出 LibrePass",
                        true,
                        cx,
                        |_this, cx| cx.quit(),
                    ))),
            )
    }

    // ---- modals -----------------------------------------------------------

    fn modal_shell(&self, card: Div) -> Div {
        div()
            .absolute()
            .top(px(0.))
            .left(px(0.))
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .bg(rgba(0x05080cd8))
            .child(card)
    }

    fn render_touch_prompt(&self, cx: &mut Context<Self>) -> Div {
        let request = self.signal.request_text();
        let (title, detail) = touch_request_text(&request);
        self.modal_shell(
            div()
                .w(px(440.))
                .flex()
                .flex_col()
                .gap(px(12.))
                .p(px(20.))
                .rounded(px(14.))
                .bg(rgb(CARD))
                .border_1()
                .border_color(rgb(0x2a5d7a))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(div().w(px(10.)).h(px(10.)).rounded(px(5.)).bg(rgb(ACCENT)))
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(TEXT))
                                .child("LibrePass"),
                        ),
                )
                .child(
                    div()
                        .text_xl()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(TEXT))
                        .child(title),
                )
                .child(div().text_sm().text_color(rgb(MUTED)).child(detail))
                .child(div().h(px(1.)).bg(rgb(BORDER)))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_between()
                        .gap(px(10.))
                        .child(
                            div()
                                .id("prompt-deny")
                                .flex()
                                .items_center()
                                .justify_center()
                                .h(px(36.))
                                .px(px(18.))
                                .rounded(px(8.))
                                .border_1()
                                .border_color(rgb(0x5a2a2e))
                                .bg(rgb(0x241417))
                                .cursor_pointer()
                                .hover(|s| s.bg(rgb(0x351b1f)))
                                .text_sm()
                                .text_color(rgb(ERR))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                        this.deny_touch(cx);
                                    }),
                                )
                                .child("拒绝"),
                        )
                        .child(
                            div()
                                .id("prompt-allow")
                                .flex()
                                .items_center()
                                .justify_center()
                                .h(px(36.))
                                .px(px(22.))
                                .rounded(px(8.))
                                .bg(rgb(ACCENT))
                                .cursor_pointer()
                                .hover(|s| s.bg(rgb(0x84dcff)))
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(0x06131d))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                        this.approve_touch(cx);
                                    }),
                                )
                                .child("允许"),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(DIM))
                        .child("Enter 允许 · Esc 拒绝"),
                ),
        )
    }

    fn render_pin_prompt(
        &self,
        req: librepass_core::platform::PinRequest,
        cx: &mut Context<Self>,
    ) -> Div {
        let masked = "●".repeat(self.pin_input.chars().count());
        let shown = if self.pin_input.is_empty() {
            "输入 PIN".to_string()
        } else {
            masked
        };
        self.modal_shell(
            div()
                .w(px(440.))
                .flex()
                .flex_col()
                .gap(px(12.))
                .p(px(20.))
                .rounded(px(14.))
                .bg(rgb(CARD))
                .border_1()
                .border_color(rgb(0x2a5d7a))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(div().w(px(10.)).h(px(10.)).rounded(px(5.)).bg(rgb(ACCENT)))
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(TEXT))
                                .child("LibrePass"),
                        ),
                )
                .child(
                    div()
                        .text_xl()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(TEXT))
                        .child(pin_purpose_label(req.purpose)),
                )
                .child(div().text_sm().text_color(rgb(MUTED)).child(format!(
                    "至少 {} 位数字 · 最多 {} 位",
                    req.min_len, req.max_len
                )))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(10.))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .h(px(38.))
                                .px(px(12.))
                                .flex_1()
                                .rounded(px(8.))
                                .bg(rgb(BG))
                                .border_1()
                                .border_color(rgb(ACCENT))
                                .text_base()
                                .text_color(rgb(TEXT))
                                .child(shown),
                        )
                        .child(
                            div()
                                .flex_none()
                                .text_xs()
                                .text_color(rgb(MUTED))
                                .child(format!("剩余尝试 {} 次", req.retries_left)),
                        ),
                )
                .child(div().h(px(1.)).bg(rgb(BORDER)))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_between()
                        .gap(px(10.))
                        .child(
                            div()
                                .id("pin-cancel")
                                .flex()
                                .items_center()
                                .justify_center()
                                .h(px(36.))
                                .px(px(18.))
                                .rounded(px(8.))
                                .border_1()
                                .border_color(rgb(0x5a2a2e))
                                .bg(rgb(0x241417))
                                .cursor_pointer()
                                .hover(|s| s.bg(rgb(0x351b1f)))
                                .text_sm()
                                .text_color(rgb(ERR))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                        this.cancel_pin(cx);
                                    }),
                                )
                                .child("取消"),
                        )
                        .child(
                            div()
                                .id("pin-submit")
                                .flex()
                                .items_center()
                                .justify_center()
                                .h(px(36.))
                                .px(px(22.))
                                .rounded(px(8.))
                                .bg(rgb(ACCENT))
                                .cursor_pointer()
                                .hover(|s| s.bg(rgb(0x84dcff)))
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(0x06131d))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                        this.submit_pin(cx);
                                    }),
                                )
                                .child("确定"),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(rgb(DIM))
                        .child("Enter 提交 · Esc 取消"),
                ),
        )
    }

    fn render_delete_confirm(&self, target: &[u8], cx: &mut Context<Self>) -> Div {
        let cred = self
            .status
            .credentials
            .iter()
            .find(|c| c.credential_id == target)
            .cloned();
        let (rp, user) = match cred {
            Some(c) => (c.rp_id, c.user_name),
            None => ("此通行密钥".to_string(), String::new()),
        };
        self.modal_shell(
            div()
                .w(px(420.))
                .flex()
                .flex_col()
                .gap(px(12.))
                .p(px(20.))
                .rounded(px(14.))
                .bg(rgb(CARD))
                .border_1()
                .border_color(rgb(0x5a2a2e))
                .child(
                    div()
                        .text_lg()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(TEXT))
                        .child("删除通行密钥？"),
                )
                .child(div().text_sm().text_color(rgb(MUTED)).child(format!(
                    "{rp}（{user}）的通行密钥将被永久删除，之后该站点将无法再用它登录，且无法恢复。"
                )))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .justify_end()
                        .gap(px(10.))
                        .child(
                            div()
                                .id("delete-cancel")
                                .flex()
                                .items_center()
                                .justify_center()
                                .h(px(36.))
                                .px(px(16.))
                                .rounded(px(8.))
                                .border_1()
                                .border_color(rgb(0x2f3d52))
                                .bg(rgb(0x1a2433))
                                .cursor_pointer()
                                .hover(|s| s.bg(rgb(0x243146)))
                                .text_sm()
                                .text_color(rgb(TEXT))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                        this.delete_target = None;
                                        cx.notify();
                                    }),
                                )
                                .child("取消"),
                        )
                        .child(
                            div()
                                .id("delete-confirm")
                                .flex()
                                .items_center()
                                .justify_center()
                                .h(px(36.))
                                .px(px(18.))
                                .rounded(px(8.))
                                .bg(rgb(ERR))
                                .cursor_pointer()
                                .hover(|s| s.bg(rgb(0xff8585)))
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(0x1b0808))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                        this.confirm_delete(cx);
                                    }),
                                )
                                .child("删除"),
                        ),
                ),
        )
    }

    fn render_toast(&self) -> Option<Div> {
        let (text, _) = self.toast.as_ref()?;
        Some(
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
                .child(text.clone()),
        )
    }

    fn render_page(&self, cx: &mut Context<Self>) -> AnyElement {
        match self.page {
            Page::Overview => self.render_overview_page(cx).into_any_element(),
            Page::Passkeys => self.render_passkeys_page(cx).into_any_element(),
            Page::Vault => self.vault.render_page(cx).into_any_element(),
            Page::Activity => self.render_activity_page().into_any_element(),
            Page::Security => self.render_security_page(cx).into_any_element(),
            Page::Hardware => self.hardware.render_page(cx).into_any_element(),
            Page::Settings => self.render_settings_page(cx).into_any_element(),
        }
    }
}

impl Render for AppView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut root = div()
            .id("app-root")
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key_down))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                    window.focus(&this.focus, cx);
                }),
            )
            .child(self.render_top_bar(cx))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .min_h(px(0.))
                    .child(self.render_sidebar(cx))
                    .child(self.render_page(cx)),
            );

        if self.signal.pin_waiting()
            && let Some(req) = self.signal.pin_request()
        {
            root = root.child(self.render_pin_prompt(req, cx));
        } else if self.signal.is_waiting() {
            root = root.child(self.render_touch_prompt(cx));
        } else if let Some(target) = self.delete_target.clone() {
            root = root.child(self.render_delete_confirm(&target, cx));
        } else if self.page == Page::Vault
            && let Some(modal) = self.vault.render_modal(cx)
        {
            root = root.child(modal);
        }
        if let Some(toast) = self.render_toast() {
            root = root.child(toast);
        }
        root
    }
}

/// Start the periodic UI pump (runtime events, prompts and tray commands).
pub fn spawn_ui_pump(cx: &mut Context<AppView>, window_alive: Arc<AtomicBool>) {
    cx.spawn(async move |this, cx| {
        loop {
            cx.background_executor()
                .timer(Duration::from_millis(16))
                .await;
            let alive = if window_alive.load(Ordering::Relaxed) {
                // On macOS a main-queue task can be drained re-entrantly while
                // an input event is being dispatched and the App is already
                // mutably borrowed. `update_in` uses `try_borrow_mut`, so a
                // tick that lands in that window is skipped and retried on the
                // next timer instead of panicking with "RefCell already borrowed".
                match this.update_in(cx, |view, _window, cx| view.tick_ui(cx)) {
                    Ok(()) => true,
                    // Busy borrow (or transiently windowless): keep running.
                    // Only stop once the view itself has been released.
                    Err(_) => this.upgrade().is_some(),
                }
            } else {
                this.update(cx, |view, cx| view.tick_ui(cx)).is_ok()
            };
            if !alive {
                break;
            }
        }
    })
    .detach();
}

impl AppView {
    fn tick_ui(&mut self, cx: &mut Context<Self>) {
        let mut dirty = self.ingest();
        if self.vault.tick() {
            dirty = true;
        }
        let hardware_active = self.page == Page::Hardware;
        if self.hardware.tick(hardware_active) {
            dirty = true;
        }
        let prompt = self.has_prompt();
        if prompt != self.prompt_active {
            self.prompt_active = prompt;
            if prompt {
                self.toast = None;
                self.show_main_window(cx);
            }
            dirty = true;
        }
        if dirty {
            self.refresh_tray_tooltip();
            cx.notify();
        }
        for command in tray::poll() {
            match command {
                TrayCommand::ShowWindow => self.show_main_window(cx),
                TrayCommand::Quit => cx.quit(),
            }
        }
    }
}

fn main_window_options(cx: &mut App) -> WindowOptions {
    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
            None,
            size(px(1180.), px(760.)),
            cx,
        ))),
        titlebar: Some(TitlebarOptions {
            title: Some("LibrePass".into()),
            ..Default::default()
        }),
        window_min_size: Some(size(px(960.), px(640.))),
        ..Default::default()
    }
}

/// Open the product window for an existing view and install the tray icon.
pub fn open_main_window(view: &Entity<AppView>, cx: &mut App) {
    open_window_for(view.clone(), cx);
}

fn open_window_for(view: Entity<AppView>, cx: &mut App) {
    let built = view.clone();
    let focus = view.read(cx).focus.clone();
    let opened = gpui_kit::open_window(main_window_options(cx), cx, move |window, cx| {
        window.focus(&focus, cx);
        watch_close(window, cx, &built);
        // The window exists from this point on; the pump may switch to the
        // non-panicking window-bound update path as soon as it can observe it.
        built.update(cx, |view, _| {
            view.window_alive.store(true, Ordering::Relaxed);
        });
        built.clone()
    });
    let app = view;
    cx.spawn(async move |cx| match opened.await {
        Ok((handle, _)) => {
            app.update(cx, |view, cx| {
                view.main_window = Some(handle);
                view.window_alive.store(true, Ordering::Relaxed);
                view.hidden_in_tray = false;
                view.ensure_tray_installed(cx);
            });
        }
        Err(err) => {
            eprintln!("librepass-desktop: cannot open window: {err}");
            cx.update(|cx| cx.quit());
        }
    })
    .detach();
}

fn watch_close(window: &mut Window, cx: &mut App, view: &Entity<AppView>) {
    let weak = view.downgrade();
    window.on_window_should_close(cx, move |_, cx| {
        let mut hidden = false;
        let _ = weak.update(cx, |view, cx| {
            if view.tray_ready {
                view.hide_to_tray(cx);
                hidden = true;
            }
        });
        if hidden {
            false
        } else {
            cx.quit();
            true
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(rp: &str, user: &str) -> CredentialRow {
        CredentialRow {
            credential_id: rp.as_bytes().to_vec(),
            rp_id: rp.into(),
            user_name: user.into(),
            resident: true,
            cred_protect: 2,
            sign_count: 1,
        }
    }

    #[test]
    fn filter_matches_rp_and_user_newest_first() {
        let creds = vec![
            row("github.com", "alice"),
            row("webauthn.io", "bob"),
            row("Example.com", "carol"),
        ];
        assert_eq!(filter_credentials(&creds, "").len(), 3);
        let newest = filter_credentials(&creds, "");
        assert_eq!(newest[0].rp_id, "Example.com");
        let q = filter_credentials(&creds, "GITHUB");
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].user_name, "alice");
        let u = filter_credentials(&creds, "bob");
        assert_eq!(u.len(), 1);
        assert_eq!(u[0].rp_id, "webauthn.io");
        assert!(filter_credentials(&creds, "nope").is_empty());
    }

    #[test]
    fn short_id_elides_long_values() {
        assert_eq!(short_cred_id(b"abc"), "YWJj");
        let long = short_cred_id(&[0xab; 32]);
        assert!(long.contains('…'), "{long}");
        assert!(long.chars().count() <= 21, "{long}");
    }

    #[test]
    fn initial_and_purpose_labels() {
        assert_eq!(site_initial("github.com"), "G");
        assert_eq!(site_initial("  example.com"), "E");
        assert_eq!(site_initial(""), "?");
        assert_eq!(pin_purpose_label(PinPurpose::SetFirst), "设置设备 PIN");
        assert_eq!(pin_purpose_label(PinPurpose::Verify), "验证设备 PIN");
    }

    #[test]
    fn touch_requests_are_translated() {
        let (title, detail) = touch_request_text("create a passkey for github.com (user: alice)");
        assert_eq!(title, "注册通行密钥");
        assert!(detail.contains("创建通行密钥"));
        assert!(detail.contains("github.com"));
        let (title, _) = touch_request_text("sign in for webauthn.io");
        assert_eq!(title, "登录");
    }
}
