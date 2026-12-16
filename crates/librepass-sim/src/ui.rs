//! GPUI window of the LibrePass simulator: a virtual passkey device (OLED +
//! 4x3 keypad) on the left and a "Simulator Console" (WebAuthn operations,
//! vault status, activity log) on the right.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::prelude::*;
use gpui_kit::{
    ActivationPolicy, AnyElement, AnyWindowHandle, App, Bounds, ClipboardItem, Context, Div,
    Entity, FocusHandle, Focusable, FontWeight, KeyDownEvent, KeyUpEvent, Keystroke, MouseButton,
    Render, SharedString, TitlebarOptions, Window, WindowBounds, WindowOptions, canvas, div, fill,
    point, px, rgb, size,
};

use librepass_core::b64url_encode;

use crate::board::{DisplayBuffer, Key, LONG_PRESS_MS, ScreenState};
use crate::sim::{
    AssertionOutcome, CeremonyKind, CeremonyResult, LogLevel, RegistrationOutcome, Sim, SimEvent,
    SimStatus,
};
use crate::tray::{self, TrayCommand};

// ---- palette -----------------------------------------------------------------

const BG: u32 = 0x0b0f14;
const TEXT: u32 = 0xe6edf5;
const MUTED: u32 = 0x8a98ab;
const BORDER: u32 = 0x243041;
const CARD: u32 = 0x161d27;
const DIM: u32 = 0x56637a;
const ACCENT: u32 = 0x63d2ff;
const OK: u32 = 0x74e0a4;
const ERR: u32 = 0xff6b6b;
const OLED_PIXEL: u32 = 0xb9ecff;

const OLED_SCALE: f32 = 3.0;
const KEY_W: f32 = 130.0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Rp,
    User,
}

struct LogEntry {
    time: String,
    level: LogLevel,
    text: String,
}

fn mono_font() -> &'static str {
    if cfg!(target_os = "macos") {
        "Menlo"
    } else if cfg!(target_os = "windows") {
        "Consolas"
    } else {
        "DejaVu Sans Mono"
    }
}

/// Whether the status LED is lit at `now_ms` (board LED pattern codes).
fn led_lit(led: u8, now_ms: u64) -> bool {
    match led {
        0 => false,
        1 => true,
        2 => (now_ms / 400) % 2 == 0,
        3 => (now_ms / 120) % 2 == 0,
        _ => false,
    }
}

/// Map a GPUI keystroke to a phone-keypad key.
///
/// Digits map directly, `*` is `Shift+8` (or the `*` key itself), `#` is
/// `Shift+3`; `Enter` doubles as `#` and `Backspace` as `*`. The typed
/// character (`key_char`) wins when the OS reports it, so non-US layouts work
/// as long as they can produce the character.
fn key_from_keystroke(ks: &Keystroke) -> Option<Key> {
    if ks.modifiers.control || ks.modifiers.alt || ks.modifiers.platform {
        return None;
    }
    if let Some(s) = ks.key_char.as_deref()
        && let Some(c) = s.chars().next()
        && let Some(k) = Key::from_char(c)
    {
        return Some(k);
    }
    let key = ks.key.as_str();
    if key.len() == 1 {
        let c = key.chars().next()?;
        if let Some(k) = Key::from_char(c) {
            return Some(k);
        }
        if ks.modifiers.shift {
            // Layouts where the shifted symbol is not reported in key_char.
            if c == '8' {
                return Some(Key::KStar);
            }
            if c == '3' {
                return Some(Key::KHash);
            }
        }
    }
    match key {
        "enter" | "return" => Some(Key::KHash),
        "backspace" | "delete" => Some(Key::KStar),
        _ => None,
    }
}

/// Virtual SSD1306 panel: paints each lit run of pixels as a quad.
fn oled_canvas(fb: DisplayBuffer) -> AnyElement {
    let mut runs: Vec<(i32, i32, i32)> = Vec::new();
    for y in 0..64 {
        let mut x = 0;
        while x < 128 {
            if fb.get_pixel(x, y) {
                let start = x;
                while x < 128 && fb.get_pixel(x, y) {
                    x += 1;
                }
                runs.push((start, y, x - start));
            } else {
                x += 1;
            }
        }
    }
    let pixel = rgb(OLED_PIXEL);
    let scale = OLED_SCALE;
    canvas(
        move |bounds, _window, _cx| bounds,
        move |bounds, _prepaint, window, _cx| {
            for &(x, y, len) in &runs {
                let origin = point(
                    bounds.origin.x + px(x as f32 * scale),
                    bounds.origin.y + px(y as f32 * scale),
                );
                let cell = Bounds::new(origin, size(px(len as f32 * scale), px(scale)));
                window.paint_quad(fill(cell, pixel));
            }
        },
    )
    .w(px(128.0 * OLED_SCALE))
    .h(px(64.0 * OLED_SCALE))
    .into_any_element()
}

// ---- view --------------------------------------------------------------------

pub struct SimView {
    sim: Sim,
    focus: FocusHandle,
    main_window: Option<AnyWindowHandle>,
    hidden_in_tray: bool,
    /// The tray icon was created successfully (close hides instead of quitting).
    tray_ready: bool,
    /// `tray::install` was attempted once; a failure is not retried on reopen.
    tray_attempted: bool,
    hid_backend: Option<&'static str>,
    tcp_addr: Option<String>,
    /// Set when a console button queued a ceremony; cleared as soon as the
    /// device shows a prompt or the ceremony finishes (prevents double-queueing
    /// clicks before the 4 ms device tick picks the command up).
    pending_launch: Option<Instant>,
    started: Instant,
    // device mirror
    fb: DisplayBuffer,
    fb_gen: u32,
    screen_state: ScreenState,
    led: u8,
    led_lit: bool,
    pressed: [Option<Instant>; 12],
    // console
    rp_input: String,
    user_input: String,
    field_focus: Option<Field>,
    require_uv: bool,
    status: SimStatus,
    result: Option<CeremonyResult>,
    log: VecDeque<LogEntry>,
}

impl Focusable for SimView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl SimView {
    pub fn new(sim: Sim, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        let hid_backend = sim.hid_backend();
        let tcp_addr = sim.tcp_addr().map(str::to_owned);
        let mut view = Self {
            sim,
            focus,
            main_window: None,
            hidden_in_tray: false,
            tray_ready: false,
            tray_attempted: false,
            hid_backend,
            tcp_addr,
            pending_launch: None,
            started: Instant::now(),
            fb: DisplayBuffer::new(),
            fb_gen: u32::MAX,
            screen_state: ScreenState::Idle,
            led: 0,
            led_lit: false,
            pressed: [None; 12],
            rp_input: "example.com".to_string(),
            user_input: "alice".to_string(),
            field_focus: None,
            require_uv: true,
            status: SimStatus::default(),
            result: None,
            log: VecDeque::new(),
        };
        view.ingest();
        spawn_ui_pump(cx);
        view
    }

    /// Install the tray icon once (the first window has opened, so the main
    /// event loop is running — required by macOS/Windows tray backends).
    fn ensure_tray_installed(&mut self, cx: &mut Context<Self>) {
        if self.tray_ready || self.tray_attempted {
            return;
        }
        self.tray_attempted = true;
        match tray::install("LibrePass Virtual Passkey") {
            Ok(()) => {
                self.tray_ready = true;
                self.refresh_tray_tooltip();
            }
            Err(e) => {
                self.push_log(LogLevel::Err, format!("Tray icon unavailable: {e}"));
                cx.notify();
            }
        }
    }

    fn refresh_tray_tooltip(&self) {
        if self.tray_ready {
            let state = self.screen_state.summary();
            tray::refresh_tooltip(self.status.cred_count, self.hid_backend, &state);
        }
    }

    /// The device is showing a prompt on the OLED that needs keypad input.
    fn device_waiting(&self) -> bool {
        matches!(
            self.screen_state,
            ScreenState::Touch { .. } | ScreenState::Pin { .. }
        )
    }

    /// A ceremony is running (or was just queued by a console button).
    fn busy(&self) -> bool {
        self.device_waiting() || self.pending_launch.is_some()
    }

    /// Close button → keep the process (and the virtual authenticator) alive
    /// in the tray, removing only the window. The view (logs, console state,
    /// device thread) stays intact and is reused when the window reopens.
    pub fn hide_to_tray(&mut self, cx: &mut Context<Self>) {
        self.hidden_in_tray = true;
        cx.set_activation_policy(ActivationPolicy::Accessory);
        let main = self.main_window.take();
        // We are inside this window's own close handler, so remove it a tick
        // later instead of re-entering the window update.
        cx.defer(move |cx| {
            if let Some(main) = main {
                let _ = main.update(cx, |_, window, _| window.remove_window());
            }
        });
        self.push_log(
            LogLevel::Info,
            "Window hidden to tray — LibrePass keeps running in the background",
        );
    }

    /// Tray "Show LibrePass" / icon click: foreground the existing window, or
    /// open a fresh window bound to the same view/device.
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

    /// Pull events and snapshot changes from the simulator. Returns true when
    /// anything visually relevant changed.
    fn ingest(&mut self) -> bool {
        let mut dirty = false;
        while let Some(ev) = self.sim.try_recv_event() {
            match ev {
                SimEvent::Log(level, text) => {
                    if text == "Onboard PIN updated" || text.starts_with("PIN change failed") {
                        self.pending_launch = None;
                    }
                    self.push_log(level, text);
                    dirty = true;
                }
                SimEvent::Status(status) => {
                    if self.status != status {
                        self.status = status;
                        dirty = true;
                    }
                }
                SimEvent::Ceremony(result) => {
                    self.pending_launch = None;
                    self.result = Some(result);
                    dirty = true;
                }
            }
        }
        let snap = self.sim.snapshot();
        if snap.generation != self.fb_gen {
            self.fb_gen = snap.generation;
            self.fb = snap.screen;
            self.screen_state = snap.state;
            if self.device_waiting() {
                // The queued operation reached the device and is prompting.
                self.pending_launch = None;
            }
            dirty = true;
        }
        if self
            .pending_launch
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(30))
        {
            // Safety net: never leave the console buttons disabled forever.
            self.pending_launch = None;
            dirty = true;
        }
        if snap.led != self.led {
            self.led = snap.led;
            dirty = true;
        }
        let now_ms = self.started.elapsed().as_millis() as u64;
        let lit = led_lit(self.led, now_ms);
        if lit != self.led_lit {
            self.led_lit = lit;
            dirty = true;
        }
        if self.pressed.iter().any(|p| p.is_some()) {
            dirty = true; // hold-progress bars animate
        }
        dirty
    }

    fn push_log(&mut self, level: LogLevel, text: impl Into<String>) {
        let secs = self.started.elapsed().as_secs();
        let time = format!("{:02}:{:02}", secs / 60, secs % 60);
        self.log.push_back(LogEntry {
            time,
            level,
            text: text.into(),
        });
        while self.log.len() > 200 {
            self.log.pop_front();
        }
    }

    fn field_mut(&mut self, field: Field) -> &mut String {
        match field {
            Field::Rp => &mut self.rp_input,
            Field::User => &mut self.user_input,
        }
    }

    fn focus_field(&mut self, field: Field, window: &mut Window, cx: &mut Context<Self>) {
        self.field_focus = Some(field);
        self.sim.release_all();
        for slot in self.pressed.iter_mut() {
            *slot = None;
        }
        window.focus(&self.focus, cx);
        cx.notify();
    }

    // ---- key handling -----------------------------------------------------

    fn press_key(&mut self, key: Key, cx: &mut Context<Self>) {
        let idx = key.index() as usize;
        if self.pressed[idx].is_some() {
            return;
        }
        self.pressed[idx] = Some(Instant::now());
        self.field_focus = None;
        self.sim.key_down(key);
        cx.notify();
    }

    fn release_key(&mut self, key: Key, cx: &mut Context<Self>) {
        let idx = key.index() as usize;
        if self.pressed[idx].take().is_some() {
            self.sim.key_up(key);
            cx.notify();
        }
    }

    fn on_key_down(&mut self, ev: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let ks = &ev.keystroke;
        // A focused text field consumes typing.
        if let Some(field) = self.field_focus {
            if ks.key == "escape" || ks.key == "enter" {
                self.field_focus = None;
                cx.notify();
                return;
            }
            if ks.key == "backspace" {
                self.field_mut(field).pop();
                cx.notify();
                return;
            }
            if !ks.modifiers.control
                && !ks.modifiers.platform
                && let Some(s) = ks.key_char.as_deref()
                && let Some(c) = s.chars().next()
                && !c.is_control()
            {
                let buf = self.field_mut(field);
                if buf.chars().count() < 64 {
                    buf.push(c);
                }
                cx.notify();
            }
            return;
        }
        if ev.is_held {
            return; // OS key repeat: the scanner already sees the held key
        }
        if let Some(key) = key_from_keystroke(ks) {
            self.press_key(key, cx);
        }
    }

    fn on_key_up(&mut self, ev: &KeyUpEvent, _window: &mut Window, cx: &mut Context<Self>) {
        if self.field_focus.is_some() {
            return;
        }
        if let Some(key) = key_from_keystroke(&ev.keystroke) {
            self.release_key(key, cx);
        }
    }

    // ---- console actions --------------------------------------------------

    fn reject_when_busy(&mut self, cx: &mut Context<Self>) -> bool {
        if self.busy() {
            self.push_log(
                LogLevel::Info,
                "Device is busy — answer the pending prompt on the keypad first",
            );
            cx.notify();
            return true;
        }
        false
    }

    fn on_register(&mut self, cx: &mut Context<Self>) {
        self.field_focus = None;
        if self.reject_when_busy(cx) {
            return;
        }
        let rp = self.rp_input.trim().to_string();
        let user = self.user_input.trim().to_string();
        if rp.is_empty() || user.is_empty() {
            self.push_log(LogLevel::Err, "Enter an RP ID and a user name first");
            cx.notify();
            return;
        }
        self.pending_launch = Some(Instant::now());
        self.sim.register(&rp, &user, self.require_uv);
        cx.notify();
    }

    fn on_sign_in(&mut self, cx: &mut Context<Self>) {
        self.field_focus = None;
        if self.reject_when_busy(cx) {
            return;
        }
        let rp = self.rp_input.trim().to_string();
        if rp.is_empty() {
            self.push_log(LogLevel::Err, "Enter an RP ID first");
            cx.notify();
            return;
        }
        self.pending_launch = Some(Instant::now());
        self.sim.sign_in(&rp, self.require_uv);
        cx.notify();
    }

    fn on_change_pin(&mut self, cx: &mut Context<Self>) {
        self.field_focus = None;
        if self.reject_when_busy(cx) {
            return;
        }
        if !self.status.uv_internal {
            self.push_log(
                LogLevel::Err,
                "Change PIN needs onboard PIN mode (this vault uses clientPIN)",
            );
            cx.notify();
            return;
        }
        self.pending_launch = Some(Instant::now());
        self.sim.change_pin();
        cx.notify();
    }

    // ---- rendering: device ------------------------------------------------

    fn render_device(&self, cx: &mut Context<Self>) -> Div {
        let stroke = rgb(0x283041);
        div()
            .flex()
            .flex_col()
            .items_center()
            .gap(px(14.))
            .p(px(22.))
            .bg(rgb(0x151a23))
            .border_1()
            .border_color(stroke)
            .rounded(px(30.))
            .child(self.render_device_header())
            .child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(8.))
                    .p(px(12.))
                    .bg(rgb(0x04070c))
                    .border_1()
                    .border_color(rgb(0x1b2330))
                    .rounded(px(14.))
                    .child(oled_canvas(self.fb.clone()))
                    .child(div().text_xs().text_color(rgb(0x4f5d72)).child(format!(
                        "SSD1306 128×64 · {} · {}",
                        if self.status.uv_internal {
                            "onboard PIN"
                        } else {
                            "clientPIN"
                        },
                        if self.hid_backend.is_some() {
                            "USB HID"
                        } else {
                            "no virtual HID"
                        }
                    ))),
            )
            .child(self.render_keypad(cx))
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(0x64718a))
                    .child("Hold # 0.7 s = menu · Hold * = clear PIN · Hold # in PIN = cancel"),
            )
    }

    fn render_device_header(&self) -> Div {
        let led_color = if self.led == 0 {
            rgb(0x333c4a)
        } else if self.led_lit {
            rgb(0x86ecb0)
        } else {
            rgb(0x1c3a2e)
        };
        div()
            .flex()
            .items_center()
            .justify_between()
            .w(px(KEY_W * 3.0 + 20.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(div().w(px(9.)).h(px(9.)).rounded(px(999.)).bg(led_color))
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(0xe8f0fa))
                            .child("LIBREPASS"),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(0x64718a))
                    .child("passkey simulator"),
            )
    }

    fn render_keypad(&self, cx: &mut Context<Self>) -> Div {
        let mut rows = div().flex().flex_col().gap(px(10.));
        for row in 0..4usize {
            let mut r = div().flex().flex_row().gap(px(10.));
            for col in 0..3usize {
                let key = Key::ALL[row * 3 + col];
                r = r.child(self.render_key(key, cx));
            }
            rows = rows.child(r);
        }
        rows
    }

    fn render_key(&self, key: Key, cx: &mut Context<Self>) -> impl IntoElement {
        let idx = key.index() as usize;
        let hold = self.pressed[idx]
            .map(|t| (t.elapsed().as_secs_f32() / (LONG_PRESS_MS as f32 / 1000.0)).clamp(0.0, 1.0));
        let down = hold.is_some();
        let bg = if down { rgb(0x1e5a77) } else { rgb(0x222a37) };
        let border = if down { rgb(0x58b7e0) } else { rgb(0x364154) };
        let fg = if down { rgb(0xffffff) } else { rgb(0xdbe6f2) };
        let mut el = div()
            .id(idx)
            .w(px(KEY_W))
            .h(px(54.))
            .flex()
            .items_center()
            .justify_center()
            .rounded(px(12.))
            .bg(bg)
            .border_1()
            .border_color(border)
            .border_b_2()
            .text_xl()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(fg)
            .cursor_pointer()
            .hover(move |s| s.bg(if down { rgb(0x1e5a77) } else { rgb(0x2a3446) }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _window, cx| {
                    this.press_key(key, cx)
                }),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(move |this, _ev: &gpui_kit::MouseUpEvent, _window, cx| {
                    this.release_key(key, cx)
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(move |this, _ev: &gpui_kit::MouseUpEvent, _window, cx| {
                    this.release_key(key, cx)
                }),
            )
            .child(key.as_char().to_string());
        if let Some(frac) = hold {
            let fill_color = if frac >= 1.0 {
                rgb(0x86ecb0) // long-press armed
            } else {
                rgb(0x8fe3ff)
            };
            el = el.child(
                div()
                    .absolute()
                    .left(px(9.))
                    .bottom(px(6.))
                    .w(px((KEY_W - 18.0) * frac))
                    .h(px(3.))
                    .rounded(px(2.))
                    .bg(fill_color),
            );
        }
        el
    }

    // ---- rendering: console -----------------------------------------------

    fn render_console(&self, cx: &mut Context<Self>) -> impl IntoElement {
        // The right column adapts to the window: `flex_1` + `min_w(0)` lets
        // it shrink horizontally (long ids/log lines truncate instead of
        // pushing the layout wider), and the inner vertical scroll area fills
        // the column so the cards keep their natural height and scroll when
        // the window is short or the log / passkey list grows.
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w(px(0.))
            .h_full()
            .min_h(px(0.))
            .bg(rgb(0x121821))
            .border_1()
            .border_color(rgb(BORDER))
            .rounded(px(18.))
            .overflow_hidden()
            .child(
                div()
                    .id("console-scroll")
                    .size_full()
                    .min_h(px(0.))
                    .overflow_y_scrollbar()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(10.))
                            .p(px(22.))
                            .child(self.render_console_header())
                            .child(self.render_status_chips())
                            .child(self.render_ceremony_card(cx))
                            .child(self.render_result())
                            .child(self.render_passkeys(cx))
                            .child(self.render_log())
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(DIM))
                                    .child("Keyboard: 1–9 · 0 · * (Shift+8) · # (Shift+3 / Enter) · Backspace = * · click or hold key caps for long-press"),
                            ),
                    ),
            )
    }

    /// Card container shared by the result / passkey list panels.
    fn card(&self) -> Div {
        div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .p(px(12.))
            .rounded(px(12.))
            .bg(rgb(CARD))
            .border_1()
            .border_color(rgb(BORDER))
    }

    fn pill(&self, text: impl Into<SharedString>, fg: u32, bg: u32, border: u32) -> Div {
        div()
            .flex_none()
            .px(px(8.))
            .py(px(2.))
            .rounded(px(999.))
            .bg(rgb(bg))
            .border_1()
            .border_color(rgb(border))
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgb(fg))
            .child(text.into())
    }

    /// Label/value row: fixed-width muted label, truncated value.
    fn kv_row(
        &self,
        label: &'static str,
        value: impl Into<SharedString>,
        color: u32,
        mono: bool,
    ) -> Div {
        let mut val = div()
            .flex_1()
            .min_w(px(0.))
            .truncate()
            .text_xs()
            .text_color(rgb(color))
            .child(value.into());
        if mono {
            val = val.font_family(mono_font());
        }
        div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .flex_none()
                    .w(px(104.))
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child(label),
            )
            .child(val)
    }

    fn flag_mark(&self, set: bool) -> &'static str {
        if set { "✓" } else { "–" }
    }

    fn render_registration(&self, o: &RegistrationOutcome) -> Div {
        let auth_data = format!(
            "UP {} · UV {} · AT {} · signCount {} · fmt {}",
            self.flag_mark(o.flags & 0x01 != 0),
            self.flag_mark(o.flags & 0x04 != 0),
            self.flag_mark(o.flags & 0x40 != 0),
            o.sign_count,
            o.fmt
        );
        self.card()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("WebAuthn result · registration"),
                    )
                    .child(self.pill_user_verified(o.flags & 0x04 != 0)),
            )
            .child(self.kv_row(
                "rp / user",
                format!("{} · {}", o.rp_id, o.user_name),
                TEXT,
                false,
            ))
            .child(self.kv_row("credentialId", b64url_encode(&o.credential_id), TEXT, true))
            .child(self.kv_row(
                "publicKeyCose",
                b64url_encode(&o.public_key_cose),
                TEXT,
                true,
            ))
            .child(self.kv_row("authData", auth_data, TEXT, false))
            .child(self.kv_row("rpIdHash", o.rp_id_hash.clone(), MUTED, true))
            .child(self.kv_row(
                "clientData",
                format!("webauthn.create · origin {}", o.origin),
                MUTED,
                false,
            ))
            .child(self.kv_row("challenge", o.challenge.clone(), MUTED, true))
    }

    fn pill_user_verified(&self, uv: bool) -> Div {
        if uv {
            self.pill("REGISTERED · UV ✓", 0x74e0a4, 0x13261f, 0x1f4a37)
        } else {
            self.pill("REGISTERED · touch", 0x9fd8f5, 0x122235, 0x1e3f57)
        }
    }

    fn render_assertion(&self, o: &AssertionOutcome) -> Div {
        let user = o
            .user_name
            .clone()
            .unwrap_or_else(|| "(resident)".to_string());
        let (pill, sig_color, sig_text) = match &o.verified {
            Ok(v) => (
                if v.user_verified {
                    self.pill("VERIFIED · UV ✓", 0x74e0a4, 0x13261f, 0x1f4a37)
                } else {
                    self.pill("VERIFIED · no UV", 0xf2c46d, 0x2f2616, 0x57431f)
                },
                OK,
                format!(
                    "ES256 signature valid ({}-byte DER) · rpIdHash match · UP {} · UV {}",
                    o.signature_len,
                    self.flag_mark(v.user_present),
                    self.flag_mark(v.user_verified)
                ),
            ),
            Err(e) => (
                self.pill("INVALID ✗", 0xff7b72, 0x37191b, 0x5c2a2d),
                ERR,
                format!("RP verification failed: {e}"),
            ),
        };
        let auth_data = format!(
            "UP {} · UV {} · signCount {}",
            self.flag_mark(o.flags & 0x01 != 0),
            self.flag_mark(o.flags & 0x04 != 0),
            o.sign_count
        );
        self.card()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("WebAuthn result · assertion"),
                    )
                    .child(pill),
            )
            .child(self.kv_row("rp / user", format!("{} · {}", o.rp_id, user), TEXT, false))
            .child(self.kv_row("credentialId", b64url_encode(&o.credential_id), TEXT, true))
            .child(self.kv_row("RP verify", sig_text, sig_color, false))
            .child(self.kv_row("authData", auth_data, TEXT, false))
            .child(self.kv_row(
                "clientData",
                format!("webauthn.get · origin {}", o.origin),
                MUTED,
                false,
            ))
            .child(self.kv_row("challenge", o.challenge.clone(), MUTED, true))
    }

    fn render_result(&self) -> Div {
        match &self.result {
            Some(CeremonyResult::Registered(o)) => self.render_registration(o),
            Some(CeremonyResult::SignedIn(o)) => self.render_assertion(o),
            Some(CeremonyResult::Failed { kind, message }) => {
                let what = match kind {
                    CeremonyKind::Register => "registration",
                    CeremonyKind::SignIn => "sign-in",
                };
                self.card()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("WebAuthn result"),
                            )
                            .child(self.pill("FAILED ✗", 0xff7b72, 0x37191b, 0x5c2a2d)),
                    )
                    .child(self.kv_row("ceremony", what, MUTED, false))
                    .child(self.kv_row("error", message.clone(), ERR, false))
            }
            None => self.card().child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("WebAuthn result"),
            ).child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child("No ceremony yet — run Register passkey or Sign in. The credential, clientDataJSON and the relying-party verification result appear here."),
            ),
        }
    }

    fn render_passkeys(&self, cx: &mut Context<Self>) -> Div {
        let creds = &self.status.credentials;
        let mut card = self.card().child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("Passkeys in vault"),
                )
                .child(div().text_xs().text_color(rgb(DIM)).child(format!(
                    "{} total · {} resident",
                    creds.len(),
                    creds.iter().filter(|c| c.resident).count()
                ))),
        );
        if creds.is_empty() {
            return card.child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child("No passkeys yet — Register passkey creates one."),
            );
        }
        let mut list = div().flex().flex_col().gap(px(4.));
        for (i, c) in creds.iter().rev().enumerate() {
            let raw = b64url_encode(&c.credential_id);
            let copy_text = raw.clone();
            let short_id = format!("{}…", &raw[..10.min(raw.len())]);
            let meta = format!(
                "{} · prot {} · signs {}",
                if c.resident { "passkey" } else { "device" },
                c.cred_protect,
                c.sign_count
            );
            let id_for_click = c.credential_id.clone();
            list = list.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .text_xs()
                            .text_color(rgb(TEXT))
                            .child(format!("{} · {}", c.rp_id, c.user_name)),
                    )
                    .child(
                        div()
                            .flex_none()
                            .font_family(mono_font())
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child(short_id),
                    )
                    .child(div().flex_none().text_xs().text_color(rgb(DIM)).child(meta))
                    .child(
                        div()
                            .id(("passkey-copy", i))
                            .flex_none()
                            .text_xs()
                            .text_color(rgb(0x8a97ab))
                            .cursor_pointer()
                            .hover(|s| s.text_color(rgb(ACCENT)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(
                                    move |this, _ev: &gpui_kit::MouseDownEvent, _window, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            copy_text.clone(),
                                        ));
                                        this.push_log(
                                            LogLevel::Info,
                                            "Copied credential ID to clipboard",
                                        );
                                        cx.notify();
                                    },
                                ),
                            )
                            .child("copy"),
                    )
                    .child(
                        div()
                            .id(("passkey-rm", i))
                            .flex_none()
                            .text_xs()
                            .text_color(rgb(0x8a97ab))
                            .cursor_pointer()
                            .hover(|s| s.text_color(rgb(ERR)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(
                                    move |this, _ev: &gpui_kit::MouseDownEvent, _window, cx| {
                                        this.sim.remove_credential(&id_for_click);
                                        cx.notify();
                                    },
                                ),
                            )
                            .child("remove"),
                    ),
            );
        }
        card = card.child(list);
        card
    }

    fn render_console_header(&self) -> Div {
        div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .child(
                div()
                    .text_xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Simulator Console"),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child("Drive the passkey from here — every prompt appears on the OLED and is answered with the keypad."),
            )
    }

    fn chip(&self, label: &'static str, value: impl Into<SharedString>, dot: Option<u32>) -> Div {
        let mut el = div()
            .flex()
            .items_center()
            .gap(px(6.))
            .rounded(px(8.))
            .bg(rgb(CARD))
            .border_1()
            .border_color(rgb(BORDER))
            .px(px(9.))
            .py(px(5.));
        if let Some(color) = dot {
            el = el.child(div().w(px(6.)).h(px(6.)).rounded(px(999.)).bg(rgb(color)));
        }
        el.child(div().text_xs().text_color(rgb(MUTED)).child(label))
            .child(div().text_xs().text_color(rgb(TEXT)).child(value.into()))
    }

    fn render_status_chips(&self) -> Div {
        let vault = self
            .sim
            .vault_path()
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "vault.dat".to_string());
        let pin = if self.status.pin_set {
            format!("set · {} retries", self.status.pin_retries)
        } else {
            "not set".to_string()
        };
        let uv = if self.status.uv_internal {
            "onboard PIN (uv)"
        } else {
            "clientPIN"
        };
        let creds = format!(
            "{} ({} resident)",
            self.status.cred_count, self.status.resident_count
        );
        let hid = match self.hid_backend {
            Some(backend) => backend.to_string(),
            None => "not exposed".to_string(),
        };
        let tcp = self.tcp_addr.clone().unwrap_or_else(|| "off".to_string());
        div()
            .flex()
            .flex_row()
            .flex_wrap()
            .gap(px(8.))
            .child(self.chip("vault", vault, None))
            .child(self.chip("credentials", creds, None))
            .child(self.chip(
                "PIN",
                pin,
                Some(if self.status.pin_set {
                    0x74e0a4
                } else {
                    0xc9954a
                }),
            ))
            .child(self.chip("UV mode", uv, None))
            .child(self.chip(
                "virtual HID",
                hid,
                Some(if self.hid_backend.is_some() {
                    0x74e0a4
                } else {
                    0xc9954a
                }),
            ))
            .child(self.chip(
                "TCP bridge",
                tcp,
                Some(if self.tcp_addr.is_some() {
                    0x74e0a4
                } else {
                    0x3d4757
                }),
            ))
            .child(self.chip(
                "device",
                self.screen_state.summary(),
                Some(match &self.screen_state {
                    ScreenState::Idle => 0x3d4757,
                    _ => 0x63d2ff,
                }),
            ))
    }

    fn render_text_field(
        &self,
        field: Field,
        label: &'static str,
        value: &str,
        cx: &mut Context<Self>,
    ) -> Div {
        let focused = self.field_focus == Some(field);
        let shown = if focused {
            format!("{value}▏")
        } else if value.is_empty() {
            "—".to_string()
        } else {
            value.to_string()
        };
        div()
            .flex()
            .flex_col()
            .gap(px(4.))
            .flex_1()
            .min_w(px(0.))
            .child(div().text_xs().text_color(rgb(MUTED)).child(label))
            .child(
                div()
                    .id(match field {
                        Field::Rp => "field-rp",
                        Field::User => "field-user",
                    })
                    .h(px(34.))
                    .px(px(10.))
                    .flex()
                    .items_center()
                    .rounded(px(8.))
                    .bg(rgb(0x0c1118))
                    .border_1()
                    .border_color(if focused { rgb(ACCENT) } else { rgb(0x273143) })
                    .cursor_pointer()
                    .truncate()
                    .text_sm()
                    .text_color(if value.is_empty() && !focused {
                        rgb(0x4b586b)
                    } else {
                        rgb(TEXT)
                    })
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                            this.focus_field(field, window, cx)
                        }),
                    )
                    .child(shown),
            )
    }

    fn render_ceremony_card(&self, cx: &mut Context<Self>) -> Div {
        let uv_on = self.require_uv;
        let busy = self.busy();
        let waiting = self.device_waiting();
        let onboard = self.status.uv_internal;
        let toggle = div()
            .id("uv-toggle")
            .flex()
            .items_center()
            .gap(px(8.))
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, _window, cx| {
                    if this.busy() {
                        this.push_log(
                            LogLevel::Info,
                            "Device is busy — answer the pending prompt on the keypad first",
                        );
                    } else {
                        this.require_uv = !this.require_uv;
                        this.field_focus = None;
                    }
                    cx.notify();
                }),
            )
            .child(
                div()
                    .w(px(16.))
                    .h(px(16.))
                    .rounded(px(4.))
                    .border_1()
                    .border_color(if uv_on { rgb(ACCENT) } else { rgb(0x364154) })
                    .bg(if uv_on { rgb(ACCENT) } else { rgb(0x0c1118) })
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .text_color(rgb(0x06131d))
                    .child(if uv_on { "✓" } else { "" }),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(if uv_on { rgb(TEXT) } else { rgb(0xa8b4c4) })
                    .child("Require user verification (PIN)"),
            );

        let hint = if waiting {
            match &self.screen_state {
                ScreenState::Pin { .. } => "Device is asking for the PIN on the OLED — type it on the keypad, then press # (hold # cancels).".to_string(),
                _ => "Device is waiting for confirmation on the OLED — press # on the keypad to approve, or * to deny.".to_string(),
            }
        } else if busy {
            "Ceremony queued — waiting for the device to answer…".to_string()
        } else if !onboard {
            "Vault is in clientPIN mode: onboard PIN prompts and Change PIN are unavailable (touch-only ceremonies work; CLI: librepass pin onboard).".to_string()
        } else if self.require_uv && !self.status.pin_set {
            "UV is on and no PIN is set yet: Register provisions the onboard PIN (New PIN → Repeat PIN → Confirm).".to_string()
        } else if self.require_uv {
            "UV is on: the device asks for the onboard PIN before confirming with #.".to_string()
        } else {
            "UV is off: the device only asks for touch confirmation (# Confirm / * Deny)."
                .to_string()
        };

        let mut card = div()
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(14.))
            .rounded(px(12.))
            .bg(rgb(CARD))
            .border_1()
            .border_color(if waiting { rgb(0x2a5d7a) } else { rgb(BORDER) })
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("WebAuthn ceremony"),
                    )
                    .child(self.pill(
                        if waiting {
                            "WAITING FOR KEYPAD"
                        } else if busy {
                            "BUSY"
                        } else {
                            "READY"
                        },
                        if waiting {
                            0x9fd8f5
                        } else if busy {
                            0xf2c46d
                        } else {
                            0x74e0a4
                        },
                        if waiting {
                            0x122235
                        } else if busy {
                            0x2f2616
                        } else {
                            0x13261f
                        },
                        if waiting {
                            0x1e3f57
                        } else if busy {
                            0x57431f
                        } else {
                            0x1f4a37
                        },
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(10.))
                    .child(self.render_text_field(Field::Rp, "RP ID", &self.rp_input, cx))
                    .child(self.render_text_field(Field::User, "User name", &self.user_input, cx)),
            )
            .child(toggle);
        if busy {
            let banner = if waiting {
                "● Prompt on device — use the keypad / # * keys"
            } else {
                "● Running ceremony…"
            };
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .px(px(10.))
                    .py(px(6.))
                    .rounded(px(8.))
                    .bg(rgb(0x122235))
                    .border_1()
                    .border_color(rgb(0x1e3f57))
                    .text_xs()
                    .text_color(rgb(0x9fd8f5))
                    .child(banner),
            );
        }
        card.child(
            div()
                .flex()
                .flex_row()
                .gap(px(8.))
                .child(self.action_btn(
                    "btn-register",
                    "Register passkey",
                    true,
                    !busy,
                    Self::on_register,
                    cx,
                ))
                .child(self.action_btn(
                    "btn-sign-in",
                    "Sign in",
                    false,
                    !busy,
                    Self::on_sign_in,
                    cx,
                ))
                .child(self.action_btn(
                    "btn-change-pin",
                    "Change PIN",
                    false,
                    !busy && onboard,
                    Self::on_change_pin,
                    cx,
                )),
        )
        .child(div().text_xs().text_color(rgb(DIM)).child(hint))
    }

    fn action_btn(
        &self,
        id: &'static str,
        label: &'static str,
        primary: bool,
        enabled: bool,
        on: fn(&mut Self, &mut Context<Self>),
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (bg, hover_bg, fg, border) = if !enabled {
            (rgb(0x141a24), rgb(0x141a24), rgb(0x566275), rgb(0x222b38))
        } else if primary {
            (rgb(0x63d2ff), rgb(0x84dcff), rgb(0x06131d), rgb(0x9be5ff))
        } else {
            (rgb(0x1a2433), rgb(0x243146), rgb(0xd9e6f5), rgb(0x2f3d52))
        };
        let mut el = div()
            .id(id)
            .flex()
            .items_center()
            .justify_center()
            .h(px(34.))
            .px(px(12.))
            .rounded(px(8.))
            .bg(bg)
            .border_1()
            .border_color(border)
            .text_sm()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(fg);
        if enabled {
            el = el
                .cursor_pointer()
                .hover(move |s| s.bg(hover_bg))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _window, cx| {
                        on(this, cx)
                    }),
                );
        }
        el.child(label)
    }

    fn render_log(&self) -> Div {
        let mut list = div().flex().flex_col().gap(px(4.));
        for entry in self.log.iter().rev().take(40) {
            let color = match entry.level {
                LogLevel::Info => rgb(0x9aa8bc),
                LogLevel::Ok => rgb(OK),
                LogLevel::Err => rgb(ERR),
            };
            list = list.child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex_none()
                            .font_family(mono_font())
                            .text_xs()
                            .text_color(rgb(DIM))
                            .child(entry.time.clone()),
                    )
                    .child(
                        div()
                            .min_w(px(0.))
                            .truncate()
                            .font_family(mono_font())
                            .text_xs()
                            .text_color(color)
                            .child(entry.text.clone()),
                    ),
            );
        }
        div()
            .flex()
            .flex_col()
            .flex_none()
            .gap(px(8.))
            .p(px(14.))
            .rounded(px(12.))
            .bg(rgb(0x0c1118))
            .border_1()
            .border_color(rgb(0x1d2634))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Activity"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(DIM))
                            .child(format!("{} event(s) · newest first", self.log.len())),
                    ),
            )
            .child(list)
    }
}

impl Render for SimView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .flex()
            .flex_row()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .overflow_hidden()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key_down))
            .on_key_up(cx.listener(Self::on_key_up))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                    window.focus(&this.focus, cx);
                }),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .w(px(520.))
                    .h_full()
                    .flex_none()
                    .child(self.render_device(cx)),
            )
            .child(self.render_console(cx))
    }
}

/// Start the periodic UI pump (consumes simulator events and screen snapshots).
pub fn spawn_ui_pump(cx: &mut Context<SimView>) {
    cx.spawn(async move |this, cx| {
        loop {
            cx.background_executor()
                .timer(Duration::from_millis(16))
                .await;
            let alive = this
                .update(cx, |view, cx| {
                    if view.ingest() {
                        view.refresh_tray_tooltip();
                        cx.notify();
                    }
                    // The tray runs while the window is hidden, so poll it here
                    // (the pump keeps ticking even with no window attached).
                    for command in tray::poll() {
                        match command {
                            TrayCommand::ShowWindow => view.show_main_window(cx),
                            TrayCommand::Quit => cx.quit(),
                        }
                    }
                })
                .is_ok();
            if !alive {
                break;
            }
        }
    })
    .detach();
}

/// Window geometry for the simulator main window.
fn main_window_options(cx: &mut App) -> WindowOptions {
    WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
            None,
            size(px(1140.), px(860.)),
            cx,
        ))),
        titlebar: Some(TitlebarOptions {
            title: Some("LibrePass Simulator".into()),
            ..Default::default()
        }),
        window_min_size: Some(size(px(980.), px(760.))),
        ..Default::default()
    }
}

/// Open the simulator window for an existing view and make sure the tray icon
/// gets installed once the window (and with it the event loop) is up.
pub fn open_main_window(view: &Entity<SimView>, cx: &mut App) {
    open_window_for(view.clone(), cx);
}

fn open_window_for(view: Entity<SimView>, cx: &mut App) {
    let built = view.clone();
    let focus = view.read(cx).focus.clone();
    let opened = gpui_kit::open_window(main_window_options(cx), cx, move |window, cx| {
        window.focus(&focus, cx);
        watch_close(window, cx, &built);
        built.clone()
    });
    let app = view;
    cx.spawn(async move |cx| match opened.await {
        Ok((handle, _)) => {
            app.update(cx, |view, cx| {
                view.main_window = Some(handle);
                view.hidden_in_tray = false;
                view.ensure_tray_installed(cx);
            });
        }
        Err(err) => {
            eprintln!("librepass-sim: cannot open window: {err}");
            cx.update(|cx| cx.quit());
        }
    })
    .detach();
}

/// Close request: hide to the tray when the tray icon exists, otherwise quit
/// (closing the only window with no tray would leave an unreachable process).
fn watch_close(window: &mut Window, cx: &mut App, view: &Entity<SimView>) {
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
